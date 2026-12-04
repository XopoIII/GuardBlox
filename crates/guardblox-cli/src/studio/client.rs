//! A small Model Context Protocol client for the Roblox Studio server.
//!
//! The official server is a stdio proxy: one JSON-RPC message per line. A reader thread
//! turns the stream into a channel so every request can time out instead of hanging the
//! command when Studio is busy or not connected.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::Error;

/// The protocol version the client proposes. The server answers with the version it
/// supports, so a newer Studio is free to negotiate down.
const PROTOCOL: &str = "2025-06-18";

/// A live connection to the Studio MCP server.
pub struct Client {
    child: Option<Child>,
    writer: Option<Box<dyn Write + Send>>,
    messages: Receiver<Value>,
    reader: Option<JoinHandle<()>>,
    next_id: u64,
    timeout: Duration,
}

/// One tool result, with both representations a server may use.
pub struct ToolResult {
    pub text: String,
    pub structured: Option<Value>,
    pub is_error: bool,
}

impl ToolResult {
    /// The result as JSON: the structured form when present, the text when it parses,
    /// and the raw text otherwise.
    #[must_use]
    pub fn json(&self) -> Value {
        if let Some(value) = &self.structured {
            return value.clone();
        }

        serde_json::from_str(&self.text).unwrap_or_else(|_| Value::String(self.text.clone()))
    }
}

impl Client {
    /// Start the Studio MCP server and speak to it over stdio.
    pub fn spawn(path: &Path, timeout: Duration) -> Result<Self, Error> {
        let mut command = command_for(path);
        command
            .arg("--stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = command.spawn().map_err(|source| Error::Spawn {
            path: path.to_path_buf(),
            source,
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            Error::Protocol("the Studio MCP server has no standard input".to_owned())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            Error::Protocol("the Studio MCP server has no standard output".to_owned())
        })?;

        let (messages, reader) = spawn_reader(Box::new(BufReader::new(stdout)));

        Ok(Self {
            child: Some(child),
            writer: Some(Box::new(stdin)),
            messages,
            reader: Some(reader),
            next_id: 1,
            timeout,
        })
    }

    /// Build a client over arbitrary streams. Used by the protocol tests.
    #[cfg(test)]
    pub fn from_parts(
        reader: Box<dyn BufRead + Send>,
        writer: Box<dyn Write + Send>,
        timeout: Duration,
    ) -> Self {
        let (messages, handle) = spawn_reader(reader);

        Self {
            child: None,
            writer: Some(writer),
            messages,
            reader: Some(handle),
            next_id: 1,
            timeout,
        }
    }

    /// Perform the MCP handshake.
    pub fn initialize(&mut self, version: &str) -> Result<(), Error> {
        self.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": { "name": "guardblox", "version": version },
            }),
        )?;
        self.notify("notifications/initialized")
    }

    /// List the tools the server currently exposes. The list is empty until a Studio
    /// instance with the MCP server enabled is connected.
    pub fn tools(&mut self) -> Result<Vec<Value>, Error> {
        let result = self.request("tools/list", json!({}))?;

        Ok(result
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// List tools, retrying briefly while the proxy waits for Studio to push them.
    pub fn tools_with_retry(&mut self, attempts: u32) -> Result<Vec<Value>, Error> {
        for attempt in 0..attempts {
            let tools = self.tools()?;
            if !tools.is_empty() {
                return Ok(tools);
            }
            if attempt + 1 < attempts {
                std::thread::sleep(Duration::from_millis(500));
            }
        }

        Err(Error::NoTools)
    }

    /// Call one tool and return its content.
    pub fn call(&mut self, name: &str, arguments: Value) -> Result<ToolResult, Error> {
        let result = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )?;

        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let text = result
            .get("content")
            .and_then(Value::as_array)
            .map_or_default(|blocks| {
                blocks
                    .iter()
                    .filter_map(|block| block.get("text").and_then(Value::as_str))
                    .collect::<String>()
            });

        Ok(ToolResult {
            text,
            structured: result.get("structuredContent").cloned(),
            is_error,
        })
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, Error> {
        let id = self.next_id;
        self.next_id += 1;

        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;

        let deadline = Instant::now() + self.timeout;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let message = match self.messages.recv_timeout(remaining) {
                Ok(message) => message,
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::Timeout(method.to_owned()));
                }
                Err(RecvTimeoutError::Disconnected) => return Err(Error::Disconnected),
            };

            if message.get("id").and_then(Value::as_u64) != Some(id) {
                // A notification, a progress update or a server request. The tools this
                // client uses do not need them; answer a server request so it is not left
                // waiting, then keep looking for the response.
                if message.get("method").is_some() && message.get("id").is_some() {
                    let _ = self.send(&json!({
                        "jsonrpc": "2.0",
                        "id": message.get("id").cloned().unwrap_or(Value::Null),
                        "error": { "code": -32601, "message": "not supported by guardblox" },
                    }));
                }
                continue;
            }

            if let Some(error) = message.get("error") {
                let text = error
                    .get("message")
                    .and_then(Value::as_str)
                    .map_or_else(|| error.to_string(), ToOwned::to_owned);
                return Err(Error::Tool(text));
            }

            return Ok(message.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn notify(&mut self, method: &str) -> Result<(), Error> {
        self.send(&json!({ "jsonrpc": "2.0", "method": method }))
    }

    fn send(&mut self, message: &Value) -> Result<(), Error> {
        let writer = self.writer.as_mut().ok_or(Error::Disconnected)?;
        let line = serde_json::to_string(message)
            .map_err(|error| Error::Protocol(format!("could not encode a request: {error}")))?;

        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        Ok(())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // Closing the write end lets a test server see EOF; killing the child does the
        // same for the real proxy.
        self.writer.take();

        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }

        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn spawn_reader(reader: Box<dyn BufRead + Send>) -> (Receiver<Value>, JoinHandle<()>) {
    let (sender, messages) = mpsc::channel();

    let handle = std::thread::spawn(move || {
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            if line.trim().is_empty() {
                continue;
            }

            let Ok(value) = serde_json::from_str::<Value>(&line) else {
                continue;
            };

            if sender.send(value).is_err() {
                break;
            }
        }
    });

    (messages, handle)
}

#[cfg(windows)]
fn command_for(path: &Path) -> Command {
    if path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("bat"))
    {
        let mut command = Command::new("cmd.exe");
        command.arg("/c").arg(path);
        return command;
    }

    Command::new(path)
}

#[cfg(not(windows))]
fn command_for(path: &Path) -> Command {
    Command::new(path)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;

    use serde_json::{Value, json};

    use super::Client;

    fn write(writer: &mut impl Write, value: &Value) {
        writeln!(writer, "{value}").expect("write");
        writer.flush().expect("flush");
    }

    fn server(reader: impl std::io::Read + Send, mut writer: impl Write + Send) {
        let reader = BufReader::new(reader);

        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let Ok(request) = serde_json::from_str::<Value>(&line) else {
                continue;
            };

            let id = request.get("id").cloned().unwrap_or(Value::Null);
            match request.get("method").and_then(Value::as_str) {
                Some("initialize") => write(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "serverInfo": { "name": "test", "version": "1" },
                        },
                    }),
                ),
                Some("tools/list") => write(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{ "name": "echo", "description": "echo" }],
                        },
                    }),
                ),
                Some("tools/call") => write(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "{\"ok\":true}" }],
                            "isError": false,
                        },
                    }),
                ),
                _ => {}
            }
        }
    }

    #[test]
    fn a_handshake_and_a_tool_call_round_trip() {
        let (client_read, server_write) = std::io::pipe().expect("pipe");
        let (server_read, client_write) = std::io::pipe().expect("pipe");

        let handle = std::thread::spawn(move || server(server_read, server_write));
        let mut client = Client::from_parts(
            Box::new(BufReader::new(client_read)),
            Box::new(client_write),
            Duration::from_secs(5),
        );

        client.initialize("test").expect("initialize");
        let tools = client.tools().expect("tools");
        assert_eq!(tools.len(), 1);

        let result = client.call("echo", json!({ "value": 1 })).expect("call");
        assert!(!result.is_error);
        assert_eq!(result.json()["ok"], true);

        drop(client);
        handle.join().expect("server");
    }

    #[test]
    fn a_tool_error_is_reported() {
        let (client_read, server_write) = std::io::pipe().expect("pipe");
        let (server_read, client_write) = std::io::pipe().expect("pipe");

        let handle = std::thread::spawn(move || {
            let reader = BufReader::new(server_read);
            let mut writer = server_write;

            for line in reader.lines() {
                let Ok(line) = line else {
                    break;
                };
                let Ok(request) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if request.get("method").and_then(Value::as_str) == Some("tools/call") {
                    write(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": request["id"],
                            "result": {
                                "content": [{ "type": "text", "text": "no Studio" }],
                                "isError": true,
                            },
                        }),
                    );
                }
            }
        });

        let mut client = Client::from_parts(
            Box::new(BufReader::new(client_read)),
            Box::new(client_write),
            Duration::from_secs(5),
        );

        let result = client.call("list_roblox_studios", json!({})).expect("call");
        assert!(result.is_error);
        assert_eq!(result.text, "no Studio");

        drop(client);
        handle.join().expect("server");
    }
}
