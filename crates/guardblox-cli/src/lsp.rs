//! `guardblox lsp`: a small stdio language server.
//!
//! The server is deliberately one file at a time. It re-parses the open document on
//! every change and runs the file-level rules in the document's run context. Project
//! rules that need the sourcemap are not part of this first version.
//!
//! The transport is the LSP base protocol: `Content-Length` headers and a JSON
//! payload. No language-server crate is needed for that.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use guardblox_core::{Config, FileKind, RunContext, SourceFile};
use guardblox_rules::FileCtx;
use guardblox_syntax::ParsedFile;
use serde_json::{Value, json};

/// Serve LSP on stdin and stdout until `exit` or EOF.
pub fn serve() -> std::process::ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut documents: BTreeMap<String, Document> = BTreeMap::new();

    while let Ok(Some(message)) = read_message(&mut reader) {
        let Ok(request) = serde_json::from_str::<Value>(&message) else {
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = request.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(id) = id {
                    let _ = write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "capabilities": {
                                    "textDocumentSync": 1,
                                    "diagnosticProvider": {
                                        "interFileDependencies": false,
                                        "workspaceDiagnostics": false
                                    }
                                },
                                "serverInfo": {
                                    "name": "guardblox",
                                    "version": env!("CARGO_PKG_VERSION")
                                }
                            }
                        }),
                    );
                }
            }
            "initialized" => {}
            "shutdown" => {
                if let Some(id) = id {
                    let _ = write_message(
                        &mut writer,
                        &json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
                    );
                }
            }
            "exit" => break,
            "textDocument/didOpen" => {
                if let Some(document) = open_document(&request) {
                    let diagnostics = document.diagnostics();
                    documents.insert(document.uri.clone(), document);
                    publish(&mut writer, &request, diagnostics);
                }
            }
            "textDocument/didChange" => {
                if let Some((uri, text)) = changed_document(&request)
                    && let Some(document) = documents.get_mut(&uri)
                {
                    document.text = text;
                    let diagnostics = document.diagnostics();
                    publish(&mut writer, &request, diagnostics);
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = request
                    .get("params")
                    .and_then(|params| params.get("textDocument"))
                    .and_then(|document| document.get("uri"))
                    .and_then(Value::as_str)
                {
                    documents.remove(uri);
                }
            }
            _ => {
                if let Some(id) = id {
                    let _ = write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": "method not found" }
                        }),
                    );
                }
            }
        }
    }

    std::process::ExitCode::SUCCESS
}

struct Document {
    uri: String,
    path: PathBuf,
    text: String,
}

impl Document {
    fn diagnostics(&self) -> Vec<Value> {
        let relative = self
            .path
            .file_name()
            .map_or_else(|| self.path.clone(), PathBuf::from);
        let file = SourceFile {
            path: self.path.clone(),
            relative,
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: "Script".to_owned(),
            run_context: RunContext::resolve(&self.path, ""),
        };

        let parsed = match ParsedFile::parse(&self.text) {
            Ok(parsed) => parsed,
            Err(error) => return vec![parse_diagnostic(&error.to_string())],
        };
        let config = Config::default();
        let rules = guardblox_rules::enabled(&config.rules);
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };

        let mut findings = Vec::new();
        for rule in rules {
            if rule.meta().contexts.contains(file.run_context) {
                findings.extend(rule.check(&ctx));
            }
        }

        findings
            .into_iter()
            .map(|finding| {
                let (end_line, end_column) = parsed.line_index.line_col(finding.span.end);
                json!({
                    "range": {
                        "start": {
                            "line": finding.line.saturating_sub(1),
                            "character": finding.column.saturating_sub(1)
                        },
                        "end": {
                            "line": end_line.saturating_sub(1),
                            "character": end_column.saturating_sub(1)
                        }
                    },
                    "severity": severity(finding.severity),
                    "code": finding.rule,
                    "source": "guardblox",
                    "message": finding.message
                })
            })
            .collect()
    }
}

fn severity(severity: guardblox_core::Severity) -> u8 {
    match severity {
        guardblox_core::Severity::Error => 1,
        guardblox_core::Severity::Warning => 2,
        guardblox_core::Severity::Info => 3,
    }
}

fn parse_diagnostic(message: &str) -> Value {
    json!({
        "range": {
            "start": { "line": 0, "character": 0 },
            "end": { "line": 0, "character": 1 }
        },
        "severity": 1,
        "code": "GB000",
        "source": "guardblox",
        "message": message
    })
}

fn publish(writer: &mut impl Write, request: &Value, diagnostics: Vec<Value>) {
    let Some(uri) = request
        .get("params")
        .and_then(|params| params.get("textDocument"))
        .and_then(|document| document.get("uri"))
        .and_then(Value::as_str)
    else {
        return;
    };
    let _ = write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": { "uri": uri, "diagnostics": diagnostics }
        }),
    );
}

fn open_document(request: &Value) -> Option<Document> {
    let document = request.get("params")?.get("textDocument")?.as_object()?;
    let uri = document.get("uri")?.as_str()?.to_owned();
    let text = document.get("text")?.as_str()?.to_owned();
    Some(Document {
        path: uri_path(&uri),
        uri,
        text,
    })
}

fn changed_document(request: &Value) -> Option<(String, String)> {
    let document = request.get("params")?.get("textDocument")?.as_object()?;
    let uri = document.get("uri")?.as_str()?.to_owned();
    let changes = request.get("params")?.get("contentChanges")?.as_array()?;
    let text = changes.first()?.get("text")?.as_str()?.to_owned();
    Some((uri, text))
}

fn uri_path(uri: &str) -> PathBuf {
    let path = uri.strip_prefix("file://").unwrap_or(uri);
    PathBuf::from(percent_decode(path))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn read_message(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            length = value.trim().parse::<usize>().ok();
        }
    }

    let Some(length) = length else {
        return Ok(None);
    };
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(Some(String::from_utf8_lossy(&body).into_owned()))
}

fn write_message(writer: &mut impl Write, message: &Value) -> std::io::Result<()> {
    let body = serde_json::to_string(message).map_err(std::io::Error::other)?;
    write!(writer, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::{hex, percent_decode};

    #[test]
    fn percent_decodes_a_space() {
        assert_eq!(percent_decode("src/My%20File.luau"), "src/My File.luau");
    }

    #[test]
    fn hex_is_case_insensitive() {
        assert_eq!(hex(b'a'), hex(b'A'));
    }
    #[test]
    fn a_document_reports_a_server_finding() {
        let document = super::Document {
            uri: "file:///tmp/Shop.server.luau".to_owned(),
            path: std::path::PathBuf::from("/tmp/Shop.server.luau"),
            text: "Remote.OnServerEvent:Connect(function(player, amount)\n\
                   \tplayer.leaderstats.Coins.Value += amount\n\
                   end)"
                .to_owned(),
        };
        let diagnostics = document.diagnostics();
        assert!(diagnostics.iter().any(|item| item["code"] == "GB101"));
    }

    #[test]
    fn a_content_length_message_round_trips() {
        let message = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });
        let mut bytes = Vec::new();
        super::write_message(&mut bytes, &message).expect("write");
        let mut reader = std::io::BufReader::new(bytes.as_slice());
        let decoded = super::read_message(&mut reader)
            .expect("read")
            .expect("one");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&decoded).expect("json"),
            message
        );
    }
}
