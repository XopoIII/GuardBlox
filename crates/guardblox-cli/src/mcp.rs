//! `guardblox mcp`: a Model Context Protocol server on stdio.
//!
//! An agent asks for a scan and gets the findings as JSON. The protocol is newline
//! delimited JSON-RPC 2.0: one request or notification per line, one response per request.

use std::io::{BufRead, Write};
use std::path::Path;

use guardblox_core::{Config, FileKind, Project};
use guardblox_metrics::Report;
use guardblox_syntax::ParsedFile;
use serde_json::{Value, json};

use crate::analyze;

const PROTOCOL: &str = "2024-11-05";

/// Serve MCP on stdin and stdout until the input closes.
pub fn serve() -> std::process::ExitCode {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }

        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };

        // A request without an id is a notification: no response, ever.
        let Some(id) = request.get("id").cloned() else {
            continue;
        };

        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let response = match method {
            "initialize" => success(
                id,
                json!({
                    "protocolVersion": PROTOCOL,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "guardblox", "version": env!("CARGO_PKG_VERSION") }
                }),
            ),
            "ping" => success(id, json!({})),
            "tools/list" => success(id, json!({ "tools": tools() })),
            "tools/call" => call(id, &request),
            _ => error(id, -32601, "method not found"),
        };

        if writeln!(stdout, "{response}").is_err() || stdout.flush().is_err() {
            break;
        }
    }

    std::process::ExitCode::SUCCESS
}

fn tools() -> Value {
    json!([
        {
            "name": "guardblox_scan",
            "description": "Scan a Roblox project for security findings. Returns JSON with the \
                            files analyzed and every finding, including the rule id, the path, \
                            the line and a suggested fix.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project directory, relative to the server working directory."
                    }
                },
                "required": ["path"]
            }
        },
        {
            "name": "guardblox_metrics",
            "description": "Measure a Roblox project: raw lines, cyclomatic complexity per \
                            function, maintainability index and Halstead volume. This is an \
                            advisory report, not a list of findings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project directory, relative to the server working directory."
                    }
                },
                "required": ["path"]
            }
        }
    ])
}

fn call(id: Value, request: &Value) -> Value {
    let name = request
        .get("params")
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let path = request
        .get("params")
        .and_then(|params| params.get("arguments"))
        .and_then(|arguments| arguments.get("path"))
        .and_then(Value::as_str);

    let Some(path) = path else {
        return error(id, -32602, &format!("{name} needs a path"));
    };

    let result = match name {
        "guardblox_scan" => scan(Path::new(path)),
        "guardblox_metrics" => metrics(Path::new(path)),
        _ => return error(id, -32602, "unknown tool"),
    };

    match result {
        Ok(document) => success(
            id,
            json!({
                "content": [{ "type": "text", "text": document.to_string() }],
                "isError": false
            }),
        ),
        Err(message) => success(
            id,
            json!({
                "content": [{ "type": "text", "text": message }],
                "isError": true
            }),
        ),
    }
}

fn metrics(path: &Path) -> Result<Value, String> {
    let root =
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let config = Config::load(None, &root).map_err(|error| error.to_string())?;
    let project = Project::load(&root, &config, None, true).map_err(|error| error.to_string())?;

    let mut report = Report::default();
    for file in &project.files {
        if file.kind != FileKind::Luau {
            continue;
        }
        let source = match std::fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                report.skip(&file.relative, format!("read: {error}"));
                continue;
            }
        };
        match ParsedFile::parse(&source) {
            Ok(parsed) => report.add(file, &source, &parsed),
            Err(error) => report.skip(&file.relative, format!("parse: {error}")),
        }
    }

    let text = report.to_json().map_err(|error| error.to_string())?;
    let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;

    Ok(json!({
        "root": root.to_string_lossy(),
        "files": project.files.len(),
        "generated": project.generated,
        "notes": project.notes,
        "metrics": document,
    }))
}

fn scan(path: &Path) -> Result<Value, String> {
    let root =
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let config = Config::load(None, &root).map_err(|error| error.to_string())?;
    let project = guardblox_core::Project::load(&root, &config, None, true)
        .map_err(|error| error.to_string())?;
    let rules = guardblox_rules::enabled(&config.rules);
    let mut findings = analyze::project(&project, &rules, &config.rules, &config);
    findings.extend(crate::custom::check(&project, &config, &config.rules));

    Ok(json!({
        "root": root.to_string_lossy(),
        "files": project.files.len(),
        "generated": project.generated,
        "notes": project.notes,
        "findings": findings,
    }))
}

fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{call, error};

    #[test]
    fn a_missing_path_is_a_protocol_error() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "guardblox_scan", "arguments": {} } }),
        );
        assert_eq!(response["error"]["code"], -32602);
    }

    #[test]
    fn an_unknown_tool_is_a_protocol_error() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "guardblox_nope", "arguments": { "path": "." } } }),
        );
        assert_eq!(response["error"]["code"], -32602);
    }

    #[test]
    fn unknown_methods_are_rejected() {
        let response = error(json!(1), -32601, "method not found");
        assert_eq!(response["error"]["code"], -32601);
    }
}
