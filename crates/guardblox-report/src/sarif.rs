//! SARIF 2.1.0 output, for GitHub code scanning and anything else that reads the
//! standard.

use guardblox_core::{Finding, Severity};
use serde_json::{Value, json};

/// The SARIF schema URI.
pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Render findings as a SARIF log.
pub fn render(findings: &[Finding]) -> Result<String, serde_json::Error> {
    let results: Vec<Value> = findings.iter().map(result).collect();

    let document = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "guardblox",
                    "informationUri": "https://github.com/XopoIII/GuardBlox",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": [],
                }
            },
            "results": results,
        }],
    });

    serde_json::to_string_pretty(&document)
}

fn result(finding: &Finding) -> Value {
    let mut result = json!({
        "ruleId": finding.rule,
        "level": level(finding.severity),
        "message": { "text": finding.message },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": finding.path.to_string_lossy() },
                "region": {
                    "startLine": finding.line,
                    "startColumn": finding.column,
                    "startOffset": finding.span.start,
                    "endOffset": finding.span.end,
                }
            }
        }],
    });

    let mut properties = serde_json::Map::new();
    if let Some(exploit) = &finding.exploit {
        properties.insert("exploit".to_owned(), Value::String(exploit.clone()));
    }
    if let Some(remediation) = &finding.remediation {
        properties.insert("remediation".to_owned(), Value::String(remediation.clone()));
    }
    if !properties.is_empty() {
        result["properties"] = Value::Object(properties);
    }

    result
}

const fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}
