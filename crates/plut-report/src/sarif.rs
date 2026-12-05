//! SARIF 2.1.0 output, for GitHub code scanning and anything else that reads the
//! standard.

use plut_core::{Confidence, Finding, Severity};
use serde_json::{Value, json};

/// The SARIF schema URI.
pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// A built-in rule description used in `tool.driver.rules`.
#[derive(Debug, Clone)]
pub struct RuleInfo {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<u32>,
}

/// Render findings as a SARIF log without rule metadata.
pub fn render(findings: &[Finding]) -> Result<String, serde_json::Error> {
    render_with_rules(findings, &[])
}

/// Render findings as a SARIF log with rule metadata.
pub fn render_with_rules(
    findings: &[Finding],
    rules: &[RuleInfo],
) -> Result<String, serde_json::Error> {
    let results: Vec<Value> = findings.iter().map(result).collect();
    let rules: Vec<Value> = rules.iter().map(rule).collect();

    let document = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "plut",
                    "informationUri": "https://github.com/XopoIII/Plut",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }
            },
            "results": results,
        }],
    });

    serde_json::to_string_pretty(&document)
}

fn rule(info: &RuleInfo) -> Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "confidence".to_owned(),
        Value::String(info.confidence.as_str().to_owned()),
    );
    if let Some(cwe) = info.cwe {
        properties.insert("cwe".to_owned(), Value::from(cwe));
    }

    json!({
        "id": info.id,
        "name": info.name,
        "shortDescription": { "text": info.summary },
        "helpUri": format!("https://xopoiii.github.io/Plut/rules/{}/", info.id.to_ascii_lowercase()),
        "defaultConfiguration": { "level": level(info.severity) },
        "properties": properties,
    })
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
    properties.insert(
        "namespace".to_owned(),
        Value::String(finding.namespace.as_str().to_owned()),
    );
    properties.insert(
        "targets".to_owned(),
        Value::Array(
            finding
                .targets
                .iter()
                .map(|target| Value::String(target.as_str().to_owned()))
                .collect(),
        ),
    );
    properties.insert(
        "confidence".to_owned(),
        Value::String(finding.confidence.as_str().to_owned()),
    );
    if let Some(cwe) = finding.cwe {
        properties.insert("cwe".to_owned(), Value::from(cwe));
    }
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

#[cfg(test)]
mod tests {
    use plut_core::{Confidence, Finding, Severity, Span};

    use super::{RuleInfo, render_with_rules};

    #[test]
    fn includes_rule_metadata_and_confidence() {
        let finding = Finding {
            rule: "GB201".to_owned(),
            severity: Severity::Error,
            confidence: Confidence::High,
            cwe: Some(94),
            path: "src/Admin.server.luau".into(),
            line: 2,
            column: 1,
            span: Span::new(10, 20),
            message: "loadstring".to_owned(),
            ..Default::default()
        };
        let info = RuleInfo {
            id: "GB201".to_owned(),
            name: "loadstring-computed-string".to_owned(),
            summary: "loadstring called with a computed string".to_owned(),
            severity: Severity::Error,
            confidence: Confidence::High,
            cwe: Some(94),
        };

        let text = render_with_rules(&[finding], &[info]).expect("sarif");
        assert!(text.contains("loadstring-computed-string"));
        assert!(text.contains("shortDescription"));
        assert!(text.contains("\"confidence\": \"high\""));
        assert!(text.contains("\"cwe\": 94"));
        assert!(text.contains("\"namespace\": \"gb\""));
        assert!(text.contains("\"targets\":"));
    }
}
