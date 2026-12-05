//! Rules for the `BlinkBlox` IDL (`.blink`).
//!
//! The IDL is the contract a client and a server agree on, so it is the one place where a
//! missing limit is visible before anything runs. These rules read the schema, not the
//! generated Luau.

use std::path::Path;

use plut_core::{Finding, Severity, Span};
use plut_syntax::blink;

use crate::ContextMask;
use crate::RuleMeta;

static GB910: RuleMeta = RuleMeta {
    id: "GB910",
    name: "client-event-without-rate",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client event declares no Rate, so a client can flood it",
    default_enabled: true,
};

static GB911: RuleMeta = RuleMeta {
    id: "GB911",
    name: "idl-validation-disabled",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "WriteValidations = false lets a client send any shape",
    default_enabled: true,
};

/// `GB921` is checked across the whole project: the IDL and the handlers in code.
pub static GB921: RuleMeta = RuleMeta {
    id: "GB921",
    name: "idl-and-code-disagree",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client event is declared but not handled, or handled but not declared",
    default_enabled: true,
};

/// One rule over an IDL file.
pub struct IdlRule {
    pub meta: &'static RuleMeta,
}

/// The IDL rules.
#[must_use]
pub fn rules() -> &'static [IdlRule] {
    static RULES: &[IdlRule] = &[IdlRule { meta: &GB910 }, IdlRule { meta: &GB911 }];
    RULES
}

/// Check one IDL file.
#[must_use]
pub fn check(path: &Path, rule: &RuleMeta, source: &str) -> Vec<Finding> {
    let idl = blink::parse(source);
    let mut out = Vec::new();

    if rule.id == "GB910" {
        for event in &idl.events {
            if event.from() != Some("Client") || event.field("Rate").is_some() {
                continue;
            }

            out.push(finding(
                path,
                rule,
                event.line,
                format!("event '{}' accepts client input with no Rate", event.name),
                "Without a Rate the server processes every packet a client can send. Declare \
                 Rate and Burst, or set RequireRates = true.",
            ));
        }
    }

    if rule.id == "GB911" && idl.option("WriteValidations") == Some("false") {
        let line = idl.option_line("WriteValidations").unwrap_or(1);
        out.push(finding(
            path,
            rule,
            line,
            "WriteValidations = false".to_owned(),
            "The generated writers then skip range and type checks. Leave it on, or explain \
             in the IDL comment why the schema cannot be validated.",
        ));
    }

    out
}

fn finding(path: &Path, rule: &RuleMeta, line: usize, message: String, help: &str) -> Finding {
    Finding {
        rule: rule.id.to_owned(),
        severity: rule.severity,
        confidence: rule.confidence,
        cwe: rule.cwe,
        path: path.to_path_buf(),
        line,
        column: 1,
        span: Span::new(0, 0),
        message,
        help: Some(help.to_owned()),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{GB910, GB911};

    fn source(event: &str) -> String {
        format!("option WriteValidations = true\n\n{event}\n")
    }

    #[test]
    fn fires_on_a_client_event_without_rate() {
        let text = source("event Ping {\n From: Client,\n Type: Reliable,\n}");
        assert_eq!(super::check(Path::new("x.blink"), &GB910, &text).len(), 1);
    }

    #[test]
    fn ignores_a_client_event_with_rate() {
        let text = source("event Ping {\n From: Client,\n Rate: 10,\n}");
        assert_eq!(super::check(Path::new("x.blink"), &GB910, &text).len(), 0);
    }

    #[test]
    fn ignores_a_server_event() {
        let text = source("event State {\n From: Server,\n}");
        assert_eq!(super::check(Path::new("x.blink"), &GB910, &text).len(), 0);
    }

    #[test]
    fn fires_when_validations_are_off() {
        let text = "option WriteValidations = false\nevent Ping {\n From: Client,\n Rate: 10,\n}\n";
        assert_eq!(super::check(Path::new("x.blink"), &GB911, text).len(), 1);
    }

    #[test]
    fn ignores_validation_on() {
        let text = source("event Ping {\n From: Client,\n Rate: 10,\n}");
        assert_eq!(super::check(Path::new("x.blink"), &GB911, &text).len(), 0);
    }
}
