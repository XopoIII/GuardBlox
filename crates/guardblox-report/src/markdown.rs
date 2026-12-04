//! Markdown output for pull requests and step summaries.

use std::fmt::Write;

use guardblox_core::Finding;

/// Render findings as a compact Markdown table.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No findings.\n".to_owned();
    }

    let mut out = String::from("| Rule | Severity | File | Line | Message |\n");
    out.push_str("| --- | --- | --- | ---: | --- |\n");

    for finding in findings {
        writeln!(
            out,
            "| `{}` | {} | `{}` | {} | {} |",
            escape(&finding.rule),
            finding.severity.as_str(),
            escape(&finding.path.to_string_lossy()),
            finding.line,
            escape(&finding.message)
        )
        .expect("writing to a String cannot fail");
    }
    out
}

fn escape(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use guardblox_core::{Finding, Severity, Span};

    use super::render;

    #[test]
    fn an_empty_report_says_so() {
        assert_eq!(render(&[]), "No findings.\n");
    }

    #[test]
    fn a_finding_is_a_table_row() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Warning,
            path: "src/Shop.server.luau".into(),
            line: 4,
            column: 2,
            span: Span::new(10, 20),
            message: "a | b".to_owned(),
            ..Finding::default()
        };
        let text = render(&[finding]);
        assert!(text.contains("| `GB101` | warning | `src/Shop.server.luau` | 4 | a \\| b |"));
    }
}
