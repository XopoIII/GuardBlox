//! A small SVG badge for a project README.

use guardblox_core::Finding;

/// Render the current scan as a static shield.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    let (message, color) = if findings.is_empty() {
        ("clean".to_owned(), "#4c1")
    } else {
        (
            if findings.len() == 1 {
                "1 finding".to_owned()
            } else {
                format!("{} findings", findings.len())
            },
            if findings
                .iter()
                .any(|finding| matches!(finding.severity, guardblox_core::Severity::Error))
            {
                "#e05d44"
            } else {
                "#dfb317"
            },
        )
    };
    let label = "guardblox";
    let width = 96 + message.len() * 7;
    let message = escape(&message);

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" aria-label="{label}: {message}">
  <title>{label}: {message}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="{width}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="72" height="20" fill="#555"/>
    <rect x="72" width="{width}" height="20" fill="{color}"/>
    <rect width="{width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="36" y="15">{label}</text>
    <text x="{}" y="15">{message}</text>
  </g>
</svg>
"##,
        72 + (width - 72) / 2
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use guardblox_core::{Finding, Severity, Span};

    use super::render;

    #[test]
    fn a_clean_scan_is_green() {
        let badge = render(&[]);
        assert!(badge.contains("guardblox: clean"));
        assert!(badge.contains("#4c1"));
    }

    #[test]
    fn an_error_scan_is_red() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Error,
            path: "src/Shop.server.luau".into(),
            line: 1,
            column: 1,
            span: Span::new(0, 1),
            message: "x".to_owned(),
            ..Finding::default()
        };
        let badge = render(&[finding]);
        assert!(badge.contains("1 finding"));
        assert!(badge.contains("#e05d44"));
    }
}
