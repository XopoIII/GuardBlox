//! `GB304`: an `HttpService` request to a plaintext URL.
//!
//! `http://` sends the request and its payload in the clear. For a game server that means
//! tokens, cookies and player data are readable by anything on the path.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Methods that perform a request.
const REQUESTS: &[&str] = &["GetAsync", "PostAsync", "RequestAsync"];

static META: RuleMeta = RuleMeta {
    id: "GB304",
    name: "plaintext-http-request",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(319),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "HttpService is called with an http:// URL",
    default_enabled: true,
};

/// Reports requests to `http://` URLs.
pub struct Gb304;

impl Rule for Gb304 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.symbol(index, Symbol::Colon)
                || !tokens.symbol(index + 2, Symbol::LeftParen)
                || !REQUESTS
                    .iter()
                    .any(|method| tokens.identifier(index + 1, method))
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 2) else {
                continue;
            };

            let insecure = (index + 3..close).any(|token| {
                tokens
                    .string_literal_text(token)
                    .is_some_and(|url| url.starts_with("http://"))
            });

            if !insecure {
                continue;
            }

            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this request uses http:// and travels in the clear".to_owned(),
                Some(
                    "Use https://, and treat anything the response contains as untrusted."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb304;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "Net.server.luau".into(),
            relative: "Net.server.luau".into(),
            instance_path: "ServerScriptService/Net".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb304.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_plaintext_url() {
        assert_eq!(
            check("local ok = HttpService:GetAsync(\"http://api.example.com/state\")"),
            1
        );
    }

    #[test]
    fn ignores_https() {
        assert_eq!(
            check("local ok = HttpService:GetAsync(\"https://api.example.com/state\")"),
            0
        );
    }

    #[test]
    fn ignores_an_unrelated_method() {
        assert_eq!(check("local ok = HttpService:JSONEncode(\"http://x\")"), 0);
    }
}
