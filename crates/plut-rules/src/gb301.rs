//! `GB301`: a credential-shaped literal in code that ships to every client.
//!
//! Client and shared code is downloaded by every player who joins, so a key there is
//! public the moment the game is published. Only well-known key shapes are matched, which
//! keeps the rule quiet: no entropy guessing.

use plut_core::{Finding, Severity};

use crate::secrets::looks_like_secret;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB301",
    name: "secret-in-client-code",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(798),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::CLIENT.union(ContextMask::SHARED),
    summary: "a credential-shaped literal is in code that ships to every client",
    default_enabled: true,
};

/// Reports credential-shaped string literals in client and shared code.
pub struct Gb301;

impl Rule for Gb301 {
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
            let Some(text) = tokens.string_literal_text(index) else {
                continue;
            };

            if !looks_like_secret(text) {
                continue;
            }

            let Some(span) = tokens.span(index, index) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this string looks like a credential and ships with the client".to_owned(),
                Some(
                    "Move the key to the server, or to a Roblox secret, and call the service \
                     through the server. Anyone who joins can read this file."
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

    use super::Gb301;
    use crate::{FileCtx, Rule};

    fn check(source: &str, context: RunContext) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Config.luau".into(),
            kind: FileKind::Luau,
            relative: "Config.luau".into(),
            instance_path: "ReplicatedStorage/Config".to_owned(),
            class_name: "ModuleScript".to_owned(),
            run_context: context,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb301.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_provider_key() {
        assert_eq!(
            check(
                "local key = \"sk_live_51H8xQ2eZvKYlo2C\"",
                RunContext::Shared
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_key_in_a_query() {
        assert_eq!(
            check(
                "local url = \"https://api.example.com/v1?api_key=abcdef123456\"",
                RunContext::Client
            ),
            1
        );
    }

    #[test]
    fn ignores_an_ordinary_url() {
        assert_eq!(
            check(
                "local url = \"https://api.example.com/v1\"",
                RunContext::Client
            ),
            0
        );
    }

    #[test]
    fn ignores_a_short_string() {
        assert_eq!(check("local s = \"sk-short\"", RunContext::Client), 0);
    }

    #[test]
    fn is_not_a_server_rule() {
        assert!(!super::META.contexts.contains(RunContext::Server));
    }
}
