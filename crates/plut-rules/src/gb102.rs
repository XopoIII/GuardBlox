//! `GB102`: `RemoteFunction:InvokeClient` from the server.
//!
//! The client can never return, and the server thread waits forever. There is no timeout
//! and no way to cancel it, so a single malicious client can park every server thread it
//! can reach.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB102",
    name: "invoke-client",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "RemoteFunction:InvokeClient can hang a server thread forever",
    default_enabled: true,
};

/// Reports `InvokeClient` calls in server code.
pub struct Gb102;

impl Rule for Gb102 {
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
                || !tokens.identifier(index + 1, "InvokeClient")
                || !tokens.symbol(index + 2, Symbol::LeftParen)
            {
                continue;
            }

            let last = tokens.closing_paren(index + 2).unwrap_or(index + 2);
            let Some(span) = tokens.span(index, last) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "RemoteFunction:InvokeClient waits for the client to return, and it may never"
                    .to_owned(),
                Some(
                    "Move the work to the server, or have the client push its result with a \
                     RemoteEvent. A client that disconnects leaves this thread blocked."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile, Span};
    use plut_syntax::ParsedFile;

    use super::Gb102;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Admin.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Admin.server.luau".into(),
            instance_path: "ServerScriptService/Admin".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb102.check(&ctx).len()
    }

    #[test]
    fn fires_on_invoke_client() {
        assert_eq!(
            check("local Remote = game.ReplicatedStorage.Ask\nRemote:InvokeClient(player)"),
            1
        );
    }

    #[test]
    fn ignores_other_methods() {
        assert_eq!(check("Remote:FireClient(player, 1)"), 0);
    }

    #[test]
    fn ignores_a_comment() {
        assert_eq!(check("-- Remote:InvokeClient(player)"), 0);
    }

    #[test]
    fn ignores_a_string() {
        assert_eq!(check("local s = \"Remote:InvokeClient(player)\""), 0);
    }

    #[test]
    fn span_starts_at_the_colon() {
        let source = "Remote:InvokeClient(player)";
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let tokens = crate::tokens::Significant::new(&parsed);
        assert!(
            tokens
                .span(0, 5)
                .is_some_and(|span| span == Span::new(0, 27))
        );
    }
}
