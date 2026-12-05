//! `GB501`: client code calls `Kick`.
//!
//! A client-side anti-cheat cannot enforce anything: the exploiter owns the client and deletes the
//! check before it runs. What the check can do is kick an honest player when it is wrong. The
//! signal belongs on the server, where the decision can be made against server state.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB501",
    name: "client-script-kicks-player",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(863),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::CLIENT,
    summary: "client code calls Kick, which an exploiter can remove",
    default_enabled: true,
};

/// Reports `Kick` calls in code that runs on a client.
pub struct Gb501;

impl Rule for Gb501 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut out = Vec::new();

        for index in 0..tokens.len().saturating_sub(2) {
            if !(tokens.symbol(index, Symbol::Colon) || tokens.symbol(index, Symbol::Dot))
                || !tokens.identifier(index + 1, "Kick")
                || !tokens.symbol(index + 2, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 2) else {
                continue;
            };
            let Some(span) = tokens.span(index, close) else {
                continue;
            };
            if out.iter().any(|known: &Finding| known.span == span) {
                continue;
            }

            out.push(finding(
                &META,
                ctx,
                span,
                "client code calls Kick".to_owned(),
                Some(
                    "An exploiter can delete this check before it runs, and a false positive \
                     kicks an honest player. Send the signal to the server and decide there."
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

    use super::Gb501;
    use crate::{FileCtx, Rule};

    fn check(source: &str, context: RunContext) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Client.luau".into(),
            kind: FileKind::Luau,
            relative: "Client.luau".into(),
            instance_path: "StarterPlayer/Client".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: context,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb501.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_client_kick() {
        assert_eq!(
            check(
                "local player = game:GetService(\"Players\").LocalPlayer\n\
                 player:Kick(\"detected\")",
                RunContext::Client
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_dot_call() {
        assert_eq!(
            check(
                "game.Players.LocalPlayer.Kick(game.Players.LocalPlayer, \"detected\")",
                RunContext::Client
            ),
            1
        );
    }

    #[test]
    fn ignores_a_shared_module_that_may_run_on_the_server() {
        assert_eq!(check("player:Kick(\"data failed\")", RunContext::Shared), 0);
    }

    #[test]
    fn ignores_a_server_kick() {
        assert_eq!(check("player:Kick(\"bad state\")", RunContext::Server), 0);
    }

    #[test]
    fn ignores_the_word_in_a_string() {
        assert_eq!(check("print(\"Kick the player\")", RunContext::Client), 0);
    }

    #[test]
    fn ignores_a_remote_that_happens_to_be_named_kick() {
        assert_eq!(
            check("Remote.Kick:FireServer(player)", RunContext::Client),
            0
        );
    }
}
