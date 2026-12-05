//! `GB106`: an `if` branch authorizes by a player name.
//!
//! `Player.Name` is changeable and `DisplayName` is impersonable. A branch that decides
//! privilege from either one is a bypass waiting for a rename. The rule only reports when
//! the branch itself performs a privileged action; a name used for display stays quiet.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::block_end;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Calls whose argument or target is authority.
const PRIVILEGED: &[&str] = &[
    "Kick",
    "Teleport",
    "TeleportAsync",
    "SetAsync",
    "UpdateAsync",
    "IncrementAsync",
    "RemoveAsync",
    "PromptPurchase",
    "PromptProductPurchase",
];

static META: RuleMeta = RuleMeta {
    id: "GB106",
    name: "authorization-by-player-name",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a privileged branch is guarded by Player.Name or DisplayName",
    default_enabled: false,
};

/// Reports name-based authorization around a privileged call.
pub struct Gb106;

impl Rule for Gb106 {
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
            if !tokens.symbol(index, Symbol::If) || tokens.expression_token(index) {
                continue;
            }

            let Some(then) = (index + 1..tokens.len()).find(|token| {
                tokens.symbol(*token, Symbol::Then) && !tokens.expression_token(*token)
            }) else {
                continue;
            };

            if !condition_uses_name(&tokens, index + 1, then) {
                continue;
            }

            let Some(end) = block_end(&tokens, then + 1) else {
                continue;
            };
            if !body_privileged(&tokens, then + 1, end) {
                continue;
            }

            let Some(span) = tokens.span(index, then) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this privileged branch is guarded by a player name".to_owned(),
                Some(
                    "Names change and display names are impersonable. Check a server-owned \
                     id or a permission the server grants."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// Whether the condition compares `.Name` or `.DisplayName` for equality.
fn condition_uses_name(tokens: &Significant<'_>, start: usize, end: usize) -> bool {
    (start..end).any(|index| {
        tokens.symbol(index, Symbol::Dot)
            && (tokens.identifier(index + 1, "Name") || tokens.identifier(index + 1, "DisplayName"))
            && (tokens.symbol(index + 2, Symbol::TwoEqual)
                || tokens.symbol(index + 2, Symbol::TildeEqual))
    })
}

/// Whether the branch body calls something authoritative or writes state.
fn body_privileged(tokens: &Significant<'_>, start: usize, end: usize) -> bool {
    (start..end).any(|index| {
        (tokens.symbol(index, Symbol::Colon)
            && PRIVILEGED
                .iter()
                .any(|method| tokens.identifier(index + 1, method)))
            || (tokens.symbol(index, Symbol::Dot)
                && tokens.identifier(index + 1, "Value")
                && tokens.symbol(index + 2, Symbol::Equal))
    })
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb106;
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
        Gb106.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_name_guarded_kick() {
        assert_eq!(
            check("if player.Name == \"Admin\" then\n\tplayer:Kick(\"no\")\nend"),
            1
        );
    }

    #[test]
    fn fires_on_a_display_name_guarded_write() {
        assert_eq!(
            check(
                "if player.DisplayName == \"Owner\" then\n\tplayer.leaderstats.Coins.Value = 100\nend"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_name_check_for_display() {
        assert_eq!(
            check("if player.Name == \"Admin\" then\n\tprint(\"hello\")\nend"),
            0
        );
    }

    #[test]
    fn ignores_a_user_id_check() {
        assert_eq!(
            check("if player.UserId == 1 then\n\tplayer:Kick(\"no\")\nend"),
            0
        );
    }
}
