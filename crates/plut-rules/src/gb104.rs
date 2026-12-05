//! `GB104`: a `DataStore` key built from an instance name.
//!
//! `Player.Name` changes and is not unique over time, so data written under a name can be
//! lost or land on another player's key. `Player.UserId` is stable for the life of the
//! account and is the only correct key.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// The `DataStore` methods whose first argument is a key.
const KEYED: &[&str] = &[
    "GetAsync",
    "SetAsync",
    "UpdateAsync",
    "RemoveAsync",
    "IncrementAsync",
];

/// The properties that are not stable identifiers.
const UNSTABLE: &[&str] = &["Name", "DisplayName"];

static META: RuleMeta = RuleMeta {
    id: "GB104",
    name: "datastore-key-from-instance-name",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a DataStore key built from Player.Name can collide or lose data",
    default_enabled: true,
};

/// Reports keyed `DataStore` calls that use an instance name.
pub struct Gb104;

impl Rule for Gb104 {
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
            if !tokens.symbol(index, Symbol::Colon) || !tokens.symbol(index + 2, Symbol::LeftParen)
            {
                continue;
            }

            if !KEYED
                .iter()
                .any(|method| tokens.identifier(index + 1, method))
            {
                continue;
            }

            let Some(last) = tokens.closing_paren(index + 2) else {
                continue;
            };
            let Some(first_end) = tokens.first_argument_end(index + 2) else {
                continue;
            };

            let uses_name = (index + 3..first_end).any(|token| {
                tokens.symbol(token, Symbol::Dot)
                    && UNSTABLE
                        .iter()
                        .any(|property| tokens.identifier(token + 1, property))
            });

            if !uses_name {
                continue;
            }

            let Some(span) = tokens.span(index, last) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "a DataStore key is built from an instance name".to_owned(),
                Some(
                    "Names change and are not unique over time, so the key can move or \
                     collide. Use tostring(player.UserId)."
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

    use super::Gb104;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Save.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Save.server.luau".into(),
            instance_path: "ServerScriptService/Save".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb104.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_player_name_key() {
        assert_eq!(check("Store:SetAsync(player.Name .. \"-save\", data)"), 1);
    }

    #[test]
    fn fires_on_a_display_name_key() {
        assert_eq!(check("Store:GetAsync(player.DisplayName)"), 1);
    }

    #[test]
    fn ignores_a_user_id_key() {
        assert_eq!(check("Store:SetAsync(tostring(player.UserId), data)"), 0);
    }

    #[test]
    fn ignores_a_keyed_method_we_do_not_track() {
        assert_eq!(check("Store:GetDataStore(player.Name)"), 0);
    }

    #[test]
    fn ignores_a_name_in_the_value() {
        assert_eq!(check("Store:SetAsync(key, { name = part.Name })"), 0);
    }
}
