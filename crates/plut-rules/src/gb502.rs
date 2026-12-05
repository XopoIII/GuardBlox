//! `GB502`: game code references an executor-only API.
//!
//! `getgc`, `hookfunction`, `setreadonly`, `getrawmetatable`, `getgenv`, `getcustomasset` and
//! `getnamecallmethod` are not part of vanilla Roblox. They appear in game code for one of two
//! reasons: a client-side anti-cheat tries to inspect the executor's own environment, or a
//! backdoor is running. Neither is a security boundary -- the first is patched by the next
//! executor build, and the second is the compromise itself.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Identifiers that exist only in an executor's environment.
const EXECUTOR: &[&str] = &[
    "getgc",
    "hookfunction",
    "setreadonly",
    "getrawmetatable",
    "getgenv",
    "getcustomasset",
    "getnamecallmethod",
    "__namecall",
];

static META: RuleMeta = RuleMeta {
    id: "GB502",
    name: "executor-api-in-game-code",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(506),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "game code references an executor-only API",
    default_enabled: true,
};

/// Reports executor-only identifiers in game code.
pub struct Gb502;

impl Rule for Gb502 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            let Some(name) = tokens.identifier_at(index) else {
                continue;
            };
            if !EXECUTOR.contains(&name) || seen.contains(&name) {
                continue;
            }
            // `{ getrawmetatable = true }` is a list of names an anti-cheat checks for, not a
            // call to the API. `__namecall` is the exception: as a metatable key it is the hook.
            if name != "__namecall" && is_table_key(&tokens, index) {
                continue;
            }
            seen.push(name);

            let Some(span) = tokens.span(index, index) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                format!("game code references the executor-only API '{name}'"),
                Some(
                    "This is either a client-side detection trick, which the next executor \
                     build patches, or a backdoor. Neither is a security boundary; move the \
                     decision to the server."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// Whether the identifier at `index` is a key in a table constructor.
fn is_table_key(tokens: &Significant<'_>, index: usize) -> bool {
    tokens.symbol(index + 1, Symbol::Equal)
        && index > 0
        && (tokens.symbol(index - 1, Symbol::LeftBrace)
            || tokens.symbol(index - 1, Symbol::Comma)
            || tokens.symbol(index - 1, Symbol::Semicolon))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb502;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Client.luau".into(),
            kind: FileKind::Luau,
            relative: "Client.luau".into(),
            instance_path: "StarterPlayer/Client".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: RunContext::Client,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb502.check(&ctx).len()
    }

    #[test]
    fn fires_on_hookfunction() {
        assert_eq!(
            check("local hooked = hookfunction(print, function() end)"),
            1
        );
    }

    #[test]
    fn fires_on_getgc() {
        assert_eq!(check("local objects = getgc(true)"), 1);
    }

    #[test]
    fn fires_on_a_namecall_hook() {
        assert_eq!(check("local mt = { __namecall = function() end }"), 1);
    }

    #[test]
    fn ignores_standard_debug_apis() {
        assert_eq!(
            check("local info = debug.info(1, \"s\")\nlocal env = getfenv()"),
            0
        );
    }

    #[test]
    fn ignores_an_ordinary_metatable_field() {
        assert_eq!(check("local mt = { __index = function() end }"), 0);
    }

    #[test]
    fn ignores_a_list_of_names_to_check() {
        assert_eq!(
            check("local checkFor = { getrawmetatable = true, hookfunction = true }"),
            0
        );
    }

    #[test]
    fn ignores_the_word_in_a_string() {
        assert_eq!(check("print(\"hookfunction\")"), 0);
    }
}
