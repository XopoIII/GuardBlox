//! `GB307`: `game:Destroy()` or `workspace:Destroy()`.
//!
//! Destroying the `DataModel` is not a cleanup call: it tears down the server and disconnects
//! every player in it. The same call on `Workspace` removes the world. A line like this is
//! almost always a mistake copied from a free model or a console session.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB307",
    name: "data-model-destroyed",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(400),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "game:Destroy() tears down the DataModel and disconnects every player",
    default_enabled: true,
};

/// Receivers whose `Destroy` removes the world rather than one object.
const RECEIVERS: &[&str] = &["game", "workspace", "Workspace"];

/// Reports `game:Destroy()` and `workspace:Destroy()`.
pub struct Gb307;

impl Rule for Gb307 {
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
            let Some(receiver) = tokens.identifier_at(index) else {
                continue;
            };
            if !RECEIVERS.contains(&receiver)
                || !tokens.symbol(index + 1, Symbol::Colon)
                || !tokens.identifier(index + 2, "Destroy")
                || !tokens.symbol(index + 3, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 3) else {
                continue;
            };
            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                format!("{receiver}:Destroy() tears down the DataModel"),
                Some(
                    "If this is a shutdown, use an explicit server shutdown path. Otherwise \
                     remove the call: it disconnects every player in the server."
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

    use super::Gb307;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Main.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Main.server.luau".into(),
            instance_path: "ServerScriptService/Main".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb307.check(&ctx).len()
    }

    #[test]
    fn fires_on_game_destroy() {
        assert_eq!(check("game:Destroy()"), 1);
    }

    #[test]
    fn fires_on_workspace_destroy() {
        assert_eq!(check("workspace:Destroy()"), 1);
    }

    #[test]
    fn ignores_an_object_destroy() {
        assert_eq!(check("part:Destroy()\nscript:Destroy()"), 0);
    }

    #[test]
    fn ignores_a_comment_and_a_string() {
        assert_eq!(check("-- game:Destroy()\nprint(\"game:Destroy()\")"), 0);
    }
}
