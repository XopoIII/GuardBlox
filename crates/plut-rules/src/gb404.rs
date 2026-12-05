//! `GB404`: `FindFirstChild` used without a nil check.
//!
//! `FindFirstChild` returns nil when the child is not there, and a missing object during
//! streaming or replication is normal. `FindFirstChild("X"):Do()` throws at exactly the
//! moment the game is busiest.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB404",
    name: "find-first-child-without-check",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "FindFirstChild is indexed without checking for nil",
    default_enabled: false,
};

/// Reports `FindFirstChild(...)` results that are used immediately.
pub struct Gb404;

impl Rule for Gb404 {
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
            if !tokens.identifier(index, "FindFirstChild")
                || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };

            // `:Method()` or `.Property` straight after the call.
            if !(tokens.symbol(close + 1, Symbol::Colon) || tokens.symbol(close + 1, Symbol::Dot)) {
                continue;
            }

            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "FindFirstChild returns nil when the child is missing".to_owned(),
                Some(
                    "Bind the result and check it, or use WaitForChild where the object is \
                     allowed to arrive late."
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

    use super::Gb404;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "Main.server.luau".into(),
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
        Gb404.check(&ctx).len()
    }

    #[test]
    fn fires_when_the_result_is_used() {
        assert_eq!(check("player:FindFirstChild(\"Stats\"):Destroy()"), 1);
    }

    #[test]
    fn fires_on_a_property() {
        assert_eq!(
            check("local coins = player:FindFirstChild(\"Coins\").Value"),
            1
        );
    }

    #[test]
    fn ignores_a_bound_result() {
        assert_eq!(
            check("local stats = player:FindFirstChild(\"Stats\")\nif stats then end"),
            0
        );
    }
}
