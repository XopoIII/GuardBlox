//! `GB402`: a busy loop with no yield on the client.
//!
//! `while true do` with no wait runs once per frame and for as long as the player stays.
//! On a client that is a hung interface; on a server it is a hung thread.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Calls that give the scheduler a chance to run.
const YIELDS: &[&str] = &["wait", "task", "RunService", "coroutine", "Promise"];

static META: RuleMeta = RuleMeta {
    id: "GB402",
    name: "busy-loop-without-yield",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::CLIENT,
    summary: "a while true loop never yields",
    default_enabled: false,
};

/// Reports `while true do` blocks with no yield inside.
pub struct Gb402;

impl Rule for Gb402 {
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
            if !tokens.symbol(index, Symbol::While) || !tokens.symbol(index + 1, Symbol::True) {
                continue;
            }
            let Some(close) = tokens.block_end(index) else {
                continue;
            };

            let yields = (index + 2..close).any(|token| {
                tokens
                    .identifier_at(token)
                    .is_some_and(|name| YIELDS.contains(&name))
            });

            if yields {
                continue;
            }

            let Some(span) = tokens.span(index, index + 1) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this loop never yields".to_owned(),
                Some(
                    "Add task.wait, or drive the work from RunService. A loop with no yield \
                     holds the thread for as long as the player stays."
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

    use super::Gb402;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "Loop.client.luau".into(),
            relative: "Loop.client.luau".into(),
            instance_path: "StarterPlayer/Loop".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: RunContext::Client,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb402.check(&ctx).len()
    }

    #[test]
    fn fires_without_a_yield() {
        assert_eq!(check("while true do\n\tprint(1)\nend"), 1);
    }

    #[test]
    fn ignores_task_wait() {
        assert_eq!(check("while true do\n\ttask.wait(1)\nend"), 0);
    }

    #[test]
    fn ignores_run_service() {
        assert_eq!(
            check("while true do\n\tRunService.Heartbeat:Wait()\nend"),
            0
        );
    }

    #[test]
    fn finds_the_end_of_a_loop_with_an_if_expression() {
        assert_eq!(
            check("while true do\n\tlocal value = if tick() then 1 else 2\n\tprint(value)\nend"),
            1
        );
    }

    #[test]
    fn ignores_a_bounded_loop() {
        assert_eq!(check("for index = 1, 10 do print(index) end"), 0);
    }
}
