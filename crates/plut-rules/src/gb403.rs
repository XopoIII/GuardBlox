//! `GB403`: a `pcall` whose result is thrown away.
//!
//! `pcall(fn)` as a statement catches the error and discards it. The code then continues as
//! if nothing happened, which is how a failed save becomes silent data loss.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB403",
    name: "ignored-pcall-result",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "a pcall runs as a statement and its result is discarded",
    default_enabled: false,
};

/// Reports `pcall` called as a statement.
pub struct Gb403;

impl Rule for Gb403 {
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
            if !tokens.identifier(index, "pcall") || !tokens.symbol(index + 1, Symbol::LeftParen) {
                continue;
            }

            // The statement starts with `pcall`, so nothing reads the boolean it returns.
            let start = tokens.statement_start(index);
            if start != index {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };
            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this pcall discards its result and its error".to_owned(),
                Some(
                    "Bind the result and decide what to do with a failure: retry, report, or \
                     fail loudly. A swallowed error is the hardest kind to find in production."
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

    use super::Gb403;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "Save.server.luau".into(),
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
        Gb403.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_statement_pcall() {
        assert_eq!(check("pcall(function() save() end)"), 1);
    }

    #[test]
    fn ignores_a_bound_result() {
        assert_eq!(check("local ok = pcall(function() save() end)"), 0);
    }

    #[test]
    fn ignores_a_pcall_inside_an_expression() {
        assert_eq!(check("local value = pcall(fn) and 1 or 2"), 0);
    }
}
