//! `GB306`: `GetService` called with a computed name.
//!
//! A literal service name is reviewable; a computed one can reach any service at runtime,
//! including the ones a client should never influence.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB306",
    name: "get-service-computed-name",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "GetService is called with a name built at runtime",
    // On the corpus it fires on generic wrappers and on a local constant that happens to
    // hold a service name. It is a lead to read, not a finding to trust.
    default_enabled: false,
};

/// Reports `GetService` calls whose name is not a literal.
pub struct Gb306;

impl Rule for Gb306 {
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
            if !tokens.identifier(index, "GetService")
                || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };

            if tokens.string_literal(index + 2) && index + 3 == close {
                continue;
            }

            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "GetService is called with a name built at runtime".to_owned(),
                Some(
                    "A literal service name can be reviewed. If the name comes from data, so \
                     does the set of services this code can reach."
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

    use super::Gb306;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "Module.luau".into(),
            relative: "Module.luau".into(),
            instance_path: "ReplicatedStorage/Module".to_owned(),
            class_name: "ModuleScript".to_owned(),
            run_context: RunContext::Shared,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb306.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_computed_name() {
        assert_eq!(check("local s = game:GetService(serviceName)"), 1);
    }

    #[test]
    fn ignores_a_literal() {
        assert_eq!(check("local s = game:GetService(\"Players\")"), 0);
    }

    #[test]
    fn fires_on_a_concatenation() {
        // Still computed, but a reviewer can see both halves.
        assert_eq!(check("local s = game:GetService(\"Play\" .. \"ers\")"), 1);
    }
}
