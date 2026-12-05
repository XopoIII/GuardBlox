//! `GB204`: `getfenv` and `setfenv`.
//!
//! Both defeat static analysis, are incompatible with type checking, and are the usual
//! companion of injected code. Luau's own linter recommends against them; this rule makes
//! the recommendation a finding.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

const BANNED: &[&str] = &["getfenv", "setfenv"];

static META: RuleMeta = RuleMeta {
    id: "GB204",
    name: "environment-access",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(94),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "getfenv and setfenv hide code from every analysis tool",
    default_enabled: false,
};

/// Reports calls to `getfenv` and `setfenv`.
pub struct Gb204;

impl Rule for Gb204 {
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
            if !tokens.symbol(index + 1, Symbol::LeftParen) {
                continue;
            }
            if !BANNED.iter().any(|name| tokens.identifier(index, name)) {
                continue;
            }

            let last = tokens.closing_paren(index + 1).unwrap_or(index + 1);
            let Some(span) = tokens.span(index, last) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "the environment is read or replaced at runtime".to_owned(),
                Some(
                    "An environment swap hides code from the type checker and from this tool. \
                     Use module tables and require instead."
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

    use super::Gb204;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Module.luau".into(),
            kind: FileKind::Luau,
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
        Gb204.check(&ctx).len()
    }

    #[test]
    fn fires_on_getfenv() {
        assert_eq!(check("local env = getfenv(1)"), 1);
    }

    #[test]
    fn fires_on_setfenv() {
        assert_eq!(check("setfenv(1, {})"), 1);
    }

    #[test]
    fn ignores_a_field_named_getfenv() {
        assert_eq!(check("local t = { getfenv = 1 }"), 0);
    }

    #[test]
    fn ignores_a_comment() {
        assert_eq!(check("-- getfenv(1)"), 0);
    }
}
