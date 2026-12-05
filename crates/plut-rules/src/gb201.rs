//! `GB201`: `loadstring` called with a string that is not a literal.
//!
//! A literal `loadstring` is deterministic and rare; a computed one is a backdoor the
//! moment any input can reach it. This rule is the single highest-signal check in the
//! catalog and the one free models fail.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB201",
    name: "loadstring-computed-string",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(94),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "loadstring called with a computed string executes code built at runtime",
    default_enabled: true,
};

/// Reports `loadstring` calls whose argument is not a string literal.
pub struct Gb201;

impl Rule for Gb201 {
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
            if !tokens.identifier(index, "loadstring")
                || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }

            let Some(last) = tokens.closing_paren(index + 1) else {
                continue;
            };

            // `loadstring()` and `loadstring("literal")` are not this rule.
            let first_argument = index + 2;
            if first_argument == last {
                continue;
            }
            if tokens.string_literal(first_argument) && first_argument + 1 == last {
                continue;
            }

            let Some(span) = tokens.span(index, last) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "loadstring is called with a string built at runtime".to_owned(),
                Some(
                    "loadstring executes arbitrary code. If any part of this string can come \
                     from a client or an HTTP response, it is a backdoor."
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

    use super::Gb201;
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
        Gb201.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_computed_string() {
        assert_eq!(check("loadstring(\"return \" .. body)"), 1);
    }

    #[test]
    fn fires_on_a_variable() {
        assert_eq!(check("loadstring(payload)"), 1);
    }

    #[test]
    fn ignores_a_literal() {
        assert_eq!(check("loadstring(\"return 1\")"), 0);
    }

    #[test]
    fn ignores_no_arguments() {
        assert_eq!(check("loadstring()"), 0);
    }

    #[test]
    fn ignores_a_variable_named_loadstring() {
        assert_eq!(check("local loadstring = 1"), 0);
    }

    #[test]
    fn ignores_a_comment() {
        assert_eq!(check("-- loadstring(payload)"), 0);
    }
}
