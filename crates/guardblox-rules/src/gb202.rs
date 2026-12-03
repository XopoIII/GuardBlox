//! `GB202`: `require` with an id built at runtime.
//!
//! A literal asset id is reviewable. An id assembled from parts, or taken from a variable
//! argument, is how a project ends up loading code nobody chose.

use guardblox_core::{Finding, Severity};
use guardblox_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{finding, ContextMask, FileCtx, Rule, RuleMeta};

static META: RuleMeta = RuleMeta {
    id: "GB202",
    name: "require-computed-id",
    severity: Severity::Warning,
    contexts: ContextMask::ALL,
    summary: "require is called with an id assembled at runtime",
    default_enabled: true,
};

/// Reports `require` calls whose id is built at runtime.
pub struct Gb202;

impl Rule for Gb202 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        let tokens = Significant::new(ctx.parsed);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "require") || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };

            // A path (`require(script.Parent.Foo)`), a literal id and a wrapper forwarding
            // its own arguments (`require(...)`) are all fine. An id assembled from parts
            // is not: nothing can say what it loads.
            let computed = (index + 2..close).any(|token| tokens.symbol(token, Symbol::TwoDots));

            if !computed {
                continue;
            }

            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "require is called with an id assembled at runtime".to_owned(),
                Some(
                    "Review what feeds this require. A literal asset id or a script path can \
                     be checked; a computed one cannot."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use guardblox_core::{RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

    use super::Gb202;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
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
        Gb202.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_concatenated_id() {
        assert_eq!(check("local m = require(1234 .. suffix)"), 1);
    }

    #[test]
    fn ignores_a_wrapper_forwarding_its_arguments() {
        assert_eq!(
            check("local function wrap(...)\n\treturn require(...)\nend"),
            0
        );
    }

    #[test]
    fn ignores_a_literal_id() {
        assert_eq!(check("local m = require(1234567890)"), 0);
    }

    #[test]
    fn ignores_a_script_path() {
        assert_eq!(check("local m = require(script.Parent.Module)"), 0);
    }

    #[test]
    fn ignores_a_string_literal() {
        assert_eq!(check("local m = require(\"@lib/Foo\")"), 0);
    }
}
