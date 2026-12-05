//! `GB202`: `require` with an id built at runtime.
//!
//! A literal asset id is reviewable. An id assembled from parts, or taken from a variable
//! argument, is how a project ends up loading code nobody chose.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB202",
    name: "require-computed-id",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(94),
    targets: crate::TargetMask::ANY,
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
        let constants = string_constants(&tokens);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "require") || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };

            // A path (`require(script.Parent.Foo)`), a literal id, a wrapper forwarding its
            // own arguments (`require(...)`) and a path assembled from string constants are
            // all reviewable. What is not reviewable is a part that is not a constant.
            let concatenated =
                (index + 2..close).any(|token| tokens.symbol(token, Symbol::TwoDots));
            let dynamic = (index + 2..close).any(|token| {
                tokens
                    .identifier_at(token)
                    .is_some_and(|name| !constants.contains(name))
            });

            if !concatenated || !dynamic {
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

/// Names bound to a single string literal in this file.
fn string_constants<'a>(tokens: &'a Significant<'a>) -> std::collections::HashSet<&'a str> {
    let mut constants = std::collections::HashSet::new();

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Local)
            || !tokens.symbol(index + 2, Symbol::Equal)
            || !tokens.string_literal(index + 3)
        {
            continue;
        }
        if let Some(name) = tokens.identifier_at(index + 1) {
            constants.insert(name);
        }
    }

    constants
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb202;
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
    fn ignores_a_path_built_from_a_constant() {
        assert_eq!(
            check(
                "local PACKAGE = \"../packages/lib\"\n\
                 local Lint = require(PACKAGE .. \"/Lint\")"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_string_literal() {
        assert_eq!(check("local m = require(\"@lib/Foo\")"), 0);
    }
}
