//! `GB108`: `Instance.new` receives a class chosen at runtime.
//!
//! The literal class is reviewable: a reviewer sees what is created. A class taken from a
//! remote, a table or any other computed value is not. On the client the choice belongs to
//! the exploiter; on the server it is usually a correctness bug, and sometimes a way to
//! create a class the game never intended to expose.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB108",
    name: "instance-new-computed-class",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER.union(ContextMask::CLIENT),
    summary: "Instance.new receives a class chosen at runtime",
    default_enabled: false,
};

/// Reports `Instance.new` calls whose class is not a literal.
pub struct Gb108;

impl Rule for Gb108 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let constants = string_constants(&tokens);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "Instance")
                || !tokens.symbol(index + 1, Symbol::Dot)
                || !tokens.identifier(index + 2, "new")
                || !tokens.symbol(index + 3, Symbol::LeftParen)
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 3) else {
                continue;
            };
            let first = index + 4;
            if first == close {
                continue;
            }

            if tokens.string_literal(first) {
                continue;
            }
            if tokens
                .identifier_at(first)
                .is_some_and(|name| constants.contains(name))
            {
                continue;
            }

            let Some(span) = tokens.span(index, close) else {
                continue;
            };
            out.push(finding(
                &META,
                ctx,
                span,
                "Instance.new receives a class chosen at runtime".to_owned(),
                Some(
                    "A computed class lets the caller choose what is created. Use a literal \
                     class, or check the value against a server-side allowlist."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// Names bound directly to a string literal in this file.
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

    use super::Gb108;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Build.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Build.server.luau".into(),
            instance_path: "ServerScriptService/Build".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb108.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_remote_value() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, class)\n\
                 \tlocal part = Instance.new(class)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_parameter_without_a_remote() {
        assert_eq!(
            check("local function build(class)\n\treturn Instance.new(class)\nend"),
            1
        );
    }

    #[test]
    fn ignores_a_literal() {
        assert_eq!(check("local part = Instance.new(\"Part\")"), 0);
    }

    #[test]
    fn ignores_a_local_string_constant() {
        assert_eq!(
            check("local class = \"Part\"\nlocal part = Instance.new(class)"),
            0
        );
    }

    #[test]
    fn ignores_a_call_without_arguments() {
        assert_eq!(check("local part = Instance.new()"), 0);
    }

    #[test]
    fn ignores_a_method_that_only_shares_the_name() {
        assert_eq!(check("local part = Builder.new(class)"), 0);
    }
}
