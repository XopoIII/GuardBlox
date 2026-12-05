//! `GB504`: client code hides a `LocalScript` instead of securing it.
//!
//! `script.Parent = nil` and `getfenv().script = nil` remove the script from the tree, so a casual
//! explorer does not find it. The client still has the bytecode and the GC, and an executor finds
//! both. Hiding is not a boundary; the server is.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB504",
    name: "client-script-hiding",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::CLIENT,
    summary: "client code hides a LocalScript instead of securing it",
    default_enabled: false,
};

/// Reports `script.Parent = nil` and `getfenv().script = nil`.
pub struct Gb504;

impl Rule for Gb504 {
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
            let Some(end) = hidden(&tokens, index) else {
                continue;
            };
            let Some(span) = tokens.span(index, end) else {
                continue;
            };
            if out.iter().any(|known: &Finding| known.span == span) {
                continue;
            }

            out.push(finding(
                &META,
                ctx,
                span,
                "this hides a LocalScript from the tree".to_owned(),
                Some(
                    "An exploiter still has the script's bytecode and the GC, and finds it with \
                     the next tool. Hiding raises the bar for the least capable attacker and \
                     changes nothing else; keep the decision on the server."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// The last token of `script.Parent = nil` or `getfenv().script = nil`, if it starts at `index`.
fn hidden(tokens: &Significant<'_>, index: usize) -> Option<usize> {
    let script_parent = tokens.identifier(index, "script")
        && tokens.symbol(index + 1, Symbol::Dot)
        && tokens.identifier(index + 2, "Parent")
        && tokens.symbol(index + 3, Symbol::Equal)
        && tokens.symbol(index + 4, Symbol::Nil);
    if script_parent {
        return Some(index + 4);
    }

    let fenv_script = tokens.identifier(index, "getfenv")
        && tokens.symbol(index + 1, Symbol::LeftParen)
        && tokens.symbol(index + 2, Symbol::RightParen)
        && tokens.symbol(index + 3, Symbol::Dot)
        && tokens.identifier(index + 4, "script")
        && tokens.symbol(index + 5, Symbol::Equal)
        && tokens.symbol(index + 6, Symbol::Nil);
    fenv_script.then_some(index + 6)
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb504;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Client.luau".into(),
            kind: FileKind::Luau,
            relative: "Client.luau".into(),
            instance_path: "ReplicatedFirst/Client".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: RunContext::Client,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb504.check(&ctx).len()
    }

    #[test]
    fn fires_on_unparenting_the_script() {
        assert_eq!(check("script.Parent = nil"), 1);
    }

    #[test]
    fn fires_on_clearing_the_global() {
        assert_eq!(check("getfenv().script = nil"), 1);
    }

    #[test]
    fn ignores_a_destroy_for_cleanup() {
        assert_eq!(check("script:Destroy()"), 0);
    }

    #[test]
    fn ignores_parenting_the_script_elsewhere() {
        assert_eq!(check("script.Parent = workspace.Holder"), 0);
    }

    #[test]
    fn ignores_an_ordinary_field() {
        assert_eq!(check("local value = nil"), 0);
    }
}
