//! `GB401`: a connection with nothing that closes it.
//!
//! Every `:Connect` returns a connection. If the file never disconnects and never hands
//! the connection to a cleanup library, the callback outlives the object that made it.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Names of cleanup libraries that own connections.
const CLEANERS: &[&str] = &["Janitor", "Trove", "Maid", "Cleaner", "Scope"];

/// Connections that cannot outlive anything: they run because the thing they belong to is
/// going away.
const SELF_CLEANING: &[&str] = &["Destroying", "BindToClose"];

static META: RuleMeta = RuleMeta {
    id: "GB401",
    name: "connection-without-disconnect",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "this file connects a signal and never disconnects it",
    default_enabled: false,
};

/// Reports a file that connects without any visible cleanup.
pub struct Gb401;

impl Rule for Gb401 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut connect = None;

        for index in 0..tokens.len() {
            if tokens.symbol(index, Symbol::Colon) && tokens.identifier(index + 1, "Connect") {
                if index > 0
                    && tokens
                        .identifier_at(index - 1)
                        .is_some_and(|name| SELF_CLEANING.contains(&name))
                {
                    continue;
                }
                connect = Some(index);
                break;
            }
        }

        let Some(connect) = connect else {
            return Vec::new();
        };

        let cleaned = (0..tokens.len()).any(|index| {
            (tokens.symbol(index, Symbol::Colon) && tokens.identifier(index + 1, "Disconnect"))
                || tokens
                    .identifier_at(index)
                    .is_some_and(|name| CLEANERS.contains(&name))
        });

        if cleaned {
            return Vec::new();
        }

        let Some(span) = tokens.span(tokens.statement_start(connect), connect + 1) else {
            return Vec::new();
        };

        vec![finding(
            &META,
            ctx,
            span,
            "this file connects a signal and has no Disconnect or cleanup library".to_owned(),
            Some(
                "Give the connection to a Janitor or a Trove, or call Disconnect when the \
                 object goes away."
                    .to_owned(),
            ),
        )]
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb401;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "View.client.luau".into(),
            relative: "View.client.luau".into(),
            instance_path: "StarterPlayer/View".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: RunContext::Client,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb401.check(&ctx).len()
    }

    #[test]
    fn fires_without_cleanup() {
        assert_eq!(check("part.Touched:Connect(function() end)"), 1);
    }

    #[test]
    fn ignores_a_disconnect() {
        assert_eq!(
            check("local c = part.Touched:Connect(function() end)\nc:Disconnect()"),
            0
        );
    }

    #[test]
    fn ignores_a_janitor() {
        assert_eq!(
            check(
                "local janitor = Janitor.new()\njanitor:Add(part.Touched:Connect(function() end))"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_destroying_connection() {
        assert_eq!(check("script.Destroying:Connect(function() stop() end)"), 0);
    }

    #[test]
    fn ignores_a_file_without_connections() {
        assert_eq!(check("local x = 1"), 0);
    }
}
