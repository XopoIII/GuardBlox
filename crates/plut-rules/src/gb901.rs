//! `GB901`: the project depends on `KeepBlox` and still talks to `DataStore` directly.
//!
//! `KeepBlox` exists to make player data lossless, loud and frame-safe. A direct
//! `DataStoreService` call is a hole in exactly that guarantee, and no generic linter can
//! see it because the evidence is the dependency, not the line.

use plut_core::{Dependency, Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB901",
    name: "datastore-bypasses-keepblox",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "KeepBlox is installed, but this file uses `DataStoreService` directly",
    default_enabled: true,
};

/// Reports direct `DataStoreService` use in a project that depends on `KeepBlox`.
pub struct Gb901;

impl Rule for Gb901 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        if !depends_on_keepblox(ctx) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);

        for index in 0..tokens.len() {
            if !is_data_store_service(&tokens, index) {
                continue;
            }

            let Some(span) = tokens.span(index, index) else {
                continue;
            };

            // One finding per file: the point is that this file bypasses KeepBlox, and a
            // second mention of the same service is not a second problem.
            return vec![finding(
                &META,
                ctx,
                span,
                "this file reaches DataStoreService while KeepBlox is a dependency".to_owned(),
                Some(
                    "Writes that bypass KeepBlox are not retried, not ordered and not \
                     flushed on shutdown. Route the save through the store KeepBlox owns."
                        .to_owned(),
                ),
            )];
        }

        Vec::new()
    }
}

pub(crate) fn depends_on_keepblox(ctx: &FileCtx<'_>) -> bool {
    dependencies_contain_keepblox(ctx.dependencies)
}

pub(crate) fn dependencies_contain_keepblox(dependencies: &[Dependency]) -> bool {
    dependencies
        .iter()
        .any(|dependency| dependency.name.to_ascii_lowercase().contains("keepblox"))
}

fn is_data_store_service(tokens: &Significant<'_>, index: usize) -> bool {
    if tokens.identifier(index, "DataStoreService") {
        return true;
    }

    // `game:GetService("DataStoreService")` spells the name as a string.
    tokens.string_literal_text(index) == Some("DataStoreService")
        && index >= 2
        && tokens.symbol(index - 1, Symbol::LeftParen)
        && tokens.identifier(index - 2, "GetService")
}

#[cfg(test)]
mod tests {
    use plut_core::{Dependency, FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb901;
    use crate::{FileCtx, Rule};

    fn check(source: &str, dependencies: &[Dependency]) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Save.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Save.server.luau".into(),
            instance_path: "ServerScriptService/Save".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies,
        };
        Gb901.check(&ctx).len()
    }

    fn keepblox() -> Vec<Dependency> {
        vec![Dependency {
            name: "xopoiii/keepblox".to_owned(),
            version: Some("0.10.3".to_owned()),
        }]
    }

    #[test]
    fn fires_when_keepblox_is_a_dependency() {
        assert_eq!(
            check(
                "local store = game:GetService(\"DataStoreService\")",
                &keepblox()
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_without_the_dependency() {
        assert_eq!(check("game:GetService(\"DataStoreService\")", &[]), 0);
    }

    #[test]
    fn ignores_an_unrelated_dependency() {
        let other = vec![Dependency {
            name: "xopoiii/blinkblox".to_owned(),
            version: None,
        }];
        assert_eq!(check("game:GetService(\"DataStoreService\")", &other), 0);
    }
}
