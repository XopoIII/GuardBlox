//! `GB303`: a module that ships to clients reaches a server-only service.
//!
//! A module in `ReplicatedStorage` is downloaded by every player and runs on both sides.
//! If it touches `DataStoreService`, `ServerStorage` or `ServerScriptService` it either
//! errors on the client or means server logic is being shipped to clients.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Services a shared module must not name.
const SERVER_ONLY: &[&str] = &[
    "DataStoreService",
    "MemoryStoreService",
    "MessagingService",
    "ServerScriptService",
    "ServerStorage",
];

static META: RuleMeta = RuleMeta {
    id: "GB303",
    name: "shared-module-touches-server-api",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SHARED_ONLY,
    summary: "a shared module names a server-only service",
    // Library repositories deliberately ship server modules through ReplicatedStorage, so
    // on the corpus this rule is right about structure and wrong about intent. It is worth
    // running on a game, where a server name in shared code is a leak.
    default_enabled: false,
};

/// Reports server-only services reached from shared code.
pub struct Gb303;

impl Rule for Gb303 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);

        // A module that branches on RunService is dual-context by design: the server name
        // is inside the server branch, and deciding that needs control flow we do not have.
        if (0..tokens.len()).any(|index| {
            tokens.identifier(index, "IsServer") || tokens.identifier(index, "IsClient")
        }) {
            return Vec::new();
        }

        for index in 0..tokens.len() {
            let Some(name) = service_at(&tokens, index) else {
                continue;
            };

            let Some(span) = tokens.span(index, index) else {
                continue;
            };

            return vec![finding(
                &META,
                ctx,
                span,
                format!("this shared module names {name}"),
                Some(
                    "A module in ReplicatedStorage runs on the client too. Move the server \
                     call into a server module and pass the result through a remote."
                        .to_owned(),
                ),
            )];
        }

        Vec::new()
    }
}

fn service_at<'a>(tokens: &'a Significant<'_>, index: usize) -> Option<&'a str> {
    if let Some(name) = tokens.identifier_at(index)
        && SERVER_ONLY.contains(&name)
    {
        return Some(name);
    }

    // `game:GetService("DataStoreService")` spells the name as a string.
    let name = tokens.string_literal_text(index)?;
    if !SERVER_ONLY.contains(&name) {
        return None;
    }
    if index >= 2
        && tokens.symbol(index - 1, Symbol::LeftParen)
        && tokens.identifier(index - 2, "GetService")
    {
        return Some(name);
    }

    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb303;
    use crate::{FileCtx, Rule};

    fn findings(source: &str, context: RunContext) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Config.luau".into(),
            kind: FileKind::Luau,
            relative: "Config.luau".into(),
            instance_path: "ReplicatedStorage/Config".to_owned(),
            class_name: "ModuleScript".to_owned(),
            run_context: context,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb303.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_data_store_in_shared_code() {
        assert_eq!(
            findings(
                "local store = game:GetService(\"DataStoreService\")",
                RunContext::Shared
            ),
            1
        );
    }

    #[test]
    fn ignores_the_same_call_on_the_server() {
        assert_eq!(
            findings(
                "local store = game:GetService(\"DataStoreService\")",
                RunContext::Server
            ),
            0
        );
    }

    #[test]
    fn ignores_an_unresolved_context() {
        assert_eq!(
            findings(
                "local store = game:GetService(\"DataStoreService\")",
                RunContext::Unknown
            ),
            0
        );
    }

    #[test]
    fn ignores_a_module_that_branches_on_run_service() {
        assert_eq!(
            findings(
                "if RunService:IsServer() then\n\
                 \tlocal ServerScriptService = game:GetService(\"ServerScriptService\")\n\
                 end",
                RunContext::Shared
            ),
            0
        );
    }

    #[test]
    fn ignores_a_harmless_shared_module() {
        assert_eq!(
            findings(
                "local Players = game:GetService(\"Players\")\nreturn {}",
                RunContext::Shared
            ),
            0
        );
    }
}
