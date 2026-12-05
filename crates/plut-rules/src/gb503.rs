//! `GB503`: a client detection rests on a fragile signal.
//!
//! These signals are the ones the executor-detection threads keep rediscovering: `Stats` instance
//! counts, a probe of the log history, a service that only a decompiler creates, an exploit
//! asset's fetch status. Each has been patched, each false-positives on ordinary play, and none is
//! a security boundary. The rule is opt-in: reporting the signal is a review prompt, not a verdict.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Services that only an executor, an explorer or a decompiler creates.
const EXECUTOR_SERVICES: &[&str] = &[
    "UGCValidationService",
    "EncodingService",
    "KeyboardService",
    "WebSocketService",
    "AppUpdateService",
    "LoginService",
    "AccountService",
    "OmniRecommendationsService",
];

static META: RuleMeta = RuleMeta {
    id: "GB503",
    name: "fragile-client-detection",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::CLIENT,
    summary: "a client detection rests on a signal an honest client can trip",
    default_enabled: false,
};

/// Reports fragile signals in client-side detection code.
pub struct Gb503;

impl Rule for Gb503 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let kicks = has_kick(&tokens);
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            let Some(signal) = signal(&tokens, index, kicks) else {
                continue;
            };
            let Some(span) = tokens.span(index, signal.1) else {
                continue;
            };
            if seen.contains(&signal.0) {
                continue;
            }
            seen.push(signal.0);

            out.push(finding(
                &META,
                ctx,
                span,
                format!("this client detection uses {}", signal.0),
                Some(
                    "A client-side signal is a speed bump, not a boundary: it false-positives \
                     on ordinary play and the next executor build patches it. Send the signal \
                     to the server and decide there."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// The fragile signal at `index`, its label, and the last token of its span.
fn signal(tokens: &Significant<'_>, index: usize, kicks: bool) -> Option<(&'static str, usize)> {
    if tokens.identifier(index, "Stats")
        && tokens.symbol(index + 1, Symbol::Dot)
        && (tokens.identifier(index + 2, "InstanceCount")
            || tokens.identifier(index + 2, "UI2DTriangleCount"))
        && kicks
    {
        let name = tokens.identifier_at(index + 2)?;
        return Some((
            if name == "InstanceCount" {
                "`Stats.InstanceCount`"
            } else {
                "`Stats.UI2DTriangleCount`"
            },
            index + 2,
        ));
    }

    if (tokens.identifier(index, "GetLogHistory") || tokens.identifier(index, "MessageOut"))
        && kicks
    {
        return Some(("a probe of the log history", index));
    }

    if (tokens.identifier(index, "DescendantAdded") || tokens.identifier(index, "ChildAdded"))
        && kicks
    {
        return Some(("a `DescendantAdded` count", index));
    }

    if tokens.identifier(index, "GetAssetFetchStatus") {
        return Some(("`ContentProvider:GetAssetFetchStatus`", index));
    }

    if tokens.identifier(index, "FindService") && tokens.symbol(index + 1, Symbol::LeftParen) {
        let name = tokens.string_literal_text(index + 2)?;
        if EXECUTOR_SERVICES.contains(&name) {
            return Some(("a service only an executor creates", index + 2));
        }
    }

    None
}

/// Whether the file calls `Kick`, the action that turns a fragile signal into a false ban.
fn has_kick(tokens: &Significant<'_>) -> bool {
    (0..tokens.len().saturating_sub(2)).any(|index| {
        (tokens.symbol(index, Symbol::Colon) || tokens.symbol(index, Symbol::Dot))
            && tokens.identifier(index + 1, "Kick")
            && tokens.symbol(index + 2, Symbol::LeftParen)
    })
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb503;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Client.luau".into(),
            kind: FileKind::Luau,
            relative: "Client.luau".into(),
            instance_path: "StarterPlayer/Client".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: RunContext::Client,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb503.check(&ctx).len()
    }

    #[test]
    fn fires_on_an_instance_count_kick() {
        assert_eq!(
            check(
                "local Stats = game:GetService(\"Stats\")\n\
                 local before = Stats.InstanceCount\n\
                 if Stats.InstanceCount ~= before then player:Kick(\"detected\") end"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_descendant_added_count_with_a_kick() {
        assert_eq!(
            check(
                "workspace.DescendantAdded:Connect(function(child)\n\
                 \tif child:IsA(\"Part\") then player:Kick(\"detected\") end\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_descendant_added_telemetry() {
        assert_eq!(
            check(
                "workspace.DescendantAdded:Connect(function(child)\n\
                 \tTelemetry.emit(child)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_instance_count_telemetry() {
        assert_eq!(
            check(
                "local Stats = game:GetService(\"Stats\")\n\
                 local read = { instances = Stats.InstanceCount }\n\
                 Telemetry.emit(read)"
            ),
            0
        );
    }

    #[test]
    fn fires_on_a_log_probe_with_a_kick() {
        assert_eq!(
            check(
                "local log = game:GetService(\"LogService\")\n\
                 local before = log:GetLogHistory()\n\
                 if #before == 0 then player:Kick(\"detected\") end"
            ),
            1
        );
    }

    #[test]
    fn fires_on_an_executor_service() {
        assert_eq!(
            check(
                "local found = game:FindService(\"UGCValidationService\")\n\
                 if found then print(\"explorer\") end"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_real_service() {
        assert_eq!(check("local players = game:FindService(\"Players\")"), 0);
    }

    #[test]
    fn fires_on_an_asset_fetch_probe() {
        assert_eq!(
            check(
                "local content = game:GetService(\"ContentProvider\")\n\
                 if content:GetAssetFetchStatus(1) == Enum.AssetFetchStatus.Success then\n\
                 \tprint(\"loaded\")\n\
                 end"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_preload() {
        assert_eq!(
            check(
                "local content = game:GetService(\"ContentProvider\")\n\
                 content:PreloadAsync({ sound })"
            ),
            0
        );
    }

    #[test]
    fn fires_even_when_the_signal_is_large() {
        assert_eq!(
            check(
                "local Stats = game:GetService(\"Stats\")\n\
                 if Stats.InstanceCount > 0 then player:Kick(\"no\") end"
            ),
            1
        );
    }
}
