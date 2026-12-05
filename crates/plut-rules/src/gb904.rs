//! `GB904`: a telemetry payload carries a credential.
//!
//! Telemetry leaves the game for a third party. A token, password or API key in the
//! payload is published to every dashboard, log and vendor that touches it. The rule only
//! looks at calls whose callee names telemetry, and only at credential-shaped values.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::scan::{CallExpr, call_at};
use crate::secrets::looks_like_secret;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Field names that carry a credential.
const FIELDS: &[&str] = &[
    "token",
    "secret",
    "password",
    "apiKey",
    "api_key",
    "authorization",
];

static META: RuleMeta = RuleMeta {
    id: "GB904",
    name: "telemetry-payload-contains-secret",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "a telemetry payload carries a credential-shaped value",
    default_enabled: false,
};

/// Reports secrets in a telemetry call.
pub struct Gb904;

impl Rule for Gb904 {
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
            let Some(call) = call_at(&tokens, index) else {
                continue;
            };
            if !is_telemetry(&call) {
                continue;
            }

            if let Some(span) = secret_in(&tokens, &call) {
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    "this telemetry payload carries a credential".to_owned(),
                    Some(
                        "Telemetry leaves the game. Keep the key on the server and send a \
                         result or an id, never the credential itself."
                            .to_owned(),
                    ),
                ));
            }
        }

        out
    }
}

fn is_telemetry(call: &CallExpr) -> bool {
    call.path
        .first()
        .is_some_and(|first| first.to_ascii_lowercase().contains("telemetry"))
}

/// The span of the first credential-shaped value in the call.
fn secret_in(tokens: &Significant<'_>, call: &CallExpr) -> Option<plut_core::Span> {
    for (from, to) in &call.args {
        for index in *from..=*to {
            if let Some(text) = tokens.string_literal_text(index)
                && looks_like_secret(text)
            {
                return tokens.span(index, index);
            }

            if let Some(name) = tokens.identifier_at(index)
                && FIELDS.iter().any(|field| name.eq_ignore_ascii_case(field))
                && tokens.symbol(index + 1, Symbol::Equal)
                && !tokens.symbol(index + 2, Symbol::Nil)
            {
                return tokens.span(index, index + 2);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb904;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Telemetry.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Telemetry.server.luau".into(),
            instance_path: "ServerScriptService/Telemetry".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb904.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_secret_field() {
        assert_eq!(
            check("Telemetry.emit(\"purchase\", { token = SomeToken, count = 1 })"),
            1
        );
    }

    #[test]
    fn fires_on_a_secret_literal() {
        assert_eq!(
            check("Telemetry.emit(\"auth\", \"sk_live_abcdefghijklmnop\")"),
            1
        );
    }

    #[test]
    fn ignores_an_ordinary_payload() {
        assert_eq!(
            check("Telemetry.emit(\"purchase\", { product = \"Coins\", count = 1 })"),
            0
        );
    }

    #[test]
    fn ignores_a_non_telemetry_call() {
        assert_eq!(check("print({ token = \"sk_live_abcdefghijklmnop\" })"), 0);
    }
}
