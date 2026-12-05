//! `GB302`: a credential-shaped literal is sent to clients.
//!
//! GB301 catches a key that ships in client code. This catches the other half: the server
//! handing the key to a client at runtime, where every exploiter can read it.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::secrets::looks_like_secret;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// Methods that send data to one or more clients.
const SENDERS: &[&str] = &["FireClient", "FireAllClients", "FireAllClients"];

static META: RuleMeta = RuleMeta {
    id: "GB302",
    name: "secret-sent-to-clients",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(798),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a credential-shaped literal is sent to clients",
    default_enabled: true,
};

/// Reports credential-shaped literals in arguments of `FireClient` and friends.
pub struct Gb302;

impl Rule for Gb302 {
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
            if !tokens.symbol(index, Symbol::Colon)
                || !tokens.symbol(index + 2, Symbol::LeftParen)
                || !SENDERS
                    .iter()
                    .any(|sender| tokens.identifier(index + 1, sender))
            {
                continue;
            }

            let Some(close) = tokens.closing_paren(index + 2) else {
                continue;
            };

            for token in index + 3..close {
                let Some(text) = tokens.string_literal_text(token) else {
                    continue;
                };
                if !looks_like_secret(text) {
                    continue;
                }

                let Some(span) = tokens.span(token, token) else {
                    continue;
                };

                out.push(finding(
                    &META,
                    ctx,
                    span,
                    "this credential-shaped string is sent to a client".to_owned(),
                    Some(
                        "Every client that receives it can read it. Keep the key on the \
                         server and send only the result of the call."
                            .to_owned(),
                    ),
                ));
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb302;
    use crate::{FileCtx, Rule};

    fn findings(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Shop.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Shop.server.luau".into(),
            instance_path: "ServerScriptService/Shop".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb302.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_key_sent_to_everyone() {
        assert_eq!(
            findings("Remote:FireAllClients({ token = \"sk_live_51H8xQ2eZvKYlo2C\" })"),
            1
        );
    }

    #[test]
    fn fires_on_a_key_sent_to_one_client() {
        assert_eq!(
            findings("Remote:FireClient(player, \"ghp_abcdefghijklmnop\")"),
            1
        );
    }

    #[test]
    fn ignores_ordinary_data() {
        assert_eq!(findings("Remote:FireAllClients({ coins = 100 })"), 0);
    }

    #[test]
    fn ignores_a_received_call() {
        assert_eq!(
            findings("Remote.OnClientEvent:Connect(function(key) end)"),
            0
        );
    }
}
