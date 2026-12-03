//! `GB101`: a value the client sent reaches an operation the server trusts.
//!
//! This is the rule the whole project exists for. It follows one remote handler: the
//! parameters of `OnServerEvent:Connect(function(player, ...))` are tainted, locals
//! assigned from them stay tainted, and a tainted name reaching a privileged call or a
//! `.Value` write is reported.
//!
//! It does not claim the code is exploitable. It says the value crossed the boundary and
//! no check on it is visible in an enclosing condition, which is what a reviewer needs.

use guardblox_core::{Finding, Severity};

use crate::tokens::Significant;
use crate::{finding, ContextMask, FileCtx, Rule, RuleMeta};

static META: RuleMeta = RuleMeta {
    id: "GB101",
    name: "client-value-reaches-authoritative-state",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a value from a remote handler reaches trusted state without a visible check",
    default_enabled: true,
};

/// Reports client values that reach authoritative state inside one handler.
pub struct Gb101;

impl Rule for Gb101 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        let tokens = Significant::new(&ctx.parsed.ast);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !is_handler(&tokens, index) {
                continue;
            }

            let Some(handler) = Handler::parse(&tokens, index) else {
                continue;
            };

            let tainted = handler.tainted(&tokens);

            for (span, sink, value) in handler.sinks(&tokens, &tainted) {
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!("the client value '{value}' reaches {sink}"),
                    Some(
                        "A client can send any value here. Decide the amount, the price or the \
                         result on the server, and use the value only as a request."
                            .to_owned(),
                    ),
                ));
            }
        }

        out
    }
}

mod handler;

use handler::{is_handler, Handler};

#[cfg(test)]
mod tests {
    use guardblox_core::{RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

    use super::Gb101;
    use crate::{FileCtx, Rule};

    fn findings(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Shop.server.luau".into(),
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
        Gb101.check(&ctx).len()
    }

    #[test]
    fn fires_on_the_textbook_example() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn follows_a_local_alias() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, request)\n\
                 \tlocal amount = request.amount\n\
                 \tplayer.ledger.Value = amount\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_privileged_call() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, key)\n\
                 \tStore:SetAsync(key, {})\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_read_only_handler() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, where)\n\
                 \tif typeof(where) == \"Vector3\" then\n\
                 \t\tcanvas:SetAttribute(\"Painted\", true)\n\
                 \tend\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_server_constant() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tplayer.leaderstats.Coins.Value += 10\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_guarded_write() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif amount <= 0 or amount > 100 then return end\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_catalog_lookup() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, choice)\n\
                 \tlocal car = Catalog[choice]\n\
                 \tplayer.leaderstats.Cash.Value -= car.price\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_value_written_to_a_fresh_instance() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tlocal result = Instance.new(\"StringValue\")\n\
                 \tresult.Value = payload\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_an_echo_to_the_client() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, frame)\n\
                 \tRemote:FireClient(player, frame)\n\
                 end)"
            ),
            0
        );
    }
}
