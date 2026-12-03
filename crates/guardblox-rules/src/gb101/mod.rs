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
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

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
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = calls::collect(&tokens);
        let mut out: Vec<Finding> = Vec::new();

        let mut queue: Vec<Handler> = (0..tokens.len())
            .filter(|index| is_handler(&tokens, *index))
            .filter_map(|index| Handler::parse(&tokens, index))
            .collect();

        let mut seen: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();

        while let Some(body) = queue.pop() {
            let tainted = body.tainted(&tokens);

            for (span, sink, value) in body.sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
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

            for call in calls::find(&tokens, &body, &functions, &tainted) {
                let target = &functions[call.target];
                let Some(param) = target.params.get(call.param) else {
                    continue;
                };
                if seen.insert((target.start, param.clone())) {
                    queue.push(Handler::from_parts(
                        vec![param.clone()],
                        target.start,
                        target.end,
                    ));
                }
            }
        }

        out
    }
}

pub(crate) mod calls;
pub(crate) mod handler;
pub(crate) mod profile;
pub(crate) mod scan;

use handler::{Handler, is_handler};

#[cfg(test)]
mod tests {
    use guardblox_core::{FileKind, RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

    use super::Gb101;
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
    fn fires_when_the_handler_contains_an_if_expression() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tlocal amount = if payload then 10 else 20\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn finds_the_end_of_a_handler_with_a_nested_if_expression() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tlocal f = if payload then function() return 1 end else function() return 2 end\n\
                 \tplayer.leaderstats.Coins.Value += payload\n\
                 \tprint(f)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_write_guarded_by_an_if_expression() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tif (if payload then true else false) then return end\n\
                 \tplayer.leaderstats.Coins.Value += payload.amount\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn fires_on_a_net_event_handler() {
        assert_eq!(
            findings(
                "Net.Intent.On(Profile.wrap(\"Fish.FishingIntent\", function(player, intent)\n\
                 \tplayer.leaderstats.Coins.Value += intent.amount\n\
                 end))"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_plain_on_callback_without_a_player() {
        assert_eq!(
            findings(
                "Queue.On(function(job)\n\
                 \tprint(job.name)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn follows_a_call_into_a_local_function() {
        assert_eq!(
            findings(
                "local function award(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \taward(player, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_call_with_a_server_constant() {
        assert_eq!(
            findings(
                "local function award(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player)\n\
                 \taward(player, 10)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_guarded_call_into_a_local_function() {
        assert_eq!(
            findings(
                "local function award(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif amount <= 0 or amount > 100 then return end\n\
                 \taward(player, amount)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn finds_a_function_whose_body_starts_with_an_if() {
        assert_eq!(
            findings(
                "local function award(player, amount)\n\
                 \tif player.Parent then\n\
                 \t\tplayer.leaderstats.Coins.Value += amount\n\
                 \tend\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \taward(player, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn follows_a_chain_of_two_functions() {
        assert_eq!(
            findings(
                "local function inner(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end\n\
                 local function outer(player, amount)\n\
                 \tinner(player, amount)\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \touter(player, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_an_invoke_handler() {
        assert_eq!(
            findings(
                "Remote.OnServerInvoke = function(player, price)\n\
                 \tplayer.leaderstats.Coins.Value -= price\n\
                 \treturn true\n\
                 end"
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
    fn follows_a_value_returned_from_a_module_callback() {
        // The call names the tainted value, so the local it binds is tainted even though
        // the module is on the other side of the boundary. `GB103` handles the module.
        assert_eq!(
            findings(
                "local Shop = require(script.Parent.Shop)\n\
                 Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tlocal price = Shop.price(payload)\n\
                 \tplayer.leaderstats.Coins.Value -= price\n\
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
    fn ignores_a_clamped_amount() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal bounded = math.clamp(amount, 1, 100)\n\
                 \tplayer.leaderstats.Coins.Value += bounded\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_branch_local_clamp_does_not_clear_the_outer_value() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif amount > 0 then\n\
                 \t\tlocal amount = math.clamp(amount, 1, 100)\n\
                 \tend\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 \tend)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_server_table_round_trip() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal state = {}\n\
                 \tstate.pending = amount\n\
                 \tplayer.leaderstats.Coins.Value += state.pending\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_server_table_constant() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal state = {}\n\
                 \tstate.pending = 5\n\
                 \tplayer.leaderstats.Coins.Value += state.pending\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_validated_payload() {
        assert_eq!(
            findings(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tlocal amount = validate(payload)\n\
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
