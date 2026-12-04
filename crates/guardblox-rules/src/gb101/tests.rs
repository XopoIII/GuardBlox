//! Fixtures for `GB101`.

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
fn a_truthiness_check_does_not_validate_a_field() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, payload)\n\
             \tif (if payload then true else false) then return end\n\
             \tplayer.leaderstats.Coins.Value += payload.amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_type_check_on_the_field_is_a_validation() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, payload)\n\
             \tif typeof(payload.amount) ~= \"number\" then return end\n\
             \tplayer.leaderstats.Coins.Value += payload.amount\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_business_comparison_is_not_a_validation() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Connect(function(player, price)\n\
             \tlocal coins = player.leaderstats.Coins\n\
             \tif coins.Value >= price then\n\
             \t\tcoins.Value -= price\n\
             \tend\n\
             end)"
        ),
        1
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
#[test]
fn follows_a_named_local_handler() {
    assert_eq!(
        findings(
            "local function onMoney(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)"
        ),
        1
    );
}

#[test]
fn follows_a_named_global_handler() {
    assert_eq!(
        findings(
            "function onMoney(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)"
        ),
        1
    );
}

#[test]
fn follows_a_named_function_expression() {
    assert_eq!(
        findings(
            "local onMoney = function(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)"
        ),
        1
    );
}

#[test]
fn a_named_handler_keeps_its_guard() {
    assert_eq!(
        findings(
            "local function onMoney(player, amount)\n\
             \tif typeof(amount) ~= \"number\" then return end\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)"
        ),
        0
    );
}
