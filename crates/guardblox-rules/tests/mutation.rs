//! Mutation checks: take a guarded shape, remove the guard, and the rule must fire.
//!
//! This is the complement to the precision suite. The precision suite shows the rule on
//! the shapes it exists for; this one shows that the guard, and not the surrounding
//! code, is what silences it.

use guardblox_core::{FileKind, RunContext, SourceFile};
use guardblox_rules::gb110::Gb110;
use guardblox_rules::gb111::Gb111;
use guardblox_rules::gb112::Gb112;
use guardblox_rules::gb113::Gb113;
use guardblox_rules::gb114::Gb114;
use guardblox_rules::gb115::Gb115;
use guardblox_rules::gb117::Gb117;
use guardblox_rules::gb118::Gb118;
use guardblox_rules::{FileCtx, Rule};
use guardblox_syntax::ParsedFile;

fn count(rule: &dyn Rule, source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("case must parse");
    let file = SourceFile {
        path: "Case.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Case.server.luau".into(),
        instance_path: "ServerScriptService/Case".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    rule.check(&ctx).len()
}

fn pair(rule: &dyn Rule, name: &str, guarded: &str, naked: &str) {
    assert_eq!(
        count(rule, guarded),
        0,
        "{name}: the guard did not silence it"
    );
    assert_eq!(count(rule, naked), 1, "{name}: the mutation did not fire");
}

#[test]
fn gb110_nan_guard() {
    pair(
        &Gb110,
        "NaN and infinity guard",
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tif amount ~= amount or math.abs(amount) == math.huge then return end\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
    );
}

#[test]
fn gb111_ownership_guard() {
    pair(
        &Gb111,
        "type, class and ownership",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \tif typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") or not item:IsDescendantOf(workspace.Drops) then return end\n\
         \titem:Destroy()\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \titem:Destroy()\n\
         end)",
    );
}

#[test]
fn gb112_cooldown_guard() {
    pair(
        &Gb112,
        "per-player cooldown",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tif os.clock() - cooldowns[player] < 1 then return end\n\
         \tDataStore:SetAsync(\"key\", 1)\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tDataStore:SetAsync(\"key\", 1)\n\
         end)",
    );
}

#[test]
fn gb113_lock_before_the_yield() {
    pair(
        &Gb113,
        "busy lock",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tlocal busy = {}\n\
         \tbusy[player] = true\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end)",
    );
}

#[test]
fn gb114_utf8_and_length_guard() {
    pair(
        &Gb114,
        "utf8 and bounded length",
        "Remote.OnServerEvent:Connect(function(player, name)\n\
         \tif utf8.len(name) == nil or #name > 64 then return end\n\
         \tDataStore:SetAsync(\"key\", name)\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, name)\n\
         \tDataStore:SetAsync(\"key\", name)\n\
         end)",
    );
}

#[test]
fn gb115_server_attribute_instead_of_a_character_property() {
    pair(
        &Gb115,
        "server attribute",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tif player:GetAttribute(\"Stun\") then return end\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tif player.Character.Humanoid.WalkSpeed > 50 then return end\n\
         end)",
    );
}

#[test]
fn gb117_owner_guard() {
    pair(
        &Gb117,
        "vehicle owner",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tlocal vehicle = getVehicle(player)\n\
         \tif vehicle.Owner.Value ~= player then return end\n\
         \tprocess(data)\n\
         end)",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tprocess(data)\n\
         end)",
    );
}

#[test]
fn gb118_ownership_guard() {
    pair(
        &Gb118,
        "selected item ownership",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \titem:Destroy()\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end)",
    );
}
