//! Golden pairs from a public Luau security checklist.
//!
//! The BAD/GOOD shapes come from `dig1t/skills` (`luau-best-practices/security.md`), but
//! the code is rewritten here as a minimal fixture. The point is calibration: the BAD
//! shape must produce a finding, and the GOOD shape must not.

use plut_core::{FileKind, RunContext, SourceFile};
use plut_rules::gb105::Gb105;
use plut_rules::gb110::Gb110;
use plut_rules::gb112::Gb112;
use plut_rules::gb114::Gb114;
use plut_rules::gb118::Gb118;
use plut_rules::{FileCtx, Rule};
use plut_syntax::ParsedFile;

fn count(rule: &dyn Rule, source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("golden case must parse");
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

fn pair(rule: &dyn Rule, name: &str, bad: &str, good: &str) {
    assert_eq!(count(rule, bad), 1, "{name}: the BAD shape did not fire");
    assert_eq!(count(rule, good), 0, "{name}: the GOOD shape fired");
}

#[test]
fn gb105_client_damage() {
    pair(
        &Gb105,
        "client damage",
        "Damage.OnServerEvent:Connect(function(player, targetId, damage)\n\
         \tlocal target = getTarget(targetId)\n\
         \ttarget.Health -= damage\n\
         end)",
        "Damage.OnServerEvent:Connect(function(player, targetId)\n\
         \tlocal target = getTarget(targetId)\n\
         \tlocal damage = calculateDamage(player)\n\
         \ttarget.Health -= damage\n\
         end)",
    );
}

#[test]
fn gb110_inline_bounds() {
    pair(
        &Gb110,
        "inline number validation",
        "Save.OnServerEvent:Connect(function(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
        "Save.OnServerEvent:Connect(function(player, amount)\n\
         \tif typeof(amount) ~= \"number\"\n\
         \t\tor amount ~= amount\n\
         \t\tor amount < 0\n\
         \t\tor amount > 100\n\
         \tthen return end\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
    );
}

#[test]
fn gb112_named_rate_limiter() {
    pair(
        &Gb112,
        "named rate limiter",
        "Save.OnServerEvent:Connect(function(player)\n\
         \tDataStore:SetAsync(\"key\", 1)\n\
         end)",
        "Save.OnServerEvent:Connect(function(player)\n\
         \tif isRateLimited(player) then return end\n\
         \tDataStore:SetAsync(\"key\", 1)\n\
         end)",
    );
}

#[test]
fn gb114_length_guard() {
    pair(
        &Gb114,
        "bounded string",
        "Save.OnServerEvent:Connect(function(player, name)\n\
         \tDataStore:SetAsync(\"key\", name)\n\
         end)",
        "Save.OnServerEvent:Connect(function(player, name)\n\
         \tif utf8.len(name) == nil or #name > 64 then return end\n\
         \tDataStore:SetAsync(\"key\", name)\n\
         end)",
    );
}

#[test]
fn gb118_client_selected_destroy() {
    // The policy is from the 2026 Roblox client-server boundary guide: a remote must not
    // let a client name an instance for the server to delete.
    pair(
        &Gb118,
        "client-selected destroy",
        "Delete.OnServerEvent:Connect(function(player, name)\n\
         \tlocal part = workspace.Props:FindFirstChild(name)\n\
         \tpart:Destroy()\n\
         end)",
        "Delete.OnServerEvent:Connect(function(player, name)\n\
         \tlocal part = workspace.Props:FindFirstChild(name)\n\
         \tif not part or part:GetAttribute(\"Owner\") ~= player.UserId then return end\n\
         \tpart:Destroy()\n\
         end)",
    );
}

#[test]
fn gb118_client_selected_unparent() {
    pair(
        &Gb118,
        "client-selected unparent",
        "Delete.OnServerEvent:Connect(function(player, name)\n\
         \tlocal part = workspace.Props:WaitForChild(name)\n\
         \tpart.Parent = nil\n\
         end)",
        "Delete.OnServerEvent:Connect(function(player, name)\n\
         \tlocal part = workspace.Props:WaitForChild(name)\n\
         \tif not part or part:GetAttribute(\"Owner\") ~= player.UserId then return end\n\
         \tpart.Parent = nil\n\
         end)",
    );
}
