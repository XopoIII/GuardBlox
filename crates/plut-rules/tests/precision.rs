//! Synthetic precision suite for the new taint-era rules.
//!
//! The corpus run shows that the rules are quiet on public code. These cases
//! show that they still fire on the shapes they exist for, and stay quiet on
//! the closest false-positive neighbours.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use plut_core::{FileKind, Finding, ModelSource, Project, RunContext, SourceFile};
use plut_syntax::ParsedFile;

use plut_rules::gb110::Gb110;
use plut_rules::gb111::Gb111;
use plut_rules::gb112::Gb112;
use plut_rules::gb113::Gb113;
use plut_rules::gb114::Gb114;
use plut_rules::gb115::Gb115;
use plut_rules::gb117::Gb117;
use plut_rules::gb118::Gb118;
use plut_rules::{FileCtx, Rule};

fn file() -> SourceFile {
    SourceFile {
        path: "Case.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Case.server.luau".into(),
        instance_path: "ServerScriptService/Case".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    }
}

fn findings(rule: &dyn Rule, source: &str) -> Vec<Finding> {
    let parsed = ParsedFile::parse(source).expect("case must parse");
    let file = file();
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    rule.check(&ctx)
}

fn expect(rule: &dyn Rule, name: &str, source: &str, expected: usize) {
    let actual = findings(rule, source).len();
    assert_eq!(
        actual, expected,
        "{name}: expected {expected} finding(s), got {actual}\n{source}"
    );
}

#[test]
fn gb110_untested_number_reaches_persistent_state() {
    let remote =
        |body: &str| format!("Remote.OnServerEvent:Connect(function(player, amount)\n{body}\nend)");

    expect(
        &Gb110,
        "direct DataStore value",
        &remote("\tDataStore:SetAsync(\"key\", amount)"),
        1,
    );
    expect(
        &Gb110,
        "arithmetic",
        &remote("\tDataStore:SetAsync(\"key\", amount + 1)"),
        1,
    );
    expect(
        &Gb110,
        "typeof alone",
        &remote(
            "\tif typeof(amount) ~= \"number\" then return end\n\
             \tDataStore:SetAsync(\"key\", amount)",
        ),
        1,
    );
    expect(
        &Gb110,
        "NaN and infinity guard",
        &remote(
            "\tif amount ~= amount or math.abs(amount) == math.huge then return end\n\
             \tDataStore:SetAsync(\"key\", amount)",
        ),
        0,
    );
    expect(
        &Gb110,
        "server constant",
        &remote("\tDataStore:SetAsync(\"key\", 10)"),
        0,
    );
    expect(
        &Gb110,
        "string",
        &remote("\tDataStore:SetAsync(\"key\", tostring(amount))"),
        0,
    );
}

#[test]
fn gb111_unvalidated_instance_spoofing() {
    let remote =
        |body: &str| format!("Remote.OnServerEvent:Connect(function(player, item)\n{body}\nend)");
    let guard = "\tif typeof(item) ~= \"Instance\"\n\
                 \t\tor not item:IsA(\"BasePart\")\n\
                 \t\tor not item:IsDescendantOf(workspace.Drops) then return end\n";

    expect(&Gb111, "destroy", &remote("\titem:Destroy()"), 1);
    expect(
        &Gb111,
        "parent write",
        &remote("\titem.Parent = workspace"),
        1,
    );
    expect(&Gb111, "debris", &remote("\tDebris:AddItem(item, 1)"), 1);
    expect(
        &Gb111,
        "full guard",
        &remote(&format!("{guard}\titem:Destroy()")),
        0,
    );
    expect(
        &Gb111,
        "parent boundary",
        &remote(
            "\tif typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") or item.Parent ~= workspace.Drops then return end\n\
             \titem:Destroy()",
        ),
        0,
    );
    expect(
        &Gb111,
        "server-owned instance",
        &remote("\tworkspace.Baseplate:Destroy()"),
        0,
    );
}

#[test]
fn gb113_yield_before_state_commit() {
    let remote =
        |body: &str| format!("Remote.OnServerEvent:Connect(function(player)\n{body}\nend)");
    let yield_call = "\tMarketplaceService:UserOwnsGamePassAsync(player, 123)";

    expect(
        &Gb113,
        "read yield write",
        &remote(&format!(
            "\tlocal profile = Profiles[player]\n\
             \tif profile.Coins < 10 then return end\n\
             {yield_call}\n\
             \tprofile.Coins -= 10"
        )),
        1,
    );
    expect(
        &Gb113,
        "write before yield",
        &remote(&format!(
            "\tlocal profile = Profiles[player]\n\
             \tif profile.Coins < 10 then return end\n\
             \tprofile.Coins -= 10\n\
             {yield_call}"
        )),
        0,
    );
    expect(
        &Gb113,
        "lock before yield",
        &remote(&format!(
            "\tlocal profile = Profiles[player]\n\
             \tlocal busy = {{}}\n\
             \tbusy[player] = true\n\
             \tif profile.Coins < 10 then return end\n\
             {yield_call}\n\
             \tprofile.Coins -= 10"
        )),
        0,
    );
    expect(
        &Gb113,
        "unrelated table",
        &remote(&format!(
            "\tlocal profile = Profiles[player]\n\
             \tlocal other = Other[player]\n\
             \tif profile.Coins < 10 then return end\n\
             {yield_call}\n\
             \tother.Coins -= 10"
        )),
        0,
    );
}

#[test]
fn gb114_unvalidated_utf8_and_table_bomb() {
    let remote = |body: &str| {
        format!("Remote.OnServerEvent:Connect(function(player, name, payload)\n{body}\nend)")
    };

    expect(
        &Gb114,
        "string to DataStore",
        &remote("\tDataStore:SetAsync(\"key\", name)"),
        1,
    );
    expect(
        &Gb114,
        "string with guards",
        &remote(
            "\tif utf8.len(name) == nil or #name > 64 then return end\n\
             \tDataStore:SetAsync(\"key\", name)",
        ),
        0,
    );
    expect(
        &Gb114,
        "table to DataStore",
        &remote("\tDataStore:SetAsync(\"key\", payload)"),
        1,
    );
    expect(
        &Gb114,
        "text filter",
        &remote("\tTextService:FilterStringAsync(name, player.UserId)"),
        1,
    );
    expect(
        &Gb114,
        "broadcast",
        &remote("\tRemote:FireAllClients(payload)"),
        1,
    );
    expect(
        &Gb114,
        "server constant",
        &remote("\tDataStore:SetAsync(\"key\", \"server\")"),
        0,
    );
}

#[test]
fn gb115_client_owned_character_state() {
    let remote =
        |body: &str| format!("Remote.OnServerEvent:Connect(function(player)\n{body}\nend)");

    expect(
        &Gb115,
        "WalkSpeed",
        &remote("\tif player.Character.Humanoid.WalkSpeed > 50 then return end"),
        1,
    );
    expect(
        &Gb115,
        "character local",
        &remote(
            "\tlocal character = player.Character\n\
             \tif character.Humanoid.JumpPower > 100 then return end",
        ),
        1,
    );
    expect(
        &Gb115,
        "status child",
        &remote(
            "\tlocal character = player.Character\n\
             \tif character:FindFirstChild(\"Stunned\") then return end",
        ),
        1,
    );
    expect(
        &Gb115,
        "structural child",
        &remote(
            "\tlocal character = player.Character\n\
             \tif character:FindFirstChild(\"HumanoidRootPart\") then return end",
        ),
        0,
    );
    expect(
        &Gb115,
        "print only",
        &remote("\tprint(player.Character.Humanoid.WalkSpeed)"),
        0,
    );
    expect(
        &Gb115,
        "server attribute",
        &remote("\tif player:GetAttribute(\"Stunned\") then return end"),
        0,
    );
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn check_blink(ty: &str, source: &str) -> usize {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "plut-precision-{}-{number}.blink",
        std::process::id()
    ));
    let blink = format!(
        "event Hit {{\n From: Client,\n Type: Reliable,\n Call: SingleSync,\n Rate: 10,\n Data: (Damage: {ty})\n}}\n"
    );
    std::fs::write(&path, blink).expect("temporary schema");
    let project = Project {
        root: std::env::temp_dir(),
        files: vec![SourceFile {
            path: path.clone(),
            relative: PathBuf::from("net.blink"),
            kind: FileKind::Blink,
            instance_path: "ReplicatedStorage/Net".to_owned(),
            class_name: "ModuleScript".to_owned(),
            run_context: RunContext::Shared,
        }],
        generated: 0,
        dependencies: Vec::new(),
        aliases: Vec::new(),
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };
    let parsed = ParsedFile::parse(source).expect("case must parse");
    let sources = vec![(file(), parsed.lexed())];
    let switches = std::collections::BTreeMap::from([("GB116".to_owned(), "on".to_owned())]);
    let count = plut_rules::gb116::check(&project, &sources, &switches).len();
    let _ = std::fs::remove_file(path);
    count
}

#[test]
fn gb116_unbounded_blink_field_reaches_sink() {
    let sink =
        "Net.Hit.On(function(player, damage)\n\tplayer.leaderstats.Coins.Value += damage\nend)";

    assert_eq!(check_blink("f64", sink), 1, "unbounded f64");
    assert_eq!(check_blink("string", sink), 1, "unbounded string");
    assert_eq!(check_blink("f64(0..)", sink), 1, "open range");
    assert_eq!(check_blink("u8(..100)", sink), 0, "bounded integer");
    assert_eq!(check_blink("f64(0..100)", sink), 0, "closed range");
    assert_eq!(check_blink("string(0..64)", sink), 0, "bounded string");
}

#[test]
fn gb112_missing_server_rate_limit() {
    let remote =
        |body: &str| format!("Remote.OnServerEvent:Connect(function(player)\n{body}\nend)");

    expect(
        &Gb112,
        "DataStore write without a cooldown",
        &remote("\tDataStore:SetAsync(\"key\", 1)"),
        1,
    );
    expect(
        &Gb112,
        "cooldown guard before the write",
        &remote(
            "\tif os.clock() - cooldowns[player] < 1 then return end\n\
             \tDataStore:SetAsync(\"key\", 1)",
        ),
        0,
    );
    expect(
        &Gb112,
        "named guard",
        &remote(
            "\tif not canUse(player) then return end\n\
             \tMessagingService:PublishAsync(\"topic\", \"message\")",
        ),
        0,
    );
    expect(&Gb112, "no expensive call", &remote("\tprint(player)"), 0);
}

#[test]
fn gb117_vehicle_remote_ownership() {
    expect(
        &Gb117,
        "vehicle lights without an owner check",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tprocess(data)\n\
         end)",
        1,
    );
    expect(
        &Gb117,
        "owner comparison",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tlocal vehicle = getVehicle(player)\n\
         \tif vehicle.Owner.Value ~= player then return end\n\
         \tprocess(data)\n\
         end)",
        0,
    );
    expect(
        &Gb117,
        "unrelated remote",
        "Shop.OnServerEvent:Connect(function(player, item)\n\
         \tbuy(player, item)\n\
         end)",
        0,
    );
    expect(
        &Gb117,
        "owner only in a log line",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tprint(\"owner\", player)\n\
         \tprocess(data)\n\
         end)",
        1,
    );
}

#[test]
fn gb118_client_selected_instance_destruction() {
    expect(
        &Gb118,
        "client key selects a server item",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end)",
        1,
    );
    expect(
        &Gb118,
        "owner comparison",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \titem:Destroy()\n\
         end)",
        0,
    );
    expect(
        &Gb118,
        "client-owned instance",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \titem:Destroy()\n\
         end)",
        0,
    );
    expect(
        &Gb118,
        "constant lookup",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(\"Sword\")\n\
         \titem:Destroy()\n\
         end)",
        0,
    );
    expect(
        &Gb118,
        "wait for child and unparent",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:WaitForChild(id)\n\
         \titem.Parent = nil\n\
         end)",
        1,
    );
    expect(
        &Gb118,
        "get children indexed by a client key",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal items = ServerStorage.Items:GetChildren()\n\
         \titems[tonumber(id)]:Destroy()\n\
         end)",
        1,
    );
    expect(
        &Gb118,
        "get children indexed by a constant",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal items = ServerStorage.Items:GetChildren()\n\
         \titems[1]:Destroy()\n\
         end)",
        0,
    );
}
