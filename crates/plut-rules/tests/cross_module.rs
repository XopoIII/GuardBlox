//! A handler that forwards a client value into a required module. The rules must
//! follow the call, seed the callee parameter and report the sink at the module.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use plut_core::{FileKind, Gb117Options, ModelSource, Project, RunContext, SourceFile};
use plut_rules::{gb110, gb111, gb113, gb114, gb117, gb118};
use plut_syntax::{LexedFile, ParsedFile};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    root: PathBuf,
    project: Project,
    sources: Vec<(SourceFile, LexedFile)>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn fixture(handler: &str, module: &str) -> Fixture {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("plut-cross-{}-{number}", std::process::id()));
    fs::create_dir_all(&root).expect("temp root");

    let shop_path = root.join("Shop.server.luau");
    let module_path = root.join("Handlers.luau");
    fs::write(&shop_path, handler).expect("handler");
    fs::write(&module_path, module).expect("module");

    let shop = SourceFile {
        path: shop_path,
        relative: PathBuf::from("ServerScriptService/Shop.luau"),
        kind: FileKind::Luau,
        instance_path: "ServerScriptService/Shop".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let handlers = SourceFile {
        path: module_path,
        relative: PathBuf::from("ServerScriptService/Handlers.luau"),
        kind: FileKind::Luau,
        instance_path: "ServerScriptService/Handlers".to_owned(),
        class_name: "ModuleScript".to_owned(),
        run_context: RunContext::Server,
    };

    let sources = vec![
        (
            shop.clone(),
            ParsedFile::parse(handler).expect("handler parses").lexed(),
        ),
        (
            handlers.clone(),
            ParsedFile::parse(module).expect("module parses").lexed(),
        ),
    ];

    let project = Project {
        root: root.clone(),
        files: vec![shop, handlers],
        generated: 0,
        dependencies: Vec::new(),
        aliases: Vec::new(),
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };

    Fixture {
        root,
        project,
        sources,
    }
}

#[test]
fn gb110_follows_a_number_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tHandlers.handle(player, amount)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.handle(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let findings = gb110::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb110_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onMoney)",
        "local Handlers = {}\n\
         function Handlers.onMoney(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let findings = gb110::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb110_follows_an_inline_required_handler() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(require(script.Parent.Handlers).onMoney)",
        "local Handlers = {}\n\
         function Handlers.onMoney(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let findings = gb110::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb113_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onMoney)",
        "local Handlers = {}\n\
         function Handlers.onMoney(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB113".to_owned(), "on".to_owned())]);
    let findings = gb113::check(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb117_follows_a_named_handler_in_the_same_file() {
    let fixture = fixture(
        "SmeersLightsHandler.OnServerEvent:Connect(onHorn)\n\
         local function onHorn(player, data)\n\
         \tprocess(data)\n\
         end",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb117_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.onHorn)",
        "local Handlers = {}\n\
         function Handlers.onHorn(player, data)\n\
         \tprocess(data)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb117_follows_a_function_assigned_to_a_table_field() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.onHorn)",
        "local Handlers = {}\n\
         Handlers.onHorn = function(player, data)\n\
         \tprocess(data)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb117_follows_an_on_server_invoke_assignment() {
    let fixture = fixture(
        "SmeersLightsHandler.OnServerInvoke = onHorn\n\
         local function onHorn(player, data)\n\
         \tprocess(data)\n\
         end",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb117_uses_the_configured_remote_names() {
    let fixture = fixture(
        "MyChassis.Horn:Connect(function(player)\n\
         \tprocess(player)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let options = Gb117Options {
        remotes: vec!["MyChassis".to_owned()],
        sanitizers: vec!["owner".to_owned()],
    };
    let findings = gb117::check_project(&fixture.project, &fixture.sources, &switches, &options);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_follows_the_key_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb118_follows_wait_for_child_and_unparent_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.remove(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.remove(player, id)\n\
         \tlocal item = ServerStorage.Items:WaitForChild(id)\n\
         \titem.Parent = nil\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb118_follows_a_get_children_index_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.remove(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.remove(player, id)\n\
         \tlocal items = ServerStorage.Items:GetChildren()\n\
         \titems[tonumber(id)]:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_keeps_the_caller_guard() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_fires_when_one_caller_is_unguarded() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Safe.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \tHandlers.destroy(player, id)\n\
         end)\n\
         Unsafe.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb111_follows_an_instance_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, item)\n\
         \tHandlers.handle(player, item)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.handle(player, item)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB111".to_owned(), "on".to_owned())]);
    let findings = gb111::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb114_follows_a_string_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, text)\n\
         \tHandlers.handle(player, text)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.handle(player, text)\n\
         \tDataStore:SetAsync(\"key\", text)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB114".to_owned(), "on".to_owned())]);
    let findings = gb114::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}
