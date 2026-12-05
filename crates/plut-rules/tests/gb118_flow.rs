//! GB118 follows a helper function's return value.

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_rules::gb118;

use support::fixture;

#[test]
fn gb118_follows_a_local_helper_return_value() {
    let fixture = fixture(
        "local function getItem(id)\n\
         \treturn ServerStorage.Items[id]\n\
         end\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = getItem(id)\n\
         \titem:Destroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb118_stays_quiet_on_a_constant_helper_argument() {
    let fixture = fixture(
        "local function getItem(id)\n\
         \treturn ServerStorage.Items[id]\n\
         end\n\
         Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal item = getItem(\"Sword\")\n\
         \titem:Destroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_follows_a_module_helper_return_value() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = Handlers.get(id)\n\
         \titem:Destroy()\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.get(id)\n\
         \treturn ServerStorage.Items[id]\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb118_follows_a_deferred_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \ttask.defer(function()\n\
         \t\titem:Destroy()\n\
         \tend)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb118_stays_quiet_on_a_guarded_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \ttask.defer(function()\n\
         \t\tif item.Owner.Value ~= player then return end\n\
         \t\titem:Destroy()\n\
         \tend)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_follows_a_stored_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal destroy = function()\n\
         \t\titem:Destroy()\n\
         \tend\n\
         \tdestroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_follows_a_local_function_called_later() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal function destroy()\n\
         \t\titem:Destroy()\n\
         \tend\n\
         \tdestroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_stays_quiet_on_a_guarded_stored_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal destroy = function()\n\
         \t\tif item.Owner.Value ~= player then return end\n\
         \t\titem:Destroy()\n\
         \tend\n\
         \tdestroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}
