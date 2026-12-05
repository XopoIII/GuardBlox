use plut_core::{FileKind, Gb117Options, RunContext, SourceFile};
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::visitors::Visitor;

use super::Gb117;
use crate::{FileCtx, Rule};

fn check(source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    let file = SourceFile {
        path: "Vehicle.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Vehicle.server.luau".into(),
        instance_path: "ServerScriptService/Vehicle".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    Gb117.check(&ctx).len()
}

#[test]
fn fires_on_smeers_lights_without_ownership() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tprocess(data)\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_with_an_owner_check() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tlocal vehicle = getVehicle(player)\n\
             \tif vehicle.Owner.Value ~= player then return end\n\
             \tprocess(data)\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_with_a_session_token() {
    assert_eq!(
        check(
            "Horn.OnServerEvent:Connect(function(player, token)\n\
             \tlocal session = vehicleTokens[token]\n\
             \tif not session or session.owner ~= player then return end\n\
             \thonk(session.vehicle)\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_an_unrelated_remote() {
    assert_eq!(
        check(
            "Shop.OnServerEvent:Connect(function(player, item)\n\
             \tbuy(player, item)\n\
             end)"
        ),
        0
    );
}

#[test]
fn reads_the_configured_remote_and_sanitizer_names() {
    let parsed = ParsedFile::parse(
        "MyChassis.Horn.OnServerEvent:Connect(function(player)\n\
         \tif player ~= driver then return end\n\
         \thonk()\n\
         end)",
    )
    .expect("fixture must parse");
    let file = SourceFile {
        path: "Vehicle.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Vehicle.server.luau".into(),
        instance_path: "ServerScriptService/Vehicle".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };

    let options = Gb117Options {
        remotes: vec!["MyChassis".to_owned()],
        sanitizers: vec!["driver".to_owned()],
    };
    let mut collect = super::Collect {
        entries: Vec::new(),
        remotes: &options.remotes,
        hint: None,
    };
    collect.visit_ast(&ctx.parsed.ast);

    assert_eq!(collect.entries.len(), 1);
    let super::Entry::Body { body, .. } = &collect.entries[0] else {
        panic!("expected an anonymous body");
    };
    assert!(crate::guard::has_ownership_check(body, &options.sanitizers));
}

#[test]
fn reads_the_remote_name_from_the_parent_instance() {
    let parsed = ParsedFile::parse(
        "script.Parent.OnServerEvent:Connect(function(player)\n\
         \tprocess(player)\n\
         end)",
    )
    .expect("fixture must parse");

    let remotes = ["Tires".to_owned()];
    let entries = super::collect(&parsed.ast, &remotes, Some("Tires"));
    assert_eq!(entries.len(), 1);

    let entries = super::collect(&parsed.ast, &remotes, Some("Sounds"));
    assert!(entries.is_empty());
}

#[test]
fn fires_when_the_owner_check_is_after_the_action() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tprocess(data)\n\
             \tlocal vehicle = getVehicle(player)\n\
             \tif vehicle.Owner.Value ~= player then return end\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_when_the_action_is_inside_the_owner_branch() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tlocal vehicle = getVehicle(player)\n\
             \tif vehicle.Owner.Value == player then\n\
             \t\tprocess(data)\n\
             \tend\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_on_an_unguarded_action_inside_a_branch() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tif data then\n\
             \t\tprocess(data)\n\
             \tend\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_when_the_owner_check_returns_the_owner() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tlocal vehicle = getVehicle(player)\n\
             \tif vehicle.Owner.Value == player then return end\n\
             \tprocess(data)\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_when_the_action_is_in_the_non_owner_branch() {
    assert_eq!(
        check(
            "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
             \tlocal vehicle = getVehicle(player)\n\
             \tif vehicle.Owner.Value ~= player then\n\
             \t\tprocess(data)\n\
             \tend\n\
             end)"
        ),
        1
    );
}
