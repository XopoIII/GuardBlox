use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use guardblox_core::{FileKind, Finding, ModelSource, Project, RunContext, SourceFile, Span};
use guardblox_syntax::{LexedFile, ParsedFile};

use super::{check, enabled, supersedes};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn switches() -> BTreeMap<String, String> {
    BTreeMap::from([("GB902".to_owned(), "on".to_owned())])
}

fn project_with_blink(source: &str) -> Project {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "guardblox-gb902-{}-{number}.blink",
        std::process::id()
    ));
    std::fs::write(&path, source).expect("temporary schema is writable");

    Project {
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
    }
}

fn source_file() -> SourceFile {
    SourceFile {
        path: "Hit.server.luau".into(),
        relative: PathBuf::from("Hit.server.luau"),
        kind: FileKind::Luau,
        instance_path: "ServerScriptService/Hit".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    }
}

fn module(path: &str, source: &str) -> (SourceFile, LexedFile) {
    let relative = PathBuf::from(path);
    let file = SourceFile {
        path: PathBuf::from("/project").join(&relative),
        relative,
        kind: FileKind::Luau,
        instance_path: String::new(),
        class_name: "ModuleScript".to_owned(),
        run_context: RunContext::Server,
    };
    let parsed = ParsedFile::parse(source).expect("module fixture must parse");
    (file, parsed.lexed())
}

fn check_project(blink: &str, source: &str) -> Vec<Finding> {
    let project = project_with_blink(blink);
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    let sources = vec![(source_file(), parsed.lexed())];
    let findings = check(&project, &sources, &switches());
    let _ = std::fs::remove_file(&project.files[0].path);
    findings
}

const HIT: &str = r"
event Hit {
    From: Client,
    Type: Reliable,
    Call: SingleSync,
    Rate: 10,
    Data: (Target: Instance(Model), Damage: u8(..100))
}
";

#[test]
fn fires_on_a_pack_field_written_to_value() {
    let findings = check_project(
        HIT,
        "Net.Hit.On(function(player, target, damage)\n\
         \tplayer.leaderstats.Coins.Value += damage\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "GB902");
    assert_eq!(
        findings[0].message,
        "the client field 'Damage' from event 'Hit' reaches the write at .Value"
    );
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].column, 2);
}

#[test]
fn reads_an_inline_event_in_the_schema() {
    let findings = check_project(
        "event Hit { From: Client, Rate: 10, Data: (Damage: u8(..100)) }\n",
        "Net.Hit.On(function(player, damage)\n\
         \tplayer.leaderstats.Coins.Value += damage\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("Damage"));
}

#[test]
fn fires_through_a_wire_root_and_profile_wrap() {
    let findings = check_project(
        HIT,
        "Wire.Hit.On(Profile.wrap(\"net.Hit\", function(player, target, damage)\n\
         \tplayer.leaderstats.Coins.Value += damage\n\
         end))",
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].message,
        "the client field 'Damage' from event 'Hit' reaches the write at .Value"
    );
}

#[test]
fn fires_on_humanoid_state() {
    let findings = check_project(
        HIT,
        "Net.Hit.On(function(player, target, damage)\n\
         \ttarget.Humanoid.Health -= damage\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("Damage"));
}

#[test]
fn fires_on_a_transform() {
    let findings = check_project(
        "event Move {\n From: Client,\n Rate: 10,\n Data: (Position: vector)\n}\n",
        "Net.Move.On(function(player, position)\n\
         \tplayer.Character.HumanoidRootPart.CFrame = position\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("Position"));
}

#[test]
fn follows_a_local_function() {
    let findings = check_project(
        HIT,
        "local function award(player, amount)\n\
         \tplayer.leaderstats.Coins.Value += amount\n\
         end\n\
         Net.Hit.On(function(player, target, damage)\n\
         \taward(player, damage)\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("Damage"));
}

#[test]
fn follows_a_local_alias() {
    let findings = check_project(
        HIT,
        "local function award(player, amount)\n\
         \tplayer.leaderstats.Coins.Value += amount\n\
         end\n\
         Net.Hit.On(function(player, target, damage)\n\
         \tlocal d = damage\n\
         \taward(player, d)\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("Damage"));
}

#[test]
fn follows_a_client_field_into_a_required_module() {
    let project = project_with_blink(HIT);
    let sources = vec![
        module(
            "src/server/Main.server.luau",
            "local Wallet = require(script.Parent.Wallet)\n\
             Net.Hit.On(function(player, target, damage)\n\
             \tWallet.add(player, damage)\n\
             end)",
        ),
        module(
            "src/server/Wallet.luau",
            "local Wallet = {}\n\
             function Wallet.add(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end\n\
             return Wallet",
        ),
    ];

    let findings = check(&project, &sources, &switches());
    let _ = std::fs::remove_file(&project.files[0].path);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "GB902");
    assert!(findings[0].message.contains("Hit"));
    assert!(findings[0].message.contains("Wallet.add"));
}

#[test]
fn ignores_a_server_event() {
    let findings = check_project(
        "event State {\n From: Server,\n Data: (Value: u8)\n}\n",
        "Net.State.On(function(player, value)\n\
         \tplayer.leaderstats.Coins.Value = value\n\
         end)",
    );
    assert!(findings.is_empty());
}

#[test]
fn ignores_a_guarded_write() {
    let findings = check_project(
        HIT,
        "Net.Hit.On(function(player, target, damage)\n\
         \tif damage < 0 then return end\n\
         \tplayer.leaderstats.Coins.Value += damage\n\
         end)",
    );
    assert!(findings.is_empty());
}

#[test]
fn ignores_a_clamped_value() {
    let findings = check_project(
        HIT,
        "Net.Hit.On(function(player, target, damage)\n\
         \tlocal bounded = math.clamp(damage, 0, 100)\n\
         \tplayer.leaderstats.Coins.Value += bounded\n\
         end)",
    );
    assert!(findings.is_empty());
}

#[test]
fn ignores_a_parameter_outside_the_schema() {
    let findings = check_project(
        HIT,
        "Net.Hit.On(function(player, target, damage, extra)\n\
         \tplayer.leaderstats.Coins.Value = extra\n\
         end)",
    );
    assert!(findings.is_empty());
}

#[test]
fn names_a_struct_field() {
    let findings = check_project(
        "struct Probe {\n Damage: u16(..100)\n}\n\
         event ProbeEvent {\n From: Client,\n Rate: 10,\n Data: Probe\n}\n",
        "Net.ProbeEvent.On(function(player, payload)\n\
         \tplayer.leaderstats.Coins.Value = payload.Damage\n\
         end)",
    );
    assert_eq!(findings.len(), 1);
    assert!(findings[0].message.contains("Damage"));
}

#[test]
fn ignores_a_project_without_an_idl() {
    let findings = check_project(
        "",
        "Net.Hit.On(function(player, damage)\n\
         \tplayer.leaderstats.Coins.Value += damage\n\
         end)",
    );
    assert!(findings.is_empty());
}

#[test]
fn is_off_by_default() {
    assert!(!enabled(&BTreeMap::new()));
}

#[test]
fn supersedes_a_generic_finding_at_the_same_span() {
    let specific = Finding {
        rule: "GB902".to_owned(),
        severity: guardblox_core::Severity::Error,
        path: PathBuf::from("Hit.server.luau"),
        line: 2,
        column: 1,
        span: Span::new(10, 30),
        message: String::new(),
        help: None,
        ..Default::default()
    };
    let generic = Finding {
        rule: "GB101".to_owned(),
        span: Span::new(10, 30),
        ..specific.clone()
    };
    let other = Finding {
        rule: "GB101".to_owned(),
        span: Span::new(40, 60),
        ..specific.clone()
    };

    assert!(supersedes(&generic, std::slice::from_ref(&specific)));
    assert!(!supersedes(&other, &[specific]));
}
