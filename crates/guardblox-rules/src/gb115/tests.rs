//! Rule fixtures for `GB115`.

use guardblox_core::{FileKind, RunContext, SourceFile};
use guardblox_syntax::ParsedFile;

use super::Gb115;
use crate::{FileCtx, Rule};

fn check(source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    let file = SourceFile {
        path: "Move.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Move.server.luau".into(),
        instance_path: "ServerScriptService/Move".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    Gb115.check(&ctx).len()
}

#[test]
fn fires_on_walkspeed_in_a_condition() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tif player.Character.Humanoid.WalkSpeed > 50 then return end\n\
             end)"
        ),
        1
    );
}

#[test]
fn follows_a_local_character_binding() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal character = player.Character\n\
             \tif character.Humanoid.JumpPower > 100 then return end\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_a_child_used_as_a_gate() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal character = player.Character\n\
             \tif character:FindFirstChild(\"Stunned\") then return end\n\
             end)"
        ),
        1
    );
}

#[test]
fn ignores_a_read_that_is_only_printed() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tprint(player.Character.Humanoid.WalkSpeed)\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_health_in_a_condition() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tif player.Character.Humanoid.Health > 0 then return end\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_a_server_attribute() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tif player:GetAttribute(\"Stunned\") then return end\n\
             end)"
        ),
        0
    );
}
#[test]
fn ignores_a_structural_child_gate() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal character = player.Character\n\
             \tif character:FindFirstChild(\"HumanoidRootPart\") then return end\n\
             end)"
        ),
        0
    );
}
