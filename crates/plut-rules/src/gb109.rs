//! `GB109`: a client value sets a transform or a velocity.
//!
//! `GB101` owns `.Value` writes and `GB105` owns Humanoid state. The movement half of the trust
//! boundary is neither: a remote argument written into `CFrame`, `Position`, `Velocity` or one of
//! the assembly velocities moves a part, and `PivotTo`/`MoveTo` move a character. The client then
//! chooses where it is, which is a teleport, a fly or a noclip with the server's permission.

use plut_core::{Finding, Severity};

use crate::gb101::calls;
use crate::gb101::handler::{Handler, is_handler};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB109",
    name: "client-value-sets-transform",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a remote argument is written into a transform or a velocity",
    default_enabled: true,
};

/// Reports client values that set a transform, a velocity or a movement call.
pub struct Gb109;

impl Rule for Gb109 {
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

            for (span, sink, value) in body.transform_sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!("the client value '{value}' sets {sink}"),
                    Some(
                        "The client can send any position here. Decide where the part or the \
                         character goes on the server, and use the value only as a request."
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

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb109;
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
        Gb109.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_cframe_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, cf)\n\
                 \tplayer.Character.HumanoidRootPart.CFrame = cf\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_position_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, at)\n\
                 \tplayer.Character.HumanoidRootPart.Position = at\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_velocity_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, v)\n\
                 \tplayer.Character.HumanoidRootPart.AssemblyLinearVelocity = v\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_pivot_to_call() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, cf)\n\
                 \tplayer.Character:PivotTo(cf)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn follows_a_transform_through_a_local_function() {
        assert_eq!(
            check(
                "local function place(part, at)\n\
                 \tpart.CFrame = at\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player, at)\n\
                 \tplace(workspace.Part, at)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_server_constant() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tplayer.Character.HumanoidRootPart.CFrame = CFrame.new(0, 10, 0)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_guarded_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, cf)\n\
                 \tif cf == nil then return end\n\
                 \tplayer.Character.HumanoidRootPart.CFrame = cf\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn leaves_a_value_write_to_gb101() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn leaves_humanoid_state_to_gb105() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, speed)\n\
                 \tplayer.Character.Humanoid.WalkSpeed = speed\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_transform_written_to_a_fresh_instance() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, at)\n\
                 \tlocal part = Instance.new(\"Part\")\n\
                 \tpart.CFrame = at\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn a_client_key_selecting_a_server_object_is_not_a_client_cframe() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, area)\n\
                 \tlocal checkpoints = workspace.Checkpoints\n\
                 \tlocal spawnLocation = checkpoints:FindFirstChild(area).SpawnLocation\n\
                 \tplayer.Character.HumanoidRootPart.CFrame = CFrame.new(spawnLocation.Position)\n\
                 end)"
            ),
            0
        );
    }
}
