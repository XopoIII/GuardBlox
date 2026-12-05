//! `GB111`: a client-supplied Instance is used without a type, class and ownership
//! check.
//!
//! A remote can carry an `Instance` reference. If the server calls `:Destroy`,
//! changes `Parent`/`CFrame`/`Value`, or passes it to `Debris:AddItem` without
//! checking that the client owns it, an exploiter can point the call at the
//! baseplate, another player's character or `ServerScriptService`.
//!
//! The required chain is `typeof(x) == "Instance"`, `x:IsA(...)` and a boundary
//! check (`x:IsDescendantOf(root)` or `x.Parent == root`). The first version is
//! opt-in and only follows a direct receiver; a chain that calls a method before
//! the dangerous one is left to a later rule.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile, Span};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionCall, Stmt, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::condition;
use plut_taint::{Binding, Cfg, Node, Sanitizer, State, Tags};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB111",
    name: "unvalidated-instance-spoofing",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(639),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client-supplied Instance reaches a destructive or authoritative operation",
    default_enabled: false,
};

/// Reports client Instances used without a type, class and boundary check.
pub struct Gb111;

impl Rule for Gb111 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers(&ctx.parsed.ast) {
            let cfg = Cfg::build(handler.body.block());
            let states = cfg.analyze(handler.initial_state());

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state.as_ref() else {
                    continue;
                };
                let Some(item) = report(ctx, cfg.node(id), state) else {
                    continue;
                };
                if out.iter().any(|known: &Finding| known.span == item.span) {
                    continue;
                }
                out.push(item);
            }
        }
        out
    }
}

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(META.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => META.default_enabled,
    }
}

/// Follow a handler into the functions it calls and check their sinks too.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    crate::flow::run(project, sources, project_sink, None, false)
}

fn project_sink(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State, _guarded: bool) -> Vec<Finding> {
    report(ctx, node, state).into_iter().collect()
}

fn report(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State) -> Option<Finding> {
    let sink = match node {
        Node::Stmt(Stmt::FunctionCall(call)) => call_sink(call, state),
        Node::Stmt(Stmt::Assignment(assignment)) => {
            assignment_sink(assignment.variables().iter(), state)
        }
        Node::Stmt(Stmt::CompoundAssignment(assignment)) => {
            assignment_sink(std::iter::once(assignment.lhs()), state)
        }
        _ => None,
    };
    let (span, value, sink) = sink?;

    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "the client-controlled Instance '{value}' reaches {sink} without \
                 a type, class and ownership check"
            ),
            Some(
                "A client can send any Instance it can reference. Check \
                 `typeof(value) == \"Instance\"`, `value:IsA(...)` and \
                 `value:IsDescendantOf(server_owned_root)` before acting on it."
                    .to_owned(),
            ),
        ),
        "The client can point a destructive call at the baseplate, another \
         player's character or a service instead of the object it claims.",
        "Require `typeof(value) == \"Instance\"`, `value:IsA(...)` and a boundary \
         check against a server-owned root before the destructive call.",
    ))
}
fn call_sink(call: &FunctionCall, state: &State) -> Option<(Span, String, String)> {
    let mut receiver = match call.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            Some(Binding::new(token.token().to_string()))
        }
        plut_syntax::full_moon::ast::Prefix::Expression(expression) => {
            condition::binding_of(expression)
        }
        _ => None,
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Call(Call::MethodCall(method)) => {
                let name = method.name().token().to_string();
                if let Some(binding) = &receiver
                    && is_dangerous_method(&name)
                    && unsafe_instance(state, binding)
                {
                    return Some((
                        span_of(call)?,
                        binding.as_str().to_owned(),
                        format!(":{name}()"),
                    ));
                }
                if name == "AddItem"
                    && let Some(argument) = first_argument(method.args())
                    && let Some(binding) = condition::binding_of(argument)
                    && unsafe_instance(state, &binding)
                {
                    return Some((
                        span_of(call)?,
                        binding.as_str().to_owned(),
                        "Debris:AddItem".to_owned(),
                    ));
                }
                receiver = None;
            }
            Suffix::Call(Call::AnonymousCall(_)) | Suffix::Index(_) => receiver = None,
            _ => {}
        }
    }
    None
}

fn assignment_sink<'a>(
    variables: impl Iterator<Item = &'a Var>,
    state: &State,
) -> Option<(Span, String, String)> {
    for variable in variables {
        let Some(binding) = condition::binding_of_var(variable) else {
            continue;
        };
        let Some(parent) = binding.parent() else {
            continue;
        };
        let property = binding
            .as_str()
            .rsplit_once('.')
            .map_or("", |(_, property)| property);
        if is_dangerous_property(property) && unsafe_instance(state, &parent) {
            return Some((
                span_of(variable)?,
                parent.as_str().to_owned(),
                format!(".{property}"),
            ));
        }
    }
    None
}

fn unsafe_instance(state: &State, binding: &Binding) -> bool {
    let value = state.get(binding);
    value.is_tainted()
        && value.tags.contains(Tags::INSTANCE)
        && value.tags.contains(Tags::CLIENT_OWNED)
        && !(state.is_sanitized_any(binding, Sanitizer::TypeInstance)
            && state.is_sanitized_any(binding, Sanitizer::IsA)
            && state.is_sanitized_any(binding, Sanitizer::IsDescendantOf))
}

fn is_dangerous_method(name: &str) -> bool {
    matches!(
        name,
        "Destroy"
            | "ClearAllChildren"
            | "Remove"
            | "BreakJoints"
            | "SetNetworkOwner"
            | "TakeDamage"
    )
}

fn is_dangerous_property(name: &str) -> bool {
    matches!(
        name,
        "Parent"
            | "CFrame"
            | "Position"
            | "Value"
            | "Anchored"
            | "CanCollide"
            | "Velocity"
            | "AssemblyLinearVelocity"
            | "AssemblyAngularVelocity"
    )
}

fn first_argument(arguments: &FunctionArgs) -> Option<&Expression> {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    arguments.iter().next()
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    let start = node.start_position()?.bytes();
    let end = node.end_position()?.bytes();
    Some(Span::new(start, end))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb111;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Pickup.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Pickup.server.luau".into(),
            instance_path: "ServerScriptService/Pickup".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb111.check(&ctx).len()
    }

    const GUARD: &str = "if typeof(item) ~= \"Instance\"\n\
        or not item:IsA(\"BasePart\")\n\
        or not item:IsDescendantOf(workspace.Drops) then return end\n";

    #[test]
    fn fires_on_destroy_without_checks() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_parent_write_without_checks() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \titem.Parent = workspace\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_debris_add_item() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \tDebris:AddItem(item, 1)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_after_the_full_guard_chain() {
        let source = format!(
            "Remote.OnServerEvent:Connect(function(player, item)\n\t{GUARD}\titem:Destroy()\nend)"
        );
        assert_eq!(check(&source), 0);
    }

    #[test]
    fn a_parent_boundary_is_enough() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \tif typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") or item.Parent ~= workspace.Drops then return end\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_missing_boundary_still_fires() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \tif typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") then return end\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn a_server_owned_instance_is_clean() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tworkspace.Baseplate:Destroy()\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_string_is_not_an_instance_sink() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \tlocal name = tostring(item)\n\
                 \tname:Destroy()\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_read_is_not_dangerous() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \tlocal children = item:GetChildren()\n\
                 \tprint(children)\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn a_server_created_instance_is_not_client_owned() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal part = Instance.new(\"Part\")\n\
                 \tpart.Position = Vector3.new(amount, 0, 0)\n\
                 \tpart:Destroy()\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn a_child_of_a_client_instance_stays_client_owned() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, target)\n\
                 \tlocal humanoid = target:FindFirstChildWhichIsA(\"Humanoid\")\n\
                 \thumanoid:TakeDamage(10)\n\
                 end)"
            ),
            1
        );
    }
}
