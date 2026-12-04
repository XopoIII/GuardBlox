//! `GB118`: a server instance selected by a client key is destroyed.
//!
//! A client key that selects a server-owned instance does not make the instance
//! client-owned: `checkpoints:FindFirstChild(area)` still returns server data. But the
//! client did choose *which* object. When that object is destroyed without an ownership
//! check, a client can delete another player's item or an arbitrary map object.
//!
//! This is the provenance half of `GB109`: the lookup result carries
//! `Tags::CLIENT_SELECTED`, and this rule consumes it at a destructive call. It is opt-in
//! until it is measured on a real corpus, and it deliberately does not treat a selected
//! object's properties as client-controlled.

use std::collections::BTreeMap;

use guardblox_core::{Finding, Severity, SourceFile, Span};
use guardblox_syntax::full_moon::ast::{
    Call, FunctionArgs, FunctionCall, Index, Prefix, Stmt, Suffix,
};
use guardblox_syntax::full_moon::node::Node as _;
use guardblox_taint::{Binding, Cfg, Node, State, Tags, TaintValue, condition, handlers, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB118",
    name: "client-selected-instance-destroyed",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a server instance selected by a client key is destroyed without an ownership check",
    default_enabled: false,
};

/// Ownership markers that turn a destructive call into a legitimate one.
const SANITIZERS: &[&str] = &[
    "owner",
    "isdescendantof",
    "getownership",
    "belongsto",
    "backpack",
];

/// Reports a client-selected server instance that reaches `Destroy`, `Remove` or
/// `ClearAllChildren` without an ownership condition.
pub struct Gb118;

impl Rule for Gb118 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let sanitizers: Vec<String> = SANITIZERS.iter().map(|name| (*name).to_owned()).collect();
        let mut out: Vec<Finding> = Vec::new();

        for handler in handlers(&ctx.parsed.ast) {
            if crate::guard::has_ownership_check(&handler.body, &sanitizers) {
                continue;
            }

            let cfg = Cfg::build(handler.body.block());
            let states = cfg.analyze(handler.initial_state());

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state else {
                    continue;
                };
                let Some(item) = report(ctx, cfg.node(id), state) else {
                    continue;
                };
                if out.iter().any(|known| known.span == item.span) {
                    continue;
                }
                out.push(item);
            }
        }

        out
    }
}

/// Follow a handler into a local or required function and check the sink there.
#[must_use]
pub fn check_project(
    project: &guardblox_core::Project,
    sources: &[(SourceFile, guardblox_syntax::LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    let sanitizers: Vec<String> = SANITIZERS.iter().map(|name| (*name).to_owned()).collect();
    let mut out = crate::flow::run(project, sources, project_sink, Some(&sanitizers));
    out.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
    });
    out.dedup_by(|left, right| left.path == right.path && left.span == right.span);
    out
}

fn project_sink(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State, guarded: bool) -> Vec<Finding> {
    if guarded {
        return Vec::new();
    }
    report(ctx, node, state).into_iter().collect()
}

fn report(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State) -> Option<Finding> {
    let Node::Stmt(Stmt::FunctionCall(call)) = node else {
        return None;
    };
    let (span, label) = destroy_sink(call, state)?;

    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "the client-selected server instance '{label}' is destroyed \
                 without an ownership check"
            ),
            Some(
                "Check that the instance belongs to the player before acting: \
                 `item.Owner.Value == player`, \
                 `item:IsDescendantOf(player.Backpack)`, or an equivalent \
                 server-side check."
                    .to_owned(),
            ),
        ),
        "A client can send any key, so it can select and destroy another \
         player's item or a map object instead of the one it claims.",
        "Select the instance from server state, or verify its owner against \
         the player before destroying it.",
    ))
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

fn destroy_sink(call: &FunctionCall, state: &State) -> Option<(Span, String)> {
    let mut binding = match call.prefix() {
        Prefix::Name(token) => Binding::new(token.token().to_string()),
        Prefix::Expression(expression) => condition::binding_of(expression)?,
        _ => return None,
    };
    let mut value = state.get(&binding);
    let mut label = binding.as_str().to_owned();

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                binding = binding.field(name.token().to_string().as_str());
                value = state.get(&binding);
                binding.as_str().clone_into(&mut label);
            }
            Suffix::Call(Call::MethodCall(method)) => {
                let name = method.name().token().to_string();
                if is_lookup(&name) {
                    let key = arguments_value(method.args(), state);
                    value = if value.is_tainted() {
                        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
                    } else if key {
                        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
                    } else {
                        TaintValue::CLEAN
                    };
                    "the lookup result".clone_into(&mut label);
                } else if is_destroy(&name) {
                    if value.tags.contains(Tags::CLIENT_SELECTED) {
                        return Some((span_of(call)?, label));
                    }
                    return None;
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }

    None
}

fn is_lookup(name: &str) -> bool {
    matches!(
        name,
        "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstChildWhichIsA"
    )
}

fn is_destroy(name: &str) -> bool {
    matches!(name, "Destroy" | "Remove" | "ClearAllChildren")
}

fn arguments_value(arguments: &FunctionArgs, state: &State) -> bool {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return false;
    };
    arguments
        .iter()
        .any(|argument| transfer::expression(argument, state).is_tainted())
}

fn span_of(call: &FunctionCall) -> Option<Span> {
    Some(Span::new(
        call.start_position()?.bytes(),
        call.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use guardblox_core::{FileKind, RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

    use super::Gb118;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Items.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Items.server.luau".into(),
            instance_path: "ServerScriptService/Items".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb118.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_client_selected_server_item() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, id)\n\
                 \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_an_inline_lookup_chain() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, id)\n\
                 \tServerStorage.Items:FindFirstChild(id):Destroy()\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_when_the_item_is_owned() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, id)\n\
                 \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
                 \tif item.Owner.Value ~= player then return end\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn stays_quiet_on_a_client_owned_instance() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, item)\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn stays_quiet_on_a_constant_lookup() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal item = ServerStorage.Items:FindFirstChild(\"Sword\")\n\
                 \titem:Destroy()\n\
                 end)"
            ),
            0
        );
    }
}
