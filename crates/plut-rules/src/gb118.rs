//! `GB118`: a server instance selected by a client key is destroyed or unparented.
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

use plut_core::{Finding, Severity, SourceFile, Span};
use plut_syntax::full_moon::ast::{
    Assignment, Call, FunctionArgs, FunctionCall, Index, Prefix, Stmt, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{
    Binding, Cfg, Node, Sanitizer, State, Tags, TaintValue, condition, handlers, transfer,
};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB118",
    name: "client-selected-instance-destroyed",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a server instance selected by a client key is destroyed or unparented without an ownership check",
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
        let body_sanitizers = without_owner(&sanitizers);
        let mut out: Vec<Finding> = Vec::new();

        for handler in handlers(&ctx.parsed.ast) {
            if crate::guard::has_ownership_check(&handler.body, &body_sanitizers) {
                continue;
            }

            let player = handler.player.clone().map(Binding::new);
            let cfg = Cfg::build_with_player(handler.body.block(), player);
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
    project: &plut_core::Project,
    sources: &[(SourceFile, plut_syntax::LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    let sanitizers: Vec<String> = SANITIZERS.iter().map(|name| (*name).to_owned()).collect();
    let mut out = crate::flow::run(project, sources, project_sink, Some(&sanitizers), true);
    out.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
    });
    out.dedup_by(|left, right| left.path == right.path && left.span == right.span);
    out
}

/// The body-level guard list without `owner`: ownership is checked per sink through the
/// CFG fact, so a check after the sink does not suppress it.
fn without_owner(sanitizers: &[String]) -> Vec<String> {
    sanitizers
        .iter()
        .filter(|name| !name.eq_ignore_ascii_case("owner"))
        .cloned()
        .collect()
}

fn project_sink(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State, guarded: bool) -> Vec<Finding> {
    if guarded {
        return Vec::new();
    }
    report(ctx, node, state).into_iter().collect()
}

fn report(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State) -> Option<Finding> {
    match node {
        Node::Stmt(Stmt::FunctionCall(call)) => {
            let (span, label) = destroy_sink(call, state)?;
            Some(build(ctx, span, &label, "destroyed"))
        }
        Node::Stmt(Stmt::Assignment(assignment)) => {
            let (span, label) = unparent_sink(assignment, state)?;
            Some(build(ctx, span, &label, "unparented"))
        }
        _ => None,
    }
}

fn build(ctx: &FileCtx<'_>, span: Span, label: &str, action: &str) -> Finding {
    with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "the client-selected server instance '{label}' is {action} \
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
    )
}

fn unparent_sink(assignment: &Assignment, state: &State) -> Option<(Span, String)> {
    for (variable, value) in assignment
        .variables()
        .iter()
        .zip(assignment.expressions().iter())
    {
        if value.to_string().trim() != "nil" {
            continue;
        }
        let Var::Expression(expression) = variable else {
            continue;
        };
        let suffixes: Vec<&Suffix> = expression.suffixes().collect();
        let Some(Suffix::Index(Index::Dot { name, .. })) = suffixes.last().copied() else {
            continue;
        };
        if name.token().to_string() != "Parent" {
            continue;
        }
        let Prefix::Name(token) = expression.prefix() else {
            continue;
        };
        let mut binding = Binding::new(token.token().to_string());
        let mut receiver = value_of(&binding, state);
        for suffix in &suffixes[..suffixes.len() - 1] {
            match suffix {
                Suffix::Index(Index::Dot { name, .. }) => {
                    binding = binding.field(name.token().to_string().as_str());
                    receiver = value_of(&binding, state);
                }
                Suffix::Index(Index::Brackets { expression, .. }) => {
                    let key = transfer::expression(expression, state);
                    receiver = transfer::index(receiver, key);
                }
                Suffix::Call(Call::MethodCall(method)) => {
                    let name = method.name().token().to_string();
                    if is_lookup(&name) {
                        receiver =
                            transfer::lookup(receiver, arguments_taint(method.args(), state));
                    } else if matches!(name.as_str(), "GetChildren" | "GetDescendants") {
                        receiver = transfer::children(receiver);
                    } else {
                        return None;
                    }
                }
                _ => {}
            }
        }
        // A local such as `local item = Items[id]` carries the selection on its own
        // binding; an inline `Items[id].Parent` carries it on the indexed key.
        if receiver.tags.contains(Tags::CLIENT_SELECTED)
            && !state.is_sanitized(&binding, Sanitizer::Owner)
        {
            return Some((span_of_node(variable)?, binding.as_str().to_owned()));
        }
    }
    None
}

/// The value of a binding, with `SELF_OWNED` added for the player's own paths.
fn value_of(binding: &Binding, state: &State) -> TaintValue {
    let value = state.get(binding);
    if state.self_owned(binding) {
        TaintValue {
            level: value.level,
            tags: value.tags.union(Tags::SELF_OWNED),
        }
    } else {
        value
    }
}

fn arguments_taint(arguments: &FunctionArgs, state: &State) -> TaintValue {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return TaintValue::CLEAN;
    };
    arguments.iter().fold(TaintValue::CLEAN, |value, argument| {
        value.join(transfer::expression(argument, state))
    })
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
    let mut value = value_of(&binding, state);
    let mut label = binding.as_str().to_owned();

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                binding = binding.field(name.token().to_string().as_str());
                value = value_of(&binding, state);
                binding.as_str().clone_into(&mut label);
            }
            Suffix::Index(Index::Brackets {
                expression: key_expression,
                ..
            }) => {
                let key = transfer::expression(key_expression, state);
                value = transfer::index(value, key);
                if value.tags.contains(Tags::CLIENT_SELECTED) {
                    "the selected item".clone_into(&mut label);
                } else {
                    "the child".clone_into(&mut label);
                }
            }
            Suffix::Call(Call::MethodCall(method)) => {
                let name = method.name().token().to_string();
                if is_lookup(&name) {
                    value = transfer::lookup(value, arguments_taint(method.args(), state));
                    "the lookup result".clone_into(&mut label);
                } else if matches!(name.as_str(), "GetChildren" | "GetDescendants") {
                    value = transfer::children(value);
                    "the child list".clone_into(&mut label);
                } else if is_destroy(&name) {
                    if value.tags.contains(Tags::CLIENT_SELECTED)
                        && !state.is_sanitized(&binding, Sanitizer::Owner)
                    {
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
        "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstChildWhichIsA" | "WaitForChild"
    )
}

fn is_destroy(name: &str) -> bool {
    matches!(name, "Destroy" | "Remove" | "ClearAllChildren")
}

fn span_of(call: &FunctionCall) -> Option<Span> {
    span_of_node(call)
}

fn span_of_node(node: &impl NodeTrait) -> Option<Span> {
    Some(Span::new(
        node.start_position()?.bytes(),
        node.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests;
