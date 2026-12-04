//! Event extraction for `GB113`.
//!
//! The CFG walk turns each node into a small ordered list of reads, writes, yields and
//! locks. Keeping this separate from the rule surface makes the state machine small
//! enough to read on its own.

use std::collections::{BTreeSet, HashSet};

use guardblox_core::{Finding, Span};
use guardblox_syntax::full_moon::ast::{
    Block, Call, Expression, FunctionArgs, FunctionCall, Prefix, Stmt, Suffix, Var,
};
use guardblox_syntax::full_moon::node::Node as NodeTrait;
use guardblox_taint::{Cfg, Node, NodeId, condition};

use super::META;
use crate::{FileCtx, finding, with_remediation};

/// Run the race walk over one function body.
pub(super) fn analyze_body(block: &Block, ctx: &FileCtx<'_>, locked: bool, out: &mut Vec<Finding>) {
    let cfg = Cfg::build(block);
    let mut seen = HashSet::new();
    let state = Race {
        locked,
        ..Race::default()
    };
    walk(&cfg, cfg.entry(), state, ctx, out, &mut seen);
}

/// Whether a write path is open, and whether a lock was taken before the yield.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
struct Race {
    reads: BTreeSet<String>,
    yielded: BTreeSet<String>,
    rechecked: BTreeSet<String>,
    open: bool,
    locked: bool,
}

/// One event in a node's evaluation order.
#[derive(Debug, Clone)]
enum Event {
    Read(String),
    Write(String),
    Recheck(String),
    Yield,
    Lock,
}

fn walk(
    cfg: &Cfg<'_>,
    node: NodeId,
    mut state: Race,
    ctx: &FileCtx<'_>,
    out: &mut Vec<Finding>,
    seen: &mut HashSet<(NodeId, Race)>,
) {
    if !seen.insert((node, state.clone())) {
        return;
    }

    for event in events(cfg.node(node)) {
        match event {
            Event::Read(base) => {
                state.reads.insert(base);
            }
            Event::Yield => {
                if !state.locked && !state.reads.is_empty() {
                    state.yielded.extend(state.reads.iter().cloned());
                    state.open = true;
                }
            }
            Event::Lock => state.locked = true,
            Event::Recheck(base) => {
                state.rechecked.insert(base.clone());
                state.yielded.remove(&base);
            }
            Event::Write(base) => {
                if state.open
                    && state.yielded.contains(&base)
                    && let Some(span) = node_span(cfg.node(node))
                    && !out.iter().any(|known: &Finding| known.span == span)
                {
                    out.push(with_remediation(
                        finding(
                            &META,
                            ctx,
                            span,
                            format!(
                                "the handler reads '{base}', yields, then writes it again \
                                 without a lock"
                            ),
                            Some(
                                "Another request can pass the same read before the first \
                                 write returns. Take a per-player lock before the yield, or \
                                 make the update atomic (for example `UpdateAsync` on the \
                                 server-owned value)."
                                    .to_owned(),
                            ),
                        ),
                        "Two requests pass the same balance check before the first write \
                         lands, so both grants are applied.",
                        "Take a per-player lock before the read and release it after the write, \
                         or make the state change atomic on the server.",
                    ));
                }
            }
        }
    }

    for edge in cfg.graph().edges(node) {
        walk(cfg, edge.to, state.clone(), ctx, out, seen);
    }
}

fn events(node: &Node<'_>) -> Vec<Event> {
    let mut out = Vec::new();
    match node {
        Node::Condition(expression) => {
            expression_events(expression, &mut out);
            recheck_event(expression, &mut out);
        }
        Node::Stmt(Stmt::LocalAssignment(statement)) => {
            for expression in statement.expressions() {
                expression_events(expression, &mut out);
            }
        }
        Node::Stmt(Stmt::Assignment(statement)) => {
            for expression in statement.expressions() {
                expression_events(expression, &mut out);
            }
            for variable in statement.variables() {
                if let Some(base) = var_base(variable) {
                    out.push(Event::Write(base));
                }
                if is_lock_var(variable) {
                    out.push(Event::Lock);
                }
            }
        }
        Node::Stmt(Stmt::CompoundAssignment(statement)) => {
            let base = var_base(statement.lhs());
            if let Some(base) = &base {
                out.push(Event::Read(base.clone()));
            }
            expression_events(statement.rhs(), &mut out);
            if let Some(base) = base {
                out.push(Event::Write(base));
            }
        }
        Node::Stmt(Stmt::FunctionCall(call)) => call_events(call, &mut out),
        Node::Last(guardblox_syntax::full_moon::ast::LastStmt::Return(statement)) => {
            for expression in statement.returns() {
                expression_events(expression, &mut out);
            }
        }
        _ => {}
    }
    out
}

fn recheck_event(expression: &Expression, out: &mut Vec<Event>) {
    let Expression::BinaryOperator { lhs, binop, rhs } = expression else {
        return;
    };
    if !matches!(
        binop,
        guardblox_syntax::full_moon::ast::BinOp::TwoEqual(_)
            | guardblox_syntax::full_moon::ast::BinOp::TildeEqual(_)
    ) {
        return;
    }
    for (left, right) in [(lhs.as_ref(), rhs.as_ref()), (rhs.as_ref(), lhs.as_ref())] {
        let Some(binding) = condition::binding_of(left) else {
            continue;
        };
        let Some(base) = state_base(&binding) else {
            continue;
        };
        if fresh_lookup(right) {
            out.push(Event::Recheck(base));
        }
    }
}

fn fresh_lookup(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(call) => last_method(call)
            .is_some_and(|name| matches!(name.as_str(), "get" | "Get" | "GetAsync")),
        Expression::Var(Var::Expression(variable)) => variable
            .suffixes()
            .any(|suffix| matches!(suffix, Suffix::Index(_))),
        Expression::Parentheses { expression, .. } => fresh_lookup(expression),
        _ => false,
    }
}

fn expression_events(expression: &Expression, out: &mut Vec<Event>) {
    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => {
            expression_events(expression, out);
        }
        Expression::UnaryOperator { expression, .. } => expression_events(expression, out),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            expression_events(lhs, out);
            expression_events(rhs, out);
        }
        Expression::Var(variable) => {
            if let Some(base) = var_base(variable) {
                out.push(Event::Read(base));
            }
        }
        Expression::FunctionCall(call) => call_events(call, out),
        Expression::IfExpression(expression) => {
            expression_events(expression.condition(), out);
            expression_events(expression.if_expression(), out);
            if let Some(branches) = expression.else_if_expressions() {
                for branch in branches {
                    expression_events(branch.expression(), out);
                }
            }
            expression_events(expression.else_expression(), out);
        }
        Expression::TableConstructor(table) => {
            for field in table.fields() {
                match field {
                    guardblox_syntax::full_moon::ast::Field::NameKey { value, .. }
                    | guardblox_syntax::full_moon::ast::Field::ExpressionKey { value, .. } => {
                        expression_events(value, out);
                    }
                    guardblox_syntax::full_moon::ast::Field::NoKey(value) => {
                        expression_events(value, out);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn call_events(call: &FunctionCall, out: &mut Vec<Event>) {
    for suffix in call.suffixes() {
        if let Suffix::Call(Call::MethodCall(method)) = suffix {
            for argument in argument_values(method.args()) {
                expression_events(argument, out);
            }
        }
        if let Suffix::Call(Call::AnonymousCall(arguments)) = suffix {
            for argument in argument_values(arguments) {
                expression_events(argument, out);
            }
        }
    }
    if condition::call_path(call)
        .last()
        .is_some_and(|name| matches!(name.as_str(), "pcall" | "xpcall"))
    {
        let arguments: Vec<&Expression> = call
            .suffixes()
            .filter_map(|suffix| match suffix {
                Suffix::Call(Call::AnonymousCall(arguments)) => Some(argument_values(arguments)),
                Suffix::Call(Call::MethodCall(method)) => Some(argument_values(method.args())),
                _ => None,
            })
            .flatten()
            .collect();
        for argument in arguments {
            if let Expression::Function(function) = argument {
                linear_events(function.body().block(), out);
            }
        }
    }

    if is_yield_call(call) {
        out.push(Event::Yield);
    }
    if is_lock_call(call) {
        out.push(Event::Lock);
    }
}

fn linear_events(block: &Block, out: &mut Vec<Event>) {
    for statement in block.stmts() {
        out.extend(events(&Node::Stmt(statement)));
    }
    if let Some(last) = block.last_stmt() {
        out.extend(events(&Node::Last(last)));
    }
}

fn argument_values(arguments: &FunctionArgs) -> Vec<&Expression> {
    match arguments {
        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().collect(),
        _ => Vec::new(),
    }
}

fn is_yield_call(call: &FunctionCall) -> bool {
    let path = condition::call_path(call);
    if matches!(
        path.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["task", "wait"] | ["wait"]
    ) {
        return true;
    }

    let method = last_method(call);
    matches!(
        method.as_deref(),
        Some(
            "GetAsync"
                | "SetAsync"
                | "UpdateAsync"
                | "RemoveAsync"
                | "IncrementAsync"
                | "PostAsync"
                | "RequestAsync"
                | "GetProductInfo"
                | "UserOwnsGamePassAsync"
                | "FilterStringAsync"
                | "GetNonChatStringForBroadcastAsync"
                | "InvokeClient"
                | "Wait"
        )
    ) || path
        .last()
        .is_some_and(|name| matches!(name.as_str(), "wait" | "Wait"))
}

fn is_lock_call(call: &FunctionCall) -> bool {
    if last_method(call)
        .as_deref()
        .is_some_and(|name| matches!(name, "Lock" | "Acquire" | "TryLock" | "LockAsync"))
    {
        return true;
    }

    last_method(call).as_deref() == Some("SetAttribute")
        && call.suffixes().any(|suffix| {
            let Suffix::Call(Call::MethodCall(method)) = suffix else {
                return false;
            };
            argument_values(method.args())
                .first()
                .is_some_and(|argument| {
                    let text = argument.to_string().to_ascii_lowercase();
                    text.contains("lock") || text.contains("busy") || text.contains("transaction")
                })
        })
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes()
        .filter_map(|suffix| match suffix {
            Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
            _ => None,
        })
        .last()
}

fn var_base(variable: &Var) -> Option<String> {
    if let Some(binding) = condition::binding_of_var(variable) {
        return state_base(&binding);
    }

    let Var::Expression(variable) = variable else {
        return None;
    };
    let Prefix::Name(token) = variable.prefix() else {
        return None;
    };
    if !variable
        .suffixes()
        .any(|suffix| matches!(suffix, Suffix::Index(_)))
    {
        return None;
    }
    let name = token.token().to_string();
    state_base(&guardblox_taint::Binding::new(name))
}

fn state_base(binding: &guardblox_taint::Binding) -> Option<String> {
    let path = binding.as_str();
    let mut parts = path.split('.');
    let first = parts.next()?;
    let second = parts.next();

    let base = match (first, second) {
        ("player", Some(second)) if is_player_state(second) => format!("player.{second}"),
        ("profile", Some("Data")) => "profile.Data".to_owned(),
        (first, _) if is_root(first) => first.to_owned(),
        _ => return None,
    };
    Some(base)
}

fn is_root(name: &str) -> bool {
    matches!(
        name,
        "profile"
            | "data"
            | "stats"
            | "state"
            | "store"
            | "save"
            | "saved"
            | "inventory"
            | "balance"
            | "wallet"
            | "account"
            | "cache"
            | "leaderstats"
            | "session"
            | "record"
    )
}

fn is_player_state(name: &str) -> bool {
    matches!(
        name,
        "leaderstats" | "Inventory" | "Data" | "Profile" | "stats" | "Wallet"
    )
}

fn is_lock_var(variable: &Var) -> bool {
    let text = variable.to_string().to_ascii_lowercase();
    ["lock", "busy", "mutex", "active", "transaction", "debounce"]
        .iter()
        .any(|word| text.contains(word))
}

fn node_span(node: &Node<'_>) -> Option<Span> {
    match node {
        Node::Stmt(statement) => span_of(*statement),
        Node::Last(statement) => span_of(*statement),
        Node::Condition(expression) => span_of(*expression),
        Node::Entry | Node::Exit | Node::ClearVars(_) => None,
    }
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    let start = node.start_position()?.bytes();
    let end = node.end_position()?.bytes();
    Some(Span::new(start, end))
}
