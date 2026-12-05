//! Luau transfer functions for the taint state.
//!
//! The transfer is deliberately small and field-sensitive only through dotted
//! paths. It models the parts that matter for the trust boundary: assignment,
//! arithmetic and concatenation, tables, `and`/`or`, and the known
//! sanitizer/predicate calls. Unknown calls are joined conservatively as
//! `Maybe`, so a helper cannot silently hide a client value.

use plut_syntax::full_moon::ast::{
    BinOp, Call, CompoundOp, Expression, Field, FunctionArgs, Index, LastStmt, Stmt, Suffix,
    TableConstructor, UnOp, Var,
};

use crate::condition;
use crate::lattice::{Taint, TaintValue};
use crate::state::{Binding, State};
use crate::tags::Tags;

/// Apply one regular statement.
pub fn statement(statement: &Stmt, state: &mut State) {
    match statement {
        Stmt::LocalAssignment(statement) => {
            assign_names(
                statement.names().iter(),
                statement.expressions().iter(),
                state,
            );
        }
        Stmt::ConstAssignment(statement) => {
            assign_names(
                statement.names().iter(),
                statement.expressions().iter(),
                state,
            );
        }
        Stmt::Assignment(statement) => {
            let expressions: Vec<&Expression> = statement.expressions().iter().collect();
            for (index, variable) in statement.variables().iter().enumerate() {
                let Some(binding) = condition::binding_of_var(variable) else {
                    continue;
                };
                assign_expression(&binding, expressions.get(index).copied(), state);
            }
        }
        Stmt::CompoundAssignment(statement) => {
            let Some(binding) = condition::binding_of_var(statement.lhs()) else {
                return;
            };
            let current = state.get(&binding);
            let right = expression(statement.rhs(), state);
            state.assign(
                &binding,
                compound(current, right, statement.compound_operator()),
            );
        }
        Stmt::FunctionCall(call) => {
            let _ = call_value(call, state);
        }
        _ => {}
    }
}

/// Apply one final statement. Only `return` has an expression to evaluate.
pub fn last(statement: &LastStmt, state: &mut State) {
    if let LastStmt::Return(statement) = statement {
        for item in statement.returns() {
            let _ = expression(item, state);
        }
    }
}

fn assign_names<'a>(
    names: impl Iterator<Item = &'a plut_syntax::full_moon::tokenizer::TokenReference>,
    values: impl Iterator<Item = &'a Expression>,
    state: &mut State,
) {
    let expressions: Vec<&Expression> = values.collect();

    for (index, name) in names.enumerate() {
        let binding = Binding::new(name.token().to_string());
        assign_expression(&binding, expressions.get(index).copied(), state);
    }
}

fn assign_expression(target: &Binding, source_expr: Option<&Expression>, state: &mut State) {
    let value = source_expr.map_or(TaintValue::CLEAN, |item| expression(item, state));
    state.assign(target, value);

    if let Some(source) = source_expr.and_then(condition::binding_of) {
        state.copy_sanitizers(&source, target);
    }
}

fn compound(left: TaintValue, right: TaintValue, operator: &CompoundOp) -> TaintValue {
    let joined = join_payload(left, right);
    match operator {
        CompoundOp::TwoDotsEqual(_) => retag(joined, Tags::STRING),
        CompoundOp::PlusEqual(_)
        | CompoundOp::MinusEqual(_)
        | CompoundOp::StarEqual(_)
        | CompoundOp::SlashEqual(_)
        | CompoundOp::CaretEqual(_)
        | CompoundOp::DoubleSlashEqual(_)
        | CompoundOp::PercentEqual(_) => retag(joined, Tags::NUMBER),
        _ => joined,
    }
}

/// Evaluate one expression against the current state.
pub fn expression(input: &Expression, state: &State) -> TaintValue {
    match input {
        Expression::Parentheses {
            expression: inner, ..
        }
        | Expression::TypeAssertion {
            expression: inner, ..
        } => expression(inner, state),
        Expression::Var(variable) => variable_value(variable, state),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            binary(expression(lhs, state), binop, expression(rhs, state))
        }
        Expression::UnaryOperator {
            unop,
            expression: inner,
        } => unary(unop, expression(inner, state)),
        Expression::FunctionCall(call) => call_value(call, state),
        Expression::IfExpression(if_expression) => if_value(if_expression, state),
        Expression::TableConstructor(table) => table_value(table, state),
        _ => TaintValue::CLEAN,
    }
}

fn variable_value(variable: &Var, state: &State) -> TaintValue {
    if let Some(binding) = condition::binding_of_var(variable) {
        let value = state.get(&binding);
        if state.self_owned(&binding) {
            return add_tag(value, Tags::SELF);
        }
        return value;
    }

    let Var::Expression(variable) = variable else {
        return TaintValue::CLEAN;
    };

    let mut value = match variable.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            state.get(&Binding::new(token.token().to_string()))
        }
        plut_syntax::full_moon::ast::Prefix::Expression(inner) => expression(inner, state),
        _ => TaintValue::CLEAN,
    };

    for suffix in variable.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => {
                value = join_with(value, arguments_value(args, state));
            }
            Suffix::Call(Call::MethodCall(call)) => {
                let name = call.name().token().to_string();

                if matches!(
                    name.as_str(),
                    "FindFirstChild"
                        | "FindFirstChildOfClass"
                        | "FindFirstChildWhichIsA"
                        | "WaitForChild"
                ) {
                    // A lookup on a server-owned object returns server data even when the
                    // key came from the client. A lookup on a client-owned object returns
                    // a child whose identity the client chose.
                    let key = arguments_value(call.args(), state);
                    value = lookup(value, key);
                } else if matches!(name.as_str(), "GetChildren" | "GetDescendants") {
                    value = children(value);
                } else if name == "Clone" {
                    // The server made a new instance; its identity is not client-chosen.
                    value = TaintValue::tainted(Tags::INSTANCE);
                } else {
                    value = join_with(value, arguments_value(call.args(), state));
                }
            }
            Suffix::Index(Index::Brackets {
                expression: key_expression,
                ..
            }) => {
                let key = expression(key_expression, state);
                value = index(value, key);
            }
            _ => {}
        }
    }
    value
}

/// A child lookup: `FindFirstChild`, `WaitForChild`, and their variants.
///
/// A lookup on a player-owned container stays player-owned: the client can pick one of
/// the player's own children, never another player's. A lookup on a shared server
/// container with a client key is the selected-instance case.
#[must_use]
pub fn lookup(receiver: TaintValue, key: TaintValue) -> TaintValue {
    if receiver.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else if receiver.is_tainted() {
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
    } else if key.is_tainted() {
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
    } else if key.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else {
        TaintValue::CLEAN
    }
}

/// A child list: `GetChildren` or `GetDescendants`.
#[must_use]
pub fn children(receiver: TaintValue) -> TaintValue {
    if receiver.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::TABLE | Tags::SELF)
    } else if receiver.tags.contains(Tags::CLIENT_OWNED) {
        TaintValue::tainted(Tags::INSTANCE | Tags::TABLE | Tags::CLIENT_OWNED)
    } else {
        TaintValue::maybe(Tags::INSTANCE | Tags::TABLE | Tags::SERVER_CHILDREN)
    }
}

/// An index into a table or a child list.
#[must_use]
pub fn index(receiver: TaintValue, key: TaintValue) -> TaintValue {
    if receiver.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else if receiver.tags.contains(Tags::CLIENT_OWNED) {
        // The table itself is client-owned, so its element is `GB111` territory, not a
        // server instance the client selected.
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
    } else if key.is_tainted() {
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
    } else if key.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else if receiver.tags.contains(Tags::SERVER_CHILDREN) {
        TaintValue::tainted(Tags::INSTANCE)
    } else {
        TaintValue::CLEAN
    }
}

fn add_tag(value: TaintValue, tag: Tags) -> TaintValue {
    TaintValue {
        level: value.level,
        tags: value.tags.union(tag),
    }
}

fn binary(left: TaintValue, operator: &BinOp, right: TaintValue) -> TaintValue {
    match operator {
        BinOp::TwoDots(_) => retag(join_payload(left, right), Tags::STRING),
        BinOp::TwoEqual(_)
        | BinOp::TildeEqual(_)
        | BinOp::LessThan(_)
        | BinOp::LessThanEqual(_)
        | BinOp::GreaterThan(_)
        | BinOp::GreaterThanEqual(_) => TaintValue::CLEAN,
        BinOp::Plus(_)
        | BinOp::Minus(_)
        | BinOp::Star(_)
        | BinOp::Slash(_)
        | BinOp::DoubleSlash(_)
        | BinOp::Percent(_)
        | BinOp::Caret(_) => retag(join_payload(left, right), Tags::NUMBER),
        _ => join_payload(left, right),
    }
}

fn unary(operator: &UnOp, value: TaintValue) -> TaintValue {
    match operator {
        UnOp::Hash(_) | UnOp::Minus(_) => retag(value, Tags::NUMBER),
        UnOp::Not(_) => TaintValue::CLEAN,
        _ => value,
    }
}

fn call_value(call: &plut_syntax::full_moon::ast::FunctionCall, state: &State) -> TaintValue {
    let path = condition::call_path(call);
    let arguments = arguments_value_from_call(call, state);

    if path_eq(&path, &["typeof"]) || path_eq(&path, &["type"]) || path_eq(&path, &["utf8", "len"])
    {
        return TaintValue::CLEAN;
    }
    if path_eq(&path, &["tostring"]) || path_eq(&path, &["string", "format"]) {
        return retag(arguments, Tags::STRING);
    }
    if path_eq(&path, &["tonumber"]) {
        return retag(arguments, Tags::NUMBER);
    }
    if path_eq(&path, &["math", "abs"])
        || path_eq(&path, &["math", "floor"])
        || path_eq(&path, &["math", "ceil"])
        || path_eq(&path, &["math", "round"])
        || path_eq(&path, &["math", "clamp"])
    {
        return retag(arguments, Tags::NUMBER);
    }

    // A helper called with the player (or a key under the player) returns a value
    // about that player: `Plots.get(player)`, `Vehicles.getVehicle(player)`,
    // `Players:GetPlayerByUserId(player.UserId)`. A helper called with a client id
    // (`Plots.getById(plotId)`) does not.
    if call_has_self_argument(call, state) {
        return TaintValue::tagged(Tags::INSTANCE | Tags::SELF);
    }

    // A resolved helper that returns a client-selected value makes its call site
    // selected too: `local item = getItem(id); item:Destroy()`. The summary is only
    // applied when the call carries tainted data, so a constant call stays clean.
    if arguments.is_tainted()
        && let Some(summary) = call_key(call).and_then(|name| state.summary(&name))
    {
        return summary;
    }

    // An unknown call is not a proof of sanitization. Keep its result as
    // `Maybe` so a rule can decide whether the call is a known helper. A clean
    // ownership tag is preserved: it is a fact about the receiver, not taint.
    if arguments.tags.contains(Tags::SELF_OWNED_MUST) {
        arguments
    } else {
        maybe_payload(arguments)
    }
}

fn call_key(call: &plut_syntax::full_moon::ast::FunctionCall) -> Option<String> {
    if let Some(method) = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    }) {
        return Some(method);
    }
    condition::call_path(call).last().cloned()
}

fn call_has_self_argument(call: &plut_syntax::full_moon::ast::FunctionCall, state: &State) -> bool {
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
        _ => None,
    });
    let Some(plut_syntax::full_moon::ast::FunctionArgs::Parentheses { arguments, .. }) = arguments
    else {
        return false;
    };
    arguments.first().is_some_and(|argument| {
        expression(argument.value(), state)
            .tags
            .contains(Tags::SELF_OWNED_MUST)
    })
}

fn if_value(input: &plut_syntax::full_moon::ast::luau::IfExpression, state: &State) -> TaintValue {
    let mut value = expression(input.if_expression(), state);
    if let Some(branches) = input.else_if_expressions() {
        for branch in branches {
            value = value.join(expression(branch.expression(), state));
        }
    }
    value.join(expression(input.else_expression(), state))
}

fn table_value(table: &TableConstructor, state: &State) -> TaintValue {
    let mut value = TaintValue::CLEAN;
    for field in table.fields() {
        let field_value = match field {
            Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                expression(value, state)
            }
            Field::NoKey(value) => expression(value, state),
            _ => TaintValue::CLEAN,
        };
        value = value.join(field_value);
    }
    with_tag(value, Tags::TABLE)
}

fn arguments_value_from_call(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    state: &State,
) -> TaintValue {
    let mut value = match call.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            state.get(&Binding::new(token.token().to_string()))
        }
        plut_syntax::full_moon::ast::Prefix::Expression(inner) => expression(inner, state),
        _ => TaintValue::CLEAN,
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => {
                value = join_with(value, arguments_value(args, state));
            }
            Suffix::Call(Call::MethodCall(call)) => {
                let name = call.name().token().to_string();

                if matches!(
                    name.as_str(),
                    "FindFirstChild"
                        | "FindFirstChildOfClass"
                        | "FindFirstChildWhichIsA"
                        | "WaitForChild"
                ) {
                    // A lookup on a server-owned object returns server data even when the
                    // key came from the client. A lookup on a client-owned object returns
                    // a child whose identity the client chose.
                    let key = arguments_value(call.args(), state);
                    value = lookup(value, key);
                } else if matches!(name.as_str(), "GetChildren" | "GetDescendants") {
                    value = children(value);
                } else if name == "Clone" {
                    // The server made a new instance; its identity is not client-chosen.
                    value = TaintValue::tainted(Tags::INSTANCE);
                } else {
                    value = join_with(value, arguments_value(call.args(), state));
                }
            }
            _ => {}
        }
    }
    value
}

/// The joined value of a call's arguments. The fold starts at the first argument, not at
/// `Clean`: joining `Clean` drops a `SELF_OWNED_MUST` fact that a lookup key needs.
#[must_use]
pub fn arguments_value(arguments: &FunctionArgs, state: &State) -> TaintValue {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return TaintValue::CLEAN;
    };
    let mut values = arguments.iter();
    let Some(first) = values.next() else {
        return TaintValue::CLEAN;
    };
    let mut value = expression(first, state);
    for argument in values {
        value = value.join(expression(argument, state));
    }
    value
}

fn join_payload(left: TaintValue, right: TaintValue) -> TaintValue {
    TaintValue {
        level: left.level.join(right.level),
        tags: left.tags.join(right.tags),
    }
}

fn join_with(left: TaintValue, right: TaintValue) -> TaintValue {
    join_payload(left, right)
}

fn with_tag(value: TaintValue, tag: Tags) -> TaintValue {
    if !value.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: value.level,
        tags: value.tags.union(tag),
    }
}

fn path_eq(path: &[String], expected: &[&str]) -> bool {
    path.iter().map(String::as_str).eq(expected.iter().copied())
}

fn retag(value: TaintValue, tag: Tags) -> TaintValue {
    if !value.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: value.level,
        tags: tag,
    }
}

fn maybe_payload(value: TaintValue) -> TaintValue {
    if !value.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: Taint::Maybe,
        tags: value.tags,
    }
}

#[cfg(test)]
mod tests;
