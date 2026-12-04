//! Luau transfer functions for the taint state.
//!
//! The transfer is deliberately small and field-sensitive only through dotted
//! paths. It models the parts that matter for the trust boundary: assignment,
//! arithmetic and concatenation, tables, `and`/`or`, and the known
//! sanitizer/predicate calls. Unknown calls are joined conservatively as
//! `Maybe`, so a helper cannot silently hide a client value.

use guardblox_syntax::full_moon::ast::{
    BinOp, Call, CompoundOp, Expression, Field, LastStmt, Stmt, Suffix, TableConstructor, UnOp, Var,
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
    names: impl Iterator<Item = &'a guardblox_syntax::full_moon::tokenizer::TokenReference>,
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
        return state.get(&binding);
    }

    let Var::Expression(variable) = variable else {
        return TaintValue::CLEAN;
    };

    let mut value = match variable.prefix() {
        guardblox_syntax::full_moon::ast::Prefix::Name(token) => {
            state.get(&Binding::new(token.token().to_string()))
        }
        guardblox_syntax::full_moon::ast::Prefix::Expression(inner) => expression(inner, state),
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
                    "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstChildWhichIsA"
                ) {
                    // A lookup on a server-owned object returns server data even when the
                    // key came from the client. A lookup on a client-owned object returns
                    // a child whose identity the client chose.
                    let key = arguments_value(call.args(), state);
                    value = if value.is_tainted() {
                        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
                    } else if key.is_tainted() {
                        // The object is server-owned, but the client chose which one.
                        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
                    } else {
                        TaintValue::CLEAN
                    };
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

fn call_value(call: &guardblox_syntax::full_moon::ast::FunctionCall, state: &State) -> TaintValue {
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

    // An unknown call is not a proof of sanitization. Keep its result as
    // `Maybe` so a rule can decide whether the call is a known helper.
    maybe_payload(arguments)
}

fn if_value(
    input: &guardblox_syntax::full_moon::ast::luau::IfExpression,
    state: &State,
) -> TaintValue {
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
    call: &guardblox_syntax::full_moon::ast::FunctionCall,
    state: &State,
) -> TaintValue {
    let mut value = match call.prefix() {
        guardblox_syntax::full_moon::ast::Prefix::Name(token) => {
            state.get(&Binding::new(token.token().to_string()))
        }
        guardblox_syntax::full_moon::ast::Prefix::Expression(inner) => expression(inner, state),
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
                    "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstChildWhichIsA"
                ) {
                    // A lookup on a server-owned object returns server data even when the
                    // key came from the client. A lookup on a client-owned object returns
                    // a child whose identity the client chose.
                    let key = arguments_value(call.args(), state);
                    value = if value.is_tainted() {
                        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
                    } else if key.is_tainted() {
                        // The object is server-owned, but the client chose which one.
                        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
                    } else {
                        TaintValue::CLEAN
                    };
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

fn arguments_value(
    arguments: &guardblox_syntax::full_moon::ast::FunctionArgs,
    state: &State,
) -> TaintValue {
    match arguments {
        guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses { arguments, .. } => {
            arguments.iter().fold(TaintValue::CLEAN, |value, argument| {
                value.join(expression(argument, state))
            })
        }
        _ => TaintValue::CLEAN,
    }
}

fn join_payload(left: TaintValue, right: TaintValue) -> TaintValue {
    if !left.is_tainted() && !right.is_tainted() {
        return TaintValue::CLEAN;
    }
    TaintValue {
        level: left.level.join(right.level),
        tags: left.tags.union(right.tags),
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
mod tests {
    use guardblox_syntax::ParsedFile;
    use guardblox_syntax::full_moon::ast::{Expression, Stmt};

    use super::expression;
    use crate::lattice::{Taint, TaintValue};
    use crate::state::{Binding, State};
    use crate::tags::Tags;

    fn state_with_amount() -> State {
        let mut state = State::default();
        state.assign(&Binding::from("amount"), TaintValue::tainted(Tags::NUMBER));
        state
    }

    fn expression_of(source: &str) -> Expression {
        let parsed = ParsedFile::parse(&format!("local x = {source}")).expect("parse");
        let Stmt::LocalAssignment(statement) = parsed.ast.nodes().stmts().next().expect("one")
        else {
            panic!("expected a local assignment");
        };
        statement
            .expressions()
            .iter()
            .next()
            .expect("one expression")
            .clone()
    }

    #[test]
    fn arithmetic_preserves_number_taint() {
        let value = expression(&expression_of("amount + 1"), &state_with_amount());
        assert_eq!(value.level, Taint::Tainted);
        assert!(value.tags.contains(Tags::NUMBER));
    }

    #[test]
    fn concatenation_changes_the_tag_to_string() {
        let value = expression(&expression_of("amount .. \"x\""), &state_with_amount());
        assert!(value.tags.contains(Tags::STRING));
        assert!(!value.tags.contains(Tags::NUMBER));
    }

    #[test]
    fn a_comparison_is_a_clean_boolean() {
        let value = expression(&expression_of("amount > 10"), &state_with_amount());
        assert!(!value.is_tainted());
    }

    #[test]
    fn a_table_containing_a_tainted_value_is_tainted() {
        let value = expression(&expression_of("{ amount = amount }"), &state_with_amount());
        assert!(value.is_tainted());
        assert!(value.tags.contains(Tags::TABLE));
    }

    #[test]
    fn an_unknown_call_is_maybe_tainted() {
        let value = expression(&expression_of("unknown(amount)"), &state_with_amount());
        assert_eq!(value.level, Taint::Maybe);
    }

    #[test]
    fn a_known_predicate_is_clean() {
        let value = expression(&expression_of("typeof(amount)"), &state_with_amount());
        assert!(!value.is_tainted());
    }

    #[test]
    fn a_server_lookup_with_a_client_key_is_selected_not_owned() {
        let value = expression(
            &expression_of("ServerStorage.Items:FindFirstChild(amount)"),
            &state_with_amount(),
        );
        assert!(value.tags.contains(Tags::INSTANCE));
        assert!(value.tags.contains(Tags::CLIENT_SELECTED));
        assert!(!value.tags.contains(Tags::CLIENT_OWNED));
    }

    #[test]
    fn a_client_owned_receiver_lookup_is_client_owned() {
        let mut state = state_with_amount();
        state.assign(
            &Binding::from("item"),
            TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED),
        );
        let value = expression(&expression_of("item:FindFirstChild(amount)"), &state);
        assert!(value.tags.contains(Tags::CLIENT_OWNED));
        assert!(!value.tags.contains(Tags::CLIENT_SELECTED));
    }

    #[test]
    fn an_if_expression_joins_its_branches() {
        let value = expression(
            &expression_of("if condition then amount else 0"),
            &state_with_amount(),
        );
        assert!(value.is_tainted());
    }
}
