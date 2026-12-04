use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{Expression, Stmt};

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
    let Stmt::LocalAssignment(statement) = parsed.ast.nodes().stmts().next().expect("one") else {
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
fn wait_for_child_with_a_client_key_is_selected() {
    let value = expression(
        &expression_of("ServerStorage.Items:WaitForChild(amount)"),
        &state_with_amount(),
    );
    assert!(value.tags.contains(Tags::INSTANCE));
    assert!(value.tags.contains(Tags::CLIENT_SELECTED));
}

#[test]
fn get_children_indexed_by_a_client_key_is_selected() {
    let value = expression(
        &expression_of("ServerStorage.Items:GetChildren()[amount]"),
        &state_with_amount(),
    );
    assert!(value.tags.contains(Tags::INSTANCE));
    assert!(value.tags.contains(Tags::CLIENT_SELECTED));
}

#[test]
fn get_children_indexed_by_a_constant_is_not_selected() {
    let value = expression(
        &expression_of("ServerStorage.Items:GetChildren()[1]"),
        &state_with_amount(),
    );
    assert!(value.tags.contains(Tags::INSTANCE));
    assert!(!value.tags.contains(Tags::CLIENT_SELECTED));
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
