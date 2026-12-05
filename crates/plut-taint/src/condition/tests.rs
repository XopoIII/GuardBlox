use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::Expression;

use super::facts;
use crate::sanitizer::Sanitizer;

fn condition(source: &str) -> Expression {
    let parsed = ParsedFile::parse(&format!("if {source} then end")).expect("parse");
    let ast = parsed.ast.nodes();
    let statement = ast.stmts().next().expect("one if");
    let plut_syntax::full_moon::ast::Stmt::If(statement) = statement else {
        panic!("expected an if");
    };
    statement.condition().clone()
}

fn true_has(source: &str, sanitizer: Sanitizer) -> bool {
    facts(&condition(source), None)
        .when_true
        .iter()
        .any(|fact| fact.sanitizer == sanitizer)
}

fn false_has(source: &str, sanitizer: Sanitizer) -> bool {
    facts(&condition(source), None)
        .when_false
        .iter()
        .any(|fact| fact.sanitizer == sanitizer)
}

#[test]
fn an_owner_comparison_is_a_check_on_the_object() {
    let player = crate::state::Binding::from("player");
    let object = crate::state::Binding::from("item");

    let equal = facts(&condition("item.Owner.Value == player"), Some(&player));
    assert!(
        equal
            .when_true
            .iter()
            .any(|fact| { fact.sanitizer == Sanitizer::Owner && fact.binding == object })
    );

    let guard = facts(&condition("item.Owner.Value ~= player"), Some(&player));
    assert!(
        guard
            .when_false
            .iter()
            .any(|fact| { fact.sanitizer == Sanitizer::Owner && fact.binding == object })
    );

    let other = facts(&condition("item.Owner.Value == other"), Some(&player));
    assert!(
        other
            .when_true
            .iter()
            .all(|fact| fact.sanitizer != Sanitizer::Owner)
    );
}

#[test]
fn typeof_number_is_true_on_the_true_branch() {
    assert!(true_has(
        "typeof(amount) == \"number\"",
        Sanitizer::TypeNumber
    ));
    assert!(!false_has(
        "typeof(amount) == \"number\"",
        Sanitizer::TypeNumber
    ));
}

#[test]
fn typeof_not_number_is_false_on_the_false_branch() {
    assert!(false_has(
        "typeof(amount) ~= \"number\"",
        Sanitizer::TypeNumber
    ));
}

#[test]
fn nan_equality_is_true_on_the_equality_branch() {
    assert!(true_has("amount == amount", Sanitizer::NotNan));
    assert!(false_has("amount ~= amount", Sanitizer::NotNan));
}

#[test]
fn finite_check_is_false_on_the_equality_branch() {
    assert!(false_has(
        "math.abs(amount) == math.huge",
        Sanitizer::Finite
    ));
}

#[test]
fn a_hash_bound_sanitizes_the_true_branch() {
    assert!(true_has("#name <= 32", Sanitizer::BoundedLength));
}

#[test]
fn an_upper_bound_sanitizes_the_false_branch() {
    assert!(false_has("#name > 64", Sanitizer::BoundedLength));
}

#[test]
fn utf8_length_sanitizes_the_not_nil_branch() {
    assert!(true_has("utf8.len(name) ~= nil", Sanitizer::Utf8));
}

#[test]
fn is_a_sanitizes_the_true_branch() {
    assert!(true_has("item:IsA(\"BasePart\")", Sanitizer::IsA));
}

#[test]
fn is_descendant_of_sanitizes_the_true_branch() {
    assert!(true_has(
        "item:IsDescendantOf(workspace.Drops)",
        Sanitizer::IsDescendantOf
    ));
}

#[test]
fn a_parent_check_sanitizes_the_true_branch() {
    assert!(true_has(
        "item.Parent == workspace.Drops",
        Sanitizer::IsDescendantOf
    ));
}

#[test]
fn not_inverts_the_branch() {
    assert!(false_has("not item:IsA(\"BasePart\")", Sanitizer::IsA));
}

#[test]
fn and_keeps_both_true_facts() {
    assert!(true_has(
        "typeof(amount) == \"number\" and amount == amount",
        Sanitizer::TypeNumber
    ));
    assert!(true_has(
        "typeof(amount) == \"number\" and amount == amount",
        Sanitizer::NotNan
    ));
}

#[test]
fn two_sided_numeric_bounds_are_finite_on_the_false_branch() {
    assert!(false_has("amount < 0 or amount > 100", Sanitizer::Finite));
    assert!(false_has("amount <= 0 or amount >= 100", Sanitizer::Finite));
}

#[test]
fn one_sided_numeric_bound_is_not_finite() {
    assert!(!false_has("amount < 100", Sanitizer::Finite));
    assert!(!false_has("amount > 0", Sanitizer::Finite));
}

#[test]
fn owner_user_id_is_a_check() {
    let player = crate::state::Binding::from("player");
    let object = crate::state::Binding::from("plot");
    let facts = facts(
        &condition("plot.OwnerUserId == player.UserId"),
        Some(&player),
    );
    assert!(
        facts
            .when_true
            .iter()
            .any(|fact| fact.sanitizer == Sanitizer::Owner && fact.binding == object)
    );
}

#[test]
fn owner_attribute_user_id_is_a_check() {
    let player = crate::state::Binding::from("player");
    let object = crate::state::Binding::from("plot");
    let facts = facts(
        &condition("plot:GetAttribute(\"OwnerUserId\") == player.UserId"),
        Some(&player),
    );
    assert!(
        facts
            .when_true
            .iter()
            .any(|fact| fact.sanitizer == Sanitizer::Owner && fact.binding == object)
    );
}
