//! Numeric bounds a condition proves on one of its branches.
//!
//! A single comparison is not a finiteness proof: `x < B` admits `-inf` and `x > A`
//! admits `+inf`. A pair of opposite bounds on the false branch of an `or` guard does
//! exclude both.

use std::collections::BTreeMap;

use guardblox_syntax::full_moon::ast::{BinOp, Expression};

use crate::state::Binding;

use super::binding_of;

pub(super) fn bounded_on_both_sides(expression: &Expression) -> Vec<Binding> {
    let mut bounds: BTreeMap<Binding, (bool, bool)> = BTreeMap::new();
    collect_bounds(expression, &mut bounds);

    bounds
        .into_iter()
        .filter(|(_, (lower, upper))| *lower && *upper)
        .map(|(binding, _)| binding)
        .collect()
}

fn collect_bounds(expression: &Expression, bounds: &mut BTreeMap<Binding, (bool, bool)>) {
    match expression {
        Expression::Parentheses { expression, .. } => collect_bounds(expression, bounds),
        Expression::BinaryOperator {
            lhs,
            binop: BinOp::Or(_),
            rhs,
        } => {
            collect_bounds(lhs, bounds);
            collect_bounds(rhs, bounds);
        }
        _ => {
            if let Some((binding, lower, upper)) = numeric_bound(expression) {
                let entry = bounds.entry(binding).or_insert((false, false));
                entry.0 |= lower;
                entry.1 |= upper;
            }
        }
    }
}

fn numeric_bound(expression: &Expression) -> Option<(Binding, bool, bool)> {
    let Expression::BinaryOperator { lhs, binop, rhs } = expression else {
        return None;
    };

    let left = binding_of(lhs);
    let right = binding_of(rhs);
    let left_number = matches!(lhs.as_ref(), Expression::Number(_));
    let right_number = matches!(rhs.as_ref(), Expression::Number(_));

    match binop {
        BinOp::LessThan(_) | BinOp::LessThanEqual(_) => {
            if let (Some(binding), true) = (left, right_number) {
                Some((binding, false, true))
            } else if let (Some(binding), true) = (right, left_number) {
                Some((binding, true, false))
            } else {
                None
            }
        }
        BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_) => {
            if let (Some(binding), true) = (left, right_number) {
                Some((binding, true, false))
            } else if let (Some(binding), true) = (right, left_number) {
                Some((binding, false, true))
            } else {
                None
            }
        }
        _ => None,
    }
}
