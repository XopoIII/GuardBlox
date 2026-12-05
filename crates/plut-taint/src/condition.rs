//! Facts carried by one branch condition.
//!
//! A condition is not a sanitizer by itself. It produces two sets: the facts that
//! hold when it is true and the facts that hold when it is false. The CFG builder
//! attaches them to the matching edges, so a sanitizer only applies on the path
//! where the check actually succeeded.

use plut_syntax::full_moon::ast::{
    BinOp, Call, Expression, FunctionArgs, Index, Prefix, Suffix, UnOp, Var,
};

mod bounds;

use crate::sanitizer::{Sanitizer, SanitizerFact};
use crate::state::Binding;
use bounds::bounded_on_both_sides;

/// The facts that hold on the two outcomes of a condition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConditionFacts {
    pub when_true: Vec<SanitizerFact>,
    pub when_false: Vec<SanitizerFact>,
}

impl ConditionFacts {
    fn true_only(binding: Binding, sanitizer: Sanitizer) -> Self {
        Self {
            when_true: vec![SanitizerFact::new(binding, sanitizer)],
            when_false: Vec::new(),
        }
    }

    fn false_only(binding: Binding, sanitizer: Sanitizer) -> Self {
        Self {
            when_true: Vec::new(),
            when_false: vec![SanitizerFact::new(binding, sanitizer)],
        }
    }

    fn merge_true(mut self, other: Self) -> Self {
        self.when_true.extend(other.when_true);
        self
    }

    fn merge_false(mut self, other: Self) -> Self {
        self.when_false.extend(other.when_false);
        self
    }

    fn invert(self) -> Self {
        Self {
            when_true: self.when_false,
            when_false: self.when_true,
        }
    }
}

/// Read the sanitizer facts a condition implies.
#[must_use]
pub fn facts(expression: &Expression, player: Option<&Binding>) -> ConditionFacts {
    match expression {
        Expression::Parentheses { expression, .. } => facts(expression, player),
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => facts(expression, player).invert(),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let mut facts = binary_facts(lhs, binop, rhs, player);

            // `x < A or x > B` on the false branch means `A <= x <= B`: both infinities
            // are excluded. A single bound is not enough, because `x < B` still admits
            // `-inf` and `x > A` still admits `+inf`.
            if matches!(binop, BinOp::Or(_)) {
                for binding in bounded_on_both_sides(expression) {
                    if !facts
                        .when_false
                        .iter()
                        .any(|fact| fact.binding == binding && fact.sanitizer == Sanitizer::Finite)
                    {
                        facts
                            .when_false
                            .push(SanitizerFact::new(binding, Sanitizer::Finite));
                    }
                }
            }

            facts
        }
        Expression::FunctionCall(call) => call_facts(call),
        _ => ConditionFacts::default(),
    }
}

fn binary_facts(
    lhs: &Expression,
    binop: &BinOp,
    rhs: &Expression,
    player: Option<&Binding>,
) -> ConditionFacts {
    match binop {
        BinOp::TwoEqual(_) => equal_facts(lhs, rhs, player),
        BinOp::TildeEqual(_) => equal_facts(lhs, rhs, player).invert(),
        BinOp::LessThan(_) | BinOp::LessThanEqual(_) => length_bound(lhs)
            .or_else(|| magnitude_bound(lhs))
            .unwrap_or_default(),
        BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_) => {
            length_bound_false(lhs).unwrap_or_default()
        }
        BinOp::And(_) => facts(lhs, player).merge_true(facts(rhs, player)),
        BinOp::Or(_) => facts(lhs, player).merge_false(facts(rhs, player)),
        _ => ConditionFacts::default(),
    }
}

fn equal_facts(lhs: &Expression, rhs: &Expression, player: Option<&Binding>) -> ConditionFacts {
    if let (Some(object), Some(other)) = (owner_of(lhs), binding_of(rhs))
        && is_player(&other, player)
    {
        return ConditionFacts::true_only(object, Sanitizer::Owner);
    }
    if let (Some(object), Some(other)) = (owner_of(rhs), binding_of(lhs))
        && is_player(&other, player)
    {
        return ConditionFacts::true_only(object, Sanitizer::Owner);
    }

    if let (Some(binding), Some(name)) = (typeof_argument(lhs), string_literal(rhs)) {
        return match name.as_str() {
            "number" => ConditionFacts::true_only(binding, Sanitizer::TypeNumber),
            "string" => ConditionFacts::true_only(binding, Sanitizer::TypeString),
            "Instance" => ConditionFacts::true_only(binding, Sanitizer::TypeInstance),
            "table" => ConditionFacts::true_only(binding, Sanitizer::TypeTable),
            _ => ConditionFacts::default(),
        };
    }

    if let (Some(binding), Some(other)) = (binding_of(lhs), binding_of(rhs))
        && binding == other
    {
        return ConditionFacts::true_only(binding, Sanitizer::NotNan);
    }

    if let (Some(binding), Some(_)) = (parent_binding(lhs), binding_of(rhs)) {
        return ConditionFacts::true_only(binding, Sanitizer::IsDescendantOf);
    }

    if let (Some(binding), true) = (abs_argument(lhs), is_math_huge(rhs)) {
        return ConditionFacts::false_only(binding, Sanitizer::Finite);
    }

    if let (Some(binding), true) = (utf8_len_argument(lhs), is_nil(rhs)) {
        return ConditionFacts::false_only(binding, Sanitizer::Utf8);
    }

    ConditionFacts::default()
}

fn parent_binding(expression: &Expression) -> Option<Binding> {
    let binding = binding_of(expression)?;
    if binding.as_str().ends_with(".Parent") {
        binding.parent()
    } else {
        None
    }
}

/// The object side of `x.Owner.Value`, `x.Owner`, `x.OwnerUserId`, or
/// `x:GetAttribute("Owner")`.
fn owner_of(expression: &Expression) -> Option<Binding> {
    owner_binding(expression).or_else(|| owner_attribute(expression))
}

fn owner_binding(expression: &Expression) -> Option<Binding> {
    let binding = binding_of(expression)?;
    let text = binding.as_str();
    let without_value = text.strip_suffix(".Value").unwrap_or(text);
    let object = [
        ".OwnerUserId",
        ".ownerUserId",
        ".OwnerId",
        ".ownerId",
        ".Owner",
        ".owner",
    ]
    .into_iter()
    .find_map(|suffix| without_value.strip_suffix(suffix))?;
    (!object.is_empty()).then(|| Binding::new(object.to_owned()))
}

/// `x:GetAttribute("Owner")`, `"OwnerUserId"`, or `"OwnerId"`.
fn owner_attribute(expression: &Expression) -> Option<Binding> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    let mut method = None;
    let mut arguments = None;
    for suffix in call.suffixes() {
        if let Suffix::Call(Call::MethodCall(call)) = suffix {
            method = Some(call.name().token().to_string());
            arguments = Some(call.args());
        }
    }
    if method.as_deref() != Some("GetAttribute") {
        return None;
    }
    let FunctionArgs::Parentheses { arguments, .. } = arguments? else {
        return None;
    };
    let first = arguments.first()?;
    let owner = string_literal(first.value()).is_some_and(|name| {
        name.eq_ignore_ascii_case("owner")
            || name.eq_ignore_ascii_case("owneruserid")
            || name.eq_ignore_ascii_case("ownerid")
    });
    if !owner {
        return None;
    }
    match call.prefix() {
        Prefix::Name(token) => Some(Binding::new(token.token().to_string())),
        Prefix::Expression(inner) => binding_of(inner),
        _ => None,
    }
}

fn is_player(binding: &Binding, player: Option<&Binding>) -> bool {
    player.is_some_and(|player| {
        binding == player
            || binding
                .as_str()
                .strip_prefix(player.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
    }) || binding.as_str().eq_ignore_ascii_case("player")
        || binding.as_str().to_ascii_lowercase().starts_with("player.")
}

/// The direction of a simple ownership comparison.
///
/// `x.Owner == player` is `true` (the true branch means the object is owned);
/// `x.Owner ~= player` is `false`. `None` for a compound condition or a comparison that
/// does not put an ownership field against the player.
#[must_use]
pub fn ownership_direction(expression: &Expression, player: Option<&Binding>) -> Option<bool> {
    match expression {
        Expression::Parentheses { expression, .. } => ownership_direction(expression, player),
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => ownership_direction(expression, player).map(|owned| !owned),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let owned = owner_of(lhs).is_some()
                && binding_of(rhs).is_some_and(|binding| is_player(&binding, player))
                || owner_of(rhs).is_some()
                    && binding_of(lhs).is_some_and(|binding| is_player(&binding, player));
            if !owned {
                return None;
            }
            match binop {
                BinOp::TwoEqual(_) => Some(true),
                BinOp::TildeEqual(_) => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

fn length_bound(expression: &Expression) -> Option<ConditionFacts> {
    let binding = hash_binding(expression)?;
    Some(ConditionFacts::true_only(binding, Sanitizer::BoundedLength))
}

fn length_bound_false(expression: &Expression) -> Option<ConditionFacts> {
    let binding = hash_binding(expression)?;
    Some(ConditionFacts::false_only(
        binding,
        Sanitizer::BoundedLength,
    ))
}

fn hash_binding(expression: &Expression) -> Option<Binding> {
    let Expression::UnaryOperator { unop, expression } = expression else {
        return None;
    };
    if !matches!(unop, UnOp::Hash(_)) {
        return None;
    }
    binding_of(expression)
}

fn magnitude_bound(expression: &Expression) -> Option<ConditionFacts> {
    let binding = abs_argument(expression)?;
    Some(ConditionFacts {
        when_true: vec![
            SanitizerFact::new(binding.clone(), Sanitizer::Finite),
            SanitizerFact::new(binding, Sanitizer::Distance),
        ],
        when_false: Vec::new(),
    })
}

fn call_facts(call: &plut_syntax::full_moon::ast::FunctionCall) -> ConditionFacts {
    if let Some(binding) = method_argument(call, "IsA") {
        return ConditionFacts::true_only(binding, Sanitizer::IsA);
    }
    if let Some(binding) = method_argument(call, "IsDescendantOf") {
        return ConditionFacts::true_only(binding, Sanitizer::IsDescendantOf);
    }
    ConditionFacts::default()
}

/// The binding inside `typeof(x)`.
fn typeof_argument(expression: &Expression) -> Option<Binding> {
    call_argument(expression, &["typeof"])
}

/// The binding inside `math.abs(x)`.
fn abs_argument(expression: &Expression) -> Option<Binding> {
    call_argument(expression, &["math", "abs"])
}

/// The binding inside `utf8.len(x)`.
fn utf8_len_argument(expression: &Expression) -> Option<Binding> {
    call_argument(expression, &["utf8", "len"])
}

fn call_argument(expression: &Expression, path: &[&str]) -> Option<Binding> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    if call_path(call)
        != path
            .iter()
            .map(|part| (*part).to_owned())
            .collect::<Vec<_>>()
    {
        return None;
    }
    binding_of(first_argument(call)?)
}

fn method_argument(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    method: &str,
) -> Option<Binding> {
    let mut binding = match call.prefix() {
        Prefix::Name(token) => Some(Binding::new(token.token().to_string())),
        Prefix::Expression(expression) => binding_of(expression),
        _ => None,
    }?;

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                binding = binding.field(name.token().to_string().as_str());
            }
            Suffix::Call(Call::MethodCall(call)) if call.name().token().to_string() == method => {
                return Some(binding);
            }
            _ => return None,
        }
    }
    None
}

pub fn call_path(call: &plut_syntax::full_moon::ast::FunctionCall) -> Vec<String> {
    let mut path = match call.prefix() {
        Prefix::Name(token) => vec![token.token().to_string()],
        _ => return Vec::new(),
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => path.push(name.token().to_string()),
            _ => break,
        }
    }
    path
}

pub(crate) fn first_argument(
    call: &plut_syntax::full_moon::ast::FunctionCall,
) -> Option<&Expression> {
    let call = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
        Suffix::Call(Call::MethodCall(call)) => Some(call.args()),
        _ => None,
    })?;

    match call {
        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().next(),
        _ => None,
    }
}

/// A binding for a variable or a dotted path.
#[must_use]
pub fn binding_of(expression: &Expression) -> Option<Binding> {
    match expression {
        Expression::Parentheses { expression, .. } => binding_of(expression),
        Expression::Var(variable) => binding_of_var(variable),
        _ => None,
    }
}

/// A binding for a variable or a dotted path.
#[must_use]
pub fn binding_of_var(variable: &Var) -> Option<Binding> {
    match variable {
        Var::Name(token) => Some(Binding::new(token.token().to_string())),
        Var::Expression(variable) => {
            let mut binding = match variable.prefix() {
                Prefix::Name(token) => Binding::new(token.token().to_string()),
                _ => return None,
            };
            for suffix in variable.suffixes() {
                match suffix {
                    Suffix::Index(Index::Dot { name, .. }) => {
                        binding = binding.field(name.token().to_string().as_str());
                    }
                    Suffix::Index(Index::Brackets { expression, .. }) => {
                        let field = string_literal(expression)?;
                        binding = binding.field(&field);
                    }
                    _ => return None,
                }
            }
            Some(binding)
        }
        _ => None,
    }
}

fn string_literal(expression: &Expression) -> Option<String> {
    let Expression::String(token) = expression else {
        return None;
    };
    match token.token().token_type() {
        plut_syntax::full_moon::tokenizer::TokenType::StringLiteral { literal, .. } => {
            Some(literal.to_string())
        }
        _ => None,
    }
}

fn is_nil(expression: &Expression) -> bool {
    let Expression::Symbol(token) = expression else {
        return false;
    };
    matches!(
        token.token().token_type(),
        plut_syntax::full_moon::tokenizer::TokenType::Symbol {
            symbol: plut_syntax::full_moon::tokenizer::Symbol::Nil
        }
    )
}

fn is_math_huge(expression: &Expression) -> bool {
    binding_of(expression)
        .is_some_and(|binding| binding.as_str() == "math.huge" || binding.as_str() == "-math.huge")
}

#[cfg(test)]
mod tests;
