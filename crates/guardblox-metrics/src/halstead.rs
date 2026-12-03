//! Halstead metrics, with a documented Luau convention.
//!
//! Radon counts operators and operands from Python AST nodes. Luau is counted from tokens
//! instead: an operator is a token that performs an arithmetic, comparison, boolean or
//! augmented-assignment operation, and an operand is an identifier or literal in value
//! position. A declaration target, an assignment target and the base of a property chain
//! are not operands. The numbers are comparable across Luau files, not to Python files;
//! they are labelled `halstead` and used by MI.

use std::collections::BTreeSet;

use guardblox_rules::tokens::Significant;
use guardblox_syntax::full_moon::tokenizer::{Symbol, Token, TokenType};

/// The Halstead numbers for one file.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Halstead {
    pub distinct_operators: usize,
    pub distinct_operands: usize,
    pub operators: usize,
    pub operands: usize,
    pub vocabulary: usize,
    pub length: usize,
    pub volume: f64,
    pub difficulty: f64,
    pub effort: f64,
    pub time: f64,
    pub bugs: f64,
}

pub(crate) fn measure(tokens: &Significant<'_>) -> Halstead {
    let mut operators = BTreeSet::new();
    let mut operands = BTreeSet::new();
    let mut operator_count = 0usize;
    let mut operand_count = 0usize;

    for index in 0..tokens.len() {
        let Some(token) = tokens.token(index) else {
            continue;
        };

        if let Some(operator) = operator(token) {
            operators.insert(operator);
            operator_count += 1;
        } else if let Some(operand) = operand(tokens, index) {
            operands.insert(operand);
            operand_count += 1;
        }
    }

    let distinct_operators = operators.len();
    let distinct_operands = operands.len();
    let vocabulary = distinct_operators + distinct_operands;
    let length = operator_count + operand_count;
    let volume = if vocabulary > 0 {
        length as f64 * (vocabulary as f64).log2()
    } else {
        0.0
    };
    let difficulty = if distinct_operands > 0 {
        (distinct_operators as f64 / 2.0) * (operand_count as f64 / distinct_operands as f64)
    } else {
        0.0
    };
    let effort = difficulty * volume;

    Halstead {
        distinct_operators,
        distinct_operands,
        operators: operator_count,
        operands: operand_count,
        vocabulary,
        length,
        volume,
        difficulty,
        effort,
        time: effort / 18.0,
        bugs: volume / 3000.0,
    }
}

/// The operator a token performs, if any.
fn operator(token: &Token) -> Option<&'static str> {
    let TokenType::Symbol { symbol } = token.token_type() else {
        return None;
    };

    Some(match symbol {
        Symbol::And => "and",
        Symbol::Or => "or",
        Symbol::Not => "not",
        Symbol::Hash => "#",
        Symbol::Plus => "+",
        Symbol::Minus => "-",
        Symbol::Star => "*",
        Symbol::Slash => "/",
        Symbol::DoubleSlash => "//",
        Symbol::Percent => "%",
        Symbol::Caret => "^",
        Symbol::TwoDots => "..",
        Symbol::TwoEqual => "==",
        Symbol::TildeEqual => "~=",
        Symbol::LessThan => "<",
        Symbol::LessThanEqual => "<=",
        Symbol::GreaterThan => ">",
        Symbol::GreaterThanEqual => ">=",
        Symbol::PlusEqual => "+=",
        Symbol::MinusEqual => "-=",
        Symbol::StarEqual => "*=",
        Symbol::SlashEqual => "/=",
        Symbol::DoubleSlashEqual => "//=",
        Symbol::PercentEqual => "%=",
        Symbol::CaretEqual => "^=",
        Symbol::TwoDotsEqual => "..=",
        _ => return None,
    })
}

/// The operand a token contributes, if it is in value position.
fn operand(tokens: &Significant<'_>, index: usize) -> Option<String> {
    let token = tokens.token(index)?;

    if is_target(tokens, index) {
        return None;
    }

    match token.token_type() {
        TokenType::Identifier { identifier } => Some(identifier.as_str().to_owned()),
        TokenType::Number { text } => Some(text.as_str().to_owned()),
        TokenType::StringLiteral { literal, .. }
        | TokenType::InterpolatedString { literal, .. } => Some(literal.as_str().to_owned()),
        TokenType::Symbol { symbol } => match symbol {
            Symbol::True => Some("true".to_owned()),
            Symbol::False => Some("false".to_owned()),
            Symbol::Nil => Some("nil".to_owned()),
            _ => None,
        },
        _ => None,
    }
}

/// Declaration and assignment targets are not operands.
fn is_target(tokens: &Significant<'_>, index: usize) -> bool {
    if index > 0 && tokens.symbol(index - 1, Symbol::Local) {
        return true;
    }
    if index > 0 && tokens.symbol(index - 1, Symbol::Function) {
        return true;
    }
    if tokens.symbol(index + 1, Symbol::Dot) || tokens.symbol(index + 1, Symbol::Colon) {
        return true;
    }

    [
        Symbol::Equal,
        Symbol::PlusEqual,
        Symbol::MinusEqual,
        Symbol::StarEqual,
        Symbol::SlashEqual,
        Symbol::DoubleSlashEqual,
        Symbol::PercentEqual,
        Symbol::CaretEqual,
        Symbol::TwoDotsEqual,
    ]
    .iter()
    .any(|symbol| tokens.symbol(index + 1, *symbol))
}

#[cfg(test)]
mod tests {
    use guardblox_syntax::ParsedFile;

    use super::measure;
    use crate::halstead::Halstead;

    fn numbers(source: &str) -> Halstead {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let tokens = guardblox_rules::tokens::Significant::new(&parsed);
        measure(&tokens)
    }

    #[test]
    fn counts_a_binary_operator_and_its_two_operands() {
        let found = numbers("local x = a + b");
        assert_eq!(found.operators, 1);
        assert_eq!(found.operands, 2);
        assert_eq!(found.distinct_operators, 1);
        assert_eq!(found.distinct_operands, 2);
        assert!(found.volume > 0.0);
    }

    #[test]
    fn an_augmented_assignment_is_one_operator() {
        let found = numbers("x += a");
        assert_eq!(found.operators, 1);
        assert_eq!(found.operands, 1);
    }

    #[test]
    fn property_bases_are_not_operands() {
        let found = numbers("local value = player.stats.coins + bonus");
        // coins and bonus are operands; player and stats are bases of the chain.
        assert_eq!(found.operands, 2);
    }
}
