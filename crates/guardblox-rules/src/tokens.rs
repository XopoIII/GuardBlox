//! Token-level helpers shared by rules. The parsed token stream has trivia separated from
//! code, so a rule never matches inside a comment.

use guardblox_core::Span;
use guardblox_syntax::full_moon::ast::Ast;
use guardblox_syntax::full_moon::node::Node;
use guardblox_syntax::full_moon::tokenizer::{Symbol, TokenReference, TokenType};

/// The code tokens of a file, with whitespace and comments removed.
pub struct Significant<'a> {
    tokens: Vec<&'a TokenReference>,
}

impl<'a> Significant<'a> {
    /// Collect the non-trivia tokens of an AST, in source order.
    ///
    /// `Ast::tokens()` walks the tree, not the file: a closing parenthesis can be yielded
    /// before the arguments it contains. Every rule needs source order, so the tokens are
    /// sorted by byte offset here, once, instead of in each rule.
    pub fn new(ast: &'a Ast) -> Self {
        let mut tokens: Vec<&'a TokenReference> = ast
            .tokens()
            .filter(|token| !token.token_type().is_trivia())
            .collect();

        tokens.sort_by_key(|token| offset(token));
        tokens.dedup_by(|left, right| offset(left) == offset(right));

        Self { tokens }
    }

    /// Number of code tokens.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Whether there are no code tokens.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Whether the token at `index` is the identifier `name`.
    pub fn identifier(&self, index: usize, name: &str) -> bool {
        matches!(
            self.tokens.get(index).map(|token| token.token_type()),
            Some(TokenType::Identifier { identifier }) if identifier.as_str() == name
        )
    }

    /// Whether the token at `index` is the given symbol.
    pub fn symbol(&self, index: usize, symbol: Symbol) -> bool {
        matches!(
            self.tokens.get(index).map(|token| token.token_type()),
            Some(TokenType::Symbol { symbol: found }) if *found == symbol
        )
    }

    /// Whether the token at `index` is a string literal.
    pub fn string_literal(&self, index: usize) -> bool {
        matches!(
            self.tokens.get(index).map(|token| token.token_type()),
            Some(TokenType::StringLiteral { .. })
        )
    }

    /// Whether the token at `index` is a number literal.
    pub fn number(&self, index: usize) -> bool {
        matches!(
            self.tokens.get(index).map(|token| token.token_type()),
            Some(TokenType::Number { .. })
        )
    }

    /// The byte span covered by tokens `from..=to`.
    pub fn span(&self, from: usize, to: usize) -> Option<Span> {
        let start = self.tokens.get(from)?.start_position()?.bytes();
        let end = self.tokens.get(to)?.end_position()?.bytes();
        Some(Span::new(start, end))
    }

    /// The index of the parenthesis that closes the one at `open`.
    pub fn closing_paren(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;

        for index in open..self.tokens.len() {
            if self.symbol(index, Symbol::LeftParen) {
                depth += 1;
            } else if self.symbol(index, Symbol::RightParen) {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
        }

        None
    }
}

fn offset(token: &TokenReference) -> usize {
    token
        .start_position()
        .map_or(usize::MAX, full_moon_position_bytes)
}

fn full_moon_position_bytes(position: guardblox_syntax::full_moon::tokenizer::Position) -> usize {
    position.bytes()
}
