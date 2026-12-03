//! Token-level helpers shared by rules. The lexer already returns tokens in source order
//! with trivia separated from code, so a rule never matches inside a comment.

use guardblox_core::Span;
use guardblox_syntax::full_moon::tokenizer::{Symbol, Token, TokenType};
use guardblox_syntax::{LexedFile, ParsedFile, Structural};

/// The code tokens of a file, with whitespace and comments removed.
pub struct Significant<'a> {
    tokens: Vec<&'a Token>,
    structural: Vec<bool>,
}

impl<'a> Significant<'a> {
    /// Collect the non-trivia tokens of a parsed file.
    pub fn new(parsed: &'a ParsedFile) -> Self {
        Self::build(parsed.tokens(), parsed.structural())
    }

    /// Collect the non-trivia tokens of a token-only snapshot.
    pub fn from_lexed(lexed: &'a LexedFile) -> Self {
        Self::build(lexed.tokens(), lexed.structural())
    }

    fn build(tokens: &'a [Token], structural: &Structural) -> Self {
        let tokens: Vec<&Token> = tokens
            .iter()
            .filter(|token| !token.token_type().is_trivia())
            .filter(|token| !matches!(token.token_type(), TokenType::Eof))
            .collect();
        let structural = tokens
            .iter()
            .map(|token| structural.contains(token.start_position().bytes()))
            .collect();

        Self { tokens, structural }
    }

    /// Whether the token at `index` belongs to a Luau `if` expression.
    pub fn expression_token(&self, index: usize) -> bool {
        self.structural.get(index).copied().unwrap_or(false)
    }

    /// Number of code tokens.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// The token at `index`, if it exists.
    pub fn token(&self, index: usize) -> Option<&'a Token> {
        self.tokens.get(index).copied()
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

    /// The contents of a string literal, without the quotes.
    pub fn string_literal_text(&self, index: usize) -> Option<&str> {
        match self.tokens.get(index).map(|token| token.token_type()) {
            Some(TokenType::StringLiteral { literal, .. }) => Some(literal.as_str()),
            _ => None,
        }
    }

    /// The identifier at `index`, if the token is one.
    pub fn identifier_at(&self, index: usize) -> Option<&str> {
        match self.tokens.get(index).map(|token| token.token_type()) {
            Some(TokenType::Identifier { identifier }) => Some(identifier.as_str()),
            _ => None,
        }
    }

    /// The 1-based line the token at `index` starts on.
    pub fn line(&self, index: usize) -> Option<usize> {
        Some(self.tokens.get(index)?.start_position().line())
    }

    /// The byte span covered by tokens `from..=to`.
    pub fn span(&self, from: usize, to: usize) -> Option<Span> {
        let start = self.tokens.get(from)?.start_position().bytes();
        let end = self.tokens.get(to)?.end_position().bytes();
        Some(Span::new(start, end))
    }

    /// The index of the `end` that closes the block opened at `open`.
    pub fn block_end(&self, open: usize) -> Option<usize> {
        let mut depth = 1usize;

        // `while` and `for` open their block with a `do` that must not count twice.
        let mut pending_do = self.symbol(open, Symbol::While) || self.symbol(open, Symbol::For);

        for index in open + 1..self.tokens.len() {
            if self.symbol(index, Symbol::If) && self.expression_token(index) {
                continue;
            }

            if self.symbol(index, Symbol::While) || self.symbol(index, Symbol::For) {
                depth += 1;
                pending_do = true;
            } else if self.symbol(index, Symbol::Do) {
                if pending_do {
                    pending_do = false;
                } else {
                    depth += 1;
                }
            } else if self.symbol(index, Symbol::If)
                || self.symbol(index, Symbol::Function)
                || self.symbol(index, Symbol::Repeat)
            {
                depth += 1;
            } else if self.symbol(index, Symbol::End) || self.symbol(index, Symbol::Until) {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
        }

        None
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

    /// The index of the closing parenthesis of the first argument, or the first top-level
    /// comma, whichever comes first.
    pub fn first_argument_end(&self, open: usize) -> Option<usize> {
        let mut parens = 0usize;
        let mut braces = 0usize;
        let mut brackets = 0usize;

        for index in open + 1..self.tokens.len() {
            if self.symbol(index, Symbol::LeftParen) {
                parens += 1;
            } else if self.symbol(index, Symbol::RightParen) {
                if parens == 0 {
                    return Some(index);
                }
                parens -= 1;
            } else if self.symbol(index, Symbol::LeftBrace) {
                braces += 1;
            } else if self.symbol(index, Symbol::RightBrace) {
                braces = braces.checked_sub(1)?;
            } else if self.symbol(index, Symbol::LeftBracket) {
                brackets += 1;
            } else if self.symbol(index, Symbol::RightBracket) {
                brackets = brackets.checked_sub(1)?;
            } else if self.symbol(index, Symbol::Comma)
                && parens == 0
                && braces == 0
                && brackets == 0
            {
                return Some(index);
            }
        }

        None
    }

    /// The index of the token that starts the statement containing `index`, walking back to
    /// the start of the line.
    pub fn statement_start(&self, index: usize) -> usize {
        let mut start = index;
        while start > 0 && self.line(start - 1) == self.line(index) {
            start -= 1;
        }
        start
    }

    /// The index of the last token of the statement starting at `start`: the first token
    /// on a new line when no bracket is open, or the end of the file.
    pub fn statement_end(&self, start: usize) -> usize {
        let mut parens = 0usize;
        let mut braces = 0usize;
        let mut brackets = 0usize;
        let mut index = start;

        while index + 1 < self.tokens.len() {
            if self.symbol(index, Symbol::LeftParen) {
                parens += 1;
            } else if self.symbol(index, Symbol::RightParen) {
                parens = parens.saturating_sub(1);
            } else if self.symbol(index, Symbol::LeftBrace) {
                braces += 1;
            } else if self.symbol(index, Symbol::RightBrace) {
                braces = braces.saturating_sub(1);
            } else if self.symbol(index, Symbol::LeftBracket) {
                brackets += 1;
            } else if self.symbol(index, Symbol::RightBracket) {
                brackets = brackets.saturating_sub(1);
            }

            if parens == 0
                && braces == 0
                && brackets == 0
                && self.line(index + 1) != self.line(index)
            {
                return index;
            }

            index += 1;
        }

        self.tokens.len().saturating_sub(1)
    }
}
