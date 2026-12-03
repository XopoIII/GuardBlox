//! Luau parsing. One entry point, one failure mode: a file either becomes an AST or a
//! `GB000` finding. There is no third option (ADR-006).

pub mod blink;

use std::collections::BTreeSet;

use full_moon::ast::luau::IfExpression;
use full_moon::ast::Ast;
use full_moon::tokenizer::{Lexer, LexerResult, Token, TokenReference};
use full_moon::visitors::Visitor;
use full_moon::LuaVersion;

pub use full_moon;

/// A parsed Luau file plus the index needed to turn byte offsets into line and column.
#[derive(Debug)]
pub struct ParsedFile {
    pub ast: Ast,
    pub line_index: LineIndex,
    tokens: Vec<Token>,
    structural: Structural,
}

impl ParsedFile {
    /// The code tokens of the file, in source order, with trivia removed.
    #[must_use]
    pub fn tokens(&self) -> &[Token] {
        &self.tokens
    }

    /// The tokens that belong to an `if` expression rather than an `if` statement.
    #[must_use]
    pub fn structural(&self) -> &Structural {
        &self.structural
    }

    /// A token-only snapshot of this file, for a rule that runs across files.
    #[must_use]
    pub fn lexed(&self) -> LexedFile {
        LexedFile {
            tokens: self.tokens.clone(),
            line_index: self.line_index.clone(),
            structural: self.structural.clone(),
        }
    }

    /// Parse Luau source.
    ///
    /// `full_moon` recovers from errors and still returns an AST; `GuardBlox` does not use a
    /// recovered tree, because a finding computed from a reconstructed file is a guess.
    pub fn parse(source: &str) -> Result<Self, ParseError> {
        let result = full_moon::parse_fallible(source, LuaVersion::luau());
        let messages: Vec<String> = result.errors().iter().map(ToString::to_string).collect();

        if !messages.is_empty() {
            return Err(ParseError { messages });
        }

        // `Ast::tokens()` walks the tree and costs seconds on a large generated file.
        // Lexing the source directly is linear, and every rule wants source order anyway.
        let tokens = match Lexer::new(source, LuaVersion::luau()).collect() {
            LexerResult::Ok(tokens) | LexerResult::Recovered(tokens, _) => tokens,
            LexerResult::Fatal(errors) => {
                return Err(ParseError {
                    messages: errors.iter().map(ToString::to_string).collect(),
                });
            }
        };

        let ast = result.into_ast();
        let mut structural = Structural::default();
        Collect {
            structural: &mut structural,
        }
        .visit_ast(&ast);

        Ok(Self {
            ast,
            tokens,
            line_index: LineIndex::new(source),
            structural,
        })
    }
}

/// A token-only snapshot of a parsed file.
///
/// A cross-file rule needs the tokens of every module in the project. Keeping the AST for
/// all of them is unnecessary; keeping the tokens and the structural markers is enough.
#[derive(Debug)]
pub struct LexedFile {
    pub line_index: LineIndex,
    tokens: Vec<Token>,
    structural: Structural,
}

impl LexedFile {
    /// The code tokens of the file, in source order, with trivia removed.
    #[must_use]
    pub fn tokens(&self) -> &[Token] {
        &self.tokens
    }

    /// The tokens that belong to an `if` expression rather than an `if` statement.
    #[must_use]
    pub fn structural(&self) -> &Structural {
        &self.structural
    }
}

/// The tokens that belong to a Luau `if` expression, by byte offset.
///
/// An `if` expression (`local x = if c then a else b`) has no `end`, while an `if`
/// statement does. The lexer cannot tell them apart, so the parser records the structural
/// tokens of every expression and the token scanners skip them.
#[derive(Debug, Default, Clone)]
pub struct Structural {
    offsets: BTreeSet<usize>,
}

impl Structural {
    /// Whether the token starting at `offset` is part of an `if` expression.
    #[must_use]
    pub fn contains(&self, offset: usize) -> bool {
        self.offsets.contains(&offset)
    }

    fn insert(&mut self, token: &TokenReference) {
        self.offsets.insert(token.start_position().bytes());
    }
}

/// Collect the structural tokens of every `if` expression in the tree.
struct Collect<'a> {
    structural: &'a mut Structural,
}

impl Visitor for Collect<'_> {
    fn visit_if_expression(&mut self, node: &IfExpression) {
        self.structural.insert(node.if_token());
        self.structural.insert(node.then_token());
        self.structural.insert(node.else_token());

        for branch in node.else_if_expressions().into_iter().flatten() {
            self.structural.insert(branch.else_if_token());
            self.structural.insert(branch.then_token());
        }
    }
}

/// Every reason a file did not parse, kept together so `GB000` can list them.
#[derive(Debug)]
pub struct ParseError {
    pub messages: Vec<String>,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let first = self
            .messages
            .first()
            .map_or("unknown parse error", String::as_str);
        write!(formatter, "{first}")?;

        if self.messages.len() > 1 {
            write!(formatter, " (and {} more)", self.messages.len() - 1)?;
        }

        Ok(())
    }
}

impl std::error::Error for ParseError {}

/// Byte offset to line and column, built once per file.
#[derive(Debug, Clone)]
pub struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    /// Build an index of line start offsets.
    #[must_use]
    pub fn new(source: &str) -> Self {
        let mut starts = vec![0];
        for (offset, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                starts.push(offset + 1);
            }
        }
        Self { starts }
    }

    /// Convert a byte offset to a 1-based line and column.
    #[must_use]
    pub fn line_col(&self, offset: usize) -> (usize, usize) {
        let line = self
            .starts
            .partition_point(|start| *start <= offset)
            .saturating_sub(1);
        (line + 1, offset - self.starts[line] + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::{LineIndex, ParsedFile};

    #[test]
    fn line_col_counts_from_one() {
        let index = LineIndex::new("one\ntwo\nthree");
        assert_eq!(index.line_col(0), (1, 1));
        assert_eq!(index.line_col(4), (2, 1));
        assert_eq!(index.line_col(8), (3, 1));
    }

    #[test]
    fn luau_syntax_parses() {
        let source = "local x: number = 1\nx += 2\nprint(`value {x}`)\n";
        assert!(ParsedFile::parse(source).is_ok());
    }

    #[test]
    fn if_expression_marks_its_structural_tokens() {
        let parsed = ParsedFile::parse("local x = if c then 1 else 2").expect("parse");
        let marked = parsed
            .tokens()
            .iter()
            .filter(|token| !token.token_type().is_trivia())
            .filter(|token| parsed.structural().contains(token.start_position().bytes()))
            .count();
        assert_eq!(marked, 3);
    }

    #[test]
    fn if_statement_marks_nothing() {
        let parsed = ParsedFile::parse("if c then print(1) else print(2) end").expect("parse");
        let marked = parsed
            .tokens()
            .iter()
            .filter(|token| parsed.structural().contains(token.start_position().bytes()))
            .count();
        assert_eq!(marked, 0);
    }

    #[test]
    fn if_expression_with_elseif_marks_every_branch() {
        let parsed =
            ParsedFile::parse("local x = if a then 1 elseif b then 2 else 3").expect("parse");
        let marked = parsed
            .tokens()
            .iter()
            .filter(|token| !token.token_type().is_trivia())
            .filter(|token| parsed.structural().contains(token.start_position().bytes()))
            .count();
        assert_eq!(marked, 5);
    }

    #[test]
    fn broken_source_is_an_error() {
        assert!(ParsedFile::parse("local = = =").is_err());
    }
}
