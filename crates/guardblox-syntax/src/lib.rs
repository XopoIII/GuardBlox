//! Luau parsing. One entry point, one failure mode: a file either becomes an AST or a
//! `GB000` finding. There is no third option (ADR-006).

use full_moon::{ast::Ast, LuaVersion};

pub use full_moon;

/// A parsed Luau file plus the index needed to turn byte offsets into line and column.
#[derive(Debug)]
pub struct ParsedFile {
    pub ast: Ast,
    pub line_index: LineIndex,
}

impl ParsedFile {
    /// Parse Luau source.
    ///
    /// `full_moon` recovers from errors and still returns an AST; `GuardBlox` does not use a
    /// recovered tree, because a finding computed from a reconstructed file is a guess.
    pub fn parse(source: &str) -> Result<Self, ParseError> {
        let result = full_moon::parse_fallible(source, LuaVersion::luau());
        let messages: Vec<String> = result.errors().iter().map(ToString::to_string).collect();

        if messages.is_empty() {
            Ok(Self {
                ast: result.into_ast(),
                line_index: LineIndex::new(source),
            })
        } else {
            Err(ParseError { messages })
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
    fn broken_source_is_an_error() {
        assert!(ParsedFile::parse("local = = =").is_err());
    }
}
