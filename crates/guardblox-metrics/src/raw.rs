//! Raw line metrics: LOC, SLOC, comments, blanks and an approximate LLOC.

use std::collections::BTreeSet;

use guardblox_rules::tokens::Significant;
use guardblox_syntax::full_moon::tokenizer::{Symbol, Token, TokenType};
use guardblox_syntax::ParsedFile;

/// The raw numbers for one file.
pub(crate) struct Raw {
    pub loc: usize,
    pub sloc: usize,
    pub comments: usize,
    pub blank: usize,
    pub lloc: usize,
}

pub(crate) fn measure(source: &str, parsed: &ParsedFile) -> Raw {
    let loc = source.lines().count();
    let mut code = BTreeSet::new();
    let mut comments = BTreeSet::new();

    for token in parsed.tokens() {
        // The lexer appends an EOF token; it is not a line of code.
        if matches!(token.token_type(), TokenType::Eof) {
            continue;
        }

        let start = token.start_position().line();
        let end = token.end_position().line();

        if token.token_type().is_trivia() {
            if is_comment(token) {
                comments.extend(start..=end);
            }
        } else {
            code.extend(start..=end);
        }
    }

    let sloc = code.len();
    let comment_only = comments.iter().filter(|line| !code.contains(line)).count();
    let used = code.union(&comments).count();

    Raw {
        loc,
        sloc,
        comments: comment_only,
        blank: loc.saturating_sub(used),
        lloc: logical_lines(parsed),
    }
}

fn is_comment(token: &Token) -> bool {
    matches!(
        token.token_type(),
        TokenType::SingleLineComment { .. } | TokenType::MultiLineComment { .. }
    )
}

/// A logical line is a statement at bracket depth zero. The approximation is deliberate:
/// a table constructor spanning ten lines is one logical line, and a statement continued
/// with an operator at the start of the next line is one as well for the common cases.
fn logical_lines(parsed: &ParsedFile) -> usize {
    let tokens = Significant::new(parsed);
    let mut count = 0usize;
    let mut depth = 0usize;
    let mut previous_line = 0usize;
    let mut after_semicolon = false;

    for index in 0..tokens.len() {
        let line = tokens.line(index).unwrap_or(0);
        let starts = index == 0 || line != previous_line || after_semicolon;

        if depth == 0 && starts && !is_closer(&tokens, index) {
            count += 1;
        }

        if tokens.symbol(index, Symbol::LeftParen)
            || tokens.symbol(index, Symbol::LeftBrace)
            || tokens.symbol(index, Symbol::LeftBracket)
        {
            depth += 1;
        } else if tokens.symbol(index, Symbol::RightParen)
            || tokens.symbol(index, Symbol::RightBrace)
            || tokens.symbol(index, Symbol::RightBracket)
        {
            depth = depth.saturating_sub(1);
        }

        after_semicolon = tokens.symbol(index, Symbol::Semicolon);
        previous_line = line;
    }

    count
}

/// Tokens that continue or close a statement rather than start one.
fn is_closer(tokens: &Significant<'_>, index: usize) -> bool {
    tokens.symbol(index, Symbol::End)
        || tokens.symbol(index, Symbol::Until)
        || tokens.symbol(index, Symbol::Else)
        || tokens.symbol(index, Symbol::ElseIf)
        || tokens.symbol(index, Symbol::Then)
        || tokens.symbol(index, Symbol::Do)
}

#[cfg(test)]
mod tests {
    use guardblox_syntax::ParsedFile;

    use super::measure;

    fn numbers(source: &str) -> (usize, usize, usize, usize, usize) {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let raw = measure(source, &parsed);
        (raw.loc, raw.sloc, raw.comments, raw.blank, raw.lloc)
    }

    #[test]
    fn counts_lines_comments_and_blanks() {
        let (loc, sloc, comments, blank, _) = numbers(
            "-- a comment\n\
             local value = 1\n\
             \n\
             --[[ another\n\
             comment ]]\n\
             print(value)",
        );
        assert_eq!(loc, 6);
        assert_eq!(sloc, 2);
        assert_eq!(comments, 3);
        assert_eq!(blank, 1);
    }

    #[test]
    fn the_end_of_file_token_is_not_a_line() {
        let (loc, sloc, comments, blank, _) = numbers("local value = 1");
        assert_eq!(loc, 1);
        assert_eq!(sloc, 1);
        assert_eq!(comments, 0);
        assert_eq!(blank, 0);
    }

    #[test]
    fn a_trailing_comment_does_not_make_the_line_a_comment() {
        let (_, sloc, comments, blank, _) = numbers("local value = 1 -- note");
        assert_eq!(sloc, 1);
        assert_eq!(comments, 0);
        assert_eq!(blank, 0);
    }

    #[test]
    fn a_multiline_table_is_one_logical_line() {
        let (_, _, _, _, lloc) = numbers(
            "local t = {\n\
             \tone = 1,\n\
             \ttwo = 2,\n\
             }\n\
             print(t)",
        );
        assert_eq!(lloc, 2);
    }

    #[test]
    fn semicolons_separate_logical_lines() {
        let (_, _, _, _, lloc) = numbers("local a = 1; local b = 2");
        assert_eq!(lloc, 2);
    }
}
