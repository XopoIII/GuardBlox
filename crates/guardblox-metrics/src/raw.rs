//! Raw line metrics: LOC, SLOC, comments, blanks and an approximate LLOC.

use std::collections::BTreeSet;

use guardblox_rules::tokens::Significant;
use guardblox_syntax::ParsedFile;
use guardblox_syntax::full_moon::tokenizer::{Symbol, Token, TokenType};

use super::functions::{Function, body_range};

/// The raw numbers for one file.
pub(crate) struct Raw {
    pub loc: usize,
    pub sloc: usize,
    pub comments: usize,
    pub blank: usize,
    pub lloc: usize,
}

pub(crate) fn measure(source: &str, parsed: &ParsedFile, lloc: usize) -> Raw {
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
        lloc,
    }
}

fn is_comment(token: &Token) -> bool {
    matches!(
        token.token_type(),
        TokenType::SingleLineComment { .. } | TokenType::MultiLineComment { .. }
    )
}

/// A logical line is a statement at bracket depth zero inside a function body, plus the
/// statements at module level. A function callback is still a statement in its caller, and
/// its body is counted on its own, so `Connect(function() ... end)` does not hide the body.
pub(crate) fn logical_lines(parsed: &ParsedFile, functions: &[Function]) -> usize {
    let tokens = Significant::new(parsed);
    let mut count = count_range(&tokens, 0, tokens.len());

    for function in functions {
        count += count_range(&tokens, function.start, function.end);
    }

    count
}

fn count_range(tokens: &Significant<'_>, start: usize, end: usize) -> usize {
    let mut count = 0usize;
    let mut depth = 0usize;
    let mut previous_line = 0usize;
    let mut after_semicolon = false;
    let mut index = start;

    while index < end {
        let line = tokens.line(index).unwrap_or(0);
        let starts = index == start || line != previous_line || after_semicolon;

        if tokens.symbol(index, Symbol::Function) {
            if starts && depth == 0 && !is_closer(tokens, index) {
                count += 1;
            }
            if let Some((_, _, stop)) = body_range(tokens, index) {
                previous_line = tokens.line(stop).unwrap_or(line);
                after_semicolon = false;
                index = stop + 1;
                continue;
            }
        }

        if depth == 0 && starts && !is_closer(tokens, index) {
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
        index += 1;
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

    use super::{logical_lines, measure};

    fn numbers(source: &str) -> (usize, usize, usize, usize, usize) {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let functions = crate::functions::collect(&parsed);
        let raw = measure(source, &parsed, logical_lines(&parsed, &functions));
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
    fn a_callback_body_is_counted_inside_the_call() {
        let (_, _, _, _, lloc) = numbers(
            "Remote.OnServerEvent:Connect(function(player, payload)\n\
             \tlocal amount = if payload then 10 else 20\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end)",
        );
        assert_eq!(lloc, 3);
    }

    #[test]
    fn semicolons_separate_logical_lines() {
        let (_, _, _, _, lloc) = numbers("local a = 1; local b = 2");
        assert_eq!(lloc, 2);
    }
}
