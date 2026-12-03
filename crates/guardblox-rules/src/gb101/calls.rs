//! Calls from a handler into a local function in the same file.
//!
//! Without this, `award(player, amount)` hides the write inside `award`: the handler looks
//! clean and the actual sink is one function away. The rule follows the argument.

use guardblox_syntax::full_moon::tokenizer::Symbol;

use super::handler::{block_end, parameters, tainted_in, Handler};
use crate::tokens::Significant;

/// A function declared in this file.
pub(super) struct LocalFn {
    pub name: String,
    pub params: Vec<String>,
    pub start: usize,
    pub end: usize,
}

/// A call into a local function, and which of its parameters received a tainted value.
pub(super) struct Call {
    pub target: usize,
    pub param: usize,
}

/// Every `local function name(...)` in the file.
pub(super) fn collect(tokens: &Significant<'_>) -> Vec<LocalFn> {
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Local) || !tokens.symbol(index + 1, Symbol::Function) {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 2) else {
            continue;
        };
        if !tokens.symbol(index + 3, Symbol::LeftParen) {
            continue;
        }
        let Some(close) = tokens.closing_paren(index + 3) else {
            continue;
        };

        let start = close + 1;
        let Some(end) = block_end(tokens, start) else {
            continue;
        };

        out.push(LocalFn {
            name: name.to_owned(),
            params: parameters(tokens, index + 3, close, false),
            start,
            end,
        });
    }

    out
}

/// Calls inside `handler` that pass a tainted value into a local function.
pub(super) fn find(
    tokens: &Significant<'_>,
    handler: &Handler,
    functions: &[LocalFn],
    tainted: &[String],
) -> Vec<Call> {
    let mut out = Vec::new();

    for index in handler.start..handler.end {
        let Some(name) = tokens.identifier_at(index) else {
            continue;
        };
        let Some(target) = functions.iter().position(|function| function.name == name) else {
            continue;
        };
        if !tokens.symbol(index + 1, Symbol::LeftParen) {
            continue;
        }
        let Some(close) = tokens.closing_paren(index + 1) else {
            continue;
        };

        let mut argument = 0usize;
        let mut depth = 0usize;
        let mut start = index + 2;

        for token in index + 2..=close {
            if tokens.symbol(token, Symbol::LeftParen)
                || tokens.symbol(token, Symbol::LeftBrace)
                || tokens.symbol(token, Symbol::LeftBracket)
            {
                depth += 1;
            }
            if tokens.symbol(token, Symbol::RightParen)
                || tokens.symbol(token, Symbol::RightBrace)
                || tokens.symbol(token, Symbol::RightBracket)
            {
                depth = depth.saturating_sub(1);
            }

            let boundary = token == close || (tokens.symbol(token, Symbol::Comma) && depth == 0);

            if boundary {
                let end = token.saturating_sub(1);
                if start <= end && tainted_in(tokens, start, end, tainted).is_some() {
                    out.push(Call {
                        target,
                        param: argument,
                    });
                }
                argument += 1;
                start = token + 1;
            }
        }
    }

    out
}
