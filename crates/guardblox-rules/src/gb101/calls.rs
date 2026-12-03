//! Calls from a handler into a local function in the same file.
//!
//! Without this, `award(player, amount)` hides the write inside `award`: the handler looks
//! clean and the actual sink is one function away. The rule follows the argument.

use guardblox_syntax::full_moon::tokenizer::Symbol;

use super::handler::{block_end, parameters, Handler};
use crate::tokens::Significant;

/// A function declared in this file.
pub(crate) struct LocalFn {
    pub name: String,
    pub params: Vec<String>,
    pub start: usize,
    pub end: usize,
}

/// A call into a local function, and which of its parameters received a tainted value.
pub(crate) struct Call {
    pub target: usize,
    pub param: usize,
}

/// Every `local function name(...)` in the file.
pub(crate) fn collect(tokens: &Significant<'_>) -> Vec<LocalFn> {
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
pub(crate) fn find(
    tokens: &Significant<'_>,
    handler: &Handler,
    functions: &[LocalFn],
    tainted: &[String],
) -> Vec<Call> {
    let mut out = Vec::new();

    for call in handler.calls(tokens, tainted) {
        if call.path.len() != 1 {
            continue;
        }
        let Some(target) = functions
            .iter()
            .position(|function| function.name == call.path[0])
        else {
            continue;
        };

        for param in call.arguments {
            out.push(Call { target, param });
        }
    }

    out
}
