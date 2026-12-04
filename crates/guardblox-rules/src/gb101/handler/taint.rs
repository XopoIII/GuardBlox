//! Taint collection for one handler: locals, sanitizer shadows and table round trips.

use guardblox_syntax::full_moon::tokenizer::Symbol;

use super::{Handler, PLAYER_NAMES, block_end, is_assignment};
use crate::gb101::scan::{sanitized, tainted_direct};
use crate::tokens::Significant;

pub(super) fn tainted(handler: &Handler, tokens: &Significant<'_>) -> Vec<String> {
    let mut tainted = handler.params.clone();

    // A local assigned from a tainted name is tainted too, unless the name only picks
    // an entry out of a server table (`catalog[choice]`): that lookup selects a value
    // the server owns, it does not carry the client's value forward.
    for _ in 0..3 {
        let before = tainted.len();

        for index in handler.start..handler.end {
            if !tokens.symbol(index, Symbol::Local) {
                continue;
            }
            let Some(name) = tokens.identifier_at(index + 1) else {
                continue;
            };

            let end = tokens.statement_end(index);

            // `local amount = math.clamp(amount, 1, 100)` bounds the value: the write
            // below it is no longer the client's number. The same is true of a named
            // validator, so the name stops being tainted when it is shadowed.
            //
            // Only a top-level shadow bounds the whole body. A sanitizer inside an
            // `if`, a loop or a local function shadows one branch, not the value used
            // after it.
            if sanitized(tokens, index, end) {
                if top_level(tokens, handler.start, index) {
                    tainted.retain(|known| known != name);
                }
                continue;
            }

            if tainted_direct(tokens, index, end, &tainted)
                && !server_lookup(tokens, index, end, &tainted)
                && !tainted.iter().any(|known| known == name)
            {
                tainted.push(name.to_owned());
            }
        }

        // A table field written from a tainted value taints the table for the rest of
        // the body: `state.pending[player] = amount` followed by a read of
        // `state.pending[player]` is the same value coming back. This is name-based
        // and deliberately coarse; it closes the server-table hop that was silent.
        for index in handler.start..handler.end {
            if !is_assignment(tokens, index)
                || tokens.symbol(tokens.statement_start(index), Symbol::Local)
            {
                continue;
            }
            let Some(base) = assignment_base(tokens, index) else {
                continue;
            };
            if PLAYER_NAMES.contains(&base) || tainted.iter().any(|known| known == base) {
                continue;
            }
            let end = tokens.statement_end(index);
            if tainted_direct(tokens, index + 1, end, &tainted) {
                tainted.push(base.to_owned());
            }
        }

        if tainted.len() == before {
            break;
        }
    }

    tainted
}

/// The base name of a field or index assignment, such as `state` in
/// `state.pending[player] = amount`.
fn assignment_base<'a>(tokens: &'a Significant<'_>, assignment: usize) -> Option<&'a str> {
    let mut cursor = assignment.checked_sub(1)?;

    if tokens.symbol(cursor, Symbol::RightBracket) {
        let mut depth = 0usize;
        while cursor > 0 {
            if tokens.symbol(cursor, Symbol::RightBracket) {
                depth += 1;
            } else if tokens.symbol(cursor, Symbol::LeftBracket) {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    cursor = cursor.checked_sub(1)?;
                    break;
                }
            }
            cursor -= 1;
        }
    }

    let mut base = tokens.identifier_at(cursor)?;
    while cursor >= 2
        && tokens.symbol(cursor - 1, Symbol::Dot)
        && let Some(name) = tokens.identifier_at(cursor - 2)
    {
        cursor -= 2;
        base = name;
    }

    Some(base)
}

/// Whether `index` sits at the top level of the body that starts at `from`.
///
/// A sanitizer inside an `if`, a loop or a local function shadows one branch, not the
/// value used after it. Walking the openers is enough: the body is small and the scan is
/// linear per sanitizer.
fn top_level(tokens: &Significant<'_>, from: usize, index: usize) -> bool {
    for open in from..index {
        if !opens_block(tokens, open) {
            continue;
        }
        if block_end(tokens, open).is_some_and(|end| end > index) {
            return false;
        }
    }

    true
}

fn opens_block(tokens: &Significant<'_>, index: usize) -> bool {
    if tokens.symbol(index, Symbol::If) && tokens.expression_token(index) {
        return false;
    }

    tokens.symbol(index, Symbol::If)
        || tokens.symbol(index, Symbol::Function)
        || tokens.symbol(index, Symbol::While)
        || tokens.symbol(index, Symbol::For)
        || tokens.symbol(index, Symbol::Do)
        || tokens.symbol(index, Symbol::Repeat)
}

/// Whether the only tainted names in this assignment are keys to a lookup on a
/// server-owned object. `checkpoints:FindFirstChild(area)` selects a server child; the
/// result is not the client's value. A lookup on a receiver that is itself tainted is not
/// exempt: a child of a client instance keeps the client's identity.
fn server_lookup(tokens: &Significant<'_>, from: usize, to: usize, tainted: &[String]) -> bool {
    for index in from..=to {
        let Some(name) = tokens.identifier_at(index) else {
            continue;
        };
        if !matches!(
            name,
            "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstChildWhichIsA"
        ) {
            continue;
        }

        let Some(open) = (index + 1..=to).find(|token| tokens.symbol(*token, Symbol::LeftParen))
        else {
            continue;
        };
        let Some(close) = tokens.closing_paren(open) else {
            continue;
        };

        let receiver = index.checked_sub(2).and_then(|at| tokens.identifier_at(at));
        if receiver.is_some_and(|name| tainted.iter().any(|known| known == name)) {
            continue;
        }

        let outside = (from..=to).any(|token| {
            !(index..=close).contains(&token)
                && tokens
                    .identifier_at(token)
                    .is_some_and(|name| tainted.iter().any(|known| known == name))
        });

        if !outside {
            return true;
        }
    }

    false
}
