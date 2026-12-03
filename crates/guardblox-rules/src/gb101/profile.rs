//! The `KeepBlox` profile sink: a write below a saved profile's `Data` table.
//!
//! The write is not a `.Value` write and not a privileged call, so `GB101` and `GB103` cannot
//! see it. The table is `profile.Data`, or a local alias of it, and the value is a client value
//! that has not been bounded.

use guardblox_core::Span;
use guardblox_syntax::full_moon::tokenizer::Symbol;

use super::handler::{Handler, is_assignment};
use super::scan::{call_at, guarded_mask, tainted_in};
use crate::tokens::Significant;

/// Writes below a profile's `Data` table, including through a local alias.
pub(crate) fn sinks<'a>(
    body: &Handler,
    tokens: &'a Significant<'a>,
    tainted: &[String],
) -> Vec<(Span, String, String)> {
    let guarded = guarded_mask(tokens, body.start, body.end, tainted);
    let aliases = aliases(body, tokens);
    let mut out = Vec::new();

    for index in body.start..body.end {
        if guarded[index - body.start] || !is_assignment(tokens, index) {
            continue;
        }

        let start = tokens.statement_start(index);
        if tokens.symbol(start, Symbol::Local) || !targets_profile(tokens, start, index, &aliases) {
            continue;
        }

        let end = tokens.statement_end(index);
        if end <= index || bounded(tokens, index + 1, end) {
            continue;
        }

        let Some(value) = tainted_in(tokens, index + 1, end, tainted) else {
            continue;
        };
        let Some(span) = tokens.span(start, end) else {
            continue;
        };

        out.push((span, path(tokens, start, index), value));
    }

    out.extend(call_sinks(body, tokens, tainted, &aliases, &guarded));
    out
}

/// Calls that hand the profile table and a client value to a function whose name says it
/// writes, such as `table.insert(profile.Data, amount)` or `Save.write(profile.Data, amount)`.
fn call_sinks<'a>(
    body: &Handler,
    tokens: &'a Significant<'a>,
    tainted: &[String],
    aliases: &[String],
    guarded: &[bool],
) -> Vec<(Span, String, String)> {
    let mut out = Vec::new();

    for index in body.start..body.end {
        if guarded[index - body.start] {
            continue;
        }
        let Some(call) = call_at(tokens, index) else {
            continue;
        };
        let Some(name) = call.path.last() else {
            continue;
        };
        if !is_writer(name) {
            continue;
        }
        let Some(open) = (index..body.end).find(|token| tokens.symbol(*token, Symbol::LeftParen))
        else {
            continue;
        };
        let Some(close) = tokens.closing_paren(open) else {
            continue;
        };

        let profile = call
            .args
            .iter()
            .position(|(from, to)| is_data(tokens, *from, *to, aliases));
        let Some(profile) = profile else {
            continue;
        };

        for (position, (from, to)) in call.args.iter().enumerate() {
            if position == profile {
                continue;
            }
            let Some(value) = tainted_in(tokens, *from, *to, tainted) else {
                continue;
            };
            let Some(span) = tokens.span(index, close) else {
                continue;
            };
            out.push((
                span,
                format!("{}(profile.Data)", call.path.join(".")),
                value,
            ));
            break;
        }
    }

    out
}

/// Function names that write their argument. The rule does not follow the body of an
/// arbitrary callee, so a read such as `Save.read(profile.Data, amount)` must stay quiet.
fn is_writer(name: &str) -> bool {
    matches!(
        name,
        "insert" | "write" | "save" | "set" | "update" | "edit" | "trade" | "tx"
    )
}

/// Locals bound to the profile's `Data` table, directly or through another alias.
fn aliases(body: &Handler, tokens: &Significant<'_>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();

    for _ in 0..3 {
        let before = out.len();

        for index in body.start..body.end {
            if !tokens.symbol(index, Symbol::Local) {
                continue;
            }
            let Some(name) = tokens.identifier_at(index + 1) else {
                continue;
            };
            if out.iter().any(|known| known == name) {
                continue;
            }

            let end = tokens.statement_end(index);
            let Some(equal) = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal))
            else {
                continue;
            };
            let rhs = equal + 1;
            if rhs <= end && is_data(tokens, rhs, end, &out) {
                out.push(name.to_owned());
            }
        }

        if out.len() == before {
            break;
        }
    }

    out
}

/// Whether the right-hand side names the `Data` table itself, or an existing alias of it.
fn is_data(tokens: &Significant<'_>, from: usize, to: usize, aliases: &[String]) -> bool {
    // The table itself: `profile.Data`, `held.Data`, `answer.profile.Data`.
    for index in from..=to {
        if !tokens.identifier(index, "Data") || index == from {
            continue;
        }
        if !tokens.symbol(index - 1, Symbol::Dot) {
            continue;
        }
        // `profile.Data.coins` is a field of the table, not the table; only the end of the
        // path (`profile.Data`, `profile.Data :: any`) binds the whole table.
        if !tokens.symbol(index + 1, Symbol::Dot) && !tokens.symbol(index + 1, Symbol::LeftBracket)
        {
            return true;
        }
    }

    // Another alias: `local copy = data`.
    let Some(first) = tokens.identifier_at(from) else {
        return false;
    };
    aliases.iter().any(|known| known == first)
        && (from + 1 > to
            || tokens.symbol(from + 1, Symbol::TwoColons)
            || tokens.symbol(from + 1, Symbol::RightParen))
}

/// Whether the assignment's left side writes below a profile's `Data`.
fn targets_profile(tokens: &Significant<'_>, from: usize, to: usize, aliases: &[String]) -> bool {
    if let Some(root) = tokens.identifier_at(from)
        && aliases.iter().any(|known| known == root)
    {
        return true;
    }

    (from..to).any(|index| {
        tokens.identifier(index, "Data") && index > from && tokens.symbol(index - 1, Symbol::Dot)
    })
}

/// The source text of the left side, so the finding names the write.
fn path(tokens: &Significant<'_>, from: usize, to: usize) -> String {
    let mut out = String::new();

    for index in from..to {
        if let Some(name) = tokens.identifier_at(index) {
            out.push_str(name);
        } else if tokens.symbol(index, Symbol::Dot) {
            out.push('.');
        } else if tokens.symbol(index, Symbol::Colon) {
            out.push(':');
        } else if tokens.symbol(index, Symbol::LeftBracket) {
            out.push('[');
        } else if tokens.symbol(index, Symbol::RightBracket) {
            out.push(']');
        } else if tokens.symbol(index, Symbol::Comma) {
            out.push_str(", ");
        }
    }

    out
}

/// Whether the whole right-hand side is a bound, such as `math.clamp(value, 0, 100)`.
///
/// `tonumber` is deliberately absent: it proves the type, not the range.
fn bounded(tokens: &Significant<'_>, from: usize, to: usize) -> bool {
    let Some(first) = tokens.identifier_at(from) else {
        return false;
    };
    let mut cursor = from + 1;
    let mut callee = vec![first];

    while tokens.symbol(cursor, Symbol::Dot) || tokens.symbol(cursor, Symbol::Colon) {
        let Some(next) = tokens.identifier_at(cursor + 1) else {
            return false;
        };
        callee.push(next);
        cursor += 2;
    }

    if !tokens.symbol(cursor, Symbol::LeftParen) {
        return false;
    }
    let Some(close) = tokens.closing_paren(cursor) else {
        return false;
    };

    close == to && callee == ["math", "clamp"]
}
