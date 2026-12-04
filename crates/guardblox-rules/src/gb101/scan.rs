//! Token scans shared by the handler rules: calls, guards and taint lookups.

use guardblox_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;

pub(crate) struct CallSite {
    /// The dotted name, such as `Purchase.buy` or `award`.
    pub path: Vec<String>,
    /// Whether the last step used `:` rather than `.`.
    pub method: bool,
    /// Argument positions (0-based) that carry a tainted value.
    pub arguments: Vec<usize>,
}

/// A call expression: its dotted path and argument ranges.
pub(crate) struct CallExpr {
    pub path: Vec<String>,
    pub method: bool,
    pub args: Vec<(usize, usize)>,
}

/// Recognise a call starting at `index`, such as `award(` or `Purchase.buy(`.
pub(crate) fn call_at(tokens: &Significant<'_>, index: usize) -> Option<CallExpr> {
    // `Purchase.buy(` is one call, detected at `Purchase`; `buy` on its own would be a
    // second, phantom call.
    if index > 0
        && (tokens.symbol(index - 1, Symbol::Dot) || tokens.symbol(index - 1, Symbol::Colon))
    {
        return None;
    }

    let mut path = vec![tokens.identifier_at(index)?.to_owned()];
    let mut method = false;
    let mut cursor = index + 1;

    loop {
        let separator = if tokens.symbol(cursor, Symbol::Colon) {
            Some(Symbol::Colon)
        } else if tokens.symbol(cursor, Symbol::Dot) {
            Some(Symbol::Dot)
        } else {
            None
        };
        let Some(separator) = separator else {
            break;
        };
        let Some(next) = tokens.identifier_at(cursor + 1) else {
            break;
        };

        method = separator == Symbol::Colon;
        path.push(next.to_owned());
        cursor += 2;
    }

    if !tokens.symbol(cursor, Symbol::LeftParen) {
        return None;
    }
    let close = tokens.closing_paren(cursor)?;

    Some(CallExpr {
        path,
        method,
        args: argument_ranges(tokens, cursor, close),
    })
}

/// The token ranges of a call's arguments, excluding the parentheses.
fn argument_ranges(tokens: &Significant<'_>, open: usize, close: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = open + 1;

    for token in open + 1..=close {
        if token == close {
            break;
        }

        if tokens.symbol(token, Symbol::LeftParen)
            || tokens.symbol(token, Symbol::LeftBrace)
            || tokens.symbol(token, Symbol::LeftBracket)
        {
            depth += 1;
        } else if tokens.symbol(token, Symbol::RightParen)
            || tokens.symbol(token, Symbol::RightBrace)
            || tokens.symbol(token, Symbol::RightBracket)
        {
            depth = depth.saturating_sub(1);
        } else if tokens.symbol(token, Symbol::Comma) && depth == 0 {
            if start < token {
                out.push((start, token - 1));
            }
            start = token + 1;
        }
    }

    if start < close {
        out.push((start, close - 1));
    }

    out
}

/// Tokens protected by a condition that names a tainted value: an `if` whose condition
/// checks the value, and a guard clause that returns when the check fails.
pub(crate) fn guarded_mask(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    tainted: &[String],
) -> Vec<bool> {
    let mut mask = vec![false; end.saturating_sub(start)];
    let mut stack: Vec<Vec<usize>> = Vec::new();
    let mut collecting: Option<Vec<usize>> = None;
    let mut guards: Vec<(usize, Vec<usize>)> = Vec::new();

    for index in start..end {
        // The structural tokens of an `if` expression are not block delimiters.
        if tokens.expression_token(index) {
            continue;
        }

        if tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::While)
            || tokens.symbol(index, Symbol::For)
        {
            collecting = Some(Vec::new());
            continue;
        }

        if tokens.symbol(index, Symbol::Function) || tokens.symbol(index, Symbol::Repeat) {
            stack.push(Vec::new());
            continue;
        }

        if tokens.symbol(index, Symbol::Then) || tokens.symbol(index, Symbol::Do) {
            match collecting.take() {
                Some(condition) => {
                    // A condition that merely uses the value is not a check. An
                    // `if coins.Value >= price then` is the exploit's precondition, not
                    // a validation of `price`.
                    let validation = is_validation_condition(tokens, &condition);
                    if tokens.symbol(index, Symbol::Then)
                        && validation
                        && (tokens.symbol(index + 1, Symbol::Return)
                            || tokens.identifier(index + 1, "continue"))
                        && is_guard_clause(tokens, index, &condition)
                    {
                        let depth = stack.len().saturating_sub(1);
                        guards.push((depth, condition.clone()));
                    }
                    stack.push(if validation { condition } else { Vec::new() });
                }
                None => stack.push(Vec::new()),
            }
            continue;
        }

        if tokens.symbol(index, Symbol::ElseIf) {
            stack.pop();
            collecting = Some(Vec::new());
            continue;
        }

        if tokens.symbol(index, Symbol::Else) {
            stack.pop();
            stack.push(Vec::new());
            continue;
        }

        if tokens.symbol(index, Symbol::End) || tokens.symbol(index, Symbol::Until) {
            stack.pop();
            guards.retain(|(depth, _)| *depth <= stack.len());
            continue;
        }

        if let Some(condition) = collecting.as_mut() {
            condition.push(index);
            continue;
        }

        // A condition that names the value is a check on it. It may be a weak check, but
        // a warning that ignores guards is not worth reading.
        mask[index - start] = stack
            .iter()
            .flatten()
            .chain(guards.iter().flat_map(|(_, condition)| condition.iter()))
            .any(|token| {
                tokens
                    .identifier_at(*token)
                    .is_some_and(|value| tainted.iter().any(|known| known == value))
            });
    }

    mask
}

/// Whether the `if` whose `then` is at `then_index` is a guard clause: a block whose only
/// statement is a return or a continue.
fn is_guard_clause(tokens: &Significant<'_>, then_index: usize, _condition: &[usize]) -> bool {
    let Some(end) = block_end_after(tokens, then_index + 1) else {
        return false;
    };

    // Anything that opens a block or declares a local between the return and the end means
    // the block does more than bail out.
    !(then_index + 1..end).any(|index| {
        tokens.symbol(index, Symbol::Local)
            || tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::For)
            || tokens.symbol(index, Symbol::While)
            || tokens.symbol(index, Symbol::Function)
            || tokens.symbol(index, Symbol::Do)
    })
}

fn block_end_after(tokens: &Significant<'_>, from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut pending_do = false;

    for index in from..tokens.len() {
        if tokens.symbol(index, Symbol::If) && tokens.expression_token(index) {
            continue;
        }

        if tokens.symbol(index, Symbol::While) || tokens.symbol(index, Symbol::For) {
            depth += 1;
            pending_do = true;
        } else if tokens.symbol(index, Symbol::Do) {
            if pending_do {
                pending_do = false;
            } else {
                depth += 1;
            }
        } else if tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::Function)
            || tokens.symbol(index, Symbol::Repeat)
        {
            depth += 1;
        } else if tokens.symbol(index, Symbol::End) || tokens.symbol(index, Symbol::Until) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }

    None
}

pub(crate) fn tainted_direct(
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    tainted: &[String],
) -> bool {
    let mut depth = 0usize;

    for index in from..=to {
        if tokens.symbol(index, Symbol::LeftBracket) {
            depth += 1;
            continue;
        }
        if tokens.symbol(index, Symbol::RightBracket) {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth == 0
            && tokens
                .identifier_at(index)
                .is_some_and(|value| tainted.iter().any(|known| known == value))
        {
            return true;
        }
    }

    false
}

pub(crate) fn tainted_in(
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    tainted: &[String],
) -> Option<String> {
    (from..=to).find_map(|index| {
        tokens
            .identifier_at(index)
            .filter(|value| tainted.iter().any(|known| known == value))
            .map(ToOwned::to_owned)
    })
}

/// Whether the declaration whose `local` is at `index` binds a call that bounds or
/// validates its argument, such as `math.clamp(value, 1, 100)` or `validate(value)`.
pub(crate) fn sanitized(tokens: &Significant<'_>, index: usize, end: usize) -> bool {
    let Some(equal) = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal)) else {
        return false;
    };
    let rhs = equal + 1;
    let Some(first) = tokens.identifier_at(rhs) else {
        return false;
    };

    let mut callee = vec![first];
    let mut cursor = rhs + 1;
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
    if close != end {
        return false;
    }

    let last = callee.last().copied().unwrap_or_default();
    matches!(last, "validate" | "sanitize" | "normalize")
        || callee == ["math", "clamp"]
        || callee == ["typeof"]
}

/// Whether a condition is a check on the value: a type/instance/nil test, a bounded
/// length, or a comparison against a literal. A comparison against another variable is
/// not a validation; it is business logic.
fn is_validation_condition(tokens: &Significant<'_>, condition: &[usize]) -> bool {
    let mut comparison = false;
    let mut literal = false;

    for index in condition {
        if tokens.identifier(*index, "typeof")
            || tokens.identifier(*index, "IsA")
            || tokens.identifier(*index, "IsDescendantOf")
            || tokens.identifier(*index, "nil")
            || tokens.symbol(*index, Symbol::Nil)
            || tokens.identifier(*index, "utf8")
            || tokens.identifier(*index, "math")
            || tokens.symbol(*index, Symbol::Hash)
        {
            return true;
        }

        if tokens.symbol(*index, Symbol::LessThan)
            || tokens.symbol(*index, Symbol::LessThanEqual)
            || tokens.symbol(*index, Symbol::GreaterThan)
            || tokens.symbol(*index, Symbol::GreaterThanEqual)
            || tokens.symbol(*index, Symbol::TildeEqual)
            || tokens.symbol(*index, Symbol::TwoEqual)
        {
            comparison = true;
        }
        if tokens.number(*index) {
            literal = true;
        }

        if let Some(name) = tokens.identifier_at(*index) {
            let name = name.to_ascii_lowercase();
            if ["is", "can", "valid", "check", "allowed", "ensure", "guard"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            {
                return true;
            }
        }
    }

    comparison && literal
}
