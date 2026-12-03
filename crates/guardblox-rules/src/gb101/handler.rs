//! One remote handler: locating it, its tainted parameters, and the token range of its
//! body.

use guardblox_core::Span;
use guardblox_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;

/// Instance properties that carry authoritative state.
const STATE: &[&str] = &["Value", "Health", "MaxHealth", "WalkSpeed", "JumpPower"];

/// Methods whose argument is trusted state. Calls that only send data to a client are
/// deliberately absent: echoing a value back is not authority. `SetAttribute` is absent
/// too: on the sample corpus it fired only on per-player settings such as keybinds, where
/// the client is the authority by design.
const PRIVILEGED: &[&str] = &[
    "SetAsync",
    "UpdateAsync",
    "IncrementAsync",
    "RemoveAsync",
    "Kick",
    "Teleport",
    "TeleportAsync",
    "PromptPurchase",
    "PromptProductPurchase",
];

/// One remote handler: its tainted parameters and the token range of its body.
pub(super) struct Handler {
    pub params: Vec<String>,
    pub start: usize,
    pub end: usize,
}

impl Handler {
    pub(super) fn from_parts(params: Vec<String>, start: usize, end: usize) -> Self {
        Self { params, start, end }
    }

    pub(super) fn parse(tokens: &Significant<'_>, index: usize) -> Option<Self> {
        let function = (index + 2..tokens.len())
            .take(16)
            .find(|token| tokens.symbol(*token, Symbol::Function))?;

        if !tokens.symbol(function + 1, Symbol::LeftParen) {
            return None;
        }

        let close = tokens.closing_paren(function + 1)?;
        let all = parameters(tokens, function + 1, close, false);
        let (player, params) = all.split_first()?;

        // `Remote.OnServerEvent` names the boundary. A `.On(...)` handler names it by
        // shape: a first parameter that is the player the server already owns.
        let event_named =
            tokens.identifier(index, "OnServerEvent") || tokens.identifier(index, "OnServerInvoke");

        if !event_named && !PLAYER_NAMES.contains(&player.as_str()) {
            return None;
        }

        let start = close + 1;
        let end = block_end(tokens, start)?;

        Some(Self {
            params: params.to_vec(),
            start,
            end,
        })
    }

    pub(super) fn tainted(&self, tokens: &Significant<'_>) -> Vec<String> {
        let mut tainted = self.params.clone();

        // A local assigned from a tainted name is tainted too, unless the name only picks
        // an entry out of a server table (`catalog[choice]`): that lookup selects a value
        // the server owns, it does not carry the client's value forward.
        for _ in 0..3 {
            let before = tainted.len();

            for index in self.start..self.end {
                if !tokens.symbol(index, Symbol::Local) {
                    continue;
                }
                let Some(name) = tokens.identifier_at(index + 1) else {
                    continue;
                };

                let end = tokens.statement_end(index);
                if tainted_direct(tokens, index, end, &tainted)
                    && !tainted.iter().any(|known| known == name)
                {
                    tainted.push(name.to_owned());
                }
            }

            if tainted.len() == before {
                break;
            }
        }

        tainted
    }

    /// Names bound to a fresh instance in this handler. Writing a client value into an
    /// instance the server just created is not authority over anything.
    fn created(&self, tokens: &Significant<'_>) -> Vec<String> {
        let mut created = Vec::new();

        for index in self.start..self.end {
            if tokens.symbol(index, Symbol::Local)
                && tokens.symbol(index + 2, Symbol::Equal)
                && tokens.identifier(index + 3, "Instance")
                && tokens.symbol(index + 4, Symbol::Dot)
                && tokens.identifier(index + 5, "new")
                && tokens.symbol(index + 6, Symbol::LeftParen)
            {
                if let Some(name) = tokens.identifier_at(index + 1) {
                    created.push(name.to_owned());
                }
            }
        }

        created
    }

    pub(super) fn sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<(Span, String, String)> {
        let mut out = Vec::new();
        let created = self.created(tokens);
        let mut stack: Vec<Vec<usize>> = Vec::new();
        let mut collecting: Option<Vec<usize>> = None;
        // Guard clauses: `if not ok then return end` protects the rest of the block.
        let mut guards: Vec<(usize, Vec<usize>)> = Vec::new();

        for index in self.start..self.end {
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
                        if tokens.symbol(index, Symbol::Then)
                            && (tokens.symbol(index + 1, Symbol::Return)
                                || tokens.identifier(index + 1, "continue"))
                            && is_guard_clause(tokens, index, &condition)
                        {
                            let depth = stack.len().saturating_sub(1);
                            guards.push((depth, condition.clone()));
                        }
                        stack.push(condition);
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

            // A condition that names the value is a check on it. It may be a weak check,
            // but a warning that ignores guards is not worth reading.
            let guarded = stack
                .iter()
                .flatten()
                .chain(guards.iter().flat_map(|(_, condition)| condition.iter()))
                .any(|token| {
                    tokens
                        .identifier_at(*token)
                        .is_some_and(|value| tainted.iter().any(|known| known == value))
                });
            if guarded {
                continue;
            }

            if tokens.symbol(index, Symbol::Dot)
                && STATE
                    .iter()
                    .any(|state| tokens.identifier(index + 1, state))
                && is_assignment(tokens, index + 2)
                && !lhs_base(tokens, index)
                    .is_some_and(|base| created.iter().any(|known| known == base))
            {
                let end = tokens.statement_end(index);
                if let Some(value) = tainted_in(tokens, index + 3, end, tainted) {
                    if let Some(span) = tokens.span(tokens.statement_start(index), end) {
                        let state = tokens.identifier_at(index + 1).unwrap_or("Value");
                        out.push((span, format!("the write at .{state}"), value));
                    }
                }
            }

            if tokens.symbol(index, Symbol::Colon)
                && PRIVILEGED
                    .iter()
                    .any(|method| tokens.identifier(index + 1, method))
                && tokens.symbol(index + 2, Symbol::LeftParen)
            {
                let Some(close) = tokens.closing_paren(index + 2) else {
                    continue;
                };

                if let Some(value) = tainted_in(tokens, index + 3, close, tainted) {
                    let method = tokens.identifier_at(index + 1).unwrap_or("this call");
                    if let Some(span) = tokens.span(index, close) {
                        out.push((span, format!(":{method}"), value));
                    }
                }
            }
        }

        out
    }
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

/// The first name of an assignment target, so `player.stats.Coins.Value` is `player`.
fn lhs_base<'a>(tokens: &'a Significant<'_>, dot: usize) -> Option<&'a str> {
    let mut dot = dot;

    loop {
        let name = dot.checked_sub(1)?;
        let field = tokens.identifier_at(name)?;

        match name.checked_sub(1) {
            Some(previous) if tokens.symbol(previous, Symbol::Dot) => dot = previous,
            _ => return Some(field),
        }
    }
}

fn is_assignment(tokens: &Significant<'_>, index: usize) -> bool {
    const OPERATORS: &[Symbol] = &[
        Symbol::Equal,
        Symbol::PlusEqual,
        Symbol::MinusEqual,
        Symbol::StarEqual,
        Symbol::SlashEqual,
        Symbol::DoubleSlashEqual,
        Symbol::PercentEqual,
        Symbol::CaretEqual,
        Symbol::TwoDotsEqual,
    ];
    OPERATORS
        .iter()
        .any(|operator| tokens.symbol(index, *operator))
}

pub(super) fn is_handler(tokens: &Significant<'_>, index: usize) -> bool {
    let event = tokens.identifier(index, "OnServerEvent")
        && tokens.symbol(index + 1, Symbol::Colon)
        && tokens.identifier(index + 2, "Connect");

    let invoke =
        tokens.identifier(index, "OnServerInvoke") && tokens.symbol(index + 1, Symbol::Equal);

    // A networking library such as BlinkBlox connects with `Net.Event.On(function(player, ..))`.
    let on = tokens.identifier(index, "On") && tokens.symbol(index + 1, Symbol::LeftParen);

    event || invoke || on
}

/// Names a handler gives the player parameter. Used to tell a remote from an ordinary
/// callback named `On`.
const PLAYER_NAMES: &[&str] = &["player", "Player", "plr", "sender", "who"];

pub(super) fn parameters(
    tokens: &Significant<'_>,
    open: usize,
    close: usize,
    skip_first: bool,
) -> Vec<String> {
    let mut params = Vec::new();
    let mut index = open + 1;
    let mut first = true;

    while index < close {
        if tokens.symbol(index, Symbol::Comma) {
            index += 1;
            continue;
        }

        let Some(name) = tokens.identifier_at(index) else {
            index += 1;
            continue;
        };

        // A handler's first parameter is the player, which the server owns.
        if !(first && skip_first) {
            params.push(name.to_owned());
        }
        first = false;

        while index < close && !tokens.symbol(index, Symbol::Comma) {
            index += 1;
        }
    }

    params
}

pub(super) fn block_end(tokens: &Significant<'_>, from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut pending_do = false;

    for index in from..tokens.len() {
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

/// Whether a tainted name appears outside square brackets: a table lookup selects a
/// server value, it does not carry the client's value forward.
fn tainted_direct(tokens: &Significant<'_>, from: usize, to: usize, tainted: &[String]) -> bool {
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

pub(super) fn tainted_in(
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
