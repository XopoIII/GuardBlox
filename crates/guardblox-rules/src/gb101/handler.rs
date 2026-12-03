//! One remote handler: locating it, its tainted parameters, and the token range of its
//! body.

use guardblox_core::Span;
use guardblox_syntax::full_moon::tokenizer::Symbol;

use super::scan::{CallSite, call_at, guarded_mask, sanitized, tainted_direct, tainted_in};
use crate::tokens::Significant;

/// Instance properties that carry authoritative state.
const STATE: &[&str] = &["Value"];

/// Humanoid properties whose value is gameplay state. GB105 owns these; keeping them out of
/// GB101 means one exploit produces one finding, with the specific message.
const HUMANOID: &[&str] = &[
    "Health",
    "MaxHealth",
    "WalkSpeed",
    "JumpPower",
    "JumpHeight",
    "Jump",
    "UseJumpPower",
];

/// Transform and velocity properties. A client value written into one of these moves a part or a
/// character: the movement half of the trust boundary, which `GB109` owns.
const TRANSFORM: &[&str] = &[
    "CFrame",
    "Position",
    "Velocity",
    "AssemblyLinearVelocity",
    "AssemblyAngularVelocity",
    "VectorVelocity",
    "LinearVelocity",
    "AngularVelocity",
];

/// Calls that move a model or a character. The argument is a destination, and a destination from
/// a client is the same authority as a transform write.
const TRANSFORM_CALLS: &[&str] = &["PivotTo", "MoveTo", "SetPrimaryPartCFrame"];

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
pub(crate) struct Handler {
    pub params: Vec<String>,
    pub start: usize,
    pub end: usize,
}

impl Handler {
    pub(crate) fn from_parts(params: Vec<String>, start: usize, end: usize) -> Self {
        Self { params, start, end }
    }

    pub(crate) fn parse(tokens: &Significant<'_>, index: usize) -> Option<Self> {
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

    pub(crate) fn tainted(&self, tokens: &Significant<'_>) -> Vec<String> {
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

                // `local amount = math.clamp(amount, 1, 100)` bounds the value: the write
                // below it is no longer the client's number. The same is true of a named
                // validator, so the name stops being tainted when it is shadowed.
                //
                // Only a top-level shadow bounds the whole body. A sanitizer inside an
                // `if`, a loop or a local function shadows one branch, not the value used
                // after it.
                if sanitized(tokens, index, end) {
                    if top_level(tokens, self.start, index) {
                        tainted.retain(|known| known != name);
                    }
                    continue;
                }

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
                && let Some(name) = tokens.identifier_at(index + 1)
            {
                created.push(name.to_owned());
            }
        }

        created
    }

    pub(crate) fn sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<(Span, String, String)> {
        let mut out = self.property_sinks(tokens, tainted, STATE);
        out.extend(self.privileged_sinks(tokens, tainted));
        out
    }

    /// Humanoid state writes; GB105 reports these instead of GB101.
    pub(crate) fn humanoid_sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<(Span, String, String)> {
        let mut out = self.property_sinks(tokens, tainted, HUMANOID);
        out.extend(self.call_sinks(tokens, tainted, &["ChangeState"]));
        out
    }

    /// Transform and velocity writes, and the calls that move a model or a character. `GB109`
    /// reports these instead of `GB101`.
    pub(crate) fn transform_sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<(Span, String, String)> {
        let mut out = self.property_sinks(tokens, tainted, TRANSFORM);
        out.extend(self.call_sinks(tokens, tainted, TRANSFORM_CALLS));
        out
    }

    /// Writes below a saved profile's `Data` table. `GB905` reports these.
    pub(crate) fn profile_sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<(Span, String, String)> {
        super::profile::sinks(self, tokens, tainted)
    }

    fn property_sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
        properties: &[&str],
    ) -> Vec<(Span, String, String)> {
        let mut out = Vec::new();
        let created = self.created(tokens);
        let guarded = guarded_mask(tokens, self.start, self.end, tainted);

        for index in self.start..self.end {
            if guarded[index - self.start] {
                continue;
            }

            if tokens.symbol(index, Symbol::Dot)
                && properties
                    .iter()
                    .any(|property| tokens.identifier(index + 1, property))
                && is_assignment(tokens, index + 2)
                && !lhs_base(tokens, index)
                    .is_some_and(|base| created.iter().any(|known| known == base))
            {
                let end = tokens.statement_end(index);
                if let Some(value) = tainted_in(tokens, index + 3, end, tainted)
                    && let Some(span) = tokens.span(tokens.statement_start(index), end)
                {
                    let property = tokens.identifier_at(index + 1).unwrap_or("Value");
                    out.push((span, format!("the write at .{property}"), value));
                }
            }
        }

        out
    }

    fn privileged_sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<(Span, String, String)> {
        self.call_sinks(tokens, tainted, PRIVILEGED)
    }

    /// Method calls whose argument is trusted state, such as `:SetAsync(value)` or `:PivotTo(cf)`.
    fn call_sinks<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
        methods: &[&str],
    ) -> Vec<(Span, String, String)> {
        let guarded = guarded_mask(tokens, self.start, self.end, tainted);
        let mut out = Vec::new();

        for index in self.start..self.end {
            if guarded[index - self.start] {
                continue;
            }

            if tokens.symbol(index, Symbol::Colon)
                && methods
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

    /// Calls in this body that pass a tainted value into their arguments, skipping calls
    /// that sit after a guard clause.
    pub(crate) fn calls<'a>(
        &self,
        tokens: &'a Significant<'a>,
        tainted: &[String],
    ) -> Vec<CallSite> {
        let guarded = guarded_mask(tokens, self.start, self.end, tainted);
        let mut out = Vec::new();

        for index in self.start..self.end {
            if guarded[index - self.start] {
                continue;
            }

            let Some(call) = call_at(tokens, index) else {
                continue;
            };

            let arguments: Vec<usize> = call
                .args
                .iter()
                .enumerate()
                .filter(|(_, (from, to))| tainted_direct(tokens, *from, *to, tainted))
                .map(|(position, _)| position)
                .collect();

            if arguments.is_empty() {
                continue;
            }

            out.push(CallSite {
                path: call.path,
                method: call.method,
                arguments,
            });
        }

        out
    }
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

pub(crate) fn is_assignment(tokens: &Significant<'_>, index: usize) -> bool {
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

pub(crate) fn is_handler(tokens: &Significant<'_>, index: usize) -> bool {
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

pub(crate) fn parameters(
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

pub(crate) fn block_end(tokens: &Significant<'_>, from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut pending_do = false;

    // `from` is the first token of the body, so it can itself open a block. Scanning from
    // there (not from `from + 1`) is what makes `function f() if ... end end` end at the
    // right `end`.
    for index in from..tokens.len() {
        // `local x = if c then a else b` is an expression: it has no `end` and must not
        // increment the block depth.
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
