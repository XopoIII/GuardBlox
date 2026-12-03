//! `BlinkBlox` listener detection, shared by `GB902` and `GB921`.
//!
//! The generated module can be called anything: `Net`, `Wire`, `Server`, or a local alias. The
//! rule therefore keys on the schema event name and the `.<Event>.On(...)` shape, not on a
//! hard-coded module root. A listener may be wrapped, as in
//! `Wire.Intent.On(Profile.wrap("net.Intent", function(player, intent) ... end))`.

use guardblox_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::{Handler, block_end, parameters};
use crate::tokens::Significant;

/// The event name in a `.<Event>.On(` call, independent of the module root.
#[must_use]
pub fn event_name<'a>(tokens: &'a Significant<'_>, on: usize) -> Option<&'a str> {
    if on < 2
        || !tokens.identifier(on, "On")
        || !tokens.symbol(on + 1, Symbol::LeftParen)
        || !tokens.symbol(on - 1, Symbol::Dot)
    {
        return None;
    }
    tokens.identifier_at(on - 2)
}

/// The listener body behind `.<Event>.On(...)`, including a `Profile.wrap` wrapper.
///
/// The first parameter is the player the server owns, whatever it is called.
pub(crate) fn handler(tokens: &Significant<'_>, on: usize) -> Option<Handler> {
    let function = (on + 2..tokens.len())
        .take(24)
        .find(|index| tokens.symbol(*index, Symbol::Function))?;
    if !tokens.symbol(function + 1, Symbol::LeftParen) {
        return None;
    }

    let close = tokens.closing_paren(function + 1)?;
    let all = parameters(tokens, function + 1, close, false);
    let (_, params) = all.split_first()?;

    let start = close + 1;
    let end = block_end(tokens, start)?;
    Some(Handler::from_parts(params.to_vec(), start, end))
}
