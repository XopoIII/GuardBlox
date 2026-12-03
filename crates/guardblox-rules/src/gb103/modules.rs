//! The shape of a module: what it exports, what it requires, and its local functions.
//!
//! Only the forms that carry a function across a boundary are read: `function M.name`,
//! `function M:name`, `M.name = function`, and a returned table literal such as
//! `return { buy = buy }`. A returned table is found even through `table.freeze(M)`.

use std::collections::{BTreeMap, BTreeSet};

use guardblox_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::calls::{self, LocalFn};
use crate::gb101::handler::{block_end, parameters};
use crate::tokens::Significant;

/// A function defined in a module and exported from it.
pub(crate) struct FnDef {
    pub params: Vec<String>,
    pub start: usize,
    pub end: usize,
    /// Declared with `:`, so `self` is the first parameter at the call site.
    pub method: bool,
}

/// The functions a module exports, by the name a caller uses.
pub(crate) fn exports(tokens: &Significant<'_>) -> BTreeMap<String, FnDef> {
    let returned = returned(tokens);
    let mut out = returned.literal;
    let tables = returned.tables;
    let locals = calls::collect(tokens);

    for (name, local) in returned.local_refs {
        if let Some(function) = locals.iter().find(|function| function.name == local) {
            out.entry(name).or_insert_with(|| from_local(function));
        }
    }

    for index in 0..tokens.len() {
        if tokens.symbol(index, Symbol::Function) {
            if let Some((base, name, method, open)) = function_head(tokens, index) {
                if tables.contains(base) {
                    if let Some(definition) = define(tokens, open, method) {
                        out.entry(name.to_owned()).or_insert(definition);
                    }
                }
            }
        }

        // `M.name = function(...)`
        let Some(base) = tokens.identifier_at(index) else {
            continue;
        };
        if !tables.contains(base) || !tokens.symbol(index + 1, Symbol::Dot) {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 2) else {
            continue;
        };
        if tokens.symbol(index + 3, Symbol::Equal)
            && tokens.symbol(index + 4, Symbol::Function)
            && tokens.symbol(index + 5, Symbol::LeftParen)
        {
            if let Some(definition) = define(tokens, index + 5, false) {
                out.entry(name.to_owned()).or_insert(definition);
            }
        }
    }

    out
}

fn from_local(function: &LocalFn) -> FnDef {
    FnDef {
        params: function.params.clone(),
        start: function.start,
        end: function.end,
        method: false,
    }
}

/// `function M.name(` / `function M:name(` at `index`.
fn function_head<'a>(
    tokens: &'a Significant<'a>,
    index: usize,
) -> Option<(&'a str, &'a str, bool, usize)> {
    let base = tokens.identifier_at(index + 1)?;
    let mut cursor = index + 2;
    let mut method = false;
    let mut name = None;

    while tokens.symbol(cursor, Symbol::Dot) || tokens.symbol(cursor, Symbol::Colon) {
        method = tokens.symbol(cursor, Symbol::Colon);
        let field = tokens.identifier_at(cursor + 1)?;
        if name.is_some() {
            // `function a.b.c(` is not a two-part export.
            return None;
        }
        name = Some(field);
        cursor += 2;
    }

    if !tokens.symbol(cursor, Symbol::LeftParen) {
        return None;
    }

    Some((base, name?, method, cursor))
}

fn define(tokens: &Significant<'_>, open: usize, method: bool) -> Option<FnDef> {
    let close = tokens.closing_paren(open)?;
    let start = close + 1;
    let end = block_end(tokens, start)?;

    Some(FnDef {
        params: parameters(tokens, open, close, false),
        start,
        end,
        method,
    })
}

/// What the module returns.
struct Returned {
    /// Names that stand for the module table, such as `M` in `return table.freeze(M)`.
    tables: BTreeSet<String>,
    /// Exported functions written directly in a returned table literal.
    literal: BTreeMap<String, FnDef>,
    /// `name = localFunction` inside a returned table literal.
    local_refs: BTreeMap<String, String>,
}

fn returned(tokens: &Significant<'_>) -> Returned {
    let mut out = Returned {
        tables: BTreeSet::new(),
        literal: BTreeMap::new(),
        local_refs: BTreeMap::new(),
    };

    let Some(start) = last_top_level_return(tokens) else {
        return out;
    };
    let end = tokens.statement_end(start);
    let mut expression = start + 1;

    if expression > end {
        return out;
    }

    if tokens.identifier(expression, "require") {
        return out;
    }

    // `return table.freeze(Store)` and friends: the table is the first name that is not
    // part of the call chain.
    if let Some(open) = (expression..=end).find(|index| tokens.symbol(*index, Symbol::LeftBrace)) {
        literal(tokens, open, &mut out);
        return out;
    }

    while expression <= end {
        if let Some(name) = tokens.identifier_at(expression) {
            if !WRAPPERS.contains(&name) {
                out.tables.insert(name.to_owned());
                break;
            }
        }
        expression += 1;
    }

    out
}

/// Read `{ name = function(...) ... end, other = localFunction }`.
fn literal(tokens: &Significant<'_>, open: usize, out: &mut Returned) {
    let Some(close) = closing_brace(tokens, open) else {
        return;
    };

    let mut index = open + 1;
    while index < close {
        if tokens.symbol(index, Symbol::LeftBrace) {
            index = closing_brace(tokens, index).map_or(close, |end| end + 1);
            continue;
        }

        let Some(name) = tokens.identifier_at(index) else {
            index += 1;
            continue;
        };
        if !tokens.symbol(index + 1, Symbol::Equal) {
            index += 1;
            continue;
        }

        let value = index + 2;
        if tokens.symbol(value, Symbol::Function) && tokens.symbol(value + 1, Symbol::LeftParen) {
            if let Some(definition) = define(tokens, value + 1, false) {
                index = definition.end + 1;
                out.literal.insert(name.to_owned(), definition);
                continue;
            }
        }

        if let Some(target) = tokens.identifier_at(value) {
            if tokens.symbol(value + 1, Symbol::Comma) || value + 1 == close {
                out.local_refs.insert(name.to_owned(), target.to_owned());
            }
        }

        index = value + 1;
    }
}

fn closing_brace(tokens: &Significant<'_>, open: usize) -> Option<usize> {
    let mut depth = 0usize;

    for index in open..tokens.len() {
        if tokens.symbol(index, Symbol::LeftBrace) {
            depth += 1;
        } else if tokens.symbol(index, Symbol::RightBrace) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }

    None
}

/// The last `return` outside any block.
fn last_top_level_return(tokens: &Significant<'_>) -> Option<usize> {
    let mut depth = 0usize;
    let mut pending_do = false;
    let mut found = None;

    for index in 0..tokens.len() {
        if tokens.expression_token(index) {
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
            depth = depth.saturating_sub(1);
        } else if tokens.symbol(index, Symbol::Return) && depth == 0 {
            found = Some(index);
        }
    }

    found
}

/// A local named `Alias` assigned from `require(...)`, and the argument range.
pub(crate) fn require_at(tokens: &Significant<'_>, index: usize) -> Option<(String, usize, usize)> {
    if !tokens.symbol(index, Symbol::Local) {
        return None;
    }
    let alias = tokens.identifier_at(index + 1)?;

    let end = tokens.statement_end(index);
    let equal = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal))?;
    if !tokens.identifier(equal + 1, "require") || !tokens.symbol(equal + 2, Symbol::LeftParen) {
        return None;
    }

    let open = equal + 2;
    let close = tokens.closing_paren(open)?;
    if close <= open + 1 {
        return None;
    }

    Some((alias.to_owned(), open + 1, close - 1))
}

/// Names that wrap the value a module returns.
const WRAPPERS: &[&str] = &["table", "freeze", "clone", "setmetatable", "require"];

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use guardblox_syntax::ParsedFile;

    use super::{exports, require_at, FnDef};
    use crate::tokens::Significant;

    fn module(source: &str) -> BTreeMap<String, FnDef> {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        exports(&Significant::new(&parsed))
    }

    #[test]
    fn reads_functions_on_a_frozen_table() {
        let found = module(
            "local Shop = {}\n\
             function Shop.buy(player, amount)\n\
             \tplayer.ledger.Value = amount\n\
             end\n\
             return table.freeze(Shop)",
        );
        assert!(found.contains_key("buy"));
        assert_eq!(found["buy"].params, vec!["player", "amount"]);
    }

    #[test]
    fn reads_methods_with_a_colon() {
        let found = module(
            "local Shop = {}\n\
             function Shop:buy(amount)\n\
             \tself.ledger.Value = amount\n\
             end\n\
             return Shop",
        );
        assert!(found["buy"].method);
    }

    #[test]
    fn reads_a_returned_table_literal() {
        let found = module(
            "local function buy(player, amount)\n\
             \tplayer.ledger.Value = amount\n\
             end\n\
             return { buy = buy }",
        );
        assert!(found.contains_key("buy"));
    }

    #[test]
    fn does_not_export_a_table_that_is_not_returned() {
        let found = module(
            "local Cache = {}\n\
             function Cache.clear() end\n\
             local Shop = {}\n\
             function Shop.buy() end\n\
             return Shop",
        );
        assert!(found.contains_key("buy"));
        assert!(!found.contains_key("clear"));
    }

    #[test]
    fn reads_a_require_alias() {
        let parsed = ParsedFile::parse(
            "local Purchases = require(script.Parent.Purchases)\nprint(Purchases)",
        )
        .expect("fixture must parse");
        let tokens = Significant::new(&parsed);
        let (alias, from, to) = require_at(&tokens, 0).expect("require");
        assert_eq!(alias, "Purchases");
        assert_eq!(from, 5);
        assert_eq!(to, 9);
    }
}
