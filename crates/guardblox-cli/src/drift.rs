//! `GB921`: the IDL and the code disagree about which client events exist.
//!
//! The IDL declares the contract; `Net.Event.On(...)` is where the server keeps it. An
//! event declared for clients with no handler is a surface nobody watches, and a handler
//! for an event that is not declared is a handler whose payload nothing validated.

use std::collections::{BTreeMap, BTreeSet};

use guardblox_core::{FileKind, Finding, Project, Span};
use guardblox_syntax::ParsedFile;
use guardblox_syntax::blink;
use guardblox_syntax::full_moon::tokenizer::Symbol;

/// A client event declared in an IDL.
struct Declared {
    name: String,
    path: std::path::PathBuf,
    line: usize,
}

/// A handler found in code.
struct Handled {
    name: String,
    path: std::path::PathBuf,
    line: usize,
}

/// Compare the declared events with the handlers in code.
#[must_use]
pub fn check(project: &Project, switches: &BTreeMap<String, String>) -> Vec<Finding> {
    let meta = &guardblox_rules::idl::GB921;
    let enabled = match switches.get(meta.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => meta.default_enabled,
    };
    if !enabled {
        return Vec::new();
    }

    let mut declared = Vec::new();
    for file in &project.files {
        if file.kind != FileKind::Blink {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&file.path) else {
            continue;
        };
        for event in blink::parse(&source).events {
            if event.from() != Some("Client") {
                continue;
            }
            declared.push(Declared {
                name: event.name,
                path: file.relative.clone(),
                line: event.line,
            });
        }
    }

    // Without an IDL there is no contract to compare against.
    if declared.is_empty() {
        return Vec::new();
    }

    // A handler lives on the server. Client code listening to the same module is receiving
    // server events, not keeping the client contract.
    let mut handled = Vec::new();
    for file in &project.files {
        if file.kind != FileKind::Luau || file.run_context != guardblox_core::RunContext::Server {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&file.path) else {
            continue;
        };
        let Ok(parsed) = ParsedFile::parse(&source) else {
            continue;
        };
        handled.extend(handlers(&parsed, &file.relative));
    }

    // If no handler uses the `Net.Event.On` shape, this project keeps the contract some
    // other way (a generated dispatcher, for example) and there is nothing to compare.
    if handled.is_empty() {
        return Vec::new();
    }

    let handled_names: BTreeSet<&str> = handled.iter().map(|item| item.name.as_str()).collect();
    let declared_names: BTreeSet<&str> = declared.iter().map(|item| item.name.as_str()).collect();

    let mut out = Vec::new();

    for event in &declared {
        if handled_names.contains(event.name.as_str()) {
            continue;
        }
        out.push(finding(
            &event.path,
            event.line,
            format!(
                "event '{}' accepts client input, but no handler listens for it",
                event.name
            ),
            "Declare the event for clients only if the server handles it, or remove it from \
             the IDL.",
        ));
    }

    for item in &handled {
        if declared_names.contains(item.name.as_str()) {
            continue;
        }
        out.push(finding(
            &item.path,
            item.line,
            format!(
                "handler for '{}' has no matching client event in the IDL",
                item.name
            ),
            "Either the event is missing from the IDL, or this handler is dead code.",
        ));
    }

    out
}

/// `Net.Event.On(` handlers, where `Net` is the networking root.
fn handlers(parsed: &ParsedFile, path: &std::path::Path) -> Vec<Handled> {
    let tokens: Vec<_> = parsed
        .tokens()
        .iter()
        .filter(|token| !token.token_type().is_trivia())
        .collect();

    let mut out = Vec::new();
    for index in 0..tokens.len() {
        let Some(root) = identifier(tokens[index]) else {
            continue;
        };
        if root != "Net" && !root.ends_with("Net") {
            continue;
        }
        if !symbol(&tokens, index + 1, Symbol::Dot) {
            continue;
        }
        let Some(name) = identifier(tokens[index + 2]) else {
            continue;
        };
        if !symbol(&tokens, index + 3, Symbol::Dot) || !identifier_is(&tokens, index + 4, "On") {
            continue;
        }
        if !symbol(&tokens, index + 5, Symbol::LeftParen) {
            continue;
        }

        out.push(Handled {
            name: name.to_owned(),
            path: path.to_path_buf(),
            line: tokens[index].start_position().line(),
        });
    }

    out
}

fn identifier(token: &guardblox_syntax::full_moon::tokenizer::Token) -> Option<&str> {
    match token.token_type() {
        guardblox_syntax::full_moon::tokenizer::TokenType::Identifier { identifier } => {
            Some(identifier.as_str())
        }
        _ => None,
    }
}

fn identifier_is(
    tokens: &[&guardblox_syntax::full_moon::tokenizer::Token],
    index: usize,
    name: &str,
) -> bool {
    tokens.get(index).and_then(|token| identifier(token)) == Some(name)
}

fn symbol(
    tokens: &[&guardblox_syntax::full_moon::tokenizer::Token],
    index: usize,
    expected: Symbol,
) -> bool {
    matches!(
        tokens.get(index).map(|token| token.token_type()),
        Some(guardblox_syntax::full_moon::tokenizer::TokenType::Symbol { symbol }) if *symbol == expected
    )
}

fn finding(path: &std::path::Path, line: usize, message: String, help: &str) -> Finding {
    Finding {
        rule: guardblox_rules::idl::GB921.id.to_owned(),
        severity: guardblox_rules::idl::GB921.severity,
        path: path.to_path_buf(),
        line,
        column: 1,
        span: Span::new(0, 0),
        message,
        help: Some(help.to_owned()),
    }
}
