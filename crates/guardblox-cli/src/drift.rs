//! `GB921`: the IDL and the code disagree about which client events exist.
//!
//! The IDL declares the contract; `Net.Event.On(...)` is where the server keeps it. An
//! event declared for clients with no handler is a surface nobody watches, and a handler
//! for an event that is not declared is a handler whose payload nothing validated.

use std::collections::{BTreeMap, BTreeSet};

use guardblox_core::{FileKind, Finding, Project, Span};
use guardblox_rules::blinknet;
use guardblox_rules::tokens::Significant;
use guardblox_syntax::ParsedFile;
use guardblox_syntax::blink;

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

/// `.<Event>.On(` handlers, whatever the generated module is called.
fn handlers(parsed: &ParsedFile, path: &std::path::Path) -> Vec<Handled> {
    let tokens = Significant::new(parsed);
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        let Some(name) = blinknet::event_name(&tokens, index) else {
            continue;
        };
        out.push(Handled {
            name: name.to_owned(),
            path: path.to_path_buf(),
            line: tokens.line(index).unwrap_or(1),
        });
    }

    out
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
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use guardblox_syntax::ParsedFile;

    use super::handlers;

    #[test]
    fn reads_a_wire_root_wrapped_in_profile_wrap() {
        let parsed = ParsedFile::parse(
            "Wire.Intent.On(Profile.wrap(\"net.Intent\", function(player, intent)\n\
             \tprint(intent)\n\
             end))",
        )
        .expect("fixture must parse");

        let found = handlers(&parsed, Path::new("Runtime.luau"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Intent");
        assert_eq!(found[0].line, 1);
    }
}
