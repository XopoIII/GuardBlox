//! `GB107`: a client value chooses the index of a table write.
//!
//! `inventory[slot] = true` lets the client pick which slot changes. A catalog read is
//! safe: the server table chooses the value. A write is not, unless the key was checked
//! against a server-owned set first. The rule is opt-in because inventory keys are often
//! exactly what a remote is allowed to send.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::calls;
use crate::gb101::handler::{Handler, is_handler};
use crate::gb101::scan::{guarded_mask, tainted_direct};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB107",
    name: "remote-arg-indexes-a-write",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client value is the index of a table write",
    default_enabled: false,
};

/// Reports tainted bracket keys on the left of an assignment.
pub struct Gb107;

impl Rule for Gb107 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = calls::collect(&tokens);
        let mut out: Vec<Finding> = Vec::new();

        let mut queue: Vec<Handler> = (0..tokens.len())
            .filter(|index| is_handler(&tokens, *index))
            .filter_map(|index| Handler::parse(&tokens, index))
            .collect();

        let mut seen: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();

        while let Some(body) = queue.pop() {
            let tainted = body.tainted(&tokens);
            let guarded = guarded_mask(&tokens, body.start, body.end, &tainted);

            for index in body.start..body.end {
                if guarded[index - body.start] || !tokens.symbol(index, Symbol::LeftBracket) {
                    continue;
                }
                let Some(close) = closing_bracket(&tokens, index) else {
                    continue;
                };
                if !is_assignment(&tokens, close + 1) {
                    continue;
                }
                if !tainted_direct(&tokens, index + 1, close.saturating_sub(1), &tainted) {
                    continue;
                }

                let Some(span) = tokens.span(index.saturating_sub(1), close) else {
                    continue;
                };
                let value = tokens
                    .identifier_at(index + 1)
                    .unwrap_or("the key")
                    .to_owned();
                if out.iter().any(|known| known.span == span) {
                    continue;
                }

                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!("the client value '{value}' chooses the index of a table write"),
                    Some(
                        "Check the key against a server-owned set before writing, or use a \
                         fixed field. A client that picks the slot can overwrite one it does \
                         not own."
                            .to_owned(),
                    ),
                ));
            }

            for call in calls::find(&tokens, &body, &functions, &tainted) {
                let target = &functions[call.target];
                let Some(param) = target.params.get(call.param) else {
                    continue;
                };
                if seen.insert((target.start, param.clone())) {
                    queue.push(Handler::from_parts(
                        vec![param.clone()],
                        target.start,
                        target.end,
                    ));
                }
            }
        }

        out
    }
}

fn closing_bracket(tokens: &Significant<'_>, open: usize) -> Option<usize> {
    let mut depth = 0usize;

    for index in open..tokens.len() {
        if tokens.symbol(index, Symbol::LeftBracket) {
            depth += 1;
        } else if tokens.symbol(index, Symbol::RightBracket) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }

    None
}

fn is_assignment(tokens: &Significant<'_>, index: usize) -> bool {
    [
        Symbol::Equal,
        Symbol::PlusEqual,
        Symbol::MinusEqual,
        Symbol::StarEqual,
        Symbol::SlashEqual,
        Symbol::PercentEqual,
        Symbol::CaretEqual,
        Symbol::TwoDotsEqual,
    ]
    .iter()
    .any(|symbol| tokens.symbol(index, *symbol))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb107;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Inventory.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Inventory.server.luau".into(),
            instance_path: "ServerScriptService/Inventory".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb107.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_client_chosen_slot() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, slot)\n\
                 \tinventory[slot] = true\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_server_constant_key() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, slot)\n\
                 \tinventory[1] = true\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_read() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, slot)\n\
                 \tlocal item = Catalog[slot]\n\
                 \tprint(item)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_guarded_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, slot)\n\
                 \tif slot > 10 then return end\n\
                 \tinventory[slot] = true\n\
                 end)"
            ),
            0
        );
    }
}
