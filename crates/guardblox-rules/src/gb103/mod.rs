//! `GB103`: a client value reaches authoritative state after crossing into a module.
//!
//! `GB101` stops at the file boundary. Most real projects put the write one `require`
//! away: the handler validates nothing, calls `Purchases.buy(player, itemId)`, and the
//! module decides the price. This rule follows that hop.
//!
//! A call into a module is only followed when the module export resolves to a function in
//! the project and the call passes a tainted value as an argument. The same guard clauses
//! that silence `GB101` silence it here: a call after `if not permitted then return end`
//! is not followed.
//!
//! A module's return value needs no separate summary. `GB101` already taints a local bound
//! from a statement that names a tainted value, so `local price = Shop.price(payload)` is
//! covered in the caller; this rule is for the writes that happen inside the module.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use guardblox_core::{Finding, Project, Severity, SourceFile, Span};
use guardblox_syntax::LexedFile;

use crate::gb101::calls;
use crate::gb101::handler::{is_handler, Handler};
use crate::tokens::Significant;
use crate::RuleMeta;

mod modules;
mod resolve;

/// `GB103` is a project-level rule: it needs the code on both sides of a `require`.
pub static GB103: RuleMeta = RuleMeta {
    id: "GB103",
    name: "client-value-crosses-a-module",
    severity: Severity::Warning,
    contexts: crate::ContextMask::SERVER,
    summary: "a client value reaches trusted state in another module",
    default_enabled: true,
};

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB103.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB103.default_enabled,
    }
}

/// A parse-free view of one module: the source file and its lexer tokens.
pub struct Module<'a> {
    pub file: &'a SourceFile,
    pub lexed: &'a LexedFile,
}

/// One function to analyze, and the parameter names that arrived tainted.
struct Work {
    file: usize,
    start: usize,
    end: usize,
    params: Vec<String>,
    /// Module calls that led here, such as `Purchases.buy`.
    via: Vec<String>,
}

/// Follow each handler through the module graph.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let significant: Vec<Significant<'_>> = sources
        .iter()
        .map(|(_, lexed)| Significant::from_tokens(lexed.tokens()))
        .collect();

    let exports: Vec<BTreeMap<String, modules::FnDef>> =
        significant.iter().map(modules::exports).collect();
    let locals: Vec<Vec<calls::LocalFn>> = significant.iter().map(calls::collect).collect();

    let requires: Vec<BTreeMap<String, usize>> = significant
        .iter()
        .enumerate()
        .map(|(position, tokens)| requires(tokens, &index, position))
        .collect();

    let mut queue = handlers(&significant);

    let mut found = BTreeSet::new();
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    let mut budget = 20_000usize;

    while let Some(work) = queue.pop_front() {
        if budget == 0 {
            break;
        }
        budget -= 1;

        let tokens = &significant[work.file];
        let body = Handler::from_parts(work.params.clone(), work.start, work.end);
        let tainted = body.tainted(tokens);

        // A finding before any module hop is `GB101`'s job. This rule speaks only for the
        // code it reached across a boundary.
        if !work.via.is_empty() {
            for (span, sink, value) in body.sinks(tokens, &tainted) {
                if !found.insert((work.file, span.start)) {
                    continue;
                }
                output.push(finding(
                    &Module {
                        file: files[work.file],
                        lexed: &sources[work.file].1,
                    },
                    span,
                    &work.via,
                    &sink,
                    &value,
                ));
            }
        }

        for call in calls::find(tokens, &body, &locals[work.file], &tainted) {
            let target = &locals[work.file][call.target];
            if let Some(param) = target.params.get(call.param) {
                push(
                    &mut queue,
                    &mut seen,
                    Work {
                        file: work.file,
                        start: target.start,
                        end: target.end,
                        params: vec![param.clone()],
                        via: work.via.clone(),
                    },
                );
            }
        }

        // `Alias.name(...)` where `Alias` was bound to a `require`.
        for call in body.calls(tokens, &tainted) {
            if call.path.len() != 2 {
                continue;
            }
            let Some(&target_file) = requires[work.file].get(&call.path[0]) else {
                continue;
            };
            let Some(definition) = exports[target_file].get(&call.path[1]) else {
                continue;
            };
            // A colon call passes `self`; only follow a method into a method.
            if call.method != definition.method {
                continue;
            }

            let route = format!("{}.{}", call.path[0], call.path[1]);
            for position in &call.arguments {
                let Some(param) = definition.params.get(*position) else {
                    continue;
                };
                let mut via = work.via.clone();
                via.push(route.clone());
                push(
                    &mut queue,
                    &mut seen,
                    Work {
                        file: target_file,
                        start: definition.start,
                        end: definition.end,
                        params: vec![param.clone()],
                        via,
                    },
                );
            }
        }
    }

    output
}

/// Every remote handler in the project, as an entry point.
fn handlers(significant: &[Significant<'_>]) -> VecDeque<Work> {
    let mut queue = VecDeque::new();

    for (position, tokens) in significant.iter().enumerate() {
        for token in 0..tokens.len() {
            if !is_handler(tokens, token) {
                continue;
            }
            if let Some(handler) = Handler::parse(tokens, token) {
                queue.push_back(Work {
                    file: position,
                    start: handler.start,
                    end: handler.end,
                    params: handler.params.clone(),
                    via: Vec::new(),
                });
            }
        }
    }

    queue
}

fn requires(
    tokens: &Significant<'_>,
    index: &resolve::Index<'_>,
    current: usize,
) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();

    for position in 0..tokens.len() {
        let Some((alias, from, to)) = modules::require_at(tokens, position) else {
            continue;
        };
        if let Some(target) = index.resolve(current, tokens, from, to) {
            out.insert(alias, target);
        }
    }

    out
}

fn push(queue: &mut VecDeque<Work>, seen: &mut HashSet<(usize, usize, String)>, work: Work) {
    for param in &work.params {
        if seen.insert((work.file, work.start, param.clone())) {
            queue.push_back(Work {
                file: work.file,
                start: work.start,
                end: work.end,
                params: vec![param.clone()],
                via: work.via.clone(),
            });
        }
    }
}

fn finding(module: &Module<'_>, span: Span, via: &[String], sink: &str, value: &str) -> Finding {
    let (line, column) = module.lexed.line_index.line_col(span.start);

    Finding {
        rule: GB103.id.to_owned(),
        severity: GB103.severity,
        path: module.file.relative.clone(),
        line,
        column,
        span,
        message: format!(
            "the client value '{value}' reaches {sink} through {}",
            via.join(" -> ")
        ),
        help: Some(
            "The value crossed a module boundary without a visible check. Validate it in \
             the module that acts on it, or decide the amount on the server."
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests;
