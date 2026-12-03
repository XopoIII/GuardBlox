//! The project-level walk shared by `GB103` and `GB905`.
//!
//! Both rules follow a remote handler across `require` boundaries; only the sink and the report
//! differ. The walk returns hits, and each rule turns them into its own finding.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use guardblox_core::{Project, SourceFile, Span};
use guardblox_syntax::LexedFile;

use super::{modules, resolve};
use crate::gb101::calls;
use crate::gb101::handler::{Handler, is_handler};
use crate::tokens::Significant;

/// One sink reached across at least one module hop.
pub(crate) struct Hit {
    /// Index into the `sources` slice passed to [`walk`].
    pub file: usize,
    pub span: Span,
    pub sink: String,
    pub value: String,
    /// The module calls that led here, such as `Purchases.buy`.
    pub via: Vec<String>,
    /// The handler that started this walk: file index and body start.
    pub origin: (usize, usize),
}

/// The sink extractor a walk uses: `Handler::sinks` or `Handler::profile_sinks`.
pub(crate) type SinkFn = fn(&Handler, &Significant<'_>, &[String]) -> Vec<(Span, String, String)>;

/// One function to analyze, and the parameter names that arrived tainted.
struct Work {
    file: usize,
    start: usize,
    end: usize,
    params: Vec<String>,
    via: Vec<String>,
    origin: (usize, usize),
}

/// Follow each handler through the module graph.
pub(crate) fn walk(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    sinks: SinkFn,
) -> Vec<Hit> {
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let significant: Vec<Significant<'_>> = sources
        .iter()
        .map(|(_, lexed)| Significant::from_lexed(lexed))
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

        // A finding before any module hop is the file-level rule's job.
        if !work.via.is_empty() {
            for (span, sink, value) in sinks(&body, tokens, &tainted) {
                if !found.insert((work.file, span.start)) {
                    continue;
                }
                output.push(Hit {
                    file: work.file,
                    span,
                    sink,
                    value,
                    via: work.via.clone(),
                    origin: work.origin,
                });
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
                        origin: work.origin,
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
                        origin: work.origin,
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
                    origin: (position, handler.start),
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

fn push(
    queue: &mut VecDeque<Work>,
    seen: &mut HashSet<(usize, usize, String, (usize, usize))>,
    work: Work,
) {
    for param in &work.params {
        if seen.insert((work.file, work.start, param.clone(), work.origin)) {
            queue.push_back(Work {
                file: work.file,
                start: work.start,
                end: work.end,
                params: vec![param.clone()],
                via: work.via.clone(),
                origin: work.origin,
            });
        }
    }
}
