//! Follow a remote handler into the functions it calls, carrying the taint of the
//! arguments.
//!
//! `GB113` answers a reachability question: is this function called from a handler, and
//! does its body contain a race? The sink rules need one more fact: which parameters are
//! client-controlled at the call. This module builds the same call graph, seeds each
//! callee parameter from a tainted argument, and runs the rule's sink check on every
//! reachable node.
//!
//! It is a may-analysis. A parameter is tainted when any reachable call passes a tainted
//! value into it; a later call with a clean value does not clear it. That is deliberate:
//! a sink that can receive client data must be checked, even if one caller is safe.

use std::collections::{BTreeMap, VecDeque};

use plut_core::{Finding, Project, SourceFile};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionBody, FunctionCall, Stmt, Suffix,
};
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::tokenizer::Position;
use plut_taint::{Binding, Cfg, Node, State, TaintValue, condition, transfer};

use crate::FileCtx;
use crate::gb103::resolve;
use crate::gb113::cross;

/// A function body reached during the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    file: usize,
    start: usize,
}

struct Seed {
    state: State,
    guarded: bool,
}

struct Work {
    key: Key,
    body: FunctionBody,
    state: State,
    guarded: bool,
}

/// Run `sink` over every node reachable from a remote handler. The sink returns the
/// findings for one node; the caller keeps its own rule metadata and message.
// The worklist loop reads better as one function: every branch touches the same queues
// and seed map, and splitting it would pass eight mutable locals through a helper.
#[allow(clippy::too_many_lines)]
pub(crate) fn run(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    sink: fn(&FileCtx<'_>, &Node<'_>, &State, bool) -> Vec<Finding>,
    ownership: Option<&[String]>,
) -> Vec<Finding> {
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let data = cross::build_data(sources, &index);
    let fields = cross::collect_fields(&data);
    let body_ownership: Option<Vec<String>> = ownership.map(without_owner);

    let mut seeds: BTreeMap<Key, Seed> = BTreeMap::new();
    let mut queue: VecDeque<Work> = VecDeque::new();
    seed_handlers(
        &data,
        &fields,
        &mut seeds,
        &mut queue,
        body_ownership.as_deref(),
    );

    let mut out = Vec::new();

    while let Some(work) = queue.pop_front() {
        let Some(item) = data.get(work.key.file).and_then(Option::as_ref) else {
            continue;
        };

        let ctx = FileCtx {
            file: &item.source,
            parsed: &item.parsed,
            dependencies: &project.dependencies,
        };
        let cfg = Cfg::build_with_player(work.body.block(), work.state.player().cloned());
        let states = cfg.analyze(work.state);

        for (id, state) in states.iter().enumerate() {
            let Some(state) = state else {
                continue;
            };

            out.extend(sink(&ctx, cfg.node(id), state, work.guarded));

            let Node::Stmt(Stmt::FunctionCall(call)) = cfg.node(id) else {
                continue;
            };
            let Some((target, function, info)) =
                cross::resolve_ast(&data, &fields, work.key.file, call)
            else {
                continue;
            };

            let mut next = State::default();
            let mut seeded = false;

            for (position, argument) in call_arguments(call).iter().enumerate() {
                let taint = transfer::expression(argument, state);
                if !taint.is_tainted() {
                    continue;
                }

                // A method call receives the receiver as the implicit first parameter.
                let slot = if info.method.is_some() {
                    position + 1
                } else {
                    position
                };

                if let Some(name) = function.params.get(slot) {
                    let parameter = Binding::new(name.clone());
                    next.assign(&parameter, TaintValue::tainted(taint.tags));

                    // A check in the caller still protects the callee parameter.
                    if let Some(binding) = condition::binding_of(argument) {
                        next.copy_sanitizers(&binding, &parameter);
                    }

                    seeded = true;
                }
            }

            if !seeded {
                continue;
            }

            let key = Key {
                file: target,
                start: start(&function.body),
            };
            let guarded = is_guarded(
                work.guarded,
                &work.body,
                function,
                body_ownership.as_deref(),
                ownership,
                call,
            );
            let changed = if let Some(existing) = seeds.get_mut(&key) {
                let state_changed = existing.state.join(&next);
                let guard_changed = existing.guarded && !guarded;
                existing.guarded &= guarded;
                state_changed || guard_changed
            } else {
                seeds.insert(
                    key,
                    Seed {
                        state: next.clone(),
                        guarded,
                    },
                );
                true
            };

            if changed {
                let seed = &seeds[&key];
                queue.push_back(Work {
                    key,
                    body: function.body.clone(),
                    state: seed.state.clone(),
                    guarded: seed.guarded,
                });
            }
        }
    }

    out
}

fn without_owner(sanitizers: &[String]) -> Vec<String> {
    sanitizers
        .iter()
        .filter(|name| !name.eq_ignore_ascii_case("owner"))
        .cloned()
        .collect()
}

fn is_guarded(
    already: bool,
    body: &FunctionBody,
    function: &cross::Function,
    body_ownership: Option<&[String]>,
    ownership: Option<&[String]>,
    call: &FunctionCall,
) -> bool {
    let callee_body = body_ownership
        .is_some_and(|sanitizers| crate::guard::has_ownership_check(&function.body, sanitizers));
    let caller = ownership.is_some_and(|sanitizers| {
        let span = call.start_position().map_or(usize::MAX, Position::bytes);
        crate::guard::has_ownership_check_before(body, span, sanitizers)
    });
    already || callee_body || caller
}

fn seed_handlers(
    data: &[Option<cross::FileData>],
    fields: &BTreeMap<String, usize>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
    body_ownership: Option<&[String]>,
) {
    for (file, item) in data.iter().enumerate() {
        let Some(item) = item else {
            continue;
        };

        for handler in plut_taint::handlers(&item.parsed.ast) {
            let guarded = body_ownership.is_some_and(|sanitizers| {
                crate::guard::has_ownership_check(&handler.body, sanitizers)
            });
            enqueue(file, handler, guarded, seeds, queue);
        }

        for path in plut_taint::handler_paths(&item.parsed.ast) {
            let Some((target, function)) = cross::resolve_handler(data, fields, file, &path) else {
                continue;
            };

            // A handler's first parameter is the player, and a method also receives
            // `self` before that.
            let skip = if function.params.first().is_some_and(|name| name == "self") {
                2
            } else {
                1
            };
            let guarded = body_ownership.is_some_and(|sanitizers| {
                crate::guard::has_ownership_check(&function.body, sanitizers)
            });
            enqueue(
                target,
                plut_taint::Handler {
                    params: function.params.iter().skip(skip).cloned().collect(),
                    body: function.body.clone(),
                    player: skip
                        .checked_sub(1)
                        .and_then(|index| function.params.get(index))
                        .cloned(),
                },
                guarded,
                seeds,
                queue,
            );
        }
    }
}

fn enqueue(
    file: usize,
    handler: plut_taint::Handler,
    guarded: bool,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
) {
    let key = Key {
        file,
        start: start(&handler.body),
    };
    if let Some(existing) = seeds.get_mut(&key) {
        let changed = existing.guarded && !guarded;
        existing.guarded &= guarded;
        if changed {
            queue.push_back(Work {
                key,
                body: handler.body,
                state: existing.state.clone(),
                guarded: existing.guarded,
            });
        }
        return;
    }

    let state = handler.initial_state();
    seeds.insert(
        key,
        Seed {
            state: state.clone(),
            guarded,
        },
    );
    queue.push_back(Work {
        key,
        body: handler.body,
        state,
        guarded,
    });
}

fn start(body: &FunctionBody) -> usize {
    body.block().start_position().map_or(0, Position::bytes)
}

fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let arguments = suffixes.iter().rev().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    });

    let Some(FunctionArgs::Parentheses { arguments, .. }) = arguments else {
        return Vec::new();
    };

    arguments.iter().collect()
}
