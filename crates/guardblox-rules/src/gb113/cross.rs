//! Follow a remote handler into a local or required function for `GB113`.
//!
//! The newest games route a remote through a dispatcher module. The handler body
//! itself has no read-yield-write pattern; the module function it calls does. This
//! walk builds a small call graph from the AST and runs the same CFG race check on
//! each reachable function body.
//!
//! It is deliberately not an interprocedural value analysis. It answers one
//! question: is this function reachable from a remote handler, and does its body
//! contain the race shape?

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use guardblox_core::{Finding, Project, SourceFile};
use guardblox_syntax::LexedFile;
use guardblox_syntax::full_moon::ast::{FunctionBody, FunctionCall, Prefix, Suffix};
use guardblox_syntax::full_moon::node::Node as _;
use guardblox_syntax::full_moon::visitors::{Visit, Visitor};

use crate::FileCtx;
use crate::gb103::resolve;
use crate::tokens::Significant;

use super::events::analyze_body;

mod collect;

pub(crate) use collect::collect_fields;
use collect::{functions, local_modules, lock_ranges, requires};

pub(crate) struct FileData {
    pub(crate) source: SourceFile,
    pub(crate) parsed: guardblox_syntax::ParsedFile,
    pub(crate) functions: Vec<Function>,
    pub(crate) requires: BTreeMap<String, usize>,
    pub(crate) locals: BTreeMap<String, usize>,
    pub(crate) locked_ranges: Vec<(usize, usize)>,
    pub(crate) locked_names: BTreeSet<String>,
}

pub(crate) struct Function {
    pub(crate) name: String,
    pub(crate) params: Vec<String>,
    pub(crate) body: FunctionBody,
    pub(crate) locked: bool,
}

struct Work {
    file: usize,
    body: FunctionBody,
    analyze: bool,
    locked: bool,
}

pub(super) fn check(project: &Project, sources: &[(SourceFile, LexedFile)]) -> Vec<Finding> {
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let data = build_data(sources, &index);
    let fields = collect_fields(&data);

    let mut queue = VecDeque::new();
    let mut seen = HashSet::new();
    let mut handler_files = BTreeSet::new();
    seed_handlers(&data, &mut queue, &mut seen, &mut handler_files);

    let mut analyzed = HashSet::new();
    let mut out = Vec::new();
    run_queue(
        &data,
        &fields,
        &mut queue,
        &mut seen,
        &mut analyzed,
        &mut out,
    );
    fallback(&data, &handler_files, &mut analyzed, &mut out);

    let mut unique = BTreeSet::new();
    out.retain(|finding| unique.insert((finding.path.clone(), finding.span.start)));
    out
}

pub(crate) fn build_data(
    sources: &[(SourceFile, LexedFile)],
    index: &resolve::Index<'_>,
) -> Vec<Option<FileData>> {
    let mut data: Vec<Option<FileData>> = Vec::with_capacity(sources.len());

    for (position, (source, lexed)) in sources.iter().enumerate() {
        let Ok(text) = std::fs::read_to_string(&source.path) else {
            data.push(None);
            continue;
        };
        let Ok(parsed) = guardblox_syntax::ParsedFile::parse(&text) else {
            data.push(None);
            continue;
        };
        let locked_ranges = lock_ranges(&parsed.ast);
        let functions = functions(&parsed.ast, &locked_ranges);
        let mut locked_names = BTreeSet::new();
        for function in &functions {
            for call in calls(&function.body, &locked_ranges) {
                if call.locked
                    && let Some(name) = call.path.last().or(call.method.as_ref())
                {
                    locked_names.insert(name.clone());
                }
            }
        }
        let tokens = Significant::from_lexed(lexed);
        let requires = requires(&tokens, index, position);
        let locals = local_modules(&tokens, &requires);
        data.push(Some(FileData {
            source: source.clone(),
            parsed,
            functions,
            requires,
            locals,
            locked_ranges,
            locked_names,
        }));
    }

    data
}

fn seed_handlers(
    data: &[Option<FileData>],
    queue: &mut VecDeque<Work>,
    seen: &mut HashSet<(usize, String)>,
    handler_files: &mut BTreeSet<usize>,
) {
    for (file, item) in data.iter().enumerate() {
        let Some(item) = item.as_ref() else {
            continue;
        };
        for handler in guardblox_taint::handlers(&item.parsed.ast) {
            handler_files.insert(file);
            let key = format!(
                "@handler:{}",
                handler
                    .body
                    .start_position()
                    .map_or(0, guardblox_syntax::full_moon::tokenizer::Position::bytes)
            );
            if seen.insert((file, key.clone())) {
                queue.push_back(Work {
                    file,
                    body: handler.body,
                    analyze: false,
                    locked: false,
                });
            }
        }
    }
}

fn run_queue(
    data: &[Option<FileData>],
    fields: &BTreeMap<String, usize>,
    queue: &mut VecDeque<Work>,
    seen: &mut HashSet<(usize, String)>,
    analyzed: &mut HashSet<(usize, usize)>,
    out: &mut Vec<Finding>,
) {
    while let Some(work) = queue.pop_front() {
        if work.analyze {
            analyze(data, work.file, &work.body, work.locked, analyzed, out);
        }

        let Some(item) = data[work.file].as_ref() else {
            continue;
        };
        for call in calls(&work.body, &item.locked_ranges) {
            if let Some((file, function)) = resolve_call(data, fields, work.file, &call) {
                let key = format!("{}:{}", file, function.name);
                if seen.insert((file, key.clone())) {
                    queue.push_back(Work {
                        file,
                        body: function.body.clone(),
                        analyze: true,
                        locked: work.locked || call.locked,
                    });
                }
            }
        }
    }
}

fn fallback(
    data: &[Option<FileData>],
    handler_files: &BTreeSet<usize>,
    analyzed: &mut HashSet<(usize, usize)>,
    out: &mut Vec<Finding>,
) {
    for file in reachable_files(data, handler_files) {
        let Some(item) = data[file].as_ref() else {
            continue;
        };
        for function in &item.functions {
            analyze(
                data,
                file,
                &function.body,
                function.locked || item.locked_names.contains(&function.name),
                analyzed,
                out,
            );
        }
    }
}

fn analyze(
    data: &[Option<FileData>],
    file: usize,
    body: &FunctionBody,
    locked: bool,
    analyzed: &mut HashSet<(usize, usize)>,
    out: &mut Vec<Finding>,
) {
    let start = body
        .start_position()
        .map_or(0, guardblox_syntax::full_moon::tokenizer::Position::bytes);
    if !analyzed.insert((file, start)) {
        return;
    }
    let Some(item) = data[file].as_ref() else {
        return;
    };
    let ctx = FileCtx {
        file: &item.source,
        parsed: &item.parsed,
        dependencies: &[],
    };
    analyze_body(body.block(), &ctx, locked, out);
}

fn reachable_files(data: &[Option<FileData>], roots: &BTreeSet<usize>) -> BTreeSet<usize> {
    let mut reachable = roots.clone();
    let mut queue: VecDeque<usize> = roots.iter().copied().collect();

    while let Some(file) = queue.pop_front() {
        let Some(item) = data.get(file).and_then(Option::as_ref) else {
            continue;
        };
        for target in item.requires.values() {
            if reachable.insert(*target) {
                queue.push_back(*target);
            }
        }
    }
    reachable
}

#[derive(Clone)]
pub(crate) struct Call {
    pub(crate) path: Vec<String>,
    pub(crate) method: Option<String>,
    pub(crate) locked: bool,
}

fn calls(body: &FunctionBody, ranges: &[(usize, usize)]) -> Vec<Call> {
    let mut collect = CallCollector {
        calls: Vec::new(),
        ranges,
    };
    body.block().visit(&mut collect);
    collect.calls
}

struct CallCollector<'a> {
    calls: Vec<Call>,
    ranges: &'a [(usize, usize)],
}

impl Visitor for CallCollector<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Some(info) = call_info(call, self.ranges) {
            self.calls.push(info);
        }
    }
}

pub(crate) fn call_info(call: &FunctionCall, ranges: &[(usize, usize)]) -> Option<Call> {
    let mut path = match call.prefix() {
        Prefix::Name(token) => vec![token.token().to_string()],
        _ => return None,
    };
    let mut method = None;

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(guardblox_syntax::full_moon::ast::Index::Dot { name, .. }) => {
                path.push(name.token().to_string());
            }
            Suffix::Call(guardblox_syntax::full_moon::ast::Call::MethodCall(call)) => {
                method = Some(call.name().token().to_string());
            }
            Suffix::Call(guardblox_syntax::full_moon::ast::Call::AnonymousCall(_)) => break,
            _ => {}
        }
    }

    let start = call
        .start_position()
        .map_or(0, guardblox_syntax::full_moon::tokenizer::Position::bytes);
    let locked = ranges
        .iter()
        .any(|(from, to)| start >= *from && start < *to);
    Some(Call {
        path,
        method,
        locked,
    })
}

pub(crate) fn resolve_call<'a>(
    data: &'a [Option<FileData>],
    fields: &BTreeMap<String, usize>,
    file: usize,
    call: &Call,
) -> Option<(usize, &'a Function)> {
    let item = data.get(file)?.as_ref()?;

    if let Some(method) = &call.method {
        let alias = call.path.first()?;
        let target = *item
            .requires
            .get(alias)
            .or_else(|| item.locals.get(alias))
            .or_else(|| call.path.last().and_then(|name| fields.get(name)))?;
        let function = data
            .get(target)?
            .as_ref()?
            .functions
            .iter()
            .find(|f| &f.name == method)?;
        return Some((target, function));
    }

    if call.path.len() == 2 {
        let target = *item
            .requires
            .get(&call.path[0])
            .or_else(|| item.locals.get(&call.path[0]))
            .or_else(|| fields.get(&call.path[1]))?;
        let name = &call.path[1];
        let function = data
            .get(target)?
            .as_ref()?
            .functions
            .iter()
            .find(|f| &f.name == name)?;
        return Some((target, function));
    }

    if call.path.len() == 1 {
        let name = &call.path[0];
        let function = item.functions.iter().find(|f| &f.name == name)?;
        return Some((file, function));
    }

    None
}

/// Resolve a call node against the project. The returned [`Call`] carries the receiver
/// path and whether the call used method syntax, which tells the caller how arguments
/// map onto parameters.
pub(crate) fn resolve_ast<'a>(
    data: &'a [Option<FileData>],
    fields: &BTreeMap<String, usize>,
    file: usize,
    call: &FunctionCall,
) -> Option<(usize, &'a Function, Call)> {
    let info = call_info(call, &[])?;
    let (target, function) = resolve_call(data, fields, file, &info)?;
    Some((target, function, info))
}
