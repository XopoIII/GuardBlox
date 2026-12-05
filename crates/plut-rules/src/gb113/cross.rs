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

use plut_core::{Finding, Project, SourceFile};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{FunctionBody, FunctionCall, Prefix, Suffix};
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::visitors::{Visit, Visitor};

use crate::FileCtx;
use crate::gb103::resolve;
use crate::tokens::Significant;

use super::events::analyze_body;

mod collect;

pub(crate) use collect::collect_fields;
use collect::{functions, inline_requires, local_modules, lock_ranges, requires, table_functions};

pub(crate) struct FileData {
    pub(crate) source: SourceFile,
    pub(crate) parsed: plut_syntax::ParsedFile,
    pub(crate) functions: Vec<Function>,
    /// Local table literals and their function fields, by table name.
    pub(crate) tables: BTreeMap<String, BTreeMap<String, Function>>,
    pub(crate) requires: BTreeMap<String, usize>,
    /// An inline `require(...)` by the byte offset of its call, for a handler target
    /// such as `Connect(require(script.Handlers).onValue)`.
    pub(crate) inline_requires: BTreeMap<usize, usize>,
    pub(crate) locals: BTreeMap<String, usize>,
    pub(crate) locked_ranges: Vec<(usize, usize)>,
}

#[derive(Clone)]
pub(crate) struct Function {
    pub(crate) name: String,
    pub(crate) params: Vec<String>,
    pub(crate) body: FunctionBody,
    /// A local function or function expression captures the surrounding locals, so a
    /// call with no tainted argument still carries the caller's state.
    pub(crate) closure: bool,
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
    seed_handlers(&data, &fields, &mut queue, &mut seen);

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
        let Ok(parsed) = plut_syntax::ParsedFile::parse(&text) else {
            data.push(None);
            continue;
        };
        let locked_ranges = lock_ranges(&parsed.ast);
        let functions = functions(&parsed.ast);
        let tables = table_functions(&parsed.ast, &functions);
        let tokens = Significant::from_lexed(lexed);
        let requires = requires(&tokens, index, position);
        let inline_requires = inline_requires(&tokens, index, position);
        let locals = local_modules(&tokens, &requires);
        data.push(Some(FileData {
            source: source.clone(),
            parsed,
            functions,
            tables,
            requires,
            inline_requires,
            locals,
            locked_ranges,
        }));
    }

    data
}

fn seed_handlers(
    data: &[Option<FileData>],
    fields: &BTreeMap<String, usize>,
    queue: &mut VecDeque<Work>,
    seen: &mut HashSet<(usize, String)>,
) {
    for (file, item) in data.iter().enumerate() {
        let Some(item) = item.as_ref() else {
            continue;
        };
        for handler in plut_taint::handlers(&item.parsed.ast) {
            let key = format!(
                "@handler:{}",
                handler
                    .body
                    .start_position()
                    .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes)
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

        // A dotted handler lives in another module, so the per-file check never sees
        // it. Queue its body for analysis directly.
        for path in plut_taint::handler_paths(&item.parsed.ast) {
            let Some((target, function)) = resolve_handler(data, fields, file, &path) else {
                continue;
            };
            let key = format!(
                "@handler:{}",
                function
                    .body
                    .start_position()
                    .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes)
            );
            if seen.insert((target, key.clone())) {
                queue.push_back(Work {
                    file: target,
                    body: function.body.clone(),
                    analyze: true,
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
        .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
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
            Suffix::Index(plut_syntax::full_moon::ast::Index::Dot { name, .. }) => {
                path.push(name.token().to_string());
            }
            Suffix::Call(plut_syntax::full_moon::ast::Call::MethodCall(call)) => {
                method = Some(call.name().token().to_string());
            }
            Suffix::Call(plut_syntax::full_moon::ast::Call::AnonymousCall(_)) => break,
            _ => {}
        }
    }

    let start = call
        .start_position()
        .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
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
        if let Some(target) = item
            .requires
            .get(alias)
            .or_else(|| item.locals.get(alias))
            .copied()
        {
            let function = data
                .get(target)?
                .as_ref()?
                .functions
                .iter()
                .find(|f| &f.name == method)?;
            return Some((target, function));
        }
        if let Some(function) = item.tables.get(alias).and_then(|t| t.get(method)) {
            return Some((file, function));
        }
        let target = *call.path.last().and_then(|name| fields.get(name))?;
        let function = data
            .get(target)?
            .as_ref()?
            .functions
            .iter()
            .find(|f| &f.name == method)?;
        return Some((target, function));
    }

    if call.path.len() == 2 {
        let module = &call.path[0];
        let name = &call.path[1];
        if let Some(target) = item
            .requires
            .get(module)
            .or_else(|| item.locals.get(module))
            .copied()
        {
            let function = data
                .get(target)?
                .as_ref()?
                .functions
                .iter()
                .find(|f| &f.name == name)?;
            return Some((target, function));
        }
        if let Some(function) = item.tables.get(module).and_then(|t| t.get(name)) {
            return Some((file, function));
        }
        let target = *fields.get(name)?;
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

/// Resolve a remote handler target that a single file cannot.
///
/// A one-segment path is a function in the same file; two resolve the first through a
/// local `require` and look the second up as a function in that module. An inline
/// `require(...)` is resolved by the call's byte offset. Deeper paths are not resolved.
pub(crate) fn resolve_handler<'a>(
    data: &'a [Option<FileData>],
    fields: &BTreeMap<String, usize>,
    file: usize,
    target: &plut_taint::HandlerTarget,
) -> Option<(usize, &'a Function)> {
    let item = data.get(file)?.as_ref()?;

    match target {
        plut_taint::HandlerTarget::Required { call, field } => {
            let target = *item.inline_requires.get(call)?;
            let function = data
                .get(target)?
                .as_ref()?
                .functions
                .iter()
                .find(|function| &function.name == field)?;
            Some((target, function))
        }
        plut_taint::HandlerTarget::Path(path) => match path.as_slice() {
            [name] => {
                let function = item
                    .functions
                    .iter()
                    .find(|function| &function.name == name)?;
                Some((file, function))
            }
            [module, name] => {
                if let Some(function) = item.tables.get(module).and_then(|table| table.get(name)) {
                    return Some((file, function));
                }
                let target = *item
                    .requires
                    .get(module)
                    .or_else(|| item.locals.get(module))
                    .or_else(|| fields.get(module))?;
                let function = data
                    .get(target)?
                    .as_ref()?
                    .functions
                    .iter()
                    .find(|function| &function.name == name)?;
                Some((target, function))
            }
            // `Connect(Handlers.Group.onHorn)`: the module or local table is the first
            // segment and the function is the last. The flat function index already
            // contains a function stored in a nested table literal.
            [module, .., name] => {
                if let Some(target) = item
                    .requires
                    .get(module)
                    .or_else(|| item.locals.get(module))
                    .or_else(|| fields.get(module))
                    .copied()
                {
                    let function = data
                        .get(target)?
                        .as_ref()?
                        .functions
                        .iter()
                        .find(|function| &function.name == name)?;
                    return Some((target, function));
                }
                if item.tables.contains_key(module) {
                    let function = item
                        .functions
                        .iter()
                        .find(|function| &function.name == name)?;
                    return Some((file, function));
                }
                None
            }
            _ => None,
        },
    }
}
