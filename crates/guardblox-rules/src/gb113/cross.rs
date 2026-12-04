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
use guardblox_syntax::full_moon::ast::{
    Ast, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, FunctionDeclaration,
    LocalFunction, Prefix, Suffix, Var,
};
use guardblox_syntax::full_moon::node::Node as _;
use guardblox_syntax::full_moon::visitors::{Visit, Visitor};

use crate::FileCtx;
use crate::gb103::{modules, resolve};
use crate::tokens::Significant;

use super::analyze_body;

struct FileData {
    source: SourceFile,
    parsed: guardblox_syntax::ParsedFile,
    functions: Vec<Function>,
    requires: BTreeMap<String, usize>,
    locals: BTreeMap<String, usize>,
    locked_ranges: Vec<(usize, usize)>,
    locked_names: BTreeSet<String>,
}

struct Function {
    name: String,
    body: FunctionBody,
    locked: bool,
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

fn build_data(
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

struct Call {
    path: Vec<String>,
    method: Option<String>,
    locked: bool,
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

fn call_info(call: &FunctionCall, ranges: &[(usize, usize)]) -> Option<Call> {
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

fn resolve_call<'a>(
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

fn collect_fields(data: &[Option<FileData>]) -> BTreeMap<String, usize> {
    let mut fields = BTreeMap::new();
    for item in data.iter().flatten() {
        let mut collect = FieldCollector {
            locals: &item.locals,
            requires: &item.requires,
            fields: &mut fields,
        };
        collect.visit_ast(&item.parsed.ast);
    }
    fields
}

struct FieldCollector<'a> {
    locals: &'a BTreeMap<String, usize>,
    requires: &'a BTreeMap<String, usize>,
    fields: &'a mut BTreeMap<String, usize>,
}

impl Visitor for FieldCollector<'_> {
    fn visit_field(&mut self, field: &Field) {
        let Field::NameKey { key, value, .. } = field else {
            return;
        };
        let Expression::Var(Var::Name(token)) = value.as_ref() else {
            return;
        };
        let name = token.token().to_string();
        let Some(target) = self.locals.get(&name).or_else(|| self.requires.get(&name)) else {
            return;
        };
        self.fields
            .entry(key.token().to_string())
            .or_insert(*target);
    }
}

fn functions(ast: &Ast, ranges: &[(usize, usize)]) -> Vec<Function> {
    let mut collect = FunctionCollector {
        functions: Vec::new(),
        ranges,
    };
    collect.visit_ast(ast);
    collect.functions
}

struct FunctionCollector<'a> {
    functions: Vec<Function>,
    ranges: &'a [(usize, usize)],
}

impl Visitor for FunctionCollector<'_> {
    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        if let Some(name) = node.name().names().iter().last() {
            self.functions.push(Function {
                name: name.token().to_string(),
                body: node.body().clone(),
                locked: body_locked(node.body(), self.ranges),
            });
        }
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.functions.push(Function {
            name: node.name().token().to_string(),
            body: node.body().clone(),
            locked: body_locked(node.body(), self.ranges),
        });
    }
}

fn body_locked(body: &FunctionBody, ranges: &[(usize, usize)]) -> bool {
    let start = body
        .block()
        .start_position()
        .map_or(0, guardblox_syntax::full_moon::tokenizer::Position::bytes);
    ranges
        .iter()
        .any(|(from, to)| start >= *from && start < *to)
}

fn lock_ranges(ast: &Ast) -> Vec<(usize, usize)> {
    let mut collect = LockCollector { ranges: Vec::new() };
    collect.visit_ast(ast);
    collect.ranges
}

struct LockCollector {
    ranges: Vec<(usize, usize)>,
}

impl Visitor for LockCollector {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if !is_lock_wrapper(call) {
            return;
        }
        let Some(arguments) = call.suffixes().find_map(|suffix| match suffix {
            Suffix::Call(guardblox_syntax::full_moon::ast::Call::AnonymousCall(arguments)) => {
                Some(arguments.as_ref())
            }
            Suffix::Call(guardblox_syntax::full_moon::ast::Call::MethodCall(method)) => {
                Some(method.args())
            }
            _ => None,
        }) else {
            return;
        };
        let FunctionArgs::Parentheses { arguments, .. } = arguments else {
            return;
        };
        for argument in arguments {
            if let Expression::Function(function) = argument
                && let Some((from, to)) = range(function.body().block())
            {
                self.ranges.push((from, to));
            }
        }
    }
}

fn is_lock_wrapper(call: &FunctionCall) -> bool {
    let name = call
        .suffixes()
        .find_map(|suffix| match suffix {
            Suffix::Call(guardblox_syntax::full_moon::ast::Call::MethodCall(method)) => {
                Some(method.name().token().to_string())
            }
            _ => None,
        })
        .or_else(|| match call.prefix() {
            Prefix::Name(token) => Some(token.token().to_string()),
            _ => None,
        });
    name.is_some_and(|name| {
        matches!(
            name.as_str(),
            "locked" | "withLock" | "lock" | "synchronize" | "with_lock"
        )
    })
}

fn range(node: &impl guardblox_syntax::full_moon::node::Node) -> Option<(usize, usize)> {
    let start = node.start_position()?.bytes();
    let end = node.end_position()?.bytes();
    Some((start, end))
}

fn local_modules(
    tokens: &Significant<'_>,
    requires: &BTreeMap<String, usize>,
) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for index in 0..tokens.len() {
        if !tokens.symbol(index, guardblox_syntax::full_moon::tokenizer::Symbol::Local)
            || !tokens.symbol(
                index + 2,
                guardblox_syntax::full_moon::tokenizer::Symbol::Equal,
            )
        {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 1) else {
            continue;
        };
        let Some(module) = tokens.identifier_at(index + 3) else {
            continue;
        };
        if let Some(target) = requires.get(module) {
            out.insert(name.to_owned(), *target);
        }
    }
    out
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
