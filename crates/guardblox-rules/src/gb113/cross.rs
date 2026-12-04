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
    Ast, FunctionBody, FunctionCall, FunctionDeclaration, LocalFunction, Prefix, Suffix,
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
}

struct Function {
    name: String,
    body: FunctionBody,
}

struct Work {
    file: usize,
    body: FunctionBody,
    analyze: bool,
}

pub(super) fn check(project: &Project, sources: &[(SourceFile, LexedFile)]) -> Vec<Finding> {
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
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
        let functions = functions(&parsed.ast);
        let tokens = Significant::from_lexed(lexed);
        let requires = requires(&tokens, &index, position);
        let locals = local_modules(&tokens, &requires);
        data.push(Some(FileData {
            source: source.clone(),
            parsed,
            functions,
            requires,
            locals,
        }));
    }

    let mut queue = VecDeque::new();
    let mut seen = HashSet::new();
    let mut handler_files = BTreeSet::new();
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
                });
            }
        }
    }

    let mut analyzed = HashSet::new();
    let mut out = Vec::new();
    while let Some(work) = queue.pop_front() {
        if work.analyze {
            analyze(&data, work.file, &work.body, &mut analyzed, &mut out);
        }

        for call in calls(&work.body) {
            if let Some((file, function)) = resolve_call(&data, work.file, &call) {
                let key = format!("{}:{}", file, function.name);
                if seen.insert((file, key.clone())) {
                    queue.push_back(Work {
                        file,
                        body: function.body.clone(),
                        analyze: true,
                    });
                }
            }
        }
    }

    // Dispatcher projects often inject the real module as a field (`deps.market`).
    // The call graph cannot resolve that field, so fall back to every function in
    // the files a handler can reach through `require`.
    let reachable = reachable_files(&data, &handler_files);
    for file in reachable {
        let Some(item) = data[file].as_ref() else {
            continue;
        };
        for function in &item.functions {
            analyze(&data, file, &function.body, &mut analyzed, &mut out);
        }
    }

    let mut unique = BTreeSet::new();
    out.retain(|finding| unique.insert((finding.path.clone(), finding.span.start)));
    out
}

fn analyze(
    data: &[Option<FileData>],
    file: usize,
    body: &FunctionBody,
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
    analyze_body(body.block(), &ctx, out);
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
}

fn calls(body: &FunctionBody) -> Vec<Call> {
    let mut collect = CallCollector { calls: Vec::new() };
    body.block().visit(&mut collect);
    collect.calls
}

struct CallCollector {
    calls: Vec<Call>,
}

impl Visitor for CallCollector {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Some(info) = call_info(call) {
            self.calls.push(info);
        }
    }
}

fn call_info(call: &FunctionCall) -> Option<Call> {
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

    Some(Call { path, method })
}

fn resolve_call<'a>(
    data: &'a [Option<FileData>],
    file: usize,
    call: &Call,
) -> Option<(usize, &'a Function)> {
    let item = data.get(file)?.as_ref()?;

    if let Some(method) = &call.method {
        let alias = call.path.first()?;
        let target = *item
            .requires
            .get(alias)
            .or_else(|| item.locals.get(alias))?;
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
            .or_else(|| item.locals.get(&call.path[0]))?;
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

fn functions(ast: &Ast) -> Vec<Function> {
    let mut collect = FunctionCollector {
        functions: Vec::new(),
    };
    collect.visit_ast(ast);
    collect.functions
}

struct FunctionCollector {
    functions: Vec<Function>,
}

impl Visitor for FunctionCollector {
    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        if let Some(name) = node.name().names().iter().last() {
            self.functions.push(Function {
                name: name.token().to_string(),
                body: node.body().clone(),
            });
        }
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.functions.push(Function {
            name: node.name().token().to_string(),
            body: node.body().clone(),
        });
    }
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
