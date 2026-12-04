//! AST collectors shared by the cross-module walk.
//!
//! These helpers answer the questions the call graph asks of a file: which functions
//! exist, which calls happen, which calls are wrapped in a lock, and which local names
//! point at a required module.

use std::collections::BTreeMap;

use guardblox_syntax::full_moon::ast::{
    Ast, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, FunctionDeclaration,
    LocalFunction, Prefix, Suffix, Var,
};
use guardblox_syntax::full_moon::node::Node as _;
use guardblox_syntax::full_moon::visitors::Visitor;

use super::{FileData, Function};
use crate::gb103::{modules, resolve};
use crate::tokens::Significant;

pub(crate) fn collect_fields(data: &[Option<FileData>]) -> BTreeMap<String, usize> {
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

pub(super) fn functions(ast: &Ast, ranges: &[(usize, usize)]) -> Vec<Function> {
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
                params: parameters(node.body()),
                body: node.body().clone(),
                locked: body_locked(node.body(), self.ranges),
            });
        }
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.functions.push(Function {
            name: node.name().token().to_string(),
            params: parameters(node.body()),
            body: node.body().clone(),
            locked: body_locked(node.body(), self.ranges),
        });
    }
}

fn parameters(body: &FunctionBody) -> Vec<String> {
    body.parameters()
        .iter()
        .filter_map(|parameter| match parameter {
            guardblox_syntax::full_moon::ast::Parameter::Name(token) => {
                Some(token.token().to_string())
            }
            _ => None,
        })
        .collect()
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

pub(super) fn lock_ranges(ast: &Ast) -> Vec<(usize, usize)> {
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

pub(super) fn local_modules(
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

pub(super) fn requires(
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
