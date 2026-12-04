//! AST collectors shared by the cross-module walk.
//!
//! These helpers answer the questions the call graph asks of a file: which functions
//! exist, which calls happen, which calls are wrapped in a lock, and which local names
//! point at a required module.

use std::collections::BTreeMap;

use guardblox_syntax::full_moon::ast::{
    Assignment, Ast, Expression, Field, FunctionArgs, FunctionBody, FunctionCall,
    FunctionDeclaration, Index, LocalFunction, Prefix, Suffix, Var,
};
use guardblox_syntax::full_moon::tokenizer::Symbol;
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

pub(super) fn functions(ast: &Ast) -> Vec<Function> {
    let mut collect = FunctionCollector {
        functions: Vec::new(),
        aliases: Vec::new(),
    };
    collect.visit_ast(ast);

    for (field, local) in std::mem::take(&mut collect.aliases) {
        if let Some(function) = collect
            .functions
            .iter()
            .find(|function| function.name == local)
            .cloned()
        {
            collect.functions.push(Function {
                name: field,
                ..function
            });
        }
    }

    collect.functions
}

struct FunctionCollector {
    functions: Vec<Function>,
    /// `M.field = localFunction`, resolved after the whole file is read.
    aliases: Vec<(String, String)>,
}

impl Visitor for FunctionCollector {
    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        if let Some(name) = node.name().names().iter().last() {
            self.functions.push(Function {
                name: name.token().to_string(),
                params: parameters(node.body()),
                body: node.body().clone(),
            });
        }
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.functions.push(Function {
            name: node.name().token().to_string(),
            params: parameters(node.body()),
            body: node.body().clone(),
        });
    }

    fn visit_assignment(&mut self, node: &Assignment) {
        let Some(name) = node.variables().iter().find_map(field_name) else {
            return;
        };
        let Some(value) = node.expressions().iter().next() else {
            return;
        };

        match value {
            Expression::Function(function) => self.functions.push(Function {
                name,
                params: parameters(function.body()),
                body: function.body().clone(),
            }),
            Expression::Var(Var::Name(token)) => {
                self.aliases.push((name, token.token().to_string()));
            }
            _ => {}
        }
    }
}

fn field_name(variable: &Var) -> Option<String> {
    let Var::Expression(variable) = variable else {
        return None;
    };
    variable
        .suffixes()
        .filter_map(|suffix| match suffix {
            Suffix::Index(Index::Dot { name, .. }) => Some(name.token().to_string()),
            _ => None,
        })
        .last()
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

/// `require(...)` calls by the byte offset of the `require` token, including the inline
/// form `Connect(require(script.Handlers).onValue)`.
pub(super) fn inline_requires(
    tokens: &Significant<'_>,
    index: &resolve::Index<'_>,
    current: usize,
) -> BTreeMap<usize, usize> {
    let mut out = BTreeMap::new();
    for position in 0..tokens.len() {
        if !tokens.identifier(position, "require")
            || !tokens.symbol(position + 1, Symbol::LeftParen)
        {
            continue;
        }

        let open = position + 1;
        let Some(close) = tokens.closing_paren(open) else {
            continue;
        };
        if close <= open + 1 {
            continue;
        }

        let Some(target) = index.resolve(current, tokens, open + 1, close - 1) else {
            continue;
        };
        let Some(token) = tokens.token(position) else {
            continue;
        };
        out.insert(token.start_position().bytes(), target);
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
