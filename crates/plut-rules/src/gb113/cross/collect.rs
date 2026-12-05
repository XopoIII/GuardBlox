//! AST collectors shared by the cross-module walk.
//!
//! These helpers answer the questions the call graph asks of a file: which functions
//! exist, which calls happen, which calls are wrapped in a lock, and which local names
//! point at a required module.

use std::collections::BTreeMap;

use plut_syntax::full_moon::ast::{
    Assignment, Ast, Expression, Field, FunctionArgs, FunctionBody, FunctionCall,
    FunctionDeclaration, Index, LocalAssignment, LocalFunction, Prefix, Suffix, Var,
};
use plut_syntax::full_moon::tokenizer::Symbol;
use plut_syntax::full_moon::visitors::Visitor;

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

/// Functions stored in a local table literal, keyed by the table and the field.
///
/// `local Handlers = { onHorn = function(player, data) ... end }` resolved by the
/// project pass has no `require`, so the flat function list cannot say which table
/// owns `onHorn`. This map keeps the table name.
pub(super) fn table_functions(
    ast: &Ast,
    functions: &[Function],
) -> BTreeMap<String, BTreeMap<String, Function>> {
    let mut collect = TableCollector {
        tables: BTreeMap::new(),
        aliases: Vec::new(),
    };
    collect.visit_ast(ast);

    for (table, field, local) in std::mem::take(&mut collect.aliases) {
        if let Some(function) = functions
            .iter()
            .find(|function| function.name == local)
            .cloned()
        {
            collect.tables.entry(table).or_default().insert(
                field.clone(),
                Function {
                    name: field,
                    ..function
                },
            );
        }
    }

    collect.tables
}

struct TableCollector {
    tables: BTreeMap<String, BTreeMap<String, Function>>,
    /// `(table, field, local function)` resolved after the whole file is read.
    aliases: Vec<(String, String, String)>,
}

impl TableCollector {
    fn insert(&mut self, table: &str, field: &str, body: &FunctionBody) {
        self.tables.entry(table.to_owned()).or_default().insert(
            field.to_owned(),
            Function {
                name: field.to_owned(),
                params: parameters(body),
                body: body.clone(),
                closure: true,
            },
        );
    }
}

impl Visitor for TableCollector {
    fn visit_local_assignment(&mut self, node: &LocalAssignment) {
        let names: Vec<String> = node.names().iter().map(|t| t.token().to_string()).collect();
        for (name, expression) in names.iter().zip(node.expressions()) {
            let Expression::TableConstructor(constructor) = expression else {
                continue;
            };
            self.tables.entry(name.clone()).or_default();
            for field in constructor.fields() {
                let Field::NameKey { key, value, .. } = field else {
                    continue;
                };
                let field_name = key.token().to_string();
                match value.as_ref() {
                    Expression::Function(function) => {
                        self.insert(name, &field_name, function.body());
                    }
                    Expression::Var(Var::Name(token)) => {
                        self.aliases
                            .push((name.clone(), field_name, token.token().to_string()));
                    }
                    _ => {}
                }
            }
        }
    }

    fn visit_assignment(&mut self, node: &Assignment) {
        for (variable, expression) in node.variables().iter().zip(node.expressions()) {
            let Some((table, field)) = table_field(variable) else {
                continue;
            };
            match expression {
                Expression::Function(function) => self.insert(&table, &field, function.body()),
                Expression::Var(Var::Name(token)) => {
                    self.aliases.push((table, field, token.token().to_string()));
                }
                _ => {}
            }
        }
    }
}

fn table_field(variable: &Var) -> Option<(String, String)> {
    let Var::Expression(variable) = variable else {
        return None;
    };
    let Prefix::Name(token) = variable.prefix() else {
        return None;
    };
    let table = token.token().to_string();
    let field = variable
        .suffixes()
        .filter_map(|suffix| match suffix {
            Suffix::Index(Index::Dot { name, .. }) => Some(name.token().to_string()),
            _ => None,
        })
        .last()?;
    Some((table, field))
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
                closure: false,
            });
        }
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.functions.push(Function {
            name: node.name().token().to_string(),
            params: parameters(node.body()),
            body: node.body().clone(),
            closure: true,
        });
    }

    fn visit_local_assignment(&mut self, node: &LocalAssignment) {
        let names: Vec<&plut_syntax::full_moon::tokenizer::TokenReference> =
            node.names().iter().collect();
        for (name, expression) in names.iter().zip(node.expressions()) {
            if let Expression::Function(function) = expression {
                self.functions.push(Function {
                    name: name.token().to_string(),
                    params: parameters(function.body()),
                    body: function.body().clone(),
                    closure: true,
                });
            }
        }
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
                closure: true,
            }),
            Expression::Var(Var::Name(token)) => {
                self.aliases.push((name, token.token().to_string()));
            }
            _ => {}
        }
    }

    /// A field written inside a table literal, such as `return { onHorn = function ... }`.
    fn visit_field(&mut self, field: &Field) {
        let Field::NameKey { key, value, .. } = field else {
            return;
        };
        let name = key.token().to_string();
        match value.as_ref() {
            Expression::Function(function) => self.functions.push(Function {
                name,
                params: parameters(function.body()),
                body: function.body().clone(),
                closure: true,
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
            plut_syntax::full_moon::ast::Parameter::Name(token) => Some(token.token().to_string()),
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
            Suffix::Call(plut_syntax::full_moon::ast::Call::AnonymousCall(arguments)) => {
                Some(arguments.as_ref())
            }
            Suffix::Call(plut_syntax::full_moon::ast::Call::MethodCall(method)) => {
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
            Suffix::Call(plut_syntax::full_moon::ast::Call::MethodCall(method)) => {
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

fn range(node: &impl plut_syntax::full_moon::node::Node) -> Option<(usize, usize)> {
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
        if !tokens.symbol(index, plut_syntax::full_moon::tokenizer::Symbol::Local)
            || !tokens.symbol(index + 2, plut_syntax::full_moon::tokenizer::Symbol::Equal)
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
