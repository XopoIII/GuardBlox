use std::collections::BTreeMap;

use plut_syntax::full_moon::ast::{
    Ast, Expression, FunctionArgs, FunctionCall, Index, LocalAssignment, Suffix, Var,
};
use plut_syntax::full_moon::tokenizer::TokenType;
use plut_syntax::full_moon::visitors::Visitor;
use plut_taint::condition;

use super::Runtime;

/// File-local `require(...)` aliases. A module is usually bound to its own name, but
/// `local f = require("@std/fs")` is valid and must resolve to `fs.*`.
#[derive(Debug, Default)]
pub(crate) struct Resolver {
    aliases: BTreeMap<String, String>,
}

impl Resolver {
    pub(crate) fn new(ast: &Ast, runtime: Runtime) -> Self {
        let mut collector = AliasCollector {
            aliases: BTreeMap::new(),
            runtime,
        };
        collector.visit_ast(ast);
        Self {
            aliases: collector.aliases,
        }
    }

    /// The dotted path of a call, with a module alias replaced by its real name.
    pub(crate) fn call_path(&self, call: &FunctionCall) -> String {
        let mut path = condition::call_path(call);
        self.normalize(&mut path);
        path.join(".")
    }

    /// The dotted path of a variable, with a module alias replaced by its real name.
    pub(crate) fn var_path(&self, variable: &Var) -> String {
        let mut segments: Vec<String> = var_path(variable).split('.').map(str::to_owned).collect();
        self.normalize(&mut segments);
        segments.join(".")
    }

    fn normalize(&self, path: &mut [String]) {
        if let Some(first) = path.first_mut()
            && let Some(module) = self.aliases.get(first.as_str())
        {
            *first = module.clone();
        }
    }
}

struct AliasCollector {
    aliases: BTreeMap<String, String>,
    runtime: Runtime,
}

impl Visitor for AliasCollector {
    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        for (index, name) in assignment.names().iter().enumerate() {
            if let Some(expression) = assignment.expressions().iter().nth(index)
                && let Some(module) = required_module(expression, self.runtime)
            {
                self.aliases.insert(name.token().to_string(), module);
            }
        }
    }
}

fn required_module(expression: &Expression, runtime: Runtime) -> Option<String> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    if condition::call_path(call).join(".") != "require" {
        return None;
    }
    let Expression::String(token) = arguments(call).into_iter().next()? else {
        return None;
    };
    let TokenType::StringLiteral { literal, .. } = token.token().token_type() else {
        return None;
    };
    let specifier = literal.to_string();

    match runtime {
        Runtime::Luneblox => specifier.strip_prefix("@lune/").map(str::to_owned),
        Runtime::Lute => {
            let module = match specifier.as_str() {
                "@std/fs" | "@lute/fs" => "fs",
                "@std/io" | "@lute/io" => "io",
                "@std/process" | "@lute/process" => "process",
                "@std/net" | "@lute/net/client" => "net",
                "@std/json" => "json",
                "@std/path" => "path",
                "@std/task" => "task",
                _ => return None,
            };
            Some(module.to_owned())
        }
    }
}

/// The arguments of a call, or an empty list when it uses a table or string argument.
pub(crate) fn arguments(call: &FunctionCall) -> Vec<&Expression> {
    let args = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(plut_syntax::full_moon::ast::Call::AnonymousCall(args)) => Some(args.as_ref()),
        Suffix::Call(plut_syntax::full_moon::ast::Call::MethodCall(method)) => Some(method.args()),
        _ => None,
    });

    let Some(FunctionArgs::Parentheses { arguments, .. }) = args else {
        return Vec::new();
    };
    arguments.iter().collect()
}

/// The dotted path of a variable, without alias resolution.
fn var_path(variable: &Var) -> String {
    match variable {
        Var::Name(token) => token.token().to_string(),
        Var::Expression(variable) => {
            let mut path = match variable.prefix() {
                plut_syntax::full_moon::ast::Prefix::Name(token) => token.token().to_string(),
                _ => return String::new(),
            };
            for suffix in variable.suffixes() {
                if let Suffix::Index(Index::Dot { name, .. }) = suffix {
                    path.push('.');
                    path.push_str(name.token().to_string().as_str());
                }
            }
            path
        }
        _ => String::new(),
    }
}
