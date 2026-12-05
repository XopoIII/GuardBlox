//! `Lute` semantics: command injection, path traversal, SSRF, plaintext transport and
//! secret logging.
//!
//! The taint engine is the same one the Roblox rules use. The Lute adapter only seeds
//! sources (`process.args`, `process.env`, `io.input`, `fs.readFileToString`,
//! `net.request`, `json.deserialize`) and names the sinks. It is deliberately
//! intraprocedural: a source assignment anywhere in a function seeds the binding for that
//! function, and a sink reached by that binding is reported. Cross-module summaries come
//! later.

mod engine;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{
    Ast, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, Index, LocalAssignment,
    Parameter, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as FullMoonNode;
use plut_syntax::full_moon::tokenizer::TokenType;
use plut_syntax::full_moon::visitors::Visitor;
use plut_taint::{Binding, State, Tags, TaintValue, condition};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

const SOURCE_TAGS: Tags = Tags::STRING.union(Tags::TABLE);
const HELP: &str = "Validate the value before it reaches the sink, or use a fixed value.";

macro_rules! rule {
    ($name:ident, $id:literal, $rule_name:literal, $severity:ident, $cwe:literal, $summary:literal) => {
        pub struct $name;

        impl Rule for $name {
            fn meta(&self) -> &'static RuleMeta {
                static META: RuleMeta = RuleMeta {
                    id: $id,
                    name: $rule_name,
                    severity: Severity::$severity,
                    confidence: plut_core::Confidence::High,
                    cwe: Some($cwe),
                    contexts: ContextMask::ALL,
                    summary: $summary,
                    default_enabled: true,
                };
                &META
            }

            fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
                check(ctx, self.meta(), $name::kind())
            }
        }

        impl $name {
            fn kind() -> Kind {
                Kind::$name
            }
        }
    };
}

rule!(
    Lt001,
    "LT001",
    "lute-command-injection",
    Error,
    78,
    "tainted data reaches process.run or process.system"
);
rule!(
    Lt002,
    "LT002",
    "lute-path-traversal",
    Error,
    22,
    "tainted data is used as a filesystem path"
);
rule!(
    Lt003,
    "LT003",
    "lute-ssrf",
    Error,
    918,
    "tainted data is used as a network request URL"
);
rule!(
    Lt004,
    "LT004",
    "lute-plaintext-transport",
    Warning,
    319,
    "a network request uses plaintext HTTP"
);
rule!(
    Lt005,
    "LT005",
    "lute-secret-logging",
    Warning,
    532,
    "a secret-shaped value is written to the console"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Lt001,
    Lt002,
    Lt003,
    Lt004,
    Lt005,
}

/// File-local `require("@std/...")` and `require("@lute/...")` aliases. A Lute module is
/// usually bound to its own name, but `local f = require("@std/fs")` is valid and must
/// resolve to `fs.*`.
#[derive(Debug, Default)]
struct Resolver {
    aliases: BTreeMap<String, String>,
}

impl Resolver {
    fn new(ast: &Ast) -> Self {
        let mut collector = AliasCollector::default();
        collector.visit_ast(ast);
        Self {
            aliases: collector.aliases,
        }
    }

    /// The dotted path of a call, with a module alias replaced by its real name.
    fn call_path(&self, call: &FunctionCall) -> String {
        let mut path = condition::call_path(call);
        self.normalize(&mut path);
        path.join(".")
    }

    /// The dotted path of a variable, with a module alias replaced by its real name.
    fn var_path(&self, variable: &Var) -> String {
        let path = var_path(variable);
        let mut segments: Vec<String> = path.split('.').map(str::to_owned).collect();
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

#[derive(Default)]
struct AliasCollector {
    aliases: BTreeMap<String, String>,
}

impl Visitor for AliasCollector {
    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        for (index, name) in assignment.names().iter().enumerate() {
            if let Some(expression) = assignment.expressions().iter().nth(index)
                && let Some(module) = required_module(expression)
            {
                self.aliases.insert(name.token().to_string(), module);
            }
        }
    }
}

fn required_module(expression: &Expression) -> Option<String> {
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

fn check(ctx: &FileCtx<'_>, meta: &'static RuleMeta, kind: Kind) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let resolver = Resolver::new(&ctx.parsed.ast);
    let mut collector = Bodies::new(&resolver);
    collector.visit_ast(&ctx.parsed.ast);

    if matches!(kind, Kind::Lt004 | Kind::Lt005) {
        engine::static_check(ctx, meta, kind, &resolver, &mut out, &mut seen);
        return out;
    }

    let top = ctx.parsed.ast.nodes();
    let mut initial = State::default();
    engine::seed_paths(&mut initial);
    let mut sources = BTreeSet::new();
    engine::seed_sources(top, &mut sources, &resolver);
    engine::analyze(
        ctx, meta, kind, top, initial, &sources, &resolver, &mut out, &mut seen,
    );

    for body in collector.functions {
        let mut initial = State::default();
        engine::seed_paths(&mut initial);
        let mut sources = BTreeSet::new();
        if collector.serve.contains(
            &body
                .start_position()
                .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes),
        ) && let Some(Parameter::Name(token)) = body.parameters().iter().next()
        {
            initial.assign(
                &Binding::new(token.token().to_string()),
                TaintValue::tainted(SOURCE_TAGS),
            );
        }
        engine::seed_sources(body.block(), &mut sources, &resolver);
        engine::analyze(
            ctx,
            meta,
            kind,
            body.block(),
            initial,
            &sources,
            &resolver,
            &mut out,
            &mut seen,
        );
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn push(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    start: usize,
    end: usize,
    message: &str,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    if !seen.insert((start, end)) {
        return;
    }
    out.push(finding(
        meta,
        ctx,
        Span::new(start, end),
        message.to_owned(),
        Some(HELP.to_owned()),
    ));
}

fn arguments(call: &FunctionCall) -> Vec<&Expression> {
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

fn is_source(expression: &Expression, resolver: &Resolver) -> bool {
    match expression {
        Expression::Var(variable) => {
            let path = resolver.var_path(variable);
            matches!(path.as_str(), "process.args" | "process.env")
        }
        Expression::FunctionCall(call) => {
            let path = resolver.call_path(call);
            matches!(
                path.as_str(),
                "io.input"
                    | "fs.readFileToString"
                    | "net.request"
                    | "net.websocket"
                    | "json.deserialize"
            ) || arguments(call)
                .into_iter()
                .any(|argument| is_source(argument, resolver))
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => is_source(expression, resolver),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            is_source(lhs, resolver) || is_source(rhs, resolver)
        }
        Expression::TableConstructor(table) => table.fields().iter().any(|field| {
            let value = match field {
                Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                    Some(value.as_ref())
                }
                Field::NoKey(value) => Some(value),
                _ => None,
            };
            value.is_some_and(|value| is_source(value, resolver))
        }),
        _ => false,
    }
}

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

struct Bodies<'a> {
    functions: Vec<FunctionBody>,
    serve: BTreeSet<usize>,
    resolver: &'a Resolver,
}

impl<'a> Bodies<'a> {
    fn new(resolver: &'a Resolver) -> Self {
        Self {
            functions: Vec::new(),
            serve: BTreeSet::new(),
            resolver,
        }
    }
}

impl Visitor for Bodies<'_> {
    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.functions.push(body.clone());
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        if self.resolver.call_path(call) != "net.serve" {
            return;
        }
        let Some(function) =
            arguments(call)
                .into_iter()
                .rev()
                .find_map(|argument| match argument {
                    Expression::Function(function) => Some(function.body()),
                    _ => None,
                })
        else {
            return;
        };
        if let Some(position) = function.start_position() {
            self.serve.insert(position.bytes());
        }
    }
}
