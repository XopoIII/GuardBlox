use std::collections::BTreeSet;

use plut_core::Finding;
use plut_syntax::full_moon::ast::{
    Assignment, Block, Expression, Field, FunctionBody, FunctionCall, LocalAssignment, Parameter,
    Stmt, Var,
};
use plut_syntax::full_moon::node::Node as FullMoonNode;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{Binding, Cfg, Node as CfgNode, State, TaintValue, condition, transfer};

use super::resolver::{Resolver, arguments};
use super::{SOURCE_TAGS, ScriptKind, Semantics, push};
use crate::{FileCtx, RuleMeta};

pub(super) fn initial_state(semantics: &Semantics) -> State {
    let mut state = State::default();
    for path in &semantics.source_vars {
        state.assign(
            &Binding::new(path.as_str()),
            TaintValue::tainted(SOURCE_TAGS),
        );
    }
    state
}

pub(super) fn seed_parameter(state: &mut State, body: &FunctionBody) {
    if let Some(Parameter::Name(token)) = body.parameters().iter().next() {
        state.assign(
            &Binding::new(token.token().to_string()),
            TaintValue::tainted(SOURCE_TAGS),
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &Semantics,
    block: &Block,
    initial: State,
    sources: &BTreeSet<String>,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let cfg = Cfg::build(block);
    let states = cfg.analyze(initial);

    for (id, state) in states.iter().enumerate() {
        let Some(state) = state else {
            continue;
        };
        let mut state = state.clone();
        for name in sources {
            state.assign(
                &Binding::new(name.as_str()),
                TaintValue::tainted(SOURCE_TAGS),
            );
        }
        let state = &state;
        let stmt = match cfg.node(id) {
            CfgNode::Stmt(stmt) => *stmt,
            _ => continue,
        };

        match stmt {
            Stmt::FunctionCall(call) => {
                check_call(ctx, meta, kind, semantics, call, state, resolver, out, seen);
            }
            Stmt::LocalAssignment(assignment) => {
                for expression in assignment.expressions() {
                    check_expression(
                        ctx, meta, kind, semantics, expression, state, resolver, out, seen,
                    );
                }
            }
            Stmt::Assignment(assignment) => {
                for expression in assignment.expressions() {
                    check_expression(
                        ctx, meta, kind, semantics, expression, state, resolver, out, seen,
                    );
                }
            }
            Stmt::CompoundAssignment(assignment) => {
                check_expression(
                    ctx,
                    meta,
                    kind,
                    semantics,
                    assignment.rhs(),
                    state,
                    resolver,
                    out,
                    seen,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_expression(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &Semantics,
    expression: &Expression,
    state: &State,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    match expression {
        Expression::FunctionCall(call) => {
            check_call(ctx, meta, kind, semantics, call, state, resolver, out, seen);
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => {
            check_expression(
                ctx, meta, kind, semantics, expression, state, resolver, out, seen,
            );
        }
        Expression::BinaryOperator { lhs, rhs, .. } => {
            check_expression(ctx, meta, kind, semantics, lhs, state, resolver, out, seen);
            check_expression(ctx, meta, kind, semantics, rhs, state, resolver, out, seen);
        }
        Expression::TableConstructor(table) => {
            for field in table.fields() {
                let value = match field {
                    Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                        Some(value.as_ref())
                    }
                    Field::NoKey(value) => Some(value),
                    _ => None,
                };
                if let Some(value) = value {
                    check_expression(
                        ctx, meta, kind, semantics, value, state, resolver, out, seen,
                    );
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn check_call(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &Semantics,
    call: &FunctionCall,
    state: &State,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let path = resolver.call_path(call);
    let arguments = arguments(call);
    let tainted = |index: usize| {
        arguments
            .get(index)
            .is_some_and(|argument| expression_tainted(argument, state, resolver, semantics))
    };

    let (matches, message) = match kind {
        ScriptKind::CommandInjection if has(&semantics.command_sinks, &path) => (
            arguments
                .iter()
                .any(|argument| expression_tainted(argument, state, resolver, semantics)),
            "a client-controlled value reaches process execution",
        ),
        ScriptKind::PathTraversal
            if has(&semantics.path_first_sinks, &path) || has(&semantics.path_any_sinks, &path) =>
        {
            let first = has(&semantics.path_first_sinks, &path) && tainted(0);
            let any = has(&semantics.path_any_sinks, &path) && (tainted(0) || tainted(1));
            (
                first || any,
                "a client-controlled value is used as a filesystem path",
            )
        }
        ScriptKind::Ssrf if has(&semantics.url_sinks, &path) => (
            tainted(0),
            "a client-controlled value is used as a network URL",
        ),
        _ => (false, ""),
    };

    if !matches {
        return;
    }

    let start = call
        .start_position()
        .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
    let end = call
        .end_position()
        .map_or(start, plut_syntax::full_moon::tokenizer::Position::bytes);
    push(ctx, meta, start, end, message, out, seen);
}

pub(super) fn static_check(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &Semantics,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let mut visitor = StaticCheck {
        ctx,
        meta,
        kind,
        semantics,
        resolver,
        out,
        seen,
    };
    visitor.visit_ast(&ctx.parsed.ast);
}

struct StaticCheck<'a> {
    ctx: &'a FileCtx<'a>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &'a Semantics,
    resolver: &'a Resolver,
    out: &'a mut Vec<Finding>,
    seen: &'a mut BTreeSet<(usize, usize)>,
}

impl Visitor for StaticCheck<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let path = self.resolver.call_path(call);
        let arguments = arguments(call);
        let text = arguments
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");

        let matches = match self.kind {
            ScriptKind::Plaintext => {
                has(&self.semantics.url_sinks, &path) && text.contains("http://")
            }
            ScriptKind::SecretLogging => {
                has(&self.semantics.log_sinks, &path)
                    && text.to_ascii_lowercase().contains("secret")
            }
            _ => false,
        };

        if matches {
            let start = call
                .start_position()
                .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
            let end = call
                .end_position()
                .map_or(start, plut_syntax::full_moon::tokenizer::Position::bytes);
            push(
                self.ctx,
                self.meta,
                start,
                end,
                if matches!(self.kind, ScriptKind::Plaintext) {
                    "a network request uses plaintext HTTP"
                } else {
                    "a secret-shaped value is written to the console"
                },
                self.out,
                self.seen,
            );
        }
    }
}

pub(super) fn seed_sources(
    block: &Block,
    names: &mut BTreeSet<String>,
    resolver: &Resolver,
    semantics: &Semantics,
) {
    let mut seeder = Seeder {
        names,
        resolver,
        semantics,
        depth: 0,
    };
    block.visit(&mut seeder);
}

struct Seeder<'a> {
    names: &'a mut BTreeSet<String>,
    resolver: &'a Resolver,
    semantics: &'a Semantics,
    depth: usize,
}

impl Seeder<'_> {
    fn assign(&mut self, name: &str, expression: &Expression) {
        if is_source(expression, self.resolver, self.semantics) {
            self.names.insert(name.to_owned());
        }
    }
}

impl Visitor for Seeder<'_> {
    fn visit_function_body(&mut self, _body: &FunctionBody) {
        self.depth += 1;
    }

    fn visit_function_body_end(&mut self, _body: &FunctionBody) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        if self.depth != 0 {
            return;
        }
        for (index, name) in assignment.names().iter().enumerate() {
            if let Some(expression) = assignment.expressions().iter().nth(index) {
                self.assign(&name.token().to_string(), expression);
            }
        }
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        if self.depth != 0 {
            return;
        }
        for (index, variable) in assignment.variables().iter().enumerate() {
            if let Some(expression) = assignment.expressions().iter().nth(index)
                && let Some(binding) = condition::binding_of_var(variable)
            {
                self.assign(binding.as_str(), expression);
            }
        }
    }
}

fn expression_tainted(
    expression: &Expression,
    state: &State,
    resolver: &Resolver,
    semantics: &Semantics,
) -> bool {
    if is_sanitizer(expression, resolver, semantics) {
        return false;
    }
    if is_source(expression, resolver, semantics)
        || transfer::expression(expression, state).is_tainted()
    {
        return true;
    }
    let mut visitor = Tainted {
        state,
        resolver,
        found: false,
    };
    expression.visit(&mut visitor);
    visitor.found
}

struct Tainted<'a> {
    state: &'a State,
    resolver: &'a Resolver,
    found: bool,
}

impl Visitor for Tainted<'_> {
    fn visit_var(&mut self, variable: &Var) {
        if self.found {
            return;
        }
        let path = self.resolver.var_path(variable);
        if path.is_empty() {
            return;
        }
        if self.state.get(&Binding::new(path.as_str())).is_tainted() {
            self.found = true;
            return;
        }
        if let Some(root) = path.split('.').next()
            && self.state.get(&Binding::new(root)).is_tainted()
        {
            self.found = true;
        }
    }
}

fn is_source(expression: &Expression, resolver: &Resolver, semantics: &Semantics) -> bool {
    match expression {
        Expression::Var(variable) => has(&semantics.source_vars, &resolver.var_path(variable)),
        Expression::FunctionCall(call) => {
            if is_sanitizer(expression, resolver, semantics) {
                return false;
            }
            has(&semantics.source_calls, &resolver.call_path(call))
                || arguments(call)
                    .into_iter()
                    .any(|argument| is_source(argument, resolver, semantics))
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => {
            is_source(expression, resolver, semantics)
        }
        Expression::BinaryOperator { lhs, rhs, .. } => {
            is_source(lhs, resolver, semantics) || is_source(rhs, resolver, semantics)
        }
        Expression::TableConstructor(table) => table.fields().iter().any(|field| {
            let value = match field {
                Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                    Some(value.as_ref())
                }
                Field::NoKey(value) => Some(value),
                _ => None,
            };
            value.is_some_and(|value| is_source(value, resolver, semantics))
        }),
        _ => false,
    }
}

fn is_sanitizer(expression: &Expression, resolver: &Resolver, semantics: &Semantics) -> bool {
    match expression {
        Expression::FunctionCall(call) => has(&semantics.sanitizers, &resolver.call_path(call)),
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => {
            is_sanitizer(expression, resolver, semantics)
        }
        _ => false,
    }
}

fn has(values: &[String], value: &str) -> bool {
    values.iter().any(|entry| entry == value)
}

pub(super) struct Bodies<'a> {
    pub(super) functions: Vec<FunctionBody>,
    serve: BTreeSet<usize>,
    resolver: &'a Resolver,
    semantics: &'a Semantics,
}

impl<'a> Bodies<'a> {
    pub(super) fn new(resolver: &'a Resolver, semantics: &'a Semantics) -> Self {
        Self {
            functions: Vec::new(),
            serve: BTreeSet::new(),
            resolver,
            semantics,
        }
    }

    pub(super) fn serves(&self, body: &FunctionBody) -> bool {
        self.serve.contains(
            &body
                .start_position()
                .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes),
        )
    }
}

impl Visitor for Bodies<'_> {
    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.functions.push(body.clone());
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        let path = self.resolver.call_path(call);
        if !has(&self.semantics.serve_calls, &path) {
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
