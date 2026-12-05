use std::collections::BTreeSet;

use plut_core::Finding;
use plut_syntax::full_moon::ast::{
    Assignment, Block, Expression, Field, FunctionBody, FunctionCall, LocalAssignment, Stmt, Var,
};
use plut_syntax::full_moon::node::Node as FullMoonNode;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{Binding, Cfg, Node as CfgNode, State, TaintValue, condition, transfer};

use super::{Kind, Resolver, SOURCE_TAGS, arguments, is_source, push};
use crate::{FileCtx, RuleMeta};

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: Kind,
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
                check_call(ctx, meta, kind, call, state, resolver, out, seen);
            }
            Stmt::LocalAssignment(assignment) => {
                for expression in assignment.expressions() {
                    check_expression(ctx, meta, kind, expression, state, resolver, out, seen);
                }
            }
            Stmt::Assignment(assignment) => {
                for expression in assignment.expressions() {
                    check_expression(ctx, meta, kind, expression, state, resolver, out, seen);
                }
            }
            Stmt::CompoundAssignment(assignment) => {
                check_expression(
                    ctx,
                    meta,
                    kind,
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
    kind: Kind,
    expression: &Expression,
    state: &State,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    match expression {
        Expression::FunctionCall(call) => {
            check_call(ctx, meta, kind, call, state, resolver, out, seen);
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => {
            check_expression(ctx, meta, kind, expression, state, resolver, out, seen);
        }
        Expression::BinaryOperator { lhs, rhs, .. } => {
            check_expression(ctx, meta, kind, lhs, state, resolver, out, seen);
            check_expression(ctx, meta, kind, rhs, state, resolver, out, seen);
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
                    check_expression(ctx, meta, kind, value, state, resolver, out, seen);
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
    kind: Kind,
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
            .is_some_and(|argument| expression_tainted(argument, state, resolver))
    };

    let (matches, message) = match kind {
        Kind::Lt001 if path == "process.run" || path == "process.system" => (
            arguments
                .iter()
                .any(|argument| expression_tainted(argument, state, resolver)),
            { "a client-controlled value reaches process execution" },
        ),
        Kind::Lt002
            if matches!(
                path.as_str(),
                "fs.readFileToString"
                    | "fs.writeStringToFile"
                    | "fs.open"
                    | "fs.remove"
                    | "fs.removeDirectory"
                    | "fs.move"
                    | "fs.copy"
                    | "fs.link"
                    | "fs.symbolicLink"
                    | "fs.metadata"
                    | "fs.listDirectory"
                    | "fs.type"
                    | "fs.walk"
                    | "fs.watch"
                    | "fs.createDirectory"
                    | "fs.exists"
            ) =>
        {
            let path_tainted = match path.as_str() {
                "fs.move" | "fs.copy" | "fs.link" | "fs.symbolicLink" => tainted(0) || tainted(1),
                _ => tainted(0),
            };
            (
                path_tainted,
                "a client-controlled value is used as a filesystem path",
            )
        }
        Kind::Lt003 if path == "net.request" || path == "net.websocket" => (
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
    kind: Kind,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let mut visitor = StaticCheck {
        ctx,
        meta,
        kind,
        resolver,
        out,
        seen,
    };
    visitor.visit_ast(&ctx.parsed.ast);
}

struct StaticCheck<'a> {
    ctx: &'a FileCtx<'a>,
    meta: &'static RuleMeta,
    kind: Kind,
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
            Kind::Lt004 => {
                matches!(path.as_str(), "net.request" | "net.websocket") && text.contains("http://")
            }
            Kind::Lt005 => {
                matches!(path.as_str(), "print" | "io.write" | "io.ewrite")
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
                if matches!(self.kind, Kind::Lt004) {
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

pub(super) fn seed_paths(state: &mut State) {
    for path in ["process.args", "process.env"] {
        state.assign(&Binding::new(path), TaintValue::tainted(SOURCE_TAGS));
    }
}

pub(super) fn seed_sources(block: &Block, names: &mut BTreeSet<String>, resolver: &Resolver) {
    let mut seeder = Seeder {
        names,
        resolver,
        depth: 0,
    };
    block.visit(&mut seeder);
}

struct Seeder<'a> {
    names: &'a mut BTreeSet<String>,
    resolver: &'a Resolver,
    depth: usize,
}

impl Seeder<'_> {
    fn assign(&mut self, name: &str, expression: &Expression) {
        if is_source(expression, self.resolver) {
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

fn expression_tainted(expression: &Expression, state: &State, resolver: &Resolver) -> bool {
    if is_source(expression, resolver) || transfer::expression(expression, state).is_tainted() {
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
