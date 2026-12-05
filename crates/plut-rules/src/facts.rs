//! Per-file taint facts for custom rules.
//!
//! Custom rules run in a separate Luau process, so they cannot call the Rust
//! engine. This module turns one file's handlers and reachable statements into a
//! small, serializable set of facts: handler parameters, and bindings whose value
//! is client-controlled. The data is deliberately conservative; a rule can only
//! see a fact, never a live engine state.

use std::collections::{BTreeMap, BTreeSet};

use plut_core::{SourceFile, Span};
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{CompoundAssignment, LocalAssignment, Parameter, Stmt, Var};
use plut_syntax::full_moon::node::Node as FullMoonNode;
use plut_taint::{Cfg, Node as CfgNode, State, Tags, TaintValue, condition, transfer};
use serde::Serialize;

/// A byte range in the analyzed source. `finish` is exclusive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FactSpan {
    pub start: usize,
    pub finish: usize,
}

impl From<Span> for FactSpan {
    fn from(span: Span) -> Self {
        Self {
            start: span.start,
            finish: span.end,
        }
    }
}

/// One server handler.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HandlerFact {
    pub line: usize,
    pub column: usize,
    pub span: FactSpan,
    /// Parameter names after the player: these are client-controlled.
    pub params: Vec<String>,
    /// Where the handler came from, e.g. `RemoteEvent.OnServerEvent`.
    pub sources: Vec<String>,
}

/// One binding that is tainted at a statement, or a tainted handler parameter.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BindingFact {
    pub name: String,
    pub span: FactSpan,
    /// `clean`, `maybe` or `tainted`.
    pub level: String,
    pub tags: Vec<String>,
    /// Index into [`TaintFacts::handlers`], when the fact belongs to a handler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handler: Option<usize>,
}

/// All taint facts for one file.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TaintFacts {
    pub handlers: Vec<HandlerFact>,
    pub bindings: Vec<BindingFact>,
}

/// Collect the facts a custom rule can query for one parsed file.
#[must_use]
pub fn collect(_file: &SourceFile, parsed: &ParsedFile) -> TaintFacts {
    let mut facts = TaintFacts::default();
    let mut seen = BTreeSet::new();

    for (handler_index, handler) in plut_taint::handlers(&parsed.ast).into_iter().enumerate() {
        let (line, column) = line_col(parsed, &handler.body.block());
        let span = span_of(&handler.body.block());
        facts.handlers.push(HandlerFact {
            line,
            column,
            span,
            params: handler.params.clone(),
            sources: vec!["server handler".to_owned()],
        });

        let parameter_spans = parameter_spans(&handler);
        let initial = handler.initial_state();
        let param_tags =
            Tags::NUMBER | Tags::STRING | Tags::INSTANCE | Tags::TABLE | Tags::CLIENT_OWNED;

        for name in &handler.params {
            let span = parameter_spans
                .get(name)
                .copied()
                .unwrap_or_else(|| span_of(&handler.body));
            push_binding(
                &mut facts,
                &mut seen,
                name,
                span,
                TaintValue::tainted(param_tags),
                Some(handler_index),
            );
        }

        let cfg = Cfg::build(handler.body.block());
        let states = cfg.analyze(initial);

        for (node_id, state) in states.iter().enumerate() {
            let Some(state) = state else {
                continue;
            };
            match cfg.node(node_id) {
                CfgNode::Stmt(Stmt::LocalAssignment(assignment)) => {
                    local_assignment_facts(&mut facts, &mut seen, state, assignment, handler_index);
                }
                CfgNode::Stmt(Stmt::Assignment(assignment)) => {
                    assignment_facts(&mut facts, &mut seen, state, assignment, handler_index);
                }
                CfgNode::Stmt(Stmt::CompoundAssignment(assignment)) => {
                    compound_assignment_facts(
                        &mut facts,
                        &mut seen,
                        state,
                        assignment,
                        handler_index,
                    );
                }
                _ => {}
            }
        }
    }

    facts
}

fn parameter_spans(handler: &plut_taint::Handler) -> BTreeMap<String, FactSpan> {
    let mut spans = BTreeMap::new();
    for parameter in handler.body.parameters() {
        if let Parameter::Name(token) = parameter {
            spans.insert(token.token().to_string(), span_of(token));
        }
    }
    spans
}

fn local_assignment_facts(
    facts: &mut TaintFacts,
    seen: &mut BTreeSet<(String, usize, usize)>,
    state: &State,
    assignment: &LocalAssignment,
    handler: usize,
) {
    for (index, name) in assignment.names().iter().enumerate() {
        let Some(expression) = assignment.expressions().iter().nth(index) else {
            continue;
        };
        let value = transfer::expression(expression, state);
        let name = name.token().to_string();
        push_binding(
            facts,
            seen,
            &name,
            span_of(name_token(assignment, index)),
            value,
            Some(handler),
        );
    }
}

fn assignment_facts(
    facts: &mut TaintFacts,
    seen: &mut BTreeSet<(String, usize, usize)>,
    state: &State,
    assignment: &plut_syntax::full_moon::ast::Assignment,
    handler: usize,
) {
    for (index, variable) in assignment.variables().iter().enumerate() {
        let Some(expression) = assignment.expressions().iter().nth(index) else {
            continue;
        };
        let Some(binding) = condition::binding_of_var(variable) else {
            continue;
        };
        let value = transfer::expression(expression, state);
        push_binding(
            facts,
            seen,
            binding.as_str(),
            span_of_var(variable),
            value,
            Some(handler),
        );
    }
}

fn compound_assignment_facts(
    facts: &mut TaintFacts,
    seen: &mut BTreeSet<(String, usize, usize)>,
    state: &State,
    assignment: &CompoundAssignment,
    handler: usize,
) {
    let Some(binding) = condition::binding_of_var(assignment.lhs()) else {
        return;
    };
    let value = transfer::expression(assignment.rhs(), state);
    push_binding(
        facts,
        seen,
        binding.as_str(),
        span_of_var(assignment.lhs()),
        value,
        Some(handler),
    );
}

fn name_token(
    assignment: &LocalAssignment,
    index: usize,
) -> &plut_syntax::full_moon::tokenizer::TokenReference {
    // `names()` is a Punctuated sequence; `get` is not exposed on it, so walk it.
    assignment
        .names()
        .iter()
        .nth(index)
        .expect("the caller uses the same index")
}

fn push_binding(
    facts: &mut TaintFacts,
    seen: &mut BTreeSet<(String, usize, usize)>,
    name: &str,
    span: FactSpan,
    value: TaintValue,
    handler: Option<usize>,
) {
    if !value.is_tainted() && value.tags.is_empty() {
        return;
    }
    let key = (name.to_owned(), span.start, span.finish);
    if !seen.insert(key) {
        return;
    }

    facts.bindings.push(BindingFact {
        name: name.to_owned(),
        span,
        level: level_name(value),
        tags: tag_names(value.tags),
        handler,
    });
}

fn level_name(value: TaintValue) -> String {
    match value.level {
        plut_taint::Taint::Clean => "clean",
        plut_taint::Taint::Maybe => "maybe",
        plut_taint::Taint::Tainted => "tainted",
    }
    .to_owned()
}

fn tag_names(tags: Tags) -> Vec<String> {
    const NAMES: &[(Tags, &str)] = &[
        (Tags::NUMBER, "number"),
        (Tags::STRING, "string"),
        (Tags::INSTANCE, "instance"),
        (Tags::TABLE, "table"),
        (Tags::CLIENT_OWNED, "client_owned"),
        (Tags::CLIENT_SELECTED, "client_selected"),
        (Tags::SERVER_CHILDREN, "server_children"),
        (Tags::SELF_OWNED, "self_owned"),
        (Tags::SELF_OWNED_MUST, "self_owned_must"),
    ];

    NAMES
        .iter()
        .filter(|(tag, _)| tags.contains(*tag))
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

fn span_of(node: &impl FullMoonNode) -> FactSpan {
    FactSpan {
        start: node
            .start_position()
            .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes),
        finish: node
            .end_position()
            .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes),
    }
}

fn span_of_var(variable: &Var) -> FactSpan {
    span_of(variable)
}

fn line_col(parsed: &ParsedFile, node: &impl FullMoonNode) -> (usize, usize) {
    let offset = node
        .start_position()
        .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
    parsed.line_index.line_col(offset)
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};

    use super::collect;

    fn file() -> SourceFile {
        SourceFile {
            path: "Src.server.luau".into(),
            relative: "Src.server.luau".into(),
            kind: FileKind::Luau,
            instance_path: "ServerScriptService/Src".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        }
    }

    #[test]
    fn records_the_handler_and_its_client_parameter() {
        let source = "Remote.OnServerEvent:Connect(function(player, data)\n\
                      print(data)\n\
                      end)";
        let parsed = plut_syntax::ParsedFile::parse(source).expect("parse");
        let facts = collect(&file(), &parsed);

        assert_eq!(facts.handlers.len(), 1);
        assert!(facts.handlers[0].params.contains(&"data".to_owned()));
        assert!(
            facts
                .bindings
                .iter()
                .any(|fact| fact.name == "data" && fact.level == "tainted")
        );
    }

    #[test]
    fn records_a_tainted_local() {
        let source = "Remote.OnServerEvent:Connect(function(player, data)\n\
                      local value = data\n\
                      print(value)\n\
                      end)";
        let parsed = plut_syntax::ParsedFile::parse(source).expect("parse");
        let facts = collect(&file(), &parsed);

        assert!(
            facts
                .bindings
                .iter()
                .any(|fact| fact.name == "value" && fact.level == "tainted")
        );
    }
}
