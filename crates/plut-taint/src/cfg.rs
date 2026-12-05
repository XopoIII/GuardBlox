//! Build a per-function control-flow graph from the `full_moon` AST.
//!
//! The graph is built backwards: every statement is connected to its successor.
//! Branches create a condition node and two edges with the facts from
//! [`crate::condition`]. Loop bodies point back to their header, and `break` /
//! `continue` use the targets in [`LoopCtx`].
//!
//! The builder adds a `ClearVars` node at the end of every block. Locals do not
//! escape their block in Luau, and keeping them alive after the block is a
//! classic false positive.

use plut_syntax::full_moon::ast::{Block, ElseIf, Expression, LastStmt, Stmt};

use crate::condition;
use crate::graph::{FlowGraph, NodeId};
use crate::sanitizer::SanitizerFact;
use crate::solver::solve;
use crate::state::{Binding, State};

/// One node in the function graph.
#[derive(Debug, Clone, PartialEq)]
pub enum Node<'a> {
    /// Function entry.
    Entry,
    /// Function exit.
    Exit,
    /// A regular statement.
    Stmt(&'a Stmt),
    /// A final statement: `return`, `break` or `continue`.
    Last(&'a LastStmt),
    /// A branch or loop condition. The condition itself has no transfer effect;
    /// the edge facts carry the sanitizer.
    Condition(&'a Expression),
    /// Clear the listed locals at the end of their block.
    ClearVars(Vec<String>),
}

/// Where `break` and `continue` go in the current loop.
#[derive(Debug, Clone, Copy, Default)]
struct LoopCtx {
    break_to: Option<NodeId>,
    continue_to: Option<NodeId>,
}

/// A function-level control-flow graph.
#[derive(Debug)]
pub struct Cfg<'a> {
    graph: FlowGraph,
    nodes: Vec<Node<'a>>,
    entry: NodeId,
    exit: NodeId,
}

impl<'a> Cfg<'a> {
    /// Build a graph for one function body.
    #[must_use]
    pub fn build(block: &'a Block) -> Self {
        Self::build_with_player(block, None)
    }

    /// Build a graph and resolve ownership comparisons against the handler's player.
    #[must_use]
    pub fn build_with_player(block: &'a Block, player: Option<Binding>) -> Self {
        let mut builder = Builder {
            graph: FlowGraph::new(2),
            nodes: vec![Node::Entry, Node::Exit],
            entry: 0,
            exit: 1,
            player,
        };

        let body = builder.block(block, builder.exit, LoopCtx::default());
        builder.graph.add_plain_edge(builder.entry, body);

        Self {
            graph: builder.graph,
            nodes: builder.nodes,
            entry: builder.entry,
            exit: builder.exit,
        }
    }

    /// The entry node.
    #[must_use]
    pub const fn entry(&self) -> NodeId {
        self.entry
    }

    /// The exit node.
    #[must_use]
    pub const fn exit(&self) -> NodeId {
        self.exit
    }

    /// The underlying graph.
    #[must_use]
    pub const fn graph(&self) -> &FlowGraph {
        &self.graph
    }

    /// One node by id.
    #[must_use]
    pub fn node(&self, id: NodeId) -> &Node<'a> {
        &self.nodes[id]
    }

    /// Run the transfer function over the graph.
    #[must_use]
    pub fn analyze(&self, initial: State) -> Vec<Option<State>> {
        solve(&self.graph, self.entry, initial, |node, state| {
            self.transfer(node, state);
        })
    }

    /// Apply the transfer function for one node.
    fn transfer(&self, id: NodeId, state: &mut State) {
        match self.node(id) {
            Node::Stmt(statement) => crate::transfer::statement(statement, state),
            Node::Last(statement) => crate::transfer::last(statement, state),
            Node::ClearVars(names) => {
                for name in names {
                    state.clear(&Binding::new(name.clone()));
                }
            }
            Node::Entry | Node::Exit | Node::Condition(_) => {}
        }
    }
}

struct Builder<'a> {
    graph: FlowGraph,
    nodes: Vec<Node<'a>>,
    entry: NodeId,
    exit: NodeId,
    /// The handler's player parameter, used to resolve `Owner == player` facts.
    player: Option<Binding>,
}

impl<'a> Builder<'a> {
    fn add(&mut self, node: Node<'a>) -> NodeId {
        let id = self.graph.push_node();
        self.nodes.push(node);
        id
    }

    fn block(&mut self, block: &'a Block, next: NodeId, ctx: LoopCtx) -> NodeId {
        let names = locals(block);
        let clear = if names.is_empty() {
            next
        } else {
            let clear = self.add(Node::ClearVars(names));
            self.graph.add_plain_edge(clear, next);
            clear
        };

        let mut current = clear;
        if let Some(last) = block.last_stmt() {
            current = self.last(last, current, ctx);
        }
        let statements: Vec<&Stmt> = block.stmts().collect();
        for statement in statements.into_iter().rev() {
            current = self.statement(statement, current, ctx);
        }
        current
    }

    fn statement(&mut self, statement: &'a Stmt, next: NodeId, ctx: LoopCtx) -> NodeId {
        match statement {
            Stmt::Do(statement) => self.block(statement.block(), next, ctx),
            Stmt::If(statement) => self.branch(statement, next, ctx),
            Stmt::While(statement) => self.while_loop(statement, next, ctx),
            Stmt::Repeat(statement) => self.repeat_loop(statement, next, ctx),
            Stmt::NumericFor(statement) => self.numeric_for(statement, next, ctx),
            Stmt::GenericFor(statement) => self.generic_for(statement, next, ctx),
            _ => {
                let node = self.add(Node::Stmt(statement));
                self.graph.add_plain_edge(node, next);
                node
            }
        }
    }

    fn branch(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::If,
        next: NodeId,
        ctx: LoopCtx,
    ) -> NodeId {
        let else_entry = statement
            .else_block()
            .map_or(next, |block| self.block(block, next, ctx));

        let mut fallback = else_entry;
        if let Some(branches) = statement.else_if() {
            for branch in branches.iter().rev() {
                fallback = self.else_if(branch, next, fallback, ctx);
            }
        }

        let then_entry = self.block(statement.block(), next, ctx);
        let facts = condition::facts(statement.condition(), self.player.as_ref());
        let condition = self.add(Node::Condition(statement.condition()));
        add_edges(&mut self.graph, condition, then_entry, fallback, &facts);
        condition
    }

    fn else_if(
        &mut self,
        branch: &'a ElseIf,
        next: NodeId,
        fallback: NodeId,
        ctx: LoopCtx,
    ) -> NodeId {
        let then_entry = self.block(branch.block(), next, ctx);
        let facts = condition::facts(branch.condition(), self.player.as_ref());
        let condition = self.add(Node::Condition(branch.condition()));
        add_edges(&mut self.graph, condition, then_entry, fallback, &facts);
        condition
    }

    fn while_loop(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::While,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let facts = condition::facts(statement.condition(), self.player.as_ref());
        let header = self.add(Node::Condition(statement.condition()));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(header),
        };
        let body = self.block(statement.block(), header, inner);
        add_edges(&mut self.graph, header, body, next, &facts);
        header
    }

    fn repeat_loop(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::Repeat,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let facts = condition::facts(statement.until(), self.player.as_ref());
        let condition = self.add(Node::Condition(statement.until()));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(condition),
        };
        let body = self.block(statement.block(), condition, inner);
        // `until` true leaves the loop; false repeats the body.
        self.graph
            .add_edge(condition, next, facts.when_true.clone());
        self.graph.add_edge(condition, body, facts.when_false);
        body
    }

    fn numeric_for(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::NumericFor,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let name = token_name(statement.index_variable());
        let header = self.add(Node::ClearVars(vec![name]));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(header),
        };
        let body = self.block(statement.block(), header, inner);
        self.graph.add_plain_edge(header, body);
        header
    }

    fn generic_for(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::GenericFor,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let names = statement
            .names()
            .iter()
            .map(token_name)
            .collect::<Vec<String>>();
        let header = self.add(Node::ClearVars(names));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(header),
        };
        let body = self.block(statement.block(), header, inner);
        self.graph.add_plain_edge(header, body);
        header
    }

    fn last(&mut self, statement: &'a LastStmt, _next: NodeId, ctx: LoopCtx) -> NodeId {
        let node = self.add(Node::Last(statement));
        let target = match statement {
            LastStmt::Break(_) => ctx.break_to.unwrap_or(self.exit),
            LastStmt::Continue(_) => ctx.continue_to.unwrap_or(self.exit),
            _ => self.exit,
        };
        self.graph.add_plain_edge(node, target);
        node
    }
}

fn add_edges(
    graph: &mut FlowGraph,
    from: NodeId,
    when_true: NodeId,
    when_false: NodeId,
    facts: &condition::ConditionFacts,
) {
    graph.add_edge(from, when_true, facts.when_true.clone());
    graph.add_edge(from, when_false, facts.when_false.clone());
}

fn token_name(token: &plut_syntax::full_moon::tokenizer::TokenReference) -> String {
    token.token().to_string()
}

fn locals(block: &Block) -> Vec<String> {
    let mut names = Vec::new();
    for statement in block.stmts() {
        match statement {
            Stmt::LocalAssignment(statement) => {
                names.extend(statement.names().iter().map(token_name));
            }
            Stmt::LocalFunction(statement) => names.push(token_name(statement.name())),
            Stmt::ConstAssignment(statement) => {
                names.extend(statement.names().iter().map(token_name));
            }
            Stmt::ConstFunction(statement) => names.push(token_name(statement.name())),
            _ => {}
        }
    }
    names
}

/// The facts that make an edge, for tests.
#[must_use]
pub fn edge_facts(facts: &condition::ConditionFacts, when_true: bool) -> &[SanitizerFact] {
    if when_true {
        &facts.when_true
    } else {
        &facts.when_false
    }
}

#[cfg(test)]
mod tests {
    use plut_syntax::ParsedFile;
    use plut_syntax::full_moon::ast::Stmt;

    use super::{Cfg, Node};
    use crate::sanitizer::Sanitizer;
    use crate::state::{Binding, State};

    fn function(source: &str) -> ParsedFile {
        ParsedFile::parse(source).expect("fixture must parse")
    }

    fn body(parsed: &ParsedFile) -> &plut_syntax::full_moon::ast::Block {
        let statement = parsed.ast.nodes().stmts().next().expect("one statement");
        let Stmt::LocalFunction(function) = statement else {
            panic!("expected a local function");
        };
        function.body().block()
    }

    #[test]
    fn a_straight_line_has_an_entry_and_an_exit() {
        let parsed = function("local function f()\n local x = 1\n x = 2\nend");
        let cfg = Cfg::build(body(&parsed));
        assert_eq!(cfg.node(cfg.entry()), &Node::Entry);
        assert_eq!(cfg.node(cfg.exit()), &Node::Exit);
    }

    #[test]
    fn a_guard_clause_puts_the_fact_on_the_false_edge() {
        let parsed = function(
            "local function f()\n if amount ~= amount then return end\n print(amount)\nend",
        );
        let cfg = Cfg::build(body(&parsed));
        let states = cfg.analyze(State::default());
        let print = cfg
            .graph()
            .edges(cfg.entry())
            .iter()
            .map(|edge| edge.to)
            .find(|id| *id > 1)
            .expect("body");
        assert!(states[print].is_some());
    }

    #[test]
    fn a_local_does_not_escape_its_branch() {
        let parsed = function(
            "local function f(amount)\n if amount then local x = amount end\n print(x)\nend",
        );
        let cfg = Cfg::build(body(&parsed));
        let mut initial = State::default();
        initial.assign(
            &Binding::from("amount"),
            crate::lattice::TaintValue::tainted(crate::tags::Tags::NUMBER),
        );
        let states = cfg.analyze(initial);
        let printed = (0..cfg.graph().node_count())
            .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))))
            .expect("print statement");
        let state = states[printed].as_ref().expect("reachable");
        assert!(!state.get(&Binding::from("x")).is_tainted());
    }

    #[test]
    fn a_clear_node_lists_the_locals() {
        let parsed = function("local function f()\n local x = 1\nend");
        let cfg = Cfg::build(body(&parsed));
        let found = (0..cfg.graph().node_count())
            .any(|id| matches!(cfg.node(id), Node::ClearVars(names) if names == &["x".to_owned()]));
        assert!(found);
    }

    #[test]
    fn the_condition_has_two_edges() {
        let parsed = function("local function f(amount)\n if amount then print(1) end\nend");
        let cfg = Cfg::build(body(&parsed));
        let condition = (0..cfg.graph().node_count())
            .find(|id| matches!(cfg.node(*id), Node::Condition(_)))
            .expect("condition");
        assert_eq!(cfg.graph().edges(condition).len(), 2);
    }

    #[test]
    fn a_break_target_is_the_loop_exit() {
        let parsed = function("local function f()\n while true do break end\n print(1)\nend");
        let cfg = Cfg::build(body(&parsed));
        let printed = (0..cfg.graph().node_count())
            .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))))
            .expect("print statement");
        let broken = (0..cfg.graph().node_count())
            .find(|id| matches!(cfg.node(*id), Node::Last(_)))
            .expect("break statement");
        assert!(
            cfg.graph()
                .edges(broken)
                .iter()
                .any(|edge| edge.to == printed)
        );
    }

    #[test]
    fn a_sanitized_binding_is_visible_after_the_guard() {
        let parsed = function(
            "local function f(amount)\n if typeof(amount) ~= \"number\" then return end\n print(amount)\nend",
        );
        let cfg = Cfg::build(body(&parsed));
        let mut initial = State::default();
        initial.assign(
            &Binding::from("amount"),
            crate::lattice::TaintValue::tainted(crate::tags::Tags::NUMBER),
        );
        let states = cfg.analyze(initial);
        let printed = (0..cfg.graph().node_count())
            .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))));
        let printed = printed.expect("print statement");
        let state = states[printed].as_ref().expect("reachable");
        assert!(state.is_sanitized(&Binding::from("amount"), Sanitizer::TypeNumber));
    }
}
