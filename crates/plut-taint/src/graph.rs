//! A small control-flow graph for one function.
//!
//! The graph is deliberately plain: nodes are integers, edges carry the sanitizer
//! facts that hold on that edge, and the solver owns the state. A graph crate is
//! not needed for a few hundred nodes, and the explicit structure is easier to
//! test (ADR-014).

use crate::sanitizer::{Sanitizer, SanitizerFact};
use crate::state::{Binding, State};

/// A node id. Valid ids are `0..node_count`.
pub type NodeId = usize;

/// One outgoing edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    /// The target node.
    pub to: NodeId,
    /// Facts that become true when control takes this edge.
    pub facts: Vec<SanitizerFact>,
}

impl Edge {
    /// Apply the edge facts to an outgoing state.
    pub fn apply(&self, state: &mut State) {
        for fact in &self.facts {
            state.sanitize(&fact.binding, fact.sanitizer);
        }
    }
}

/// A control-flow graph for one function.
#[derive(Debug, Clone, Default)]
pub struct FlowGraph {
    edges: Vec<Vec<Edge>>,
}

impl FlowGraph {
    /// Build a graph with `nodes` nodes and no edges.
    #[must_use]
    pub fn new(nodes: usize) -> Self {
        Self {
            edges: vec![Vec::new(); nodes],
        }
    }

    /// The number of nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.edges.len()
    }

    /// Append a node and return its id.
    pub fn push_node(&mut self) -> NodeId {
        let id = self.edges.len();
        self.edges.push(Vec::new());
        id
    }

    /// Add an edge. Both endpoints must exist.
    pub fn add_edge(&mut self, from: NodeId, to: NodeId, facts: Vec<SanitizerFact>) {
        assert!(from < self.node_count(), "edge from an unknown node");
        assert!(to < self.node_count(), "edge to an unknown node");
        self.edges[from].push(Edge { to, facts });
    }

    /// Add an edge with no facts.
    pub fn add_plain_edge(&mut self, from: NodeId, to: NodeId) {
        self.add_edge(from, to, Vec::new());
    }

    /// The outgoing edges of a node.
    #[must_use]
    pub fn edges(&self, node: NodeId) -> &[Edge] {
        &self.edges[node]
    }

    /// A convenience for building a branch fact.
    #[must_use]
    pub fn fact(binding: &Binding, sanitizer: Sanitizer) -> SanitizerFact {
        SanitizerFact::new(binding.clone(), sanitizer)
    }
}

#[cfg(test)]
mod tests {
    use super::{FlowGraph, NodeId};
    use crate::sanitizer::Sanitizer;
    use crate::state::{Binding, State};

    #[test]
    fn edge_facts_apply_on_that_edge_only() {
        let binding = Binding::from("amount");
        let mut graph = FlowGraph::new(2);
        graph.add_edge(0, 1, vec![FlowGraph::fact(&binding, Sanitizer::NotNan)]);

        let mut state = State::default();
        graph.edges(0)[0].apply(&mut state);
        assert!(state.is_sanitized(&binding, Sanitizer::NotNan));
    }

    #[test]
    #[should_panic(expected = "edge from an unknown node")]
    fn an_unknown_source_is_rejected() {
        let mut graph = FlowGraph::new(1);
        graph.add_plain_edge(1, 0);
    }

    #[test]
    fn every_node_has_a_bucket() {
        let graph = FlowGraph::new(3);
        assert_eq!(graph.node_count(), 3);
        assert_eq!(graph.edges(0), []);
        assert_eq!(NodeId::default(), 0);
    }
}
