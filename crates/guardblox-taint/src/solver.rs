//! Forward worklist solver for the flow graph.
//!
//! The solver stores the state on entry to each node. When a node is processed,
//! the transfer function produces an exit state, every outgoing edge applies its
//! sanitizer facts, and the target joins the result. A node is queued again only
//! when its entry state changed, which is the standard fixed-point loop.

use std::collections::VecDeque;

use crate::graph::{FlowGraph, NodeId};
use crate::state::State;

/// Run a forward analysis and return the entry state of every node.
///
/// A node that is unreachable has no state. The entry node is seeded with
/// `initial`; incoming edges into the entry node are still joined, so a loop back
/// to the entry does not lose facts.
#[must_use]
pub fn solve<F>(graph: &FlowGraph, entry: NodeId, initial: State, transfer: F) -> Vec<Option<State>>
where
    F: Fn(NodeId, &mut State),
{
    assert!(entry < graph.node_count(), "entry is not a node");

    let mut states: Vec<Option<State>> = vec![None; graph.node_count()];
    let mut queued = vec![false; graph.node_count()];
    let mut worklist = VecDeque::new();

    states[entry] = Some(initial);
    queued[entry] = true;
    worklist.push_back(entry);

    while let Some(node) = worklist.pop_front() {
        queued[node] = false;

        let Some(mut exit) = states[node].clone() else {
            continue;
        };
        transfer(node, &mut exit);

        for edge in graph.edges(node) {
            let mut incoming = exit.clone();
            edge.apply(&mut incoming);

            let changed = match &mut states[edge.to] {
                Some(existing) => existing.join(&incoming),
                slot @ None => {
                    *slot = Some(incoming);
                    true
                }
            };

            if changed && !queued[edge.to] {
                queued[edge.to] = true;
                worklist.push_back(edge.to);
            }
        }
    }

    states
}

#[cfg(test)]
mod tests {
    use super::solve;
    use crate::graph::FlowGraph;
    use crate::lattice::TaintValue;
    use crate::sanitizer::Sanitizer;
    use crate::state::{Binding, State};
    use crate::tags::Tags;

    #[test]
    fn a_straight_line_propagates_taint() {
        let mut graph = FlowGraph::new(3);
        graph.add_plain_edge(0, 1);
        graph.add_plain_edge(1, 2);

        let binding = Binding::from("amount");
        let states = solve(&graph, 0, State::default(), |node, state| {
            if node == 0 {
                state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
            }
        });

        assert!(
            states[1]
                .as_ref()
                .expect("reachable")
                .get(&binding)
                .is_tainted()
        );
        assert!(
            states[2]
                .as_ref()
                .expect("reachable")
                .get(&binding)
                .is_tainted()
        );
    }

    #[test]
    fn a_guard_clause_sanitizes_after_the_branch() {
        let mut graph = FlowGraph::new(3);
        graph.add_edge(
            0,
            1,
            vec![FlowGraph::fact(&Binding::from("amount"), Sanitizer::NotNan)],
        );
        graph.add_plain_edge(1, 2);

        let binding = Binding::from("amount");
        let states = solve(&graph, 0, State::default(), |node, state| {
            if node == 0 {
                state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
            }
        });

        assert!(
            states[2]
                .as_ref()
                .expect("reachable")
                .is_sanitized(&binding, Sanitizer::NotNan)
        );
    }

    #[test]
    fn a_loop_reaches_a_fixed_point() {
        let mut graph = FlowGraph::new(3);
        graph.add_plain_edge(0, 1);
        graph.add_plain_edge(1, 2);
        graph.add_plain_edge(2, 1);

        let binding = Binding::from("amount");
        let states = solve(&graph, 0, State::default(), |node, state| {
            if node == 0 {
                state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
            }
        });

        assert!(
            states[1]
                .as_ref()
                .expect("reachable")
                .get(&binding)
                .is_tainted()
        );
        assert!(
            states[2]
                .as_ref()
                .expect("reachable")
                .get(&binding)
                .is_tainted()
        );
    }

    #[test]
    fn unreachable_nodes_have_no_state() {
        let graph = FlowGraph::new(2);
        let states = solve(&graph, 0, State::default(), |_, _| {});
        assert!(states[0].is_some());
        assert!(states[1].is_none());
    }
}
