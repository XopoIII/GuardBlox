//! Interprocedural taint analysis.
//!
//! The crate is built in layers so each piece can be tested without a parser:
//!
//! - [`lattice`] is the three-value taint lattice.
//! - [`tags`] describes what kind of value is tainted.
//! - [`state`] keeps the may-taint map and the must-sanitizer map.
//! - [`sanitizer`] models checks and how they take effect.
//! - [`graph`] is the per-function control-flow graph.
//! - [`solver`] is the forward worklist.
//!
//! A rule builds the graph from `full_moon`, supplies a transfer function and a
//! sink detector, and asks [`solver::solve`] for the state at every node.

pub mod cfg;
pub mod condition;
pub mod graph;
pub mod handler;
pub mod lattice;
pub mod sanitizer;
pub mod solver;
pub mod state;
pub mod tags;
pub mod transfer;

pub use cfg::{Cfg, Node};
pub use condition::{ConditionFacts, facts};
pub use graph::{Edge, FlowGraph, NodeId};
pub use handler::{Handler, HandlerTarget, handler_paths, handlers, named_target};
pub use lattice::{Taint, TaintValue};
pub use sanitizer::{Sanitizer, SanitizerFact, SanitizerSet, SanitizerUse};
pub use solver::solve;
pub use state::{Binding, State};
pub use tags::Tags;

/// The crate version, so an unused-dependency check has something to reference.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
