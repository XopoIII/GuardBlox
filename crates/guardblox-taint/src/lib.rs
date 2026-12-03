//! Interprocedural taint analysis.
//!
//! Not implemented yet. The crate exists so the workspace layout is final from the first
//! commit (ADR-014). When it lands, it is a worklist solver over a three-value lattice
//! (`Clean`, `MaybeTainted`, `Tainted`), not a graph crate.

/// The crate version, so an unused-dependency check has something to reference.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
