//! Project model, run context and diagnostics shared by every `Plut` crate.
//!
//! This crate has no knowledge of rules or output formats. It answers one question: what
//! files exist in this project, and where does each of them run?

pub mod config;
pub mod error;
pub mod finding;
mod generated;
pub mod index;
pub mod project;
mod project_file;
pub mod run_context;
pub mod sourcemap;

pub use config::{
    Config, Gb117Options, Model, RuleOptions, RuntimeSemantics, SemanticsConfig, Target,
    TargetMask, TargetsConfig,
};
pub use error::Error;
pub use finding::{
    Confidence, Finding, FixSafety, Namespace, Severity, Span, TextEdit, source_hash,
};
pub use generated::is_generated;
pub use project::{Alias, Dependency, FileKind, ModelSource, Project, SourceFile};
pub use run_context::RunContext;
