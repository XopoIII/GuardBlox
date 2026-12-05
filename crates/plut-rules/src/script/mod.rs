//! Shared intraprocedural taint engine for standalone Luau runtimes.
//!
//! `LuneBlox` and Lute use the same analysis: seed the sources of a function, walk its
//! control-flow graph, and report a sink when a tainted value reaches it. Only the source
//! and sink tables differ, so they live in [`Semantics`].

mod flow;
mod resolver;

use std::collections::BTreeSet;

use plut_core::Finding;
use plut_syntax::full_moon::visitors::Visitor;

use crate::{FileCtx, RuleMeta};

pub(crate) use resolver::Resolver;

/// The part of the value lattice a runtime source carries.
pub(crate) const SOURCE_TAGS: plut_taint::Tags =
    plut_taint::Tags::STRING.union(plut_taint::Tags::TABLE);
/// The help line attached to every standalone-runtime finding.
pub(crate) const HELP: &str =
    "Validate the value before it reaches the sink, or use a fixed value.";

pub(super) fn push(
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
    out.push(crate::finding(
        meta,
        ctx,
        plut_core::Span::new(start, end),
        message.to_owned(),
        Some(HELP.to_owned()),
    ));
}

/// The runtime whose module specifiers a file uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Runtime {
    Luneblox,
    Lute,
}

/// The category of a standalone-runtime rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptKind {
    CommandInjection,
    PathTraversal,
    Ssrf,
    Plaintext,
    SecretLogging,
}

/// Runtime-specific sources and sinks. The analysis itself is shared.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Semantics {
    pub runtime: Runtime,
    /// Variables that carry external input, such as `process.args`.
    pub source_vars: &'static [&'static str],
    /// Calls that return external input, such as `fs.readFile`.
    pub source_calls: &'static [&'static str],
    /// Calls whose callback parameter is an external request, such as `net.serve`.
    pub serve_calls: &'static [&'static str],
    /// Calls that execute a program; any tainted argument is reported.
    pub command_sinks: &'static [&'static str],
    /// Calls whose first argument is a filesystem path.
    pub path_first_sinks: &'static [&'static str],
    /// Calls where either of the first two arguments is a filesystem path.
    pub path_any_sinks: &'static [&'static str],
    /// Calls whose first argument is a network URL.
    pub url_sinks: &'static [&'static str],
    /// Calls that write to the console.
    pub log_sinks: &'static [&'static str],
}

/// Run one standalone-runtime rule.
pub(crate) fn check(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &'static Semantics,
) -> Vec<Finding> {
    let resolver = Resolver::new(&ctx.parsed.ast, semantics.runtime);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    if matches!(kind, ScriptKind::Plaintext | ScriptKind::SecretLogging) {
        flow::static_check(ctx, meta, kind, semantics, &resolver, &mut out, &mut seen);
        return out;
    }

    let mut collector = flow::Bodies::new(&resolver, semantics);
    collector.visit_ast(&ctx.parsed.ast);

    let top = ctx.parsed.ast.nodes();
    let initial = flow::initial_state(semantics);
    let mut sources = BTreeSet::new();
    flow::seed_sources(top, &mut sources, &resolver, semantics);
    flow::analyze(
        ctx, meta, kind, semantics, top, initial, &sources, &resolver, &mut out, &mut seen,
    );

    for body in &collector.functions {
        let mut initial = flow::initial_state(semantics);
        if collector.serves(body) {
            flow::seed_parameter(&mut initial, body);
        }
        let mut sources = BTreeSet::new();
        flow::seed_sources(body.block(), &mut sources, &resolver, semantics);
        flow::analyze(
            ctx,
            meta,
            kind,
            semantics,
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
