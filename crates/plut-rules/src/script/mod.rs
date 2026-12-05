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

/// Runtime-specific sources and sinks as declared by the runtime module.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SemanticsBase {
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

/// The effective source and sink tables after `[semantics.*]` overrides.
#[derive(Debug, Clone)]
pub(crate) struct Semantics {
    pub source_vars: Vec<String>,
    pub source_calls: Vec<String>,
    pub serve_calls: Vec<String>,
    pub command_sinks: Vec<String>,
    pub path_first_sinks: Vec<String>,
    pub path_any_sinks: Vec<String>,
    pub url_sinks: Vec<String>,
    pub log_sinks: Vec<String>,
    pub sanitizers: Vec<String>,
}

impl Semantics {
    fn resolve(base: &SemanticsBase, overrides: &plut_core::RuntimeSemantics) -> Self {
        let mut semantics = Self {
            source_vars: strings(base.source_vars),
            source_calls: strings(base.source_calls),
            serve_calls: strings(base.serve_calls),
            command_sinks: strings(base.command_sinks),
            path_first_sinks: strings(base.path_first_sinks),
            path_any_sinks: strings(base.path_any_sinks),
            url_sinks: strings(base.url_sinks),
            log_sinks: strings(base.log_sinks),
            sanitizers: Vec::new(),
        };
        semantics
            .source_vars
            .extend(overrides.sources.iter().cloned());
        semantics
            .source_calls
            .extend(overrides.source_calls.iter().cloned());
        semantics
            .command_sinks
            .extend(overrides.command_sinks.iter().cloned());
        semantics
            .path_first_sinks
            .extend(overrides.path_sinks.iter().cloned());
        semantics
            .url_sinks
            .extend(overrides.url_sinks.iter().cloned());
        semantics
            .log_sinks
            .extend(overrides.log_sinks.iter().cloned());
        semantics
            .sanitizers
            .extend(overrides.sanitizers.iter().cloned());
        semantics
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// Run one standalone-runtime rule.
pub(crate) fn check(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    runtime: Runtime,
    overrides: &plut_core::SemanticsConfig,
) -> Vec<Finding> {
    let base = match runtime {
        Runtime::Luneblox => crate::luneblox::base(),
        Runtime::Lute => crate::lute::base(),
    };
    let overrides = match runtime {
        Runtime::Luneblox => &overrides.luneblox,
        Runtime::Lute => &overrides.lute,
    };
    let semantics = Semantics::resolve(base, overrides);
    let resolver = Resolver::new(&ctx.parsed.ast, runtime);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    if matches!(kind, ScriptKind::Plaintext | ScriptKind::SecretLogging) {
        flow::static_check(ctx, meta, kind, &semantics, &resolver, &mut out, &mut seen);
        return out;
    }

    let mut collector = flow::Bodies::new(&resolver, &semantics);
    collector.visit_ast(&ctx.parsed.ast);

    let top = ctx.parsed.ast.nodes();
    let initial = flow::initial_state(&semantics);
    let mut sources = BTreeSet::new();
    flow::seed_sources(top, &mut sources, &resolver, &semantics);
    flow::analyze(
        ctx, meta, kind, &semantics, top, initial, &sources, &resolver, &mut out, &mut seen,
    );

    for body in &collector.functions {
        let mut initial = flow::initial_state(&semantics);
        if collector.serves(body) {
            flow::seed_parameter(&mut initial, body);
        }
        let mut sources = BTreeSet::new();
        flow::seed_sources(body.block(), &mut sources, &resolver, &semantics);
        flow::analyze(
            ctx,
            meta,
            kind,
            &semantics,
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
