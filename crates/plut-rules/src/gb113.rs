//! `GB113`: a handler reads state, yields, then commits state without a lock.
//!
//! A remote handler that checks a balance, performs a yielding call and only then
//! writes the balance has a race: the client can send several requests before the
//! first write lands. The first version is a path walk over the function CFG. It
//! looks for a read of a state root, then a yielding call, then a write to the same
//! root, with no lock acquired before the yield.
//!
//! Opt-in until measured. The state-root list is deliberately narrow: a read and
//! write of an unrelated table should not become a race finding.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;

use crate::{ContextMask, FileCtx, Rule, RuleMeta};

pub(crate) mod cross;
mod events;
#[cfg(test)]
mod tests;

static META: RuleMeta = RuleMeta {
    id: "GB113",
    name: "yield-before-state-commit",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a handler reads state, yields, then writes the same state without a lock",
    default_enabled: false,
};

/// Reports read-yield-write races in one handler.
pub struct Gb113;

impl Rule for Gb113 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers(&ctx.parsed.ast) {
            events::analyze_body(handler.body.block(), ctx, false, &mut out);
        }
        out
    }
}

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(META.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => META.default_enabled,
    }
}

/// Follow a remote handler into local and required functions, and report a race
/// in a callee body.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }
    cross::check(project, sources)
}
