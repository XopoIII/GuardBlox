//! `GB103`: a client value reaches authoritative state after crossing into a module.
//!
//! `GB101` stops at the file boundary. Most real projects put the write one `require`
//! away: the handler validates nothing, calls `Purchases.buy(player, itemId)`, and the
//! module decides the price. This rule follows that hop.
//!
//! A call into a module is only followed when the module export resolves to a function in
//! the project and the call passes a tainted value as an argument. The same guard clauses
//! that silence `GB101` silence it here: a call after `if not permitted then return end`
//! is not followed.
//!
//! A module's return value needs no separate summary. `GB101` already taints a local bound
//! from a statement that names a tainted value, so `local price = Shop.price(payload)` is
//! covered in the caller; this rule is for the writes that happen inside the module.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile, Span};
use plut_syntax::LexedFile;

use crate::RuleMeta;
use crate::gb101::handler::Handler;

pub(crate) mod flow;
pub(crate) mod modules;
pub(crate) mod resolve;

/// `GB103` is a project-level rule: it needs the code on both sides of a `require`.
pub static GB103: RuleMeta = RuleMeta {
    id: "GB103",
    name: "client-value-crosses-a-module",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: crate::ContextMask::SERVER,
    summary: "a client value reaches trusted state in another module",
    default_enabled: true,
};

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB103.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB103.default_enabled,
    }
}

/// A parse-free view of one module: the source file and its lexer tokens.
pub struct Module<'a> {
    pub file: &'a SourceFile,
    pub lexed: &'a LexedFile,
}

/// Follow each handler through the module graph.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    flow::walk(project, sources, Handler::sinks)
        .into_iter()
        .map(|hit| {
            finding(
                &Module {
                    file: &sources[hit.file].0,
                    lexed: &sources[hit.file].1,
                },
                hit.span,
                &hit.via,
                &hit.sink,
                &hit.value,
            )
        })
        .collect()
}

fn finding(module: &Module<'_>, span: Span, via: &[String], sink: &str, value: &str) -> Finding {
    let (line, column) = module.lexed.line_index.line_col(span.start);

    Finding {
        rule: GB103.id.to_owned(),
        severity: GB103.severity,
        path: module.file.relative.clone(),
        line,
        column,
        span,
        message: format!(
            "the client value '{value}' reaches {sink} through {}",
            via.join(" -> ")
        ),
        help: Some(
            "The value crossed a module boundary without a visible check. Validate it in \
             the module that acts on it, or decide the amount on the server."
                .to_owned(),
        ),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
