//! `Lute` semantics: command injection, path traversal, SSRF, plaintext transport and
//! secret logging.
//!
//! The analysis is shared with the other standalone runtimes; this module only declares
//! the Lute sources and sinks.

#[cfg(test)]
mod tests;

use plut_core::{Finding, Severity};

use crate::script::{Runtime, ScriptKind, SemanticsBase};
use crate::{ContextMask, FileCtx, Rule, RuleMeta};

static BASE: SemanticsBase = SemanticsBase {
    source_vars: &["process.args", "process.env"],
    source_calls: &[
        "io.input",
        "fs.readFileToString",
        "net.request",
        "net.websocket",
        "json.deserialize",
    ],
    serve_calls: &[],
    command_sinks: &["process.run", "process.system"],
    path_first_sinks: &[
        "fs.readFileToString",
        "fs.writeStringToFile",
        "fs.open",
        "fs.remove",
        "fs.removeDirectory",
        "fs.metadata",
        "fs.listDirectory",
        "fs.type",
        "fs.walk",
        "fs.watch",
        "fs.createDirectory",
        "fs.exists",
    ],
    path_any_sinks: &["fs.move", "fs.copy", "fs.link", "fs.symbolicLink"],
    url_sinks: &["net.request", "net.websocket"],
    log_sinks: &["print", "io.write", "io.ewrite"],
};

pub(crate) fn base() -> &'static SemanticsBase {
    &BASE
}

macro_rules! rule {
    (
        $name:ident,
        $id:literal,
        $rule_name:literal,
        $severity:ident,
        $cwe:literal,
        $summary:literal,
        $kind:expr,
        $runtime:expr
    ) => {
        pub struct $name;

        impl Rule for $name {
            fn meta(&self) -> &'static RuleMeta {
                static META: RuleMeta = RuleMeta {
                    id: $id,
                    name: $rule_name,
                    severity: Severity::$severity,
                    confidence: plut_core::Confidence::High,
                    cwe: Some($cwe),
                    targets: crate::TargetMask::LUTE,
                    contexts: ContextMask::ALL,
                    summary: $summary,
                    default_enabled: true,
                };
                &META
            }

            fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
                crate::script::check(
                    ctx,
                    self.meta(),
                    $kind,
                    $runtime,
                    &plut_core::SemanticsConfig::default(),
                )
            }

            fn check_with(
                &self,
                ctx: &FileCtx<'_>,
                semantics: &plut_core::SemanticsConfig,
            ) -> Vec<Finding> {
                crate::script::check(ctx, self.meta(), $kind, $runtime, semantics)
            }
        }
    };
}

rule!(
    Lt001,
    "LT001",
    "lute-command-injection",
    Error,
    78,
    "tainted data reaches process.run or process.system",
    ScriptKind::CommandInjection,
    Runtime::Lute
);
rule!(
    Lt002,
    "LT002",
    "lute-path-traversal",
    Error,
    22,
    "tainted data is used as a filesystem path",
    ScriptKind::PathTraversal,
    Runtime::Lute
);
rule!(
    Lt003,
    "LT003",
    "lute-ssrf",
    Error,
    918,
    "tainted data is used as a network request URL",
    ScriptKind::Ssrf,
    Runtime::Lute
);
rule!(
    Lt004,
    "LT004",
    "lute-plaintext-transport",
    Warning,
    319,
    "a network request uses plaintext HTTP",
    ScriptKind::Plaintext,
    Runtime::Lute
);
rule!(
    Lt005,
    "LT005",
    "lute-secret-logging",
    Warning,
    532,
    "a secret-shaped value is written to the console",
    ScriptKind::SecretLogging,
    Runtime::Lute
);
