//! The rule seam. A rule declares which run contexts it is meaningful in, and returns
//! findings for one file. Rules never touch the filesystem and never panic on user input.

pub mod blinknet;
pub mod facts;
mod flow;
pub mod gb101;
pub mod gb102;
pub mod gb103;
pub mod gb104;
pub mod gb105;
pub mod gb106;
pub mod gb107;
pub mod gb108;
pub mod gb109;
pub mod gb110;
pub mod gb111;
pub mod gb112;
pub mod gb113;
pub mod gb114;
pub mod gb115;
pub mod gb116;
pub mod gb117;
pub mod gb118;
pub mod gb201;
pub mod gb202;
pub mod gb203;
pub mod gb204;
pub mod gb301;
pub mod gb302;
pub mod gb303;
pub mod gb304;
pub mod gb306;
pub mod gb307;
pub mod gb308;
pub mod gb309;
pub mod gb401;
pub mod gb402;
pub mod gb403;
pub mod gb404;
pub mod gb501;
pub mod gb502;
pub mod gb503;
pub mod gb504;
pub mod gb901;
pub mod gb902;
pub mod gb903;
pub mod gb904;
pub mod gb905;
pub mod gb906;
mod guard;
pub mod idl;
pub mod secrets;
pub mod tokens;

use plut_core::{Finding, RunContext, Severity, SourceFile, Span};
use plut_syntax::ParsedFile;

/// The set of run contexts a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextMask(u8);

impl ContextMask {
    pub const SERVER: Self = Self(0b0001);
    pub const CLIENT: Self = Self(0b0010);
    pub const SHARED: Self = Self(0b0100);
    pub const UNKNOWN: Self = Self(0b1000);
    /// Shared or unresolved: a rule that is meaningful wherever the code might ship.
    pub const ALL: Self = Self(0b1111);

    /// Shared and nothing else. A rule that claims "this module ships to clients" must not
    /// fire when the project model could not say where the file runs.
    pub const SHARED_ONLY: Self = Self(0b0100);

    /// Combine two masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether a rule applies in this context.
    #[must_use]
    pub const fn contains(self, context: RunContext) -> bool {
        let bit = match context {
            RunContext::Server => 0b0001,
            RunContext::Client => 0b0010,
            RunContext::Shared => 0b0100,
            RunContext::Unknown => 0b1000,
        };
        self.0 & bit != 0
    }
}

/// Static description of a rule, used for config, SARIF and the generated docs.
#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    /// How strongly the rule believes a finding is a real issue.
    pub confidence: plut_core::Confidence,
    /// The CWE this rule maps to, when one applies.
    pub cwe: Option<u32>,
    pub contexts: ContextMask,
    /// One sentence, the same in the terminal and in the docs.
    pub summary: &'static str,
    /// Whether the rule runs unless the configuration says otherwise. A rule that is
    /// noisy on mature code is off by default and has to be asked for.
    pub default_enabled: bool,
}

/// Everything a rule is allowed to see.
#[derive(Debug)]
pub struct FileCtx<'a> {
    pub file: &'a SourceFile,
    pub parsed: &'a ParsedFile,
    /// Direct dependencies of the project, used by the ecosystem rules.
    pub dependencies: &'a [plut_core::Dependency],
}

/// One rule.
pub trait Rule: Sync {
    fn meta(&self) -> &'static RuleMeta;
    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding>;
}

/// Attach the structured explanation used by human output and MCP.
pub(crate) fn with_remediation(mut finding: Finding, exploit: &str, remediation: &str) -> Finding {
    finding.exploit = Some(exploit.to_owned());
    finding.remediation = Some(remediation.to_owned());
    finding
}

/// Build a finding at a byte span, resolving the line and column from the file.
pub(crate) fn finding(
    meta: &RuleMeta,
    ctx: &FileCtx<'_>,
    span: Span,
    message: String,
    help: Option<String>,
) -> Finding {
    let (line, column) = ctx.parsed.line_index.line_col(span.start);

    Finding {
        rule: meta.id.to_owned(),
        severity: meta.severity,
        confidence: meta.confidence,
        cwe: meta.cwe,
        path: ctx.file.relative.clone(),
        line,
        column,
        span,
        message,
        help,
        ..Default::default()
    }
}

static RULES: &[&dyn Rule] = &[
    &gb101::Gb101,
    &gb102::Gb102,
    &gb104::Gb104,
    &gb105::Gb105,
    &gb106::Gb106,
    &gb107::Gb107,
    &gb108::Gb108,
    &gb109::Gb109,
    &gb110::Gb110,
    &gb111::Gb111,
    &gb112::Gb112,
    &gb113::Gb113,
    &gb114::Gb114,
    &gb115::Gb115,
    &gb117::Gb117,
    &gb118::Gb118,
    &gb201::Gb201,
    &gb202::Gb202,
    &gb203::Gb203,
    &gb204::Gb204,
    &gb301::Gb301,
    &gb302::Gb302,
    &gb303::Gb303,
    &gb304::Gb304,
    &gb306::Gb306,
    &gb307::Gb307,
    &gb308::Gb308,
    &gb309::Gb309,
    &gb401::Gb401,
    &gb402::Gb402,
    &gb403::Gb403,
    &gb404::Gb404,
    &gb501::Gb501,
    &gb502::Gb502,
    &gb503::Gb503,
    &gb504::Gb504,
    &gb901::Gb901,
    &gb903::Gb903,
    &gb904::Gb904,
    &gb905::Gb905,
    &gb906::Gb906,
];

/// The built-in rules, in report order.
#[must_use]
pub fn registry() -> &'static [&'static dyn Rule] {
    RULES
}

/// Every built-in rule description, including the project-level rules that are not in
/// [`registry`]. Used by `--list-rules`, `--explain` and SARIF metadata.
#[must_use]
pub fn all_meta() -> Vec<&'static RuleMeta> {
    let mut rules: Vec<&'static RuleMeta> = registry().iter().map(|rule| rule.meta()).collect();
    rules.extend(idl::rules().iter().map(|rule| rule.meta));
    rules.push(&gb103::GB103);
    rules.push(&gb116::GB116);
    rules.push(&gb902::GB902);
    rules.push(&idl::GB921);
    rules.sort_by_key(|meta| meta.id);
    rules
}

/// Every rule switched on, including the ones that are off by default.
///
/// Development mode: `PLUT_ALL_RULES=1` makes the scanner show everything it has, so a
/// rule can be measured on a real project before its default is decided.
#[must_use]
pub fn all_on() -> std::collections::BTreeMap<String, String> {
    let mut switches = std::collections::BTreeMap::new();

    for rule in registry() {
        switches.insert(rule.meta().id.to_owned(), "on".to_owned());
    }
    for rule in idl::rules() {
        switches.insert(rule.meta.id.to_owned(), "on".to_owned());
    }
    switches.insert(gb103::GB103.id.to_owned(), "on".to_owned());
    switches.insert(gb902::GB902.id.to_owned(), "on".to_owned());
    switches.insert(gb116::GB116.id.to_owned(), "on".to_owned());
    switches.insert(idl::GB921.id.to_owned(), "on".to_owned());

    switches
}

/// The rules that should run, given per-rule switches such as `[rules] GB204 = "off"`.
///
/// `on` forces a rule that is off by default; `off` disables one that is on. Any other
/// value leaves the rule's own default in place.
#[must_use]
pub fn enabled(switches: &std::collections::BTreeMap<String, String>) -> Vec<&'static dyn Rule> {
    registry()
        .iter()
        .copied()
        .filter(|rule| {
            let meta = rule.meta();
            match switches.get(meta.id).map(String::as_str) {
                Some("off") => false,
                Some("on") => true,
                _ => meta.default_enabled,
            }
        })
        .collect()
}
