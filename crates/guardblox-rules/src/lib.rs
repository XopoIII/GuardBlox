//! The rule seam. A rule declares which run contexts it is meaningful in, and returns
//! findings for one file. Rules never touch the filesystem and never panic on user input.

use guardblox_core::{Finding, RunContext, Severity, SourceFile};
use guardblox_syntax::ParsedFile;

/// The set of run contexts a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextMask(u8);

impl ContextMask {
    pub const SERVER: Self = Self(0b0001);
    pub const CLIENT: Self = Self(0b0010);
    pub const SHARED: Self = Self(0b0100);
    pub const ALL: Self = Self(0b0111);

    /// Combine two masks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether a rule applies in this context. `Unknown` is treated as shared, so a rule
    /// never fires on a file whose context could not be resolved.
    #[must_use]
    pub const fn contains(self, context: RunContext) -> bool {
        let bit = match context {
            RunContext::Server => 0b0001,
            RunContext::Client => 0b0010,
            RunContext::Shared | RunContext::Unknown => 0b0100,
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
    pub contexts: ContextMask,
    /// One sentence, the same in the terminal and in the docs.
    pub summary: &'static str,
}

/// Everything a rule is allowed to see.
#[derive(Debug)]
pub struct FileCtx<'a> {
    pub file: &'a SourceFile,
    pub parsed: &'a ParsedFile,
}

/// One rule.
pub trait Rule: Sync {
    fn meta(&self) -> &'static RuleMeta;
    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding>;
}

/// The built-in rules. Empty until the first rule lands; the seam is what ships today.
#[must_use]
pub fn registry() -> &'static [&'static dyn Rule] {
    &[]
}
