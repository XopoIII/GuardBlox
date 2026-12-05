//! Output formats. Human first, because a developer reads the terminal before CI reads
//! anything.

pub mod badge;
pub mod baseline;
pub mod human;
pub mod json;
pub mod markdown;
pub mod sarif;

use std::time::Duration;

use plut_core::{Finding, Severity};

/// The output format selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Human,
    Json,
    Sarif,
    Markdown,
    Badge,
}

impl Format {
    /// The lowercase name used on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
            Self::Badge => "badge",
        }
    }
}

/// Counts for the summary line.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tally {
    pub files: usize,
    pub errors: usize,
    pub warnings: usize,
    pub info: usize,
    /// Findings suppressed by the baseline. Reported, never hidden.
    pub baselined: usize,
    /// Findings removed by an inline suppression comment.
    pub suppressed: usize,
}

impl Tally {
    /// Count findings by severity.
    #[must_use]
    pub fn new(files: usize, findings: &[Finding]) -> Self {
        let mut tally = Self {
            files,
            ..Self::default()
        };

        for finding in findings {
            match finding.severity {
                Severity::Error => tally.errors += 1,
                Severity::Warning => tally.warnings += 1,
                Severity::Info => tally.info += 1,
            }
        }

        tally
    }

    /// Findings at or above a severity.
    #[must_use]
    pub fn at_least(&self, level: Severity) -> usize {
        match level {
            Severity::Info => self.errors + self.warnings + self.info,
            Severity::Warning => self.errors + self.warnings,
            Severity::Error => self.errors,
        }
    }

    /// The one line printed after the findings.
    #[must_use]
    pub fn summary_line(&self, elapsed: Duration) -> String {
        format!(
            "{} files, {} ({} error{}, {} warning{}, {} info), {} suppressed, {} baselined, {}ms",
            self.files,
            plural(
                self.errors + self.warnings + self.info,
                "finding",
                "findings"
            ),
            self.errors,
            plural_suffix(self.errors),
            self.warnings,
            plural_suffix(self.warnings),
            self.info,
            self.suppressed,
            self.baselined,
            elapsed.as_millis()
        )
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 {
        format!("{count} {one}")
    } else {
        format!("{count} {many}")
    }
}

fn plural_suffix(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Tally;

    #[test]
    fn summary_line_is_readable() {
        let tally = Tally {
            files: 12,
            errors: 1,
            warnings: 2,
            info: 0,
            baselined: 3,
            suppressed: 4,
        };
        assert_eq!(
            tally.summary_line(Duration::from_millis(41)),
            "12 files, 3 findings (1 error, 2 warnings, 0 info), 4 suppressed, 3 baselined, 41ms"
        );
    }
}
