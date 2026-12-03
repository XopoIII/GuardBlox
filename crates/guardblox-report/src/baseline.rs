//! The baseline file: a fingerprint per finding, so a codebase with a history can adopt
//! the tool without failing the build on day one (ADR-007).

use std::path::Path;

use guardblox_core::Finding;
use serde::{Deserialize, Serialize};

/// The baseline schema version.
pub const VERSION: u32 = 1;

/// A baseline document.
#[derive(Debug, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub findings: Vec<Entry>,
}

/// One frozen finding.
#[derive(Debug, Serialize, Deserialize)]
pub struct Entry {
    pub rule: String,
    pub path: String,
    pub hash: String,
}

impl Baseline {
    /// Load a baseline. `Ok(None)` when the file does not exist.
    pub fn load(path: &Path) -> std::io::Result<Option<Self>> {
        if !path.is_file() {
            return Ok(None);
        }

        let text = std::fs::read_to_string(path)?;
        let document = serde_json::from_str(&text)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        Ok(Some(document))
    }

    /// Whether a finding was frozen in this baseline.
    #[must_use]
    pub fn contains(&self, finding: &Finding) -> bool {
        let fingerprint = fingerprint(finding);
        self.findings
            .iter()
            .any(|entry| entry.rule == finding.rule && entry.hash == fingerprint)
    }

    /// Build a baseline from current findings. The fingerprint is rule, path and span,
    /// which keeps it stable across unrelated edits and sensitive to a moved finding.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let entries = findings
            .iter()
            .map(|finding| Entry {
                rule: finding.rule.clone(),
                path: finding.path.to_string_lossy().into_owned(),
                hash: fingerprint(finding),
            })
            .collect();

        Self {
            version: VERSION,
            findings: entries,
        }
    }

    /// Write the baseline to disk.
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        std::fs::write(path, text)
    }
}

fn fingerprint(finding: &Finding) -> String {
    // Not a cryptographic fingerprint: it only has to be stable within a project.
    format!(
        "{}:{}:{}:{}",
        finding.rule,
        finding.path.to_string_lossy(),
        finding.span.start,
        finding.span.end
    )
}
