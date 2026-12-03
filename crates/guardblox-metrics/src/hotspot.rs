//! Hotspot ranking: security findings weighted by severity plus file complexity.

use std::collections::BTreeMap;
use std::path::PathBuf;

use guardblox_core::{Finding, Severity};
use serde::Serialize;

use super::FileMetrics;

/// A file ranked for review by security findings and complexity.
#[derive(Debug, Clone, Serialize)]
pub struct Hotspot {
    pub path: PathBuf,
    pub errors: usize,
    pub warnings: usize,
    pub info: usize,
    pub max_complexity: usize,
    /// `errors * 20 + warnings * 5 + info + max_complexity`.
    pub score: usize,
}

/// Rank files by the findings attached to them and their maximum complexity.
pub(super) fn collect(files: &[FileMetrics], findings: &[Finding]) -> Vec<Hotspot> {
    let mut counts: BTreeMap<PathBuf, (usize, usize, usize)> = BTreeMap::new();
    for finding in findings {
        let entry = counts.entry(finding.path.clone()).or_default();
        match finding.severity {
            Severity::Error => entry.0 += 1,
            Severity::Warning => entry.1 += 1,
            Severity::Info => entry.2 += 1,
        }
    }

    let mut hotspots: Vec<Hotspot> = files
        .iter()
        .filter_map(|file| {
            let (errors, warnings, info) = counts.get(&file.path).copied().unwrap_or_default();
            if errors + warnings + info == 0 {
                return None;
            }
            let max_complexity = file
                .functions
                .iter()
                .map(|function| function.complexity)
                .max()
                .unwrap_or(0);
            Some(Hotspot {
                path: file.path.clone(),
                errors,
                warnings,
                info,
                max_complexity,
                score: errors * 20 + warnings * 5 + info + max_complexity,
            })
        })
        .collect();

    hotspots.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then(left.path.cmp(&right.path))
    });
    hotspots
}
