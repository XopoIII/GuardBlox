//! Radon-style maintainability metrics for Luau.
//!
//! The report is advisory. A function with a high cyclomatic complexity is a place to
//! look, not a defect; the security rules own the findings. The metric definitions are
//! ported from Radon and kept deliberately small: raw line counts and cyclomatic
//! complexity per function.

mod functions;
mod halstead;
mod hotspot;
mod mi;
mod raw;

use std::fmt::Write as _;
use std::path::PathBuf;

use guardblox_core::{Finding, SourceFile};
use guardblox_syntax::ParsedFile;
use serde::Serialize;

pub use halstead::Halstead;
pub use hotspot::Hotspot;
pub use mi::MiRank;

/// Radon's complexity rank, from A (simple) to F (very complex).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Rank {
    A,
    B,
    C,
    D,
    E,
    F,
}

impl Rank {
    /// The rank of a cyclomatic complexity, using Radon's thresholds.
    #[must_use]
    pub fn of(complexity: usize) -> Self {
        match complexity {
            0..=5 => Self::A,
            6..=10 => Self::B,
            11..=20 => Self::C,
            21..=30 => Self::D,
            31..=40 => Self::E,
            _ => Self::F,
        }
    }

    /// The single-letter name used in the report.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::E => "E",
            Self::F => "F",
        }
    }
}

/// One function in the report.
#[derive(Debug, Clone, Serialize)]
pub struct FunctionMetrics {
    pub name: String,
    pub line: usize,
    pub complexity: usize,
    pub rank: Rank,
}

/// One file in the report.
#[derive(Debug, Clone, Serialize)]
pub struct FileMetrics {
    pub path: PathBuf,
    /// Every line.
    pub loc: usize,
    /// Lines with at least one code token.
    pub sloc: usize,
    /// Lines whose only content is a comment.
    pub comments: usize,
    /// Lines with neither code nor a comment.
    pub blank: usize,
    /// Logical lines: an approximation, documented in `raw.rs`.
    pub lloc: usize,
    /// Radon's normalized maintainability index.
    pub mi: f64,
    pub mi_rank: MiRank,
    pub halstead: Halstead,
    pub functions: Vec<FunctionMetrics>,
}

/// A file that was not measured.
#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub path: PathBuf,
    pub reason: String,
}

/// The whole report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub files: Vec<FileMetrics>,
    pub skipped: Vec<Skipped>,
    pub hotspots: Vec<Hotspot>,
}

/// Project totals.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub files: usize,
    pub functions: usize,
    pub loc: usize,
    pub sloc: usize,
    pub comments: usize,
    pub blank: usize,
    pub lloc: usize,
    pub max_complexity: usize,
    pub average_complexity: f64,
    pub worst_rank: Option<Rank>,
}

impl Report {
    /// Measure one parsed file and add it to the report.
    pub fn add(&mut self, file: &SourceFile, source: &str, parsed: &ParsedFile) {
        let units = functions::collect(parsed);
        let lloc = raw::logical_lines(parsed, &units);
        let raw = raw::measure(source, parsed, lloc);
        let total_complexity = units
            .iter()
            .map(|function| function.complexity)
            .sum::<usize>()
            .max(1);
        let functions = units
            .into_iter()
            .map(|function| FunctionMetrics {
                name: function.name,
                line: function.line,
                complexity: function.complexity,
                rank: Rank::of(function.complexity),
            })
            .collect();

        let tokens = guardblox_rules::tokens::Significant::new(parsed);
        let halstead = halstead::measure(&tokens);
        let (mi, mi_rank) = mi::compute(
            halstead.volume,
            total_complexity,
            raw.lloc,
            raw.comments,
            raw.sloc,
        );

        self.files.push(FileMetrics {
            path: file.relative.clone(),
            loc: raw.loc,
            sloc: raw.sloc,
            comments: raw.comments,
            blank: raw.blank,
            lloc: raw.lloc,
            mi: (mi * 10.0).round() / 10.0,
            mi_rank,
            halstead,
            functions,
        });
    }

    /// Record a file that could not be measured, rather than silently dropping it.
    pub fn skip(&mut self, path: &std::path::Path, reason: String) {
        self.skipped.push(Skipped {
            path: path.to_path_buf(),
            reason,
        });
    }

    /// Rank files by the security findings attached to them and their maximum complexity.
    ///
    /// The score is a review order, not a defect count: an error weighs more than a warning,
    /// and a complex file is worth reading even when it has no finding.
    pub fn add_hotspots(&mut self, findings: &[Finding]) {
        self.hotspots = hotspot::collect(&self.files, findings);
    }

    /// Keep only the first `limit` hotspots, for the human report.
    pub fn limit_hotspots(&mut self, limit: usize) {
        self.hotspots.truncate(limit);
    }

    /// Totals for the whole report.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let functions: Vec<&FunctionMetrics> = self
            .files
            .iter()
            .flat_map(|file| file.functions.iter())
            .collect();
        let max = functions
            .iter()
            .map(|function| function.complexity)
            .max()
            .unwrap_or(0);
        let total: usize = functions.iter().map(|function| function.complexity).sum();
        let average = if functions.is_empty() {
            0.0
        } else {
            total as f64 / functions.len() as f64
        };

        Summary {
            files: self.files.len(),
            functions: functions.len(),
            loc: self.files.iter().map(|file| file.loc).sum(),
            sloc: self.files.iter().map(|file| file.sloc).sum(),
            comments: self.files.iter().map(|file| file.comments).sum(),
            blank: self.files.iter().map(|file| file.blank).sum(),
            lloc: self.files.iter().map(|file| file.lloc).sum(),
            max_complexity: max,
            average_complexity: (average * 10.0).round() / 10.0,
            worst_rank: functions.iter().map(|function| function.rank).max(),
        }
    }

    /// Files whose MI rank is worse than `floor`.
    #[must_use]
    pub fn below(&self, floor: MiRank) -> Vec<&FileMetrics> {
        self.files
            .iter()
            .filter(|file| file.mi_rank.is_worse_than(floor))
            .collect()
    }

    /// Functions above `max`, as `(path, function)` pairs.
    #[must_use]
    pub fn above(&self, max: usize) -> Vec<(&std::path::Path, &FunctionMetrics)> {
        self.files
            .iter()
            .flat_map(|file| {
                file.functions
                    .iter()
                    .filter(move |function| function.complexity > max)
                    .map(move |function| (file.path.as_path(), function))
            })
            .collect()
    }

    /// Render the human report. `top` limits the functions shown per file.
    #[must_use]
    pub fn render_human(&self, top: Option<usize>) -> String {
        let mut out = String::new();

        for file in &self.files {
            let _ = writeln!(out, "{}", file.path.display());
            let _ = writeln!(
                out,
                "  raw   LOC {}   SLOC {}   comment {}   blank {}   LLOC {}",
                file.loc, file.sloc, file.comments, file.blank, file.lloc
            );
            let _ = writeln!(out, "  mi    {:.1} ({})", file.mi, file.mi_rank.as_str());

            let mut functions: Vec<&FunctionMetrics> = file.functions.iter().collect();
            functions.sort_by(|left, right| {
                right
                    .complexity
                    .cmp(&left.complexity)
                    .then(left.line.cmp(&right.line))
            });
            if let Some(top) = top {
                functions.truncate(top);
            }

            for function in functions {
                let _ = writeln!(
                    out,
                    "  CC    {} ({:>2})  line {:<5} {}",
                    function.rank.as_str(),
                    function.complexity,
                    function.line,
                    function.name
                );
            }
        }

        if !self.hotspots.is_empty() {
            let _ = writeln!(out, "hotspots");
            for hotspot in &self.hotspots {
                let _ = writeln!(
                    out,
                    "  {:>4}  {}e {}w {}i  max CC {}  {}",
                    hotspot.score,
                    hotspot.errors,
                    hotspot.warnings,
                    hotspot.info,
                    hotspot.max_complexity,
                    hotspot.path.display()
                );
            }
        }

        if !self.skipped.is_empty() {
            for file in &self.skipped {
                let _ = writeln!(out, "skipped {}: {}", file.path.display(), file.reason);
            }
        }

        let summary = self.summary();
        let worst = summary.worst_rank.map_or("-", |rank| rank.as_str());
        let _ = writeln!(
            out,
            "{} files, {} functions, max {} ({}), average {}",
            summary.files,
            summary.functions,
            summary.max_complexity,
            worst,
            summary.average_complexity
        );

        out
    }

    /// The versioned JSON document.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        #[derive(Serialize)]
        struct Document<'a> {
            version: u32,
            summary: Summary,
            files: &'a [FileMetrics],
            skipped: &'a [Skipped],
            hotspots: &'a [Hotspot],
        }

        serde_json::to_string_pretty(&Document {
            version: 1,
            summary: self.summary(),
            files: &self.files,
            skipped: &self.skipped,
            hotspots: &self.hotspots,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use guardblox_core::{FileKind, RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

    use super::{MiRank, Report};

    use guardblox_core::{Finding, Severity, Span};

    fn report(source: &str) -> Report {
        let file = SourceFile {
            path: PathBuf::from("/project/File.luau"),
            relative: PathBuf::from("src/File.luau"),
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: "ModuleScript".to_owned(),
            run_context: RunContext::Shared,
        };
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let mut report = Report::default();
        report.add(&file, source, &parsed);
        report
    }

    #[test]
    fn summary_and_json_agree_on_the_totals() {
        let report = report(
            "local function simple() end\n\
             local function busy(value)\n\
             \tif value then return 1 end\n\
             end",
        );
        let summary = report.summary();
        assert_eq!(summary.files, 1);
        assert_eq!(summary.functions, 2);
        assert_eq!(summary.max_complexity, 2);

        let json: serde_json::Value =
            serde_json::from_str(&report.to_json().expect("json")).expect("valid json");
        assert_eq!(json["version"], 1);
        assert_eq!(json["summary"]["functions"], 2);
    }

    #[test]
    fn above_returns_only_functions_over_the_limit() {
        let report = report(
            "local function simple() end\n\
             local function busy(value)\n\
             \tif value then return 1 end\n\
             end",
        );
        assert_eq!(report.above(1).len(), 1);
        assert!(report.above(2).is_empty());
    }

    #[test]
    fn below_returns_files_under_the_mi_floor() {
        let report = report("local function busy(value)\n\tif value then end\nend");
        assert!(report.below(MiRank::C).is_empty());
        assert_eq!(report.below(MiRank::A).len(), 0);
    }

    #[test]
    fn the_human_report_names_the_file_and_its_functions() {
        let text =
            report("local function busy(value)\n\tif value then end\nend").render_human(None);
        assert!(text.contains("src/File.luau"));
        assert!(text.contains("busy"));
        assert!(text.contains("1 files"));
    }

    #[test]
    fn hotspots_weigh_severity_and_complexity() {
        let mut report = report("local function busy(value)\n\tif value then end\nend");
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Warning,
            path: PathBuf::from("src/File.luau"),
            line: 1,
            column: 1,
            span: Span::new(0, 1),
            message: String::new(),
            help: None,
            ..Default::default()
        };
        report.add_hotspots(&[finding]);

        assert_eq!(report.hotspots.len(), 1);
        assert_eq!(report.hotspots[0].score, 7);
        assert!(report.render_human(None).contains("hotspots"));

        let json: serde_json::Value =
            serde_json::from_str(&report.to_json().expect("json")).expect("valid json");
        assert_eq!(json["hotspots"][0]["score"], 7);
    }

    use super::Rank;

    #[test]
    fn ranks_follow_radon_thresholds() {
        assert_eq!(Rank::of(1), Rank::A);
        assert_eq!(Rank::of(5), Rank::A);
        assert_eq!(Rank::of(6), Rank::B);
        assert_eq!(Rank::of(10), Rank::B);
        assert_eq!(Rank::of(11), Rank::C);
        assert_eq!(Rank::of(20), Rank::C);
        assert_eq!(Rank::of(21), Rank::D);
        assert_eq!(Rank::of(31), Rank::E);
        assert_eq!(Rank::of(41), Rank::F);
    }
}
