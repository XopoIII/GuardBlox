//! Apply the machine-readable edits attached to findings.
//!
//! Dry-run is the default. Writing requires `--fix-write`, and a `Migration`
//! edit additionally requires `--allow-migration`. `ReviewRequired` is never
//! applied automatically: it is shown so a human or an agent can decide.
//!
//! The first version applies one file at a time, validates every byte range,
//! rejects overlapping edits, and reparses the result before writing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use guardblox_core::{Error, Finding, FixSafety, TextEdit, source_hash};
use guardblox_syntax::ParsedFile;

/// How the caller wants fixes handled.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Write the safe edits. `false` is a dry run.
    pub write: bool,
    /// Allow `Migration` edits in addition to `Safe`.
    pub allow_migration: bool,
}

/// What happened during one root's fix pass.
#[derive(Debug, Default)]
pub struct Report {
    pub applied: usize,
    pub skipped: usize,
    pub messages: Vec<String>,
    pub write: bool,
}

impl Report {
    /// Print the per-edit lines and the summary.
    pub fn print(&self) {
        for message in &self.messages {
            println!("{message}");
        }
        let verb = if self.write { "applied" } else { "would apply" };
        println!(
            "guardblox: {verb} {} edit(s), skipped {}",
            self.applied, self.skipped
        );
    }
}

/// Apply the edits of the findings under one project root.
pub fn apply_root(root: &Path, findings: &[Finding], options: Options) -> Result<Report, Error> {
    let mut report = Report {
        write: options.write,
        ..Report::default()
    };
    let mut by_path: BTreeMap<PathBuf, Vec<(&Finding, &TextEdit)>> = BTreeMap::new();

    for finding in findings {
        for edit in &finding.edits {
            by_path
                .entry(finding.path.clone())
                .or_default()
                .push((finding, edit));
        }
    }

    for (relative, edits) in by_path {
        let path = root.join(&relative);
        let source = fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let expected = edits
            .iter()
            .find_map(|(finding, _)| finding.source_hash.clone());

        apply_file(
            &relative,
            &path,
            &source,
            expected.as_deref(),
            edits,
            options,
            &mut report,
        )?;
    }

    Ok(report)
}

fn apply_file(
    relative: &Path,
    path: &Path,
    source: &str,
    expected: Option<&str>,
    edits: Vec<(&Finding, &TextEdit)>,
    options: Options,
    report: &mut Report,
) -> Result<(), Error> {
    if let Some(expected) = expected
        && source_hash(source) != expected
    {
        report.skipped += edits.len();
        report.messages.push(format!(
            "{}: skipped because the file changed since the analysis; re-run the scan",
            relative.display()
        ));
        return Ok(());
    }

    let mut allowed = Vec::new();

    for (finding, edit) in edits {
        let safety = finding.fix_safety.unwrap_or(FixSafety::ReviewRequired);
        if !is_allowed(safety, options) {
            report.skipped += 1;
            report.messages.push(format!(
                "{}:{}:{}: [{}] {}",
                relative.display(),
                finding.line,
                finding.column,
                label(safety),
                edit.replacement.trim()
            ));
            continue;
        }
        if !valid(edit, source) {
            report.skipped += 1;
            report.messages.push(format!(
                "{}:{}:{}: skipped an edit with an invalid byte range",
                relative.display(),
                finding.line,
                finding.column
            ));
            continue;
        }
        allowed.push((finding, edit));
    }

    if allowed.is_empty() {
        return Ok(());
    }

    allowed.sort_by_key(|(_, edit)| (edit.start, edit.end));
    for pair in allowed.windows(2) {
        if pair[1].1.start < pair[0].1.end {
            report.skipped += allowed.len();
            report
                .messages
                .push(format!("{}: skipped overlapping edits", relative.display()));
            return Ok(());
        }
    }

    let mut updated = source.to_owned();
    for (finding, edit) in allowed.iter().rev() {
        updated.replace_range(edit.start..edit.end, &edit.replacement);
        report.messages.push(format!(
            "{}:{}:{}: [{}] {}",
            relative.display(),
            finding.line,
            finding.column,
            label(finding.fix_safety.unwrap_or(FixSafety::ReviewRequired)),
            edit.replacement.trim()
        ));
    }

    if ParsedFile::parse(&updated).is_err() {
        report.skipped += allowed.len();
        report.messages.push(format!(
            "{}: skipped because the result does not parse",
            relative.display()
        ));
        return Ok(());
    }

    if !options.write {
        report.applied += allowed.len();
        return Ok(());
    }

    write_atomic(path, &updated)?;
    report.applied += allowed.len();
    Ok(())
}

fn is_allowed(safety: FixSafety, options: Options) -> bool {
    match safety {
        FixSafety::Safe => true,
        FixSafety::Migration => options.allow_migration,
        FixSafety::ReviewRequired => false,
    }
}

fn valid(edit: &TextEdit, source: &str) -> bool {
    edit.start <= edit.end
        && edit.end <= source.len()
        && source.is_char_boundary(edit.start)
        && source.is_char_boundary(edit.end)
        && source[edit.start..edit.end] != edit.replacement
}

fn label(safety: FixSafety) -> &'static str {
    match safety {
        FixSafety::Safe => "safe",
        FixSafety::Migration => "migration",
        FixSafety::ReviewRequired => "review",
    }
}

fn write_atomic(path: &Path, source: &str) -> Result<(), Error> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map_or_else(|| "guardblox-fix".into(), std::ffi::OsStr::to_os_string);
    let mut temp = parent.join(name);
    temp.set_extension("guardblox-tmp");

    fs::write(&temp, source).map_err(|source| Error::Write {
        path: temp.clone(),
        source,
    })?;
    if let Ok(metadata) = fs::metadata(path) {
        let _ = fs::set_permissions(&temp, metadata.permissions());
    }
    fs::rename(&temp, path).map_err(|source| Error::Write {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use guardblox_core::{Finding, FixSafety, TextEdit, source_hash};

    use super::{Options, apply_root};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn file(source: &str) -> (PathBuf, PathBuf) {
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("guardblox-fix-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp root");
        let relative = PathBuf::from("test.luau");
        std::fs::write(root.join(&relative), source).expect("temp file");
        (root, relative)
    }

    fn finding(relative: &Path, start: usize, end: usize, replacement: &str) -> Finding {
        Finding {
            rule: "TEST".to_owned(),
            path: relative.to_path_buf(),
            edits: vec![TextEdit {
                start,
                end,
                replacement: replacement.to_owned(),
            }],
            fix_safety: Some(FixSafety::Safe),
            ..Finding::default()
        }
    }

    #[test]
    fn a_safe_edit_is_applied_on_write() {
        let (root, relative) = file("local x = 1\n");
        let finding = finding(&relative, 10, 11, "2");
        let report = apply_root(
            &root,
            &[finding],
            Options {
                write: true,
                allow_migration: false,
            },
        )
        .expect("fix");

        assert_eq!(report.applied, 1);
        assert_eq!(
            std::fs::read_to_string(root.join(&relative)).expect("read"),
            "local x = 2\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_dry_run_does_not_write() {
        let (root, relative) = file("local x = 1\n");
        let finding = finding(&relative, 10, 11, "2");
        let report = apply_root(
            &root,
            &[finding],
            Options {
                write: false,
                allow_migration: false,
            },
        )
        .expect("fix");

        assert_eq!(report.applied, 1);
        assert_eq!(
            std::fs::read_to_string(root.join(&relative)).expect("read"),
            "local x = 1\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn review_required_is_never_applied() {
        let (root, relative) = file("local x = 1\n");
        let mut finding = finding(&relative, 10, 11, "2");
        finding.fix_safety = Some(FixSafety::ReviewRequired);
        let report = apply_root(
            &root,
            &[finding],
            Options {
                write: true,
                allow_migration: true,
            },
        )
        .expect("fix");

        assert_eq!(report.applied, 0);
        assert_eq!(report.skipped, 1);
        assert_eq!(
            std::fs::read_to_string(root.join(&relative)).expect("read"),
            "local x = 1\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_overlap_is_skipped() {
        let (root, relative) = file("local x = 1\n");
        let mut first = finding(&relative, 10, 11, "2");
        let mut second = finding(&relative, 10, 11, "3");
        first.fix_safety = Some(FixSafety::Safe);
        second.fix_safety = Some(FixSafety::Safe);
        let report = apply_root(
            &root,
            &[first, second],
            Options {
                write: true,
                allow_migration: false,
            },
        )
        .expect("fix");

        assert_eq!(report.applied, 0);
        assert_eq!(
            std::fs::read_to_string(root.join(&relative)).expect("read"),
            "local x = 1\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn a_file_changed_after_analysis_is_not_written() {
        let (root, relative) = file("local x = 1\n");
        let mut finding = finding(&relative, 10, 11, "2");
        finding.source_hash = Some(source_hash("local x = 1\n"));
        std::fs::write(root.join(&relative), "local x = 9\n").expect("change");

        let report = apply_root(
            &root,
            &[finding],
            Options {
                write: true,
                allow_migration: false,
            },
        )
        .expect("fix");

        assert_eq!(report.applied, 0);
        assert_eq!(report.skipped, 1);
        assert!(report.messages.iter().any(|line| line.contains("changed")));
        assert_eq!(
            std::fs::read_to_string(root.join(&relative)).expect("read"),
            "local x = 9\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_matching_hash_is_applied() {
        let (root, relative) = file("local x = 1\n");
        let mut finding = finding(&relative, 10, 11, "2");
        finding.source_hash = Some(source_hash("local x = 1\n"));

        let report = apply_root(
            &root,
            &[finding],
            Options {
                write: true,
                allow_migration: false,
            },
        )
        .expect("fix");

        assert_eq!(report.applied, 1);
        assert_eq!(
            std::fs::read_to_string(root.join(&relative)).expect("read"),
            "local x = 2\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
