//! Turn a project into findings: read, parse, run the rules that apply to each file's run
//! context. A file that cannot be read or parsed becomes `GB000`; it is never dropped
//! (ADR-006).

use std::fs;

use guardblox_core::{Finding, Project, Severity, Span};
use guardblox_rules::FileCtx;
use guardblox_syntax::ParsedFile;

/// Analyze every file in the project.
#[must_use]
pub fn project(project: &Project, rules: &[&dyn guardblox_rules::Rule]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for file in &project.files {
        let source = match fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                findings.push(unreadable(&file.relative, &error));
                continue;
            }
        };

        match ParsedFile::parse(&source) {
            Err(error) => findings.push(unparseable(&file.relative, &error)),
            Ok(parsed) => {
                let ctx = FileCtx {
                    file,
                    parsed: &parsed,
                    dependencies: &project.dependencies,
                };

                for rule in rules {
                    if !rule.meta().contexts.contains(file.run_context) {
                        continue;
                    }
                    findings.extend(rule.check(&ctx));
                }
            }
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
    });
    findings
}

fn unreadable(path: &std::path::Path, error: &std::io::Error) -> Finding {
    Finding {
        rule: "GB000".to_owned(),
        severity: Severity::Error,
        path: path.to_path_buf(),
        line: 0,
        column: 0,
        span: Span::new(0, 0),
        message: format!("file could not be read: {error}"),
        help: None,
    }
}

fn unparseable(path: &std::path::Path, error: &guardblox_syntax::ParseError) -> Finding {
    Finding {
        rule: "GB000".to_owned(),
        severity: Severity::Error,
        path: path.to_path_buf(),
        line: 0,
        column: 0,
        span: Span::new(0, 0),
        message: format!("file could not be parsed: {error}"),
        help: Some(
            "A file that does not parse is not analyzed. Fix the syntax, then re-run.".to_owned(),
        ),
    }
}
