//! Turn a project into findings: read, parse, run the rules that apply to each file's run
//! context. A file that cannot be read or parsed becomes `GB000`; it is never dropped
//! (ADR-006).

use std::collections::BTreeMap;
use std::fs;

use guardblox_core::{FileKind, Finding, Project, RunContext, Severity, SourceFile, Span};
use guardblox_rules::FileCtx;
use guardblox_syntax::{LexedFile, ParsedFile};

/// Analyze every file in the project.
#[must_use]
pub fn project(
    project: &Project,
    rules: &[&dyn guardblox_rules::Rule],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for file in &project.files {
        let source = match fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                findings.push(unreadable(&file.relative, &error));
                continue;
            }
        };

        match file.kind {
            FileKind::Blink => findings.extend(blink(file, &source, switches)),
            FileKind::Luau => luau(file, &source, project, rules, &mut findings),
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    if guardblox_rules::gb103::enabled(switches) {
        let modules = modules(project);
        findings.extend(guardblox_rules::gb103::check(project, &modules, switches));
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    findings
}

/// The token view of every file a server could run: server, shared and unresolved.
/// A client-only file is never on the other side of a server-side `require`.
fn modules(project: &Project) -> Vec<(SourceFile, LexedFile)> {
    project
        .files
        .iter()
        .filter(|file| file.kind == FileKind::Luau && file.run_context != RunContext::Client)
        .filter_map(|file| {
            let source = fs::read_to_string(&file.path).ok()?;
            let lexed = LexedFile::lex(&source).ok()?;
            Some((file.clone(), lexed))
        })
        .collect()
}

fn luau(
    file: &SourceFile,
    source: &str,
    project: &Project,
    rules: &[&dyn guardblox_rules::Rule],
    findings: &mut Vec<Finding>,
) {
    match ParsedFile::parse(source) {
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

fn blink(file: &SourceFile, source: &str, switches: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut out = Vec::new();

    for rule in guardblox_rules::idl::rules() {
        let enabled = match switches.get(rule.meta.id).map(String::as_str) {
            Some("off") => false,
            Some("on") => true,
            _ => rule.meta.default_enabled,
        };
        if !enabled {
            continue;
        }
        out.extend(guardblox_rules::idl::check(
            &file.relative,
            rule.meta,
            source,
        ));
    }

    out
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
