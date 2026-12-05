//! Turn a project into findings: read, parse, run the rules that apply to each file's run
//! context. A file that cannot be read or parsed becomes `GB000`; it is never dropped
//! (ADR-006).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use plut_core::{
    Config, FileKind, Finding, Project, RunContext, Severity, SourceFile, Span, source_hash,
};
use plut_rules::{FileCtx, TargetMask};
use plut_syntax::{LexedFile, ParsedFile};

/// Analyze every file in the project.
#[must_use]
pub fn project(
    project: &Project,
    rules: &[&dyn plut_rules::Rule],
    switches: &BTreeMap<String, String>,
    config: &Config,
    targets: TargetMask,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut modules = Vec::new();
    let mut hashes: BTreeMap<std::path::PathBuf, String> = BTreeMap::new();
    let collect_modules = targets.intersects(TargetMask::ROBLOX)
        && (plut_rules::gb103::enabled(switches)
            || plut_rules::gb905::enabled(switches)
            || plut_rules::gb906::enabled(switches)
            || plut_rules::gb902::enabled(switches)
            || plut_rules::gb116::enabled(switches)
            || plut_rules::gb113::enabled(switches)
            || plut_rules::gb110::enabled(switches)
            || plut_rules::gb111::enabled(switches)
            || plut_rules::gb114::enabled(switches)
            || plut_rules::gb117::enabled(switches)
            || plut_rules::gb118::enabled(switches));

    for file in &project.files {
        let source = match fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                findings.push(unreadable(&file.relative, &error));
                continue;
            }
        };
        hashes.insert(file.relative.clone(), source_hash(&source));

        match file.kind {
            FileKind::Blink if !targets.intersects(TargetMask::ROBLOX) => {}
            FileKind::Blink => findings.extend(blink(file, &source, switches)),
            FileKind::Luau => luau(
                file,
                &source,
                project,
                rules,
                collect_modules,
                &config.semantics,
                &mut findings,
                &mut modules,
            ),
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    project_rules(project, &modules, switches, config, targets, &mut findings);

    let mut unique = BTreeSet::new();
    findings.retain(|finding| {
        unique.insert((
            finding.rule.clone(),
            finding.path.clone(),
            finding.span.start,
        ))
    });

    for finding in &mut findings {
        if finding.source_hash.is_none() {
            finding.source_hash = hashes.get(&finding.path).cloned();
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    findings
}

fn project_rules(
    project: &Project,
    modules: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    config: &Config,
    targets: TargetMask,
    findings: &mut Vec<Finding>,
) {
    let roblox = targets.intersects(TargetMask::ROBLOX);
    if roblox && plut_rules::gb103::enabled(switches) {
        findings.extend(plut_rules::gb103::check(project, modules, switches));
    }
    if roblox && plut_rules::gb905::enabled(switches) {
        findings.extend(plut_rules::gb905::check(project, modules, switches));
    }
    if roblox && plut_rules::gb110::enabled(switches) {
        findings.extend(plut_rules::gb110::check_project(project, modules, switches));
    }
    if roblox && plut_rules::gb111::enabled(switches) {
        findings.extend(plut_rules::gb111::check_project(project, modules, switches));
    }
    if roblox && plut_rules::gb113::enabled(switches) {
        findings.extend(plut_rules::gb113::check(project, modules, switches));
    }
    if roblox && plut_rules::gb114::enabled(switches) {
        findings.extend(plut_rules::gb114::check_project(project, modules, switches));
    }
    if roblox && plut_rules::gb906::enabled(switches) {
        findings.extend(plut_rules::gb906::check(project, modules, switches));
    }
    if roblox && plut_rules::gb117::enabled(switches) {
        // The project pass owns GB117: it resolves named handlers and reads the
        // configured remote list. Drop the per-file findings, which only saw the
        // anonymous bodies and the built-in names.
        findings.retain(|finding| finding.rule != "GB117");
        findings.extend(plut_rules::gb117::check_project(
            project,
            modules,
            switches,
            &config.rule.gb117,
        ));
    }
    if roblox && plut_rules::gb118::enabled(switches) {
        // The project pass follows the client-selected key into a required module.
        findings.retain(|finding| finding.rule != "GB118");
        findings.extend(plut_rules::gb118::check_project(project, modules, switches));
    }
    let mut specific = Vec::new();
    if roblox && plut_rules::gb902::enabled(switches) {
        specific.extend(plut_rules::gb902::check(project, modules, switches));
    }
    if roblox && plut_rules::gb116::enabled(switches) {
        let unbounded = plut_rules::gb116::check(project, modules, switches);
        if !unbounded.is_empty() {
            specific.retain(|finding: &Finding| {
                !unbounded
                    .iter()
                    .any(|item| item.path == finding.path && item.span == finding.span)
            });
            specific.extend(unbounded);
        }
    }
    if !specific.is_empty() {
        findings.retain(|finding| !plut_rules::gb902::supersedes(finding, &specific));
        findings.extend(specific);
    }
}

#[allow(clippy::too_many_arguments)]
fn luau(
    file: &SourceFile,
    source: &str,
    project: &Project,
    rules: &[&dyn plut_rules::Rule],
    collect_modules: bool,
    semantics: &plut_core::SemanticsConfig,
    findings: &mut Vec<Finding>,
    modules: &mut Vec<(SourceFile, LexedFile)>,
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
                findings.extend(rule.check_with(&ctx, semantics));
            }

            // A client-only file is never on the other side of a server-side `require`,
            // so `GB103` only needs the server, shared and unresolved files.
            if collect_modules && file.run_context != RunContext::Client {
                modules.push((file.clone(), parsed.lexed()));
            }
        }
    }
}

fn blink(file: &SourceFile, source: &str, switches: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut out = Vec::new();

    for rule in plut_rules::idl::rules() {
        let enabled = match switches.get(rule.meta.id).map(String::as_str) {
            Some("off") => false,
            Some("on") => true,
            _ => rule.meta.default_enabled,
        };
        if !enabled {
            continue;
        }
        out.extend(plut_rules::idl::check(&file.relative, rule.meta, source));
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
        ..Default::default()
    }
}

fn unparseable(path: &std::path::Path, error: &plut_syntax::ParseError) -> Finding {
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
        ..Default::default()
    }
}
