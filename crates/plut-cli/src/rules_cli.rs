//! `--list-rules`, `--explain` and SARIF rule descriptors.

use std::process::ExitCode;

use crate::{Cli, TargetLevel};

/// Resolve `[project] targets` and the `--target` overrides.
pub(crate) fn resolve_targets(
    config: &plut_core::Config,
    plain: bool,
    cli_targets: &[TargetLevel],
) -> Vec<plut_core::Target> {
    if cli_targets.is_empty() {
        config.project.targets.resolve(plain)
    } else {
        cli_targets.iter().copied().map(Into::into).collect()
    }
}

/// Build the SARIF `tool.driver.rules` descriptors.
pub(crate) fn rule_infos() -> Vec<plut_report::sarif::RuleInfo> {
    let mut rules: Vec<plut_report::sarif::RuleInfo> = plut_rules::all_meta()
        .into_iter()
        .map(|meta| plut_report::sarif::RuleInfo {
            id: meta.id.to_owned(),
            name: meta.name.to_owned(),
            summary: meta.summary.to_owned(),
            severity: meta.severity,
            confidence: meta.confidence,
            cwe: meta.cwe,
        })
        .collect();
    rules.push(plut_report::sarif::RuleInfo {
        id: "GB000".to_owned(),
        name: "file-not-analyzed".to_owned(),
        summary: "a file could not be read or parsed".to_owned(),
        severity: plut_core::Severity::Error,
        confidence: plut_core::Confidence::High,
        cwe: None,
    });
    rules
}

/// Print the rule catalog or one rule and exit.
pub(crate) fn rules_info(cli: &Cli) -> ExitCode {
    if let Some(id) = &cli.explain {
        let Some(meta) = plut_rules::all_meta()
            .into_iter()
            .find(|meta| meta.id.eq_ignore_ascii_case(id))
        else {
            eprintln!("plut: unknown rule '{id}'");
            return ExitCode::from(2);
        };

        println!("{}  {}", meta.id, meta.name);
        println!("severity: {}", meta.severity.as_str());
        println!("confidence: {}", meta.confidence.as_str());
        println!("targets: {}", plut_rules::targets_for(meta.id).label());
        println!(
            "default: {}",
            if meta.default_enabled { "on" } else { "off" }
        );
        if let Some(cwe) = meta.cwe {
            println!("cwe: {cwe}");
        }
        println!("{}", meta.summary);
        println!(
            "docs: https://xopoiii.github.io/Plut/rules/{}/",
            meta.id.to_ascii_lowercase()
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "{:<8} {:<10} {:<8} {:<8} {:<7} {:<5} NAME",
        "ID", "SEVERITY", "CONF", "DEFAULT", "TARGETS", "CWE"
    );
    for meta in plut_rules::all_meta() {
        println!(
            "{:<8} {:<10} {:<8} {:<8} {:<7} {:<5} {}",
            meta.id,
            meta.severity.as_str(),
            meta.confidence.as_str(),
            if meta.default_enabled { "on" } else { "off" },
            plut_rules::targets_for(meta.id).label(),
            meta.cwe
                .map_or_else(|| "-".to_owned(), |cwe| cwe.to_string()),
            meta.name
        );
    }
    ExitCode::SUCCESS
}
