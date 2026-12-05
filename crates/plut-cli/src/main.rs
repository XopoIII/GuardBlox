//! The `plut` command line.

mod analyze;
mod custom;
mod drift;
mod fix;
mod init;
mod lsp;
mod mcp;
mod metrics;
mod place;
mod studio;
mod suppress;
mod trace;
mod virtual_project;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use plut_core::{Config, Project, Severity};
use plut_report::{Tally, baseline};

/// Security analysis for Luau and Roblox projects.
#[derive(Debug, Parser)]
#[command(name = "plut", version, about, long_about = None)]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Files or directories to analyze. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,

    /// Use this configuration file instead of `plut.toml`.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Use this sourcemap instead of looking for one.
    #[arg(long, value_name = "FILE")]
    sourcemap: Option<PathBuf>,

    /// Baseline file, relative to the working directory.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Write a baseline from the current findings and exit.
    #[arg(long)]
    write_baseline: bool,

    /// Never run `rojo sourcemap`; use only what is on disk.
    #[arg(long)]
    no_generate: bool,

    /// Print each file's run context and exit.
    #[arg(long)]
    print_context: bool,

    /// Severity at which findings fail the run.
    #[arg(long, value_enum, default_value_t = Level::Warning)]
    deny: Level,

    /// Show the machine-readable edits attached to findings, without writing them.
    #[arg(long)]
    fix: bool,

    /// Apply the safe edits. Requires --fix.
    #[arg(long, requires = "fix")]
    fix_write: bool,

    /// Allow migration edits (such as wait -> task.wait) on write. Requires --fix-write.
    #[arg(long, requires = "fix_write")]
    allow_migration: bool,

    /// Run only these rule IDs. May be repeated or comma-separated.
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    tests: Vec<String>,

    /// Skip these rule IDs. May be repeated or comma-separated.
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    skips: Vec<String>,

    /// Hide findings below this confidence.
    #[arg(long, value_enum, default_value_t = ConfidenceLevel::Low)]
    min_confidence: ConfidenceLevel,

    /// List every built-in rule and exit.
    #[arg(long)]
    list_rules: bool,

    /// Explain one built-in rule and exit.
    #[arg(long, value_name = "ID")]
    explain: Option<String>,

    /// Print findings removed by a suppression comment.
    #[arg(long)]
    show_suppressed: bool,

    /// Print where the project model came from.
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl From<ConfidenceLevel> for plut_core::Confidence {
    fn from(level: ConfidenceLevel) -> Self {
        match level {
            ConfidenceLevel::Low => Self::Low,
            ConfidenceLevel::Medium => Self::Medium,
            ConfidenceLevel::High => Self::High,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Speak the Model Context Protocol on stdio, for coding agents.
    Mcp,
    /// Speak the Language Server Protocol on stdio, for editors.
    Lsp,
    /// Measure raw lines and cyclomatic complexity, like Radon.
    Metrics(metrics::Args),
    /// Analyze the scripts in an open Roblox Studio place through its MCP server.
    Studio(studio::Args),
    /// Explain the handlers, taint and sanitizers the engine sees.
    Trace(trace::Args),
    /// Analyze the scripts inside a .rbxl, .rbxlx, .rbxm or .rbxmx file.
    Place(place::Args),
    /// Create a minimal plut.toml and a custom-rules directory.
    Init(init::Args),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
    Markdown,
    Badge,
}

impl From<OutputFormat> for plut_report::Format {
    fn from(format: OutputFormat) -> Self {
        match format {
            OutputFormat::Human => Self::Human,
            OutputFormat::Json => Self::Json,
            OutputFormat::Sarif => Self::Sarif,
            OutputFormat::Markdown => Self::Markdown,
            OutputFormat::Badge => Self::Badge,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Level {
    Info,
    Warning,
    Error,
}

impl From<Level> for Severity {
    fn from(level: Level) -> Self {
        match level {
            Level::Info => Self::Info,
            Level::Warning => Self::Warning,
            Level::Error => Self::Error,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.list_rules || cli.explain.is_some() {
        return rules_info(&cli);
    }

    match &cli.command {
        Some(Command::Mcp) => return mcp::serve(),
        Some(Command::Lsp) => return lsp::serve(),
        Some(Command::Metrics(args)) => return metrics::run(args),
        Some(Command::Studio(args)) => {
            return match studio::run(args) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("plut: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Trace(args)) => {
            return match trace::run(args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("plut: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Place(args)) => {
            return match place::run(args) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("plut: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Init(args)) => {
            return match init::run(args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("plut: {error}");
                    ExitCode::from(2)
                }
            };
        }
        None => {}
    }

    match run(&cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("plut: {error}");
            ExitCode::from(2)
        }
    }
}

fn rule_infos() -> Vec<plut_report::sarif::RuleInfo> {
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

fn rules_info(cli: &Cli) -> ExitCode {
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
        "{:<8} {:<10} {:<8} {:<8} {:<5} NAME",
        "ID", "SEVERITY", "CONF", "DEFAULT", "CWE"
    );
    for meta in plut_rules::all_meta() {
        println!(
            "{:<8} {:<10} {:<8} {:<8} {:<5} {}",
            meta.id,
            meta.severity.as_str(),
            meta.confidence.as_str(),
            if meta.default_enabled { "on" } else { "off" },
            meta.cwe
                .map_or_else(|| "-".to_owned(), |cwe| cwe.to_string()),
            meta.name
        );
    }
    ExitCode::SUCCESS
}

fn run(cli: &Cli) -> Result<ExitCode, plut_core::Error> {
    let started = Instant::now();
    let roots = roots(cli)?;
    let mut findings = Vec::new();
    let mut files = 0;
    let mut suppressed_total = 0;

    for root in &roots {
        let config = Config::load(cli.config.as_deref(), root)?;
        let project = Project::load(root, &config, cli.sourcemap.as_deref(), !cli.no_generate)?;

        for note in &project.notes {
            eprintln!("plut: {note}");
        }

        if cli.verbose {
            print_model(&project);
        }

        if cli.print_context {
            print_context(&project);
        }

        files += project.files.len();
        let switches = switches_selected(&config, false, &cli.tests, &cli.skips);
        let rules = plut_rules::enabled(&switches);
        let mut root_findings = analyze::project(&project, &rules, &switches, &config);
        root_findings.extend(drift::check(&project, &switches));
        root_findings.extend(custom::check(&project, &config, &switches));

        let suppressed = suppress::apply(root, &mut root_findings);
        suppressed_total += suppressed.len();
        if cli.show_suppressed && !suppressed.is_empty() {
            print!("{}", plut_report::human::render(&suppressed));
        }

        if cli.fix {
            let report = fix::apply_root(
                root,
                &root_findings,
                fix::Options {
                    write: cli.fix_write,
                    allow_migration: cli.allow_migration,
                },
            )?;
            if !report.messages.is_empty() || report.applied > 0 {
                report.print();
            }
        }

        findings.extend(root_findings);
    }

    let minimum = plut_core::Confidence::from(cli.min_confidence);
    findings.retain(|finding| finding.confidence >= minimum);

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    if cli.write_baseline {
        let path = cli
            .baseline
            .clone()
            .unwrap_or_else(|| PathBuf::from("plut-baseline.json"));
        let document = baseline::Baseline::from_findings(&findings);
        document
            .write(&path)
            .map_err(|source| plut_core::Error::Write {
                path: path.clone(),
                source,
            })?;
        println!("wrote {} findings to {}", findings.len(), path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let baseline_path = cli
        .baseline
        .clone()
        .unwrap_or_else(|| PathBuf::from("plut-baseline.json"));
    let frozen =
        baseline::Baseline::load(&baseline_path).map_err(|source| plut_core::Error::Read {
            path: baseline_path.clone(),
            source,
        })?;

    let (baselined, findings): (Vec<_>, Vec<_>) = findings.into_iter().partition(|finding| {
        frozen
            .as_ref()
            .is_some_and(|baseline| baseline.contains(finding))
    });

    let mut tally = Tally::new(files, &findings);
    tally.baselined = baselined.len();
    tally.suppressed = suppressed_total;
    emit(
        cli.format.into(),
        files,
        &findings,
        &tally,
        started.elapsed(),
    );

    if tally.at_least(cli.deny.into()) > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn emit(
    format: plut_report::Format,
    files: usize,
    findings: &[plut_core::Finding],
    tally: &Tally,
    elapsed: std::time::Duration,
) {
    match format {
        plut_report::Format::Human => {
            let rendered = plut_report::human::render(findings);
            if !rendered.is_empty() {
                print!("{rendered}");
            }
            println!("{}", tally.summary_line(elapsed));
        }
        plut_report::Format::Json => {
            if let Ok(text) = plut_report::json::render(files, findings) {
                println!("{text}");
            }
        }
        plut_report::Format::Sarif => {
            if let Ok(text) = plut_report::sarif::render_with_rules(findings, &rule_infos()) {
                println!("{text}");
            }
        }
        plut_report::Format::Markdown => {
            print!("{}", plut_report::markdown::render(findings));
        }
        plut_report::Format::Badge => {
            print!("{}", plut_report::badge::render(findings));
        }
    }
}

/// Rule switches, with `PLUT_ALL_RULES=1` turning every rule on. Development mode
/// shows what the scanner has before a rule's default is decided.
pub(crate) fn switches(config: &Config) -> BTreeMap<String, String> {
    switches_with(config, false)
}

/// Rule switches with an explicit `--all-rules` flag in addition to the environment.
pub(crate) fn switches_with(config: &Config, force_all: bool) -> BTreeMap<String, String> {
    switches_selected(config, force_all, &[], &[])
}

/// Rule switches with CLI test/skip selection.
pub(crate) fn switches_selected(
    config: &Config,
    force_all: bool,
    tests: &[String],
    skips: &[String],
) -> BTreeMap<String, String> {
    let all = force_all
        || std::env::var("PLUT_ALL_RULES").is_ok_and(|value| value == "1" || value == "true");

    let mut switches = if all || !tests.is_empty() {
        plut_rules::all_on()
    } else {
        config.rules.clone()
    };

    if !tests.is_empty() {
        for value in switches.values_mut() {
            "off".clone_into(value);
        }
        for id in tests {
            switches.insert(id.clone(), "on".to_owned());
        }
    }
    for id in skips {
        switches.insert(id.clone(), "off".to_owned());
    }

    switches
}

fn roots(cli: &Cli) -> Result<Vec<PathBuf>, plut_core::Error> {
    let paths = if cli.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        cli.paths.clone()
    };

    paths
        .into_iter()
        .map(|path| std::fs::canonicalize(&path).map_err(|_| plut_core::Error::NotFound(path)))
        .collect()
}

fn print_model(project: &Project) {
    let counts = project.context_counts();
    println!("model: {}", project.model.describe());
    println!(
        "contexts: server {}, client {}, shared {}, unknown {}",
        counts[0], counts[1], counts[2], counts[3]
    );
    if project.generated > 0 {
        println!("generated: {} files not analyzed", project.generated);
    }
    println!(
        "rules: {} (engine {}), taint {}",
        plut_rules::registry().len(),
        env!("CARGO_PKG_VERSION"),
        plut_taint::VERSION
    );
}

fn print_context(project: &Project) {
    let width = project
        .files
        .iter()
        .map(|file| file.relative.to_string_lossy().chars().count())
        .max()
        .unwrap_or(0);

    for file in &project.files {
        let relative = file.relative.to_string_lossy();
        let instance = if file.instance_path.is_empty() {
            "-"
        } else {
            file.instance_path.as_str()
        };
        println!(
            "{:<7} {relative:<width$}  {instance}",
            file.run_context.as_str(),
            width = width
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, switches_selected};

    #[test]
    fn tests_select_only_the_named_rules() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &["GB201".to_owned()], &[]);
        assert_eq!(switches.get("GB201").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
    }

    #[test]
    fn skips_turn_a_rule_off() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &[], &["GB204".to_owned()]);
        assert_eq!(switches.get("GB204").map(String::as_str), Some("off"));
    }
}
