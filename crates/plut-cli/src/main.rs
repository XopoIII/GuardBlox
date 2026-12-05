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
mod project_cli;
mod rules_cli;
mod studio;
mod suppress;
mod switches;
mod trace;
mod virtual_project;

use rules_cli::{rule_infos, rules_info};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use switches::switches_selected;

use clap::{Parser, Subcommand, ValueEnum};
use plut_core::{Config, ModelSource, Project, Severity};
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

    /// Project model: auto, rojo or plain. Defaults to plut.toml.
    #[arg(long, value_enum)]
    model: Option<ModelLevel>,

    /// Runtime semantics: roblox, lute, luneblox or bare. May be repeated.
    #[arg(long, value_enum, value_name = "TARGET")]
    target: Vec<TargetLevel>,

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ModelLevel {
    Auto,
    Rojo,
    Plain,
}

impl From<ModelLevel> for plut_core::Model {
    fn from(level: ModelLevel) -> Self {
        match level {
            ModelLevel::Auto => Self::Auto,
            ModelLevel::Rojo => Self::Rojo,
            ModelLevel::Plain => Self::Plain,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TargetLevel {
    Roblox,
    Lute,
    Luneblox,
    Bare,
}

impl From<TargetLevel> for plut_core::Target {
    fn from(level: TargetLevel) -> Self {
        match level {
            TargetLevel::Roblox => Self::Roblox,
            TargetLevel::Lute => Self::Lute,
            TargetLevel::Luneblox => Self::Luneblox,
            TargetLevel::Bare => Self::Bare,
        }
    }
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

#[allow(clippy::too_many_lines)]
fn run(cli: &Cli) -> Result<ExitCode, plut_core::Error> {
    let started = Instant::now();
    let roots = roots(cli)?;
    let mut findings = Vec::new();
    let mut files = 0;
    let mut suppressed_total = 0;

    for root in &roots {
        let mut config = Config::load(cli.config.as_deref(), root)?;
        if let Some(model) = cli.model {
            config.project.model = model.into();
        }
        let project = Project::load(root, &config, cli.sourcemap.as_deref(), !cli.no_generate)?;

        for note in &project.notes {
            eprintln!("plut: {note}");
        }

        let targets =
            rules_cli::resolve_targets(&config, project.model == ModelSource::Plain, &cli.target);
        let target_mask = plut_rules::TargetMask::from_targets(&targets);

        if cli.verbose {
            project_cli::print_model(&project, &targets);
        }

        if cli.print_context {
            project_cli::print_context(&project);
        }

        files += project.files.len();
        let switches = switches_selected(&config, false, &cli.tests, &cli.skips);
        let rules = plut_rules::enabled_for(&switches, target_mask);
        let mut root_findings = analyze::project(&project, &rules, &switches, &config, target_mask);
        root_findings.extend(drift::check(&project, &switches));
        root_findings.extend(custom::check(&project, &config, &switches, &targets));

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
