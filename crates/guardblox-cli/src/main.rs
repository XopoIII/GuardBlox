//! The `guardblox` command line.

mod analyze;
mod custom;
mod drift;
mod fix;
mod lsp;
mod mcp;
mod metrics;
mod place;
mod studio;
mod trace;
mod virtual_project;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use guardblox_core::{Config, Project, Severity};
use guardblox_report::{Tally, baseline};

/// Security analysis for Luau and Roblox projects.
#[derive(Debug, Parser)]
#[command(name = "guardblox", version, about, long_about = None)]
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

    /// Use this configuration file instead of `guardblox.toml`.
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

    /// Print where the project model came from.
    #[arg(short, long)]
    verbose: bool,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
    Markdown,
    Badge,
}

impl From<OutputFormat> for guardblox_report::Format {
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

    match &cli.command {
        Some(Command::Mcp) => return mcp::serve(),
        Some(Command::Lsp) => return lsp::serve(),
        Some(Command::Metrics(args)) => return metrics::run(args),
        Some(Command::Studio(args)) => {
            return match studio::run(args) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("guardblox: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Trace(args)) => {
            return match trace::run(args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("guardblox: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Place(args)) => {
            return match place::run(args) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("guardblox: {error}");
                    ExitCode::from(2)
                }
            };
        }
        None => {}
    }

    match run(&cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("guardblox: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: &Cli) -> Result<ExitCode, guardblox_core::Error> {
    let started = Instant::now();
    let roots = roots(cli)?;
    let mut findings = Vec::new();
    let mut files = 0;

    for root in &roots {
        let config = Config::load(cli.config.as_deref(), root)?;
        let project = Project::load(root, &config, cli.sourcemap.as_deref(), !cli.no_generate)?;

        for note in &project.notes {
            eprintln!("guardblox: {note}");
        }

        if cli.verbose {
            print_model(&project);
        }

        if cli.print_context {
            print_context(&project);
        }

        files += project.files.len();
        let switches = switches(&config);
        let rules = guardblox_rules::enabled(&switches);
        let mut root_findings = analyze::project(&project, &rules, &switches, &config);
        root_findings.extend(drift::check(&project, &switches));
        root_findings.extend(custom::check(&project, &config, &switches));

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
            .unwrap_or_else(|| PathBuf::from("guardblox-baseline.json"));
        let document = baseline::Baseline::from_findings(&findings);
        document
            .write(&path)
            .map_err(|source| guardblox_core::Error::Write {
                path: path.clone(),
                source,
            })?;
        println!("wrote {} findings to {}", findings.len(), path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let baseline_path = cli
        .baseline
        .clone()
        .unwrap_or_else(|| PathBuf::from("guardblox-baseline.json"));
    let frozen =
        baseline::Baseline::load(&baseline_path).map_err(|source| guardblox_core::Error::Read {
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
    format: guardblox_report::Format,
    files: usize,
    findings: &[guardblox_core::Finding],
    tally: &Tally,
    elapsed: std::time::Duration,
) {
    match format {
        guardblox_report::Format::Human => {
            let rendered = guardblox_report::human::render(findings);
            if !rendered.is_empty() {
                print!("{rendered}");
            }
            println!("{}", tally.summary_line(elapsed));
        }
        guardblox_report::Format::Json => {
            if let Ok(text) = guardblox_report::json::render(files, findings) {
                println!("{text}");
            }
        }
        guardblox_report::Format::Sarif => {
            if let Ok(text) = guardblox_report::sarif::render(findings) {
                println!("{text}");
            }
        }
        guardblox_report::Format::Markdown => {
            print!("{}", guardblox_report::markdown::render(findings));
        }
        guardblox_report::Format::Badge => {
            print!("{}", guardblox_report::badge::render(findings));
        }
    }
}

/// Rule switches, with `GUARDBLOX_ALL_RULES=1` turning every rule on. Development mode
/// shows what the scanner has before a rule's default is decided.
pub(crate) fn switches(config: &Config) -> BTreeMap<String, String> {
    switches_with(config, false)
}

/// Rule switches with an explicit `--all-rules` flag in addition to the environment.
pub(crate) fn switches_with(config: &Config, force_all: bool) -> BTreeMap<String, String> {
    let all = force_all
        || std::env::var("GUARDBLOX_ALL_RULES").is_ok_and(|value| value == "1" || value == "true");

    if all {
        guardblox_rules::all_on()
    } else {
        config.rules.clone()
    }
}

fn roots(cli: &Cli) -> Result<Vec<PathBuf>, guardblox_core::Error> {
    let paths = if cli.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        cli.paths.clone()
    };

    paths
        .into_iter()
        .map(|path| std::fs::canonicalize(&path).map_err(|_| guardblox_core::Error::NotFound(path)))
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
        guardblox_rules::registry().len(),
        env!("CARGO_PKG_VERSION"),
        guardblox_taint::VERSION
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
