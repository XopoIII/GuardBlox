//! `plut metrics`: Radon-style maintainability numbers, not findings.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::ValueEnum;
use plut_core::{Config, Error, FileKind, Project};
use plut_metrics::Report;
use plut_syntax::ParsedFile;

/// Arguments for the `metrics` subcommand.
#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Files or directories to measure. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,

    /// Fail when a function is more complex than this.
    #[arg(long, value_name = "N")]
    pub max_cc: Option<usize>,

    /// Fail when a file's maintainability index is below this rank.
    #[arg(long, value_enum, value_name = "RANK")]
    pub min_mi: Option<MiFloor>,

    /// Show only the most complex functions per file.
    #[arg(long, value_name = "N")]
    pub top: Option<usize>,

    /// Rank files by security findings and complexity.
    #[arg(long)]
    pub hotspots: bool,

    /// Maximum number of hotspots in the report.
    #[arg(long, value_name = "N", default_value_t = 20)]
    pub hotspot_limit: usize,

    /// Use this configuration file instead of `plut.toml`.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Use this sourcemap instead of looking for one.
    #[arg(long, value_name = "FILE")]
    pub sourcemap: Option<PathBuf>,

    /// Never run `rojo sourcemap`; use only what is on disk.
    #[arg(long)]
    pub no_generate: bool,

    /// Print where the project model came from.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Format {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum MiFloor {
    #[value(name = "A")]
    A,
    #[value(name = "B")]
    B,
    #[value(name = "C")]
    C,
}

impl MiFloor {
    fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
        }
    }
}

impl From<MiFloor> for plut_metrics::MiRank {
    fn from(floor: MiFloor) -> Self {
        match floor {
            MiFloor::A => Self::A,
            MiFloor::B => Self::B,
            MiFloor::C => Self::C,
        }
    }
}

/// Measure every Luau file and print the report.
pub(crate) fn run(args: &Args) -> ExitCode {
    match inner(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("plut: {error}");
            ExitCode::from(2)
        }
    }
}

fn inner(args: &Args) -> Result<ExitCode, Error> {
    let roots = roots(args)?;
    let mut report = Report::default();

    for root in &roots {
        let config = Config::load(args.config.as_deref(), root)?;
        let project = Project::load(root, &config, args.sourcemap.as_deref(), !args.no_generate)?;

        for note in &project.notes {
            eprintln!("plut: {note}");
        }
        if args.verbose {
            let counts = project.context_counts();
            println!("model: {}", project.model.describe());
            println!(
                "contexts: server {}, client {}, shared {}, unknown {}",
                counts[0], counts[1], counts[2], counts[3]
            );
        }

        measure(&project, &mut report);

        if args.hotspots {
            let switches = crate::switches::switches(&config);
            let targets = config
                .project
                .targets
                .resolve(matches!(project.model, plut_core::ModelSource::Plain));
            let target_mask = plut_rules::TargetMask::from_targets(&targets);
            let rules = plut_rules::enabled_for(&switches, target_mask);
            let mut findings =
                crate::analyze::project(&project, &rules, &switches, &config, target_mask);
            findings.extend(crate::drift::check(&project, &switches));
            report.add_hotspots(&findings);
        }
    }

    if args.hotspots {
        report.limit_hotspots(args.hotspot_limit);
    }

    match args.format {
        Format::Human => print!("{}", report.render_human(args.top)),
        Format::Json => {
            if let Ok(text) = report.to_json() {
                println!("{text}");
            }
        }
    }

    let mut failed = false;

    if let Some(max) = args.max_cc {
        let over = report.above(max);
        if !over.is_empty() {
            eprintln!("plut: {} function(s) exceed --max-cc {}", over.len(), max);
            failed = true;
        }
    }

    if let Some(floor) = args.min_mi {
        let below = report.below(floor.into());
        if !below.is_empty() {
            eprintln!(
                "plut: {} file(s) are below --min-mi {}",
                below.len(),
                floor.as_str()
            );
            failed = true;
        }
    }

    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn measure(project: &Project, report: &mut Report) {
    for file in &project.files {
        if file.kind != FileKind::Luau {
            continue;
        }

        let source = match std::fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                report.skip(&file.relative, format!("read: {error}"));
                continue;
            }
        };

        match ParsedFile::parse(&source) {
            Ok(parsed) => report.add(file, &source, &parsed),
            Err(error) => report.skip(&file.relative, format!("parse: {error}")),
        }
    }
}

fn roots(args: &Args) -> Result<Vec<PathBuf>, Error> {
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths.clone()
    };

    paths
        .into_iter()
        .map(|path| std::fs::canonicalize(&path).map_err(|_| Error::NotFound(path)))
        .collect()
}
