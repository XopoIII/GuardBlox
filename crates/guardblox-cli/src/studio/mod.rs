//! `guardblox studio`: analyze the scripts in an open Roblox Studio place.
//!
//! Roblox Studio ships an MCP server that exposes the open place. This command is a
//! client of that server: it reads the scripts, builds a temporary project with their
//! instance paths, and runs the same analyzer the command line runs on a Rojo tree.
//!
//! There is no plugin and no local HTTP server. Studio owns the bridge; `GuardBlox` asks it
//! for the place through the protocol the editor already supports.

mod client;
mod place;
mod project;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Args as ClapArgs;
use guardblox_core::Config;
use guardblox_report::Tally;

use crate::analyze;
use client::Client;

/// Arguments for `guardblox studio`.
#[derive(Debug, ClapArgs)]
pub struct Args {
    /// Path to the Roblox Studio MCP server.
    #[arg(long, value_name = "FILE")]
    pub server: Option<PathBuf>,

    /// Studio instance id, when more than one instance is connected.
    #[arg(long, value_name = "ID")]
    pub studio_id: Option<String>,

    /// Configuration file instead of `guardblox.toml` in the current directory.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Turn every rule on, including the opt-in rules.
    #[arg(long)]
    pub all_rules: bool,

    /// Only analyze scripts whose instance path matches this glob. Repeatable.
    #[arg(long, value_name = "GLOB")]
    pub filter: Vec<String>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = crate::OutputFormat::Human)]
    pub format: crate::OutputFormat,

    /// Severity at which findings fail the run.
    #[arg(long, value_enum, default_value_t = crate::Level::Warning)]
    pub deny: crate::Level,

    /// Seconds to wait for one Studio MCP response.
    #[arg(long, default_value_t = 60, value_name = "SECONDS")]
    pub timeout: u64,
}

/// What can go wrong while talking to Studio.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not start the Roblox Studio MCP server at {path}: {source}")]
    Spawn {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("could not find the Roblox Studio MCP server; pass --server or install Roblox Studio")]
    ServerNotFound,

    #[error("the Studio MCP server did not answer {0}; it may be waiting for Studio")]
    Timeout(String),

    #[error("the Studio MCP server closed the connection")]
    Disconnected,

    #[error("invalid response from the Studio MCP server: {0}")]
    Protocol(String),

    #[error("Studio MCP request failed: {0}")]
    Tool(String),

    #[error("no Studio instance is connected; open a place and enable Studio as MCP server")]
    NoStudio,

    #[error("Studio instance '{0}' was not found")]
    UnknownStudio(String),

    #[error("several Studio instances are connected; pass --studio-id: {0}")]
    SeveralStudios(String),

    #[error("the Studio MCP server does not expose {0}")]
    MissingTool(String),

    #[error(
        "no tools are available; open Roblox Studio and enable Studio as MCP server \
         (Assistant -> ... -> Manage MCP Servers)"
    )]
    NoTools,

    #[error("could not write the Studio project: {0}")]
    Temp(String),

    #[error("invalid --filter pattern '{pattern}': {reason}")]
    Filter { pattern: String, reason: String },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Core(#[from] guardblox_core::Error),
}

/// Run `guardblox studio`.
pub fn run(args: &Args) -> Result<ExitCode, Error> {
    let started = Instant::now();
    let server = args.server.clone().map_or_else(default_server, Ok)?;
    let mut client = Client::spawn(&server, Duration::from_secs(args.timeout.max(1)))?;

    client.initialize(env!("CARGO_PKG_VERSION"))?;
    let tools = client.tools_with_retry(6)?;
    ensure_tools(&tools)?;

    let studios = place::studios(&mut client)?;
    let studio = place::select(studios, args.studio_id.as_deref())?;
    eprintln!("guardblox: studio: connected to {}", studio.describe());

    let has_state = tools.iter().any(|tool| {
        tool.get("name").and_then(serde_json::Value::as_str) == Some("get_studio_state")
    });
    let state = place::state(&mut client, &studio, has_state)?;
    if state.datamodel != place::Datamodel::Edit {
        eprintln!(
            "guardblox: studio: Studio is in {} mode; analyzing the {} datamodel, so \
             client-only scripts may be missing",
            state.mode.as_deref().unwrap_or("play"),
            state.datamodel.as_str()
        );
    }

    let mut scripts = place::enumerate(&mut client, &studio, state.datamodel)?;

    // In play mode the server datamodel misses client-only scripts. The client
    // datamodel has runtime copies of the shared ones; merge by path.
    if state.datamodel == place::Datamodel::Server {
        match place::enumerate(&mut client, &studio, place::Datamodel::Client) {
            Ok(client) => {
                scripts.extend(client);
                scripts.sort_by(|left, right| left.path.cmp(&right.path));
                scripts.dedup_by(|left, right| left.path == right.path);
            }
            Err(error) => {
                eprintln!("guardblox: studio: client datamodel not scanned: {error}");
            }
        }
    }

    let discovered = scripts.len();
    let scripts = filter_scripts(scripts, &args.filter)?;
    if scripts.len() != discovered {
        eprintln!(
            "guardblox: studio: {} of {} scripts match --filter",
            scripts.len(),
            discovered
        );
    }
    if scripts.is_empty() {
        eprintln!("guardblox: studio: the place has no Lua source containers");
    }

    let mut sources = Vec::with_capacity(scripts.len());
    let mut failures = Vec::new();

    for (index, script) in scripts.iter().enumerate() {
        match place::read(&mut client, &studio, script, state.datamodel) {
            Ok(source) => sources.push((script.clone(), source)),
            Err(Error::Tool(message)) => failures.push((script.path.clone(), message)),
            Err(error) => return Err(error),
        }

        if (index + 1) % 50 == 0 {
            eprintln!(
                "guardblox: studio: read {}/{} scripts",
                index + 1,
                scripts.len()
            );
        }
    }

    // The proxy is only needed while reading; release it before the analysis.
    drop(client);

    let place = project::build(sources)?;
    let cwd = std::env::current_dir()?;
    let config = Config::load(args.config.as_deref(), &cwd)?;
    let switches = crate::switches_with(&config, args.all_rules);
    let rules = guardblox_rules::enabled(&switches);
    let findings = analyze::project(&place.project, &rules, &switches);

    let files = place.project.files.len();
    let tally = Tally::new(files, &findings);

    if args.format == crate::OutputFormat::Json {
        let extra = serde_json::json!({
            "studio": metadata(
                &studio,
                &state,
                discovered,
                place.project.generated,
                failures.len(),
            )
        });

        if let Ok(text) = guardblox_report::json::render_with(files, &findings, extra) {
            println!("{text}");
        }
    } else {
        crate::emit(
            args.format.into(),
            files,
            &findings,
            &tally,
            started.elapsed(),
        );
    }

    report_failures(&failures, discovered);

    if tally.at_least(args.deny.into()) > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn ensure_tools(tools: &[serde_json::Value]) -> Result<(), Error> {
    for required in ["list_roblox_studios", "execute_luau", "script_read"] {
        let present = tools
            .iter()
            .any(|tool| tool.get("name").and_then(serde_json::Value::as_str) == Some(required));

        if !present {
            return Err(Error::MissingTool(required.to_owned()));
        }
    }

    Ok(())
}

fn metadata(
    studio: &place::Studio,
    state: &place::PlaceState,
    discovered: usize,
    generated: usize,
    unreadable: usize,
) -> serde_json::Value {
    serde_json::json!({
        "id": studio.id,
        "name": studio.name,
        "place": studio.place,
        "mode": state.mode,
        "datamodel": state.datamodel.as_str(),
        "discovered": discovered,
        "generated": generated,
        "unreadable": unreadable,
    })
}

fn filter_scripts(
    scripts: Vec<place::ScriptRef>,
    patterns: &[String],
) -> Result<Vec<place::ScriptRef>, Error> {
    if patterns.is_empty() {
        return Ok(scripts);
    }

    let mut builder = globset::GlobSetBuilder::new();
    for pattern in patterns {
        let glob = globset::Glob::new(pattern).map_err(|error| Error::Filter {
            pattern: pattern.clone(),
            reason: error.to_string(),
        })?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|error| Error::Filter {
        pattern: patterns.join(", "),
        reason: error.to_string(),
    })?;

    Ok(scripts
        .into_iter()
        .filter(|script| {
            let instance = script.instance_path();
            set.is_match(&instance) || set.is_match(&script.path)
        })
        .collect())
}

fn report_failures(failures: &[(String, String)], discovered: usize) {
    if failures.is_empty() {
        return;
    }

    eprintln!(
        "guardblox: studio: {} of {} scripts could not be read",
        failures.len(),
        discovered
    );

    for (path, message) in failures {
        eprintln!("guardblox: studio: {path}: {message}");
    }
}

fn default_server() -> Result<PathBuf, Error> {
    if let Some(path) = std::env::var_os("GUARDBLOX_STUDIO_MCP").map(PathBuf::from)
        && path.is_file()
    {
        return Ok(path);
    }

    #[cfg(target_os = "macos")]
    {
        let path = PathBuf::from("/Applications/RobloxStudio.app/Contents/MacOS/StudioMCP");
        if path.is_file() {
            return Ok(path);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let path = PathBuf::from(local).join("Roblox").join("mcp.bat");
            if path.is_file() {
                return Ok(path);
            }
        }
    }

    Err(Error::ServerNotFound)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::place::ScriptRef;
    use super::{Error, ensure_tools, filter_scripts};

    #[test]
    fn the_required_tools_must_be_present() {
        let tools = vec![
            json!({ "name": "list_roblox_studios" }),
            json!({ "name": "execute_luau" }),
            json!({ "name": "script_read" }),
        ];

        assert!(ensure_tools(&tools).is_ok());
    }

    #[test]
    fn a_missing_tool_names_the_tool() {
        let tools = vec![json!({ "name": "execute_luau" })];
        let error = ensure_tools(&tools).expect_err("missing tool");

        assert!(matches!(error, Error::MissingTool(name) if name == "list_roblox_studios"));
    }
    #[test]
    fn a_filter_matches_an_instance_path() {
        let scripts = vec![
            ScriptRef {
                path: "game.ServerScriptService.Shop".to_owned(),
                parts: vec!["ServerScriptService".to_owned(), "Shop".to_owned()],
                class: "Script".to_owned(),
                run_context: Some("Server".to_owned()),
            },
            ScriptRef {
                path: "game.ReplicatedStorage.Util".to_owned(),
                parts: vec!["ReplicatedStorage".to_owned(), "Util".to_owned()],
                class: "ModuleScript".to_owned(),
                run_context: None,
            },
        ];

        let filtered =
            filter_scripts(scripts, &["ServerScriptService/**".to_owned()]).expect("filter");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].instance_path(), "ServerScriptService/Shop");
    }

    #[test]
    fn an_invalid_filter_is_reported() {
        let error = filter_scripts(Vec::new(), &["[".to_owned()]).expect_err("invalid");
        assert!(matches!(error, Error::Filter { .. }));
    }
}
