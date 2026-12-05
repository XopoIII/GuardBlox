//! `plut place`: analyze the scripts inside a `.rbxl`, `.rbxlx`, `.rbxm` or `.rbxmx`
//! file without opening Studio.
//!
//! The place is read with the `rbx-dom` family, which implements the binary and XML
//! formats. Every script with a `Source` property is mirrored into a temporary project and
//! analysed by the normal pipeline. A script without `Source` cannot be analyzed; the
//! command reports how many were skipped instead of pretending the file was clean.

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use plut_core::{Config, ModelSource, RunContext};
use plut_report::Tally;
use rbx_dom_weak::types::Variant;
use rbx_dom_weak::{WeakDom, ustr};

use crate::analyze;
use crate::virtual_project::{self, VirtualScript};

/// Arguments for `plut place`.
#[derive(Debug, ClapArgs)]
pub struct Args {
    /// Place or model file: `.rbxl`, `.rbxlx`, `.rbxm` or `.rbxmx`.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = crate::OutputFormat::Human)]
    pub format: crate::OutputFormat,

    /// Severity at which findings fail the run.
    #[arg(long, value_enum, default_value_t = crate::Level::Warning)]
    pub deny: crate::Level,

    /// Configuration file instead of `plut.toml` next to the place.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Turn every rule on, including the opt-in rules.
    #[arg(long)]
    pub all_rules: bool,

    /// Write the extracted scripts to this directory for inspection.
    #[arg(long, value_name = "DIR")]
    pub dump: Option<PathBuf>,
}

/// Scripts that were found but not analyzed, and why.
#[derive(Debug, Default, Clone, Copy)]
pub struct Skipped {
    pub without_source: usize,
    pub disabled: usize,
}

/// What can go wrong while reading a place.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("could not parse {path}: {message}")]
    Parse { path: PathBuf, message: String },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Core(#[from] plut_core::Error),
}

/// Run `plut place`.
pub fn run(args: &Args) -> Result<ExitCode, Error> {
    let started = std::time::Instant::now();
    let (scripts, skipped) = read(&args.file)?;

    if scripts.is_empty() {
        eprintln!(
            "plut: place: no scripts with a Source property in {}",
            args.file.display()
        );
    }
    if skipped.without_source > 0 {
        eprintln!(
            "plut: place: {} script(s) have no Source and were not analyzed",
            skipped.without_source
        );
    }
    if skipped.disabled > 0 {
        eprintln!(
            "plut: place: {} disabled script(s) were not analyzed",
            skipped.disabled
        );
    }

    if let Some(directory) = &args.dump {
        dump(&scripts, directory)?;
        eprintln!(
            "plut: place: wrote {} scripts to {}",
            scripts.len(),
            directory.display()
        );
    }

    let total = scripts.len();
    let place = virtual_project::build(scripts, ModelSource::Place)?;
    if place.project.generated > 0 {
        eprintln!(
            "plut: place: {} generated scripts were not analyzed",
            place.project.generated
        );
    }

    let root = args.file.parent().unwrap_or_else(|| Path::new("."));
    let config = Config::load(args.config.as_deref(), root)?;
    let switches = crate::switches::switches_with(&config, args.all_rules);
    let rules = plut_rules::enabled_for(&switches, plut_rules::TargetMask::ROBLOX);
    let findings = analyze::project(
        &place.project,
        &rules,
        &switches,
        &config,
        plut_rules::TargetMask::ROBLOX,
    );

    let files = place.project.files.len();
    let tally = Tally::new(files, &findings);
    crate::emit(
        args.format.into(),
        files,
        &findings,
        &tally,
        started.elapsed(),
    );

    if files + skipped.without_source + skipped.disabled < total {
        eprintln!(
            "plut: place: {total} scripts discovered, {files} analyzed, \
             {} generated, {} disabled, {} without Source",
            place.project.generated, skipped.disabled, skipped.without_source
        );
    }

    if tally.at_least(args.deny.into()) > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Read every script with a `Source` property from a place or model file.
pub fn read(path: &Path) -> Result<(Vec<VirtualScript>, Skipped), Error> {
    let file = File::open(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);

    let dom = match extension(path).as_str() {
        "rbxlx" | "rbxmx" => {
            rbx_xml::from_reader_default(reader).map_err(|error| Error::Parse {
                path: path.to_path_buf(),
                message: error.to_string(),
            })?
        }
        _ => rbx_binary::from_reader(reader).map_err(|error| Error::Parse {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?,
    };

    let mut scripts = Vec::new();
    let mut skipped = Skipped::default();

    for &child in dom.root().children() {
        walk(&dom, child, &mut Vec::new(), &mut scripts, &mut skipped);
    }

    Ok((scripts, skipped))
}

fn walk(
    dom: &WeakDom,
    reference: rbx_dom_weak::types::Ref,
    path: &mut Vec<String>,
    scripts: &mut Vec<VirtualScript>,
    skipped: &mut Skipped,
) {
    let Some(instance) = dom.get_by_ref(reference) else {
        return;
    };

    // rbx-dom wraps the file's DataModel in its own DataModel. Drop the wrapper so the
    // instance paths start at the service, not at a second "Place" node.
    if instance.class.as_str() == "DataModel" && path.is_empty() {
        for &child in instance.children() {
            walk(dom, child, path, scripts, skipped);
        }
        return;
    }

    let name = instance.name.as_str().to_owned();
    if path.is_empty()
        && matches!(
            name.as_str(),
            "CoreGui" | "CorePackages" | "Chat" | "RobloxReplicatedStorage"
        )
    {
        return;
    }

    path.push(name);
    let instance_path = path.join("/");
    let class = instance.class.as_str().to_owned();

    if matches!(class.as_str(), "Script" | "LocalScript" | "ModuleScript") {
        if disabled(instance) {
            skipped.disabled += 1;
            return;
        }

        match instance.properties.get(&ustr("Source")) {
            Some(Variant::String(source)) => {
                let run_context = run_context(instance, &class, &instance_path);

                scripts.push(VirtualScript {
                    instance_path,
                    class,
                    source: source.clone(),
                    run_context,
                });
            }
            _ => skipped.without_source += 1,
        }
    }

    for &child in instance.children() {
        walk(dom, child, path, scripts, skipped);
    }

    path.pop();
}

fn dump(scripts: &[VirtualScript], directory: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(directory)?;

    for (index, script) in scripts.iter().enumerate() {
        let name = script.instance_path.replace('/', "__");
        let path = directory.join(format!("{index:03}_{name}.luau"));
        std::fs::write(&path, &script.source)?;
    }

    Ok(())
}

/// The context a script runs in. `Script` carries a serialized `RunContext` property in
/// modern places; when it is absent or `Legacy`, the container decides, exactly as it
/// does for a file in a Rojo tree.
fn run_context(instance: &rbx_dom_weak::Instance, class: &str, instance_path: &str) -> RunContext {
    if class == "LocalScript" {
        return RunContext::Client;
    }

    if class == "Script"
        && let Some(Variant::Enum(value)) = instance.properties.get(&ustr("RunContext"))
    {
        match value.to_u32() {
            // RunContext: Legacy = 0, Server = 1, Client = 2, Plugin = 3.
            1 => return RunContext::Server,
            2 => return RunContext::Client,
            // A plugin script does not run in a live place, so no live-place rule applies.
            3 => return RunContext::Unknown,
            _ => {}
        }
    }

    RunContext::resolve(Path::new(&format!("{instance_path}.luau")), instance_path)
}

fn disabled(instance: &rbx_dom_weak::Instance) -> bool {
    matches!(
        instance.properties.get(&ustr("Disabled")),
        Some(Variant::Bool(true))
    )
}

fn extension(path: &Path) -> String {
    path.extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {

    use plut_core::RunContext;

    use super::read;

    const PLACE: &str = r#"<roblox version="4">
  <Item class="DataModel" referent="RBX0">
    <Properties><string name="Name">Place</string></Properties>
    <Item class="ServerScriptService" referent="RBX1">
      <Properties><string name="Name">ServerScriptService</string></Properties>
      <Item class="Script" referent="RBX2">
        <Properties>
          <string name="Name">Shop</string>
          <ProtectedString name="Source"><![CDATA[Remote.OnServerEvent:Connect(function(player, amount)
	player.leaderstats.Coins.Value += amount
end)]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
    <Item class="ReplicatedStorage" referent="RBX3">
      <Properties><string name="Name">ReplicatedStorage</string></Properties>
      <Item class="ModuleScript" referent="RBX4">
        <Properties>
          <string name="Name">Util</string>
          <ProtectedString name="Source"><![CDATA[return {}]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
  </Item>
</roblox>"#;

    #[test]
    fn reads_scripts_with_their_instance_paths() {
        let path = std::env::temp_dir().join(format!(
            "plut-place-{}-{}.rbxlx",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::write(&path, PLACE).expect("fixture");

        let (scripts, skipped) = read(&path).expect("place");
        assert_eq!(skipped.without_source, 0);
        assert_eq!(skipped.disabled, 0);
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0].instance_path, "ServerScriptService/Shop");
        assert_eq!(scripts[0].run_context, RunContext::Server);
        assert_eq!(scripts[1].instance_path, "ReplicatedStorage/Util");
        assert_eq!(scripts[1].run_context, RunContext::Shared);

        let _ = std::fs::remove_file(path);
    }

    const CONTEXTS: &str = r#"<roblox version="4">
  <Item class="DataModel" referent="RBX0">
    <Properties><string name="Name">Place</string></Properties>
    <Item class="ReplicatedStorage" referent="RBX1">
      <Properties><string name="Name">ReplicatedStorage</string></Properties>
      <Item class="Script" referent="RBX2">
        <Properties>
          <string name="Name">ClientScript</string>
          <token name="RunContext">2</token>
          <ProtectedString name="Source"><![CDATA[print("client")]]></ProtectedString>
        </Properties>
      </Item>
      <Item class="Script" referent="RBX3">
        <Properties>
          <string name="Name">LegacyScript</string>
          <ProtectedString name="Source"><![CDATA[print("legacy")]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
    <Item class="ServerScriptService" referent="RBX4">
      <Properties><string name="Name">ServerScriptService</string></Properties>
      <Item class="Script" referent="RBX5">
        <Properties>
          <string name="Name">ServerScript</string>
          <token name="RunContext">1</token>
          <ProtectedString name="Source"><![CDATA[print("server")]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
  </Item>
</roblox>"#;

    fn read_fixture(contents: &str) -> Vec<super::VirtualScript> {
        let path = std::env::temp_dir().join(format!(
            "plut-place-{}-{}.rbxlx",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::write(&path, contents).expect("fixture");

        let (scripts, _) = read(&path).expect("place");
        let _ = std::fs::remove_file(path);
        scripts
    }

    #[test]
    fn reads_the_run_context_enum_and_falls_back_to_the_container() {
        let scripts = read_fixture(CONTEXTS);
        let context = |name: &str| {
            scripts
                .iter()
                .find(|script| script.instance_path.ends_with(name))
                .map(|script| script.run_context)
                .expect("script")
        };

        assert_eq!(context("ClientScript"), RunContext::Client);
        assert_eq!(context("ServerScript"), RunContext::Server);
        // A legacy Script inherits its container: ReplicatedStorage is shared.
        assert_eq!(context("LegacyScript"), RunContext::Shared);
    }
}
