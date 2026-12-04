//! A temporary project built from the scripts read out of Studio.
//!
//! The analyzer reads sources from disk. Mirroring the place into a temporary directory
//! keeps every rule, including the cross-module ones, on the normal path instead of
//! growing a second in-memory project model.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use guardblox_core::{FileKind, ModelSource, Project, RunContext, SourceFile};

use super::Error;
use super::place::ScriptRef;

/// The place as a project, with its temporary directory kept alive.
pub struct Place {
    pub project: Project,
    _temp: Temp,
}

/// Write the scripts to a temporary tree and map them onto a `Project`.
pub fn build(scripts: Vec<(ScriptRef, String)>) -> Result<Place, Error> {
    let temp = Temp::new()?;
    let mut ordered = scripts;
    ordered.sort_by(|left, right| left.0.path.cmp(&right.0.path));

    let mut files = Vec::with_capacity(ordered.len());
    let mut generated = 0;

    for (index, (script, source)) in ordered.into_iter().enumerate() {
        let instance_path = script.instance_path();
        let relative = PathBuf::from(format!("{instance_path}.luau"));
        let path = temp.0.join(format!("{index:05}.luau"));

        fs::write(&path, source)
            .map_err(|error| Error::Temp(format!("could not write {}: {error}", path.display())))?;

        if guardblox_core::is_generated(&path) {
            generated += 1;
            continue;
        }

        let run_context = context(&script, &instance_path);
        files.push(SourceFile {
            path,
            relative,
            kind: FileKind::Luau,
            instance_path,
            class_name: script.class,
            run_context,
        });
    }

    Ok(Place {
        project: Project {
            root: temp.0.clone(),
            files,
            generated,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Studio,
            notes: vec![
                "analyzed the open Studio place; unsaved editor buffers may differ".to_owned(),
            ],
        },
        _temp: temp,
    })
}

fn context(script: &ScriptRef, instance: &str) -> RunContext {
    match script.run_context.as_deref() {
        Some("Server") => RunContext::Server,
        Some("Client") => RunContext::Client,
        _ => RunContext::resolve(Path::new(&format!("{instance}.luau")), instance),
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);

impl Temp {
    fn new() -> Result<Self, Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| Error::Temp(format!("the system clock is before the epoch: {error}")))?
            .as_nanos();

        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "guardblox-studio-{}-{nanos}-{unique}",
            std::process::id()
        ));

        fs::create_dir_all(&path).map_err(|error| {
            Error::Temp(format!("could not create {}: {error}", path.display()))
        })?;

        Ok(Self(path))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use guardblox_core::RunContext;

    use super::build;
    use crate::studio::place::ScriptRef;

    fn script(path: &str, class: &str, context: Option<&str>) -> ScriptRef {
        ScriptRef {
            path: path.to_owned(),
            parts: path
                .strip_prefix("game.")
                .unwrap_or(path)
                .split('.')
                .map(ToOwned::to_owned)
                .collect(),
            class: class.to_owned(),
            run_context: context.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn a_place_becomes_a_project_with_instance_paths() {
        let place = build(vec![
            (
                script("game.ServerScriptService.Shop", "Script", Some("Server")),
                "local x = 1".to_owned(),
            ),
            (
                script("game.ReplicatedStorage.Util", "ModuleScript", None),
                "return {}".to_owned(),
            ),
        ])
        .expect("place");

        assert_eq!(place.project.files.len(), 2);

        let shop = place
            .project
            .files
            .iter()
            .find(|file| file.instance_path == "ServerScriptService/Shop")
            .expect("shop");
        assert_eq!(shop.run_context, RunContext::Server);
        assert!(shop.path.exists());

        let util = place
            .project
            .files
            .iter()
            .find(|file| file.instance_path == "ReplicatedStorage/Util")
            .expect("util");
        assert_eq!(util.run_context, RunContext::Shared);
    }

    #[test]
    fn a_client_run_context_wins_over_the_service() {
        let place = build(vec![(
            script("game.ServerScriptService.Shop", "Script", Some("Client")),
            "local x = 1".to_owned(),
        )])
        .expect("place");

        assert_eq!(place.project.files[0].run_context, RunContext::Client);
    }

    #[test]
    fn the_temporary_tree_is_removed_with_the_place() {
        let place = build(vec![(
            script("game.ServerScriptService.Shop", "Script", Some("Server")),
            "local x = 1".to_owned(),
        )])
        .expect("place");
        let root = place.project.root.clone();

        assert!(root.exists());
        drop(place);
        assert!(!root.exists());
    }
    #[test]
    fn a_generated_script_is_not_analyzed() {
        let place = build(vec![
            (
                script("game.ServerScriptService.Shop", "Script", Some("Server")),
                "-- File generated by BlinkBlox\n-- This file is not meant to be edited\nreturn {}"
                    .to_owned(),
            ),
            (
                script(
                    "game.ServerScriptService.Handlers",
                    "Script",
                    Some("Server"),
                ),
                "local x = 1".to_owned(),
            ),
        ])
        .expect("place");

        assert_eq!(place.project.files.len(), 1);
        assert_eq!(place.project.generated, 1);
        assert_eq!(
            place.project.files[0].instance_path,
            "ServerScriptService/Handlers"
        );
    }
}
