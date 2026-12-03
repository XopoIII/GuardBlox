use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::sourcemap::{self, Instance};
use crate::{generated, index, project_file, Config, Error, RunContext};

/// A package manager dependency, used by the ecosystem rules.
#[derive(Debug, Clone)]
pub struct Dependency {
    pub name: String,
    pub version: Option<String>,
}

/// A Luau file, mapped onto the project model.
#[derive(Debug, Clone)]
pub struct SourceFile {
    pub path: PathBuf,
    pub relative: PathBuf,
    /// Instance path in the sourcemap, such as `ServerScriptService/Admin`.
    pub instance_path: String,
    pub class_name: String,
    pub run_context: RunContext,
}

/// Where the project model came from. Printed under `--verbose` so a wrong context is
/// diagnosable in one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelSource {
    Given(PathBuf),
    Existing(PathBuf),
    Generated(PathBuf),
    ProjectFile(PathBuf),
    Suffixes,
}

impl ModelSource {
    /// A human-readable description for `--verbose`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Given(path) => format!("given ({})", path.display()),
            Self::Existing(path) => format!("existing ({})", path.display()),
            Self::Generated(path) => format!("generated with rojo ({})", path.display()),
            Self::ProjectFile(path) => format!("project file ({})", path.display()),
            Self::Suffixes => "filename suffixes only".to_owned(),
        }
    }
}

/// A Rojo project, indexed and ready for rules.
#[derive(Debug)]
pub struct Project {
    pub root: PathBuf,
    pub files: Vec<SourceFile>,
    /// Files skipped because they declare themselves generated.
    pub generated: usize,
    pub dependencies: Vec<Dependency>,
    pub model: ModelSource,
    /// Non-fatal problems worth telling the user about, such as a failed `rojo sourcemap`.
    pub notes: Vec<String>,
}

impl Project {
    /// Load a project: acquire the model, walk the tree, resolve run context.
    pub fn load(
        root: &Path,
        config: &Config,
        explicit_sourcemap: Option<&Path>,
        generate: bool,
    ) -> Result<Self, Error> {
        let project_file = find_project_file(root);
        let mut notes = Vec::new();
        let (instances, model) = load_model(
            root,
            config,
            explicit_sourcemap,
            generate,
            project_file.as_deref(),
            &mut notes,
        )?;

        let mut by_file: HashMap<PathBuf, (String, String)> = HashMap::new();
        for instance in &instances {
            for file in &instance.file_paths {
                by_file
                    .entry(normalize(file))
                    .or_insert_with(|| (instance.path.clone(), instance.class_name.clone()));
            }
        }

        let discovered = index::walk(root, config)?;
        let mut files = Vec::with_capacity(discovered.len());

        for file in discovered {
            let key = normalize(&file.relative);
            let (instance_path, class_name) = by_file.get(&key).cloned().unwrap_or_default();
            let run_context = RunContext::resolve(&file.relative, &instance_path);

            files.push(SourceFile {
                path: file.absolute,
                relative: file.relative,
                instance_path,
                class_name,
                run_context,
            });
        }

        let unknown = files
            .iter()
            .filter(|file| file.run_context == RunContext::Unknown)
            .count();
        if unknown * 2 > files.len() {
            notes.push(format!(
                "{unknown} of {} files have no run context; check the Rojo project file or pass --sourcemap",
                files.len()
            ));
        }

        let (generated, files): (Vec<_>, Vec<_>) = files
            .into_iter()
            .partition(|file| generated::is_generated(&file.path));
        if !generated.is_empty() {
            notes.push(format!(
                "{} generated files were not analyzed",
                generated.len()
            ));
        }

        Ok(Self {
            root: root.to_path_buf(),
            files,
            generated: generated.len(),
            dependencies: read_dependencies(root, &mut notes),
            model,
            notes,
        })
    }

    /// Count files per run context, in the order server, client, shared, unknown.
    #[must_use]
    pub fn context_counts(&self) -> [usize; 4] {
        let mut counts = [0; 4];
        for file in &self.files {
            let index = match file.run_context {
                RunContext::Server => 0,
                RunContext::Client => 1,
                RunContext::Shared => 2,
                RunContext::Unknown => 3,
            };
            counts[index] += 1;
        }
        counts
    }
}

fn load_model(
    root: &Path,
    config: &Config,
    explicit_sourcemap: Option<&Path>,
    generate: bool,
    project_file: Option<&Path>,
    notes: &mut Vec<String>,
) -> Result<(Vec<Instance>, ModelSource), Error> {
    if let Some(path) = explicit_sourcemap {
        return Ok((
            sourcemap::load(path)?,
            ModelSource::Given(path.to_path_buf()),
        ));
    }

    if config.project.sourcemap != "auto" {
        let path = root.join(&config.project.sourcemap);
        return Ok((sourcemap::load(&path)?, ModelSource::Given(path)));
    }

    // Generation comes before a checked-in `sourcemap.json`: that file is frequently stale
    // or built from a different project file in the same repository, and trusting it maps
    // files to the wrong instances.
    if generate {
        if let Some(project) = project_file {
            match generate_sourcemap(root, project) {
                Ok(path) => return Ok((sourcemap::load(&path)?, ModelSource::Generated(path))),
                Err(error) => {
                    notes.push(format!("rojo sourcemap failed, falling back: {error}"));
                }
            }
        }
    }

    let existing = root.join("sourcemap.json");
    if existing.is_file() {
        return Ok((sourcemap::load(&existing)?, ModelSource::Existing(existing)));
    }

    if let Some(project) = project_file {
        return Ok((
            project_file::instances(project)?,
            ModelSource::ProjectFile(project.to_path_buf()),
        ));
    }

    Ok((Vec::new(), ModelSource::Suffixes))
}

/// Find the Rojo project file: `default.project.json` first, then any `*.project.json`.
#[must_use]
pub fn find_project_file(root: &Path) -> Option<PathBuf> {
    let default = root.join("default.project.json");
    if default.is_file() {
        return Some(default);
    }

    let entries = std::fs::read_dir(root).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".project.json"))
        })
        .collect();

    candidates.sort();
    candidates.into_iter().next()
}

fn generate_sourcemap(root: &Path, project: &Path) -> Result<PathBuf, Error> {
    let cache = root.join(".guardblox");
    std::fs::create_dir_all(&cache).map_err(|source| Error::Write {
        path: cache.clone(),
        source,
    })?;

    let output = cache.join("sourcemap.json");
    let result = Command::new("rojo")
        .arg("sourcemap")
        .arg(project)
        .arg("--output")
        .arg(&output)
        .current_dir(root)
        .output()
        .map_err(Error::Rojo)?;

    if !result.status.success() {
        return Err(Error::RojoFailed {
            code: result.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&result.stderr).trim().to_owned(),
        });
    }

    Ok(output)
}

fn normalize(path: &Path) -> PathBuf {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect()
}

fn read_dependencies(root: &Path, notes: &mut Vec<String>) -> Vec<Dependency> {
    let mut out = Vec::new();

    for manifest in ["pesde.toml", "wally.toml"] {
        let path = root.join(manifest);
        if !path.is_file() {
            continue;
        }

        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                notes.push(format!("{manifest} could not be read: {error}"));
                continue;
            }
        };

        let value: toml::Value = match toml::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                notes.push(format!("{manifest} could not be parsed: {error}"));
                continue;
            }
        };

        let Some(dependencies) = value.get("dependencies").and_then(toml::Value::as_table) else {
            continue;
        };

        for (name, entry) in dependencies {
            // pesde maps an alias to a package: `KeepBlox = { name = "xopoiii/keepblox" }`.
            let package = entry
                .get("name")
                .and_then(toml::Value::as_str)
                .map_or_else(|| name.clone(), ToOwned::to_owned);

            let version = entry.as_str().map(ToOwned::to_owned).or_else(|| {
                entry
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .map(ToOwned::to_owned)
            });

            out.push(Dependency {
                name: package,
                version,
            });
        }
    }

    out.sort_by(|left, right| left.name.cmp(&right.name));
    out.dedup_by(|left, right| left.name == right.name);
    out
}
