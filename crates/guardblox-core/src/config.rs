use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::Error;

/// Project-level configuration, read from `guardblox.toml` at the project root.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub project: ProjectConfig,
    pub run: RunConfig,
    /// Per-rule switches: `[rules] GB204 = "off"`. A rule not listed uses its default.
    pub rules: BTreeMap<String, String>,
}

/// How the project model is obtained.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProjectConfig {
    /// `auto` generates a sourcemap with Rojo when one is missing (ADR-004).
    /// Any other value is treated as a path relative to the project root.
    pub sourcemap: String,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            sourcemap: "auto".to_owned(),
        }
    }
}

/// What to analyze.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RunConfig {
    /// Glob patterns, relative to the project root, that are never analyzed.
    pub exclude: Vec<String>,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            exclude: vec![
                // Third-party code installed by a package manager. A finding in a
                // dependency is not the project's to fix.
                "**/roblox_packages/**".to_owned(),
                "**/roblox_server_packages/**".to_owned(),
                "**/Packages/**".to_owned(),
                "**/node_modules/**".to_owned(),
                "**/vendor/**".to_owned(),
                // Test code is not shipped with the game. Environment tricks and test
                // vectors live here by design, and flagging them is noise on real
                // projects.
                "**/test/**".to_owned(),
                "**/tests/**".to_owned(),
                "**/spec/**".to_owned(),
                "**/*.spec.luau".to_owned(),
                "**/*.test.luau".to_owned(),
                // Benchmarks and examples are not shipped either.
                "**/benchmark/**".to_owned(),
                "**/benchmarks/**".to_owned(),
                "**/example/**".to_owned(),
                "**/examples/**".to_owned(),
                // Typedefs for the editor, not code that runs.
                "**/*.d.luau".to_owned(),
            ],
        }
    }
}

impl Config {
    /// Load configuration, falling back to defaults when no file exists.
    ///
    /// `explicit` is the `--config` path; otherwise `guardblox.toml` under `root` is used.
    pub fn load(explicit: Option<&Path>, root: &Path) -> Result<Self, Error> {
        let path: PathBuf = explicit.map_or_else(|| root.join("guardblox.toml"), Path::to_path_buf);

        if !path.is_file() {
            return Ok(Self::default());
        }

        let text = std::fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;

        toml::from_str(&text).map_err(|source| Error::ParseToml { path, source })
    }
}
