//! A temporary project built from scripts that did not come from a filesystem tree.
//!
//! Studio reads a place through MCP; the place command reads `.rbxl`/`.rbxlx`. Both
//! produce the same shape: an instance path, a class, a source and a run context. Writing
//! the sources to a temporary tree keeps the normal analyzer, including the project-level
//! rules, on one path.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use guardblox_core::{FileKind, ModelSource, Project, RunContext, SourceFile, is_generated};

/// One script extracted from a place or a Studio scan.
pub struct VirtualScript {
    pub instance_path: String,
    pub class: String,
    pub source: String,
    pub run_context: RunContext,
}

/// A virtual project and the temporary directory that backs it.
pub struct Place {
    pub project: Project,
    _temp: Temp,
}

/// Write the scripts to a temporary tree and map them onto a `Project`.
pub fn build(scripts: Vec<VirtualScript>, model: ModelSource) -> std::io::Result<Place> {
    let temp = Temp::new()?;
    let mut ordered = scripts;
    ordered.sort_by(|left, right| left.instance_path.cmp(&right.instance_path));

    let mut files = Vec::with_capacity(ordered.len());
    let mut generated = 0;

    for (index, script) in ordered.into_iter().enumerate() {
        let relative = PathBuf::from(format!("{}.luau", script.instance_path));
        let path = temp.0.join(format!("{index:05}.luau"));

        fs::write(&path, script.source)?;

        if is_generated(&path) {
            generated += 1;
            continue;
        }

        files.push(SourceFile {
            path,
            relative,
            kind: FileKind::Luau,
            instance_path: script.instance_path,
            class_name: script.class,
            run_context: script.run_context,
        });
    }

    Ok(Place {
        project: Project {
            root: temp.0.clone(),
            files,
            generated,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model,
            notes: Vec::new(),
        },
        _temp: temp,
    })
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Temp(PathBuf);

impl Temp {
    fn new() -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(std::io::Error::other)?
            .as_nanos();

        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "guardblox-virtual-{}-{nanos}-{unique}",
            std::process::id()
        ));

        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
