use std::path::{Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};

use crate::{Config, Error};

/// A source file discovered on disk, before it is mapped onto the project model.
#[derive(Debug, Clone)]
pub struct FileRef {
    pub absolute: PathBuf,
    pub relative: PathBuf,
}

/// Walk a project and return every Luau file that is not excluded.
///
/// Hidden directories are skipped, `.gitignore` is respected, and typedef files
/// (`*.d.luau`) are excluded by default configuration.
pub fn walk(root: &Path, config: &Config) -> Result<Vec<FileRef>, Error> {
    let excludes = build_excludes(&config.run.exclude)?;
    let mut out = Vec::new();

    for entry in ignore::WalkBuilder::new(root).build() {
        let entry = entry.map_err(|source| Error::Walk {
            path: root.to_path_buf(),
            source,
        })?;

        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        let path = entry.path();
        let Ok(relative) = path.strip_prefix(root) else {
            continue;
        };

        if !is_luau(relative) || excludes.is_match(relative) {
            continue;
        }

        out.push(FileRef {
            absolute: path.to_path_buf(),
            relative: relative.to_path_buf(),
        });
    }

    out.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(out)
}

fn build_excludes(patterns: &[String]) -> Result<GlobSet, Error> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|source| Error::Glob {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| Error::Glob {
        pattern: "<set>".to_owned(),
        source,
    })
}

pub(crate) fn is_luau(path: &Path) -> bool {
    let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
        return false;
    };

    if extension != "luau" && extension != "lua" && extension != "blink" {
        return false;
    }

    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    !name.ends_with(".d.luau")
}
