//! Resolving the argument of `require(...)` to a file in the project.
//!
//! Two models are tried in order. The instance path (`script.Parent.Purchases` mapped onto
//! `ServerScriptService/Economy/Purchases`) is the sourcemap's answer and is exact when it
//! exists. The filesystem path is the fallback for a project with no sourcemap: `script`
//! becomes the file itself, `.Parent` walks up a directory, and the result is tried with
//! the Luau extensions.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use guardblox_core::{Alias, Project, SourceFile};
use guardblox_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;

/// The services that can appear as a global in a `require` path.
const SERVICES: &[&str] = &[
    "AssetService",
    "BadgeService",
    "Chat",
    "CollectionService",
    "ContentProvider",
    "ContextActionService",
    "DataStoreService",
    "Debris",
    "GroupService",
    "GuiService",
    "HapticService",
    "HttpService",
    "InsertService",
    "Lighting",
    "LocalizationService",
    "MarketplaceService",
    "MemoryStoreService",
    "MessagingService",
    "PathfindingService",
    "PhysicsService",
    "Players",
    "PolicyService",
    "ProximityPromptService",
    "ReplicatedFirst",
    "ReplicatedStorage",
    "RunService",
    "ServerScriptService",
    "ServerStorage",
    "SoundService",
    "StarterGui",
    "StarterPack",
    "StarterPlayer",
    "TeleportService",
    "TestService",
    "TextChatService",
    "Teams",
    "TweenService",
    "UserInputService",
    "VRService",
    "Workspace",
];

/// Every way a `require` argument can name a file.
pub(crate) struct Index<'a> {
    by_instance: HashMap<String, usize>,
    by_relative: HashMap<PathBuf, usize>,
    by_absolute: HashMap<PathBuf, usize>,
    aliases: &'a [Alias],
    root: &'a Path,
    files: &'a [&'a SourceFile],
}

impl<'a> Index<'a> {
    /// Index the project's files for `require` lookup.
    pub(crate) fn build(project: &'a Project, files: &'a [&'a SourceFile]) -> Self {
        let mut by_instance = HashMap::new();
        let mut by_relative = HashMap::new();
        let mut by_absolute = HashMap::new();

        for (position, file) in files.iter().enumerate() {
            if !file.instance_path.is_empty() {
                by_instance
                    .entry(file.instance_path.trim_matches('/').to_owned())
                    .or_insert(position);
            }
            by_relative
                .entry(normalize(&file.relative))
                .or_insert(position);
            by_absolute.entry(normalize(&file.path)).or_insert(position);
        }

        Self {
            by_instance,
            by_relative,
            by_absolute,
            aliases: &project.aliases,
            root: &project.root,
            files,
        }
    }

    /// Resolve a `require` argument in the range `from..=to` of the calling file.
    pub(crate) fn resolve(
        &self,
        current: usize,
        tokens: &Significant<'_>,
        from: usize,
        to: usize,
    ) -> Option<usize> {
        if from > to {
            return None;
        }

        if tokens.string_literal(from) && from == to {
            return self.resolve_text(current, tokens.string_literal_text(from)?);
        }

        if let Some(instance) = instance_path(tokens, from, to, &self.files[current].instance_path)
            && let Some(position) = self.by_instance.get(&instance)
        {
            return Some(*position);
        }

        self.resolve_relative(tokens, from, to, current)
    }

    /// A string argument: an alias, a service path, or a path next to the file.
    fn resolve_text(&self, current: usize, text: &str) -> Option<usize> {
        if let Some(text) = text.strip_prefix('@') {
            let (name, rest) = text.split_once('/').unwrap_or((text, ""));
            let alias = self.aliases.iter().find(|alias| alias.name == name)?;
            return self.find_absolute(&alias.path.join(rest));
        }

        // `"ReplicatedStorage.Shared.Foo"` names an instance, not a relative path.
        let dotted = text.split('.').collect::<Vec<_>>();
        if dotted.len() > 1 && SERVICES.contains(&dotted[0]) {
            return self.by_instance.get(&dotted.join("/")).copied();
        }

        let base = self.files[current].relative.parent()?;
        let next = base.join(text);
        if let Some(position) = self
            .by_relative
            .get(&normalize(&next))
            .copied()
            .or_else(|| self.find_relative(&next))
        {
            return Some(position);
        }

        let rooted = self.root.join(text);
        self.by_relative
            .get(&normalize(&rooted))
            .copied()
            .or_else(|| self.find_relative(&rooted))
    }

    /// `script.Parent.Foo` walked as a filesystem path.
    fn resolve_relative(
        &self,
        tokens: &Significant<'_>,
        from: usize,
        to: usize,
        current: usize,
    ) -> Option<usize> {
        if !tokens.identifier(from, "script") {
            return None;
        }

        let file = &self.files[current];
        let relative = file.relative.as_path();
        let mut path = if is_init(relative) {
            relative.parent()?.to_path_buf()
        } else {
            relative.parent()?.join(relative.file_stem()?)
        };

        let mut cursor = from + 1;
        while cursor <= to {
            if !tokens.symbol(cursor, Symbol::Dot) {
                return None;
            }
            let child = tokens.identifier_at(cursor + 1)?;
            if child == "Parent" {
                path.pop();
            } else {
                path.push(child);
            }
            cursor += 2;
        }

        self.by_relative
            .get(&normalize(&path))
            .copied()
            .or_else(|| self.find_relative(&path))
    }

    fn find_relative(&self, base: &Path) -> Option<usize> {
        for candidate in candidates(base) {
            if let Some(position) = self.by_relative.get(&normalize(&candidate)) {
                return Some(*position);
            }
        }
        None
    }

    fn find_absolute(&self, base: &Path) -> Option<usize> {
        for candidate in candidates(base) {
            if let Some(position) = self.by_absolute.get(&normalize(&candidate)) {
                return Some(*position);
            }
        }
        None
    }
}

/// The instance path of a `script.Parent.Foo` / `ReplicatedStorage.Foo` expression.
fn instance_path(
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    current: &str,
) -> Option<String> {
    let mut cursor = from;
    let first = tokens.identifier_at(cursor)?;

    let mut base = if first == "script" {
        if current.is_empty() {
            return None;
        }
        cursor += 1;
        current.trim_matches('/').to_owned()
    } else if first == "game" {
        cursor += 1;
        if tokens.symbol(cursor, Symbol::Colon)
            && tokens.identifier(cursor + 1, "GetService")
            && tokens.symbol(cursor + 2, Symbol::LeftParen)
        {
            let service = tokens.string_literal_text(cursor + 3)?;
            cursor += 4;
            if !tokens.symbol(cursor, Symbol::RightParen) {
                return None;
            }
            cursor += 1;
            service.to_owned()
        } else if tokens.symbol(cursor, Symbol::Dot) {
            let service = tokens.identifier_at(cursor + 1)?;
            cursor += 2;
            service.to_owned()
        } else {
            return None;
        }
    } else if SERVICES.contains(&first) {
        cursor += 1;
        first.to_owned()
    } else {
        // `local RS = game:GetService("ReplicatedStorage")` then `require(RS.util)`.
        let service = local_service(tokens, first, from)?;
        cursor += 1;
        service
    };

    while cursor <= to {
        if !tokens.symbol(cursor, Symbol::Dot) {
            return None;
        }
        let child = tokens.identifier_at(cursor + 1)?;
        if child == "Parent" {
            base = parent_of(&base)?;
        } else {
            base.push('/');
            base.push_str(child);
        }
        cursor += 2;
    }

    Some(base)
}

fn parent_of(path: &str) -> Option<String> {
    let (parent, _) = path.rsplit_once('/')?;
    Some(parent.to_owned())
}

fn is_init(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("init.luau" | "init.lua")
    )
}

/// The files a `require` path can mean: the path itself with a Luau extension, or the
/// `init` file of a folder.
fn candidates(base: &Path) -> [PathBuf; 4] {
    [
        base.with_extension("luau"),
        base.with_extension("lua"),
        base.join("init.luau"),
        base.join("init.lua"),
    ]
}

fn normalize(path: &Path) -> PathBuf {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect()
}

/// A local bound to a service, such as `local RS = game:GetService("ReplicatedStorage")`.
fn local_service(tokens: &Significant<'_>, name: &str, before: usize) -> Option<String> {
    for index in 0..before {
        if !tokens.symbol(index, Symbol::Local)
            || tokens.identifier_at(index + 1) != Some(name)
            || !tokens.symbol(index + 2, Symbol::Equal)
            || !tokens.identifier(index + 3, "game")
        {
            continue;
        }

        if tokens.symbol(index + 4, Symbol::Colon)
            && tokens.identifier(index + 5, "GetService")
            && tokens.symbol(index + 6, Symbol::LeftParen)
        {
            return tokens.string_literal_text(index + 7).map(ToOwned::to_owned);
        }

        if tokens.symbol(index + 4, Symbol::Dot) {
            return tokens.identifier_at(index + 5).map(ToOwned::to_owned);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::candidates;
    use std::path::Path;

    #[test]
    fn tries_both_extensions_and_both_init_files() {
        let found = candidates(Path::new("src/server/Foo"));
        assert_eq!(found[0], Path::new("src/server/Foo.luau"));
        assert_eq!(found[1], Path::new("src/server/Foo.lua"));
        assert_eq!(found[2], Path::new("src/server/Foo/init.luau"));
        assert_eq!(found[3], Path::new("src/server/Foo/init.lua"));
    }
}
