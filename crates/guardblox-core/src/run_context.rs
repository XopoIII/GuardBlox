use std::path::Path;

use serde::{Deserialize, Serialize};

/// Where a script runs. This is the single most important fact about a file: a rule that
/// fires in the wrong context is noise, and noise is how a security tool dies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunContext {
    Server,
    Client,
    Shared,
    Unknown,
}

impl RunContext {
    /// The lowercase name used in output and JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::Shared => "shared",
            Self::Unknown => "unknown",
        }
    }

    /// Resolve from the Roblox service a file lands in.
    #[must_use]
    pub fn from_service(name: &str) -> Option<Self> {
        match name {
            "ServerScriptService" | "ServerStorage" | "Workspace" => Some(Self::Server),
            "StarterPlayer"
            | "StarterCharacterScripts"
            | "StarterPlayerScripts"
            | "StarterGui"
            | "StarterPack" => Some(Self::Client),
            "ReplicatedStorage" | "ReplicatedFirst" => Some(Self::Shared),
            _ => None,
        }
    }

    /// Resolve from a Rojo filename suffix: `Foo.server.luau`, `Bar.client.luau`.
    #[must_use]
    pub fn from_file_name(name: &str) -> Option<Self> {
        let stem = name
            .strip_suffix(".luau")
            .or_else(|| name.strip_suffix(".lua"))?;
        if stem.ends_with(".server") {
            Some(Self::Server)
        } else if stem.ends_with(".client") {
            Some(Self::Client)
        } else {
            None
        }
    }

    /// Resolve a file. The filename suffix wins over the service because
    /// `ReplicatedStorage/Foo.client.luau` is a client script in a shared container.
    #[must_use]
    pub fn resolve(relative: &Path, instance_path: &str) -> Self {
        let file_name = relative
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();

        if let Some(context) = Self::from_file_name(file_name) {
            return context;
        }

        if let Some(service) = instance_path.split('/').next() {
            if let Some(context) = Self::from_service(service) {
                return context;
            }
        }

        Self::Unknown
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::RunContext;

    #[test]
    fn suffix_wins_over_service() {
        let context = RunContext::resolve(
            Path::new("src/ReplicatedStorage/Foo.client.luau"),
            "ReplicatedStorage/Foo",
        );
        assert_eq!(context, RunContext::Client);
    }

    #[test]
    fn service_decides_when_there_is_no_suffix() {
        let context = RunContext::resolve(
            Path::new("src/server/Admin.luau"),
            "ServerScriptService/Admin",
        );
        assert_eq!(context, RunContext::Server);
    }

    #[test]
    fn shared_container_is_not_a_guess() {
        let context = RunContext::resolve(
            Path::new("src/shared/Config.luau"),
            "ReplicatedStorage/Config",
        );
        assert_eq!(context, RunContext::Shared);
    }

    #[test]
    fn unknown_stays_unknown() {
        let context = RunContext::resolve(Path::new("scratch.luau"), "");
        assert_eq!(context, RunContext::Unknown);
    }
}
