//! `GB905`: a client value is written into a saved `KeepBlox` profile.
//!
//! `GB101` sees `.Value` writes and the privileged `DataStore` methods; `GB901` and `GB903` see a
//! project that talks to the `DataStore` or to `ProcessReceipt` directly. None of them sees the
//! actual `KeepBlox` sink: a write below `profile.Data`. A project can pass a remote value into the
//! saved profile and `Plut` stays quiet, even though the write is permanent.
//!
//! The rule is opt-in until a real positive is measured. It is gated on a `KeepBlox` dependency,
//! because `.Data` is a common field name and the gate is the only cheap way to tell a profile
//! from an ordinary table.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;

use crate::gb101::calls;
use crate::gb101::handler::{Handler, is_handler};
use crate::gb103::flow;
use crate::gb901::{dependencies_contain_keepblox, depends_on_keepblox};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB905",
    name: "client-value-written-to-keepblox-profile",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client value is written into the saved KeepBlox profile",
    default_enabled: false,
};

/// Reports client values written below a `KeepBlox` profile's `Data` table.
pub struct Gb905;

impl Rule for Gb905 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) || !depends_on_keepblox(ctx) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = calls::collect(&tokens);
        let mut out: Vec<Finding> = Vec::new();

        let mut queue: Vec<Handler> = (0..tokens.len())
            .filter(|index| is_handler(&tokens, *index))
            .filter_map(|index| Handler::parse(&tokens, index))
            .collect();

        let mut seen: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();

        while let Some(body) = queue.pop() {
            let tainted = body.tainted(&tokens);

            for (span, sink, value) in body.profile_sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!(
                        "the client value '{value}' is written into the saved profile at {sink}"
                    ),
                    Some(
                        "A profile is saved, so a value the client chose becomes permanent. \
                         Clamp it, or derive it from server state, before writing it."
                            .to_owned(),
                    ),
                ));
            }

            for call in calls::find(&tokens, &body, &functions, &tainted) {
                let target = &functions[call.target];
                let Some(param) = target.params.get(call.param) else {
                    continue;
                };
                if seen.insert((target.start, param.clone())) {
                    queue.push(Handler::from_parts(
                        vec![param.clone()],
                        target.start,
                        target.end,
                    ));
                }
            }
        }

        out
    }
}

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(META.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => META.default_enabled,
    }
}

/// Follow each handler into the modules it requires, and report profile writes there.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) || !dependencies_contain_keepblox(&project.dependencies) {
        return Vec::new();
    }

    flow::walk(project, sources, Handler::profile_sinks)
        .into_iter()
        .map(|hit| {
            let (file, lexed) = &sources[hit.file];
            finding_at(file, lexed, hit.span, &hit.via, &hit.sink, &hit.value)
        })
        .collect()
}

fn finding_at(
    file: &SourceFile,
    lexed: &LexedFile,
    span: plut_core::Span,
    via: &[String],
    sink: &str,
    value: &str,
) -> Finding {
    let (line, column) = lexed.line_index.line_col(span.start);
    let route = if via.is_empty() {
        String::new()
    } else {
        format!(" through {}", via.join(" -> "))
    };

    Finding {
        rule: META.id.to_owned(),
        severity: META.severity,
        path: file.relative.clone(),
        line,
        column,
        span,
        message: format!(
            "the client value '{value}' is written into the saved profile at {sink}{route}"
        ),
        help: Some(
            "The value crossed a module boundary without a visible bound. Clamp it, or \
             derive it from server state, before it reaches the saved profile."
                .to_owned(),
        ),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use plut_core::{Dependency, FileKind, ModelSource, Project, RunContext, SourceFile};
    use plut_syntax::{LexedFile, ParsedFile};

    use super::{Gb905, check};
    use crate::{FileCtx, Rule};

    fn keepblox() -> Vec<Dependency> {
        vec![Dependency {
            name: "xopoiii/keepblox".to_owned(),
            version: Some("0.11.0".to_owned()),
        }]
    }

    fn check_file(source: &str) -> usize {
        let dependencies = keepblox();
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Wallet.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Wallet.server.luau".into(),
            instance_path: "ServerScriptService/Wallet".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &dependencies,
        };
        Gb905.check(&ctx).len()
    }

    fn module(path: &str, context: RunContext, source: &str) -> (SourceFile, LexedFile) {
        let relative = PathBuf::from(path);
        let file = SourceFile {
            path: PathBuf::from("/project").join(&relative),
            relative,
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: "ModuleScript".to_owned(),
            run_context: context,
        };
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        (file, parsed.lexed())
    }

    fn check_project(sources: Vec<(SourceFile, LexedFile)>, with_keepblox: bool) -> usize {
        let project = Project {
            root: PathBuf::from("/project"),
            files: sources.iter().map(|(file, _)| file.clone()).collect(),
            generated: 0,
            dependencies: if with_keepblox {
                keepblox()
            } else {
                Vec::new()
            },
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };
        let switches = BTreeMap::from([("GB905".to_owned(), "on".to_owned())]);
        check(&project, &sources, &switches).len()
    }

    #[test]
    fn fires_on_a_compound_write() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins += amount\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_through_an_alias() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tlocal data = profile.Data\n\
                 \tdata.coins = amount\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_an_index_write() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data[player.UserId] = amount\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_clamped_value() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins = math.clamp(amount, 0, 100)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_server_constant() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins = 5\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_guarded_write() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tif amount < 0 or amount > 100 then return end\n\
                 \tprofile.Data.coins = amount\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn tonumber_is_not_a_bound() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins = tonumber(amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_table_insert() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \ttable.insert(profile.Data, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_when_profile_data_is_passed_to_a_writer() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tSave.write(profile.Data, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_profile_data_passed_to_a_reader() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tlocal copy = Save.read(profile.Data, amount)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_writer_with_a_server_value() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tSave.write(profile.Data, 5)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_project_without_keepblox() {
        let parsed = ParsedFile::parse(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tprofile.Data.coins = amount\n\
             end)",
        )
        .expect("fixture must parse");
        let file = SourceFile {
            path: "Wallet.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Wallet.server.luau".into(),
            instance_path: String::new(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        assert!(Gb905.check(&ctx).is_empty());
    }

    #[test]
    fn follows_a_client_value_into_a_required_module() {
        assert_eq!(
            check_project(
                vec![
                    module(
                        "src/server/Main.server.luau",
                        RunContext::Server,
                        "local Wallet = require(script.Parent.Wallet)\n\
                         Remote.OnServerEvent:Connect(function(player, amount)\n\
                         \tWallet.add(player, amount)\n\
                         end)",
                    ),
                    module(
                        "src/server/Wallet.luau",
                        RunContext::Shared,
                        "local Wallet = {}\n\
                         function Wallet.add(player, amount)\n\
                         \tlocal profile = Profiles[player]\n\
                         \tprofile.Data.coins += amount\n\
                         end\n\
                         return Wallet",
                    ),
                ],
                true
            ),
            1
        );
    }

    #[test]
    fn ignores_a_module_write_without_a_client_value() {
        assert_eq!(
            check_project(
                vec![
                    module(
                        "src/server/Main.server.luau",
                        RunContext::Server,
                        "local Wallet = require(script.Parent.Wallet)\n\
                         Remote.OnServerEvent:Connect(function(player)\n\
                         \tWallet.add(player, 5)\n\
                         end)",
                    ),
                    module(
                        "src/server/Wallet.luau",
                        RunContext::Shared,
                        "local Wallet = {}\n\
                         function Wallet.add(player, amount)\n\
                         \tlocal profile = Profiles[player]\n\
                         \tprofile.Data.coins += amount\n\
                         end\n\
                         return Wallet",
                    ),
                ],
                true
            ),
            0
        );
    }

    #[test]
    fn ignores_a_module_write_with_a_bound() {
        assert_eq!(
            check_project(
                vec![
                    module(
                        "src/server/Main.server.luau",
                        RunContext::Server,
                        "local Wallet = require(script.Parent.Wallet)\n\
                         Remote.OnServerEvent:Connect(function(player, amount)\n\
                         \tWallet.add(player, amount)\n\
                         end)",
                    ),
                    module(
                        "src/server/Wallet.luau",
                        RunContext::Shared,
                        "local Wallet = {}\n\
                         function Wallet.add(player, amount)\n\
                         \tlocal profile = Profiles[player]\n\
                         \tprofile.Data.coins += math.clamp(amount, 0, 100)\n\
                         end\n\
                         return Wallet",
                    ),
                ],
                true
            ),
            0
        );
    }
}
