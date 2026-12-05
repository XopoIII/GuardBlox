//! `GB906`: a client value is written into a saved profile framework.
//!
//! `GB905` owns a `KeepBlox` profile. `ProfileStore`, `ProfileService`, Lapis and `DataStore2`
//! save player data too, with different write shapes:
//!
//! - `ProfileStore` / `ProfileService`: `profile.Data.field = value`
//! - Lapis: `document:write(value)` or `document:write({ field = value })`
//! - `DataStore2`: `store:Set(value)`
//!
//! The rule is gated on the framework dependency and is opt-in. The framework name is the
//! only cheap way to tell a saved profile from an ordinary table, and the call shapes are
//! deliberately narrow: an unknown writer is not guessed.

use std::collections::BTreeMap;

use plut_core::{Dependency, Finding, Project, Severity, SourceFile, Span};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::calls;
use crate::gb101::handler::{Handler, is_handler};
use crate::gb101::scan::{call_at, guarded_mask, tainted_in};
use crate::gb103::flow;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

/// `GB906` is a project-level rule: it also follows a write through a required module.
pub static GB906: RuleMeta = RuleMeta {
    id: "GB906",
    name: "client-value-written-to-saved-profile",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client value is written into a saved profile framework",
    default_enabled: false,
};

/// Reports client values written into `ProfileStore`, `ProfileService`, Lapis or `DataStore2`.
pub struct Gb906;

impl Rule for Gb906 {
    fn meta(&self) -> &'static RuleMeta {
        &GB906
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !GB906.contexts.contains(ctx.file.run_context) || !depends_on_profile(ctx.dependencies) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = calls::collect(&tokens);
        let mut out: Vec<Finding> = Vec::new();
        let mut queue: Vec<Handler> = (0..tokens.len())
            .filter(|index| is_handler(&tokens, *index))
            .filter_map(|index| Handler::parse(&tokens, index))
            .collect();
        let mut seen = std::collections::HashSet::new();

        while let Some(body) = queue.pop() {
            let tainted = body.tainted(&tokens);
            for (span, sink, value) in profile_sinks(&body, &tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &GB906,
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
    match switches.get(GB906.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB906.default_enabled,
    }
}

/// Follow each handler into the modules it requires, and report profile writes there.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) || !dependencies_contain_profile(&project.dependencies) {
        return Vec::new();
    }

    flow::walk(project, sources, profile_sinks)
        .into_iter()
        .map(|hit| {
            let (file, lexed) = &sources[hit.file];
            let (line, column) = lexed.line_index.line_col(hit.span.start);
            let route = if hit.via.is_empty() {
                String::new()
            } else {
                format!(" through {}", hit.via.join(" -> "))
            };
            Finding {
                rule: GB906.id.to_owned(),
                severity: GB906.severity,
                path: file.relative.clone(),
                line,
                column,
                span: hit.span,
                message: format!(
                    "the client value '{}' is written into the saved profile at {}{route}",
                    hit.value, hit.sink
                ),
                help: Some(
                    "The value crossed a module boundary without a visible bound. Clamp it, \
                     or derive it from server state, before it reaches the saved profile."
                        .to_owned(),
                ),
                ..Default::default()
            }
        })
        .collect()
}

fn profile_sinks(
    body: &Handler,
    tokens: &Significant<'_>,
    tainted: &[String],
) -> Vec<(Span, String, String)> {
    let mut out = body.profile_sinks(tokens, tainted);
    out.extend(custom_sinks(body, tokens, tainted));
    out
}

/// Lapis `document:write(value)` and `DataStore2` `store:Set(value)`.
fn custom_sinks(
    body: &Handler,
    tokens: &Significant<'_>,
    tainted: &[String],
) -> Vec<(Span, String, String)> {
    let guarded = guarded_mask(tokens, body.start, body.end, tainted);
    let mut out = Vec::new();

    for index in body.start..body.end {
        if guarded[index - body.start] {
            continue;
        }
        let Some(call) = call_at(tokens, index) else {
            continue;
        };
        if !call.method || call.path.len() != 2 {
            continue;
        }
        let receiver = call.path[0].to_ascii_lowercase();
        let method = call.path[1].as_str();
        let lapis = method == "write" && (receiver.contains("document") || receiver == "doc");
        let datastore =
            method == "Set" && (receiver.contains("store") || receiver.contains("data"));
        if !lapis && !datastore {
            continue;
        }

        let Some(open) = (index..body.end).find(|token| tokens.symbol(*token, Symbol::LeftParen))
        else {
            continue;
        };
        let Some(close) = tokens.closing_paren(open) else {
            continue;
        };
        for (from, to) in call.args {
            let Some(value) = tainted_in(tokens, from, to, tainted) else {
                continue;
            };
            if let Some(span) = tokens.span(index, close) {
                out.push((span, format!("{}(profile)", call.path.join(":")), value));
            }
            break;
        }
    }

    out
}

fn depends_on_profile(dependencies: &[Dependency]) -> bool {
    dependencies_contain_profile(dependencies)
}

fn dependencies_contain_profile(dependencies: &[Dependency]) -> bool {
    dependencies.iter().any(|dependency| {
        let name = dependency.name.to_ascii_lowercase();
        !name.contains("keepblox")
            && (name.contains("profilestore")
                || name.contains("profileservice")
                || name.contains("lapis")
                || name.contains("datastore2"))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use plut_core::{Dependency, FileKind, ModelSource, Project, RunContext, SourceFile};
    use plut_syntax::{LexedFile, ParsedFile};

    use super::{Gb906, check};
    use crate::{FileCtx, Rule};

    fn dependencies(name: &str) -> Vec<Dependency> {
        vec![Dependency {
            name: name.to_owned(),
            version: Some("1.0.0".to_owned()),
        }]
    }

    fn check_file(source: &str, dependency: &str) -> usize {
        let dependencies = dependencies(dependency);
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
        Gb906.check(&ctx).len()
    }

    fn module(path: &str, source: &str) -> (SourceFile, LexedFile) {
        let relative = PathBuf::from(path);
        let file = SourceFile {
            path: PathBuf::from("/project").join(&relative),
            relative,
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: "ModuleScript".to_owned(),
            run_context: RunContext::Server,
        };
        let parsed = ParsedFile::parse(source).expect("module fixture must parse");
        (file, parsed.lexed())
    }

    fn project(sources: &[(SourceFile, LexedFile)], dependency: &str) -> Project {
        Project {
            root: PathBuf::from("/project"),
            files: sources.iter().map(|(file, _)| file.clone()).collect(),
            generated: 0,
            dependencies: dependencies(dependency),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        }
    }

    #[test]
    fn fires_on_profilestore_data() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins += amount\n\
                 end)",
                "profilestore"
            ),
            1
        );
    }

    #[test]
    fn fires_on_lapis_document_write() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tdocument:write({ coins = amount })\n\
                 end)",
                "lapis"
            ),
            1
        );
    }

    #[test]
    fn fires_on_datastore2_set() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tstore:Set(amount)\n\
                 end)",
                "datastore2"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_reader() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal copy = Save.read(document, amount)\n\
                 end)",
                "lapis"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_project_without_a_profile_framework() {
        assert_eq!(
            check_file(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tprofile.Data.coins += amount\n\
                 end)",
                "some-other-package"
            ),
            0
        );
    }

    #[test]
    fn follows_a_client_value_into_a_required_module() {
        let sources = vec![
            module(
                "src/server/Main.server.luau",
                "local Wallet = require(script.Parent.Wallet)\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tWallet.add(player, amount)\n\
                 end)",
            ),
            module(
                "src/server/Wallet.luau",
                "local Wallet = {}\n\
                 function Wallet.add(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins += amount\n\
                 end\n\
                 return Wallet",
            ),
        ];
        let project = project(&sources, "profilestore");
        let switches = BTreeMap::from([("GB906".to_owned(), "on".to_owned())]);
        assert_eq!(check(&project, &sources, &switches).len(), 1);
    }
}
