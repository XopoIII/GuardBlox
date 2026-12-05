//! `plut trace`: explain what the taint engine sees in a project.
//!
//! The normal scan reports findings. This command reports the inputs to a finding: the
//! handlers, the taint on each call argument, and the sanitizers that are (or are not)
//! present. It is the tool for answering "why is this quiet?" without guessing.

use std::fs;
use std::path::PathBuf;

use clap::Args as ClapArgs;
use plut_core::{Config, FileKind, Project, RunContext};
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{Call, Expression, FunctionArgs, FunctionCall, Stmt, Suffix};
use plut_syntax::full_moon::tokenizer::Position;
use plut_taint::{
    Cfg, Node, Sanitizer, SanitizerSet, State, condition, handler_paths, handlers, transfer,
};

/// Arguments for `plut trace`.
#[derive(Debug, ClapArgs)]
pub struct Args {
    /// Files or directories to trace. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Print the taint engine's view of every handler in the project.
pub fn run(args: &Args) -> Result<(), plut_core::Error> {
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths.clone()
    };

    for path in paths {
        let root =
            std::fs::canonicalize(&path).map_err(|_| plut_core::Error::NotFound(path.clone()))?;
        let config = Config::load(None, &root)?;
        let project = Project::load(&root, &config, None, true)?;
        let targets = crate::rules_cli::resolve_targets(
            &config,
            matches!(project.model, plut_core::ModelSource::Plain),
            &[],
        );

        for target in targets {
            if let Some(semantics) = plut_rules::semantics_for_config(target, &config.semantics) {
                print_semantics(&semantics);
            }
        }

        for file in &project.files {
            if file.kind != FileKind::Luau || file.run_context == RunContext::Client {
                continue;
            }

            let source =
                fs::read_to_string(&file.path).map_err(|source| plut_core::Error::Read {
                    path: file.path.clone(),
                    source,
                })?;
            let Ok(parsed) = ParsedFile::parse(&source) else {
                continue;
            };

            let found = handlers(&parsed.ast);
            let targets = handler_paths(&parsed.ast);
            if found.is_empty() && targets.is_empty() {
                continue;
            }

            println!(
                "{} [{}]",
                file.relative.display(),
                file.run_context.as_str()
            );

            for target in targets {
                println!("  handler target {target} (resolved by the project scan, not by trace)");
            }

            for handler in found {
                let params: Vec<String> = handler
                    .body
                    .parameters()
                    .iter()
                    .filter_map(|parameter| match parameter {
                        plut_syntax::full_moon::ast::Parameter::Name(token) => {
                            Some(token.token().to_string())
                        }
                        _ => None,
                    })
                    .collect();
                let (line, column) = line_col(&parsed, handler.body.block());

                println!(
                    "  handler at {line}:{column} params: {}",
                    if params.is_empty() {
                        "-".to_owned()
                    } else {
                        params.join(", ")
                    }
                );

                let cfg = Cfg::build(handler.body.block());
                let states = cfg.analyze(handler.initial_state());

                for (id, state) in states.iter().enumerate() {
                    let Some(state) = state else {
                        continue;
                    };
                    let Node::Stmt(Stmt::FunctionCall(call)) = cfg.node(id) else {
                        continue;
                    };
                    print_call(&parsed, call, state);
                }
            }
        }
    }

    Ok(())
}

fn print_semantics(semantics: &plut_rules::SemanticsSummary) {
    println!("semantics {}", semantics.runtime);
    let line = |label: &str, values: &[String]| {
        if !values.is_empty() {
            println!("  {label}: {}", values.join(", "));
        }
    };
    line("sources", &semantics.source_vars);
    line("source calls", &semantics.source_calls);
    line("serve callbacks", &semantics.serve_calls);
    line("command sinks", &semantics.command_sinks);
    line("path sinks", &semantics.path_first_sinks);
    line("path sinks (either argument)", &semantics.path_any_sinks);
    line("url sinks", &semantics.url_sinks);
    line("log sinks", &semantics.log_sinks);
}

fn print_call(parsed: &ParsedFile, call: &FunctionCall, state: &State) {
    let path = condition::call_path(call);
    let method = last_method(call);
    let label = if path.is_empty() {
        method.clone().unwrap_or_else(|| "?".to_owned())
    } else {
        let mut parts = path.clone();
        if let Some(method) = &method {
            parts.push(method.clone());
        }
        parts.join(".")
    };

    let (line, column) = line_col(parsed, call);
    let sink = if is_sink(method.as_deref(), &path) {
        " [sink]"
    } else {
        ""
    };
    let yielding = if is_yield(method.as_deref(), &path) {
        " [yield]"
    } else {
        ""
    };

    println!("    call {label} at {line}:{column}{sink}{yielding}");

    for (index, argument) in arguments(call).iter().enumerate() {
        let taint = transfer::expression(argument, state);
        let sanitized = condition::binding_of(argument).map_or_else(
            || "n/a".to_owned(),
            |binding| {
                let names = sanitizer_names(state.sanitizers(&binding));
                if names.is_empty() {
                    "none".to_owned()
                } else {
                    names.join(", ")
                }
            },
        );

        if taint.is_tainted() || sanitized != "none" {
            println!(
                "      arg {index}: {} taint={:?} tags={:?} sanitizers={sanitized}",
                argument.to_string().trim(),
                taint.level,
                taint.tags
            );
        }
    }
}

fn line_col(parsed: &ParsedFile, node: &impl plut_syntax::full_moon::node::Node) -> (usize, usize) {
    let bytes = node.start_position().map_or(0, Position::bytes);
    parsed.line_index.line_col(bytes)
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    })
}

fn arguments(call: &FunctionCall) -> Vec<&Expression> {
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let arguments = suffixes.iter().rev().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    });

    let Some(FunctionArgs::Parentheses { arguments, .. }) = arguments else {
        return Vec::new();
    };

    arguments.iter().collect()
}

fn is_sink(method: Option<&str>, path: &[String]) -> bool {
    let method = method.unwrap_or_default();
    let path = path.join(".").to_ascii_lowercase();

    matches!(
        method,
        "SetAsync"
            | "UpdateAsync"
            | "IncrementAsync"
            | "RemoveAsync"
            | "Destroy"
            | "ClearAllChildren"
            | "AddItem"
            | "FilterStringAsync"
            | "FireAllClients"
            | "InvokeClient"
            | "PublishAsync"
            | "RequestAsync"
            | "TakeDamage"
    ) || method.starts_with("Teleport")
        || path.contains("datastore")
}

fn is_yield(method: Option<&str>, path: &[String]) -> bool {
    let method = method.unwrap_or_default();
    let path = path.join(".").to_ascii_lowercase();

    matches!(
        method,
        "wait"
            | "Wait"
            | "SetAsync"
            | "UpdateAsync"
            | "GetAsync"
            | "IncrementAsync"
            | "RemoveAsync"
            | "UserOwnsGamePassAsync"
            | "PromptGamePassPurchase"
            | "InvokeClient"
            | "FilterStringAsync"
            | "RequestAsync"
            | "PublishAsync"
            | "TeleportAsync"
            | "Teleport"
    ) || path.contains("marketplaceservice")
        || path.contains("datastore")
}

fn sanitizer_names(set: SanitizerSet) -> Vec<&'static str> {
    const ALL: &[Sanitizer] = &[
        Sanitizer::TypeNumber,
        Sanitizer::TypeString,
        Sanitizer::TypeInstance,
        Sanitizer::TypeTable,
        Sanitizer::NotNan,
        Sanitizer::Finite,
        Sanitizer::Utf8,
        Sanitizer::BoundedLength,
        Sanitizer::IsA,
        Sanitizer::IsDescendantOf,
        Sanitizer::Distance,
    ];

    ALL.iter()
        .filter(|sanitizer| set.contains(**sanitizer))
        .map(|sanitizer| match sanitizer {
            Sanitizer::TypeNumber => "TypeNumber",
            Sanitizer::TypeString => "TypeString",
            Sanitizer::TypeInstance => "TypeInstance",
            Sanitizer::TypeTable => "TypeTable",
            Sanitizer::NotNan => "NotNan",
            Sanitizer::Finite => "Finite",
            Sanitizer::Utf8 => "Utf8",
            Sanitizer::BoundedLength => "BoundedLength",
            Sanitizer::IsA => "IsA",
            Sanitizer::IsDescendantOf => "IsDescendantOf",
            Sanitizer::Distance => "Distance",
            Sanitizer::Owner => "Owner",
        })
        .collect()
}
