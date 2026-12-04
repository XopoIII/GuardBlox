//! `GB117`: a vehicle remote runs without an ownership check.
//!
//! A-Chassis vehicles expose remotes such as `SmeersLightsHandler`, `Horn` and `Smoke_FE`
//! on each vehicle. A handler that acts on the request without checking that the player
//! owns the vehicle lets any client control another player's car. This is an
//! authorization problem, not a taint problem: the argument may be a harmless boolean,
//! and the missing piece is the ownership check.
//!
//! The rule is opt-in. The remote list and the sanitizer substrings are configurable in
//! `[rule.GB117]`, because a chassis is domain-specific. A named handler is followed
//! through `require` by the project pass; the per-file pass only reads an anonymous body.

use std::collections::{BTreeMap, BTreeSet};

use guardblox_core::{Finding, Gb117Options, Project, Severity, SourceFile, Span};
use guardblox_syntax::LexedFile;
use guardblox_syntax::full_moon::ast::{
    Assignment, Call, Expression, FunctionArgs, FunctionBody, FunctionCall, Index, Suffix, Var,
};
use guardblox_syntax::full_moon::node::Node as NodeTrait;
use guardblox_syntax::full_moon::visitors::Visitor;

use crate::gb103::resolve;
use crate::gb113::cross;
use crate::guard;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB117",
    name: "vehicle-remote-without-ownership",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a vehicle remote acts without checking that the player owns the vehicle",
    default_enabled: false,
};

/// Reports A-Chassis vehicle remotes with no ownership check.
pub struct Gb117;

impl Rule for Gb117 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let options = Gb117Options::default();
        let mut out = Vec::new();
        for entry in collect(&ctx.parsed.ast, &options.remotes) {
            let Entry::Body { label, span, body } = entry else {
                continue;
            };
            if guard::has_ownership_check(&body, &options.sanitizers) {
                continue;
            }
            out.push(report(ctx, &label, span));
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

/// Follow a named handler into a local or required function and check its body there.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    options: &Gb117Options,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let data = cross::build_data(sources, &index);
    let fields = cross::collect_fields(&data);

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for (position, (source, _)) in sources.iter().enumerate() {
        let Some(item) = data.get(position).and_then(Option::as_ref) else {
            continue;
        };
        let ctx = FileCtx {
            file: source,
            parsed: &item.parsed,
            dependencies: &project.dependencies,
        };

        for entry in collect(&item.parsed.ast, &options.remotes) {
            let (label, span, body) = match entry {
                Entry::Body { label, span, body } => (label, span, body),
                Entry::Named {
                    label,
                    span,
                    target,
                } => {
                    let Some((_, function)) =
                        cross::resolve_handler(&data, &fields, position, &target)
                    else {
                        continue;
                    };
                    (label, span, Box::new(function.body.clone()))
                }
            };

            if guard::has_ownership_check(&body, &options.sanitizers) {
                continue;
            }
            if seen.insert((source.relative.clone(), span.start)) {
                out.push(report(&ctx, &label, span));
            }
        }
    }

    out
}

enum Entry {
    Body {
        label: String,
        span: Span,
        body: Box<FunctionBody>,
    },
    Named {
        label: String,
        span: Span,
        target: guardblox_taint::HandlerTarget,
    },
}

struct Collect<'a> {
    entries: Vec<Entry>,
    remotes: &'a [String],
}

impl Visitor for Collect<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if !has_connect(call) {
            return;
        }
        let Some(label) = remote_label(&call.to_string(), self.remotes) else {
            return;
        };
        let Some(span) = span_of(call) else {
            return;
        };
        let Some(argument) = handler_argument(call) else {
            return;
        };
        self.push(label, span, argument);
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        if !assignment.variables().iter().any(is_server_invoke) {
            return;
        }
        let Some(expr) = assignment.expressions().iter().next() else {
            return;
        };
        let Some(label) = remote_label(&assignment.to_string(), self.remotes) else {
            return;
        };
        let Some(span) = span_of_node(assignment) else {
            return;
        };
        self.push(label, span, expr);
    }
}

impl Collect<'_> {
    fn push(&mut self, label: String, span: Span, expression: &Expression) {
        match expression {
            Expression::Function(function) => self.entries.push(Entry::Body {
                label,
                span,
                body: Box::new(function.body().clone()),
            }),
            _ => {
                if let Some(target) = guardblox_taint::named_target(expression) {
                    self.entries.push(Entry::Named {
                        label,
                        span,
                        target,
                    });
                }
            }
        }
    }
}

fn has_connect(call: &FunctionCall) -> bool {
    call.suffixes().any(|suffix| {
        matches!(
            suffix,
            Suffix::Call(Call::MethodCall(method))
                if method.name().token().to_string() == "Connect"
        )
    })
}

fn is_server_invoke(variable: &Var) -> bool {
    let Var::Expression(variable) = variable else {
        return false;
    };
    variable.suffixes().any(|suffix| {
        matches!(
            suffix,
            Suffix::Index(Index::Dot { name, .. })
                if name.token().to_string() == "OnServerInvoke"
        )
    })
}

fn remote_label(text: &str, remotes: &[String]) -> Option<String> {
    let text = text.to_ascii_lowercase();
    remotes
        .iter()
        .find(|name| !name.is_empty() && text.contains(name.to_ascii_lowercase().as_str()))
        .cloned()
}

fn collect(ast: &guardblox_syntax::full_moon::ast::Ast, remotes: &[String]) -> Vec<Entry> {
    let mut collect = Collect {
        entries: Vec::new(),
        remotes,
    };
    collect.visit_ast(ast);
    collect.entries
}

fn handler_argument(call: &FunctionCall) -> Option<&Expression> {
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    })?;

    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    arguments.iter().next()
}

fn report(ctx: &FileCtx<'_>, label: &str, span: Span) -> Finding {
    with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "the '{label}' handler acts on a vehicle without checking that the \
                 player owns it"
            ),
            Some(
                "Check `vehicle.Owner.Value == player` before acting, or issue a \
                 per-vehicle session token when the vehicle spawns and require it \
                 on every request."
                    .to_owned(),
            ),
        ),
        "A client can fire the remote of any vehicle in the workspace, so it can \
         control the lights, horn or effects of another player's car.",
        "Resolve the vehicle from the player and compare its `Owner` to the player, \
         or require a session token that was issued to the owner.",
    )
}

fn span_of_node(node: &impl NodeTrait) -> Option<Span> {
    Some(Span::new(
        node.start_position()?.bytes(),
        node.end_position()?.bytes(),
    ))
}

fn span_of(call: &FunctionCall) -> Option<Span> {
    Some(Span::new(
        call.start_position()?.bytes(),
        call.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use guardblox_core::{FileKind, Gb117Options, RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;
    use guardblox_syntax::full_moon::visitors::Visitor;

    use super::Gb117;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Vehicle.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Vehicle.server.luau".into(),
            instance_path: "ServerScriptService/Vehicle".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb117.check(&ctx).len()
    }

    #[test]
    fn fires_on_smeers_lights_without_ownership() {
        assert_eq!(
            check(
                "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
                 \tprocess(data)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_an_owner_check() {
        assert_eq!(
            check(
                "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
                 \tlocal vehicle = getVehicle(player)\n\
                 \tif vehicle.Owner.Value ~= player then return end\n\
                 \tprocess(data)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn stays_quiet_with_a_session_token() {
        assert_eq!(
            check(
                "Horn.OnServerEvent:Connect(function(player, token)\n\
                 \tlocal session = vehicleTokens[token]\n\
                 \tif not session or session.owner ~= player then return end\n\
                 \thonk(session.vehicle)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_an_unrelated_remote() {
        assert_eq!(
            check(
                "Shop.OnServerEvent:Connect(function(player, item)\n\
                 \tbuy(player, item)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn reads_the_configured_remote_and_sanitizer_names() {
        let parsed = ParsedFile::parse(
            "MyChassis.Horn:Connect(function(player)\n\
             \tif player ~= driver then return end\n\
             \thonk()\n\
             end)",
        )
        .expect("fixture must parse");
        let file = SourceFile {
            path: "Vehicle.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Vehicle.server.luau".into(),
            instance_path: "ServerScriptService/Vehicle".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };

        let options = Gb117Options {
            remotes: vec!["MyChassis".to_owned()],
            sanitizers: vec!["driver".to_owned()],
        };
        let mut collect = super::Collect {
            entries: Vec::new(),
            remotes: &options.remotes,
        };
        collect.visit_ast(&ctx.parsed.ast);

        assert_eq!(collect.entries.len(), 1);
        let super::Entry::Body { body, .. } = &collect.entries[0] else {
            panic!("expected an anonymous body");
        };
        assert!(crate::guard::has_ownership_check(body, &options.sanitizers));
    }
}
