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

use plut_core::{Finding, Gb117Options, Project, Severity, SourceFile, Span};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Assignment, Block, Call, Expression, FunctionArgs, FunctionBody, FunctionCall, Index,
    Parameter, Stmt, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_syntax::full_moon::tokenizer::Position;
use plut_syntax::full_moon::visitors::Visitor;

use crate::gb103::resolve;
use crate::gb113::cross;
use crate::guard;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB117",
    name: "vehicle-remote-without-ownership",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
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
        let hint = remote_hint(ctx.file);
        for entry in collect(&ctx.parsed.ast, &options.remotes, hint) {
            let Entry::Body { label, span, body } = entry else {
                continue;
            };
            if !uses_client_request(&body) {
                continue;
            }
            if guarded_before_action(&body, &options.sanitizers) {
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
        if !META.contexts.contains(source.run_context) {
            continue;
        }
        let Some(item) = data.get(position).and_then(Option::as_ref) else {
            continue;
        };
        let ctx = FileCtx {
            file: source,
            parsed: &item.parsed,
            dependencies: &project.dependencies,
        };

        let hint = remote_hint(source);
        for entry in collect(&item.parsed.ast, &options.remotes, hint) {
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

            if !uses_client_request(&body) {
                continue;
            }
            if guarded_before_action(&body, &options.sanitizers) {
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
        target: plut_taint::HandlerTarget,
    },
}

struct Collect<'a> {
    entries: Vec<Entry>,
    remotes: &'a [String],
    /// The parent instance of the script: for a plugin script, the `RemoteEvent` name.
    hint: Option<&'a str>,
}

impl Visitor for Collect<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if !has_server_event(call) || !has_connect(call) {
            return;
        }
        let Some(label) = remote_label(&call.to_string(), self.remotes, self.hint) else {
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
        let Some(label) = remote_label(&assignment.to_string(), self.remotes, self.hint) else {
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
                if let Some(target) = plut_taint::named_target(expression) {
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

/// The handler must be connected to `OnServerEvent`; a `Heartbeat`, `InputBegan` or
/// `OnClientEvent` connection is not a server remote.
fn has_server_event(call: &FunctionCall) -> bool {
    call.suffixes().any(|suffix| {
        matches!(
            suffix,
            Suffix::Index(Index::Dot { name, .. })
                if name.token().to_string() == "OnServerEvent"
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

/// Whether the handler reads the player or a client argument.
///
/// A handler that takes a named argument after the player, takes `...`, or uses the
/// player is a request the server acts on. A handler that ignores every client value
/// cannot let a client act on another car.
fn uses_client_request(body: &FunctionBody) -> bool {
    let parameters: Vec<&Parameter> = body.parameters().iter().collect();
    if parameters
        .iter()
        .skip(1)
        .copied()
        .any(|parameter| matches!(parameter, Parameter::Name(_) | Parameter::Ellipsis(_)))
    {
        return true;
    }
    let Some(Parameter::Name(player)) = parameters.first().copied() else {
        return false;
    };
    let name = player.token().to_string();
    body.block().to_string().contains(&name)
}

/// Whether an ownership check runs before the first statement that can act on the car.
///
/// A check after the action still leaves the action unprotected, so it is not a guard.
fn guarded_before_action(body: &FunctionBody, sanitizers: &[String]) -> bool {
    let Some(action) = first_action(body.block()) else {
        return false;
    };
    guard::has_ownership_check_before(body, action, sanitizers)
}

/// The start of the first call or assignment that can have a side effect.
fn first_action(block: &Block) -> Option<usize> {
    for statement in block.stmts() {
        match statement {
            Stmt::FunctionCall(call) => return position(call),
            Stmt::Assignment(assignment) => return position(assignment),
            Stmt::CompoundAssignment(assignment) => return position(assignment),
            Stmt::Do(node) => return first_action(node.block()),
            Stmt::While(node) => return first_action(node.block()),
            Stmt::Repeat(node) => return first_action(node.block()),
            Stmt::NumericFor(node) => return first_action(node.block()),
            Stmt::GenericFor(node) => return first_action(node.block()),
            Stmt::If(node) => {
                if let Some(span) = first_action(node.block()) {
                    return Some(span);
                }
                if let Some(branches) = node.else_if() {
                    for branch in branches {
                        if let Some(span) = first_action(branch.block()) {
                            return Some(span);
                        }
                    }
                }
                if let Some(block) = node.else_block()
                    && let Some(span) = first_action(block)
                {
                    return Some(span);
                }
            }
            _ => {}
        }
    }
    None
}

fn position(node: &impl NodeTrait) -> Option<usize> {
    node.start_position().map(Position::bytes)
}

fn remote_label(text: &str, remotes: &[String], hint: Option<&str>) -> Option<String> {
    let text = text.to_ascii_lowercase();
    let direct = remotes
        .iter()
        .find(|name| !name.is_empty() && text.contains(name.to_ascii_lowercase().as_str()));
    if let Some(name) = direct {
        return Some(name.clone());
    }

    // A plugin script names the remote indirectly: `script.Parent.OnServerEvent` or a
    // local alias of it. The parent instance is the RemoteEvent, so its name is the
    // remote name. Only the instance path (or the directory) is available here.
    let hint = hint?;
    remotes
        .iter()
        .find(|name| !name.is_empty() && name.eq_ignore_ascii_case(hint))
        .cloned()
}

/// The parent instance name of the script, used when the call names `script.Parent`.
fn remote_hint(file: &SourceFile) -> Option<&str> {
    let path = if file.instance_path.is_empty() {
        file.relative.to_str()?
    } else {
        file.instance_path.as_str()
    };
    let mut parts = path.rsplit('/');
    let _script = parts.next()?;
    let parent = parts.next()?;
    (!parent.is_empty()).then_some(parent)
}

fn collect(
    ast: &plut_syntax::full_moon::ast::Ast,
    remotes: &[String],
    hint: Option<&str>,
) -> Vec<Entry> {
    let mut collect = Collect {
        entries: Vec::new(),
        remotes,
        hint,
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
mod tests;
