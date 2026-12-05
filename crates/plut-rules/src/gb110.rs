//! `GB110`: a client-controlled number reaches persistent state without a
//! `NaN`/infinity check.
//!
//! A client can send `0/0` or `math.huge` through a remote. If that number
//! reaches `DataStore:SetAsync`, the save fails and the profile rolls back, which
//! is a duplication primitive. A `typeof` check proves the type, not finiteness;
//! the value needs both `x == x` and a finite bound before it is safe to save.
//!
//! The rule is opt-in until it is measured on the corpus. It follows one handler
//! and one data flow at a time; a value stored in another module is GB905/GB906's
//! territory.

use std::collections::BTreeMap;

use plut_core::{Finding, FixSafety, Project, Severity, SourceFile, Span, TextEdit};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionCall, Index, Stmt, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::condition;
use plut_taint::{Cfg, Node, Sanitizer, State, Tags, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB110",
    name: "untrusted-number-reaches-persistent-state",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client-controlled number reaches DataStore without a NaN/Infinity check",
    default_enabled: false,
};

/// Reports client numbers that reach `DataStore:SetAsync` unsanitized.
pub struct Gb110;

impl Rule for Gb110 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers(&ctx.parsed.ast) {
            let cfg = Cfg::build(handler.body.block());
            let states = cfg.analyze(handler.initial_state());

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state.as_ref() else {
                    continue;
                };
                let Some(item) = report(ctx, cfg.node(id), state, Some(&handler)) else {
                    continue;
                };
                if out.iter().any(|known: &Finding| known.span == item.span) {
                    continue;
                }
                out.push(item);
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

/// Follow a handler into the functions it calls and check their sinks too.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    crate::flow::run(project, sources, project_sink, None, false)
}

fn project_sink(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State, _guarded: bool) -> Vec<Finding> {
    report(ctx, node, state, None).into_iter().collect()
}

fn report(
    ctx: &FileCtx<'_>,
    node: &Node<'_>,
    state: &State,
    anchor: Option<&plut_taint::Handler>,
) -> Option<Finding> {
    let Node::Stmt(Stmt::FunctionCall(call)) = node else {
        return None;
    };
    let (span, value) = datastore_sink(call, state)?;

    let mut item = with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "the client-controlled number '{value}' reaches DataStore without \
                 a NaN/Infinity check"
            ),
            Some(
                "A client can send NaN or infinity. Check `value == value` and \
                 `math.abs(value) ~= math.huge`, then clamp the range before saving. \
                 A `typeof` check alone does not prove the number is finite."
                    .to_owned(),
            ),
        ),
        "A NaN or infinity makes the DataStore save fail and the profile roll \
         back, which lets a client duplicate an item that was already traded.",
        "Check `value == value` and `math.abs(value) ~= math.huge`, then clamp the \
         range. A `typeof` check alone does not prove the number is finite.",
    );

    if let Some(handler) = anchor
        && let Some(edit) = review_edit(handler, &value)
    {
        item.edits.push(edit);
        item.fix_safety = Some(FixSafety::ReviewRequired);
    }

    Some(item)
}

fn review_edit(handler: &plut_taint::Handler, value: &str) -> Option<TextEdit> {
    if !value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return None;
    }
    let start = handler
        .body
        .block()
        .stmts()
        .next()?
        .start_position()?
        .bytes();
    Some(TextEdit {
        start,
        end: start,
        replacement: format!(
            "if {value} ~= {value} or math.abs({value}) == math.huge then return end\n\t"
        ),
    })
}

fn datastore_sink(call: &FunctionCall, state: &State) -> Option<(Span, String)> {
    let mut path = match call.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            vec![token.token().to_string()]
        }
        _ => Vec::new(),
    };
    let mut data_store = false;
    let mut arguments: Option<&FunctionArgs> = None;

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                path.push(name.token().to_string());
            }
            Suffix::Call(Call::MethodCall(method)) => {
                let name = method.name().token().to_string();
                if matches!(
                    name.as_str(),
                    "GetDataStore" | "GetOrderedDataStore" | "GetGlobalDataStore"
                ) {
                    data_store = true;
                }
                if name == "SetAsync" {
                    arguments = Some(method.args());
                }
            }
            Suffix::Call(Call::AnonymousCall(args))
                if path.last().is_some_and(|name| name == "SetAsync") =>
            {
                arguments = Some(args);
            }
            _ => {}
        }
    }

    if !data_store
        && !path.iter().any(|part| {
            let part = part.to_ascii_lowercase();
            part.contains("datastore") || part == "store"
        })
    {
        return None;
    }

    let value = value_argument(arguments?)?;
    let taint = transfer::expression(value, state);
    if !taint.is_tainted() || !taint.tags.contains(Tags::NUMBER) {
        return None;
    }
    if is_sanitized(value, state, Sanitizer::NotNan)
        && is_sanitized(value, state, Sanitizer::Finite)
    {
        return None;
    }

    Some((span_of(call)?, describe(value)))
}

fn value_argument(arguments: &FunctionArgs) -> Option<&Expression> {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    arguments.iter().nth(1)
}

fn span_of(call: &FunctionCall) -> Option<Span> {
    let start = call.start_position()?.bytes();
    let end = call.end_position()?.bytes();
    Some(Span::new(start, end))
}

fn describe(expression: &Expression) -> String {
    condition::binding_of(expression).map_or_else(
        || expression.to_string().trim().to_owned(),
        |binding| binding.as_str().to_owned(),
    )
}

fn is_sanitized(expression: &Expression, state: &State, sanitizer: Sanitizer) -> bool {
    if !transfer::expression(expression, state).is_tainted() {
        return true;
    }

    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => {
            is_sanitized(expression, state, sanitizer)
        }
        Expression::Var(Var::Name(_)) | Expression::Var(Var::Expression(_)) => {
            condition::binding_of(expression)
                .is_some_and(|binding| state.is_sanitized_any(&binding, sanitizer))
        }
        Expression::BinaryOperator { lhs, rhs, .. } => {
            is_sanitized(lhs, state, sanitizer) && is_sanitized(rhs, state, sanitizer)
        }
        Expression::UnaryOperator { expression, .. } => is_sanitized(expression, state, sanitizer),
        Expression::FunctionCall(call) => known_numeric_call(call).is_some_and(|arguments| {
            arguments
                .iter()
                .all(|argument| is_sanitized(argument, state, sanitizer))
        }),
        Expression::TableConstructor(table) => table.fields().iter().all(|field| match field {
            plut_syntax::full_moon::ast::Field::NameKey { value, .. }
            | plut_syntax::full_moon::ast::Field::ExpressionKey { value, .. } => {
                is_sanitized(value, state, sanitizer)
            }
            plut_syntax::full_moon::ast::Field::NoKey(value) => {
                is_sanitized(value, state, sanitizer)
            }
            _ => true,
        }),
        _ => false,
    }
}

fn known_numeric_call(call: &FunctionCall) -> Option<Vec<&Expression>> {
    let path = condition::call_path(call);
    let numeric = matches!(
        path.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["math", "abs"]
            | ["math", "floor"]
            | ["math", "ceil"]
            | ["math", "round"]
            | ["math", "clamp"]
    );
    if !numeric {
        return None;
    }

    let FunctionArgs::Parentheses { arguments, .. } =
        call.suffixes().find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
            Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
            _ => None,
        })?
    else {
        return None;
    };

    Some(arguments.iter().collect())
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb110;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Shop.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Shop.server.luau".into(),
            instance_path: "ServerScriptService/Shop".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb110.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_client_number_saved_to_a_datastore() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tDataStore:SetAsync(\"key\", amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_through_arithmetic() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tDataStore:SetAsync(\"key\", amount + 1)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_nan_and_finite_guards() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif amount ~= amount or math.abs(amount) == math.huge then return end\n\
                 \tDataStore:SetAsync(\"key\", amount)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_typeof_check_alone_is_not_enough() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif typeof(amount) ~= \"number\" then return end\n\
                 \tDataStore:SetAsync(\"key\", amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn a_string_value_is_not_a_number_sink() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal name = tostring(amount)\n\
                 \tDataStore:SetAsync(\"key\", name)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_server_constant_is_clean() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tDataStore:SetAsync(\"key\", 10)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn follows_a_tainted_field_into_its_table() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = { Coins = 0 }\n\
                 \tprofile.Coins = amount\n\
                 \tDataStore:SetAsync(\"key\", profile)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn a_sanitized_field_keeps_the_table_safe() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif amount ~= amount or math.abs(amount) == math.huge then return end\n\
                 \tlocal profile = { Coins = 0 }\n\
                 \tprofile.Coins = amount\n\
                 \tDataStore:SetAsync(\"key\", profile)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_non_datastore_set_async_is_ignored() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tCache:SetAsync(\"key\", amount)\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn follows_a_named_handler() {
        assert_eq!(
            check(
                "local function onSave(player, amount)\n\
                 \tDataStore:SetAsync(\"key\", amount)\n\
                 end\n\
                 Remote.OnServerEvent:Connect(onSave)"
            ),
            1
        );
    }
}
