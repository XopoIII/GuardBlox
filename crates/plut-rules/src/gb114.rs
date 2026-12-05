//! `GB114`: a client string or table reaches a sink without a length or shape check.
//!
//! A client can send invalid UTF-8, a very long string or a deeply nested table.
//! Invalid UTF-8 makes a `DataStore` write fail; an unbounded string spends server time
//! and memory; a recursive serializer can exhaust the stack. The rule is opt-in and
//! limited to narrow sinks: `DataStore:SetAsync`, `TextService:FilterStringAsync`,
//! `FireAllClients` and a small set of serializer names.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile, Span};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionCall, Index, Stmt, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{Cfg, Node, Sanitizer, State, Tags, condition, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB114",
    name: "unvalidated-utf8-and-table-bomb",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client string or table reaches a sink without a length or shape check",
    default_enabled: false,
};

/// Reports unbounded client strings and tables at a narrow sink set.
pub struct Gb114;

impl Rule for Gb114 {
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
                let Some(item) = report(ctx, cfg.node(id), state) else {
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
    report(ctx, node, state).into_iter().collect()
}

fn report(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State) -> Option<Finding> {
    let Node::Stmt(Stmt::FunctionCall(call)) = node else {
        return None;
    };
    let (span, value, sink, what) = call_sink(call, state)?;

    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "the client-controlled {what} '{value}' reaches {sink} without \
                 a length and shape check"
            ),
            Some(
                "A client can send invalid UTF-8, a very long string or a \
                 deeply nested table. Check `utf8.len(value) ~= nil`, bound \
                 `#value`, and accept only the fields the server expects."
                    .to_owned(),
            ),
        ),
        "Invalid UTF-8 makes the save fail; a long string or a nested table \
         spends server time and memory, and a recursive serializer can exhaust \
         the stack.",
        "Validate `utf8.len(value) ~= nil`, bound `#value`, and accept only the \
         fields the server expects instead of passing the client table through.",
    ))
}
fn call_sink(call: &FunctionCall, state: &State) -> Option<(Span, String, String, String)> {
    let method = last_method(call);
    let path = condition::call_path(call);

    if method.as_deref() == Some("SetAsync") && is_datastore(call) {
        let argument = value_argument(method_arguments(call)?)?;
        return sink_value(argument, state, "DataStore:SetAsync");
    }
    if method.as_deref() == Some("FilterStringAsync") {
        let argument = argument_values(method_arguments(call)?)?.first().copied()?;
        return sink_value(argument, state, "TextService:FilterStringAsync");
    }
    if method.as_deref() == Some("FireAllClients") {
        for argument in argument_values(method_arguments(call)?)? {
            if let Some(hit) = sink_value(argument, state, "FireAllClients") {
                return Some(hit);
            }
        }
    }
    if path.last().is_some_and(|name| {
        matches!(
            name.as_str(),
            "deepCopy" | "serialize" | "encode" | "JSONEncode"
        )
    }) {
        for argument in argument_values(function_arguments(call)?)? {
            if let Some(hit) = sink_value(argument, state, &path.join(".")) {
                return Some(hit);
            }
        }
    }

    None
}

fn sink_value(
    expression: &Expression,
    state: &State,
    sink: &str,
) -> Option<(Span, String, String, String)> {
    let taint = transfer::expression(expression, state);
    if !taint.is_tainted() {
        return None;
    }

    let span = span_of(expression)?;
    let value = describe(expression);
    let string = taint.tags.contains(Tags::STRING);
    let table = taint.tags.contains(Tags::TABLE);
    let string_safe = !string
        || (is_sanitized(expression, state, Sanitizer::Utf8)
            && is_sanitized(expression, state, Sanitizer::BoundedLength));

    // A remote parameter is untyped. When every tag is present, only a name that
    // looks like a string or a table is treated as one; an ambiguous name is left
    // to `GB110` or to a later rule with a typed source.
    if taint.tags.contains(Tags::NUMBER)
        && string
        && table
        && condition::binding_of(expression).is_some()
    {
        match ambiguous_kind(&value) {
            Some("table") => {
                return Some((span, value, sink.to_owned(), "table".to_owned()));
            }
            Some("string") if !string_safe => {
                return Some((span, value, sink.to_owned(), "string".to_owned()));
            }
            Some("string") | Some("number") | None | Some(_) => return None,
        }
    }

    if string && table {
        return (!string_safe)
            .then(|| (span, value, sink.to_owned(), "string or table".to_owned()));
    }

    if table {
        return Some((span, value, sink.to_owned(), "table".to_owned()));
    }

    if string && !string_safe {
        return Some((span, value, sink.to_owned(), "string".to_owned()));
    }

    None
}

fn is_datastore(call: &FunctionCall) -> bool {
    let mut path = match call.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            vec![token.token().to_string()]
        }
        _ => Vec::new(),
    };
    let mut data_store = false;

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => path.push(name.token().to_string()),
            Suffix::Call(Call::MethodCall(method)) => {
                let name = method.name().token().to_string();
                if matches!(
                    name.as_str(),
                    "GetDataStore" | "GetOrderedDataStore" | "GetGlobalDataStore"
                ) {
                    data_store = true;
                }
            }
            _ => {}
        }
    }

    data_store
        || path.iter().any(|part| {
            let part = part.to_ascii_lowercase();
            part.contains("datastore") || part == "store"
        })
}

fn value_argument(arguments: &FunctionArgs) -> Option<&Expression> {
    argument_values(arguments)?.get(1).copied()
}

fn argument_values(arguments: &FunctionArgs) -> Option<Vec<&Expression>> {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    Some(arguments.iter().collect())
}

fn method_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        _ => None,
    })
}

fn function_arguments(call: &FunctionCall) -> Option<&FunctionArgs> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    })
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes()
        .filter_map(|suffix| match suffix {
            Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
            _ => None,
        })
        .last()
}

fn ambiguous_kind(value: &str) -> Option<&'static str> {
    let value = value.to_ascii_lowercase();
    if [
        "payload", "table", "data", "list", "items", "settings", "config",
    ]
    .iter()
    .any(|word| value.contains(word))
    {
        return Some("table");
    }
    if [
        "name",
        "text",
        "message",
        "label",
        "title",
        "description",
        "string",
        "str",
    ]
    .iter()
    .any(|word| value.contains(word))
    {
        return Some("string");
    }
    if [
        "amount", "price", "quantity", "count", "damage", "coins", "value", "number", "num",
    ]
    .iter()
    .any(|word| value.contains(word))
    {
        return Some("number");
    }
    None
}

fn describe(expression: &Expression) -> String {
    condition::binding_of(expression).map_or_else(
        || expression.to_string().trim().to_owned(),
        |binding| binding.as_str().to_owned(),
    )
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    let start = node.start_position()?.bytes();
    let end = node.end_position()?.bytes();
    Some(Span::new(start, end))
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
        Expression::FunctionCall(call) => call_arguments(call).is_some_and(|arguments| {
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

fn call_arguments(call: &FunctionCall) -> Option<Vec<&Expression>> {
    argument_values(function_arguments(call).or_else(|| method_arguments(call))?)
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb114;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Clan.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Clan.server.luau".into(),
            instance_path: "ServerScriptService/Clan".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb114.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_client_string_saved_to_a_datastore() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, name)\n\
                 \tDataStore:SetAsync(\"key\", name)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_utf8_and_length_guards() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, name)\n\
                 \tif utf8.len(name) == nil or #name > 64 then return end\n\
                 \tDataStore:SetAsync(\"key\", name)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn fires_on_a_client_table_saved_to_a_datastore() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tDataStore:SetAsync(\"key\", payload)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_text_filtering() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, name)\n\
                 \tTextService:FilterStringAsync(name, player.UserId)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_broadcast() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, payload)\n\
                 \tRemote:FireAllClients(payload)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_server_constant() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tDataStore:SetAsync(\"key\", \"server\")\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_client_number() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tDataStore:SetAsync(\"key\", amount)\n\
                 end)"
            ),
            0
        );
    }
}
