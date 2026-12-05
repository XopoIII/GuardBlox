//! `GB112`: a remote handler reaches an expensive server call without a per-player
//! cooldown.
//!
//! A client can send a remote event as fast as the network allows. A handler that
//! writes a `DataStore`, publishes a message or teleports a player on every request turns
//! that into a cost or a quota problem. The rule is narrow: it only looks at server
//! handlers, only at a short list of expensive calls, and only accepts a guard clause
//! that runs before the call and mentions a player-keyed cooldown.
//!
//! Opt-in until the corpus is measured. A missing cooldown is not always a bug: a
//! purchase handler may be idempotent, and a rate limit may live in a wrapper the rule
//! cannot see.

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{
    Block, Call, Expression, FunctionArgs, FunctionCall, If, LastStmt, Suffix,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::condition;

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB112",
    name: "missing-server-rate-limit",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(770),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a remote handler reaches an expensive server call without a per-player cooldown",
    default_enabled: false,
};

/// Reports expensive handler work with no cooldown guard before it.
pub struct Gb112;

impl Rule for Gb112 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers(&ctx.parsed.ast) {
            let mut collect = Collect::default();
            handler.body.block().visit(&mut collect);

            for sink in &collect.sinks {
                let guarded = collect
                    .cooldowns
                    .iter()
                    .any(|span| span.start < sink.span.start)
                    || collect
                        .containers
                        .iter()
                        .any(|span| span.start <= sink.span.start && sink.span.end <= span.end);

                if guarded {
                    continue;
                }
                if out.iter().any(|known: &Finding| known.span == sink.span) {
                    continue;
                }

                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        sink.span,
                        format!(
                            "the handler calls {} without a per-player cooldown; one client \
                             can repeat it as fast as it sends",
                            sink.name
                        ),
                        Some(
                            "Add a per-player cooldown before the call: store the last use in \
                             a table keyed by the player, compare `os.clock()` with it, and \
                             return while the window is open."
                                .to_owned(),
                        ),
                    ),
                    "A client can repeat a remote as fast as the network allows. Each repeat \
                     spends a DataStore, MessageService or Teleport budget that the whole \
                     server shares.",
                    "Guard the handler with a per-player cooldown or a debounce before the \
                     expensive call; reject the request while the window is open.",
                ));
            }
        }
        out
    }
}

#[derive(Default)]
struct Collect {
    sinks: Vec<Sink>,
    cooldowns: Vec<Span>,
    containers: Vec<Span>,
}

struct Sink {
    span: Span,
    name: String,
}

impl Visitor for Collect {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Some(name) = heavy_sink(call)
            && let Some(span) = span_of(call)
        {
            self.sinks.push(Sink { span, name });
        }
    }

    fn visit_if(&mut self, node: &If) {
        if !is_cooldown_condition(node.condition()) {
            return;
        }
        let Some(span) = span_of(node) else {
            return;
        };

        if block_returns(node.block()) {
            // `if cooldown then return end` protects the code after it.
            self.cooldowns.push(span);
        } else {
            // `if passedCooldown then ... sink ... end` protects only its body.
            self.containers.push(span);
        }
    }
}

fn block_returns(block: &Block) -> bool {
    matches!(block.last_stmt(), Some(LastStmt::Return(_)))
}

fn heavy_sink(call: &FunctionCall) -> Option<String> {
    let method = last_method(call)?;
    let path = condition::call_path(call);
    let datastore = is_datastore(&path);

    if datastore
        && matches!(
            method.as_str(),
            "SetAsync" | "UpdateAsync" | "IncrementAsync" | "RemoveAsync"
        )
    {
        return Some(format!("DataStore:{method}"));
    }

    if is_service(&path, "MemoryStoreService")
        && matches!(
            method.as_str(),
            "SetAsync" | "UpdateAsync" | "IncrementAsync"
        )
    {
        return Some(format!("MemoryStore:{method}"));
    }

    if is_service(&path, "MessagingService") && method == "PublishAsync" {
        return Some("MessagingService:PublishAsync".to_owned());
    }

    if is_service(&path, "TeleportService") && method.starts_with("Teleport") {
        return Some(format!("TeleportService:{method}"));
    }

    if is_service(&path, "HttpService") && method == "RequestAsync" {
        return Some("HttpService:RequestAsync".to_owned());
    }

    if method == "InvokeClient" {
        return Some("RemoteFunction:InvokeClient".to_owned());
    }

    None
}

fn is_datastore(path: &[String]) -> bool {
    path.iter().any(|part| {
        let part = part.to_ascii_lowercase();
        part.contains("datastore") || part == "store"
    })
}

fn is_service(path: &[String], service: &str) -> bool {
    path.iter().any(|part| part == service)
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    })
}

fn is_cooldown_condition(expression: &Expression) -> bool {
    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => is_cooldown_condition(expression),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            is_time_call(lhs)
                || is_time_call(rhs)
                || is_cooldown_binding(lhs)
                || is_cooldown_binding(rhs)
                || is_cooldown_condition(lhs)
                || is_cooldown_condition(rhs)
        }
        Expression::FunctionCall(call) => is_cooldown_call(call),
        Expression::Var(_) => is_cooldown_binding(expression),
        _ => false,
    }
}

fn is_time_call(expression: &Expression) -> bool {
    let Expression::FunctionCall(call) = expression else {
        return false;
    };

    let path = condition::call_path(call);
    let method = last_method(call);

    path.last().is_some_and(|name| {
        matches!(
            name.as_str(),
            "clock" | "tick" | "time" | "now" | "GetServerTimeNow"
        )
    }) || method.is_some_and(|name| name == "GetServerTimeNow")
}

fn is_cooldown_call(call: &FunctionCall) -> bool {
    let path = condition::call_path(call);
    let method = last_method(call);

    if path
        .iter()
        .chain(method.iter())
        .any(|name| is_cooldown_name(name))
    {
        return true;
    }

    let attribute = path
        .iter()
        .chain(method.iter())
        .any(|name| matches!(name.as_str(), "GetAttribute" | "SetAttribute"));

    attribute && first_string_argument(call).is_some_and(|text| is_cooldown_name(&text))
}

fn first_string_argument(call: &FunctionCall) -> Option<String> {
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments),
        _ => None,
    })?;

    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };

    let first = arguments.iter().next()?;
    Some(first.to_string().trim_matches('"').to_owned())
}

fn is_cooldown_binding(expression: &Expression) -> bool {
    match expression {
        Expression::Var(_) => condition::binding_of(expression)
            .is_some_and(|binding| is_cooldown_name(binding.as_str())),
        Expression::FunctionCall(call) => is_cooldown_call(call),
        _ => false,
    }
}

fn is_cooldown_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("cooldown")
        || name.contains("debounce")
        || name.contains("throttle")
        || name.contains("ratelimit")
        || name.contains("rate_limit")
        || name == "canuse"
        || name == "canperform"
        || name == "canact"
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    Some(Span::new(
        node.start_position()?.bytes(),
        node.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb112;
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
        Gb112.check(&ctx).len()
    }

    #[test]
    fn fires_on_an_expensive_call_without_a_cooldown() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tDataStore:SetAsync(\"player_\" .. player.UserId, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_a_cooldown_guard() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tif os.clock() - cooldowns[player] < 1 then return end\n\
                 \tcooldowns[player] = os.clock()\n\
                 \tDataStore:SetAsync(\"player_\" .. player.UserId, amount)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_named_guard_call_silences_it() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tif not canUse(player) then return end\n\
                 \tMessagingService:PublishAsync(\"topic\", \"message\")\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_cooldown_after_the_call_does_not_silence_it() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tDataStore:UpdateAsync(\"key\", function() return 1 end)\n\
                 \tif os.clock() - cooldowns[player] < 1 then return end\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_without_an_expensive_call() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tprint(player, amount)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_player_keyed_attribute_is_a_cooldown() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tif player:GetAttribute(\"Cooldown\") then return end\n\
                 \tTeleportService:Teleport(123, player)\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn a_cooldown_boolean_around_the_call_is_a_guard() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal passedCooldown = CheckPlayerRemoteCooldown(player, \"teleport\", 3)\n\
                 \tif passedCooldown then\n\
                 \t\tTeleportService:Teleport(123, player)\n\
                 \tend\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn a_cooldown_if_does_not_cover_code_after_it() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tif passedCooldown then\n\
                 \t\tprint(player)\n\
                 \tend\n\
                 \tTeleportService:Teleport(123, player)\n\
                 end)"
            ),
            1
        );
    }
}
