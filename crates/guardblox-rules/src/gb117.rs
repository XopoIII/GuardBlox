//! `GB117`: a vehicle remote runs without an ownership check.
//!
//! A-Chassis vehicles expose remotes such as `SmeersLightsHandler`, `Horn` and `Smoke_FE`
//! on each vehicle. A handler that acts on the request without checking that the player
//! owns the vehicle lets any client control another player's car. This is an
//! authorization problem, not a taint problem: the argument may be a harmless boolean,
//! and the missing piece is the ownership check.
//!
//! The rule is narrow and opt-in. It only looks at the remote names in the public
//! disclosure, and it accepts either an `Owner`/`vehicleTokens` check or an
//! `IsDescendantOf(player.Character)` boundary. A domain-specific rule with a guessed
//! remote list is not a default.

use guardblox_core::{Finding, Severity, Span};
use guardblox_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionBody, FunctionCall, Suffix,
};
use guardblox_syntax::full_moon::node::Node as NodeTrait;
use guardblox_syntax::full_moon::visitors::Visitor;

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB117",
    name: "vehicle-remote-without-ownership",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a vehicle remote acts without checking that the player owns the vehicle",
    default_enabled: false,
};

const VEHICLE_REMOTES: &[&str] = &["smeerslightshandler", "horn", "smoke_fe"];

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

        let mut collect = Collect::default();
        collect.visit_ast(&ctx.parsed.ast);

        let mut out: Vec<Finding> = Vec::new();
        for (label, span, body) in collect.handlers {
            if is_guarded(&body) || out.iter().any(|known| known.span == span) {
                continue;
            }

            out.push(with_remediation(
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
            ));
        }

        out
    }
}

#[derive(Default)]
struct Collect {
    handlers: Vec<(String, Span, FunctionBody)>,
}

impl Visitor for Collect {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Some(label) = vehicle_remote(call) else {
            return;
        };
        let Some(body) = handler_body(call) else {
            return;
        };
        let Some(span) = span_of(call) else {
            return;
        };

        self.handlers.push((label, span, body.clone()));
    }
}

fn vehicle_remote(call: &FunctionCall) -> Option<String> {
    if !call.suffixes().any(|suffix| {
        matches!(
            suffix,
            Suffix::Call(Call::MethodCall(method))
                if method.name().token().to_string() == "Connect"
        )
    }) {
        return None;
    }

    let text = call.to_string().to_ascii_lowercase();
    VEHICLE_REMOTES
        .iter()
        .find(|name| text.contains(**name))
        .map(|name| (*name).to_owned())
}

fn handler_body(call: &FunctionCall) -> Option<&FunctionBody> {
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    })?;

    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };

    arguments.iter().find_map(|argument| match argument {
        Expression::Function(function) => Some(function.body()),
        _ => None,
    })
}

fn is_guarded(body: &FunctionBody) -> bool {
    let text = body.to_string().to_ascii_lowercase();

    let ownership =
        text.contains("owner") || text.contains("vehicletokens") || text.contains("isdescendantof");

    ownership && text.contains("player")
}

fn span_of(call: &FunctionCall) -> Option<Span> {
    Some(Span::new(
        call.start_position()?.bytes(),
        call.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use guardblox_core::{FileKind, RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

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
}
