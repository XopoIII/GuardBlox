//! `GB101`: a value the client sent reaches an operation the server trusts.
//!
//! This is the rule the whole project exists for. It follows one remote handler: the
//! parameters of `OnServerEvent:Connect(function(player, ...))` are tainted, locals
//! assigned from them stay tainted, and a tainted name reaching a privileged call or a
//! `.Value` write is reported.
//!
//! It does not claim the code is exploitable. It says the value crossed the boundary and
//! no check on it is visible in an enclosing condition, which is what a reviewer needs.

use plut_core::{Finding, Severity};

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB101",
    name: "client-value-reaches-authoritative-state",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a value from a remote handler reaches trusted state without a visible check",
    default_enabled: true,
};

/// Reports client values that reach authoritative state inside one handler.
pub struct Gb101;

impl Rule for Gb101 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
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

            for (span, sink, value) in body.sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!("the client value '{value}' reaches {sink}"),
                    Some(
                        "A client can send any value here. Decide the amount, the price or the \
                         result on the server, and use the value only as a request."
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

pub(crate) mod calls;
pub(crate) mod handler;
pub(crate) mod profile;
pub(crate) mod scan;

use handler::{Handler, is_handler};

#[cfg(test)]
mod tests;
