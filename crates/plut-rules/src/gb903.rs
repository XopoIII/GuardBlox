//! `GB903`: a `KeepBlox` project assigns `MarketplaceService.ProcessReceipt` directly.
//!
//! `KeepBlox` answers a receipt exactly once, keyed by the purchase id, and saves before it
//! confirms. A direct handler starts from zero: the same receipt can be granted twice after
//! a retry, and the grant can survive a save that did not. The wrapper is one call.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::block_end;
use crate::gb901::depends_on_keepblox;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB903",
    name: "process-receipt-bypasses-keepblox",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "KeepBlox is installed, but ProcessReceipt is assigned a direct handler",
    default_enabled: true,
};

/// Reports a direct `ProcessReceipt` handler in a `KeepBlox` project.
pub struct Gb903;

impl Rule for Gb903 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) || !depends_on_keepblox(ctx) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);

        // A file that names the purchase id somewhere may keep the check in a helper.
        // Without this, a wrapper around KeepBlox's own decide reads as a bypass.
        if (0..tokens.len()).any(|index| {
            tokens
                .identifier_at(index)
                .is_some_and(|name| name.eq_ignore_ascii_case("purchaseId"))
        }) {
            return Vec::new();
        }

        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "ProcessReceipt")
                || !tokens.symbol(index + 1, Symbol::Equal)
            {
                continue;
            }

            let mut end = tokens.statement_end(index);
            let value = index + 2;
            if tokens.symbol(value, Symbol::Nil) {
                continue;
            }

            // The assignment is one line, but the handler is a whole block. Scan and span
            // the block, not just the `= function(...)` line.
            if tokens.symbol(value, Symbol::Function)
                && let Some(close) = (value + 1..tokens.len())
                    .find(|token| tokens.symbol(*token, Symbol::LeftParen))
                    .and_then(|open| tokens.closing_paren(open))
                && let Some(stop) = block_end(&tokens, close + 1)
            {
                end = stop;
            }

            // A wrapper that names KeepBlox or the purchase id is already doing the work;
            // only a function literal with neither is reported. An unknown call may go
            // through a wrapper, so it is not reported at all.
            let safe = (value..=end).any(|token| {
                tokens.identifier(token, "KeepBlox")
                    || tokens.identifier(token, "processReceipt")
                    || tokens
                        .identifier_at(token)
                        .is_some_and(|name| name.eq_ignore_ascii_case("purchaseId"))
            });
            if safe || !tokens.symbol(value, Symbol::Function) {
                continue;
            }

            let Some(span) = tokens.span(index, end) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this ProcessReceipt handler bypasses KeepBlox".to_owned(),
                Some(
                    "Assign KeepBlox.processReceipt(store, options) instead. It answers a \
                     purchase id once and saves the grant before confirming it."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{Dependency, FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb903;
    use crate::{FileCtx, Rule};

    fn check(source: &str, with_keepblox: bool) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Purchases.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Purchases.server.luau".into(),
            instance_path: "ServerScriptService/Purchases".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let dependencies = if with_keepblox {
            vec![Dependency {
                name: "xopoiii/keepblox".to_owned(),
                version: Some("0.11.0".to_owned()),
            }]
        } else {
            Vec::new()
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &dependencies,
        };
        Gb903.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_direct_handler_in_a_keepblox_project() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \treturn Enum.ProductPurchaseDecision.PurchaseGranted\n\
                 end",
                true
            ),
            1
        );
    }

    #[test]
    fn ignores_the_keepblox_wrapper() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = KeepBlox.processReceipt(store, {})",
                true
            ),
            0
        );
    }

    #[test]
    fn ignores_a_handler_that_checks_the_purchase_id() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tif Receipts[receipt.PurchaseId] then return end\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end",
                true
            ),
            0
        );
    }

    #[test]
    fn ignores_cleanup() {
        assert_eq!(check("MarketplaceService.ProcessReceipt = nil", true), 0);
    }

    #[test]
    fn ignores_a_project_without_keepblox() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt) end",
                false
            ),
            0
        );
    }
}
