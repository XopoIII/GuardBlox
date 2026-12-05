//! `GB309`: a `ProcessReceipt` handler grants without a purchase-id check.
//!
//! Roblox can call `ProcessReceipt` more than once for the same purchase, and it can call
//! it again after a server crash. A handler that grants on every call gives the product
//! away twice. The guard is the purchase id: a handler that never names it has no visible
//! way to be idempotent.
//!
//! This is deliberately conservative. If the file mentions a purchase id anywhere, or the
//! handler does not write state or tell a client, it says nothing.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::block_end;
use crate::gb901::depends_on_keepblox;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB309",
    name: "process-receipt-not-idempotent",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a ProcessReceipt handler grants without checking the purchase id",
    default_enabled: false,
};

/// Reports a direct receipt handler that grants and never names the purchase id.
pub struct Gb309;

impl Rule for Gb309 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) || depends_on_keepblox(ctx) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        // A helper in the same file may own the check; if the id is named anywhere, the
        // rule has nothing to say.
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

            let value = index + 2;
            if !tokens.symbol(value, Symbol::Function) {
                continue;
            }
            let Some(open) =
                (value + 1..tokens.len()).find(|token| tokens.symbol(*token, Symbol::LeftParen))
            else {
                continue;
            };
            let Some(close) = tokens.closing_paren(open) else {
                continue;
            };
            let body = close + 1;
            let Some(end) = block_end(&tokens, body) else {
                continue;
            };

            if !grants(&tokens, body, end) {
                continue;
            }

            let Some(span) = tokens.span(index, end) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this ProcessReceipt handler never checks the purchase id".to_owned(),
                Some(
                    "Record the purchase id before granting, or use a store that does it. \
                     Roblox can call the handler again for the same receipt."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// Whether the body writes state or tells a client, which is what a grant looks like.
fn grants(tokens: &Significant<'_>, start: usize, end: usize) -> bool {
    for index in start..end {
        if tokens.symbol(index, Symbol::Dot)
            && tokens.identifier(index + 1, "Value")
            && is_assignment(tokens, index + 2)
        {
            return true;
        }
        if tokens.identifier(index, "SetAsync")
            || tokens.identifier(index, "UpdateAsync")
            || tokens.identifier(index, "IncrementAsync")
            || tokens.identifier(index, "FireClient")
            || tokens.identifier(index, "FireAllClients")
        {
            return true;
        }
    }

    false
}

fn is_assignment(tokens: &Significant<'_>, index: usize) -> bool {
    [
        Symbol::Equal,
        Symbol::PlusEqual,
        Symbol::MinusEqual,
        Symbol::StarEqual,
        Symbol::SlashEqual,
    ]
    .iter()
    .any(|symbol| tokens.symbol(index, *symbol))
}

#[cfg(test)]
mod tests {
    use plut_core::{Dependency, FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb309;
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
        Gb309.check(&ctx).len()
    }

    #[test]
    fn fires_when_a_grant_never_checks_the_id() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tlocal player = Players:GetPlayerByUserId(receipt.PlayerId)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 \treturn Enum.ProductPurchaseDecision.PurchaseGranted\n\
                 end",
                false
            ),
            1
        );
    }

    #[test]
    fn ignores_a_handler_that_names_the_purchase_id() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tif Receipts[receipt.PurchaseId] then return end\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end",
                false
            ),
            0
        );
    }

    #[test]
    fn ignores_a_handler_that_grants_nothing() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tprint(receipt.ProductId)\n\
                 end",
                false
            ),
            0
        );
    }

    #[test]
    fn ignores_a_keepblox_project() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end",
                true
            ),
            0
        );
    }
}
