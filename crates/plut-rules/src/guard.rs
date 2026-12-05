//! A small authorization-check detector shared by the ownership rules.
//!
//! This is not a data-flow proof. It asks one question: does the handler contain a
//! condition (or `assert`) that names the player and one of the configured ownership
//! markers? A plain mention in a log line does not count, because it is not a branch.

use plut_syntax::full_moon::ast::{Block, FunctionBody, FunctionCall, If, Prefix};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_syntax::full_moon::tokenizer::Position;
use plut_syntax::full_moon::visitors::{Visit, Visitor};

/// Whether the body contains an ownership condition or assertion.
pub(crate) fn has_ownership_check(body: &FunctionBody, sanitizers: &[String]) -> bool {
    check(body, sanitizers, None)
}

/// Whether an ownership check appears before the byte offset. A caller's check only
/// protects a callee when it runs before the call.
pub(crate) fn has_ownership_check_before(
    body: &FunctionBody,
    before: usize,
    sanitizers: &[String],
) -> bool {
    check(body, sanitizers, Some(before))
}

fn check(body: &FunctionBody, sanitizers: &[String], before: Option<usize>) -> bool {
    let mut collect = Collect {
        found: false,
        sanitizers,
        before,
    };
    body.visit(&mut collect);
    collect.found
}

struct Collect<'a> {
    found: bool,
    sanitizers: &'a [String],
    before: Option<usize>,
}

impl Collect<'_> {
    fn is_before(&self, node: &impl NodeTrait) -> bool {
        self.before.is_none_or(|before| {
            node.start_position()
                .is_some_and(|position| position.bytes() < before)
        })
    }

    fn guards(&self, node: &If) -> bool {
        if !matches(self, node.condition()) {
            return false;
        }
        let Some(action) = self.before else {
            return true;
        };
        let Some(direction) = plut_taint::condition::ownership_direction(node.condition(), None)
        else {
            return true;
        };
        if block_contains(node.block(), action) {
            return direction;
        }
        if node
            .end_position()
            .is_some_and(|position| action > position.bytes())
        {
            return !direction;
        }
        true
    }
}

fn block_contains(block: &Block, offset: usize) -> bool {
    let start = block.start_position().map(Position::bytes);
    let end = block.end_position().map(Position::bytes);
    start.is_some_and(|start| offset >= start) && end.is_some_and(|end| offset < end)
}

impl Visitor for Collect<'_> {
    fn visit_if(&mut self, node: &If) {
        if !self.found && self.is_before(node) && self.guards(node) {
            self.found = true;
        }
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        if self.found || !self.is_before(call) {
            return;
        }
        let asserted = matches!(
            call.prefix(),
            Prefix::Name(token) if token.token().to_string() == "assert"
        );
        if asserted && matches(self, call) {
            self.found = true;
        }
    }
}

fn matches(collect: &Collect<'_>, node: &impl std::fmt::Display) -> bool {
    let text = node.to_string().to_ascii_lowercase();
    text.contains("player")
        && collect
            .sanitizers
            .iter()
            .any(|name| !name.is_empty() && text.contains(name.to_ascii_lowercase().as_str()))
}

#[cfg(test)]
mod tests {
    use plut_syntax::ParsedFile;

    use super::has_ownership_check;

    fn body(source: &str) -> plut_syntax::full_moon::ast::FunctionBody {
        let parsed = ParsedFile::parse(source).expect("fixture");
        let ast = parsed.ast.nodes();
        let statement = ast.stmts().next().expect("one statement");
        let plut_syntax::full_moon::ast::Stmt::LocalFunction(function) = statement else {
            panic!("expected a local function");
        };
        function.body().clone()
    }

    fn checked(source: &str) -> bool {
        has_ownership_check(
            &body(source),
            &["owner".to_owned(), "isdescendantof".to_owned()],
        )
    }

    #[test]
    fn an_owner_condition_is_a_check() {
        assert!(checked(
            "local function h(player, data)\n\
             \tif vehicle.Owner.Value ~= player then return end\n\
             \tapply(data)\n\
             end"
        ));
    }

    #[test]
    fn a_plain_mention_is_not_a_check() {
        assert!(!checked(
            "local function h(player, data)\n\
             \tprint(\"owner\", player)\n\
             \tapply(data)\n\
             end"
        ));
    }

    #[test]
    fn an_assertion_is_a_check() {
        assert!(checked(
            "local function h(player)\n\
             \tassert(vehicle:IsDescendantOf(player.Character))\n\
             end"
        ));
    }
}
