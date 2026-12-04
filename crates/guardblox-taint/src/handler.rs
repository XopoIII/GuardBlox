//! Find server-side remote handlers and prepare their initial taint state.
//!
//! The first parameter of a Roblox handler is the player the server owns; every
//! parameter after it came from the client. The same rule applies to
//! `OnServerEvent:Connect`, `OnServerInvoke =` and the `BlinkBlox` `.On(...)` shape.
//!
//! A handler can be anonymous or named: `Connect(function(player, value) ... end)` and
//! `Connect(onValue)` are both followed. A named handler is resolved in the same file,
//! which covers the common `local function onValue(player, value)` shape.

use std::collections::BTreeMap;

use guardblox_syntax::full_moon::ast::{
    Ast, Call, Expression, FunctionBody, FunctionCall, FunctionDeclaration, Index, LocalAssignment,
    LocalFunction, Parameter, Prefix, Suffix, Var,
};
use guardblox_syntax::full_moon::visitors::Visitor;

use crate::cfg::Cfg;
use crate::lattice::TaintValue;
use crate::state::{Binding, State};
use crate::tags::Tags;

/// One handler body and the client-controlled parameters after `player`.
#[derive(Debug, Clone)]
pub struct Handler {
    pub params: Vec<String>,
    pub body: FunctionBody,
}

impl Handler {
    /// The initial state: every parameter after the player is client-controlled.
    #[must_use]
    pub fn initial_state(&self) -> State {
        let tags = Tags::NUMBER | Tags::STRING | Tags::INSTANCE | Tags::TABLE | Tags::CLIENT_OWNED;
        let mut state = State::default();
        for param in &self.params {
            state.assign(&Binding::new(param.clone()), TaintValue::tainted(tags));
        }
        state
    }

    /// Build the function graph and run the transfer.
    #[must_use]
    pub fn analyze(&self) -> Vec<Option<State>> {
        Cfg::build(self.body.block()).analyze(self.initial_state())
    }
}

/// Every server handler in the file: anonymous bodies and named functions.
#[must_use]
pub fn handlers(ast: &Ast) -> Vec<Handler> {
    let mut definitions = Definitions::default();
    definitions.visit_ast(ast);

    let mut visitor = Collect::default();
    visitor.visit_ast(ast);

    for name in std::mem::take(&mut visitor.named) {
        if let Some((body, skip)) = definitions.map.get(&name) {
            visitor.push(body, *skip);
        }
    }

    visitor.handlers
}

#[derive(Default)]
struct Collect {
    handlers: Vec<Handler>,
    named: Vec<String>,
}

impl Collect {
    fn push(&mut self, body: &FunctionBody, skip: usize) {
        let params = body
            .parameters()
            .iter()
            .skip(skip)
            .filter_map(|parameter| match parameter {
                Parameter::Name(token) => Some(token.token().to_string()),
                Parameter::Ellipsis(_) | _ => None,
            })
            .collect();
        self.handlers.push(Handler {
            params,
            body: body.clone(),
        });
    }
}

impl Visitor for Collect {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Some(target) = call_handler(call) {
            match target {
                Target::Body(body) => self.push(body, 1),
                Target::Name(name) => self.named.push(name),
            }
        }
    }

    fn visit_assignment(&mut self, assignment: &guardblox_syntax::full_moon::ast::Assignment) {
        if !assignment.variables().iter().any(is_server_invoke) {
            return;
        }
        if let Some(target) = assignment.expressions().iter().find_map(target) {
            match target {
                Target::Body(body) => self.push(body, 1),
                Target::Name(name) => self.named.push(name),
            }
        }
    }
}

#[derive(Default)]
struct Definitions {
    map: BTreeMap<String, (FunctionBody, usize)>,
}

impl Visitor for Definitions {
    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        let Some(name) = node.name().names().iter().last() else {
            return;
        };

        let method = node.name().to_string().contains(':');
        let skip = if method && is_self(node.body()) { 2 } else { 1 };
        self.map
            .insert(name.token().to_string(), (node.body().clone(), skip));
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.map
            .insert(node.name().token().to_string(), (node.body().clone(), 1));
    }

    fn visit_local_assignment(&mut self, node: &LocalAssignment) {
        let Some(name) = node.names().iter().next() else {
            return;
        };
        let Some(Expression::Function(function)) = node.expressions().iter().next() else {
            return;
        };

        self.map
            .insert(name.token().to_string(), (function.body().clone(), 1));
    }
}

fn is_self(body: &FunctionBody) -> bool {
    matches!(
        body.parameters().iter().next(),
        Some(Parameter::Name(token)) if token.token().to_string() == "self"
    )
}

enum Target<'a> {
    Body(&'a FunctionBody),
    Name(String),
}

fn target(expression: &Expression) -> Option<Target<'_>> {
    if let Some(body) = anonymous_function(expression) {
        return Some(Target::Body(body));
    }

    named_function(expression).map(Target::Name)
}

fn call_handler(call: &FunctionCall) -> Option<Target<'_>> {
    let mut names = match call.prefix() {
        Prefix::Name(token) => vec![token.token().to_string()],
        _ => return None,
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => names.push(name.token().to_string()),
            Suffix::Call(Call::MethodCall(method)) => {
                let method_name = method.name().token().to_string();
                let event = names.last()?.as_str();
                if method_name == "Connect" && matches!(event, "OnServerEvent" | "OnServerInvoke") {
                    return first_argument_expression(method.args()).and_then(target);
                }
            }
            Suffix::Call(Call::AnonymousCall(arguments))
                if names.last().is_some_and(|event| event == "On") =>
            {
                return anonymous_argument(arguments)
                    .map(Target::Body)
                    .or_else(|| named_argument(arguments).map(Target::Name));
            }
            _ => {}
        }
    }
    None
}

fn named_function(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Var(Var::Name(token)) => Some(token.token().to_string()),
        _ => None,
    }
}

fn is_server_invoke(variable: &Var) -> bool {
    let Var::Expression(variable) = variable else {
        return false;
    };
    let mut names = match variable.prefix() {
        Prefix::Name(token) => vec![token.token().to_string()],
        _ => return false,
    };
    for suffix in variable.suffixes() {
        if let Suffix::Index(Index::Dot { name, .. }) = suffix {
            names.push(name.token().to_string());
        }
    }
    names.last().is_some_and(|name| name == "OnServerInvoke")
}

fn first_argument_expression(
    arguments: &guardblox_syntax::full_moon::ast::FunctionArgs,
) -> Option<&Expression> {
    let guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses { arguments, .. } = arguments
    else {
        return None;
    };
    arguments.iter().next()
}

fn anonymous_function(expression: &Expression) -> Option<&FunctionBody> {
    match expression {
        Expression::Function(function) => Some(function.body()),
        Expression::FunctionCall(call) => call.suffixes().find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(arguments)) => anonymous_argument(arguments),
            Suffix::Call(Call::MethodCall(method)) => anonymous_argument(method.args()),
            _ => None,
        }),
        _ => None,
    }
}

fn anonymous_argument(
    arguments: &guardblox_syntax::full_moon::ast::FunctionArgs,
) -> Option<&FunctionBody> {
    let guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses { arguments, .. } = arguments
    else {
        return None;
    };
    arguments.iter().find_map(anonymous_function)
}

fn named_argument(arguments: &guardblox_syntax::full_moon::ast::FunctionArgs) -> Option<String> {
    let guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses { arguments, .. } = arguments
    else {
        return None;
    };
    arguments.iter().find_map(named_function)
}

#[cfg(test)]
mod tests {
    use guardblox_syntax::ParsedFile;

    use super::handlers;

    #[test]
    fn finds_an_on_server_event_handler() {
        let parsed = ParsedFile::parse(
            "Remote.OnServerEvent:Connect(function(player, amount, item)\n\
             end)",
        )
        .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["amount", "item"]);
    }

    #[test]
    fn finds_an_on_server_invoke_assignment() {
        let parsed = ParsedFile::parse("Remote.OnServerInvoke = function(player, data)\nend")
            .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["data"]);
    }

    #[test]
    fn finds_a_blink_wrapped_handler() {
        let parsed = ParsedFile::parse(
            "Net.Intent.On(Profile.wrap(\"Fish.Intent\", function(player, intent)\nend))",
        )
        .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["intent"]);
    }

    #[test]
    fn ignores_a_client_handler() {
        let parsed = ParsedFile::parse("Remote.OnClientEvent:Connect(function(amount)\nend)")
            .expect("parse");
        assert!(handlers(&parsed.ast).is_empty());
    }
    #[test]
    fn a_handler_keeps_the_parameter_tainted_and_the_guard_sanitized() {
        let parsed = ParsedFile::parse(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             local value = amount\n\
             if amount ~= amount then return end\n\
             player.Coins.Value = value\n\
             end)",
        )
        .expect("parse");
        let handler = handlers(&parsed.ast).remove(0);
        let cfg = crate::cfg::Cfg::build(handler.body.block());
        let states = cfg.analyze(handler.initial_state());
        let assignment = (0..cfg.graph().node_count())
            .find(|id| {
                matches!(
                    cfg.node(*id),
                    crate::cfg::Node::Stmt(guardblox_syntax::full_moon::ast::Stmt::Assignment(_))
                )
            })
            .expect("assignment");
        let state = states[assignment].as_ref().expect("reachable");
        assert!(
            state
                .get(&crate::state::Binding::from("amount"))
                .is_tainted()
        );
        assert!(state.is_sanitized(
            &crate::state::Binding::from("amount"),
            crate::sanitizer::Sanitizer::NotNan
        ));
    }
    #[test]
    fn finds_a_named_local_handler() {
        let parsed = ParsedFile::parse(
            "local function onMoney(player, amount)\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)",
        )
        .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["amount"]);
    }

    #[test]
    fn finds_a_named_global_handler() {
        let parsed = ParsedFile::parse(
            "function onMoney(player, data)\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)",
        )
        .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["data"]);
    }

    #[test]
    fn finds_a_named_function_expression() {
        let parsed = ParsedFile::parse(
            "local onMoney = function(player, amount)\n\
             end\n\
             Remote.OnServerEvent:Connect(onMoney)",
        )
        .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["amount"]);
    }

    #[test]
    fn finds_a_named_on_server_invoke() {
        let parsed = ParsedFile::parse(
            "local function onMoney(player, data)\n\
             end\n\
             Remote.OnServerInvoke = onMoney",
        )
        .expect("parse");
        let handlers = handlers(&parsed.ast);
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].params, ["data"]);
    }
}
