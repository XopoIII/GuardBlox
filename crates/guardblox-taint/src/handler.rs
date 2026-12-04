//! Find server-side remote handlers and prepare their initial taint state.
//!
//! The first parameter of a Roblox handler is the player the server owns; every
//! parameter after it came from the client. The same rule applies to
//! `OnServerEvent:Connect`, `OnServerInvoke =` and the `BlinkBlox` `.On(...)` shape.
//!
//! Named handler functions are intentionally not followed here: their body is not
//! at the call site, and guessing which function was passed is a rule-level
//! decision, not a parser decision.

use guardblox_syntax::full_moon::ast::{
    Ast, Call, Expression, FunctionBody, FunctionCall, Index, Parameter, Prefix, Suffix, Var,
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

/// Every anonymous server handler in the file.
#[must_use]
pub fn handlers(ast: &Ast) -> Vec<Handler> {
    let mut visitor = Collect {
        handlers: Vec::new(),
    };
    visitor.visit_ast(ast);
    visitor.handlers
}

struct Collect {
    handlers: Vec<Handler>,
}

impl Collect {
    fn push(&mut self, body: &FunctionBody) {
        let params = body
            .parameters()
            .iter()
            .skip(1)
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
        if let Some(body) = call_handler(call) {
            self.push(body);
        }
    }

    fn visit_assignment(&mut self, assignment: &guardblox_syntax::full_moon::ast::Assignment) {
        if !assignment.variables().iter().any(is_server_invoke) {
            return;
        }
        if let Some(body) = assignment.expressions().iter().find_map(anonymous_function) {
            self.push(body);
        }
    }
}

fn call_handler(call: &FunctionCall) -> Option<&FunctionBody> {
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
                    return first_argument_expression(method.args()).and_then(anonymous_function);
                }
            }
            Suffix::Call(Call::AnonymousCall(arguments))
                if names.last().is_some_and(|event| event == "On") =>
            {
                return anonymous_argument(arguments);
            }
            _ => {}
        }
    }
    None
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
}
