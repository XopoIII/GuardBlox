//! The expression shapes a remote handler can have.
//!
//! A target is an anonymous body, a name in the same file, a dotted name, or an inline
//! `require(...).field`. The last two are returned to the project layer as a
//! [`HandlerTarget`].

use guardblox_syntax::full_moon::ast::{
    Call, Expression, FunctionBody, FunctionCall, Index, Prefix, Suffix, Var,
};
use guardblox_syntax::full_moon::node::Node as _;

pub(super) enum Target<'a> {
    Body(&'a FunctionBody),
    Name(String),
    Path(Vec<String>),
    Required { call: usize, field: String },
}

pub(super) fn target(expression: &Expression) -> Option<Target<'_>> {
    if let Some(body) = anonymous_function(expression) {
        return Some(Target::Body(body));
    }

    if let Some(name) = named_function(expression) {
        return Some(Target::Name(name));
    }

    if let Some(required) = required_target(expression) {
        return Some(required);
    }

    named_path(expression).map(Target::Path)
}

pub(super) fn call_handler(call: &FunctionCall) -> Option<Target<'_>> {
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

/// A dotted variable such as `Handlers.onValue`. A path with one segment is a plain
/// name and was already handled by [`named_function`].
fn named_path(expression: &Expression) -> Option<Vec<String>> {
    let Expression::Var(Var::Expression(variable)) = expression else {
        return None;
    };
    let Prefix::Name(token) = variable.prefix() else {
        return None;
    };
    let mut path = vec![token.token().to_string()];

    for suffix in variable.suffixes() {
        let Suffix::Index(Index::Dot { name, .. }) = suffix else {
            return None;
        };
        path.push(name.token().to_string());
    }

    (path.len() > 1).then_some(path)
}

/// `require(script.Handlers).onValue`: the function is on the required module, not on a
/// local alias. The call's start byte lets the project layer find which module the
/// `require` named.
fn required_target(expression: &Expression) -> Option<Target<'_>> {
    let Expression::Var(Var::Expression(variable)) = unparenthesized(expression) else {
        return None;
    };

    match variable.prefix() {
        // `require(script.Handlers).onValue`
        Prefix::Name(token) if token.token().to_string() == "require" => {
            let mut suffixes = variable.suffixes();
            if !matches!(suffixes.next(), Some(Suffix::Call(Call::AnonymousCall(_)))) {
                return None;
            }
            Some(Target::Required {
                call: token.token().start_position().bytes(),
                field: single_dot(suffixes)?,
            })
        }
        // `(require(script.Handlers)).onValue`
        Prefix::Expression(inner) => {
            let Expression::FunctionCall(call) = unparenthesized(inner) else {
                return None;
            };
            if !is_require(call) {
                return None;
            }
            Some(Target::Required {
                call: call.start_position()?.bytes(),
                field: single_dot(variable.suffixes())?,
            })
        }
        _ => None,
    }
}

fn single_dot<'a>(mut suffixes: impl Iterator<Item = &'a Suffix>) -> Option<String> {
    let mut field = None;
    for suffix in suffixes.by_ref() {
        let Suffix::Index(Index::Dot { name, .. }) = suffix else {
            return None;
        };
        if field.replace(name.token().to_string()).is_some() {
            return None;
        }
    }
    field
}

fn is_require(call: &FunctionCall) -> bool {
    matches!(
        call.prefix(),
        Prefix::Name(token) if token.token().to_string() == "require"
    ) && call
        .suffixes()
        .any(|suffix| matches!(suffix, Suffix::Call(Call::AnonymousCall(_))))
}

fn unparenthesized(expression: &Expression) -> &Expression {
    match expression {
        Expression::Parentheses { expression, .. } => unparenthesized(expression),
        _ => expression,
    }
}

pub(super) fn is_server_invoke(variable: &Var) -> bool {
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
