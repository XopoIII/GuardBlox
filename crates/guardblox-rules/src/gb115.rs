//! `GB115`: a server decision trusts a client-owned character property.
//!
//! The client owns its `Character`. A server that reads `Humanoid.WalkSpeed`,
//! `JumpPower`, `JumpHeight` or `HipHeight` to allow an action, or uses a child
//! inside the character as a status flag, is trusting state the client can change.
//!
//! The rule is opt-in. It scans conditions in every function body, recognises a
//! `CharacterAdded` callback parameter and a local bound from `player.Character`,
//! and reports a read only when the value is used as a condition, not when it is
//! printed or copied.

use std::collections::BTreeSet;

use guardblox_core::{Finding, Severity, Span};
use guardblox_syntax::full_moon::ast::{
    BinOp, Call, ElseIf, Expression, FunctionBody, FunctionCall, If, Prefix, Stmt, Suffix, While,
};
use guardblox_syntax::full_moon::node::Node as NodeTrait;
use guardblox_syntax::full_moon::visitors::Visitor;
use guardblox_taint::condition;

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB115",
    name: "client-owned-character-state",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a server decision reads a property the client owns",
    default_enabled: false,
};

/// Reports character properties used as server-side conditions.
pub struct Gb115;

impl Rule for Gb115 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut collect = Collect { hits: Vec::new() };
        collect.visit_ast(&ctx.parsed.ast);

        let mut out = Vec::new();
        for (span, subject, property) in collect.hits {
            if out.iter().any(|known: &Finding| known.span == span) {
                continue;
            }
            out.push(with_remediation(
                finding(
                    &META,
                    ctx,
                    span,
                    format!(
                        "the server makes a decision from the client-owned character state \
                         '{subject}.{property}'"
                    ),
                    Some(
                        "The client can change its Character and its children. Keep the \
                         state on the server, for example in an attribute or a server-side \
                         table, and read that instead."
                            .to_owned(),
                    ),
                ),
                "The client changes the character property locally, so the server sees the \
                 value the client chose.",
                "Store the flag on the server (`player:SetAttribute`, a server table or a \
                 server-set CollectionService tag) and read that instead.",
            ));
        }
        out
    }
}

struct Collect {
    hits: Vec<(Span, String, String)>,
}

impl Visitor for Collect {
    fn visit_function_body(&mut self, body: &FunctionBody) {
        let chars = character_bindings(body);
        scan_block(body.block(), &chars, &mut self.hits);
    }
}

fn character_bindings(body: &FunctionBody) -> BTreeSet<String> {
    let mut chars = BTreeSet::new();
    for parameter in body.parameters() {
        if let guardblox_syntax::full_moon::ast::Parameter::Name(token) = parameter {
            let name = token.token().to_string();
            if matches!(name.as_str(), "character" | "char" | "humanoid") {
                chars.insert(name);
            }
        }
    }
    collect_locals(body.block(), &mut chars);
    chars
}

fn collect_locals(block: &guardblox_syntax::full_moon::ast::Block, chars: &mut BTreeSet<String>) {
    for statement in block.stmts() {
        match statement {
            Stmt::LocalAssignment(statement) => {
                let expressions: Vec<&Expression> = statement.expressions().iter().collect();
                for (index, name) in statement.names().iter().enumerate() {
                    if expressions
                        .get(index)
                        .is_some_and(|expression| is_character(expression, chars))
                    {
                        chars.insert(name.token().to_string());
                    }
                }
            }
            Stmt::Do(statement) => collect_locals(statement.block(), chars),
            Stmt::If(statement) => collect_if(statement, chars),
            Stmt::While(statement) => collect_locals(statement.block(), chars),
            Stmt::Repeat(statement) => collect_locals(statement.block(), chars),
            Stmt::NumericFor(statement) => collect_locals(statement.block(), chars),
            Stmt::GenericFor(statement) => collect_locals(statement.block(), chars),
            _ => {}
        }
    }
}

fn collect_if(statement: &If, chars: &mut BTreeSet<String>) {
    collect_locals(statement.block(), chars);
    if let Some(branches) = statement.else_if() {
        for branch in branches {
            collect_else_if(branch, chars);
        }
    }
    if let Some(block) = statement.else_block() {
        collect_locals(block, chars);
    }
}

fn collect_else_if(branch: &ElseIf, chars: &mut BTreeSet<String>) {
    collect_locals(branch.block(), chars);
}

fn is_character(expression: &Expression, chars: &BTreeSet<String>) -> bool {
    let Some(binding) = condition::binding_of(expression) else {
        return false;
    };
    let path = binding.as_str();
    path == "player.Character"
        || path.starts_with("player.Character.")
        || chars
            .iter()
            .any(|name| path == name || path.starts_with(&format!("{name}.")))
}

fn scan_block(
    block: &guardblox_syntax::full_moon::ast::Block,
    chars: &BTreeSet<String>,
    hits: &mut Vec<(Span, String, String)>,
) {
    for statement in block.stmts() {
        match statement {
            Stmt::If(statement) => {
                scan_expression(statement.condition(), chars, hits);
                scan_block(statement.block(), chars, hits);
                if let Some(branches) = statement.else_if() {
                    for branch in branches {
                        scan_expression(branch.condition(), chars, hits);
                        scan_block(branch.block(), chars, hits);
                    }
                }
                if let Some(block) = statement.else_block() {
                    scan_block(block, chars, hits);
                }
            }
            Stmt::While(statement) => {
                scan_while(statement, chars, hits);
            }
            Stmt::Repeat(statement) => {
                scan_block(statement.block(), chars, hits);
                scan_expression(statement.until(), chars, hits);
            }
            Stmt::Do(statement) => scan_block(statement.block(), chars, hits),
            Stmt::NumericFor(statement) => scan_block(statement.block(), chars, hits),
            Stmt::GenericFor(statement) => scan_block(statement.block(), chars, hits),
            _ => {}
        }
    }
}

fn scan_while(statement: &While, chars: &BTreeSet<String>, hits: &mut Vec<(Span, String, String)>) {
    scan_expression(statement.condition(), chars, hits);
    scan_block(statement.block(), chars, hits);
}

fn scan_expression(
    expression: &Expression,
    chars: &BTreeSet<String>,
    hits: &mut Vec<(Span, String, String)>,
) {
    if let Some((base, property)) = property_read(expression, chars)
        && let Some(span) = span_of(expression)
    {
        hits.push((span, base, property));
    }

    if let Expression::FunctionCall(call) = expression
        && let Some((base, property)) = child_gate(call, chars)
        && let Some(span) = span_of(call)
    {
        hits.push((span, base, property));
    }

    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => {
            scan_expression(expression, chars, hits);
        }
        Expression::UnaryOperator { expression, .. } => scan_expression(expression, chars, hits),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            scan_binary(lhs, binop, rhs, chars, hits);
        }
        Expression::FunctionCall(call) => scan_call(call, chars, hits),
        Expression::IfExpression(expression) => {
            scan_expression(expression.condition(), chars, hits);
            scan_expression(expression.if_expression(), chars, hits);
            if let Some(branches) = expression.else_if_expressions() {
                for branch in branches {
                    scan_expression(branch.expression(), chars, hits);
                }
            }
            scan_expression(expression.else_expression(), chars, hits);
        }
        Expression::TableConstructor(table) => {
            for field in table.fields() {
                match field {
                    guardblox_syntax::full_moon::ast::Field::NameKey { value, .. }
                    | guardblox_syntax::full_moon::ast::Field::ExpressionKey { value, .. } => {
                        scan_expression(value, chars, hits);
                    }
                    guardblox_syntax::full_moon::ast::Field::NoKey(value) => {
                        scan_expression(value, chars, hits);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn scan_binary(
    lhs: &Expression,
    _binop: &BinOp,
    rhs: &Expression,
    chars: &BTreeSet<String>,
    hits: &mut Vec<(Span, String, String)>,
) {
    scan_expression(lhs, chars, hits);
    scan_expression(rhs, chars, hits);
}

fn scan_call(
    call: &FunctionCall,
    chars: &BTreeSet<String>,
    hits: &mut Vec<(Span, String, String)>,
) {
    for suffix in call.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(arguments)) => {
                if let guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses {
                    arguments,
                    ..
                } = arguments.as_ref()
                {
                    for argument in arguments {
                        scan_expression(argument, chars, hits);
                    }
                }
            }
            Suffix::Call(Call::MethodCall(method)) => {
                if let guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses {
                    arguments,
                    ..
                } = method.args()
                {
                    for argument in arguments {
                        scan_expression(argument, chars, hits);
                    }
                }
            }
            _ => {}
        }
    }
}

fn property_read(expression: &Expression, chars: &BTreeSet<String>) -> Option<(String, String)> {
    let Expression::Var(variable) = expression else {
        return None;
    };
    let binding = condition::binding_of_var(variable)?;
    let path = binding.as_str();
    let base = character_base(path, chars)?;
    let property = path.rsplit_once('.')?.1;
    (is_character_property(property) && path != base).then(|| (base, property.to_owned()))
}

fn child_gate(call: &FunctionCall, chars: &BTreeSet<String>) -> Option<(String, String)> {
    let base = match call.prefix() {
        Prefix::Name(token) => token.token().to_string(),
        _ => return None,
    };
    let method = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method),
        _ => None,
    })?;
    let method_name = method.name().token().to_string();
    if !matches!(
        method_name.as_str(),
        "FindFirstChild" | "WaitForChild" | "FindFirstChildOfClass"
    ) {
        return None;
    }
    if !chars.contains(&base) && base != "Character" {
        return None;
    }
    let child = string_argument(method.args())?;
    is_status_child(&child).then_some((base, child))
}

fn string_argument(arguments: &guardblox_syntax::full_moon::ast::FunctionArgs) -> Option<String> {
    let guardblox_syntax::full_moon::ast::FunctionArgs::Parentheses { arguments, .. } = arguments
    else {
        return None;
    };
    let expression = arguments.iter().next()?;
    let Expression::String(token) = expression else {
        return None;
    };
    match token.token().token_type() {
        guardblox_syntax::full_moon::tokenizer::TokenType::StringLiteral { literal, .. } => {
            Some(literal.to_string())
        }
        _ => None,
    }
}

fn is_status_child(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if [
        "head",
        "humanoid",
        "humanoidrootpart",
        "torso",
        "upper torso",
        "lowertorso",
        "arm",
        "leg",
        "face",
        "mesh",
        "shirt",
        "pants",
        "accessory",
        "animation",
    ]
    .iter()
    .any(|part| name.contains(part))
    {
        return false;
    }
    [
        "stun",
        "debuff",
        "buff",
        "effect",
        "status",
        "state",
        "flag",
        "cooldown",
        "invuln",
        "shield",
        "immune",
        "frozen",
        "burn",
        "poison",
        "slow",
        "admin",
        "permission",
    ]
    .iter()
    .any(|word| name.contains(word))
}

fn character_base<'a>(path: &'a str, chars: &'a BTreeSet<String>) -> Option<String> {
    if path == "player.Character" || path.starts_with("player.Character.") {
        return Some("player.Character".to_owned());
    }
    chars
        .iter()
        .find(|name| path == name.as_str() || path.starts_with(&format!("{name}.")))
        .cloned()
}

fn is_character_property(name: &str) -> bool {
    matches!(
        name,
        "WalkSpeed" | "JumpPower" | "JumpHeight" | "HipHeight" | "Jump" | "UseJumpPower"
    )
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    let start = node.start_position()?.bytes();
    let end = node.end_position()?.bytes();
    Some(Span::new(start, end))
}

#[cfg(test)]
mod tests {
    use guardblox_core::{FileKind, RunContext, SourceFile};
    use guardblox_syntax::ParsedFile;

    use super::Gb115;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Move.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Move.server.luau".into(),
            instance_path: "ServerScriptService/Move".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb115.check(&ctx).len()
    }

    #[test]
    fn fires_on_walkspeed_in_a_condition() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tif player.Character.Humanoid.WalkSpeed > 50 then return end\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn follows_a_local_character_binding() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal character = player.Character\n\
                 \tif character.Humanoid.JumpPower > 100 then return end\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_child_used_as_a_gate() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal character = player.Character\n\
                 \tif character:FindFirstChild(\"Stunned\") then return end\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_read_that_is_only_printed() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tprint(player.Character.Humanoid.WalkSpeed)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_health_in_a_condition() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tif player.Character.Humanoid.Health > 0 then return end\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_server_attribute() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tif player:GetAttribute(\"Stunned\") then return end\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn ignores_a_structural_child_gate() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal character = player.Character\n\
                 \tif character:FindFirstChild(\"HumanoidRootPart\") then return end\n\
                 end)"
            ),
            0
        );
    }
}
