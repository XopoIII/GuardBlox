//! `GB113`: a handler reads state, yields, then commits state without a lock.
//!
//! A remote handler that checks a balance, performs a yielding call and only then
//! writes the balance has a race: the client can send several requests before the
//! first write lands. The first version is a path walk over the function CFG. It
//! looks for a read of a state root, then a yielding call, then a write to the same
//! root, with no lock acquired before the yield.
//!
//! Opt-in until measured. The state-root list is deliberately narrow: a read and
//! write of an unrelated table should not become a race finding.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use guardblox_core::{Finding, Project, Severity, SourceFile, Span};
use guardblox_syntax::LexedFile;
use guardblox_syntax::full_moon::ast::{
    Block, Call, Expression, FunctionArgs, FunctionCall, Prefix, Stmt, Suffix, Var,
};
use guardblox_syntax::full_moon::node::Node as NodeTrait;
use guardblox_taint::{Cfg, Node, NodeId, condition};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

mod cross;

static META: RuleMeta = RuleMeta {
    id: "GB113",
    name: "yield-before-state-commit",
    severity: Severity::Warning,
    contexts: ContextMask::SERVER,
    summary: "a handler reads state, yields, then writes the same state without a lock",
    default_enabled: false,
};

/// Reports read-yield-write races in one handler.
pub struct Gb113;

impl Rule for Gb113 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in guardblox_taint::handlers(&ctx.parsed.ast) {
            analyze_body(handler.body.block(), ctx, false, &mut out);
        }
        out
    }
}

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(META.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => META.default_enabled,
    }
}

/// Follow a remote handler into local and required functions, and report a race
/// in a callee body.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }
    cross::check(project, sources)
}

/// Run the race walk over one function body.
pub(super) fn analyze_body(block: &Block, ctx: &FileCtx<'_>, locked: bool, out: &mut Vec<Finding>) {
    let cfg = Cfg::build(block);
    let mut seen = HashSet::new();
    let state = Race {
        locked,
        ..Race::default()
    };
    walk(&cfg, cfg.entry(), state, ctx, out, &mut seen);
}

/// Whether a write path is open, and whether a lock was taken before the yield.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
struct Race {
    reads: BTreeSet<String>,
    yielded: BTreeSet<String>,
    rechecked: BTreeSet<String>,
    open: bool,
    locked: bool,
}

/// One event in a node's evaluation order.
#[derive(Debug, Clone)]
enum Event {
    Read(String),
    Write(String),
    Recheck(String),
    Yield,
    Lock,
}

fn walk(
    cfg: &Cfg<'_>,
    node: NodeId,
    mut state: Race,
    ctx: &FileCtx<'_>,
    out: &mut Vec<Finding>,
    seen: &mut HashSet<(NodeId, Race)>,
) {
    if !seen.insert((node, state.clone())) {
        return;
    }

    for event in events(cfg.node(node)) {
        match event {
            Event::Read(base) => {
                state.reads.insert(base);
            }
            Event::Yield => {
                if !state.locked && !state.reads.is_empty() {
                    state.yielded.extend(state.reads.iter().cloned());
                    state.open = true;
                }
            }
            Event::Lock => state.locked = true,
            Event::Recheck(base) => {
                state.rechecked.insert(base.clone());
                state.yielded.remove(&base);
            }
            Event::Write(base) => {
                if state.open
                    && state.yielded.contains(&base)
                    && let Some(span) = node_span(cfg.node(node))
                    && !out.iter().any(|known: &Finding| known.span == span)
                {
                    out.push(with_remediation(
                        finding(
                            &META,
                            ctx,
                            span,
                            format!(
                                "the handler reads '{base}', yields, then writes it again \
                                 without a lock"
                            ),
                            Some(
                                "Another request can pass the same read before the first \
                                 write returns. Take a per-player lock before the yield, or \
                                 make the update atomic (for example `UpdateAsync` on the \
                                 server-owned value)."
                                    .to_owned(),
                            ),
                        ),
                        "Two requests pass the same balance check before the first write \
                         lands, so both grants are applied.",
                        "Take a per-player lock before the read and release it after the write, \
                         or make the state change atomic on the server.",
                    ));
                }
            }
        }
    }

    for edge in cfg.graph().edges(node) {
        walk(cfg, edge.to, state.clone(), ctx, out, seen);
    }
}

fn events(node: &Node<'_>) -> Vec<Event> {
    let mut out = Vec::new();
    match node {
        Node::Condition(expression) => {
            expression_events(expression, &mut out);
            recheck_event(expression, &mut out);
        }
        Node::Stmt(Stmt::LocalAssignment(statement)) => {
            for expression in statement.expressions() {
                expression_events(expression, &mut out);
            }
        }
        Node::Stmt(Stmt::Assignment(statement)) => {
            for expression in statement.expressions() {
                expression_events(expression, &mut out);
            }
            for variable in statement.variables() {
                if let Some(base) = var_base(variable) {
                    out.push(Event::Write(base));
                }
                if is_lock_var(variable) {
                    out.push(Event::Lock);
                }
            }
        }
        Node::Stmt(Stmt::CompoundAssignment(statement)) => {
            let base = var_base(statement.lhs());
            if let Some(base) = &base {
                out.push(Event::Read(base.clone()));
            }
            expression_events(statement.rhs(), &mut out);
            if let Some(base) = base {
                out.push(Event::Write(base));
            }
        }
        Node::Stmt(Stmt::FunctionCall(call)) => call_events(call, &mut out),
        Node::Last(guardblox_syntax::full_moon::ast::LastStmt::Return(statement)) => {
            for expression in statement.returns() {
                expression_events(expression, &mut out);
            }
        }
        _ => {}
    }
    out
}

fn recheck_event(expression: &Expression, out: &mut Vec<Event>) {
    let Expression::BinaryOperator { lhs, binop, rhs } = expression else {
        return;
    };
    if !matches!(
        binop,
        guardblox_syntax::full_moon::ast::BinOp::TwoEqual(_)
            | guardblox_syntax::full_moon::ast::BinOp::TildeEqual(_)
    ) {
        return;
    }
    for (left, right) in [(lhs.as_ref(), rhs.as_ref()), (rhs.as_ref(), lhs.as_ref())] {
        let Some(binding) = condition::binding_of(left) else {
            continue;
        };
        let Some(base) = state_base(&binding) else {
            continue;
        };
        if fresh_lookup(right) {
            out.push(Event::Recheck(base));
        }
    }
}

fn fresh_lookup(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(call) => last_method(call)
            .is_some_and(|name| matches!(name.as_str(), "get" | "Get" | "GetAsync")),
        Expression::Var(Var::Expression(variable)) => variable
            .suffixes()
            .any(|suffix| matches!(suffix, Suffix::Index(_))),
        Expression::Parentheses { expression, .. } => fresh_lookup(expression),
        _ => false,
    }
}

fn expression_events(expression: &Expression, out: &mut Vec<Event>) {
    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => {
            expression_events(expression, out);
        }
        Expression::UnaryOperator { expression, .. } => expression_events(expression, out),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            expression_events(lhs, out);
            expression_events(rhs, out);
        }
        Expression::Var(variable) => {
            if let Some(base) = var_base(variable) {
                out.push(Event::Read(base));
            }
        }
        Expression::FunctionCall(call) => call_events(call, out),
        Expression::IfExpression(expression) => {
            expression_events(expression.condition(), out);
            expression_events(expression.if_expression(), out);
            if let Some(branches) = expression.else_if_expressions() {
                for branch in branches {
                    expression_events(branch.expression(), out);
                }
            }
            expression_events(expression.else_expression(), out);
        }
        Expression::TableConstructor(table) => {
            for field in table.fields() {
                match field {
                    guardblox_syntax::full_moon::ast::Field::NameKey { value, .. }
                    | guardblox_syntax::full_moon::ast::Field::ExpressionKey { value, .. } => {
                        expression_events(value, out);
                    }
                    guardblox_syntax::full_moon::ast::Field::NoKey(value) => {
                        expression_events(value, out);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn call_events(call: &FunctionCall, out: &mut Vec<Event>) {
    for suffix in call.suffixes() {
        if let Suffix::Call(Call::MethodCall(method)) = suffix {
            for argument in argument_values(method.args()) {
                expression_events(argument, out);
            }
        }
        if let Suffix::Call(Call::AnonymousCall(arguments)) = suffix {
            for argument in argument_values(arguments) {
                expression_events(argument, out);
            }
        }
    }
    if condition::call_path(call)
        .last()
        .is_some_and(|name| matches!(name.as_str(), "pcall" | "xpcall"))
    {
        let arguments: Vec<&Expression> = call
            .suffixes()
            .filter_map(|suffix| match suffix {
                Suffix::Call(Call::AnonymousCall(arguments)) => Some(argument_values(arguments)),
                Suffix::Call(Call::MethodCall(method)) => Some(argument_values(method.args())),
                _ => None,
            })
            .flatten()
            .collect();
        for argument in arguments {
            if let Expression::Function(function) = argument {
                linear_events(function.body().block(), out);
            }
        }
    }

    if is_yield_call(call) {
        out.push(Event::Yield);
    }
    if is_lock_call(call) {
        out.push(Event::Lock);
    }
}

fn linear_events(block: &Block, out: &mut Vec<Event>) {
    for statement in block.stmts() {
        out.extend(events(&Node::Stmt(statement)));
    }
    if let Some(last) = block.last_stmt() {
        out.extend(events(&Node::Last(last)));
    }
}

fn argument_values(arguments: &FunctionArgs) -> Vec<&Expression> {
    match arguments {
        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().collect(),
        _ => Vec::new(),
    }
}

fn is_yield_call(call: &FunctionCall) -> bool {
    let path = condition::call_path(call);
    if matches!(
        path.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["task", "wait"] | ["wait"]
    ) {
        return true;
    }

    let method = last_method(call);
    matches!(
        method.as_deref(),
        Some(
            "GetAsync"
                | "SetAsync"
                | "UpdateAsync"
                | "RemoveAsync"
                | "IncrementAsync"
                | "PostAsync"
                | "RequestAsync"
                | "GetProductInfo"
                | "UserOwnsGamePassAsync"
                | "FilterStringAsync"
                | "GetNonChatStringForBroadcastAsync"
                | "InvokeClient"
                | "Wait"
        )
    ) || path
        .last()
        .is_some_and(|name| matches!(name.as_str(), "wait" | "Wait"))
}

fn is_lock_call(call: &FunctionCall) -> bool {
    if last_method(call)
        .as_deref()
        .is_some_and(|name| matches!(name, "Lock" | "Acquire" | "TryLock" | "LockAsync"))
    {
        return true;
    }

    last_method(call).as_deref() == Some("SetAttribute")
        && call.suffixes().any(|suffix| {
            let Suffix::Call(Call::MethodCall(method)) = suffix else {
                return false;
            };
            argument_values(method.args())
                .first()
                .is_some_and(|argument| {
                    let text = argument.to_string().to_ascii_lowercase();
                    text.contains("lock") || text.contains("busy") || text.contains("transaction")
                })
        })
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes()
        .filter_map(|suffix| match suffix {
            Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
            _ => None,
        })
        .last()
}

fn var_base(variable: &Var) -> Option<String> {
    if let Some(binding) = condition::binding_of_var(variable) {
        return state_base(&binding);
    }

    let Var::Expression(variable) = variable else {
        return None;
    };
    let Prefix::Name(token) = variable.prefix() else {
        return None;
    };
    if !variable
        .suffixes()
        .any(|suffix| matches!(suffix, Suffix::Index(_)))
    {
        return None;
    }
    let name = token.token().to_string();
    state_base(&guardblox_taint::Binding::new(name))
}

fn state_base(binding: &guardblox_taint::Binding) -> Option<String> {
    let path = binding.as_str();
    let mut parts = path.split('.');
    let first = parts.next()?;
    let second = parts.next();

    let base = match (first, second) {
        ("player", Some(second)) if is_player_state(second) => format!("player.{second}"),
        ("profile", Some("Data")) => "profile.Data".to_owned(),
        (first, _) if is_root(first) => first.to_owned(),
        _ => return None,
    };
    Some(base)
}

fn is_root(name: &str) -> bool {
    matches!(
        name,
        "profile"
            | "data"
            | "stats"
            | "state"
            | "store"
            | "save"
            | "saved"
            | "inventory"
            | "balance"
            | "wallet"
            | "account"
            | "cache"
            | "leaderstats"
            | "session"
            | "record"
    )
}

fn is_player_state(name: &str) -> bool {
    matches!(
        name,
        "leaderstats" | "Inventory" | "Data" | "Profile" | "stats" | "Wallet"
    )
}

fn is_lock_var(variable: &Var) -> bool {
    let text = variable.to_string().to_ascii_lowercase();
    ["lock", "busy", "mutex", "active", "transaction", "debounce"]
        .iter()
        .any(|word| text.contains(word))
}

fn node_span(node: &Node<'_>) -> Option<Span> {
    match node {
        Node::Stmt(statement) => span_of(*statement),
        Node::Last(statement) => span_of(*statement),
        Node::Condition(expression) => span_of(*expression),
        Node::Entry | Node::Exit | Node::ClearVars(_) => None,
    }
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

    use super::Gb113;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Trade.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Trade.server.luau".into(),
            instance_path: "ServerScriptService/Trade".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb113.check(&ctx).len()
    }

    #[test]
    fn fires_on_read_yield_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
                 \tprofile.Coins -= 10\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_when_the_write_happens_before_the_yield() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tprofile.Coins -= 10\n\
                 \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn stays_quiet_when_a_lock_is_taken_before_the_yield() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tlocal busy = {}\n\
                 \tbusy[player] = true\n\
                 \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
                 \tprofile.Coins -= 10\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn does_not_mix_unrelated_tables() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tlocal other = Other[player]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
                 \tother.Coins -= 10\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_handler_without_a_yield() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tprofile.Coins -= 10\n\
                 end)"
            ),
            0
        );
    }
    #[test]
    fn follows_a_dispatcher_into_a_required_module() {
        use std::collections::BTreeMap;
        use std::path::PathBuf;

        use guardblox_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
        use guardblox_syntax::ParsedFile;

        let root =
            std::env::temp_dir().join(format!("guardblox-gb113-cross-{}", std::process::id()));
        let source = root.join("src/server");
        std::fs::create_dir_all(&source).expect("temp project");
        let main_path = source.join("Main.server.luau");
        let market_path = source.join("Market.luau");
        std::fs::write(
            &main_path,
            "local Market = require(script.Parent.Market)\n\
             Remote.OnServerEvent:Connect(function(player)\n\
             \tMarket.buy(player)\n\
             end)\n",
        )
        .expect("main");
        std::fs::write(
            &market_path,
            "local Market = {}\n\
             function Market.buy(player)\n\
             \tlocal profile = Profiles[player]\n\
             \tif profile.Coins < 10 then return end\n\
             \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
             \tprofile.Coins -= 10\n\
             end\n\
             return Market\n",
        )
        .expect("market");

        let files = vec![
            SourceFile {
                path: main_path.clone(),
                relative: PathBuf::from("src/server/Main.server.luau"),
                kind: FileKind::Luau,
                instance_path: String::new(),
                class_name: "Script".to_owned(),
                run_context: RunContext::Server,
            },
            SourceFile {
                path: market_path.clone(),
                relative: PathBuf::from("src/server/Market.luau"),
                kind: FileKind::Luau,
                instance_path: String::new(),
                class_name: "ModuleScript".to_owned(),
                run_context: RunContext::Shared,
            },
        ];
        let project = Project {
            root: root.clone(),
            files: files.clone(),
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };
        let sources = files
            .iter()
            .map(|file| {
                let text = std::fs::read_to_string(&file.path).expect("read");
                let parsed = ParsedFile::parse(&text).expect("parse");
                (file.clone(), parsed.lexed())
            })
            .collect::<Vec<_>>();
        let switches = BTreeMap::from([("GB113".to_owned(), "on".to_owned())]);
        let findings = super::check(&project, &sources, &switches);
        let _ = std::fs::remove_dir_all(root);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, PathBuf::from("src/server/Market.luau"));
    }
    #[test]
    fn a_lock_wrapper_suppresses_a_callee_race() {
        use std::collections::BTreeMap;
        use std::path::PathBuf;

        use guardblox_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
        use guardblox_syntax::ParsedFile;

        fn run(locked: bool) -> usize {
            let root = std::env::temp_dir().join(format!(
                "guardblox-gb113-lock-{}-{}",
                std::process::id(),
                locked
            ));
            let source = root.join("src/server");
            std::fs::create_dir_all(&source).expect("temp project");
            let main_path = source.join("Main.server.luau");
            let market_path = source.join("Market.luau");
            std::fs::write(
                &main_path,
                "local Market = require(script.Parent.Market)\n\
                 Remote.OnServerEvent:Connect(function(player)\n\
                 \tMarket.buy(player.UserId)\n\
                 end)\n",
            )
            .expect("main");
            let body = if locked {
                "return locked(userId, function()\n\
                 \t\tstake(userId)\n\
                 \tend)\n"
            } else {
                "stake(userId)\n"
            };
            let text = format!(
                "local Market = {{}}\n\
                 local function locked(_userId, body) return body() end\n\
                 local function stake(userId)\n\
                 \tlocal profile = Profiles[userId]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tpcall(function() return Listings:GetAsync(\"k\") end)\n\
                 \tprofile.Coins -= 10\n\
                 end\n\
                 function Market.buy(userId)\n\
                 \t{body}\
                 end\n\
                 return Market\n"
            );
            std::fs::write(&market_path, text).expect("market");

            let files = vec![
                SourceFile {
                    path: main_path,
                    relative: PathBuf::from("src/server/Main.server.luau"),
                    kind: FileKind::Luau,
                    instance_path: String::new(),
                    class_name: "Script".to_owned(),
                    run_context: RunContext::Server,
                },
                SourceFile {
                    path: market_path,
                    relative: PathBuf::from("src/server/Market.luau"),
                    kind: FileKind::Luau,
                    instance_path: String::new(),
                    class_name: "ModuleScript".to_owned(),
                    run_context: RunContext::Shared,
                },
            ];
            let project = Project {
                root: root.clone(),
                files: files.clone(),
                generated: 0,
                dependencies: Vec::new(),
                aliases: Vec::new(),
                model: ModelSource::Suffixes,
                notes: Vec::new(),
            };
            let sources = files
                .iter()
                .map(|file| {
                    let text = std::fs::read_to_string(&file.path).expect("read");
                    let parsed = ParsedFile::parse(&text).expect("parse");
                    (file.clone(), parsed.lexed())
                })
                .collect::<Vec<_>>();
            let switches = BTreeMap::from([("GB113".to_owned(), "on".to_owned())]);
            let findings = super::check(&project, &sources, &switches);
            let _ = std::fs::remove_dir_all(root);
            findings.len()
        }

        assert_eq!(run(false), 1);
        assert_eq!(run(true), 0);
    }
    #[test]
    fn follows_an_injected_dependency_field() {
        use std::collections::BTreeMap;
        use std::path::PathBuf;

        use guardblox_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
        use guardblox_syntax::ParsedFile;

        let root =
            std::env::temp_dir().join(format!("guardblox-gb113-field-{}", std::process::id()));
        let dir = root.join("src/server");
        std::fs::create_dir_all(&dir).expect("temp project");
        let main_path = dir.join("Main.server.luau");
        let handlers_path = dir.join("Handlers.luau");
        let market_path = dir.join("Market.luau");
        std::fs::write(
            &main_path,
            "local Handlers = require(script.Parent.Handlers)\n\
             local Market = require(script.Parent.Market)\n\
             local handlers = Handlers.new({ market = Market })\n\
             Remote.OnServerEvent:Connect(function(player)\n\
             \thandlers:handle(player)\n\
             end)\n",
        )
        .expect("main");
        std::fs::write(
            &handlers_path,
            "local Handlers = {}\n\
             function Handlers.new(deps) return { deps = deps } end\n\
             function Handlers.handle(self, player)\n\
             \tself.deps.market:buy(player)\n\
             end\n\
             return Handlers\n",
        )
        .expect("handlers");
        std::fs::write(
            &market_path,
            "local Market = {}\n\
             function Market.buy(player)\n\
             \tlocal profile = Profiles[player]\n\
             \tif profile.Coins < 10 then return end\n\
             \tpcall(function() return Listings:GetAsync(\"k\") end)\n\
             \tprofile.Coins -= 10\n\
             end\n\
             return Market\n",
        )
        .expect("market");

        let files = vec![
            (
                main_path,
                PathBuf::from("src/server/Main.server.luau"),
                "Script",
                RunContext::Server,
            ),
            (
                handlers_path,
                PathBuf::from("src/server/Handlers.luau"),
                "ModuleScript",
                RunContext::Shared,
            ),
            (
                market_path,
                PathBuf::from("src/server/Market.luau"),
                "ModuleScript",
                RunContext::Shared,
            ),
        ]
        .into_iter()
        .map(|(path, relative, class_name, run_context)| SourceFile {
            path,
            relative,
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: class_name.to_owned(),
            run_context,
        })
        .collect::<Vec<_>>();
        let project = Project {
            root: root.clone(),
            files: files.clone(),
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };
        let sources = files
            .iter()
            .map(|file| {
                let text = std::fs::read_to_string(&file.path).expect("read");
                let parsed = ParsedFile::parse(&text).expect("parse");
                (file.clone(), parsed.lexed())
            })
            .collect::<Vec<_>>();
        let switches = BTreeMap::from([("GB113".to_owned(), "on".to_owned())]);
        let findings = super::check(&project, &sources, &switches);
        let _ = std::fs::remove_dir_all(root);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, PathBuf::from("src/server/Market.luau"));
    }
    #[test]
    fn a_session_recheck_after_yield_suppresses_the_write() {
        let source = |recheck: bool| {
            format!(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tif profile.Coins < 10 then return end\n\
                 \tpcall(function() return Listings:GetAsync(\"k\") end)\n\
                 {}\tprofile.Coins -= 10\n\
                 end)",
                if recheck {
                    "\tif Profiles[player] ~= profile then return end\n"
                } else {
                    ""
                }
            )
        };
        assert_eq!(check(&source(true)), 0);
        assert_eq!(check(&source(false)), 1);
    }
}
