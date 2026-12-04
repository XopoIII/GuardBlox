//! Rule fixtures for `GB113`.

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

    let root = std::env::temp_dir().join(format!("guardblox-gb113-cross-{}", std::process::id()));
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

    let root = std::env::temp_dir().join(format!("guardblox-gb113-field-{}", std::process::id()));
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
