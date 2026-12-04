//! Fixtures for `GB103`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use guardblox_core::{Alias, FileKind, ModelSource, Project, RunContext, SourceFile};
use guardblox_syntax::{LexedFile, ParsedFile};

use super::check;

fn module(path: &str, context: RunContext, source: &str) -> (SourceFile, LexedFile) {
    module_at(path, "", context, source)
}

fn module_at(
    path: &str,
    instance: &str,
    context: RunContext,
    source: &str,
) -> (SourceFile, LexedFile) {
    let relative = PathBuf::from(path);
    let file = SourceFile {
        path: PathBuf::from("/project").join(&relative),
        relative,
        kind: FileKind::Luau,
        instance_path: instance.to_owned(),
        class_name: "ModuleScript".to_owned(),
        run_context: context,
    };
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    (file, parsed.lexed())
}

fn findings(sources: Vec<(SourceFile, LexedFile)>) -> usize {
    findings_with(sources, Vec::new())
}

fn findings_with(sources: Vec<(SourceFile, LexedFile)>, aliases: Vec<Alias>) -> usize {
    let project = Project {
        root: PathBuf::from("/project"),
        files: sources.iter().map(|(file, _)| file.clone()).collect(),
        generated: 0,
        dependencies: Vec::new(),
        aliases,
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };
    let switches = BTreeMap::from([("GB103".to_owned(), "on".to_owned())]);
    check(&project, &sources, &switches).len()
}

#[test]
fn follows_a_client_value_into_a_required_module() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "local Purchases = require(script.Parent.Purchases)\n\
                 Remote.OnServerEvent:Connect(function(player, itemId)\n\
                 \tPurchases.buy(player, itemId)\n\
                 end)",
            ),
            module(
                "src/server/Purchases.luau",
                RunContext::Shared,
                "local Purchases = {}\n\
                 function Purchases.buy(player, itemId)\n\
                 \tplayer.leaderstats.Coins.Value -= itemId\n\
                 end\n\
                 return Purchases",
            ),
        ]),
        1
    );
}

#[test]
fn ignores_a_server_constant() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "local Purchases = require(script.Parent.Purchases)\n\
                 Remote.OnServerEvent:Connect(function(player)\n\
                 \tPurchases.buy(player, 1)\n\
                 end)",
            ),
            module(
                "src/server/Purchases.luau",
                RunContext::Shared,
                "local Purchases = {}\n\
                 function Purchases.buy(player, itemId)\n\
                 \tplayer.leaderstats.Coins.Value -= itemId\n\
                 end\n\
                 return Purchases",
            ),
        ]),
        0
    );
}

#[test]
fn respects_a_guard_inside_the_module() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "local Purchases = require(script.Parent.Purchases)\n\
                 Remote.OnServerEvent:Connect(function(player, itemId)\n\
                 \tPurchases.buy(player, itemId)\n\
                 end)",
            ),
            module(
                "src/server/Purchases.luau",
                RunContext::Shared,
                "local Purchases = {}\n\
                 function Purchases.buy(player, itemId)\n\
                 \tif typeof(itemId) ~= \"number\" then return end\n\
                 \tplayer.leaderstats.Coins.Value -= itemId\n\
                 end\n\
                 return Purchases",
            ),
        ]),
        0
    );
}

#[test]
fn follows_a_module_into_another_module() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "local Shop = require(script.Parent.Shop)\n\
                 Remote.OnServerEvent:Connect(function(player, itemId)\n\
                 \tShop.sell(player, itemId)\n\
                 end)",
            ),
            module(
                "src/server/Shop.luau",
                RunContext::Shared,
                "local Ledger = require(script.Parent.Ledger)\n\
                 local Shop = {}\n\
                 function Shop.sell(player, itemId)\n\
                 \tLedger.debit(player, itemId)\n\
                 end\n\
                 return Shop",
            ),
            module(
                "src/server/Ledger.luau",
                RunContext::Shared,
                "local Ledger = {}\n\
                 function Ledger.debit(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value -= amount\n\
                 end\n\
                 return Ledger",
            ),
        ]),
        1
    );
}

#[test]
fn resolves_a_luaurc_alias() {
    assert_eq!(
        findings_with(
            vec![
                module(
                    "src/server/Main.server.luau",
                    RunContext::Server,
                    "local Ledger = require(\"@shared/Ledger\")\n\
                     Remote.OnServerEvent:Connect(function(player, amount)\n\
                     \tLedger.debit(player, amount)\n\
                     end)",
                ),
                module(
                    "src/shared/Ledger.luau",
                    RunContext::Shared,
                    "local Ledger = {}\n\
                     function Ledger.debit(player, amount)\n\
                     \tplayer.leaderstats.Coins.Value -= amount\n\
                     end\n\
                     return Ledger",
                ),
            ],
            vec![Alias {
                name: "shared".to_owned(),
                path: PathBuf::from("/project/src/shared"),
            }],
        ),
        1
    );
}

#[test]
fn resolves_a_service_path_from_the_sourcemap() {
    assert_eq!(
        findings(vec![
            module_at(
                "src/server/Main.server.luau",
                "ServerScriptService/Main",
                RunContext::Server,
                "local Ledger = require(ReplicatedStorage.Shared.Ledger)\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tLedger.debit(player, amount)\n\
                 end)",
            ),
            module_at(
                "src/shared/Ledger.luau",
                "ReplicatedStorage/Shared/Ledger",
                RunContext::Shared,
                "local Ledger = {}\n\
                 function Ledger.debit(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value -= amount\n\
                 end\n\
                 return Ledger",
            ),
        ]),
        1
    );
}

#[test]
fn follows_a_colon_method() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "local Shop = require(script.Parent.Shop)\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tShop:buy(player, amount)\n\
                 end)",
            ),
            module(
                "src/server/Shop.luau",
                RunContext::Shared,
                "local Shop = {}\n\
                 function Shop:buy(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value -= amount\n\
                 end\n\
                 return Shop",
            ),
        ]),
        1
    );
}

#[test]
fn ignores_a_server_table_lookup_as_an_argument() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "local Purchases = require(script.Parent.Purchases)\n\
                 Remote.OnServerEvent:Connect(function(player, itemId)\n\
                 \tPurchases.buy(player, Catalog[itemId])\n\
                 end)",
            ),
            module(
                "src/server/Purchases.luau",
                RunContext::Shared,
                "local Purchases = {}\n\
                 function Purchases.buy(player, price)\n\
                 \tplayer.leaderstats.Coins.Value -= price\n\
                 end\n\
                 return Purchases",
            ),
        ]),
        0
    );
}

#[test]
fn ignores_a_module_that_is_never_required() {
    assert_eq!(
        findings(vec![
            module(
                "src/server/Main.server.luau",
                RunContext::Server,
                "Remote.OnServerEvent:Connect(function(player, itemId)\n\
                 \tprint(itemId)\n\
                 end)",
            ),
            module(
                "src/server/Unused.luau",
                RunContext::Shared,
                "local Unused = {}\n\
                 function Unused.buy(player, itemId)\n\
                 \tplayer.leaderstats.Coins.Value -= itemId\n\
                 end\n\
                 return Unused",
            ),
        ]),
        0
    );
}

#[test]
fn follows_a_require_through_a_local_service_alias() {
    assert_eq!(
        findings(vec![
            module_at(
                "src/server/Main.server.luau",
                "ServerScriptService/Main",
                RunContext::Server,
                "local RS = game:GetService(\"ReplicatedStorage\")\n\
                 local util = require(RS.util)\n\
                 RS.AddCash.OnServerEvent:Connect(function(player, amount)\n\
                 \tutil.Give(player, amount)\n\
                 end)",
            ),
            module_at(
                "src/shared/util.luau",
                "ReplicatedStorage/util",
                RunContext::Shared,
                "local M = {}\n\
                 function M.Give(player, amount)\n\
                 \tplayer.leaderstats.Cash.Value = amount\n\
                 end\n\
                 return M",
            ),
        ]),
        1
    );
}
