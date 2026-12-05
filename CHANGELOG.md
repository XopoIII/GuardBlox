# Changelog

## v2.10.0 - 2026-12-05

Semantics overrides and report metadata.

### Added

- `[semantics.luneblox]` and `[semantics.lute]` add sources, source calls, command, path,
  URL and log sinks, and sanitizers to the built-in tables.
- `Finding` now carries `namespace` (`gb`, `luneblox`, `lute`, `custom`) and `targets` in
  JSON and SARIF.
- `Rule::check_with` passes the project semantics to a rule without changing the plain
  `check` API.

### Changed

- `TargetMask` lives in `plut-core` and is re-exported by `plut-rules`.
- `plut trace` prints the effective semantics table, including overrides.

## v2.9.0 - 2026-12-05

Trace output for the standalone runtimes.

### Added

- `plut trace` prints the exact source and sink tables for a `luneblox` or `lute` target.
- `plut_rules::semantics_for` and `SemanticsSummary` expose the same tables to embedders.

## v2.8.0 - 2026-12-05

Rule target metadata.

### Changed

- `RuleMeta` now carries `targets`, so every rule declares its runtime applicability next
  to its confidence, CWE and contexts.
- `targets_for` reads that metadata and `enabled_for` uses it directly; the central rule
  ID list is gone.
- No rule IDs, severities, findings or messages changed.

## v2.7.1 - 2026-12-05

Shared taint engine for the standalone runtimes.

### Changed

- LuneBlox and Lute now use one intraprocedural engine. Each runtime supplies only its
  source and sink tables, so the two rule sets cannot drift apart.
- No rule IDs, severities, findings or messages changed.

## v2.7.0 - 2026-12-05

Lute semantics and the LT rules.

### Added

- Lute rules on the `lute` target:
  - `LT001` command injection through `process.run` / `process.system`;
  - `LT002` path traversal through `@std/fs`;
  - `LT003` SSRF through `net.request` / `net.websocket`;
  - `LT004` plaintext HTTP in `net.request` / `net.websocket`;
  - `LT005` secret-shaped values written to the console.
- Lute sources: `process.args`, `process.env`, `io.input`, `fs.readFileToString`,
  `net.request`, `net.websocket` and `json.deserialize`.
- `require("@std/...")` and `require("@lute/...")` are resolved, including aliases.
- Rule docs for every `LT` rule and a Lute section in the outside-Roblox guide.

## v2.6.0 - 2026-12-05

LuneBlox naming for the standalone target and rules.

### Changed

- The runtime target is now `luneblox`; the old `lune` value is no longer accepted.
- `LN001`-`LN005` are now `LNB001`-`LNB005`, with `luneblox-*` rule names.
- Documentation and output refer to LuneBlox. Module specifiers in analyzed code stay
  `@lune/...`, because LuneBlox keeps that namespace for compatibility.

## v2.5.0 - 2026-12-05

Lune semantics and the first standalone runtime rules.

### Added

- Lune rules on the `lune` target:
  - `LN001` command injection through `process.exec` / `process.create`;
  - `LN002` path traversal through the `fs` functions;
  - `LN003` SSRF through `net.request`;
  - `LN004` plaintext HTTP in `net.request`;
  - `LN005` secret-shaped values written to the console.
- Lune sources: `process.args`, `process.env`, `stdio.stdin`, `fs.readFile`,
  `fs.readDir`, `fs.metadata`, `net.request`, `serde.decode`, and the request parameter
  of `net.serve`.
- `require("@lune/...")` is resolved, including aliases such as
  `local f = require("@lune/fs")`.
- Rule docs for every `LN` rule and a guide for analyzing plain Luau and Lune projects.

### Changed

- `LN` rules run only when the project targets `lune`; a plain tree still defaults to
  `bare`.

## v2.4.0 - 2026-12-05

Plain Luau projects and runtime targets.

### Added

- `[project] model = "auto" | "rojo" | "plain"` and `--model`.
- `[project] targets = "auto" | ["roblox", "luneblox", "lute", "bare"]` and repeatable
  `--target`.
- `TargetMask`: generic Luau rules (`GB201`, `GB202`, `GB203`, `GB204`, `GB304`,
  `GB308`, `GB401`, `GB402`, `GB403`) run on any target; Roblox-only rules are skipped
  outside a Roblox target.
- `--list-rules` shows each rule's targets; `--explain` names them.
- `plut init` writes `model = "auto"` and `targets = "auto"`.

### Changed

- In `auto`, a tree without a Rojo project/sourcemap is treated as `plain`.
- In `plain`, only explicit `.server.luau` / `.client.luau` suffixes set the run context;
  directory names such as `src/server` are not guessed.
- A plain tree defaults to the `bare` target, so Roblox rules do not fire on Lune/Lute
  code by accident.
- `GB304` now runs in every context, so it also works on plain Luau.

## v2.3.0 - 2026-12-05

Bandit-style adoption features: inline suppression, rule selection and discovery,
confidence thresholds, and SARIF rule metadata.

### Added

- `-- nosec` and `-- plut-ignore` inline suppression, with optional rule IDs;
  `-- plut-ignore-next-line` and `-- plut-ignore-file`. `GB000` is never suppressed.
  `--show-suppressed` prints what was removed.
- `--tests ID,ID` and `--skips ID,ID` on the command line.
- `--min-confidence low|medium|high`.
- `--list-rules` and `--explain ID`.
- `plut init` creates a minimal `plut.toml` and `.plut/rules/`.
- Confidence and CWE on every built-in rule; SARIF `tool.driver.rules` now carries rule
  names, summaries, help URLs, default levels, confidence and CWE.
- JSON schema 2 adds confidence and CWE to findings.

### Changed

- The human summary reports suppressed findings separately.

## v2.2.0 - 2026-12-05

Custom rules get an AST and taint facts, and findings carry a confidence and CWE.

### Added

- `luau.parse`-based AST access for custom rules through `api.ast(file)` on LuneBlox
  0.14.0 and newer. The AST exposes stable node kinds, byte spans, line/column
  positions, source text, parent/children links, call names and call arguments.
- Per-file taint facts in the custom-rule manifest: handlers, client-controlled
  parameters and tainted bindings. Rules query them with `api.is_tainted(value)`.
- Rule fields `confidence`, `cwe`, `targets` and `requires`; rules that need an
  unavailable capability are skipped with a note.
- `Finding.confidence` and `Finding.cwe`, serialized in JSON and passed through the
  same report path as built-in findings.

### Changed

- The custom-rule manifest is protocol 2 and includes `runtime`, `model`, `targets`
  and per-file `taint` facts.
- Token rules keep working unchanged; `api.tokens` and `api.lines` are deprecated
  in the docs but not removed.

## v2.1.2 - 2026-12-05

A patch release for the self-owned lookup-key precision fix and a wider measurement pass:
four new GB118 public positives, two GB117 vehicle frameworks outside A-Chassis, and
fourteen small games in the precision corpus.


### Added

- Four GB118 public positives (`metauni/metauniOS`, `EveryoneDestroysTheWorld/stage-maker`,
  `orangeydev/Shovel-Champions`, `sakurafluff/code-base`) and the `Kynn274/RobloxLua`
  negative; the GB118 corpus is now 31 projects (5 positives, 19 negatives, 7 edges).
- Two GB117 projects outside A-Chassis: `Ransomwave/BetterChassis` (positive) and
  `Hohojae7/MotoRig` (negative); the corpus is now 17 projects (13 positives, 4 negatives).
- Fourteen small game projects in the precision corpus; the `c` tier is now 23 projects.

### Fixed

- A self-owned lookup key keeps its ownership when it is passed as a call argument:
  `pets:FindFirstChild(player.Name):FindFirstChild(petName):Destroy()` is quiet. The
  argument fold started at `Clean`, and joining `Clean` dropped the `SELF_OWNED_MUST`
  fact before the lookup saw it.

## v2.1.1 - 2026-12-05

A patch release for the post-2.1.0 precision fixes and the remaining handler-resolution and closure limits.


### Added

- `GB117` resolves a handler in a nested table path (`Module.Handlers.onHorn`,
  `localHandlers.Group.onHorn`).
- `GB118` follows a closure stored in a local (`local destroy = function() ... end;
  destroy()`) and a local function called later.
- Seven pinned negatives from the 46-project scan; the GB118 corpus is now 25 projects
  (1 positive, 18 negatives, 6 edges).
- The GB117 corpus grows to 15 projects (12 positives, 3 negatives), adding four newer
  A-Chassis forks and two older ones.

### Fixed

- A property write of a selected value no longer marks the container as client-selected:
  `part.CFrame = template.CFrame; part:Destroy()` is quiet. A wider scan of 46 public
  projects now reports no GB118 or GB117 findings.

## v2.1.0 - 2026-12-05

Plut 2.1 adds ownership provenance: values that belong to the requesting player, their
plot or their vehicle; ownership guards that only protect the branch they cover; helper
return values; and closures passed to `task.defer` and friends. `GB117` also gets a
pinned public corpus and a more precise action guard.

### Added

- `GB117` follows a handler stored in a table literal (`local Handlers = { onHorn =
  function ... }`) and one exported from a module (`return { onHorn = function ... }`),
  in addition to function declarations, assignments and aliases.
- `GB117` matches a plugin remote by the script's parent instance
  (`script.Parent.OnServerEvent`), so the A-Chassis `Scripts/Plugins/Tires/Server.luau`
  is the `Tires` remote even though the call does not name it.
- A pinned `GB117` corpus: A-Chassis and seven public forks. The official project and six
  forks produce two findings each; one fork produces one; a guarded `Mobile` handler is the
  negative row.
- `GB118` follows a helper's return value: `local item = getItem(id)` is reported when
  `getItem` returns a client-selected instance and the call carries a tainted argument.
- `GB118` analyzes a closure passed to `task.defer`, `task.spawn`, or `task.delay` with
  the captured taint, so a deferred `item:Destroy()` is reported.
- Ownership checks also recognize `x.OwnerUserId`, `x.OwnerId`, and
  `x:GetAttribute("OwnerUserId")` / `"OwnerId"` against `player.UserId`.

### Changed

- `GB117` only reads `OnServerEvent` connections, not every `.Connect`, and only analyzes
  server-context files in the project pass.
- `GB117` skips a handler that does not read the player or a client argument.
- `GB117` requires an ownership check before the first call or assignment that can act
  on the car; a check after the action no longer suppresses the finding.
- `GB117` is direction-aware for a simple ownership comparison: `~=` protects the code
  after a guard clause, `==` protects its then-branch, and a reversed check does not
  suppress the finding.
- The project pass walks calls nested in assignments and conditions, and `GB118` runs a
  two-pass return-summary analysis before the sink pass.
- Ownership is a must-fact across a control-flow join: a value self-owned on one branch
  and shared on another is no longer treated as the player's, so the shared branch can
  report.

### Fixed

- `GB118` checks ownership at the sink through a CFG fact: `x.Owner.Value == player`,
  `x.Owner.Value ~= player`, and `x:GetAttribute("Owner") == player.UserId` protect only
  the branch that reaches the sink. A check after the sink, or for another object, no
  longer suppresses the finding.
- `GB118` reports an inline unparent, `Items.itemsLUT[id].Parent = nil`, not only a bound
  local.
- `GB118` no longer treats a client index into the player's own backpack or character, or
  the player's own key into a server table (`playerCars[player.UserId]`), as a
  client-selected instance. The handler's player parameter now carries `SELF_OWNED`
  provenance, which survives lookups, indexing, field paths (`plot.Items`) and a helper
  called with the player (`Plots.get(player)`). A helper called with a client id stays
  selected.
- An index into a client-owned table (`clientTable[id]`) stays `GB111`, not `GB118`.

## v2.0.0 - 2026-12-04

Plut 2.0 is the first tagged release under the Plut name. The rule behavior and defaults
are unchanged; the command, configuration, cache and crate names moved. `plut-core`
continued publishing through the rename, so 2.0.0 is the first complete set of crates.

### Breaking

| 1.x | 2.0 |
| --- | --- |
| `guardblox` binary | `plut` |
| `guardblox.toml` | `plut.toml` |
| `GUARDBLOX_ALL_RULES` | `PLUT_ALL_RULES` |
| `.guardblox/` cache | `.plut/` |
| `guardblox-*` crates | `plut-*` crates |
| `XopoIII/GuardBlox` action | `XopoIII/Plut` action |

The migration is a rename only: findings, rule IDs, exit codes, config keys and report
schemas keep their meaning. `GB117` and `GB118` remain opt-in.

### Added

- All seven crates are published from the same tag: `plut-syntax`, `plut-core`,
  `plut-taint`, `plut-report`, `plut-rules`, `plut-metrics` and `plut-cli`.
- Every crate ships a `README.md`, so crates.io shows the description. The old
  `plut-core` 1.16.0 warning is historical and cannot be changed retroactively.
- `GB118` covers `WaitForChild`, `GetChildren`/`GetDescendants`, `Parent = nil`, helper
  modules, and a client-key index into a server table such as `Items.itemsLUT[uuid]`.
- The pinned GB118 public corpus with `BSheII/KatsCafe` as the first confirmed positive.

### Measurement

- GB118 public corpus: 18 projects, 1 positive with 2 findings, 11 negatives, 6 edges,
  0 mismatches.
- Vulnerable corpus: 9 of 9.
- Public corpus: GB118 has no findings on the 35 library-heavy projects.
- Place corpus: seven real place files, unchanged.
- Cross-module suite: 16 cases.

## v1.17.0 - 2026-12-04

### Added

- `GB118` covers `WaitForChild` in addition to `FindFirstChild*`.
- `GB118` covers `GetChildren()` and `GetDescendants()` indexed by a client key. The list
  carries `SERVER_CHILDREN`; an element indexed by a tainted value becomes
  `CLIENT_SELECTED`, a constant index stays a server-selected instance.
- `GB118` covers `item.Parent = nil` in addition to `Destroy`/`Remove`/`ClearAllChildren`.
- `GB118` treats a client-key index into a server table (`Items.itemsLUT[uuid]`) as a
  selected instance, which is the shape of the first confirmed public positive.
- `GB118` follows these forms into a helper module through `require`.
- Golden and precision fixtures for the new forms.
- `gb118-corpus.tsv`: a pinned public corpus with one confirmed positive project,
  negatives, and edge cases. `scripts/fetch-gb118.sh` downloads it;
  `scripts/gb118-report.sh` checks the expected GB118 count per project.

### Measurement

- GB118 public corpus: `BSheII/KatsCafe` produces 2 findings; 11 negative and 6 edge
  projects produce 0. `scripts/gb118-report.sh` passes every expected count.
- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): the new generic table index still has no
  findings there.
- Place corpus: seven real place files, same results as v1.16.0.
- Cross-module suite: 16 cases.

## v1.16.0 - 2026-12-04

### Added

- `GB118` follows the client-selected key into a required module. The project pass now
  carries an ownership-guard flag through `flow::run`; a guard in the caller or the callee
  suppresses the finding, and one unguarded caller keeps it.
- Cross-module `GB118` fixtures: sink in a module, caller guard, and two callers where one
  is unguarded.

### Changed

- `flow::run` takes an optional ownership-marker list and a sink that receives the guard
  flag. `GB110`, `GB111` and `GB114` pass `None` and ignore the flag, so their behavior is
  unchanged.
- `GB118`'s product path is the project pass. The per-file pass remains for the synthetic
  rule tests and the same-file shape.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): still quiet for the taint-era rules; `GB118`
  remains without findings and opt-in.
- Place corpus: seven real place files, same results as v1.15.0.
- Cross-module suite: 14 cases.

## v1.15.0 - 2026-12-04

### Added

- `GB118` (opt-in) `client-selected-instance-destroyed`: a client key selects a
  server-owned instance through `FindFirstChild*`, and the handler destroys it without an
  ownership check. This is the consumer for the new `CLIENT_SELECTED` provenance tag.
- The taint engine tags a lookup on a server-owned receiver with a client key as
  `CLIENT_SELECTED`. It is deliberately distinct from `CLIENT_OWNED`: `GB109` still treats
  the selected object's server-owned transform as server data, and `GB111` still reports
  genuinely client-owned instances.
- `GB117` reads `OnServerInvoke` assignments in addition to `Connect`.
- `GB117` finds functions assigned to a module field: `M.onHorn = function(...)` and
  `M.onHorn = localFunction`.
- Shared `has_ownership_check`: an ownership marker must appear in a condition or an
  `assert`, not in a log line. It is used by `GB117` and `GB118`.

### Changed

- `GB117`'s guard detection is AST-based instead of a body-wide substring search. A
  comment or a `print("owner", player)` no longer counts as an ownership check.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): still quiet for the taint-era rules; `GB118`
  produces zero findings, so it stays opt-in.
- Place corpus: seven real place files, same results as v1.14.0.

## v1.14.0 - 2026-12-04

### Added

- Inline `require` handler targets: `Connect(require(script.Handlers).onMoney)` and
  `OnServerInvoke = require(script.Handlers).onMoney` are resolved by the project pass.
  `GB110`, `GB111`, `GB113`, `GB114` and `GB117` follow them.
- `GB117` follows named handlers: `Connect(onHorn)` in the same file,
  `Connect(Handlers.onHorn)` through a local `require`, and the inline form above.
- `[rule.GB117]` options: `remotes` and `sanitizers` replace the fixed A-Chassis names.
  An empty `remotes` list turns the name check off.

### Changed

- `GB117` moved its product path to a project pass so it can use the configured lists and
  resolve named handlers. The per-file pass remains for the built-in defaults.
- The configuration guide now states that `sourcemap.json` maps names and `className` onto
  paths but does not carry script properties, so `RunContext` comes from the service and
  filename suffix for a filesystem scan. Studio and place files read the live or serialized
  property instead.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): still quiet for the taint-era rules.
- Place corpus: seven real place files, same results as v1.13.0.

## v1.13.0 - 2026-12-04

### Added

- Cross-module named handlers: `Connect(Handlers.onMoney)` and
  `OnServerInvoke = Handlers.onMoney` are resolved through a local `require`, so `GB110`,
  `GB111`, `GB113` and `GB114` follow a handler defined in another module. The target must
  be a dotted name whose first segment is a local `require`; an inline
  `require(...).onMoney` is not followed.
- `plut place` reads the serialized `RunContext` enum on a `Script`: `Server` and
  `Client` are honored, `Plugin` is treated as unknown, and `Legacy` or a missing property
  falls back to the container. A legacy `Script` in `ReplicatedStorage` is now shared
  instead of being labelled server.

### Changed

- The documented limits for `GB109`, `GB110` and `GB117` now match the code: the
  key/value lookup distinction, the exact handler-target shapes that are followed, and
  the fixed A-Chassis remote list with no named-handler follow.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Place corpus: seven real place files still read; the 2022 combat place keeps its
  `GB401` findings.
- New tests: a `RunContext` fixture, two dotted-handler fixtures, and a cross-module
  `GB113` handler fixture.

## v1.12.0 - 2026-12-04

### Added

- `GB117` `vehicle-remote-without-ownership` (opt-in): an A-Chassis remote such as
  `SmeersLightsHandler`, `Horn` or `Smoke_FE` runs without an owner check or a session
  token. This is the disclosure pattern from `SmeersLightsHandler-REV`.
- `plut place`: read `.rbxl`, `.rbxlx`, `.rbxm` and `.rbxmx` with `rbx-dom`, extract
  every script with a `Source` property, and analyze it with instance paths. Real places
  from `dwmk/RobloxGames` are readable; scripts without source or disabled are counted,
  not hidden.
- Named handlers in the taint engine: `GB110`, `GB111`, `GB112`, `GB113`, `GB114` and
  `plut trace` resolve `OnServerEvent:Connect(onMoney)`, `OnServerInvoke = onMoney`
  and `local onMoney = function(...)` in the same file.
- `GB110` has a rule-level named-handler fixture.

### Fixed

- `GB109` treated a client key that selects a server object as a client-chosen
  `CFrame`. `checkpoints:FindFirstChild(area)` now returns server data on a server-owned
  receiver, while a lookup on a client instance still keeps the client's identity.
- `GB111` keeps the child of a client-owned instance client-owned, so the server-lookup
  fix does not silence a real target-spoofing finding.
- `GB112` recognises a cooldown assigned to a boolean and used as `if passedCooldown then
  ... end` around the call, not only a guard clause. A real 2022 place (`trenches-at-home`)
  produced six false positives before this fix; the cooldown was already there.
- `GB110` recognises a two-sided numeric guard (`x < 0 or x > 100`) as a finiteness
  proof on the fallthrough path. A one-sided bound is deliberately not enough, because it
  still admits one infinity.
- Golden pairs from the public Luau security checklist (`dig1t/skills`): client damage,
  inline numeric bounds, a named rate limiter and a length guard are checked as BAD/GOOD
  pairs in `tests/golden.rs`.

### Measurement

- Vulnerable corpus: 9 of 9 expected findings still produced.
- Public corpus (35 projects, all rules): the six taint-era rules remain quiet.
- Real place files: `Photon_2.rbxl` and `BanglaBattlegrounds_20240706_01.rbxl` from
  `dwmk/RobloxGames` are read and analyzed (10 and 24 scripts).
- Golden set: 4 BAD/GOOD pairs from the public checklist pass.
- Place corpus: seven files from `KH0DIN/Biggest_Uncopylocked_Roblox_Games_Library`
  (2006-2026) are read by `plut place`; six are quiet, and the 2022 combat place has
  three `GB401` findings after the `GB112` false positives were fixed.
- The workspace suite includes `GB117`, `place`, named taint handlers and the GB109
  regression.

## v1.11.0 - 2026-12-04

### Added

- `plut trace`: print the handlers, client-controlled parameters, calls and
  sanitizers the taint engine sees. This is the "why is this quiet?" tool.
- Named remote handlers: `OnServerEvent:Connect(onMoney)`, `OnServerInvoke = onMoney`,
  `local onMoney = function(...)` and table methods are followed by `GB101`/`GB103`.
- `local RS = game:GetService("ReplicatedStorage")` then `require(RS.util)` now resolves
  to the module, so a client value is followed through the common service-alias shape.
- Run context is inferred from path components when there is no sourcemap:
  `ServerScriptService`, `src/server`, `ServerScript`, `src/client`, `src/shared`.
- A vulnerable corpus (`vulnerable.tsv`, `scripts/fetch-vulnerable.sh`,
  `scripts/vulnerable-report.sh`): 9 of 9 expected findings on pinned public projects.
- A mutation suite and cross-module project fixtures.

### Fixed

- `GB101` treated any condition that named a client value as a check. `if coins.Value >=
  price then coins.Value -= price end` is business logic, not a validation, and now
  reports. Type, nil, length and literal-bound checks still silence the rule.
- `GB111` treated a server-created instance as client-owned after a client value was
  written into one of its properties. Parent taint no longer carries `INSTANCE` or
  `CLIENT_OWNED`, and a `:Clone()` result is a server-created instance.
- `GB113`'s reachable-file fallback analysed every function in a required file and could
  report a lifecycle callback such as `PlayerAdded` as a race. The named call graph and
  the field map cover the shapes the fallback was added for; the fallback is removed.
- `GB109` is known to report a client-chosen checkpoint as a client-chosen `CFrame`; the
  vulnerable corpus records it as a false positive rather than hiding it.

### Measurement

- Public corpus (35 projects, all rules): the six taint-era rules are still quiet.
- Vulnerable corpus (9 expected findings, all rules): 9/9 produced.
- The full workspace test suite includes named-handler, guard, cross-module, mutation and
  vulnerable-shape cases.

## v1.10.0 - 2026-12-04

### Added

- `GB112` `missing-server-rate-limit` (opt-in): a remote handler reaches a DataStore,
  MemoryStore, MessagingService, TeleportService, HttpService or `InvokeClient` call with
  no cooldown guard before it.
- Cross-module sinks for `GB110`, `GB111` and `GB114`: the rules follow a tainted handler
  argument into local functions and required modules, map the argument onto the callee
  parameter, and report the sink at the module that contains it. A sanitizer applied in
  the caller is copied to the parameter.
- `--fix` refuses to write a file whose content changed since the analysis. The finding
  carries a stable FNV-1a source hash and the file is skipped with a message.
- The LSP runs the project analysis on `initialize` and on save, so sourcemap and
  cross-module findings appear as diagnostics next to the file-level ones.
- `plut studio --filter <GLOB>` scans a subset of a place by instance path.
- JSON output from `plut studio` carries a `studio` object with the instance, mode,
  datamodel and read counts.
- Play mode merges the `Server` and `Client` datamodels, so client-only scripts are not
  missing from a live scan.
- A mutation suite removes the guard from a guarded shape and asserts that the rule fires,
  covering `GB110`-`GB115`.

### Changed

- `GB110`, `GB111` and `GB114` are project-level rules as well as handler rules; the
  handler body is still checked by the per-file pass.
- The six taint-era rules remain opt-in. The 35-project corpus and the live place still
  produce no findings from them; the mutation and precision suites are the evidence that
  the guards are what silence them.

## v1.9.0 - 2026-12-04

### Added

- `plut studio`: analyze the scripts in an open Roblox Studio place through Studio's
  built-in MCP server. No plugin and no local HTTP bridge; the command reads the place,
  maps instance paths, skips generated files and runs the normal analyzer.
- Taint engine: a hand-rolled worklist over a three-value lattice, with tags, sanitizers,
  branch facts, a per-function CFG, handler discovery and project-level call following.
- Six opt-in rules built on the engine: `GB110` (untrusted number reaches persistent
  state), `GB111` (instance spoofing), `GB113` (yield before state commit), `GB114`
  (unvalidated UTF-8 and table bombs), `GB115` (client-owned character property) and
  `GB116` (unbounded Blink IDL field).
- `GB113` follows a handler into local functions, required modules, injected dependency
  fields, lock wrappers and `pcall` callbacks, and recognises a session recheck after a
  yield.
- Structured remediation: every new rule carries `exploit` and `remediation`, printed by
  the human output and carried by JSON, SARIF `properties` and MCP.
- `--fix`: dry-run by default, with `Safe`, `Migration` and `ReviewRequired` levels,
  overlap and UTF-8 checks, and a reparse before writing.
- `plut lsp`: a stdio Language Server that publishes file-level diagnostics for the
  open document.
- `--format markdown` for pull requests and step summaries, and `--format badge` for a
  static SVG shield.
- GitHub Action `summary` input appends the Markdown table to the step summary.
- Agent templates: `templates/CLAUDE.md` and `templates/.cursorrules`.
- The precision corpus now covers 36 recent projects and the report names the rules that
  fired.

### Changed

- `GB113` became a project-level rule as well as a handler rule; a race inside a required
  module is reported at the module that contains it.
- `GB116` supersedes `GB902` at the same span when both are enabled.
- The LSP is file-level only; project rules that need a sourcemap stay on the command line.
- New rules remain opt-in until the corpus shows the patterns and the false-positive rate
  is measured.

## v1.8.1 - 2026-12-04

- Refresh the GitHub Action listing: update the README, description and tags so the action is discoverable by "luau".
- Add repository topics for the action.

## v1.8.0 - 2026-12-04

### Added

- Custom rules in Luau. A project can keep `*.luau` files in `.plut/rules/`; each
  returns a rule table and runs through LuneBlox with the normal scan. Findings use the
  same human, JSON, SARIF and baseline paths as the built-in catalog, and `[rules]` can
  switch a custom ID off. See the custom-rules guide.
- `[custom]` configuration: `dir`, `runtime` and `timeout`.
- `luneblox` is part of `rokit.toml`, so the runtime the rules need comes with the toolchain.

## v1.7.0 - 2026-12-04

### Added

- `GB503` now reports `DescendantAdded` or `ChildAdded` counting in a client file that also
  calls `Kick`, the same fragile-detection class as the `Stats` count and log probe. It
  remains opt-in.

## v1.6.0 - 2026-12-04

### Fixed

- A table field written from a client value now taints the table for the rest of the same
  handler. `state.pending[player] = amount` followed by a read of
  `state.pending[player]` is no longer a silent round trip. This is name-based and closes
  the same-handler server-table hop; a value stored in one function or module and read in
  another is still outside the engine.

## v1.5.0 - 2026-12-04

### Fixed

- A sanitizer shadow inside an `if`, a loop or a local function no longer clears the outer
  tainted value for the rest of the handler. A top-level `math.clamp` or named validator
  still bounds the whole body. This is a recall fix shared by `GB101`, `GB103`, `GB105`,
  `GB109`, `GB902` and `GB905`.

## v1.4.0 - 2026-12-04

### Added

- `GB906` `client-value-written-to-saved-profile` (opt-in): a client value written into a
  ProfileStore/ProfileService `profile.Data`, a Lapis `document:write`, or a DataStore2
  `store:Set`. The rule is gated on the framework dependency and covers the same write
  through a required module.

## v1.3.0 - 2026-12-03

### Added

- `GB902` now follows a schema field through a required module as well as through a local
  function. A module-hop finding names the event and the route (`Wallet.add -> ...`); direct
  and local findings still name the field. `GB905` keeps the profile sink.

## v1.2.0 - 2026-12-03

### Added

- `plut metrics --hotspots` ranks files by the security findings attached to them and
  their maximum cyclomatic complexity. The score is
  `errors * 20 + warnings * 5 + info + max_complexity`; it is a review order, not a defect
  count. The list is included in the JSON report and limited by `--hotspot-limit`.

## v1.1.0 - 2026-12-03

### Added

- `GB105` now owns `Humanoid.Jump` and `Humanoid:ChangeState(...)`, in addition to the
  Humanoid properties it already covered. A client value that sets either one is the same
  movement authority as `WalkSpeed` or `Health`.
- `GB905` now catches `table.insert(profile.Data, value)` and a call that passes
  `profile.Data` with a client value to a named writer (`insert`, `write`, `save`, `set`,
  `update`, `edit`, `trade`, `tx`). A reader such as `Save.read(profile.Data, value)` stays
  quiet.

### Changed

- The full corpus and the two private games were re-run with the wider `GB105` and `GB905`
  coverage. No new findings appeared; the opt-in/default decisions are unchanged.

## v1.0.0 - 2026-12-03

### Added

- `GB108` `instance-new-computed-class` (opt-in): `Instance.new(expr)` with a class chosen at
  runtime, in server or client code. The rule is measured on the full corpus and stays opt-in
  because generic factories use it legitimately.
- A stability and versioning page: rule IDs, config, JSON, SARIF, baseline, exit codes and MCP
  tool names are frozen for 1.x.

### Fixed

- BlinkBlox listener detection no longer depends on the generated module being called `Net`.
  `GB902` and `GB921` now understand `Wire`, `Server`, `Network` and wrapped listeners such as
  `Profile.wrap("net.Intent", function(player, intent) ... end)`.
- A hand-written file that mentions a generated file in prose is no longer skipped as
  generated. Only the generator's own strong markers (`@generated`, `autogenerated`,
  `do not edit`, `not meant to be edited`, `machine generated`) skip a file.

### Changed

- The full 26-project corpus was run with `PLUT_ALL_RULES=1`: 1 449 files, 3 default
  findings, 501 all-rules findings. Every opt-in rule stays opt-in. `cn` and `fish` are used
  as private precision projects.
- Reserved IDs `GB305` and `GB405` are formally dropped. `GB305` overlaps `GB304` without a
  precise sink; `GB405` is a style and migration issue, not a security rule.

## v0.3.0 - 2026-12-03

### Added

- `GB902` `blinkblox-client-field-becomes-authoritative` (opt-in): a field from a
  `From: Client` event in a `.blink` schema reaches `.Value`, a privileged call, Humanoid
  state, a transform or a saved `KeepBlox` profile. The rule names the schema field and the
  event, and replaces the generic `GB101`, `GB103`, `GB105`, `GB109` or `GB905` finding at the
  same span.

### Changed

- The `.blink` reader now understands named structs, inline structs, type packs, scopes and
  events declared inside a scope, in addition to the original option and event fields. It
  still ignores imports, generic merges and client `function` declarations.

## v0.2.1 - 2026-12-03

### Changed

- Renamed the composite GitHub Action to "Plut Luau Security Scanner" so it can be
  published to the GitHub Marketplace.
- Improved README and documentation landing page for SEO and generative-engine
  optimization: clearer definitions, FAQ blocks, metadata and structured data.

## v0.2.0 - 2026-12-03

### Added

- `GB109` `client-value-sets-transform`: a remote value written to `CFrame`, `Position`,
  `Velocity`, an assembly velocity, or passed to `PivotTo`/`MoveTo`. The movement half of
  the trust boundary, split out of `GB101` the way `GB105` split Humanoid state.
- `GB501` `client-script-kicks-player`: a `Kick` in client code, which an exploiter can
  delete and which can kick an honest player when it false-positives.
- `GB502` `executor-api-in-game-code`: `getgc`, `hookfunction`, `setreadonly`,
  `getrawmetatable`, `getgenv`, `getcustomasset`, `getnamecallmethod` or `__namecall` in
  game code.
- `GB503` `fragile-client-detection` (opt-in): `Stats` counts or log probes with a kick, a
  `FindService` on an executor-only service, or an exploit asset's fetch status.
- `GB504` `client-script-hiding` (opt-in): `script.Parent = nil` and
  `getfenv().script = nil`.
- `GB905` `client-value-written-to-keepblox-profile` (opt-in): a remote value written below
  `profile.Data`, locally and across a `require`.
- `GB103`'s module walk is shared with `GB905`; the project-level pass and the file-level
  rule each own their spans.

### Changed

- `GB101` keeps `.Value` and the privileged calls; `GB109` owns transforms and velocities,
  so one exploit still produces one finding with the specific message.

## v0.1.1 - 2026-12-03

### Added

- `plut_metrics` MCP tool: an agent can ask for the maintainability report through the
  same stdio server as `plut_scan`.
- A composite GitHub Action at the repository root. It downloads the release binary for the
  runner, scans the path and fails the step on findings.
- `x86_64-apple-darwin` release archive, so Intel Macs use the same prebuilt path.

## v0.1.0 - 2026-12-03

### Added

- Project model from a Rojo sourcemap, with `default.project.json` and filename
  suffix fallbacks.
- Run-context resolution for server, client, shared and unknown files.
- Human, JSON and SARIF output, plus `--write-baseline` / `--baseline`.
- Security rules: `GB101`, `GB102`, `GB103`, `GB104`, `GB105`, `GB201`, `GB202`,
  `GB301`, `GB302`, `GB304`, `GB307`, `GB901`, `GB903`, `GB910`, `GB911`, `GB921`.
- Opt-in rules: `GB106`, `GB107`, `GB203`, `GB204`, `GB303`, `GB306`, `GB308`,
  `GB309`, `GB401`-`GB404`, `GB904`.
- `GB103` follows a client value across `require` boundaries, with `.luaurc` aliases.
- `plut metrics`: raw lines, cyclomatic complexity, maintainability index and
  Halstead volume. `--max-cc` and `--min-mi` are opt-in gates.
- `plut mcp`: a Model Context Protocol server with `plut_scan`.
- A page per rule under `docs/rules`, each with its false-positive boundary.

### Fixed

- Luau if-expressions no longer count as statement blocks, so handlers and module
  exports that contain one are read to the real end.
- Guard clauses are shared by `GB101` and `GB103`, and a guarded call is not followed
  into a local function.
- `math.clamp` and named validators stop taint on the bound value.

### Security

- The precision corpus is pinned by commit and stays out of the repository.
