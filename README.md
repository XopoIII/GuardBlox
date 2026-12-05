<!-- markdownlint-disable MD033 -->
<!-- markdownlint-disable MD041 -->

<div align="center">

# 🐾 Plut

**Security analysis for Luau and Roblox projects.**

[![CI](https://img.shields.io/github/actions/workflow/status/XopoIII/Plut/ci.yaml?branch=main&style=flat-square&label=CI)](https://github.com/XopoIII/Plut/actions)
[![License](https://img.shields.io/github/license/XopoIII/Plut?style=flat-square&color=informational)](LICENSE-MIT)
[![Release](https://img.shields.io/github/v/release/XopoIII/Plut?style=flat-square)](https://github.com/XopoIII/Plut/releases/latest)
[![Docs](https://img.shields.io/badge/docs-xopoiii.github.io-4f8fc0?style=flat-square)](https://xopoiii.github.io/Plut/)
[![crates.io](https://img.shields.io/crates/v/plut-core?style=flat-square&label=crates.io)](https://crates.io/crates/plut-core)

</div>

Plut reads a Rojo project or a plain Luau tree, works out which script runs on the server,
which on the client, and which is shared - then reports where a value the client controls
reaches an operation the server trusts. LuneBlox and Lute projects use the same pipeline
with runtime-specific source and sink rules.

Read the documentation at <https://xopoiii.github.io/Plut/>.

It replaces none of your tools. `stylua` formats, `selene` lints style, `luau-lsp` checks
types. Plut owns the trust boundary.

## Why

Luau ships 28 lints. All of them are about style and correctness. Not one is about
security. The Roblox exploit surface is not memory safety; it is a `RemoteEvent` handler
that trusts its arguments.

```lua
-- ServerScriptService/Shop.server.luau
ShopRemote.OnServerEvent:Connect(function(player, itemId, price)
    player.leaderstats.Coins.Value -= price   -- price came from the client
    player.Inventory[itemId] = true           -- so did itemId
end)
```

Nothing in the existing toolchain says a word about this file. Plut does.

## Status

**v2.10.0.** The pipeline is complete: project model, run context, parsing,
rules, all three output formats and the baseline. 58 built-in rules plus `GB000` have
shipped, each with tests and a stated false-positive boundary. A project can also add
custom rules in Luau, with an AST and taint facts when it uses LuneBlox 0.14.0 or newer;
see [Custom rules](https://xopoiii.github.io/Plut/guides/custom-rules/).

| Piece | State |
| --- | --- |
| Rojo / sourcemap project model | done |
| Run context (`server` / `client` / `shared`) | done |
| File discovery, dependency and generated-code exclusion | done |
| Parser (`full_moon`, Luau) | done |
| Rule engine | done |
| Plain Luau, LuneBlox and Lute targets | done |
| Standalone corpus (LuneBlox/Lute) | 14 pinned projects |
| Rules | security: `GB101`, `GB102`, `GB103`, `GB104`, `GB105`, `GB109`, `GB201`, `GB202`, `GB301`, `GB302`, `GB304`, `GB307`, `GB501`, `GB502`, `GB901`, `GB903`, `GB910`, `GB911`, `GB921`; opt-in: `GB106`, `GB107`, `GB108`, `GB110`, `GB111`, `GB112`, `GB113`, `GB114`, `GB115`, `GB116`, `GB117`, `GB203`, `GB204`, `GB303`, `GB306`, `GB308`, `GB309`, `GB401`-`GB404`, `GB503`, `GB504`, `GB902`, `GB904`, `GB905`, `GB906`; LuneBlox: `LNB001`-`LNB005`; Lute: `LT001`-`LT005` |
| Custom rules in Luau (LuneBlox) | done |
| Human / JSON / SARIF output | done |
| Baseline | done |
| BlinkBlox IDL rules | done |
| MCP server | done |
| Roblox Studio (read-only, via its MCP server) | done |
| Roblox place files (`.rbxl`, `.rbxlx`, `.rbxm`, `.rbxmx`) | done |
| LSP server | done |
| Fix suggestions (`--fix`, dry-run by default) | done |
| Markdown and SVG output | done |
| Metrics (raw + cyclomatic complexity) | done |
| Maintainability index / Halstead (JSON) | done |

## Install

Prebuilt binaries are attached to every [GitHub release](https://github.com/XopoIII/Plut/releases):
Linux x86_64, macOS arm64/Intel and Windows x86_64. Checksums are published next to them.

With [Rokit](https://github.com/rojo-rbx/rokit):

```sh
rokit add XopoIII/Plut plut
```

From source:

```sh
cargo install --git https://github.com/XopoIII/Plut
```

## Embedding

The project model is a library on crates.io:

```sh
cargo add plut-core
```

## Use

```sh
# what will be analyzed, and where each file runs
plut --print-context

# analyze the current directory
plut

# analyze another project
plut ../BlinkBlox

# a plain Luau project with LuneBlox semantics
plut --model plain --target luneblox ../luneblox-project

# list every built-in rule, or explain one
plut --list-rules
plut --explain GB201

# show the machine-readable patches attached to findings
plut --fix

# speak MCP on stdio, for a coding agent
plut mcp

# speak LSP on stdio, for an editor
plut lsp

# analyze the scripts in an open Roblox Studio place
plut studio

# analyze a .rbxl/.rbxlx file without Studio
plut place game.rbxl

# explain why a rule is quiet: handlers, taint and sanitizers
plut trace

# a pull request or step summary
plut --format markdown

# maintainability numbers: raw lines and cyclomatic complexity
plut metrics ../fish --top 5

# fail CI when a function is more complex than 20, or a file is below MI rank B
plut metrics . --max-cc 20 --min-mi B
```

Every built-in rule has a page under
[`docs/src/content/docs/rules`](docs/src/content/docs/rules/index.md) with its default and
its false-positive boundary. Custom rules are documented in the
[Custom rules guide](https://xopoiii.github.io/Plut/guides/custom-rules/).

## Custom rules

A project can add checks in Luau under `.plut/rules/`. Plut runs them through
`luneblox` when the directory has at least one file, and reports their findings through
the same human, JSON, SARIF and baseline path as the built-in catalog.

```lua
-- .plut/rules/no_print.luau
return {
	id = "C001",
	severity = "warning",
	contexts = { "client" },
	check = function(file, api)
		local findings = {}
		for _, token in api.tokens(file) do
			if token.kind == "name" and token.text == "print" then
				table.insert(findings, {
					line = token.line,
					column = token.column,
					message = "client code must not print",
				})
			end
		end
		return findings
	end,
}
```

The runtime is optional: a project without custom rules never needs it. See the
[Custom rules guide](https://xopoiii.github.io/Plut/guides/custom-rules/) for the
API, configuration and failure behavior.

## GitHub Action

Plut ships as a composite GitHub Action. It downloads the release binary for the
runner and runs the scan, failing the step when a finding is at or above the deny level.

```yaml
name: Plut

on:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
      - uses: XopoIII/Plut@v2.10.0
        with:
          path: .
          args: --format sarif
```

Inputs: `path` (project directory, default `.`), `args` (flags passed before the path,
such as `--baseline plut-baseline.json` or `--deny error`), and `version`
(release tag to download, default `latest`; pin it for reproducibility). Supported
runners: Linux x86_64, macOS arm64 and x86_64, Windows x86_64.

Tags: `luau`, `roblox`, `security`, `static-analysis`, `code-quality`, `client-to-server`.

See the [GitHub Action guide](https://xopoiii.github.io/Plut/guides/github-action/)
for SARIF upload and baseline usage.

The sourcemap is generated with `rojo sourcemap` when one is missing, and cached under
`.plut/`. If Rojo is not installed, Plut reads `default.project.json` directly,
then falls back to filename suffixes (`.server.luau`, `.client.luau`).

## Metrics

`plut metrics` is a maintainability report, not a security scan. It prints raw line
counts (LOC, SLOC, comments, blanks, approximate logical lines), cyclomatic complexity per
function with Radon's A–F ranks, a maintainability index (A–C) and the Halstead volume
behind it. `--format json` is a versioned document, and
`--max-cc N` and `--min-mi A|B|C` exit 1 when a function crosses the threshold or a file
falls below the MI floor. Nothing is enabled by default
except the report itself; the normal `plut` command is unchanged.

The metric definitions live in `plut-metrics` and are ported from Radon. The report
is advisory: a complex function is a place to review, not a defect.

## Development mode

A rule that is off by default is still worth running while the tool is being built:

```sh
PLUT_ALL_RULES=1 plut ../fish
```

Every built-in rule switches on, including the opt-in ones, so a new rule can be measured
on a real project before anyone decides its default. Custom rules are unaffected: they are
on when the files are present.

## Coding agents

`plut mcp` is a Model Context Protocol server on stdio. It exposes two tools:
`plut_scan`, which returns the findings, and `plut_metrics`, which returns the
maintainability report. An agent can scan, read a finding, apply a fix and scan again.

```json
{
  "mcpServers": {
    "plut": { "command": "plut", "args": ["mcp"] }
  }
}
```

The analysis is deterministic: the agent receives findings the scanner already decided,
not a model's opinion about the code.

## Testing the boundary

The precision corpus is measured with every rule on:

```sh
sh scripts/fetch-corpus.sh
PLUT_ALL_RULES=1 sh scripts/corpus-report.sh
```

A second corpus is made of public projects with a known anti-pattern. Each row in
`vulnerable.tsv` is one expected finding, pinned by commit and verified by hand:

```sh
sh scripts/fetch-vulnerable.sh
sh scripts/vulnerable-report.sh
```

The current run produces 9 of 9 expected findings.

A third corpus is made of real `.rbxl` files, from 2006 to 2026, for the place reader:

```sh
sh scripts/fetch-places.sh
sh scripts/place-report.sh
```

It is a load and robustness target, not an expected-finding list. One known false positive is recorded
for `GB109`: a client choice of checkpoint is not a client-chosen `CFrame`, but the taint
model follows the table index into the server object.

A fourth corpus targets `GB118` with pinned public projects:

```sh
sh scripts/fetch-gb118.sh
sh scripts/gb118-report.sh
```

`BSheII/KatsCafe` is the original positive: `DeleteItem` accepts a client UUID, looks it
up in the global item table and destroys the item without an ownership check. The same
project reaches the trash-bin manager with a client cup id. Four more positives came from a
code-search scan: `metauni/metauniOS`, `EveryoneDestroysTheWorld/stage-maker`,
`orangeydev/Shovel-Champions`, and `sakurafluff/code-base`. The corpus has 31 pinned
projects: five positives, 19 negatives and seven edge cases; the report fails if a
project's `GB118` count changes.

A fifth corpus targets `GB117` with A-Chassis and its public forks:

```sh
sh scripts/fetch-gb117.sh
sh scripts/gb117-report.sh
```

The official A-Chassis and ten forks each produce two findings (`Tires` and `Sounds` apply
client packets without an owner check). One fork produces one; four projects are negative,
including the fork with a guarded `Mobile` handler. Two rows sit outside the A-Chassis
family: `Ransomwave/BetterChassis` is a positive (its `CarSoundEvent` dispatches any sound
function for any car), and `Hohojae7/MotoRig` is a negative (both handlers return unless the
player is the rider). The generated sourcemap maps each plugin script to the RemoteEvent it
handles.

A sixth corpus covers the standalone runtimes. Every row is a public project pinned by
commit; `clean` rows fail if a runtime rule (`LNB` or `LT`) fires, while `measure` rows
only record what fired for review:

```sh
sh scripts/fetch-standalone.sh
sh scripts/standalone-report.sh
```

There are 14 projects: seven LuneBlox and seven Lute. Twelve are clean controls; the Lute
runtime itself and `lutest-dev/lutest` are `measure` rows because their CLI code takes
user-chosen paths and commands on purpose.

## Design

Three principles, in order:

1. **Run context first.** A rule that fires in the wrong context is noise. Plut
   resolves context from the instance tree before any rule runs.
2. **Precision over recall.** A rule ships only if every finding on real code is worth
   reading. A rule that needs exceptions to stay quiet is narrowed or removed.
3. **Never silently skip a file.** A parse failure is a finding (`GB000`), not a warning.

## Layout

```
crates/
  plut-cli/      command line, custom-rule runner, output selection
  plut-core/     project model, sourcemap, run context, config
  plut-syntax/   full_moon wrapper: parse, spans, line index
  plut-rules/    rule trait, registry, built-in rules
  plut-taint/    interprocedural taint engine: CFG, state, transfer, sanitizers
  plut-report/   human, JSON, SARIF, baseline
  plut-metrics/  raw lines and cyclomatic complexity (Radon-style)
```

## Frequently asked questions

**What is Plut?** Plut is a static security analyzer for Luau and Roblox
projects. It reads a Rojo project, resolves which script runs on the server, the client,
or both, and reports where a value controlled by the client reaches an operation the
server trusts.

**What does it not do?** It does not format, lint style, or type check. `stylua` formats,
`selene` lints style, `luau-lsp` checks types. Plut owns the trust boundary.

**How is it different from a linter?** A linter checks local code quality. Plut
follows a remote argument across modules until it reaches a write, a DataStore, a Kick,
or another module, and reports the crossing of the client-to-server trust boundary.

**Does it support a `.rbxl` file?** Yes. `plut place game.rbxl` reads the scripts
with `rbx-dom` and analyzes them with instance paths, no Studio session or Rojo tree
needed.

**Does it support Roblox Studio projects?** Yes, in two ways. A Rojo project is analyzed
from the filesystem and the sourcemap; if `sourcemap.json` is missing, Plut generates
it with `rojo sourcemap` and caches it under `.plut/`. An open place is analyzed with
`plut studio`, which reads the scripts through Studio's own MCP server, with no plugin
and no Rojo tree.

**What output formats are supported?** Human, JSON, SARIF 2.1.0, Markdown and an SVG
badge, plus a baseline file for adopting it on a legacy codebase.

**Can I add my own rules?** Yes. Put Luau files in `.plut/rules/`; they run through
`luneblox` and report through the same output path. See the
[Custom rules guide](https://xopoiii.github.io/Plut/guides/custom-rules/).

**How do I use it in CI?** Use the composite action `XopoIII/Plut@v2.10.0`, or run
the binary with `--format sarif`. The step fails when a finding is at or above the deny
level.

**Is it free and open source?** Yes, licensed under MIT or Apache-2.0.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
