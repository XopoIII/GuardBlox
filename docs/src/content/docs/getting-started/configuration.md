---
title: Configuration
description: plut.toml, rule switches and exclusions.
---

Plut reads `plut.toml` from the project root. Every section is optional.

```toml
[project]
# "auto" generates a sourcemap with rojo when one is missing.
# Any other value is a path relative to the project root.
sourcemap = "auto"

# auto: rojo when a project file/sourcemap exists, otherwise plain.
model = "auto"

# auto: roblox for a Rojo/place model, bare for a plain tree.
# Or an explicit list: ["roblox", "luneblox", "lute", "bare"].
targets = "auto"

[run]
# Extra globs that are never analyzed.
exclude = ["**/third_party/**"]

[custom]
# Luau rules executed by luneblox.
dir = ".plut/rules"
runtime = "luneblox"
timeout = 60

[rules]
GB204 = "off"
GB303 = "on"

[rule.GB117]
# The vehicle remotes and ownership substrings this project uses.
remotes = ["SmeersLightsHandler", "Horn", "Smoke_FE"]
sanitizers = ["owner", "vehicletokens", "isdescendantof"]
```

`[custom]` is optional. A project without a rules directory never starts the runtime; see
[Custom rules](/Plut/guides/custom-rules/).

## Rule switches

A rule that is not listed uses its default. `on` forces a rule on, `off` disables it. Any
other value leaves the default in place.

From the command line, `--tests GB101,GB201` runs only those built-in rules and
`--skips GB204` disables a rule for this run. `--model auto|rojo|plain` overrides the
project model; `--target roblox` (repeatable) overrides the runtime targets. `--list-rules`
prints every built-in ID with its severity, confidence, default, targets and CWE;
`--explain GB201` prints one rule's details and documentation URL.

`PLUT_ALL_RULES=1` is a development switch that turns every built-in rule on, including
the opt-in ones. It is for measuring a rule on a real project, not for a release gate.
Custom rules are unaffected: they are on when the files are present.

Run `plut init` once in a project to create a minimal `plut.toml` and `.plut/rules/`.

## Default exclusions

Dependencies, generated code, tests, benchmarks and examples are not analyzed:

- `roblox_packages`, `roblox_server_packages`, `Packages`, `node_modules`, `vendor`;
- `test`, `tests`, `spec`, `*.spec.luau`, `*.test.luau`;
- `benchmark`, `benchmarks`, `example`, `examples`;
- `*.d.luau`.

A file that declares itself generated is skipped and counted separately.

## Project model

`model = "auto"` chooses Rojo when the project has `*.project.json` or `sourcemap.json`;
otherwise it chooses `plain`. `model = "rojo"` forces the Rojo fallback chain;
`model = "plain"` ignores sourcemaps and treats the tree as plain Luau.

With Rojo:

1. `--sourcemap FILE`.
2. `[project] sourcemap`, when it is not `auto`.
3. `rojo sourcemap`, cached under `.plut/`.
4. A checked-in `sourcemap.json`.
5. `*.project.json`, merged with `default.project.json` first.
6. Filename suffixes (`.server.luau`, `.client.luau`).

The run context comes from the instance tree first and the filename suffix second; the
suffix wins when both exist, because `ReplicatedStorage/Foo.client.luau` is a client script
in a shared container. `plut place` and `plut studio` read the context from the place.

In plain mode only an explicit `.server.luau` or `.client.luau` suffix sets the context.
`src/server` and `src/client` directory names are not guessed: a LuneBlox or Lute project is
not a Roblox project just because a folder is called `server`.

## Targets

`targets = "auto"` means `roblox` for a Rojo/place model and `bare` for a plain tree.
An explicit list is also accepted:

```toml
[project]
targets = ["luneblox"]
```

`roblox` enables the trust-boundary rules; `luneblox` and `lute` are runtime semantics for
standalone projects; `bare` keeps only runtime-agnostic Luau rules. A rule whose targets
do not intersect the run is skipped.

## Semantics overrides

The standalone source and sink tables can be extended per runtime. Entries are **added**
to the built-in tables; they do not replace them.

```toml
[semantics.lute]
# Variables that carry external input.
sources = ["request.query"]
# Calls that return external input.
source_calls = ["myfs.readAll"]
# Calls that execute a program.
command_sinks = ["myproc.exec"]
# Calls whose first argument is a filesystem path.
path_sinks = ["myfs.open"]
# Calls whose first argument is a network URL.
url_sinks = ["mynet.get"]
# Calls that write to the console.
log_sinks = ["mylog.write"]
# Calls whose result is safe even when an argument is tainted.
sanitizers = ["safePath"]
```

The same keys exist under `[semantics.luneblox]`. `plut trace` prints the effective table,
so a missing or misspelled entry is visible.

A `sourcemap.json` maps instance names and `className` onto file paths. It does not carry
script properties, so it cannot provide `RunContext`. A filesystem scan therefore uses the
service and the filename suffix; `plut studio` reads the live `RunContext` property
from Studio, and `plut place` reads it from a saved `Script`.

## Rule options

`[rules]` is an on/off map. The few rules that need more than a switch read their own
section, today only `[rule.GB117]`:

- `remotes`: names that belong to a vehicle chassis; matched as a substring of the call.
- `sanitizers`: substrings that prove an ownership check; the rule also requires `player`
  in the same body.

An explicit empty `remotes` list turns the name check off. The default lists are the
A-Chassis names from the public disclosure.
