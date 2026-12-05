---
title: "Analyze plain Luau and Lune"
description: "Run Plut on standalone Luau, Lune scripts and other Luau runtimes without a Roblox place."
---

Plut is not tied to Roblox. A plain Luau tree is analyzed with the same parser and taint
engine, using the runtime-agnostic rules and, for Lune, the Lune-specific rules.

## Select the model

`model` chooses how Plut reads the project:

```toml
[project]
model = "auto"   # rojo when a project file or sourcemap exists, otherwise plain
targets = "auto" # roblox for a Rojo tree, bare for a plain tree
```

From the command line:

```sh
plut --model plain --target lune .
```

`model = "plain"` ignores Rojo project files and sourcemaps. In plain mode the run
context comes only from an explicit `.server.luau` or `.client.luau` suffix; directory
names such as `src/server` are not guessed.

## Select the targets

A target says which runtime the code expects:

| Target | Meaning |
| --- | --- |
| `roblox` | Roblox and Rojo projects; trust-boundary rules run. |
| `lune` | [Lune](https://lune-org.github.io/docs) standalone scripts; `LN` rules run. |
| `lute` | Lute standalone scripts. Semantics are still being added. |
| `bare` | Runtime-agnostic Luau only; the portable lint rules run. |

`targets = "auto"` resolves to `roblox` for a Rojo/place model and `bare` for a plain
tree. Ask for Lune explicitly:

```toml
[project]
model = "plain"
targets = ["lune"]
```

A rule is skipped when its target does not intersect the project's targets. The generic
rules (`GB201`, `GB202`, `GB203`, `GB204`, `GB304`, `GB308`, `GB401`, `GB402`, `GB403`)
run on every target.

## What a Lune project gets

With `targets = ["lune"]` Plut follows Lune sources to Lune sinks:

| Rule | Source | Sink |
| --- | --- | --- |
| `LN001` | `process.args`, `process.env`, `stdio.stdin`, `fs.readFile`, `net.request` | `process.exec`, `process.create` |
| `LN002` | the same | `fs.readFile`, `fs.writeFile`, `fs.removeFile`, `fs.removeDir`, `fs.move`, `fs.copy`, `fs.readDir`, `fs.metadata` |
| `LN003` | the same, plus the request parameter of `net.serve` | `net.request` |
| `LN004` | — | `net.request` with `http://` |
| `LN005` | — | `print`, `stdio.write` mentioning `secret` |

`require("@lune/fs")` is resolved, including aliases:

```lua
local f = require("@lune/fs")
local process = require("@lune/process")

f.writeFile(process.args[1], "data") -- LN002
```

```
error[LN002] main.luau:4:1
  a client-controlled value is used as a filesystem path
```

The analysis is intraprocedural. A source assigned anywhere in a function seeds that
binding for the function; a sink it reaches is reported. Values crossing modules are not
summarized yet.

## A complete example

```toml
# plut.toml
[project]
model = "plain"
targets = ["lune"]
```

```lua
-- main.luau
local fs = require("@lune/fs")
local net = require("@lune/net")
local process = require("@lune/process")

local input = process.args[1]
fs.readFile(input)
net.request("http://example.invalid")
print("secret token", process.env.TOKEN)
```

```sh
$ plut .
warning[LN002] main.luau:6:1
  a client-controlled value is used as a filesystem path
warning[LN004] main.luau:7:1
  a network request uses plaintext HTTP
warning[LN005] main.luau:8:1
  a secret-shaped value is written to the console
```

## Custom rules

Custom rules use the same AST and taint API outside Roblox. The runtime is LuneBlox, and
the manifest can declare targets:

```toml
# .plut/rules/example/rule.toml
schema = 2
targets = ["lune"]
```

See [Custom rules](/Plut/guides/custom-rules/) for the full protocol.

## Related

- [Configuration](/Plut/getting-started/configuration/) for `model`, `targets` and
  `[rules]`.
- [Lune rules](/Plut/rules/ln001/) for the false-positive boundary of each rule.
