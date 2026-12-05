---
title: "Analyze plain Luau and LuneBlox"
description: "Run Plut on standalone Luau, LuneBlox scripts and other Luau runtimes without a Roblox place."
---

Plut is not tied to Roblox. A plain Luau tree is analyzed with the same parser and taint
engine, using the runtime-agnostic rules and, for LuneBlox, the LuneBlox-specific rules.

## Select the model

`model` chooses how Plut reads the project:

```toml
[project]
model = "auto"   # rojo when a project file or sourcemap exists, otherwise plain
targets = "auto" # roblox for a Rojo tree, bare for a plain tree
```

From the command line:

```sh
plut --model plain --target luneblox .
```

`model = "plain"` ignores Rojo project files and sourcemaps. In plain mode the run
context comes only from an explicit `.server.luau` or `.client.luau` suffix; directory
names such as `src/server` are not guessed.

## Select the targets

A target says which runtime the code expects:

| Target | Meaning |
| --- | --- |
| `roblox` | Roblox and Rojo projects; trust-boundary rules run. |
| `luneblox` | [LuneBlox](https://github.com/XopoIII/LuneBlox) standalone scripts; `LNB` rules run. |
| `lute` | [Lute](https://lute.luau.org/) standalone scripts; `LT` rules run. |
| `bare` | Runtime-agnostic Luau only; the portable lint rules run. |

`targets = "auto"` resolves to `roblox` for a Rojo/place model and `bare` for a plain
tree. Ask for LuneBlox explicitly:

```toml
[project]
model = "plain"
targets = ["luneblox"]
```

A rule is skipped when its target does not intersect the project's targets. The generic
rules (`GB201`, `GB202`, `GB203`, `GB204`, `GB304`, `GB308`, `GB401`, `GB402`, `GB403`)
run on every target.

## What a LuneBlox project gets

With `targets = ["luneblox"]` Plut follows LuneBlox sources to LuneBlox sinks:

| Rule | Source | Sink |
| --- | --- | --- |
| `LNB001` | `process.args`, `process.env`, `stdio.stdin`, `fs.readFile`, `net.request` | `process.exec`, `process.create` |
| `LNB002` | the same | `fs.readFile`, `fs.writeFile`, `fs.removeFile`, `fs.removeDir`, `fs.move`, `fs.copy`, `fs.readDir`, `fs.metadata` |
| `LNB003` | the same, plus the request parameter of `net.serve` | `net.request` |
| `LNB004` | — | `net.request` with `http://` |
| `LNB005` | — | `print`, `stdio.write` mentioning `secret` |

`require("@lune/fs")` is resolved, including aliases:

```lua
local f = require("@lune/fs")
local process = require("@lune/process")

f.writeFile(process.args[1], "data") -- LNB002
```

LuneBlox keeps the `@lune/` module namespace for compatibility, so module specifiers in
analyzed code stay `@lune/...` even though Plut's target is `luneblox`.

```
error[LNB002] main.luau:4:1
  a client-controlled value is used as a filesystem path
```

The analysis is intraprocedural. A source assigned anywhere in a function seeds that
binding for the function; a sink it reaches is reported. Values crossing modules are not
summarized yet.

## What a Lute project gets

With `targets = ["lute"]` Plut follows Lute sources to Lute sinks:

| Rule | Source | Sink |
| --- | --- | --- |
| `LT001` | `process.args`, `process.env`, `io.input`, `fs.readFileToString`, `net.request`, `net.websocket`, `json.deserialize` | `process.run`, `process.system` |
| `LT002` | the same | `@std/fs` path functions |
| `LT003` | the same | `net.request`, `net.websocket` |
| `LT004` | - | `net.request` or `net.websocket` with `http://` |
| `LT005` | - | `print`, `io.write`, `io.ewrite` mentioning `secret` |

`require("@std/...")` and `require("@lute/...")` are resolved, including aliases:

```lua
local fs = require("@std/fs")
local process = require("@lute/process")

fs.readFileToString(process.args[1]) -- LT002
```

```
error[LT002] main.luau:4:1
  a client-controlled value is used as a filesystem path
```

## A complete example

```toml
# plut.toml
[project]
model = "plain"
targets = ["luneblox"]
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
warning[LNB002] main.luau:6:1
  a client-controlled value is used as a filesystem path
warning[LNB004] main.luau:7:1
  a network request uses plaintext HTTP
warning[LNB005] main.luau:8:1
  a secret-shaped value is written to the console
```

## Custom rules

Custom rules use the same AST and taint API outside Roblox. The runtime is LuneBlox, and
the manifest can declare targets:

```toml
# .plut/rules/example/rule.toml
schema = 2
targets = ["luneblox"]
```

See [Custom rules](/Plut/guides/custom-rules/) for the full protocol.

## Related

- [Configuration](/Plut/getting-started/configuration/) for `model`, `targets` and
  `[rules]`.
- [LuneBlox rules](/Plut/rules/lnb001/) for the false-positive boundary of each rule.
