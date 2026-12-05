---
title: Custom rules
description: Write project-specific checks in Luau and run them with the built-in scan.
---

A custom rule is a Luau file that inspects each source file and returns findings in the
same shape as a built-in rule. The rules live with the project and run on every scan.

Custom rules are additive. They use their own IDs, they appear in human, JSON and SARIF
output, and they obey the same exit codes and baseline as the built-in catalog.

## Install the runtime

Custom rules are executed by `luneblox`, the same Luau runtime the toolchain uses for
scripts and CI helpers. It is not embedded in the analyzer; the analyzer starts it once
per project when a rules directory has at least one file.

```sh
rokit install
```

`rokit.toml` in a project that uses custom rules should list it:

```toml
[tools]
luneblox = "XopoIII/LuneBlox@0.14.0"
```

A project without custom rules never needs the runtime. Token rules work with 0.13.0;
AST rules require 0.14.0 or newer.

## Add a rule

Rules are `*.luau` files in `.plut/rules/`, next to the project root. Commit this
directory: it is source code, not cache. Ignore the generated sourcemap instead.

```sh
.plut/*.sourcemap.json
```

The simplest useful rule:

```lua
-- .plut/rules/no_print.luau
return {
	id = "C001",
	name = "no-print",
	summary = "Client code must not print.",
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
					help = "use the project logger",
				})
			end
		end
		return findings
	end,
}
```

`plut .` now reports it:

```text
warning[C001] src/Hud.client.luau:8:2
  client code must not print
  help: use the project logger
```

## Rule fields

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | A unique ID matching `^[A-Za-z][A-Za-z0-9_]*$`. A built-in `GB` number is rejected. |
| `check` | yes | `function(file, api)` returning a list of findings or `nil`. |
| `severity` | no | `info`, `warning` or `error`; `warning` by default. |
| `confidence` | no | `low`, `medium` or `high`; `medium` by default. |
| `cwe` | no | A positive CWE number attached to each finding. |
| `contexts` | no | A list of `server`, `client`, `shared`, `unknown`; all four by default. |
| `targets` | no | A list of `roblox`, `lute`, `luneblox`, `bare`; all by default. |
| `requires` | no | `ast` and/or `taint`; the rule is skipped with a note when unavailable. |
| `name` | no | A short name for documentation; the file name is the default. |
| `summary` | no | One sentence describing the rule. |

## What a rule receives

`file` describes one analyzed Luau file:

| Field | Meaning |
| --- | --- |
| `path` | Absolute path on disk. |
| `relative` | Path relative to the project root, as it appears in reports. |
| `context` | `server`, `client`, `shared` or `unknown`. |
| `source` | The whole file as a string. |

`api` provides the small helpers a token rule needs. Results are cached per file.

- `api.tokens(file)` returns significant tokens in source order. Each token has `kind`
  (`name`, `keyword`, `number`, `string` or `symbol`), `text`, `line` and `column`.
  Comments and whitespace are not tokens, so a commented-out `print` does not match.
- `api.lines(file)` returns the file split into lines.
- `api.ast(file)` returns the AST from `luau.parse`, or `nil` when unavailable. It is
  cached per file.
- `api.taint(file)` returns `{ handlers, bindings }` for the file.
- `api.is_tainted(value)` returns `(boolean, fact?)`; `value` is an AST node or a binding
  name.
- `api.capabilities` is `{ ast = boolean, taint = boolean, astVersion = number }`.
- `api.call_name(node)` returns the syntactic call name.
- `api.offset(file, line, column)` converts a 1-based line/column to a byte offset.

The lexer understands Luau strings, long strings, long comments, numeric suffixes, and the
operators the language uses, including compound assignment. It is a lexical view, not a
parser: it does not build an AST, resolve names or follow a value across functions.

## AST rules

Custom rules run on LuneBlox. LuneBlox 0.14.0 and newer expose `luau.parse`, a lossless
AST with stable node kinds, byte spans, line/column positions, source text and parent/child
links. A rule that needs syntax should declare `requires = { "ast" }`.

```lua
-- .plut/rules/no_tainted_print.luau
return {
	id = "C100",
	severity = "error",
	confidence = "high",
	requires = { "ast", "taint" },
	check = function(file, api)
		local ast = api.ast(file)
		if not ast then
			return nil
		end

		local findings = {}
		for _, call in ast:findAll(function(node)
			return node.kind == "FunctionCall" and node.name == "print"
		end) do
			local args = call:arguments()
			if args and args[1] and api.is_tainted(args[1]) then
				table.insert(findings, {
					line = call.line,
					column = call.column,
					message = "client-controlled data reaches print",
				})
			end
		end
		return findings
	end,
}
```

`api.ast(file)` returns `nil` when the runtime is too old or the file does not parse. Rules
with `requires = { "ast" }` are skipped with a note instead of failing.

## Taint facts

The taint engine remains in Plut. For each file, Plut sends the custom-rule runner a compact
set of facts: handlers, their client-controlled parameters, and bindings that are tainted at
a statement. `api.is_tainted(nodeOrName)` queries those facts. `api.taint(file)` returns the
raw table when a rule needs more detail.

Facts are per-file. Cross-module summaries are not part of this API yet.

## What a rule returns

A finding is a table with:

| Field | Required | Meaning |
| --- | --- | --- |
| `line` | yes | A one-based line number. |
| `column` | no | A one-based byte column; `1` by default. |
| `message` | yes | The sentence shown next to the rule ID. |
| `help` | no | A suggested fix. |

The rule's ID and severity are attached automatically. A finding past the end of a line or
file is clamped so its baseline fingerprint stays stable.

## Turning a rule on and off

Custom rules are on when the file is present. The same `[rules]` table works for them:

```toml
[rules]
C001 = "off"
```

`PLUT_ALL_RULES=1` does not change custom rules: it measures the built-in catalog.

## Failure behavior

The analyzer runs the rules once per project and keeps going:

- a rule file that does not compile or returns the wrong shape is reported on stderr and
  skipped;
- a rule that throws is reported and skipped for that file;
- a duplicate ID is reported and the later file is skipped;
- a missing runtime is a note, not a scan failure;
- a run that exceeds `[custom] timeout` is stopped.

Custom rules are project code. They run with the permissions of the user who starts the
scan, so review a rule the same way you review a build script.

## Configuration

```toml
[custom]
# Rule directory, relative to the project root.
dir = ".plut/rules"

# Runtime binary on PATH.
runtime = "luneblox"

# Seconds before a run is stopped.
timeout = 60
```

## Limits

- Rules see one file at a time. Cross-module flow is the built-in `GB103` engine, not a
  custom rule.
- Rules run after the built-in scan. They cannot suppress a built-in finding.
- `plut metrics --hotspots` scores built-in findings only; a custom finding still
  appears in the normal scan.
- The API is lexical. For syntax-aware checks, write a built-in Rust rule and ship it with
  the tool.
