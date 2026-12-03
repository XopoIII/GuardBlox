---
title: Configuration
description: guardblox.toml, rule switches and exclusions.
---

GuardBlox reads `guardblox.toml` from the project root. Every section is optional.

```toml
[project]
# "auto" generates a sourcemap with rojo when one is missing.
# Any other value is a path relative to the project root.
sourcemap = "auto"

[run]
# Extra globs that are never analyzed.
exclude = ["**/third_party/**"]

[custom]
# Luau rules executed by luneblox.
dir = ".guardblox/rules"
runtime = "luneblox"
timeout = 60

[rules]
GB204 = "off"
GB303 = "on"
```

`[custom]` is optional. A project without a rules directory never starts the runtime; see
[Custom rules](/GuardBlox/guides/custom-rules/).

## Rule switches

A rule that is not listed uses its default. `on` forces a rule on, `off` disables it. Any
other value leaves the default in place.

`GUARDBLOX_ALL_RULES=1` is a development switch that turns every built-in rule on, including
the opt-in ones. It is for measuring a rule on a real project, not for a release gate.
Custom rules are unaffected: they are on when the files are present.

## Default exclusions

Dependencies, generated code, tests, benchmarks and examples are not analyzed:

- `roblox_packages`, `roblox_server_packages`, `Packages`, `node_modules`, `vendor`;
- `test`, `tests`, `spec`, `*.spec.luau`, `*.test.luau`;
- `benchmark`, `benchmarks`, `example`, `examples`;
- `*.d.luau`.

A file that declares itself generated is skipped and counted separately.

## Project model

1. `--sourcemap FILE`.
2. `[project] sourcemap`, when it is not `auto`.
3. `rojo sourcemap`, cached under `.guardblox/`.
4. A checked-in `sourcemap.json`.
5. `*.project.json`, merged with `default.project.json` first.
6. Filename suffixes (`.server.luau`, `.client.luau`).

The run context comes from the instance tree first and the filename suffix second; the
suffix wins when both exist, because `ReplicatedStorage/Foo.client.luau` is a client script
in a shared container.
