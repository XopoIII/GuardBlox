---
title: Place files
description: Scan a .rbxl or .rbxlx without opening Studio.
---

`guardblox place` reads the scripts inside a Roblox place or model file and runs the
normal analyzer. It uses [`rbx-dom`](https://github.com/rojo-rbx/rbx-dom) for the binary
and XML formats, so it does not need Studio, Rojo or a sourcemap.

```sh
guardblox place game.rbxl
guardblox place game.rbxlx --format json
guardblox place model.rbxm --all-rules
```

Supported extensions: `.rbxl`, `.rbxlx`, `.rbxm`, `.rbxmx`. The file type decides the
reader; the extension is case-insensitive.

`--dump DIR` writes every extracted script to `DIR` for inspection before or after a scan.

## What it reads

- Every `Script`, `LocalScript` and `ModuleScript` with a `Source` property.
- A disabled script is skipped with a count in the log.
- A script without `Source` (for example a place saved without source) is reported, not
  silently treated as clean.
- The instance path is the parent chain, so `ServerScriptService/Shop` stays the path used
  by findings and by cross-module `require` resolution.
- `LocalScript` is client. A `Script` uses its serialized `RunContext` property when
  present: `Server` and `Client` are honored, and `Plugin` is treated as unknown because
  a plugin does not run in a live place. `Legacy` or a missing property falls back to the
  container: `ServerScriptService` is server, `ReplicatedStorage` is shared,
  `StarterPlayer` is client.
- A `ModuleScript` follows its service in the same way, because a module has no
  `RunContext` of its own.

The scripts are mirrored into a temporary project and analyzed by the same pipeline as a
Rojo tree. Project rules such as `GB103` and the cross-module sink rules work because the
instance paths are preserved. `.blink` definitions, package manifests and custom rules
still live next to the source, not inside the place, so those rules stay quiet.

## Limits

- A place that stores bytecode or strips `Source` gives nothing to analyze. The count is
  reported.
- A `Script` in an unrecognized container with a missing or `Legacy` `RunContext` stays
  unknown rather than guessing.
- Generated files are detected and skipped, the same as a filesystem scan.

## Exit codes

`0` clean, `1` findings at or above `--deny`, `2` a read or parse error.
