---
title: Roblox Studio
description: Scan the scripts in an open place through Studio's MCP server.
---

`guardblox studio` reads the scripts from an open Roblox Studio place and runs the same
analyzer the command line runs on a Rojo tree. There is no plugin and no local HTTP
server: Studio already ships an MCP server, and GuardBlox is a client of it.

## Requirements

- Roblox Studio with the built-in MCP server. The current Studio installs include it.
- The server enabled in Studio: **Assistant → … → Manage MCP Servers → Enable Studio as
  MCP server**.
- An open place.

The command finds the server automatically:

| Platform | Default path |
| --- | --- |
| macOS | `/Applications/RobloxStudio.app/Contents/MacOS/StudioMCP` |
| Windows | `%LOCALAPPDATA%\Roblox\mcp.bat` |

Pass `--server` for another build, or set `GUARDBLOX_STUDIO_MCP` to the binary.

```sh
guardblox studio
guardblox studio --format json
guardblox studio --all-rules --deny warning
```

## Options

| Option | Meaning |
| --- | --- |
| `--server <FILE>` | Studio MCP binary instead of the default path. |
| `--studio-id <ID>` | Pick one instance when several Studio windows are connected. |
| `--config <FILE>` | Configuration instead of `guardblox.toml` in the current directory. |
| `--all-rules` | Turn every rule on, including opt-in rules. |
| `--format human\|json\|sarif\|markdown\|badge` | Output format. |
| `--deny info\|warning\|error` | Severity that fails the run. |
| `--filter <GLOB>` | Only scripts whose instance path matches the glob. Repeatable. |
| `--timeout <SECONDS>` | Wait for one MCP response. Defaults to 60. |

When more than one Studio window is connected, the command fails with the list of
instances instead of guessing. Use `--studio-id` with the id from that list.

## What it reads

1. `list_roblox_studios` names the connected instances.
2. `get_studio_state` says which datamodel is available.
3. `execute_luau` enumerates every `LuaSourceContainer` in pages, with the parent chain
   and the `RunContext` property.
4. `script_read` reads each script.

A script whose name contains a dot is not addressable in Studio's dot notation, so it is
read with a component walk in `execute_luau`. Generated files (a BlinkBlox client, for
example) are detected and skipped, the same way the command line skips them.

## Scope

- File-level rules and the cross-module rules that resolve `require` by instance path run
  normally inside the place.
- `GB902` and `GB116` need `.blink` definitions, and `GB905`/`GB906` need a package
  manifest. Those live in the repository, not in the place, so those rules stay quiet.
- Custom rules from `.guardblox/rules/` are not run in this mode.
- The baseline and `--fix` are not applied; write findings to JSON and use the command
  line on the Rojo tree for a fix.

## Play mode

A place in play mode has no `Edit` datamodel. The command then analyzes the `Server`
datamodel, merges the `Client` datamodel for client-only scripts, and says so in the log.
`script_read` still reads the saved place. Stop play for the exact saved datamodel.

## Filter and metadata

`--filter` accepts a glob over the instance path, so a large place can be scanned in
pieces:

```sh
guardblox studio --filter 'ServerScriptService/**'
guardblox studio --filter '**/Handlers'
```

With `--format json`, the document carries the Studio context next to the findings:

```json
{
  "schema": 1,
  "files": 992,
  "findings": [],
  "studio": {
    "id": "...",
    "name": "fish_test",
    "place": "73872426258887",
    "mode": "Play",
    "datamodel": "Server",
    "discovered": 1005,
    "generated": 13,
    "unreadable": 0
  }
}
```

## Exit codes

The contract is the same as the command line: `0` clean, `1` findings at or above
`--deny`, `2` an internal or Studio error.

## Privacy

The scripts stay on the machine: the MCP server is a local process, and GuardBlox calls
only the tools listed above. It does not call the asset, cloud or feedback tools.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `no tools are available` | Enable Studio as MCP server and open a place. |
| `no Studio instance is connected` | Open a place; the server is per Studio instance. |
| `Edit datamodel is not available in Play mode` | Stop play. The command selects a datamodel on its own, so this means the state call failed. |
| `several Studio instances are connected` | Pass `--studio-id`. |
| `script could not be read` | The script disappeared or is protected; the rest of the scan continues. |
