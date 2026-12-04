---
title: Coding agents
description: Wire GuardBlox into an agent, an editor and a pull request.
---

GuardBlox exposes three integration surfaces:

| Surface | Command | Use |
| --- | --- | --- |
| MCP | `guardblox mcp` | An agent scans, reads findings and scans again. |
| LSP | `guardblox lsp` | An editor shows findings while the file is open. |
| Markdown | `guardblox --format markdown` | A pull request or step summary. |

## MCP

```json
{
  "mcpServers": {
    "guardblox": { "command": "guardblox", "args": ["mcp"] }
  }
}
```

The `guardblox_scan` result includes `exploit`, `remediation` and `edits` when the rule can
provide them. See the [MCP guide](/GuardBlox/guides/mcp/).

## LSP

Start the server on stdio:

```sh
guardblox lsp
```

The server synchronises the open document, re-parses it on every change and publishes
diagnostics for the file-level rules in the document's run context. A file named
`Foo.server.luau` is analyzed as server code, `Foo.client.luau` as client code, and an
unresolved file as shared.

On `initialize` and on save it also runs the project analysis, so rules that need the
sourcemap (`GB113` and the cross-module sink rules) appear as diagnostics too. The project
scan reads the files on disk; an unsaved buffer is only covered by the file-level pass
until it is saved.

## Markdown

```sh
guardblox --format markdown > guardblox.md
```

The table contains the rule, file, line and message. In GitHub Actions, append it to the
step summary:

```yaml
      - run: guardblox --format markdown >> "$GITHUB_STEP_SUMMARY"
```

## Templates

Copy one of these into the project root and adjust the commands for the project:

- [`templates/CLAUDE.md`](https://github.com/XopoIII/GuardBlox/blob/main/templates/CLAUDE.md)
- [`templates/.cursorrules`](https://github.com/XopoIII/GuardBlox/blob/main/templates/.cursorrules)

The templates state the rule that matters: a client value is a request, not a fact.
