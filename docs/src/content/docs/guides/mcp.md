---
title: MCP
description: Let a coding agent scan a project through the Model Context Protocol.
---

`guardblox mcp` is a Model Context Protocol server on stdio. It exposes two tools:

| Tool | Result |
| --- | --- |
| `guardblox_scan` | The findings, with rule, path, line, message and suggested fix. |
| `guardblox_metrics` | Raw lines, cyclomatic complexity, MI and Halstead, as an advisory report. |

The server speaks newline-delimited JSON-RPC 2.0. It is deterministic: the agent receives
what the analyzer decided, not a model's opinion about the code.

```json
{
  "mcpServers": {
    "guardblox": { "command": "guardblox", "args": ["mcp"] }
  }
}
```

An agent can scan, read a finding, change the code and scan again. The metrics tool is for
choosing where to read first; it does not create findings. A scan includes custom rules
when the project has them, so an agent sees the same result as the command line.
