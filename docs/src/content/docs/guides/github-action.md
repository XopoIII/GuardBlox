---
title: GitHub Action
description: Run GuardBlox in a workflow with the published action.
---

The repository is also a composite action. It downloads the release binary for the runner
and runs the scan.

```yaml
name: GuardBlox

on:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
      - uses: XopoIII/GuardBlox@v1.8.1
        with:
          path: .
          args: --format sarif
```

The step fails when the scan finds something at the deny level. Pass `args` for the usual
flags, such as `--baseline guardblox-baseline.json` or `--deny error`.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Project directory. |
| `args` | empty | Flags passed before the path. |
| `version` | `latest` | Release tag to download. Pin it for reproducibility. |
| `summary` | `false` | Append a Markdown findings table to the GitHub step summary. |

Tags: `luau`, `roblox`, `security`, `static-analysis`, `code-quality`.

The action installs `guardblox` only. If the project has custom rules, install the runtime
in the job as well; otherwise the built-in scan runs and the custom rules are skipped with
a note.

Set `summary: true` to append the Markdown table to `$GITHUB_STEP_SUMMARY`, where it shows
up on the workflow run page.

```yaml
      - run: rokit install
      - uses: XopoIII/GuardBlox@v1.8.1
```
