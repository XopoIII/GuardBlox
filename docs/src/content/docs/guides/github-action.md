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
      - uses: XopoIII/GuardBlox@v0.2.0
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
