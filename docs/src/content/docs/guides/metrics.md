---
title: Metrics
description: Radon-style raw lines, cyclomatic complexity and maintainability.
---

`guardblox metrics` is a separate, advisory report. It does not create findings, does not
change the security scan, and exits `0` unless a threshold is requested.

```sh
guardblox metrics ../fish --top 5
guardblox metrics . --format json
```

## What it reports

- **Raw:** LOC, SLOC, full-line comments, blanks and an approximate logical line count.
- **Cyclomatic complexity** per function, with Radon's A-F ranks. Nested functions are
  separate units.
- **Maintainability index** per file, with Radon's normalized formula and A-C ranks.
- **Halstead** volume, difficulty and effort in JSON, with a documented Luau convention.

Cyclomatic complexity counts `if`, `elseif`, if-expressions, loops, each extra `and`/`or`
operand and `assert`. The `else` branch does not count. The definitions are ported from
Radon; the Halstead numbers are comparable across Luau files, not against Python.

## CI gates

```sh
guardblox metrics . --max-cc 20 --min-mi B
```

Both gates are opt-in. `--max-cc` fails when a function is more complex than the number;
`--min-mi` fails when a file's maintainability rank is below the requested floor. A run
without either flag only reports.

The report is a place to look, not a defect list. Use it to choose the file to review
first, not to claim a codebase is correct.
