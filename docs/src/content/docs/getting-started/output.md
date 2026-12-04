---
title: Output
description: Human, JSON, SARIF, Markdown, SVG and the baseline.
---

## Human

```sh
guardblox .
```

The default. One block per finding: rule, path, line, column, message and a one-sentence
fix. The last line is the file count and the tally.

## JSON

```sh
guardblox --format json
```

A versioned document with `schema`, `files` and `findings`. Each finding carries its rule,
severity, path, line and column, byte span, message and optional help, exploit and
remediation. The schema version moves whenever a field is removed or changes meaning;
additive fields do not bump it.

## SARIF

```sh
guardblox --format sarif > guardblox.sarif
```

SARIF 2.1.0 for GitHub code scanning and any other SARIF consumer. Each result carries the
rule ID, level, message and physical location. `exploit` and `remediation` are in the
result's `properties` bag.

## Markdown

```sh
guardblox --format markdown
```

A compact table for a pull request comment or a GitHub step summary. The summary does not
change the exit code.

## SVG badge

```sh
guardblox --format badge > guardblox.svg
```

A static shield for a README: `clean` in green, warnings in yellow, errors in red. Publish
the generated file with the project's own assets; GuardBlox does not host it.

## Baseline

```sh
guardblox --write-baseline
guardblox --baseline guardblox-baseline.json
```

A baseline is a frozen set of findings. Running with it hides those findings and reports
`baselined` in the summary. New findings still fail the run. Use it to adopt GuardBlox on a
project that already has a backlog, then remove entries as they are fixed.

## Severity and exit

`--deny` selects the level that fails the run: `info`, `warning` (default) or `error`.
Exit codes are `0` clean or baselined only, `1` findings at or above the deny level, `2`
internal or usage error.
