---
title: Output
description: Human, JSON, SARIF, Markdown, SVG and the baseline.
---

## Human

```sh
plut .
```

The default. One block per finding: rule, path, line, column, message and a one-sentence
fix. The last line is the file count and the tally.

## JSON

```sh
plut --format json
```

A versioned document with `schema`, `files` and `findings`. Schema 2 adds `confidence`,
`cwe`, `namespace` and `targets` to each finding. A finding carries its rule, severity,
confidence, path, line and column, byte span, message and optional help, exploit and
remediation. The schema version moves whenever a field is removed or changes meaning;
additive fields do not bump it.

The JSON Schema is published at
[`/Plut/plut.schema.json`](/Plut/plut.schema.json). CI validates the output against it.

## SARIF

```sh
plut --format sarif > plut.sarif
```

SARIF 2.1.0 for GitHub code scanning and any other SARIF consumer. Each result carries the
rule ID, level, message, physical location, confidence, optional CWE, `exploit` and
`remediation`. `tool.driver.rules` carries the rule name, summary, help URL and default
level, so code scanning shows the catalog instead of bare IDs.

## Markdown

```sh
plut --format markdown
```

A compact table for a pull request comment or a GitHub step summary. The summary does not
change the exit code.

## SVG badge

```sh
plut --format badge > plut.svg
```

A static shield for a README: `clean` in green, warnings in yellow, errors in red. Publish
the generated file with the project's own assets; Plut does not host it.

## Baseline

```sh
plut --write-baseline
plut --baseline plut-baseline.json
```

A baseline is a frozen set of findings. Running with it hides those findings and reports
`baselined` in the summary. New findings still fail the run. Use it to adopt Plut on a
project that already has a backlog, then remove entries as they are fixed.

## Severity and exit

`--deny` selects the level that fails the run: `info`, `warning` (default) or `error`.
`--min-confidence` hides findings below `low`, `medium` or `high`; the default is `low`.
Exit codes are `0` clean or baselined only, `1` findings at or above the deny level, `2`
internal or usage error.

## Suppression comments

A reviewed finding can be suppressed in place:

```lua
loadstring(payload) -- nosec GB201
loadstring(payload) -- plut-ignore GB201
```

`-- plut-ignore-next-line [IDs]` applies to the following line; `-- plut-ignore-file
[IDs]` applies to the whole file. Without IDs, every rule on that line or in that file is
suppressed. `GB000` is never suppressed. The summary reports the number suppressed, and
`--show-suppressed` prints the suppressed findings.
