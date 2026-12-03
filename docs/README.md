# GuardBlox documentation

- [Rules](rules/README.md): every rule, its default and its false-positive boundary.
- [Configuration](#configuration): `guardblox.toml`.
- [Output](#output): human, JSON and SARIF.
- [Metrics](#metrics): the advisory maintainability report.

## Configuration

```toml
[rules]
GB204 = "off"
GB303 = "on"
```

A rule that is not listed uses its default. `on` forces a rule on, `off` disables it.
`GUARDBLOX_ALL_RULES=1` is a development switch that turns every rule on.

## Output

- `--format human` is the default and is meant to be read in a terminal.
- `--format json` is a versioned document for tools.
- `--format sarif` is SARIF 2.1.0 for GitHub code scanning.
- `--write-baseline` writes the current findings to `guardblox-baseline.json`;
  `--baseline` hides only the findings already in it and reports how many were hidden.

## Metrics

`guardblox metrics` is a separate, advisory report: raw lines, cyclomatic complexity,
maintainability index and Halstead volume. It does not create findings. `--max-cc` and
`--min-mi` are opt-in CI gates.
