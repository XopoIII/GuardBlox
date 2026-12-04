---
title: Quick start
description: Scan a project, read a finding and wire the result into CI.
---

## Scan

```sh
plut
```

With no path, Plut scans the current directory. Pass one or more project roots:

```sh
plut ../fish
plut ../fish ../cn
```

Each run prints how many files were analyzed and a summary by severity. A file that cannot
be read or parsed is a `GB000` finding, never a silent skip.

## See the project model

```sh
plut --print-context
```

One line per file: run context, path, instance path. If the context is wrong, the finding
is wrong, so this is the first thing to check.

## Output for a tool

```sh
plut --format json
plut --format sarif > plut.sarif
```

JSON is a versioned document. SARIF 2.1.0 uploads to GitHub code scanning.

## Baseline a legacy project

```sh
plut --write-baseline
plut --baseline plut-baseline.json
```

The baseline hides the findings already in it and reports how many it hid. It is what makes
the tool adoptable on a codebase that already has findings.

## Add a custom rule

Project-specific checks are Luau files in `.plut/rules/`. They run through `luneblox`
when the directory is present and report through the same output path as the built-in
catalog:

```lua
-- .plut/rules/no_print.luau
return {
	id = "C001",
	severity = "warning",
	contexts = { "client" },
	check = function(file, api)
		local findings = {}
		for _, token in api.tokens(file) do
			if token.kind == "name" and token.text == "print" then
				table.insert(findings, {
					line = token.line,
					column = token.column,
					message = "client code must not print",
				})
			end
		end
		return findings
	end,
}
```

See [Custom rules](/Plut/guides/custom-rules/) for the full API and configuration.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean, or only baselined findings |
| `1` | Findings at or above `--deny` |
| `2` | Internal or usage error |

## Next

- [Configuration](/Plut/getting-started/configuration/) for rules and excludes.
- [Output](/Plut/getting-started/output/) for JSON, SARIF and the baseline.
- [Metrics](/Plut/guides/metrics/) for the maintainability report.
