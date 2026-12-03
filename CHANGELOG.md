# Changelog

## v0.1.1 - 2026-12-03

### Added

- `guardblox_metrics` MCP tool: an agent can ask for the maintainability report through the
  same stdio server as `guardblox_scan`.
- A composite GitHub Action at the repository root. It downloads the release binary for the
  runner, scans the path and fails the step on findings.
- `x86_64-apple-darwin` release archive, so Intel Macs use the same prebuilt path.

## v0.1.0 - 2026-12-03

### Added

- Project model from a Rojo sourcemap, with `default.project.json` and filename
  suffix fallbacks.
- Run-context resolution for server, client, shared and unknown files.
- Human, JSON and SARIF output, plus `--write-baseline` / `--baseline`.
- Security rules: `GB101`, `GB102`, `GB103`, `GB104`, `GB105`, `GB201`, `GB202`,
  `GB301`, `GB302`, `GB304`, `GB307`, `GB901`, `GB903`, `GB910`, `GB911`, `GB921`.
- Opt-in rules: `GB106`, `GB107`, `GB203`, `GB204`, `GB303`, `GB306`, `GB308`,
  `GB309`, `GB401`-`GB404`, `GB904`.
- `GB103` follows a client value across `require` boundaries, with `.luaurc` aliases.
- `guardblox metrics`: raw lines, cyclomatic complexity, maintainability index and
  Halstead volume. `--max-cc` and `--min-mi` are opt-in gates.
- `guardblox mcp`: a Model Context Protocol server with `guardblox_scan`.
- A page per rule under `docs/rules`, each with its false-positive boundary.

### Fixed

- Luau if-expressions no longer count as statement blocks, so handlers and module
  exports that contain one are read to the real end.
- Guard clauses are shared by `GB101` and `GB103`, and a guarded call is not followed
  into a local function.
- `math.clamp` and named validators stop taint on the bound value.

### Security

- The precision corpus is pinned by commit and stays out of the repository.
