# Changelog

## v0.3.0 - 2026-12-03

### Added

- `GB902` `blinkblox-client-field-becomes-authoritative` (opt-in): a field from a
  `From: Client` event in a `.blink` schema reaches `.Value`, a privileged call, Humanoid
  state, a transform or a saved `KeepBlox` profile. The rule names the schema field and the
  event, and replaces the generic `GB101`, `GB103`, `GB105`, `GB109` or `GB905` finding at the
  same span.

### Changed

- The `.blink` reader now understands named structs, inline structs, type packs, scopes and
  events declared inside a scope, in addition to the original option and event fields. It
  still ignores imports, generic merges and client `function` declarations.

## v0.2.1 - 2026-12-03

### Changed

- Renamed the composite GitHub Action to "GuardBlox Luau Security Scanner" so it can be
  published to the GitHub Marketplace.
- Improved README and documentation landing page for SEO and generative-engine
  optimization: clearer definitions, FAQ blocks, metadata and structured data.

## v0.2.0 - 2026-12-03

### Added

- `GB109` `client-value-sets-transform`: a remote value written to `CFrame`, `Position`,
  `Velocity`, an assembly velocity, or passed to `PivotTo`/`MoveTo`. The movement half of
  the trust boundary, split out of `GB101` the way `GB105` split Humanoid state.
- `GB501` `client-script-kicks-player`: a `Kick` in client code, which an exploiter can
  delete and which can kick an honest player when it false-positives.
- `GB502` `executor-api-in-game-code`: `getgc`, `hookfunction`, `setreadonly`,
  `getrawmetatable`, `getgenv`, `getcustomasset`, `getnamecallmethod` or `__namecall` in
  game code.
- `GB503` `fragile-client-detection` (opt-in): `Stats` counts or log probes with a kick, a
  `FindService` on an executor-only service, or an exploit asset's fetch status.
- `GB504` `client-script-hiding` (opt-in): `script.Parent = nil` and
  `getfenv().script = nil`.
- `GB905` `client-value-written-to-keepblox-profile` (opt-in): a remote value written below
  `profile.Data`, locally and across a `require`.
- `GB103`'s module walk is shared with `GB905`; the project-level pass and the file-level
  rule each own their spans.

### Changed

- `GB101` keeps `.Value` and the privileged calls; `GB109` owns transforms and velocities,
  so one exploit still produces one finding with the specific message.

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
