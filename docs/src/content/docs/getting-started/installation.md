---
title: Installation
description: Install GuardBlox from a release, Rokit or source.
---

## Prebuilt binary

Every [GitHub release](https://github.com/XopoIII/GuardBlox/releases) carries a binary for
Linux x86_64, macOS arm64/Intel and Windows x86_64, with SHA-256 checksums. Download the archive
for the platform, unpack it and put `guardblox` on `PATH`.

## Rokit

```sh
rokit add XopoIII/GuardBlox guardblox
guardblox --version
```

Rokit reads the release asset and finds the binary inside the archive.

## From source

Rust stable is enough; the workspace declares its minimum supported version.

```sh
cargo install --git https://github.com/XopoIII/GuardBlox
```

## Requirements

- A Rojo project is optional. GuardBlox generates a sourcemap with `rojo sourcemap` when
  Rojo is installed; without Rojo it reads `default.project.json`, then filename suffixes.
- The built-in scan needs no runtime.
- Custom rules need `luneblox` on `PATH`. A project without a rules directory never starts
  it.

## Custom rules

If the project keeps `*.luau` rules in `.guardblox/rules/`, GuardBlox executes them
through `luneblox`. Add it to the project toolchain:

```sh
rokit add XopoIII/LuneBlox luneblox
```

Then commit `.guardblox/rules/`, and ignore only the generated sourcemap cache. See
[Custom rules](/GuardBlox/guides/custom-rules/).

## Check the install

```sh
guardblox --version
guardblox --help
```
