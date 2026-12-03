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
- No runtime. GuardBlox is one executable.

## Check the install

```sh
guardblox --version
guardblox --help
```
