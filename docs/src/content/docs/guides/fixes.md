---
title: Fix suggestions
description: See the machine-readable edits attached to findings, and apply only the safe ones.
---

A finding can carry a machine-readable patch. `--fix` prints it without changing the
files; `--fix-write` applies the safe edits.

```sh
# show the patches
guardblox --fix

# apply only the safe edits
guardblox --fix --fix-write

# also allow mechanical migrations such as wait -> task.wait
guardblox --fix --fix-write --allow-migration
```

## Safety levels

| Level | Applied by `--fix-write` | Meaning |
| --- | --- | --- |
| `safe` | yes | No behaviour change by construction. |
| `migration` | only with `--allow-migration` | A mechanical API migration. |
| `review` | never | A patch that needs a human or an agent to read the diff. |

`GB110` currently ships a `review` patch: it inserts a `NaN`/infinity guard at the start of
the handler. It is deliberately not applied automatically, because the guard changes the
handler control flow and the reviewer has to decide whether the bound is correct.

## Preconditions

Before writing, GuardBlox checks that:

- the file is still valid UTF-8;
- every edit starts and ends on a character boundary;
- the edits do not overlap;
- the result still parses.

Any file that fails a check is left untouched and reported as skipped. A file is written
through a temporary file and renamed into place.

## What is not here yet

The first version does not compare a source hash with the analysis run, so an edit made
between the scan and the write is not detected. The `review` level is the protection: a
patch that matters is read before it is applied.
