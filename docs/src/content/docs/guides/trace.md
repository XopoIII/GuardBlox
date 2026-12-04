---
title: Trace
description: Explain why a rule is quiet, without guessing.
---

`guardblox trace` prints what the taint engine sees: the remote handlers, the parameters
that are client-controlled, every call that passes one of them, and the sanitizers that
are present. It is the tool for answering "why is this finding missing?".

```sh
guardblox trace .
guardblox trace ../BlinkBlox
```

Example output:

```text
ServerScriptService/Shop.server.luau [server]
  handler at 3:2 params: player, amount
    call DataStore.SetAsync at 5:2 [sink] [yield]
      arg 0: "key" taint=Clean tags=Tags(0) sanitizers=n/a
      arg 1: amount taint=Tainted tags=Tags(31) sanitizers=TypeNumber
```

The last line is the explanation: `amount` is tainted, but it only has a `TypeNumber`
check. `GB110` needs `NotNan` and `Finite` as well, so the rule stays quiet. A
`if coins.Value >= price then` condition is business logic, not a validation; the guard
mask only treats type, nil, length and literal-bound checks as sanitizers.

## What it prints

- **handlers**: the body's parameter list, including the player parameter.
- **handler targets**: a dotted name such as `Handlers.onMoney`. A scan resolves it
  through `require`; `trace` only names it, because it walks one file at a time.
- **calls**: the dotted path, `[sink]` for a known authoritative call, `[yield]` for a
  call that can suspend the handler.
- **arguments**: the taint level and tags of every argument that is tainted or has a
  sanitizer, plus the sanitizer names.

The trace reads the same project model as a scan. It does not run the rules and does not
report findings, so it is safe to run on a legacy project without changing the output of
CI.
