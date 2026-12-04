# plut-metrics

Radon-style maintainability metrics for Luau and Roblox projects.

This crate is part of [Plut](https://github.com/XopoIII/Plut), a static analyzer for
Luau and Roblox projects. Plut follows a client-controlled value across modules until it
reaches an operation the server trusts, and reports the crossing of the trust boundary.

Install the command line with:

```sh
cargo install --git https://github.com/XopoIII/Plut
```

See the [repository README](https://github.com/XopoIII/Plut#readme) for rules, corpora
and the full documentation.
