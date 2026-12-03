# Contributing

GuardBlox is small enough that the process is one paragraph.

## Before a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-features
cargo deny check
```

All four must be clean. The tree is at zero warnings and stays there.

## Sign-off

Every commit carries a Developer Certificate of Origin sign-off. There is no CLA.

```sh
git commit -s -m "rule(GB201): report a computed loadstring string"
```

The sign-off certifies that you wrote the change or have the right to submit it under the
project license (MIT OR Apache-2.0), per <https://developercertificate.org/>.

## Rules

A new rule is not a patch to a big file; it is a module with fixtures.

- `crates/guardblox-rules/src/<rule id>.rs` - the check, under 200 lines.
- `tests/fixtures/<rule id>/positive/` - at least three files that must fire.
- `tests/fixtures/<rule id>/negative/` - at least three that must not, including the
  trickiest case you found while writing it.
- An `insta` snapshot of the rendered finding.
- A doc page under `docs/`, written from the rule metadata, with the false-positive
  boundary stated explicitly.

A rule that cannot hold 100% precision on real code is narrowed or removed. Removing a rule
is a success of the process, not a failure.

## Language

Everything in the repository is English. `scripts/check-english.sh` rejects anything else.
