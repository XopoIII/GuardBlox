#!/bin/sh
# Measure GB118 on the pinned public corpus and compare with the expected count.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/gb118"
list="$root/gb118-corpus.tsv"
bin="$root/target/release/plut"
out="$dest/report.md"
tab=$(printf '\t')

if [ ! -x "$bin" ]; then
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Project | Kind | Expected | GB118 | Rules | Status |"
    echo "| --- | --- | ---: | ---: | --- | --- |"
} > "$out"

failed=0
while IFS="$tab" read -r slug repo commit kind expected note; do
    case "$slug" in
        ''|'#'*) continue ;;
    esac
    dir="$dest/$slug"
    [ -d "$dir" ] || {
        printf '%-22s missing (run scripts/fetch-gb118.sh)\n' "$slug"
        echo "| $slug | $kind | $expected | - | - | missing |" >> "$out"
        failed=1
        continue
    }

    json=$(PLUT_ALL_RULES=1 "$bin" "$dir" --format json 2>/dev/null || true)
    if [ -z "$json" ]; then
        printf '%-22s failed\n' "$slug"
        echo "| $slug | $kind | $expected | - | - | scan failed |" >> "$out"
        failed=1
        continue
    fi

    actual=$(printf '%s' "$json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(sum(1 for f in d["findings"] if f["rule"] == "GB118"))
')
    rules=$(printf '%s' "$json" | python3 -c '
import collections, json, sys
d = json.load(sys.stdin)
c = collections.Counter(f["rule"] for f in d["findings"])
print(" ".join(f"{k}:{v}" for k, v in sorted(c.items())))
')
    status=ok
    if [ "$actual" != "$expected" ]; then
        status="MISMATCH"
        failed=1
    fi

    printf '%-22s kind=%-9s expected=%-3s gb118=%-3s %s\n' \
        "$slug" "$kind" "$expected" "$actual" "$status"
    echo "| $slug | $kind | $expected | $actual | $rules | $status |" >> "$out"
done < "$list"

echo
echo "table: $out"
exit "$failed"
