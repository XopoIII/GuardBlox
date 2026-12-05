#!/bin/sh
# Measure GB117 on the pinned A-Chassis corpus and compare with the expected count.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/gb117"
list="$root/gb117-corpus.tsv"
bin="$root/target/release/plut"
out="$dest/report.md"
tab=$(printf '\t')

if [ ! -x "$bin" ]; then
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Project | Kind | Remotes | Expected | GB117 | Rules | Status |"
    echo "| --- | --- | --- | ---: | ---: | --- | --- |"
} > "$out"

failed=0
while IFS="$tab" read -r slug repo commit kind remotes sanitizers expected note; do
    case "$slug" in
        ''|'#'*) continue ;;
    esac
    dir="$dest/$slug"
    [ -d "$dir" ] || {
        printf '%-24s missing (run scripts/fetch-gb117.sh)\n' "$slug"
        echo "| $slug | $kind | $remotes | $expected | - | - | missing |" >> "$out"
        failed=1
        continue
    }

    python3 "$root/scripts/gb117-project.py" "$dir" "$remotes" "$sanitizers"

    if [ -f "$dir/plut.toml" ]; then
        json=$(PLUT_ALL_RULES=1 "$bin" "$dir" \
            --no-generate --sourcemap "$dir/sourcemap.json" \
            --config "$dir/plut.toml" --format json 2>/dev/null || true)
    else
        json=$(PLUT_ALL_RULES=1 "$bin" "$dir" \
            --no-generate --sourcemap "$dir/sourcemap.json" \
            --format json 2>/dev/null || true)
    fi

    if [ -z "$json" ]; then
        printf '%-24s failed\n' "$slug"
        echo "| $slug | $kind | $remotes | $expected | - | - | scan failed |" >> "$out"
        failed=1
        continue
    fi

    actual=$(printf '%s' "$json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(sum(1 for f in d["findings"] if f["rule"] == "GB117"))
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

    printf '%-24s kind=%-9s expected=%-3s gb117=%-3s %s\n' \
        "$slug" "$kind" "$expected" "$actual" "$status"
    echo "| $slug | $kind | $remotes | $expected | $actual | $rules | $status |" >> "$out"
done < "$list"

echo
echo "table: $out"
exit "$failed"
