#!/bin/sh
# Run every rule over each place file and print the result. These are load targets, not
# expected findings; the table is what the analyzer saw.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/places"
list="$root/place-corpus.tsv"
bin="$root/target/release/guardblox"
out="$dest/report.md"
tab=$(printf '\t')

export GUARDBLOX_ALL_RULES=1

if [ ! -x "$bin" ]; then
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Place | Files | Findings | Rules |"
    echo "| --- | ---: | ---: | --- |"
} > "$out"

while IFS="$tab" read -r slug repo commit path note; do
    case "$slug" in
        ''|'#'*) continue ;;
    esac
    file="$dest/$slug.rbxl"
    [ -s "$file" ] || continue

    json=$("$bin" place --all-rules --format json "$file" 2>/dev/null || true)
    if [ -z "$json" ]; then
        printf '%-20s failed\n' "$slug"
        echo "| $slug | - | failed | - |" >> "$out"
        continue
    fi

    files=$(printf '%s' "$json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["files"])')
    findings=$(printf '%s' "$json" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["findings"]))')
    rules=$(printf '%s' "$json" | python3 -c '
import collections, json, sys
d = json.load(sys.stdin)
c = collections.Counter(f["rule"] for f in d["findings"])
print(" ".join(f"{k}:{v}" for k, v in sorted(c.items())))
')

    printf '%-20s files=%-5s findings=%-5s %s\n' "$slug" "$files" "$findings" "$rules"
    echo "| $slug | $files | $findings | $rules |" >> "$out"
done < "$list"

echo
echo "table: $out"
