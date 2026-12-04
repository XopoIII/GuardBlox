#!/bin/sh
# Run every rule against the vulnerable corpus and report whether each expected finding
# is produced. A miss is a recall bug; a hit is a true positive only for the named file.
#
#   sh scripts/fetch-vulnerable.sh
#   sh scripts/vulnerable-report.sh
#
# Writes the same table to tests/vulnerable/report.md, which is gitignored.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/vulnerable"
list="$root/vulnerable.tsv"
bin="$root/target/release/guardblox"
out="$dest/report.md"

tab=$(printf '\t')
export GUARDBLOX_ALL_RULES=1

if [ ! -x "$bin" ]; then
    echo "building release binary" >&2
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Rule | Project | Path | Result |"
    echo "| --- | --- | --- | --- |"
} > "$out"

total=0
hits=0

while IFS="$tab" read -r rule repo commit dir path note; do
    case "$rule" in
        ''|'#'*) continue ;;
    esac

    total=$((total + 1))
    target="$dest/$(echo "$repo" | tr '/' '_')"
    sub="$target"
    [ "$dir" = "." ] || sub="$target/$dir"

    json=$("$bin" --format json "$sub" 2>/dev/null || true)
    if [ -z "$json" ]; then
        result="miss"
    else
        result=$(printf '%s' "$json" | python3 -c '
import json
import sys

rule, path = sys.argv[1], sys.argv[2]
document = json.load(sys.stdin)
found = any(
    finding["rule"] == rule and finding["path"].endswith(path)
    for finding in document["findings"]
)
print("hit" if found else "miss")
' "$rule" "$path" 2>/dev/null || echo "miss")
    fi

    if [ "$result" = "hit" ]; then
        hits=$((hits + 1))
    fi

    printf '%-6s %-34s %-52s %s\n' "$rule" "$repo" "$path" "$result"
    echo "| $rule | $repo | $path | $result |" >> "$out"
done < "$list"

echo
echo "vulnerable corpus: $hits of $total expected findings produced"
echo "table: $out"
