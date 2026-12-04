#!/bin/sh
# Run guardblox over every fetched corpus project and print a table.
#
#   sh scripts/corpus-report.sh            all projects
#   sh scripts/corpus-report.sh adonis     one project
#
# Writes the same table to tests/corpus/report.md, which is gitignored.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/corpus"
filter="${1:-}"
bin="$root/target/release/guardblox"
out="$dest/report.md"

tab=$(printf '\t')
tiers="$dest/.tiers"
summary="$dest/.summary"
awk -F"$tab" '!/^#/ && NF >= 2 { gsub("/", "_", $2); print $2 "\t" $1 }' "$root/corpus.tsv" > "$tiers"
: > "$summary"

if [ ! -x "$bin" ]; then
    echo "building release binary" >&2
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Project | Tier | Files | server | client | shared | unknown | Findings | Rules | ms |"
    echo "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |"
} > "$out"
if [ "${GUARDBLOX_ALL_RULES:-}" = 1 ]; then
    echo "rules: all (GUARDBLOX_ALL_RULES=1)"
else
    echo "rules: defaults"
fi

for dir in "$dest"/*/; do
    [ -d "$dir" ] || continue
    name=$(basename "$dir")
    case "$name" in
        report.md) continue ;;
    esac
    if [ -n "$filter" ]; then
        case "$name" in
            *"$filter"*) ;;
            *) continue ;;
        esac
    fi

    json=$("$bin" --format json "$dir" 2>/dev/null || true)
    if [ -z "$json" ]; then
        echo "| $name | - | - | - | - | - | failed | - |" >> "$out"
        continue
    fi

    counts=$("$bin" --print-context "$dir" 2>/dev/null \
        | awk '{ n[$1]++ } END { printf "%d %d %d %d", n["server"], n["client"], n["shared"], n["unknown"] }')

    set -- $counts
    server=$1
    client=$2
    shared=$3
    unknown=$4

    findings=$(printf '%s' "$json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["findings"]))')
    files=$(printf '%s' "$json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["files"])')

    rule_counts=$(printf '%s' "$json" | python3 -c '
import collections, json, sys
d = json.load(sys.stdin)
c = collections.Counter(f["rule"] for f in d["findings"])
print(" ".join(f"{k}:{v}" for k, v in sorted(c.items())))
')

    tier=$(awk -F"$tab" -v n="$name" '$1 == n { print $2 }' "$tiers")
    [ -n "$tier" ] || tier="?"
    printf '%s\t%s\t%s\t%s\n' "$tier" "$name" "$findings" "$rule_counts" >> "$summary"
    printf '%-34s tier=%-2s files=%-5s s=%-4s c=%-4s sh=%-4s u=%-4s findings=%-4s %s\n' \
        "$name" "$tier" "$files" "$server" "$client" "$shared" "$unknown" "$findings" "$rule_counts"
    echo "| $name | $tier | $files | $server | $client | $shared | $unknown | $findings | $rule_counts | - |" >> "$out"
done

echo
python3 - "$summary" <<'PY2'
import collections
import sys

rows = [line.rstrip("\n").split("\t") for line in open(sys.argv[1])]
for label, tiers in [("trust boundary (b/c)", {"b", "c"}), ("games (c)", {"c"})]:
    selected = [row for row in rows if row[0] in tiers]
    counts = collections.Counter()
    for row in selected:
        for part in row[3].split():
            rule, count = part.split(":")
            counts[rule] += int(count)
    total = sum(counts.values())
    rules = " ".join(f"{rule}:{count}" for rule, count in sorted(counts.items()))
    print(f"{label}: {len(selected)} projects, {total} findings {rules}".rstrip())

PY2
echo "table: $out"
rm -f "$tiers" "$summary"
