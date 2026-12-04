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

if [ ! -x "$bin" ]; then
    echo "building release binary" >&2
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Project | Files | server | client | shared | unknown | Findings | Rules | ms |"
    echo "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |"
} > "$out"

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

    line="$name$tab$files$tab$server$tab$client$tab$shared$tab$unknown$tab$findings"
    printf '%-34s files=%-5s s=%-4s c=%-4s sh=%-4s u=%-4s findings=%-4s %s\n' \
        "$name" "$files" "$server" "$client" "$shared" "$unknown" "$findings" "$rule_counts"
    echo "| $name | $files | $server | $client | $shared | $unknown | $findings | $rule_counts | - |" >> "$out"
done

echo
echo "table: $out"
