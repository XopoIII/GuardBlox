#!/bin/sh
# Run plut over every fetched standalone project and print precision.
#
#   sh scripts/fetch-standalone.sh
#   sh scripts/standalone-report.sh
#   sh scripts/standalone-report.sh lynx
#
# A `clean` row fails when the runtime's own rules (LNB or LT) fire. A `measure` row only
# records what fired; use it until the project has been reviewed.
#
# Writes the same table to tests/corpus/standalone/report.md, which is gitignored.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/corpus/standalone"
list="$root/standalone.tsv"
filter="${1:-}"
bin="$root/target/release/plut"
out="$dest/report.md"

tab=$(printf '\t')
python=${PYTHON:-python}
if ! "$python" -c 'pass' >/dev/null 2>&1; then
    python=python3
fi
if ! "$python" -c 'pass' >/dev/null 2>&1; then
    echo "standalone-report: python is required" >&2
    exit 2
fi

if [ ! -x "$bin" ]; then
    echo "building release binary" >&2
    cargo build --release --quiet --manifest-path "$root/Cargo.toml"
fi

{
    echo "| Runtime | Project | Files | Findings | Runtime findings | Rules | Expect | Result |"
    echo "| --- | --- | ---: | ---: | ---: | --- | --- | --- |"
} > "$out"

status=0

while IFS="$tab" read -r runtime repo commit dir expect note; do
    case "$runtime" in
        ''|'#'*) continue ;;
    esac

    if [ -n "$filter" ]; then
        case "$repo" in
            *"$filter"*) ;;
            *) continue ;;
        esac
    fi

    target="$dest/$runtime/$(echo "$repo" | tr '/' '_')"
    sub="$target"
    [ "$dir" = "." ] || sub="$target/$dir"
    if [ ! -d "$sub" ]; then
        echo "skip   $repo ($runtime): run scripts/fetch-standalone.sh first" >&2
        continue
    fi

    json=$("$bin" --model plain --target "$runtime" --format json "$sub" 2>/dev/null || true)
    if [ -z "$json" ]; then
        echo "| $runtime | $repo | - | - | - | - | $expect | failed |" >> "$out"
        echo "failed $repo ($runtime)" >&2
        status=1
        continue
    fi

    counts=$(printf '%s' "$json" | "$python" -c '
import collections
import json
import sys

runtime = sys.argv[1]
prefix = "LNB" if runtime == "luneblox" else "LT"
document = json.load(sys.stdin)
findings = document["findings"]
runtime_findings = [f for f in findings if f["rule"].startswith(prefix)]
rules = collections.Counter(f["rule"] for f in runtime_findings)
print(document["files"], len(findings), len(runtime_findings), " ".join(f"{k}:{v}" for k, v in sorted(rules.items())))
' "$runtime")
    set -- $counts
    files=$1
    findings=$2
    runtime_findings=$3
    shift 3
    rules="$*"
    [ -n "$rules" ] || rules="-"

    if [ "$expect" = "clean" ] && [ "$runtime_findings" -ne 0 ]; then
        result="FP"
        status=1
    elif [ "$expect" = "clean" ]; then
        result="ok"
    else
        result="measure"
    fi

    printf '%-8s %-30s files=%-5s findings=%-4s runtime=%-4s %s\n' \
        "$runtime" "$repo" "$files" "$findings" "$runtime_findings" "$rules"
    echo "| $runtime | $repo | $files | $findings | $runtime_findings | $rules | $expect | $result |" >> "$out"
done < "$list"

echo "standalone report: $out" >&2
exit "$status"
