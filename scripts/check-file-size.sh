#!/bin/sh
# 500 lines, no exceptions: a file that reaches the cap is split into modules, not
# listed. With no arguments, checks every Rust file outside target/.
set -eu

limit=500
status=0

if [ "$#" -gt 0 ]; then
    files="$*"
else
    files=$(find . -name '*.rs' -not -path './target/*' -not -path './tests/corpus/*')
fi

for file in $files; do
    [ -f "$file" ] || continue
    lines=$(wc -l < "$file" | tr -d ' ')
    if [ "$lines" -gt "$limit" ]; then
        echo "$file: $lines lines (limit $limit)" >&2
        status=1
    fi
done

exit "$status"
