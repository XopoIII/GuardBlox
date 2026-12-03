#!/bin/sh
# The corpus is public code. This script checks that it never enters the repository.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

status=0

for path in tests/corpus tests/samples; do
    if [ -d "$path" ]; then
        tracked=$(git ls-files "$path" 2>/dev/null || true)
        if [ -n "$tracked" ]; then
            echo "tracked files under $path: commit refused" >&2
            echo "$tracked" | head -5 >&2
            status=1
        fi
    fi
done

exit "$status"
