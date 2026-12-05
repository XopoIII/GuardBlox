#!/bin/sh
# Download the GB117 A-Chassis corpus into tests/gb117/, which is gitignored.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/gb117"
cache="$dest/.cache"
list="$root/gb117-corpus.tsv"
tab=$(printf '\t')
mkdir -p "$dest" "$cache"

while IFS="$tab" read -r slug repo commit kind remotes sanitizers expected note; do
    case "$slug" in
        ''|'#'*) continue ;;
    esac
    dir="$dest/$slug"
    if [ -d "$dir" ]; then
        echo "have   $slug"
        continue
    fi
    echo "fetch  $slug  ($note)"
    archive="$cache/$commit.tar.gz"
    if [ ! -f "$archive" ]; then
        curl -fsSL --retry 3 --max-time 300 \
            "https://github.com/$repo/archive/$commit.tar.gz" \
            -o "$archive"
    fi
    mkdir -p "$dir"
    tar -xzf "$archive" -C "$dir" --strip-components=1
    python3 "$root/scripts/gb117-project.py" "$dir" "$remotes" "$sanitizers"
done < "$list"

echo "corpus: $dest"
