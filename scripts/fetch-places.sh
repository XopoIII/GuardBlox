#!/bin/sh
# Download the place corpus into tests/places/, which is gitignored.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/places"
list="$root/place-corpus.tsv"
tab=$(printf '\t')
mkdir -p "$dest"

while IFS="$tab" read -r slug repo commit path note; do
    case "$slug" in
        ''|'#'*) continue ;;
    esac
    file="$dest/$slug.rbxl"
    if [ -s "$file" ]; then
        echo "have   $slug"
        continue
    fi
    echo "fetch  $slug  ($note)"
    encoded=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$path")
    curl -fsSL --retry 3 --max-time 300 \
        "https://raw.githubusercontent.com/$repo/$commit/$encoded" \
        -o "$file"
done < "$list"

echo "places: $dest"
