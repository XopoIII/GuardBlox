#!/bin/sh
# Download the GB118 corpus into tests/gb118/, which is gitignored.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/gb118"
list="$root/gb118-corpus.tsv"
tab=$(printf '\t')
mkdir -p "$dest"

while IFS="$tab" read -r slug repo commit kind expected note; do
    case "$slug" in
        ''|'#'*) continue ;;
    esac
    dir="$dest/$slug"
    if [ -d "$dir" ]; then
        echo "have   $slug"
        continue
    fi
    echo "fetch  $slug  ($note)"
    archive="$dest/.$slug.tar.gz"
    curl -fsSL --retry 3 --max-time 300 \
        "https://github.com/$repo/archive/$commit.tar.gz" \
        -o "$archive"
    mkdir -p "$dir"
    tar -xzf "$archive" -C "$dir" --strip-components=1
    rm -f "$archive"
done < "$list"

echo "corpus: $dest"
