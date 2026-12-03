#!/bin/sh
# Download the precision corpus into tests/corpus/, which is gitignored.
#
# Tarballs, not clones: a commit is a tarball URL, there is no .git to keep, and a run is
# reproducible from corpus.tsv alone. Pass a substring to fetch one project:
#
#   sh scripts/fetch-corpus.sh adonis
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/corpus"
list="$root/corpus.tsv"
filter="${1:-}"

tab=$(printf '\t')
mkdir -p "$dest"

while IFS="$tab" read -r tier repo commit note; do
    case "$tier" in
        ''|'#'*) continue ;;
    esac

    if [ -n "$filter" ]; then
        case "$repo" in
            *"$filter"*) ;;
            *) continue ;;
        esac
    fi

    target="$dest/$(echo "$repo" | tr '/' '_')"
    if [ -d "$target" ] && [ -n "$(ls -A "$target" 2>/dev/null)" ]; then
        echo "have   $repo"
        continue
    fi

    echo "fetch  $repo@$(echo "$commit" | cut -c1-8)  ($note)"
    mkdir -p "$target"
    curl -fsSL --retry 3 --max-time 300 \
        "https://codeload.github.com/$repo/tar.gz/$commit" \
        | tar -xz -C "$target" --strip-components=1
done < "$list"

echo "corpus: $dest"
