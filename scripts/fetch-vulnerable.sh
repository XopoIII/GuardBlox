#!/bin/sh
# Download the vulnerable corpus into tests/vulnerable/, which is gitignored.
#
# One tarball per repository, pinned by commit. Pass a substring to fetch one project:
#
#   sh scripts/fetch-vulnerable.sh kynn
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/vulnerable"
list="$root/vulnerable.tsv"
filter="${1:-}"

tab=$(printf '\t')
mkdir -p "$dest"

while IFS="$tab" read -r rule repo commit dir path note; do
    case "$rule" in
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

    echo "fetch  $repo@$(echo "$commit" | cut -c1-8)  ($rule)"
    mkdir -p "$target"
    curl -fsSL --retry 3 --max-time 300 \
        "https://codeload.github.com/$repo/tar.gz/$commit" \
        | tar -xz -C "$target" --strip-components=1
done < "$list"

echo "vulnerable corpus: $dest"
