#!/bin/sh
# Download the standalone LuneBlox/Lute corpus into tests/corpus/standalone/.
#
# Tarballs, not clones: a commit is a tarball URL, there is no .git to keep, and a run is
# reproducible from standalone.tsv alone. Pass a substring to fetch one project:
#
#   sh scripts/fetch-standalone.sh lynx
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/tests/corpus/standalone"
list="$root/standalone.tsv"
filter="${1:-}"

tab=$(printf '\t')
mkdir -p "$dest"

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
    if [ -d "$target" ] && [ -n "$(ls -A "$target" 2>/dev/null)" ]; then
        echo "have   $repo ($runtime)"
        continue
    fi

    echo "fetch  $repo@$(echo "$commit" | cut -c1-8)  ($note)"
    mkdir -p "$target"
    curl -fsSL --retry 3 --max-time 300 \
        "https://codeload.github.com/$repo/tar.gz/$commit" \
        | tar -xz -C "$target" --strip-components=1
done < "$list"

echo "standalone corpus: $dest"
