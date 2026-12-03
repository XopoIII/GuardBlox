#!/bin/sh
# Every artefact in this repository is written in English. A single non-English word in a
# comment is invisible to review and permanent once it lands.
#
# Typographic punctuation (dashes, curly quotes, ellipsis, box drawing, arrows) is allowed:
# it is punctuation, not letters.
set -eu

if [ "$#" -gt 0 ]; then
    files="$*"
else
    files=$(find . \( -name '*.rs' -o -name '*.md' -o -name '*.toml' -o -name '*.yml' -o -name '*.yaml' \) \
        -not -path './target/*' -not -path './.git/*' -not -path './tests/corpus/*' \
        -not -path './docs/node_modules/*' -not -path './docs/dist/*' -not -path './docs/.astro/*')
fi

status=0
for file in $files; do
    [ -f "$file" ] || continue
    if ! perl -CSD -ne 'exit 1 if /[^\x00-\x7F\x{2013}\x{2014}\x{2018}\x{2019}\x{201C}\x{201D}\x{2026}\x{2190}-\x{21FF}\x{2500}-\x{257F}]/' "$file"; then
        echo "$file: non-ASCII text" >&2
        status=1
    fi
done

exit "$status"
