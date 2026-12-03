#!/bin/sh
# Collect real-world samples of the patterns GuardBlox reports, so recall can be measured
# on code nobody wrote for this project.
#
#   sh scripts/find-samples.sh            fetch and report
#   sh scripts/find-samples.sh fetch      fetch only
#
# Samples land in tests/samples/, which is gitignored and never committed. Every file is
# placed under server/ and mapped to ServerScriptService, because the search queries ask
# for server-side code.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
samples="$root/tests/samples"
servers="$samples/server"
bin="$root/target/release/guardblox"
mode="${1:-report}"

mkdir -p "$servers"

if [ "$mode" = "fetch" ] || [ "$mode" = "report" ]; then
    if [ ! -f "$samples/default.project.json" ]; then
        cat > "$samples/default.project.json" <<'JSON'
{
  "name": "Samples",
  "tree": {
    "$className": "DataModel",
    "ServerScriptService": { "$path": "server" }
  }
}
JSON
    fi

    queries='OnServerEvent leaderstats
OnServerEvent player.leaderstats
loadstring(game:HttpGet'

    echo "$queries" | while IFS= read -r query; do
        [ -n "$query" ] || continue
        echo "search $query"
        gh api -X GET search/code \
            -f q="$query language:Luau" \
            -f per_page=15 \
            --jq '.items[] | [.repository.full_name, .path] | @tsv' 2>/dev/null \
        | while IFS="$(printf '\t')" read -r repo path; do
            [ -n "$repo" ] || continue
            safe=$(echo "$repo$path" | tr '/ ' '__')
            target="$servers/$safe.luau"
            [ -f "$target" ] && continue
            curl -fsSL --max-time 30 \
                "https://raw.githubusercontent.com/$repo/HEAD/$path" \
                -o "$target" 2>/dev/null || rm -f "$target"
        done
    done
fi

count=$(find "$servers" -name '*.luau' | wc -l | tr -d ' ')
echo "samples: $count files"

if [ "$mode" = "report" ]; then
    [ -x "$bin" ] || cargo build --release --quiet --manifest-path "$root/Cargo.toml"
    "$bin" --no-generate --sourcemap "$samples/default.project.json" "$samples" || true
fi
