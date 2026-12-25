#!/bin/sh
# rarkit test: download old archives from public file archives and run
# "rarkit t" on each. These archives are not in the repository, because
# their licenses do not let us copy them. CI does not run this test.
#
# Usage: run.sh path/to/rarkit [cache-dir]
#
# SPDX-License-Identifier: MIT
set -u
RARKIT=$1
CACHE=${2:-${TMPDIR:-/tmp}/rarkit-wild}
LIST="$(cd "$(dirname "$0")" && pwd)/archives.txt"
mkdir -p "$CACHE" || exit 2

# The loop runs in a subshell: it stops at the first failure with exit 1.

grep -v '^#' "$LIST" | while read -r url sum want; do
    [ -n "$url" ] || continue
    file="$CACHE/$(echo "$sum" | cut -c1-16).rar"
    if [ ! -f "$file" ]; then
        curl -sfL -o "$file.part" "$url" && mv "$file.part" "$file" || {
            echo "SKIP $url (download failed)"
            continue
        }
    fi
    got_sum=$( (sha256sum "$file" 2>/dev/null || shasum -a 256 "$file") | cut -c1-64)
    if [ "$got_sum" != "$sum" ]; then
        echo "FAIL $url: the file changed (sha256 $got_sum)"
        exit 1
    fi
    "$RARKIT" t "$file" >/dev/null 2>&1
    got=$?
    if [ "$got" -eq "$want" ]; then
        echo "PASS $url ($got)"
    else
        echo "FAIL $url: exit code $got, expected $want"
        exit 1
    fi
done
