#!/bin/sh
# rarkit test: "rarkit t" on each archive in tests/corpus gives the exit
# code in tests/corpus/expect.txt.
#
# Usage: corpus.sh path/to/rarkit
#
# SPDX-License-Identifier: MIT
set -u
RARKIT=$1
DIR=$(cd "$(dirname "$0")/corpus" && pwd)
fail=0

while read -r name want; do
    [ -n "$name" ] || continue
    "$RARKIT" t "$DIR/$name" >/dev/null 2>&1
    got=$?
    if [ "$got" -eq "$want" ]; then
        echo "PASS $name ($got)"
    else
        echo "FAIL $name: exit code $got, expected $want"
        fail=1
    fi
done < "$DIR/expect.txt"
exit $fail
