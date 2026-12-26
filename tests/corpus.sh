#!/bin/sh
# rarkit test: "rarkit t" on each archive in tests/corpus gives the exit
# code in tests/corpus/expect.txt. A third field on a line is the
# password for the test.
#
# Usage: corpus.sh path/to/rarkit
#
# SPDX-License-Identifier: MIT
set -u
RARKIT=$1
DIR=$(cd "$(dirname "$0")/corpus" && pwd)
fail=0

while read -r name want pw; do
    [ -n "$name" ] || continue
    if [ -n "$pw" ]; then
        "$RARKIT" t "-p$pw" "$DIR/$name" >/dev/null 2>&1
    else
        "$RARKIT" t "$DIR/$name" >/dev/null 2>&1
    fi
    got=$?
    if [ "$got" -eq "$want" ]; then
        echo "PASS $name${pw:+ -p$pw} ($got)"
    else
        echo "FAIL $name: exit code $got, expected $want"
        fail=1
    fi
done < "$DIR/expect.txt"
exit $fail
