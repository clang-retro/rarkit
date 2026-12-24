#!/bin/sh
# rarkit test: names that leave the target directory are not extracted.
#
# Usage: unsafe.sh path/to/rarkit path/to/make_unsafe work-dir
#
# SPDX-License-Identifier: MIT
set -eu
RARKIT=$1
MAKE=$2
WORK=$3

rm -rf "$WORK"
mkdir -p "$WORK/a/b/out"
cd "$WORK/a/b"
"$MAKE" unsafe.rar
rc=0; "$RARKIT" x unsafe.rar out >/dev/null || rc=$?

# Exit code 1 (warnings), only the safe file is written.
[ $rc -eq 1 ] || { echo "FAIL exit code $rc"; exit 1; }
[ -f out/safe.txt ] || { echo "FAIL safe.txt missing"; exit 1; }
found=$(cd "$WORK" && find . -type f -name '*.txt' | sort | tr '\n' ' ')
[ "$found" = "./a/b/out/safe.txt " ] || { echo "FAIL extra files: $found"; exit 1; }
echo "PASS unsafe names are not extracted"
