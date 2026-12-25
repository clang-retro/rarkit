#!/bin/sh
# rarkit round-trip test.
#
# Usage: roundtrip.sh path/to/rarkit work-dir
#
# Makes a test tree, archives it with rarkit (RAR 5.0 with CRC32, RAR 5.0
# with BLAKE2sp, and RAR 4.x), then extracts it with
# rarkit and with each outside reader that is installed (bsdtar, 7z,
# unrar). Each extracted tree must be equal to the source tree.
#
# SPDX-License-Identifier: MIT
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
RARKIT=$1
WORK=$2
fail=0

rm -rf "$WORK"
mkdir -p "$WORK/src/sub/deeper" "$WORK/src/empty"
cd "$WORK"

# Test tree: empty file, small files, a file that crosses BLAKE2sp
# stripe and copy-buffer sizes, and a UTF-8 name.
: > src/zero.bin
printf 'hello\n' > src/hello.txt
printf 'x' > src/sub/one.bin
head -c 70001 /dev/urandom > src/sub/deeper/odd.bin
head -c 3000000 /dev/urandom > src/big.bin
printf 'utf8\n' > "src/sub/caf$(printf '\303\251').txt"

# Compare two trees and print the differences. Python, if present,
# compares names in Unicode NFC form, because extract tools on macOS
# can write names in NFD form.
same_tree() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -I "$HERE/same_tree.py" "$1" "$2"
    else
        diff -r "$1" "$2"
    fi
}

check() {
    if [ "$2" -eq 0 ]; then
        echo "PASS $1"
    else
        echo "FAIL $1"
        fail=1
    fi
}

for mode in crc blake2 rar4; do
    flag=""
    [ "$mode" = blake2 ] && flag="-b"
    [ "$mode" = rar4 ] && flag="-4"
    arc="$WORK/test-$mode.rar"

    (cd src && "$RARKIT" a $flag "$arc" .) >/dev/null
    "$RARKIT" t "$arc" >/dev/null; check "$mode: rarkit test" $?
    "$RARKIT" l "$arc" >/dev/null; check "$mode: rarkit list" $?

    rm -rf "out-$mode"
    "$RARKIT" x "$arc" "out-$mode" >/dev/null
    same_tree src "out-$mode"; check "$mode: rarkit extract" $?

    # Outside readers, if present.
    if command -v bsdtar >/dev/null 2>&1; then
        rm -rf "bsdtar-$mode"; mkdir "bsdtar-$mode"
        rc=0; LC_ALL=C.UTF-8 bsdtar -xf "$arc" -C "bsdtar-$mode" || rc=$?
        [ $rc -eq 0 ] && { same_tree src "bsdtar-$mode" || rc=1; }
        check "$mode: bsdtar extract" $rc
    fi
    if command -v 7z >/dev/null 2>&1; then
        rm -rf "7z-$mode"; mkdir "7z-$mode"
        rc=0; 7z x -y -o"7z-$mode" "$arc" >/dev/null || rc=$?
        [ $rc -eq 0 ] && { same_tree src "7z-$mode" || rc=1; }
        check "$mode: 7z extract" $rc
    fi
    if command -v unrar >/dev/null 2>&1; then
        rm -rf "unrar-$mode"; mkdir "unrar-$mode"
        # unrar converts names with the locale, so use a UTF-8 locale.
        rc=0; LC_ALL=C.UTF-8 unrar x -idq "$arc" "unrar-$mode/" || rc=$?
        [ $rc -eq 0 ] && { same_tree src "unrar-$mode" || rc=1; }
        check "$mode: unrar extract" $rc
    fi

    # A changed data byte must give a checksum error (exit code 3).
    cp "$arc" bad.rar
    size=$(wc -c < bad.rar)
    pos=$((size / 2))
    old=$(od -An -tu1 -j$pos -N1 bad.rar | tr -d ' ')
    printf "\\$(printf %o $(( (old + 1) % 256 )))" |
        dd of=bad.rar bs=1 seek=$pos conv=notrunc 2>/dev/null
    rc=0; "$RARKIT" t bad.rar >/dev/null 2>&1 || rc=$?
    [ $rc -eq 3 ]; check "$mode: damaged data is found" $?
done

exit $fail
