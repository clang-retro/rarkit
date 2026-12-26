#!/bin/sh
# rarkit round-trip test.
#
# Usage: roundtrip.sh path/to/rarkit work-dir
#
# Makes a test tree, archives it with rarkit (RAR 5.0 stored, RAR 5.0
# compressed at levels 1, 3 and 5, solid, RAR 5.0 with BLAKE2sp, and RAR
# 4.x stored, compressed and solid), then extracts it with rarkit and
# with each outside reader that is installed (bsdtar, 7z, unrar). Each
# extracted tree must be equal to the source tree.
#
# bsdtar cannot read solid RAR 4.x archives, so it does not read that
# mode. libarchive 3.7.2 also gives CRC errors for RAR 4.x files larger
# than the dictionary (4 MB), also for archives from WinRAR, so the test
# files are smaller.
#
# unrar reads only the stored archives. The RAR license does not let
# its code be used to make a compatible archiver, so it is not used to
# check compressed data (see docs/clean-room.md).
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
# Compressible data: text lines with repeats, longer than one dictionary
# window of the small-file case.
i=0; while [ $i -lt 4000 ]; do echo "line $i of the test text, line $((i % 7))"; i=$((i+1)); done > src/text.txt
cat src/text.txt src/sub/deeper/odd.bin src/text.txt > src/mixed.bin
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

# 7z can read compressed RAR data only if it has the RAR codec. Some
# Linux packages leave it out. Check with a corpus archive.
seven_rar=0
if command -v 7z >/dev/null 2>&1 &&
   7z t "$HERE/corpus/libarchive/test_read_format_rar5_compressed.rar" >/dev/null 2>&1; then
    seven_rar=1
fi

for mode in store m1 m3 solid blake2 rar4 rar4m3 rar4solid; do
    case $mode in
        store)  flag="-m0" ;;
        m1)     flag="-m1" ;;
        m3)     flag="" ;;          # the default level
        solid)  flag="-s -m4" ;;
        blake2) flag="-b -m5" ;;
        rar4)   flag="-4 -m0" ;;
        rar4m3) flag="-4 -m3" ;;
        rar4solid) flag="-4 -s -m5" ;;
    esac
    stored=0
    case $mode in store|rar4) stored=1 ;; esac
    arc="$WORK/test-$mode.rar"

    (cd src && "$RARKIT" a $flag "$arc" .) >/dev/null
    "$RARKIT" t "$arc" >/dev/null; check "$mode: rarkit test" $?
    "$RARKIT" l "$arc" >/dev/null; check "$mode: rarkit list" $?

    rm -rf "out-$mode"
    "$RARKIT" x "$arc" "out-$mode" >/dev/null
    same_tree src "out-$mode"; check "$mode: rarkit extract" $?

    # Outside readers, if present.
    if command -v bsdtar >/dev/null 2>&1 && [ $mode != rar4solid ]; then
        rm -rf "bsdtar-$mode"; mkdir "bsdtar-$mode"
        rc=0; LC_ALL=C.UTF-8 bsdtar -xf "$arc" -C "bsdtar-$mode" || rc=$?
        [ $rc -eq 0 ] && { same_tree src "bsdtar-$mode" || rc=1; }
        check "$mode: bsdtar extract" $rc
    fi
    if command -v 7z >/dev/null 2>&1 && { [ $stored -eq 1 ] || [ $seven_rar -eq 1 ]; }; then
        rm -rf "7z-$mode"; mkdir "7z-$mode"
        rc=0; 7z x -y -o"7z-$mode" "$arc" >/dev/null || rc=$?
        [ $rc -eq 0 ] && { same_tree src "7z-$mode" || rc=1; }
        check "$mode: 7z extract" $rc
    fi
    if [ $stored -eq 1 ] && command -v unrar >/dev/null 2>&1; then
        rm -rf "unrar-$mode"; mkdir "unrar-$mode"
        # unrar converts names with the locale, so use a UTF-8 locale.
        rc=0; LC_ALL=C.UTF-8 unrar x -idq "$arc" "unrar-$mode/" || rc=$?
        [ $rc -eq 0 ] && { same_tree src "unrar-$mode" || rc=1; }
        check "$mode: unrar extract" $rc
    fi

    # A changed data byte must give a checksum error (exit code 3). In
    # compressed data it can also give a data error (exit code 2).
    cp "$arc" bad.rar
    size=$(wc -c < bad.rar)
    pos=$((size / 2))
    old=$(od -An -tu1 -j$pos -N1 bad.rar | tr -d ' ')
    printf "\\$(printf %o $(( (old + 1) % 256 )))" |
        dd of=bad.rar bs=1 seek=$pos conv=notrunc 2>/dev/null
    rc=0; "$RARKIT" t bad.rar >/dev/null 2>&1 || rc=$?
    [ $rc -eq 3 ] || { [ $stored -eq 0 ] && [ $rc -eq 2 ]; }
    check "$mode: damaged data is found" $?
done

exit $fail
