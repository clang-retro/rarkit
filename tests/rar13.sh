#!/bin/sh
# rarkit test: read RAR 1.3 archives that make_rar13 writes.
#
# rarkit must list, test and extract each archive, find the changed byte,
# and need the password. If unrar is installed, it must also test the
# stored archives: this checks the layout, the checksum and the RAR 1.3
# cipher. unrar does not read the compressed archive, because the RAR
# license does not let its code be used to make a compatible archiver
# (see docs/clean-room.md).
#
# Usage: rar13.sh path/to/rarkit path/to/make_rar13 work-dir
#
# SPDX-License-Identifier: MIT
set -u
RARKIT=$1
MAKE=$2
WORK=$3
fail=0

# Report a result. $1: the name of the check, $2: 0 for a pass.
check() {
    if [ "$2" -eq 0 ]; then
        echo "PASS $1"
    else
        echo "FAIL $1"
        fail=1
    fi
}

# Run a command and give its exit code.
code() {
    rc=0
    "$@" >/dev/null 2>&1 || rc=$?
    echo $rc
}

rm -rf "$WORK"
mkdir -p "$WORK"
"$MAKE" "$WORK" || exit 1
cd "$WORK"

for a in stored comment packed; do
    [ "$(code "$RARKIT" t $a.rar)" -eq 0 ]; check "$a: rarkit test" $?
done
[ "$(code "$RARKIT" t -ppassword psw.rar)" -eq 0 ]; check "psw: rarkit test" $?
[ "$(code "$RARKIT" t -pwrong psw.rar)" -eq 11 ]; check "psw: wrong password" $?
[ "$(code "$RARKIT" t psw.rar)" -eq 11 ]; check "psw: no password" $?
[ "$(code "$RARKIT" t bad.rar)" -eq 3 ]; check "bad: changed byte" $?

rm -rf out; mkdir out
"$RARKIT" x packed.rar out >/dev/null 2>&1
cmp -s out/BIG1.TXT out/BIG2.TXT; check "packed: extract" $?

if command -v unrar >/dev/null 2>&1; then
    for a in stored comment; do
        [ "$(code unrar t -idq $a.rar)" -eq 0 ]; check "$a: unrar test" $?
    done
    [ "$(code unrar t -idq -ppassword psw.rar)" -eq 0 ]
    check "psw: unrar test" $?
    [ "$(code unrar t -idq bad.rar)" -ne 0 ]; check "bad: unrar finds it" $?
fi
exit $fail
