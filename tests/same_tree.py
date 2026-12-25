"""Compare two directory trees: names (Unicode NFC), file contents, empty dirs.

Usage: python3 same_tree.py dir-a dir-b

macOS file systems and some extract tools store names in decomposed
Unicode form (NFD). This compare uses the composed form (NFC) for each
name, so "cafe" + U+0301 and "caf" + U+00E9 are the same name.

Exit code 0 if the trees are equal. Otherwise it prints the differences
and the exit code is 1.

SPDX-License-Identifier: MIT
"""
import hashlib
import os
import sys
import unicodedata


def scan(root):
    """Return {relative NFC path: file SHA-256, or None for a directory}."""
    out = {}
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root)
        for d in dirs:
            out[unicodedata.normalize("NFC", os.path.normpath(os.path.join(rel, d)))] = None
        for f in files:
            with open(os.path.join(base, f), "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
            out[unicodedata.normalize("NFC", os.path.normpath(os.path.join(rel, f)))] = digest
    return out


def main():
    a, b = scan(sys.argv[1]), scan(sys.argv[2])
    diffs = sorted(k for k in set(a) | set(b) if a.get(k, "-") != b.get(k, "-"))
    for k in diffs:
        print("differs: %r (%s / %s)" % (k, "present" if k in a else "missing",
                                        "present" if k in b else "missing"))
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
