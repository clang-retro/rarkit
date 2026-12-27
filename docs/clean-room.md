# Clean-room rules

This file gives the rules for work on rarkit. The rules keep the code
free to use under the MIT license.

## Permitted sources

You can use these sources:

1. The RAR 5.0 technote that RARLAB publishes:
   <https://www.rarlab.com/technote.htm>.
1. The RAR 1.5 to 4.x technical note (`technote.txt`) that RARLAB puts in
   its RAR packages. rarkit uses the copy from `rarlinux-4.20.tar.gz`.
   Only that text file was taken from the package.
2. Public standards that are not specific to RAR: CRC32 (IEEE 802.3),
   BLAKE2s (RFC 7693), BLAKE2sp (the BLAKE2 paper), AES (FIPS 197),
   PBKDF2 and HMAC-SHA256 (RFC 8018, RFC 2104, FIPS 180-4).
3. The visible behavior of archive readers when they open archives that
   rarkit made. For example: "unrar t" says "All OK", or bsdtar shows an
   error message.

Record each format fact and its source in
[format-sources.md](format-sources.md) before you use it in code.

## Prohibited sources

Do not open, search, copy or translate:

- The source code of UnRAR, RAR or WinRAR.
- The source code of a program that reads or writes RAR data. This
  includes the RAR code in libarchive, 7-Zip, unarr, dmc_unrar,
  The Unarchiver and Rust or Go RAR crates.
- Documents that were written from such source code. The gist
  "RAR 5 Clean Room Spec" (bitplane) is an example: it says that it was
  written from 7-Zip source, and the 7-Zip license says that its RAR
  decoder was written from UnRAR source.
- Disassembly or debugger traces of RAR, WinRAR or UnRAR.

## Rules for RAR, WinRAR and UnRAR programs

Clause 10 of the RAR license says that the RAR, WinRAR and UnRAR binary
code and the UnRAR source "may not be used or reverse engineered to
re-create the RAR compression algorithm" without written permission
from win.rar GmbH.

Thus:

- You can use unrar to test archives that rarkit made with the store
  method. This does not re-create the compression algorithm.
- Do not use rar, WinRAR or unrar to make or study compressed data.
- Do not run rar. It is a 40-day trial program. The tests use only
  unrar, which is free.
- Do not put any part of the RAR package in this repository or in CI
  caches. CI does not download it.

## Compression

The RAR compression methods (RAR 1.5, 2.0, 2.9 and 5.0) have no public
description from RARLAB. The technotes tell readers to use the UnRAR
source, which is prohibited above.

The project owner decided on 2026-12-25 to add decompression codecs that
are inferred from archives, with these rules:

- Test archives come only from the wild: archives that other people
  made, with known contents. Do not make test archives with rar or
  WinRAR, and do not run unrar on compressed data.
- Record each codec fact in [format-sources.md](format-sources.md), with
  its source marked as **A** (see below).
- Compressed writing comes last, because clause 10 is about re-creating
  the compression algorithm.
- Get legal advice before the repository is made public.

Compressed writing (`src/lzenc.c`, `src/pack_rar5.c` and
`src/pack_rar3.c`) is now added. It writes the streams that the RAR 5.0
and RAR 2.9 decoders read, so its facts are the **A** facts of the
decoders. The encoder methods (match finder, parse,
block split) are common LZ and Huffman methods, not RAR facts. Its
output is checked with the rarkit decoder, bsdtar (libarchive) and
7-Zip, never with unrar or rar.

The codec interface in `src/codec.h` is ready for a new codec. The
archive code does not change when a codec is added.

## Encryption

The technotes give the encryption headers and records, but not the key
functions. The RAR 5.0 technote sends readers to the UnRAR source for
the check value. The key functions and the cipher modes are **A** facts,
checked only by decrypting archives from the wild with a known password
(refer to [format-sources.md](format-sources.md), "Encryption"). The
cryptography itself (SHA, HMAC, PBKDF2, AES) is written from the public
standards. Encrypted archives that rarkit makes are checked with the
rarkit reader and 7-Zip. unrar reads only the stored encrypted archive
in `tests/roundtrip.sh` (modes enc4h and enc15s) and the stored RAR 1.3
archives of `tests/rar13.sh`, as the rules above permit.

The RAR 1.3 and RAR 1.5 ciphers are **A** facts. The RAR 2.0 cipher needs
a 256-byte table. The project owner decided on 2026-12-26 that this
table must come from a published paper or format description, not from
code, and that the legal advice must include this source. No such
source was found, so the RAR 2.0 cipher is not supported.

## Note about the AI assistant

An AI assistant wrote the first version of this code. Its training data
can contain the source of UnRAR and of other RAR readers.

- For the archive layout, the assistant used only the permitted sources
  above.
- For the codecs, the assistant writes from its own knowledge of the
  format and checks the result against archives from the wild. This
  knowledge can come from the prohibited sources. Thus codec work is
  **not** clean-room work. Format facts with this origin have source
  **A** in [format-sources.md](format-sources.md).
