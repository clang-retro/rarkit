# Format facts and their sources

Each row gives one fact that the code uses, and where the fact comes
from.

Sources:

- **T**: RAR 5.0 technote, <https://www.rarlab.com/technote.htm>,
  read 2026-12-24. SHA-256 of the HTML page:
  `37fe890e2c02c4d3bc6f5e8c617f368175ebbb924e0608c52a99b986cea4dc96`.
- **S**: a public standard (named in the row).
- **O**: observed behavior of an outside reader, with the test that shows
  it. Readers: unrar 7.12 freeware (Linux x64, binary SHA-256
  `f410b83c942f06479c0aa22821e82c5cb484ac2d6b3f416847c2f074b48f1423`),
  bsdtar 3.7.2 (libarchive 3.7.2), 7-Zip 23.01.

| Fact | Code | Source |
|------|------|--------|
| vint: 7 bits per byte, low bits first, bit 7 means "more bytes", at most 10 bytes | `src/bytes.c` | T, "vint" |
| Fixed-size integers are little-endian | `src/bytes.c` | T, "byte, uint16, uint32, uint64" |
| RAR 5.0 signature `52 61 72 21 1A 07 01 00`; RAR 4.x signature `52 61 72 21 1A 07 00` | `src/reader.c`, `src/writer.c` | T, "RAR 5.0 signature" |
| Search for the signature in the first 1 MB (SFX module) | `src/reader.c` | T, "Self-extracting module" |
| Block: CRC32, size (vint, at most 3 bytes), type, flags, extra size, data size, fields, extra area, data area | `src/reader.c`, `src/writer.c` | T, "General archive block format" |
| Header CRC32 covers the size field through the end of the extra area | `src/reader.c`, `src/writer.c` | T, "General archive block format" |
| Header types 1 main, 2 file, 3 service, 4 encryption, 5 end | `include/rarkit/rar5.h` | T |
| Common header flags 0x0001 to 0x0040 | `include/rarkit/rar5.h` | T |
| Extra record: size (from type), type, data. Unknown records are skipped | `src/reader.c` | T, "General extra area format" |
| Archive layout order: signature, main header, files, end header | `src/writer.c` | T, "General archive layout" |
| Main header fields and archive flags | `src/reader.c` | T, "Main archive header" |
| File header fields: file flags, unpacked size, attributes, mtime, CRC32, compression information, host OS, name | `src/reader.c`, `src/writer.c` | T, "File header and service header" |
| File flags 0x01 directory, 0x02 mtime, 0x04 CRC32, 0x08 size unknown | `include/rarkit/rar5.h` | T |
| Compression information bit fields; method 0 is "no compression" | `include/rarkit/rar5.h`, `src/codec.c` | T |
| Host OS 0 Windows, 1 Unix; names use `/` and UTF-8 | `src/writer.c`, `cli/rarkit.c` | T |
| Extra record types 0x01 to 0x07 | `include/rarkit/rar5.h` | T |
| File hash record: type 0 is BLAKE2sp, 32 bytes | `src/reader.c`, `src/writer.c` | T, "File hash record" |
| File time record flags and fields | `src/reader.c` | T, "File time record" |
| Redirection record fields | `src/reader.c` | T, "File system redirection record" |
| End of archive header, flag 0x0001 "not last volume" | `src/writer.c` | T |
| Service header names CMT, QO, ACL, STM, RR | `cli/rarkit.c` skips service headers | T |
| CRC32 polynomial 0xEDB88320 (reflected), check value 0xCBF43926 | `src/checksum.c` | S: IEEE 802.3; CRC catalogue |
| BLAKE2s compression function, IV, sigma, parameter block | `src/checksum.c` | S: RFC 7693; BLAKE2 paper, table 2 |
| BLAKE2sp: 8 leaves, fanout 8, depth 2, inner length 32, 64-byte blocks given in turn to each leaf, root at depth 1, last-node flag on leaf 7 and root | `src/checksum.c` | S: BLAKE2 paper, section 2.10. Values tested with Python `hashlib` tree parameters (`tests/blake2sp_ref.py`) |
| A directory entry must have a data size field (value 0), or bsdtar says "no data found in file/service block" | `src/writer.c` | O: bsdtar, `tests/roundtrip.sh` |
| unrar changes names to the current locale; the test uses `LC_ALL=C.UTF-8` | `tests/roundtrip.sh` | O: unrar |
| Unix attributes are the `st_mode` value; unrar shows them as `-rw-r--r--` | `cli/platform.c` | O: `unrar lt` on a rarkit archive |
