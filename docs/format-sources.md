# Format facts and their sources

Each row gives one fact that the code uses, and where the fact comes
from.

Sources:

- **T**: RAR 5.0 technote, <https://www.rarlab.com/technote.htm>,
  read 2026-12-24. SHA-256 of the HTML page:
  `37fe890e2c02c4d3bc6f5e8c617f368175ebbb924e0608c52a99b986cea4dc96`.
- **T4**: "RAR version 4.20 - Technical information", `rar/technote.txt`
  in <https://www.rarlab.com/rar/rarlinux-4.2.0.tar.gz>, read 2026-12-25.
  SHA-256 of the text file:
  `3961b97fee851f39da8d74adcd1a97d9631976c718c8367073a0cb23231bfbda`.
  The RAR 3.60 copy (`a182ea66...748ea3`) is the same except for the
  version line and one host OS name.
- **A**: the AI assistant's own knowledge. This is not clean-room. See
  [clean-room.md](clean-room.md).
- **S**: a public standard (named in the row).
- **O**: observed behavior of an outside reader, with the test that shows
  it. Readers: unrar 7.12 freeware (Linux x64, binary SHA-256
  `f410b83c942f06479c0aa22821e82c5cb484ac2d6b3f416847c2f074b48f1423`),
  bsdtar 3.7.2 (libarchive 3.7.2), 7-Zip 23.01.

| Fact | Code | Source |
|------|------|--------|
| vint: 7 bits per byte, low bits first, bit 7 means "more bytes", at most 10 bytes | `src/bytes.c` | T, "vint" |
| Fixed-size integers are little-endian | `src/bytes.c` | T, "byte, uint16, uint32, uint64" |
| RAR 5.0 signature `52 61 72 21 1A 07 01 00`; RAR 4.x signature `52 61 72 21 1A 07 00` | `src/rar5.c` | T, "RAR 5.0 signature" |
| Search for the signature in the first 1 MB (SFX module) | `src/reader.c` | T, "Self-extracting module" |
| Block: CRC32, size (vint, at most 3 bytes), type, flags, extra size, data size, fields, extra area, data area | `src/rar5.c` | T, "General archive block format" |
| Header CRC32 covers the size field through the end of the extra area | `src/rar5.c` | T, "General archive block format" |
| Header types 1 main, 2 file, 3 service, 4 encryption, 5 end | `include/rarkit/rar5.h` | T |
| Common header flags 0x0001 to 0x0040 | `include/rarkit/rar5.h` | T |
| Extra record: size (from type), type, data. Unknown records are skipped | `src/rar5.c` | T, "General extra area format" |
| Archive layout order: signature, main header, files, end header | `src/rar5.c` | T, "General archive layout" |
| Main header fields and archive flags | `src/rar5.c` | T, "Main archive header" |
| File header fields: file flags, unpacked size, attributes, mtime, CRC32, compression information, host OS, name | `src/rar5.c` | T, "File header and service header" |
| File flags 0x01 directory, 0x02 mtime, 0x04 CRC32, 0x08 size unknown | `include/rarkit/rar5.h` | T |
| Compression information bit fields; method 0 is "no compression" | `include/rarkit/rar5.h`, `src/rar5.c` | T |
| Host OS 0 Windows, 1 Unix; names use `/` and UTF-8 | `src/rar5.c`, `cli/rarkit.c` | T |
| Extra record types 0x01 to 0x07 | `include/rarkit/rar5.h` | T |
| File hash record: type 0 is BLAKE2sp, 32 bytes | `src/rar5.c` | T, "File hash record" |
| File time record flags and fields | `src/rar5.c` | T, "File time record" |
| Redirection record fields | `src/rar5.c` | T, "File system redirection record" |
| End of archive header, flag 0x0001 "not last volume" | `src/rar5.c` | T |
| Service header names CMT, QO, ACL, STM, RR | `src/rar5.c` skips service headers | T |
| CRC32 polynomial 0xEDB88320 (reflected), check value 0xCBF43926 | `src/checksum.c` | S: IEEE 802.3; CRC catalogue |
| BLAKE2s compression function, IV, sigma, parameter block | `src/checksum.c` | S: RFC 7693; BLAKE2 paper, table 2 |
| BLAKE2sp: 8 leaves, fanout 8, depth 2, inner length 32, 64-byte blocks given in turn to each leaf, root at depth 1, last-node flag on leaf 7 and root | `src/checksum.c` | S: BLAKE2 paper, section 2.10. Values tested with Python `hashlib` tree parameters (`tests/blake2sp_ref.py`) |
| A directory entry must have a data size field (value 0), or bsdtar says "no data found in file/service block" | `src/rar5.c` | O: bsdtar, `tests/roundtrip.sh` |
| unrar changes names to the current locale; the test uses `LC_ALL=C.UTF-8` | `tests/roundtrip.sh` | O: unrar |
| Unix attributes are the `st_mode` value; unrar shows them as `-rw-r--r--` | `cli/platform.c` | O: `unrar lt` on a rarkit archive |

## RAR 5.0 compression (source A)

These facts come from the AI assistant's own knowledge (source **A**),
which is not clean-room. Each was checked by decoding the archives in
`tests/corpus`: the CRC32 or BLAKE2sp of each file must match.

| Fact | Code |
|------|------|
| Data is a list of blocks. Block header: flags byte, check byte, block size (1 to 3 bytes, little-endian) | `src/codec_rar5.c`, `read_block_header` |
| Flags: bits 0-2 = used bits in the last byte - 1; bits 3-4 = size bytes - 1; 0x40 last block; 0x80 tables follow | `read_block_header` |
| Check byte = 0x5A XOR flags XOR each size byte | `read_block_header` |
| Bits are read from the high bit of each byte | `bi_peek16` |
| Tables: 20 four-bit lengths (15 then 0 means 15; 15 then n means n + 2 zeros); then the length code gives 306 + 64 + 16 + 44 lengths (80 distance slots for algorithm version 1); symbols 16/17 repeat the last length 3 + 3 bits / 11 + 7 bits times; 18/19 give zeros the same way | `read_tables` |
| Canonical Huffman codes, by length then symbol value, at most 15 bits | `huff_build` |
| Main symbols: 0-255 literal, 256 filter, 257 repeat last match, 258-261 last distances 0-3 with a new length, 262+ match length slots | `rar5_unpack` |
| Length slot: below 8 gives slot + 2; else bits = slot / 4 - 1, length = 2 + ((4 + slot mod 4) << bits) + extra bits | `slot_to_length` |
| Distance slot: below 4 gives slot + 1; else bits = slot / 2 - 1, distance = 1 + ((2 + slot mod 2) << bits) + extra; with 4 or more bits, the low 4 bits come from the low distance table | `read_distance` |
| Match length + 1 for distance > 0x100, + 1 more for > 0x2000, + 1 more for > 0x40000 | `rar5_unpack` |
| Filter: start and length, each as 2 bits (byte count - 1) and the bytes; 3-bit type (0 delta, 1 E8, 2 E8E9, 3 ARM); delta has 5 bits of channels - 1; ranges over 4 MB have no effect | `read_filter` |
| Delta, E8/E8E9 (file size constant 0x1000000) and ARM (BL, 0xEB) filter rules | `apply_filter` |
| Dictionary size = 128 KB << bits 10-14 of the compression information; version 1 adds (size / 32) * bits 15-19; bit 20 means version 0 data. Source: T, not A | `dict_size`, `state_for_entry` |

## RAR 1.5 to 4.x

| Fact | Code | Source |
|------|------|--------|
| Marker block is the fixed bytes `52 61 72 21 1A 07 00` | `src/rar4.c` | T4, "Marker block" |
| The format is valid for RAR 1.50 and later | `docs/usage.md` | T4, first line |
| SFX: search for the marker block; the SFX module does not contain it | `src/reader.c` | T4, application note 1 |
| Block: HEAD_CRC (2), HEAD_TYPE (1), HEAD_FLAGS (2), HEAD_SIZE (2), ADD_SIZE (4) if flag 0x8000 | `src/rar4.c` | T4, "Archive file consists of..." |
| Block types 0x72 to 0x7A | `include/rarkit/rar4.h` | T4 |
| Archive processing order and how to skip blocks | `src/rar4.c` | T4, steps 1 to 6 |
| Archive header fields; HEAD_CRC covers HEAD_TYPE to RESERVED2 | `src/rar4.c` | T4, "Archive header" |
| Archive header flags; 0x0080 means encrypted headers | `include/rarkit/rar4.h` | T4 |
| File header fields and offsets | `src/rar4.c` | T4, "File header" |
| File header flags; directory is window bits 7-5 all set | `include/rarkit/rar4.h` | T4 |
| HIGH_PACK_SIZE and HIGH_UNP_SIZE with flag 0x100 | `src/rar4.c` | T4 |
| Flag 0x200 without a zero byte in FILE_NAME means a UTF-8 name | `src/rar4.c` | T4 |
| HOST_OS values 0 to 5 | `include/rarkit/rar4.h` | T4 |
| METHOD 0x30 is "storing" | `include/rarkit/rar4.h` | T4 |
| UNP_VER is 10 * major + minor | `src/rar4.c` | T4 |
| FTIME is "standard MS DOS format" | `src/rar4.c` | T4 |
| MS-DOS date and time bit fields (year since 1980, month, day, hour, minute, second / 2) | `src/rar4.c` | S: Microsoft FAT specification, directory entry |
| CRC polynomial 0xEDB88320; a 2-byte CRC is the low 16 bits | `src/rar4.c` | T4, application note 2 |
| A file header CRC over the whole header (HEAD_TYPE to the end of HEAD_SIZE) is accepted by unrar 7.12 and 7-Zip. The technote text ("HEAD_TYPE to FILEATTR and file name") can also mean a shorter range, so the reader accepts both | `src/rar4.c` | O: `tests/roundtrip.sh` (rar4) |
| End of archive block: type 0x7B, flags 0x4000, size 7, bytes `C4 3D 7B 00 40 07 00`. Its HEAD_CRC is the low 16 bits of the CRC32 of bytes 2 to 6 | `src/rar4.c` | O: all 7 RAR 4.x archives in the libarchive test data end with this block |
| unrar 7.12 shows an archive with UNP_VER 20 and METHOD 0x30 as "RAR 1.5(v20) -m0" | `src/rar4.c` | O: `unrar lt` |
| Names use `\` between directories, also with HOST_OS 3 (Unix) | `src/rar4.c` | O: `testdir\test.txt` with HOST_OS 3 in `test_read_format_rar.rar` (libarchive test data) |
| Names that are not UTF-8 use code page 437 | `src/rar4.c` | Assumption: the usual MS-DOS character set. Not in T4 |
| Code page 437 to Unicode table | `src/rar4.c` | S: IBM code page 437, table made with Python's `cp437` codec |
