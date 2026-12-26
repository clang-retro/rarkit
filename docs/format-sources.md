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
  bsdtar 3.7.2 (libarchive 3.7.2), 7-Zip 23.01 and 25.01 (official Linux
  x64 build with the RAR codec).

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

The encoder (`src/pack_rar5.c`) writes the same stream, so it uses the
facts above. It also uses these facts:

| Fact | Code | Source |
|------|------|--------|
| Compression information of a written file: bits 0-5 version 0, bits 7-9 method 1 to 5, bits 10-14 dictionary size | `src/writer.c` | T: technote, file header |
| A vint can have extra groups: 0x80 bytes and a last 0x00 byte give the same value. bsdtar and rarkit read such a data size field | `rk_put_vint_width` | O: bsdtar on rarkit archives, `tests/roundtrip.sh` |
| Each Huffman table must be a complete code. 7-Zip gives "Data Error" for a table with only one 1-bit code (bsdtar and rarkit read it); the encoder gives a second symbol a code | `huff_lengths` | O: 7-Zip 25.01 and 26.00 on rarkit archives |
| In a solid archive, 7-Zip starts a new dictionary at an entry without the method and the solid flag, also at a directory or an empty stored file. So rarkit gives each entry after the first file the method and the solid flag | `rk_writer_add` | O: 7-Zip 25.01 on rarkit archives |
| A compressed empty file can have no data at all (packed size 0); 7-Zip and bsdtar read it | `rar5_unpack` | O: 7-Zip 25.01 and bsdtar on rarkit archives |
| The distance history and the tables continue into the next solid file | `rk_rar5_pack` | A; checked with 7-Zip and bsdtar on rarkit solid archives |
| The encoder writes filter symbol 256 with the start (bytes after the current position) and the length in the coding of `read_filter`, and type 2 (E8E9). The x86 change is the reverse of `apply_filter`, with the file position of each range | `src/pack_rar5.c`, `src/x86filter.c` | A; checked with 7-Zip 25.01 and bsdtar on rarkit archives |
| A block can end in the middle of a file and the next block can start with new tables; bsdtar reads the blocks that rarkit writes | `flush_block` | O: bsdtar on rarkit archives |

## RAR 1.5 compression (source A)

Unpack version 15. These facts come from the AI assistant's own
knowledge (source **A**), not clean-room. They were checked with the
RAR 1.5 archives in `tests/wild/archives.txt` and
`tests/corpus/rarfile/rar15-comment.rar` (CRC32 of each file).

| Fact | Code |
|------|------|
| Fixed prefix codes L1, L2 and HF0 to HF4: shortest length, the first 16-bit value of each longer length, and the first symbol of each length | `src/rar15_model.c`, `r15_decode` |
| Adaptive lists: bytes (`chset`), short distances (`chset_a`), long distances (`chset_b`) and flags bytes (`chset_c`); each entry has a use counter in its low byte; 7 groups of 32 entries | `r15_init`, `corr_huff` |
| A flags byte gives 1 or 2 bits for each item: literal, long match or short match; the order of literal and long match depends on two counters | `src/codec_rar15.c`, `step`, `get_flags_buf` |
| Short match codes: two code sets, chosen by an average of short lengths; code 9 repeats the last match, 10-13 use the last 4 distances, 14 is a long length with a 15-bit distance; code 10 with length 0x101 switches the code of one entry | `short_lz`, `r15_short_code_of` |
| Long match: the length code and the distance code are chosen by averages; distance = (list entry high byte, 8 more bits) >> 1; length + 3, + 1 for distance >= max_dist3, + 8 for distance <= 256 | `long_lz`, `r15_long_finish` |
| Run mode after 16 literals: a literal symbol 0 (next 16 bits > 0xFFF) is 256; place -1 means "end run mode" or a match of length 3 or 4 | `byte_decode` |
| Start values: average place 0x3500, max_dist3 0x2001, counters 0x80 | `r15_init` |

The encoder (`src/pack_rar15.c`) uses the same model (`src/rar15_model.c`)
in reverse, and these facts:

| Fact | Code | Source |
|------|------|--------|
| While buf60 is 0, the bits of code 1 (or 3) are a prefix of the bits of code 14, so the decoder never finds code 14. The encoder first switches buf60 with code 10 and length 0x101 | `short_entry_ok`, `put_item` | A, from the code tables above |
| The fixed codes L1 and L2 have symbols 0 to 255; HF0 to HF4 have symbols 0 to 256 | `make_codes` | A, from the code tables above |
| The dictionary is 64 KB: dictionary bits 0 in the file header | `rk_writer_add` | A; checked with 7-Zip 25.01 on rarkit archives |
| rarkit compression is within 1% of the RAR 1.5 archives in `tests/wild/archives.txt` (CONO005C, CONP005C, CONR005C), for the same files | none | O: `rarkit a -15` on the files from those archives |
| 7-Zip 25.01 extracts rarkit RAR 1.5 archives: levels 1 to 5, solid, files to 1.5 MB with distances to 64 KB | none | O: `tests/roundtrip.sh` (rar15, rar15solid) and synthetic files |

## RAR 2.0 compression (source A)

Unpack versions 20 and 26. Source **A**, checked with the RAR 2.0
archives in `tests/wild/archives.txt` (CRC32 of each file, solid
archives and audio blocks included).

| Fact | Code |
|------|------|
| Tables: bit 0x8000 audio block (then 2 bits: channels - 1), bit 0x4000 keep old lengths; 19 four-bit lengths; then 298 + 48 + 28 lengths (LZ) or 257 per channel (audio); 16 repeats the last length 3 + 2 bits times, 17/18 give 3 + 3 bits / 11 + 7 bits zeros | `src/codec_rar2.c`, `read_tables` |
| Symbols: 0-255 literal, 256 repeat the last match, 257-260 old distances with a new length, 261-268 length-2 matches, 269 new tables, 270-297 length slots | `step` |
| 48 distance slots up to 1 MB; length + 1 for distance >= 0x2000 and + 1 more for >= 0x40000; with an old distance, also + 1 for >= 0x101 | `ddecode2`, `step` |
| Each match goes into a ring of 4 old distances | `match` |
| Audio: prediction from the last sample, 4 last deltas and the delta of the other channel, with 5 weights from -16 to 16 that change every 32 samples by the smallest of 11 error sums | `decode_audio` |

The encoder (`src/pack_rar2.c`) uses the facts above in reverse, and
these facts:

| Fact | Code | Source |
|------|------|--------|
| A block does not start at a byte. Each block after the first starts with symbol 269 in the old tables; the stream has no end code | `r2_write_block` | A; checked with 7-Zip 25.01 on rarkit archives |
| A solid file can start with symbol 269 in the tables of the file before it. The encoder gives symbol 269 a code in each block of a solid archive | `r2_write_block` | A; checked with 7-Zip 25.01 on rarkit solid archives |
| A repeat with symbol 256 or 257-260 also goes into the ring of old distances, so the ring can hold one distance two times | `lzformat.push_history` | A, from `match` above |
| Distance slots are the same as RAR 2.9 up to 1 MB; the short symbols and length slots also | `lz_rar_dist_slot` | A, from the tables above |
| The largest dictionary is 1 MB: dictionary bits 4 in the file header | `rk_writer_add` | A; checked with 7-Zip 25.01 |
| bsdtar 3.7.2 does not read the RAR 2.0 or RAR 1.5 algorithm ("Invalid or incomplete multibyte or wide character" from the Huffman decoder), also in WinRAR archives | none | O: bsdtar on `tests/wild` RAR 2.0 archives and on rarkit archives |

## RAR 2.9 compression (source A)

Unpack versions 29 and 36. These facts come from the AI assistant's own
knowledge (source **A**), not clean-room. Each was checked against the
RAR 3.x archives in `tests/corpus` (CRC32 of each file).

| Fact | Code |
|------|------|
| Tables start at a byte. Bit 0x8000 of the next 16 bits: a PPM block; else bit 0x4000 keeps the old lengths, and 2 bits are used | `src/codec_rar3.c`, `read_tables` |
| 20 four-bit lengths of the length code, as in RAR 5.0; then 299 + 60 + 17 + 28 lengths; symbols 0-15 add to the old length (mod 16); 16/17 repeat the last length 3 + 3 bits / 11 + 7 bits times; 18/19 give zeros the same way | `read_tables` |
| Main symbols: 0-255 literal, 256 end of block, 257 filter, 258 repeat the last match, 259-262 old distances 0-3 with a new length, 263-270 length-2 matches with short distances, 271-298 match length slots | `lz_step` |
| Length slots: bases 0, 1, 2 ... 224 with 0 to 5 extra bits; a match adds 3, a repeat adds 2 | `ldecode`, `lbits` |
| Distance slots: 4 with 0 bits, 2 each with 1 to 15 bits, 14 with 16 bits, 12 with 18 bits; slots above 9 take the low 4 bits from a 17-symbol table, where 16 means "the last low bits, 16 times" | `init_dist_tables`, `read_distance` |
| Short distances for symbols 263-270: bases 0, 4, 8, 16, 32, 64, 128, 192 with 2, 2, 3, 4, 5, 6, 6, 6 bits | `sddecode`, `sdbits` |
| Match length + 1 for distance >= 0x2000, + 1 more for >= 0x40000 | `lz_step` |
| End of block: bit 1 means new tables; else bit 0, then 1 bit "new tables in the next file", and the file ends | `lz_step` |
| PPM block: flags byte (bits 0-4 order, 0x20 new model with a memory byte in MB - 1, 0x40 new escape byte), then 4 range coder bytes. Order above 16 is 16 + (order - 16) * 3 | `ppmd_h_start_block` |
| PPM escape byte (default 2), then: 0 new tables, 1 the escape byte, 2 end of file, 3 filter, 4 match (3 distance bytes + 2, 1 length byte + 32), 5 repeat the last byte (length byte + 4) | `ppm_step` |
| Filter record: flags byte, length (flags & 7) + 1, 7 means one more byte + 7, 8 means 16 bits. Flags: 0x80 program number follows (0 resets the list), 0x40 start + 258, 0x20 length follows, 0x10 register mask (7 bits) and values, 0x08 global data | `read_filter_lz`, `add_filter` |
| Numbers in a filter record: 2 bits select 4 bits, 8 bits (or -256 + 8 bits), 16 bits or 32 bits | `mb_number` |
| Standard filter programs: first byte is the XOR of the others; CRC32 and length identify E8 (53, AD576887), E8E9 (57, 3CD7E57E), Itanium (120, 3769893F), delta (29, 0E06077D), RGB (149, 1C2C5DC8), audio (216, BC85E701) | `identify_program` |
| Filter rules: register 4 = length, register 6 = file offset of the range; delta, RGB and audio use register 0 (and 1 for RGB); filter memory is 256 KB | `run_filter` |
| A solid file continues the window, the filter programs, the tables (if the last file did not ask for new ones) and the PPM model | `state_for_entry`, `rar3_unpack` |
| A solid file after a file that ended in a PPM block starts with a new block header (tables, or PPM parameters with a new range coder). Source: O, `rarfile/unicode.rar` in `tests/corpus`; the A source said that the range coder continues, which fails on this archive | `rar3_unpack` |

The encoder (`src/pack_rar3.c`) uses the facts above in reverse, and
these facts:

| Fact | Code | Source |
|------|------|--------|
| The encoder writes the length-2 short symbols only for distances up to 256; other matches need length 3 + bonus | `r3_min_len` | A |
| Above 0x20000 the distance slots are 34 + (d - 1 - 0x20000) / 64 KB (16 bits) up to 1 MB, then 48 + (d - 1 - 1 MB) / 256 KB (18 bits) | `dist_slot3` | A, from the slot counts above |
| WinRAR selects a dictionary larger than the file: 1 MB file with 2 MB, 204,288 bytes with 256 KB, 20,111 bytes with 128 KB | `rk_rar3_dict_log` | O: `test_read_format_rar_binary_data.rar`, `_filter.rar`, `_compress_best.rar` in `tests/corpus` |
| bsdtar 3.7.2 gives a CRC error for a file of exactly the dictionary size (1 MB in a 1 MB dictionary); a 2 MB dictionary fixes it | `rk_rar3_dict_log` | O: bsdtar on rarkit archives |
| bsdtar 3.7.2 gives a CRC error for files larger than the 4 MB dictionary, also for the WinRAR file in `test_read_format_rar_multi_lzss_blocks.rar`; 7-Zip and rarkit read them | none | O: bsdtar on that corpus archive and on rarkit archives |
| bsdtar 3.7.2 does not read solid RAR 4.x archives ("RAR solid archive support unavailable") | none | O: bsdtar on rarkit archives |
| In a solid archive, a directory without flag 0x0010 starts a new solid group for 7-Zip, and the next file fails with "Data Error" | `rk_writer_add` | O: 7-Zip 25.01 on rarkit archives |
| UNP_VER 29, METHOD 0x31 to 0x35, dictionary bits 5-7 = log2(dictionary / 64 KB) | `rar4_write_entry` | T4, and O: corpus archives |
| UNP_VER 20 and 15 select the RAR 2.0 and RAR 1.5 algorithms | `rar4_write_entry` | A, and O: `tests/wild` archives |

## PPMd variant H (source A)

The PPM model is PPMd variant H by Dmitry Shkarin, with the RAR range
coder. These facts come from the AI assistant's own knowledge (source
**A**). They were checked with `test_read_format_rar_ppmd_lzss_conversion.rar`
(230 MB) and the other PPM archives in `tests/corpus`.

| Fact | Code |
|------|------|
| Range coder: 32-bit low, code and range; normalize while (low ^ (low + range)) < 2^24, or range < 2^15 (then range = -low & (2^15 - 1)) | `src/ppmd_h.c`, `rc_normalize` |
| Model memory: 12-byte units; 7/8 of the heap for units, the rest for text; 38 unit size classes (1, 2, 3, 4, 6, 8 ... 128 units) | `restart_model`, `ppmd_h_new` |
| Free-block joining, allocation order and the model restart when memory is full | `glue_free_blocks`, `alloc_units_rare`, `update_model` |
| Binary contexts, SEE contexts, escape estimates, rescaling and the successor update | `decode_bin_symbol`, `make_esc_freq2`, `rescale`, `create_successors` |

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
| With flag 0x200, the bytes after the zero byte are an encoded Unicode name: a high byte, then flag bytes with four 2-bit operations each (byte, byte + high byte, 16-bit unit, run from the 8-bit name) | `src/rar4.c`, `decode_unicode` | A |
| A Unix host writes UTF-8 names without flag 0x200 | `src/rar4.c` | O: `abcdefghijklmnopqrs` + "テスト" in `test_read_format_rar_unicode.rar`, HOST_OS 3 |
| In a solid archive, a RAR 2.0 table change can follow the last symbol of a file | `src/codec_rar2.c` | A, not seen in the test archives |
| Names that are not UTF-8 use code page 437 | `src/rar4.c` | Assumption: the usual MS-DOS character set. Not in T4 |
| Code page 437 to Unicode table | `src/rar4.c` | S: IBM code page 437, table made with Python's `cp437` codec |

## RAR 1.3 and 1.4

The RAR 1.3 technote is not available. No RAR 1.3 archives from the
wild were found. The layout below was found with unrar 7.12 on stored
archives that we made by hand (the rules permit unrar on stored data).
`tests/make_rar13.c` writes the same archives for the tests.

| Fact | Code | Source |
|------|------|--------|
| The archive starts with the signature `52 45 7E 5E` ("RE~^"), at offset 0 only | `src/rar4.c` | A; O: unrar 7.12 |
| Main header after the signature: HeadSize (2, counted from the signature, with the comment), flags (1). Flag 0x01 volume, 0x02 comment, 0x08 solid. With flag 0x02, a 2-byte length and the comment follow | `src/rar4.c` | A; O: unrar 7.12 (the solid flag is not checked) |
| File header: PackSize (4), UnpSize (4), checksum (2), HeadSize (2, with the comment), DOS time (4), attributes (1), flags (1), UnpVer (1), NameSize (1), Method (1), then the name. The data starts HeadSize bytes after the header start | `src/rar4.c` | A; O: unrar 7.12 |
| File flags: 0x01 continued from the last volume, 0x02 continued in the next volume, 0x04 encrypted, 0x08 comment | `src/rar4.c` | A; O: unrar 7.12 for 0x04 and 0x08 |
| UnpVer 2 means RAR 1.3 compression; other values mean RAR 1.0. Method 0 means stored. unrar shows such an archive as "RAR 1.4", "v13 -m0" | `src/rar4.c` | A; O: `unrar lt` |
| The checksum is 16 bits, starting at 0: for each byte, add the byte, then turn the sum left by 1 bit | `src/checksum.c`, `rk_sum16` | A; O: unrar 7.12 accepts correct values and reports a changed byte |
| RAR 1.3 compression is the RAR 1.5 algorithm | `src/codec_rar15.c` | A; not checked: no compressed RAR 1.3 archive from the wild |


The test archives with a known password are in `tests/corpus`:
`rarfile/rar5-psw.rar`, `rar5-hpsw.rar`, `rar5-psw-blake.rar`,
`rar3-comment-psw.rar` and `rar3-comment-hpsw.rar` (password
`password`), and the libarchive `test_read_format_rar_encryption_*.rar`
files (password `12345678`). "Corpus" in a row means that rarkit
decrypts these archives with the fact, and that each file checksum is
correct.

| Fact | Code | Source |
|------|------|--------|
| RAR 5.0 archive encryption header (type 4): version, flags, KDF count, salt (16), check value (12) | `src/rar5.c` | T, "Archive encryption header" |
| After that header, each header is a 16-byte IV, then the header in AES-256, padded to 16 bytes | `src/rar5.c` | T, "Archive encryption header" |
| File encryption record (extra type 1): version, flags (1 check value, 2 tweaked checksums), KDF count, salt (16), IV (16), check value (12) | `src/rar5.c` | T, "File encryption record" |
| Version 0 is AES-256; the KDF count is the binary log of the PBKDF2 iteration count | `src/rar5.c` | T |
| PBKDF2 uses HMAC-SHA256 and the UTF-8 password. The key is the output after 2^count iterations; the checksum key after 16 more; the check value after 32 more, folded to 8 bytes with XOR (byte i into byte i mod 8) | `src/rarcrypt.c` | A; corpus |
| The last 4 bytes of the check value are the first 4 bytes of the SHA-256 of the first 8 | `src/rarcrypt.c` | T says "additional checksum"; the hash is A; corpus |
| File data is AES-256 CBC with the record IV, padded with zeros to 16 bytes. The packed size includes the padding | `src/reader.c`, `src/writer.c` | A; corpus |
| Tweaked CRC32: HMAC-SHA256 of the CRC (4 bytes, little-endian) with the checksum key, folded to 32 bits with XOR. Tweaked BLAKE2sp: HMAC-SHA256 of the hash | `src/rarcrypt.c` | T says the checksums change with the key; the method is A; corpus (`rar5-psw.rar`, `rar5-psw-blake.rar`) |
| RAR 4.x: file flag 0x0004 means an encrypted file; flag 0x0400 means an 8-byte salt after the name | `src/rar4.c` | T4, "File header" |
| RAR 4.x archive flag 0x0080: headers after the archive header are encrypted. Each block starts with an 8-byte salt, then the block in AES, padded to 16 bytes | `src/rar4.c` | T4 for the flag; the block layout is A; corpus (`rar3-comment-hpsw.rar`, `test_read_format_rar_encryption_header.rar`) |
| RAR 2.9 to 4.x key (unpack version 29 and later): SHA-1 over 0x40000 rounds of the UTF-16LE password, the salt and a 3-byte little-endian round number. Byte 19 of a copy of the hash at each 0x4000th round is one IV byte. The AES-128 key is the first 16 bytes of the hash, with each 32-bit word byte-swapped | `src/rarcrypt.c` | A; corpus |
| SHA-1, SHA-256 | `src/crypto.c` | S: FIPS 180-4 |
| HMAC | `src/crypto.c` | S: RFC 2104 |
| PBKDF2 | `src/crypto.c` | S: RFC 8018 |
| AES and CBC | `src/crypto.c` | S: FIPS 197, NIST SP 800-38A |
| The cipher follows the unpack version: 13 is the RAR 1.3 cipher, 15 the RAR 1.5 cipher, 20 and 26 the RAR 2.0 cipher, 29 and later AES-128. Only AES files have a salt | `src/rar4.c` | A; the AES row is corpus |
| RAR 1.3 cipher: 3 key bytes start at 0. For each password byte b: k0 += b, k1 ^= b, k2 += b, then k2 is turned left by 1 bit. For each data byte: k1 += k2, k0 += k1, and the reader subtracts k0 from the byte (the writer adds it) | `src/oldcrypt.c` | A; O: unrar 7.12 tests stored archives that `tests/make_rar13.c` encrypts (`tests/rar13.sh`) |
| RAR 1.5 cipher: c is the CRC32 of the password, inverted. k0 = low 16 bits of c, k1 = high 16 bits, k2 = k3 = 0. For each password byte b: k2 ^= b ^ T[b], k3 += b + (T[b] >> 16), where T is the CRC32 table. For each data byte: k0 += 0x1234; v = T[(k0 & 0x1FE) >> 1]; k1 ^= v; k2 -= v >> 16; k0 ^= k2; k3 = ror16(ror16(k3, 1) ^ k1, 1); k0 ^= k3; the byte is XORed with the high byte of k0 (16-bit values) | `src/oldcrypt.c` | A; O: unrar 7.12 decrypts stored archives that rarkit encrypts (`tests/roundtrip.sh`, mode enc15s), also with a UTF-8 password |
| 7-Zip 25.01 does not support the RAR 1.5 cipher ("Unsupported Method") | `tests/roundtrip.sh` | O |
| The RAR 2.0 cipher (unpack versions 20 and 26) is not supported. Its 256-byte substitution table was not found in a published description that is not code | `src/oldcrypt.c` | Decision; `rar202-comment-psw.rar` shows `SKIP` |
| 7-Zip 25.01 extracts rarkit archives made with `-p` and `-hp` in both formats, and detects a wrong password | `tests/roundtrip.sh` | O: modes enc5, enc5h, enc4, enc4h |
| A RAR 4.x archive has no check value, so a wrong password gives bad data. rarkit reports a checksum or data error in an encrypted RAR 4.x file as a password error | `src/reader.c` | Decision |
| A wrong password on an empty RAR 4.x file gives no error, because there is no data to check | `tests/corpus/expect.txt` | O: `rar3-comment-psw.rar` with `-pwrong` |

## Volumes

The test sets are `tests/corpus/rarfile/rar3-vols.part1.rar` to
`part3` and `rar5-vols.part1.rar` to `part3` (stored), and
`tests/corpus/libarchive/test_read_format_rar_multivolume.part0001.rar`
to `part0004` (RAR 2.9 compression with LZ and PPM blocks). "Sets" in a
row means these archives. rarkit was also checked with the libarchive
`rar5_multiarchive` and `rar5_multiarchive_solid` sets, which are not in
the repository (see `tests/corpus/README.md`).

| Fact | Code | Source |
|------|------|--------|
| RAR 5.0 header flags 0x0008 (data continues from the volume before) and 0x0010 (data continues in the next volume) | `src/rar5.c` | T, "General archive block format" |
| RAR 5.0 main header flags 0x0001 (volume) and 0x0002 (volume number field); the volume number is 1 for the second volume | `src/rar5.c` | T, "Main archive header" |
| RAR 5.0 end of archive flag 0x0001: more volumes follow | `src/rar5.c` | T, "End of archive header" |
| The CRC32 and hash of a part that is not the last are of the packed data in the part. The last part has the checksums of the file | `src/reader.c`, `src/writer.c` | T, "File header", "File hash record" (RAR 5.0); O: the sets (RAR 4.x and RAR 5.0) |
| RAR 4.x archive flags 0x0001 (volume), 0x0010 (names `name.partN.rar`), 0x0100 (first volume); file flags 0x01 and 0x02 (continued from and in the volume before and after) | `include/rarkit/rar4.h` | T4 |
| RAR 4.x end block flags: 0x0001 more volumes follow, 0x0002 CRC32 of the volume before the end block (4 bytes), 0x0008 volume number (2 bytes, 0 first), 0x0004 7 reserved bytes | `src/rar4.c` | O: all end blocks of the RAR 4.x sets (flags 0x400F and 0x400E, 20 bytes). rarkit writes 0x0001 and 0x0008 only; 7-Zip and unrar accept this |
| Volumes after the end header can have zero bytes up to a fixed size | `src/rar5.c` | O: `rar5-vols.part1.rar` (15 zero bytes) |
| Volume names: `name.part1.rar`, `name.part2.rar`; a number keeps its width and grows when it must (`part9` to `part10`). Old names: `name.rar`, `name.r00` to `name.r99`, then `name.s00` | `src/reader.c` (`rk_volume_name`) | O: the set names; 7-Zip 25.01 and unrar 7.12 open sets of 335 volumes with these names |
| Encrypted data is one AES CBC stream over all parts | `src/reader.c`, `src/writer.c` | O: unrar 7.12 extracts stored encrypted volumes (RAR 4.x and RAR 5.0) that rarkit writes in this way; 7-Zip 25.01 extracts stored and compressed ones |
| 7-Zip 25.01 gives "CRC Failed" for an encrypted RAR 5.0 part whose size is not a multiple of 16. unrar 7.12 accepts it | `src/writer.c` | O: `tests/roundtrip.sh` (mode vol5enc) before the fix |
| For a RAR 5.0 part of an encrypted file with tweaked checksums, unrar 7.12 checks a tweaked CRC32 (and BLAKE2sp) of the part, and 7-Zip 25.01 checks the CRC32 (and BLAKE2sp) without the tweak. Both accept a part without a CRC32 | `src/rar5.c` | O: stored volumes with each choice, tested with both readers |
| RAR 4.x encrypted parts have the CRC32 of the encrypted data, without a tweak | `src/writer.c` | O: unrar 7.12 and 7-Zip 25.01 accept it |
