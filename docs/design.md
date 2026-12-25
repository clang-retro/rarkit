# Design

## Parts

| Part | Files | Function |
|------|-------|----------|
| Library | `include/rarkit/`, `src/` | Reads and writes the RAR 1.5 to 4.x and RAR 5.0 archive formats. It uses only standard C (`stdio.h`). |
| Command | `cli/` | The `rarkit` program. `cli/platform.c` has all host-specific code (POSIX and Win32). |
| Tests | `tests/` | Unit tests, round-trip tests and name safety tests. |

## Library

- `bytes.c`: vint and little-endian encoding. The reader uses a bounded
  cursor (`rk_cur`). A read past the end sets an error flag and returns
  zero, so the parse code does not need a check after each field.
- `checksum.c`: CRC32 (slicing-by-8) and BLAKE2sp.
- `reader.c`: the parts of reading that are the same for each format.
  It finds the signature, selects the format module, and unpacks data
  through a codec. Unpacked bytes go through the checksum functions
  before they go to the caller.
- `writer.c`: the parts of writing that are the same for each format.
  It copies file data, computes the checksums and writes each header
  again with the final checksums.
- `rar5.c` and `rar4.c`: the format modules. Each module only reads and
  writes its own header blocks. The interface is `rk_format_ops` in
  `src/format.h`.
- `codec.c`: the codec table and the store codec.
- `codec_rar5.c`: RAR 5.0 decompression.
- `codec_rar15.c`: RAR 1.5 decompression.
- `codec_rar2.c`: RAR 2.0 decompression, with the audio predictor.
- `codec_rar3.c`: RAR 2.9 decompression (RAR 3.x and 4.x archives).
- `rar_lz.h`: the length tables that the RAR 2.0 and 2.9 decoders share.
- `ppmd_h.c`: the PPMd variant H model and range decoder for
  `codec_rar3.c`.
- `lzbits.h`: the bit input, Huffman decoder and LZ window that both LZ
  decoders use.

### Format modules

| Function | Work |
|----------|------|
| `read_main` | Read the main archive header after the signature. |
| `read_entry` | Read blocks until the next file entry, and skip the others. |
| `write_main` | Write the signature and the main archive header. |
| `write_entry` | Write one file header. |
| `write_end` | Write the end of the archive, if the format has one. |

The public `rk_entry` structure is the same for each format. A format
module changes its own fields (for example, MS-DOS time or the RAR 5.0
compression information) to the common fields.

### Codec interface

A codec (`rk_codec` in `src/codec.h`) has these functions:

- `accepts`: tells if the codec can unpack an entry (format, method,
  algorithm version).
- `unpack`: reads the packed data area, gives unpacked bytes to a sink.
- `free_state`: frees the state that the codec keeps between entries.
- `pack`: reads unpacked bytes from a source, writes the packed data.

`rk_codec_find()` asks each codec in `codec_table` (`src/codec.c`). The
reader and the writer do not know how a codec works. To add a codec, add
it to the table. Read [clean-room.md](clean-room.md) first.

### Solid archives

In a solid archive, each file continues the dictionary of the file
before it. The reader keeps one codec state pointer and gives it to each
unpack call. If the caller skips a solid entry, `rk_reader_next` unpacks
it without output first.

### RAR 5.0 decoder

`codec_rar5.c` reads the compressed data as a list of blocks. Each block
can have new Huffman tables. The decoder writes each byte into a window
(a ring buffer). Output goes to the sink in large pieces. A filter (delta,
x86 or ARM) changes a range of the output: the range waits in the window
until it is complete, then the filter runs on a copy.

The window is the dictionary size, but smaller for a small file in an
archive that is not solid. A big file gets at least 8 MB, so that a
4 MB filter range fits. Each buffer comes from `malloc`.

### RAR 1.5 and 2.0 decoders

`codec_rar15.c` has no stored tables. Fixed prefix codes give positions
in adaptive lists of bytes and distances; each use moves an entry nearer
to the front. A coded flags byte says if the next items are literals,
short matches or long matches. Running averages select the code tables.

`codec_rar2.c` reads Huffman tables for each block, as RAR 2.9 does. An
audio block codes up to 4 channels: each symbol is the error of a linear
predictor whose 5 weights adapt every 32 samples.

Both decoders stop at the unpacked size of the file. RAR 2.0 can put a
table change after the last symbol of a file in a solid archive; the
decoder reads it before the next file.

### RAR 2.9 decoder

`codec_rar3.c` reads a list of blocks. An LZ block starts with Huffman
tables. A PPM block starts with model parameters, then a range coder
codes each byte with the PPMd variant H model (`ppmd_h.c`). In a PPM
block, an escape byte starts a match, a filter, new tables or the end of
the file.

The window is always 4 MB, the largest RAR 2.9 dictionary. A filter is
a small program in the data. rarkit does not run programs: it finds the
six standard filters by the CRC32 of the program (x86 E8 and E8/E9,
Itanium, delta, RGB and audio). A filter output goes to the sink in
place of its range; the window keeps the unfiltered bytes.

The PPMd model keeps its memory as one heap of 12-byte units, with
32-bit offsets for links. The encoder starts the model again when its
heap is full, so the decoder must use the same layout. All fields are
read and written with `memcpy`, so the layout is the same on each host.

### How the writer gets the checksums

The checksum of a file is known only after the file is read. The writer
writes the file header with zero checksums, copies the data, then goes
back and writes the header again. Both copies have the same length,
because the size fields are known before the copy and the checksum
fields have a fixed size. Thus the output must be seekable.

### Portability

- C99, with fixed-size types from `stdint.h`.
- All multi-byte values are read and written one byte at a time, so the
  code is correct on big-endian and little-endian hosts.
- Buffers are 16 KB or less and come from `malloc`, not the stack, for
  hosts with small stacks.
- 64-bit file positions use `fseeko`/`ftello` on POSIX and
  `_fseeki64`/`_ftelli64` on Windows. Other hosts use `fseek` and are
  limited to 2 GB archives.

## Tests

| Test | What it checks |
|------|----------------|
| `units` | vint encoding, CRC32 check value, BLAKE2sp against Python `hashlib` values, input given in one piece and in small pieces. |
| `roundtrip` | Makes a tree (empty file, UTF-8 name, 3 MB file, empty directory), archives it as RAR 5.0 with CRC32, RAR 5.0 with BLAKE2sp and RAR 4.x, and extracts it with rarkit and with each installed outside reader (bsdtar, 7z, unrar). Each result must be equal to the source. A changed data byte must give exit code 3. |
| `unsafe-names` | Names with `..`, a leading `/` or empty parts are not extracted. |
| `wild` (not in CI) | `tests/wild/run.sh build/rarkit` downloads 12 archives from 1990s file archives (SAC, CD-ROM collections at textfiles.com), checks their SHA-256 and runs `rarkit t`. The archives are not in the repository because their licenses do not let us copy them. |
| `corpus` | `rarkit t` on 71 archives from the libarchive and rarfile test data, made by RAR. Each gives its expected exit code. Some archives are damaged on purpose. |

The RAR 5.0 reader was tested with 4,500 changed archives, and the RAR 4.x reader with 3,000, under
AddressSanitizer and UndefinedBehaviorSanitizer, with and without
correct header CRC32 values. There were no faults.

## Benchmarks

256 MB of random data, release build, 4-core Linux container, warm
file cache.

| Operation | Time | Rate |
|-----------|------|------|
| `t`, CRC32, byte-table CRC (first version) | 0.71 s | 360 MB/s |
| `t`, CRC32, slicing-by-8 CRC | 0.16 s | 1.6 GB/s |
| `t`, BLAKE2sp | 1.30 s | 200 MB/s |
| `a`, CRC32, slicing-by-8 CRC | 0.49 s | 520 MB/s (file write is the limit) |

CRC32 was the hotspot, so it uses slicing-by-8. BLAKE2sp uses the
portable C code. A later change can hash the 8 leaves with SIMD.

The RAR 2.0 decoder tests a 4 MB archive in 61 ms. The RAR 1.5 decoder
unpacks about 43 MB/s (2 MB of OS/2 programs).

The RAR 2.9 decoder unpacks a 230 MB text file (LZ and PPM blocks) in
1.0 s, and 1 MB of random data in PPM blocks in 24 ms (about 45 MB/s;
PPM is the slow case).

The first RAR 5.0 decoder unpacks about 70 MB/s (a 90 KB ARM program,
200 runs, process start time removed). A better measure needs larger
archives from the wild.
