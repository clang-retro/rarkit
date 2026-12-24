# Design

## Parts

| Part | Files | Function |
|------|-------|----------|
| Library | `include/rarkit/`, `src/` | Reads and writes the RAR 5.0 archive format. It uses only standard C (`stdio.h`). |
| Command | `cli/` | The `rarkit` program. `cli/platform.c` has all host-specific code (POSIX and Win32). |
| Tests | `tests/` | Unit tests, round-trip tests and name safety tests. |

## Library

- `bytes.c`: vint and little-endian encoding. The reader uses a bounded
  cursor (`rk_cur`). A read past the end sets an error flag and returns
  zero, so the parse code does not need a check after each field.
- `checksum.c`: CRC32 (slicing-by-8) and BLAKE2sp.
- `reader.c`: finds the signature, reads each block and checks its
  header CRC32, decodes file and service headers and their extra
  records, and unpacks data through a codec. Unpacked bytes go through
  the checksum functions before they go to the caller.
- `writer.c`: writes the signature, the main header, one file header for
  each entry, and the end header.
- `codec.c`: the codec table and the store codec.

### Codec interface

A codec (`rk_codec` in `src/codec.h`) has a version and a method number
from the compression information field, and two functions:

- `unpack`: reads the packed data area, gives unpacked bytes to a sink.
- `pack`: reads unpacked bytes from a source, writes the packed data.

`rk_codec_find()` selects the codec. The reader and the writer do not
know how a codec works. To add a codec, add it to `codec_table` in
`src/codec.c`. Read [clean-room.md](clean-room.md) first.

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
| `roundtrip` | Makes a tree (empty file, UTF-8 name, 3 MB file, empty directory), archives it with CRC32 and with BLAKE2sp, and extracts it with rarkit and with each installed outside reader (bsdtar, 7z, unrar). Each result must be equal to the source. A changed data byte must give exit code 3. |
| `unsafe-names` | Names with `..`, a leading `/` or empty parts are not extracted. |

The reader was also tested with 4,500 changed archives under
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
