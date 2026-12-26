# Using rarkit

## Commands

| Command | Action |
|---------|--------|
| `rarkit a [-4\|-2\|-15] [-b] [-mN] [-s] [-pPW\|-hpPW] [-vSIZE] archive.rar path...` | Make a new archive. Directories are added with their contents. |
| `rarkit l [-pPW] archive.rar` | List the files. Times are UTC. |
| `rarkit t [-pPW] archive.rar` | Read each file and compare its checksum. |
| `rarkit x [-y] [-pPW] archive.rar [dir]` | Extract the files into `dir` (default: the current directory). |

The `l`, `t` and `x` commands find the format of the archive (RAR 1.5
to 4.x, or RAR 5.0) from its signature.

For a multivolume archive, give the first volume (`name.part1.rar` or
`name.rar`). rarkit opens the next volumes from the same folder. If you
give a later volume, rarkit starts there and shows `SKIP` for a file
that starts in the volume before. In a listing, `Packed` is the size of
the file data in the first volume of the file.

Options:

- `-4`: write the RAR 1.5 to 4.x format. Without `-4`, rarkit writes the
  RAR 5.0 format. Use `-4` for old tools, for example unrar 2.x on MS-DOS.
- `-b`: store a BLAKE2sp checksum for each file. Without `-b`, rarkit
  stores a CRC32 checksum. The RAR 4.x format can only store CRC32.
- `-mN`: compression level, 0 to 5. `-m0` stores the files. `-m1` is the
  fastest and `-m5` gives the smallest archive. Without `-m`, rarkit
  uses `-m3`. RAR 4.x archives use the RAR 2.9 algorithm, which RAR 3.0
  and later can read. For older readers, use `-2` or `-15`.
- `-2`: like `-4`, but compress with the RAR 2.0 algorithm (1 MB
  dictionary), which RAR 2.x and later can read. Cannot be used with a
  password.
- `-15`: like `-4`, but compress with the RAR 1.5 algorithm (64 KB
  dictionary), which RAR 1.5 and later can read. With `-p`, rarkit uses
  the RAR 1.5 cipher. This cipher is weak: do not use it to keep data
  safe. Cannot be used with `-hp`. bsdtar cannot read the `-2` and `-15` algorithms; 7-Zip can.
- `-s`: make a solid archive. All files share one dictionary, so many
  similar files (for example source code) give a much smaller archive.
  To extract one file, a reader must decompress the files before it.
  Needs a level of 1 to 5. bsdtar cannot read solid RAR 4.x archives.
- `-pPW`: the password is `PW`. With `a`, rarkit encrypts the data of
  each file. The names, sizes and times stay visible. With `l`, `t` and
  `x`, rarkit uses the password to read encrypted files and encrypted
  headers. Put the option in quotes if the password has spaces.
- `-hpPW`: like `-pPW` with `a`, but rarkit also encrypts the headers.
  Then nobody can list the files without the password.
- `-vSIZE`: make volumes of at most `SIZE` bytes. Add `k`, `m` or `g`
  for 1024, 1024² or 1024³ bytes, for example `-v100m`. The smallest
  size is 4096 bytes. A file can continue from one volume into the next.
  RAR 5.0 volumes are `name.part1.rar`, `name.part2.rar`, ...
  `name.part10.rar`. RAR 4.x volumes (`-4`) are `name.rar`, `name.r00`,
  `name.r01`, ... `name.r99`, `name.s00`, because RAR 2.x and MS-DOS
  readers need these names. You cannot use `-b` with a password and
  `-v` together.
- `-y`: replace files that exist. Without `-y`, rarkit does not change
  files that exist.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | All operations are correct. |
| 1 | Warning. Some files were skipped (not supported, unsafe name, file exists). |
| 2 | Fatal error. For example, the archive is not valid or a file cannot be written. |
| 3 | Checksum error. |
| 7 | Incorrect command line. |
| 11 | The password is missing or wrong. |

## Names

Names in the archive use `/` between directories. rarkit removes drive
letters, leading `/`, `.` and `..` from names when it adds files.

When it extracts, rarkit does not write a file if its name:

- starts with `/`,
- contains a `..` part or an empty part,
- contains `\` or `:` (Windows only).

rarkit does not extract links. It shows `SKIP` for each link.

## Limits

- rarkit uses a dictionary of 4 MB or less (the smallest size that
  holds the file), so that the archive is easy to extract on small
  systems.
- RAR 4.x compression writes no PPM blocks and no filters.
- rarkit uses the x86 filter for parts of a file that look like x86
  program code (Windows and Linux programs). It does not use the other
  filters (delta, ARM).
- In a solid archive, all files use a 4 MB dictionary.
- Empty files are stored. Data that does not compress (for example
  data that is already compressed) becomes about 0.1% larger.
- rarkit extracts files that RAR 1.5 and later compressed (unpack
  versions 15, 20, 26, 29, 36 and 50). `l` shows the version, for
  example `m3 v29`.
- RAR 3.x can attach a small program (a filter) to compressed data.
  rarkit knows the six standard filters that RAR uses. A file with a
  different filter shows `SKIP`.
- PPM compression in RAR 3.x uses up to 256 MB of memory, as the
  archive specifies.
- In a solid archive, each file needs the files before it. rarkit
  decodes skipped files without output, so `x` and `t` are as slow as a
  full extract.
- Links show `SKIP`.
- rarkit reads RAR 1.3 and 1.4 archives (signature `RE~^`), but does not
  write them. It does not read the volumes of this format.
- A missing volume is a fatal error (exit code 2).
- Encryption: RAR 5.0 archives use AES-256, and RAR 4.x archives use
  AES-128 (the RAR 2.9 method). rarkit also decrypts files that use the
  RAR 1.3 and RAR 1.5 ciphers, and encrypts with the RAR 1.5 cipher
  (`-15 -p`). It does not decrypt the RAR 2.0 cipher (unpack versions 20
  to 26). These files show `SKIP`.
- A RAR 5.0 archive has a password check value, so rarkit knows at once
  that a password is wrong. A RAR 4.x archive has no check value. A
  wrong password then shows as bad data, and rarkit reports it as
  exit code 11. An empty file in a RAR 4.x archive gives no error with
  a wrong password, because there is no data to check.
- A password has at most 127 characters.
- RAR 4.x stores times in MS-DOS format: local time, 2-second steps,
  1980 to 2107.
- RAR 4.x names: rarkit uses the Unicode name if the archive has one.
  Names from a Unix host that are valid UTF-8 are read as UTF-8. Other
  names are read as code page 437.
- The output archive must be a seekable file (not a pipe), because
  rarkit writes each file header again after it reads the file.
