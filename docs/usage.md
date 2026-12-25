# Using rarkit

## Commands

| Command | Action |
|---------|--------|
| `rarkit a [-4] [-b] archive.rar path...` | Make a new archive. Directories are added with their contents. |
| `rarkit l archive.rar` | List the files. Times are UTC. |
| `rarkit t archive.rar` | Read each file and compare its checksum. |
| `rarkit x [-y] archive.rar [dir]` | Extract the files into `dir` (default: the current directory). |

The `l`, `t` and `x` commands find the format of the archive (RAR 1.5
to 4.x, or RAR 5.0) from its signature.

Options:

- `-4`: write the RAR 1.5 to 4.x format. Without `-4`, rarkit writes the
  RAR 5.0 format. Use `-4` for old tools, for example unrar 2.x on MS-DOS.
- `-b`: store a BLAKE2sp checksum for each file. Without `-b`, rarkit
  stores a CRC32 checksum. The RAR 4.x format can only store CRC32.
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

## Names

Names in the archive use `/` between directories. rarkit removes drive
letters, leading `/`, `.` and `..` from names when it adds files.

When it extracts, rarkit does not write a file if its name:

- starts with `/`,
- contains a `..` part or an empty part,
- contains `\` or `:` (Windows only).

rarkit does not extract links. It shows `SKIP` for each link.

## Limits

- rarkit stores files without compression when it makes an archive.
- rarkit extracts files that RAR 2.9 and later compressed (unpack
  versions 29, 36 and 50). `l` shows the version, for example `m3 v29`.
  A file that RAR 1.5 to 2.x compressed (`v15`, `v20`, `v26`) shows
  `SKIP`.
- RAR 3.x can attach a small program (a filter) to compressed data.
  rarkit knows the six standard filters that RAR uses. A file with a
  different filter shows `SKIP`.
- PPM compression in RAR 3.x uses up to 256 MB of memory, as the
  archive specifies.
- In a solid archive, each file needs the files before it. rarkit
  decodes skipped files without output, so `x` and `t` are as slow as a
  full extract.
- Links show `SKIP`.
- Archives with encrypted headers, encrypted files, multivolume
  archives and RAR 1.3 (and earlier) archives are not supported.
- RAR 4.x stores times in MS-DOS format: local time, 2-second steps,
  1980 to 2107.
- RAR 4.x names: rarkit uses the Unicode name if the archive has one.
  Names from a Unix host that are valid UTF-8 are read as UTF-8. Other
  names are read as code page 437.
- The output archive must be a seekable file (not a pipe), because
  rarkit writes each file header again after it reads the file.
