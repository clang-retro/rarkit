# Using rarkit

## Commands

| Command | Action |
|---------|--------|
| `rarkit a [-b] archive.rar path...` | Make a new archive. Directories are added with their contents. |
| `rarkit l archive.rar` | List the files. Times are UTC. |
| `rarkit t archive.rar` | Read each file and compare its checksum. |
| `rarkit x [-y] archive.rar [dir]` | Extract the files into `dir` (default: the current directory). |

Options:

- `-b`: store a BLAKE2sp checksum for each file. Without `-b`, rarkit
  stores a CRC32 checksum.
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

- Files are stored without compression.
- A file that is compressed in the archive shows `SKIP`.
- RAR 4.x archives, archives with encrypted headers, encrypted files and
  multivolume archives are not supported.
- The output archive must be a seekable file (not a pipe), because
  rarkit writes each file header again after it reads the file.
