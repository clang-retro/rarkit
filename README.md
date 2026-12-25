# rarkit

rarkit is a small, MIT-licensed archiver for RAR archives: the RAR 1.5 to
4.x format and the RAR 5.0 format. It is written in portable C, so it can
run on old and new systems.

## What it does

- Makes RAR 5.0 and RAR 4.x archives that unrar, 7-Zip and bsdtar can
  open.
- Lists, tests and extracts RAR 1.5 to 5.0 archives with stored files.
- Extracts compressed RAR 3.x, 4.x and 5.0 archives, also solid
  archives.
- Checks each file with CRC32 or BLAKE2sp.

## What it does not do yet

- It does not compress files. It cannot extract files that RAR 1.5 to
  2.x compressed yet; that work is in progress. See
  [docs/clean-room.md](docs/clean-room.md).
- It does not read encrypted archives, multivolume archives or archives
  from RAR 1.3 and earlier.

## Quick start

```sh
cmake -S . -B build && cmake --build build
build/rarkit a backup.rar my-folder
build/rarkit x backup.rar restore-here
```

More information is in the [docs](docs/) folder.

rarkit is not made by or connected to win.rar GmbH. RAR and WinRAR are
trademarks of their owners.
