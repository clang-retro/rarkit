# rarkit

rarkit is a small, MIT-licensed archiver for the RAR 5.0 archive format.
It is written in portable C, so it can run on old and new systems.

## What it does

- Makes RAR 5.0 archives that unrar, 7-Zip and bsdtar can open.
- Lists, tests and extracts RAR 5.0 archives that use stored (not
  compressed) files.
- Checks each file with CRC32 or BLAKE2sp.

## What it does not do yet

- It does not compress files, and it cannot extract compressed files.
  The RAR compression method has no public description, and its license
  does not let us copy it. See [docs/clean-room.md](docs/clean-room.md).
- It does not read RAR 4.x archives, encrypted archives or multivolume
  archives.

## Quick start

```sh
cmake -S . -B build && cmake --build build
build/rarkit a backup.rar my-folder
build/rarkit x backup.rar restore-here
```

More information is in the [docs](docs/) folder.

rarkit is not made by or connected to win.rar GmbH. RAR and WinRAR are
trademarks of their owners.
