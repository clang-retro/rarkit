# rarkit

rarkit is a small, MIT-licensed archiver for RAR archives: the RAR 1.5 to
4.x format and the RAR 5.0 format. It is written in portable C, so it can
run on old and new systems.

## What it does

- Makes compressed RAR 5.0 and RAR 4.x archives, with five levels from
  fastest to smallest, and solid archives for many similar files. In RAR
  5.0 archives, programs get the x86 filter, which makes them smaller.
  7-Zip and bsdtar open them.
- Makes compressed archives for old RAR versions: the RAR 2.0 and RAR 1.5
  compression, for RAR 2.x and RAR 1.5 readers. 7-Zip opens them.
- Makes RAR 5.0 and RAR 4.x archives with stored files that unrar, 7-Zip
  and bsdtar can open.
- Lists, tests and extracts RAR 1.3 to 5.0 archives with stored files.
- Extracts compressed files of each RAR compression version (1.5, 2.0,
  2.9 and 5.0), also from solid archives.
- Checks each file with CRC32 or BLAKE2sp.
- Encrypts and decrypts archives with a password (AES), also with
  encrypted file names. 7-Zip opens them. It also reads and writes the
  older, weak RAR 1.5 cipher and reads the RAR 1.3 cipher.
- Makes and reads multivolume archives (an archive in parts of a fixed
  size). 7-Zip and unrar open them.

## What it does not do yet

- It does not decrypt files from RAR 2.x (the RAR 2.0 cipher).
- It does not write RAR 1.3 archives.

## Quick start

```sh
cmake -S . -B build && cmake --build build
build/rarkit a backup.rar my-folder
build/rarkit x backup.rar restore-here
```

More information is in the [docs](docs/) folder.

rarkit is not made by or connected to win.rar GmbH. RAR and WinRAR are
trademarks of their owners.
