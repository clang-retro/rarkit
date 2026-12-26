# Test archives

RAR made these archives. rarkit uses them to test its readers and codecs
against archives from the wild. Some archives are damaged on purpose;
rarkit must reject them without a fault. Each folder has the license of
its source.

| Folder | Source | License |
|--------|--------|---------|
| `libarchive` | <https://github.com/libarchive/libarchive>, `libarchive/test/*.rar.uu`, decoded from uuencode without other changes | `libarchive/LICENSE.libarchive` (BSD 2-clause) |
| `rarfile` | <https://github.com/markokr/rarfile>, `test/files/*.rar`, without changes | `rarfile/LICENSE.rarfile` (ISC) |

These files are not included:

- Archives that contain a GPL program (`test_read_format_rar5_arm.rar`,
  the libarchive `rar5_multiarchive_solid` set), or programs whose
  license is not clear (the `rar5_multiarchive` set).
- Self-extracting archives (`test_read_format_rar5_sfx.exe`,
  `rar3-seektest.sfx`), because they contain the RAR self-extracting
  module, which the RAR license does not let us copy.

`expect.txt` gives the expected exit code of `rarkit t` for each file
(see `docs/usage.md`).
