# Test archives

These archives come from the libarchive test data
(<https://github.com/libarchive/libarchive>, `libarchive/test/*.rar.uu`).
They were decoded from uuencode without other changes. The libarchive
license is in `LICENSE.libarchive`.

RAR made these archives. rarkit uses them to test its readers and codecs
against archives from the wild. Some archives are damaged on purpose;
rarkit must reject them without a fault.

These files are not included:

- Archives that contain a GPL program (`test_read_format_rar5_arm.rar`,
  the `multiarchive` sets).
- `test_read_format_rar5_sfx.exe`, because it contains the RAR
  self-extracting module, which the RAR license does not let us copy.

`expect.txt` gives the expected exit code of `rarkit t` for each file
(see `docs/usage.md`).
