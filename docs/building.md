# Building

## Requirements

- A C99 compiler (Clang, GCC or MSVC).
- CMake 3.13 or later.

## Steps

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

The `roundtrip` test also uses bsdtar, 7z and unrar if they are in
`PATH`. The test does not fail if they are not installed.
