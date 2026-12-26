cmake_minimum_required(VERSION 3.13)
project(rarkit VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()
if(UNIX)
  add_compile_definitions(_FILE_OFFSET_BITS=64 _POSIX_C_SOURCE=200809L)
endif()

# Library: the archive format, the checksums and the codecs.
add_library(rarkit
  src/bytes.c
  src/checksum.c
  src/codec.c
  src/codec_rar5.c
  src/codec_rar3.c
  src/codec_rar2.c
  src/codec_rar15.c
  src/crypto.c
  src/lzpack.c
  src/lzenc.c
  src/oldcrypt.c
  src/pack_rar15.c
  src/pack_rar2.c
  src/rar15_model.c
  src/pack_rar3.c
  src/pack_rar5.c
  src/x86filter.c
  src/ppmd_h.c
  src/rar4.c
  src/rarcrypt.c
  src/rar5.c
  src/reader.c
  src/writer.c)
target_include_directories(rarkit PUBLIC include)

# Command.
add_executable(rarkit-cli cli/rarkit.c cli/platform.c)
set_target_properties(rarkit-cli PROPERTIES OUTPUT_NAME rarkit)
target_link_libraries(rarkit-cli PRIVATE rarkit)

# Tests.
include(CTest)
if(BUILD_TESTING)
  add_executable(test_units tests/test_units.c)
  target_link_libraries(test_units PRIVATE rarkit)
  add_test(NAME units COMMAND test_units)

  find_program(SH_PROGRAM sh)
  if(SH_PROGRAM)
    add_test(NAME roundtrip
      COMMAND ${SH_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/tests/roundtrip.sh
              $<TARGET_FILE:rarkit-cli> ${CMAKE_CURRENT_BINARY_DIR}/roundtrip)

    add_test(NAME corpus
      COMMAND ${SH_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus.sh
              $<TARGET_FILE:rarkit-cli>)

    add_executable(make_unsafe tests/make_unsafe.c)
    target_link_libraries(make_unsafe PRIVATE rarkit)
    add_test(NAME unsafe-names
      COMMAND ${SH_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/tests/unsafe.sh
              $<TARGET_FILE:rarkit-cli> $<TARGET_FILE:make_unsafe>
              ${CMAKE_CURRENT_BINARY_DIR}/unsafe)

    add_executable(make_rar13 tests/make_rar13.c)
    target_link_libraries(make_rar13 PRIVATE rarkit)
    add_test(NAME rar13
      COMMAND ${SH_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/tests/rar13.sh
              $<TARGET_FILE:rarkit-cli> $<TARGET_FILE:make_rar13>
              ${CMAKE_CURRENT_BINARY_DIR}/rar13)
  endif()
endif()

install(TARGETS rarkit-cli rarkit)
install(DIRECTORY include/ DESTINATION include)
