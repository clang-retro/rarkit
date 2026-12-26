/*
 * rarkit - x86 call and jump filter for encoders (internal).
 *
 * x86 CALL (E8) and JMP (E9) instructions hold a 32-bit address relative
 * to the next instruction. The same target gives a different relative
 * address at each call site. The filter changes each relative address
 * to an absolute one, so repeated calls to one target become repeated
 * bytes, which compress better. The decoders undo the change (see
 * apply_filter in codec_rar5.c).
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_X86FILTER_H
#define RARKIT_X86FILTER_H

#include <stddef.h>
#include <stdint.h>

/* Size of the scratch memory for rk_x86_useful, in bytes. */
#define RK_X86_SCRATCH (2u * 65536u * 5u)

/*
 * Tell if the filter makes a range compress better.
 *
 * The filter helps when many calls go to the same targets: then the
 * absolute addresses repeat. Some code (for example Go programs, and
 * data that only looks like code) has calls whose relative addresses
 * repeat more than the absolute ones; the filter makes those worse. The
 * test counts both kinds of repeats for the calls with near targets.
 *   buf         - the range of the file.
 *   len         - its length.
 *   file_offset - the position of buf[0] in the file.
 *   scratch     - RK_X86_SCRATCH bytes of memory.
 * Returns nonzero if the filter should be used.
 */
int rk_x86_useful(const uint8_t *buf, size_t len, uint32_t file_offset,
                  void *scratch);

/*
 * Change relative addresses to absolute ones, in place. This is the
 * reverse of the decoder's E8E9 filter for the same range.
 *   buf         - the range of the file.
 *   len         - its length.
 *   file_offset - the position of buf[0] in the file.
 */
void rk_x86_encode(uint8_t *buf, size_t len, uint32_t file_offset);

#endif
