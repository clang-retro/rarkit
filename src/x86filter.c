/*
 * rarkit - x86 call and jump filter for encoders. See x86filter.h.
 *
 * The filter rule (a 16 MB address space, and which addresses change)
 * is the rule of the RAR decoders: source A, see docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "x86filter.h"

#define X86_SPACE 0x1000000u   /* addresses are taken modulo 16 MB */

#include <string.h>

#define SET_BITS 16
#define SET_SIZE (1u << SET_BITS)

/* A set of 32-bit values with open addressing. */
typedef struct vset {
    uint32_t *key;
    uint8_t  *used;
    size_t    count;
} vset;

/*
 * Add a value to a set.
 * Returns nonzero if the value was in the set already. A full set
 * (3/4 used) takes no more values.
 */
static int vset_add(vset *s, uint32_t v)
{
    uint32_t h = (v * 2654435761u) >> (32 - SET_BITS);
    while (s->used[h]) {
        if (s->key[h] == v)
            return 1;
        h = (h + 1) & (SET_SIZE - 1);
    }
    if (s->count < SET_SIZE / 4 * 3) {
        s->used[h] = 1;
        s->key[h] = v;
        s->count++;
    }
    return 0;
}

int rk_x86_useful(const uint8_t *buf, size_t len, uint32_t file_offset,
                  void *scratch)
{
    uint8_t *mem = (uint8_t *)scratch;
    vset abs_set, rel_set;
    size_t i = 0, abs_rep = 0, rel_rep = 0;

    abs_set.key = (uint32_t *)mem;
    rel_set.key = (uint32_t *)(mem + SET_SIZE * 4);
    abs_set.used = mem + SET_SIZE * 8;
    rel_set.used = mem + SET_SIZE * 9;
    abs_set.count = rel_set.count = 0;
    memset(abs_set.used, 0, 2 * SET_SIZE);

    while (i + 4 < len) {
        uint8_t op = buf[i++];
        if (op == 0xE8 || op == 0xE9) {
            if (buf[i + 3] == 0x00 || buf[i + 3] == 0xFF) {
                uint32_t rel = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8) |
                               ((uint32_t)buf[i + 2] << 16) |
                               ((uint32_t)buf[i + 3] << 24);
                abs_rep += (size_t)vset_add(&abs_set,
                                            rel + (uint32_t)(i + file_offset));
                rel_rep += (size_t)vset_add(&rel_set, rel);
            }
            i += 4;
        }
    }
    /* Measured on programs: see docs/design.md. */
    return abs_rep >= 16 && abs_rep > 2 * rel_rep;
}

void rk_x86_encode(uint8_t *buf, size_t len, uint32_t file_offset)
{
    size_t i = 0;

    /* The scan is the same as the decoder's: it skips 4 bytes after each
       E8 or E9, so both see the same instructions. */
    while (i + 4 < len) {
        uint8_t op = buf[i++];
        if (op == 0xE8 || op == 0xE9) {
            uint32_t offset = (uint32_t)((i + file_offset) % X86_SPACE);
            uint32_t rel = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8) |
                           ((uint32_t)buf[i + 2] << 16) |
                           ((uint32_t)buf[i + 3] << 24);
            uint32_t addr = rel;

            /*
             * Relative addresses from -offset to X86_SPACE - offset become
             * offset + rel (0 to X86_SPACE). Addresses from
             * X86_SPACE - offset to X86_SPACE become negative. The decoder
             * changes only these two ranges back, so other values stay.
             */
            if (rel + offset < X86_SPACE)          /* -offset <= rel < SPACE - offset */
                addr = rel + offset;
            else if (rel < X86_SPACE)              /* SPACE - offset <= rel < SPACE */
                addr = rel - X86_SPACE;
            buf[i] = (uint8_t)addr;
            buf[i + 1] = (uint8_t)(addr >> 8);
            buf[i + 2] = (uint8_t)(addr >> 16);
            buf[i + 3] = (uint8_t)(addr >> 24);
            i += 4;
        }
    }
}
