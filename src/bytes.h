/*
 * rarkit - little-endian and vint encoding helpers (internal).
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_BYTES_H
#define RARKIT_BYTES_H

#include <stddef.h>
#include <stdint.h>

/* Maximum vint length for a 64-bit value: ceil(64 / 7). */
#define RK_VINT_MAX 10

/* A read cursor over a header in memory. Reads past the end set err. */
typedef struct rk_cur {
    const uint8_t *p;
    const uint8_t *end;
    int            err;
} rk_cur;

/* A growing output buffer for one header. Allocation failure sets err. */
typedef struct rk_out {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    int      err;
} rk_out;

/*
 * Decode a vint from a byte array.
 *   p     - the bytes.
 *   avail - the number of bytes that can be read.
 *   value - receives the value.
 * Returns the number of bytes used, or 0 if the vint is not complete
 * or is longer than RK_VINT_MAX.
 */
size_t rk_vint_decode(const uint8_t *p, size_t avail, uint64_t *value);

/*
 * Encode a vint.
 *   out   - receives up to RK_VINT_MAX bytes.
 *   value - the value.
 * Returns the number of bytes written.
 */
size_t rk_vint_encode(uint8_t *out, uint64_t value);

/* Return the encoded length of a vint. */
size_t rk_vint_len(uint64_t value);

/* Read a vint, a fixed-size value, or a byte run from a cursor. */
uint64_t rk_get_vint(rk_cur *c);
uint32_t rk_get_u32(rk_cur *c);
uint64_t rk_get_u64(rk_cur *c);
uint8_t  rk_get_u8(rk_cur *c);
const uint8_t *rk_get_bytes(rk_cur *c, size_t n);

/* Append to an output buffer. */
void rk_put_vint(rk_out *o, uint64_t v);

/*
 * Append a vint of at least width bytes. Extra bytes are zero groups
 * with the continuation bit, so readers get the same value.
 *   o     - the output buffer.
 *   v     - the value.
 *   width - the smallest number of bytes, 1 to RK_VINT_MAX.
 */
void rk_put_vint_width(rk_out *o, uint64_t v, size_t width);
void rk_put_u8(rk_out *o, uint8_t v);
void rk_put_u32(rk_out *o, uint32_t v);
void rk_put_u64(rk_out *o, uint64_t v);
void rk_put_bytes(rk_out *o, const void *p, size_t n);
void rk_out_free(rk_out *o);

/* Write a little-endian 32-bit value to a byte array. */
void rk_store_le32(uint8_t *p, uint32_t v);

#endif
