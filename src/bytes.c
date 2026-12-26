/*
 * rarkit - little-endian and vint encoding helpers.
 *
 * vint: 7 data bits per byte, low bits first. Bit 7 set means another
 * byte follows (RAR 5.0 technote, "Data types").
 *
 * SPDX-License-Identifier: MIT
 */
#include "bytes.h"

#include <stdlib.h>
#include <string.h>

size_t rk_vint_decode(const uint8_t *p, size_t avail, uint64_t *value)
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < avail && i < RK_VINT_MAX; i++) {
        v |= (uint64_t)(p[i] & 0x7F) << (7 * i);
        if (!(p[i] & 0x80)) {
            *value = v;
            return i + 1;
        }
    }
    return 0;
}

size_t rk_vint_encode(uint8_t *out, uint64_t value)
{
    size_t n = 0;
    do {
        uint8_t b = (uint8_t)(value & 0x7F);
        value >>= 7;
        out[n++] = value ? (uint8_t)(b | 0x80) : b;
    } while (value);
    return n;
}

size_t rk_vint_len(uint64_t value)
{
    size_t n = 1;
    while (value >>= 7)
        n++;
    return n;
}

uint64_t rk_get_vint(rk_cur *c)
{
    uint64_t v = 0;
    size_t n;
    if (c->err)
        return 0;
    n = rk_vint_decode(c->p, (size_t)(c->end - c->p), &v);
    if (n == 0) {
        c->err = 1;
        return 0;
    }
    c->p += n;
    return v;
}

const uint8_t *rk_get_bytes(rk_cur *c, size_t n)
{
    const uint8_t *p = c->p;
    if (c->err || (size_t)(c->end - c->p) < n) {
        c->err = 1;
        return NULL;
    }
    c->p += n;
    return p;
}

uint8_t rk_get_u8(rk_cur *c)
{
    const uint8_t *p = rk_get_bytes(c, 1);
    return p ? p[0] : 0;
}

uint32_t rk_get_u32(rk_cur *c)
{
    const uint8_t *p = rk_get_bytes(c, 4);
    if (!p)
        return 0;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t rk_get_u64(rk_cur *c)
{
    uint64_t lo = rk_get_u32(c);
    uint64_t hi = rk_get_u32(c);
    return lo | (hi << 32);
}

/* Make room for n more bytes. Returns 0 on success. */
static int out_reserve(rk_out *o, size_t n)
{
    size_t cap;
    uint8_t *d;
    if (o->err)
        return -1;
    if (o->len + n <= o->cap)
        return 0;
    cap = o->cap ? o->cap : 256;
    while (cap < o->len + n)
        cap *= 2;
    d = (uint8_t *)realloc(o->data, cap);
    if (!d) {
        o->err = 1;
        return -1;
    }
    o->data = d;
    o->cap = cap;
    return 0;
}

void rk_put_bytes(rk_out *o, const void *p, size_t n)
{
    if (n == 0 || out_reserve(o, n))
        return;
    memcpy(o->data + o->len, p, n);
    o->len += n;
}

void rk_put_vint(rk_out *o, uint64_t v)
{
    uint8_t b[RK_VINT_MAX];
    rk_put_bytes(o, b, rk_vint_encode(b, v));
}

void rk_put_vint_width(rk_out *o, uint64_t v, size_t width)
{
    uint8_t b[RK_VINT_MAX];
    size_t n = rk_vint_encode(b, v);
    if (width > RK_VINT_MAX)
        width = RK_VINT_MAX;
    while (n < width) {
        b[n - 1] |= 0x80;   /* the last byte continues */
        b[n++] = 0;
    }
    rk_put_bytes(o, b, n);
}

void rk_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void rk_put_u8(rk_out *o, uint8_t v)
{
    rk_put_bytes(o, &v, 1);
}

void rk_put_u32(rk_out *o, uint32_t v)
{
    uint8_t b[4];
    rk_store_le32(b, v);
    rk_put_bytes(o, b, 4);
}

void rk_put_u64(rk_out *o, uint64_t v)
{
    rk_put_u32(o, (uint32_t)v);
    rk_put_u32(o, (uint32_t)(v >> 32));
}

void rk_out_free(rk_out *o)
{
    free(o->data);
    o->data = NULL;
    o->len = o->cap = 0;
}
