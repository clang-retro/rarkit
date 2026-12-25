/*
 * rarkit - bit input and canonical Huffman decoding (internal).
 *
 * The RAR 2.9 and RAR 5.0 decoders read bits from the most significant
 * bit of each byte, and both use canonical Huffman codes of at most 15
 * bits. This header holds the one copy of that code. The functions are
 * static inline because they are in the inner decode loops.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_LZBITS_H
#define RARKIT_LZBITS_H

#include "codec.h"

#include <stdint.h>
#include <string.h>

#define MAX_BITS      15     /* longest Huffman code */
#define QUICK_BITS    10     /* codes up to this length use one table read */
#define HUFF_MAX_SYMS 306    /* largest alphabet (RAR 5.0 main table) */
#define IN_BUF_SIZE   16384u /* small enough for 16-bit hosts */
#define IN_PAD        32u    /* zero bytes after the input data */

/* ---------------------------------------------------------- bit input */

/*
 * Bit input. Bits are read from the most significant bit of each byte.
 * The buffer holds a window of the packed data; base is the packed
 * position of buf[0].
 */
typedef struct bitin {
    rk_read_fn in;
    void      *in_ctx;
    uint8_t   *buf;
    size_t     len;      /* valid bytes in buf */
    size_t     pos;      /* bit position in buf */
    uint64_t   base;     /* packed position of buf[0] */
    int        eof;
    int        err;
} bitin;

/*
 * Make sure that at least need bytes after the current byte are in the
 * buffer, or that the input has ended. Bytes after the end read as zero.
 */
static inline void bi_fill(bitin *b, size_t need)
{
    size_t byte = b->pos >> 3;
    if (b->len - byte >= need || b->eof)
        return;
    memmove(b->buf, b->buf + byte, b->len - byte);
    b->len -= byte;
    b->base += byte;
    b->pos &= 7;
    while (b->len < IN_BUF_SIZE && !b->eof) {
        long got = b->in(b->in_ctx, b->buf + b->len, IN_BUF_SIZE - b->len);
        if (got < 0)
            b->err = 1;
        if (got <= 0)
            b->eof = 1;
        else
            b->len += (size_t)got;
    }
    memset(b->buf + b->len, 0, IN_PAD);
}

/* Return the packed bit position. */
static inline uint64_t bi_tell(const bitin *b)
{
    return b->base * 8 + b->pos;
}

/* Move to a packed byte position at or after the current position. */
static inline void bi_seek_byte(bitin *b, uint64_t byte)
{
    uint64_t cur = bi_tell(b);
    uint64_t skip = byte * 8 - cur;
    while (skip > 0) {
        size_t avail = (b->len * 8) - b->pos;
        size_t n = skip < avail ? (size_t)skip : avail;
        b->pos += n;
        skip -= n;
        if (skip > 0) {
            if (b->eof) {
                b->err = 1;
                return;
            }
            bi_fill(b, IN_BUF_SIZE);
        }
    }
}

/* Return the next 16 bits without using them. */
static inline unsigned bi_peek16(const bitin *b)
{
    const uint8_t *p = b->buf + (b->pos >> 3);
    uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    return (unsigned)((v >> (8 - (b->pos & 7))) & 0xFFFF);
}

/* Read n bits, 0 to 16. */
static inline unsigned bi_get(bitin *b, unsigned n)
{
    unsigned v;
    if (n == 0)
        return 0;
    v = bi_peek16(b) >> (16 - n);
    b->pos += n;
    return v;
}

/* Read n bits, 0 to 32. */
static inline uint32_t bi_get32(bitin *b, unsigned n)
{
    uint32_t v = 0;
    while (n > 16) {
        v = (v << 16) | bi_get(b, 16);
        n -= 16;
    }
    return (v << n) | bi_get(b, n);
}

/* ------------------------------------------------------------ Huffman */

/* A canonical Huffman decoder. */
typedef struct huff {
    uint16_t quick[1u << QUICK_BITS];   /* symbol << 4 | length, or 0 */
    uint32_t first[MAX_BITS + 1];       /* first code of each length */
    uint16_t count[MAX_BITS + 1];       /* codes of each length */
    uint16_t offset[MAX_BITS + 1];      /* index of the first symbol */
    uint16_t syms[HUFF_MAX_SYMS];       /* symbols by length, then value */
} huff;

/*
 * Build a decoder from code lengths. Codes are given in order of length,
 * then in order of symbol value.
 *   h    - receives the decoder.
 *   lens - the code length of each symbol, 0 if not used.
 *   n    - the number of symbols.
 */
static inline void huff_build(huff *h, const uint8_t *lens, unsigned n)
{
    uint32_t code = 0;
    unsigned len, sym, k = 0;

    memset(h->count, 0, sizeof h->count);
    memset(h->quick, 0, sizeof h->quick);
    for (sym = 0; sym < n; sym++)
        h->count[lens[sym]]++;
    h->count[0] = 0;

    for (len = 1; len <= MAX_BITS; len++) {
        code = (code + h->count[len - 1]) << 1;
        h->first[len] = code;
        h->offset[len] = (uint16_t)k;
        for (sym = 0; sym < n; sym++)
            if (lens[sym] == len)
                h->syms[k++] = (uint16_t)sym;
    }

    /* Short codes go in the quick table: each code fills a range. */
    for (len = 1; len <= QUICK_BITS; len++) {
        unsigned i;
        for (i = 0; i < h->count[len]; i++) {
            uint32_t c = h->first[len] + i;
            unsigned shift = QUICK_BITS - len;
            uint32_t j, lo = c << shift, hi = (c + 1) << shift;
            if (hi > (1u << QUICK_BITS))
                break;   /* over-full code: the rest cannot be decoded */
            for (j = lo; j < hi; j++)
                h->quick[j] = (uint16_t)((h->syms[h->offset[len] + i] << 4) | len);
        }
    }
}

/* Decode one symbol. Returns -1 for a code that is not in the table. */
static inline int huff_decode(bitin *b, const huff *h)
{
    unsigned v = bi_peek16(b) >> 1;   /* 15 bits */
    unsigned q = h->quick[v >> (MAX_BITS - QUICK_BITS)];
    unsigned len;

    if (q) {
        b->pos += q & 15;
        return (int)(q >> 4);
    }
    for (len = QUICK_BITS + 1; len <= MAX_BITS; len++) {
        uint32_t c = v >> (MAX_BITS - len);
        if (c >= h->first[len] && c - h->first[len] < h->count[len]) {
            b->pos += len;
            return h->syms[h->offset[len] + (c - h->first[len])];
        }
    }
    return -1;
}

/*
 * Start bit input on a packed data area.
 *   b      - the bit input. b->buf must have IN_BUF_SIZE + IN_PAD bytes.
 *   in     - gives the packed bytes.
 *   in_ctx - context for in.
 */
static inline void bi_init(bitin *b, rk_read_fn in, void *in_ctx)
{
    uint8_t *buf = b->buf;
    memset(b, 0, sizeof *b);
    b->buf = buf;
    b->in = in;
    b->in_ctx = in_ctx;
    bi_fill(b, IN_BUF_SIZE);
}

/* Return nonzero if the bit position is past the end of the input. */
static inline int bi_past_end(const bitin *b)
{
    return b->eof && (b->pos >> 3) > b->len;
}

/* ------------------------------------------------------------- window */

/*
 * An LZ window: a ring buffer of the last unpacked bytes. Positions are
 * stream positions (bytes from the start of the stream); the buffer
 * index is the position modulo the size.
 */
typedef struct lzwin {
    uint8_t  *buf;
    size_t    size;      /* power of 2 */
    uint64_t  pos;       /* bytes decoded */
    uint64_t  written;   /* bytes given to the sink */
} lzwin;

/* Add one byte to the window. */
static inline void lzw_put(lzwin *w, uint8_t c)
{
    w->buf[w->pos & (w->size - 1)] = c;
    w->pos++;
}

/*
 * Copy a match. The source can overlap the destination, so the copy is
 * byte by byte.
 *   w    - the window.
 *   dist - distance back from the current position, 1 or more.
 *   len  - number of bytes.
 */
static inline void lzw_copy(lzwin *w, uint64_t dist, unsigned len)
{
    size_t mask = w->size - 1;
    while (len--) {
        w->buf[w->pos & mask] = w->buf[(w->pos - dist) & mask];
        w->pos++;
    }
}

/*
 * Copy window bytes out, across the end of the ring if necessary.
 *   w   - the window.
 *   pos - stream position of the first byte.
 *   dst - receives len bytes.
 */
static inline void lzw_read(const lzwin *w, uint64_t pos, uint8_t *dst,
                            size_t len)
{
    size_t at = (size_t)(pos & (w->size - 1));
    size_t first = w->size - at;
    if (first > len)
        first = len;
    memcpy(dst, w->buf + at, first);
    memcpy(dst + first, w->buf, len - first);
}

/*
 * Give window bytes from w->written up to limit to a sink.
 *   w       - the window.
 *   limit   - stream position to stop at.
 *   out     - the sink.
 *   out_ctx - context for out.
 * Returns RK_OK or RK_E_IO.
 */
static inline rk_status lzw_emit(lzwin *w, uint64_t limit, rk_sink_fn out,
                                 void *out_ctx)
{
    size_t mask = w->size - 1;
    while (w->written < limit) {
        size_t at = (size_t)(w->written & mask);
        uint64_t n = w->size - at;
        if (n > limit - w->written)
            n = limit - w->written;
        if (out(out_ctx, w->buf + at, (size_t)n))
            return RK_E_IO;
        w->written += n;
    }
    return RK_OK;
}

#endif
