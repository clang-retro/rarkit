/*
 * rarkit - RAR 5.0 compression (algorithm version 0).
 *
 * This format module writes the stream that codec_rar5.c reads. It was
 * written from the AI assistant's own knowledge of the format, not
 * clean-room: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md.
 *
 * The shared engine (lzenc.c) selects the tokens and divides them into
 * blocks. This module gives the RAR 5.0 symbols and prices, writes each
 * block with its header and tables, and applies the x86 filter to
 * ranges of program code. See docs/design.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzenc.h"
#include "x86filter.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- limits */

#define NC            306   /* literals, filter, repeats and length slots */
#define DC            64    /* distance slots, algorithm version 0 */
#define LDC           16    /* low distance bits */
#define RC            44    /* length slots for repeated distances */

#define MAX_LEN       4097u      /* longest length that a slot can give */

/* Offsets of the four tables. */
#define T_MAIN 0
#define T_DIST NC
#define T_LOW  (NC + DC)
#define T_REP  (NC + DC + LDC)

/* Main table symbols. */
#define SYM_FILTER      256      /* a filter range follows */
#define SYM_REPEAT_LAST 257      /* last distance and last length */
#define SYM_REP0        258      /* 258 to 261: one of the last distances */
#define SYM_MATCH0      262      /* 262 and up: length slots */

#define FILTER_E8E9     2        /* filter type: x86 CALL and JMP */
#define XQ_MAX          64       /* filter ranges read but not yet coded */

/* ------------------------------------------------------- x86 source */

/* A filter range: its start in the file and its length. */
typedef struct xrange {
    uint64_t start;
    uint32_t len;
} xrange;

/*
 * A source that applies the x86 filter. It reads the file in ranges.
 * A range that looks like x86 code is filtered, and goes in a queue
 * until the encoder writes its filter symbol.
 */
typedef struct xsrc {
    rk_source_fn in;
    void        *in_ctx;
    uint64_t     remain;     /* file bytes not yet read */
    uint8_t     *buf;        /* the current range */
    void        *scratch;    /* memory for rk_x86_useful */
    size_t       size;       /* the range size */
    size_t       len, pos;   /* bytes in buf, bytes given out */
    uint64_t     offset;     /* file position of buf[0] */
    xrange       q[XQ_MAX];  /* filtered ranges, oldest first */
    unsigned     qhead, qcount;
} xsrc;

/* ------------------------------------------------------ format: slots */

/* Return the length that the decoder adds for a far distance. */
static unsigned length_bonus(uint32_t dist)
{
    return (dist > 0x100) + (dist > 0x2000) + (dist > 0x40000);
}

/* Shortest new match: 2, and 1 more for each step of the bonus. */
static unsigned r5_min_len(uint32_t dist)
{
    return 2 + length_bonus(dist);
}

/* Each bonus has its own length prices. */
static unsigned r5_dist_class(uint32_t dist)
{
    return length_bonus(dist);
}

/*
 * Set code lengths for the first block, before any tables are known:
 * about 8 bits for a literal, and more bits for longer and farther
 * matches.
 */
static void r5_default_lens(uint8_t *lens)
{
    unsigned i;
    for (i = 0; i < 256; i++)
        lens[T_MAIN + i] = 8;
    for (i = 256; i < NC; i++)
        lens[T_MAIN + i] = (uint8_t)(i < SYM_MATCH0 ? 6 : 6 + (i - SYM_MATCH0) / 8);
    for (i = 0; i < DC; i++)
        lens[T_DIST + i] = (uint8_t)(i < 16 ? 5 : 5 + (i - 16) / 12);
    for (i = 0; i < LDC; i++)
        lens[T_LOW + i] = 4;
    for (i = 0; i < RC; i++)
        lens[T_REP + i] = (uint8_t)(3 + i / 6);
}

/* Fill the length price tables of the engine from the symbol prices. */
static void r5_class_prices(lzenc *e)
{
    uint32_t *mp = e->match_price;
    unsigned l, c, nb, ex;

    for (l = 2; l <= MAX_LEN; l++) {
        unsigned slot = lz_len_slot(l - 2, &nb, &ex);
        e->rep_len_price[l] = e->price[T_REP + slot] + nb;
    }
    for (c = 0; c < 4; c++, mp += MAX_LEN + 1)
        for (l = 2 + c; l <= MAX_LEN; l++) {
            unsigned slot = lz_len_slot(l - 2 - c, &nb, &ex);
            mp[l] = e->price[T_MAIN + SYM_MATCH0 + slot] + nb;
        }
}

/* Return the bits of a distance. */
static unsigned r5_dist_price(const lzenc *e, uint32_t dist)
{
    unsigned nb;
    uint32_t ex;
    unsigned slot = lz_dist_slot(dist, &nb, &ex);
    unsigned bits = e->price[T_DIST + slot];
    if (nb >= 4)
        return bits + (nb - 4) + e->price[T_LOW + (ex & 15)];
    return bits + nb;
}

/* Add the symbol counts of tokens. */
static void r5_count(const lztoken *tok, size_t n, uint32_t *freq)
{
    size_t k;
    for (k = 0; k < n; k++) {
        const lztoken *tk = &tok[k];
        unsigned nb, ex;
        uint32_t dex;
        switch (tk->kind) {
        case TOK_LIT:
            freq[T_MAIN + tk->val]++;
            break;
        case TOK_LAST:
            freq[T_MAIN + SYM_REPEAT_LAST]++;
            break;
        case TOK_FILTER:
            freq[T_MAIN + SYM_FILTER]++;
            break;
        case TOK_REP:
            freq[T_MAIN + SYM_REP0 + tk->val]++;
            freq[T_REP + lz_len_slot(tk->len - 2, &nb, &ex)]++;
            break;
        default:
            freq[T_MAIN + SYM_MATCH0 +
                 lz_len_slot(tk->len - 2 - length_bonus(tk->val), &nb, &ex)]++;
            freq[T_DIST + lz_dist_slot(tk->val, &nb, &dex)]++;
            if (nb >= 4)
                freq[T_LOW + (dex & 15)]++;
            break;
        }
    }
}

/* Write a filter start or length: 2 bits of byte count - 1, then the
   bytes, low byte first. */
static void put_filter_value(bitout *b, uint32_t v)
{
    unsigned n = v < 0x100 ? 1 : v < 0x10000 ? 2 : v < 0x1000000 ? 3 : 4, i;
    bo_put(b, n - 1, 2);
    for (i = 0; i < n; i++)
        bo_put(b, (v >> (8 * i)) & 0xFF, 8);
}

/* Write the symbols of tokens. */
static void r5_put_tokens(const lztoken *tok, size_t n, bitout *b,
                          const lztables *t)
{
    size_t k;
    for (k = 0; k < n; k++) {
        const lztoken *tk = &tok[k];
        unsigned nb, ex, slot;
        uint32_t dex;
        switch (tk->kind) {
        case TOK_LIT:
            lz_put_sym(b, t, T_MAIN + tk->val);
            break;
        case TOK_LAST:
            lz_put_sym(b, t, T_MAIN + SYM_REPEAT_LAST);
            break;
        case TOK_FILTER:
            /* Start and length, then the type: E8E9 (2). */
            lz_put_sym(b, t, T_MAIN + SYM_FILTER);
            put_filter_value(b, tk->val);
            put_filter_value(b, tk->len);
            bo_put(b, FILTER_E8E9, 3);
            break;
        case TOK_REP:
            lz_put_sym(b, t, T_MAIN + SYM_REP0 + tk->val);
            slot = lz_len_slot(tk->len - 2, &nb, &ex);
            lz_put_sym(b, t, T_REP + slot);
            bo_put(b, ex, nb);
            break;
        default:
            /* Length slot and bits, then distance slot and bits. */
            slot = lz_len_slot(tk->len - 2 - length_bonus(tk->val), &nb, &ex);
            lz_put_sym(b, t, T_MAIN + SYM_MATCH0 + slot);
            bo_put(b, ex, nb);
            slot = lz_dist_slot(tk->val, &nb, &dex);
            lz_put_sym(b, t, T_DIST + slot);
            if (nb >= 4) {
                bo_put(b, dex >> 4, nb - 4);
                lz_put_sym(b, t, T_LOW + (dex & 15));
            } else {
                bo_put(b, dex, nb);
            }
            break;
        }
    }
}

/*
 * Write tokens as one block, with a header and new tables.
 *   e     - the encoder.
 *   count - the number of tokens from the start of e->tok.
 *   last  - nonzero for the last block of the file.
 * Returns RK_OK, RK_E_NOMEM, RK_E_IO or RK_E_UNSUPPORTED.
 */
static rk_status r5_write_block(lzenc *e, size_t count, int last)
{
    uint32_t freq[LZ_MAX_SYMS];
    lztables t;
    lzplan tp;
    uint8_t head[5];
    uint64_t bits, size;
    unsigned flags, nbytes, i, check;

    memset(freq, 0, sizeof freq);
    r5_count(e->tok, count, freq);
    lz_make_tables(e->fmt, freq, &t);
    lz_plan_tables(e->fmt, t.lens, NULL, &tp);
    bo_reset(&e->body);
    lz_put_tables(&e->body, &tp);
    r5_put_tokens(e->tok, count, &e->body, &t);
    bits = bo_bits(&e->body);
    bo_align(&e->body);
    if (e->body.err)
        return RK_E_NOMEM;

    /*
     * Header: flags, check byte, then the block size in 1 to 3 bytes.
     * Flags: bits 0-2 used bits in the last byte - 1, bits 3-4 size
     * bytes - 1, bit 6 last block, bit 7 new tables.
     */
    size = e->body.len;
    nbytes = size < 0x100 ? 1 : size < 0x10000 ? 2 : 3;
    if (size >= 0x1000000)
        return RK_E_UNSUPPORTED;
    flags = (unsigned)((bits - 1) & 7) | ((nbytes - 1) << 3) | 0x80;
    if (last)
        flags |= 0x40;
    check = 0x5A ^ flags;
    head[0] = (uint8_t)flags;
    for (i = 0; i < nbytes; i++) {
        head[2 + i] = (uint8_t)(size >> (8 * i));
        check ^= head[2 + i];
    }
    head[1] = (uint8_t)check;

    if (e->out(e->out_ctx, head, 2 + nbytes) ||
        e->out(e->out_ctx, e->body.data, e->body.len))
        return RK_E_IO;
    e->packed += 2 + nbytes + e->body.len;
    return RK_OK;
}

/*
 * Before a token that reaches into a filtered range, add the filter
 * symbol of the range: the decoder must know the range before it writes
 * the first byte of it.
 */
static rk_status r5_before_token(lzenc *e, const lztoken *t)
{
    xsrc *xs = (xsrc *)e->fmt_ctx;
    rk_status st = RK_OK;

    while (st == RK_OK && xs && xs->qcount > 0 &&
           xs->q[xs->qhead].start < e->fpos + t->len) {
        const xrange *r = &xs->q[xs->qhead];
        lztoken f;
        f.kind = TOK_FILTER;
        f.len = r->len;
        f.val = (uint32_t)(r->start - e->fpos);   /* tokens end at or before start */
        xs->qhead = (xs->qhead + 1) % XQ_MAX;
        xs->qcount--;
        st = lz_add_token(e, &f);
    }
    return st;
}

static const lzformat rar5_format = {
    4, { T_MAIN, T_DIST, T_LOW, T_REP, T_REP + RC },
    MAX_LEN, SYM_REPEAT_LAST, SYM_REP0,
    r5_default_lens, r5_min_len, r5_dist_class, r5_class_prices,
    r5_dist_price, NULL, r5_count, r5_write_block, r5_before_token,
    NULL, 0
};

/* ---------------------------------------------------------------- pack */

unsigned rk_rar5_dict_log(uint64_t size, unsigned max_log)
{
    unsigned log = 0;
    while (log < max_log && ((uint64_t)0x20000 << log) < size)
        log++;
    return log;
}

/*
 * Read from the file through the x86 filter. This is the source of the
 * match finder (rk_source_fn).
 */
static long xsrc_read(void *ctx, void *buf, size_t len)
{
    xsrc *xs = (xsrc *)ctx;

    if (xs->pos == xs->len) {
        /* Read the next range, then filter it if it looks like code. */
        size_t want = xs->remain < xs->size ? (size_t)xs->remain : xs->size;
        size_t got = 0;
        if (want == 0)
            return 0;
        while (got < want) {
            long n = xs->in(xs->in_ctx, xs->buf + got, want - got);
            if (n <= 0)
                return n < 0 ? -1 : 0;
            got += (size_t)n;
        }
        xs->offset += xs->len;
        xs->len = got;
        xs->pos = 0;
        xs->remain -= got;
        if (got >= 64 && xs->qcount < XQ_MAX &&
            rk_x86_useful(xs->buf, got, (uint32_t)xs->offset, xs->scratch)) {
            xrange *r = &xs->q[(xs->qhead + xs->qcount) % XQ_MAX];
            rk_x86_encode(xs->buf, got, (uint32_t)xs->offset);
            r->start = xs->offset;
            r->len = (uint32_t)got;
            xs->qcount++;
        }
    }
    if (len > xs->len - xs->pos)
        len = xs->len - xs->pos;
    memcpy(buf, xs->buf + xs->pos, len);
    xs->pos += len;
    return (long)len;
}

rk_status rk_rar5_pack(rk_pack_args *a)
{
    lzenc *e = a->state ? (lzenc *)*a->state : NULL;
    unsigned log = a->dict_log > RK_RAR5_MAX_DICT_LOG ? RK_RAR5_MAX_DICT_LOG
                                                     : a->dict_log;
    size_t dict = (size_t)0x20000 << log;
    xsrc *xs;
    rk_status st;

    a->packed = 0;

    /*
     * Filter ranges are a quarter of the dictionary, at most 1 MB, so
     * that a decoder with a window of the dictionary size can hold a
     * range that waits for its end.
     */
    xs = (xsrc *)calloc(1, sizeof *xs);
    if (!xs)
        return RK_E_NOMEM;
    xs->in = a->in;
    xs->in_ctx = a->in_ctx;
    xs->remain = a->unpacked;
    xs->size = dict / 4;
    if (xs->size > 0x100000)
        xs->size = 0x100000;
    xs->buf = (uint8_t *)malloc(xs->size);
    xs->scratch = malloc(RK_X86_SCRATCH);
    if (!xs->buf || !xs->scratch) {
        st = RK_E_NOMEM;
        goto done;
    }

    /*
     * A solid file continues the encoder of the file before it: its
     * buffer, its distance history and its prices, as the decoder keeps
     * them. Other files start a new encoder.
     */
    if (e && a->solid) {
        lz_next_source(e, xsrc_read, xs, a->unpacked);
    } else {
        lz_free(e);
        e = lz_new(&rar5_format, a->level, dict, xsrc_read, xs, a->unpacked,
                   a->state != NULL);
        if (a->state)
            *a->state = e;
    }
    if (!e) {
        st = RK_E_NOMEM;
        goto done;
    }
    e->out = a->out;
    e->out_ctx = a->out_ctx;
    e->packed = 0;
    e->fmt_ctx = xs;
    e->fpos = 0;
    st = lz_encode(e);
    e->fmt_ctx = NULL;
    if (st == RK_OK)
        st = rk_source_at_end(a->in, a->in_ctx);
    a->packed = e->packed;
    if (!a->state)
        lz_free(e);

done:
    free(xs->buf);
    free(xs->scratch);
    free(xs);
    return st;
}

void rk_rar5_pack_free(void *state)
{
    lz_free((lzenc *)state);
}
