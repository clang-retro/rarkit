/*
 * rarkit - RAR 2.9 compression (RAR 3.x and 4.x archives, unpack
 * version 29).
 *
 * This format module writes the LZ stream that codec_rar3.c reads. It
 * was written from the AI assistant's own knowledge of the format, not
 * clean-room: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md.
 *
 * The shared engine (lzenc.c) selects the tokens and divides them into
 * blocks. The data of a file is one bit stream. Each block starts at a
 * byte with its tables, and ends with symbol 256: a 1 bit means that new
 * tables follow, "01" ends the file. The module writes no PPM blocks and
 * no filters. See docs/design.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzenc.h"
#include "rar_lz.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- limits */

#define NC3     299   /* literals, end of block, filter, repeats, lengths */
#define DC3     60    /* distance slots */
#define LDC3    17    /* low distance bits, and "repeat the last" */
#define RC3     28    /* length slots for repeated distances */

/* Offsets of the four tables. */
#define T_MAIN  0
#define T_DIST  NC3
#define T_LOW   (NC3 + DC3)
#define T_REP   (NC3 + DC3 + LDC3)
#define TABLE3  (T_REP + RC3)

/*
 * Longest match. A repeat length is at most 2 + 255, and a new match at
 * most 3 + 255 plus the bonus; one limit for both keeps the finder simple.
 */
#define MAX_LEN 257u

/* Main table symbols. */
#define SYM_END_BLOCK   256      /* new tables, or the end of the file */
#define SYM_REPEAT_LAST 258      /* last distance and last length */
#define SYM_REP0        259      /* 259 to 262: one of the last distances */
#define SYM_SHORT0      263      /* 263 to 270: length 2, near distances */
#define SYM_MATCH0      271      /* 271 and up: length slots */

#define SHORT_MAX_DIST  256u     /* farthest match of length 2 */

/* State of the module. It continues from file to file in a solid archive. */
typedef struct rar3_pack {
    lzenc  *e;
    uint8_t old[TABLE3];    /* the tables that the decoder has now */
} rar3_pack;

/* ------------------------------------------------------ format: slots */

/* Return the length that the decoder adds for a far distance. */
static unsigned length_bonus(uint32_t dist)
{
    return (dist >= 0x2000) + (dist >= 0x40000);
}

/* Shortest new match: 2 for near distances (short symbols), else 3 plus
   the bonus. */
static unsigned r3_min_len(uint32_t dist)
{
    return dist <= SHORT_MAX_DIST ? 2 : 3 + length_bonus(dist);
}

/* Price classes: near (short symbols allowed), then one for each bonus. */
static unsigned r3_dist_class(uint32_t dist)
{
    return dist <= SHORT_MAX_DIST ? 0 : 1 + length_bonus(dist);
}

/*
 * Split a distance into a slot and extra bits. Up to 0x20000 the slots
 * are those of lz_dist_slot. Then 14 slots have 16 bits, and 12 slots
 * have 18 bits, up to 4 MB.
 */
static unsigned dist_slot3(uint32_t dist, unsigned *nbits, uint32_t *extra)
{
    uint32_t v = dist - 1;
    if (v < 0x20000)
        return lz_dist_slot(dist, nbits, extra);
    if (v < 0x100000) {
        *nbits = 16;
        *extra = (v - 0x20000) & 0xFFFF;
        return 34 + ((v - 0x20000) >> 16);
    }
    *nbits = 18;
    *extra = (v - 0x100000) & 0x3FFFF;
    return 48 + ((v - 0x100000) >> 18);
}

/* Return the short distance slot of a distance of 1 to 256. */
static unsigned short_slot(uint32_t dist)
{
    unsigned s = 7;
    while (rk_lz_sddecode[s] > dist - 1)
        s--;
    return s;
}

/* Set code lengths for the first block, before any tables are known. */
static void r3_default_lens(uint8_t *lens)
{
    unsigned i;
    for (i = 0; i < 256; i++)
        lens[T_MAIN + i] = 8;
    for (i = 256; i < NC3; i++)
        lens[T_MAIN + i] = (uint8_t)(i < SYM_MATCH0 ? 6 : 6 + (i - SYM_MATCH0) / 8);
    for (i = 0; i < DC3; i++)
        lens[T_DIST + i] = (uint8_t)(i < 16 ? 5 : 5 + (i - 16) / 12);
    for (i = 0; i < LDC3; i++)
        lens[T_LOW + i] = 4;
    for (i = 0; i < RC3; i++)
        lens[T_REP + i] = (uint8_t)(3 + i / 6);
}

/* Fill the length price tables of the engine from the symbol prices. */
static void r3_class_prices(lzenc *e)
{
    uint32_t *mp = e->match_price;
    unsigned l, c, nb, ex;

    for (l = 2; l <= MAX_LEN; l++) {
        unsigned slot = lz_len_slot(l - 2, &nb, &ex);
        e->rep_len_price[l] = e->price[T_REP + slot] + nb;
    }
    for (c = 0; c < 4; c++, mp += MAX_LEN + 1) {
        unsigned bonus = c > 0 ? c - 1 : 0;
        for (l = 3 + bonus; l <= MAX_LEN; l++) {
            unsigned slot = lz_len_slot(l - 3 - bonus, &nb, &ex);
            mp[l] = e->price[T_MAIN + SYM_MATCH0 + slot] + nb;
        }
    }
}

/* Return the bits of a distance after a length slot. */
static unsigned r3_dist_price(const lzenc *e, uint32_t dist)
{
    unsigned nb;
    uint32_t ex;
    unsigned slot = dist_slot3(dist, &nb, &ex);
    unsigned bits = e->price[T_DIST + slot];
    if (nb >= 4)
        return bits + (nb - 4) + e->price[T_LOW + (ex & 15)];
    return bits + nb;
}

/* Return the bits of a match of length 2 at a near distance. */
static unsigned r3_short_price(const lzenc *e, uint32_t dist)
{
    unsigned s = short_slot(dist);
    return e->price[T_MAIN + SYM_SHORT0 + s] + rk_lz_sdbits[s];
}

/* Add the symbol counts of tokens. */
static void r3_count(const lztoken *tok, size_t n, uint32_t *freq)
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
        case TOK_REP:
            freq[T_MAIN + SYM_REP0 + tk->val]++;
            freq[T_REP + lz_len_slot(tk->len - 2, &nb, &ex)]++;
            break;
        default:
            if (tk->len == 2) {
                freq[T_MAIN + SYM_SHORT0 + short_slot(tk->val)]++;
                break;
            }
            freq[T_MAIN + SYM_MATCH0 +
                 lz_len_slot(tk->len - 3 - length_bonus(tk->val), &nb, &ex)]++;
            freq[T_DIST + dist_slot3(tk->val, &nb, &dex)]++;
            if (nb >= 4)
                freq[T_LOW + (dex & 15)]++;
            break;
        }
    }
}

/* Write the symbols of tokens. */
static void r3_put_tokens(const lztoken *tok, size_t n, bitout *b,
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
        case TOK_REP:
            lz_put_sym(b, t, T_MAIN + SYM_REP0 + tk->val);
            slot = lz_len_slot(tk->len - 2, &nb, &ex);
            lz_put_sym(b, t, T_REP + slot);
            bo_put(b, ex, nb);
            break;
        default:
            if (tk->len == 2) {
                /* Short match: the slot gives the distance base. */
                slot = short_slot(tk->val);
                lz_put_sym(b, t, T_MAIN + SYM_SHORT0 + slot);
                bo_put(b, tk->val - 1 - rk_lz_sddecode[slot],
                       rk_lz_sdbits[slot]);
                break;
            }
            /* Length slot and bits, then distance slot and bits. */
            slot = lz_len_slot(tk->len - 3 - length_bonus(tk->val), &nb, &ex);
            lz_put_sym(b, t, T_MAIN + SYM_MATCH0 + slot);
            bo_put(b, ex, nb);
            slot = dist_slot3(tk->val, &nb, &dex);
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
 * Write tokens as one block: tables, symbols, and the end of block code.
 *
 * The tables start at a byte. Bit 1 is 0 (LZ, not PPM). Bit 2 is 1 if
 * the lengths are sent as changes to the old tables; the module selects
 * the shorter form. The end code is symbol 256, then a 1 bit (new tables
 * follow at the next byte) or "01" (end of file; the next file of a
 * solid archive starts with new tables).
 *   e     - the encoder.
 *   count - the number of tokens from the start of e->tok. 0 is valid.
 *   last  - nonzero for the last block of the file.
 * Returns RK_OK, RK_E_NOMEM or RK_E_IO.
 */
static rk_status r3_write_block(lzenc *e, size_t count, int last)
{
    rar3_pack *p = (rar3_pack *)e->fmt_ctx;
    uint32_t freq[LZ_MAX_SYMS];
    lztables t;
    lzplan plain, delta;
    int keep;

    memset(freq, 0, sizeof freq);
    r3_count(e->tok, count, freq);
    freq[T_MAIN + SYM_END_BLOCK]++;
    lz_make_tables(e->fmt, freq, &t);
    lz_plan_tables(e->fmt, t.lens, NULL, &plain);
    lz_plan_tables(e->fmt, t.lens, p->old, &delta);
    keep = lz_put_tables(NULL, &delta) < lz_put_tables(NULL, &plain);

    bo_reset(&e->body);
    bo_put(&e->body, 0, 1);
    bo_put(&e->body, (unsigned)keep, 1);
    lz_put_tables(&e->body, keep ? &delta : &plain);
    r3_put_tokens(e->tok, count, &e->body, &t);
    lz_put_sym(&e->body, &t, T_MAIN + SYM_END_BLOCK);
    if (last)
        bo_put(&e->body, 1, 2);    /* "01" */
    else
        bo_put(&e->body, 1, 1);
    bo_align(&e->body);
    if (e->body.err)
        return RK_E_NOMEM;
    memcpy(p->old, t.lens, sizeof p->old);

    if (e->out(e->out_ctx, e->body.data, e->body.len))
        return RK_E_IO;
    e->packed += e->body.len;
    return RK_OK;
}

static const lzformat rar3_format = {
    4, { T_MAIN, T_DIST, T_LOW, T_REP, TABLE3 },
    MAX_LEN, SYM_REPEAT_LAST, SYM_REP0,
    r3_default_lens, r3_min_len, r3_dist_class, r3_class_prices,
    r3_dist_price, r3_short_price, r3_count, r3_write_block, NULL
};

/* ---------------------------------------------------------------- pack */

/* Free the module state. NULL is accepted. */
static void rar3_pack_free(rar3_pack *p)
{
    if (p) {
        lz_free(p->e);
        free(p);
    }
}

unsigned rk_rar3_dict_log(uint64_t size)
{
    unsigned log = 0;
    /* Larger than the file, as WinRAR selects it (see format-sources). */
    while (log < RK_RAR3_MAX_DICT_LOG && ((uint64_t)0x10000 << log) <= size)
        log++;
    return log;
}

rk_status rk_rar3_pack(rk_pack_args *a)
{
    rar3_pack *p = a->state ? (rar3_pack *)*a->state : NULL;
    unsigned log = a->dict_log > RK_RAR3_MAX_DICT_LOG ? RK_RAR3_MAX_DICT_LOG
                                                     : a->dict_log;
    rk_status st;

    a->packed = 0;

    /*
     * A solid file continues the encoder of the file before it, and the
     * old tables that the decoder keeps. Other files start again.
     */
    if (p && a->solid) {
        lz_next_source(p->e, a->in, a->in_ctx, a->unpacked);
    } else {
        rar3_pack_free(p);
        p = (rar3_pack *)calloc(1, sizeof *p);
        if (p)
            p->e = lz_new(&rar3_format, a->level, (size_t)0x10000 << log,
                          a->in, a->in_ctx, a->unpacked, a->state != NULL);
        if (p && !p->e) {
            free(p);
            p = NULL;
        }
        if (a->state)
            *a->state = p;
    }
    if (!p)
        return RK_E_NOMEM;

    p->e->out = a->out;
    p->e->out_ctx = a->out_ctx;
    p->e->packed = 0;
    p->e->fmt_ctx = p;
    p->e->fpos = 0;
    st = lz_encode(p->e);
    /* An empty file still needs tables and the end code. */
    if (st == RK_OK && p->e->packed == 0)
        st = r3_write_block(p->e, 0, 1);
    if (st == RK_OK)
        st = rk_source_at_end(a->in, a->in_ctx);
    a->packed = p->e->packed;
    if (!a->state)
        rar3_pack_free(p);
    return st;
}

void rk_rar3_pack_free(void *state)
{
    rar3_pack_free((rar3_pack *)state);
}
