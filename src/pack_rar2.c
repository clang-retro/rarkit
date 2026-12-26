/*
 * rarkit - RAR 2.0 compression (RAR 2.x archives, unpack version 20).
 *
 * This format module writes the LZ stream that codec_rar2.c reads. It
 * was written from the AI assistant's own knowledge of the format, not
 * clean-room: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md.
 *
 * The shared engine (lzenc.c) selects the tokens and divides them into
 * blocks. The data of a file is one bit stream with no byte alignment
 * between blocks. The first block starts with its tables. Each later
 * block starts with symbol 269 in the old tables, then its own tables.
 * The stream has no end code: the decoder stops at the file size. The
 * module writes no audio blocks. See docs/design.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzenc.h"
#include "rar_lz.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- limits */

#define NC2     298   /* literals, repeats, short matches, lengths */
#define DC2     48    /* distance slots, up to 1 MB */
#define RC2     28    /* length slots for repeated distances */
#define BC2     19    /* symbols of the bit length code */

/* Offsets of the three tables. */
#define T_MAIN  0
#define T_DIST  NC2
#define T_REP   (NC2 + DC2)
#define TABLE2  (T_REP + RC2)

/* Longest match. It keeps each length code in its 8-bit range. */
#define MAX_LEN 257u

/* Main table symbols. */
#define SYM_REPEAT_LAST 256      /* last distance and last length */
#define SYM_REP0        257      /* 257 to 260: one of the last distances */
#define SYM_SHORT0      261      /* 261 to 268: length 2, near distances */
#define SYM_NEW_TABLES  269      /* new tables follow */
#define SYM_MATCH0      270      /* 270 and up: length slots */

/* State of the module. It continues from file to file in a solid archive. */
typedef struct rar2_pack {
    lzenc   *e;
    uint8_t  old[TABLE2];   /* the tables that the decoder has now */
    lztables cur;           /* codes of the last block written */
    int      have_tables;   /* the decoder has read tables */
    int      more_files;    /* a solid archive: more files can follow */
    uint64_t carry;         /* bits after the last full byte */
    unsigned ncarry;        /* number of bits in carry, 0 to 7 */
} rar2_pack;

/* ------------------------------------------------------ format: slots */

/* Return the length that the decoder adds to a repeat at dist. */
static unsigned r2_rep_bonus(uint32_t dist)
{
    return (dist >= 0x101) + lz_rar_bonus(dist);
}

/* Set code lengths for the first block, before any tables are known. */
static void r2_default_lens(uint8_t *lens)
{
    unsigned i;
    for (i = 0; i < 256; i++)
        lens[T_MAIN + i] = 8;
    for (i = 256; i < NC2; i++)
        lens[T_MAIN + i] = (uint8_t)(i < SYM_MATCH0 ? 6 : 6 + (i - SYM_MATCH0) / 8);
    for (i = 0; i < DC2; i++)
        lens[T_DIST + i] = (uint8_t)(i < 16 ? 5 : 5 + (i - 16) / 12);
    for (i = 0; i < RC2; i++)
        lens[T_REP + i] = (uint8_t)(3 + i / 6);
}

/* Fill the length price tables of the engine from the symbol prices. */
static void r2_class_prices(lzenc *e)
{
    lz_rar_class_prices(e, T_REP, T_MAIN + SYM_MATCH0);
}

/* Return the bits of a distance after a length slot. */
static unsigned r2_dist_price(const lzenc *e, uint32_t dist)
{
    unsigned nb;
    uint32_t ex;
    unsigned slot = lz_rar_dist_slot(dist, &nb, &ex);
    return e->price[T_DIST + slot] + nb;
}

/* Return the bits of a match of length 2 at a near distance. */
static unsigned r2_short_price(const lzenc *e, uint32_t dist)
{
    unsigned s = lz_rar_short_slot(dist);
    return e->price[T_MAIN + SYM_SHORT0 + s] + rk_lz_sdbits[s];
}

/* Add the symbol counts of tokens. */
static void r2_count(const lztoken *tok, size_t n, uint32_t *freq)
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
            freq[T_REP + lz_len_slot(tk->len - 2 - tk->bonus, &nb, &ex)]++;
            break;
        default:
            if (tk->len == 2) {
                freq[T_MAIN + SYM_SHORT0 + lz_rar_short_slot(tk->val)]++;
                break;
            }
            freq[T_MAIN + SYM_MATCH0 +
                 lz_len_slot(tk->len - 3 - lz_rar_bonus(tk->val), &nb, &ex)]++;
            freq[T_DIST + lz_rar_dist_slot(tk->val, &nb, &dex)]++;
            break;
        }
    }
}

/* Write the symbols of tokens. */
static void r2_put_tokens(const lztoken *tok, size_t n, bitout *b,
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
            slot = lz_len_slot(tk->len - 2 - tk->bonus, &nb, &ex);
            lz_put_sym(b, t, T_REP + slot);
            bo_put(b, ex, nb);
            break;
        default:
            if (tk->len == 2) {
                /* Short match: the slot gives the distance base. */
                slot = lz_rar_short_slot(tk->val);
                lz_put_sym(b, t, T_MAIN + SYM_SHORT0 + slot);
                bo_put(b, tk->val - 1 - rk_lz_sddecode[slot],
                       rk_lz_sdbits[slot]);
                break;
            }
            /* Length slot and bits, then distance slot and bits. */
            slot = lz_len_slot(tk->len - 3 - lz_rar_bonus(tk->val), &nb, &ex);
            lz_put_sym(b, t, T_MAIN + SYM_MATCH0 + slot);
            bo_put(b, ex, nb);
            slot = lz_rar_dist_slot(tk->val, &nb, &dex);
            lz_put_sym(b, t, T_DIST + slot);
            bo_put(b, dex, nb);
            break;
        }
    }
}

/* ------------------------------------------------------------- tables */

/* The coded table lengths of one block. */
typedef struct r2plan {
    lzrle    items[TABLE2];
    size_t   nitems;
    uint8_t  blen[BC2];     /* lengths of the bit length code */
    unsigned bits;          /* bits of the bit length code and the items */
} r2plan;

/*
 * Code the table lengths. A length is sent as its change from the old
 * length, mod 16 (symbols 0 to 15). Symbol 16 repeats the length before
 * 3 to 6 times (2 bits), 17 gives 3 to 10 zeros (3 bits), and 18 gives
 * 11 to 138 zeros (7 bits).
 *   lens - the new lengths.
 *   old  - the lengths that the decoder starts from.
 *   p    - receives the plan and its size in bits.
 */
static void r2_plan(const uint8_t *lens, const uint8_t *old, r2plan *p)
{
    static const uint8_t extra_bits[BC2] = { [16] = 2, [17] = 3, [18] = 7 };
    uint32_t freq[BC2];
    size_t i = 0, k;

    p->nitems = 0;
    while (i < TABLE2) {
        uint8_t v = lens[i];
        lzrle *it = &p->items[p->nitems++];
        size_t run = 1;
        while (i + run < TABLE2 && lens[i + run] == v && run < 138)
            run++;
        if (v == 0 && run >= 11) {
            it->sym = 18;
            it->extra = (uint8_t)(run - 11);
        } else if (v == 0 && run >= 3) {
            it->sym = 17;
            it->extra = (uint8_t)(run - 3);
            run = run > 10 ? 10 : run;
        } else if (run >= 3 && i > 0 && lens[i - 1] == v) {
            run = run > 6 ? 6 : run;
            it->sym = 16;
            it->extra = (uint8_t)(run - 3);
        } else {
            it->sym = (uint8_t)((v - old[i]) & 15);
            it->extra = 0;
            run = 1;
        }
        i += run;
    }

    memset(freq, 0, sizeof freq);
    for (k = 0; k < p->nitems; k++)
        freq[p->items[k].sym]++;
    huff_lengths(freq, BC2, 15, p->blen);
    p->bits = BC2 * 4;
    for (k = 0; k < p->nitems; k++)
        p->bits += p->blen[p->items[k].sym] + extra_bits[p->items[k].sym];
}

/*
 * Write a table header: the audio bit (0), the keep bit, the bit length
 * code, and the coded lengths.
 */
static void r2_put_tables(bitout *b, const r2plan *p, int keep)
{
    static const uint8_t extra_bits[BC2] = { [16] = 2, [17] = 3, [18] = 7 };
    uint16_t bcode[BC2];
    unsigned i;
    size_t k;

    huff_codes(p->blen, BC2, bcode);
    bo_put(b, 0, 1);
    bo_put(b, (unsigned)keep, 1);
    for (i = 0; i < BC2; i++)
        bo_put(b, p->blen[i], 4);
    for (k = 0; k < p->nitems; k++) {
        unsigned s = p->items[k].sym;
        bo_put(b, bcode[s], p->blen[s]);
        bo_put(b, p->items[k].extra, extra_bits[s]);
    }
}

/*
 * Write tokens as one block. A block after the first starts with symbol
 * 269 in the old tables. The tables are sent as changes to the old
 * tables, or to zero tables; the module selects the shorter form.
 *
 * Blocks are not aligned to bytes: the bits after the last full byte are
 * kept for the next block, and written at the end of the file.
 *   e     - the encoder.
 *   count - the number of tokens from the start of e->tok. 0 is valid.
 *   last  - nonzero for the last block of the file.
 * Returns RK_OK, RK_E_NOMEM or RK_E_IO.
 */
static rk_status r2_write_block(lzenc *e, size_t count, int last)
{
    static const uint8_t zero[TABLE2];
    rar2_pack *p = (rar2_pack *)e->fmt_ctx;
    uint32_t freq[LZ_MAX_SYMS];
    lztables t;
    r2plan plain, delta;
    int keep;

    memset(freq, 0, sizeof freq);
    r2_count(e->tok, count, freq);
    /* A later block, or the next file of a solid archive, starts with
       symbol 269 in these tables. */
    if (!last || p->more_files)
        freq[T_MAIN + SYM_NEW_TABLES]++;
    lz_make_tables(e->fmt, freq, &t);
    r2_plan(t.lens, zero, &plain);
    r2_plan(t.lens, p->old, &delta);
    keep = delta.bits < plain.bits;

    bo_reset(&e->body);
    bo_put(&e->body, (uint32_t)p->carry, p->ncarry);
    if (p->have_tables)
        lz_put_sym(&e->body, &p->cur, T_MAIN + SYM_NEW_TABLES);
    r2_put_tables(&e->body, keep ? &delta : &plain, keep);
    r2_put_tokens(e->tok, count, &e->body, &t);
    if (last)
        bo_align(&e->body);
    if (e->body.err)
        return RK_E_NOMEM;
    memcpy(p->old, t.lens, sizeof p->old);
    p->cur = t;
    p->have_tables = 1;

    /* Keep the bits of a part byte for the next block. */
    p->ncarry = e->body.nacc;
    p->carry = e->body.acc & ((1u << e->body.nacc) - 1);
    if (e->out(e->out_ctx, e->body.data, e->body.len))
        return RK_E_IO;
    e->packed += e->body.len;
    return RK_OK;
}

/* Write the bits that r2_write_block kept, as one byte. */
static rk_status r2_flush_carry(rar2_pack *p)
{
    uint8_t byte;
    if (p->ncarry == 0)
        return RK_OK;
    byte = (uint8_t)(p->carry << (8 - p->ncarry));
    p->ncarry = 0;
    if (p->e->out(p->e->out_ctx, &byte, 1))
        return RK_E_IO;
    p->e->packed++;
    return RK_OK;
}

static const lzformat rar2_format = {
    3, { T_MAIN, T_DIST, T_REP, TABLE2, 0 },
    MAX_LEN, SYM_REPEAT_LAST, SYM_REP0,
    r2_default_lens, lz_rar_min_len, lz_rar_dist_class, r2_class_prices,
    r2_dist_price, r2_short_price, r2_count, r2_write_block, NULL,
    r2_rep_bonus, 1
};

/* ---------------------------------------------------------------- pack */

/* Free the module state. NULL is accepted. */
static void rar2_pack_free(rar2_pack *p)
{
    if (p) {
        lz_free(p->e);
        free(p);
    }
}

rk_status rk_rar2_pack(rk_pack_args *a)
{
    rar2_pack *p = a->state ? (rar2_pack *)*a->state : NULL;
    unsigned log = a->dict_log > RK_RAR2_MAX_DICT_LOG ? RK_RAR2_MAX_DICT_LOG
                                                     : a->dict_log;
    rk_status st;

    a->packed = 0;

    /*
     * A solid file continues the encoder of the file before it, and the
     * tables that the decoder keeps. Other files start again.
     */
    if (p && a->solid) {
        lz_next_source(p->e, a->in, a->in_ctx, a->unpacked);
    } else {
        rar2_pack_free(p);
        p = (rar2_pack *)calloc(1, sizeof *p);
        if (p)
            p->e = lz_new(&rar2_format, a->level, (size_t)0x10000 << log,
                          a->in, a->in_ctx, a->unpacked, a->state != NULL);
        if (p && !p->e) {
            free(p);
            p = NULL;
        }
        if (p)
            p->more_files = a->state != NULL;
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
    p->ncarry = 0;
    st = lz_encode(p->e);
    /* The first file must give tables, also when it is empty. */
    if (st == RK_OK && !p->have_tables)
        st = r2_write_block(p->e, 0, 1);
    if (st == RK_OK)
        st = r2_flush_carry(p);
    if (st == RK_OK)
        st = rk_source_at_end(a->in, a->in_ctx);
    a->packed = p->e->packed;
    if (!a->state)
        rar2_pack_free(p);
    return st;
}

void rk_rar2_pack_free(void *state)
{
    rar2_pack_free((rar2_pack *)state);
}
