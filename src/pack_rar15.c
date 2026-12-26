/*
 * rarkit - RAR 1.5 compression (unpack version 15).
 *
 * This encoder writes the stream that codec_rar15.c reads. It was
 * written from the AI assistant's own knowledge of the format, not
 * clean-room: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md.
 *
 * RAR 1.5 has no stored tables: the encoder keeps the same adaptive
 * model as the decoder (rar15_model.c), and changes it in the same way
 * after each item. To code a byte or a distance, the encoder finds its
 * place in the model lists, and writes the fixed code of the place.
 *
 * A flags byte comes before the items that it describes, so the encoder
 * keeps the bits of up to 8 items until their flags byte is complete.
 * The parse is greedy or lazy, with the exact bit costs of the model.
 * See docs/design.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzpack.h"
#include "rar15_model.h"

#include <stdlib.h>
#include <string.h>

#define DICT15      0x10000u   /* the 64 KB dictionary of RAR 1.5 */
#define MAX_LEN15   267u       /* longest long match: 255 + 3 + 1 + 8 */
#define SHORT_MAX   10u        /* longest short match */
#define FAR_DIST    0x8000u    /* first distance of the far match code */
#define NEAR_DIST   256u       /* farthest short match */
#define RUN_DIST_MAX ((256u << 5) | 31u)  /* farthest match in run mode */
#define NEAR_TRIES  16u        /* short match list places to try */
#define OUT_FLUSH   65536u     /* write the output when it is this long */

/* The inverse of a fixed code: the code bits of each symbol. */
typedef struct enc_code {
    uint16_t bits[257];
    uint8_t  len[257];         /* 0: the code has no such symbol */
    unsigned max_sym;          /* the largest symbol that the code has */
} enc_code;

/* Inverse codes, in the order of fixed_codes[]. */
enum { EC_L1, EC_L2, EC_HF0, EC_HF1, EC_HF2, EC_HF3, EC_HF4, EC_COUNT };

static const r15_code *const fixed_codes[EC_COUNT] = {
    &r15_L1, &r15_L2, &r15_HF0, &r15_HF1, &r15_HF2, &r15_HF3, &r15_HF4
};

/* The kinds of items that the encoder can write. */
enum {
    IT_LIT,         /* a literal */
    IT_LAST,        /* repeat the last match */
    IT_SHORT,       /* length 2 to 10, distance from list A */
    IT_REP,         /* one of the last 4 distances */
    IT_FAR,         /* a distance of 0x8000 or more */
    IT_LONG,        /* distance from list B and 7 bits */
    IT_RUN          /* a run mode match: length 3 or 4 */
};

/* One choice of how to code the bytes at a position. */
typedef struct item {
    int      kind;
    unsigned len;
    uint32_t dist;
    unsigned rep;   /* IT_REP: 1 (newest) to 4 */
    int      score; /* bits saved over literals, estimated */
} item;

/* Encoder state. It continues from file to file in a solid archive. */
typedef struct rar15_pack {
    r15_model  m;
    lzmf       mf;
    unsigned   chain, nice;
    int        lazy;
    uint8_t    lit_place[256];  /* byte -> place in m.chset */
    uint8_t    a_place[256];    /* distance - 1 -> place in m.chset_a */
    uint8_t    b_place[256];    /* high distance bits -> place in m.chset_b */
    uint8_t    c_place[256];    /* flags byte -> place in m.chset_c */
    bitout     items;           /* items after the open flags byte */
    bitout     out;             /* the stream, before it is written */
    int        flags_open;      /* a flags byte is not complete */
    unsigned   flags, nflags;   /* its bits so far */
    rk_write_fn write;
    void       *write_ctx;
    uint64_t   packed;
    int        err;             /* RK_OK, or the first write error */
} rar15_pack;

static enc_code codes[EC_COUNT];
static int codes_ready;

/* ------------------------------------------------------------- codes */

/*
 * Make the inverse of each fixed code: decode each 12-bit prefix, and
 * keep the first code bits found for each symbol.
 */
static void make_codes(void)
{
    unsigned k, v;
    if (codes_ready)
        return;
    for (k = 0; k < EC_COUNT; k++) {
        enc_code *ec = &codes[k];
        memset(ec, 0, sizeof *ec);
        for (v = 0; v < 4096; v++) {
            unsigned n, sym = r15_decode(fixed_codes[k], v << 4, &n);
            if (sym > 256 || ec->len[sym] || n > 12)
                continue;
            ec->len[sym] = (uint8_t)n;
            ec->bits[sym] = (uint16_t)(v >> (12 - n));
            if (sym > ec->max_sym)
                ec->max_sym = sym;
        }
    }
    codes_ready = 1;
}

/* Return the inverse of a fixed code of the model. */
static const enc_code *enc_of(const r15_code *c)
{
    unsigned k;
    for (k = 0; k < EC_COUNT; k++)
        if (fixed_codes[k] == c)
            return &codes[k];
    return &codes[EC_HF0];   /* not reached */
}

/* Return the bits of a symbol, or a large cost if it has no code. */
static unsigned code_cost(const enc_code *ec, unsigned sym)
{
    return sym <= 256 && ec->len[sym] ? ec->len[sym] : 1000;
}

/* Return the bits of a long length code. NULL selects the plain code. */
static unsigned long_len_cost(const r15_code *c, unsigned code)
{
    if (c)
        return code_cost(enc_of(c), code);
    return code < 8 ? code + 1 : code < 256 ? 16 : 1000;
}

/* Return the longest long length code. */
static unsigned long_len_max(const r15_code *c)
{
    return c ? enc_of(c)->max_sym : 255;
}

/* ------------------------------------------------------------- output */

/* Return the bit output for the next item bits. */
static bitout *item_out(rar15_pack *p)
{
    return p->flags_open ? &p->items : &p->out;
}

/* Write a fixed code symbol. */
static void put_code(bitout *b, const r15_code *c, unsigned sym)
{
    const enc_code *ec = enc_of(c);
    bo_put(b, ec->bits[sym], ec->len[sym]);
}

/* Write the full bytes of the stream when there are many. */
static void write_out(rar15_pack *p, int all)
{
    bitout *o = &p->out;
    uint64_t acc;
    unsigned nacc;
    if (!all && o->len < OUT_FLUSH)
        return;
    if (all)
        bo_align(o);
    if (o->err && p->err == RK_OK)
        p->err = RK_E_NOMEM;
    if (p->err == RK_OK && o->len &&
        p->write(p->write_ctx, o->data, o->len))
        p->err = RK_E_IO;
    p->packed += o->len;
    acc = o->acc;
    nacc = o->nacc;
    bo_reset(o);
    bo_put(o, (uint32_t)acc, nacc);
}

/*
 * Write the open flags byte, then the items that it describes. Unused
 * flag bits at the end of a file are 0.
 */
static void flush_flags(rar15_pack *p)
{
    unsigned flags = (p->flags << (8 - p->nflags)) & 0xFF, moved, place;
    size_t i;

    place = p->c_place[flags];
    put_code(&p->out, &r15_HF2, place);
    r15_take_flags(&p->m, place, &moved);
    p->c_place[p->m.chset_c[place] >> 8] = (uint8_t)place;
    p->c_place[p->m.chset_c[moved] >> 8] = (uint8_t)moved;

    for (i = 0; i < p->items.len; i++)
        bo_put(&p->out, p->items.data[i], 8);
    bo_put(&p->out, (uint32_t)p->items.acc, p->items.nacc);
    if (p->items.err)
        p->out.err = 1;
    bo_reset(&p->items);
    p->flags_open = 0;
    p->m.flags_cnt = 0;
    write_out(p, 0);
}

/* Use one flag bit, as next_flag in the decoder does. */
static void put_flag(rar15_pack *p, unsigned bit)
{
    if (!p->flags_open) {
        p->flags_open = 1;
        p->flags = 0;
        p->nflags = 0;
    }
    p->flags = (p->flags << 1) | bit;
    p->nflags++;
    p->m.flags_cnt = (int)(8 - p->nflags);
    if (p->nflags == 8)
        flush_flags(p);
}

/* ------------------------------------------------------- item costs */

/* Return the flag bits of a literal (lit nonzero) or of a long match. */
static unsigned flag_cost(const r15_model *m, int lit)
{
    return (m->nlzb > m->nhfb) == !lit ? 1 : 2;
}

static unsigned short_head_cost(const r15_model *m);

/* Return the bits of the entry of the short match code. */
static unsigned short_entry_cost(const r15_model *m, unsigned entry)
{
    r15_short_code c = r15_short_code_of(m);
    return entry == c.var ? m->buf60 + 3 : c.lens[entry];
}

/*
 * Return nonzero if the decoder finds a short match entry from its bits.
 * The decoder tries the entries in order, so an earlier entry whose bits
 * are a prefix of these bits hides it (the far entry, while buf60 is 0).
 */
static int short_entry_ok(const r15_model *m, unsigned entry)
{
    r15_short_code c = r15_short_code_of(m);
    unsigned n = entry == c.var ? m->buf60 + 3 : c.lens[entry], j;
    for (j = 0; j < entry; j++) {
        unsigned nj = j == c.var ? m->buf60 + 3 : c.lens[j];
        unsigned mask = ~(0xFFu >> (nj < n ? nj : n)) & 0xFF;
        if (((c.xors[j] ^ c.xors[entry]) & mask) == 0)
            return 0;
    }
    return 1;
}

/* Return the bits that switch buf60, which changes the short match code. */
static unsigned switch_cost(const r15_model *m)
{
    return short_head_cost(m) + short_entry_cost(m, R15_SHORT_REP0) +
           code_cost(&codes[EC_L1], 0x101 - 2);
}

/* Return the bits before a short match entry: flags, and the repeat bit. */
static unsigned short_head_cost(const r15_model *m)
{
    return 2 + (m->l_count == 2);
}

/* Return the bits of the run mode escape that leaves run mode. */
static unsigned leave_cost(const r15_model *m)
{
    return code_cost(enc_of(r15_literal_code(m)), 0) + 1;
}

/*
 * Return the bits of an item, without the literal it replaces. A match
 * in run mode includes the escape that leaves run mode.
 */
static unsigned item_cost(const rar15_pack *p, const item *it)
{
    const r15_model *m = &p->m;
    unsigned c = m->st_mode && it->kind != IT_RUN ? leave_cost(m) : 0;
    unsigned code;

    switch (it->kind) {
    case IT_LAST:
        return c + 2 + (m->l_count == 2 ? 1 : short_entry_cost(m, R15_SHORT_LAST));
    case IT_SHORT:
        return c + short_head_cost(m) + short_entry_cost(m, it->len - 2) +
               code_cost(&codes[EC_HF2], p->a_place[it->dist - 1]);
    case IT_REP:
        code = it->len - 2 - r15_rep_bonus(m, it->dist);
        return c + short_head_cost(m) +
               short_entry_cost(m, R15_SHORT_LAST + it->rep) +
               code_cost(&codes[EC_L1], code);
    case IT_FAR:
        if (!short_entry_ok(m, R15_SHORT_FAR))
            c += switch_cost(m);
        return c + short_head_cost(m) + short_entry_cost(m, R15_SHORT_FAR) +
               code_cost(&codes[EC_L2], it->len - 5) + 15;
    case IT_LONG:
        code = it->len - r15_long_bonus(m, it->dist);
        return c + flag_cost(m, 0) +
               long_len_cost(r15_long_len_code(m), code) +
               code_cost(enc_of(r15_long_place_code(m)),
                         p->b_place[it->dist >> 7]) + 7;
    case IT_RUN:
        return leave_cost(m) + 1 +
               code_cost(&codes[EC_HF2], it->dist >> 5) + 5;
    default:
        return 1000;
    }
}

/* Keep an item if it saves more bits than the best so far. */
static void consider(const rar15_pack *p, item *best, int kind, unsigned len,
                     uint32_t dist, unsigned rep)
{
    item it;
    it.kind = kind;
    it.len = len;
    it.dist = dist;
    it.rep = rep;
    it.score = (int)(len * 9) - (int)item_cost(p, &it);
    if (it.score > best->score)
        *best = it;
}

/*
 * Add the ways to code a match of up to len bytes at dist.
 *   p, best - the encoder and the best item so far.
 *   len     - the match length that the data allows.
 *   dist    - the distance.
 */
static void consider_match(const rar15_pack *p, item *best, unsigned len,
                           uint32_t dist)
{
    const r15_model *m = &p->m;
    unsigned min, max;

    if (m->st_mode && dist <= RUN_DIST_MAX && len >= 3)
        consider(p, best, IT_RUN, len >= 4 ? 4 : 3, dist, 0);
    if (dist <= NEAR_DIST && len >= 2)
        consider(p, best, IT_SHORT, len > SHORT_MAX ? SHORT_MAX : len, dist, 0);
    if (dist < FAR_DIST) {
        min = r15_long_bonus(m, dist);
        max = min + long_len_max(r15_long_len_code(m));
        if (len >= min)
            consider(p, best, IT_LONG, len > max ? max : len, dist, 0);
    } else {
        max = 5 + codes[EC_L2].max_sym;
        if (len >= 5)
            consider(p, best, IT_FAR, len > max ? max : len, dist, 0);
    }
}

/*
 * Find the best item at a position. This searches the match finder, so
 * call it once for each position, in order.
 *   p    - the encoder.
 *   pos  - the position in the match finder buffer.
 *   left - the bytes from pos to the end of the file.
 * Returns an item with score 0 and kind IT_LIT if a literal is best.
 */
static item best_at(rar15_pack *p, size_t pos, size_t left)
{
    const r15_model *m = &p->m;
    lzmf *mf = &p->mf;
    item best;
    size_t dist = 0;
    unsigned k, len;

    memset(&best, 0, sizeof best);
    best.kind = IT_LIT;

    /* Repeat the last match. */
    if (m->last_dist && m->last_dist <= pos && m->last_len >= 2 &&
        m->last_len <= left &&
        lzmf_match_len(mf, pos, m->last_dist) >= m->last_len)
        consider(p, &best, IT_LAST, m->last_len, m->last_dist, 0);

    /* The last four distances. */
    for (k = 1; k <= 4; k++) {
        uint32_t d = m->old_dist[(m->old_dist_ptr - k) & 3];
        unsigned min, max;
        if (d == 0 || d > pos)
            continue;
        len = lzmf_match_len(mf, pos, d);
        if (len > left)
            len = (unsigned)left;
        min = 2 + r15_rep_bonus(m, d);
        /* With the newest distance, code 0x101 - 2 switches buf60. */
        max = min + codes[EC_L1].max_sym - (k == 1);
        if (len >= min)
            consider(p, &best, IT_REP, len > max ? max : len, d, k);
        consider_match(p, &best, len, d);
    }

    /* The cheapest places of the short distance list, for length 2. */
    for (k = 0; k < NEAR_TRIES; k++) {
        uint32_t d = (uint32_t)m->chset_a[k] + 1;
        if (d > pos)
            continue;
        len = lzmf_match_len(mf, pos, d);
        if (len > left)
            len = (unsigned)left;
        consider_match(p, &best, len, d);
    }

    /* The longest new match. */
    len = lzmf_find(mf, pos, &dist);
    if (len > left)
        len = (unsigned)left;
    if (len >= 2 && dist > 0)
        consider_match(p, &best, len, (uint32_t)dist);
    return best;
}

/* ------------------------------------------------------ writing items */

/* Write the flags and the repeat bit of a short match entry. */
static void short_head(rar15_pack *p, unsigned entry)
{
    r15_model *m = &p->m;
    r15_short_code c;
    unsigned n;

    put_flag(p, 0);
    put_flag(p, 0);
    m->num_huf = 0;
    if (m->l_count == 2) {
        if (entry == R15_SHORT_LAST) {
            bo_put(item_out(p), 1, 1);   /* repeat the last match again */
            return;
        }
        bo_put(item_out(p), 0, 1);
        m->l_count = 0;
    }
    c = r15_short_code_of(m);
    n = entry == c.var ? m->buf60 + 3 : c.lens[entry];
    bo_put(item_out(p), (unsigned)c.xors[entry] >> (8 - n), n);
    if (entry == R15_SHORT_LAST)
        m->l_count++;
    else
        m->l_count = 0;
}

/* Leave run mode: the escape place 0, then a 1 bit. */
static void leave_run(rar15_pack *p)
{
    put_code(item_out(p), r15_literal_code(&p->m), 0);
    bo_put(item_out(p), 1, 1);
    p->m.num_huf = 0;
    p->m.st_mode = 0;
}

/* Write a literal. */
static void put_literal(rar15_pack *p, uint8_t byte)
{
    r15_model *m = &p->m;
    unsigned place = p->lit_place[byte], moved;

    if (m->st_mode) {
        put_code(item_out(p), r15_literal_code(m), place + 1);
    } else {
        if (m->nlzb > m->nhfb)
            put_flag(p, 0);
        put_flag(p, 1);
        put_code(item_out(p), r15_literal_code(m), place);
        r15_count_literal(m);
    }
    r15_take_literal(m, place, &moved);
    p->lit_place[m->chset[place] >> 8] = (uint8_t)place;
    p->lit_place[m->chset[moved] >> 8] = (uint8_t)moved;
}

/* Write a long match: flags, length code, list B place and 7 bits. */
static void put_long(rar15_pack *p, unsigned len, uint32_t dist)
{
    r15_model *m = &p->m;
    const r15_code *lc = r15_long_len_code(m);
    unsigned code = len - r15_long_bonus(m, dist), old_avr2 = m->avr_ln2;
    unsigned place = p->b_place[dist >> 7], moved;
    bitout *b;

    if (m->nlzb <= m->nhfb)
        put_flag(p, 0);
    put_flag(p, 1);
    r15_long_start(m);
    b = item_out(p);
    if (lc)
        put_code(b, lc, code);
    else if (code < 8)
        bo_put(b, 1, code + 1);
    else
        bo_put(b, code, 16);
    put_code(b, r15_long_place_code(m), place);
    r15_take_long_high(m, code, place, &moved);
    p->b_place[m->chset_b[place] >> 8] = (uint8_t)place;
    p->b_place[m->chset_b[moved] >> 8] = (uint8_t)moved;
    bo_put(b, dist & 0x7F, 7);
    r15_new_match(m, dist, r15_long_finish(m, code, dist, old_avr2));
}

/* Write an item that the parse selected. */
static void put_item(rar15_pack *p, const item *it)
{
    r15_model *m = &p->m;
    unsigned place, moved;

    if (m->st_mode && it->kind != IT_RUN)
        leave_run(p);
    switch (it->kind) {
    case IT_LAST:
        short_head(p, R15_SHORT_LAST);
        break;
    case IT_SHORT:
        short_head(p, it->len - 2);
        place = p->a_place[it->dist - 1];
        put_code(item_out(p), &r15_HF2, place);
        r15_take_short_dist(m, it->len - 2, place, &moved);
        p->a_place[m->chset_a[place]] = (uint8_t)place;
        p->a_place[m->chset_a[moved]] = (uint8_t)moved;
        r15_new_match(m, it->dist, it->len);
        break;
    case IT_REP:
        short_head(p, R15_SHORT_LAST + it->rep);
        put_code(item_out(p), &r15_L1,
                 it->len - 2 - r15_rep_bonus(m, it->dist));
        r15_new_match(m, it->dist, it->len);
        break;
    case IT_FAR:
        if (!short_entry_ok(m, R15_SHORT_FAR)) {
            /* Switch buf60, so that the far entry has its own bits. */
            short_head(p, R15_SHORT_REP0);
            put_code(item_out(p), &r15_L1, 0x101 - 2);
            m->buf60 ^= 1;
        }
        short_head(p, R15_SHORT_FAR);
        put_code(item_out(p), &r15_L2, it->len - 5);
        bo_put(item_out(p), it->dist & 0x7FFF, 15);
        m->last_len = it->len;
        m->last_dist = it->dist;
        break;
    case IT_LONG:
        put_long(p, it->len, it->dist);
        break;
    case IT_RUN:
        put_code(item_out(p), r15_literal_code(m), 0);
        bo_put(item_out(p), it->len == 4, 2);   /* 0, then the length bit */
        put_code(item_out(p), &r15_HF2, it->dist >> 5);
        bo_put(item_out(p), it->dist & 31, 5);
        break;
    default:
        break;
    }
}

/* ---------------------------------------------------------------- pack */

/* Free the encoder. NULL is accepted. */
static void rar15_pack_free(rar15_pack *p)
{
    if (p) {
        lzmf_free(&p->mf);
        bo_free(&p->items);
        bo_free(&p->out);
        free(p);
    }
}

/* Make the reverse maps of the model lists. */
static void make_places(rar15_pack *p)
{
    unsigned i;
    for (i = 0; i < 256; i++) {
        p->lit_place[p->m.chset[i] >> 8] = (uint8_t)i;
        p->a_place[p->m.chset_a[i]] = (uint8_t)i;
        p->b_place[p->m.chset_b[i] >> 8] = (uint8_t)i;
        p->c_place[p->m.chset_c[i] >> 8] = (uint8_t)i;
    }
}

/*
 * Make an encoder.
 *   a - the pack arguments: the source, the size, the level, and if
 *       more files can follow (a->state).
 * Returns the encoder, or NULL if there is not enough memory.
 */
static rar15_pack *rar15_pack_new(const rk_pack_args *a)
{
    static const struct { unsigned chain, nice; int lazy; } levels[6] = {
        { 0, 0, 0 }, { 4, 32, 0 }, { 16, 64, 1 }, { 32, 128, 1 },
        { 64, 192, 1 }, { 256, MAX_LEN15, 1 }
    };
    int level = a->level < 1 ? 1 : a->level > 5 ? 5 : a->level;
    rar15_pack *p = (rar15_pack *)calloc(1, sizeof *p);
    lzmf_cfg mc;

    if (!p)
        return NULL;
    make_codes();
    p->chain = levels[level].chain;
    p->nice = levels[level].nice;
    p->lazy = levels[level].lazy;
    memset(&mc, 0, sizeof mc);
    mc.dict = DICT15;
    mc.max_len = MAX_LEN15;
    mc.chain = p->chain;
    mc.nice = p->nice;
    mc.more = a->state != NULL;
    if (lzmf_init(&p->mf, a->in, a->in_ctx, a->unpacked, &mc) != RK_OK) {
        free(p);
        return NULL;
    }
    r15_init(&p->m);
    make_places(p);
    return p;
}

/* Code all bytes of the source with the greedy or lazy parse. */
static rk_status encode(rar15_pack *p)
{
    lzmf *mf = &p->mf;
    item cur, next;
    int have_next = 0;

    for (;;) {
        size_t left = lzmf_fill(mf), pos = mf->pos;
        if (mf->err)
            return (rk_status)mf->err;
        if (left == 0)
            break;
        cur = have_next ? next : best_at(p, pos, left);
        have_next = 0;

        /* Lazy search: a literal now can give a better match next. */
        if (cur.kind != IT_LIT && p->lazy && cur.len < p->nice &&
            left > cur.len) {
            next = best_at(p, pos + 1, left - 1);
            if (next.score > cur.score + 9)
                have_next = 1;
        }
        if (cur.kind != IT_LIT && !have_next) {
            put_item(p, &cur);
            mf->pos += cur.len;
        } else {
            put_literal(p, mf->buf[pos]);
            mf->pos++;
        }
        if (p->err != RK_OK)
            return (rk_status)p->err;
    }
    return RK_OK;
}

rk_status rk_rar15_pack(rk_pack_args *a)
{
    rar15_pack *p = a->state ? (rar15_pack *)*a->state : NULL;
    rk_status st;

    a->packed = 0;
    /*
     * A solid file continues the model and the dictionary of the file
     * before it. Other files start again.
     */
    if (p && a->solid) {
        lzmf_next_source(&p->mf, a->in, a->in_ctx, a->unpacked);
    } else {
        rar15_pack_free(p);
        p = rar15_pack_new(a);
        if (a->state)
            *a->state = p;
    }
    if (!p)
        return RK_E_NOMEM;

    p->write = a->out;
    p->write_ctx = a->out_ctx;
    p->packed = 0;
    p->err = RK_OK;
    r15_start_file(&p->m);
    p->flags_open = 0;
    st = encode(p);
    if (st == RK_OK) {
        if (p->flags_open)
            flush_flags(p);
        write_out(p, 1);
        st = (rk_status)p->err;
    }
    if (st == RK_OK)
        st = rk_source_at_end(a->in, a->in_ctx);
    a->packed = p->packed;
    if (!a->state)
        rar15_pack_free(p);
    return st;
}

void rk_rar15_pack_free(void *state)
{
    rar15_pack_free((rar15_pack *)state);
}
