/*
 * rarkit - the shared LZ encoder of the RAR formats.
 *
 * Written from the AI assistant's own knowledge of the formats, not
 * clean-room: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md. See lzenc.h for the parts that a format gives.
 *
 * SPDX-License-Identifier: MIT
 */
#include "lzenc.h"
#include "rar_lz.h"

#include <stdlib.h>
#include <string.h>

#define CHUNK_TOKENS  4096u      /* tokens in one step of the block split */
#define BLOCK_TOKENS  (1u << 17) /* most tokens in one block */
#define OPT_SPAN      4096u      /* positions in one price-based parse */
#define OPT_MATCHES   16u        /* matches kept for each position */

static const lzlevel levels[6] = {
    { 0, 0, LZ_PARSE_GREEDY },     /* 0: store, not used here */
    { 4, 32, LZ_PARSE_GREEDY },
    { 16, 64, LZ_PARSE_LAZY },
    { 8, 48, LZ_PARSE_PRICE },
    { 32, 128, LZ_PARSE_PRICE },
    { 96, 384, LZ_PARSE_PRICE },
};

/* ------------------------------------------------------ slot helpers */

unsigned lz_top_bit(uint32_t v)
{
    unsigned n = 0;
    while (v >>= 1)
        n++;
    return n;
}

unsigned lz_len_slot(unsigned v, unsigned *nbits, unsigned *extra)
{
    unsigned bits;
    if (v < 8) {
        *nbits = 0;
        *extra = 0;
        return v;
    }
    bits = lz_top_bit(v) - 2;
    *nbits = bits;
    *extra = v & ((1u << bits) - 1);
    return 4 * (bits + 1) + ((v >> bits) & 3);
}

unsigned lz_dist_slot(uint32_t dist, unsigned *nbits, uint32_t *extra)
{
    uint32_t v = dist - 1;
    unsigned bits;
    if (v < 4) {
        *nbits = 0;
        *extra = 0;
        return v;
    }
    bits = lz_top_bit(v) - 1;
    *nbits = bits;
    *extra = v & ((1u << bits) - 1);
    return 2 * (bits + 1) + ((v >> bits) & 1);
}

unsigned lz_rar_min_len(uint32_t dist)
{
    return dist <= 256 ? 2 : 3 + lz_rar_bonus(dist);
}

unsigned lz_rar_dist_class(uint32_t dist)
{
    return dist <= 256 ? 0 : 1 + lz_rar_bonus(dist);
}

unsigned lz_rar_dist_slot(uint32_t dist, unsigned *nbits, uint32_t *extra)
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

unsigned lz_rar_short_slot(uint32_t dist)
{
    unsigned s = 7;
    while (rk_lz_sddecode[s] > dist - 1)
        s--;
    return s;
}

void lz_rar_class_prices(lzenc *e, unsigned rep_first, unsigned match_first)
{
    unsigned max = e->fmt->max_len, l, c, nb, ex;
    uint32_t *mp = e->match_price;

    for (l = 2; l <= max; l++) {
        unsigned slot = lz_len_slot(l - 2, &nb, &ex);
        e->rep_len_price[l] = e->price[rep_first + slot] + nb;
    }
    for (c = 0; c < LZ_CLASSES; c++, mp += max + 1) {
        unsigned bonus = c > 0 ? c - 1 : 0;
        for (l = 3 + bonus; l <= max; l++) {
            unsigned slot = lz_len_slot(l - 3 - bonus, &nb, &ex);
            mp[l] = e->price[match_first + slot] + nb;
        }
    }
}

/* ------------------------------------------------------------ tables */

void lz_make_tables(const lzformat *fmt, const uint32_t *freq, lztables *t)
{
    unsigned k;
    for (k = 0; k < fmt->ntables; k++) {
        unsigned s = fmt->table_start[k], n = fmt->table_start[k + 1] - s;
        huff_lengths(freq + s, n, 15, t->lens + s);
        huff_codes(t->lens + s, n, t->codes + s);
    }
}

/* Make only the code lengths of all tables. */
static void make_lengths(const lzformat *fmt, const uint32_t *freq,
                         uint8_t *lens)
{
    unsigned k;
    for (k = 0; k < fmt->ntables; k++) {
        unsigned s = fmt->table_start[k];
        huff_lengths(freq + s, fmt->table_start[k + 1] - s, 15, lens + s);
    }
}

/*
 * Code the table lengths with runs. Symbols 16 and 17 repeat the last
 * length; 18 and 19 give zeros. Even symbols take 3 bits of count (3 to
 * 10), odd symbols take 7 bits (11 to 138).
 * Returns the number of items.
 */
static size_t rle_lengths(const uint8_t *lens, const uint8_t *old,
                          size_t total, lzrle *items)
{
    size_t i = 0, n = 0;
    while (i < total) {
        uint8_t v = lens[i];
        size_t run = 1;
        while (i + run < total && lens[i + run] == v && run < 138)
            run++;
        if (run >= 3 && (v == 0 || (i > 0 && lens[i - 1] == v))) {
            uint8_t base = v == 0 ? 18 : 16;
            if (run >= 11) {
                items[n].sym = (uint8_t)(base + 1);
                items[n].extra = (uint8_t)(run - 11);
            } else {
                items[n].sym = base;
                items[n].extra = (uint8_t)(run - 3);
            }
            i += run;
        } else {
            items[n].sym = old ? (uint8_t)((v - old[i]) & 15) : v;
            items[n].extra = 0;
            i++;
        }
        n++;
    }
    return n;
}

void lz_plan_tables(const lzformat *fmt, const uint8_t *lens,
                    const uint8_t *old, lzplan *p)
{
    uint32_t freq[LZ_BC];
    size_t k;

    p->nitems = rle_lengths(lens, old, fmt->table_start[fmt->ntables],
                            p->items);
    memset(freq, 0, sizeof freq);
    for (k = 0; k < p->nitems; k++)
        freq[p->items[k].sym]++;
    huff_lengths(freq, LZ_BC, 15, p->blen);
}

unsigned lz_put_tables(bitout *b, const lzplan *p)
{
    uint16_t bcode[LZ_BC];
    unsigned i, bits = 0;
    size_t k;

    huff_codes(p->blen, LZ_BC, bcode);

    /* Bit length code: 4 bits each. 15 is an escape for 15 or zeros. */
    for (i = 0; i < LZ_BC;) {
        unsigned run = 0;
        while (i + run < LZ_BC && p->blen[i + run] == 0 && run < 17)
            run++;
        if (run >= 3) {
            if (b) {
                bo_put(b, 15, 4);
                bo_put(b, run - 2, 4);
            }
            bits += 8;
            i += run;
        } else {
            unsigned esc = p->blen[i] == 15;
            if (b) {
                bo_put(b, p->blen[i], 4);
                if (esc)
                    bo_put(b, 0, 4);
            }
            bits += esc ? 8 : 4;
            i++;
        }
    }

    for (k = 0; k < p->nitems; k++) {
        unsigned s = p->items[k].sym, nx = s < 16 ? 0 : (s & 1) ? 7 : 3;
        if (b) {
            bo_put(b, bcode[s], p->blen[s]);
            bo_put(b, p->items[k].extra, nx);
        }
        bits += p->blen[s] + nx;
    }
    return bits;
}

/*
 * Return the bits of a block with the given symbol counts: its tables
 * and its symbols. Extra bits are left out, because they do not depend
 * on the tables.
 */
static uint64_t block_bits(const lzformat *fmt, const uint32_t *freq)
{
    uint8_t lens[LZ_MAX_SYMS];
    lzplan p;
    uint64_t bits;
    unsigned i, total = fmt->table_start[fmt->ntables];

    make_lengths(fmt, freq, lens);
    lz_plan_tables(fmt, lens, NULL, &p);
    bits = lz_put_tables(NULL, &p);
    for (i = 0; i < total; i++)
        bits += (uint64_t)freq[i] * lens[i];
    return bits;
}

/* ------------------------------------------------------------ prices */

/*
 * Set the symbol prices from code lengths. A symbol that has no code
 * gets one bit more than the longest code of its table, because it can
 * get a code in the next block. The price-based parse also gets the
 * length price tables of the format.
 */
static void set_prices(lzenc *e, const uint8_t *lens)
{
    const lzformat *f = e->fmt;
    unsigned k, i;
    for (k = 0; k < f->ntables; k++) {
        unsigned longest = 0;
        for (i = f->table_start[k]; i < f->table_start[k + 1]; i++)
            if (lens[i] > longest)
                longest = lens[i];
        longest = longest < 15 ? longest + 1 : 15;
        for (i = f->table_start[k]; i < f->table_start[k + 1]; i++)
            e->price[i] = (uint8_t)(lens[i] ? lens[i] : longest);
    }
    if (e->cfg.parse == LZ_PARSE_PRICE)
        f->class_prices(e);
}

/* ------------------------------------------------------------ blocks */

/*
 * Write tokens as one block, then move the tokens after them to the
 * start of e->tok.
 */
static rk_status flush_block(lzenc *e, size_t count, int last)
{
    rk_status st = e->fmt->write_block(e, count, last);
    if (st != RK_OK)
        return st;
    memmove(e->tok, e->tok + count, (e->ntok - count) * sizeof *e->tok);
    e->ntok -= count;
    e->chunk_start -= count;
    return RK_OK;
}

/*
 * End a chunk of tokens: the tokens from e->chunk_start to e->ntok.
 *
 * Blocks are made of chunks. A new chunk joins the open block if one
 * block costs fewer bits than two blocks with their own tables;
 * otherwise the open block is written and the chunk starts a new one.
 * Then the prices follow the counts of the chunk.
 *   e    - the encoder.
 *   last - nonzero at the end of the file: write all tokens.
 * Returns RK_OK or an error from write_block.
 */
static rk_status end_chunk(lzenc *e, int last)
{
    const lzformat *f = e->fmt;
    uint32_t chunk[LZ_MAX_SYMS], both[LZ_MAX_SYMS];
    uint8_t lens[LZ_MAX_SYMS];
    unsigned i, total = f->table_start[f->ntables];
    rk_status st = RK_OK;

    memset(chunk, 0, sizeof chunk);
    f->count(e->tok + e->chunk_start, e->ntok - e->chunk_start, chunk);
    if (e->chunk_start > 0) {
        for (i = 0; i < total; i++)
            both[i] = e->blk_freq[i] + chunk[i];
        if (block_bits(f, e->blk_freq) + block_bits(f, chunk) <
                block_bits(f, both) ||
            e->ntok > BLOCK_TOKENS - CHUNK_TOKENS) {
            st = flush_block(e, e->chunk_start, 0);
            memcpy(e->blk_freq, chunk, sizeof chunk);
        } else {
            memcpy(e->blk_freq, both, sizeof both);
        }
    } else {
        memcpy(e->blk_freq, chunk, sizeof chunk);
    }
    e->chunk_start = e->ntok;

    if (st == RK_OK && last && e->ntok > 0)
        return flush_block(e, e->ntok, 1);
    make_lengths(f, chunk, lens);
    set_prices(e, lens);
    return st;
}

rk_status lz_add_token(lzenc *e, const lztoken *t)
{
    e->tok[e->ntok++] = *t;
    return e->ntok - e->chunk_start == CHUNK_TOKENS ? end_chunk(e, 0) : RK_OK;
}

/* Return the length that the decoder adds to a repeat at dist. */
static unsigned rep_bonus(const lzformat *fmt, uint32_t dist)
{
    return fmt->rep_bonus ? fmt->rep_bonus(dist) : 0;
}

/*
 * Change the distance history as the decoder does for a token.
 *   fmt      - the format: it selects how a repeat changes the history.
 *   rep      - the last four distances, newest first.
 *   last_len - the length of the last match.
 *   t        - the token.
 */
static void track(const lzformat *fmt, uint32_t *rep, unsigned *last_len,
                  const lztoken *t)
{
    unsigned i;
    if (fmt->push_history && t->kind != TOK_LIT && t->kind != TOK_FILTER) {
        /* RAR 2.0: every match adds its distance, also a repeat. */
        uint32_t d = t->kind == TOK_MATCH ? t->val
                   : t->kind == TOK_REP ? rep[t->val] : rep[0];
        memmove(rep + 1, rep, 3 * sizeof rep[0]);
        rep[0] = d;
        if (t->kind != TOK_LAST)
            *last_len = t->len;
        return;
    }
    if (t->kind == TOK_MATCH) {
        memmove(rep + 1, rep, 3 * sizeof rep[0]);
        rep[0] = t->val;
        *last_len = t->len;
    } else if (t->kind == TOK_REP) {
        uint32_t d = rep[t->val];
        for (i = t->val; i > 0; i--)
            rep[i] = rep[i - 1];
        rep[0] = d;
        *last_len = t->len;
    }
}

/* Add a token that the parse selected. */
static rk_status emit(lzenc *e, const lztoken *sel)
{
    lztoken t = *sel;
    t.bonus = t.kind == TOK_REP ? (uint8_t)rep_bonus(e->fmt, e->rep[t.val]) : 0;
    if (e->fmt->before_token) {
        rk_status st = e->fmt->before_token(e, &t);
        if (st != RK_OK)
            return st;
    }
    e->fpos += t.len;
    track(e->fmt, e->rep, &e->last_len, &t);
    return lz_add_token(e, &t);
}

/* ------------------------------------------------ greedy and lazy parse */

/* A choice of how to code the bytes at one position. */
typedef struct choice {
    lztoken t;
    int     score;      /* bits saved, estimated; higher is better */
} choice;

/*
 * Estimated bits that a token saves over literals. A literal costs about
 * 8 bits; the token costs its symbol and its extra bits.
 */
static int token_score(const lztoken *t)
{
    int cost;
    switch (t->kind) {
    case TOK_LAST:  cost = 5;  break;
    case TOK_REP:   cost = 8 + (int)t->val; break;
    default:        cost = 12 + (int)lz_top_bit(t->val); break;
    }
    return (int)t->len * 8 - cost;
}

/* Keep a candidate if it is better than the best so far. */
static void consider(choice *best, int kind, unsigned len, uint32_t val)
{
    choice c;
    c.t.kind = (uint8_t)kind;
    c.t.len = len;
    c.t.val = val;
    c.score = token_score(&c.t);
    if (c.score > best->score)
        *best = c;
}

/*
 * Find the best way to code the bytes at a position. This searches the
 * match finder, so call it once for each position, in order.
 * Returns a choice with length 0 if a literal is best.
 */
static choice best_at(lzenc *e, size_t pos)
{
    choice best;
    size_t dist = 0;
    unsigned i, len;

    memset(&best, 0, sizeof best);

    /* Matches at the last four distances. */
    for (i = 0; i < 4; i++) {
        uint32_t d = e->rep[i];
        if (d == 0 || d > pos)
            continue;
        len = lzmf_match_len(&e->mf, pos, d);
        if (len < 2 + rep_bonus(e->fmt, d))
            continue;
        consider(&best, TOK_REP, len, i);
        if (i == 0 && e->last_len >= 2 && len >= e->last_len)
            consider(&best, TOK_LAST, e->last_len, 0);
    }

    /* A new match. Far matches must be longer in some formats. */
    len = lzmf_find(&e->mf, pos, &dist);
    if (len > 0 && len >= e->fmt->min_len((uint32_t)dist))
        consider(&best, TOK_MATCH, len, (uint32_t)dist);
    return best;
}

/* Code all bytes of the source with the greedy or lazy parse. */
static rk_status encode_fast(lzenc *e)
{
    lzmf *mf = &e->mf;
    choice cur, next;
    int have_next = 0;
    rk_status st = RK_OK;

    for (;;) {
        size_t left = lzmf_fill(mf), pos = mf->pos;
        lztoken lit;

        if (mf->err)
            return (rk_status)mf->err;
        if (left == 0)
            break;
        if (have_next)
            cur = next;
        else
            cur = best_at(e, pos);
        have_next = 0;

        /* Lazy search: a literal now can give a better match next. */
        if (cur.t.len > 0 && e->cfg.parse == LZ_PARSE_LAZY &&
            cur.t.len < e->cfg.nice && left > cur.t.len) {
            next = best_at(e, pos + 1);
            if (next.score > cur.score + 8)
                have_next = 1;
        }

        if (cur.t.len > 0 && !have_next) {
            st = emit(e, &cur.t);
            mf->pos += cur.t.len;
        } else {
            lit.kind = TOK_LIT;
            lit.len = 1;
            lit.val = mf->buf[pos];
            st = emit(e, &lit);
            mf->pos++;
        }
        if (st != RK_OK)
            return st;
    }
    return RK_OK;
}

/* ------------------------------------------------- price-based parse */

/*
 * One position of a price-based parse. The node holds the cheapest
 * known way to reach the position from the start of the span, and the
 * distance history at the end of that way.
 */
typedef struct lznode {
    uint32_t price;     /* bits from the start of the span */
    uint32_t from;      /* node of the token before */
    lztoken  t;         /* the token that reaches this node */
    uint32_t rep[4];    /* distance history after t */
    unsigned last_len;  /* last match length after t */
} lznode;

/* Keep a way to reach node j if it is cheaper than the known way. */
static void relax(lznode *node, uint32_t i, uint32_t j, uint32_t price,
                  int kind, unsigned len, uint32_t val)
{
    uint32_t p = node[i].price + price;
    if (p < node[j].price) {
        node[j].price = p;
        node[j].from = i;
        node[j].t.kind = (uint8_t)kind;
        node[j].t.len = len;
        node[j].t.val = val;
    }
}

/*
 * Make a long token the only way to the end of the span. The parse
 * takes such a token without a price check, to save time.
 */
static void end_with(lznode *node, uint32_t i, int kind, unsigned len,
                     uint32_t val)
{
    lznode *n = &node[i + len];
    n->from = i;
    n->t.kind = (uint8_t)kind;
    n->t.len = len;
    n->t.val = val;
}

/*
 * Parse one span of up to OPT_SPAN positions: find the cheapest list of
 * tokens with the current prices, then emit it.
 *
 * Each node gets the cheapest way to reach it. From each reached node,
 * the parse tries a literal, each length of each repeated distance, and
 * each length of each match that the finder gives. A match of the nice
 * length or longer ends the span, so that long runs cost little time.
 *   e    - the encoder.
 *   left - the bytes from mf->pos to the end of the data, 1 or more.
 * Returns RK_OK or an error from emit.
 */
static rk_status parse_span(lzenc *e, size_t left)
{
    const lzformat *f = e->fmt;
    lzmf *mf = &e->mf;
    lznode *node = e->node;
    size_t p0 = mf->pos;
    uint32_t n = left < OPT_SPAN ? (uint32_t)left : OPT_SPAN;
    uint32_t i, j, count;
    lzmatch m[OPT_MATCHES];
    rk_status st = RK_OK;

    for (j = 0; j <= n; j++)
        node[j].price = LZ_NO_PRICE;
    node[0].price = 0;
    memcpy(node[0].rep, e->rep, sizeof node[0].rep);
    node[0].last_len = e->last_len;

    for (i = 0; i < n; i++) {
        lznode *cur = &node[i];
        size_t pos = p0 + i;
        uint32_t room = n - i;
        unsigned k, len, lo, nm, rb;

        if (i > 0) {
            /* The history after the token that reaches this node. */
            const lznode *from = &node[cur->from];
            memcpy(cur->rep, from->rep, sizeof cur->rep);
            cur->last_len = from->last_len;
            track(f, cur->rep, &cur->last_len, &cur->t);
        }
        /* Literal. */
        relax(node, i, i + 1, e->price[mf->buf[pos]], TOK_LIT, 1,
              mf->buf[pos]);

        /* Repeated distances, and the repeat of the last match. */
        for (k = 0; k < 4; k++) {
            uint32_t d = cur->rep[k], sym;
            if (d == 0 || d > pos)
                continue;
            len = lzmf_match_len(mf, pos, d);
            if (len < 2)
                continue;
            if (len >= e->cfg.nice) {
                end_with(node, i, TOK_REP, len, k);
                n = i + len;
                goto done;
            }
            sym = e->price[f->sym_rep0 + k];
            if (len > room)
                len = room;
            rb = rep_bonus(f, d);
            for (lo = 2 + rb; lo <= len; lo++)
                relax(node, i, i + lo, sym + e->rep_len_price[lo - rb],
                      TOK_REP, lo, k);
            if (k == 0 && cur->last_len >= 2 && len >= cur->last_len)
                relax(node, i, i + cur->last_len, e->price[f->sym_last],
                      TOK_LAST, cur->last_len, 0);
        }

        /* New matches, shortest first. */
        nm = lzmf_find_all(mf, pos, m, OPT_MATCHES);
        if (nm > 0 && m[nm - 1].len >= e->cfg.nice) {
            end_with(node, i, TOK_MATCH, m[nm - 1].len, m[nm - 1].dist);
            n = i + m[nm - 1].len;
            goto done;
        }
        lo = 2;
        for (k = 0; k < nm; k++) {
            uint32_t d = m[k].dist, dp = f->dist_price(e, d);
            const uint32_t *mp = e->match_price +
                                 (size_t)f->dist_class(d) * (f->max_len + 1);
            unsigned l = f->min_len(d);
            if (l < lo)
                l = lo;
            len = m[k].len > room ? room : m[k].len;
            if (l == 2 && f->short_price && l <= len) {
                relax(node, i, i + 2, f->short_price(e, d), TOK_MATCH, 2, d);
                l++;
            }
            for (; l <= len; l++)
                relax(node, i, i + l, dp + mp[l], TOK_MATCH, l, d);
            lo = m[k].len + 1;
        }
    }

done:
    /* Follow the cheapest way back from the end, then emit it in order. */
    count = 0;
    for (j = n; j > 0; j = node[j].from)
        e->path[count++] = j;
    while (count-- > 0 && st == RK_OK)
        st = emit(e, &node[e->path[count]].t);
    mf->pos = p0 + n;
    return st;
}

/* Code all bytes of the source with the price-based parse. */
static rk_status encode_price(lzenc *e)
{
    lzmf *mf = &e->mf;
    rk_status st = RK_OK;

    while (st == RK_OK) {
        size_t left = lzmf_fill(mf);
        if (mf->err)
            return (rk_status)mf->err;
        if (left == 0)
            break;
        st = parse_span(e, left);
    }
    return st;
}

rk_status lz_encode(lzenc *e)
{
    rk_status st = e->cfg.parse == LZ_PARSE_PRICE ? encode_price(e)
                                                  : encode_fast(e);
    if (st == RK_OK && e->ntok > 0)
        st = end_chunk(e, 1);
    return st;
}

/* ---------------------------------------------------------- lifetime */

void lz_free(lzenc *e)
{
    if (!e)
        return;
    lzmf_free(&e->mf);
    bo_free(&e->body);
    free(e->tok);
    free(e->node);
    free(e->path);
    free(e->rep_len_price);
    free(e->match_price);
    free(e);
}

lzenc *lz_new(const lzformat *fmt, int level, size_t dict, rk_source_fn in,
              void *in_ctx, uint64_t size, int more)
{
    lzenc *e = (lzenc *)calloc(1, sizeof *e);
    uint8_t lens[LZ_MAX_SYMS];
    lzmf_cfg mc;
    int price;

    if (!e)
        return NULL;
    e->fmt = fmt;
    e->cfg = levels[level < 1 ? 1 : level > 5 ? 5 : level];
    if (e->cfg.nice > fmt->max_len)
        e->cfg.nice = fmt->max_len;
    price = e->cfg.parse == LZ_PARSE_PRICE;
    e->tok = (lztoken *)malloc(BLOCK_TOKENS * sizeof *e->tok);
    if (price) {
        /* A span can end with a long match after its last position. */
        size_t nodes = OPT_SPAN + fmt->max_len + 1;
        e->node = (lznode *)malloc(nodes * sizeof *e->node);
        e->path = (uint32_t *)malloc(nodes * sizeof *e->path);
        e->rep_len_price = (uint32_t *)calloc(fmt->max_len + 1,
                                              sizeof *e->rep_len_price);
        e->match_price = (uint32_t *)calloc(
            (size_t)LZ_CLASSES * (fmt->max_len + 1), sizeof *e->match_price);
    }
    memset(&mc, 0, sizeof mc);
    mc.dict = dict;
    mc.max_len = fmt->max_len;
    mc.chain = e->cfg.chain;
    mc.nice = e->cfg.nice;
    mc.ahead = price ? OPT_SPAN : 0;
    mc.tree = price;
    mc.more = more;
    if (!e->tok ||
        (price && (!e->node || !e->path || !e->rep_len_price ||
                   !e->match_price)) ||
        lzmf_init(&e->mf, in, in_ctx, size, &mc) != RK_OK) {
        lz_free(e);
        return NULL;
    }
    fmt->default_lens(lens);
    set_prices(e, lens);
    return e;
}

void lz_next_source(lzenc *e, rk_source_fn in, void *in_ctx, uint64_t size)
{
    lzmf_next_source(&e->mf, in, in_ctx, size);
}
