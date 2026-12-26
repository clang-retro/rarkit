/*
 * rarkit - RAR 5.0 compression (algorithm version 0).
 *
 * This encoder writes the stream that codec_rar5.c reads. It was written
 * from the AI assistant's own knowledge of the format, not clean-room:
 * see docs/clean-room.md and the "A" rows in docs/format-sources.md.
 *
 * The encoder finds matches with hash chains or binary trees (lzpack.c)
 * and collects tokens: literals, new matches, matches at one of the last
 * four distances, and the "repeat last match" symbol. Low levels take
 * the best token at each position; high levels find the cheapest list of
 * tokens by bit prices. Each block of tokens gets its own Huffman
 * tables. The encoder writes no filters. See docs/design.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzpack.h"
#include "x86filter.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- limits */

#define NC            306   /* literals, filter, repeats and length slots */
#define DC            64    /* distance slots, algorithm version 0 */
#define LDC           16    /* low distance bits */
#define RC            44    /* length slots for repeated distances */
#define BC            20    /* bit length code */
#define TABLES        (NC + DC + LDC + RC)

#define MAX_LEN       4097u      /* longest length that a slot can give */
#define CHUNK_TOKENS  4096u      /* tokens in one step of the block split */
#define BLOCK_TOKENS  (1u << 17) /* most tokens in one block */

/* Main table symbols. */
#define SYM_FILTER      256      /* a filter range follows */
#define SYM_REPEAT_LAST 257      /* last distance and last length */
#define SYM_REP0        258      /* 258 to 261: one of the last distances */
#define SYM_MATCH0      262      /* 262 and up: length slots */

#define FILTER_E8E9     2        /* filter type: x86 CALL and JMP */
#define XQ_MAX          64       /* filter ranges read but not yet coded */

/* --------------------------------------------------------------- types */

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

enum { TOK_LIT, TOK_MATCH, TOK_REP, TOK_LAST, TOK_FILTER };

/* One coded item. */
typedef struct token {
    uint8_t  kind;      /* TOK_* */
    uint32_t len;       /* match length, as the decoder copies it, or
                           the filter range length */
    uint32_t val;       /* literal byte, distance, repeat index, or the
                           filter start after the current position */
} token;

/* A choice of how to code the bytes at one position. */
typedef struct choice {
    token    t;
    int      score;     /* bits saved, estimated; higher is better */
} choice;

/* Search settings for one level. */
typedef struct level_cfg {
    unsigned chain;     /* most hash chain steps */
    unsigned nice;      /* stop the search at this length */
    int      parse;     /* PARSE_* */
} level_cfg;

enum {
    PARSE_GREEDY,       /* take the best token at each position */
    PARSE_LAZY,         /* also try the next position */
    PARSE_PRICE         /* cheapest path by bit prices (see encode_price) */
};

static const level_cfg levels[6] = {
    { 0, 0, PARSE_GREEDY },     /* 0: store, not used here */
    { 4, 32, PARSE_GREEDY },
    { 16, 64, PARSE_LAZY },
    { 8, 48, PARSE_PRICE },
    { 32, 128, PARSE_PRICE },
    { 96, 384, PARSE_PRICE },
};

#define OPT_SPAN    4096u   /* positions in one price-based parse */
#define OPT_MATCHES 16u     /* matches kept for each position */

/* Encoder state for one file. */
typedef struct rar5_enc {
    lzmf      mf;
    level_cfg cfg;
    uint64_t  rep[4];       /* last four distances, newest first */
    unsigned  last_len;     /* length of the last match */
    token    *tok;
    size_t    ntok;
    size_t    chunk_start;  /* first token of the open chunk */
    uint32_t  blk_freq[TABLES]; /* counts of the open block before the chunk */
    bitout    body;         /* tables and symbols of one block */
    uint8_t   price[TABLES];/* bits of each symbol, from the last tables */
    struct opt_node *node;  /* price-based parse: one node per position */
    uint32_t *path;         /* price-based parse: nodes of the best way */
    rk_write_fn out;
    void       *out_ctx;
    uint64_t    packed;
    xsrc       *xs;         /* the x86 filter source of the file */
    uint64_t    fpos;       /* file position of the next token */
} rar5_enc;

/* ---------------------------------------------------- slot arithmetic */

/* Return the index of the highest set bit. v must not be 0. */
static unsigned top_bit(uint64_t v)
{
    unsigned n = 0;
    while (v >>= 1)
        n++;
    return n;
}

/*
 * Split a coded length into a slot and extra bits.
 *   len   - the length, 2 to MAX_LEN.
 *   nbits - receives the number of extra bits.
 *   extra - receives the extra bits.
 * Returns the slot.
 */
static unsigned length_slot(unsigned len, unsigned *nbits, unsigned *extra)
{
    unsigned v = len - 2, bits;
    if (v < 8) {
        *nbits = 0;
        *extra = 0;
        return v;
    }
    bits = top_bit(v) - 2;
    *nbits = bits;
    *extra = v & ((1u << bits) - 1);
    return 4 * (bits + 1) + ((v >> bits) & 3);
}

/*
 * Split a distance into a slot and extra bits.
 *   dist  - the distance, 1 or more.
 *   nbits - receives the number of extra bits.
 *   extra - receives the extra bits.
 * Returns the slot.
 */
static unsigned dist_slot(uint64_t dist, unsigned *nbits, uint32_t *extra)
{
    uint64_t v = dist - 1;
    unsigned bits;
    if (v < 4) {
        *nbits = 0;
        *extra = 0;
        return (unsigned)v;
    }
    bits = top_bit(v) - 1;
    *nbits = bits;
    *extra = (uint32_t)(v & (((uint64_t)1 << bits) - 1));
    return 2 * (bits + 1) + (unsigned)((v >> bits) & 1);
}

/* Return the length that the decoder adds for a far distance. */
static unsigned length_bonus(uint64_t dist)
{
    return (dist > 0x100) + (dist > 0x2000) + (dist > 0x40000);
}

/* --------------------------------------------------------------- parse */

/*
 * Estimated bits that a token saves over literals. A literal costs about
 * 8 bits; the token costs its symbol and its extra bits.
 */
static int token_score(const token *t)
{
    int cost;
    switch (t->kind) {
    case TOK_LAST:  cost = 5;  break;
    case TOK_REP:   cost = 8 + (int)t->val; break;
    default:        cost = 12 + (int)top_bit(t->val); break;
    }
    return (int)t->len * 8 - cost;
}

/* Keep a candidate if it is better than the best so far. */
static void consider(choice *best, int kind, unsigned len, uint64_t val)
{
    choice c;
    c.t.kind = (uint8_t)kind;
    c.t.len = len;
    c.t.val = (uint32_t)val;
    c.score = token_score(&c.t);
    if (c.score > best->score)
        *best = c;
}

/*
 * Find the best way to code the bytes at a position. This searches the
 * match finder, so call it once for each position, in order.
 *   e   - the encoder.
 *   pos - the position in the match finder buffer.
 * Returns a choice with length 0 if a literal is best.
 */
static choice best_at(rar5_enc *e, size_t pos)
{
    choice best;
    size_t dist = 0;
    unsigned i, len;

    memset(&best, 0, sizeof best);

    /* Matches at the last four distances. */
    for (i = 0; i < 4; i++) {
        uint64_t d = e->rep[i];
        if (d == 0 || d > pos)
            continue;
        len = lzmf_match_len(&e->mf, pos, (size_t)d);
        if (len < 2)
            continue;
        consider(&best, TOK_REP, len, i);
        if (i == 0 && e->last_len >= 2 && len >= e->last_len)
            consider(&best, TOK_LAST, e->last_len, 0);
    }

    /* A new match. Far matches must be longer, because of the bonus. */
    len = lzmf_find(&e->mf, pos, &dist);
    if (len >= 2 + length_bonus(dist))
        consider(&best, TOK_MATCH, len, dist);
    return best;
}

/* Change the distance history as the decoder does for a token. */
static void track(rar5_enc *e, const token *t)
{
    unsigned i;
    if (t->kind == TOK_MATCH) {
        e->rep[3] = e->rep[2];
        e->rep[2] = e->rep[1];
        e->rep[1] = e->rep[0];
        e->rep[0] = t->val;
        e->last_len = t->len;
    } else if (t->kind == TOK_REP) {
        uint64_t d = e->rep[t->val];
        for (i = t->val; i > 0; i--)
            e->rep[i] = e->rep[i - 1];
        e->rep[0] = d;
        e->last_len = t->len;
    }
}

/* ------------------------------------------------------------ blocks */

/* Huffman tables of one block. */
typedef struct tables {
    uint8_t  lens[TABLES];
    uint16_t codes[TABLES];
} tables;

/* Offsets of the four tables in tables.lens. */
#define T_MAIN 0
#define T_DIST NC
#define T_LOW  (NC + DC)
#define T_REP  (NC + DC + LDC)

/* Write one symbol of a table. */
static void put_sym(bitout *b, const tables *t, unsigned index)
{
    bo_put(b, t->codes[index], t->lens[index]);
}

/*
 * Add the symbol counts of tokens.
 *   tok  - the tokens.
 *   n    - the number of tokens.
 *   freq - the counts of the four tables; incremented.
 */
static void count_tokens(const token *tok, size_t n, uint32_t *freq)
{
    size_t k;
    for (k = 0; k < n; k++) {
        const token *tk = &tok[k];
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
            freq[T_REP + length_slot(tk->len, &nb, &ex)]++;
            break;
        default: {
            unsigned slot;
            freq[T_MAIN + SYM_MATCH0 +
                 length_slot(tk->len - length_bonus(tk->val), &nb, &ex)]++;
            slot = dist_slot(tk->val, &nb, &dex);
            freq[T_DIST + slot]++;
            if (nb >= 4)
                freq[T_LOW + (dex & 15)]++;
            break;
        }
        }
    }
}

/* Make the code lengths of the four tables from symbol counts. */
static void make_lengths(const uint32_t *freq, uint8_t *lens)
{
    huff_lengths(freq + T_MAIN, NC, 15, lens + T_MAIN);
    huff_lengths(freq + T_DIST, DC, 15, lens + T_DIST);
    huff_lengths(freq + T_LOW, LDC, 15, lens + T_LOW);
    huff_lengths(freq + T_REP, RC, 15, lens + T_REP);
}

/* Make the codes of the four tables from their code lengths. */
static void make_codes(tables *t)
{
    huff_codes(t->lens + T_MAIN, NC, t->codes + T_MAIN);
    huff_codes(t->lens + T_DIST, DC, t->codes + T_DIST);
    huff_codes(t->lens + T_LOW, LDC, t->codes + T_LOW);
    huff_codes(t->lens + T_REP, RC, t->codes + T_REP);
}

/* One item of the run-length coded table lengths. */
typedef struct rle_item {
    uint8_t sym;        /* 0 to 15: a length; 16 to 19: a run */
    uint8_t extra;      /* run count bits */
} rle_item;

/*
 * Code the table lengths with runs. Symbols 16 and 17 repeat the last
 * length; 18 and 19 give zeros. Even symbols take 3 bits of count (3 to
 * 10), odd symbols take 7 bits (11 to 138).
 *   lens  - all table lengths.
 *   items - receives the items, at most TABLES.
 * Returns the number of items.
 */
static size_t rle_lengths(const uint8_t *lens, rle_item *items)
{
    size_t i = 0, n = 0;
    while (i < TABLES) {
        uint8_t v = lens[i];
        size_t run = 1;
        while (i + run < TABLES && lens[i + run] == v && run < 138)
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
            n++;
            i += run;
        } else {
            items[n].sym = v;
            items[n].extra = 0;
            n++;
            i++;
        }
    }
    return n;
}

/* The coded form of the tables of a block. */
typedef struct table_plan {
    rle_item items[TABLES];
    size_t   nitems;
    uint8_t  blen[BC];      /* lengths of the bit length code */
} table_plan;

/* Code the table lengths with runs, and make the bit length code. */
static void plan_tables(const uint8_t *lens, table_plan *tp)
{
    uint32_t freq[BC];
    size_t k;

    tp->nitems = rle_lengths(lens, tp->items);
    memset(freq, 0, sizeof freq);
    for (k = 0; k < tp->nitems; k++)
        freq[tp->items[k].sym]++;
    huff_lengths(freq, BC, 15, tp->blen);
}

/*
 * Write the tables of a block, or count their bits.
 *   b  - the bit output, or NULL to only count.
 *   tp - the coded tables.
 * Returns the number of bits.
 */
static unsigned put_tables(bitout *b, const table_plan *tp)
{
    uint16_t bcode[BC];
    unsigned i, bits = 0;
    size_t k;

    huff_codes(tp->blen, BC, bcode);

    /* Bit length code: 4 bits each. 15 is an escape for 15 or zeros. */
    for (i = 0; i < BC;) {
        unsigned run = 0;
        while (i + run < BC && tp->blen[i + run] == 0 && run < 17)
            run++;
        if (run >= 3) {
            if (b) {
                bo_put(b, 15, 4);
                bo_put(b, run - 2, 4);
            }
            bits += 8;
            i += run;
        } else {
            unsigned esc = tp->blen[i] == 15;
            if (b) {
                bo_put(b, tp->blen[i], 4);
                if (esc)
                    bo_put(b, 0, 4);
            }
            bits += esc ? 8 : 4;
            i++;
        }
    }

    for (k = 0; k < tp->nitems; k++) {
        unsigned s = tp->items[k].sym, nx = s < 16 ? 0 : (s & 1) ? 7 : 3;
        if (b) {
            bo_put(b, bcode[s], tp->blen[s]);
            bo_put(b, tp->items[k].extra, nx);
        }
        bits += tp->blen[s] + nx;
    }
    return bits;
}

/*
 * Return the bits of a block with the given symbol counts: its tables
 * and its symbols. Extra bits are left out, because they do not depend
 * on the tables.
 */
static uint64_t block_bits(const uint32_t *freq)
{
    uint8_t lens[TABLES];
    table_plan tp;
    uint64_t bits;
    unsigned i;

    make_lengths(freq, lens);
    plan_tables(lens, &tp);
    bits = put_tables(NULL, &tp);
    for (i = 0; i < TABLES; i++)
        bits += (uint64_t)freq[i] * lens[i];
    return bits;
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
static void put_tokens(const token *tok, size_t n, bitout *b,
                       const tables *t)
{
    size_t k;
    for (k = 0; k < n; k++) {
        const token *tk = &tok[k];
        unsigned nb, ex, slot;
        uint32_t dex;
        switch (tk->kind) {
        case TOK_LIT:
            put_sym(b, t, T_MAIN + tk->val);
            break;
        case TOK_LAST:
            put_sym(b, t, T_MAIN + SYM_REPEAT_LAST);
            break;
        case TOK_FILTER:
            /* Start and length, then the type: E8E9 (2). */
            put_sym(b, t, T_MAIN + SYM_FILTER);
            put_filter_value(b, tk->val);
            put_filter_value(b, tk->len);
            bo_put(b, FILTER_E8E9, 3);
            break;
        case TOK_REP:
            put_sym(b, t, T_MAIN + SYM_REP0 + tk->val);
            slot = length_slot(tk->len, &nb, &ex);
            put_sym(b, t, T_REP + slot);
            bo_put(b, ex, nb);
            break;
        default:
            /* Length slot and bits, then distance slot and bits. */
            slot = length_slot(tk->len - length_bonus(tk->val), &nb, &ex);
            put_sym(b, t, T_MAIN + SYM_MATCH0 + slot);
            bo_put(b, ex, nb);
            slot = dist_slot(tk->val, &nb, &dex);
            put_sym(b, t, T_DIST + slot);
            if (nb >= 4) {
                bo_put(b, dex >> 4, nb - 4);
                put_sym(b, t, T_LOW + (dex & 15));
            } else {
                bo_put(b, dex, nb);
            }
            break;
        }
    }
}

/*
 * Set the symbol prices from code lengths. A symbol that has no code
 * gets one bit more than the longest code of its table, because it can
 * get a code in the next block.
 *   e    - the encoder.
 *   lens - the code lengths of the four tables.
 */
static void set_prices(rar5_enc *e, const uint8_t *lens)
{
    static const unsigned start[5] = { T_MAIN, T_DIST, T_LOW, T_REP, TABLES };
    unsigned k, i;
    for (k = 0; k < 4; k++) {
        unsigned longest = 0;
        for (i = start[k]; i < start[k + 1]; i++)
            if (lens[i] > longest)
                longest = lens[i];
        longest = longest < 15 ? longest + 1 : 15;
        for (i = start[k]; i < start[k + 1]; i++)
            e->price[i] = (uint8_t)(lens[i] ? lens[i] : longest);
    }
}

/*
 * Set prices for the first block, before any tables are known: about 8
 * bits for a literal, and more bits for longer and farther matches.
 */
static void default_prices(rar5_enc *e)
{
    uint8_t lens[TABLES];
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
    set_prices(e, lens);
}

/*
 * Write tokens as one block, with a header and new tables.
 *   e     - the encoder.
 *   count - the number of tokens from the start of e->tok. The tokens
 *           after them move to the start.
 *   last  - nonzero for the last block of the file.
 * Returns RK_OK, RK_E_NOMEM, RK_E_IO or RK_E_UNSUPPORTED.
 */
static rk_status flush_block(rar5_enc *e, size_t count, int last)
{
    uint32_t freq[TABLES];
    tables t;
    table_plan tp;
    uint8_t head[5];
    uint64_t bits, size;
    unsigned flags, nbytes, i, check;

    memset(freq, 0, sizeof freq);
    count_tokens(e->tok, count, freq);
    make_lengths(freq, t.lens);
    make_codes(&t);
    plan_tables(t.lens, &tp);
    bo_reset(&e->body);
    put_tables(&e->body, &tp);
    put_tokens(e->tok, count, &e->body, &t);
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
 * Then the prices follow the counts of the open block.
 *   e    - the encoder.
 *   last - nonzero at the end of the file: write all tokens.
 * Returns RK_OK or an error from flush_block.
 */
static rk_status end_chunk(rar5_enc *e, int last)
{
    uint32_t chunk[TABLES], both[TABLES];
    uint8_t lens[TABLES];
    rk_status st = RK_OK;
    unsigned i;

    memset(chunk, 0, sizeof chunk);
    count_tokens(e->tok + e->chunk_start, e->ntok - e->chunk_start, chunk);
    if (e->chunk_start > 0) {
        for (i = 0; i < TABLES; i++)
            both[i] = e->blk_freq[i] + chunk[i];
        if (block_bits(e->blk_freq) + block_bits(chunk) < block_bits(both) ||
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
    make_lengths(chunk, lens);
    set_prices(e, lens);
    return st;
}

/* Add a token, and end the chunk when it is full. */
static rk_status add_token(rar5_enc *e, const token *t)
{
    e->tok[e->ntok++] = *t;
    return e->ntok - e->chunk_start == CHUNK_TOKENS ? end_chunk(e, 0) : RK_OK;
}

/*
 * Add a token. Before a token that reaches into a filtered range, add
 * the filter symbol of the range: the decoder must know the range before
 * it writes the first byte of it.
 */
static rk_status emit(rar5_enc *e, const token *t)
{
    xsrc *xs = e->xs;
    rk_status st = RK_OK;

    while (st == RK_OK && xs && xs->qcount > 0 &&
           xs->q[xs->qhead].start < e->fpos + t->len) {
        const xrange *r = &xs->q[xs->qhead];
        token f;
        f.kind = TOK_FILTER;
        f.len = r->len;
        f.val = (uint32_t)(r->start - e->fpos);   /* tokens end at or before start */
        xs->qhead = (xs->qhead + 1) % XQ_MAX;
        xs->qcount--;
        st = add_token(e, &f);
    }
    if (st != RK_OK)
        return st;
    e->fpos += t->len;
    track(e, t);
    return add_token(e, t);
}

/* ---------------------------------------------------------------- pack */

/* Code all bytes of the source as tokens and blocks. */
static rk_status encode(rar5_enc *e)
{
    lzmf *mf = &e->mf;
    choice cur, next;
    int have_next = 0;
    rk_status st = RK_OK;

    for (;;) {
        size_t left = lzmf_fill(mf), pos = mf->pos;
        token lit;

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
        if (cur.t.len > 0 && e->cfg.parse == PARSE_LAZY &&
            cur.t.len < e->cfg.nice &&
            left > cur.t.len) {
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
    return e->ntok > 0 ? end_chunk(e, 1) : RK_OK;
}

/* ------------------------------------------------- price-based parse */

/*
 * One position of a price-based parse. The node holds the cheapest
 * known way to reach the position from the start of the span, and the
 * distance history at the end of that way.
 */
typedef struct opt_node {
    uint32_t price;     /* bits from the start of the span */
    uint32_t from;      /* node of the token before */
    token    t;         /* the token that reaches this node */
    uint32_t rep[4];    /* distance history after t */
    uint32_t last_len;  /* last match length after t */
} opt_node;

#define NO_PRICE 0xFFFFFFFFu

/* Return the bits of a length in the main table (new matches). */
static unsigned match_len_price(const rar5_enc *e, unsigned coded)
{
    unsigned nb, ex, slot = length_slot(coded, &nb, &ex);
    return e->price[T_MAIN + SYM_MATCH0 + slot] + nb;
}

/* Return the bits of a length after a repeat symbol. */
static unsigned rep_len_price(const rar5_enc *e, unsigned len)
{
    unsigned nb, ex, slot = length_slot(len, &nb, &ex);
    return e->price[T_REP + slot] + nb;
}

/* Return the bits of a distance. */
static unsigned dist_price(const rar5_enc *e, uint32_t dist)
{
    unsigned nb;
    uint32_t ex;
    unsigned slot = dist_slot(dist, &nb, &ex);
    unsigned bits = e->price[T_DIST + slot];
    if (nb >= 4)
        return bits + (nb - 4) + e->price[T_LOW + (ex & 15)];
    return bits + nb;
}

/*
 * Keep a way to reach node j if it is cheaper than the known way.
 *   node  - the nodes.
 *   i     - the node where the token starts.
 *   j     - the node where the token ends.
 *   price - the bits of the token.
 *   kind, len, val - the token.
 */
static void relax(opt_node *node, uint32_t i, uint32_t j, unsigned price,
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
static void end_with(opt_node *node, uint32_t i, int kind, unsigned len,
                     uint32_t val)
{
    opt_node *n = &node[i + len];
    n->from = i;
    n->t.kind = (uint8_t)kind;
    n->t.len = len;
    n->t.val = val;
}

/* Set the distance history of a node from the node before it. */
static void node_history(opt_node *node, uint32_t j)
{
    const opt_node *f = &node[node[j].from];
    opt_node *n = &node[j];
    const token *t = &n->t;
    unsigned i;

    memcpy(n->rep, f->rep, sizeof n->rep);
    n->last_len = f->last_len;
    if (t->kind == TOK_MATCH) {
        memmove(n->rep + 1, n->rep, 3 * sizeof n->rep[0]);
        n->rep[0] = t->val;
        n->last_len = t->len;
    } else if (t->kind == TOK_REP) {
        uint32_t d = n->rep[t->val];
        for (i = t->val; i > 0; i--)
            n->rep[i] = n->rep[i - 1];
        n->rep[0] = d;
        n->last_len = t->len;
    }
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
static rk_status parse_span(rar5_enc *e, size_t left)
{
    lzmf *mf = &e->mf;
    opt_node *node = e->node;
    size_t p0 = mf->pos;
    uint32_t n = left < OPT_SPAN ? (uint32_t)left : OPT_SPAN;
    uint32_t i, j, count;
    lzmatch m[OPT_MATCHES];
    rk_status st = RK_OK;

    for (j = 0; j <= n; j++)
        node[j].price = NO_PRICE;
    node[0].price = 0;
    for (j = 0; j < 4; j++)
        node[0].rep[j] = (uint32_t)e->rep[j];
    node[0].last_len = e->last_len;

    for (i = 0; i < n; i++) {
        opt_node *cur = &node[i];
        size_t pos = p0 + i;
        uint32_t room = n - i;
        unsigned k, len, lo, nm;

        if (i > 0)
            node_history(node, i);
        /* Literal. */
        relax(node, i, i + 1, e->price[T_MAIN + mf->buf[pos]], TOK_LIT, 1,
              mf->buf[pos]);

        /* Repeated distances, and the repeat of the last match. */
        for (k = 0; k < 4; k++) {
            uint32_t d = cur->rep[k];
            unsigned sym;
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
            sym = e->price[T_MAIN + SYM_REP0 + k];
            if (len > room)
                len = room;
            for (lo = 2; lo <= len; lo++)
                relax(node, i, i + lo, sym + rep_len_price(e, lo), TOK_REP,
                      lo, k);
            if (k == 0 && cur->last_len >= 2 && len >= cur->last_len)
                relax(node, i, i + cur->last_len,
                      e->price[T_MAIN + SYM_REPEAT_LAST], TOK_LAST,
                      cur->last_len, 0);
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
            uint32_t d = m[k].dist;
            unsigned bonus = length_bonus(d), dp = dist_price(e, d), l;
            len = m[k].len > room ? room : m[k].len;
            for (l = lo > 2 + bonus ? lo : 2 + bonus; l <= len; l++)
                relax(node, i, i + l, dp + match_len_price(e, l - bonus),
                      TOK_MATCH, l, d);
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
static rk_status encode_price(rar5_enc *e)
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
    if (st == RK_OK && e->ntok > 0)
        st = end_chunk(e, 1);
    return st;
}

unsigned rk_rar5_dict_log(uint64_t size, unsigned max_log)
{
    unsigned log = 0;
    while (log < max_log && ((uint64_t)0x20000 << log) < size)
        log++;
    return log;
}

/* Free an encoder. */
static void enc_free(rar5_enc *e)
{
    lzmf_free(&e->mf);
    bo_free(&e->body);
    free(e->tok);
    free(e->node);
    free(e->path);
    free(e);
}

/*
 * Make an encoder.
 *   a    - the pack arguments: level, dictionary and the first source.
 *   more - nonzero if more files follow in the same dictionary.
 * Returns the encoder, or NULL if there is not enough memory.
 */
static rar5_enc *enc_new(const rk_pack_args *a, int more)
{
    int level = a->level < 1 ? 1 : a->level > 5 ? 5 : a->level;
    unsigned log = a->dict_log > RK_RAR5_MAX_DICT_LOG ? RK_RAR5_MAX_DICT_LOG
                                                     : a->dict_log;
    rar5_enc *e = (rar5_enc *)calloc(1, sizeof *e);
    lzmf_cfg mc;

    if (!e)
        return NULL;
    e->cfg = levels[level];
    default_prices(e);
    e->tok = (token *)malloc(BLOCK_TOKENS * sizeof *e->tok);
    if (e->cfg.parse == PARSE_PRICE) {
        /* A span can end with a long match after its last position. */
        e->node = (opt_node *)malloc((OPT_SPAN + MAX_LEN + 1) * sizeof *e->node);
        e->path = (uint32_t *)malloc((OPT_SPAN + MAX_LEN + 1) * sizeof *e->path);
    }
    memset(&mc, 0, sizeof mc);
    mc.dict = (size_t)0x20000 << log;
    mc.max_len = MAX_LEN;
    mc.chain = e->cfg.chain;
    mc.nice = e->cfg.nice;
    mc.ahead = e->cfg.parse == PARSE_PRICE ? OPT_SPAN : 0;
    mc.tree = e->cfg.parse == PARSE_PRICE;
    mc.more = more;
    if (!e->tok || (e->cfg.parse == PARSE_PRICE && (!e->node || !e->path)) ||
        lzmf_init(&e->mf, a->in, a->in_ctx, a->unpacked, &mc) != RK_OK) {
        enc_free(e);
        return NULL;
    }
    return e;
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
    rar5_enc *e = a->state ? (rar5_enc *)*a->state : NULL;
    unsigned log = a->dict_log > RK_RAR5_MAX_DICT_LOG ? RK_RAR5_MAX_DICT_LOG
                                                     : a->dict_log;
    rk_pack_args fa = *a;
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
    xs->size = ((size_t)0x20000 << log) / 4;
    if (xs->size > 0x100000)
        xs->size = 0x100000;
    xs->buf = (uint8_t *)malloc(xs->size);
    xs->scratch = malloc(RK_X86_SCRATCH);
    if (!xs->buf || !xs->scratch) {
        free(xs->buf);
        free(xs->scratch);
        free(xs);
        return RK_E_NOMEM;
    }
    fa.in = xsrc_read;
    fa.in_ctx = xs;

    /*
     * A solid file continues the encoder of the file before it: its
     * buffer, its distance history and its prices, as the decoder keeps
     * them. Other files start a new encoder.
     */
    if (e && a->solid) {
        lzmf_next_source(&e->mf, fa.in, fa.in_ctx, a->unpacked);
    } else {
        if (e)
            enc_free(e);
        e = enc_new(&fa, a->state != NULL);
        if (a->state)
            *a->state = e;
    }
    if (e) {
        e->out = a->out;
        e->out_ctx = a->out_ctx;
        e->packed = 0;
        e->xs = xs;
        e->fpos = 0;
        st = e->cfg.parse == PARSE_PRICE ? encode_price(e) : encode(e);
        e->xs = NULL;
        if (st == RK_OK)
            st = rk_source_at_end(a->in, a->in_ctx);
        a->packed = e->packed;
        if (!a->state)
            enc_free(e);
    } else {
        st = RK_E_NOMEM;
    }
    free(xs->buf);
    free(xs->scratch);
    free(xs);
    return st;
}

void rk_rar5_pack_free(void *state)
{
    if (state)
        enc_free((rar5_enc *)state);
}
