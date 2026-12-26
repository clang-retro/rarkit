/*
 * rarkit - the shared LZ encoder of the RAR formats (internal).
 *
 * The RAR 2.9 and RAR 5.0 compressed formats code the same items:
 * literals, new matches, matches at one of the last four distances, and
 * "repeat the last match". Each block has Huffman tables for its
 * symbols, and the table lengths are coded with the same 20-symbol bit
 * length code. The formats are different in their symbol numbers, slot
 * tables and block framing.
 *
 * This engine does the work that is the same: it finds matches, selects
 * the tokens (greedy, lazy or by bit prices), and divides the tokens
 * into blocks. A format module gives an lzformat: the table layout, the
 * prices of its symbols, and the functions that count and write the
 * tokens of a block. See docs/design.md.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_LZENC_H
#define RARKIT_LZENC_H

#include "lzpack.h"

#define LZ_MAX_SYMS   432   /* most symbols in all tables of one format */
#define LZ_MAX_TABLES 4     /* most Huffman tables in one block */
#define LZ_BC         20    /* symbols of the bit length code */
#define LZ_CLASSES    4     /* most distance classes for match prices */
#define LZ_NO_PRICE   0xFFFFFFFFu

/* Token kinds. */
enum { TOK_LIT, TOK_MATCH, TOK_REP, TOK_LAST, TOK_FILTER };

/* One coded item. */
typedef struct lztoken {
    uint8_t  kind;      /* TOK_* */
    uint8_t  bonus;     /* repeats: the length that the decoder adds at
                           this distance (see lzformat.rep_bonus) */
    uint32_t len;       /* match length, as the decoder copies it, or a
                           length that the format defines (filters) */
    uint32_t val;       /* literal byte, distance, repeat index, or a
                           value that the format defines (filters) */
} lztoken;

typedef struct lzenc lzenc;

/*
 * A compressed format: its tables and how it codes tokens.
 * Literal symbols are 0 to 255 of the first table in each format.
 */
typedef struct lzformat {
    unsigned ntables;                       /* Huffman tables in a block */
    uint16_t table_start[LZ_MAX_TABLES + 1];/* first symbol of each table;
                                               the last entry is the total */
    unsigned max_len;                       /* longest match */
    unsigned sym_last;                      /* "repeat the last match" */
    unsigned sym_rep0;                      /* first of 4 repeat symbols */

    /* Set code lengths that estimate prices before the first tables. */
    void (*default_lens)(uint8_t *lens);

    /* Return the shortest new match that the format can code at dist. */
    unsigned (*min_len)(uint32_t dist);

    /* Return the price class of a distance: 0 to LZ_CLASSES - 1. Each
       class has its own table of match length prices. */
    unsigned (*dist_class)(uint32_t dist);

    /* Fill e->rep_len_price and e->match_price from e->price. */
    void (*class_prices)(lzenc *e);

    /* Return the bits of the distance part of a new match. */
    unsigned (*dist_price)(const lzenc *e, uint32_t dist);

    /* Return the bits of a match of length 2 at dist, which has its own
       symbols. NULL if the format codes length 2 as other matches. */
    unsigned (*short_price)(const lzenc *e, uint32_t dist);

    /* Add the symbol counts of tokens to freq. */
    void (*count)(const lztoken *t, size_t n, uint32_t *freq);

    /* Write e->tok[0] to e->tok[n - 1] as one block. last is nonzero for
       the last block of the file. Adds the bytes to e->packed. */
    rk_status (*write_block)(lzenc *e, size_t n, int last);

    /* Called before each token that the parse selects, with e->fpos at
       the start of the token. NULL if not used. */
    rk_status (*before_token)(lzenc *e, const lztoken *t);

    /* Return the length that the decoder adds to a repeat at dist. The
       shortest repeat is 2 plus this value, and its price is
       e->rep_len_price[len - bonus]. NULL if repeats have no bonus. */
    unsigned (*rep_bonus)(uint32_t dist);

    /* Nonzero if each match puts its distance in front of the history
       and the oldest one goes out (RAR 2.0). Zero if a repeat moves its
       distance to the front (RAR 2.9 and RAR 5.0). */
    int push_history;
} lzformat;

/* Search settings for one level. */
typedef struct lzlevel {
    unsigned chain;     /* most hash chain or tree steps */
    unsigned nice;      /* stop the search at this length */
    int      parse;     /* LZ_PARSE_* */
} lzlevel;

enum {
    LZ_PARSE_GREEDY,    /* take the best token at each position */
    LZ_PARSE_LAZY,      /* also try the next position */
    LZ_PARSE_PRICE      /* cheapest path by bit prices */
};

/* Encoder state. It continues from file to file in a solid archive. */
struct lzenc {
    const lzformat *fmt;
    void      *fmt_ctx;         /* data of the format module */
    lzmf       mf;
    lzlevel    cfg;
    uint32_t   rep[4];          /* last four distances, newest first */
    unsigned   last_len;        /* length of the last match */
    lztoken   *tok;
    size_t     ntok;
    size_t     chunk_start;     /* first token of the open chunk */
    uint32_t   blk_freq[LZ_MAX_SYMS]; /* counts of the open block */
    bitout     body;            /* work buffer for write_block */
    uint8_t    price[LZ_MAX_SYMS];    /* bits of each symbol */
    uint32_t  *rep_len_price;   /* [max_len + 1]: bits of a repeat length */
    uint32_t  *match_price;     /* [LZ_CLASSES][max_len + 1]: bits of a new
                                   match length, without the distance */
    struct lznode *node;        /* price-based parse: one per position */
    uint32_t  *path;            /* price-based parse: the best way */
    rk_write_fn out;
    void       *out_ctx;
    uint64_t    packed;         /* bytes written for the current file */
    uint64_t    fpos;           /* file position of the next token */
};

/* ------------------------------------------------------------ engine */

/*
 * Make an encoder.
 *   fmt    - the format.
 *   level  - 1 (fastest) to 5 (smallest).
 *   dict   - the dictionary size, a power of 2.
 *   in     - the first data source.
 *   in_ctx - passed to in.
 *   size   - the number of bytes that the source gives.
 *   more   - nonzero if more files follow in the same dictionary.
 * Returns the encoder, or NULL if there is not enough memory.
 */
lzenc *lz_new(const lzformat *fmt, int level, size_t dict, rk_source_fn in,
              void *in_ctx, uint64_t size, int more);

/* Free an encoder. NULL is accepted. */
void lz_free(lzenc *e);

/* Continue with the next file of a solid archive. */
void lz_next_source(lzenc *e, rk_source_fn in, void *in_ctx, uint64_t size);

/*
 * Code all bytes of the source, and write all blocks. Set e->out,
 * e->out_ctx and e->packed first.
 * Returns RK_OK, RK_E_NOMEM, RK_E_IO, or an error of the format.
 */
rk_status lz_encode(lzenc *e);

/* Add a token without the parse, for example a filter. */
rk_status lz_add_token(lzenc *e, const lztoken *t);

/* ------------------------------------------------ helpers for formats */

/* Return the index of the highest set bit. v must not be 0. */
unsigned lz_top_bit(uint32_t v);

/*
 * Split a length value into a slot and extra bits. The slots of both
 * formats are: 0 to 7 with no bits, then four slots for each number of
 * extra bits from 1 up.
 *   v     - the value: the length minus the shortest length of the slot 0.
 *   nbits - receives the number of extra bits.
 *   extra - receives the extra bits.
 * Returns the slot.
 */
unsigned lz_len_slot(unsigned v, unsigned *nbits, unsigned *extra);

/*
 * Split a distance into a slot and extra bits, for distances below
 * 0x20000 (both formats), and above for RAR 5.0. Slots 0 to 3 have no
 * bits, then two slots for each number of extra bits from 1 up.
 *   dist  - the distance, 1 or more.
 *   nbits - receives the number of extra bits.
 *   extra - receives the extra bits.
 * Returns the slot.
 */
unsigned lz_dist_slot(uint32_t dist, unsigned *nbits, uint32_t *extra);

/*
 * Helpers for the RAR 2.0 and RAR 2.9 match codes. They have the same
 * length slots, distance slots up to 1 MB, and short matches of length 2.
 */

/* Return the length that the decoder adds to a new match at dist. */
static inline unsigned lz_rar_bonus(uint32_t dist)
{
    return (dist >= 0x2000) + (dist >= 0x40000);
}

/* Return the shortest new match at dist: 2 for near distances (short
   match symbols), else 3 plus the bonus. */
unsigned lz_rar_min_len(uint32_t dist);

/* Return the price class of dist: 0 if short matches are allowed, then
   1 plus the bonus. */
unsigned lz_rar_dist_class(uint32_t dist);

/*
 * Split a distance into a slot and extra bits. Up to 0x20000 the slots
 * are those of lz_dist_slot. Then 14 slots have 16 bits up to 1 MB, and
 * 12 slots have 18 bits up to 4 MB (RAR 2.9 only).
 */
unsigned lz_rar_dist_slot(uint32_t dist, unsigned *nbits, uint32_t *extra);

/* Return the short match slot (0 to 7) of a distance of 1 to 256. */
unsigned lz_rar_short_slot(uint32_t dist);

/*
 * Fill e->rep_len_price and e->match_price from e->price, for formats
 * that code a length as a slot of lz_len_slot and its extra bits. A
 * repeat length starts at 2, a new length at 3 plus the bonus of its
 * class (class 0 and 1 have no bonus).
 *   e           - the encoder.
 *   rep_first   - the first symbol of the repeat length table.
 *   match_first - the first symbol of the length slots of new matches.
 */
void lz_rar_class_prices(lzenc *e, unsigned rep_first, unsigned match_first);

/* Huffman tables of one block. */
typedef struct lztables {
    uint8_t  lens[LZ_MAX_SYMS];
    uint16_t codes[LZ_MAX_SYMS];
} lztables;

/* One item of the run-length coded table lengths. */
typedef struct lzrle {
    uint8_t sym;        /* 0 to 15: a length; 16 to 19: a run */
    uint8_t extra;      /* run count bits */
} lzrle;

/* The coded form of the tables of a block. */
typedef struct lzplan {
    lzrle  items[LZ_MAX_SYMS];
    size_t nitems;
    uint8_t blen[LZ_BC];    /* lengths of the bit length code */
} lzplan;

/* Make the code lengths and codes of all tables from symbol counts. */
void lz_make_tables(const lzformat *fmt, const uint32_t *freq, lztables *t);

/*
 * Code the table lengths with runs, and make the bit length code.
 *   fmt  - the format.
 *   lens - all table lengths.
 *   old  - the lengths of the tables before, or NULL. With old, a single
 *          length is sent as the change from the old length (RAR 2.9).
 *   p    - receives the plan.
 */
void lz_plan_tables(const lzformat *fmt, const uint8_t *lens,
                    const uint8_t *old, lzplan *p);

/*
 * Write the tables of a block, or count their bits.
 *   b - the bit output, or NULL to only count.
 *   p - the plan.
 * Returns the number of bits.
 */
unsigned lz_put_tables(bitout *b, const lzplan *p);

/* Write one symbol. */
static inline void lz_put_sym(bitout *b, const lztables *t, unsigned sym)
{
    bo_put(b, t->codes[sym], t->lens[sym]);
}

#endif
