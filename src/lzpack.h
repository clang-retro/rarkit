/*
 * rarkit - parts of an LZ and Huffman encoder (internal).
 *
 * The RAR encoders use the same three parts: a bit writer, a builder for
 * canonical Huffman codes of limited length, and a match finder. This
 * header holds the one copy of each part.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_LZPACK_H
#define RARKIT_LZPACK_H

#include "codec.h"

#include <stddef.h>
#include <stdint.h>

/* ---------------------------------------------------------- bit output */

/*
 * Bit output to a growing buffer. Bits go to the most significant bit of
 * each byte first, as the decoders in lzbits.h read them.
 */
typedef struct bitout {
    uint8_t *data;
    size_t   len;      /* full bytes in data */
    size_t   cap;
    uint64_t acc;      /* bits not yet in data, in the low bits */
    unsigned nacc;     /* number of bits in acc, 0 to 7 between calls */
    int      err;      /* set when an allocation fails */
} bitout;

/*
 * Append n bits, 0 to 32.
 *   b - the bit output.
 *   v - the value. Only its low n bits are used.
 *   n - the number of bits.
 */
void bo_put(bitout *b, uint32_t v, unsigned n);

/* Return the number of bits written. */
uint64_t bo_bits(const bitout *b);

/* Fill the last byte with zero bits. */
void bo_align(bitout *b);

/* Remove all data, and keep the buffer. */
void bo_reset(bitout *b);

/* Free the buffer. */
void bo_free(bitout *b);

/* -------------------------------------------------------------- Huffman */

#define HUFF_ENC_MAX 512   /* largest alphabet that the builder accepts */

/*
 * Make code lengths for a Huffman code of at most maxbits bits.
 *   freq    - the count of each symbol. A zero count gives length 0.
 *   n       - the number of symbols, at most HUFF_ENC_MAX.
 *   maxbits - the longest code length.
 *   lens    - receives the length of each symbol.
 * If only one symbol has a count, it and one other symbol get length 1,
 * so that the code is complete. n must be 2 or more.
 */
void huff_lengths(const uint32_t *freq, unsigned n, unsigned maxbits,
                  uint8_t *lens);

/*
 * Make canonical codes from code lengths. Codes go in order of length,
 * then in order of symbol value, as huff_build in lzbits.h reads them.
 *   lens  - the code length of each symbol, 0 to 15.
 *   n     - the number of symbols.
 *   codes - receives the code of each symbol.
 */
void huff_codes(const uint8_t *lens, unsigned n, uint16_t *codes);

/* -------------------------------------------------------- match finder */

#define MF_MIN_MATCH 3     /* shortest match that the finder gives */

/*
 * Match finder over a sliding buffer.
 *
 * The buffer holds up to two dictionaries of data and a look-ahead area.
 * When the buffer is full, the oldest dictionary moves out. Each position
 * goes in a structure on the hash of its first 4 bytes:
 *   - a hash chain (fast): a search walks from the newest position to the
 *     oldest, and compares each one.
 *   - a binary tree (thorough): positions are sorted by the bytes that
 *     follow them, so a search finds the best matches in fewer steps.
 *     Each position is put in the tree with a walk, also when it is not
 *     searched.
 * A second table holds only the newest position for each 3 bytes, for
 * near 3-byte matches.
 */
typedef struct lzmf {
    rk_source_fn in;
    void        *in_ctx;
    uint64_t     remain;   /* source bytes not yet read */
    int          err;      /* RK_OK, or the source error */

    uint8_t  *buf;
    size_t    size;        /* buffer size */
    size_t    avail;       /* valid bytes in buf */
    size_t    pos;         /* current position in buf */
    size_t    ins;         /* next position to put in the hash tables */
    uint64_t  base;        /* data position of buf[0] */

    uint32_t *head;        /* newest position + 1 for each hash, or 0 */
    uint32_t *head3;       /* the same, for a hash of 3 bytes */
    uint32_t *prev;        /* chain: older position + 1 for each position;
                              tree: two children + 1 for each position */
    size_t    dict;        /* largest distance + 1, a power of 2 */
    unsigned  max_len;     /* longest match */
    size_t    ahead;       /* look-ahead that fill keeps after pos */
    unsigned  chain;       /* most chain or tree steps in one search */
    unsigned  nice;        /* stop the search at this length */
    int       tree;        /* nonzero: binary trees, not chains */
} lzmf;

/* Settings of a match finder. */
typedef struct lzmf_cfg {
    size_t   dict;         /* the largest distance + 1, a power of 2 */
    unsigned max_len;      /* the longest match */
    unsigned chain;        /* the most chain or tree steps in one search */
    unsigned nice;         /* a match of this length stops the search */
    size_t   ahead;        /* bytes after pos that the caller looks at
                              before it moves pos, besides the match */
    int      tree;         /* nonzero: binary trees, not chains */
    int      more;         /* nonzero: more sources follow (solid), so
                              the buffer is not made smaller for a
                              small source */
} lzmf_cfg;

/*
 * Start a match finder.
 *   mf      - receives the state.
 *   in      - the data source.
 *   in_ctx  - passed to in.
 *   size    - the number of bytes that the source gives.
 *   cfg     - the settings.
 * Returns RK_OK or RK_E_NOMEM.
 */
rk_status lzmf_init(lzmf *mf, rk_source_fn in, void *in_ctx, uint64_t size,
                    const lzmf_cfg *cfg);

/* Free the state. */
void lzmf_free(lzmf *mf);

/*
 * Continue with a new source after the current one ended. The data of
 * the new source follows the old data, so matches can go back into it.
 *   mf     - the state. The old source must be fully read.
 *   in     - the new source.
 *   in_ctx - passed to in.
 *   size   - the number of bytes that the new source gives.
 */
void lzmf_next_source(lzmf *mf, rk_source_fn in, void *in_ctx,
                      uint64_t size);

/*
 * Read more data when the look-ahead is short.
 * Moves the buffer when it is full. Call it before each search.
 * Returns the number of bytes from pos to the end of the data that is
 * read, or 0 at the end. Sets mf->err when the source fails.
 */
size_t lzmf_fill(lzmf *mf);

/*
 * Put all positions before upto in the hash tables.
 *   mf   - the state.
 *   upto - the first position that is not put in.
 */
void lzmf_insert_to(lzmf *mf, size_t upto);

/*
 * Find the longest match for a position. Puts the positions before it
 * and the position itself in the hash tables. Search each position once,
 * in order.
 *   mf   - the state.
 *   pos  - the position in buf.
 *   dist - receives the distance of the match.
 * Returns the match length, or 0 if there is no match of MF_MIN_MATCH
 * bytes or more.
 */
unsigned lzmf_find(lzmf *mf, size_t pos, size_t *dist);

/* One match: its length and its distance. */
typedef struct lzmatch {
    uint32_t len;
    uint32_t dist;
} lzmatch;

/*
 * Find matches for a position, from short and near to long and far.
 * Puts the positions before it and the position itself in the hash
 * tables, as lzmf_find does.
 * Each match is longer than the one before it, and has the smallest
 * distance for its length that the search found.
 *   mf      - the state.
 *   pos     - the position in buf.
 *   out     - receives the matches.
 *   max_out - the size of out. If more matches are found, the longest
 *             ones are kept.
 * Returns the number of matches.
 */
unsigned lzmf_find_all(lzmf *mf, size_t pos, lzmatch *out,
                       unsigned max_out);

/*
 * Return the length of the match between two positions.
 *   mf    - the state.
 *   pos   - the current position.
 *   dist  - the distance back to the other position, 1 or more.
 * The distance must not go before buf[0].
 */
unsigned lzmf_match_len(const lzmf *mf, size_t pos, size_t dist);

#endif
