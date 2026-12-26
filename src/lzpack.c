/*
 * rarkit - parts of an LZ and Huffman encoder: bit output, Huffman code
 * lengths and a hash chain match finder. See lzpack.h.
 *
 * SPDX-License-Identifier: MIT
 */
#include "lzpack.h"

#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------- bit output */

/* Make room for n more bytes. Sets b->err on failure. */
static int bo_reserve(bitout *b, size_t n)
{
    size_t cap;
    uint8_t *p;

    if (b->err)
        return 0;
    if (b->len + n <= b->cap)
        return 1;
    cap = b->cap ? b->cap * 2 : 4096;
    while (cap < b->len + n)
        cap *= 2;
    p = (uint8_t *)realloc(b->data, cap);
    if (!p) {
        b->err = 1;
        return 0;
    }
    b->data = p;
    b->cap = cap;
    return 1;
}

void bo_put(bitout *b, uint32_t v, unsigned n)
{
    if (n == 0)
        return;
    if (n < 32)
        v &= (1u << n) - 1;
    b->acc = (b->acc << n) | v;
    b->nacc += n;
    if (b->nacc < 8 || !bo_reserve(b, 5))
        return;
    /* Move all full bytes to the buffer. At most 39 bits are in acc. */
    while (b->nacc >= 8) {
        b->nacc -= 8;
        b->data[b->len++] = (uint8_t)(b->acc >> b->nacc);
    }
}

uint64_t bo_bits(const bitout *b)
{
    return (uint64_t)b->len * 8 + b->nacc;
}

void bo_align(bitout *b)
{
    if (b->nacc)
        bo_put(b, 0, 8 - b->nacc);
}

void bo_reset(bitout *b)
{
    b->len = 0;
    b->acc = 0;
    b->nacc = 0;
}

void bo_free(bitout *b)
{
    free(b->data);
    memset(b, 0, sizeof *b);
}

/* -------------------------------------------------------------- Huffman */

/* A symbol and its count, for sorting. */
typedef struct sym_freq {
    uint32_t freq;
    uint16_t sym;
} sym_freq;

/* Sort by count, then by symbol value, so the result is the same on each host. */
static int cmp_sym_freq(const void *pa, const void *pb)
{
    const sym_freq *a = (const sym_freq *)pa, *b = (const sym_freq *)pb;
    if (a->freq != b->freq)
        return a->freq < b->freq ? -1 : 1;
    return (int)a->sym - (int)b->sym;
}

/*
 * Make unlimited Huffman code lengths with the two-queue method.
 *   leaves - the used symbols, sorted by count.
 *   m      - the number of used symbols, 2 or more.
 *   lens   - receives the length of each symbol.
 * Returns the longest length.
 */
static unsigned huff_depths(const sym_freq *leaves, unsigned m, uint8_t *lens)
{
    uint32_t freq[2 * HUFF_ENC_MAX];
    uint16_t parent[2 * HUFF_ENC_MAX];
    uint8_t depth[2 * HUFF_ENC_MAX];
    unsigned leaf = 0, node = m, next = m, i, longest = 0;

    for (i = 0; i < m; i++)
        freq[i] = leaves[i].freq;

    /*
     * Leaves are in order of count, and new nodes are made in order of
     * count. So the two smallest items are at the front of the queues.
     */
    for (next = m; next < 2 * m - 1; next++) {
        unsigned k, pick[2];
        for (k = 0; k < 2; k++) {
            if (leaf < m && (node >= next || freq[leaf] <= freq[node]))
                pick[k] = leaf++;
            else
                pick[k] = node++;
        }
        freq[next] = freq[pick[0]] + freq[pick[1]];
        parent[pick[0]] = parent[pick[1]] = (uint16_t)next;
    }

    /* The root is the last node. Each child is one level below its parent. */
    depth[2 * m - 2] = 0;
    for (i = 2 * m - 2; i-- > 0;)
        depth[i] = (uint8_t)(depth[parent[i]] + 1);
    for (i = 0; i < m; i++) {
        lens[leaves[i].sym] = depth[i];
        if (depth[i] > longest)
            longest = depth[i];
    }
    return longest;
}

void huff_lengths(const uint32_t *freq, unsigned n, unsigned maxbits,
                  uint8_t *lens)
{
    sym_freq leaves[HUFF_ENC_MAX];
    unsigned i, m = 0;

    memset(lens, 0, n);
    for (i = 0; i < n; i++) {
        if (freq[i]) {
            leaves[m].freq = freq[i];
            leaves[m].sym = (uint16_t)i;
            m++;
        }
    }
    if (m == 0)
        return;
    if (m == 1) {
        /*
         * One symbol: give a second symbol a code too, so the code is
         * complete. 7-Zip rejects a table with one 1-bit code.
         */
        lens[leaves[0].sym] = 1;
        lens[leaves[0].sym == 0 ? 1 : 0] = 1;
        return;
    }

    /*
     * If a code is too long, halve the counts and try again. The counts
     * become more equal each time, so the tree becomes flatter.
     */
    for (;;) {
        qsort(leaves, m, sizeof *leaves, cmp_sym_freq);
        if (huff_depths(leaves, m, lens) <= maxbits)
            return;
        for (i = 0; i < m; i++)
            leaves[i].freq = (leaves[i].freq + 1) >> 1;
    }
}

void huff_codes(const uint8_t *lens, unsigned n, uint16_t *codes)
{
    unsigned count[16] = { 0 }, next[16], len, sym;
    unsigned code = 0;

    for (sym = 0; sym < n; sym++)
        count[lens[sym]]++;
    count[0] = 0;
    for (len = 1; len < 16; len++) {
        code = (code + count[len - 1]) << 1;
        next[len] = code;
    }
    for (sym = 0; sym < n; sym++)
        codes[sym] = lens[sym] ? (uint16_t)next[lens[sym]]++ : 0;
}

/* -------------------------------------------------------- match finder */

#define HASH_BITS  18                 /* chains: hash of 4 bytes */
#define HASH_SIZE  (1u << HASH_BITS)
#define HASH3_BITS 16                 /* newest position of 3 bytes */
#define HASH3_SIZE (1u << HASH3_BITS)
#define NEAR3      0x2000u            /* farthest useful 3-byte match */

/* Return the hash of the 4 bytes at p. */
static inline uint32_t hash4(const uint8_t *p)
{
    uint32_t v = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                 ((uint32_t)p[2] << 8) | p[3];
    return (v * 2654435761u) >> (32 - HASH_BITS);
}

/* Return the hash of the 3 bytes at p. */
static inline uint32_t hash3(const uint8_t *p)
{
    uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    return (v * 2654435761u) >> (32 - HASH3_BITS);
}

/* Return the look-ahead that the finder keeps after pos. */
static size_t look_ahead(const lzmf *mf)
{
    return (size_t)mf->max_len + 8 + mf->ahead;
}

rk_status lzmf_init(lzmf *mf, rk_source_fn in, void *in_ctx, uint64_t size,
                    const lzmf_cfg *cfg)
{
    uint64_t want;

    memset(mf, 0, sizeof *mf);
    mf->in = in;
    mf->in_ctx = in_ctx;
    mf->remain = size;
    mf->dict = cfg->dict;
    mf->max_len = cfg->max_len;
    mf->chain = cfg->chain ? cfg->chain : 1;
    mf->nice = cfg->nice < 4 ? 4 : cfg->nice;
    if (mf->nice > mf->max_len)
        mf->nice = mf->max_len;   /* a search never gives more */
    mf->ahead = cfg->ahead;
    mf->tree = cfg->tree;

    /* Two dictionaries and the look-ahead, or less for a small source. */
    want = (uint64_t)mf->dict * 2 + look_ahead(mf);
    if (!cfg->more && size + 8 < want)
        want = size + 8;
    mf->size = (size_t)want;
    mf->buf = (uint8_t *)calloc(1, mf->size);
    mf->head = (uint32_t *)calloc(HASH_SIZE, sizeof *mf->head);
    mf->head3 = (uint32_t *)calloc(HASH3_SIZE, sizeof *mf->head3);
    mf->prev = (uint32_t *)calloc(mf->dict * (mf->tree ? 2 : 1),
                                  sizeof *mf->prev);
    if (!mf->buf || !mf->head || !mf->head3 || !mf->prev) {
        lzmf_free(mf);
        return RK_E_NOMEM;
    }
    return RK_OK;
}

void lzmf_free(lzmf *mf)
{
    free(mf->buf);
    free(mf->head);
    free(mf->head3);
    free(mf->prev);
    mf->buf = NULL;
    mf->head = mf->head3 = mf->prev = NULL;
}

void lzmf_next_source(lzmf *mf, rk_source_fn in, void *in_ctx,
                      uint64_t size)
{
    mf->in = in;
    mf->in_ctx = in_ctx;
    mf->remain = size;
    mf->err = RK_OK;
}

/* Move the oldest dictionary out of the buffer. */
static void slide(lzmf *mf)
{
    size_t d = mf->dict, i;

    memmove(mf->buf, mf->buf + d, mf->avail - d);
    mf->avail -= d;
    mf->pos -= d;
    mf->ins -= d;
    mf->base += d;
    /* Positions before the new buf[0] become 0 (no position). */
    for (i = 0; i < HASH_SIZE; i++)
        mf->head[i] = mf->head[i] > d ? mf->head[i] - (uint32_t)d : 0;
    for (i = 0; i < HASH3_SIZE; i++)
        mf->head3[i] = mf->head3[i] > d ? mf->head3[i] - (uint32_t)d : 0;
    for (i = 0; i < d * (mf->tree ? 2 : 1); i++)
        mf->prev[i] = mf->prev[i] > d ? mf->prev[i] - (uint32_t)d : 0;
}

size_t lzmf_fill(lzmf *mf)
{
    if (mf->avail - mf->pos < look_ahead(mf) && mf->remain > 0 && !mf->err) {
        if (mf->size - mf->avail < look_ahead(mf) && mf->pos >= mf->dict)
            slide(mf);
        while (mf->avail < mf->size && mf->remain > 0) {
            size_t want = mf->size - mf->avail;
            long got;
            if (want > mf->remain)
                want = (size_t)mf->remain;
            got = mf->in(mf->in_ctx, mf->buf + mf->avail, want);
            if (got <= 0) {
                /* A short source is a size error. */
                mf->err = got < 0 ? RK_E_IO : RK_E_FORMAT;
                break;
            }
            mf->avail += (size_t)got;
            mf->remain -= (uint64_t)got;
        }
    }
    return mf->avail - mf->pos;
}

/*
 * Return the number of equal bytes at a and b, at most max. Compares
 * 8 bytes at a time.
 */
static inline unsigned equal_bytes(const uint8_t *a, const uint8_t *b,
                                   unsigned max)
{
    unsigned n = 0;
    while (n + 8 <= max) {
        uint64_t x, y;
        memcpy(&x, a + n, 8);
        memcpy(&y, b + n, 8);
        if (x != y)
            break;
        n += 8;
    }
    while (n < max && a[n] == b[n])
        n++;
    return n;
}

/* Add a match to a list. When the list is full, the new match replaces
   the last one, so the longest match stays. */
static void add_match(lzmatch *out, unsigned *n, unsigned max_out,
                      unsigned len, size_t dist)
{
    if (*n == max_out)
        (*n)--;
    out[*n].len = len;
    out[*n].dist = (uint32_t)dist;
    (*n)++;
}

/*
 * Put a position in the binary tree of its 4-byte hash, and optionally
 * collect the matches on the way.
 *
 * Each tree holds older positions in the order of the bytes that follow
 * them, up to the length limit. The walk from the root goes to the
 * position that sorts nearest to the new one, and the new position
 * becomes the root. The positions on the walk are the best matches.
 *   mf      - the state.
 *   pos     - the position; all positions before it are in the trees.
 *   limit   - the length limit: the nice length or the bytes left.
 *   out     - receives matches longer than best, or NULL.
 *   n       - the number of matches in out; updated.
 *   max_out - the size of out.
 *   best    - the length that a match must be longer than.
 */
static void bt_insert(lzmf *mf, size_t pos, unsigned limit, lzmatch *out,
                      unsigned *n, unsigned max_out, unsigned best)
{
    const uint8_t *cur = mf->buf + pos;
    size_t mask = mf->dict - 1;
    size_t lo = pos >= mf->dict ? pos - mf->dict + 1 : 0;
    uint32_t *son = mf->prev;
    uint32_t *ptr0 = &son[2 * (pos & mask) + 1];   /* bigger side */
    uint32_t *ptr1 = &son[2 * (pos & mask)];       /* smaller side */
    uint32_t h = hash4(cur), match = mf->head[h];
    unsigned len0 = 0, len1 = 0, steps = mf->chain;

    mf->head[h] = (uint32_t)(pos + 1);
    for (;;) {
        size_t cand = (size_t)match - 1;
        const uint8_t *p;
        uint32_t *pair;
        unsigned len;

        if (match == 0 || cand < lo || steps-- == 0) {
            *ptr0 = *ptr1 = 0;
            break;
        }
        p = mf->buf + cand;
        pair = &son[2 * (cand & mask)];
        len = len0 < len1 ? len0 : len1;
        if (p[len] == cur[len]) {
            len += equal_bytes(p + len + 1, cur + len + 1, limit - len - 1) + 1;
            if (out && len > best) {
                best = len;
                add_match(out, n, max_out, len, pos - cand);
            }
            if (len >= limit) {
                /* Equal up to the limit: cand leaves the tree. */
                *ptr1 = pair[0];
                *ptr0 = pair[1];
                break;
            }
        }
        if (p[len] < cur[len]) {
            *ptr1 = match;
            ptr1 = &pair[1];
            match = *ptr1;
            len1 = len;
        } else {
            *ptr0 = match;
            ptr0 = &pair[0];
            match = *ptr0;
            len0 = len;
        }
    }
}

/*
 * Put one position in the hash tables, and in the chain or the tree.
 * The position must have 4 bytes after it.
 */
static void insert_one(lzmf *mf, size_t pos)
{
    const uint8_t *p = mf->buf + pos;
    mf->head3[hash3(p)] = (uint32_t)(pos + 1);
    if (mf->tree) {
        size_t left = mf->avail - pos;
        unsigned limit = left < mf->nice ? (unsigned)left : mf->nice;
        bt_insert(mf, pos, limit, NULL, NULL, 0, 0);
    } else {
        uint32_t h = hash4(p);
        mf->prev[pos & (mf->dict - 1)] = mf->head[h];
        mf->head[h] = (uint32_t)(pos + 1);
    }
}

void lzmf_insert_to(lzmf *mf, size_t upto)
{
    size_t end = mf->avail >= 4 ? mf->avail - 4 : 0;
    size_t stop = upto < end ? upto : end;

    while (mf->ins < stop)
        insert_one(mf, mf->ins++);
    if (mf->ins < upto)
        mf->ins = upto;
}

unsigned lzmf_match_len(const lzmf *mf, size_t pos, size_t dist)
{
    size_t left = mf->avail - pos;
    unsigned max = left < mf->max_len ? (unsigned)left : mf->max_len;
    return equal_bytes(mf->buf + pos - dist, mf->buf + pos, max);
}

/* Walk the hash chain of a position and collect matches. */
static void chain_search(const lzmf *mf, size_t pos, unsigned max,
                         lzmatch *out, unsigned *n, unsigned max_out,
                         unsigned best)
{
    const uint8_t *cur = mf->buf + pos;
    size_t mask = mf->dict - 1;
    size_t lo = pos >= mf->dict ? pos - mf->dict + 1 : 0;
    unsigned steps = mf->chain;
    uint32_t v = mf->head[hash4(cur)];

    while (v != 0 && steps-- > 0) {
        size_t cand = v - 1;
        const uint8_t *p = mf->buf + cand;
        if (cand < lo || cand >= pos)
            break;
        /* Check the byte that would make a longer match first. */
        if (p[best] == cur[best] && p[0] == cur[0]) {
            unsigned len = equal_bytes(p, cur, max);
            if (len > best) {
                best = len;
                add_match(out, n, max_out, len, pos - cand);
                if (len >= mf->nice || len == max)
                    break;
            }
        }
        v = mf->prev[cand & mask];
        if (v >= cand + 1)
            break;   /* chains only go back */
    }
}

unsigned lzmf_find_all(lzmf *mf, size_t pos, lzmatch *out, unsigned max_out)
{
    const uint8_t *cur = mf->buf + pos;
    size_t left = mf->avail - pos;
    size_t lo = pos >= mf->dict ? pos - mf->dict + 1 : 0;
    unsigned max = left < mf->max_len ? (unsigned)left : mf->max_len;
    unsigned best = MF_MIN_MATCH - 1, n = 0;
    uint32_t v;

    lzmf_insert_to(mf, pos);
    if (left < 4 || max_out == 0) {
        if (mf->ins <= pos)
            mf->ins = pos + 1;
        return 0;
    }

    /*
     * A 3-byte match is useful only when it is near. The 3-byte table
     * holds the newest position for each 3 bytes; the chains and trees
     * use 4 bytes.
     */
    v = mf->head3[hash3(cur)];
    if (v != 0 && v - 1 < pos && pos - (v - 1) <= NEAR3 && v - 1 >= lo) {
        unsigned len = equal_bytes(mf->buf + v - 1, cur, max);
        if (len >= MF_MIN_MATCH) {
            best = len;
            add_match(out, &n, max_out, len, pos - (v - 1));
        }
    }

    if (mf->tree) {
        unsigned limit = left < mf->nice ? (unsigned)left : mf->nice;
        mf->head3[hash3(cur)] = (uint32_t)(pos + 1);
        bt_insert(mf, pos, limit, out, &n, max_out, best);
        /* The tree compares up to the limit only: extend the longest. */
        if (n > 0 && out[n - 1].len >= limit)
            out[n - 1].len = lzmf_match_len(mf, pos, out[n - 1].dist);
    } else {
        if (best < max && best < mf->nice)
            chain_search(mf, pos, max, out, &n, max_out, best);
        insert_one(mf, pos);
    }
    mf->ins = pos + 1;
    return n;
}

unsigned lzmf_find(lzmf *mf, size_t pos, size_t *dist)
{
    lzmatch m[1];
    if (lzmf_find_all(mf, pos, m, 1) == 0)
        return 0;
    *dist = m[0].dist;
    return m[0].len;
}
