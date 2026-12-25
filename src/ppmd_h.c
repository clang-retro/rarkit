/*
 * rarkit - PPMd variant H decoder with the RAR range coder.
 *
 * See ppmd_h.h. All model links are 32-bit offsets into one heap, and
 * all field access goes through the small rd/wr helpers below, so the
 * layout is the same on each host: a context and a unit are 12 bytes,
 * a symbol state is 6 bytes.
 *
 * Context (12 bytes):
 *   0  u16 number of symbols (num_stats)
 *   2  u16 sum of frequencies   | or, if num_stats is 1, the one
 *   4  u32 offset of the states | state (6 bytes) at offset 2
 *   8  u32 offset of the suffix context (one order lower)
 * State (6 bytes):
 *   0  u8  symbol
 *   1  u8  frequency
 *   2  u32 successor: a context, or a position in the text area
 * Free block (12 bytes, while free units are joined):
 *   0  u16 stamp 0xFFFF, 2 u16 units, 4 u32 next, 8 u32 previous
 * Free list node: 0 u32 next.
 *
 * Source: the AI assistant's own knowledge (source "A"). Not clean-room.
 *
 * SPDX-License-Identifier: MIT
 */
#include "ppmd_h.h"

#include <stdlib.h>
#include <string.h>

#define UNIT_SIZE    12u
#define MAX_O        64        /* highest model order */
#define INT_BITS     7
#define PERIOD_BITS  7
#define TOT_BITS     (INT_BITS + PERIOD_BITS)
#define INTERVAL     (1u << INT_BITS)
#define BIN_SCALE    (1u << TOT_BITS)
#define MAX_FREQ     124u
#define N_INDEXES    38        /* 4 + 4 + 4 + 26 unit size classes */
#define TOP          (1u << 24)
#define BOT          (1u << 15)
#define TEXT_START   4u        /* offset 0 means "no link" */
#define STATE_SIZE   6u

/* Adaptive escape estimator (SEE context). */
typedef struct see_ctx {
    uint16_t summ;
    uint8_t  shift;
    uint8_t  count;
} see_ctx;

struct ppmd_h {
    uint8_t  *heap;
    uint32_t  size;          /* model memory in bytes */
    uint32_t  heap_end;      /* offset after the model memory */

    /* Sub-allocator. */
    uint32_t  text, units_start, lo_unit, hi_unit;
    uint32_t  free_list[N_INDEXES];
    unsigned  glue_count;
    uint8_t   indx2units[N_INDEXES];
    uint8_t   units2indx[128];

    /* Model. */
    uint8_t   ns2indx[256], ns2bsindx[256], hb2flag[256];
    see_ctx   see2[25][16], dummy_see;
    uint16_t  bin_summ[128][64];
    uint32_t  min_ctx, max_ctx, found;
    int       order_fall, init_esc, prev_success, max_order, hibits_flag;
    int32_t   run_length, init_rl;
    int       num_masked;
    uint8_t   esc_count;
    uint8_t   char_mask[256];

    /* Range coder. */
    uint32_t  low, code, range;
    uint32_t  lo_count, hi_count, scale;
    ppmd_byte_fn get;
    void     *get_ctx;
};

/* ------------------------------------------------------ field access */

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr16(uint8_t *p, unsigned v) { uint16_t x = (uint16_t)v; memcpy(p, &x, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

#define H(o)            (p->heap + (o))
#define NUM_STATS(c)    rd16(H(c))
#define SET_NUM_STATS(c, v) wr16(H(c), (v))
#define SUMM(c)         rd16(H((c) + 2))
#define SET_SUMM(c, v)  wr16(H((c) + 2), (v))
#define STATS(c)        rd32(H((c) + 4))
#define SET_STATS(c, v) wr32(H((c) + 4), (v))
#define SUFFIX(c)       rd32(H((c) + 8))
#define SET_SUFFIX(c, v) wr32(H((c) + 8), (v))
#define ONE_STATE(c)    ((c) + 2)

#define SYM(s)          (p->heap[(s)])
#define FREQ(s)         (p->heap[(s) + 1])
#define SUCC(s)         rd32(H((s) + 2))
#define SET_SUCC(s, v)  wr32(H((s) + 2), (v))

#define I2U(i)          (p->indx2units[i])
#define U2I(nu)         (p->units2indx[(nu) - 1])
#define U2B(nu)         ((uint32_t)(nu) * UNIT_SIZE)

/* Copy one state. */
static void state_copy(ppmd_h *p, uint32_t dst, uint32_t src)
{
    memmove(H(dst), H(src), STATE_SIZE);
}

/* Swap two states. */
static void state_swap(ppmd_h *p, uint32_t a, uint32_t b)
{
    uint8_t t[STATE_SIZE];
    memcpy(t, H(a), STATE_SIZE);
    memcpy(H(a), H(b), STATE_SIZE);
    memcpy(H(b), t, STATE_SIZE);
}

/* -------------------------------------------------------- allocator */

/* Put a free block of size class indx on its free list. */
static void insert_node(ppmd_h *p, uint32_t node, unsigned indx)
{
    wr32(H(node), p->free_list[indx]);
    p->free_list[indx] = node;
}

/* Take the first block from a free list. The list must not be empty. */
static uint32_t remove_node(ppmd_h *p, unsigned indx)
{
    uint32_t node = p->free_list[indx];
    p->free_list[indx] = rd32(H(node));
    return node;
}

/*
 * Keep the first part of a block and put the rest on the free lists.
 *   pv     - the block.
 *   old_i  - its size class.
 *   new_i  - the size class to keep.
 */
static void split_block(ppmd_h *p, uint32_t pv, unsigned old_i, unsigned new_i)
{
    unsigned i, diff = I2U(old_i) - I2U(new_i);
    uint32_t q = pv + U2B(I2U(new_i));
    if (I2U(i = U2I(diff)) != diff) {
        insert_node(p, q, --i);
        q += U2B(I2U(i));
        diff -= I2U(i);
    }
    insert_node(p, q, U2I(diff));
}

/* Free-block fields, used only while blocks are joined. */
#define FB_STAMP(n)        rd16(H(n))
#define FB_NU(n)           rd16(H((n) + 2))
#define FB_NEXT(n)         rd32(H((n) + 4))
#define FB_PREV(n)         rd32(H((n) + 8))
#define FB_SET_NEXT(n, v)  wr32(H((n) + 4), (v))
#define FB_SET_PREV(n, v)  wr32(H((n) + 8), (v))

/* Remove a free block from the joining list. */
static void fb_unlink(ppmd_h *p, uint32_t n)
{
    FB_SET_NEXT(FB_PREV(n), FB_NEXT(n));
    FB_SET_PREV(FB_NEXT(n), FB_PREV(n));
}

/*
 * Join free blocks that are next to each other, then sort them into the
 * free lists again. The list head is the spare unit after the guard
 * unit at the heap end.
 */
static void glue_free_blocks(ppmd_h *p)
{
    uint32_t head = p->heap_end + UNIT_SIZE, n;
    unsigned i;

    if (p->lo_unit != p->hi_unit)
        p->heap[p->lo_unit] = 0;   /* not a free block */
    FB_SET_NEXT(head, head);
    FB_SET_PREV(head, head);

    /* Move each free block to the list, newest first. */
    for (i = 0; i < N_INDEXES; i++) {
        while (p->free_list[i]) {
            uint32_t next;
            n = remove_node(p, i);
            next = FB_NEXT(head);
            FB_SET_NEXT(n, next);
            FB_SET_PREV(n, head);
            FB_SET_PREV(next, n);
            FB_SET_NEXT(head, n);
            wr16(H(n), 0xFFFF);
            wr16(H(n + 2), I2U(i));
        }
    }

    /* Join each block with the free blocks after it. */
    for (n = FB_NEXT(head); n != head; n = FB_NEXT(n)) {
        for (;;) {
            uint32_t n1 = n + U2B(FB_NU(n));
            if (FB_STAMP(n1) != 0xFFFF || (uint32_t)FB_NU(n) + FB_NU(n1) >= 0x10000)
                break;
            fb_unlink(p, n1);
            wr16(H(n + 2), FB_NU(n) + FB_NU(n1));
        }
    }

    /* Cut the joined blocks into size classes. */
    while ((n = FB_NEXT(head)) != head) {
        unsigned sz;
        fb_unlink(p, n);
        for (sz = FB_NU(n); sz > 128; sz -= 128, n += U2B(128))
            insert_node(p, n, N_INDEXES - 1);
        if (I2U(i = U2I(sz)) != sz) {
            unsigned k = sz - I2U(--i);
            insert_node(p, n + U2B(sz - k), k - 1);
        }
        insert_node(p, n, i);
    }
}

/* Allocate when the fast paths fail. Returns 0 if the heap is full. */
static uint32_t alloc_units_rare(ppmd_h *p, unsigned indx)
{
    unsigned i;
    uint32_t r;

    if (p->glue_count == 0) {
        p->glue_count = 255;
        glue_free_blocks(p);
        if (p->free_list[indx])
            return remove_node(p, indx);
    }
    i = indx;
    do {
        if (++i == N_INDEXES) {
            uint32_t nb = U2B(I2U(indx));
            p->glue_count--;
            if (p->units_start - p->text > nb) {
                p->units_start -= nb;
                return p->units_start;
            }
            return 0;
        }
    } while (!p->free_list[i]);
    r = remove_node(p, i);
    split_block(p, r, i, indx);
    return r;
}

/* Allocate nu units (1 to 128). Returns 0 if the heap is full. */
static uint32_t alloc_units(ppmd_h *p, unsigned nu)
{
    unsigned indx = U2I(nu);
    uint32_t r;
    if (p->free_list[indx])
        return remove_node(p, indx);
    r = p->lo_unit;
    p->lo_unit += U2B(I2U(indx));
    if (p->lo_unit <= p->hi_unit)
        return r;
    p->lo_unit -= U2B(I2U(indx));
    return alloc_units_rare(p, indx);
}

/* Allocate one unit for a context. Returns 0 if the heap is full. */
static uint32_t alloc_context(ppmd_h *p)
{
    if (p->hi_unit != p->lo_unit)
        return p->hi_unit -= UNIT_SIZE;
    if (p->free_list[0])
        return remove_node(p, 0);
    return alloc_units_rare(p, 0);
}

/* Grow a state array by one unit. Returns 0 if the heap is full. */
static uint32_t expand_units(ppmd_h *p, uint32_t old, unsigned old_nu)
{
    unsigned i0 = U2I(old_nu), i1 = U2I(old_nu + 1);
    uint32_t r;
    if (i0 == i1)
        return old;
    r = alloc_units(p, old_nu + 1);
    if (r) {
        memmove(H(r), H(old), U2B(old_nu));
        insert_node(p, old, i0);
    }
    return r;
}

/* Shrink a state array. */
static uint32_t shrink_units(ppmd_h *p, uint32_t old, unsigned old_nu,
                             unsigned new_nu)
{
    unsigned i0 = U2I(old_nu), i1 = U2I(new_nu);
    if (i0 == i1)
        return old;
    if (p->free_list[i1]) {
        uint32_t r = remove_node(p, i1);
        memmove(H(r), H(old), U2B(new_nu));
        insert_node(p, old, i0);
        return r;
    }
    split_block(p, old, i0, i1);
    return old;
}

/* ------------------------------------------------------------ model */

/* Clear the masks of symbols that were tried in this escape sequence. */
static void clear_mask(ppmd_h *p)
{
    p->esc_count = 1;
    memset(p->char_mask, 0, sizeof p->char_mask);
}

/* Start the model again with empty memory. */
static void restart_model(ppmd_h *p)
{
    static const uint16_t init_bin_esc[8] = {
        0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051
    };
    uint32_t size2 = UNIT_SIZE * (p->size / 8 / UNIT_SIZE * 7);
    uint32_t stats;
    unsigned i, k, m;

    clear_mask(p);
    memset(p->free_list, 0, sizeof p->free_list);
    p->text = TEXT_START;
    p->units_start = p->lo_unit = p->text + (p->size - size2);
    p->hi_unit = p->lo_unit + size2;
    p->glue_count = 0;

    p->init_rl = -(p->max_order < 12 ? p->max_order : 12) - 1;
    p->min_ctx = p->max_ctx = alloc_context(p);
    SET_SUFFIX(p->min_ctx, 0);
    p->order_fall = p->max_order;
    SET_NUM_STATS(p->min_ctx, 256);
    SET_SUMM(p->min_ctx, 257);
    stats = alloc_units(p, 128);
    SET_STATS(p->min_ctx, stats);
    p->found = stats;
    p->run_length = p->init_rl;
    p->prev_success = 0;
    for (i = 0; i < 256; i++) {
        uint32_t s = stats + i * STATE_SIZE;
        SYM(s) = (uint8_t)i;
        FREQ(s) = 1;
        SET_SUCC(s, 0);
    }
    for (i = 0; i < 128; i++)
        for (k = 0; k < 8; k++)
            for (m = 0; m < 64; m += 8)
                p->bin_summ[i][k + m] =
                    (uint16_t)(BIN_SCALE - init_bin_esc[k] / (i + 2));
    for (i = 0; i < 25; i++)
        for (k = 0; k < 16; k++) {
            p->see2[i][k].shift = PERIOD_BITS - 4;
            p->see2[i][k].summ = (uint16_t)((5 * i + 10) << p->see2[i][k].shift);
            p->see2[i][k].count = 4;
        }
}

/* Return the escape frequency of a SEE context and lower its sum. */
static uint32_t see_mean(see_ctx *s)
{
    unsigned r = (unsigned)(s->summ >> s->shift);
    s->summ = (uint16_t)(s->summ - r);
    return r + (r == 0);
}

/* Update a SEE context after a symbol was found with it. */
static void see_update(see_ctx *s)
{
    if (s->shift < PERIOD_BITS && --s->count == 0) {
        s->summ = (uint16_t)(s->summ * 2);
        s->count = (uint8_t)(3 << s->shift++);
    }
}

/*
 * Halve the frequencies of the current context, and remove symbols
 * whose frequency becomes 0.
 */
static void rescale(ppmd_h *p)
{
    uint32_t c = p->min_ctx, stats = STATS(c), s;
    unsigned old_ns = NUM_STATS(c), i = old_ns - 1, adder, summ;
    int esc;

    /* Move the found state to the front. */
    for (s = p->found; s != stats; s -= STATE_SIZE)
        state_swap(p, s, s - STATE_SIZE);
    FREQ(stats) += 4;
    SET_SUMM(c, SUMM(c) + 4);
    esc = (int)SUMM(c) - FREQ(stats);
    adder = p->order_fall != 0;
    FREQ(stats) = (uint8_t)((FREQ(stats) + adder) >> 1);
    summ = FREQ(stats);
    s = stats;
    do {
        s += STATE_SIZE;
        esc -= FREQ(s);
        FREQ(s) = (uint8_t)((FREQ(s) + adder) >> 1);
        summ += FREQ(s);
        if (FREQ(s) > FREQ(s - STATE_SIZE)) {
            /* Keep the states sorted by frequency. */
            uint8_t tmp[STATE_SIZE];
            uint32_t s1 = s;
            memcpy(tmp, H(s1), STATE_SIZE);
            do {
                state_copy(p, s1, s1 - STATE_SIZE);
                s1 -= STATE_SIZE;
            } while (s1 != stats && tmp[1] > FREQ(s1 - STATE_SIZE));
            memcpy(H(s1), tmp, STATE_SIZE);
        }
    } while (--i);

    if (FREQ(s) == 0) {
        unsigned ns;
        do {
            i++;
            s -= STATE_SIZE;
        } while (FREQ(s) == 0);
        esc += (int)i;
        ns = old_ns - i;
        SET_NUM_STATS(c, ns);
        if (ns == 1) {
            uint8_t tmp[STATE_SIZE];
            memcpy(tmp, H(stats), STATE_SIZE);
            do {
                tmp[1] = (uint8_t)(tmp[1] - (tmp[1] >> 1));
                esc >>= 1;
            } while (esc > 1);
            insert_node(p, stats, U2I((old_ns + 1) >> 1));
            p->found = ONE_STATE(c);
            memcpy(H(p->found), tmp, STATE_SIZE);
            return;
        }
        {
            unsigned n0 = (old_ns + 1) >> 1, n1 = (ns + 1) >> 1;
            if (n0 != n1)
                SET_STATS(c, shrink_units(p, stats, n0, n1));
        }
    }
    SET_SUMM(c, summ + (unsigned)(esc - (esc >> 1)));
    p->found = STATS(c);
}

/*
 * Make the contexts for the found symbol at each order between the
 * current one and the highest one.
 *   skip - nonzero to leave out the current context.
 *   p1   - the found symbol's state in the suffix context, or 0.
 * Returns the new highest context, or 0 if the heap is full.
 */
static uint32_t create_successors(ppmd_h *p, int skip, uint32_t p1)
{
    uint32_t c = p->min_ctx, up_branch = SUCC(p->found), s;
    uint32_t ps[MAX_O];
    unsigned nps = 0;
    uint8_t up_sym, up_freq;
    uint32_t up_succ;
    uint8_t fsym = SYM(p->found);

    if (!skip) {
        ps[nps++] = p->found;
        if (!SUFFIX(c))
            goto no_loop;
    }
    if (p1) {
        s = p1;
        c = SUFFIX(c);
        goto loop_entry;
    }
    do {
        c = SUFFIX(c);
        if (NUM_STATS(c) != 1) {
            s = STATS(c);
            while (SYM(s) != fsym)
                s += STATE_SIZE;
        } else {
            s = ONE_STATE(c);
        }
loop_entry:
        if (SUCC(s) != up_branch) {
            c = SUCC(s);
            break;
        }
        if (nps >= MAX_O)
            return 0;
        ps[nps++] = s;
    } while (SUFFIX(c));
no_loop:
    if (nps == 0)
        return c;

    /* The new contexts start with one state: the next text symbol. */
    up_sym = p->heap[up_branch];
    up_succ = up_branch + 1;
    if (NUM_STATS(c) != 1) {
        unsigned cf, s0;
        if (c <= p->text)
            return 0;
        s = STATS(c);
        while (SYM(s) != up_sym)
            s += STATE_SIZE;
        cf = FREQ(s) - 1u;
        s0 = SUMM(c) - NUM_STATS(c) - cf;
        up_freq = (uint8_t)(1 + ((2 * cf <= s0) ? (5 * cf > s0)
                                 : ((2 * cf + 3 * s0 - 1) / (2 * s0))));
    } else {
        up_freq = FREQ(ONE_STATE(c));
    }
    do {
        uint32_t child = alloc_context(p);
        if (!child)
            return 0;
        SET_NUM_STATS(child, 1);
        s = ONE_STATE(child);
        SYM(s) = up_sym;
        FREQ(s) = up_freq;
        SET_SUCC(s, up_succ);
        SET_SUFFIX(child, c);
        SET_SUCC(ps[--nps], child);
        c = child;
    } while (nps);
    return c;
}

/* Add the found symbol to the model. Starts again if the heap is full. */
static void update_model(ppmd_h *p)
{
    uint8_t fs_sym = SYM(p->found), fs_freq = FREQ(p->found);
    uint32_t fs_succ = SUCC(p->found);
    uint32_t s = 0, c, successor;
    unsigned ns, ns1, cf, sf, s0;

    /* Raise the symbol's frequency in the suffix context too. */
    if (fs_freq < MAX_FREQ / 4 && (c = SUFFIX(p->min_ctx)) != 0) {
        if (NUM_STATS(c) != 1) {
            s = STATS(c);
            if (SYM(s) != fs_sym) {
                do {
                    s += STATE_SIZE;
                } while (SYM(s) != fs_sym);
                if (FREQ(s) >= FREQ(s - STATE_SIZE)) {
                    state_swap(p, s, s - STATE_SIZE);
                    s -= STATE_SIZE;
                }
            }
            if (FREQ(s) < MAX_FREQ - 9) {
                FREQ(s) += 2;
                SET_SUMM(c, SUMM(c) + 2);
            }
        } else {
            s = ONE_STATE(c);
            FREQ(s) += FREQ(s) < 32;
        }
    }

    if (!p->order_fall) {
        p->min_ctx = p->max_ctx = create_successors(p, 1, s);
        if (!p->min_ctx)
            goto restart;
        SET_SUCC(p->found, p->min_ctx);
        return;
    }

    p->heap[p->text++] = fs_sym;
    successor = p->text;
    if (p->text >= p->units_start)
        goto restart;

    if (fs_succ) {
        if (fs_succ <= p->text) {
            fs_succ = create_successors(p, 0, s);
            if (!fs_succ)
                goto restart;
        }
        if (!--p->order_fall) {
            successor = fs_succ;
            p->text -= (p->max_ctx != p->min_ctx);
        }
    } else {
        SET_SUCC(p->found, successor);
        fs_succ = p->min_ctx;
    }

    /* Add the symbol to each context from the highest to the current. */
    ns = NUM_STATS(p->min_ctx);
    s0 = SUMM(p->min_ctx) - ns - (fs_freq - 1u);
    for (c = p->max_ctx; c != p->min_ctx; c = SUFFIX(c)) {
        if ((ns1 = NUM_STATS(c)) != 1) {
            if ((ns1 & 1) == 0) {
                uint32_t st = expand_units(p, STATS(c), ns1 >> 1);
                if (!st)
                    goto restart;
                SET_STATS(c, st);
            }
            SET_SUMM(c, SUMM(c) + (2 * ns1 < ns)
                     + 2 * ((4 * ns1 <= ns) & (SUMM(c) <= 8 * ns1)));
        } else {
            uint32_t st = alloc_units(p, 1);
            if (!st)
                goto restart;
            state_copy(p, st, ONE_STATE(c));
            SET_STATS(c, st);
            if (FREQ(st) < MAX_FREQ / 4 - 1)
                FREQ(st) = (uint8_t)(FREQ(st) * 2);
            else
                FREQ(st) = MAX_FREQ - 4;
            SET_SUMM(c, FREQ(st) + p->init_esc + (ns > 3));
        }
        cf = 2u * fs_freq * (SUMM(c) + 6u);
        sf = s0 + SUMM(c);
        if (cf < 6 * sf) {
            cf = 1 + (cf > sf) + (cf >= 4 * sf);
            SET_SUMM(c, SUMM(c) + 3);
        } else {
            cf = 4 + (cf >= 9 * sf) + (cf >= 12 * sf) + (cf >= 15 * sf);
            SET_SUMM(c, SUMM(c) + cf);
        }
        s = STATS(c) + ns1 * STATE_SIZE;
        SET_SUCC(s, successor);
        SYM(s) = fs_sym;
        FREQ(s) = (uint8_t)cf;
        SET_NUM_STATS(c, ns1 + 1);
    }
    p->max_ctx = p->min_ctx = fs_succ;
    return;

restart:
    restart_model(p);
    p->esc_count = 0;
}

/* ------------------------------------------------------ range coder */

/* Start the range coder: read 4 bytes. */
static void rc_init(ppmd_h *p)
{
    int i;
    p->low = p->code = 0;
    p->range = 0xFFFFFFFFu;
    for (i = 0; i < 4; i++)
        p->code = (p->code << 8) | p->get(p->get_ctx);
}

/* Return the count for p->scale. Returns -1 if the range is used up. */
static int64_t rc_count(ppmd_h *p)
{
    p->range /= p->scale;
    if (p->range == 0)
        return -1;
    return (p->code - p->low) / p->range;
}

/* Use the sub-range lo_count to hi_count. */
static void rc_decode(ppmd_h *p)
{
    p->low += p->range * p->lo_count;
    p->range *= p->hi_count - p->lo_count;
}

/* Read bytes until the range is large enough again. */
static void rc_normalize(ppmd_h *p)
{
    for (;;) {
        if ((p->low ^ (p->low + p->range)) >= TOP) {
            if (p->range >= BOT)
                break;
            p->range = (0u - p->low) & (BOT - 1);
        }
        p->code = (p->code << 8) | p->get(p->get_ctx);
        p->range <<= 8;
        p->low <<= 8;
    }
}

/* ----------------------------------------------------------- decode */

/* Decode in a context with one symbol (a binary context). */
static void decode_bin_symbol(ppmd_h *p)
{
    uint32_t rs = ONE_STATE(p->min_ctx);
    uint16_t *bs;
    unsigned freq = FREQ(rs);

    p->hibits_flag = p->hb2flag[SYM(p->found)];
    bs = &p->bin_summ[freq - 1][p->prev_success
            + p->ns2bsindx[NUM_STATS(SUFFIX(p->min_ctx)) - 1]
            + p->hibits_flag + 2 * p->hb2flag[SYM(rs)]
            + ((p->run_length >> 26) & 0x20)];
    p->range >>= TOT_BITS;
    if (p->range != 0 && (p->code - p->low) / p->range < *bs) {
        p->found = rs;
        FREQ(rs) = (uint8_t)(freq + (freq < 128));
        p->lo_count = 0;
        p->hi_count = *bs;
        *bs = (uint16_t)(*bs + INTERVAL - ((*bs + 32u) >> PERIOD_BITS));
        p->prev_success = 1;
        p->run_length = (int32_t)((uint32_t)p->run_length + 1);
    } else {
        static const uint8_t exp_escape[16] = {
            25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2
        };
        p->lo_count = *bs;
        *bs = (uint16_t)(*bs - ((*bs + 32u) >> PERIOD_BITS));
        p->hi_count = BIN_SCALE;
        p->init_esc = exp_escape[*bs >> 10];
        p->num_masked = 1;
        p->char_mask[SYM(rs)] = p->esc_count;
        p->prev_success = 0;
        p->found = 0;
    }
}

/* The found state gained frequency: keep the states sorted. */
static void update1(ppmd_h *p, uint32_t s)
{
    p->found = s;
    FREQ(s) += 4;
    SET_SUMM(p->min_ctx, SUMM(p->min_ctx) + 4);
    if (FREQ(s) > FREQ(s - STATE_SIZE)) {
        state_swap(p, s, s - STATE_SIZE);
        p->found = s - STATE_SIZE;
        if (FREQ(p->found) > MAX_FREQ)
            rescale(p);
    }
}

/*
 * Decode in a context with more than one symbol, with no symbols masked.
 * Returns 0 for bad data.
 */
static int decode_symbol1(ppmd_h *p)
{
    uint32_t c = p->min_ctx, s = STATS(c);
    unsigned i, hi;
    int64_t count;

    p->scale = SUMM(c);
    count = rc_count(p);
    if (count < 0 || count >= (int64_t)p->scale)
        return 0;
    hi = FREQ(s);
    if (count < hi) {
        p->hi_count = hi;
        p->prev_success = 2 * hi > p->scale;
        p->run_length += p->prev_success;
        p->found = s;
        FREQ(s) = (uint8_t)(hi + 4);
        SET_SUMM(c, SUMM(c) + 4);
        if (hi + 4 > MAX_FREQ)
            rescale(p);
        p->lo_count = 0;
        return 1;
    }
    if (!p->found)
        return 0;
    p->prev_success = 0;
    i = NUM_STATS(c) - 1;
    while ((hi += FREQ(s += STATE_SIZE)) <= count) {
        if (--i == 0) {
            /* Escape: mask all symbols of this context. */
            p->hibits_flag = p->hb2flag[SYM(p->found)];
            p->lo_count = hi;
            p->char_mask[SYM(s)] = p->esc_count;
            i = (unsigned)(p->num_masked = NUM_STATS(c)) - 1;
            p->found = 0;
            do {
                s -= STATE_SIZE;
                p->char_mask[SYM(s)] = p->esc_count;
            } while (--i);
            p->hi_count = p->scale;
            return 1;
        }
    }
    p->hi_count = hi;
    p->lo_count = hi - FREQ(s);
    update1(p, s);
    return 1;
}

/*
 * Choose the SEE context for an escape, and set p->scale to the escape
 * frequency.
 *   diff - the number of symbols that are not masked.
 */
static see_ctx *make_esc_freq2(ppmd_h *p, int diff)
{
    uint32_t c = p->min_ctx;
    int ns = NUM_STATS(c);
    see_ctx *see;

    if (ns != 256) {
        see = &p->see2[p->ns2indx[diff - 1]][
                  (diff < (int)NUM_STATS(SUFFIX(c)) - ns)
                + 2 * (SUMM(c) < 11 * ns)
                + 4 * (p->num_masked > diff)
                + p->hibits_flag];
        p->scale = see_mean(see);
    } else {
        see = &p->dummy_see;
        p->scale = 1;
    }
    return see;
}

/*
 * Decode in a context after an escape: masked symbols are left out.
 * Returns 0 for bad data.
 */
static int decode_symbol2(ppmd_h *p)
{
    uint32_t c = p->min_ctx, ps[256], s;
    int ns = NUM_STATS(c), diff = ns - p->num_masked, n = 0, i;
    unsigned hi = 0;
    int64_t count;
    see_ctx *see;

    if (diff <= 0)
        return 0;
    see = make_esc_freq2(p, diff);
    s = STATS(c);
    for (i = 0; i < ns && n < diff; i++, s += STATE_SIZE) {
        if (p->char_mask[SYM(s)] == p->esc_count)
            continue;
        hi += FREQ(s);
        ps[n++] = s;
    }
    if (n != diff)
        return 0;
    p->scale += hi;
    count = rc_count(p);
    if (count < 0 || count >= (int64_t)p->scale)
        return 0;
    if (count < hi) {
        hi = 0;
        i = 0;
        while ((hi += FREQ(ps[i])) <= count)
            i++;
        s = ps[i];
        p->hi_count = hi;
        p->lo_count = hi - FREQ(s);
        see_update(see);
        /* Update the found state. */
        p->found = s;
        FREQ(s) += 4;
        SET_SUMM(c, SUMM(c) + 4);
        if (FREQ(s) > MAX_FREQ)
            rescale(p);
        p->esc_count++;
        p->run_length = p->init_rl;
    } else {
        p->lo_count = hi;
        p->hi_count = p->scale;
        for (i = 0; i < n; i++)
            p->char_mask[SYM(ps[i])] = p->esc_count;
        see->summ = (uint16_t)(see->summ + p->scale);
        p->num_masked = ns;
    }
    return 1;
}

/* Return nonzero if c can be a context offset. */
static int ctx_ok(const ppmd_h *p, uint32_t c)
{
    return c > p->text && c + UNIT_SIZE <= p->heap_end;
}

int ppmd_h_decode(ppmd_h *p)
{
    int sym;

    if (!p->heap || !ctx_ok(p, p->min_ctx))
        return -1;
    if (NUM_STATS(p->min_ctx) != 1) {
        if (!decode_symbol1(p))
            return -1;
    } else {
        decode_bin_symbol(p);
    }
    rc_decode(p);
    while (!p->found) {
        rc_normalize(p);
        do {
            p->order_fall++;
            p->min_ctx = SUFFIX(p->min_ctx);
            if (!ctx_ok(p, p->min_ctx))
                return -1;
        } while (NUM_STATS(p->min_ctx) == p->num_masked);
        if (!decode_symbol2(p))
            return -1;
        rc_decode(p);
    }
    sym = SYM(p->found);
    if (!p->order_fall && SUCC(p->found) > p->text) {
        p->min_ctx = p->max_ctx = SUCC(p->found);
    } else {
        update_model(p);
        if (p->esc_count == 0)
            clear_mask(p);
    }
    rc_normalize(p);
    return sym;
}

/* ------------------------------------------------------------ setup */

ppmd_h *ppmd_h_new(void)
{
    ppmd_h *p = (ppmd_h *)calloc(1, sizeof *p);
    unsigned i, k, m, step;

    if (!p)
        return NULL;
    /* Unit size classes: 1, 2, 3, 4, 6, 8, 10, 12, 15, 18, 21, 24, 28...128. */
    for (i = 0, k = 0; i < N_INDEXES; i++) {
        step = i >= 12 ? 4 : (i >> 2) + 1;
        do {
            p->units2indx[k++] = (uint8_t)i;
        } while (--step);
        p->indx2units[i] = (uint8_t)k;
    }
    p->ns2bsindx[0] = 0;
    p->ns2bsindx[1] = 2;
    memset(p->ns2bsindx + 2, 4, 9);
    memset(p->ns2bsindx + 11, 6, 256 - 11);
    for (i = 0; i < 3; i++)
        p->ns2indx[i] = (uint8_t)i;
    for (m = i, k = step = 1; i < 256; i++) {
        p->ns2indx[i] = (uint8_t)m;
        if (!--k) {
            k = ++step;
            m++;
        }
    }
    memset(p->hb2flag, 0, 0x40);
    memset(p->hb2flag + 0x40, 8, 0x100 - 0x40);
    p->dummy_see.shift = PERIOD_BITS;
    p->dummy_see.count = 64;
    return p;
}

void ppmd_h_free(ppmd_h *p)
{
    if (!p)
        return;
    free(p->heap);
    free(p);
}

void ppmd_h_set_input(ppmd_h *p, ppmd_byte_fn get, void *get_ctx)
{
    p->get = get;
    p->get_ctx = get_ctx;
}

int ppmd_h_start_block(ppmd_h *p, ppmd_byte_fn get, void *get_ctx,
                       unsigned *esc)
{
    unsigned flags, mb = 0;
    int max_order;

    ppmd_h_set_input(p, get, get_ctx);
    flags = get(get_ctx);
    if (flags & 0x20)
        mb = get(get_ctx);
    else if (!p->heap)
        return -1;   /* continue a model that does not exist */
    if (flags & 0x40)
        *esc = get(get_ctx);
    rc_init(p);
    if (!(flags & 0x20))
        return ctx_ok(p, p->min_ctx) ? 0 : -1;

    max_order = (int)(flags & 0x1F) + 1;
    if (max_order > 16)
        max_order = 16 + (max_order - 16) * 3;
    if (max_order == 1) {
        free(p->heap);
        p->heap = NULL;
        return -1;
    }
    if (!p->heap || p->size != (mb + 1) << 20) {
        free(p->heap);
        p->size = (uint32_t)(mb + 1) << 20;
        p->heap_end = TEXT_START + p->size;
        /* A zero guard unit after the end, then the free-list head. */
        p->heap = (uint8_t *)malloc(p->heap_end + 2 * UNIT_SIZE);
        if (!p->heap)
            return -2;
        memset(p->heap + p->heap_end, 0, 2 * UNIT_SIZE);
    }
    p->max_order = max_order;
    p->dummy_see.shift = PERIOD_BITS;
    restart_model(p);
    return 0;
}
