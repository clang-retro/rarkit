/*
 * rarkit - RAR 1.5 decompression (unpack version 15).
 *
 * This codec was written from the AI assistant's own knowledge of the
 * format. It is not clean-room work: see docs/clean-room.md and the "A"
 * rows in docs/format-sources.md.
 *
 * RAR 1.5 has no stored Huffman tables. It uses fixed prefix codes, and
 * adaptive lists that move often used bytes and distances to shorter
 * codes. A flags byte, itself coded, says for the next items if each is a
 * literal, a short match or a long match. Running averages choose the
 * code tables and the order of the choices.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzbits.h"

#include <stdlib.h>
#include <string.h>

#define WIN15       0x400000u   /* larger than the 64 KB RAR 1.5 dictionary */
#define WIN_MARGIN  0x1000u

/*
 * Fixed prefix codes. dec[] holds the first 16-bit value of each longer
 * code length, pos[] the first symbol of each code length (see
 * decode_num).
 */
typedef struct fixed_code {
    unsigned start;          /* shortest code length */
    uint16_t dec[11];
    uint8_t  pos[13];
} fixed_code;

static const fixed_code L1 = { 2,
    { 0x8000, 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000,
      0xF200, 0xF200, 0xFFFF },
    { 0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32 } };
static const fixed_code L2 = { 3,
    { 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200,
      0xF240, 0xFFFF },
    { 0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36 } };
static const fixed_code HF0 = { 4,
    { 0x8000, 0xC000, 0xE000, 0xF200, 0xF200, 0xF200, 0xF200, 0xF200,
      0xFFFF },
    { 0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33 } };
static const fixed_code HF1 = { 5,
    { 0x2000, 0xC000, 0xE000, 0xF000, 0xF200, 0xF200, 0xF7E0, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127 } };
static const fixed_code HF2 = { 5,
    { 0x1000, 0x2400, 0x8000, 0xC000, 0xFA00, 0xFFFF, 0xFFFF, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0 } };
static const fixed_code HF3 = { 6,
    { 0x0800, 0x2400, 0xEE00, 0xFE80, 0xFFFF, 0xFFFF, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0 } };
static const fixed_code HF4 = { 8,
    { 0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0 } };

typedef struct rar15_state {
    lzwin     w;
    int       started;               /* the adaptive lists exist */
    uint16_t  chset[256], chset_a[256], chset_b[256], chset_c[256];
    uint8_t   ntopl[256], ntopl_b[256], ntopl_c[256];
    uint32_t  old_dist[4];
    unsigned  old_dist_ptr;
    uint32_t  last_dist;
    unsigned  last_len;

    /* Running averages and counters. */
    unsigned  avr_plc, avr_plc_b, avr_ln1, avr_ln2, avr_ln3;
    unsigned  num_huf, buf60, max_dist3, nhfb, nlzb;
    unsigned  flag_buf, l_count, st_mode;
    int       flags_cnt;
} rar15_state;

/*
 * Decode a fixed prefix code from the next 16 bits.
 *   b - the bit input.
 *   c - the code.
 * Returns the symbol, 0 to 256.
 */
static unsigned decode_num(bitin *b, const fixed_code *c)
{
    unsigned num = bi_peek16(b) & 0xFFF0, i, bits = c->start;
    for (i = 0; c->dec[i] <= num; i++)
        bits++;
    b->pos += bits;
    return ((num - (i ? c->dec[i - 1] : 0)) >> (16 - bits)) + c->pos[bits];
}

/*
 * Give each list entry a new low byte (a counter), and set the start
 * positions of the 7 groups of 32 entries.
 */
static void corr_huff(uint16_t *set, uint8_t *ntopl)
{
    int i, j;
    for (i = 7; i >= 0; i--)
        for (j = 0; j < 32; j++, set++)
            *set = (uint16_t)((*set & ~0xFF) | i);
    memset(ntopl, 0, 256);
    for (i = 6; i >= 0; i--)
        ntopl[i] = (uint8_t)((7 - i) * 32);
}

/* Start the adaptive lists. */
static void init_huff(rar15_state *s)
{
    unsigned i;
    for (i = 0; i < 256; i++) {
        s->chset[i] = s->chset_b[i] = (uint16_t)(i << 8);
        s->chset_a[i] = (uint16_t)i;
        s->chset_c[i] = (uint16_t)(((~i + 1) & 0xFF) << 8);
    }
    memset(s->ntopl, 0, sizeof s->ntopl);
    memset(s->ntopl_b, 0, sizeof s->ntopl_b);
    memset(s->ntopl_c, 0, sizeof s->ntopl_c);
    corr_huff(s->chset_b, s->ntopl_b);
}

/* Free a decoder state. */
static void rar15_free(void *v)
{
    rar15_state *s = (rar15_state *)v;
    if (!s)
        return;
    free(s->w.buf);
    free(s);
}

/*
 * Make or reuse the decoder state for an entry.
 *   a   - the unpack arguments.
 *   out - receives the state.
 */
static rk_status state_for_entry(const rk_unpack_args *a, rar15_state **out)
{
    const rk_entry *e = a->entry;
    rar15_state *s = a->state ? (rar15_state *)*a->state : NULL;

    if (s && !e->solid) {
        rar15_free(s);
        s = NULL;
        *a->state = NULL;
    }
    if (!s && e->solid)
        return RK_E_UNSUPPORTED;   /* the files before it were not read */
    if (!s) {
        s = (rar15_state *)calloc(1, sizeof *s);
        if (!s)
            return RK_E_NOMEM;
        s->w.size = WIN15;
        s->w.buf = (uint8_t *)calloc(1, WIN15);
        if (!s->w.buf) {
            rar15_free(s);
            return RK_E_NOMEM;
        }
        init_huff(s);
        s->avr_plc = 0x3500;
        s->max_dist3 = 0x2001;
        s->nhfb = s->nlzb = 0x80;
        if (a->state)
            *a->state = s;
    }
    /* These start again for each file, also in a solid archive. */
    s->flags_cnt = 0;
    s->flag_buf = 0;
    s->st_mode = 0;
    s->l_count = 0;
    *out = s;
    return RK_OK;
}

/* Copy a match. Returns RK_OK or RK_E_FORMAT. */
static rk_status copy15(rar15_state *s, uint32_t dist, unsigned len)
{
    if (dist == 0 || dist > s->w.pos)
        return RK_E_FORMAT;
    lzw_copy(&s->w, dist, len);
    return RK_OK;
}

/* Remember a match as the newest one, then copy it. */
static rk_status new_match(rar15_state *s, uint32_t dist, unsigned len)
{
    s->old_dist[s->old_dist_ptr++] = dist;
    s->old_dist_ptr &= 3;
    s->last_len = len;
    s->last_dist = dist;
    return copy15(s, dist, len);
}

/* Read the next flags byte: it says what the next items are. */
static void get_flags_buf(bitin *b, rar15_state *s)
{
    unsigned place = decode_num(b, &HF2), flags, new_place;
    if (place >= 256)
        return;   /* only in damaged data */
    for (;;) {
        flags = s->chset_c[place];
        s->flag_buf = flags >> 8;
        new_place = s->ntopl_c[flags++ & 0xFF]++;
        if ((flags & 0xFF) != 0)
            break;
        corr_huff(s->chset_c, s->ntopl_c);
    }
    s->chset_c[place] = s->chset_c[new_place];
    s->chset_c[new_place] = (uint16_t)flags;
}

/* A short match: length from a small code, distance from list A. */
static rk_status short_lz(bitin *b, rar15_state *s)
{
    static const uint8_t len1[16] = { 1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0 };
    static const uint8_t xor1[16] = { 0, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE,
                                      0xFF, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0, 0 };
    static const uint8_t len2[16] = { 2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0 };
    static const uint8_t xor2[16] = { 0, 0x40, 0x60, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8,
                                      0xFC, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0, 0 };
    const uint8_t *lens = s->avr_ln1 < 37 ? len1 : len2;
    const uint8_t *xors = s->avr_ln1 < 37 ? xor1 : xor2;
    unsigned var = s->avr_ln1 < 37 ? 1 : 3;   /* entry whose length is buf60 + 3 */
    unsigned bits, len, n = 0, place;
    uint32_t dist;

    s->num_huf = 0;
    bits = bi_peek16(b);
    if (s->l_count == 2) {
        b->pos += 1;
        if (bits >= 0x8000)
            return copy15(s, s->last_dist, s->last_len);
        bits = (bits << 1) & 0xFFFF;
        s->l_count = 0;
    }
    bits >>= 8;
    for (len = 0; len < 15; len++) {
        n = len == var ? s->buf60 + 3 : lens[len];
        if (((bits ^ xors[len]) & (~(0xFFu >> n) & 0xFF)) == 0)
            break;
    }
    if (len == 15)
        return RK_E_FORMAT;
    b->pos += n;

    if (len >= 9) {
        if (len == 9) {
            /* Repeat the last match. */
            s->l_count++;
            return copy15(s, s->last_dist, s->last_len);
        }
        if (len == 14) {
            /* A long length and a 15-bit distance. */
            s->l_count = 0;
            len = decode_num(b, &L2) + 5;
            dist = (bi_peek16(b) >> 1) | 0x8000;
            b->pos += 15;
            s->last_len = len;
            s->last_dist = dist;
            return copy15(s, dist, len);
        }
        /* 10 to 13: one of the last 4 distances. */
        s->l_count = 0;
        place = len;
        dist = s->old_dist[(s->old_dist_ptr - (len - 9)) & 3];
        len = decode_num(b, &L1) + 2;
        if (len == 0x101 && place == 10) {
            s->buf60 ^= 1;   /* switch the code of entry 1 or 3 */
            return RK_OK;
        }
        if (dist > 256)
            len++;
        if (dist >= s->max_dist3)
            len++;
        return new_match(s, dist, len);
    }

    s->l_count = 0;
    s->avr_ln1 += len;
    s->avr_ln1 -= s->avr_ln1 >> 4;
    place = decode_num(b, &HF2) & 0xFF;
    dist = s->chset_a[place];
    if (place > 0) {
        /* Move the distance one place to the front. */
        s->chset_a[place] = s->chset_a[place - 1];
        s->chset_a[place - 1] = (uint16_t)dist;
    }
    return new_match(s, dist + 1, len + 2);
}

/* A long match: length from a code chosen by an average, distance from list B. */
static rk_status long_lz(bitin *b, rar15_state *s)
{
    unsigned len, bits, place, new_place, old_avr2, old_avr3;
    uint32_t dist;

    s->num_huf = 0;
    s->nlzb += 16;
    if (s->nlzb > 0xFF) {
        s->nlzb = 0x90;
        s->nhfb >>= 1;
    }
    old_avr2 = s->avr_ln2;

    bits = bi_peek16(b);
    if (s->avr_ln2 >= 122) {
        len = decode_num(b, &L2);
    } else if (s->avr_ln2 >= 64) {
        len = decode_num(b, &L1);
    } else if (bits < 0x100) {
        len = bits;
        b->pos += 16;
    } else {
        for (len = 0; ((bits << len) & 0x8000) == 0; len++)
            ;
        b->pos += len + 1;
    }
    s->avr_ln2 += len;
    s->avr_ln2 -= s->avr_ln2 >> 5;

    if (s->avr_plc_b > 0x28FF)
        place = decode_num(b, &HF2);
    else if (s->avr_plc_b > 0x6FF)
        place = decode_num(b, &HF1);
    else
        place = decode_num(b, &HF0);
    s->avr_plc_b += place;
    s->avr_plc_b -= s->avr_plc_b >> 8;

    for (;;) {
        dist = s->chset_b[place & 0xFF];
        new_place = s->ntopl_b[dist++ & 0xFF]++;
        if (!(dist & 0xFF))
            corr_huff(s->chset_b, s->ntopl_b);
        else
            break;
    }
    s->chset_b[place & 0xFF] = s->chset_b[new_place];
    s->chset_b[new_place] = (uint16_t)dist;
    dist = ((dist & 0xFF00) | (bi_peek16(b) >> 8)) >> 1;
    b->pos += 7;

    old_avr3 = s->avr_ln3;
    if (len != 1 && len != 4) {
        if (len == 0 && dist <= s->max_dist3) {
            s->avr_ln3++;
            s->avr_ln3 -= s->avr_ln3 >> 8;
        } else if (s->avr_ln3 > 0) {
            s->avr_ln3--;
        }
    }
    len += 3;
    if (dist >= s->max_dist3)
        len++;
    if (dist <= 256)
        len += 8;
    if (old_avr3 > 0xB0 || (s->avr_plc >= 0x2A00 && old_avr2 < 0x40))
        s->max_dist3 = 0x7F00;
    else
        s->max_dist3 = 0x2001;
    return new_match(s, dist, len);
}

/* A literal from the byte list, or in run mode, a short match or the end of the mode. */
static rk_status byte_decode(bitin *b, rar15_state *s)
{
    unsigned bits = bi_peek16(b), cur, new_place;
    int place;

    if (s->avr_plc > 0x75FF)
        place = (int)decode_num(b, &HF4);
    else if (s->avr_plc > 0x5DFF)
        place = (int)decode_num(b, &HF3);
    else if (s->avr_plc > 0x35FF)
        place = (int)decode_num(b, &HF2);
    else if (s->avr_plc > 0x0DFF)
        place = (int)decode_num(b, &HF1);
    else
        place = (int)decode_num(b, &HF0);
    place &= 0xFF;

    if (s->st_mode) {
        if (place == 0 && bits > 0xFFF)
            place = 0x100;
        if (--place == -1) {
            bits = bi_peek16(b);
            b->pos += 1;
            if (bits & 0x8000) {
                s->num_huf = s->st_mode = 0;   /* leave run mode */
                return RK_OK;
            } else {
                unsigned len = (bits & 0x4000) ? 4 : 3;
                uint32_t dist;
                b->pos += 1;
                dist = decode_num(b, &HF2);
                dist = (dist << 5) | (bi_peek16(b) >> 11);
                b->pos += 5;
                return copy15(s, dist, len);
            }
        }
    } else if (s->num_huf++ >= 16 && s->flags_cnt == 0) {
        s->st_mode = 1;
    }
    s->avr_plc += (unsigned)place;
    s->avr_plc -= s->avr_plc >> 8;
    s->nhfb += 16;
    if (s->nhfb > 0xFF) {
        s->nhfb = 0x90;
        s->nlzb >>= 1;
    }
    lzw_put(&s->w, (uint8_t)(s->chset[place] >> 8));

    for (;;) {
        cur = s->chset[place];
        new_place = s->ntopl[cur++ & 0xFF]++;
        if ((cur & 0xFF) > 0xA1)
            corr_huff(s->chset, s->ntopl);
        else
            break;
    }
    s->chset[place] = s->chset[new_place];
    s->chset[new_place] = (uint16_t)cur;
    return RK_OK;
}

/* Use the next flag bit. Returns the bit. */
static unsigned next_flag(bitin *b, rar15_state *s)
{
    unsigned bit;
    if (--s->flags_cnt < 0) {
        get_flags_buf(b, s);
        s->flags_cnt = 7;
    }
    bit = (s->flag_buf & 0x80) != 0;
    s->flag_buf = (s->flag_buf << 1) & 0xFF;
    return bit;
}

/* Decode one item. Returns RK_OK or an error. */
static rk_status step(bitin *b, rar15_state *s)
{
    if (s->st_mode)
        return byte_decode(b, s);
    if (next_flag(b, s))
        return s->nlzb > s->nhfb ? long_lz(b, s) : byte_decode(b, s);
    if (next_flag(b, s))
        return s->nlzb > s->nhfb ? byte_decode(b, s) : long_lz(b, s);
    return short_lz(b, s);
}

/* Accept RAR 1.5 to 4.x entries with unpack version 15. */
static int rar15_accepts(const rk_entry *e)
{
    return e->format == RK_FORMAT_RAR4 && e->method != 0 && e->version == 15;
}

/* Unpack one entry. Decoding stops at the unpacked size. */
static rk_status rar15_unpack(const rk_unpack_args *a)
{
    const rk_entry *e = a->entry;
    rar15_state *s = NULL;
    rk_status st;
    uint64_t end;
    bitin b;

    if (e->size_unknown)
        return RK_E_UNSUPPORTED;
    st = state_for_entry(a, &s);
    if (st != RK_OK)
        return st;
    end = s->w.pos + e->unpacked_size;

    b.buf = (uint8_t *)malloc(IN_BUF_SIZE + IN_PAD);
    if (!b.buf) {
        st = RK_E_NOMEM;
        goto done;
    }
    bi_init(&b, a->in, a->in_ctx);

    if (s->w.pos < end) {
        get_flags_buf(&b, s);
        s->flags_cnt = 8;
    }
    while (st == RK_OK && s->w.pos < end) {
        if (s->w.pos - s->w.written > WIN15 - WIN_MARGIN)
            st = lzw_emit(&s->w, s->w.pos, a->out, a->out_ctx);
        bi_fill(&b, 64);
        if (st == RK_OK && bi_past_end(&b))
            st = RK_E_FORMAT;   /* the data ended early */
        if (st == RK_OK)
            st = step(&b, s);
    }
    if (st == RK_OK && s->w.pos > end)
        st = RK_E_FORMAT;   /* a match ran past the end of the file */
    if (st == RK_OK)
        st = lzw_emit(&s->w, end, a->out, a->out_ctx);

done:
    free(b.buf);
    if (!a->state || st != RK_OK) {
        rar15_free(s);
        if (a->state)
            *a->state = NULL;
    }
    return st;
}

const rk_codec rk_codec_rar15 = {
    "rar15", rar15_accepts, rar15_unpack, rar15_free, NULL, NULL
};
