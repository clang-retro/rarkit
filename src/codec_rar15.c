/*
 * rarkit - RAR 1.5 decompression (unpack version 15).
 *
 * This codec was written from the AI assistant's own knowledge of the
 * format. It is not clean-room work: see docs/clean-room.md and the "A"
 * rows in docs/format-sources.md.
 *
 * RAR 1.5 has no stored Huffman tables: see rar15_model.h. A flags byte,
 * itself coded, says for the next items if each is a literal, a short
 * match or a long match. Running averages choose the code tables and the
 * order of the choices.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzbits.h"
#include "rar15_model.h"

#include <stdlib.h>
#include <string.h>

#define WIN15       0x400000u   /* larger than the 64 KB RAR 1.5 dictionary */
#define WIN_MARGIN  0x1000u

typedef struct rar15_state {
    lzwin     w;
    r15_model m;
} rar15_state;

/* Decode a fixed prefix code from the stream. Returns the symbol, 0 to 256. */
static unsigned decode_num(bitin *b, const r15_code *c)
{
    unsigned n, sym = r15_decode(c, bi_peek16(b), &n);
    b->pos += n;
    return sym;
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
        r15_init(&s->m);
        if (a->state)
            *a->state = s;
    }
    r15_start_file(&s->m);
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
    r15_new_match(&s->m, dist, len);
    return copy15(s, dist, len);
}

/* Read the next flags byte: it says what the next items are. */
static void get_flags_buf(bitin *b, rar15_state *s)
{
    unsigned place = decode_num(b, &r15_HF2);
    if (place < 256)   /* 256 is only in damaged data */
        r15_take_flags(&s->m, place, NULL);
}

/* A short match: length from a small code, distance from list A. */
static rk_status short_lz(bitin *b, rar15_state *s)
{
    r15_model *m = &s->m;
    r15_short_code c = r15_short_code_of(m);
    unsigned bits, len, n = 0, place;
    uint32_t dist;

    m->num_huf = 0;
    bits = bi_peek16(b);
    if (m->l_count == 2) {
        b->pos += 1;
        if (bits >= 0x8000)
            return copy15(s, m->last_dist, m->last_len);
        bits = (bits << 1) & 0xFFFF;
        m->l_count = 0;
    }
    bits >>= 8;
    for (len = 0; len < R15_SHORT_CODES; len++) {
        n = len == c.var ? m->buf60 + 3 : c.lens[len];
        if (((bits ^ c.xors[len]) & (~(0xFFu >> n) & 0xFF)) == 0)
            break;
    }
    if (len == R15_SHORT_CODES)
        return RK_E_FORMAT;
    b->pos += n;

    if (len == R15_SHORT_LAST) {
        m->l_count++;
        return copy15(s, m->last_dist, m->last_len);
    }
    m->l_count = 0;
    if (len == R15_SHORT_FAR) {
        /* A long length and a 15-bit distance. */
        len = decode_num(b, &r15_L2) + 5;
        dist = (bi_peek16(b) >> 1) | 0x8000;
        b->pos += 15;
        m->last_len = len;
        m->last_dist = dist;
        return copy15(s, dist, len);
    }
    if (len >= R15_SHORT_REP0) {
        /* One of the last 4 distances. */
        place = len;
        dist = m->old_dist[(m->old_dist_ptr - (len - 9)) & 3];
        len = decode_num(b, &r15_L1) + 2;
        if (len == 0x101 && place == R15_SHORT_REP0) {
            m->buf60 ^= 1;   /* switch the code of entry 1 or 3 */
            return RK_OK;
        }
        return new_match(s, dist, len + r15_rep_bonus(m, dist));
    }
    place = decode_num(b, &r15_HF2) & 0xFF;
    dist = r15_take_short_dist(m, len, place, NULL);
    return new_match(s, dist, len + 2);
}

/* A long match: length from a code chosen by an average, distance from list B. */
static rk_status long_lz(bitin *b, rar15_state *s)
{
    r15_model *m = &s->m;
    const r15_code *lc = r15_long_len_code(m);
    unsigned code, bits, place, old_avr2 = m->avr_ln2;
    uint32_t dist;

    r15_long_start(m);
    bits = bi_peek16(b);
    if (lc) {
        code = decode_num(b, lc);
    } else if (bits < 0x100) {
        code = bits;
        b->pos += 16;
    } else {
        for (code = 0; ((bits << code) & 0x8000) == 0; code++)
            ;
        b->pos += code + 1;
    }
    place = decode_num(b, r15_long_place_code(m));
    dist = r15_take_long_high(m, code, place, NULL) << 8;
    dist = (dist | (bi_peek16(b) >> 8)) >> 1;
    b->pos += 7;
    return new_match(s, dist, r15_long_finish(m, code, dist, old_avr2));
}

/* A literal from the byte list, or in run mode, a short match or the end of the mode. */
static rk_status byte_decode(bitin *b, rar15_state *s)
{
    r15_model *m = &s->m;
    unsigned bits = bi_peek16(b);
    int place = (int)decode_num(b, r15_literal_code(m)) & 0xFF;

    if (m->st_mode) {
        if (place == 0 && bits > 0xFFF)
            place = 0x100;
        if (--place == -1) {
            bits = bi_peek16(b);
            b->pos += 1;
            if (bits & 0x8000) {
                m->num_huf = m->st_mode = 0;   /* leave run mode */
                return RK_OK;
            } else {
                unsigned len = (bits & 0x4000) ? 4 : 3;
                uint32_t dist;
                b->pos += 1;
                dist = decode_num(b, &r15_HF2);
                dist = (dist << 5) | (bi_peek16(b) >> 11);
                b->pos += 5;
                return copy15(s, dist, len);
            }
        }
    } else {
        r15_count_literal(m);
    }
    lzw_put(&s->w, r15_take_literal(m, (unsigned)place, NULL));
    return RK_OK;
}

/* Use the next flag bit. Returns the bit. */
static unsigned next_flag(bitin *b, rar15_state *s)
{
    r15_model *m = &s->m;
    unsigned bit;
    if (--m->flags_cnt < 0) {
        get_flags_buf(b, s);
        m->flags_cnt = 7;
    }
    bit = (m->flag_buf & 0x80) != 0;
    m->flag_buf = (m->flag_buf << 1) & 0xFF;
    return bit;
}

/* Decode one item. Returns RK_OK or an error. */
static rk_status step(bitin *b, rar15_state *s)
{
    if (s->m.st_mode)
        return byte_decode(b, s);
    if (next_flag(b, s))
        return s->m.nlzb > s->m.nhfb ? long_lz(b, s) : byte_decode(b, s);
    if (next_flag(b, s))
        return s->m.nlzb > s->m.nhfb ? byte_decode(b, s) : long_lz(b, s);
    return short_lz(b, s);
}

/*
 * Accept entries with unpack version 15, and RAR 1.3 entries (version 13),
 * which rarkit unpacks with the same algorithm (source A, not checked:
 * see docs/format-sources.md).
 */
static int rar15_accepts(const rk_entry *e)
{
    return e->format == RK_FORMAT_RAR4 && e->method != 0 &&
           (e->version == 15 || e->version == 13);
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
        s->m.flags_cnt = 8;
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
    "rar15", rar15_accepts, rar15_unpack, rar15_free, rk_rar15_pack,
    rk_rar15_pack_free
};
