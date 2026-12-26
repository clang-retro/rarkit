/*
 * rarkit - RAR 2.0 decompression (unpack versions 20 and 26).
 *
 * This codec was written from the AI assistant's own knowledge of the
 * format. It is not clean-room work: see docs/clean-room.md and the "A"
 * rows in docs/format-sources.md.
 *
 * The data is a list of blocks, each with new Huffman tables. An LZ block
 * has literals, matches and repeated distances. An audio (multimedia)
 * block codes 1 to 4 channels of 8-bit samples: each symbol is the error
 * of an adaptive linear predictor.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzbits.h"
#include "rar_lz.h"

#include <stdlib.h>
#include <string.h>

#define NC2     298   /* literals, repeats, table switch, length slots */
#define DC2     48    /* distance slots */
#define RC2     28    /* length slots for repeated distances */
#define BC2     19    /* bit length code */
#define MC2     257   /* audio symbols for one channel, and a table switch */
#define TABLE2  (MC2 * 4)

#define WIN2        0x400000u   /* larger than the 1 MB RAR 2.0 dictionary */
#define WIN_MARGIN  0x1000u

/* The predictor state of one audio channel. */
typedef struct audio_ch {
    int      k[5];        /* predictor weights */
    int      d[4];        /* last deltas */
    int      last_delta;
    unsigned dif[11];     /* error sums for each weight change */
    unsigned count;
    int      last_char;   /* can be -255 to 255, as the reference keeps it */
} audio_ch;

typedef struct rar2_state {
    lzwin     w;
    huff      ld, dd, rd, md[4];
    uint8_t   old_table[TABLE2];
    int       tables_read;
    uint32_t  old_dist[4];
    unsigned  old_dist_ptr;
    uint32_t  last_dist;
    unsigned  last_len;

    int       audio;          /* the current block is an audio block */
    unsigned  channels, cur_channel;
    int       channel_delta;
    audio_ch  av[4];
} rar2_state;

/* Distance slot bases and extra bits: the dictionary is 1 MB. */
static const uint32_t ddecode2[DC2] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384,
    512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384,
    24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680,
    393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968,
    917504, 983040
};
static const uint8_t dbits2[DC2] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10,
    10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16
};

/* Free a decoder state. */
static void rar2_free(void *v)
{
    rar2_state *s = (rar2_state *)v;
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
static rk_status state_for_entry(const rk_unpack_args *a, rar2_state **out)
{
    const rk_entry *e = a->entry;
    rar2_state *s = a->state ? (rar2_state *)*a->state : NULL;

    if (s && !e->solid) {
        rar2_free(s);
        s = NULL;
        *a->state = NULL;
    }
    if (!s && e->solid)
        return RK_E_UNSUPPORTED;   /* the files before it were not read */
    if (!s) {
        s = (rar2_state *)calloc(1, sizeof *s);
        if (!s)
            return RK_E_NOMEM;
        s->w.size = WIN2;
        s->w.buf = (uint8_t *)calloc(1, WIN2);
        if (!s->w.buf) {
            rar2_free(s);
            return RK_E_NOMEM;
        }
        s->channels = 1;
        if (a->state)
            *a->state = s;
    }
    *out = s;
    return RK_OK;
}

/*
 * Read new Huffman tables: an LZ block or an audio block.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status read_tables(bitin *b, rar2_state *s)
{
    uint8_t bc_len[BC2], lens[TABLE2];
    huff *bc = &s->ld;   /* the main table is rebuilt below */
    unsigned i, bits, size;

    bi_fill(b, 64);
    bits = bi_peek16(b);
    s->audio = (bits & 0x8000) != 0;
    if (!(bits & 0x4000))
        memset(s->old_table, 0, sizeof s->old_table);
    b->pos += 2;
    if (s->audio) {
        s->channels = ((bits >> 12) & 3) + 1;
        if (s->cur_channel >= s->channels)
            s->cur_channel = 0;
        b->pos += 2;
        size = MC2 * s->channels;
    } else {
        size = NC2 + DC2 + RC2;
    }
    for (i = 0; i < BC2; i++)
        bc_len[i] = (uint8_t)bi_get(b, 4);
    huff_build(bc, bc_len, BC2);

    /* Code lengths: changes to the old table, repeats and zeros. */
    for (i = 0; i < size;) {
        int sym;
        bi_fill(b, 16);
        if (bi_past_end(b))
            return RK_E_FORMAT;
        sym = huff_decode(b, bc);
        if (sym < 0)
            return RK_E_FORMAT;
        if (sym < 16) {
            lens[i] = (uint8_t)((sym + s->old_table[i]) & 0xF);
            i++;
        } else if (sym == 16) {
            unsigned n = bi_get(b, 2) + 3;
            if (i == 0)
                return RK_E_FORMAT;
            for (; n > 0 && i < size; n--, i++)
                lens[i] = lens[i - 1];
        } else {
            unsigned n = sym == 17 ? bi_get(b, 3) + 3 : bi_get(b, 7) + 11;
            for (; n > 0 && i < size; n--)
                lens[i++] = 0;
        }
    }
    if (bi_past_end(b))
        return RK_E_FORMAT;
    s->tables_read = 1;
    if (s->audio) {
        for (i = 0; i < s->channels; i++)
            huff_build(&s->md[i], lens + i * MC2, MC2);
    } else {
        huff_build(&s->ld, lens, NC2);
        huff_build(&s->dd, lens + NC2, DC2);
        huff_build(&s->rd, lens + NC2 + DC2, RC2);
    }
    memcpy(s->old_table, lens, size);
    return RK_OK;
}

/*
 * Decode one audio sample.
 *   s     - the state; s->cur_channel selects the channel.
 *   delta - the decoded symbol: the prediction error.
 * Returns the sample.
 */
static uint8_t decode_audio(rar2_state *s, int delta)
{
    audio_ch *v = &s->av[s->cur_channel];
    unsigned i, min, num;
    int pch, d, ch;

    v->count++;
    v->d[3] = v->d[2];
    v->d[2] = v->d[1];
    v->d[1] = v->last_delta - v->d[0];
    v->d[0] = v->last_delta;
    pch = 8 * v->last_char + v->k[0] * v->d[0] + v->k[1] * v->d[1]
        + v->k[2] * v->d[2] + v->k[3] * v->d[3] + v->k[4] * s->channel_delta;
    pch = (pch >> 3) & 0xFF;
    ch = pch - delta;

    d = (signed char)(uint8_t)delta;
    d *= 8;
    v->dif[0] += (unsigned)abs(d);
    for (i = 0; i < 4; i++) {
        v->dif[1 + 2 * i] += (unsigned)abs(d - v->d[i]);
        v->dif[2 + 2 * i] += (unsigned)abs(d + v->d[i]);
    }
    v->dif[9] += (unsigned)abs(d - s->channel_delta);
    v->dif[10] += (unsigned)abs(d + s->channel_delta);

    s->channel_delta = v->last_delta = (signed char)(uint8_t)(ch - v->last_char);
    v->last_char = ch;

    if ((v->count & 0x1F) == 0) {
        /* Move the weight whose change gives the smallest error. */
        min = v->dif[0];
        num = 0;
        v->dif[0] = 0;
        for (i = 1; i < 11; i++) {
            if (v->dif[i] < min) {
                min = v->dif[i];
                num = i;
            }
            v->dif[i] = 0;
        }
        if (num) {
            int *k = &v->k[(num - 1) / 2];
            if (num & 1) {
                if (*k >= -16)
                    (*k)--;
            } else if (*k < 16) {
                (*k)++;
            }
        }
    }
    return (uint8_t)ch;
}

/*
 * Copy a match and remember its distance and length.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status match(rar2_state *s, uint32_t dist, unsigned len)
{
    s->last_dist = s->old_dist[s->old_dist_ptr++ & 3] = dist;
    s->last_len = len;
    if (dist == 0 || dist > s->w.pos || dist > WIN2)
        return RK_E_FORMAT;
    lzw_copy(&s->w, dist, len);
    return RK_OK;
}

/* Read the extra bits of a length slot. Returns 0 for a bad slot. */
static unsigned slot_length(bitin *b, int slot, unsigned base)
{
    if (slot < 0 || slot >= 28)
        return 0;
    return rk_lz_ldecode[slot] + base + bi_get(b, rk_lz_lbits[slot]);
}

/* Decode one symbol and act on it. Returns RK_OK or an error. */
static rk_status step(bitin *b, rar2_state *s)
{
    int sym;
    unsigned len;
    uint32_t dist;

    if (s->audio) {
        sym = huff_decode(b, &s->md[s->cur_channel]);
        if (sym < 0)
            return RK_E_FORMAT;
        if (sym == 256)
            return read_tables(b, s);
        lzw_put(&s->w, decode_audio(s, sym));
        if (++s->cur_channel == s->channels)
            s->cur_channel = 0;
        return RK_OK;
    }

    sym = huff_decode(b, &s->ld);
    if (sym < 0)
        return RK_E_FORMAT;
    if (sym < 256) {
        lzw_put(&s->w, (uint8_t)sym);
        return RK_OK;
    }
    if (sym > 269) {
        /* Match: length slot, then distance. Far matches are longer. */
        int slot;
        len = slot_length(b, sym - 270, 3);
        slot = huff_decode(b, &s->dd);
        if (slot < 0)
            return RK_E_FORMAT;
        dist = ddecode2[slot] + 1 + bi_get(b, dbits2[slot]);
        if (dist >= 0x2000) {
            len++;
            if (dist >= 0x40000)
                len++;
        }
        return match(s, dist, len);
    }
    if (sym == 269)
        return read_tables(b, s);
    if (sym == 256)
        return match(s, s->last_dist, s->last_len);   /* repeat the last match */
    if (sym < 261) {
        /* One of the last 4 distances, with a new length. */
        dist = s->old_dist[(s->old_dist_ptr - (unsigned)(sym - 256)) & 3];
        len = slot_length(b, huff_decode(b, &s->rd), 2);
        if (len == 0)
            return RK_E_FORMAT;
        if (dist >= 0x101) {
            len++;
            if (dist >= 0x2000) {
                len++;
                if (dist >= 0x40000)
                    len++;
            }
        }
        return match(s, dist, len);
    }
    /* 261 to 268: a short match of length 2. */
    sym -= 261;
    dist = rk_lz_sddecode[sym] + 1u + bi_get(b, rk_lz_sdbits[sym]);
    return match(s, dist, 2);
}

/* Accept RAR 1.5 to 4.x entries with unpack version 20 or 26. */
static int rar2_accepts(const rk_entry *e)
{
    return e->format == RK_FORMAT_RAR4 && e->method != 0
        && (e->version == 20 || e->version == 26);
}

/*
 * Unpack one entry. Decoding stops at the unpacked size. In a solid
 * archive, a table switch can follow the last symbol of a file; it is
 * read here, so that the next file starts with the right tables.
 */
static rk_status rar2_unpack(const rk_unpack_args *a)
{
    const rk_entry *e = a->entry;
    rar2_state *s = NULL;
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

    if (!e->solid || !s->tables_read)
        st = read_tables(&b, s);
    while (st == RK_OK && s->w.pos < end) {
        if (s->w.pos - s->w.written > WIN2 - WIN_MARGIN)
            st = lzw_emit(&s->w, s->w.pos, a->out, a->out_ctx);
        bi_fill(&b, 64);
        if (st == RK_OK && bi_past_end(&b))
            st = RK_E_FORMAT;   /* the data ended early */
        if (st == RK_OK)
            st = step(&b, s);
    }
    if (st == RK_OK && s->w.pos > end)
        st = RK_E_FORMAT;   /* a match ran past the end of the file */

    /* A table switch at the end of the file belongs to the next file. */
    if (st == RK_OK && (b.pos >> 3) + 5 <= b.len) {
        bitin peek = b;
        int sym = huff_decode(&peek, s->audio ? &s->md[s->cur_channel] : &s->ld);
        if (sym == (s->audio ? 256 : 269)) {
            b = peek;
            st = read_tables(&b, s);
        }
    }
    if (st == RK_OK)
        st = lzw_emit(&s->w, end, a->out, a->out_ctx);

done:
    free(b.buf);
    if (!a->state || st != RK_OK) {
        rar2_free(s);
        if (a->state)
            *a->state = NULL;
    }
    return st;
}

const rk_codec rk_codec_rar2 = {
    "rar20", rar2_accepts, rar2_unpack, rar2_free, rk_rar2_pack,
    rk_rar2_pack_free
};
