/*
 * rarkit - RAR 5.0 decompression (algorithm versions 0 and 1).
 *
 * This codec was written from the AI assistant's own knowledge of the
 * format and checked against archives from the wild. It is not
 * clean-room work: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md.
 *
 * The compressed data is a list of blocks. Each block has a byte-aligned
 * header and, optionally, new Huffman tables. Symbols give literals,
 * matches, repeated distances and filters. Filters change a range of the
 * output after it is decoded (delta, x86 E8/E9 and ARM branch filters).
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "rarkit/rar5.h"

#include "bytes.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- limits */

#define NC          306   /* literals, filter, repeats and length slots */
#define DC_V0       64    /* distance slots, algorithm version 0 */
#define DC_V1       80    /* distance slots, algorithm version 1 */
#define LDC         16    /* low distance bits */
#define RC          44    /* length slots for repeated distances */
#define BC          20    /* bit length code */
#define TABLE_MAX   (NC + DC_V1 + LDC + RC)
#define MAX_BITS    15    /* longest Huffman code */
#define QUICK_BITS  10    /* codes up to this length use one table read */

#define MAX_MATCH        4200u        /* longest match with length bonus */
#define MAX_FILTER_LEN   0x400000u    /* 4 MB */
#define MAX_FILTERS      8192u
#define MIN_WINDOW       0x40000u     /* 256 KB */
#define FILTER_WINDOW    0x800000u    /* room for a 4 MB filter range */
#define IN_BUF_SIZE      16384u       /* small enough for 16-bit hosts */
#define IN_PAD           8u           /* zero bytes after the input data */

/* Filter types. */
enum { FILTER_DELTA = 0, FILTER_E8 = 1, FILTER_E8E9 = 2, FILTER_ARM = 3 };

/* ---------------------------------------------------------- bit input */

/*
 * Bit input. Bits are read from the most significant bit of each byte.
 * The buffer holds a window of the packed data; base is the packed
 * position of buf[0].
 */
typedef struct bitin {
    rk_read_fn in;
    void      *in_ctx;
    uint8_t   *buf;
    size_t     len;      /* valid bytes in buf */
    size_t     pos;      /* bit position in buf */
    uint64_t   base;     /* packed position of buf[0] */
    int        eof;
    int        err;
} bitin;

/*
 * Make sure that at least need bytes after the current byte are in the
 * buffer, or that the input has ended. Bytes after the end read as zero.
 */
static void bi_fill(bitin *b, size_t need)
{
    size_t byte = b->pos >> 3;
    if (b->len - byte >= need || b->eof)
        return;
    memmove(b->buf, b->buf + byte, b->len - byte);
    b->len -= byte;
    b->base += byte;
    b->pos &= 7;
    while (b->len < IN_BUF_SIZE && !b->eof) {
        long got = b->in(b->in_ctx, b->buf + b->len, IN_BUF_SIZE - b->len);
        if (got < 0)
            b->err = 1;
        if (got <= 0)
            b->eof = 1;
        else
            b->len += (size_t)got;
    }
    memset(b->buf + b->len, 0, IN_PAD);
}

/* Return the packed bit position. */
static uint64_t bi_tell(const bitin *b)
{
    return b->base * 8 + b->pos;
}

/* Move to a packed byte position at or after the current position. */
static void bi_seek_byte(bitin *b, uint64_t byte)
{
    uint64_t cur = bi_tell(b);
    uint64_t skip = byte * 8 - cur;
    while (skip > 0) {
        size_t avail = (b->len * 8) - b->pos;
        size_t n = skip < avail ? (size_t)skip : avail;
        b->pos += n;
        skip -= n;
        if (skip > 0) {
            if (b->eof) {
                b->err = 1;
                return;
            }
            bi_fill(b, IN_BUF_SIZE);
        }
    }
}

/* Return the next 16 bits without using them. */
static unsigned bi_peek16(const bitin *b)
{
    const uint8_t *p = b->buf + (b->pos >> 3);
    uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    return (unsigned)((v >> (8 - (b->pos & 7))) & 0xFFFF);
}

/* Read n bits, 0 to 16. */
static unsigned bi_get(bitin *b, unsigned n)
{
    unsigned v;
    if (n == 0)
        return 0;
    v = bi_peek16(b) >> (16 - n);
    b->pos += n;
    return v;
}

/* Read n bits, 0 to 32. */
static uint32_t bi_get32(bitin *b, unsigned n)
{
    uint32_t v = 0;
    while (n > 16) {
        v = (v << 16) | bi_get(b, 16);
        n -= 16;
    }
    return (v << n) | bi_get(b, n);
}

/* ------------------------------------------------------------ Huffman */

/* A canonical Huffman decoder. */
typedef struct huff {
    uint16_t quick[1u << QUICK_BITS];   /* symbol << 4 | length, or 0 */
    uint32_t first[MAX_BITS + 1];       /* first code of each length */
    uint16_t count[MAX_BITS + 1];       /* codes of each length */
    uint16_t offset[MAX_BITS + 1];      /* index of the first symbol */
    uint16_t syms[NC];                  /* symbols by length, then value */
} huff;

/*
 * Build a decoder from code lengths. Codes are given in order of length,
 * then in order of symbol value.
 *   h    - receives the decoder.
 *   lens - the code length of each symbol, 0 if not used.
 *   n    - the number of symbols.
 */
static void huff_build(huff *h, const uint8_t *lens, unsigned n)
{
    uint32_t code = 0;
    unsigned len, sym, k = 0;

    memset(h->count, 0, sizeof h->count);
    memset(h->quick, 0, sizeof h->quick);
    for (sym = 0; sym < n; sym++)
        h->count[lens[sym]]++;
    h->count[0] = 0;

    for (len = 1; len <= MAX_BITS; len++) {
        code = (code + h->count[len - 1]) << 1;
        h->first[len] = code;
        h->offset[len] = (uint16_t)k;
        for (sym = 0; sym < n; sym++)
            if (lens[sym] == len)
                h->syms[k++] = (uint16_t)sym;
    }

    /* Short codes go in the quick table: each code fills a range. */
    for (len = 1; len <= QUICK_BITS; len++) {
        unsigned i;
        for (i = 0; i < h->count[len]; i++) {
            uint32_t c = h->first[len] + i;
            unsigned shift = QUICK_BITS - len;
            uint32_t j, lo = c << shift, hi = (c + 1) << shift;
            if (hi > (1u << QUICK_BITS))
                break;   /* over-full code: the rest cannot be decoded */
            for (j = lo; j < hi; j++)
                h->quick[j] = (uint16_t)((h->syms[h->offset[len] + i] << 4) | len);
        }
    }
}

/* Decode one symbol. Returns -1 for a code that is not in the table. */
static int huff_decode(bitin *b, const huff *h)
{
    unsigned v = bi_peek16(b) >> 1;   /* 15 bits */
    unsigned q = h->quick[v >> (MAX_BITS - QUICK_BITS)];
    unsigned len;

    if (q) {
        b->pos += q & 15;
        return (int)(q >> 4);
    }
    for (len = QUICK_BITS + 1; len <= MAX_BITS; len++) {
        uint32_t c = v >> (MAX_BITS - len);
        if (c >= h->first[len] && c - h->first[len] < h->count[len]) {
            b->pos += len;
            return h->syms[h->offset[len] + (c - h->first[len])];
        }
    }
    return -1;
}

/* -------------------------------------------------------------- state */

typedef struct filter {
    uint64_t start;     /* stream position of the first byte */
    uint32_t len;
    uint8_t  type;
    uint8_t  channels;  /* delta filter only */
} filter;

/* Decoder state. It is kept between the files of a solid archive. */
typedef struct rar5_state {
    uint8_t  *win;
    size_t    win_size;     /* power of 2 */
    uint64_t  pos;          /* stream position: bytes decoded */
    uint64_t  written;      /* stream position: bytes given to the sink */
    uint64_t  file_start;   /* stream position of the current file */
    uint64_t  dist[4];      /* last distances, newest first */
    unsigned  last_len;
    unsigned  dc;           /* distance slot count */
    int       have_tables;

    huff      ld, dd, ldd, rd;

    filter   *filters;
    size_t    nfilters;
    uint8_t  *fbuf;         /* work buffer for one filter range */
    size_t    fbuf_size;

    /* The current block. */
    uint64_t  block_end;    /* packed bit position after the block */
    uint64_t  next_block;   /* packed byte position of the next header */
    int       last_block;
} rar5_state;

/* Free a decoder state. */
static void rar5_free(void *p)
{
    rar5_state *s = (rar5_state *)p;
    if (!s)
        return;
    free(s->win);
    free(s->filters);
    free(s->fbuf);
    free(s);
}

/* Return the dictionary size from the compression information field. */
static uint64_t dict_size(uint64_t ci)
{
    uint64_t size = (uint64_t)0x20000 << RK_COMP_DICTLOG(ci);
    if (RK_COMP_VERSION(ci) == 1)
        size += size / 32 * ((ci >> 15) & 0x1F);   /* fraction bits */
    return size;
}

/* Return the smallest power of 2 that is at least n. */
static uint64_t pow2_at_least(uint64_t n)
{
    uint64_t p = 1;
    while (p < n)
        p <<= 1;
    return p;
}

/*
 * Make or reuse the decoder state for an entry.
 *   a - the unpack arguments.
 *   s - receives the state.
 */
static rk_status state_for_entry(const rk_unpack_args *a, rar5_state **out)
{
    const rk_entry *e = a->entry;
    rar5_state *s = a->state ? (rar5_state *)*a->state : NULL;
    uint64_t want;

    /* A solid entry continues the last state; other entries start again. */
    if (s && !e->solid) {
        rar5_free(s);
        s = NULL;
    }
    if (!s && e->solid)
        return RK_E_UNSUPPORTED;   /* the files before it were not read */

    /*
     * Window size. A file never refers back past its own start unless
     * the archive is solid, so a small file needs only a small window.
     * Keep room for a full filter range in big files.
     */
    want = dict_size(e->priv);
    if (!a->solid_archive && !e->size_unknown && e->unpacked_size < want)
        want = e->unpacked_size;
    if (want < MIN_WINDOW)
        want = MIN_WINDOW;
    if (want < FILTER_WINDOW && (e->size_unknown || e->unpacked_size > want))
        want = FILTER_WINDOW;
    want = pow2_at_least(want);
    if (want > (uint64_t)((size_t)-1 / 2))
        return RK_E_UNSUPPORTED;   /* larger than this host can address */

    if (s && s->win_size < want)
        return RK_E_UNSUPPORTED;   /* dictionary grows in a solid stream */

    if (!s) {
        s = (rar5_state *)calloc(1, sizeof *s);
        if (!s)
            return RK_E_NOMEM;
        s->win_size = (size_t)want;
        s->win = (uint8_t *)calloc(1, s->win_size);
        s->filters = (filter *)malloc(MAX_FILTERS * sizeof *s->filters);
        if (!s->win || !s->filters) {
            rar5_free(s);
            return RK_E_NOMEM;
        }
        if (a->state)
            *a->state = s;
    }
    s->dc = (RK_COMP_VERSION(e->priv) == 1 && !(e->priv & 0x100000))
          ? DC_V1 : DC_V0;
    s->file_start = s->pos;
    s->last_block = 0;
    s->nfilters = 0;
    *out = s;
    return RK_OK;
}

/* ------------------------------------------------------------- tables */

/*
 * Read the Huffman tables at the start of a block.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status read_tables(bitin *b, rar5_state *s)
{
    uint8_t bc_len[BC], lens[TABLE_MAX];
    unsigned i, n = NC + s->dc + LDC + RC;
    huff *bc = (huff *)malloc(sizeof *bc);

    if (!bc)
        return RK_E_NOMEM;

    /* Bit lengths of the length code: 4 bits each. 15 is an escape. */
    bi_fill(b, 64);
    for (i = 0; i < BC; i++) {
        unsigned len = bi_get(b, 4);
        if (len == 15) {
            unsigned zeros = bi_get(b, 4);
            if (zeros != 0) {
                zeros += 2;
                while (zeros-- > 0 && i < BC)
                    bc_len[i++] = 0;
                i--;
                continue;
            }
        }
        bc_len[i] = (uint8_t)len;
    }
    huff_build(bc, bc_len, BC);

    /* Code lengths of the four tables, with run-length codes 16 to 19. */
    for (i = 0; i < n;) {
        int sym;
        bi_fill(b, 16);
        sym = huff_decode(b, bc);
        if (sym < 0) {
            free(bc);
            return RK_E_FORMAT;
        }
        if (sym < 16) {
            lens[i++] = (uint8_t)sym;
        } else {
            unsigned count = (sym & 1) ? bi_get(b, 7) + 11 : bi_get(b, 3) + 3;
            uint8_t value = 0;
            if (sym < 18) {           /* 16, 17: repeat the last length */
                if (i == 0) {
                    free(bc);
                    return RK_E_FORMAT;
                }
                value = lens[i - 1];
            }
            while (count-- > 0 && i < n)  /* 18, 19: zeros */
                lens[i++] = value;
        }
    }
    free(bc);

    huff_build(&s->ld, lens, NC);
    huff_build(&s->dd, lens + NC, s->dc);
    huff_build(&s->ldd, lens + NC + s->dc, LDC);
    huff_build(&s->rd, lens + NC + s->dc + LDC, RC);
    s->have_tables = 1;
    return RK_OK;
}

/*
 * Read a block header at the next block position.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status read_block_header(bitin *b, rar5_state *s)
{
    unsigned flags, check, nbytes, i, sum;
    uint32_t size = 0;
    uint64_t start;

    bi_seek_byte(b, s->next_block);
    bi_fill(b, 8);
    flags = bi_get(b, 8);
    check = bi_get(b, 8);
    nbytes = ((flags >> 3) & 3) + 1;
    if (nbytes == 4)
        return RK_E_FORMAT;
    sum = 0x5A ^ flags;
    for (i = 0; i < nbytes; i++) {
        unsigned v = bi_get(b, 8);
        size |= (uint32_t)v << (8 * i);
        sum ^= v;
    }
    if ((sum & 0xFF) != check || b->err)
        return RK_E_FORMAT;

    /* The last byte of the block has (flags & 7) + 1 used bits. */
    start = bi_tell(b) / 8;
    s->next_block = start + size;
    s->block_end = size ? (start + size - 1) * 8 + (flags & 7) + 1 : start * 8;
    s->last_block = (flags & 0x40) != 0;

    if (flags & 0x80)
        return read_tables(b, s);
    return s->have_tables ? RK_OK : RK_E_FORMAT;
}

/* ------------------------------------------------------------- output */

/* Copy len bytes from the window at a stream position, with wrap-around. */
static void win_read(const rar5_state *s, uint64_t pos, uint8_t *dst, size_t len)
{
    size_t mask = s->win_size - 1;
    size_t at = (size_t)(pos & mask);
    size_t first = s->win_size - at;
    if (first > len)
        first = len;
    memcpy(dst, s->win + at, first);
    memcpy(dst + first, s->win, len - first);
}

/* Give window bytes from s->written to limit to the sink. */
static rk_status emit(rar5_state *s, uint64_t limit, const rk_unpack_args *a)
{
    size_t mask = s->win_size - 1;
    while (s->written < limit) {
        size_t at = (size_t)(s->written & mask);
        uint64_t n = s->win_size - at;
        if (n > limit - s->written)
            n = limit - s->written;
        if (a->out(a->out_ctx, s->win + at, (size_t)n))
            return RK_E_IO;
        s->written += n;
    }
    return RK_OK;
}

/* Apply one filter to its data in buf. */
static void apply_filter(const filter *f, uint8_t *buf, uint8_t *tmp,
                         uint32_t file_offset)
{
    uint32_t len = f->len, i;

    switch (f->type) {
    case FILTER_DELTA: {
        /* Bytes are stored by channel; each is a difference to the last. */
        uint32_t src = 0, ch;
        for (ch = 0; ch < f->channels; ch++) {
            uint8_t prev = 0;
            for (i = ch; i < len; i += f->channels) {
                prev = (uint8_t)(prev - buf[src++]);
                tmp[i] = prev;
            }
        }
        memcpy(buf, tmp, len);
        break;
    }
    case FILTER_E8:
    case FILTER_E8E9: {
        /* x86 CALL (E8) and JMP (E9) targets were made absolute. */
        const uint32_t file_size = 0x1000000;
        uint8_t second = f->type == FILTER_E8E9 ? 0xE9 : 0xE8;
        for (i = 0; i + 4 < len;) {
            uint8_t op = buf[i++];
            if (op == 0xE8 || op == second) {
                uint32_t offset = (i + file_offset) % file_size;
                uint32_t addr = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8) |
                                ((uint32_t)buf[i + 2] << 16) |
                                ((uint32_t)buf[i + 3] << 24);
                if (addr & 0x80000000u) {
                    if (((addr + offset) & 0x80000000u) == 0)
                        rk_store_le32(buf + i, addr + file_size);
                } else if ((addr - file_size) & 0x80000000u) {
                    rk_store_le32(buf + i, addr - offset);
                }
                i += 4;
            }
        }
        break;
    }
    case FILTER_ARM:
        /* ARM BL instructions: the 24-bit target was made absolute. */
        for (i = 0; i + 3 < len; i += 4) {
            if (buf[i + 3] == 0xEB) {
                uint32_t off = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8) |
                               ((uint32_t)buf[i + 2] << 16);
                off -= (file_offset + i) / 4;
                buf[i] = (uint8_t)off;
                buf[i + 1] = (uint8_t)(off >> 8);
                buf[i + 2] = (uint8_t)(off >> 16);
            }
        }
        break;
    }
}

/*
 * Give decoded bytes to the sink. Bytes in a filter range wait until the
 * whole range is decoded. Then the filter runs on a copy and the copy
 * goes to the sink.
 *   s     - the state.
 *   limit - do not go past this stream position.
 *   a     - the unpack arguments.
 */
static rk_status flush(rar5_state *s, uint64_t limit, const rk_unpack_args *a)
{
    rk_status st = RK_OK;

    if (limit > s->pos)
        limit = s->pos;
    while (st == RK_OK && s->nfilters > 0) {
        filter *f = &s->filters[0];
        if (f->start >= limit)
            break;
        if (f->start + f->len > s->pos)
            return emit(s, f->start, a);   /* range not complete yet */

        st = emit(s, f->start, a);
        if (st != RK_OK)
            return st;
        if (s->fbuf_size < 2 * (size_t)f->len) {
            free(s->fbuf);
            s->fbuf_size = 2 * (size_t)f->len;
            s->fbuf = (uint8_t *)malloc(s->fbuf_size);
            if (!s->fbuf) {
                s->fbuf_size = 0;
                return RK_E_NOMEM;
            }
        }
        win_read(s, f->start, s->fbuf, f->len);
        apply_filter(f, s->fbuf, s->fbuf + f->len,
                     (uint32_t)(f->start - s->file_start));
        if (a->out(a->out_ctx, s->fbuf, f->len))
            return RK_E_IO;
        s->written = f->start + f->len;
        memmove(s->filters, s->filters + 1, (s->nfilters - 1) * sizeof *f);
        s->nfilters--;
    }
    return emit(s, limit, a);
}

/* ------------------------------------------------------------ symbols */

/* Read a filter value: 2 bits give the byte count, then the bytes. */
static uint32_t read_filter_value(bitin *b)
{
    unsigned n = bi_get(b, 2) + 1, i;
    uint32_t v = 0;
    for (i = 0; i < n; i++)
        v |= (uint32_t)bi_get(b, 8) << (8 * i);
    return v;
}

/* Read a filter symbol and add the filter to the list. */
static rk_status read_filter(bitin *b, rar5_state *s)
{
    filter f;
    uint32_t start = read_filter_value(b);
    uint32_t len = read_filter_value(b);

    f.start = s->pos + start;
    f.len = len;
    f.type = (uint8_t)bi_get(b, 3);
    f.channels = 0;
    if (f.type == FILTER_DELTA)
        f.channels = (uint8_t)(bi_get(b, 5) + 1);
    if (f.type > FILTER_ARM)
        return RK_E_FORMAT;
    if (len == 0 || len > MAX_FILTER_LEN)
        return RK_OK;   /* an empty or too large range has no effect */
    if (s->nfilters == MAX_FILTERS)
        return RK_E_FORMAT;
    if (s->nfilters > 0) {
        const filter *p = &s->filters[s->nfilters - 1];
        if (f.start < p->start + p->len)
            return RK_E_FORMAT;   /* ranges must not overlap */
    }
    s->filters[s->nfilters++] = f;
    return RK_OK;
}

/* Turn a length slot into a match length. */
static unsigned slot_to_length(bitin *b, unsigned slot)
{
    unsigned bits, len;
    if (slot < 8)
        return slot + 2;
    bits = slot / 4 - 1;
    len = 2 + ((4 | (slot & 3)) << bits);
    return len + bi_get(b, bits);
}

/* Copy a match in the window. */
static void copy_match(rar5_state *s, uint64_t dist, unsigned len)
{
    size_t mask = s->win_size - 1;
    while (len--) {
        s->win[s->pos & mask] = s->win[(s->pos - dist) & mask];
        s->pos++;
    }
}

/*
 * Read a match distance after its slot.
 * Returns the distance, or 0 for a bad slot.
 */
static uint64_t read_distance(bitin *b, rar5_state *s)
{
    int slot = huff_decode(b, &s->dd);
    unsigned bits;
    uint64_t dist = 1;

    if (slot < 0)
        return 0;
    if (slot < 4)
        return dist + (unsigned)slot;
    bits = (unsigned)slot / 2 - 1;
    dist += (uint64_t)(2 | (slot & 1)) << bits;
    if (bits >= 4) {
        int low;
        if (bits > 4)
            dist += (uint64_t)bi_get32(b, bits - 4) << 4;
        low = huff_decode(b, &s->ldd);
        if (low < 0)
            return 0;
        dist += (unsigned)low;
    } else {
        dist += bi_get(b, bits);
    }
    return dist;
}

/* Put a distance first in the list of last distances. */
static void push_distance(rar5_state *s, uint64_t dist)
{
    s->dist[3] = s->dist[2];
    s->dist[2] = s->dist[1];
    s->dist[1] = s->dist[0];
    s->dist[0] = dist;
}

/* ------------------------------------------------------------- unpack */

/* Accept compressed RAR 5.0 entries with algorithm version 0 or 1. */
static int rar5_accepts(const rk_entry *e)
{
    return e->format == RK_FORMAT_RAR5 && e->method != 0 && e->version <= 1;
}

static rk_status rar5_unpack(const rk_unpack_args *a)
{
    const rk_entry *e = a->entry;
    rar5_state *s = NULL;
    rk_status st;
    uint64_t end;
    bitin b;

    st = state_for_entry(a, &s);
    if (st != RK_OK)
        return st;
    end = e->size_unknown ? (uint64_t)-1 : s->pos + e->unpacked_size;

    memset(&b, 0, sizeof b);
    b.in = a->in;
    b.in_ctx = a->in_ctx;
    b.buf = (uint8_t *)malloc(IN_BUF_SIZE + IN_PAD);
    if (!b.buf) {
        st = RK_E_NOMEM;
        goto done;
    }
    bi_fill(&b, IN_BUF_SIZE);
    s->next_block = 0;
    st = read_block_header(&b, s);

    while (st == RK_OK && s->pos < end) {
        int sym;

        /* Next block at the end of this one. */
        if (bi_tell(&b) >= s->block_end) {
            if (s->last_block)
                break;
            st = read_block_header(&b, s);
            continue;
        }
        /* Keep room in the window for the longest match. */
        if (s->pos - s->written > s->win_size - MAX_MATCH) {
            st = flush(s, end, a);
            if (st == RK_OK && s->pos - s->written > s->win_size - MAX_MATCH)
                st = RK_E_UNSUPPORTED;   /* filter range larger than window */
            if (st != RK_OK)
                break;
        }

        bi_fill(&b, 32);
        if (b.err) {
            st = RK_E_IO;
            break;
        }
        sym = huff_decode(&b, &s->ld);
        if (sym < 0) {
            st = RK_E_FORMAT;
        } else if (sym < 256) {
            /* Literal byte. */
            s->win[s->pos & (s->win_size - 1)] = (uint8_t)sym;
            s->pos++;
        } else if (sym >= 262) {
            /* Match: length slot, then distance. Far matches are longer. */
            unsigned len = slot_to_length(&b, (unsigned)sym - 262);
            uint64_t dist = read_distance(&b, s);
            if (dist == 0) {
                st = RK_E_FORMAT;
                break;
            }
            if (dist > 0x100) {
                len++;
                if (dist > 0x2000) {
                    len++;
                    if (dist > 0x40000)
                        len++;
                }
            }
            if (dist > s->pos || dist > s->win_size) {
                st = RK_E_FORMAT;
                break;
            }
            push_distance(s, dist);
            s->last_len = len;
            copy_match(s, dist, len);
        } else if (sym == 256) {
            st = read_filter(&b, s);
        } else if (sym == 257) {
            /* Repeat the last match. */
            if (s->last_len != 0) {
                if (s->dist[0] == 0 || s->dist[0] > s->pos) {
                    st = RK_E_FORMAT;
                    break;
                }
                copy_match(s, s->dist[0], s->last_len);
            }
        } else {
            /* 258 to 261: one of the last four distances, new length. */
            unsigned idx = (unsigned)sym - 258, i;
            uint64_t dist = s->dist[idx];
            int slot;
            for (i = idx; i > 0; i--)
                s->dist[i] = s->dist[i - 1];
            s->dist[0] = dist;
            slot = huff_decode(&b, &s->rd);
            if (slot < 0 || dist == 0 || dist > s->pos) {
                st = RK_E_FORMAT;
                break;
            }
            s->last_len = slot_to_length(&b, (unsigned)slot);
            copy_match(s, dist, s->last_len);
        }
    }

    if (st == RK_OK) {
        if (e->size_unknown)
            end = s->pos;
        if (s->pos < end)
            st = RK_E_FORMAT;   /* the data ended early */
        else
            st = flush(s, end, a);
        if (st == RK_OK && (s->written != end || s->nfilters != 0))
            st = RK_E_FORMAT;
    }
    /* A file can stop in a block; the bytes after it belong to no file. */
    s->pos = s->written = end;

done:
    free(b.buf);
    if (!a->state || st != RK_OK) {
        rar5_free(s);
        if (a->state)
            *a->state = NULL;
    }
    return st;
}

const rk_codec rk_codec_rar5 = {
    "rar5", rar5_accepts, rar5_unpack, rar5_free, NULL
};
