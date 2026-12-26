/*
 * rarkit - RAR 2.9 decompression (RAR 3.x and 4.x archives, unpack
 * versions 29 and 36).
 *
 * This codec was written from the AI assistant's own knowledge of the
 * format and checked against archives from the wild. It is not
 * clean-room work: see docs/clean-room.md and the "A" rows in
 * docs/format-sources.md.
 *
 * The data is a list of blocks. An LZ block has Huffman tables, then
 * symbols for literals, matches and filters. A PPM block uses the PPMd
 * variant H model (ppmd_h.c), with an escape byte for matches, filters
 * and the end of the block. Filters change a range of the output after
 * it is decoded. RAR 2.9 sends each filter as a small program; RAR only
 * uses six standard programs, which this codec knows by their CRC32.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"
#include "lzbits.h"
#include "ppmd_h.h"
#include "rar_lz.h"
#include "rarkit/checksum.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- limits */

#define NC3         299   /* literals, end of block, filter, repeats, lengths */
#define DC3         60    /* distance slots */
#define LDC3        17    /* low distance bits, and "repeat the last" */
#define RC3         28    /* length slots for repeated distances */
#define BC3         20    /* bit length code */
#define TABLE3      (NC3 + DC3 + LDC3 + RC3)

#define WIN3          0x400000u   /* 4 MB: the largest RAR 2.9 dictionary */
#define WIN_MARGIN    0x1000u     /* room for the longest match */
#define VM_MEM        0x40000u    /* filter memory: the largest filter range */
#define MAX_FILTERS3  8192u
#define MAX_CODE      0x10000u    /* largest filter code record */

/* Standard filters. */
enum { F_NONE, F_E8, F_E8E9, F_ITANIUM, F_DELTA, F_RGB, F_AUDIO };

/* A filter program that the data defined. */
typedef struct filter_def {
    uint8_t  type;
    uint32_t last_len;    /* range length that the next use can repeat */
} filter_def;

/* A filter waiting for its range to be decoded. */
typedef struct pending {
    uint64_t start;       /* stream position */
    uint32_t len;
    uint8_t  type;
    uint32_t r[7];        /* initial register values */
} pending;

typedef struct rar3_state {
    lzwin     w;
    uint64_t  file_start;

    /* LZ */
    huff      ld, dd, ldd, rd;
    uint8_t   old_table[TABLE3];
    int       tables_read;
    uint32_t  old_dist[4];
    unsigned  last_len;
    unsigned  prev_low_dist, low_dist_rep;

    /* PPM */
    int       ppm_block;
    unsigned  ppm_esc;
    ppmd_h   *ppm;

    /* Filters */
    filter_def *defs;
    unsigned    ndefs, last_filter;
    pending    *stack;
    unsigned    nstack;
    uint8_t    *vm;           /* VM_MEM + 4 bytes */
    uint8_t    *code;         /* one filter record */
} rar3_state;

/* Length and distance slot tables. */
const uint8_t rk_lz_ldecode[28] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56,
    64, 80, 96, 112, 128, 160, 192, 224
};
const uint8_t rk_lz_lbits[28] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4,
    5, 5, 5, 5
};
const uint8_t rk_lz_sddecode[8] = { 0, 4, 8, 16, 32, 64, 128, 192 };
const uint8_t rk_lz_sdbits[8] = { 2, 2, 3, 4, 5, 6, 6, 6 };

static uint32_t ddecode[DC3];
static uint8_t  dbits[DC3];

/*
 * Fill the distance slot tables. Slot counts for each number of extra
 * bits: 4 with 0 bits, 2 each for 1 to 15 bits, 14 with 16 bits and 12
 * with 18 bits. The last slot ends at 4 MB.
 */
static void init_dist_tables(void)
{
    static const uint8_t counts[19] = {
        4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12
    };
    uint32_t dist = 0;
    unsigned i, j, slot = 0;
    if (ddecode[DC3 - 1])
        return;
    for (i = 0; i < sizeof counts; i++)
        for (j = 0; j < counts[i]; j++, slot++, dist += 1u << i) {
            ddecode[slot] = dist;
            dbits[slot] = (uint8_t)i;
        }
}

/* ------------------------------------------------------------- state */

/* Free a decoder state. */
static void rar3_free(void *v)
{
    rar3_state *s = (rar3_state *)v;
    if (!s)
        return;
    free(s->w.buf);
    ppmd_h_free(s->ppm);
    free(s->defs);
    free(s->stack);
    free(s->vm);
    free(s->code);
    free(s);
}

/*
 * Make or reuse the decoder state for an entry.
 *   a   - the unpack arguments.
 *   out - receives the state.
 */
static rk_status state_for_entry(const rk_unpack_args *a, rar3_state **out)
{
    const rk_entry *e = a->entry;
    rar3_state *s = a->state ? (rar3_state *)*a->state : NULL;

    if (s && !e->solid) {
        rar3_free(s);
        s = NULL;
        *a->state = NULL;
    }
    if (!s && e->solid)
        return RK_E_UNSUPPORTED;   /* the files before it were not read */

    if (!s) {
        s = (rar3_state *)calloc(1, sizeof *s);
        if (!s)
            return RK_E_NOMEM;
        s->w.size = WIN3;
        s->w.buf = (uint8_t *)calloc(1, WIN3);
        s->ppm = ppmd_h_new();
        s->defs = (filter_def *)malloc(MAX_FILTERS3 * sizeof *s->defs);
        s->stack = (pending *)malloc(MAX_FILTERS3 * sizeof *s->stack);
        s->vm = (uint8_t *)calloc(1, VM_MEM + 4);
        s->code = (uint8_t *)malloc(MAX_CODE + 4);
        if (!s->w.buf || !s->ppm || !s->defs || !s->stack || !s->vm || !s->code) {
            rar3_free(s);
            return RK_E_NOMEM;
        }
        s->ppm_esc = 2;
        if (a->state)
            *a->state = s;
    }
    s->file_start = s->w.pos;
    s->nstack = 0;   /* waiting filters never carry to the next file */
    *out = s;
    return RK_OK;
}

/* ------------------------------------------------------------ tables */

/*
 * Read new Huffman tables, or the start of a PPM block.
 *   b - the bit input.
 *   s - the state.
 * Returns RK_OK, RK_E_FORMAT or RK_E_NOMEM.
 */
static rk_status read_tables(bitin *b, rar3_state *s);

/* Give the next byte at a byte boundary. Returns 0 after the end. */
static unsigned next_byte(void *ctx)
{
    bitin *b = (bitin *)ctx;
    size_t byte;
    bi_fill(b, 4);
    byte = b->pos >> 3;
    if (byte >= b->len) {
        if (byte == b->len)
            b->pos += 8;   /* mark the input as past the end */
        return 0;
    }
    b->pos += 8;
    return b->buf[byte];
}

static rk_status read_tables(bitin *b, rar3_state *s)
{
    uint8_t bc_len[BC3], lens[TABLE3];
    huff *bc = &s->ld;   /* the main table is rebuilt below */
    unsigned i, bits;

    bi_fill(b, 64);
    b->pos = (b->pos + 7) & ~(size_t)7;   /* tables start at a byte */
    bits = bi_peek16(b);
    if (bits & 0x8000) {
        int r = ppmd_h_start_block(s->ppm, next_byte, b, &s->ppm_esc);
        if (r != 0)
            return r == -2 ? RK_E_NOMEM : RK_E_FORMAT;
        s->ppm_block = 1;
        s->tables_read = 1;
        return RK_OK;
    }
    s->ppm_block = 0;
    s->prev_low_dist = 0;
    s->low_dist_rep = 0;
    if (!(bits & 0x4000))
        memset(s->old_table, 0, sizeof s->old_table);
    b->pos += 2;

    /* Bit lengths of the length code: 15 then a count means zeros. */
    for (i = 0; i < BC3; i++) {
        unsigned len = bi_get(b, 4);
        if (len == 15) {
            unsigned zeros = bi_get(b, 4);
            if (zeros == 0) {
                bc_len[i] = 15;
            } else {
                zeros += 2;
                while (zeros-- > 0 && i < BC3)
                    bc_len[i++] = 0;
                i--;
            }
        } else {
            bc_len[i] = (uint8_t)len;
        }
    }
    huff_build(bc, bc_len, BC3);

    /* Code lengths: changes to the old table, repeats and zeros. */
    for (i = 0; i < TABLE3;) {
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
        } else {
            unsigned n = (sym & 1) ? bi_get(b, 7) + 11 : bi_get(b, 3) + 3;
            if (sym < 18) {
                if (i == 0)
                    return RK_E_FORMAT;
                for (; n > 0 && i < TABLE3; n--, i++)
                    lens[i] = lens[i - 1];
            } else {
                for (; n > 0 && i < TABLE3; n--)
                    lens[i++] = 0;
            }
        }
    }
    if (bi_past_end(b))
        return RK_E_FORMAT;
    s->tables_read = 1;
    huff_build(&s->ld, lens, NC3);
    huff_build(&s->dd, lens + NC3, DC3);
    huff_build(&s->ldd, lens + NC3 + DC3, LDC3);
    huff_build(&s->rd, lens + NC3 + DC3 + LDC3, RC3);
    memcpy(s->old_table, lens, sizeof lens);
    return RK_OK;
}

/* ----------------------------------------------------------- filters */

/* Bit reader on a filter record in memory. Reads zeros after the end. */
typedef struct membits {
    const uint8_t *buf;
    size_t len;
    size_t pos;   /* bit position */
} membits;

/* Return the next 16 bits without using them. */
static unsigned mb_peek16(const membits *m)
{
    uint32_t v = 0;
    size_t byte = m->pos >> 3;
    unsigned i;
    for (i = 0; i < 3; i++)
        v = (v << 8) | (byte + i < m->len ? m->buf[byte + i] : 0);
    return (unsigned)((v >> (8 - (m->pos & 7))) & 0xFFFF);
}

/* Read n bits, 1 to 16. */
static unsigned mb_get(membits *m, unsigned n)
{
    unsigned v = mb_peek16(m) >> (16 - n);
    m->pos += n;
    return v;
}

/* Read a filter number: 4, 8 (or negative 8), 16 or 32 bits. */
static uint32_t mb_number(membits *m)
{
    unsigned v = mb_peek16(m);
    switch (v & 0xC000) {
    case 0:
        m->pos += 6;
        return (v >> 10) & 0xF;
    case 0x4000:
        if ((v & 0x3C00) == 0) {
            m->pos += 14;
            return 0xFFFFFF00u | ((v >> 2) & 0xFF);
        }
        m->pos += 10;
        return (v >> 6) & 0xFF;
    case 0x8000:
        m->pos += 2;
        return mb_get(m, 16);
    default: {
        uint32_t hi;
        m->pos += 2;
        hi = mb_get(m, 16);
        return (hi << 16) | mb_get(m, 16);
    }
    }
}

/*
 * Find the standard filter that a program is. The first byte is an XOR
 * of the other bytes; the CRC32 and the length name the filter.
 * Returns F_NONE for a program that is not standard.
 */
static uint8_t identify_program(const uint8_t *code, size_t len)
{
    static const struct { uint32_t len, crc; uint8_t type; } known[] = {
        {  53, 0xAD576887u, F_E8 },
        {  57, 0x3CD7E57Eu, F_E8E9 },
        { 120, 0x3769893Fu, F_ITANIUM },
        {  29, 0x0E06077Du, F_DELTA },
        { 149, 0x1C2C5DC8u, F_RGB },
        { 216, 0xBC85E701u, F_AUDIO }
    };
    uint8_t x = 0;
    uint32_t crc;
    size_t i;

    for (i = 1; i < len; i++)
        x ^= code[i];
    if (len == 0 || x != code[0])
        return F_NONE;
    crc = rk_crc32(0, code, len);
    for (i = 0; i < sizeof known / sizeof known[0]; i++)
        if (known[i].len == len && known[i].crc == crc)
            return known[i].type;
    return F_NONE;
}

/*
 * Add a filter from a filter record.
 *   s     - the state.
 *   first - the first byte of the record: flags.
 *   code  - the rest of the record.
 *   len   - its length.
 * Returns RK_OK, RK_E_FORMAT or RK_E_UNSUPPORTED (not a standard filter).
 */
static rk_status add_filter(rar3_state *s, unsigned first,
                            const uint8_t *code, size_t len)
{
    membits m;
    unsigned num, i;
    pending *f;
    uint32_t start;

    m.buf = code;
    m.len = len;
    m.pos = 0;

    /* Which program: a number, or the same as the last record. */
    if (first & 0x80) {
        num = mb_number(&m);
        if (num == 0) {
            s->ndefs = 0;    /* start the program list again */
            s->nstack = 0;
            s->last_filter = 0;
        } else {
            num--;
        }
    } else {
        num = s->last_filter;
    }
    if (num > s->ndefs || num >= MAX_FILTERS3 || s->nstack >= MAX_FILTERS3)
        return RK_E_FORMAT;
    s->last_filter = num;
    if (num == s->ndefs) {
        s->defs[num].type = F_NONE;
        s->defs[num].last_len = 0;
    }

    f = &s->stack[s->nstack];
    memset(f, 0, sizeof *f);
    start = mb_number(&m);
    if (first & 0x40)
        start += 258;
    f->start = s->w.pos + start;
    if (first & 0x20) {
        f->len = mb_number(&m);
        s->defs[num].last_len = f->len;
    } else {
        f->len = num < s->ndefs ? s->defs[num].last_len : 0;
    }
    f->r[4] = f->len;
    if (first & 0x10) {
        unsigned mask = mb_get(&m, 7);
        for (i = 0; i < 7; i++)
            if (mask & (1u << i))
                f->r[i] = mb_number(&m);
    }

    if (num == s->ndefs) {
        /* A new program: read it and find which standard filter it is. */
        uint32_t size = mb_number(&m);
        uint8_t prog[256];
        if (size == 0 || size >= 0x10000)
            return RK_E_FORMAT;
        if (size > sizeof prog)
            return RK_E_UNSUPPORTED;   /* longer than each standard filter */
        for (i = 0; i < size; i++)
            prog[i] = (uint8_t)mb_get(&m, 8);
        s->defs[num].type = identify_program(prog, size);
        s->ndefs++;
    }
    if (s->defs[num].type == F_NONE)
        return RK_E_UNSUPPORTED;
    f->type = s->defs[num].type;
    /* Global data for the program (first & 8) is not used by standard filters. */
    if (f->len > VM_MEM)
        return RK_E_FORMAT;
    s->nstack++;
    return RK_OK;
}

/* Read 4 bytes, little-endian. */
static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/* Write 4 bytes, little-endian. */
static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Itanium filter: read count bits at bit position pos of a bundle. */
static uint32_t ia_get(const uint8_t *d, unsigned pos, unsigned count)
{
    return (ld32(d + pos / 8) >> (pos & 7)) & (0xFFFFFFFFu >> (32 - count));
}

/* Itanium filter: write count bits at bit position pos of a bundle. */
static void ia_set(uint8_t *d, uint32_t v, unsigned pos, unsigned count)
{
    unsigned i, at = pos / 8, bit = pos & 7;
    uint32_t and_mask = ~((0xFFFFFFFFu >> (32 - count)) << bit);
    v <<= bit;
    for (i = 0; i < 4; i++) {
        d[at + i] = (uint8_t)((d[at + i] & and_mask) | v);
        and_mask = (and_mask >> 8) | 0xFF000000u;
        v >>= 8;
    }
}

/*
 * Run a standard filter on s->vm.
 *   f        - the filter, with f->r[6] set to the file offset.
 *   len      - the bytes in s->vm.
 *   out      - receives the start of the output in s->vm.
 * Returns RK_OK or RK_E_FORMAT for bad parameters.
 */
static rk_status run_filter(rar3_state *s, const pending *f, uint32_t len,
                            uint8_t **out)
{
    uint8_t *mem = s->vm;
    uint32_t i, ch;

    *out = mem;
    switch (f->type) {
    case F_E8:
    case F_E8E9: {
        const uint32_t file_size = 0x1000000u;
        uint8_t cmp2 = f->type == F_E8E9 ? 0xE9 : 0xE8;
        uint32_t pos;
        if (len < 4)
            return RK_E_FORMAT;
        for (pos = 0; pos < len - 4;) {
            uint8_t c = mem[pos++];
            if (c == 0xE8 || c == cmp2) {
                uint32_t offset = pos + f->r[6];
                uint32_t addr = ld32(mem + pos);
                if (addr & 0x80000000u) {
                    if (((addr + offset) & 0x80000000u) == 0)
                        st32(mem + pos, addr + file_size);
                } else if ((addr - file_size) & 0x80000000u) {
                    st32(mem + pos, addr - offset);
                }
                pos += 4;
            }
        }
        return RK_OK;
    }
    case F_ITANIUM: {
        static const uint8_t masks[16] = {
            4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0
        };
        uint32_t pos = 0, file_offset = f->r[6] >> 4;
        if (len < 21)
            return RK_E_FORMAT;
        for (; pos < len - 21; pos += 16, file_offset++) {
            uint8_t *d = mem + pos;
            int b = (d[0] & 0x1F) - 0x10;
            if (b >= 0 && masks[b]) {
                for (i = 0; i <= 2; i++) {
                    if (masks[b] & (1u << i)) {
                        unsigned start = i * 41 + 5;
                        if (ia_get(d, start + 37, 4) == 5) {
                            uint32_t off = ia_get(d, start + 13, 20);
                            ia_set(d, (off - file_offset) & 0xFFFFF, start + 13, 20);
                        }
                    }
                }
            }
        }
        return RK_OK;
    }
    case F_DELTA: {
        uint32_t channels = f->r[0], src = 0;
        if (len > VM_MEM / 2 || channels == 0 || channels > 1024)
            return RK_E_FORMAT;
        for (ch = 0; ch < channels; ch++) {
            uint8_t prev = 0;
            for (i = len + ch; i < 2 * len; i += channels)
                mem[i] = prev = (uint8_t)(prev - mem[src++]);
        }
        *out = mem + len;
        return RK_OK;
    }
    case F_RGB: {
        uint32_t width = f->r[0] - 3, pos_r = f->r[1];
        uint8_t *src = mem, *dst = mem + len;
        if (len > VM_MEM / 2 || len < 3 || width > len || pos_r > 2)
            return RK_E_FORMAT;
        for (ch = 0; ch < 3; ch++) {
            unsigned prev = 0;
            for (i = ch; i < len; i += 3) {
                unsigned pred;
                if (i >= width + 3) {
                    /* Paeth prediction from the row above. */
                    const uint8_t *up = dst + i - width;
                    unsigned upper = up[0], upper_left = up[-3];
                    int pa, pb, pc;
                    pred = prev + upper - upper_left;
                    pa = abs((int)(pred - prev));
                    pb = abs((int)(pred - upper));
                    pc = abs((int)(pred - upper_left));
                    if (pa <= pb && pa <= pc)
                        pred = prev;
                    else if (pb <= pc)
                        pred = upper;
                    else
                        pred = upper_left;
                } else {
                    pred = prev;
                }
                dst[i] = (uint8_t)(pred - *src++);
                prev = dst[i];
            }
        }
        for (i = pos_r; i + 2 < len; i += 3) {
            uint8_t g = dst[i + 1];
            dst[i] = (uint8_t)(dst[i] + g);
            dst[i + 2] = (uint8_t)(dst[i + 2] + g);
        }
        *out = dst;
        return RK_OK;
    }
    case F_AUDIO: {
        uint32_t channels = f->r[0];
        uint8_t *src = mem, *dst = mem + len;
        if (len > VM_MEM / 2 || channels == 0 || channels > 128)
            return RK_E_FORMAT;
        for (ch = 0; ch < channels; ch++) {
            unsigned prev = 0, dif[7], count = 0, j;
            int prev_delta = 0, d1 = 0, d2 = 0, d3, k1 = 0, k2 = 0, k3 = 0;
            memset(dif, 0, sizeof dif);
            for (i = ch; i < len; i += channels, count++) {
                unsigned pred, cur;
                int d;
                d3 = d2;
                d2 = prev_delta - d1;
                d1 = prev_delta;
                pred = 8 * prev + (unsigned)(k1 * d1 + k2 * d2 + k3 * d3);
                pred = (pred >> 3) & 0xFF;
                cur = *src++;
                pred -= cur;
                dst[i] = (uint8_t)pred;
                prev_delta = (signed char)(uint8_t)(pred - prev);
                prev = (uint8_t)pred;
                d = (signed char)(uint8_t)cur;
                d *= 8;
                dif[0] += (unsigned)abs(d);
                dif[1] += (unsigned)abs(d - d1);
                dif[2] += (unsigned)abs(d + d1);
                dif[3] += (unsigned)abs(d - d2);
                dif[4] += (unsigned)abs(d + d2);
                dif[5] += (unsigned)abs(d - d3);
                dif[6] += (unsigned)abs(d + d3);
                if ((count & 0x1F) == 0) {
                    /* Adapt the predictor to the smallest error. */
                    unsigned min = dif[0], num = 0;
                    dif[0] = 0;
                    for (j = 1; j < 7; j++) {
                        if (dif[j] < min) {
                            min = dif[j];
                            num = j;
                        }
                        dif[j] = 0;
                    }
                    switch (num) {
                    case 1: if (k1 >= -16) k1--; break;
                    case 2: if (k1 < 16) k1++; break;
                    case 3: if (k2 >= -16) k2--; break;
                    case 4: if (k2 < 16) k2++; break;
                    case 5: if (k3 >= -16) k3--; break;
                    case 6: if (k3 < 16) k3++; break;
                    }
                }
            }
        }
        *out = dst;
        return RK_OK;
    }
    }
    return RK_E_FORMAT;
}

/* Sink that drops the bytes after the end of the file. */
typedef struct capped {
    const rk_unpack_args *a;
    uint64_t left;
} capped;

/* Give bytes to the real sink, up to the size of the file. */
static int capped_sink(void *ctx, const void *data, size_t len)
{
    capped *c = (capped *)ctx;
    if (len > c->left)
        len = (size_t)c->left;
    c->left -= len;
    return len ? c->a->out(c->a->out_ctx, data, len) : 0;
}

/* Remove filter i from the stack, and keep the order. */
static void drop_filter(rar3_state *s, unsigned i)
{
    memmove(&s->stack[i], &s->stack[i + 1],
            (s->nstack - i - 1) * sizeof s->stack[0]);
    s->nstack--;
}

/*
 * Give decoded bytes to the sink. A filter range is held back until it
 * is fully decoded, then the filter output goes to the sink in its place.
 *   s   - the state.
 *   out - the capped sink.
 */
static rk_status flush(rar3_state *s, capped *out)
{
    unsigned i = 0;
    rk_status st;

    while (i < s->nstack) {
        pending *f = &s->stack[i];
        uint8_t *data;
        uint32_t size;

        if (f->start < s->w.written || f->start >= s->w.pos) {
            if (f->start < s->w.written)
                drop_filter(s, i);   /* overlaps output already given */
            else
                i++;
            continue;
        }
        st = lzw_emit(&s->w, f->start, capped_sink, out);
        if (st != RK_OK)
            return st;
        if (f->start + f->len > s->w.pos)
            return RK_OK;   /* range not complete yet */

        lzw_read(&s->w, f->start, s->vm, f->len);
        f->r[6] = (uint32_t)(f->start - s->file_start);
        st = run_filter(s, f, f->len, &data);
        size = f->len;
        drop_filter(s, i);
        /* More filters on the same range take this output as input. */
        while (st == RK_OK && i < s->nstack && s->stack[i].start == s->w.written
               && s->stack[i].len == size) {
            memmove(s->vm, data, size);
            s->stack[i].r[6] = (uint32_t)(s->stack[i].start - s->file_start);
            st = run_filter(s, &s->stack[i], size, &data);
            drop_filter(s, i);
        }
        if (st != RK_OK)
            return st;
        if (capped_sink(out, data, size))
            return RK_E_IO;
        s->w.written += size;
    }
    return lzw_emit(&s->w, s->w.pos, capped_sink, out);
}

/* ------------------------------------------------------------ symbols */

/* Remember a distance as the newest one. */
static void push_dist(rar3_state *s, uint32_t dist)
{
    s->old_dist[3] = s->old_dist[2];
    s->old_dist[2] = s->old_dist[1];
    s->old_dist[1] = s->old_dist[0];
    s->old_dist[0] = dist;
}

/*
 * Copy a match if the distance is valid.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status match(rar3_state *s, uint32_t dist, unsigned len)
{
    if (dist == 0 || dist > s->w.pos || dist > WIN3)
        return RK_E_FORMAT;
    lzw_copy(&s->w, dist, len);
    return RK_OK;
}

/* Read the extra bits of a length slot. */
static unsigned slot_length(bitin *b, unsigned slot, unsigned base)
{
    return rk_lz_ldecode[slot] + base + bi_get(b, rk_lz_lbits[slot]);
}

/* Read a distance after a match length. Returns 0 for bad data. */
static uint32_t read_distance(bitin *b, rar3_state *s)
{
    int slot = huff_decode(b, &s->dd);
    uint32_t dist;
    unsigned bits;

    if (slot < 0)
        return 0;
    dist = ddecode[slot] + 1;
    bits = dbits[slot];
    if (slot > 9) {
        /* The low 4 bits have their own table. */
        if (bits > 4)
            dist += bi_get32(b, bits - 4) << 4;
        if (s->low_dist_rep > 0) {
            s->low_dist_rep--;
            dist += s->prev_low_dist;
        } else {
            int low = huff_decode(b, &s->ldd);
            if (low < 0)
                return 0;
            if (low == 16) {
                s->low_dist_rep = 15;
                dist += s->prev_low_dist;
            } else {
                dist += (unsigned)low;
                s->prev_low_dist = (unsigned)low;
            }
        }
    } else {
        dist += bi_get(b, bits);
    }
    return dist;
}

/*
 * Read a filter record from LZ data.
 * Returns RK_OK, RK_E_FORMAT or RK_E_UNSUPPORTED.
 */
static rk_status read_filter_lz(bitin *b, rar3_state *s)
{
    unsigned first = bi_get(b, 8), len = (first & 7) + 1, i;
    if (len == 7)
        len = bi_get(b, 8) + 7;
    else if (len == 8)
        len = bi_get(b, 16);
    if (len == 0)
        return RK_E_FORMAT;
    for (i = 0; i < len; i++) {
        bi_fill(b, 4);
        if (bi_past_end(b))
            return RK_E_FORMAT;
        s->code[i] = (uint8_t)bi_get(b, 8);
    }
    return add_filter(s, first, s->code, len);
}

/* Decode one PPM byte. Returns -1 for bad data. */
static int ppm_byte(rar3_state *s)
{
    return ppmd_h_decode(s->ppm);
}

/*
 * Read a filter record from PPM data.
 * Returns RK_OK, RK_E_FORMAT or RK_E_UNSUPPORTED.
 */
static rk_status read_filter_ppm(rar3_state *s)
{
    int first = ppm_byte(s), c;
    unsigned len, i;
    if (first < 0)
        return RK_E_FORMAT;
    len = ((unsigned)first & 7) + 1;
    if (len == 7) {
        if ((c = ppm_byte(s)) < 0)
            return RK_E_FORMAT;
        len = (unsigned)c + 7;
    } else if (len == 8) {
        int c2;
        if ((c = ppm_byte(s)) < 0 || (c2 = ppm_byte(s)) < 0)
            return RK_E_FORMAT;
        len = (unsigned)c * 256 + (unsigned)c2;
    }
    if (len == 0)
        return RK_E_FORMAT;
    for (i = 0; i < len; i++) {
        if ((c = ppm_byte(s)) < 0)
            return RK_E_FORMAT;
        s->code[i] = (uint8_t)c;
    }
    return add_filter(s, (unsigned)first, s->code, len);
}

/* What one step of decoding found. */
enum { STEP_MORE, STEP_END_FILE };

/*
 * Decode one PPM symbol and act on it.
 * Returns RK_OK and *step, or an error.
 */
static rk_status ppm_step(bitin *b, rar3_state *s, int *step)
{
    int c = ppm_byte(s), next;
    if (c < 0)
        return RK_E_FORMAT;
    if ((unsigned)c != s->ppm_esc) {
        lzw_put(&s->w, (uint8_t)c);
        return RK_OK;
    }
    next = ppm_byte(s);
    switch (next) {
    case 0:            /* new tables, or a new PPM block */
        return read_tables(b, s);
    case 2:            /* end of the file */
        *step = STEP_END_FILE;
        return RK_OK;
    case 3:
        return read_filter_ppm(s);
    case 4: {          /* match: 3 distance bytes and a length byte */
        uint32_t dist = 0;
        int i, v = 0;
        for (i = 0; i < 4; i++) {
            if ((v = ppm_byte(s)) < 0)
                return RK_E_FORMAT;
            if (i < 3)
                dist = (dist << 8) | (unsigned)v;
        }
        return match(s, dist + 2, (unsigned)v + 32);
    }
    case 5:            /* repeat the last byte */
        if ((next = ppm_byte(s)) < 0)
            return RK_E_FORMAT;
        return match(s, 1, (unsigned)next + 4);
    case -1:
        return RK_E_FORMAT;
    default:           /* 1: the escape byte itself */
        lzw_put(&s->w, (uint8_t)c);
        return RK_OK;
    }
}

/*
 * Decode one LZ symbol and act on it.
 * Returns RK_OK and *step, or an error.
 */
static rk_status lz_step(bitin *b, rar3_state *s, int *step)
{
    int sym = huff_decode(b, &s->ld);
    unsigned len;
    uint32_t dist;

    if (sym < 0)
        return RK_E_FORMAT;
    if (sym < 256) {
        lzw_put(&s->w, (uint8_t)sym);
        return RK_OK;
    }
    if (sym >= 271) {
        /* Match: length slot, then distance. Far matches are longer. */
        len = slot_length(b, (unsigned)sym - 271, 3);
        dist = read_distance(b, s);
        if (dist >= 0x2000) {
            len++;
            if (dist >= 0x40000)
                len++;
        }
        push_dist(s, dist);
        s->last_len = len;
        return match(s, dist, len);
    }
    if (sym == 256) {
        /* End of block: new tables, or the end of the file. */
        unsigned bits = bi_peek16(b);
        if (bits & 0x8000) {
            b->pos += 1;
            s->tables_read = 0;
            return read_tables(b, s);
        }
        b->pos += 2;
        s->tables_read = !(bits & 0x4000);
        *step = STEP_END_FILE;
        return RK_OK;
    }
    if (sym == 257)
        return read_filter_lz(b, s);
    if (sym == 258) {
        /* Repeat the last match. */
        if (s->last_len == 0)
            return RK_OK;
        return match(s, s->old_dist[0], s->last_len);
    }
    if (sym < 263) {
        /* One of the last 4 distances, with a new length. */
        unsigned n = (unsigned)sym - 259, i;
        int slot;
        dist = s->old_dist[n];
        for (i = n; i > 0; i--)
            s->old_dist[i] = s->old_dist[i - 1];
        s->old_dist[0] = dist;
        slot = huff_decode(b, &s->rd);
        if (slot < 0)
            return RK_E_FORMAT;
        len = slot_length(b, (unsigned)slot, 2);
        s->last_len = len;
        return match(s, dist, len);
    }
    /* 263 to 270: a short match of length 2. */
    sym -= 263;
    dist = rk_lz_sddecode[sym] + 1u + bi_get(b, rk_lz_sdbits[sym]);
    push_dist(s, dist);
    s->last_len = 2;
    return match(s, dist, 2);
}

/* ------------------------------------------------------------- unpack */

/* Accept RAR 1.5 to 4.x entries with unpack version 29 or 36. */
static int rar3_accepts(const rk_entry *e)
{
    return e->format == RK_FORMAT_RAR4 && e->method != 0
        && (e->version == 29 || e->version == 36);
}

/*
 * Unpack one entry. Decoding stops at the end-of-file code or at the end
 * of the packed data. A solid archive needs the end-of-file code, because
 * it tells if the next file starts with new tables.
 */
static rk_status rar3_unpack(const rk_unpack_args *a)
{
    const rk_entry *e = a->entry;
    rar3_state *s = NULL;
    rk_status st;
    capped out;
    bitin b;
    int step = STEP_MORE;

    init_dist_tables();
    st = state_for_entry(a, &s);
    if (st != RK_OK)
        return st;
    out.a = a;
    out.left = e->size_unknown ? (uint64_t)-1 : e->unpacked_size;

    b.buf = (uint8_t *)malloc(IN_BUF_SIZE + IN_PAD);
    if (!b.buf) {
        st = RK_E_NOMEM;
        goto done;
    }
    bi_init(&b, a->in, a->in_ctx);
    ppmd_h_set_input(s->ppm, next_byte, &b);

    if (!e->solid || !s->tables_read || s->ppm_block)
        st = read_tables(&b, s);

    while (st == RK_OK && step == STEP_MORE) {
        if (s->w.pos - s->w.written > WIN3 - WIN_MARGIN) {
            st = flush(s, &out);
            if (st == RK_OK && s->w.pos - s->w.written > WIN3 - WIN_MARGIN)
                st = RK_E_FORMAT;   /* a filter range cannot complete */
            if (st != RK_OK)
                break;
        }
        bi_fill(&b, 64);
        if (bi_past_end(&b))
            break;   /* the packed data ended without an end code */
        if (s->ppm_block)
            st = ppm_step(&b, s, &step);
        else
            st = lz_step(&b, s, &step);
    }
    if (st == RK_OK)
        st = flush(s, &out);
    if (st == RK_OK && (s->nstack != 0 || (!e->size_unknown && out.left != 0)))
        st = RK_E_FORMAT;   /* the data ended early */

done:
    free(b.buf);
    /* After an error the stream position is unknown: later solid files fail. */
    if (!a->state || st != RK_OK) {
        rar3_free(s);
        if (a->state)
            *a->state = NULL;
    }
    return st;
}

const rk_codec rk_codec_rar3 = {
    "rar29", rar3_accepts, rar3_unpack, rar3_free, rk_rar3_pack,
    rk_rar3_pack_free
};
