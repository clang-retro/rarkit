/*
 * rarkit - RAR 5.0 archive reader.
 *
 * Layout facts come from the RAR 5.0 technote. See docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rar5.h"
#include "rarkit/checksum.h"

#include "bytes.h"
#include "codec.h"
#include "fileio.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t sig5[RK_SIG5_LEN] = { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00 };
static const uint8_t sig4[RK_SIG4_LEN] = { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00 };

/* Windows FILETIME of 1970-01-01, in 100 ns units. */
#define FILETIME_UNIX_EPOCH 116444736000000000LL

const char *rk_strerror(rk_status st)
{
    switch (st) {
    case RK_OK:            return "no error";
    case RK_EOF:           return "end of archive";
    case RK_E_IO:          return "read or write error";
    case RK_E_FORMAT:      return "archive data is not valid";
    case RK_E_CRC:         return "checksum error";
    case RK_E_UNSUPPORTED: return "feature is not supported";
    case RK_E_NOMEM:       return "out of memory";
    case RK_E_ARG:         return "bad argument";
    }
    return "unknown error";
}

/* One header block in memory, with its common fields decoded. */
typedef struct block {
    uint8_t  *buf;        /* CRC, size field and header data */
    uint64_t  type;
    uint64_t  flags;
    uint64_t  data_size;  /* 0 if no data area */
    rk_cur    body;       /* type-specific fields */
    rk_cur    extra;      /* extra area, empty if none */
    long long data_pos;   /* archive position after the header */
} block;

/*
 * Find the RAR signature in the first RK_MAX_SFX bytes.
 *   r - the reader. On success, sig_offset and next_block are set.
 * Returns RK_OK, RK_E_UNSUPPORTED for a RAR 4.x signature,
 * or RK_E_FORMAT if no signature is found.
 */
static rk_status find_signature(rk_reader *r)
{
    enum { CHUNK = 4096, KEEP = RK_SIG5_LEN - 1 };
    uint8_t *buf = (uint8_t *)malloc(CHUNK + KEEP);
    size_t have = 0;
    long long base = 0;   /* archive position of buf[0] */
    rk_status st = RK_E_FORMAT;

    if (!buf)
        return RK_E_NOMEM;
    for (;;) {
        size_t got = fread(buf + have, 1, CHUNK, r->fp);
        size_t total = have + got, i;
        for (i = 0; i + RK_SIG4_LEN <= total; i++) {
            if (memcmp(buf + i, sig4, RK_SIG4_LEN) == 0) {
                st = RK_E_UNSUPPORTED;
                goto done;
            }
            if (i + RK_SIG5_LEN <= total &&
                memcmp(buf + i, sig5, RK_SIG5_LEN) == 0) {
                r->sig_offset = base + (long long)i;
                r->next_block = r->sig_offset + RK_SIG5_LEN;
                st = RK_OK;
                goto done;
            }
        }
        if (got == 0 || base > RK_MAX_SFX)
            goto done;
        /* Keep the tail, because a signature can cross the chunk end. */
        have = total < KEEP ? total : KEEP;
        memmove(buf, buf + total - have, have);
        base += (long long)(total - have);
    }
done:
    free(buf);
    return st;
}

/*
 * Read and check one header block at r->next_block.
 *   r - the reader. next_block moves to the block after this one.
 *   b - receives the block. The caller frees b->buf.
 * Returns RK_OK, RK_E_CRC, RK_E_FORMAT, RK_E_IO or RK_E_NOMEM.
 */
static rk_status read_block(rk_reader *r, block *b)
{
    uint8_t head[4 + 3];
    uint64_t size = 0;
    size_t got, n, total;
    rk_cur c;
    uint64_t extra_size = 0;

    memset(b, 0, sizeof *b);
    if (rk_fseek(r->fp, r->next_block, SEEK_SET))
        return RK_E_IO;
    got = fread(head, 1, sizeof head, r->fp);
    if (got < 5)
        return RK_E_FORMAT;

    /* The header size field is at most 3 bytes (technote). */
    n = rk_vint_decode(head + 4, got - 4 < 3 ? got - 4 : 3, &size);
    if (n == 0 || size == 0)
        return RK_E_FORMAT;

    total = 4 + n + (size_t)size;
    b->buf = (uint8_t *)malloc(total);
    if (!b->buf)
        return RK_E_NOMEM;
    if (rk_fseek(r->fp, r->next_block, SEEK_SET) ||
        fread(b->buf, 1, total, r->fp) != total)
        return RK_E_FORMAT;

    c.p = b->buf;
    c.end = b->buf + total;
    c.err = 0;
    if (rk_get_u32(&c) != rk_crc32(0, b->buf + 4, total - 4))
        return RK_E_CRC;
    rk_get_vint(&c); /* header size */

    b->type = rk_get_vint(&c);
    b->flags = rk_get_vint(&c);
    if (b->flags & RK_HFL_EXTRA)
        extra_size = rk_get_vint(&c);
    if (b->flags & RK_HFL_DATA)
        b->data_size = rk_get_vint(&c);
    if (c.err || extra_size > (uint64_t)(c.end - c.p))
        return RK_E_FORMAT;

    /* The extra area is at the end of the header. */
    b->body.p = c.p;
    b->body.end = c.end - (size_t)extra_size;
    b->body.err = 0;
    b->extra.p = b->body.end;
    b->extra.end = c.end;
    b->extra.err = 0;

    b->data_pos = r->next_block + (long long)total;
    r->next_block = b->data_pos + (long long)b->data_size;
    return RK_OK;
}

/*
 * Copy a length-prefixed name into a zero-ended buffer.
 *   c   - the cursor, at the name bytes.
 *   len - the name length.
 *   out - receives the name. Names longer than RK_NAME_MAX - 1 fail.
 * Returns 0 on success.
 */
static int get_name(rk_cur *c, uint64_t len, char out[RK_NAME_MAX])
{
    const uint8_t *p;
    if (len >= RK_NAME_MAX)
        return -1;
    p = rk_get_bytes(c, (size_t)len);
    if (!p)
        return -1;
    memcpy(out, p, (size_t)len);
    out[len] = 0;
    return 0;
}

/*
 * Read a time value from a file time record.
 *   c     - the cursor.
 *   flags - the record flags.
 * Returns Unix seconds for Unix format, or FILETIME units.
 */
static int64_t get_htime(rk_cur *c, uint64_t flags)
{
    if (flags & RK_HTIME_UNIX)
        return (int64_t)rk_get_u32(c);
    return (int64_t)rk_get_u64(c);
}

/*
 * Decode the extra area records of a file or service header.
 *   x - the extra area cursor.
 *   e - the entry to fill.
 * Unknown records are skipped (technote).
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status parse_file_extra(rk_cur *x, rk_entry *e)
{
    while (x->p < x->end) {
        uint64_t size = rk_get_vint(x);
        rk_cur rec;
        uint64_t type;

        if (x->err || size > (uint64_t)(x->end - x->p))
            return RK_E_FORMAT;
        rec.p = x->p;
        rec.end = x->p + (size_t)size;
        rec.err = 0;
        x->p = rec.end;

        type = rk_get_vint(&rec);
        switch (type) {
        case RK_FHEXTRA_CRYPT:
            e->encrypted = 1;
            break;
        case RK_FHEXTRA_HASH:
            if (rk_get_vint(&rec) == 0) { /* BLAKE2sp */
                const uint8_t *h = rk_get_bytes(&rec, 32);
                if (h) {
                    memcpy(e->blake2, h, 32);
                    e->has_blake2 = 1;
                }
            }
            break;
        case RK_FHEXTRA_HTIME: {
            uint64_t fl = rk_get_vint(&rec);
            int64_t mt = 0;
            uint32_t mns = 0;
            if (fl & RK_HTIME_MTIME)
                mt = get_htime(&rec, fl);
            if (fl & RK_HTIME_CTIME)
                (void)get_htime(&rec, fl);
            if (fl & RK_HTIME_ATIME)
                (void)get_htime(&rec, fl);
            if ((fl & RK_HTIME_UNIX) && (fl & RK_HTIME_UNIX_NS) &&
                (fl & RK_HTIME_MTIME))
                mns = rk_get_u32(&rec);
            if (fl & RK_HTIME_MTIME) {
                if (fl & RK_HTIME_UNIX)
                    e->mtime_ns = mt * 1000000000LL + mns;
                else
                    e->mtime_ns = (mt - FILETIME_UNIX_EPOCH) * 100;
                e->has_htime = 1;
            }
            break;
        }
        case RK_FHEXTRA_REDIR: {
            uint64_t len;
            e->redir_type = rk_get_vint(&rec);
            (void)rk_get_vint(&rec); /* flags */
            len = rk_get_vint(&rec);
            if (rec.err || get_name(&rec, len, e->redir_target))
                return RK_E_FORMAT;
            break;
        }
        default:
            break;
        }
        if (rec.err)
            return RK_E_FORMAT;
    }
    return RK_OK;
}

/*
 * Decode a file or service header block into an entry.
 *   b - the block.
 *   e - receives the entry.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status parse_file_header(block *b, rk_entry *e)
{
    rk_cur *c = &b->body;
    uint64_t name_len;

    memset(e, 0, sizeof *e);
    e->head_type = (int)b->type;
    e->head_flags = b->flags;
    e->packed_size = b->data_size;
    e->data_offset = b->data_pos;

    e->file_flags = rk_get_vint(c);
    e->unpacked_size = rk_get_vint(c);
    e->attributes = rk_get_vint(c);
    if (e->file_flags & RK_FFL_UTIME)
        e->mtime = rk_get_u32(c);
    if (e->file_flags & RK_FFL_CRC32)
        e->data_crc = rk_get_u32(c);
    e->comp_info = rk_get_vint(c);
    e->host_os = rk_get_vint(c);
    name_len = rk_get_vint(c);
    if (c->err || get_name(c, name_len, e->name))
        return RK_E_FORMAT;
    return parse_file_extra(&b->extra, e);
}

rk_status rk_reader_open(rk_reader *r, FILE *fp)
{
    rk_status st;
    block b;

    memset(r, 0, sizeof *r);
    r->fp = fp;
    st = find_signature(r);
    if (st != RK_OK)
        return st;

    st = read_block(r, &b);
    if (st == RK_OK) {
        if (b.type == RK_HEAD_CRYPT) {
            st = RK_E_UNSUPPORTED;  /* encrypted headers */
        } else if (b.type != RK_HEAD_MAIN) {
            st = RK_E_FORMAT;
        } else {
            r->archive_flags = rk_get_vint(&b.body);
            if (r->archive_flags & RK_MHFL_VOLNUM)
                r->volume_number = rk_get_vint(&b.body);
            if (b.body.err)
                st = RK_E_FORMAT;
        }
    }
    free(b.buf);
    return st;
}

rk_status rk_reader_next(rk_reader *r, rk_entry *e)
{
    for (;;) {
        rk_status st;
        block b;

        if (r->done)
            return RK_EOF;
        st = read_block(r, &b);
        if (st == RK_OK) {
            switch (b.type) {
            case RK_HEAD_END:
                r->done = 1;
                st = RK_EOF;
                break;
            case RK_HEAD_FILE:
            case RK_HEAD_SERVICE:
                st = parse_file_header(&b, e);
                break;
            default:
                /* Unknown block types are skipped. */
                free(b.buf);
                continue;
            }
        }
        free(b.buf);
        return st;
    }
}

/* State for reading one data area and checking the unpacked bytes. */
typedef struct unpack_ctx {
    FILE        *fp;
    uint64_t     left;     /* packed bytes not yet read */
    rk_sink_fn   sink;
    void        *sink_ctx;
    uint32_t     crc;
    int          use_blake2;
    rk_blake2sp  b2;
} unpack_ctx;

/* Read packed bytes, limited to the data area. */
static long unpack_read(void *ctx, void *buf, size_t len)
{
    unpack_ctx *u = (unpack_ctx *)ctx;
    size_t got;
    if ((uint64_t)len > u->left)
        len = (size_t)u->left;
    if (len == 0)
        return 0;
    got = fread(buf, 1, len, u->fp);
    if (got == 0)
        return ferror(u->fp) ? -1 : 0;
    u->left -= got;
    return (long)got;
}

/* Receive unpacked bytes: update the checksums and pass them on. */
static int unpack_sink(void *ctx, const void *data, size_t len)
{
    unpack_ctx *u = (unpack_ctx *)ctx;
    u->crc = rk_crc32(u->crc, data, len);
    if (u->use_blake2)
        rk_blake2sp_update(&u->b2, data, len);
    return u->sink ? u->sink(u->sink_ctx, data, len) : 0;
}

rk_status rk_reader_unpack(rk_reader *r, const rk_entry *e,
                           rk_sink_fn sink, void *ctx)
{
    unpack_ctx *u;
    const rk_codec *codec;
    uint64_t unpacked;
    rk_status st;

    if (e->encrypted)
        return RK_E_UNSUPPORTED;
    if (e->head_flags & (RK_HFL_SPLITPREV | RK_HFL_SPLITNEXT))
        return RK_E_UNSUPPORTED;  /* multivolume files */
    codec = rk_codec_find(e->comp_info);
    if (!codec)
        return RK_E_UNSUPPORTED;
    if (rk_fseek(r->fp, e->data_offset, SEEK_SET))
        return RK_E_IO;

    u = (unpack_ctx *)calloc(1, sizeof *u);
    if (!u)
        return RK_E_NOMEM;
    u->fp = r->fp;
    u->left = e->packed_size;
    u->sink = sink;
    u->sink_ctx = ctx;
    u->use_blake2 = e->has_blake2;
    if (u->use_blake2)
        rk_blake2sp_init(&u->b2);

    unpacked = (e->file_flags & RK_FFL_UNPUNKNOWN) ? e->packed_size
                                                     : e->unpacked_size;
    st = codec->unpack(unpack_read, u, e->packed_size, unpacked,
                       unpack_sink, u);

    /* Compare the checksums of the unpacked bytes. */
    if (st == RK_OK && (e->file_flags & RK_FFL_CRC32) && u->crc != e->data_crc)
        st = RK_E_CRC;
    if (st == RK_OK && e->has_blake2) {
        uint8_t h[32];
        rk_blake2sp_final(&u->b2, h);
        if (memcmp(h, e->blake2, 32) != 0)
            st = RK_E_CRC;
    }
    free(u);
    return st;
}
