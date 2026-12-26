/*
 * rarkit - RAR 5.0 header blocks.
 *
 * Layout facts come from the RAR 5.0 technote. See docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rar5.h"
#include "rarkit/checksum.h"

#include "bytes.h"
#include "fileio.h"
#include "format.h"

#include <stdlib.h>
#include <string.h>

static const unsigned char sig5[RK_SIG5_LEN] = { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00 };

/* Windows FILETIME of 1970-01-01, in 100 ns units. */
#define FILETIME_UNIX_EPOCH 116444736000000000LL

/* The header size field can be at most 3 bytes: 2 MB - 1. */
#define MAX_HEADER_SIZE ((1UL << 21) - 1)

/* ============================================================== reading */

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
 * Read and check one header block at r->next_block.
 *   r - the reader. next_block moves to the block after this one.
 *   b - receives the block. The caller frees b->buf, also on error.
 * Returns RK_OK, RK_EOF at the end of the file, RK_E_CRC, RK_E_FORMAT,
 * RK_E_IO or RK_E_NOMEM.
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
    if (got == 0)
        return RK_EOF;    /* no end of archive header */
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
 * Decode the extra area records of a file header.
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
            if (fl & RK_HTIME_MTIME)
                mt = get_htime(&rec, fl);
            /* ctime, atime and nanoseconds follow; rarkit does not use them. */
            if (fl & RK_HTIME_MTIME) {
                e->mtime = (fl & RK_HTIME_UNIX)
                         ? mt : (mt - FILETIME_UNIX_EPOCH) / 10000000LL;
                e->has_mtime = 1;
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
 * Decode a file header block into an entry.
 *   b - the block.
 *   e - receives the entry.
 * Returns RK_OK or RK_E_FORMAT.
 */
static rk_status parse_file_header(block *b, rk_entry *e)
{
    rk_cur *c = &b->body;
    uint64_t file_flags, comp_info, host, name_len;
    uint32_t mtime = 0, crc = 0;

    memset(e, 0, sizeof *e);
    e->format = RK_FORMAT_RAR5;
    e->packed_size = b->data_size;
    e->data_offset = b->data_pos;
    e->split = (b->flags & (RK_HFL_SPLITPREV | RK_HFL_SPLITNEXT)) != 0;

    file_flags = rk_get_vint(c);
    e->unpacked_size = rk_get_vint(c);
    e->attributes = rk_get_vint(c);
    if (file_flags & RK_FFL_UTIME)
        mtime = rk_get_u32(c);
    if (file_flags & RK_FFL_CRC32)
        crc = rk_get_u32(c);
    comp_info = rk_get_vint(c);
    host = rk_get_vint(c);
    name_len = rk_get_vint(c);
    if (c->err || get_name(c, name_len, e->name))
        return RK_E_FORMAT;

    e->is_dir = (file_flags & RK_FFL_DIR) != 0;
    e->size_unknown = (file_flags & RK_FFL_UNPUNKNOWN) != 0;
    e->has_mtime = (file_flags & RK_FFL_UTIME) != 0;
    e->mtime = mtime;
    e->has_crc = (file_flags & RK_FFL_CRC32) != 0;
    e->data_crc = crc;
    e->host_raw = (unsigned)host;
    e->host_os = host == RK5_HOST_UNIX ? RK_HOST_UNIX : RK_HOST_WINDOWS;
    e->method = RK_COMP_METHOD(comp_info);
    e->solid = RK_COMP_SOLID(comp_info) != 0;
    e->version = RK_COMP_VERSION(comp_info);
    e->priv = comp_info;
    if (e->method == 0)
        strcpy(e->method_text, "store");
    else
        sprintf(e->method_text, "m%u v%u", e->method, e->version);
    return parse_file_extra(&b->extra, e);
}

/* Read the main archive header. */
static rk_status rar5_read_main(rk_reader *r)
{
    block b;
    rk_status st = read_block(r, &b);

    if (st == RK_OK) {
        if (b.type == RK_HEAD_CRYPT) {
            st = RK_E_UNSUPPORTED;  /* encrypted headers */
        } else if (b.type != RK_HEAD_MAIN) {
            st = RK_E_FORMAT;
        } else {
            r->archive_flags = rk_get_vint(&b.body);
            r->solid = (r->archive_flags & RK_MHFL_SOLID) != 0;
            r->volume = (r->archive_flags & RK_MHFL_VOLUME) != 0;
            if (b.body.err)
                st = RK_E_FORMAT;
        }
    } else if (st == RK_EOF) {
        st = RK_E_FORMAT;
    }
    free(b.buf);
    return st;
}

/* Read blocks until the next file header. */
static rk_status rar5_read_entry(rk_reader *r, rk_entry *e)
{
    for (;;) {
        block b;
        rk_status st = read_block(r, &b);
        if (st == RK_OK) {
            if (b.type == RK_HEAD_END)
                st = RK_EOF;
            else if (b.type == RK_HEAD_FILE)
                st = parse_file_header(&b, e);
            else {
                /* Service headers and unknown blocks are skipped. */
                free(b.buf);
                continue;
            }
        }
        free(b.buf);
        return st;
    }
}

/* ============================================================== writing */

/*
 * Write one header block.
 *   fp        - the archive stream, at the block position.
 *   type      - RK_HEAD_*.
 *   data_width - 0 for no data area. Otherwise the smallest number of
 *                bytes for the data size field.
 *   data_size  - the data area size.
 *   body      - the type-specific fields.
 *   extra     - the extra area, or NULL.
 * Returns RK_OK, RK_E_IO, RK_E_NOMEM or RK_E_ARG (header too large).
 */
static rk_status write_block(FILE *fp, uint64_t type, size_t data_width,
                             uint64_t data_size, const rk_out *body,
                             const rk_out *extra)
{
    rk_out h = { 0 };
    rk_out full = { 0 };
    rk_status st = RK_OK;
    size_t extra_len = extra ? extra->len : 0;
    uint64_t flags = 0;

    if (extra_len)
        flags |= RK_HFL_EXTRA;
    if (data_width)
        flags |= RK_HFL_DATA;

    /* Header data: from the type field to the end of the extra area. */
    rk_put_vint(&h, type);
    rk_put_vint(&h, flags);
    if (extra_len)
        rk_put_vint(&h, extra_len);
    if (data_width)
        rk_put_vint_width(&h, data_size, data_width);
    rk_put_bytes(&h, body->data, body->len);
    if (extra_len)
        rk_put_bytes(&h, extra->data, extra_len);

    /* Block: CRC32, size, header data. The CRC covers size and data. */
    rk_put_u32(&full, 0);
    rk_put_vint(&full, h.len);
    rk_put_bytes(&full, h.data, h.len);

    if (h.err || full.err || body->err || (extra && extra->err))
        st = RK_E_NOMEM;
    else if (h.len > MAX_HEADER_SIZE)
        st = RK_E_ARG;
    else {
        rk_store_le32(full.data, rk_crc32(0, full.data + 4, full.len - 4));
        st = rk_write_all(fp, full.data, full.len);
    }
    rk_out_free(&h);
    rk_out_free(&full);
    return st;
}

/* Write a block that has only one vint field (main and end headers). */
static rk_status write_simple(FILE *fp, uint64_t type, uint64_t value)
{
    rk_out body = { 0 };
    rk_status st;
    rk_put_vint(&body, value);
    st = write_block(fp, type, 0, 0, &body, NULL);
    rk_out_free(&body);
    return st;
}

/* Write the signature and the main archive header. */
static rk_status rar5_write_main(rk_writer *w)
{
    rk_status st = rk_write_all(w->fp, sig5, sizeof sig5);
    if (st == RK_OK)
        st = write_simple(w->fp, RK_HEAD_MAIN,      /* archive flags */
                          w->solid ? RK_MHFL_SOLID : 0);
    return st;
}

/* Write one file header. */
static rk_status rar5_write_entry(rk_writer *w, const rk_entry *e)
{
    rk_out body = { 0 }, extra = { 0 };
    size_t name_len = strlen(e->name);
    uint64_t file_flags = 0;
    rk_status st;

    if (e->is_dir)
        file_flags |= RK_FFL_DIR;
    if (e->has_mtime)
        file_flags |= RK_FFL_UTIME;
    if (e->has_crc)
        file_flags |= RK_FFL_CRC32;

    rk_put_vint(&body, file_flags);
    rk_put_vint(&body, e->unpacked_size);
    rk_put_vint(&body, e->attributes);
    if (e->has_mtime)
        rk_put_u32(&body, (uint32_t)e->mtime);
    if (e->has_crc)
        rk_put_u32(&body, e->data_crc);
    rk_put_vint(&body, e->method ? e->priv : 0);  /* compression info */
    rk_put_vint(&body, e->host_os == RK_HOST_UNIX ? RK5_HOST_UNIX
                                                  : RK5_HOST_WINDOWS);
    rk_put_vint(&body, name_len);
    rk_put_bytes(&body, e->name, name_len);

    if (e->has_blake2) {
        rk_put_vint(&extra, 1 + 1 + 32);  /* type, hash type, digest */
        rk_put_vint(&extra, RK_FHEXTRA_HASH);
        rk_put_vint(&extra, 0);           /* BLAKE2sp */
        rk_put_bytes(&extra, e->blake2, 32);
    }

    /*
     * Directories also get a data size field with the value 0. bsdtar
     * needs it (see docs/format-sources.md).
     *
     * The packed size of a compressed file is known only after the data.
     * Its field gets room for the largest packed size, so that the
     * second write of the header has the same length. The packed data is
     * less than 2 times the file size plus 64 KB (pack_rar5.c: at most
     * 15 bits for each byte, plus block headers and tables).
     */
    st = write_block(w->fp, RK_HEAD_FILE,
                     e->method ? rk_vint_len(e->unpacked_size * 2 + 0x10000) : 1,
                     e->packed_size, &body, &extra);
    rk_out_free(&body);
    rk_out_free(&extra);
    return st;
}

/* Write the end of archive header. */
static rk_status rar5_write_end(rk_writer *w)
{
    return write_simple(w->fp, RK_HEAD_END, 0);  /* end of archive flags */
}

const rk_format_ops rk_rar5_ops = {
    RK_FORMAT_RAR5, "RAR 5.0", sig5, sizeof sig5,
    rar5_read_main, rar5_read_entry,
    rar5_write_main, rar5_write_entry, rar5_write_end
};
