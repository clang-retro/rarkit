/*
 * rarkit - RAR 5.0 archive writer.
 *
 * The writer stores file data without compression (method 0).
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

/* The header size field can be at most 3 bytes: 2 MB - 1. */
#define MAX_HEADER_SIZE ((1UL << 21) - 1)

/*
 * Write one header block.
 *   fp        - the archive stream, at the block position.
 *   type      - RK_HEAD_*.
 *   flags     - RK_HFL_* without RK_HFL_EXTRA and RK_HFL_DATA. These two
 *               are set from extra and has_data.
 *   has_data  - nonzero to write the data size field.
 *   data_size - the data area size.
 *   body      - the type-specific fields.
 *   extra     - the extra area, or NULL.
 * Returns RK_OK, RK_E_IO, RK_E_NOMEM or RK_E_ARG (header too large).
 */
static rk_status write_block(FILE *fp, uint64_t type, uint64_t flags,
                             int has_data, uint64_t data_size,
                             const rk_out *body, const rk_out *extra)
{
    rk_out h = { 0 };
    rk_out full = { 0 };
    rk_status st = RK_OK;
    size_t extra_len = extra ? extra->len : 0;

    if (extra_len)
        flags |= RK_HFL_EXTRA;
    if (has_data)
        flags |= RK_HFL_DATA;

    /* Header data: from the type field to the end of the extra area. */
    rk_put_vint(&h, type);
    rk_put_vint(&h, flags);
    if (extra_len)
        rk_put_vint(&h, extra_len);
    if (has_data)
        rk_put_vint(&h, data_size);
    rk_put_bytes(&h, body->data, body->len);
    if (extra_len)
        rk_put_bytes(&h, extra->data, extra_len);

    /* Block: CRC32, size, header data. The CRC covers size and data. */
    rk_put_u32(&full, 0);
    rk_put_vint(&full, h.len);
    rk_put_bytes(&full, h.data, h.len);

    if (h.err || full.err || body->err || (extra && extra->err)) {
        st = RK_E_NOMEM;
    } else if (h.len > MAX_HEADER_SIZE) {
        st = RK_E_ARG;
    } else {
        rk_store_le32(full.data, rk_crc32(0, full.data + 4, full.len - 4));
        if (fwrite(full.data, 1, full.len, fp) != full.len)
            st = RK_E_IO;
    }
    rk_out_free(&h);
    rk_out_free(&full);
    return st;
}

rk_status rk_writer_open(rk_writer *w, FILE *fp, rk_hash hash)
{
    rk_out body = { 0 };
    rk_status st;

    w->fp = fp;
    w->hash = hash;
#ifdef _WIN32
    w->host_os = RK_HOST_WINDOWS;
#else
    w->host_os = RK_HOST_UNIX;
#endif
    if (fwrite(sig5, 1, sizeof sig5, fp) != sizeof sig5)
        return RK_E_IO;
    rk_put_vint(&body, 0);  /* archive flags */
    st = write_block(fp, RK_HEAD_MAIN, 0, 0, 0, &body, NULL);
    rk_out_free(&body);
    return st;
}

/*
 * Build the type-specific fields and the extra area of a file header.
 *   w     - the writer (hash choice).
 *   e     - the entry.
 *   body  - receives the fields.
 *   extra - receives the extra area.
 */
static void build_file_header(const rk_writer *w, const rk_entry *e,
                              rk_out *body, rk_out *extra)
{
    size_t name_len = strlen(e->name);

    rk_put_vint(body, e->file_flags);
    rk_put_vint(body, e->unpacked_size);
    rk_put_vint(body, e->attributes);
    if (e->file_flags & RK_FFL_UTIME)
        rk_put_u32(body, e->mtime);
    if (e->file_flags & RK_FFL_CRC32)
        rk_put_u32(body, e->data_crc);
    rk_put_vint(body, e->comp_info);
    rk_put_vint(body, e->host_os);
    rk_put_vint(body, name_len);
    rk_put_bytes(body, e->name, name_len);

    if (e->has_blake2 && w->hash == RK_HASH_BLAKE2) {
        rk_put_vint(extra, 1 + 1 + 32);  /* type, hash type, digest */
        rk_put_vint(extra, RK_FHEXTRA_HASH);
        rk_put_vint(extra, 0);           /* BLAKE2sp */
        rk_put_bytes(extra, e->blake2, 32);
    }
}

/*
 * Write a file header from the entry.
 *   w        - the writer.
 *   e        - the entry.
 *   has_data - nonzero for files.
 */
static rk_status write_file_header(const rk_writer *w, const rk_entry *e,
                                   int has_data)
{
    rk_out body = { 0 }, extra = { 0 };
    rk_status st;
    build_file_header(w, e, &body, &extra);
    st = write_block(w->fp, RK_HEAD_FILE, 0, has_data, e->packed_size,
                     &body, &extra);
    rk_out_free(&body);
    rk_out_free(&extra);
    return st;
}

/* State for writing one data area and computing the checksums. */
typedef struct pack_ctx {
    FILE        *fp;
    rk_source_fn source;
    void        *source_ctx;
    uint32_t     crc;
    int          use_blake2;
    rk_blake2sp  b2;
} pack_ctx;

/* Read from the caller's source and update the checksums. */
static long pack_source(void *ctx, void *buf, size_t len)
{
    pack_ctx *p = (pack_ctx *)ctx;
    long got = p->source(p->source_ctx, buf, len);
    if (got > 0) {
        p->crc = rk_crc32(p->crc, buf, (size_t)got);
        if (p->use_blake2)
            rk_blake2sp_update(&p->b2, buf, (size_t)got);
    }
    return got;
}

/* Write packed bytes to the archive. */
static int pack_write(void *ctx, const void *data, size_t len)
{
    pack_ctx *p = (pack_ctx *)ctx;
    return fwrite(data, 1, len, p->fp) == len ? 0 : -1;
}

rk_status rk_writer_add(rk_writer *w, rk_entry *e,
                        rk_source_fn source, void *ctx)
{
    const rk_codec *codec = &rk_codec_store;
    int is_dir = (e->file_flags & RK_FFL_DIR) != 0;
    long long head_pos, end_pos;
    pack_ctx *p;
    rk_status st;

    if (strlen(e->name) == 0 || (!is_dir && !source))
        return RK_E_ARG;

    e->head_type = RK_HEAD_FILE;
    e->host_os = (uint64_t)w->host_os;
    e->comp_info = 0;  /* version 0, method 0 (store) */
    e->file_flags &= RK_FFL_DIR | RK_FFL_UTIME;

    if (is_dir) {
        e->unpacked_size = 0;
        e->packed_size = 0;
        e->has_blake2 = 0;
        return write_file_header(w, e, 1);  /* empty data area: see docs/format-sources.md */
    }

    /*
     * The checksums are known only after the data is read. Write the
     * header with zero checksums, write the data, then write the header
     * again. Both copies have the same length, because the sizes are
     * known now and the checksum fields have a fixed size.
     */
    if (w->hash == RK_HASH_BLAKE2) {
        e->has_blake2 = 1;
        memset(e->blake2, 0, 32);
    } else {
        e->file_flags |= RK_FFL_CRC32;
        e->data_crc = 0;
    }
    e->packed_size = e->unpacked_size;

    head_pos = rk_ftell(w->fp);
    st = write_file_header(w, e, 1);
    if (st != RK_OK)
        return st;

    p = (pack_ctx *)calloc(1, sizeof *p);
    if (!p)
        return RK_E_NOMEM;
    p->fp = w->fp;
    p->source = source;
    p->source_ctx = ctx;
    p->use_blake2 = e->has_blake2;
    if (p->use_blake2)
        rk_blake2sp_init(&p->b2);

    st = codec->pack(pack_source, p, e->unpacked_size, pack_write, p,
                     &e->packed_size);
    if (st == RK_OK) {
        e->data_crc = p->crc;
        if (p->use_blake2)
            rk_blake2sp_final(&p->b2, e->blake2);
        end_pos = rk_ftell(w->fp);
        if (head_pos < 0 || end_pos < 0 ||
            rk_fseek(w->fp, head_pos, SEEK_SET))
            st = RK_E_IO;
        else
            st = write_file_header(w, e, 1);
        if (st == RK_OK && rk_fseek(w->fp, end_pos, SEEK_SET))
            st = RK_E_IO;
    }
    free(p);
    return st;
}

rk_status rk_writer_close(rk_writer *w)
{
    rk_out body = { 0 };
    rk_status st;
    rk_put_vint(&body, 0);  /* end of archive flags */
    st = write_block(w->fp, RK_HEAD_END, 0, 0, 0, &body, NULL);
    rk_out_free(&body);
    if (st == RK_OK && fflush(w->fp))
        st = RK_E_IO;
    return st;
}
