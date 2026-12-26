/*
 * rarkit - codec table and the store codec.
 *
 * SPDX-License-Identifier: MIT
 */
#include "codec.h"

#include <stdlib.h>

#define RK_COPY_BUF 16384  /* small enough for 16-bit targets */

/*
 * Copy bytes from a reader to a writer.
 *   in, in_ctx   - the source.
 *   size         - the exact number of bytes to copy.
 *   out, out_ctx - the destination. out can be NULL to drop the bytes.
 * Returns RK_OK, RK_E_IO, or RK_E_FORMAT if the source ends early.
 */
static rk_status copy_exact(rk_read_fn in, void *in_ctx, uint64_t size,
                            rk_write_fn out, void *out_ctx)
{
    unsigned char *buf = (unsigned char *)malloc(RK_COPY_BUF);
    rk_status st = RK_OK;

    if (!buf)
        return RK_E_NOMEM;
    while (size > 0 && st == RK_OK) {
        size_t want = size > RK_COPY_BUF ? RK_COPY_BUF : (size_t)size;
        long got = in(in_ctx, buf, want);
        if (got < 0)
            st = RK_E_IO;
        else if (got == 0)
            st = RK_E_FORMAT;   /* the source ended early */
        else if (out && out(out_ctx, buf, (size_t)got))
            st = RK_E_IO;
        else
            size -= (uint64_t)got;
    }
    free(buf);
    return st;
}

/* Store codec: accept entries with method 0 in each format. */
static int store_accepts(const rk_entry *e)
{
    return e->method == 0;
}

/*
 * Store codec: the data area is the unpacked data. Encrypted data is
 * padded to 16 bytes, so only the unpacked size is copied.
 */
static rk_status store_unpack(const rk_unpack_args *a)
{
    const rk_entry *e = a->entry;
    uint64_t n = e->size_unknown ? e->packed_size : e->unpacked_size;
    /* The data area holds the file, and AES padding when encrypted. The
       data of a split file is in more than one volume. */
    if (!e->size_unknown && !e->split &&
        (e->encrypted ? e->packed_size < n : e->packed_size != n))
        return RK_E_FORMAT;
    return copy_exact(a->in, a->in_ctx, n, (rk_write_fn)a->out, a->out_ctx);
}

/* Store codec: copy the source to the archive without change. */
static rk_status store_pack(rk_pack_args *a)
{
    rk_status st = copy_exact((rk_read_fn)a->in, a->in_ctx, a->unpacked,
                              a->out, a->out_ctx);
    if (st == RK_OK)
        st = rk_source_at_end(a->in, a->in_ctx);
    a->packed = a->unpacked;
    return st;
}

rk_status rk_source_at_end(rk_source_fn in, void *in_ctx)
{
    unsigned char extra;
    long more = in(in_ctx, &extra, 1);
    if (more == 0)
        return RK_OK;
    return more < 0 ? RK_E_IO : RK_E_FORMAT;
}

const rk_codec rk_codec_store = {
    "store", store_accepts, store_unpack, NULL, store_pack, NULL
};

static const rk_codec *const codec_table[] = {
    &rk_codec_store,
    &rk_codec_rar5,
    &rk_codec_rar3,
    &rk_codec_rar2,
    &rk_codec_rar15
};

const rk_codec *rk_codec_find(const rk_entry *e)
{
    size_t i;
    for (i = 0; i < sizeof codec_table / sizeof codec_table[0]; i++)
        if (codec_table[i]->accepts(e))
            return codec_table[i];
    return NULL;
}
