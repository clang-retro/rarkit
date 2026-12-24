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

/* Store codec: the data area is the unpacked data. */
static rk_status store_unpack(rk_read_fn in, void *in_ctx, uint64_t packed,
                              uint64_t unpacked, rk_sink_fn out, void *out_ctx)
{
    if (packed != unpacked)
        return RK_E_FORMAT;
    return copy_exact(in, in_ctx, packed, (rk_write_fn)out, out_ctx);
}

/* Store codec: copy the source to the archive without change. */
static rk_status store_pack(rk_source_fn in, void *in_ctx, uint64_t unpacked,
                            rk_write_fn out, void *out_ctx, uint64_t *packed)
{
    rk_status st = copy_exact((rk_read_fn)in, in_ctx, unpacked, out, out_ctx);
    if (st == RK_OK) {
        /* The source must end where the size says. */
        unsigned char extra;
        long more = in(in_ctx, &extra, 1);
        if (more != 0)
            st = more < 0 ? RK_E_IO : RK_E_FORMAT;
    }
    *packed = unpacked;
    return st;
}

const rk_codec rk_codec_store = {
    "store", 0, 0, store_unpack, store_pack
};

static const rk_codec *const codec_table[] = {
    &rk_codec_store
};

const rk_codec *rk_codec_find(uint64_t comp_info)
{
    unsigned method = RK_COMP_METHOD(comp_info);
    unsigned version = RK_COMP_VERSION(comp_info);
    size_t i;

    /* Stored data does not depend on the algorithm version. */
    if (method == 0)
        return &rk_codec_store;
    for (i = 0; i < sizeof codec_table / sizeof codec_table[0]; i++)
        if (codec_table[i]->method == method &&
            codec_table[i]->version == version)
            return codec_table[i];
    return NULL;
}
