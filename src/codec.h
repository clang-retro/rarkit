/*
 * rarkit - codec interface (internal).
 *
 * A codec turns the data area of an entry into unpacked bytes, and the
 * reverse. The archive code does not know how a codec works: it finds a
 * codec by the format, the method and the algorithm version of an entry.
 * New codecs are added to the table in codec.c.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_CODEC_H
#define RARKIT_CODEC_H

#include "rarkit/rarkit.h"

/* Gives packed bytes from the archive. Returns bytes read, 0 at end, -1 on error. */
typedef long (*rk_read_fn)(void *ctx, void *buf, size_t len);

/* Receives packed bytes for the archive. Returns 0 on success. */
typedef int (*rk_write_fn)(void *ctx, const void *data, size_t len);

typedef struct rk_codec {
    const char *name;
    rk_format   format;
    unsigned    method;    /* rk_entry.method */
    unsigned    version;   /* rk_entry.version */

    /*
     * Unpack one data area.
     *   in       - gives exactly packed_size bytes.
     *   packed   - the data area size.
     *   unpacked - the expected unpacked size.
     *   out      - receives the unpacked bytes.
     */
    rk_status (*unpack)(rk_read_fn in, void *in_ctx, uint64_t packed,
                        uint64_t unpacked, rk_sink_fn out, void *out_ctx);

    /*
     * Pack one data area. Returns the packed size in *packed.
     * NULL if the codec can only unpack.
     */
    rk_status (*pack)(rk_source_fn in, void *in_ctx, uint64_t unpacked,
                      rk_write_fn out, void *out_ctx, uint64_t *packed);
} rk_codec;

/*
 * Find the codec for an entry.
 * Returns NULL if no codec handles its format, method and version.
 */
const rk_codec *rk_codec_find(const rk_entry *e);

/* The store codec (method 0). */
extern const rk_codec rk_codec_store;

#endif
