/*
 * rarkit - codec interface (internal).
 *
 * A codec turns the data area of an entry into unpacked bytes, and the
 * reverse. The archive code does not know how a codec works: it asks
 * each codec in the table in codec.c if it accepts the entry.
 *
 * A codec can keep state from one entry to the next. Solid archives need
 * this, because each file continues the dictionary of the file before it.
 * The reader keeps one state pointer and gives it to each unpack call.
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

/* Arguments of one unpack call. */
typedef struct rk_unpack_args {
    const rk_entry *entry;     /* the entry to unpack */
    rk_read_fn      in;        /* gives exactly entry->packed_size bytes */
    void           *in_ctx;
    rk_sink_fn      out;       /* receives the unpacked bytes */
    void           *out_ctx;
    void          **state;     /* codec state kept by the reader, or NULL */
    int             solid_archive; /* later entries can continue this one */
} rk_unpack_args;

typedef struct rk_codec {
    const char *name;

    /* Return nonzero if this codec can unpack the entry. */
    int (*accepts)(const rk_entry *e);

    /* Unpack one data area. */
    rk_status (*unpack)(const rk_unpack_args *a);

    /* Free a state that unpack stored in *a->state. NULL if none. */
    void (*free_state)(void *state);

    /*
     * Pack one data area. Returns the packed size in *packed.
     * NULL if the codec can only unpack.
     */
    rk_status (*pack)(rk_source_fn in, void *in_ctx, uint64_t unpacked,
                      rk_write_fn out, void *out_ctx, uint64_t *packed);
} rk_codec;

/*
 * Find the codec for an entry.
 * Returns NULL if no codec accepts it.
 */
const rk_codec *rk_codec_find(const rk_entry *e);

/* The codecs. */
extern const rk_codec rk_codec_store;
extern const rk_codec rk_codec_rar5;
extern const rk_codec rk_codec_rar3;
extern const rk_codec rk_codec_rar2;
extern const rk_codec rk_codec_rar15;

#endif
