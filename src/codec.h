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

/* Arguments of one pack call. */
typedef struct rk_pack_args {
    rk_source_fn in;           /* gives exactly unpacked bytes */
    void        *in_ctx;
    uint64_t     unpacked;     /* the number of bytes to pack */
    rk_write_fn  out;          /* receives the packed bytes */
    void        *out_ctx;
    int          level;        /* 1 (fastest) to 5 (smallest) */
    unsigned     dict_log;     /* dictionary size code of the format */
    void       **state;        /* encoder state kept by the writer for
                                  solid archives, or NULL */
    int          solid;        /* continue the dictionary in *state */
    uint64_t     packed;       /* out: the number of packed bytes */
} rk_pack_args;

typedef struct rk_codec {
    const char *name;

    /* Return nonzero if this codec can unpack the entry. */
    int (*accepts)(const rk_entry *e);

    /* Unpack one data area. */
    rk_status (*unpack)(const rk_unpack_args *a);

    /* Free a state that unpack stored in *a->state. NULL if none. */
    void (*free_state)(void *state);

    /*
     * Pack one data area. Sets a->packed.
     * NULL if the codec can only unpack.
     */
    rk_status (*pack)(rk_pack_args *a);

    /* Free a state that pack stored in *a->state. NULL if none. */
    void (*free_pack_state)(void *state);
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

/*
 * Check that a source has no more bytes. Packers call it after they
 * read the full size.
 * Returns RK_OK, RK_E_IO, or RK_E_FORMAT if more bytes come.
 */
rk_status rk_source_at_end(rk_source_fn in, void *in_ctx);

/*
 * Pack with the RAR 5.0 algorithm, version 0 (pack_rar5.c).
 * Returns RK_OK, RK_E_NOMEM, RK_E_IO, or RK_E_FORMAT if the source gives
 * a different number of bytes than a->unpacked.
 */
rk_status rk_rar5_pack(rk_pack_args *a);

/* Free a RAR 5.0 encoder state that rk_rar5_pack kept. */
void rk_rar5_pack_free(void *state);

/* Largest dictionary of the RAR 5.0 encoder: 128 KB << 5 = 4 MB. */
#define RK_RAR5_MAX_DICT_LOG 5u

/*
 * Return the smallest dictionary size code (dictionary = 128 KB << code)
 * that holds a file of the given size, but not more than max_log.
 */
unsigned rk_rar5_dict_log(uint64_t size, unsigned max_log);

/*
 * Pack with the RAR 2.9 LZ algorithm, unpack version 29 (pack_rar3.c).
 * The dictionary is 64 KB << a->dict_log. Returns as rk_rar5_pack.
 */
rk_status rk_rar3_pack(rk_pack_args *a);

/* Free a RAR 2.9 encoder state that rk_rar3_pack kept. */
void rk_rar3_pack_free(void *state);

/* Largest dictionary of the RAR 2.9 encoder: 64 KB << 6 = 4 MB. */
#define RK_RAR3_MAX_DICT_LOG 6u

/*
 * Return the smallest dictionary size code (dictionary = 64 KB << code)
 * that is larger than a file of the given size, but not more than
 * 64 KB << max_log.
 */
unsigned rk_rar3_dict_log(uint64_t size, unsigned max_log);

/*
 * Pack with the RAR 2.0 LZ algorithm, unpack version 20 (pack_rar2.c).
 * The dictionary is 64 KB << a->dict_log. Returns as rk_rar5_pack.
 */
rk_status rk_rar2_pack(rk_pack_args *a);

/* Free a RAR 2.0 encoder state that rk_rar2_pack kept. */
void rk_rar2_pack_free(void *state);

/* Largest dictionary of the RAR 2.0 encoder: 64 KB << 4 = 1 MB. */
#define RK_RAR2_MAX_DICT_LOG 4u

/*
 * Pack with the RAR 1.5 algorithm, unpack version 15 (pack_rar15.c).
 * The dictionary is always 64 KB. Returns as rk_rar5_pack.
 */
rk_status rk_rar15_pack(rk_pack_args *a);

/* Free a RAR 1.5 encoder state that rk_rar15_pack kept. */
void rk_rar15_pack_free(void *state);

#endif
