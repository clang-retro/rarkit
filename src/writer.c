/*
 * rarkit - archive writer: the parts that are the same for each format.
 *
 * The writer stores file data, or compresses it with the RAR 5.0 codec
 * (RAR 5.0 archives) or the RAR 2.9 codec (RAR 4.x archives).
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rarkit.h"
#include "rarkit/checksum.h"

#include "codec.h"
#include "rarkit/rar5.h"
#include "fileio.h"
#include "format.h"
#include "rarcrypt.h"

#include <stdlib.h>
#include <string.h>

rk_status rk_writer_open(rk_writer *w, FILE *fp, rk_format format,
                         rk_hash hash)
{
    memset(w, 0, sizeof *w);
    w->fp = fp;
    w->format = format;
    w->hash = hash;
    w->start = rk_ftell(fp);
    if (format == RK_FORMAT_RAR5)
        w->ops = &rk_rar5_ops;
    else if (format == RK_FORMAT_RAR4)
        w->ops = &rk_rar4_ops;
    else
        return RK_E_ARG;
    return w->ops->write_main(w);
}

rk_status rk_writer_set_level(rk_writer *w, int level)
{
    if (level < 0 || level > 5)
        return RK_E_ARG;
    w->level = level;
    return RK_OK;
}

rk_status rk_writer_set_solid(rk_writer *w, int solid)
{
    if (w->count > 0)
        return RK_E_ARG;
    /* The archive flags are in the main header: write it again. */
    w->solid = solid != 0;
    if (w->start < 0 || rk_fseek(w->fp, w->start, SEEK_SET))
        return RK_E_IO;
    return w->ops->write_main(w);
}

rk_status rk_writer_set_password(rk_writer *w, const char *password,
                                 int headers)
{
    size_t n = password ? strlen(password) : 0;
    rk_crypt *c = &w->crypt;
    rk_keys k;
    rk_status st;

    if (w->count > 0 || n == 0 || n > 4 * 127 || w->password)
        return RK_E_ARG;
    w->password = (char *)malloc(n + 1);
    w->keys = (rk_keycache *)calloc(1, sizeof *w->keys);
    if (!w->password || !w->keys)
        return RK_E_NOMEM;
    memcpy(w->password, password, n + 1);

    /* One salt for the archive, so that the slow keys are made once. */
    memset(c, 0, sizeof *c);
    c->method = w->format == RK_FORMAT_RAR5 ? RK_CRYPT_AES256 : RK_CRYPT_AES128;
    c->kdf_count = w->format == RK_FORMAT_RAR5 ? RK_RAR5_KDF_DEFAULT : 0;
    if (rk_random(c->salt, c->method == RK_CRYPT_AES256 ? 16 : RK_RAR3_SALT_LEN))
        return RK_E_IO;
    st = rk_crypt_keys(w->keys, password, c->method, c->kdf_count, c->salt, &k);
    if (st != RK_OK)
        return st;
    if (c->method == RK_CRYPT_AES256) {
        rk_rar5_check_value(&k, c->check);
        c->has_check = 1;
        c->tweak = 1;
    }

    /* The main header changes for encrypted headers: write it again. */
    w->encrypt_headers = headers != 0;
    if (headers) {
        w->head_cbc = (rk_cbc *)calloc(1, sizeof *w->head_cbc);
        if (!w->head_cbc)
            return RK_E_NOMEM;
        rk_cbc_init(w->head_cbc, c, &k);
    }
    memset(&k, 0, sizeof k);
    if (w->start < 0 || rk_fseek(w->fp, w->start, SEEK_SET))
        return RK_E_IO;
    return w->ops->write_main(w);
}

#define ENC_BUF 65536   /* packed bytes encrypted at a time */

/* Return the codec that compresses the files of the archive. */
static const rk_codec *pack_codec(const rk_writer *w)
{
    return w->format == RK_FORMAT_RAR5 ? &rk_codec_rar5 : &rk_codec_rar3;
}

/* State for writing one data area and computing the checksums. */
typedef struct pack_ctx {
    FILE        *fp;
    rk_cbc      *cbc;       /* set for encrypted data */
    uint8_t      ebuf[ENC_BUF];  /* packed bytes not yet encrypted */
    size_t       elen;
    uint64_t     written;   /* bytes written to the archive */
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

/* Encrypt the whole blocks in the buffer and write them. */
static int pack_flush(pack_ctx *p)
{
    size_t n = p->elen & ~(size_t)15;
    rk_aes_cbc_encrypt(&p->cbc->aes, p->cbc->iv, p->ebuf, n);
    if (rk_write_all(p->fp, p->ebuf, n) != RK_OK)
        return -1;
    memmove(p->ebuf, p->ebuf + n, p->elen - n);
    p->elen -= n;
    p->written += n;
    return 0;
}

/* Write packed bytes to the archive, encrypted if a key is set. */
static int pack_write(void *ctx, const void *data, size_t len)
{
    pack_ctx *p = (pack_ctx *)ctx;
    const uint8_t *d = (const uint8_t *)data;
    if (!p->cbc) {
        p->written += len;
        return rk_write_all(p->fp, data, len) == RK_OK ? 0 : -1;
    }
    while (len > 0) {
        size_t take = ENC_BUF - p->elen < len ? ENC_BUF - p->elen : len;
        memcpy(p->ebuf + p->elen, d, take);
        p->elen += take;
        d += take;
        len -= take;
        if (p->elen == ENC_BUF && pack_flush(p))
            return -1;
    }
    return 0;
}

/* Pad the encrypted data with zeros to a whole block, and write it. */
static int pack_finish(pack_ctx *p)
{
    size_t pad;
    if (!p->cbc || p->elen == 0)
        return 0;
    pad = (16 - p->elen % 16) % 16;
    memset(p->ebuf + p->elen, 0, pad);
    p->elen += pad;
    return pack_flush(p);
}

/*
 * Copy the data of one file and compute its checksums.
 *   w      - the writer.
 *   e      - the entry. Receives data_crc and blake2.
 *   source - the file data.
 *   ctx    - passed to source.
 */
static rk_status copy_data(rk_writer *w, rk_entry *e,
                           rk_source_fn source, void *ctx)
{
    pack_ctx *p = (pack_ctx *)calloc(1, sizeof *p);
    const rk_codec *codec = e->method ? pack_codec(w) : &rk_codec_store;
    rk_pack_args args;
    rk_keys k;
    rk_cbc cbc;
    rk_status st;

    if (!p)
        return RK_E_NOMEM;
    if (e->encrypted) {
        st = rk_crypt_keys(w->keys, w->password, e->crypt.method,
                           e->crypt.kdf_count, e->crypt.salt, &k);
        if (st != RK_OK) {
            free(p);
            return st;
        }
        rk_cbc_init(&cbc, &e->crypt, &k);
        p->cbc = &cbc;
    }
    p->fp = w->fp;
    p->source = source;
    p->source_ctx = ctx;
    p->use_blake2 = e->has_blake2;
    if (p->use_blake2)
        rk_blake2sp_init(&p->b2);

    memset(&args, 0, sizeof args);
    args.in = pack_source;
    args.in_ctx = p;
    args.unpacked = e->unpacked_size;
    args.out = pack_write;
    args.out_ctx = p;
    args.level = (int)e->method;
    args.dict_log = (unsigned)RK_COMP_DICTLOG(e->priv);
    if (w->solid) {
        args.state = &w->pack_state;
        args.solid = e->solid;
    }
    st = codec->pack(&args);
    if (st == RK_OK && pack_finish(p))
        st = RK_E_IO;
    e->packed_size = p->written;
    if (st == RK_OK) {
        /* RAR 5.0 changes the checksums of encrypted files with the key. */
        int tweak = e->encrypted && e->crypt.tweak;
        e->data_crc = tweak ? rk_rar5_tweak_crc(&k, p->crc) : p->crc;
        if (p->use_blake2) {
            rk_blake2sp_final(&p->b2, e->blake2);
            if (tweak)
                rk_rar5_tweak_hash(&k, e->blake2, e->blake2);
        }
    }
    memset(&k, 0, sizeof k);
    free(p);
    return st;
}

rk_status rk_writer_add(rk_writer *w, rk_entry *e,
                        rk_source_fn source, void *ctx)
{
    long long head_pos, end_pos;
    rk_status st;

    if (e->name[0] == 0 || (!e->is_dir && !source))
        return RK_E_ARG;

    e->format = w->format;
    e->method = 0;
    e->priv = 0;
    e->solid = 0;
    e->version = 0;
    e->encrypted = 0;
    e->split = 0;
    e->redir_type = 0;
    e->has_blake2 = !e->is_dir && w->hash == RK_HASH_BLAKE2;
    e->has_crc = !e->is_dir && !e->has_blake2;
    e->data_crc = 0;
    memset(e->blake2, 0, sizeof e->blake2);
    memset(&e->crypt, 0, sizeof e->crypt);
    if (e->is_dir)
        e->unpacked_size = 0;
    e->packed_size = e->unpacked_size;

    /* Encrypted files: AES blocks of 16 bytes, and a new IV for each. */
    if (w->password && !e->is_dir) {
        e->encrypted = 1;
        e->crypt = w->crypt;
        if (e->crypt.method == RK_CRYPT_AES256 && rk_random(e->crypt.iv, 16))
            return RK_E_IO;
        e->packed_size = (e->unpacked_size + 15) & ~(uint64_t)15;
    }

    /*
     * Compressed files: method = level, and the smallest dictionary that
     * holds the file. Empty files and directories are stored, but not in
     * a solid archive: there an entry without the method and the solid
     * flag breaks the solid chain for 7-Zip (see docs/format-sources.md).
     * A RAR 4.x directory header has no room for a method, because the
     * dictionary bits mark it as a directory.
     */
    if (w->level > 0 && (w->solid || (!e->is_dir && e->unpacked_size > 0)) &&
        !(e->is_dir && w->format == RK_FORMAT_RAR4)) {
        /*
         * In a solid archive all files use the largest dictionary, and
         * each file after the first continues it. priv has the layout of
         * the RAR 5.0 compression information for both formats; the RAR
         * 4.x code reads the method, solid flag and dictionary from it.
         */
        unsigned log;
        if (w->format == RK_FORMAT_RAR5)
            log = w->solid ? RK_RAR5_MAX_DICT_LOG
                           : rk_rar5_dict_log(e->unpacked_size,
                                              RK_RAR5_MAX_DICT_LOG);
        else
            log = w->solid ? RK_RAR3_MAX_DICT_LOG
                           : rk_rar3_dict_log(e->unpacked_size);
        e->method = (unsigned)w->level;
        e->solid = w->solid && w->solid_started;
        e->priv = ((uint64_t)e->method << 7) | ((uint64_t)e->solid << 6) |
                  ((uint64_t)log << 10);
        e->packed_size = 0;
        if (w->solid && !e->is_dir)
            w->solid_started = 1;
    } else if (e->is_dir && w->solid) {
        /* A RAR 4.x directory: stored, but with the solid flag. */
        e->solid = w->solid_started;
    }
    w->count++;

    head_pos = rk_ftell(w->fp);
    st = w->ops->write_entry(w, e);
    if (st != RK_OK || e->is_dir)
        return st;

    /*
     * The checksums are known only after the data is read. The header
     * above has zero checksums. Copy the data, then write the header
     * again. Both copies have the same length (see format.h).
     */
    st = copy_data(w, e, source, ctx);
    if (st != RK_OK)
        return st;
    end_pos = rk_ftell(w->fp);
    if (head_pos < 0 || end_pos < 0 || rk_fseek(w->fp, head_pos, SEEK_SET))
        return RK_E_IO;
    st = w->ops->write_entry(w, e);
    if (st == RK_OK && rk_fseek(w->fp, end_pos, SEEK_SET))
        st = RK_E_IO;
    return st;
}

rk_status rk_writer_close(rk_writer *w)
{
    rk_status st;

    pack_codec(w)->free_pack_state(w->pack_state);
    w->pack_state = NULL;

    /* The end header is encrypted too, so wipe the keys after it. */
    st = w->ops->write_end(w);
    if (st == RK_OK && fflush(w->fp))
        st = RK_E_IO;
    if (w->password) {
        memset(w->password, 0, strlen(w->password));
        free(w->password);
        w->password = NULL;
    }
    if (w->keys)
        memset(w->keys, 0, sizeof *w->keys);
    free(w->keys);
    free(w->head_cbc);
    w->keys = NULL;
    w->head_cbc = NULL;
    return st;
}
