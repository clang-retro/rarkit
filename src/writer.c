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
#include "rarkit/rar4.h"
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
    else if (format == RK_FORMAT_RAR4) {
        w->ops = &rk_rar4_ops;
        w->version = RK4_UNP_VER_LZ29;
    } else {
        return RK_E_ARG;
    }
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

rk_status rk_writer_set_version(rk_writer *w, unsigned version)
{
    if (w->format != RK_FORMAT_RAR4 || w->count > 0 ||
        (version != RK4_UNP_VER_LZ29 && version != RK4_UNP_VER_LZ20 &&
         version != RK4_UNP_VER_LZ15))
        return RK_E_ARG;
    if (w->password)
        return RK_E_ARG;   /* the cipher follows the version: set it first */
    w->version = version;
    return RK_OK;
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
    /* Before RAR 2.9, the cipher follows the unpack version. These
       ciphers cannot encrypt headers. */
    if (w->format == RK_FORMAT_RAR4 && w->version != RK4_UNP_VER_LZ29 &&
        (headers || w->version == RK4_UNP_VER_LZ20))
        return RK_E_UNSUPPORTED;
    w->password = (char *)malloc(n + 1);
    w->keys = (rk_keycache *)calloc(1, sizeof *w->keys);
    if (!w->password || !w->keys)
        return RK_E_NOMEM;
    memcpy(w->password, password, n + 1);

    /* One salt for the archive, so that the slow keys are made once. */
    memset(c, 0, sizeof *c);
    c->method = w->format == RK_FORMAT_RAR5 ? RK_CRYPT_AES256 : RK_CRYPT_AES128;
    if (w->format == RK_FORMAT_RAR4 && w->version == RK4_UNP_VER_LZ15) {
        c->method = RK_CRYPT_RAR15;   /* no salt and no keys to make */
        return RK_OK;
    }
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

/* How the writer makes the next volumes. */
struct rk_wvolumes {
    uint64_t      size;     /* the largest volume size */
    rk_wvolume_fn fn;
    void         *ctx;
    FILE         *first;    /* the caller's stream: not closed here */
    long long     start;    /* position of the current volume's start */
};

/*
 * Room for the end header of a volume: the RAR 4.x end block with the
 * volume number (9 bytes) or the RAR 5.0 end header (8 bytes), with
 * the salt or IV and the padding of encrypted headers.
 */
#define END_ROOM 48

rk_status rk_writer_set_volumes(rk_writer *w, uint64_t size,
                                rk_wvolume_fn fn, void *ctx)
{
    if (w->count > 0 || size < RK_VOLUME_MIN || !fn)
        return RK_E_ARG;
    /* No part checksum for this case: see rar5_write_entry. */
    if (w->password && w->hash == RK_HASH_BLAKE2)
        return RK_E_UNSUPPORTED;
    if (!w->vols) {
        w->vols = (struct rk_wvolumes *)calloc(1, sizeof *w->vols);
        if (!w->vols)
            return RK_E_NOMEM;
    }
    w->vols->size = size;
    w->vols->fn = fn;
    w->vols->ctx = ctx;
    w->vols->first = w->fp;
    w->vols->start = w->start;
    /* The archive flags are in the main header: write it again. */
    if (w->start < 0 || rk_fseek(w->fp, w->start, SEEK_SET))
        return RK_E_IO;
    return w->ops->write_main(w);
}

int rk_writer_new_naming(const rk_writer *w)
{
    return w->format == RK_FORMAT_RAR5;
}

/*
 * Return the bytes that the current volume can still take before its
 * end header, or a very large value for an archive of one file.
 */
static uint64_t volume_room(rk_writer *w)
{
    long long pos;
    uint64_t used;
    if (!w->vols)
        return (uint64_t)-1;
    pos = rk_ftell(w->fp);
    if (pos < 0)
        return 0;
    used = (uint64_t)(pos - w->vols->start) + END_ROOM;
    return used >= w->vols->size ? 0 : w->vols->size - used;
}

/*
 * End the current volume and start the next one: write the end header
 * (more volumes follow), open the next volume and write its signature
 * and main header.
 * Returns RK_OK, RK_E_IO if the volume cannot be opened or written.
 */
static rk_status next_volume(rk_writer *w)
{
    FILE *fp;
    rk_status st = w->ops->write_end(w);
    if (st == RK_OK && fflush(w->fp))
        st = RK_E_IO;
    if (st != RK_OK)
        return st;
    fp = w->vols->fn(w->vols->ctx, w->vol_index + 1);
    if (!fp)
        return RK_E_IO;
    if (w->fp != w->vols->first)
        fclose(w->fp);
    w->fp = fp;
    w->vol_index++;
    w->vols->start = rk_ftell(fp);
    if (w->vols->start < 0)
        return RK_E_IO;
    return w->ops->write_main(w);
}

#define ENC_BUF 65536   /* packed bytes encrypted at a time */

/* Return the codec that compresses the files of the archive. */
static const rk_codec *pack_codec(const rk_writer *w)
{
    if (w->format == RK_FORMAT_RAR5)
        return &rk_codec_rar5;
    if (w->version == RK4_UNP_VER_LZ15)
        return &rk_codec_rar15;
    return w->version == RK4_UNP_VER_LZ20 ? &rk_codec_rar2 : &rk_codec_rar3;
}

/* State for writing one data area and computing the checksums. */
typedef struct pack_ctx {
    rk_writer   *w;
    rk_entry    *e;
    long long    head_pos;  /* position of the header of this part */
    uint64_t     part_size; /* data bytes in this part */
    uint32_t     part_crc;  /* CRC32 of the data in this part */
    rk_blake2sp  part_b2;   /* BLAKE2sp of the data in this part */
    rk_status    st;        /* error of a volume change */
    rk_cipher   *cipher;    /* set for encrypted data */
    uint8_t      ebuf[ENC_BUF];  /* packed bytes not yet encrypted */
    size_t       elen;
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

/*
 * Write the header of the current part again, with the part size and
 * checksums.
 *   p    - the data state. The stream stays at the end of the data.
 *   last - nonzero for the last part: it gets the file checksums, which
 *          the caller set in the entry.
 */
static rk_status rewrite_header(pack_ctx *p, int last)
{
    rk_writer *w = p->w;
    rk_entry *e = p->e;
    long long end_pos = rk_ftell(w->fp);
    rk_status st;

    e->packed_size = p->part_size;
    if (!last) {
        /*
         * A part that is not the last has the checksum of its packed
         * (and encrypted) data. With tweaked checksums (RAR 5.0
         * encryption) the format module leaves it out, because unrar
         * and 7-Zip check it in different ways (see
         * docs/format-sources.md).
         */
        e->data_crc = p->part_crc;
        if (e->has_blake2)
            rk_blake2sp_final(&p->part_b2, e->blake2);
    }
    if (end_pos < 0 || rk_fseek(w->fp, p->head_pos, SEEK_SET))
        return RK_E_IO;
    st = w->ops->write_entry(w, e);
    if (st == RK_OK && rk_fseek(w->fp, end_pos, SEEK_SET))
        st = RK_E_IO;
    return st;
}

/*
 * The volume is full in the middle of a file: end this part, and
 * start the next part in the next volume.
 */
static rk_status split_part(pack_ctx *p)
{
    rk_writer *w = p->w;
    rk_entry *e = p->e;
    rk_status st;

    e->split |= RK_SPLIT_AFTER;
    st = rewrite_header(p, 0);
    if (st == RK_OK)
        st = next_volume(w);
    if (st != RK_OK)
        return st;

    /* The next part: the same header, with zero size and checksums. */
    e->split = RK_SPLIT_BEFORE;
    e->data_crc = 0;
    memset(e->blake2, 0, sizeof e->blake2);
    p->head_pos = rk_ftell(w->fp);
    p->part_size = 0;
    p->part_crc = 0;
    if (e->has_blake2)
        rk_blake2sp_init(&p->part_b2);
    if (p->head_pos < 0)
        return RK_E_IO;
    st = w->ops->write_entry(w, e);
    if (st == RK_OK && volume_room(w) == 0)
        st = RK_E_ARG;   /* the volume is too small for the header */
    return st;
}

/*
 * Write data bytes to the archive. In a multivolume archive, continue
 * in the next volume when a volume is full.
 * Returns 0, or -1 with the error in p->st.
 */
static int out_write(pack_ctx *p, const uint8_t *data, size_t len)
{
    while (len > 0) {
        uint64_t room = volume_room(p->w);
        size_t take;
        /*
         * Each part of encrypted data holds whole cipher blocks. unrar
         * also reads parts of other sizes, but 7-Zip does not (see
         * docs/format-sources.md).
         */
        if (p->cipher)
            room -= room % p->cipher->block;
        take = room < len ? (size_t)room : len;
        if (take == 0) {
            p->st = split_part(p);
            if (p->st != RK_OK)
                return -1;
            continue;
        }
        if (rk_write_all(p->w->fp, data, take) != RK_OK) {
            p->st = RK_E_IO;
            return -1;
        }
        if (p->w->vols) {
            p->part_crc = rk_crc32(p->part_crc, data, take);
            if (p->e->has_blake2)
                rk_blake2sp_update(&p->part_b2, data, take);
        }
        p->part_size += take;
        data += take;
        len -= take;
    }
    return 0;
}

/* Encrypt the whole blocks in the buffer and write them. */
static int pack_flush(pack_ctx *p)
{
    size_t n = p->elen - p->elen % p->cipher->block;
    rk_cipher_encrypt(p->cipher, p->ebuf, n);
    if (out_write(p, p->ebuf, n))
        return -1;
    memmove(p->ebuf, p->ebuf + n, p->elen - n);
    p->elen -= n;
    return 0;
}

/* Write packed bytes to the archive, encrypted if a key is set. */
static int pack_write(void *ctx, const void *data, size_t len)
{
    pack_ctx *p = (pack_ctx *)ctx;
    const uint8_t *d = (const uint8_t *)data;
    if (!p->cipher)
        return out_write(p, d, len);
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
    if (!p->cipher || p->elen == 0)
        return 0;
    pad = (p->cipher->block - p->elen % p->cipher->block) % p->cipher->block;
    memset(p->ebuf + p->elen, 0, pad);
    p->elen += pad;
    return pack_flush(p);
}

/*
 * Copy the data of one file, compute its checksums, and write its
 * header again with them.
 *   w        - the writer.
 *   e        - the entry. Receives packed_size, data_crc and blake2.
 *   head_pos - the position of the header that has zero checksums.
 *   source   - the file data.
 *   ctx      - passed to source.
 */
static rk_status copy_data(rk_writer *w, rk_entry *e, long long head_pos,
                           rk_source_fn source, void *ctx)
{
    pack_ctx *p = (pack_ctx *)calloc(1, sizeof *p);
    const rk_codec *codec = e->method ? pack_codec(w) : &rk_codec_store;
    rk_pack_args args;
    rk_keys k;
    rk_cipher cipher;
    rk_status st;

    if (!p)
        return RK_E_NOMEM;
    memset(&k, 0, sizeof k);
    if (e->encrypted) {
        st = RK_OK;
        if (e->crypt.method == RK_CRYPT_AES256 ||
            e->crypt.method == RK_CRYPT_AES128)
            st = rk_crypt_keys(w->keys, w->password, e->crypt.method,
                               e->crypt.kdf_count, e->crypt.salt, &k);
        if (st == RK_OK)
            st = rk_cipher_init(&cipher, &e->crypt, &k, w->password);
        if (st != RK_OK) {
            free(p);
            return st;
        }
        p->cipher = &cipher;
    }
    p->w = w;
    p->e = e;
    p->head_pos = head_pos;
    p->st = RK_OK;
    if (e->has_blake2)
        rk_blake2sp_init(&p->part_b2);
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
    if (p->st != RK_OK)
        st = p->st;   /* the volume error, not the codec's write error */
    if (st == RK_OK) {
        /* RAR 5.0 changes the checksums of encrypted files with the key. */
        int tweak = e->encrypted && e->crypt.tweak;
        e->data_crc = tweak ? rk_rar5_tweak_crc(&k, p->crc) : p->crc;
        if (p->use_blake2) {
            rk_blake2sp_final(&p->b2, e->blake2);
            if (tweak)
                rk_rar5_tweak_hash(&k, e->blake2, e->blake2);
        }
        st = rewrite_header(p, 1);
    }
    memset(&k, 0, sizeof k);
    memset(&cipher, 0, sizeof cipher);
    free(p);
    return st;
}

rk_status rk_writer_add(rk_writer *w, rk_entry *e,
                        rk_source_fn source, void *ctx)
{
    long long head_pos;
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

    /* Encrypted files: AES blocks of 16 bytes, and a new IV for each.
       The RAR 1.5 cipher is a stream of bytes. */
    if (w->password && !e->is_dir) {
        e->encrypted = 1;
        e->crypt = w->crypt;
        if (e->crypt.method == RK_CRYPT_AES256 && rk_random(e->crypt.iv, 16))
            return RK_E_IO;
        if (e->crypt.method == RK_CRYPT_AES256 ||
            e->crypt.method == RK_CRYPT_AES128)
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
        else {
            /* RAR 1.5 has a 64 KB dictionary: code 0. */
            unsigned max = w->version == RK4_UNP_VER_LZ15 ? 0
                         : w->version == RK4_UNP_VER_LZ20
                         ? RK_RAR2_MAX_DICT_LOG : RK_RAR3_MAX_DICT_LOG;
            log = w->solid ? max : rk_rar3_dict_log(e->unpacked_size, max);
        }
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

    /*
     * A header is never split. Start a new volume if this one has no
     * room for the header and some data. The header size is not known
     * before it is written, so use a high estimate: fixed fields,
     * encryption records and padding, and the name in UTF-16.
     */
    if (w->vols && volume_room(w) < 256 + 2 * strlen(e->name)) {
        st = next_volume(w);
        if (st == RK_OK && volume_room(w) < 256 + 2 * strlen(e->name))
            st = RK_E_ARG;   /* the volume is too small for the header */
        if (st != RK_OK)
            return st;
    }

    head_pos = rk_ftell(w->fp);
    if (head_pos < 0)
        return RK_E_IO;
    st = w->ops->write_entry(w, e);
    if (st != RK_OK || e->is_dir)
        return st;

    /*
     * The checksums are known only after the data is read. The header
     * above has zero checksums. copy_data writes it again after the
     * data. Both copies have the same length (see format.h).
     */
    return copy_data(w, e, head_pos, source, ctx);
}

rk_status rk_writer_close(rk_writer *w)
{
    rk_status st;

    pack_codec(w)->free_pack_state(w->pack_state);
    w->pack_state = NULL;

    /* The end header is encrypted too, so wipe the keys after it. */
    w->vol_last = 1;
    st = w->ops ? w->ops->write_end(w) : RK_E_ARG;
    if (st == RK_OK && fflush(w->fp))
        st = RK_E_IO;
    if (w->vols) {
        if (w->fp != w->vols->first && fclose(w->fp))
            st = RK_E_IO;
        w->fp = w->vols->first;
        free(w->vols);
        w->vols = NULL;
    }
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
