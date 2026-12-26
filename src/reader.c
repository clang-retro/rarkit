/*
 * rarkit - archive reader: the parts that are the same for each format.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rarkit.h"
#include "rarkit/checksum.h"

#include "codec.h"
#include "fileio.h"
#include "format.h"
#include "rarcrypt.h"

#include <stdlib.h>
#include <string.h>

/* Search limit for the signature: the largest SFX module (technotes). */
#define MAX_SFX (1024L * 1024L)
#define DEC_BUF 65536   /* decrypted bytes read at a time */

/* The formats, in the order the signature search tests them. */
static const rk_format_ops *const formats[] = {
    &rk_rar5_ops, &rk_rar4_ops, &rk_rar13_ops
};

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
    case RK_E_PASSWORD:    return "password is missing or wrong, or the data is damaged";
    case RK_E_VOLUME:      return "the next volume is missing or not valid";
    }
    return "unknown error";
}

rk_status rk_write_all(FILE *fp, const void *data, size_t len)
{
    return fwrite(data, 1, len, fp) == len ? RK_OK : RK_E_IO;
}

/*
 * Return the format whose signature starts at p, or NULL.
 *   p     - the bytes.
 *   avail - the number of bytes at p.
 *   pos   - the file position of p.
 */
static const rk_format_ops *match_signature(const uint8_t *p, size_t avail,
                                            long long pos)
{
    size_t i;
    for (i = 0; i < sizeof formats / sizeof formats[0]; i++)
        if (avail >= formats[i]->sig_len &&
            (pos == 0 || !formats[i]->at_start_only) &&
            memcmp(p, formats[i]->sig, formats[i]->sig_len) == 0)
            return formats[i];
    return NULL;
}

/*
 * Find a signature in the first MAX_SFX bytes.
 *   r - the reader. On success, ops, format, sig_offset and next_block
 *       are set.
 * Returns RK_OK, RK_E_FORMAT if no signature is found, or RK_E_NOMEM.
 */
static rk_status find_signature(rk_reader *r)
{
    enum { CHUNK = 4096, KEEP = 7 };   /* KEEP: longest signature - 1 */
    uint8_t *buf = (uint8_t *)malloc(CHUNK + KEEP);
    size_t have = 0;
    long long base = 0;   /* archive position of buf[0] */
    rk_status st = RK_E_FORMAT;

    if (!buf)
        return RK_E_NOMEM;
    for (;;) {
        size_t got = fread(buf + have, 1, CHUNK, r->fp);
        size_t total = have + got, i;
        /*
         * Test each start position that has a full signature after it.
         * At the end of the file, also test the short tail.
         */
        size_t limit = got ? (total > KEEP ? total - KEEP : 0) : total;
        for (i = 0; i < limit; i++) {
            const rk_format_ops *f = match_signature(buf + i, total - i,
                                                     base + (long long)i);
            if (f) {
                r->ops = f;
                r->format = f->format;
                r->sig_offset = base + (long long)i;
                r->next_block = r->sig_offset + (long long)f->sig_len;
                st = RK_OK;
                goto done;
            }
        }
        if (got == 0 || base > MAX_SFX)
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

/* How the reader opens the next volumes. */
struct rk_volumes {
    rk_volume_fn fn;
    void        *ctx;
    FILE        *first;   /* the caller's stream: the reader does not close it */
};

rk_status rk_reader_set_volumes(rk_reader *r, rk_volume_fn fn, void *ctx)
{
    if (!r->vols) {
        r->vols = (struct rk_volumes *)calloc(1, sizeof *r->vols);
        if (!r->vols)
            return RK_E_NOMEM;
        r->vols->first = r->fp;
    }
    r->vols->fn = fn;
    r->vols->ctx = ctx;
    return RK_OK;
}

/*
 * Move the reader to the start of the next volume: open it, find its
 * signature and read its main header.
 *   r - the reader. On success, fp, vol_index and next_block are for
 *       the new volume.
 * Returns RK_OK, RK_E_UNSUPPORTED if no volume function is set,
 * RK_E_VOLUME if the volume is missing or of another format, or the
 * error of the main header.
 */
static rk_status open_next_volume(rk_reader *r)
{
    const rk_format_ops *ops = r->ops;
    FILE *fp;
    rk_status st;

    if (!r->vols || !r->vols->fn)
        return RK_E_UNSUPPORTED;
    fp = r->vols->fn(r->vols->ctx, r->vol_index + 1, r->new_naming);
    if (!fp)
        return RK_E_VOLUME;
    if (r->fp != r->vols->first)
        fclose(r->fp);
    r->fp = fp;
    r->vol_index++;
    r->next_volume = 0;

    /* Each volume has its own encryption header. */
    free(r->head_cbc);
    r->head_cbc = NULL;
    st = find_signature(r);
    if (st == RK_OK && r->ops != ops)
        st = RK_E_VOLUME;
    if (st == RK_E_FORMAT)
        st = RK_E_VOLUME;
    if (st == RK_OK)
        st = r->ops->read_main(r);
    return st;
}

rk_status rk_volume_name(const char *first, unsigned index, int new_naming,
                         char *out, size_t size)
{
    size_t len = strlen(first), ext = len, slash = 0, i;
    int n;

    /* The extension starts at the last '.' after the last separator. */
    for (i = 0; i < len; i++)
        if (first[i] == '/' || first[i] == '\\')
            slash = i + 1;
    for (i = len; i > slash; i--)
        if (first[i - 1] == '.') {
            ext = i - 1;
            break;
        }

    if (new_naming) {
        /* The last digits before the extension: name.part01.rar */
        size_t end = ext, start;
        unsigned long v = 0;
        while (end > slash && !(first[end - 1] >= '0' && first[end - 1] <= '9'))
            end--;
        start = end;
        while (start > slash && first[start - 1] >= '0' && first[start - 1] <= '9')
            start--;
        if (start == end || end - start > 9)
            return RK_E_ARG;
        for (i = start; i < end; i++)
            v = v * 10 + (unsigned long)(first[i] - '0');
        n = snprintf(out, size, "%.*s%0*lu%s", (int)start, first,
                     (int)(end - start), v + index, first + end);
    } else {
        /*
         * name.rar, name.r00 ... name.r99, name.s00 ...: volume t > 0 has
         * the extension (r + (t - 1) / 100, (t - 1) % 100). "first" can
         * be a later volume; then count from it. Keep the case.
         */
        const char *x = first + ext;
        int upper = ext + 1 < len && x[1] >= 'A' && x[1] <= 'Z';
        unsigned t = index;
        char lead = (char)(x[1] | 0x20);
        if (len - ext == 4 && lead >= 'r' && lead <= 'z' &&
            x[2] >= '0' && x[2] <= '9' && x[3] >= '0' && x[3] <= '9')
            t += (unsigned)(lead - 'r') * 100 + (unsigned)(x[2] - '0') * 10 +
                 (unsigned)(x[3] - '0') + 1;
        if (t == 0)
            n = snprintf(out, size, "%s", first);
        else if ((t - 1) / 100 > (unsigned)('z' - 'r'))
            return RK_E_ARG;
        else
            n = snprintf(out, size, "%.*s.%c%02u", (int)ext, first,
                         (upper ? 'R' : 'r') + (int)((t - 1) / 100),
                         (t - 1) % 100);
    }
    return n < 0 || (size_t)n >= size ? RK_E_ARG : RK_OK;
}

rk_status rk_reader_open(rk_reader *r, FILE *fp)
{
    return rk_reader_open_password(r, fp, NULL);
}

rk_status rk_reader_open_password(rk_reader *r, FILE *fp,
                                  const char *password)
{
    rk_status st;
    memset(r, 0, sizeof *r);
    r->fp = fp;
    if (password) {
        size_t n = strlen(password) + 1;
        r->password = (char *)malloc(n);
        if (!r->password)
            return RK_E_NOMEM;
        memcpy(r->password, password, n);
    }
    st = find_signature(r);
    if (st == RK_OK)
        st = r->ops->read_main(r);
    /* On error, release the memory here: the caller does not close. */
    if (st != RK_OK)
        rk_reader_close(r);
    return st;
}

rk_status rk_reader_keys(rk_reader *r, const rk_crypt *info, rk_keys *k)
{
    rk_status st;
    if (!r->password)
        return RK_E_PASSWORD;
    if (info->method != RK_CRYPT_AES256 && info->method != RK_CRYPT_AES128)
        return RK_OK;   /* the old ciphers use the password itself */
    if (!r->keys) {
        r->keys = (rk_keycache *)calloc(1, sizeof *r->keys);
        if (!r->keys)
            return RK_E_NOMEM;
    }
    st = rk_crypt_keys(r->keys, r->password, info->method, info->kdf_count,
                       info->salt, k);
    if (st == RK_OK && info->method == RK_CRYPT_AES256 && info->has_check &&
        !rk_rar5_check_ok(k, info->check))
        st = RK_E_PASSWORD;
    return st;
}


/* Return 1 if a codec must see this entry to unpack later entries. */
static int needs_unpack_for_state(const rk_reader *r, const rk_entry *e)
{
    return r->solid && !e->is_dir && e->method != 0 &&
           !(e->split & RK_SPLIT_BEFORE);
}

rk_status rk_reader_next(rk_reader *r, rk_entry *e)
{
    rk_status st;
    if (r->done)
        return RK_EOF;

    /* A skipped solid entry must still go through the codec. */
    if (r->skipped) {
        rk_entry *prev = r->skipped;
        r->skipped = NULL;
        st = rk_reader_unpack(r, prev, NULL, NULL);
        free(prev);
        /* Listing an encrypted archive without a password goes on. */
        if (st != RK_OK && st != RK_E_CRC && st != RK_E_PASSWORD)
            return st;
    }

    /*
     * Read the next entry. At the end of a volume that is not the last,
     * go on in the next volume. Skip the parts of a file whose data was
     * not read: they are the same entry.
     */
    for (;;) {
        st = r->ops->read_entry(r, e);
        /* Old volumes have no end block: a split file shows that more
           volumes follow. */
        if (st == RK_EOF &&
            (r->next_volume || (r->volume && r->split_pending))) {
            st = open_next_volume(r);
            if (st == RK_E_UNSUPPORTED)
                st = RK_EOF;   /* one volume only: stop at its end */
            if (st == RK_OK)
                continue;
        }
        if (st != RK_OK) {
            r->done = 1;
            return st;
        }
        if ((e->split & RK_SPLIT_BEFORE) && r->split_pending) {
            r->split_pending = (e->split & RK_SPLIT_AFTER) != 0;
            continue;
        }
        break;
    }
    r->split_pending = (e->split & RK_SPLIT_AFTER) != 0;
    if (needs_unpack_for_state(r, e)) {
        r->skipped = (rk_entry *)malloc(sizeof *e);
        if (!r->skipped)
            return RK_E_NOMEM;
        memcpy(r->skipped, e, sizeof *e);
    }
    return RK_OK;
}

/* Free the codec state of a reader. */
static void reset_codec_state(rk_reader *r)
{
    if (r->state_codec && r->state_codec->free_state)
        r->state_codec->free_state(r->codec_state);
    r->state_codec = NULL;
    r->codec_state = NULL;
}

void rk_reader_close(rk_reader *r)
{
    if (r->vols && r->fp != r->vols->first) {
        fclose(r->fp);
        r->fp = r->vols->first;
    }
    free(r->vols);
    r->vols = NULL;
    reset_codec_state(r);
    free(r->skipped);
    r->skipped = NULL;
    if (r->password) {
        memset(r->password, 0, strlen(r->password));
        free(r->password);
        r->password = NULL;
    }
    if (r->keys)
        memset(r->keys, 0, sizeof *r->keys);
    free(r->keys);
    free(r->head_cbc);
    r->keys = NULL;
    r->head_cbc = NULL;
}

/* State for reading one data area and checking the unpacked bytes. */
typedef struct unpack_ctx {
    rk_reader   *r;
    FILE        *fp;
    uint64_t     left;     /* packed bytes not yet read in this part */
    rk_status    st;       /* error from a volume change, or RK_OK */

    /*
     * The current part of a split file. Each part has the checksum of
     * its packed data; the last part has the checksums of the file.
     */
    rk_entry    *part;
    uint32_t     part_crc; /* CRC32 of the packed data of this part */
    const rk_keys *keys;   /* the file keys, for tweaked checksums */
    rk_cipher   *cipher;   /* set for encrypted data */
    uint8_t      dbuf[DEC_BUF];  /* decrypted bytes */
    size_t       dlen, dpos;
    rk_sink_fn   sink;
    void        *sink_ctx;
    uint32_t     crc;
    unsigned     sum16;    /* RAR 1.3 checksum */
    int          use_blake2;
    rk_blake2sp  b2;
} unpack_ctx;

/*
 * Go from one part of a split file to the next: check the part, open
 * the next volume and find the file header of the next part.
 *   u - the unpack state. On success, fp, left and part are for the
 *       next part.
 * Returns RK_OK, RK_E_CRC, RK_E_VOLUME, or another error.
 */
static rk_status next_part(unpack_ctx *u)
{
    rk_reader *r = u->r;
    rk_entry *p = u->part;
    char name[RK_NAME_MAX];
    rk_status st;

    /*
     * The CRC32 of the packed (encrypted) data of the part. RAR 5.0
     * changes it with the key, as it does the file checksum.
     */
    if (p->has_crc) {
        uint32_t crc = p->encrypted && p->crypt.tweak
                     ? rk_rar5_tweak_crc(u->keys, u->part_crc) : u->part_crc;
        if (crc != p->data_crc)
            return p->encrypted && !p->crypt.has_check ? RK_E_PASSWORD
                                                       : RK_E_CRC;
    }
    if (p->size_unknown)
        return RK_E_FORMAT;
    memcpy(name, p->name, sizeof name);

    /* After the part, the volume must end (service blocks are skipped). */
    st = r->ops->read_entry(r, p);
    if (st == RK_EOF && (r->next_volume || r->volume))
        st = open_next_volume(r);
    else if (st == RK_OK)
        st = RK_E_VOLUME;   /* a part in the same volume is not valid */
    if (st == RK_OK)
        st = r->ops->read_entry(r, p);
    if (st == RK_EOF)
        st = RK_E_VOLUME;
    if (st != RK_OK)
        return st;
    if (!(p->split & RK_SPLIT_BEFORE) || strcmp(name, p->name) != 0)
        return RK_E_VOLUME;
    r->split_pending = (p->split & RK_SPLIT_AFTER) != 0;
    u->fp = r->fp;
    u->left = p->packed_size;
    u->part_crc = 0;
    return rk_fseek(u->fp, p->data_offset, SEEK_SET) ? RK_E_IO : RK_OK;
}

/* Read packed bytes, limited to the data area of the file. */
static long raw_read(unpack_ctx *u, void *buf, size_t len)
{
    size_t got;
    while (u->left == 0 && (u->part->split & RK_SPLIT_AFTER)) {
        u->st = next_part(u);
        if (u->st != RK_OK)
            return -1;
    }
    if ((uint64_t)len > u->left)
        len = (size_t)u->left;
    if (len == 0)
        return 0;
    got = fread(buf, 1, len, u->fp);
    if (got == 0)
        return ferror(u->fp) ? -1 : 0;
    u->left -= got;
    if (u->part->split & RK_SPLIT_AFTER)
        u->part_crc = rk_crc32(u->part_crc, buf, got);
    return (long)got;
}

/*
 * Give packed bytes to the codec. Encrypted data is read and decrypted
 * in whole cipher blocks; with AES, the data area size is a multiple
 * of 16.
 */
static long unpack_read(void *ctx, void *buf, size_t len)
{
    unpack_ctx *u = (unpack_ctx *)ctx;
    if (!u->cipher)
        return raw_read(u, buf, len);
    if (u->dpos == u->dlen) {
        size_t got = 0;
        while (got < DEC_BUF) {
            long n = raw_read(u, u->dbuf + got, DEC_BUF - got);
            if (n < 0)
                return -1;
            if (n == 0)
                break;
            got += (size_t)n;
        }
        got -= got % u->cipher->block;   /* a part block is damaged: drop it */
        if (got == 0)
            return 0;
        rk_cipher_decrypt(u->cipher, u->dbuf, got);
        u->dlen = got;
        u->dpos = 0;
    }
    if (len > u->dlen - u->dpos)
        len = u->dlen - u->dpos;
    memcpy(buf, u->dbuf + u->dpos, len);
    u->dpos += len;
    return (long)len;
}

/* Receive unpacked bytes: update the checksums and pass them on. */
static int unpack_sink(void *ctx, const void *data, size_t len)
{
    unpack_ctx *u = (unpack_ctx *)ctx;
    if (u->part->has_sum16)
        u->sum16 = rk_sum16(u->sum16, data, len);
    else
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
    rk_keys keys;
    rk_cipher cipher;
    rk_status st;

    /* This entry is now unpacked; rk_reader_next need not do it. */
    if (r->skipped && r->skipped->data_offset == e->data_offset) {
        free(r->skipped);
        r->skipped = NULL;
    }
    memset(&keys, 0, sizeof keys);
    if ((e->split & RK_SPLIT_BEFORE) ||
        ((e->split & RK_SPLIT_AFTER) && (!r->vols || !r->vols->fn)))
        return RK_E_UNSUPPORTED;
    if (e->encrypted) {
        if (!rk_cipher_supported(e->crypt.method))
            return RK_E_UNSUPPORTED;
        st = rk_reader_keys(r, &e->crypt, &keys);
        if (st == RK_OK)
            st = rk_cipher_init(&cipher, &e->crypt, &keys, r->password);
        if (st != RK_OK)
            return st;
    }
    codec = rk_codec_find(e);
    if (!codec)
        return RK_E_UNSUPPORTED;

    /* Keep the codec state only for one codec at a time. */
    if (r->state_codec != codec) {
        reset_codec_state(r);
        r->state_codec = codec;
    }
    if (rk_fseek(r->fp, e->data_offset, SEEK_SET))
        return RK_E_IO;

    u = (unpack_ctx *)calloc(1, sizeof *u);
    if (!u)
        return RK_E_NOMEM;
    u->part = (rk_entry *)malloc(sizeof *u->part);
    if (!u->part) {
        free(u);
        return RK_E_NOMEM;
    }
    memcpy(u->part, e, sizeof *e);
    u->keys = &keys;
    u->r = r;
    u->fp = r->fp;
    u->left = e->packed_size;
    u->sink = sink;
    u->sink_ctx = ctx;
    u->cipher = e->encrypted ? &cipher : NULL;
    u->use_blake2 = e->has_blake2;
    if (u->use_blake2)
        rk_blake2sp_init(&u->b2);

    {
        rk_unpack_args a;
        a.entry = e;
        a.in = unpack_read;
        a.in_ctx = u;
        a.out = unpack_sink;
        a.out_ctx = u;
        a.state = &r->codec_state;
        a.solid_archive = r->solid;
        st = codec->unpack(&a);
    }
    if (u->st != RK_OK) {
        st = u->st;   /* the volume error, not the codec's read error */
        r->done = 1;  /* the reader is not at a block: stop */
    }

    /* The checksums of the file are in its last part. */
    e = u->part;

    /*
     * Compare the checksums of the unpacked bytes. With the tweak flag,
     * the stored checksums are changed with the key. A wrong password
     * without a check value shows here, as a checksum error.
     */
    if (st == RK_OK && e->has_sum16 && u->sum16 != e->data_crc)
        st = RK_E_CRC;
    if (st == RK_OK && e->has_crc) {
        uint32_t crc = e->encrypted && e->crypt.tweak
                     ? rk_rar5_tweak_crc(&keys, u->crc) : u->crc;
        if (crc != e->data_crc)
            st = RK_E_CRC;
    }
    if (st == RK_OK && e->has_blake2) {
        uint8_t h[32];
        rk_blake2sp_final(&u->b2, h);
        if (e->encrypted && e->crypt.tweak)
            rk_rar5_tweak_hash(&keys, h, h);
        if (memcmp(h, e->blake2, 32) != 0)
            st = RK_E_CRC;
    }
    /*
     * Without a check value, a wrong password gives bad data. Report
     * a checksum or data error in such an entry as a password error.
     */
    if (e->encrypted && !e->crypt.has_check &&
        (st == RK_E_CRC || st == RK_E_FORMAT))
        st = RK_E_PASSWORD;
    if (e->encrypted)
        memset(&keys, 0, sizeof keys);
    if (e->encrypted)
        memset(&cipher, 0, sizeof cipher);
    free(u->part);
    free(u);
    return st;
}
