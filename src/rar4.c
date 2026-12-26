/*
 * rarkit - RAR 1.5 to 4.x header blocks.
 *
 * Layout facts come from "RAR version 4.20 - Technical information"
 * (technote.txt in the RAR 4.20 package). See docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rar4.h"
#include "rarkit/checksum.h"
#include "rarkit/rar5.h"   /* RK_COMP_DICTLOG: the layout of rk_entry.priv */

#include "bytes.h"
#include "fileio.h"
#include "format.h"
#include "rarcrypt.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static const unsigned char sig4[7] = { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00 };

/* IBM code page 437, bytes 0x80 to 0xFF, as Unicode code points. */
static const uint16_t cp437_high[128] = {
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
    0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
    0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
    0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
    0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
    0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
    0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
    0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
    0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0
};

/* Read a little-endian 16-bit value. */
static unsigned get16(const uint8_t *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

/* Read a little-endian 32-bit value. */
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Write a little-endian 16-bit value. */
static void put16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

/* Return the low 16 bits of the CRC32 of a header part (technote, note 2). */
static unsigned head_crc(const uint8_t *p, size_t len)
{
    return (unsigned)(rk_crc32(0, p, len) & 0xFFFF);
}

/* ---------------------------------------------------------- DOS time */

/*
 * Convert an MS-DOS date and time (local time) to Unix seconds.
 * The format is the FAT directory entry format: bits 25-31 year since
 * 1980, 21-24 month, 16-20 day, 11-15 hour, 5-10 minute, 0-4 second / 2.
 */
static int64_t dos_to_unix(uint32_t dos)
{
    struct tm tm;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = (int)((dos >> 25) & 0x7F) + 80;
    tm.tm_mon = (int)((dos >> 21) & 0x0F) - 1;
    tm.tm_mday = (int)((dos >> 16) & 0x1F);
    tm.tm_hour = (int)((dos >> 11) & 0x1F);
    tm.tm_min = (int)((dos >> 5) & 0x3F);
    tm.tm_sec = (int)(dos & 0x1F) * 2;
    tm.tm_isdst = -1;
    return (int64_t)mktime(&tm);
}

/* Convert Unix seconds to an MS-DOS date and time (local time). */
static uint32_t unix_to_dos(int64_t t)
{
    time_t tt = (time_t)t;
    struct tm *tm = localtime(&tt);
    if (!tm || tm->tm_year < 80)
        return (1u << 21) | (1u << 16);  /* 1980-01-01 00:00:00 */
    return ((uint32_t)(tm->tm_year - 80) << 25) |
           ((uint32_t)(tm->tm_mon + 1) << 21) |
           ((uint32_t)tm->tm_mday << 16) |
           ((uint32_t)tm->tm_hour << 11) |
           ((uint32_t)tm->tm_min << 5) |
           ((uint32_t)tm->tm_sec / 2);
}

/* ------------------------------------------------------------- names */

/*
 * Write one Unicode code point as UTF-8.
 * Returns the number of bytes written (1 to 3).
 */
static size_t utf8_put(char *out, unsigned cp)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* Return 1 if the bytes are valid UTF-8 (no overlong forms checked). */
static int is_utf8(const uint8_t *p, size_t len)
{
    size_t i = 0;
    while (i < len) {
        unsigned c = p[i], more;
        if (c < 0x80)
            more = 0;
        else if ((c & 0xE0) == 0xC0)
            more = 1;
        else if ((c & 0xF0) == 0xE0)
            more = 2;
        else if ((c & 0xF8) == 0xF0)
            more = 3;
        else
            return 0;
        if (more > len - i - 1)
            return 0;
        for (i++; more > 0; more--, i++)
            if ((p[i] & 0xC0) != 0x80)
                return 0;
    }
    return 1;
}

/*
 * Decode the encoded Unicode name that follows the zero byte.
 *   name, name_len - the 8-bit name before the zero byte.
 *   enc, enc_len   - the bytes after the zero byte.
 *   w              - receives UTF-16 code units.
 *   max            - room in w.
 * Returns the number of code units.
 *
 * Source: the AI assistant's own knowledge (source "A"). The first byte
 * is a high byte. Then each flags byte gives four 2-bit operations,
 * from the high bits down:
 *   0 - one byte: the code unit.
 *   1 - one byte: the low byte; the high byte is the first byte.
 *   2 - two bytes: the code unit, little-endian.
 *   3 - a run from the 8-bit name. A count byte n: if n & 0x80, a
 *       correction byte c follows and (n & 0x7F) + 2 units are
 *       (name byte + c) & 0xFF with the high byte; else n + 2 units
 *       are the name bytes.
 */
static size_t decode_unicode(const uint8_t *name, size_t name_len,
                             const uint8_t *enc, size_t enc_len,
                             uint16_t *w, size_t max)
{
    size_t ep = 0, dp = 0;
    unsigned high = enc_len ? enc[ep++] : 0, flags = 0, flag_bits = 0;

    while (ep < enc_len && dp < max) {
        if (flag_bits == 0) {
            flags = enc[ep++];
            flag_bits = 8;
        }
        switch (flags >> 6) {
        case 0:
            if (ep >= enc_len)
                return dp;
            w[dp++] = enc[ep++];
            break;
        case 1:
            if (ep >= enc_len)
                return dp;
            w[dp++] = (uint16_t)(enc[ep++] + (high << 8));
            break;
        case 2:
            if (ep + 1 >= enc_len)
                return dp;
            w[dp++] = (uint16_t)(enc[ep] | (enc[ep + 1] << 8));
            ep += 2;
            break;
        default: {
            unsigned n;
            if (ep >= enc_len)
                return dp;
            n = enc[ep++];
            if (n & 0x80) {
                unsigned corr;
                if (ep >= enc_len)
                    return dp;
                corr = enc[ep++];
                for (n = (n & 0x7F) + 2; n > 0 && dp < max && dp < name_len; n--, dp++)
                    w[dp] = (uint16_t)(((name[dp] + corr) & 0xFF) + (high << 8));
            } else {
                for (n += 2; n > 0 && dp < max && dp < name_len; n--, dp++)
                    w[dp] = name[dp];
            }
            break;
        }
        }
        flags = (flags << 2) & 0xFF;
        flag_bits -= 2;
    }
    return dp;
}

/*
 * Decode a FILE_NAME field to a UTF-8 name with '/' separators.
 *   p, len  - the field.
 *   flags   - the file header flags.
 *   host    - the HOST_OS value.
 *   out     - receives the name.
 * Returns 0, or -1 if the name is too long.
 *
 * With RK4_LHD_UNICODE and no zero byte, the name is UTF-8 (technote).
 * Otherwise the name is the bytes before the first zero byte. The
 * technote does not give their character set; rarkit reads them as code
 * page 437, the usual MS-DOS character set. With RK4_LHD_UNICODE, the
 * encoded Unicode name after the zero byte is used instead (see
 * decode_unicode).
 *
 * A Unix host writes the 8-bit name in its locale character set. If
 * those bytes are valid UTF-8, rarkit reads them as UTF-8 (seen in
 * archives from the wild).
 *
 * The separator is '\' for each host, also Unix (seen in archives from
 * the wild, see docs/format-sources.md).
 */
static int decode_name(const uint8_t *p, size_t len, unsigned flags,
                       unsigned host, char out[RK_NAME_MAX])
{
    const uint8_t *zero = (const uint8_t *)memchr(p, 0, len);
    int utf8 = (flags & RK4_LHD_UNICODE) && !zero;
    size_t i, n = 0;

    if (zero && (flags & RK4_LHD_UNICODE)) {
        uint16_t w[RK_NAME_MAX];
        size_t name_len = (size_t)(zero - p);
        size_t nw = decode_unicode(p, name_len, zero + 1,
                                   len - name_len - 1, w, RK_NAME_MAX);
        for (i = 0; i < nw; i++) {
            unsigned cp = w[i];
            if (cp >= 0xD800 && cp < 0xDC00 && i + 1 < nw
                && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (w[i + 1] - 0xDC00);
                i++;
            }
            if (cp == 0)
                break;
            if (n + 5 >= RK_NAME_MAX)
                return -1;
            if (cp == '\\')
                out[n++] = '/';
            else
                n += utf8_put(out + n, cp);
        }
        out[n] = 0;
        return 0;
    }
    if (zero)
        len = (size_t)(zero - p);
    if (host == RK4_HOST_UNIX && is_utf8(p, len))
        utf8 = 1;   /* Unix hosts use the locale character set */
    for (i = 0; i < len; i++) {
        unsigned c = p[i];
        if (n + 4 >= RK_NAME_MAX)
            return -1;
        if (c == '\\')
            out[n++] = '/';
        else if (c < 0x80 || utf8)
            out[n++] = (char)c;
        else
            n += utf8_put(out + n, cp437_high[c - 0x80]);
    }
    out[n] = 0;
    return 0;
}

/* ============================================================= reading */

/* The size of a header block in an archive: plain, or salt + AES blocks. */
static long long stored_head_size(const rk_reader *r, unsigned size)
{
    return r->head_cbc ? RK_RAR3_SALT_LEN + (long long)((size + 15) & ~15u)
                       : (long long)size;
}

/*
 * Read one whole header block.
 *   r        - the reader. With r->head_cbc, the block is encrypted.
 *   pos      - the block position.
 *   out      - receives the header bytes (HEAD_SIZE of them). The caller
 *              frees it, also on error.
 *   size     - receives HEAD_SIZE.
 *   data_pos - receives the position after the stored header.
 * Returns RK_OK, RK_EOF at the end of the file, RK_E_FORMAT, RK_E_IO,
 * RK_E_NOMEM, or an error of the key derivation.
 */
static rk_status read_head(rk_reader *r, long long pos, uint8_t **out,
                           unsigned *size, long long *data_pos)
{
    uint8_t first[16];
    size_t got, want;
    rk_cbc cbc;

    *out = NULL;
    if (rk_fseek(r->fp, pos, SEEK_SET))
        return RK_E_IO;
    if (r->head_cbc) {
        uint8_t salt[RK_RAR3_SALT_LEN];
        rk_crypt info;
        rk_keys k;
        rk_status st;

        got = fread(salt, 1, sizeof salt, r->fp);
        if (got == 0)
            return RK_EOF;
        if (got < sizeof salt || fread(first, 1, 16, r->fp) != 16)
            return RK_E_FORMAT;
        memset(&info, 0, sizeof info);
        info.method = RK_CRYPT_AES128;
        memcpy(info.salt, salt, sizeof salt);
        st = rk_reader_keys(r, &info, &k);
        if (st != RK_OK)
            return st;
        rk_cbc_init(&cbc, &info, &k);
        {
            rk_cbc tmp = cbc;
            rk_aes_cbc_decrypt(&tmp.aes, tmp.iv, first, 16);
        }
        got = 16;
    } else {
        got = fread(first, 1, RK4_BASE_SIZE, r->fp);
        if (got == 0)
            return RK_EOF;   /* archives without an end block */
    }
    if (got < RK4_BASE_SIZE)
        return RK_E_FORMAT;
    *size = get16(first + 5);
    if (*size < RK4_BASE_SIZE)
        return RK_E_FORMAT;

    want = r->head_cbc ? (*size + 15) & ~15u : *size;
    *out = (uint8_t *)malloc(want);
    if (!*out)
        return RK_E_NOMEM;
    if (rk_fseek(r->fp, pos + (r->head_cbc ? RK_RAR3_SALT_LEN : 0), SEEK_SET) ||
        fread(*out, 1, want, r->fp) != want)
        return RK_E_FORMAT;
    if (r->head_cbc)
        rk_aes_cbc_decrypt(&cbc.aes, cbc.iv, *out, want);
    *data_pos = pos + stored_head_size(r, *size);
    return RK_OK;
}

/* Read the marker block's next block: the archive header. */
static rk_status rar4_read_main(rk_reader *r)
{
    uint8_t h[RK4_MAIN_SIZE];
    unsigned flags, size;

    if (rk_fseek(r->fp, r->next_block, SEEK_SET) ||
        fread(h, 1, sizeof h, r->fp) != sizeof h)
        return RK_E_FORMAT;
    flags = get16(h + 3);
    size = get16(h + 5);
    if (h[2] != RK4_HEAD_MAIN || size < RK4_MAIN_SIZE)
        return RK_E_FORMAT;
    /* HEAD_CRC covers HEAD_TYPE to RESERVED2. */
    if (get16(h) != head_crc(h + 2, RK4_MAIN_SIZE - 2))
        return RK_E_CRC;

    r->archive_flags = flags;
    r->solid = (flags & RK4_MHD_SOLID) != 0;
    r->volume = (flags & RK4_MHD_VOLUME) != 0;
    r->new_naming = (flags & RK4_MHD_NEWNAMING) != 0;
    /* A larger header holds an old style comment; it is skipped. */
    r->next_block += size;

    /*
     * Encrypted headers: each block after this one starts with a salt.
     * There is no check value, so a wrong password shows as a header
     * CRC error in the next block.
     */
    if (flags & RK4_MHD_PASSWORD) {
        uint8_t *h = NULL;
        long long data_pos;
        rk_status st;
        if (!r->password)
            return RK_E_PASSWORD;
        r->head_cbc = (rk_cbc *)calloc(1, sizeof *r->head_cbc);
        if (!r->head_cbc)
            return RK_E_NOMEM;
        st = read_head(r, r->next_block, &h, &size, &data_pos);
        if (st == RK_OK && get16(h) != head_crc(h + 2, size - 2) &&
            h[2] != RK4_HEAD_FILE)
            st = RK_E_PASSWORD;
        if (st == RK_E_FORMAT || st == RK_E_CRC)
            st = RK_E_PASSWORD;
        free(h);
        if (st == RK_EOF)
            st = RK_OK;
        return st;
    }
    return RK_OK;
}

/*
 * Decode a file header in memory.
 *   r, data_pos - the reader and the position after the header.
 *   h, size - the header bytes (HEAD_SIZE bytes).
 *   e      - receives the entry.
 */
static rk_status parse_file_header(rk_reader *r, long long data_pos,
                                   const uint8_t *h, unsigned size,
                                   rk_entry *e)
{
    unsigned flags = get16(h + 3);
    unsigned name_size = get16(h + 26);
    unsigned name_pos = RK4_FILE_SIZE;
    uint64_t pack = get32(h + 7), unp = get32(h + 11);
    unsigned crc = get16(h);

    if (flags & RK4_LHD_LARGE) {
        if (size < RK4_FILE_SIZE + 8)
            return RK_E_FORMAT;
        pack |= (uint64_t)get32(h + 32) << 32;
        unp |= (uint64_t)get32(h + 36) << 32;
        name_pos += 8;
    }
    if ((unsigned long)name_pos + name_size > size)
        return RK_E_FORMAT;

    /*
     * The technote says the CRC covers "fields from HEAD_TYPE to FILEATTR
     * and file name". rarkit writes the CRC of the whole header and
     * accepts either reading of that text.
     */
    if (crc != head_crc(h + 2, size - 2)) {
        uint32_t c = rk_crc32(0, h + 2, RK4_FILE_SIZE - 2);
        c = rk_crc32(c, h + name_pos, name_size);
        if (crc != (c & 0xFFFF))
            return RK_E_CRC;
    }

    memset(e, 0, sizeof *e);
    e->format = RK_FORMAT_RAR4;
    if (decode_name(h + name_pos, name_size, flags, h[15], e->name))
        return RK_E_FORMAT;
    e->packed_size = pack;
    e->unpacked_size = unp;
    e->host_raw = h[15];
    e->host_os = h[15] == RK4_HOST_UNIX ? RK_HOST_UNIX : RK_HOST_WINDOWS;
    e->has_crc = 1;
    e->data_crc = get32(h + 16);
    e->has_mtime = 1;
    e->mtime = dos_to_unix(get32(h + 20));
    e->version = h[24];
    e->priv = h[25];
    e->method = h[25] >= RK4_METHOD_STORE ? h[25] - RK4_METHOD_STORE : 0xFF;
    e->attributes = get32(h + 28);
    e->is_dir = (flags & RK4_LHD_WINDOWMASK) == RK4_LHD_DIRECTORY;
    e->solid = (flags & RK4_LHD_SOLID) != 0;
    e->encrypted = (flags & RK4_LHD_PASSWORD) != 0;
    if (e->encrypted) {
        /*
         * RAR 2.9 and later use AES-128 with an 8-byte salt after the
         * name. Older versions use other ciphers.
         */
        unsigned salt_pos = name_pos + name_size;
        e->crypt.method = e->version == 13 ? RK_CRYPT_RAR13
                        : e->version == 15 ? RK_CRYPT_RAR15
                        : e->version == 20 || e->version == 26 ? RK_CRYPT_RAR20
                        : RK_CRYPT_OLD;
        if (e->version >= 29 && (flags & RK4_LHD_SALT) &&
            salt_pos + RK_RAR3_SALT_LEN <= size) {
            e->crypt.method = RK_CRYPT_AES128;
            memcpy(e->crypt.salt, h + salt_pos, RK_RAR3_SALT_LEN);
        }
    }
    e->split = ((flags & RK4_LHD_SPLIT_BEFORE) ? RK_SPLIT_BEFORE : 0) |
               ((flags & RK4_LHD_SPLIT_AFTER) ? RK_SPLIT_AFTER : 0);
    if (e->method == 0)
        strcpy(e->method_text, "store");
    else
        sprintf(e->method_text, "m%u v%u", e->method, e->version);

    e->data_offset = data_pos;
    r->next_block = e->data_offset + (long long)pack;
    return RK_OK;
}

/* Read blocks until the next file header. */
static rk_status rar4_read_entry(rk_reader *r, rk_entry *e)
{
    for (;;) {
        long long pos = r->next_block, data_pos;
        unsigned type, flags, size;
        uint8_t *h;
        rk_status st = read_head(r, pos, &h, &size, &data_pos);

        if (st != RK_OK) {
            free(h);
            return st;
        }
        type = h[2];
        flags = get16(h + 3);
        if (type == RK4_HEAD_ENDARC) {
            r->next_volume = (flags & RK4_EARC_NEXT_VOLUME) != 0;
            free(h);
            return RK_EOF;   /* data after this block is not archive data */
        }
        if (type == RK4_HEAD_FILE) {
            st = size < RK4_FILE_SIZE ? RK_E_FORMAT
                                      : parse_file_header(r, data_pos, h, size, e);
            free(h);
            return st;
        }

        /* Other blocks: skip the header, and ADD_SIZE if present. */
        r->next_block = data_pos;
        if (flags & RK4_HFL_LONG_BLOCK) {
            if (size < RK4_BASE_SIZE + 4) {
                free(h);
                return RK_E_FORMAT;
            }
            r->next_block += get32(h + 7);
        }
        free(h);
    }
}

/* ======================================================= RAR 1.3 reading */

/*
 * RAR 1.3 and 1.4 archives (signature "RE~^") have a shorter layout and no
 * header checksums. Layout facts: source A, checked with unrar 7.12 on
 * stored archives (see docs/format-sources.md, "RAR 1.3 and 1.4").
 *
 * Main header: the 4-byte signature, HeadSize (2 bytes, from the
 * signature, with the comment), flags (1 byte).
 * File header (21 bytes, then the name; HeadSize also counts a comment):
 * PackSize 4, UnpSize 4, checksum 2, HeadSize 2, DOS time 4, attributes
 * 1, flags 1, version 1 (2 = RAR 1.3), name size 1, method 1 (0 = store).
 */
static const unsigned char sig13[4] = { 0x52, 0x45, 0x7E, 0x5E };

enum {
    RK13_MAIN_SIZE  = 7,
    RK13_FILE_SIZE  = 21,
    RK13_MHD_VOLUME = 0x01,
    RK13_MHD_SOLID  = 0x08,
    RK13_LHD_SPLIT_BEFORE = 0x01,
    RK13_LHD_SPLIT_AFTER  = 0x02,
    RK13_LHD_PASSWORD     = 0x04,
    RK13_ATTR_DIRECTORY   = 0x10
};

/* Read the main header after the signature. */
static rk_status rar13_read_main(rk_reader *r)
{
    uint8_t h[RK13_MAIN_SIZE - 4];
    unsigned size;

    if (rk_fseek(r->fp, r->next_block, SEEK_SET) ||
        fread(h, 1, sizeof h, r->fp) != sizeof h)
        return RK_E_FORMAT;
    size = get16(h);
    if (size < RK13_MAIN_SIZE)
        return RK_E_FORMAT;
    r->archive_flags = h[2];
    r->solid = (h[2] & RK13_MHD_SOLID) != 0;
    r->volume = (h[2] & RK13_MHD_VOLUME) != 0;
    r->new_naming = 0;
    /* HeadSize counts from the signature; a comment is skipped. */
    r->next_block += size - 4;
    return RK_OK;
}

/* Read the next file header. There is no end block. */
static rk_status rar13_read_entry(rk_reader *r, rk_entry *e)
{
    uint8_t h[RK13_FILE_SIZE + 255];
    unsigned size, flags, name_size;
    size_t got;

    if (rk_fseek(r->fp, r->next_block, SEEK_SET))
        return RK_E_IO;
    got = fread(h, 1, RK13_FILE_SIZE, r->fp);
    if (got == 0)
        return RK_EOF;
    if (got < RK13_FILE_SIZE)
        return RK_E_FORMAT;
    size = get16(h + 10);
    name_size = h[19];
    if (size < RK13_FILE_SIZE + name_size ||
        fread(h + RK13_FILE_SIZE, 1, name_size, r->fp) != name_size)
        return RK_E_FORMAT;

    memset(e, 0, sizeof *e);
    e->format = RK_FORMAT_RAR4;   /* the codecs of the RAR 4.x layout */
    if (decode_name(h + RK13_FILE_SIZE, name_size, 0, RK4_HOST_MSDOS,
                    e->name))
        return RK_E_FORMAT;
    flags = h[17];
    e->packed_size = get32(h);
    e->unpacked_size = get32(h + 4);
    e->host_raw = RK4_HOST_MSDOS;
    e->host_os = RK_HOST_WINDOWS;
    e->has_sum16 = 1;
    e->data_crc = get16(h + 8);
    e->has_mtime = 1;
    e->mtime = dos_to_unix(get32(h + 12));
    e->attributes = h[16];
    e->is_dir = (h[16] & RK13_ATTR_DIRECTORY) != 0;
    e->version = h[18] == 2 ? 13 : 10;
    e->method = h[20];
    e->priv = h[20];
    /* The files after the first one of a solid archive continue it. */
    e->solid = r->solid && r->entries++ > 0;
    e->encrypted = (flags & RK13_LHD_PASSWORD) != 0;
    if (e->encrypted)
        e->crypt.method = RK_CRYPT_RAR13;
    e->split = ((flags & RK13_LHD_SPLIT_BEFORE) ? RK_SPLIT_BEFORE : 0) |
               ((flags & RK13_LHD_SPLIT_AFTER) ? RK_SPLIT_AFTER : 0);
    if (e->method == 0)
        strcpy(e->method_text, "store");
    else
        sprintf(e->method_text, "m%u v%u", e->method, e->version);

    e->data_offset = r->next_block + size;
    r->next_block = e->data_offset + (long long)e->packed_size;
    return RK_OK;
}

/* ============================================================= writing */

/*
 * Write one header block. With encrypted headers, the block is the salt,
 * then the header in AES-128 CBC, padded with zeros to 16 bytes.
 */
static rk_status write_head(rk_writer *w, uint8_t *h, size_t size)
{
    uint8_t *buf;
    size_t padded = (size + 15) & ~(size_t)15;
    rk_cbc cbc;
    rk_status st;

    if (!w->head_cbc)
        return rk_write_all(w->fp, h, size);
    buf = (uint8_t *)calloc(1, padded);
    if (!buf)
        return RK_E_NOMEM;
    memcpy(buf, h, size);
    cbc = *w->head_cbc;
    rk_aes_cbc_encrypt(&cbc.aes, cbc.iv, buf, padded);
    st = rk_write_all(w->fp, w->crypt.salt, RK_RAR3_SALT_LEN);
    if (st == RK_OK)
        st = rk_write_all(w->fp, buf, padded);
    free(buf);
    return st;
}

/* Write the marker block and the archive header. */
static rk_status rar4_write_main(rk_writer *w)
{
    uint8_t h[RK4_MAIN_SIZE];
    rk_status st;

    if (w->hash != RK_HASH_CRC32)
        return RK_E_ARG;   /* RAR 4.x stores only CRC32 */
    st = rk_write_all(w->fp, sig4, sizeof sig4);
    if (st != RK_OK)
        return st;
    memset(h, 0, sizeof h);
    h[2] = RK4_HEAD_MAIN;
    put16(h + 3, (w->solid ? RK4_MHD_SOLID : 0) |      /* flags */
                 (w->vols ? RK4_MHD_VOLUME : 0) |
                 (w->vols && w->vol_index == 0 ? RK4_MHD_FIRSTVOL : 0) |
                 (w->head_cbc ? RK4_MHD_PASSWORD : 0));
    put16(h + 5, RK4_MAIN_SIZE);     /* RESERVED1 and RESERVED2 are 0 */
    put16(h, head_crc(h + 2, RK4_MAIN_SIZE - 2));
    return rk_write_all(w->fp, h, sizeof h);
}

/* Return 1 if a name has only 7-bit characters. */
static int is_ascii(const char *s)
{
    for (; *s; s++)
        if ((unsigned char)*s >= 0x80)
            return 0;
    return 1;
}

/* Write one file header. */
static rk_status rar4_write_entry(rk_writer *w, const rk_entry *e)
{
    size_t name_len = strlen(e->name), i;
    /*
     * The header is written twice, before and after the data, and must
     * keep its length. The packed size of a compressed file is known only
     * at the end, so a file near 4 GB gets the 64-bit fields before.
     */
    int large = e->unpacked_size >
                (e->method || e->encrypted ? 0xE0000000u : 0xFFFFFFFFu);
    size_t name_pos = RK4_FILE_SIZE + (large ? 8 : 0);
    /* Only the AES cipher of RAR 2.9 has a salt. */
    int salt = e->encrypted && e->crypt.method == RK_CRYPT_AES128;
    size_t size = name_pos + name_len + (salt ? RK_RAR3_SALT_LEN : 0);
    unsigned flags = RK4_HFL_LONG_BLOCK;
    uint8_t *h;
    rk_status st;
#ifdef _WIN32
    const unsigned host = RK4_HOST_WIN32;
#else
    const unsigned host = RK4_HOST_UNIX;
#endif

    if (size > 0xFFFF)
        return RK_E_ARG;   /* HEAD_SIZE is 16 bits */
    if (e->is_dir)
        flags |= RK4_LHD_DIRECTORY;
    else if (e->method)
        flags |= (unsigned)RK_COMP_DICTLOG(e->priv) << 5;   /* 64 KB << n */
    if (e->solid)
        flags |= RK4_LHD_SOLID;
    if (e->split & RK_SPLIT_BEFORE)
        flags |= RK4_LHD_SPLIT_BEFORE;
    if (e->split & RK_SPLIT_AFTER)
        flags |= RK4_LHD_SPLIT_AFTER;
    if (e->encrypted)
        flags |= RK4_LHD_PASSWORD | (salt ? RK4_LHD_SALT : 0);
    if (large)
        flags |= RK4_LHD_LARGE;
    if (!is_ascii(e->name))
        flags |= RK4_LHD_UNICODE;   /* UTF-8 name without a zero byte */

    h = (uint8_t *)calloc(1, size);
    if (!h)
        return RK_E_NOMEM;
    h[2] = RK4_HEAD_FILE;
    put16(h + 3, flags);
    put16(h + 5, (unsigned)size);
    rk_store_le32(h + 7, (uint32_t)e->packed_size);
    rk_store_le32(h + 11, (uint32_t)e->unpacked_size);
    h[15] = (uint8_t)host;
    rk_store_le32(h + 16, e->data_crc);
    rk_store_le32(h + 20, unix_to_dos(e->has_mtime ? e->mtime : 0));
    /* RAR 2.9 is also the version of the AES encryption. */
    h[24] = (uint8_t)(e->encrypted && salt ? RK4_UNP_VER_LZ29
                      : e->method || e->encrypted ? w->version
                      : RK4_UNP_VER_WRITE);
    h[25] = (uint8_t)(RK4_METHOD_STORE + e->method);
    put16(h + 26, (unsigned)name_len);
    rk_store_le32(h + 28, (uint32_t)e->attributes);
    if (large) {
        rk_store_le32(h + 32, (uint32_t)(e->packed_size >> 32));
        rk_store_le32(h + 36, (uint32_t)(e->unpacked_size >> 32));
    }
    for (i = 0; i < name_len; i++)
        h[name_pos + i] = (uint8_t)(e->name[i] == '/' ? '\\' : e->name[i]);
    if (salt)
        memcpy(h + name_pos + name_len, e->crypt.salt, RK_RAR3_SALT_LEN);

    put16(h, head_crc(h + 2, size - 2));
    st = write_head(w, h, size);
    free(h);
    return st;
}

/* Write the end of archive block (see RK4_HEAD_ENDARC). */
static rk_status rar4_write_end(rk_writer *w)
{
    /* A volume adds its number (2 bytes), and the flag for more volumes. */
    uint8_t h[RK4_BASE_SIZE + 2] = { 0 };
    unsigned flags = RK4_HFL_SKIP_IF_UNKNOWN;
    unsigned size = RK4_BASE_SIZE;
    if (w->vols) {
        flags |= RK4_EARC_VOLNUMBER | (w->vol_last ? 0 : RK4_EARC_NEXT_VOLUME);
        put16(h + RK4_BASE_SIZE, w->vol_index);
        size += 2;
    }
    h[2] = RK4_HEAD_ENDARC;
    put16(h + 3, flags);
    put16(h + 5, size);
    put16(h, head_crc(h + 2, size - 2));
    return write_head(w, h, size);
}

const rk_format_ops rk_rar4_ops = {
    RK_FORMAT_RAR4, "RAR 4.x", sig4, sizeof sig4,
    rar4_read_main, rar4_read_entry,
    rar4_write_main, rar4_write_entry, rar4_write_end, 0
};

/* Read only: rarkit does not write the RAR 1.3 layout. */
const rk_format_ops rk_rar13_ops = {
    RK_FORMAT_RAR13, "RAR 1.3", sig13, sizeof sig13,
    rar13_read_main, rar13_read_entry,
    NULL, NULL, NULL, 1
};
