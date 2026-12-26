/*
 * rarkit test helper: write RAR 1.3 archives (signature "RE~^").
 *
 * rarkit only reads this layout, and no RAR 1.3 archives from the wild
 * were found. This helper writes the layout of docs/format-sources.md
 * ("RAR 1.3 and 1.4"), so that tests/rar13.sh can check the reader, and
 * check the stored archives with unrar.
 *
 * Usage: make_rar13 dir
 * Writes dir/stored.rar, comment.rar, psw.rar (password "password"),
 * packed.rar (compressed, solid) and bad.rar (a changed data byte).
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/checksum.h"
#include "../src/codec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DOS_TIME 0x5A2B6000u   /* 2025-01-11 12:00:00 */

/* A growing byte buffer. */
typedef struct buf {
    unsigned char *p;
    size_t len, cap;
} buf;

/* Append bytes. Exits when there is no memory. */
static void put(buf *b, const void *d, size_t n)
{
    if (b->len + n > b->cap) {
        b->cap = (b->len + n) * 2;
        b->p = (unsigned char *)realloc(b->p, b->cap);
        if (!b->p)
            exit(2);
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}

/* Append a little-endian number of n bytes. */
static void put_le(buf *b, unsigned long v, int n)
{
    unsigned char c[4];
    int i;
    for (i = 0; i < n; i++)
        c[i] = (unsigned char)(v >> (8 * i));
    put(b, c, (size_t)n);
}

/* Start an archive: signature, header size, flags, and a comment. */
static void main_header(buf *b, unsigned flags, const char *comment)
{
    size_t n = comment ? strlen(comment) : 0;
    put(b, "RE~^", 4);
    put_le(b, (unsigned long)(7 + (comment ? 2 + n : 0)), 2);
    put_le(b, flags | (comment ? 0x02 : 0), 1);
    if (comment) {
        put_le(b, (unsigned long)n, 2);
        put(b, comment, n);
    }
}

/*
 * Append one file.
 *   b             - the archive.
 *   name          - the name.
 *   data, n       - the stored bytes (packed or encrypted).
 *   unp, unp_len  - the file bytes, for the checksum.
 *   flags, method - the header values.
 */
static void file(buf *b, const char *name, const unsigned char *data,
                 size_t n, const unsigned char *unp, size_t unp_len,
                 unsigned flags, unsigned method)
{
    size_t nl = strlen(name);
    put_le(b, (unsigned long)n, 4);
    put_le(b, (unsigned long)unp_len, 4);
    put_le(b, rk_sum16(0, unp, unp_len), 2);
    put_le(b, (unsigned long)(21 + nl), 2);
    put_le(b, DOS_TIME, 4);
    put_le(b, 0x20, 1);       /* archive attribute */
    put_le(b, flags, 1);
    put_le(b, 2, 1);          /* RAR 1.3 */
    put_le(b, (unsigned long)nl, 1);
    put_le(b, method, 1);
    put(b, name, nl);
    put(b, data, n);
}

/* Encrypt with the RAR 1.3 cipher: add a key stream byte to each byte. */
static void crypt13(const char *pw, unsigned char *d, size_t n)
{
    unsigned char k0 = 0, k1 = 0, k2 = 0;
    for (; *pw; pw++) {
        unsigned char c = (unsigned char)*pw;
        k0 = (unsigned char)(k0 + c);
        k1 ^= c;
        k2 = (unsigned char)(k2 + c);
        k2 = (unsigned char)((k2 << 1) | (k2 >> 7));
    }
    while (n--) {
        k1 = (unsigned char)(k1 + k2);
        k0 = (unsigned char)(k0 + k1);
        *d = (unsigned char)(*d + k0);
        d++;
    }
}

/* Write a buffer to dir/name. */
static void save(const char *dir, const char *name, const buf *b)
{
    char path[1024];
    FILE *fp;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    fp = fopen(path, "wb");
    if (!fp || fwrite(b->p, 1, b->len, fp) != b->len || fclose(fp)) {
        fprintf(stderr, "make_rar13: cannot write %s\n", path);
        exit(2);
    }
}

/* Memory source and sink for the RAR 1.5 encoder. */
typedef struct mem {
    const unsigned char *p;
    size_t left;
} mem;

static long mem_read(void *ctx, void *out, size_t len)
{
    mem *m = (mem *)ctx;
    if (len > m->left)
        len = m->left;
    memcpy(out, m->p, len);
    m->p += len;
    m->left -= len;
    return (long)len;
}

static int buf_write(void *ctx, const void *d, size_t n)
{
    put((buf *)ctx, d, n);
    return 0;
}

/* Compress with the RAR 1.5 algorithm, as one file of a solid stream. */
static void pack15(const unsigned char *d, size_t n, void **state, int solid,
                   buf *out)
{
    rk_pack_args a;
    mem m;
    m.p = d;
    m.left = n;
    memset(&a, 0, sizeof a);
    a.in = mem_read;
    a.in_ctx = &m;
    a.unpacked = n;
    a.out = buf_write;
    a.out_ctx = out;
    a.level = 3;
    a.state = state;
    a.solid = solid;
    if (rk_rar15_pack(&a) != RK_OK)
        exit(2);
}

int main(int argc, char **argv)
{
    static const char text[] = "hello world\r\n";
    unsigned char bin[768], enc[768], *big;
    size_t i, big_len = 20000;
    buf b = { 0 }, p1 = { 0 }, p2 = { 0 };
    void *state = NULL;

    if (argc != 2) {
        fputs("usage: make_rar13 dir\n", stderr);
        return 2;
    }
    for (i = 0; i < sizeof bin; i++)
        bin[i] = (unsigned char)i;
    big = (unsigned char *)malloc(big_len);
    if (!big)
        return 2;
    for (i = 0; i < big_len; i++)
        big[i] = (unsigned char)("RAR 1.3 test line\r\n"[i % 19] + (i / 1900));

    main_header(&b, 0, NULL);
    file(&b, "HELLO.TXT", (const unsigned char *)text, 13,
         (const unsigned char *)text, 13, 0, 0);
    file(&b, "BIN.DAT", bin, sizeof bin, bin, sizeof bin, 0, 0);
    save(argv[1], "stored.rar", &b);

    /* The same files, then one byte changed in the second file. */
    b.p[b.len - 100] ^= 1;
    save(argv[1], "bad.rar", &b);

    b.len = 0;
    main_header(&b, 0, "Archive comment");
    file(&b, "HELLO.TXT", (const unsigned char *)text, 13,
         (const unsigned char *)text, 13, 0, 0);
    save(argv[1], "comment.rar", &b);

    b.len = 0;
    main_header(&b, 0, NULL);
    memcpy(enc, text, 13);
    crypt13("password", enc, 13);
    file(&b, "HELLO.TXT", enc, 13, (const unsigned char *)text, 13, 0x04, 0);
    memcpy(enc, bin, sizeof bin);
    crypt13("password", enc, sizeof bin);
    file(&b, "BIN.DAT", enc, sizeof bin, bin, sizeof bin, 0x04, 0);
    save(argv[1], "psw.rar", &b);

    /* Two compressed files of a solid archive (main flag 0x08). */
    b.len = 0;
    main_header(&b, 0x08, NULL);
    pack15(big, big_len, &state, 0, &p1);
    pack15(big, big_len, &state, 1, &p2);
    rk_rar15_pack_free(state);
    file(&b, "BIG1.TXT", p1.p, p1.len, big, big_len, 0, 3);
    file(&b, "BIG2.TXT", p2.p, p2.len, big, big_len, 0, 3);
    save(argv[1], "packed.rar", &b);

    free(b.p);
    free(p1.p);
    free(p2.p);
    free(big);
    return 0;
}
