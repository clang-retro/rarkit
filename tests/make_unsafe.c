/*
 * rarkit test helper: write an archive with names that must not be
 * extracted ("../", absolute, empty parts), and one safe name.
 *
 * Usage: make_unsafe out.rar
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rarkit.h"

#include <stdio.h>
#include <string.h>

/* Give the bytes of a short string once. */
static long str_source(void *ctx, void *buf, size_t len)
{
    const char **s = (const char **)ctx;
    size_t n = strlen(*s);
    if (n > len)
        n = len;
    memcpy(buf, *s, n);
    *s += n;
    return (long)n;
}

int main(int argc, char **argv)
{
    static const char *names[] = { "../evil.txt", "/abs.txt", "a//b.txt",
                                   "x/../../evil2.txt", "safe.txt" };
    static rk_entry e;
    rk_writer w;
    size_t i;
    FILE *fp;

    if (argc != 2 || !(fp = fopen(argv[1], "wb")))
        return 2;
    if (rk_writer_open(&w, fp, RK_FORMAT_RAR5, RK_HASH_CRC32) != RK_OK)
        return 2;
    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        const char *data = "data\n";
        memset(&e, 0, sizeof e);
        strcpy(e.name, names[i]);
        e.unpacked_size = strlen(data);
        if (rk_writer_add(&w, &e, str_source, &data) != RK_OK)
            return 2;
    }
    if (rk_writer_close(&w) != RK_OK || fclose(fp))
        return 2;
    return 0;
}
