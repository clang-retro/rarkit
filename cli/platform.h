/*
 * rarkit command - file system access for each host.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_PLATFORM_H
#define RARKIT_PLATFORM_H

#include <stdint.h>

/* File values that go into an archive entry. */
typedef struct rk_fileinfo {
    int      is_dir;
    uint64_t size;
    uint32_t mtime;       /* Unix seconds */
    uint64_t attributes;  /* Unix mode, or Windows attributes */
} rk_fileinfo;

/*
 * Get the values of a file or directory.
 *   path - the host path.
 *   info - receives the values.
 * Returns 0 on success.
 */
int rk_stat(const char *path, rk_fileinfo *info);

/*
 * Make one directory. An existing directory is not an error.
 * Returns 0 on success.
 */
int rk_mkdir(const char *path);

/*
 * Set the modification time and the attributes of an extracted file.
 *   path       - the host path.
 *   mtime      - Unix seconds.
 *   attributes - the stored attributes.
 *   host_os    - the host that wrote the attributes (RK_HOST_*).
 *   is_dir     - nonzero for a directory.
 */
void rk_set_meta(const char *path, uint32_t mtime, uint64_t attributes,
                 uint64_t host_os, int is_dir);

/* Called for each name in a directory, without "." and "..". */
typedef int (*rk_dir_fn)(void *ctx, const char *name);

/*
 * List a directory. Names are given in sorted order, so archives are
 * the same on each run.
 *   path - the directory.
 *   fn   - called for each name. A nonzero result stops the list.
 *   ctx  - passed to fn.
 * Returns 0 on success, or the nonzero result of fn, or -1 on error.
 */
int rk_list_dir(const char *path, rk_dir_fn fn, void *ctx);

/* Return 1 if the two paths name the same file. */
int rk_same_file(const char *a, const char *b);

#endif
