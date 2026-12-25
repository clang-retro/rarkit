/*
 * rarkit command - file system access for POSIX and Win32 hosts.
 *
 * SPDX-License-Identifier: MIT
 */
#include "platform.h"

#include "rarkit/rarkit.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef _WIN32
#  include <direct.h>
#  include <io.h>
#  include <sys/utime.h>
#  define WIN_ATTR_READONLY  0x01
#  define WIN_ATTR_DIRECTORY 0x10
#  define WIN_ATTR_ARCHIVE   0x20
#else
#  include <dirent.h>
#  include <utime.h>
#  include <unistd.h>
#endif

int rk_stat(const char *path, rk_fileinfo *info)
{
#ifdef _WIN32
    struct _stat64 st;
    if (_stat64(path, &st))
        return -1;
    info->is_dir = (st.st_mode & _S_IFDIR) != 0;
    info->attributes = info->is_dir ? WIN_ATTR_DIRECTORY : WIN_ATTR_ARCHIVE;
    if (!(st.st_mode & _S_IWRITE))
        info->attributes |= WIN_ATTR_READONLY;
#else
    struct stat st;
    if (stat(path, &st))
        return -1;
    info->is_dir = S_ISDIR(st.st_mode);
    info->attributes = (uint64_t)st.st_mode;
#endif
    info->size = info->is_dir ? 0 : (uint64_t)st.st_size;
    info->mtime = (uint32_t)st.st_mtime;
    return 0;
}

int rk_mkdir(const char *path)
{
    rk_fileinfo fi;
#ifdef _WIN32
    if (_mkdir(path) == 0)
        return 0;
#else
    if (mkdir(path, 0777) == 0)
        return 0;
#endif
    return (rk_stat(path, &fi) == 0 && fi.is_dir) ? 0 : -1;
}

void rk_set_meta(const char *path, uint32_t mtime, uint64_t attributes,
                 uint64_t host_os, int is_dir)
{
#ifdef _WIN32
    struct _utimbuf t;
    t.actime = t.modtime = (time_t)mtime;
    _utime(path, &t);
    if (!is_dir && host_os == RK_HOST_WINDOWS &&
        (attributes & WIN_ATTR_READONLY))
        _chmod(path, _S_IREAD);
#else
    struct utimbuf t;
    mode_t mode;

    /* Unix archives keep the mode. Other hosts get the usual defaults. */
    if (host_os == RK_HOST_UNIX)
        mode = (mode_t)(attributes & 07777);
    else
        mode = is_dir ? 0755 : ((attributes & 0x01) ? 0444 : 0644);
    /* Never give set-user-ID or set-group-ID bits from an archive. */
    mode &= (mode_t)~(S_ISUID | S_ISGID);
    chmod(path, mode);
    t.actime = t.modtime = (time_t)mtime;
    utime(path, &t);
#endif
}

/* Compare two names for qsort. */
static int cmp_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

int rk_list_dir(const char *path, rk_dir_fn fn, void *ctx)
{
    char **names = NULL;
    size_t count = 0, cap = 0, i;
    int rc = 0;

#ifdef _WIN32
    struct _finddata_t fd;
    intptr_t h;
    char *pattern = (char *)malloc(strlen(path) + 3);
    if (!pattern)
        return -1;
    strcpy(pattern, path);
    strcat(pattern, "\\*");
    h = _findfirst(pattern, &fd);
    free(pattern);
    if (h == -1)
        return -1;
    do {
        const char *n = fd.name;
#else
    struct dirent *de;
    DIR *d = opendir(path);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        const char *n = de->d_name;
#endif
        char *copy;
        if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0)
            continue;
        if (count == cap) {
            char **nn;
            cap = cap ? cap * 2 : 32;
            nn = (char **)realloc(names, cap * sizeof *names);
            if (!nn) {
                rc = -1;
                break;
            }
            names = nn;
        }
        copy = (char *)malloc(strlen(n) + 1);
        if (!copy) {
            rc = -1;
            break;
        }
        strcpy(copy, n);
        names[count++] = copy;
#ifdef _WIN32
    } while (_findnext(h, &fd) == 0);
    _findclose(h);
#else
    }
    closedir(d);
#endif

    if (rc == 0 && count)
        qsort(names, count, sizeof *names, cmp_names);
    for (i = 0; i < count; i++) {
        if (rc == 0)
            rc = fn(ctx, names[i]);
        free(names[i]);
    }
    free(names);
    return rc;
}

int rk_same_file(const char *a, const char *b)
{
#ifdef _WIN32
    /* Without inode numbers, compare the full path names. */
    char fa[_MAX_PATH], fb[_MAX_PATH];
    if (!_fullpath(fa, a, sizeof fa) || !_fullpath(fb, b, sizeof fb))
        return 0;
    return _stricmp(fa, fb) == 0;
#else
    struct stat sa, sb;
    if (stat(a, &sa) || stat(b, &sb))
        return 0;
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
#endif
}
