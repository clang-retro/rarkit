/*
 * rarkit command - create, list, test and extract RAR archives.
 *
 *   rarkit a [-4|-2] [-b] [-mN] archive.rar path...   add files
 *   rarkit l archive.rar                list entries
 *   rarkit t archive.rar                test checksums
 *   rarkit x [-y] archive.rar [dir]     extract
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/rarkit.h"
#include "rarkit/rar4.h"

#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#  define PATH_SEP '\\'
#else
#  define PATH_SEP '/'
#endif

/* Exit codes. */
enum { EXIT_OK = 0, EXIT_WARN = 1, EXIT_FATAL = 2, EXIT_CRC = 3, EXIT_USAGE = 7,
       EXIT_PASSWORD = 11 };

/* The password of the -p option, or NULL. */
static const char *password;

/* Show the command summary and return the usage exit code. */
static int usage(void)
{
    fputs("rarkit - archiver for the RAR 1.5 to 5.0 formats\n"
          "\n"
          "usage:\n"
          "  rarkit a [-4|-2|-15] [-b] [-mN] [-s] [-pPW|-hpPW] [-vSIZE] archive.rar path...\n"
          "                                       create an archive\n"
          "  rarkit l [-pPW] archive.rar          list the contents\n"
          "  rarkit t [-pPW] archive.rar          test the checksums\n"
          "  rarkit x [-y] [-pPW] archive.rar [dir]  extract the files\n"
          "\n"
          "  -4  write the RAR 1.5 to 4.x format, not RAR 5.0\n"
          "  -2  as -4, but compress with the RAR 2.0 algorithm, which\n"
          "      RAR 2.x can extract (no password)\n"
          "  -15 as -2, but with the RAR 1.5 algorithm, for RAR 1.5;\n"
          "      -p uses the weak RAR 1.5 cipher\n"
          "  -b  store BLAKE2sp checksums, not CRC32 (RAR 5.0 only)\n"
          "  -mN compression level: 0 store, 1 fastest to 5 smallest,\n"
          "      3 if not given\n"
          "  -s  solid archive: smaller for many similar files\n"
          "  -pPW  password PW: encrypt the file data (a), or read\n"
          "        encrypted files and headers (l, t, x)\n"
          "  -hpPW password PW: encrypt the file data and the headers\n"
          "  -vSIZE make volumes of SIZE bytes; k, m, g: 1024, 1024^2,\n"
          "        1024^3 (a.part1.rar, a.part2.rar; with -4: a.rar, a.r00)\n"
          "  -y  replace files that exist\n", stderr);
    return EXIT_USAGE;
}

/* ------------------------------------------------------------- adding */

/* State for the "a" command. */
typedef struct add_ctx {
    rk_writer   w;
    const char *archive;     /* the first volume */
    char      **volumes;     /* names of the volumes after the first */
    unsigned    nvolumes;
    int         warnings;
    rk_status   fatal;
} add_ctx;

/*
 * Return 1 if a path is the archive or one of its volumes, so that the
 * archive does not add itself.
 */
static int is_archive(const add_ctx *a, const char *path)
{
    unsigned i;
    if (rk_same_file(path, a->archive))
        return 1;
    for (i = 0; i < a->nvolumes; i++)
        if (rk_same_file(path, a->volumes[i]))
            return 1;
    return 0;
}

/*
 * Create the next volume (rk_wvolume_fn).
 *   ctx   - the add state.
 *   index - the volume number: 1 for the second volume.
 * Returns the stream, or NULL with a message.
 */
static FILE *create_volume(void *ctx, unsigned index)
{
    add_ctx *a = (add_ctx *)ctx;
    char name[4096], **names;
    FILE *fp;

    if (rk_volume_name(a->archive, index, rk_writer_new_naming(&a->w), name,
                       sizeof name) != RK_OK)
        return NULL;
    names = (char **)realloc(a->volumes, (a->nvolumes + 1) * sizeof *names);
    if (!names)
        return NULL;
    a->volumes = names;
    a->volumes[a->nvolumes] = (char *)malloc(strlen(name) + 1);
    if (!a->volumes[a->nvolumes])
        return NULL;
    strcpy(a->volumes[a->nvolumes++], name);
    fp = fopen(name, "wb");
    if (!fp)
        fprintf(stderr, "rarkit: cannot create %s\n", name);
    else
        printf("Volume  %s\n", name);
    return fp;
}

/*
 * Read a volume size: a number with an optional k, m or g (1024, 1024^2,
 * 1024^3).
 * Returns the size, or 0 if the text is not valid.
 */
static uint64_t parse_size(const char *t)
{
    uint64_t v = 0;
    if (*t < '0' || *t > '9')
        return 0;
    for (; *t >= '0' && *t <= '9'; t++) {
        if (v > (UINT64_MAX - 9) / 10)
            return 0;
        v = v * 10 + (uint64_t)(*t - '0');
    }
    switch (*t) {
    case 0:              return v;
    case 'k': case 'K':  v <<= 10; break;
    case 'm': case 'M':  v <<= 20; break;
    case 'g': case 'G':  v <<= 30; break;
    default:             return 0;
    }
    return t[1] == 0 ? v : 0;
}

/*
 * Make the name of the first volume. RAR 5.0: a.rar becomes a.part1.rar.
 * RAR 4.x: the name does not change (the next volumes are a.r00 ...).
 *   name   - the archive name that the user gave.
 *   format - the archive format.
 * Returns a new string, or NULL.
 */
static char *first_volume_name(const char *name, rk_format format)
{
    size_t n = strlen(name);
    char *out = (char *)malloc(n + 16);
    if (!out)
        return NULL;
    strcpy(out, name);
    if (format == RK_FORMAT_RAR5) {
        if (n >= 4 && name[n - 4] == '.' && (name[n - 3] | 0x20) == 'r' &&
            (name[n - 2] | 0x20) == 'a' && (name[n - 1] | 0x20) == 'r')
            out[n - 4] = 0;
        strcat(out, ".part1.rar");
    }
    return out;
}

/* Give file bytes to the writer. */
static long file_source(void *ctx, void *buf, size_t len)
{
    FILE *fp = (FILE *)ctx;
    size_t got = fread(buf, 1, len, fp);
    if (got == 0 && ferror(fp))
        return -1;
    return (long)got;
}

/*
 * Make the archive name of a host path: '/' separators, without a drive,
 * leading separators, "." parts or ".." parts.
 *   path - the host path.
 *   out  - receives the name.
 * Returns 0, or -1 if nothing is left of the name.
 */
static int archive_name(const char *path, char out[RK_NAME_MAX])
{
    size_t n = 0;
    const char *p = path;

    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
        p[1] == ':')
        p += 2;
    while (*p) {
        const char *s = p;
        size_t len;
        while (*p && *p != '/' && *p != PATH_SEP)
            p++;
        len = (size_t)(p - s);
        if (*p)
            p++;
        if (len == 0 || (len == 1 && s[0] == '.') ||
            (len == 2 && s[0] == '.' && s[1] == '.'))
            continue;
        if (n + len + 2 >= RK_NAME_MAX)
            return -1;
        if (n)
            out[n++] = '/';
        memcpy(out + n, s, len);
        n += len;
    }
    out[n] = 0;
    return n ? 0 : -1;
}

static int add_path(add_ctx *a, const char *path);

/* Context for one directory walk step. */
typedef struct walk_ctx {
    add_ctx    *a;
    const char *dir;
} walk_ctx;

/* Add one directory member, then continue the walk. */
static int add_child(void *ctx, const char *name)
{
    walk_ctx *wc = (walk_ctx *)ctx;
    size_t dl = strlen(wc->dir), nl = strlen(name);
    char *child = (char *)malloc(dl + nl + 2);
    int rc;
    if (!child)
        return -1;
    memcpy(child, wc->dir, dl);
    if (dl && wc->dir[dl - 1] != '/' && wc->dir[dl - 1] != PATH_SEP)
        child[dl++] = PATH_SEP;
    memcpy(child + dl, name, nl + 1);
    rc = add_path(wc->a, child);
    free(child);
    return rc;
}

/*
 * Add one path to the archive. Directories are added with their contents.
 *   a    - the command state.
 *   path - the host path.
 * Returns 0, or nonzero after a fatal error.
 */
static int add_path(add_ctx *a, const char *path)
{
    static rk_entry e;   /* large; one at a time, the walk does not nest it */
    rk_fileinfo fi;
    rk_status st;

    if (rk_stat(path, &fi)) {
        fprintf(stderr, "rarkit: cannot open %s\n", path);
        a->warnings++;
        return 0;
    }
    if (is_archive(a, path))
        return 0;

    memset(&e, 0, sizeof e);
    if (archive_name(path, e.name)) {
        if (!fi.is_dir) {
            fprintf(stderr, "rarkit: bad name %s\n", path);
            a->warnings++;
            return 0;
        }
    } else {
        e.is_dir = fi.is_dir;
        e.has_mtime = 1;
        e.mtime = fi.mtime;
        e.attributes = fi.attributes;
#ifdef _WIN32
        e.host_os = RK_HOST_WINDOWS;
#else
        e.host_os = RK_HOST_UNIX;
#endif
        e.unpacked_size = fi.size;

        if (fi.is_dir) {
            st = rk_writer_add(&a->w, &e, NULL, NULL);
        } else {
            FILE *fp = fopen(path, "rb");
            if (!fp) {
                fprintf(stderr, "rarkit: cannot open %s\n", path);
                a->warnings++;
                return 0;
            }
            st = rk_writer_add(&a->w, &e, file_source, fp);
            fclose(fp);
        }
        if (st != RK_OK) {
            fprintf(stderr, "rarkit: %s: %s\n", path, rk_strerror(st));
            a->fatal = st;
            return 1;
        }
        printf("Adding  %s\n", e.name);
    }

    if (fi.is_dir) {
        walk_ctx wc;
        int rc;
        wc.a = a;
        wc.dir = path;
        rc = rk_list_dir(path, add_child, &wc);
        if (rc < 0) {
            fprintf(stderr, "rarkit: cannot read directory %s\n", path);
            a->warnings++;
            return 0;
        }
        return rc;
    }
    return 0;
}

/* The "a" command. */
static int cmd_add(int argc, char **argv)
{
    add_ctx a;
    rk_hash hash = RK_HASH_CRC32;
    rk_format format = RK_FORMAT_RAR5;
    FILE *fp;
    int i = 0, level = -1, solid = 0, headers = 0;
    unsigned version = 0;   /* RAR 4.x algorithm: 0 for the default */
    uint64_t volume_size = 0;
    char *first = NULL;
    unsigned v;
    rk_status st;

    for (; i < argc && argv[i][0] == '-'; i++) {
        if (strcmp(argv[i], "-b") == 0)
            hash = RK_HASH_BLAKE2;
        else if (strcmp(argv[i], "-4") == 0)
            format = RK_FORMAT_RAR4;
        else if (strcmp(argv[i], "-2") == 0) {
            format = RK_FORMAT_RAR4;
            version = RK4_UNP_VER_LZ20;
        } else if (strcmp(argv[i], "-15") == 0) {
            format = RK_FORMAT_RAR4;
            version = RK4_UNP_VER_LZ15;
        }
        else if (strcmp(argv[i], "-s") == 0)
            solid = 1;
        else if (strncmp(argv[i], "-hp", 3) == 0 && argv[i][3]) {
            password = argv[i] + 3;
            headers = 1;
        } else if (strncmp(argv[i], "-p", 2) == 0 && argv[i][2])
            password = argv[i] + 2;
        else if (strncmp(argv[i], "-v", 2) == 0) {
            volume_size = parse_size(argv[i] + 2);
            if (volume_size < RK_VOLUME_MIN) {
                fprintf(stderr, "rarkit: -v needs a size of %d bytes or more\n",
                        RK_VOLUME_MIN);
                return EXIT_USAGE;
            }
        } else if (strncmp(argv[i], "-m", 2) == 0 && argv[i][2] >= '0' &&
                 argv[i][2] <= '5' && argv[i][3] == 0)
            level = argv[i][2] - '0';
        else
            return usage();
    }
    if (format == RK_FORMAT_RAR4 && hash == RK_HASH_BLAKE2) {
        fputs("rarkit: -b needs the RAR 5.0 format\n", stderr);
        return EXIT_USAGE;
    }
    if (version == RK4_UNP_VER_LZ20 && password) {
        fputs("rarkit: -2 cannot be used with a password\n", stderr);
        return EXIT_USAGE;
    }
    if (version == RK4_UNP_VER_LZ15 && headers) {
        fputs("rarkit: -15 cannot encrypt headers (use -p)\n", stderr);
        return EXIT_USAGE;
    }
    if (hash == RK_HASH_BLAKE2 && password && volume_size) {
        /* See rk_writer_set_volumes. */
        fputs("rarkit: -b cannot be used with a password and -v\n", stderr);
        return EXIT_USAGE;
    }
    if (level < 0)
        level = 3;
    if (solid && level == 0) {
        fputs("rarkit: -s needs compression (-m1 to -m5)\n", stderr);
        return EXIT_USAGE;
    }
    if (argc - i < 2)
        return usage();

    memset(&a, 0, sizeof a);
    a.archive = argv[i++];
    if (volume_size) {
        first = first_volume_name(a.archive, format);
        if (!first)
            return EXIT_FATAL;
        a.archive = first;
    }
    fp = fopen(a.archive, "wb");
    if (!fp) {
        fprintf(stderr, "rarkit: cannot create %s\n", a.archive);
        return EXIT_FATAL;
    }
    st = rk_writer_open(&a.w, fp, format, hash);
    if (st == RK_OK)
        st = rk_writer_set_level(&a.w, level);
    if (st == RK_OK && solid)
        st = rk_writer_set_solid(&a.w, 1);
    if (st == RK_OK && version)
        st = rk_writer_set_version(&a.w, version);
    if (st == RK_OK && password)
        st = rk_writer_set_password(&a.w, password, headers);
    if (st == RK_OK && volume_size)
        st = rk_writer_set_volumes(&a.w, volume_size, create_volume, &a);
    for (; st == RK_OK && i < argc; i++)
        if (add_path(&a, argv[i]))
            st = a.fatal;
    {
        /* Close also after an error: it frees the state and the volumes. */
        rk_status cs = rk_writer_close(&a.w);
        if (st == RK_OK)
            st = cs;
    }
    if (fclose(fp) && st == RK_OK)
        st = RK_E_IO;
    if (st != RK_OK) {
        fprintf(stderr, "rarkit: %s\n", rk_strerror(st));
        remove(a.archive);
    }
    for (v = 0; v < a.nvolumes; v++) {
        if (st != RK_OK)
            remove(a.volumes[v]);
        free(a.volumes[v]);
    }
    free(a.volumes);
    free(first);
    if (st != RK_OK)
        return EXIT_FATAL;
    return a.warnings ? EXIT_WARN : EXIT_OK;
}

/* ------------------------------------------------- reading the archive */

/* Called for each entry by for_each_entry. Returns an exit code. */
typedef int (*entry_fn)(void *ctx, rk_reader *r, rk_entry *e);

/*
 * Open a later volume of the archive (rk_volume_fn).
 *   ctx        - the name of the volume that the user gave.
 *   index      - the volume number, counted from that volume.
 *   new_naming - the naming style of the archive.
 * Returns the open stream, or NULL with a message.
 */
static FILE *open_volume(void *ctx, unsigned index, int new_naming)
{
    char name[4096];
    FILE *fp = NULL;
    if (rk_volume_name((const char *)ctx, index, new_naming, name,
                       sizeof name) == RK_OK)
        fp = fopen(name, "rb");
    if (!fp)
        fprintf(stderr, "rarkit: cannot open the next volume %s\n",
                rk_volume_name((const char *)ctx, index, new_naming, name,
                               sizeof name) == RK_OK ? name : "(no name)");
    return fp;
}

/*
 * Open an archive and call fn for each file entry. Service entries
 * (comments, quick open data, recovery records) are skipped.
 *   path - the archive.
 *   fn   - called for each file entry.
 *   ctx  - passed to fn.
 * Returns the highest exit code.
 */
static int for_each_entry(const char *path, entry_fn fn, void *ctx)
{
    static rk_entry e;
    rk_reader r;
    rk_status st;
    int worst = EXIT_OK;
    FILE *fp = fopen(path, "rb");

    if (!fp) {
        fprintf(stderr, "rarkit: cannot open %s\n", path);
        return EXIT_FATAL;
    }
    st = rk_reader_open_password(&r, fp, password);
    if (st == RK_E_PASSWORD) {
        fprintf(stderr, "rarkit: %s: the headers are encrypted: %s\n",
                path, password ? "wrong password" : "give the password (-p)");
        fclose(fp);
        return EXIT_PASSWORD;
    }
    if (st == RK_OK)
        st = rk_reader_set_volumes(&r, open_volume, (void *)path);
    while (st == RK_OK) {
        st = rk_reader_next(&r, &e);
        if (st == RK_OK) {
            int rc = fn(ctx, &r, &e);
            if (rc > worst)
                worst = rc;
        }
    }
    if (st != RK_EOF) {
        fprintf(stderr, "rarkit: %s: %s\n", path, rk_strerror(st));
        worst = st == RK_E_CRC ? EXIT_CRC : EXIT_FATAL;
    }
    rk_reader_close(&r);
    fclose(fp);
    return worst;
}


/* Print one line of the "l" command. */
static int list_entry(void *ctx, rk_reader *r, rk_entry *e)
{
    time_t t = (time_t)e->mtime;
    struct tm *tm = gmtime(&t);
    char date[32] = "";
    (void)r;
    (void)ctx;
    if (e->has_mtime && tm)
        strftime(date, sizeof date, "%Y-%m-%d %H:%M", tm);
    printf("%12llu %12llu %-7s %-16s %s%s\n",
           (unsigned long long)e->unpacked_size,
           (unsigned long long)e->packed_size, e->method_text, date, e->name,
           e->is_dir ? "/" : "");
    return EXIT_OK;
}

/*
 * Take the -p option of the read commands.
 *   argc, argv - the arguments after the command.
 *   i          - the first argument; moves past -p.
 */
static void take_password(int argc, char **argv, int *i)
{
    if (*i < argc && strncmp(argv[*i], "-p", 2) == 0 && argv[*i][2]) {
        password = argv[*i] + 2;
        (*i)++;
    }
}

/* The "l" command. */
static int cmd_list(int argc, char **argv)
{
    int i = 0;
    take_password(argc, argv, &i);
    argc -= i;
    argv += i;
    if (argc != 1)
        return usage();
    printf("%12s %12s %-7s %-16s %s\n", "Size", "Packed", "Method", "Modified (UTC)", "Name");
    return for_each_entry(argv[0], list_entry, NULL);
}

/*
 * Report the result of unpacking one entry.
 * Returns the exit code for the result.
 */
static int report(const rk_entry *e, rk_status st)
{
    if (st == RK_OK) {
        printf("OK      %s\n", e->name);
        return EXIT_OK;
    }
    if (st == RK_E_UNSUPPORTED && (e->split & RK_SPLIT_BEFORE)) {
        printf("SKIP    %s (starts in the volume before)\n", e->name);
        return EXIT_WARN;
    }
    if (st == RK_E_UNSUPPORTED) {
        printf("SKIP    %s (%s, method %s)\n", e->name,
               e->encrypted ? "encrypted" : "not supported", e->method_text);
        return EXIT_WARN;
    }
    printf("ERROR   %s: %s\n", e->name, rk_strerror(st));
    if (st == RK_E_PASSWORD)
        return EXIT_PASSWORD;
    return st == RK_E_CRC ? EXIT_CRC : EXIT_FATAL;
}

/* Test one entry without writing it. */
static int test_entry(void *ctx, rk_reader *r, rk_entry *e)
{
    (void)ctx;
    if (e->is_dir)
        return EXIT_OK;
    if (e->redir_type) {
        printf("SKIP    %s (link)\n", e->name);
        return EXIT_WARN;
    }
    return report(e, rk_reader_unpack(r, e, NULL, NULL));
}

/* The "t" command. */
static int cmd_test(int argc, char **argv)
{
    int i = 0;
    take_password(argc, argv, &i);
    argc -= i;
    argv += i;
    if (argc != 1)
        return usage();
    return for_each_entry(argv[0], test_entry, NULL);
}

/* ---------------------------------------------------------- extracting */

typedef struct extract_ctx {
    const char *dest;
    int         overwrite;
} extract_ctx;

/*
 * Check that an archive name is safe to extract below the target
 * directory: not absolute, no "..", no empty parts, and on Windows
 * no drive letters, backslashes or colons.
 * Returns 1 if the name is safe.
 */
static int name_is_safe(const char *name)
{
    const char *p = name;
    if (*p == 0 || *p == '/')
        return 0;
    while (*p) {
        const char *s = p;
        size_t len;
        while (*p && *p != '/') {
#ifdef _WIN32
            if (*p == '\\' || *p == ':')
                return 0;
#endif
            p++;
        }
        len = (size_t)(p - s);
        if (len == 0 || (len == 2 && s[0] == '.' && s[1] == '.'))
            return 0;
        if (*p)
            p++;
    }
    return 1;
}

/*
 * Make the host path for an archive name below the target directory.
 * Returns a new string, or NULL if out of memory.
 */
static char *host_path(const char *dest, const char *name)
{
    size_t dl = strlen(dest), nl = strlen(name), i;
    char *out = (char *)malloc(dl + nl + 2);
    if (!out)
        return NULL;
    memcpy(out, dest, dl);
    if (dl && dest[dl - 1] != '/' && dest[dl - 1] != PATH_SEP)
        out[dl++] = PATH_SEP;
    for (i = 0; i <= nl; i++)
        out[dl + i] = name[i] == '/' ? PATH_SEP : name[i];
    return out;
}

/* Make each parent directory of a host path. Returns 0 on success. */
static int make_parents(char *path, size_t skip)
{
    size_t i;
    for (i = skip + 1; path[i]; i++) {
        if (path[i] == PATH_SEP) {
            int rc;
            path[i] = 0;
            rc = rk_mkdir(path);
            path[i] = PATH_SEP;
            if (rc)
                return -1;
        }
    }
    return 0;
}

/* Write unpacked bytes to the output file. */
static int file_sink(void *ctx, const void *data, size_t len)
{
    return fwrite(data, 1, len, (FILE *)ctx) == len ? 0 : -1;
}

/* Extract one entry. */
static int extract_entry(void *ctx, rk_reader *r, rk_entry *e)
{
    extract_ctx *x = (extract_ctx *)ctx;
    int is_dir = e->is_dir;
    uint32_t mtime = e->has_mtime ? (uint32_t)e->mtime : (uint32_t)time(NULL);
    char *path;
    rk_status st;
    FILE *fp;
    int rc;

    if (!name_is_safe(e->name)) {
        printf("SKIP    %s (unsafe name)\n", e->name);
        return EXIT_WARN;
    }
    if (e->redir_type) {
        printf("SKIP    %s (links are not extracted)\n", e->name);
        return EXIT_WARN;
    }
    path = host_path(x->dest, e->name);
    if (!path || make_parents(path, strlen(x->dest))) {
        printf("ERROR   %s: cannot make directory\n", e->name);
        free(path);
        return EXIT_FATAL;
    }

    if (is_dir) {
        rc = rk_mkdir(path) ? EXIT_FATAL : EXIT_OK;
        if (rc == EXIT_OK)
            rk_set_meta(path, mtime, e->attributes, e->host_os, 1);
        free(path);
        return rc;
    }

    if (!x->overwrite && (fp = fopen(path, "rb")) != NULL) {
        fclose(fp);
        printf("SKIP    %s (exists, use -y)\n", e->name);
        free(path);
        return EXIT_WARN;
    }
    fp = fopen(path, "wb");
    if (!fp) {
        printf("ERROR   %s: cannot create\n", e->name);
        free(path);
        return EXIT_FATAL;
    }
    st = rk_reader_unpack(r, e, file_sink, fp);
    if (fclose(fp) && st == RK_OK)
        st = RK_E_IO;
    if (st == RK_OK)
        rk_set_meta(path, mtime, e->attributes, e->host_os, 0);
    else
        remove(path);
    free(path);
    return report(e, st);
}

/* The "x" command. */
static int cmd_extract(int argc, char **argv)
{
    extract_ctx x;
    int i = 0;

    x.overwrite = 0;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        if (strcmp(argv[i], "-y") == 0)
            x.overwrite = 1;
        else if (strncmp(argv[i], "-p", 2) == 0 && argv[i][2])
            password = argv[i] + 2;
        else
            return usage();
    }
    if (argc - i < 1 || argc - i > 2)
        return usage();
    x.dest = argc - i == 2 ? argv[i + 1] : ".";
    if (rk_mkdir(x.dest)) {
        fprintf(stderr, "rarkit: cannot make %s\n", x.dest);
        return EXIT_FATAL;
    }
    return for_each_entry(argv[i], extract_entry, &x);
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][1] != 0)
        return usage();
    switch (argv[1][0]) {
    case 'a': return cmd_add(argc - 2, argv + 2);
    case 'l': return cmd_list(argc - 2, argv + 2);
    case 't': return cmd_test(argc - 2, argv + 2);
    case 'x': return cmd_extract(argc - 2, argv + 2);
    default:  return usage();
    }
}
