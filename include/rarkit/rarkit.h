/*
 * rarkit - archive reader and writer for the RAR 1.5 to 4.x and RAR 5.0
 * archive formats.
 *
 * The reader finds the format from the signature. The writer makes the
 * format that the caller selects. Format details are in rar4.h and rar5.h.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RARKIT_H
#define RARKIT_RARKIT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Archive formats. */
typedef enum rk_format {
    RK_FORMAT_RAR13 = 3,  /* RAR 1.3 and 1.4 layout (read only) */
    RK_FORMAT_RAR4 = 4,   /* RAR 1.5 to 4.x layout */
    RK_FORMAT_RAR5 = 5    /* RAR 5.0 layout */
} rk_format;

/* Result codes. Negative values are errors. */
typedef enum rk_status {
    RK_OK            = 0,
    RK_EOF           = 1,  /* no more entries */
    RK_E_IO          = -1, /* read, write or seek failed */
    RK_E_FORMAT      = -2, /* the data is not a valid archive */
    RK_E_CRC         = -3, /* a header or data checksum does not match */
    RK_E_UNSUPPORTED = -4, /* a valid feature that rarkit cannot handle */
    RK_E_NOMEM       = -5,
    RK_E_ARG         = -6, /* the caller gave a bad argument */
    RK_E_PASSWORD    = -7, /* the password is missing or wrong */
    RK_E_VOLUME      = -8  /* the next volume is missing or wrong */
} rk_status;

/* Return a short text for a status code. */
const char *rk_strerror(rk_status st);

/* Kind of attributes in rk_entry.attributes. */
enum {
    RK_HOST_WINDOWS = 0,  /* MS-DOS, OS/2 and Windows attribute bits */
    RK_HOST_UNIX    = 1   /* Unix st_mode */
};

#define RK_NAME_MAX 4096

/* Encryption methods (rk_crypt.method). */
enum {
    RK_CRYPT_NONE   = 0,
    RK_CRYPT_AES256 = 1,   /* RAR 5.0 */
    RK_CRYPT_AES128 = 2,   /* RAR 3.x and 4.x */
    RK_CRYPT_OLD    = 3,   /* an unknown cipher: not supported */
    RK_CRYPT_RAR13  = 4,   /* RAR 1.3 (unpack version 13) */
    RK_CRYPT_RAR15  = 5,   /* RAR 1.5 (unpack version 15) */
    RK_CRYPT_RAR20  = 6    /* RAR 2.0 (unpack versions 20 and 26) */
};

/* Bits of rk_entry.split. */
enum {
    RK_SPLIT_BEFORE = 1,  /* the data starts in the volume before */
    RK_SPLIT_AFTER  = 2   /* the data continues in the next volume */
};

/* How the data of an entry is encrypted. */
typedef struct rk_crypt {
    unsigned method;      /* RK_CRYPT_* */
    unsigned kdf_count;   /* RAR 5.0: binary log of the KDF iterations */
    uint8_t  salt[16];    /* 16 bytes (RAR 5.0) or 8 bytes (RAR 3.x) */
    uint8_t  iv[16];      /* RAR 5.0: the AES IV */
    uint8_t  check[12];   /* RAR 5.0: password check value */
    int      has_check;
    int      tweak;       /* RAR 5.0: checksums are changed with the key */
} rk_crypt;

/*
 * One file or directory in an archive. The reader fills all fields.
 * The writer uses the fields marked "in" and sets the others.
 */
typedef struct rk_entry {
    char      name[RK_NAME_MAX]; /* in: UTF-8, '/' separators, zero ended */
    int       is_dir;            /* in */
    uint64_t  unpacked_size;     /* in */
    uint64_t  attributes;        /* in: see host_os */
    int       host_os;           /* in: RK_HOST_* */
    int       has_mtime;         /* in */
    int64_t   mtime;             /* in: Unix seconds */

    rk_format format;
    uint64_t  packed_size;
    int       size_unknown;      /* read until the data ends */
    unsigned  host_raw;          /* host OS value as stored */

    unsigned  method;            /* 0: stored; other values: compressed */
    int       solid;             /* continues the dictionary of the last file */
    unsigned  version;           /* algorithm version, for codec lookup */
    char      method_text[16];   /* short text for listings, e.g. "m3" */

    int       has_crc;
    uint32_t  data_crc;          /* CRC32, or the RAR 1.3 checksum */
    int       has_sum16;         /* data_crc is the 16-bit RAR 1.3 checksum */
    int       has_blake2;
    uint8_t   blake2[32];

    int       encrypted;         /* the data is encrypted: see crypt */
    rk_crypt  crypt;
    int       split;             /* RK_SPLIT_* bits */
    uint64_t  redir_type;        /* 0 if not a link */
    char      redir_target[RK_NAME_MAX];

    long long data_offset;       /* archive position of the data */
    uint64_t  priv;              /* format-specific header value */
} rk_entry;

/* -------------------------------------------------------------- reader */

typedef struct rk_reader {
    FILE                        *fp;
    rk_format                    format;
    const struct rk_format_ops  *ops;
    long long                    sig_offset;   /* SFX module size */
    long long                    next_block;   /* next header position */
    uint64_t                     archive_flags; /* as stored */
    int                          solid;
    int                          volume;
    int                          done;

    /* Volumes (internal). */
    struct rk_volumes           *vols;      /* NULL: one file only */
    unsigned                     vol_index; /* 0 for the first volume */
    int                          new_naming; /* names are name.partN.rar */
    int                          next_volume; /* the end header says more */
    int                          split_pending; /* the last entry continues */

    /* Codec state for solid archives (internal). */
    const struct rk_codec       *state_codec;
    void                        *codec_state;
    rk_entry                    *skipped;   /* last entry, not yet unpacked */
    unsigned long                entries;   /* entries read (RAR 1.3 solid) */

    /* Encryption (internal). */
    char                        *password;  /* NULL if none was given */
    struct rk_keycache          *keys;      /* the last keys made */
    struct rk_cbc               *head_cbc;  /* set if headers are encrypted */
} rk_reader;

/*
 * Open an archive for reading. Finds the signature in the first 1 MB,
 * selects the format and reads the main archive header.
 *   r  - receives the reader state.
 *   fp - a binary stream, open for reading and seekable.
 * Returns RK_OK, or an error. RK_E_PASSWORD is returned for archives
 * with encrypted headers: use rk_reader_open_password. After an error,
 * the reader holds no memory; rk_reader_close is not necessary.
 */
rk_status rk_reader_open(rk_reader *r, FILE *fp);

/*
 * Open an archive with a password, for encrypted files and encrypted
 * headers. Then use the reader as after rk_reader_open.
 *   r        - receives the reader state.
 *   fp       - a binary stream, open for reading and seekable.
 *   password - UTF-8, zero ended, or NULL.
 * Returns RK_OK, RK_E_PASSWORD if the headers are encrypted and the
 * password is missing or wrong, or another error.
 */
rk_status rk_reader_open_password(rk_reader *r, FILE *fp,
                                  const char *password);

/*
 * Read the next file or directory entry. The data is not read. Service
 * blocks (comments, recovery records, NTFS streams) are skipped.
 *   r - the reader.
 *   e - receives the entry.
 * Returns RK_OK, RK_EOF at the end of the archive, or an error.
 */
rk_status rk_reader_next(rk_reader *r, rk_entry *e);

/* A sink that receives unpacked data. Returns 0 on success. */
typedef int (*rk_sink_fn)(void *ctx, const void *data, size_t len);

/*
 * Unpack the data of the last entry from rk_reader_next and check its
 * checksums.
 *   r    - the reader.
 *   e    - the entry from the last rk_reader_next call.
 *   sink - receives the data. It can be NULL to only test the data.
 *   ctx  - passed to sink.
 * In a solid archive, call rk_reader_next and rk_reader_unpack in
 * archive order. rk_reader_next unpacks a skipped solid entry without
 * output, because the next entry needs its dictionary.
 *
 * Returns RK_OK, RK_E_CRC, RK_E_PASSWORD (an encrypted file, and the
 * password is missing or wrong), RK_E_UNSUPPORTED, or another error.
 */
rk_status rk_reader_unpack(rk_reader *r, const rk_entry *e,
                           rk_sink_fn sink, void *ctx);

/*
 * Open the next volume of a multivolume archive.
 *   ctx        - the value given to rk_reader_set_volumes.
 *   index      - the volume number: 1 for the second volume, and so on.
 *   new_naming - nonzero if the names are name.partN.rar, zero for
 *                name.rar, name.r00, name.r01 (see rk_volume_name).
 * Returns a binary stream, open for reading and seekable, or NULL if
 * the volume is missing. The reader closes it.
 */
typedef FILE *(*rk_volume_fn)(void *ctx, unsigned index, int new_naming);

/*
 * Let the reader continue into the next volumes of a multivolume
 * archive. Call it after rk_reader_open. Without it, the reader reads
 * only one volume, and the data of a file that continues in the next
 * volume gives RK_E_UNSUPPORTED.
 *   r   - the reader.
 *   fn  - opens a volume.
 *   ctx - passed to fn.
 * Returns RK_OK or RK_E_NOMEM.
 */
rk_status rk_reader_set_volumes(rk_reader *r, rk_volume_fn fn, void *ctx);

/*
 * Make the name of a volume from the name of the first volume.
 *   first      - the name of a volume, for example "a.part1.rar" or
 *                "a.rar" (the first volume) or "a.r03".
 *   index      - the volume number counted from "first": 0 for "first",
 *                1 for the volume after it, and so on.
 *   new_naming - nonzero: change the last number before the extension
 *                (a.part1.rar, a.part2.rar, ..., a.part10.rar; a
 *                number with leading zeros keeps its width). Zero:
 *                a.rar, a.r00, a.r01, ..., a.r99, a.s00.
 *   out, size  - receives the name.
 * Returns RK_OK, or RK_E_ARG if the name has no number (new naming),
 * or out is too small.
 */
rk_status rk_volume_name(const char *first, unsigned index, int new_naming,
                         char *out, size_t size);

/* Free the memory of a reader. The caller closes the stream that it
   gave to rk_reader_open; the reader closes the next volumes. */
void rk_reader_close(rk_reader *r);

/* -------------------------------------------------------------- writer */

/* Checksum choice for new entries. */
typedef enum rk_hash {
    RK_HASH_CRC32  = 0,
    RK_HASH_BLAKE2 = 1   /* RAR 5.0 only */
} rk_hash;

typedef struct rk_writer {
    FILE                        *fp;
    rk_format                    format;
    const struct rk_format_ops  *ops;
    rk_hash                      hash;
    int                          level;   /* 0: store; 1 to 5: compress */
    int                          solid;   /* one dictionary for all files */
    unsigned                     version; /* RAR 4.x: unpack version of
                                             compressed files (15, 20, 29) */

    /* Internal. */
    long long                    start;   /* position of the signature */
    unsigned long                count;   /* entries added */
    int                          solid_started; /* a file was compressed */
    void                        *pack_state;    /* solid encoder state */
    char                        *password;      /* NULL: no encryption */
    int                          encrypt_headers;
    struct rk_keycache          *keys;          /* keys of the archive salt */
    rk_crypt                     crypt;         /* salt and check value */
    struct rk_cbc               *head_cbc;      /* set if headers are encrypted */
    struct rk_wvolumes          *vols;          /* NULL: one file only */
    unsigned                     vol_index;     /* 0 for the first volume */
    int                          vol_last;      /* writing the last end header */
} rk_writer;

/*
 * Start a new archive. Writes the signature and the main archive header.
 *   w      - receives the writer state.
 *   fp     - a binary stream, open for writing and seekable.
 *   format - the archive format to write.
 *   hash   - the checksum to store for each file.
 * Returns RK_OK, RK_E_IO, or RK_E_ARG if the format cannot store the hash.
 */
rk_status rk_writer_open(rk_writer *w, FILE *fp, rk_format format,
                         rk_hash hash);

/*
 * Set the compression level for the entries that are added next.
 *   w     - the writer.
 *   level - 0 stores the data. 1 (fastest) to 5 (smallest) compress it.
 * Returns RK_OK, or RK_E_ARG if the level is not 0 to 5. A new writer
 * stores the data. RAR 5.0 archives use the RAR 5.0 algorithm, RAR 4.x
 * archives use the algorithm that rk_writer_set_version selects.
 */
rk_status rk_writer_set_level(rk_writer *w, int level);

/*
 * Make a solid archive: each compressed file continues the dictionary of
 * the file before it, so similar files compress much better. Call it
 * before the first rk_writer_add. To extract one file, a reader must
 * decompress the files before it.
 *   w     - the writer.
 *   solid - nonzero for a solid archive.
 * Returns RK_OK, RK_E_ARG if entries were added, or RK_E_IO.
 */
rk_status rk_writer_set_solid(rk_writer *w, int solid);

/*
 * Select the algorithm of compressed files in a RAR 4.x archive, by its
 * unpack version. Call it before the first rk_writer_add.
 *   w       - the writer.
 *   version - 29: the RAR 2.9 algorithm, for RAR 3.x and later (the
 *             default). 20: the RAR 2.0 algorithm, for RAR 2.x and later.
 *             15: the RAR 1.5 algorithm, for RAR 1.5 and later.
 * Returns RK_OK, RK_E_ARG if the format is not RAR 4.x, the version is
 * not known or entries were added, or RK_E_UNSUPPORTED if the archive
 * has a password (rarkit encrypts only with the RAR 2.9 cipher).
 */
rk_status rk_writer_set_version(rk_writer *w, unsigned version);

/*
 * Encrypt the data of the files that are added next, and optionally all
 * headers (file names too). Call it before the first rk_writer_add.
 * RAR 5.0 archives use AES-256, RAR 4.x archives use AES-128.
 *   w        - the writer.
 *   password - UTF-8, zero ended, 1 to 127 characters.
 *   headers  - nonzero to encrypt the headers too.
 * Returns RK_OK, RK_E_ARG if entries were added or the password is not
 * valid, RK_E_IO, or RK_E_NOMEM.
 */
rk_status rk_writer_set_password(rk_writer *w, const char *password,
                                 int headers);

/*
 * Open the next volume of a multivolume archive for writing.
 *   ctx   - the value given to rk_writer_set_volumes.
 *   index - the volume number: 1 for the second volume, and so on. Make
 *           the name with rk_volume_name and rk_writer_new_naming.
 * Returns a binary stream, open for writing and seekable, or NULL. The
 * writer closes it.
 */
typedef FILE *(*rk_wvolume_fn)(void *ctx, unsigned index);

/* The smallest volume size for rk_writer_set_volumes. */
#define RK_VOLUME_MIN 4096

/*
 * Write a multivolume archive: when a volume reaches the size, the
 * writer ends it and continues in the next volume. Files can continue
 * from one volume to the next. Call it before the first rk_writer_add.
 *   w    - the writer. The stream of rk_writer_open is the first volume.
 *   size - the largest size of a volume in bytes, at least
 *          RK_VOLUME_MIN.
 *   fn   - opens the next volumes.
 *   ctx  - passed to fn.
 * Returns RK_OK, RK_E_ARG if entries were added or the size is too
 * small, RK_E_UNSUPPORTED for BLAKE2sp checksums with a password (the
 * parts of a file cannot get a checksum that all readers accept),
 * RK_E_NOMEM or RK_E_IO.
 */
rk_status rk_writer_set_volumes(rk_writer *w, uint64_t size,
                                rk_wvolume_fn fn, void *ctx);

/*
 * Return the volume naming style of the format: 1 for name.partN.rar
 * (RAR 5.0), 0 for name.rar, name.r00, name.r01 (RAR 4.x, which old
 * readers and MS-DOS names need). Use it with rk_volume_name.
 */
int rk_writer_new_naming(const rk_writer *w);

/* A source that gives file data. Returns bytes read, 0 at end, -1 on error. */
typedef long (*rk_source_fn)(void *ctx, void *buf, size_t len);

/*
 * Add one entry. File data comes from the source and is stored or
 * compressed, as rk_writer_set_level sets.
 *   w      - the writer.
 *   e      - the entry. Set the fields marked "in". The other fields are
 *            set by this function.
 *   source - gives exactly e->unpacked_size bytes. NULL for directories.
 *   ctx    - passed to source.
 * Returns RK_OK, or an error. RK_E_FORMAT if the source gives a different
 * number of bytes than e->unpacked_size.
 */
rk_status rk_writer_add(rk_writer *w, rk_entry *e,
                        rk_source_fn source, void *ctx);

/*
 * Finish the archive and free the writer state. The caller closes the
 * stream of rk_writer_open; the writer closes the next volumes. Call it
 * also after an error, to free the state.
 * Returns RK_OK or RK_E_IO.
 */
rk_status rk_writer_close(rk_writer *w);

#ifdef __cplusplus
}
#endif

#endif
