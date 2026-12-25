/*
 * rarkit - RAR 5.0 archive format: constants, entries, reader and writer.
 *
 * Every constant in this file comes from the RAR 5.0 technote
 * (https://www.rarlab.com/technote.htm). See docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RAR5_H
#define RARKIT_RAR5_H

#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------ constants */

#define RK_SIG5_LEN 8
#define RK_SIG4_LEN 7
#define RK_MAX_SFX  (1024L * 1024L)   /* search limit for the signature */

/* Header types. */
enum {
    RK_HEAD_MAIN    = 1,
    RK_HEAD_FILE    = 2,
    RK_HEAD_SERVICE = 3,
    RK_HEAD_CRYPT   = 4,
    RK_HEAD_END     = 5
};

/* Flags common to all headers. */
enum {
    RK_HFL_EXTRA     = 0x0001,
    RK_HFL_DATA      = 0x0002,
    RK_HFL_SKIPUNK   = 0x0004,
    RK_HFL_SPLITPREV = 0x0008,
    RK_HFL_SPLITNEXT = 0x0010,
    RK_HFL_CHILD     = 0x0020,
    RK_HFL_INHERITED = 0x0040
};

/* Main archive header flags. */
enum {
    RK_MHFL_VOLUME   = 0x0001,
    RK_MHFL_VOLNUM   = 0x0002,
    RK_MHFL_SOLID    = 0x0004,
    RK_MHFL_PROTECT  = 0x0008,
    RK_MHFL_LOCK     = 0x0010
};

/* File and service header flags. */
enum {
    RK_FFL_DIR       = 0x0001,
    RK_FFL_UTIME     = 0x0002,
    RK_FFL_CRC32     = 0x0004,
    RK_FFL_UNPUNKNOWN = 0x0008
};

/* File and service header extra record types. */
enum {
    RK_FHEXTRA_CRYPT  = 0x01,
    RK_FHEXTRA_HASH   = 0x02,
    RK_FHEXTRA_HTIME  = 0x03,
    RK_FHEXTRA_VERSION = 0x04,
    RK_FHEXTRA_REDIR  = 0x05,
    RK_FHEXTRA_UOWNER = 0x06,
    RK_FHEXTRA_SUBDATA = 0x07
};

/* File time record flags. */
enum {
    RK_HTIME_UNIX  = 0x0001,
    RK_HTIME_MTIME = 0x0002,
    RK_HTIME_CTIME = 0x0004,
    RK_HTIME_ATIME = 0x0008,
    RK_HTIME_UNIX_NS = 0x0010
};

/* Host operating systems. */
enum {
    RK_HOST_WINDOWS = 0,
    RK_HOST_UNIX    = 1
};

/* Redirection types. */
enum {
    RK_REDIR_UNIXSYMLINK = 1,
    RK_REDIR_WINSYMLINK  = 2,
    RK_REDIR_JUNCTION    = 3,
    RK_REDIR_HARDLINK    = 4,
    RK_REDIR_FILECOPY    = 5
};

/* Result codes. Negative values are errors. */
typedef enum rk_status {
    RK_OK          = 0,
    RK_EOF         = 1,    /* end of archive header was read */
    RK_E_IO        = -1,   /* read, write or seek failed */
    RK_E_FORMAT    = -2,   /* the data is not a valid archive */
    RK_E_CRC       = -3,   /* a header or data checksum does not match */
    RK_E_UNSUPPORTED = -4, /* a valid feature that rarkit cannot handle */
    RK_E_NOMEM     = -5,
    RK_E_ARG       = -6    /* the caller gave a bad argument */
} rk_status;

/* Return a short text for a status code. */
const char *rk_strerror(rk_status st);

/* --------------------------------------------------------------- entry */

#define RK_NAME_MAX 4096

/* One file or service header, as read from or written to an archive. */
typedef struct rk_entry {
    int       head_type;      /* RK_HEAD_FILE or RK_HEAD_SERVICE */
    uint64_t  head_flags;     /* RK_HFL_* */
    uint64_t  file_flags;     /* RK_FFL_* */
    uint64_t  packed_size;    /* size of the data area */
    uint64_t  unpacked_size;
    uint64_t  attributes;     /* host-specific attributes */
    uint32_t  mtime;          /* Unix seconds, valid if RK_FFL_UTIME */
    uint32_t  data_crc;       /* valid if RK_FFL_CRC32 */
    uint64_t  comp_info;      /* raw compression information field */
    uint64_t  host_os;        /* RK_HOST_* */
    char      name[RK_NAME_MAX]; /* UTF-8, '/' separators, zero ended */

    /* Values from extra records. */
    int       has_blake2;
    uint8_t   blake2[32];
    int       has_htime;      /* nonzero if a file time record was read */
    int64_t   mtime_ns;       /* Unix nanoseconds, valid if has_htime */
    int       encrypted;
    uint64_t  redir_type;     /* 0 if not a link */
    char      redir_target[RK_NAME_MAX];

    long long data_offset;    /* archive position of the data area */
} rk_entry;

/* Compression information field helpers. */
#define RK_COMP_VERSION(ci) ((unsigned)((ci) & 0x3F))
#define RK_COMP_SOLID(ci)   ((unsigned)(((ci) >> 6) & 1))
#define RK_COMP_METHOD(ci)  ((unsigned)(((ci) >> 7) & 7))
#define RK_COMP_DICTLOG(ci) ((unsigned)(((ci) >> 10) & 0x1F))

/* -------------------------------------------------------------- reader */

/* Archive-level values read from the main header. */
typedef struct rk_reader {
    FILE      *fp;
    long long  sig_offset;    /* position of the signature (SFX size) */
    uint64_t   archive_flags; /* RK_MHFL_* */
    uint64_t   volume_number;
    long long  next_block;    /* position of the next header */
    int        done;
} rk_reader;

/*
 * Open an archive for reading. Finds the signature and reads the main
 * archive header.
 *   r  - receives the reader state.
 *   fp - a binary stream, open for reading and seekable.
 * Returns RK_OK, or an error. RK_E_UNSUPPORTED is returned for RAR 4.x
 * archives and for archives with encrypted headers.
 */
rk_status rk_reader_open(rk_reader *r, FILE *fp);

/*
 * Read the next file or service header. The data area is not read.
 *   r - the reader.
 *   e - receives the entry.
 * Returns RK_OK, RK_EOF at the end of the archive, or an error.
 */
rk_status rk_reader_next(rk_reader *r, rk_entry *e);

/* A sink that receives unpacked data. Returns 0 on success. */
typedef int (*rk_sink_fn)(void *ctx, const void *data, size_t len);

/*
 * Unpack the data area of the last entry from rk_reader_next and check
 * its CRC32 and BLAKE2sp values.
 *   r    - the reader.
 *   e    - the entry from the last rk_reader_next call.
 *   sink - receives the data. It can be NULL to only test the data.
 *   ctx  - passed to sink.
 * Returns RK_OK, RK_E_CRC, RK_E_UNSUPPORTED, or another error.
 */
rk_status rk_reader_unpack(rk_reader *r, const rk_entry *e,
                           rk_sink_fn sink, void *ctx);

/* -------------------------------------------------------------- writer */

/* Hash choice for new entries. */
typedef enum rk_hash {
    RK_HASH_CRC32   = 0,
    RK_HASH_BLAKE2  = 1
} rk_hash;

typedef struct rk_writer {
    FILE     *fp;
    rk_hash   hash;
    int       host_os;
} rk_writer;

/*
 * Start a new archive. Writes the signature and the main archive header.
 *   w    - receives the writer state.
 *   fp   - a binary stream, open for writing and seekable.
 *   hash - the checksum to store for each file.
 * Returns RK_OK or RK_E_IO.
 */
rk_status rk_writer_open(rk_writer *w, FILE *fp, rk_hash hash);

/* A source that gives file data. Returns bytes read, 0 at end, -1 on error. */
typedef long (*rk_source_fn)(void *ctx, void *buf, size_t len);

/*
 * Add one entry. For a file, data comes from the source and is stored
 * without compression (method 0).
 *   w      - the writer.
 *   e      - entry values: name, file_flags (RK_FFL_DIR, RK_FFL_UTIME),
 *            unpacked_size, attributes, mtime, host_os. Other fields are
 *            set by this function.
 *   source - gives exactly e->unpacked_size bytes. NULL for directories.
 *   ctx    - passed to source.
 * Returns RK_OK, or an error. RK_E_FORMAT if the source gives a different
 * number of bytes than e->unpacked_size.
 */
rk_status rk_writer_add(rk_writer *w, rk_entry *e,
                        rk_source_fn source, void *ctx);

/*
 * Write the end of archive header. The caller closes the stream.
 * Returns RK_OK or RK_E_IO.
 */
rk_status rk_writer_close(rk_writer *w);

#ifdef __cplusplus
}
#endif

#endif
