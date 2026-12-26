/*
 * rarkit - RAR 5.0 archive format constants.
 *
 * Every constant in this file comes from the RAR 5.0 technote
 * (https://www.rarlab.com/technote.htm). See docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RAR5_H
#define RARKIT_RAR5_H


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

/* End of archive header flags. */
enum {
    RK_ENDFL_NEXTVOL = 0x0001   /* a volume, and not the last volume */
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

/* Encryption record and archive encryption header flags. */
enum {
    RK_CRYPT_PSWCHECK = 0x0001,  /* password check value is present */
    RK_CRYPT_TWEAK    = 0x0002   /* checksums are changed with the key */
};

/* File time record flags. */
enum {
    RK_HTIME_UNIX  = 0x0001,
    RK_HTIME_MTIME = 0x0002,
    RK_HTIME_CTIME = 0x0004,
    RK_HTIME_ATIME = 0x0008,
    RK_HTIME_UNIX_NS = 0x0010
};

/* Host OS values in RAR 5.0 headers. */
enum {
    RK5_HOST_WINDOWS = 0,
    RK5_HOST_UNIX    = 1
};

/* Redirection types. */
enum {
    RK_REDIR_UNIXSYMLINK = 1,
    RK_REDIR_WINSYMLINK  = 2,
    RK_REDIR_JUNCTION    = 3,
    RK_REDIR_HARDLINK    = 4,
    RK_REDIR_FILECOPY    = 5
};

/* Compression information field helpers. */
#define RK_COMP_VERSION(ci) ((unsigned)((ci) & 0x3F))
#define RK_COMP_SOLID(ci)   ((unsigned)(((ci) >> 6) & 1))
#define RK_COMP_METHOD(ci)  ((unsigned)(((ci) >> 7) & 7))
#define RK_COMP_DICTLOG(ci) ((unsigned)(((ci) >> 10) & 0x1F))

#ifdef __cplusplus
}
#endif

#endif
