/*
 * rarkit - RAR 1.5 to 4.x archive format constants.
 *
 * Every constant in this file comes from "RAR version 4.20 - Technical
 * information" (technote.txt in the RAR 4.20 package from RARLAB).
 * See docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RAR4_H
#define RARKIT_RAR4_H

#ifdef __cplusplus
extern "C" {
#endif

/* Size of the common block fields: HEAD_CRC, HEAD_TYPE, HEAD_FLAGS, HEAD_SIZE. */
#define RK4_BASE_SIZE  7
#define RK4_MAIN_SIZE  13   /* base + RESERVED1 (2) + RESERVED2 (4) */
#define RK4_FILE_SIZE  32   /* base + fixed file header fields */

/* Block types (HEAD_TYPE). */
enum {
    RK4_HEAD_MARK    = 0x72,
    RK4_HEAD_MAIN    = 0x73,
    RK4_HEAD_FILE    = 0x74,
    RK4_HEAD_COMMENT = 0x75,
    RK4_HEAD_AV      = 0x76,
    RK4_HEAD_SUB     = 0x77,
    RK4_HEAD_PROTECT = 0x78,
    RK4_HEAD_SIGN    = 0x79,
    RK4_HEAD_NEWSUB  = 0x7A,
    /*
     * End of archive. Not in the technote: seen in archives from the
     * wild as the 7 bytes C4 3D 7B 00 40 07 00 (flags 0x4000, size 7).
     */
    RK4_HEAD_ENDARC  = 0x7B
};

/* Flags common to all blocks. */
enum {
    RK4_HFL_SKIP_IF_UNKNOWN = 0x4000,
    RK4_HFL_LONG_BLOCK      = 0x8000  /* ADD_SIZE field is present */
};

/* Archive header flags. */
enum {
    RK4_MHD_VOLUME    = 0x0001,
    RK4_MHD_COMMENT   = 0x0002,
    RK4_MHD_LOCK      = 0x0004,
    RK4_MHD_SOLID     = 0x0008,
    RK4_MHD_NEWNAMING = 0x0010,
    RK4_MHD_AV        = 0x0020,
    RK4_MHD_PROTECT   = 0x0040,
    RK4_MHD_PASSWORD  = 0x0080,  /* block headers are encrypted */
    RK4_MHD_FIRSTVOL  = 0x0100
};

/* End of archive block flags (seen in archives; not in the technote). */
enum {
    RK4_EARC_NEXT_VOLUME = 0x0001,  /* more volumes follow */
    RK4_EARC_DATACRC     = 0x0002,  /* CRC32 of the volume before this block */
    RK4_EARC_REVSPACE    = 0x0004,  /* 7 reserved bytes at the end */
    RK4_EARC_VOLNUMBER   = 0x0008   /* 16-bit volume number, 0 first */
};

/* File header flags. */
enum {
    RK4_LHD_SPLIT_BEFORE = 0x0001,
    RK4_LHD_SPLIT_AFTER  = 0x0002,
    RK4_LHD_PASSWORD     = 0x0004,
    RK4_LHD_COMMENT      = 0x0008,
    RK4_LHD_SOLID        = 0x0010,
    RK4_LHD_WINDOWMASK   = 0x00E0,
    RK4_LHD_DIRECTORY    = 0x00E0,  /* all three window bits set */
    RK4_LHD_LARGE        = 0x0100,  /* HIGH_PACK_SIZE and HIGH_UNP_SIZE */
    RK4_LHD_UNICODE      = 0x0200,
    RK4_LHD_SALT         = 0x0400,
    RK4_LHD_VERSION      = 0x0800,
    RK4_LHD_EXTTIME      = 0x1000
};

/* HOST_OS values. */
enum {
    RK4_HOST_MSDOS = 0,
    RK4_HOST_OS2   = 1,
    RK4_HOST_WIN32 = 2,
    RK4_HOST_UNIX  = 3,
    RK4_HOST_MACOS = 4,
    RK4_HOST_BEOS  = 5
};

/* METHOD values. 0x30 is "storing"; 0x31 to 0x35 are compression levels. */
#define RK4_METHOD_STORE 0x30

/*
 * UNP_VER is 10 * major + minor. rarkit writes 2.0 for stored files. For
 * compressed files it writes 2.9 (the RAR 3.x and 4.x algorithm, the
 * default), 2.0 (the RAR 2.x algorithm) or 1.5 (the RAR 1.5 algorithm).
 */
#define RK4_UNP_VER_WRITE 20
#define RK4_UNP_VER_LZ15  15
#define RK4_UNP_VER_LZ20  20
#define RK4_UNP_VER_LZ29  29

#ifdef __cplusplus
}
#endif

#endif
