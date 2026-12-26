/*
 * rarkit - checksum functions used by the RAR 5.0 archive format.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_CHECKSUM_H
#define RARKIT_CHECKSUM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Update a CRC32 value (IEEE 802.3 polynomial, reflected, as in zlib).
 *   crc  - the value from the previous call, or 0 for a new checksum.
 *   data - the bytes to add.
 *   len  - the number of bytes.
 * Returns the new CRC32 value.
 */
uint32_t rk_crc32(uint32_t crc, const void *data, size_t len);

/*
 * Update the 16-bit data checksum of RAR 1.3 archives: add each byte,
 * then rotate left by 1. A new checksum starts at 0.
 */
unsigned rk_sum16(unsigned sum, const void *data, size_t len);

/* Return the 256-entry CRC32 byte table (the CRC of each byte value,
   without the start and end inversions). The old RAR ciphers use it. */
const uint32_t *rk_crc32_table(void);

/* The BLAKE2s state for one tree node. */
typedef struct rk_blake2s {
    uint32_t h[8];       /* chain value */
    uint32_t t[2];       /* byte counter */
    uint32_t f[2];       /* finalization flags */
    uint8_t  buf[64];    /* pending input block */
    size_t   buflen;     /* bytes in buf */
    int      last_node;  /* set f[1] at the end */
} rk_blake2s;

/* The BLAKE2sp state: 8 leaf nodes and the input stripe position. */
typedef struct rk_blake2sp {
    rk_blake2s leaf[8];
    uint8_t    stripe[8 * 64]; /* pending input, one 64-byte block per leaf */
    size_t     stripelen;      /* bytes in stripe */
} rk_blake2sp;

/* Set a BLAKE2sp state to its start value. */
void rk_blake2sp_init(rk_blake2sp *s);

/*
 * Add bytes to a BLAKE2sp state.
 *   s    - the state.
 *   data - the bytes to add.
 *   len  - the number of bytes.
 */
void rk_blake2sp_update(rk_blake2sp *s, const void *data, size_t len);

/*
 * Finish a BLAKE2sp state and write the 32-byte digest.
 *   s   - the state. It is not usable after this call.
 *   out - receives 32 bytes.
 */
void rk_blake2sp_final(rk_blake2sp *s, uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif
