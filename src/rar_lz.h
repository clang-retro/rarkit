/*
 * rarkit - length and short-distance tables of the RAR 2.0 and RAR 2.9
 * LZ decoders (internal). Both formats use the same tables; they are
 * defined in codec_rar3.c.
 *
 * Source: the AI assistant's own knowledge (source "A").
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RAR_LZ_H
#define RARKIT_RAR_LZ_H

#include <stdint.h>

extern const uint8_t rk_lz_ldecode[28];   /* length slot bases */
extern const uint8_t rk_lz_lbits[28];     /* length slot extra bits */
extern const uint8_t rk_lz_sddecode[8];   /* short distance bases */
extern const uint8_t rk_lz_sdbits[8];     /* short distance extra bits */

#endif
