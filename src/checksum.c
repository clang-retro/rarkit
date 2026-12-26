/*
 * rarkit - CRC32 and BLAKE2sp.
 *
 * CRC32: the IEEE 802.3 polynomial in reflected form (0xEDB88320).
 * BLAKE2s: RFC 7693.
 * BLAKE2sp: the 8-way parallel tree mode from the BLAKE2 paper
 * (Aumasson, Neves, Wilcox-O'Hearn, Winnerlein, 2013), section 2.10.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/checksum.h"

#include <string.h>

/* ---------------------------------------------------------------- CRC32 */

/*
 * Slicing-by-8 tables. crc_table[0] is the usual byte table. Table k
 * gives the CRC of a byte followed by k zero bytes, so 8 input bytes
 * can be handled with 8 independent lookups.
 */
static uint32_t crc_table[8][256];
static int      crc_table_ready;

/* Fill the CRC32 lookup tables. */
static void crc32_make_table(void)
{
    uint32_t i, k, c;
    for (i = 0; i < 256; i++) {
        c = i;
        for (k = 0; k < 8; k++)
            c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : (c >> 1);
        crc_table[0][i] = c;
    }
    for (i = 0; i < 256; i++)
        for (k = 1; k < 8; k++)
            crc_table[k][i] = (crc_table[k - 1][i] >> 8) ^
                              crc_table[0][crc_table[k - 1][i] & 0xFF];
    crc_table_ready = 1;
}

unsigned rk_sum16(unsigned sum, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    while (len--) {
        sum = (sum + *p++) & 0xFFFF;
        sum = ((sum << 1) | (sum >> 15)) & 0xFFFF;
    }
    return sum;
}

const uint32_t *rk_crc32_table(void)
{
    if (!crc_table_ready)
        crc32_make_table();
    return crc_table[0];
}

uint32_t rk_crc32(uint32_t crc, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    if (!crc_table_ready)
        crc32_make_table();
    crc = ~crc;

    /* 8 bytes per step. Byte loads keep this correct on each endianness. */
    while (len >= 8) {
        uint32_t lo = crc ^ ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                             ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
        crc = crc_table[7][lo & 0xFF] ^ crc_table[6][(lo >> 8) & 0xFF] ^
              crc_table[5][(lo >> 16) & 0xFF] ^ crc_table[4][lo >> 24] ^
              crc_table[3][p[4]] ^ crc_table[2][p[5]] ^
              crc_table[1][p[6]] ^ crc_table[0][p[7]];
        p += 8;
        len -= 8;
    }
    while (len--)
        crc = crc_table[0][(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

/* -------------------------------------------------------------- BLAKE2s */

static const uint32_t b2s_iv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t b2s_sigma[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0}
};

/* Read a little-endian 32-bit value. */
static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Write a little-endian 32-bit value. */
static void store32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

/* The BLAKE2s mixing function G (RFC 7693, section 3.1). */
#define B2S_G(a, b, c, d, x, y)              \
    do {                                     \
        a = a + b + (x); d = ROTR32(d ^ a, 16); \
        c = c + d;       b = ROTR32(b ^ c, 12); \
        a = a + b + (y); d = ROTR32(d ^ a, 8);  \
        c = c + d;       b = ROTR32(b ^ c, 7);  \
    } while (0)

/*
 * Compress one 64-byte block into the chain value (RFC 7693, section 3.2).
 *   s     - the node state. The counter and flags must be set.
 *   block - 64 bytes of input.
 */
static void b2s_compress(rk_blake2s *s, const uint8_t block[64])
{
    uint32_t m[16], v[16];
    int i, r;

    for (i = 0; i < 16; i++)
        m[i] = load32(block + 4 * i);
    for (i = 0; i < 8; i++) {
        v[i] = s->h[i];
        v[i + 8] = b2s_iv[i];
    }
    v[12] ^= s->t[0];
    v[13] ^= s->t[1];
    v[14] ^= s->f[0];
    v[15] ^= s->f[1];

    for (r = 0; r < 10; r++) {
        const uint8_t *sg = b2s_sigma[r];
        B2S_G(v[0], v[4], v[ 8], v[12], m[sg[ 0]], m[sg[ 1]]);
        B2S_G(v[1], v[5], v[ 9], v[13], m[sg[ 2]], m[sg[ 3]]);
        B2S_G(v[2], v[6], v[10], v[14], m[sg[ 4]], m[sg[ 5]]);
        B2S_G(v[3], v[7], v[11], v[15], m[sg[ 6]], m[sg[ 7]]);
        B2S_G(v[0], v[5], v[10], v[15], m[sg[ 8]], m[sg[ 9]]);
        B2S_G(v[1], v[6], v[11], v[12], m[sg[10]], m[sg[11]]);
        B2S_G(v[2], v[7], v[ 8], v[13], m[sg[12]], m[sg[13]]);
        B2S_G(v[3], v[4], v[ 9], v[14], m[sg[14]], m[sg[15]]);
    }
    for (i = 0; i < 8; i++)
        s->h[i] ^= v[i] ^ v[i + 8];
}

/*
 * Start a BLAKE2s node with the BLAKE2sp tree parameters.
 *   s           - the node state.
 *   node_offset - leaf index 0..7, or 0 for the root.
 *   node_depth  - 0 for a leaf, 1 for the root.
 *   last_node   - nonzero for leaf 7 and for the root.
 */
static void b2s_init_node(rk_blake2s *s, uint32_t node_offset,
                          uint32_t node_depth, int last_node)
{
    uint8_t p[32];
    int i;

    /* Parameter block (BLAKE2 paper, table 2). */
    memset(p, 0, sizeof p);
    p[0] = 32;               /* digest length */
    p[1] = 0;                /* key length */
    p[2] = 8;                /* fanout */
    p[3] = 2;                /* depth */
    /* p[4..7] leaf length = 0 */
    store32(p + 8, node_offset);
    /* p[12..13] node offset high bits = 0 */
    p[14] = (uint8_t)node_depth;
    p[15] = 32;              /* inner length */

    for (i = 0; i < 8; i++)
        s->h[i] = b2s_iv[i] ^ load32(p + 4 * i);
    s->t[0] = s->t[1] = 0;
    s->f[0] = s->f[1] = 0;
    s->buflen = 0;
    s->last_node = last_node;
}

/* Add the byte count of one block to the 64-bit counter. */
static void b2s_add_counter(rk_blake2s *s, uint32_t inc)
{
    s->t[0] += inc;
    if (s->t[0] < inc)
        s->t[1]++;
}

/*
 * Add bytes to one BLAKE2s node. The last block stays in the buffer,
 * because the final block must be compressed with the final flag.
 */
static void b2s_update(rk_blake2s *s, const uint8_t *in, size_t len)
{
    while (len > 0) {
        size_t n;
        if (s->buflen == 64) {
            b2s_add_counter(s, 64);
            b2s_compress(s, s->buf);
            s->buflen = 0;
        }
        n = 64 - s->buflen;
        if (n > len)
            n = len;
        memcpy(s->buf + s->buflen, in, n);
        s->buflen += n;
        in += n;
        len -= n;
    }
}

/* Finish one BLAKE2s node and write its 32-byte digest. */
static void b2s_final(rk_blake2s *s, uint8_t out[32])
{
    int i;
    b2s_add_counter(s, (uint32_t)s->buflen);
    memset(s->buf + s->buflen, 0, 64 - s->buflen);
    s->f[0] = 0xFFFFFFFFu;
    if (s->last_node)
        s->f[1] = 0xFFFFFFFFu;
    b2s_compress(s, s->buf);
    for (i = 0; i < 8; i++)
        store32(out + 4 * i, s->h[i]);
}

/* ------------------------------------------------------------- BLAKE2sp */

void rk_blake2sp_init(rk_blake2sp *s)
{
    uint32_t i;
    for (i = 0; i < 8; i++)
        b2s_init_node(&s->leaf[i], i, 0, i == 7);
    s->stripelen = 0;
}

void rk_blake2sp_update(rk_blake2sp *s, const void *data, size_t len)
{
    const uint8_t *in = (const uint8_t *)data;
    size_t i;

    /*
     * Input is split into 64-byte blocks. Block k goes to leaf k mod 8.
     * We collect one full stripe (8 blocks) and then give each leaf its
     * block. This keeps the per-leaf data order without a second buffer.
     */
    while (len > 0) {
        size_t n = sizeof s->stripe - s->stripelen;
        if (n > len)
            n = len;
        memcpy(s->stripe + s->stripelen, in, n);
        s->stripelen += n;
        in += n;
        len -= n;
        if (s->stripelen == sizeof s->stripe) {
            for (i = 0; i < 8; i++)
                b2s_update(&s->leaf[i], s->stripe + 64 * i, 64);
            s->stripelen = 0;
        }
    }
}

void rk_blake2sp_final(rk_blake2sp *s, uint8_t out[32])
{
    uint8_t digest[8][32];
    rk_blake2s root;
    size_t i;

    /* Give the partial stripe to the leaves in block order. */
    for (i = 0; i < 8; i++) {
        size_t off = 64 * i;
        if (s->stripelen > off) {
            size_t n = s->stripelen - off;
            b2s_update(&s->leaf[i], s->stripe + off, n > 64 ? 64 : n);
        }
    }
    for (i = 0; i < 8; i++)
        b2s_final(&s->leaf[i], digest[i]);

    b2s_init_node(&root, 0, 1, 1);
    for (i = 0; i < 8; i++)
        b2s_update(&root, digest[i], 32);
    b2s_final(&root, out);
}
