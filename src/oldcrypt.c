/*
 * rarkit - the ciphers of RAR 1.3, 1.5 and 2.0 (unpack versions below 29).
 *
 * These ciphers have no salt: the key comes from the password only. They
 * are weak, and rarkit has them only to read and write old archives. The
 * facts come from the AI assistant's own knowledge (source A), not
 * clean-room: see docs/clean-room.md and docs/format-sources.md
 * ("Encryption").
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarcrypt.h"
#include "rarkit/checksum.h"

#include <string.h>

/* ------------------------------------------------------------ RAR 1.3 */

/* Make the three key bytes of RAR 1.3 from the password. */
static void rar13_init(rk_cipher *c, const char *pw)
{
    uint8_t *k = c->u.k13;
    k[0] = k[1] = k[2] = 0;
    for (; *pw; pw++) {
        uint8_t b = (uint8_t)*pw;
        k[0] = (uint8_t)(k[0] + b);
        k[1] ^= b;
        k[2] = (uint8_t)(k[2] + b);
        k[2] = (uint8_t)((k[2] << 1) | (k[2] >> 7));
    }
}

/*
 * Run the RAR 1.3 key stream: each byte of the stream is subtracted
 * (decrypt) or added (encrypt).
 *   c       - the cipher.
 *   buf, n  - the data, changed in place.
 *   encrypt - nonzero to encrypt.
 */
static void rar13_run(rk_cipher *c, uint8_t *buf, size_t n, int encrypt)
{
    uint8_t *k = c->u.k13;
    while (n--) {
        k[1] = (uint8_t)(k[1] + k[2]);
        k[0] = (uint8_t)(k[0] + k[1]);
        *buf = (uint8_t)(encrypt ? *buf + k[0] : *buf - k[0]);
        buf++;
    }
}

/* ------------------------------------------------------------ RAR 1.5 */

/* Make the four 16-bit keys of RAR 1.5 from the password. */
static void rar15_init(rk_cipher *c, const char *pw)
{
    const uint32_t *t = rk_crc32_table();
    uint16_t *k = c->u.k15;
    /* The CRC32 register after the password, without the end inversion. */
    uint32_t crc = ~rk_crc32(0, pw, strlen(pw));
    k[0] = (uint16_t)crc;
    k[1] = (uint16_t)(crc >> 16);
    k[2] = k[3] = 0;
    for (; *pw; pw++) {
        uint8_t b = (uint8_t)*pw;
        k[2] = (uint16_t)(k[2] ^ b ^ t[b]);
        k[3] = (uint16_t)(k[3] + b + (t[b] >> 16));
    }
}

/* Rotate a 16-bit value right by 1. */
static uint16_t ror16(uint16_t v)
{
    return (uint16_t)((v >> 1) | (v << 15));
}

/* Run the RAR 1.5 key stream: each byte is XORed, so this also encrypts. */
static void rar15_run(rk_cipher *c, uint8_t *buf, size_t n)
{
    const uint32_t *t = rk_crc32_table();
    uint16_t *k = c->u.k15;
    while (n--) {
        uint32_t v;
        k[0] = (uint16_t)(k[0] + 0x1234);
        v = t[(k[0] & 0x1FE) >> 1];
        k[1] ^= (uint16_t)v;
        k[2] = (uint16_t)(k[2] - (v >> 16));
        k[0] ^= k[2];
        k[3] = ror16((uint16_t)(ror16(k[3]) ^ k[1]));
        k[0] ^= k[3];
        *buf++ ^= (uint8_t)(k[0] >> 8);
    }
}

/* -------------------------------------------------------- the interface */

int rk_cipher_supported(unsigned method)
{
    return method == RK_CRYPT_AES256 || method == RK_CRYPT_AES128 ||
           method == RK_CRYPT_RAR13 || method == RK_CRYPT_RAR15;
}

rk_status rk_cipher_init(rk_cipher *c, const rk_crypt *info,
                         const rk_keys *k, const char *pw)
{
    memset(c, 0, sizeof *c);
    if (!rk_cipher_supported(info->method))
        return RK_E_UNSUPPORTED;
    c->method = info->method;
    c->block = 1;
    switch (info->method) {
    case RK_CRYPT_AES256:
    case RK_CRYPT_AES128:
        c->block = 16;
        rk_cbc_init(&c->u.cbc, info, k);
        return RK_OK;
    case RK_CRYPT_RAR13:
        rar13_init(c, pw);
        return RK_OK;
    case RK_CRYPT_RAR15:
        rar15_init(c, pw);
        return RK_OK;
    default:
        return RK_E_UNSUPPORTED;
    }
}

void rk_cipher_decrypt(rk_cipher *c, uint8_t *buf, size_t n)
{
    switch (c->method) {
    case RK_CRYPT_RAR13:
        rar13_run(c, buf, n, 0);
        break;
    case RK_CRYPT_RAR15:
        rar15_run(c, buf, n);
        break;
    default:
        rk_aes_cbc_decrypt(&c->u.cbc.aes, c->u.cbc.iv, buf, n);
        break;
    }
}

void rk_cipher_encrypt(rk_cipher *c, uint8_t *buf, size_t n)
{
    switch (c->method) {
    case RK_CRYPT_RAR13:
        rar13_run(c, buf, n, 1);
        break;
    case RK_CRYPT_RAR15:
        rar15_run(c, buf, n);
        break;
    default:
        rk_aes_cbc_encrypt(&c->u.cbc.aes, c->u.cbc.iv, buf, n);
        break;
    }
}
