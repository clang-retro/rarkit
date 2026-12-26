/*
 * rarkit - hash functions and the AES block cipher (internal).
 *
 * Sources (all public standards, source "S"):
 *   SHA-1 and SHA-256: FIPS 180-4.
 *   HMAC: RFC 2104. PBKDF2: RFC 8018.
 *   AES: FIPS 197. CBC mode: NIST SP 800-38A.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_CRYPTO_H
#define RARKIT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------- SHA-1 */

typedef struct rk_sha1 {
    uint32_t h[5];
    uint64_t len;       /* bytes hashed */
    uint8_t  buf[64];
    size_t   n;         /* bytes in buf */
} rk_sha1;

void rk_sha1_init(rk_sha1 *s);
void rk_sha1_update(rk_sha1 *s, const void *data, size_t len);

/* Write the 20-byte digest. The state can be used again after
   rk_sha1_init. */
void rk_sha1_final(rk_sha1 *s, uint8_t out[20]);

/* ----------------------------------------------------------- SHA-256 */

typedef struct rk_sha256 {
    uint32_t h[8];
    uint64_t len;
    uint8_t  buf[64];
    size_t   n;
} rk_sha256;

void rk_sha256_init(rk_sha256 *s);
void rk_sha256_update(rk_sha256 *s, const void *data, size_t len);
void rk_sha256_final(rk_sha256 *s, uint8_t out[32]);

/* Compute HMAC-SHA256 of a message. */
void rk_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                    size_t msg_len, uint8_t out[32]);

/*
 * PBKDF2-HMAC-SHA256 with one 32-byte output block, and the same block
 * after more iterations.
 *   pw, pw_len - the password.
 *   salt, salt_len - the salt.
 *   counts     - the iteration counts, in increasing order.
 *   n          - the number of counts.
 *   out        - receives one 32-byte value for each count.
 */
void rk_pbkdf2_sha256(const uint8_t *pw, size_t pw_len, const uint8_t *salt,
                      size_t salt_len, const uint32_t *counts, unsigned n,
                      uint8_t (*out)[32]);

/* --------------------------------------------------------------- AES */

typedef struct rk_aes {
    uint32_t ek[60];    /* encryption round keys */
    uint32_t dk[60];    /* decryption round keys */
    unsigned rounds;    /* 10 (AES-128) or 14 (AES-256) */
} rk_aes;

/* Expand a key of 16 or 32 bytes. */
void rk_aes_init(rk_aes *a, const uint8_t *key, unsigned key_len);

void rk_aes_encrypt(const rk_aes *a, const uint8_t in[16], uint8_t out[16]);
void rk_aes_decrypt(const rk_aes *a, const uint8_t in[16], uint8_t out[16]);

/*
 * Encrypt or decrypt in CBC mode, in place.
 *   a   - the key.
 *   iv  - the chain value; receives the value for the next call.
 *   buf - the data.
 *   len - its length, a multiple of 16.
 */
void rk_aes_cbc_encrypt(const rk_aes *a, uint8_t iv[16], uint8_t *buf,
                        size_t len);
void rk_aes_cbc_decrypt(const rk_aes *a, uint8_t iv[16], uint8_t *buf,
                        size_t len);

/* Fill a buffer with random bytes from the system. Returns 0 on success. */
int rk_random(uint8_t *buf, size_t len);

#endif
