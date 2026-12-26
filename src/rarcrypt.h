/*
 * rarkit - keys and checksums of encrypted RAR archives (internal).
 *
 * RAR 5.0 uses AES-256 with keys from PBKDF2-HMAC-SHA256. RAR 3.x and
 * 4.x use AES-128 with a key and IV from SHA-1 rounds. The facts and
 * their sources are in docs/format-sources.md ("Encryption").
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RARCRYPT_H
#define RARKIT_RARCRYPT_H

#include "crypto.h"
#include "rarkit/rarkit.h"

#define RK_RAR5_KDF_DEFAULT 15   /* 2^15 iterations, as RAR writes */
#define RK_RAR5_KDF_MAX     24   /* larger counts are refused */
#define RK_RAR3_SALT_LEN    8

/* The keys for one password and one salt. */
typedef struct rk_keys {
    uint8_t key[32];       /* AES key: 32 bytes (RAR 5.0) or 16 (RAR 3.x) */
    uint8_t hash_key[32];  /* RAR 5.0: key for changed checksums */
    uint8_t iv[16];        /* RAR 3.x: the IV from the key derivation */
    uint8_t check[8];      /* RAR 5.0: password check value */
} rk_keys;

/* The last keys that were made. Making keys is slow on purpose, and
   the files of an archive often share one salt. */
typedef struct rk_keycache {
    int      valid;
    unsigned method, count;
    uint8_t  salt[16];
    rk_keys  keys;
} rk_keycache;

/*
 * Make the keys for a password and salt, or take them from the cache.
 *   cache  - the cache, or NULL.
 *   pw     - the password, UTF-8, zero ended.
 *   method - RK_CRYPT_AES256 or RK_CRYPT_AES128.
 *   count  - RAR 5.0: binary log of the iteration count.
 *   salt   - 16 bytes (RAR 5.0) or 8 bytes (RAR 3.x).
 *   out    - receives the keys.
 * Returns RK_OK, RK_E_UNSUPPORTED for a count above RK_RAR5_KDF_MAX, or
 * RK_E_ARG for a password that is not valid UTF-8.
 */
rk_status rk_crypt_keys(rk_keycache *cache, const char *pw, unsigned method,
                        unsigned count, const uint8_t *salt, rk_keys *out);

/* Make the 12-byte RAR 5.0 check value: the check and 4 bytes of its
   SHA-256. */
void rk_rar5_check_value(const rk_keys *k, uint8_t out[12]);

/* Return 1 if a stored RAR 5.0 check value matches the keys. A check
   value with a bad checksum also returns 1: it is damaged, so the data
   checksums decide. */
int rk_rar5_check_ok(const rk_keys *k, const uint8_t stored[12]);

/* Change a CRC32 with the key (RAR 5.0 file encryption flag 0x0002). */
uint32_t rk_rar5_tweak_crc(const rk_keys *k, uint32_t crc);

/* Change a BLAKE2sp hash with the key, in the same way. */
void rk_rar5_tweak_hash(const rk_keys *k, const uint8_t in[32],
                        uint8_t out[32]);

/*
 * Make the keys of an encryption record with the reader's password, and
 * check the password if the record has a check value (reader.c).
 * Returns RK_OK, RK_E_PASSWORD (no password, or the check value does
 * not match), RK_E_NOMEM, or an error of rk_crypt_keys.
 */
rk_status rk_reader_keys(rk_reader *r, const rk_crypt *info, rk_keys *k);

/* AES-CBC state of one data area or header. */
typedef struct rk_cbc {
    rk_aes  aes;
    uint8_t iv[16];
} rk_cbc;

/* Start CBC with the keys of an entry. */
void rk_cbc_init(rk_cbc *c, const rk_crypt *info, const rk_keys *k);

/*
 * The cipher of the data of one entry: AES-CBC, or one of the old RAR
 * ciphers (oldcrypt.c). The old ciphers make their keys from the
 * password only.
 */
typedef struct rk_cipher {
    unsigned method;        /* RK_CRYPT_* */
    unsigned block;         /* 16 (AES), or 1 (RAR 1.3 and 1.5 streams) */
    union {
        rk_cbc   cbc;
        uint8_t  k13[3];
        uint16_t k15[4];
    } u;
} rk_cipher;

/* Return nonzero if rk_cipher_init can start the method. */
int rk_cipher_supported(unsigned method);

/*
 * Start the cipher of an entry.
 *   c    - receives the state.
 *   info - the encryption record of the entry.
 *   k    - the keys from rk_crypt_keys (AES only).
 *   pw   - the password (old ciphers only).
 * Returns RK_OK, or RK_E_UNSUPPORTED for a method that rarkit cannot use.
 */
rk_status rk_cipher_init(rk_cipher *c, const rk_crypt *info,
                         const rk_keys *k, const char *pw);

/* Decrypt or encrypt data in place. For AES, n is a multiple of 16. */
void rk_cipher_decrypt(rk_cipher *c, uint8_t *buf, size_t n);
void rk_cipher_encrypt(rk_cipher *c, uint8_t *buf, size_t n);

#endif
