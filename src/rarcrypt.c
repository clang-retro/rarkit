/*
 * rarkit - keys and checksums of encrypted RAR archives.
 *
 * RAR 5.0 facts: the technote gives the fields; the key derivation, the
 * check value and the changed checksums were checked against
 * rar5-psw.rar from the rarfile test data. RAR 3.x facts come from the
 * AI assistant's own knowledge and were checked against archives from
 * the wild. See docs/format-sources.md ("Encryption").
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarcrypt.h"

#include <string.h>

#define RAR3_ROUNDS 0x40000u   /* SHA-1 rounds of the RAR 3.x key */
#define PW_MAX      127        /* password characters that are used */

/*
 * Convert a UTF-8 password to UTF-16LE, as the RAR 3.x key uses it.
 *   pw  - the password.
 *   out - receives the bytes: at most 2 * 2 * PW_MAX.
 * Returns the number of bytes, or -1 if pw is not valid UTF-8.
 */
static int utf16le(const char *pw, uint8_t *out)
{
    const unsigned char *p = (const unsigned char *)pw;
    int n = 0, chars = 0;

    while (*p && chars < PW_MAX) {
        uint32_t c = *p++;
        unsigned more = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
        if (c >= 0x80 && more == 0)
            return -1;
        if (more)
            c &= 0x3Fu >> more;   /* the value bits of a lead byte */
        for (; more > 0; more--) {
            if ((*p & 0xC0) != 0x80)
                return -1;
            c = (c << 6) | (*p++ & 0x3F);
        }
        if (c >= 0x10000) {
            /* A pair of surrogates. */
            c -= 0x10000;
            out[n++] = (uint8_t)(0xD800 + (c >> 10));
            out[n++] = (uint8_t)((0xD800 + (c >> 10)) >> 8);
            c = 0xDC00 + (c & 0x3FF);
        }
        out[n++] = (uint8_t)c;
        out[n++] = (uint8_t)(c >> 8);
        chars++;
    }
    return n;
}

/*
 * RAR 3.x key: SHA-1 over 0x40000 copies of (password UTF-16LE, salt,
 * 3-byte round number). The digest of the state after round i * 0x4000
 * gives byte i of the IV (its last byte). The key is the first 16 bytes
 * of the final digest, with each 32-bit word in little-endian order.
 */
static rk_status rar3_keys(const char *pw, const uint8_t *salt, rk_keys *k)
{
    uint8_t buf[4 * PW_MAX + RK_RAR3_SALT_LEN + 3], d[20];
    int n = utf16le(pw, buf);
    rk_sha1 s;
    uint32_t i;
    unsigned w;

    if (n < 0)
        return RK_E_ARG;
    memcpy(buf + n, salt, RK_RAR3_SALT_LEN);
    n += RK_RAR3_SALT_LEN;
    rk_sha1_init(&s);
    for (i = 0; i < RAR3_ROUNDS; i++) {
        buf[n] = (uint8_t)i;
        buf[n + 1] = (uint8_t)(i >> 8);
        buf[n + 2] = (uint8_t)(i >> 16);
        rk_sha1_update(&s, buf, (size_t)n + 3);
        if (i % (RAR3_ROUNDS / 16) == 0) {
            rk_sha1 copy = s;
            rk_sha1_final(&copy, d);
            k->iv[i / (RAR3_ROUNDS / 16)] = d[19];
        }
    }
    rk_sha1_final(&s, d);
    for (w = 0; w < 4; w++) {
        k->key[4 * w] = d[4 * w + 3];
        k->key[4 * w + 1] = d[4 * w + 2];
        k->key[4 * w + 2] = d[4 * w + 1];
        k->key[4 * w + 3] = d[4 * w];
    }
    return RK_OK;
}

/*
 * RAR 5.0 keys: one PBKDF2-HMAC-SHA256 chain on the UTF-8 password.
 * The value after 2^count iterations is the AES key, after 16 more the
 * hash key, after 16 more the password check (32 bytes folded to 8 with
 * XOR).
 */
static rk_status rar5_keys(const char *pw, unsigned count,
                           const uint8_t *salt, rk_keys *k)
{
    uint32_t counts[3];
    uint8_t v[3][32];
    size_t len = strlen(pw);
    unsigned i;

    if (count > RK_RAR5_KDF_MAX)
        return RK_E_UNSUPPORTED;
    counts[0] = (uint32_t)1 << count;
    counts[1] = counts[0] + 16;
    counts[2] = counts[0] + 32;
    rk_pbkdf2_sha256((const uint8_t *)pw, len, salt, 16, counts, 3, v);
    memcpy(k->key, v[0], 32);
    memcpy(k->hash_key, v[1], 32);
    memset(k->check, 0, sizeof k->check);
    for (i = 0; i < 32; i++)
        k->check[i % 8] ^= v[2][i];
    return RK_OK;
}

rk_status rk_crypt_keys(rk_keycache *cache, const char *pw, unsigned method,
                        unsigned count, const uint8_t *salt, rk_keys *out)
{
    size_t salt_len = method == RK_CRYPT_AES256 ? 16 : RK_RAR3_SALT_LEN;
    rk_status st;

    if (cache && cache->valid && cache->method == method &&
        cache->count == count && memcmp(cache->salt, salt, salt_len) == 0) {
        *out = cache->keys;
        return RK_OK;
    }
    memset(out, 0, sizeof *out);
    if (method == RK_CRYPT_AES256)
        st = rar5_keys(pw, count, salt, out);
    else if (method == RK_CRYPT_AES128)
        st = rar3_keys(pw, salt, out);
    else
        st = RK_E_UNSUPPORTED;
    if (st == RK_OK && cache) {
        cache->valid = 1;
        cache->method = method;
        cache->count = count;
        memset(cache->salt, 0, sizeof cache->salt);
        memcpy(cache->salt, salt, salt_len);
        cache->keys = *out;
    }
    return st;
}

void rk_rar5_check_value(const rk_keys *k, uint8_t out[12])
{
    rk_sha256 s;
    uint8_t h[32];
    rk_sha256_init(&s);
    rk_sha256_update(&s, k->check, 8);
    rk_sha256_final(&s, h);
    memcpy(out, k->check, 8);
    memcpy(out + 8, h, 4);
}

int rk_rar5_check_ok(const rk_keys *k, const uint8_t stored[12])
{
    uint8_t want[12];
    rk_sha256 s;
    uint8_t h[32];

    /* A check value that fails its own checksum is damaged: ignore it. */
    rk_sha256_init(&s);
    rk_sha256_update(&s, stored, 8);
    rk_sha256_final(&s, h);
    if (memcmp(h, stored + 8, 4) != 0)
        return 1;
    rk_rar5_check_value(k, want);
    return memcmp(want, stored, 8) == 0;
}

uint32_t rk_rar5_tweak_crc(const rk_keys *k, uint32_t crc)
{
    uint8_t b[4], h[32];
    uint32_t r = 0;
    unsigned i;
    for (i = 0; i < 4; i++)
        b[i] = (uint8_t)(crc >> (8 * i));
    rk_hmac_sha256(k->hash_key, 32, b, 4, h);
    for (i = 0; i < 32; i++)
        r ^= (uint32_t)h[i] << (8 * (i & 3));
    return r;
}

void rk_rar5_tweak_hash(const rk_keys *k, const uint8_t in[32],
                        uint8_t out[32])
{
    rk_hmac_sha256(k->hash_key, 32, in, 32, out);
}

void rk_cbc_init(rk_cbc *c, const rk_crypt *info, const rk_keys *k)
{
    if (info->method == RK_CRYPT_AES256) {
        rk_aes_init(&c->aes, k->key, 32);
        memcpy(c->iv, info->iv, 16);
    } else {
        rk_aes_init(&c->aes, k->key, 16);
        memcpy(c->iv, k->iv, 16);
    }
}
