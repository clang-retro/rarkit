/*
 * rarkit - hash functions and the AES block cipher.
 *
 * Written from the public standards named in crypto.h. The code is
 * plain and portable; AES uses 32-bit tables that are made at the first
 * use, so no large constant tables are in the source.
 *
 * SPDX-License-Identifier: MIT
 */
#ifdef _WIN32
#define _CRT_RAND_S   /* rand_s in stdlib.h */
#endif
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ helpers */

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static uint32_t get_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/*
 * The common part of SHA-1 and SHA-256: collect 64-byte blocks, and pad
 * the last one with 0x80, zeros and the bit length (big-endian).
 */
typedef void (*block_fn)(uint32_t *h, const uint8_t *block);

static void md_update(uint32_t *h, uint64_t *total, uint8_t *buf, size_t *n,
                      const void *data, size_t len, block_fn block)
{
    const uint8_t *p = (const uint8_t *)data;
    *total += len;
    while (len > 0) {
        size_t take = 64 - *n < len ? 64 - *n : len;
        if (*n == 0 && len >= 64) {
            block(h, p);    /* a full block: no copy */
            take = 64;
        } else {
            memcpy(buf + *n, p, take);
            *n += take;
            if (*n == 64) {
                block(h, buf);
                *n = 0;
            }
        }
        p += take;
        len -= take;
    }
}

static void md_final(uint32_t *h, uint64_t total, uint8_t *buf, size_t n,
                     block_fn block)
{
    uint64_t bits = total * 8;
    unsigned i;
    buf[n++] = 0x80;
    if (n > 56) {
        memset(buf + n, 0, 64 - n);
        block(h, buf);
        n = 0;
    }
    memset(buf + n, 0, 56 - n);
    for (i = 0; i < 8; i++)
        buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    block(h, buf);
}

/* ------------------------------------------------------------- SHA-1 */

static void sha1_block(uint32_t *h, const uint8_t *p)
{
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], t;
    unsigned i;

    for (i = 0; i < 16; i++)
        w[i] = get_be32(p + 4 * i);
    for (; i < 80; i++)
        w[i] = ROL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        t = ROL32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = ROL32(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

void rk_sha1_init(rk_sha1 *s)
{
    static const uint32_t iv[5] = {
        0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    };
    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
    s->n = 0;
}

void rk_sha1_update(rk_sha1 *s, const void *data, size_t len)
{
    md_update(s->h, &s->len, s->buf, &s->n, data, len, sha1_block);
}

void rk_sha1_final(rk_sha1 *s, uint8_t out[20])
{
    unsigned i;
    md_final(s->h, s->len, s->buf, s->n, sha1_block);
    for (i = 0; i < 5; i++)
        put_be32(out + 4 * i, s->h[i]);
}

/* ----------------------------------------------------------- SHA-256 */

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_block(uint32_t *h, const uint8_t *p)
{
    uint32_t w[64], v[8], t1, t2;
    unsigned i;

    for (i = 0; i < 16; i++)
        w[i] = get_be32(p + 4 * i);
    for (; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(v, h, sizeof v);
    for (i = 0; i < 64; i++) {
        uint32_t e = v[4], a = v[0];
        t1 = v[7] + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) +
             ((e & v[5]) ^ (~e & v[6])) + sha256_k[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) +
             ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof v[0]);
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++)
        h[i] += v[i];
}

void rk_sha256_init(rk_sha256 *s)
{
    static const uint32_t iv[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
    s->n = 0;
}

void rk_sha256_update(rk_sha256 *s, const void *data, size_t len)
{
    md_update(s->h, &s->len, s->buf, &s->n, data, len, sha256_block);
}

void rk_sha256_final(rk_sha256 *s, uint8_t out[32])
{
    unsigned i;
    md_final(s->h, s->len, s->buf, s->n, sha256_block);
    for (i = 0; i < 8; i++)
        put_be32(out + 4 * i, s->h[i]);
}

/* -------------------------------------------------------- HMAC, PBKDF2 */

/* HMAC with the key already absorbed in an inner and an outer state. */
typedef struct hmac_ctx {
    rk_sha256 inner, outer;
} hmac_ctx;

static void hmac_init(hmac_ctx *c, const uint8_t *key, size_t key_len)
{
    uint8_t k[64], pad[64];
    unsigned i;

    memset(k, 0, sizeof k);
    if (key_len > 64) {
        rk_sha256 s;
        rk_sha256_init(&s);
        rk_sha256_update(&s, key, key_len);
        rk_sha256_final(&s, k);
    } else if (key_len > 0) {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < 64; i++)
        pad[i] = k[i] ^ 0x36;
    rk_sha256_init(&c->inner);
    rk_sha256_update(&c->inner, pad, 64);
    for (i = 0; i < 64; i++)
        pad[i] = k[i] ^ 0x5C;
    rk_sha256_init(&c->outer);
    rk_sha256_update(&c->outer, pad, 64);
}

static void hmac_run(const hmac_ctx *c, const uint8_t *msg, size_t len,
                     uint8_t out[32])
{
    rk_sha256 s = c->inner;
    uint8_t h[32];
    rk_sha256_update(&s, msg, len);
    rk_sha256_final(&s, h);
    s = c->outer;
    rk_sha256_update(&s, h, 32);
    rk_sha256_final(&s, out);
}

void rk_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                    size_t msg_len, uint8_t out[32])
{
    hmac_ctx c;
    hmac_init(&c, key, key_len);
    hmac_run(&c, msg, msg_len, out);
}

void rk_pbkdf2_sha256(const uint8_t *pw, size_t pw_len, const uint8_t *salt,
                      size_t salt_len, const uint32_t *counts, unsigned n,
                      uint8_t (*out)[32])
{
    hmac_ctx c;
    rk_sha256 s;
    uint8_t u[32], f[32], h[32];
    static const uint8_t block1[4] = { 0, 0, 0, 1 };
    uint32_t iter = 1;
    unsigned k, i;

    /* U1 = HMAC(pw, salt || 00000001). */
    hmac_init(&c, pw, pw_len);
    s = c.inner;
    rk_sha256_update(&s, salt, salt_len);
    rk_sha256_update(&s, block1, 4);
    rk_sha256_final(&s, h);
    s = c.outer;
    rk_sha256_update(&s, h, 32);
    rk_sha256_final(&s, u);
    memcpy(f, u, 32);

    /* F = U1 ^ U2 ^ ... ; give F after each count. */
    for (k = 0; k < n; k++) {
        for (; iter < counts[k]; iter++) {
            hmac_run(&c, u, 32, u);
            for (i = 0; i < 32; i++)
                f[i] ^= u[i];
        }
        memcpy(out[k], f, 32);
    }
}

/* --------------------------------------------------------------- AES */

static uint8_t  sbox[256], inv_sbox[256];
/* Round tables: te[0] and td[0] are one column of the round function;
   tables 1 to 3 are the same words rotated right by 8, 16 and 24 bits,
   so that a round needs no rotations. */
static uint32_t te[4][256], td[4][256];
static int      tables_made;

/* Multiply in GF(2^8) with the AES polynomial. */
static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1)
            r ^= a;
        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0));
        b >>= 1;
    }
    return r;
}

/*
 * Make the S-box from its definition (inverse in GF(2^8), then the
 * affine map), and the round tables:
 *   te[x] = (2s, s, s, 3s)  for s = sbox[x]   (encryption)
 *   td[x] = (14i, 9i, 13i, 11i) for i = inv_sbox[x] (decryption)
 * as the bytes of a big-endian word.
 */
static void make_tables(void)
{
    unsigned x;
    if (tables_made)
        return;
    for (x = 0; x < 256; x++) {
        uint8_t inv = 0, s;
        unsigned y;
        if (x != 0)
            for (y = 1; y < 256; y++)
                if (gmul((uint8_t)x, (uint8_t)y) == 1) {
                    inv = (uint8_t)y;
                    break;
                }
        s = (uint8_t)(inv ^ (uint8_t)((inv << 1) | (inv >> 7)) ^
                      (uint8_t)((inv << 2) | (inv >> 6)) ^
                      (uint8_t)((inv << 3) | (inv >> 5)) ^
                      (uint8_t)((inv << 4) | (inv >> 4)) ^ 0x63);
        sbox[x] = s;
        inv_sbox[s] = (uint8_t)x;
    }
    for (x = 0; x < 256; x++) {
        uint8_t s = sbox[x], i = inv_sbox[x];
        unsigned t;
        te[0][x] = (uint32_t)gmul(s, 2) << 24 | (uint32_t)s << 16 |
                   (uint32_t)s << 8 | gmul(s, 3);
        td[0][x] = (uint32_t)gmul(i, 14) << 24 | (uint32_t)gmul(i, 9) << 16 |
                   (uint32_t)gmul(i, 13) << 8 | gmul(i, 11);
        for (t = 1; t < 4; t++) {
            te[t][x] = ROR32(te[0][x], 8 * t);
            td[t][x] = ROR32(td[0][x], 8 * t);
        }
    }
    tables_made = 1;
}

/* Apply the S-box to each byte of a word. */
static uint32_t sub_word(uint32_t w)
{
    return (uint32_t)sbox[w >> 24] << 24 | (uint32_t)sbox[(w >> 16) & 255] << 16 |
           (uint32_t)sbox[(w >> 8) & 255] << 8 | sbox[w & 255];
}

/* InvMixColumns of one word: the decryption round keys need it. */
static uint32_t inv_mix(uint32_t w)
{
    return td[0][sbox[w >> 24]] ^ td[1][sbox[(w >> 16) & 255]] ^
           td[2][sbox[(w >> 8) & 255]] ^ td[3][sbox[w & 255]];
}

void rk_aes_init(rk_aes *a, const uint8_t *key, unsigned key_len)
{
    unsigned nk = key_len / 4, total, i, r;
    uint32_t rcon = 1;

    make_tables();
    a->rounds = nk + 6;
    total = 4 * (a->rounds + 1);
    for (i = 0; i < nk; i++)
        a->ek[i] = get_be32(key + 4 * i);
    for (; i < total; i++) {
        uint32_t t = a->ek[i - 1];
        if (i % nk == 0) {
            t = sub_word(ROL32(t, 8)) ^ (rcon << 24);
            rcon = gmul((uint8_t)rcon, 2);
        } else if (nk > 6 && i % nk == 4) {
            t = sub_word(t);
        }
        a->ek[i] = a->ek[i - nk] ^ t;
    }

    /* Decryption keys: the encryption keys in reverse round order, with
       InvMixColumns on the middle rounds (the equivalent inverse cipher). */
    for (r = 0; r <= a->rounds; r++)
        for (i = 0; i < 4; i++) {
            uint32_t w = a->ek[4 * (a->rounds - r) + i];
            a->dk[4 * r + i] = (r == 0 || r == a->rounds) ? w : inv_mix(w);
        }
}

/*
 * One column of a middle round. T is te (encryption) or td
 * (decryption). w0 to w3 give bytes 0 to 3 of the column: the state
 * words in ShiftRows order (encryption) or InvShiftRows order
 * (decryption). k is the round key word.
 */
#define AES_COL(T, w0, w1, w2, w3, k) \
    (T[0][(w0) >> 24] ^ T[1][((w1) >> 16) & 255] ^ \
     T[2][((w2) >> 8) & 255] ^ T[3][(w3) & 255] ^ (k))

/* The last round: S-box bytes, no MixColumns. */
#define AES_LAST(S, w0, w1, w2, w3, k) \
    (((uint32_t)S[(w0) >> 24] << 24 | (uint32_t)S[((w1) >> 16) & 255] << 16 | \
      (uint32_t)S[((w2) >> 8) & 255] << 8 | S[(w3) & 255]) ^ (k))

void rk_aes_encrypt(const rk_aes *a, const uint8_t in[16], uint8_t out[16])
{
    const uint32_t *k = a->ek;
    uint32_t s0, s1, s2, s3, t0, t1, t2, t3;
    unsigned r;

    s0 = get_be32(in) ^ k[0];
    s1 = get_be32(in + 4) ^ k[1];
    s2 = get_be32(in + 8) ^ k[2];
    s3 = get_be32(in + 12) ^ k[3];
    for (r = 1; r < a->rounds; r++) {
        k += 4;
        t0 = AES_COL(te, s0, s1, s2, s3, k[0]);
        t1 = AES_COL(te, s1, s2, s3, s0, k[1]);
        t2 = AES_COL(te, s2, s3, s0, s1, k[2]);
        t3 = AES_COL(te, s3, s0, s1, s2, k[3]);
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    k += 4;
    put_be32(out, AES_LAST(sbox, s0, s1, s2, s3, k[0]));
    put_be32(out + 4, AES_LAST(sbox, s1, s2, s3, s0, k[1]));
    put_be32(out + 8, AES_LAST(sbox, s2, s3, s0, s1, k[2]));
    put_be32(out + 12, AES_LAST(sbox, s3, s0, s1, s2, k[3]));
}

void rk_aes_decrypt(const rk_aes *a, const uint8_t in[16], uint8_t out[16])
{
    const uint32_t *k = a->dk;
    uint32_t s0, s1, s2, s3, t0, t1, t2, t3;
    unsigned r;

    s0 = get_be32(in) ^ k[0];
    s1 = get_be32(in + 4) ^ k[1];
    s2 = get_be32(in + 8) ^ k[2];
    s3 = get_be32(in + 12) ^ k[3];
    for (r = 1; r < a->rounds; r++) {
        k += 4;
        t0 = AES_COL(td, s0, s3, s2, s1, k[0]);
        t1 = AES_COL(td, s1, s0, s3, s2, k[1]);
        t2 = AES_COL(td, s2, s1, s0, s3, k[2]);
        t3 = AES_COL(td, s3, s2, s1, s0, k[3]);
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    k += 4;
    put_be32(out, AES_LAST(inv_sbox, s0, s3, s2, s1, k[0]));
    put_be32(out + 4, AES_LAST(inv_sbox, s1, s0, s3, s2, k[1]));
    put_be32(out + 8, AES_LAST(inv_sbox, s2, s1, s0, s3, k[2]));
    put_be32(out + 12, AES_LAST(inv_sbox, s3, s2, s1, s0, k[3]));
}

void rk_aes_cbc_encrypt(const rk_aes *a, uint8_t iv[16], uint8_t *buf,
                        size_t len)
{
    size_t off;
    unsigned i;
    for (off = 0; off + 16 <= len; off += 16) {
        for (i = 0; i < 16; i++)
            buf[off + i] ^= iv[i];
        rk_aes_encrypt(a, buf + off, buf + off);
        memcpy(iv, buf + off, 16);
    }
}

void rk_aes_cbc_decrypt(const rk_aes *a, uint8_t iv[16], uint8_t *buf,
                        size_t len)
{
    uint8_t c[16];
    size_t off;
    unsigned i;
    for (off = 0; off + 16 <= len; off += 16) {
        memcpy(c, buf + off, 16);
        rk_aes_decrypt(a, buf + off, buf + off);
        for (i = 0; i < 16; i++)
            buf[off + i] ^= iv[i];
        memcpy(iv, c, 16);
    }
}

/* ------------------------------------------------------------ random */

int rk_random(uint8_t *buf, size_t len)
{
#ifdef _WIN32
    while (len > 0) {
        unsigned int v;
        size_t n = len < 4 ? len : 4;
        if (rand_s(&v) != 0)
            return -1;
        memcpy(buf, &v, n);
        buf += n;
        len -= n;
    }
    return 0;
#else
    FILE *fp = fopen("/dev/urandom", "rb");
    size_t got;
    if (!fp)
        return -1;
    got = fread(buf, 1, len, fp);
    fclose(fp);
    return got == len ? 0 : -1;
#endif
}
