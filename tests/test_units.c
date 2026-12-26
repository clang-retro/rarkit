/*
 * rarkit unit tests: vint, CRC32, BLAKE2sp, Huffman code lengths and
 * the RAR 5.0 encoder.
 *
 * The BLAKE2sp values come from tests/blake2sp_ref.py, which builds the
 * tree from the BLAKE2s tree parameters of Python's hashlib.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/checksum.h"

#include "../src/bytes.h"
#include "../src/codec.h"
#include "../src/crypto.h"
#include "../src/rarcrypt.h"
#include "../src/lzpack.h"
#include "rarkit/rar5.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond, what)                                   \
    do {                                                    \
        if (!(cond)) {                                      \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, what); \
            failures++;                                     \
        }                                                   \
    } while (0)

/* Encode and decode vint values at each length boundary. */
static void test_vint(void)
{
    static const uint64_t values[] = {
        0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000,
        0xFFFFFFFFu, 0x123456789ABCDEFull, 0xFFFFFFFFFFFFFFFFull
    };
    static const uint8_t padded[] = { 0x80, 0x80, 0x00 };
    size_t i;
    for (i = 0; i < sizeof values / sizeof values[0]; i++) {
        uint8_t buf[RK_VINT_MAX];
        uint64_t back = 0;
        size_t n = rk_vint_encode(buf, values[i]);
        CHECK(n == rk_vint_len(values[i]), "vint length");
        CHECK(rk_vint_decode(buf, n, &back) == n, "vint decode length");
        CHECK(back == values[i], "vint round trip");
        CHECK(rk_vint_decode(buf, n - 1, &back) == 0 || n == 1, "vint short input");
    }
    /* Leading 0x80 bytes are padding (technote, "vint"). */
    {
        uint64_t v = 0;
        CHECK(rk_vint_decode(padded, sizeof padded, &v) == 3 && v == 0, "vint padding");
    }
}

/* Check the CRC32 check value from the CRC catalogue. */
static void test_crc32(void)
{
    CHECK(rk_crc32(0, "123456789", 9) == 0xCBF43926u, "crc32 check value");
    CHECK(rk_crc32(rk_crc32(0, "1234", 4), "56789", 5) == 0xCBF43926u, "crc32 split");
    CHECK(rk_crc32(0, "", 0) == 0, "crc32 empty");
}

/* Convert a digest to lowercase hex. */
static void to_hex(const uint8_t d[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[2 * i] = hex[d[i] >> 4];
        out[2 * i + 1] = hex[d[i] & 15];
    }
    out[64] = 0;
}

/* Hash test data in one call and in odd-sized pieces. */
static void test_blake2sp(void)
{
    static const struct { size_t len; const char *hex; } vec[] = {
    { 0, "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f" },
    { 1, "456da349adc8eaa1ee5fd8397d9c181c21a8e9173ad90f22613fd34e1d576d44" },
    { 63, "fe713f6ccd82f0c81ccd7a7d0c8ef83c631e2e394217859d4af5025202923578" },
    { 64, "e375bba69fb1c84c7f202f06e71090695f81786b7413da0cd0126e15a0f80181" },
    { 65, "11a6af420901450dd27b0babec0c484c4f7710330040136a17e79df6c54106ae" },
    { 511, "63a8cc6d628b88d471d4f81035b367f62b8a14dbf55bd9cca0d945dae8e226cf" },
    { 512, "201135254f94f0cf5307da6ae28daf819258fd08df8249684ffbbded6c23e0e5" },
    { 513, "4524c7cfa3a7cde180691ba1a3c0d4b9fc20ced214f27e65f5c76dbb0ff44c91" },
    { 1000, "f970123bbbae325434ca917f79d3724ce95d1074f8ce94c9038a70ab68dd419d" },
    { 4096, "3f24ed36a1ecaa90c53a5e2568dfb42198cc5d852cd1fe5210f64b3d36989483" },
    { 100000, "c44a8daf4aa4df050711ea5a0b62e279b6953378eae3459b2d4adcd509e1b929" },
    };
    size_t i, k;
    for (i = 0; i < sizeof vec / sizeof vec[0]; i++) {
        uint8_t *data = (uint8_t *)malloc(vec[i].len + 1);
        uint8_t d[32];
        char hex[65];
        rk_blake2sp s;
        for (k = 0; k < vec[i].len; k++)
            data[k] = (uint8_t)(k * 7 + 3);

        rk_blake2sp_init(&s);
        rk_blake2sp_update(&s, data, vec[i].len);
        rk_blake2sp_final(&s, d);
        to_hex(d, hex);
        CHECK(strcmp(hex, vec[i].hex) == 0, "blake2sp one call");

        rk_blake2sp_init(&s);
        for (k = 0; k < vec[i].len; k += 37)
            rk_blake2sp_update(&s, data + k, vec[i].len - k < 37 ? vec[i].len - k : 37);
        rk_blake2sp_final(&s, d);
        to_hex(d, hex);
        CHECK(strcmp(hex, vec[i].hex) == 0, "blake2sp pieces");
        free(data);
    }
}

/* A vint with extra width must decode to the same value. */
static void test_vint_width(void)
{
    static const uint64_t values[] = { 0, 5, 0x7F, 0x80, 0x123456 };
    size_t i, w;
    for (i = 0; i < sizeof values / sizeof values[0]; i++) {
        for (w = 1; w <= 6; w++) {
            rk_out o = { 0 };
            uint64_t back = 0;
            size_t want = rk_vint_len(values[i]) > w ? rk_vint_len(values[i]) : w;
            rk_put_vint_width(&o, values[i], w);
            CHECK(o.len == want, "vint width length");
            CHECK(rk_vint_decode(o.data, o.len, &back) == o.len, "vint width decode");
            CHECK(back == values[i], "vint width value");
            rk_out_free(&o);
        }
    }
}

/*
 * Code lengths: Fibonacci counts make the longest unlimited code. The
 * limited code must be at most 15 bits and complete (Kraft sum 1).
 */
static void test_huff_lengths(void)
{
    uint32_t freq[40];
    uint8_t lens[40];
    uint32_t a = 1, b = 1;
    unsigned i;
    uint64_t kraft = 0;

    for (i = 0; i < 40; i++) {
        freq[i] = a;
        b += a;
        a = b - a;
    }
    huff_lengths(freq, 40, 15, lens);
    for (i = 0; i < 40; i++) {
        CHECK(lens[i] >= 1 && lens[i] <= 15, "huffman length range");
        kraft += (uint64_t)1 << (15 - lens[i]);
    }
    CHECK(kraft == (uint64_t)1 << 15, "huffman code is complete");

    memset(freq, 0, sizeof freq);
    freq[7] = 3;
    huff_lengths(freq, 40, 15, lens);
    CHECK(lens[7] == 1 && lens[0] == 1 && lens[6] == 0, "huffman one symbol");
}

/* Memory source and sink for the codec test. */
typedef struct membuf {
    uint8_t *data;
    size_t   len, pos, cap;
} membuf;

static long mem_read(void *ctx, void *buf, size_t len)
{
    membuf *m = (membuf *)ctx;
    if (len > m->len - m->pos)
        len = m->len - m->pos;
    if (len > 0)
        memcpy(buf, m->data + m->pos, len);
    m->pos += len;
    return (long)len;
}

static int mem_write(void *ctx, const void *data, size_t len)
{
    membuf *m = (membuf *)ctx;
    if (m->len + len > m->cap) {
        size_t cap = (m->len + len) * 2;
        uint8_t *p = (uint8_t *)realloc(m->data, cap);
        if (!p)
            return -1;
        m->data = p;
        m->cap = cap;
    }
    memcpy(m->data + m->len, data, len);
    m->len += len;
    return 0;
}

/*
 * A compressed format under test: its encoder, decoder and entry fields.
 */
typedef struct pack_fmt {
    const char      *name;
    rk_status      (*pack)(rk_pack_args *a);
    void           (*pack_free)(void *state);
    const rk_codec  *codec;
    unsigned         max_dict_log;
    unsigned       (*dict_log)(uint64_t size);
    void           (*entry)(rk_entry *e, int level, int solid,
                            unsigned dict_log);
} pack_fmt;

static unsigned rar5_dict(uint64_t size)
{
    return rk_rar5_dict_log(size, RK_RAR5_MAX_DICT_LOG);
}

/* Fill the entry fields that the RAR 5.0 decoder reads. */
static void rar5_entry(rk_entry *e, int level, int solid, unsigned dict_log)
{
    e->format = RK_FORMAT_RAR5;
    e->method = (unsigned)level;
    e->solid = solid;
    e->priv = ((uint64_t)level << 7) | ((uint64_t)solid << 6) |
              ((uint64_t)dict_log << 10);
}

/* Return the RAR 2.9 dictionary size code for a file. */
static unsigned rar3_dict(uint64_t size)
{
    return rk_rar3_dict_log(size, RK_RAR3_MAX_DICT_LOG);
}

/* Return the RAR 2.0 dictionary size code for a file. */
static unsigned rar2_dict(uint64_t size)
{
    return rk_rar3_dict_log(size, RK_RAR2_MAX_DICT_LOG);
}

/* Return the RAR 1.5 dictionary size code: always 64 KB. */
static unsigned rar15_dict(uint64_t size)
{
    (void)size;
    return 0;
}

/* Fill the RAR 4.x entry fields that the decoders read. */
static void rar4_entry(rk_entry *e, int level, int solid, unsigned version)
{
    e->format = RK_FORMAT_RAR4;
    e->method = (unsigned)level;
    e->version = version;
    e->solid = solid;
}

/* Fill the entry fields that the RAR 2.9 decoder reads. */
static void rar3_entry(rk_entry *e, int level, int solid, unsigned dict_log)
{
    (void)dict_log;   /* the decoder always has a 4 MB window */
    rar4_entry(e, level, solid, 29);
}

/* Fill the entry fields that the RAR 1.5 decoder reads. */
static void rar15_entry(rk_entry *e, int level, int solid, unsigned dict_log)
{
    (void)dict_log;
    rar4_entry(e, level, solid, 15);
}

/* Fill the entry fields that the RAR 2.0 decoder reads. */
static void rar2_entry(rk_entry *e, int level, int solid, unsigned dict_log)
{
    (void)dict_log;   /* the decoder always has a 4 MB window */
    rar4_entry(e, level, solid, 20);
}

static const pack_fmt fmt_rar5 = {
    "rar5", rk_rar5_pack, rk_rar5_pack_free, &rk_codec_rar5,
    RK_RAR5_MAX_DICT_LOG, rar5_dict, rar5_entry
};
static const pack_fmt fmt_rar3 = {
    "rar29", rk_rar3_pack, rk_rar3_pack_free, &rk_codec_rar3,
    RK_RAR3_MAX_DICT_LOG, rar3_dict, rar3_entry
};
static const pack_fmt fmt_rar2 = {
    "rar20", rk_rar2_pack, rk_rar2_pack_free, &rk_codec_rar2,
    RK_RAR2_MAX_DICT_LOG, rar2_dict, rar2_entry
};
static const pack_fmt fmt_rar15 = {
    "rar15", rk_rar15_pack, rk_rar15_pack_free, &rk_codec_rar15,
    0, rar15_dict, rar15_entry
};
static const pack_fmt *const pack_fmts[] = {
    &fmt_rar5, &fmt_rar3, &fmt_rar2, &fmt_rar15
};
#define NUM_PACK_FMTS (sizeof pack_fmts / sizeof pack_fmts[0])

/* Report a failure with the format name. */
static void check_fmt(int ok, const pack_fmt *f, const char *what)
{
    char msg[128];
    snprintf(msg, sizeof msg, "%s: %s", f->name, what);
    CHECK(ok, msg);
}

/*
 * Pack one file and unpack it again.
 *   f        - the format.
 *   data, n  - the file.
 *   level    - the compression level.
 *   dict_log - the dictionary size code.
 *   pstate   - the encoder state of a solid archive, or NULL.
 *   ustate   - the decoder state.
 *   solid    - nonzero if the file continues the files before it.
 *   what     - the name of the case, for failures.
 * Returns the packed size.
 */
static size_t pack_unpack(const pack_fmt *f, const uint8_t *data, size_t n,
                          int level, unsigned dict_log, void **pstate,
                          void **ustate, int solid, const char *what)
{
    membuf src = { 0 }, packed = { 0 }, out = { 0 };
    rk_pack_args pa;
    rk_unpack_args ua;
    rk_entry e;
    size_t size;

    src.data = (uint8_t *)data;
    src.len = n;
    memset(&pa, 0, sizeof pa);
    pa.in = mem_read;
    pa.in_ctx = &src;
    pa.unpacked = n;
    pa.out = mem_write;
    pa.out_ctx = &packed;
    pa.level = level;
    pa.dict_log = dict_log;
    pa.state = pstate;
    pa.solid = solid;
    if (f->pack(&pa) != RK_OK || pa.packed != packed.len) {
        check_fmt(0, f, what);
        free(packed.data);
        return 0;
    }

    memset(&e, 0, sizeof e);
    f->entry(&e, level, solid, dict_log);
    e.unpacked_size = n;
    e.packed_size = packed.len;
    memset(&ua, 0, sizeof ua);
    ua.entry = &e;
    ua.in = mem_read;
    ua.in_ctx = &packed;
    ua.out = mem_write;
    ua.out_ctx = &out;
    ua.state = ustate;
    ua.solid_archive = pstate != NULL;
    check_fmt(f->codec->unpack(&ua) == RK_OK, f, what);
    check_fmt(out.len == n && (n == 0 || memcmp(out.data, data, n) == 0), f,
              what);
    size = packed.len;
    free(packed.data);
    free(out.data);
    return size;
}

/* Pack data at each level of each format, and unpack it again. */
static void roundtrip(const uint8_t *data, size_t n, const char *what)
{
    unsigned k;
    int level;
    for (k = 0; k < NUM_PACK_FMTS; k++) {
        const pack_fmt *f = pack_fmts[k];
        for (level = 1; level <= 5; level++) {
            void *ustate = NULL;
            pack_unpack(f, data, n, level, f->dict_log(n), NULL, &ustate, 0,
                        what);
            f->codec->free_state(ustate);
        }
    }
}

/*
 * Solid: three files in one dictionary. The second file copies the
 * first, so it must pack to a few bytes, and each file must unpack with
 * the decoder state of the files before it. The third file is empty.
 */
static void test_solid(void)
{
    static const char *files[3] = {
        "The first file has some text that the next files repeat. 0123456789",
        "The first file has some text that the next files repeat. 0123456789",
        "",
    };
    unsigned k;
    int i;

    for (k = 0; k < NUM_PACK_FMTS; k++) {
        const pack_fmt *f = pack_fmts[k];
        void *pstate = NULL, *ustate = NULL;
        for (i = 0; i < 3; i++) {
            size_t size = pack_unpack(f, (const uint8_t *)files[i],
                                      strlen(files[i]), 3, f->max_dict_log,
                                      &pstate, &ustate, i > 0, "solid");
            if (i == 1)   /* tables and one match; 68 bytes without solid */
                check_fmt(size > 0 && size < 32, f, "solid repeat is small");
        }
        f->pack_free(pstate);
        f->codec->free_state(ustate);
    }
}

/* Encoder cases: short data, long runs, repeats at many distances. */
static void test_pack(void)
{
    size_t n = 1600000, i;
    uint8_t *d = (uint8_t *)malloc(n);
    uint32_t x = 12345;

    if (!d) {
        CHECK(0, "memory");
        return;
    }
    roundtrip((const uint8_t *)"a", 1, "pack 1 byte");
    roundtrip((const uint8_t *)"abcabcabcabc", 12, "pack short repeat");

    memset(d, 0, 600000);
    roundtrip(d, 600000, "pack zeros");

    /*
     * Pieces of earlier data at near and far distances, and noise. After
     * 1.2 MB the pieces come from more than 1 MB back (the RAR 2.9 slots
     * with 18 extra bits).
     */
    for (i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        if (i > 70000 && (x >> 16) % 5 == 0) {
            size_t back = 1 + (x >> 8) % (i < 300000 ? i - 1 : 300000);
            size_t len = 2 + (x >> 4) % 40, k;
            if (i > 1200000 && (x >> 12) % 3 == 0)
                back = 1100000 + (x >> 8) % 90000;
            for (k = 0; k < len && i < n; k++, i++)
                d[i] = d[i - back];
            i--;
        } else {
            d[i] = (uint8_t)((x >> 24) % 7 + 'a');
        }
    }
    roundtrip(d, n, "pack mixed");

    /*
     * x86-like code: CALL instructions to 50 targets, so the RAR 5.0
     * encoder selects the x86 filter. Some addresses are near the 16 MB
     * limits of the filter rule.
     */
    n = 600000;
    for (i = 0; i + 5 <= n; i += 5) {
        uint32_t target, rel;
        x = x * 1103515245u + 12345u;
        target = (x >> 8) % 50 * 4096;
        if ((x >> 4) % 17 == 0)
            target = 0x1000000u - 2 - (uint32_t)(x % 64);
        rel = target - (uint32_t)(i + 5);
        d[i] = (x >> 20) % 9 == 0 ? 0xE9 : 0xE8;
        d[i + 1] = (uint8_t)rel;
        d[i + 2] = (uint8_t)(rel >> 8);
        d[i + 3] = (uint8_t)(rel >> 16);
        d[i + 4] = (uint8_t)(rel >> 24);
    }
    roundtrip(d, n, "pack x86 calls");
    free(d);
}

/* Decode a hex string into bytes. */
static void unhex(const char *hex, uint8_t *out)
{
    size_t i;
    for (i = 0; hex[2 * i]; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

/* Return 1 if bytes are equal to a hex string. */
static int same_hex(const uint8_t *data, const char *hex)
{
    uint8_t want[64];
    size_t n = strlen(hex) / 2;
    unhex(hex, want);
    return memcmp(data, want, n) == 0;
}

/*
 * Cryptography: published test vectors for SHA-1 and SHA-256 (FIPS
 * 180), HMAC-SHA256 (RFC 4231 case 2), PBKDF2-HMAC-SHA256 (RFC 7914),
 * AES (FIPS 197 appendix C), and the RAR key functions. The RAR values
 * come from Python hashlib, and from keys that decrypt archives from the
 * corpus.
 */
static void test_crypto(void)
{
    uint8_t out[32], block[16], key[32], iv[16], buf[48];
    uint8_t pk[3][32], salt[16];
    static const uint32_t counts[1] = { 1 };
    rk_sha1 s1;
    rk_sha256 s256;
    rk_aes aes;
    rk_keys k;
    unsigned i;

    rk_sha1_init(&s1);
    rk_sha1_update(&s1, "abc", 3);
    rk_sha1_final(&s1, out);
    CHECK(same_hex(out, "a9993e364706816aba3e25717850c26c9cd0d89d"), "sha1");

    rk_sha256_init(&s256);
    rk_sha256_update(&s256, "abc", 3);
    rk_sha256_final(&s256, out);
    CHECK(same_hex(out, "ba7816bf8f01cfea414140de5dae2223"
                        "b00361a396177a9cb410ff61f20015ad"), "sha256");

    rk_hmac_sha256((const uint8_t *)"Jefe", 4,
                   (const uint8_t *)"what do ya want for nothing?", 28, out);
    CHECK(same_hex(out, "5bdcc146bf60754e6a042426089575c7"
                        "5a003f089d2739839dec58b964ec3843"), "hmac-sha256");

    rk_pbkdf2_sha256((const uint8_t *)"passwd", 6, (const uint8_t *)"salt",
                     4, counts, 1, pk);
    CHECK(same_hex(pk[0], "55ac046e56e3089fec1691c22544b605"
                          "f94185216dde0465e68b9d57c20dacbc"), "pbkdf2");

    for (i = 0; i < 32; i++)
        key[i] = (uint8_t)i;
    unhex("00112233445566778899aabbccddeeff", block);
    rk_aes_init(&aes, key, 16);
    rk_aes_encrypt(&aes, block, block);
    CHECK(same_hex(block, "69c4e0d86a7b0430d8cdb78070b4c55a"), "aes-128");
    rk_aes_decrypt(&aes, block, block);
    CHECK(same_hex(block, "00112233445566778899aabbccddeeff"), "aes-128 dec");
    rk_aes_init(&aes, key, 32);
    rk_aes_encrypt(&aes, block, block);
    CHECK(same_hex(block, "8ea2b7ca516745bfeafc49904b496089"), "aes-256");

    /* CBC: three blocks out and back, with the IV moved forward. */
    for (i = 0; i < sizeof buf; i++)
        buf[i] = (uint8_t)(i * 7);
    memset(iv, 0x5A, 16);
    rk_aes_cbc_encrypt(&aes, iv, buf, sizeof buf);
    memset(iv, 0x5A, 16);
    rk_aes_cbc_decrypt(&aes, iv, buf, 32);
    rk_aes_cbc_decrypt(&aes, iv, buf + 32, 16);
    for (i = 0; i < sizeof buf && buf[i] == (uint8_t)(i * 7); i++)
        ;
    CHECK(i == sizeof buf, "aes cbc round trip");

    /* RAR 5.0 keys: PBKDF2 at 2^15, 2^15 + 16 and 2^15 + 32 rounds. */
    for (i = 0; i < 16; i++)
        salt[i] = (uint8_t)i;
    CHECK(rk_crypt_keys(NULL, "password", RK_CRYPT_AES256, 15, salt, &k) ==
          RK_OK, "rar5 keys");
    CHECK(same_hex(k.key, "345bf51b5fe7f1716cfac8af9de4f57d"
                          "7ceba914be4ebc8a6afbfe88678a10e8"), "rar5 key");
    CHECK(same_hex(k.hash_key, "c9399711eeb4f7ca765fe95e8dfdb3cd"
                               "89deb389b62cd0bc0bdb338c21da853a"),
          "rar5 hash key");

    /* RAR 3.x keys: from the libarchive archive with "12345678". */
    unhex("4f03bcd9d6164cdf", salt);
    CHECK(rk_crypt_keys(NULL, "12345678", RK_CRYPT_AES128, 0, salt, &k) ==
          RK_OK, "rar3 keys");
    CHECK(same_hex(k.key, "dd612989b64e6ae2b654c039e14502e0"), "rar3 key");
    CHECK(same_hex(k.iv, "632d555f44c899d06e7ee165eb4405e0"), "rar3 iv");
}

/* Volume names: new naming keeps the width of the number; old naming
   goes from .rar to .r00 ... .r99, .s00, and counts from a later volume. */
static void test_volume_name(void)
{
    static const struct {
        const char *first;
        unsigned    index;
        int         new_naming;
        const char *want;
    } t[] = {
        { "a.part1.rar", 0, 1, "a.part1.rar" },
        { "a.part1.rar", 1, 1, "a.part2.rar" },
        { "a.part1.rar", 9, 1, "a.part10.rar" },
        { "dir.v2/a.part01.rar", 10, 1, "dir.v2/a.part11.rar" },
        { "a.part001.RAR", 99, 1, "a.part100.RAR" },
        { "a.rar", 0, 0, "a.rar" },
        { "a.rar", 1, 0, "a.r00" },
        { "a.rar", 100, 0, "a.r99" },
        { "a.rar", 101, 0, "a.s00" },
        { "A.RAR", 2, 0, "A.R01" },
        { "a.r05", 1, 0, "a.r06" },
        { "a.r99", 1, 0, "a.s00" },
    };
    char out[64];
    unsigned i;
    for (i = 0; i < sizeof t / sizeof t[0]; i++) {
        CHECK(rk_volume_name(t[i].first, t[i].index, t[i].new_naming, out,
                             sizeof out) == RK_OK &&
              strcmp(out, t[i].want) == 0, t[i].want);
    }
    CHECK(rk_volume_name("a.rar", 1, 1, out, sizeof out) == RK_E_ARG,
          "new naming needs a number");
    CHECK(rk_volume_name("a.part1.rar", 1, 1, out, 8) == RK_E_ARG,
          "volume name buffer too small");
}

int main(void)
{
    test_vint();
    test_vint_width();
    test_crc32();
    test_blake2sp();
    test_crypto();
    test_volume_name();
    test_huff_lengths();
    test_pack();
    test_solid();
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("unit tests passed");
    return 0;
}
