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
 * Pack data at each level and unpack it with the RAR 5.0 decoder.
 *   data - the data.
 *   n    - its size.
 *   what - the name of the case, for failures.
 */
static void roundtrip_rar5(const uint8_t *data, size_t n, const char *what)
{
    int level;
    for (level = 1; level <= 5; level++) {
        membuf src = { 0 }, packed = { 0 }, out = { 0 };
        rk_pack_args pa;
        rk_unpack_args ua;
        rk_entry e;
        void *state = NULL;

        src.data = (uint8_t *)data;
        src.len = n;
        memset(&pa, 0, sizeof pa);
        pa.in = mem_read;
        pa.in_ctx = &src;
        pa.unpacked = n;
        pa.out = mem_write;
        pa.out_ctx = &packed;
        pa.level = level;
        pa.dict_log = rk_rar5_dict_log(n, RK_RAR5_MAX_DICT_LOG);
        if (rk_rar5_pack(&pa) != RK_OK || pa.packed != packed.len) {
            CHECK(0, what);
            free(packed.data);
            continue;
        }

        memset(&e, 0, sizeof e);
        e.format = RK_FORMAT_RAR5;
        e.method = (unsigned)level;
        e.priv = ((uint64_t)level << 7) | ((uint64_t)pa.dict_log << 10);
        e.unpacked_size = n;
        e.packed_size = packed.len;
        memset(&ua, 0, sizeof ua);
        ua.entry = &e;
        ua.in = mem_read;
        ua.in_ctx = &packed;
        ua.out = mem_write;
        ua.out_ctx = &out;
        ua.state = &state;
        CHECK(rk_codec_rar5.unpack(&ua) == RK_OK, what);
        CHECK(out.len == n && (n == 0 || memcmp(out.data, data, n) == 0), what);
        rk_codec_rar5.free_state(state);
        free(packed.data);
        free(out.data);
    }
}

/*
 * Solid: three files in one dictionary. The second and third files copy
 * the first, so they must pack to a few bytes, and each must unpack with
 * the decoder state of the files before it.
 */
static void test_rar5_solid(void)
{
    static const char *files[3] = {
        "The first file has some text that the next files repeat. 0123456789",
        "The first file has some text that the next files repeat. 0123456789",
        "",
    };
    void *pstate = NULL, *ustate = NULL;
    int i;

    for (i = 0; i < 3; i++) {
        membuf src = { 0 }, packed = { 0 }, out = { 0 };
        size_t n = strlen(files[i]);
        rk_pack_args pa;
        rk_unpack_args ua;
        rk_entry e;

        src.data = (uint8_t *)files[i];
        src.len = n;
        memset(&pa, 0, sizeof pa);
        pa.in = mem_read;
        pa.in_ctx = &src;
        pa.unpacked = n;
        pa.out = mem_write;
        pa.out_ctx = &packed;
        pa.level = 3;
        pa.dict_log = RK_RAR5_MAX_DICT_LOG;
        pa.state = &pstate;
        pa.solid = i > 0;
        CHECK(rk_rar5_pack(&pa) == RK_OK, "solid pack");
        if (i == 1)   /* tables and one match; 68 bytes without solid */
            CHECK(packed.len < 32, "solid repeat is small");

        memset(&e, 0, sizeof e);
        e.format = RK_FORMAT_RAR5;
        e.method = 3;
        e.solid = i > 0;
        e.priv = (3u << 7) | ((uint64_t)e.solid << 6) |
                 ((uint64_t)RK_RAR5_MAX_DICT_LOG << 10);
        e.unpacked_size = n;
        e.packed_size = packed.len;
        memset(&ua, 0, sizeof ua);
        ua.entry = &e;
        ua.in = mem_read;
        ua.in_ctx = &packed;
        ua.out = mem_write;
        ua.out_ctx = &out;
        ua.state = &ustate;
        ua.solid_archive = 1;
        CHECK(rk_codec_rar5.unpack(&ua) == RK_OK, "solid unpack");
        CHECK(out.len == n && (n == 0 || memcmp(out.data, files[i], n) == 0),
              "solid data");
        free(packed.data);
        free(out.data);
    }
    rk_rar5_pack_free(pstate);
    rk_codec_rar5.free_state(ustate);
}

/* Encoder cases: short data, long runs, repeats at many distances. */
static void test_rar5_pack(void)
{
    size_t n = 600000, i;
    uint8_t *d = (uint8_t *)malloc(n);
    uint32_t x = 12345;

    if (!d) {
        CHECK(0, "memory");
        return;
    }
    roundtrip_rar5((const uint8_t *)"a", 1, "pack 1 byte");
    roundtrip_rar5((const uint8_t *)"abcabcabcabc", 12, "pack short repeat");

    memset(d, 0, n);
    roundtrip_rar5(d, n, "pack zeros");

    /* Pieces of earlier data at near and far distances, and noise. */
    for (i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        if (i > 70000 && (x >> 16) % 5 == 0) {
            size_t back = 1 + (x >> 8) % (i < 300000 ? i - 1 : 300000);
            size_t len = 2 + (x >> 4) % 40, k;
            for (k = 0; k < len && i < n; k++, i++)
                d[i] = d[i - back];
            i--;
        } else {
            d[i] = (uint8_t)((x >> 24) % 7 + 'a');
        }
    }
    roundtrip_rar5(d, n, "pack mixed");

    /*
     * x86-like code: CALL instructions to 50 targets, so the encoder
     * selects the x86 filter. Some addresses are near the 16 MB limits
     * of the filter rule.
     */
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
    roundtrip_rar5(d, n, "pack x86 calls");
    free(d);
}

int main(void)
{
    test_vint();
    test_vint_width();
    test_crc32();
    test_blake2sp();
    test_huff_lengths();
    test_rar5_pack();
    test_rar5_solid();
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("unit tests passed");
    return 0;
}
