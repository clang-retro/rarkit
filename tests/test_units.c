/*
 * rarkit unit tests: vint, CRC32 and BLAKE2sp.
 *
 * The BLAKE2sp values come from tests/blake2sp_ref.py, which builds the
 * tree from the BLAKE2s tree parameters of Python's hashlib.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rarkit/checksum.h"

#include "../src/bytes.h"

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

int main(void)
{
    test_vint();
    test_crc32();
    test_blake2sp();
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("unit tests passed");
    return 0;
}
