#include "kira_exec_dex_vm.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_EQ(actual, expected, msg) do {                                   \
    long long _a = (long long)(actual);                                         \
    long long _e = (long long)(expected);                                       \
    if (_a == _e) {                                                             \
        g_pass++;                                                               \
    } else {                                                                    \
        g_fail++;                                                               \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %lld, expected %lld)\n",         \
                __FILE__, __LINE__, (msg), _a, _e);                             \
    }                                                                           \
} while (0)

#define EXPECT_TRUE(cond, msg) do {                                             \
    if (cond) {                                                                 \
        g_pass++;                                                               \
    } else {                                                                    \
        g_fail++;                                                               \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));       \
    }                                                                           \
} while (0)

static void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t test_crc32(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static size_t build_valid_dex(uint8_t *buf, size_t cap, const char *ver3) {
    const size_t total = 128U;
    if (cap < total) {
        return 0U;
    }
    memset(buf, 0, total);
    buf[0] = 'd';
    buf[1] = 'e';
    buf[2] = 'x';
    buf[3] = '\n';
    buf[4] = (uint8_t)ver3[0];
    buf[5] = (uint8_t)ver3[1];
    buf[6] = (uint8_t)ver3[2];
    buf[7] = '\0';

    /* Synthetic SHA-1 bytes [12..32) */
    for (size_t i = 0U; i < 20U; ++i) {
        buf[12U + i] = (uint8_t)(0xA0U + i);
    }

    wr_u32_le(buf + 32U, (uint32_t)total);                  /* file_size */
    wr_u32_le(buf + 36U, KIRA_EXEC_DEX_HEADER_SIZE);        /* header_size = 0x70 */
    wr_u32_le(buf + 40U, KIRA_EXEC_DEX_ENDIAN_CONST);       /* endian_tag */
    wr_u32_le(buf + 104U, 16U);                             /* data_size */
    wr_u32_le(buf + 108U, KIRA_EXEC_DEX_HEADER_SIZE);       /* data_off */

    uint32_t adler = kira_dex_compute_adler32(buf + 12U, total - 12U);
    wr_u32_le(buf + 8U, adler);
    return total;
}

typedef struct {
    const char    *name;
    const uint8_t *data;
    size_t         len;
    uint16_t       method;
} zip_spec_t;

/* Builds a complete ZIP archive with Local File Headers, Central Directory, and EOCD. */
static size_t build_synthetic_apk(uint8_t *out, size_t cap,
                                  const zip_spec_t *entries, size_t count) {
    size_t pos = 0U;
    size_t lfh_offs[8];
    uint32_t crcs[8];

    if (count > 8U) {
        return 0U;
    }

    for (size_t i = 0U; i < count; ++i) {
        size_t nlen = strlen(entries[i].name);
        if (pos + 30U + nlen + entries[i].len > cap) {
            return 0U;
        }
        lfh_offs[i] = pos;
        crcs[i] = test_crc32(entries[i].data, entries[i].len);

        wr_u32_le(out + pos + 0U, 0x04034b50U);
        wr_u16_le(out + pos + 4U, 20U);
        wr_u16_le(out + pos + 6U, 0U);
        wr_u16_le(out + pos + 8U, entries[i].method);
        wr_u16_le(out + pos + 10U, 0U);
        wr_u16_le(out + pos + 12U, 0U);
        wr_u32_le(out + pos + 14U, crcs[i]);
        wr_u32_le(out + pos + 18U, (uint32_t)entries[i].len);
        wr_u32_le(out + pos + 22U, (uint32_t)entries[i].len);
        wr_u16_le(out + pos + 26U, (uint16_t)nlen);
        wr_u16_le(out + pos + 28U, 0U);
        memcpy(out + pos + 30U, entries[i].name, nlen);
        if (entries[i].len > 0U) {
            memcpy(out + pos + 30U + nlen, entries[i].data, entries[i].len);
        }
        pos += 30U + nlen + entries[i].len;
    }

    size_t cd_start = pos;
    for (size_t i = 0U; i < count; ++i) {
        size_t nlen = strlen(entries[i].name);
        if (pos + 46U + nlen > cap) {
            return 0U;
        }
        wr_u32_le(out + pos + 0U, 0x02014b50U);
        wr_u16_le(out + pos + 4U, 20U);
        wr_u16_le(out + pos + 6U, 20U);
        wr_u16_le(out + pos + 8U, 0U);
        wr_u16_le(out + pos + 10U, entries[i].method);
        wr_u16_le(out + pos + 12U, 0U);
        wr_u16_le(out + pos + 14U, 0U);
        wr_u32_le(out + pos + 16U, crcs[i]);
        wr_u32_le(out + pos + 20U, (uint32_t)entries[i].len);
        wr_u32_le(out + pos + 24U, (uint32_t)entries[i].len);
        wr_u16_le(out + pos + 28U, (uint16_t)nlen);
        wr_u16_le(out + pos + 30U, 0U);
        wr_u16_le(out + pos + 32U, 0U);
        wr_u16_le(out + pos + 34U, 0U);
        wr_u16_le(out + pos + 36U, 0U);
        wr_u32_le(out + pos + 38U, 0U);
        wr_u32_le(out + pos + 42U, (uint32_t)lfh_offs[i]);
        memcpy(out + pos + 46U, entries[i].name, nlen);
        pos += 46U + nlen;
    }
    size_t cd_size = pos - cd_start;

    if (pos + 22U > cap) {
        return 0U;
    }
    wr_u32_le(out + pos + 0U, 0x06054b50U);
    wr_u16_le(out + pos + 4U, 0U);
    wr_u16_le(out + pos + 6U, 0U);
    wr_u16_le(out + pos + 8U, (uint16_t)count);
    wr_u16_le(out + pos + 10U, (uint16_t)count);
    wr_u32_le(out + pos + 12U, (uint32_t)cd_size);
    wr_u32_le(out + pos + 16U, (uint32_t)cd_start);
    wr_u16_le(out + pos + 20U, 0U);
    pos += 22U;
    return pos;
}

static void test_dex_header_verification(void) {
    uint8_t dex[128];
    kira_dex_header_t hdr;

    const char *versions[3] = { "035", "038", "039" };
    const uint32_t expected_ver[3] = { 35U, 38U, 39U };
    for (int i = 0; i < 3; ++i) {
        size_t len = build_valid_dex(dex, sizeof(dex), versions[i]);
        int rc = kira_dex_verify(dex, len, &hdr);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_OK, "valid DEX version should pass verification");
        EXPECT_EQ(hdr.version, expected_ver[i], "parsed DEX version matches");
        EXPECT_EQ(hdr.file_size, 128U, "parsed file_size matches");
        EXPECT_EQ(hdr.header_size, 112U, "parsed header_size matches");
    }

    /* Unsupported version 037 */
    size_t len = build_valid_dex(dex, sizeof(dex), "037");
    EXPECT_EQ(kira_dex_verify(dex, len, &hdr), KIRA_EXEC_DEX_ERR_VERSION,
              "unsupported DEX version rejected");

    /* Corrupt checksum */
    len = build_valid_dex(dex, sizeof(dex), "039");
    dex[120] ^= 0xFFU;
    EXPECT_EQ(kira_dex_verify(dex, len, &hdr), KIRA_EXEC_DEX_ERR_CHECKSUM,
              "corrupted DEX checksum rejected");

    /* Bad endian tag */
    len = build_valid_dex(dex, sizeof(dex), "035");
    wr_u32_le(dex + 40U, 0x78563412U);
    wr_u32_le(dex + 8U, kira_dex_compute_adler32(dex + 12U, len - 12U));
    EXPECT_EQ(kira_dex_verify(dex, len, &hdr), KIRA_EXEC_DEX_ERR_ENDIAN,
              "reverse endian tag rejected");

    /* Truncated buffer */
    EXPECT_EQ(kira_dex_verify(dex, 64U, &hdr), KIRA_EXEC_DEX_ERR_TRUNCATED,
              "truncated DEX buffer rejected");

    /* Out-of-bounds section table */
    len = build_valid_dex(dex, sizeof(dex), "038");
    wr_u32_le(dex + 56U, 100U);  /* string_ids_size = 100 (400 bytes > 128) */
    wr_u32_le(dex + 60U, 112U);  /* string_ids_off = 112 */
    wr_u32_le(dex + 8U, kira_dex_compute_adler32(dex + 12U, len - 12U));
    EXPECT_EQ(kira_dex_verify(dex, len, &hdr), KIRA_EXEC_DEX_ERR_SECTION_BOUNDS,
              "out-of-bounds string_ids table rejected");
}

static void test_vm_sum_1_to_10(void) {
    /*
     * Dalvik bytecode: sum = 1 + 2 + ... + 10 = 55
     *   [0]    nop
     *   [1]    const/4 v0, #0        (acc = 0)
     *   [2]    const/4 v1, #1        (i = 1)
     *   [3..4] const/16 v2, #11      (limit = 11)
     *   [5]    const/4 v3, #1        (step = 1)
     *   [6..7] if-eq v1, v2, +5      (if i == 11 goto [11])
     *   [8]    add-int/2addr v0, v1  (acc += i)
     *   [9]    add-int/2addr v1, v3  (i += 1)
     *   [10]   goto -4               (goto [6])
     *   [11]   return v0
     */
    const uint16_t code[] = {
        0x0000U,
        0x0012U,
        0x1112U,
        0x0213U, 0x000bU,
        0x1312U,
        0x2132U, 0x0005U,
        0x10b0U,
        0x31b0U,
        0xfc28U,
        0x000fU
    };

    kira_dex_vm_config_t cfg = {
        .num_regs = 4U,
        .max_steps = 1000U,
        .init_regs = NULL,
        .init_reg_count = 0U
    };
    kira_dex_vm_result_t res;
    int rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg, &res);

    EXPECT_EQ(rc, KIRA_EXEC_DEX_OK, "sum 1..10 loop succeeded");
    EXPECT_TRUE(res.has_return_value, "sum 1..10 returned a value");
    EXPECT_EQ(res.return_value, 55, "sum 1..10 equals 55");
    EXPECT_EQ(res.regs[1], 11, "loop counter reached 11");
}

static void test_vm_factorial_6(void) {
    /*
     * Dalvik bytecode: 6! = 720
     *   [0]     const/4 v0, #1        (acc = 1)
     *   [1]     const/4 v1, #6        (n = 6)
     *   [2]     const/4 v2, #0        (zero = 0)
     *   [3]     const/4 v3, #1        (one = 1)
     *   [4..5]  mul-int v4, v0, v1    (v4 = acc * n)
     *   [6]     move v0, v4           (acc = v4)
     *   [7..8]  sub-int v1, v1, v3    (n = n - 1)
     *   [9..10] if-ne v1, v2, -5      (if n != 0 goto [4])
     *   [11]    return v0
     */
    const uint16_t code[] = {
        0x1012U,
        0x6112U,
        0x0212U,
        0x1312U,
        0x0492U, 0x0100U,
        0x4001U,
        0x0191U, 0x0301U,
        0x2133U, 0xfffbU,
        0x000fU
    };

    kira_dex_vm_config_t cfg = {
        .num_regs = 8U,
        .max_steps = 1000U,
        .init_regs = NULL,
        .init_reg_count = 0U
    };
    kira_dex_vm_result_t res;
    int rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg, &res);

    EXPECT_EQ(rc, KIRA_EXEC_DEX_OK, "factorial 6! loop succeeded");
    EXPECT_TRUE(res.has_return_value, "factorial 6! returned a value");
    EXPECT_EQ(res.return_value, 720, "factorial 6! equals 720");
}

static void test_vm_arithmetic_and_traps(void) {
    /* 1. add-int + div-int + negative const/4 + return-void */
    {
        /* v0 = -5 (0xB in 4-bit two's complement), v1 = 25, v2 = v0 + v1 = 20, v3 = 4, v4 = v2 / v3 = 5 */
        const uint16_t code[] = {
            0xb012U,          /* const/4 v0, #-5 */
            0x0113U, 0x0019U, /* const/16 v1, #25 */
            0x0290U, 0x0100U, /* add-int v2, v0, v1 -> 20 */
            0x4312U,          /* const/4 v3, #4 */
            0x0493U, 0x0302U, /* div-int v4, v2, v3 -> 5 */
            0x000eU           /* return-void */
        };
        kira_dex_vm_config_t cfg = { .num_regs = 6U, .max_steps = 100U };
        kira_dex_vm_result_t res;
        int rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg, &res);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_OK, "arithmetic + return-void succeeded");
        EXPECT_TRUE(!res.has_return_value, "return-void has no return value");
        EXPECT_EQ(res.regs[0], -5, "sign-extended const/4 = -5");
        EXPECT_EQ(res.regs[2], 20, "add-int result = 20");
        EXPECT_EQ(res.regs[4], 5, "div-int result = 5");
    }

    /* 2. Division by zero safe trap */
    {
        const uint16_t code[] = {
            0x0013U, 0x002aU, /* const/16 v0, #42 */
            0x0112U,          /* const/4 v1, #0 */
            0x0293U, 0x0100U, /* div-int v2, v0, v1 -> TRAP */
            0x020fU           /* return v2 */
        };
        kira_dex_vm_config_t cfg = { .num_regs = 4U, .max_steps = 100U };
        kira_dex_vm_result_t res;
        int rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg, &res);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_DIV_ZERO, "div-by-zero trapped safely");
    }

    /* 3. INT32_MIN / -1 safe overflow trap */
    {
        const int32_t init[2] = { INT32_MIN, -1 };
        const uint16_t code[] = {
            0x0293U, 0x0100U, /* div-int v2, v0, v1 -> TRAP */
            0x020fU
        };
        kira_dex_vm_config_t cfg = {
            .num_regs = 4U,
            .max_steps = 100U,
            .init_regs = init,
            .init_reg_count = 2U
        };
        kira_dex_vm_result_t res;
        int rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg, &res);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_ARITH_OVERFLOW, "INT32_MIN / -1 trapped safely");
    }

    /* 4. Infinite-loop fuel exhaustion trap (custom limit and default 100,000 limit) */
    {
        const uint16_t code[] = {
            0x0000U, /* [0] nop */
            0xff28U  /* [1] goto -1 (back to [0]) */
        };
        kira_dex_vm_config_t cfg_small = { .num_regs = 1U, .max_steps = 500U };
        kira_dex_vm_result_t res;
        int rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg_small, &res);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_FUEL_EXHAUSTED, "infinite loop trapped at 500 steps");
        EXPECT_EQ(res.steps_executed, 500U, "exact step count recorded at fuel exhaustion");

        kira_dex_vm_config_t cfg_default = { .num_regs = 1U, .max_steps = 0U };
        rc = kira_dex_vm_exec(code, sizeof(code) / sizeof(code[0]), &cfg_default, &res);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_FUEL_EXHAUSTED, "infinite loop trapped at default 100k fuel");
        EXPECT_EQ(res.steps_executed, KIRA_EXEC_DEX_DEFAULT_FUEL, "default 100,000 fuel enforced");
    }

    /* 5. Register file cap (> 64) and PC bounds checks */
    {
        const uint16_t ok_code[] = { 0x000eU };
        kira_dex_vm_config_t bad_cfg = { .num_regs = 65U, .max_steps = 100U };
        kira_dex_vm_result_t res;
        EXPECT_EQ(kira_dex_vm_exec(ok_code, 1U, &bad_cfg, &res),
                  KIRA_EXEC_DEX_ERR_REG_BOUNDS, "num_regs > 64 rejected");

        const uint16_t bad_jump[] = { 0x0528U }; /* goto +5 out of bounds */
        kira_dex_vm_config_t cfg = { .num_regs = 2U, .max_steps = 100U };
        EXPECT_EQ(kira_dex_vm_exec(bad_jump, 1U, &cfg, &res),
                  KIRA_EXEC_DEX_ERR_PC_BOUNDS, "out-of-bounds goto rejected");
    }
}

static void test_apk_extract_and_zip_slip(void) {
    uint8_t dex[128];
    uint8_t apk[1024];
    const uint8_t manifest[] = "AndroidManifestBinary";
    const uint8_t res_data[] = "ResourcesTable";
    size_t dex_len = build_valid_dex(dex, sizeof(dex), "039");

    /* 1. Valid synthetic APK with stored classes.dex */
    {
        const zip_spec_t entries[3] = {
            { "AndroidManifest.xml", manifest, sizeof(manifest) - 1U, 0U },
            { "classes.dex", dex, dex_len, 0U },
            { "resources.arsc", res_data, sizeof(res_data) - 1U, 0U }
        };
        size_t apk_len = build_synthetic_apk(apk, sizeof(apk), entries, 3U);
        EXPECT_TRUE(apk_len > 0U, "synthetic APK built");

        const uint8_t *extracted = NULL;
        size_t extracted_len = 0U;
        int rc = kira_apk_extract_dex(apk, apk_len, &extracted, &extracted_len);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_OK, "stored classes.dex extracted from APK");
        EXPECT_EQ(extracted_len, dex_len, "extracted DEX length matches");
        EXPECT_TRUE(extracted != NULL && memcmp(extracted, dex, dex_len) == 0,
                    "extracted DEX bytes match original");

        kira_dex_header_t hdr;
        EXPECT_EQ(kira_dex_verify(extracted, extracted_len, &hdr), KIRA_EXEC_DEX_OK,
                  "extracted classes.dex passes kira_dex_verify");
        EXPECT_EQ(hdr.version, 39U, "extracted classes.dex version is 39");
    }

    /* 2. Zip-slip: "../classes.dex" */
    {
        const zip_spec_t entries[1] = {
            { "../classes.dex", dex, dex_len, 0U }
        };
        size_t apk_len = build_synthetic_apk(apk, sizeof(apk), entries, 1U);
        const uint8_t *extracted = NULL;
        size_t extracted_len = 0U;
        int rc = kira_apk_extract_dex(apk, apk_len, &extracted, &extracted_len);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_ZIP_SLIP, "zip-slip '../classes.dex' rejected");
    }

    /* 3. Zip-slip: leading '/' "/classes.dex" */
    {
        const zip_spec_t entries[1] = {
            { "/classes.dex", dex, dex_len, 0U }
        };
        size_t apk_len = build_synthetic_apk(apk, sizeof(apk), entries, 1U);
        const uint8_t *extracted = NULL;
        size_t extracted_len = 0U;
        int rc = kira_apk_extract_dex(apk, apk_len, &extracted, &extracted_len);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_ZIP_SLIP, "zip-slip '/classes.dex' rejected");
    }

    /* 4. Zip-slip in sibling entry after valid classes.dex */
    {
        const zip_spec_t entries[2] = {
            { "classes.dex", dex, dex_len, 0U },
            { "lib/../../etc/passwd", manifest, sizeof(manifest) - 1U, 0U }
        };
        size_t apk_len = build_synthetic_apk(apk, sizeof(apk), entries, 2U);
        const uint8_t *extracted = NULL;
        size_t extracted_len = 0U;
        int rc = kira_apk_extract_dex(apk, apk_len, &extracted, &extracted_len);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_ZIP_SLIP, "zip-slip sibling entry rejected");
    }

    /* 5. Compressed classes.dex (method 8) rejected */
    {
        const zip_spec_t entries[1] = {
            { "classes.dex", dex, dex_len, 8U }
        };
        size_t apk_len = build_synthetic_apk(apk, sizeof(apk), entries, 1U);
        const uint8_t *extracted = NULL;
        size_t extracted_len = 0U;
        int rc = kira_apk_extract_dex(apk, apk_len, &extracted, &extracted_len);
        EXPECT_EQ(rc, KIRA_EXEC_DEX_ERR_UNSUPPORTED_COMP, "deflated classes.dex rejected");
    }
}

int main(void) {
    test_dex_header_verification();
    test_vm_sum_1_to_10();
    test_vm_factorial_6();
    test_vm_arithmetic_and_traps();
    test_apk_extract_and_zip_slip();

    printf("test_exec_dex_vm: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
