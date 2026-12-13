#include "kira_apk_manifest.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void test_utf8_string_pool_and_manifest(void) {
    kira_axml_manifest_t spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.package_name, sizeof(spec.package_name), "org.kiraos.store");
    spec.has_version_code = true;
    spec.version_code = 20600;
    snprintf(spec.version_name, sizeof(spec.version_name), "2.6.0-beta");
    spec.has_uses_sdk = true;
    spec.has_min_sdk = true;
    spec.min_sdk_version = 26;
    spec.has_target_sdk = true;
    spec.target_sdk_version = 35;

    const char *perms[] = {
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.CAMERA"
    };
    spec.permission_count = 4U;
    for (uint32_t i = 0U; i < spec.permission_count; ++i) {
        snprintf(spec.permissions[i], KIRA_AXML_PERM_MAX, "%s", perms[i]);
    }

    uint8_t buf[8192];
    size_t len = 0U;
    int rc = kira_axml_build_synthetic(&spec, true, buf, sizeof(buf), &len);
    assert(rc == KIRA_AXML_OK);
    assert(len > 64U);

    /* Validate root ResChunk_header directly */
    kira_axml_chunk_header_t root_hdr;
    rc = kira_axml_read_chunk_header(buf, len, 0U, &root_hdr);
    assert(rc == KIRA_AXML_OK);
    assert(root_hdr.type == KIRA_AXML_RES_XML_TYPE);
    assert(root_hdr.header_size == KIRA_AXML_CHUNK_HEADER_SIZE);
    assert(root_hdr.size == (uint32_t)len);

    /* Parse full manifest */
    kira_axml_manifest_t parsed;
    rc = kira_axml_parse_manifest(buf, len, &parsed);
    assert(rc == KIRA_AXML_OK);
    assert(parsed.has_manifest);
    assert(parsed.string_pool_utf8 == true);
    assert(parsed.string_pool_count >= 15U);
    assert(strcmp(parsed.package_name, "org.kiraos.store") == 0);
    assert(parsed.has_version_code);
    assert(parsed.version_code == 20600);
    assert(strcmp(parsed.version_name, "2.6.0-beta") == 0);
    assert(parsed.has_uses_sdk);
    assert(parsed.has_min_sdk && parsed.min_sdk_version == 26);
    assert(parsed.has_target_sdk && parsed.target_sdk_version == 35);
    assert(parsed.permission_count == 4U);
    assert(parsed.total_permissions_seen == 4U);
    assert(kira_axml_has_permission(&parsed, "android.permission.INTERNET"));
    assert(kira_axml_has_permission(&parsed, "android.permission.CAMERA"));
    assert(!kira_axml_has_permission(&parsed, "android.permission.READ_SMS"));
}

static void test_utf16le_unicode_and_surrogates(void) {
    kira_axml_manifest_t spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.package_name, sizeof(spec.package_name), "dev.kiraos.unicode");
    spec.has_version_code = true;
    spec.version_code = 42;
    /* Contains 2-byte (é), 3-byte (中), and 4-byte surrogate pair (🚀 U+1F680) */
    snprintf(spec.version_name, sizeof(spec.version_name),
             "2.6-\xC3\xA9-\xE4\xB8\xAD-\xF0\x9F\x9A\x80");
    spec.has_uses_sdk = true;
    spec.has_min_sdk = true;
    spec.min_sdk_version = 29;
    spec.has_target_sdk = true;
    spec.target_sdk_version = 34;
    spec.permission_count = 1U;
    snprintf(spec.permissions[0], KIRA_AXML_PERM_MAX,
             "android.permission.ACCESS_FINE_LOCATION");

    uint8_t buf[8192];
    size_t len = 0U;
    int rc = kira_axml_build_synthetic(&spec, false, buf, sizeof(buf), &len);
    assert(rc == KIRA_AXML_OK);

    kira_axml_manifest_t parsed;
    rc = kira_axml_parse_manifest(buf, len, &parsed);
    assert(rc == KIRA_AXML_OK);
    assert(parsed.string_pool_utf8 == false);
    assert(strcmp(parsed.package_name, "dev.kiraos.unicode") == 0);
    assert(parsed.version_code == 42);
    assert(strcmp(parsed.version_name,
                  "2.6-\xC3\xA9-\xE4\xB8\xAD-\xF0\x9F\x9A\x80") == 0);
    assert(parsed.min_sdk_version == 29);
    assert(parsed.target_sdk_version == 34);
    assert(parsed.permission_count == 1U);
    assert(kira_axml_has_permission(&parsed, "android.permission.ACCESS_FINE_LOCATION"));
}

static void test_max_32_permissions_and_long_utf8_string(void) {
    kira_axml_manifest_t spec;
    memset(&spec, 0, sizeof(spec));
    /* Long package name (>128 bytes) to exercise 2-byte UTF-8 varint length encoding */
    snprintf(spec.package_name, sizeof(spec.package_name),
             "org.kiraos.very.long.namespace.segment.one.segment.two."
             "segment.three.segment.four.segment.five.segment.six."
             "segment.seven.segment.eight.app");
    assert(strlen(spec.package_name) > 128U);
    spec.has_version_code = true;
    spec.version_code = 999;
    snprintf(spec.version_name, sizeof(spec.version_name), "9.9.9");
    spec.has_uses_sdk = true;
    spec.has_min_sdk = true;
    spec.min_sdk_version = 24;
    spec.has_target_sdk = true;
    spec.target_sdk_version = 35;

    spec.permission_count = KIRA_AXML_MAX_PERMISSIONS;
    for (uint32_t i = 0U; i < KIRA_AXML_MAX_PERMISSIONS; ++i) {
        snprintf(spec.permissions[i], KIRA_AXML_PERM_MAX,
                 "android.permission.CUSTOM_PERM_%02u", i);
    }

    /* Query required size first */
    size_t needed = 0U;
    int rc = kira_axml_build_synthetic(&spec, true, NULL, 0U, &needed);
    assert(rc == KIRA_AXML_ERR_BUF_TOO_SMALL);
    assert(needed > 0U);

    uint8_t *buf = (uint8_t *)malloc(needed);
    assert(buf != NULL);
    size_t actual = 0U;
    rc = kira_axml_build_synthetic(&spec, true, buf, needed, &actual);
    assert(rc == KIRA_AXML_OK);
    assert(actual == needed);

    kira_axml_manifest_t parsed;
    rc = kira_axml_parse_manifest(buf, actual, &parsed);
    assert(rc == KIRA_AXML_OK);
    assert(strcmp(parsed.package_name, spec.package_name) == 0);
    assert(parsed.permission_count == KIRA_AXML_MAX_PERMISSIONS);
    assert(parsed.total_permissions_seen == KIRA_AXML_MAX_PERMISSIONS);
    assert(kira_axml_has_permission(&parsed, "android.permission.CUSTOM_PERM_00"));
    assert(kira_axml_has_permission(&parsed, "android.permission.CUSTOM_PERM_31"));

    free(buf);
}

static void test_error_and_corruption_handling(void) {
    kira_axml_manifest_t parsed;

    /* NULL args */
    assert(kira_axml_parse_manifest(NULL, 0U, &parsed) == KIRA_AXML_ERR_ARGS);

    /* Truncated header */
    uint8_t tiny[4] = {0x03, 0x00, 0x08, 0x00};
    assert(kira_axml_parse_manifest(tiny, sizeof(tiny), &parsed) == KIRA_AXML_ERR_TRUNCATED);

    /* Invalid root type (not RES_XML_TYPE 0x0003) */
    uint8_t bad_magic[8];
    write_u16_le(bad_magic + 0, 0x0002U);
    write_u16_le(bad_magic + 2, 8U);
    write_u32_le(bad_magic + 4, 8U);
    assert(kira_axml_parse_manifest(bad_magic, sizeof(bad_magic), &parsed) == KIRA_AXML_ERR_MAGIC);

    /* Valid RES_XML_TYPE with no StringPool */
    uint8_t empty_xml[8];
    write_u16_le(empty_xml + 0, KIRA_AXML_RES_XML_TYPE);
    write_u16_le(empty_xml + 2, 8U);
    write_u32_le(empty_xml + 4, 8U);
    assert(kira_axml_parse_manifest(empty_xml, sizeof(empty_xml), &parsed) == KIRA_AXML_ERR_NO_STRING_POOL);

    /* Truncated valid synthetic AXML */
    kira_axml_manifest_t spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.package_name, sizeof(spec.package_name), "com.test.trunc");
    uint8_t buf[2048];
    size_t len = 0U;
    assert(kira_axml_build_synthetic(&spec, true, buf, sizeof(buf), &len) == KIRA_AXML_OK);
    assert(kira_axml_parse_manifest(buf, len - 10U, &parsed) == KIRA_AXML_ERR_TRUNCATED);

    /* Direct StringPool out-of-bounds offset test */
    uint8_t bad_pool[36];
    memset(bad_pool, 0, sizeof(bad_pool));
    write_u16_le(bad_pool + 0, KIRA_AXML_RES_STRING_POOL_TYPE);
    write_u16_le(bad_pool + 2, 28U);
    write_u32_le(bad_pool + 4, 36U);
    write_u32_le(bad_pool + 8, 1U);   /* stringCount */
    write_u32_le(bad_pool + 16, KIRA_AXML_UTF8_FLAG);
    write_u32_le(bad_pool + 20, 32U); /* stringsStart */
    write_u32_le(bad_pool + 28, 999U); /* invalid rel offset */
    kira_axml_string_pool_t pool;
    assert(kira_axml_parse_string_pool(bad_pool, sizeof(bad_pool), &pool) == KIRA_AXML_ERR_BOUNDS);
    assert(kira_axml_string_pool_get(&pool, 0) == NULL);
    assert(kira_axml_strerror(KIRA_AXML_OK) != NULL);
}

static void test_chunk_size_zero_and_u32max_overflow_rejection(void) {
    kira_axml_chunk_header_t hdr;
    kira_axml_manifest_t parsed;

    /* 1. Root chunk with chunk_size == 0 */
    uint8_t root_zero[16];
    memset(root_zero, 0, sizeof(root_zero));
    write_u16_le(root_zero + 0, KIRA_AXML_RES_XML_TYPE);
    write_u16_le(root_zero + 2, 8U);
    write_u32_le(root_zero + 4, 0U);
    assert(kira_axml_read_chunk_header(root_zero, sizeof(root_zero), 0U, &hdr) == KIRA_AXML_ERR_FORMAT);
    assert(kira_axml_parse_manifest(root_zero, sizeof(root_zero), &parsed) == KIRA_AXML_ERR_FORMAT);

    /* 2. Inner chunk with chunk_size == 0 (must not infinite-loop) */
    uint8_t inner_zero[24];
    memset(inner_zero, 0, sizeof(inner_zero));
    write_u16_le(inner_zero + 0, KIRA_AXML_RES_XML_TYPE);
    write_u16_le(inner_zero + 2, 8U);
    write_u32_le(inner_zero + 4, 24U);
    write_u16_le(inner_zero + 8, KIRA_AXML_RES_XML_START_NAMESPACE_TYPE);
    write_u16_le(inner_zero + 10, 8U);
    write_u32_le(inner_zero + 12, 0U); /* crafted chunk_size == 0 */
    assert(kira_axml_read_chunk_header(inner_zero, sizeof(inner_zero), 8U, &hdr) == KIRA_AXML_ERR_FORMAT);
    assert(kira_axml_parse_manifest(inner_zero, sizeof(inner_zero), &parsed) == KIRA_AXML_ERR_FORMAT);

    /* 3. Root chunk with chunk_size == UINT32_MAX */
    uint8_t root_u32max[16];
    memset(root_u32max, 0, sizeof(root_u32max));
    write_u16_le(root_u32max + 0, KIRA_AXML_RES_XML_TYPE);
    write_u16_le(root_u32max + 2, 8U);
    write_u32_le(root_u32max + 4, UINT32_MAX);
    assert(kira_axml_read_chunk_header(root_u32max, sizeof(root_u32max), 0U, &hdr) == KIRA_AXML_ERR_TRUNCATED);
    assert(kira_axml_parse_manifest(root_u32max, sizeof(root_u32max), &parsed) == KIRA_AXML_ERR_TRUNCATED);

    /* 4. Inner chunk with chunk_size == UINT32_MAX (overflow-safe offset + size check) */
    uint8_t inner_u32max[24];
    memset(inner_u32max, 0, sizeof(inner_u32max));
    write_u16_le(inner_u32max + 0, KIRA_AXML_RES_XML_TYPE);
    write_u16_le(inner_u32max + 2, 8U);
    write_u32_le(inner_u32max + 4, 24U);
    write_u16_le(inner_u32max + 8, KIRA_AXML_RES_XML_START_NAMESPACE_TYPE);
    write_u16_le(inner_u32max + 10, 8U);
    write_u32_le(inner_u32max + 12, UINT32_MAX);
    assert(kira_axml_read_chunk_header(inner_u32max, sizeof(inner_u32max), 8U, &hdr) == KIRA_AXML_ERR_TRUNCATED);
    assert(kira_axml_parse_manifest(inner_u32max, sizeof(inner_u32max), &parsed) == KIRA_AXML_ERR_TRUNCATED);

    /* 5. StringPool UINT32_MAX rel_off and out-of-bounds UTF-8/UTF-16 lengths */
    kira_axml_string_pool_t pool;
    uint8_t sp_u32max[40];
    memset(sp_u32max, 0, sizeof(sp_u32max));
    write_u16_le(sp_u32max + 0, KIRA_AXML_RES_STRING_POOL_TYPE);
    write_u16_le(sp_u32max + 2, 28U);
    write_u32_le(sp_u32max + 4, 40U);
    write_u32_le(sp_u32max + 8, 1U);
    write_u32_le(sp_u32max + 16, KIRA_AXML_UTF8_FLAG);
    write_u32_le(sp_u32max + 20, 32U);
    write_u32_le(sp_u32max + 28, UINT32_MAX);
    assert(kira_axml_parse_string_pool(sp_u32max, sizeof(sp_u32max), &pool) == KIRA_AXML_ERR_BOUNDS);

    /* UTF-8 declared byte_len exceeding remaining buffer */
    uint8_t sp_utf8_oob[36];
    memset(sp_utf8_oob, 0, sizeof(sp_utf8_oob));
    write_u16_le(sp_utf8_oob + 0, KIRA_AXML_RES_STRING_POOL_TYPE);
    write_u16_le(sp_utf8_oob + 2, 28U);
    write_u32_le(sp_utf8_oob + 4, 36U);
    write_u32_le(sp_utf8_oob + 8, 1U);
    write_u32_le(sp_utf8_oob + 16, KIRA_AXML_UTF8_FLAG);
    write_u32_le(sp_utf8_oob + 20, 32U);
    write_u32_le(sp_utf8_oob + 28, 0U);
    sp_utf8_oob[32] = 50U; /* utf16_len */
    sp_utf8_oob[33] = 50U; /* byte_len > 2 remaining bytes */
    assert(kira_axml_parse_string_pool(sp_utf8_oob, sizeof(sp_utf8_oob), &pool) == KIRA_AXML_ERR_BOUNDS);

    /* UTF-16LE declared code_units exceeding remaining buffer */
    uint8_t sp_utf16_oob[36];
    memset(sp_utf16_oob, 0, sizeof(sp_utf16_oob));
    write_u16_le(sp_utf16_oob + 0, KIRA_AXML_RES_STRING_POOL_TYPE);
    write_u16_le(sp_utf16_oob + 2, 28U);
    write_u32_le(sp_utf16_oob + 4, 36U);
    write_u32_le(sp_utf16_oob + 8, 1U);
    write_u32_le(sp_utf16_oob + 16, 0U); /* UTF-16LE */
    write_u32_le(sp_utf16_oob + 20, 32U);
    write_u32_le(sp_utf16_oob + 28, 0U);
    write_u16_le(sp_utf16_oob + 32, 100U); /* 100 code units > 1 remaining */
    assert(kira_axml_parse_string_pool(sp_utf16_oob, sizeof(sp_utf16_oob), &pool) == KIRA_AXML_ERR_BOUNDS);
}

static void test_invalid_package_name_traversal_and_control_rejection(void) {
    static const char *const bad_packages[] = {
        "../etc/passwd",
        "com.evil/../../escape",
        "com.evil..traversal",
        "com.evil\\slash",
        ".com.leading.dot",
        "com.trailing.dot.",
        "com.evil\nnewline",
        "com.evil\x01" "ctrl",
        "com.evil\x7f" "del"
    };

    for (size_t i = 0U; i < sizeof(bad_packages) / sizeof(bad_packages[0]); ++i) {
        for (int pool_mode = 0; pool_mode < 2; ++pool_mode) {
            kira_axml_manifest_t spec;
            memset(&spec, 0, sizeof(spec));
            snprintf(spec.package_name, sizeof(spec.package_name), "%s", bad_packages[i]);
            spec.has_version_code = true;
            spec.version_code = 1;

            uint8_t buf[4096];
            size_t len = 0U;
            int rc = kira_axml_build_synthetic(&spec, pool_mode == 0, buf, sizeof(buf), &len);
            assert(rc == KIRA_AXML_OK);

            kira_axml_manifest_t parsed;
            rc = kira_axml_parse_manifest(buf, len, &parsed);
            assert(rc == KIRA_AXML_ERR_FORMAT);
            assert(parsed.package_name[0] == '\0');
        }
    }
}

int main(void) {
    test_utf8_string_pool_and_manifest();
    test_utf16le_unicode_and_surrogates();
    test_max_32_permissions_and_long_utf8_string();
    test_error_and_corruption_handling();
    test_chunk_size_zero_and_u32max_overflow_rejection();
    test_invalid_package_name_traversal_and_control_rejection();

    printf("PASS: test_apk_manifest (UTF-8/UTF-16LE StringPool, RES_XML_TYPE, <manifest>/<uses-sdk>/32x<uses-permission>, bounds, chunk/pkg hardening)\n");
    return 0;
}
