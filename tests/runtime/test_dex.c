#define _POSIX_C_SOURCE 200809L

#include "kira_dex.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Build a synthetic valid DEX binary with realistic section layout and a
 * freshly computed Adler-32 checksum over bytes [12..file_size).
 */
typedef struct {
    const char *magic;
    uint32_t    string_ids_size;
    uint32_t    type_ids_size;
    uint32_t    proto_ids_size;
    uint32_t    field_ids_size;
    uint32_t    method_ids_size;
    uint32_t    class_defs_size;
    uint32_t    data_size;
    bool        include_map;
} synth_dex_spec_t;

static size_t build_synthetic_dex(uint8_t *buf, size_t cap, const synth_dex_spec_t *spec) {
    uint32_t off = KIRA_DEX_HEADER_SIZE;

    uint32_t string_ids_off = (spec->string_ids_size > 0U) ? off : 0U;
    off += spec->string_ids_size * KIRA_DEX_STRING_ID_ITEM_SIZE;

    uint32_t type_ids_off = (spec->type_ids_size > 0U) ? off : 0U;
    off += spec->type_ids_size * KIRA_DEX_TYPE_ID_ITEM_SIZE;

    uint32_t proto_ids_off = (spec->proto_ids_size > 0U) ? off : 0U;
    off += spec->proto_ids_size * KIRA_DEX_PROTO_ID_ITEM_SIZE;

    uint32_t field_ids_off = (spec->field_ids_size > 0U) ? off : 0U;
    off += spec->field_ids_size * KIRA_DEX_FIELD_ID_ITEM_SIZE;

    uint32_t method_ids_off = (spec->method_ids_size > 0U) ? off : 0U;
    off += spec->method_ids_size * KIRA_DEX_METHOD_ID_ITEM_SIZE;

    uint32_t class_defs_off = (spec->class_defs_size > 0U) ? off : 0U;
    off += spec->class_defs_size * KIRA_DEX_CLASS_DEF_ITEM_SIZE;

    uint32_t data_off = (spec->data_size > 0U) ? off : 0U;
    uint32_t map_off = 0U;
    if (spec->include_map && spec->data_size >= 4U) {
        map_off = data_off;
    }
    off += spec->data_size;

    uint32_t file_size = off;
    assert(file_size <= cap);

    memset(buf, 0, file_size);

    /* Fill deterministic payload bytes so Adler-32 exercises non-zero data */
    for (uint32_t i = KIRA_DEX_HEADER_SIZE; i < file_size; ++i) {
        buf[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }

    /* Magic (8 bytes) */
    memcpy(buf + 0U, spec->magic, KIRA_DEX_MAGIC_SIZE);

    /* Deterministic 20-byte SHA-1 placeholder */
    for (uint32_t i = 0U; i < KIRA_DEX_SHA1_SIZE; ++i) {
        buf[12U + i] = (uint8_t)(0xA0U + i);
    }

    put_le32(buf + 32U, file_size);
    put_le32(buf + 36U, KIRA_DEX_HEADER_SIZE);
    put_le32(buf + 40U, KIRA_DEX_ENDIAN_CONSTANT);
    put_le32(buf + 44U, 0U); /* link_size */
    put_le32(buf + 48U, 0U); /* link_off */
    put_le32(buf + 52U, map_off);
    put_le32(buf + 56U, spec->string_ids_size);
    put_le32(buf + 60U, string_ids_off);
    put_le32(buf + 64U, spec->type_ids_size);
    put_le32(buf + 68U, type_ids_off);
    put_le32(buf + 72U, spec->proto_ids_size);
    put_le32(buf + 76U, proto_ids_off);
    put_le32(buf + 80U, spec->field_ids_size);
    put_le32(buf + 84U, field_ids_off);
    put_le32(buf + 88U, spec->method_ids_size);
    put_le32(buf + 92U, method_ids_off);
    put_le32(buf + 96U, spec->class_defs_size);
    put_le32(buf + 100U, class_defs_off);
    put_le32(buf + 104U, spec->data_size);
    put_le32(buf + 108U, data_off);

    /* Write valid empty map_list header (count = 0) when map_off is set */
    if (map_off != 0U) {
        put_le32(buf + map_off, 0U);
    }

    /* Compute and write Adler-32 over [12..file_size) */
    uint32_t adler = kira_dex_adler32(buf + KIRA_DEX_CHECKSUM_START,
                                      file_size - KIRA_DEX_CHECKSUM_START);
    put_le32(buf + 8U, adler);

    return (size_t)file_size;
}

static void test_adler32_vectors(void) {
    /* Standard RFC 1950 / Wikipedia test vector: "Wikipedia" -> 0x11E60398 */
    const uint8_t wiki[] = "Wikipedia";
    assert(kira_dex_adler32(wiki, 9U) == 0x11E60398U);

    /* Empty buffer -> 1 */
    assert(kira_dex_adler32(NULL, 0U) == 1U);
    assert(kira_dex_adler32(wiki, 0U) == 1U);

    /* Single byte 'a' (0x61): a = 1 + 97 = 98 (0x62), b = 98 (0x62) -> 0x00620062 */
    const uint8_t single[] = { 'a' };
    assert(kira_dex_adler32(single, 1U) == 0x00620062U);

    /* Large buffer crossing multiple NMAX (4096-byte) modulo chunks */
    uint8_t big[10000];
    for (size_t i = 0U; i < sizeof(big); ++i) {
        big[i] = (uint8_t)(i & 0xFFU);
    }
    uint32_t expected_a = 1U;
    uint32_t expected_b = 0U;
    for (size_t i = 0U; i < sizeof(big); ++i) {
        expected_a = (expected_a + big[i]) % 65521U;
        expected_b = (expected_b + expected_a) % 65521U;
    }
    uint32_t expected = (expected_b << 16) | expected_a;
    assert(kira_dex_adler32(big, sizeof(big)) == expected);
}

static void test_valid_dex_versions_035_to_040(void) {
    static const char *const magics[] = {
        "dex\n035\0",
        "dex\n036\0",
        "dex\n037\0",
        "dex\n038\0",
        "dex\n039\0",
        "dex\n040\0"
    };
    static const uint32_t versions[] = { 35U, 36U, 37U, 38U, 39U, 40U };

    uint8_t buf[4096];
    for (size_t i = 0U; i < 6U; ++i) {
        synth_dex_spec_t spec = {
            .magic           = magics[i],
            .string_ids_size = 12U + (uint32_t)i,
            .type_ids_size   = 5U + (uint32_t)i,
            .proto_ids_size  = 3U,
            .field_ids_size  = 4U,
            .method_ids_size = 9U + (uint32_t)i * 2U,
            .class_defs_size = 2U + (uint32_t)i,
            .data_size       = 64U,
            .include_map     = true
        };

        size_t len = build_synthetic_dex(buf, sizeof(buf), &spec);
        assert(kira_dex_detect(buf, len));

        kira_dex_info_t info;
        int rc = kira_dex_parse(buf, len, &info);
        assert(rc == KIRA_DEX_OK);
        assert(info.version == versions[i]);
        assert(info.checksum_valid);
        assert(info.checksum == info.computed_checksum);
        assert(info.file_size == (uint32_t)len);
        assert(info.header_size == KIRA_DEX_HEADER_SIZE);
        assert(info.endian_tag == KIRA_DEX_ENDIAN_CONSTANT);
        assert(info.string_ids_size == spec.string_ids_size);
        assert(info.type_ids_size == spec.type_ids_size);
        assert(info.proto_ids_size == spec.proto_ids_size);
        assert(info.field_ids_size == spec.field_ids_size);
        assert(info.method_ids_size == spec.method_ids_size);
        assert(info.class_defs_size == spec.class_defs_size);
        assert(info.data_size == spec.data_size);
        assert(info.map_off == info.data_off);
        assert(kira_dex_min_api_level(info.version) > 0U);
    }
}

static void test_minimal_112_byte_dex(void) {
    uint8_t buf[KIRA_DEX_HEADER_SIZE];
    synth_dex_spec_t spec = {
        .magic           = "dex\n035\0",
        .string_ids_size = 0U,
        .type_ids_size   = 0U,
        .proto_ids_size  = 0U,
        .field_ids_size  = 0U,
        .method_ids_size = 0U,
        .class_defs_size = 0U,
        .data_size       = 0U,
        .include_map     = false
    };

    size_t len = build_synthetic_dex(buf, sizeof(buf), &spec);
    assert(len == KIRA_DEX_HEADER_SIZE);

    kira_dex_info_t info;
    assert(kira_dex_parse(buf, len, &info) == KIRA_DEX_OK);
    assert(info.file_size == KIRA_DEX_HEADER_SIZE);
    assert(info.checksum_valid);
    assert(info.string_ids_size == 0U);
    assert(info.type_ids_size == 0U);
    assert(info.method_ids_size == 0U);
    assert(info.class_defs_size == 0U);
}

static void test_checksum_tamper_detection(void) {
    uint8_t buf[2048];
    synth_dex_spec_t spec = {
        .magic           = "dex\n039\0",
        .string_ids_size = 8U,
        .type_ids_size   = 4U,
        .proto_ids_size  = 2U,
        .field_ids_size  = 3U,
        .method_ids_size = 6U,
        .class_defs_size = 1U,
        .data_size       = 32U,
        .include_map     = true
    };

    size_t len = build_synthetic_dex(buf, sizeof(buf), &spec);

    /* Corrupt a byte inside the payload */
    buf[len - 1U] ^= 0x01U;
    kira_dex_info_t info;
    assert(kira_dex_parse(buf, len, &info) == KIRA_DEX_ERR_CHECKSUM);
    assert(!info.checksum_valid);
    assert(info.checksum != info.computed_checksum);

    /* Restore payload byte, corrupt a byte in SHA-1 signature [12..32) */
    buf[len - 1U] ^= 0x01U;
    buf[12U] ^= 0x80U;
    assert(kira_dex_parse(buf, len, &info) == KIRA_DEX_ERR_CHECKSUM);
    assert(!info.checksum_valid);

    /* Restore signature byte -> valid again */
    buf[12U] ^= 0x80U;
    assert(kira_dex_parse(buf, len, &info) == KIRA_DEX_OK);
    assert(info.checksum_valid);
}

static void test_endian_and_header_validation(void) {
    uint8_t buf[1024];
    synth_dex_spec_t spec = {
        .magic           = "dex\n038\0",
        .string_ids_size = 2U,
        .type_ids_size   = 1U,
        .proto_ids_size  = 0U,
        .field_ids_size  = 0U,
        .method_ids_size = 1U,
        .class_defs_size = 1U,
        .data_size       = 16U,
        .include_map     = false
    };

    size_t len = build_synthetic_dex(buf, sizeof(buf), &spec);
    kira_dex_info_t info;

    /* Reverse endian tag (0x78563412) must be rejected */
    uint8_t bad_endian[1024];
    memcpy(bad_endian, buf, len);
    put_le32(bad_endian + 40U, KIRA_DEX_REVERSE_ENDIAN_CONSTANT);
    put_le32(bad_endian + 8U,
             kira_dex_adler32(bad_endian + 12U, len - 12U));
    assert(kira_dex_parse(bad_endian, len, &info) == KIRA_DEX_ERR_ENDIAN);

    /* Arbitrary invalid endian tag */
    put_le32(bad_endian + 40U, 0xDEADBEEFU);
    assert(kira_dex_parse(bad_endian, len, &info) == KIRA_DEX_ERR_ENDIAN);

    /* Invalid header_size (below 0x70 and above 0x70) */
    uint8_t bad_hdr[1024];
    memcpy(bad_hdr, buf, len);
    put_le32(bad_hdr + 36U, 0x6CU);
    put_le32(bad_hdr + 8U, kira_dex_adler32(bad_hdr + 12U, len - 12U));
    assert(kira_dex_parse(bad_hdr, len, &info) == KIRA_DEX_ERR_HEADER_SIZE);

    put_le32(bad_hdr + 36U, 0x78U);
    put_le32(bad_hdr + 8U, kira_dex_adler32(bad_hdr + 12U, len - 12U));
    assert(kira_dex_parse(bad_hdr, len, &info) == KIRA_DEX_ERR_HEADER_SIZE);

    /* Truncated header rejection across boundary lengths */
    static const size_t trunc_lens[] = { 0U, 1U, 7U, 8U, 32U, 64U, 111U };
    for (size_t i = 0U; i < sizeof(trunc_lens) / sizeof(trunc_lens[0]); ++i) {
        assert(kira_dex_parse(buf, trunc_lens[i], &info) == KIRA_DEX_ERR_TRUNCATED);
        assert(kira_dex_parse_header_only(buf, trunc_lens[i], &info) == KIRA_DEX_ERR_TRUNCATED);
    }

    /* file_size larger than actual buffer */
    uint8_t bad_fsz[1024];
    memcpy(bad_fsz, buf, len);
    put_le32(bad_fsz + 32U, (uint32_t)len + 16U);
    assert(kira_dex_parse(bad_fsz, len, &info) == KIRA_DEX_ERR_FILE_SIZE);

    /* file_size smaller than 112 */
    put_le32(bad_fsz + 32U, 64U);
    assert(kira_dex_parse(bad_fsz, len, &info) == KIRA_DEX_ERR_FILE_SIZE);
}

static void test_magic_and_version_errors(void) {
    uint8_t buf[KIRA_DEX_HEADER_SIZE];
    synth_dex_spec_t spec = {
        .magic = "dex\n035\0"
    };
    build_synthetic_dex(buf, sizeof(buf), &spec);
    kira_dex_info_t info;

    /* Version 034 (below min) */
    memcpy(buf, "dex\n034\0", 8U);
    assert(!kira_dex_detect(buf, sizeof(buf)));
    assert(kira_dex_parse(buf, sizeof(buf), &info) == KIRA_DEX_ERR_VERSION);

    /* Version 041 (above max) */
    memcpy(buf, "dex\n041\0", 8U);
    assert(!kira_dex_detect(buf, sizeof(buf)));
    assert(kira_dex_parse(buf, sizeof(buf), &info) == KIRA_DEX_ERR_VERSION);

    /* Bad prefix ("dey\n035\0") */
    memcpy(buf, "dey\n035\0", 8U);
    assert(!kira_dex_detect(buf, sizeof(buf)));
    assert(kira_dex_parse(buf, sizeof(buf), &info) == KIRA_DEX_ERR_MAGIC);

    /* Non-NUL byte 7 */
    memcpy(buf, "dex\n035X", 8U);
    assert(!kira_dex_detect(buf, sizeof(buf)));
    assert(kira_dex_parse(buf, sizeof(buf), &info) == KIRA_DEX_ERR_MAGIC);

    /* Non-digit version byte */
    memcpy(buf, "dex\n03A\0", 8U);
    assert(!kira_dex_detect(buf, sizeof(buf)));
    assert(kira_dex_parse(buf, sizeof(buf), &info) == KIRA_DEX_ERR_MAGIC);

    /* Truncated buffer and NULL args */
    assert(kira_dex_parse(buf, 111U, &info) == KIRA_DEX_ERR_TRUNCATED);
    assert(kira_dex_parse(NULL, sizeof(buf), &info) == KIRA_DEX_ERR_ARGS);
    assert(kira_dex_parse(buf, sizeof(buf), NULL) == KIRA_DEX_ERR_ARGS);
}

static void test_section_bounds_and_overflow(void) {
    uint8_t buf[1024];
    synth_dex_spec_t spec = {
        .magic           = "dex\n040\0",
        .string_ids_size = 4U,
        .type_ids_size   = 2U,
        .proto_ids_size  = 1U,
        .field_ids_size  = 1U,
        .method_ids_size = 2U,
        .class_defs_size = 1U,
        .data_size       = 16U,
        .include_map     = true
    };
    size_t len = build_synthetic_dex(buf, sizeof(buf), &spec);
    kira_dex_info_t info;

    /* Regression: UINT32_MAX string_ids_size overflow rejection (full + header-only) */
    uint8_t ovf[1024];
    memcpy(ovf, buf, len);
    put_le32(ovf + 56U, UINT32_MAX);
    put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
    assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);
    assert(kira_dex_parse_header_only(ovf, KIRA_DEX_HEADER_SIZE, &info)
           == KIRA_DEX_ERR_SECTION_BOUNDS);

    /* UINT32_MAX overflow across type_ids, proto_ids, field_ids, method_ids, class_defs */
    static const size_t size_field_offsets[] = { 64U, 72U, 80U, 88U, 96U };
    for (size_t i = 0U; i < sizeof(size_field_offsets) / sizeof(size_field_offsets[0]); ++i) {
        memcpy(ovf, buf, len);
        put_le32(ovf + size_field_offsets[i], UINT32_MAX);
        put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
        assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);
        assert(kira_dex_parse_header_only(ovf, KIRA_DEX_HEADER_SIZE, &info)
               == KIRA_DEX_ERR_SECTION_BOUNDS);
    }

    /* Overflowing class_defs_size (0x10000000 * 32 wraps 32-bit) */
    memcpy(ovf, buf, len);
    put_le32(ovf + 96U, 0x10000000U);
    put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
    assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    /* Offset wraparound (string_ids_off near UINT32_MAX) */
    memcpy(ovf, buf, len);
    put_le32(ovf + 60U, 0xFFFFFFFCU);
    put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
    assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    /* Misaligned string_ids_off (odd offset) */
    memcpy(ovf, buf, len);
    put_le32(ovf + 60U, KIRA_DEX_HEADER_SIZE + 1U);
    put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
    assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    /* Non-zero offset with zero size */
    memcpy(ovf, buf, len);
    put_le32(ovf + 72U, 0U);
    put_le32(ovf + 76U, KIRA_DEX_HEADER_SIZE);
    put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
    assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    /* map_off pointing past EOF */
    memcpy(ovf, buf, len);
    put_le32(ovf + 52U, (uint32_t)len);
    put_le32(ovf + 8U, kira_dex_adler32(ovf + 12U, len - 12U));
    assert(kira_dex_parse(ovf, len, &info) == KIRA_DEX_ERR_SECTION_BOUNDS);
}

static void test_uleb128_decoding_and_hardening(void) {
    uint32_t val = 0U;
    size_t consumed = 0U;

    /* Valid 1-byte encodings: 0 and 127 */
    const uint8_t zero[] = { 0x00U };
    assert(kira_dex_decode_uleb128(zero, sizeof(zero), 0U, &val, &consumed) == KIRA_DEX_OK);
    assert(val == 0U && consumed == 1U);

    const uint8_t max1[] = { 0x7FU };
    assert(kira_dex_decode_uleb128(max1, sizeof(max1), 0U, &val, &consumed) == KIRA_DEX_OK);
    assert(val == 127U && consumed == 1U);

    /* Valid 2-byte encoding: 128 and 16256 (with non-zero starting offset) */
    const uint8_t two_bytes[] = { 0xAAU, 0x80U, 0x01U, 0x80U, 0x7FU };
    assert(kira_dex_decode_uleb128(two_bytes, sizeof(two_bytes), 1U, &val, &consumed)
           == KIRA_DEX_OK);
    assert(val == 128U && consumed == 2U);
    assert(kira_dex_decode_uleb128(two_bytes, sizeof(two_bytes), 3U, &val, &consumed)
           == KIRA_DEX_OK);
    assert(val == 16256U && consumed == 2U);

    /* Valid 5-byte max uint32_t (0xFFFFFFFF) */
    const uint8_t max_u32[] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x0FU };
    assert(kira_dex_decode_uleb128(max_u32, sizeof(max_u32), 0U, &val, &consumed) == KIRA_DEX_OK);
    assert(val == UINT32_MAX && consumed == 5U);

    /* Regression: malformed >5-byte ULEB128 sequence must be rejected */
    const uint8_t six_bytes[] = { 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x01U };
    assert(kira_dex_decode_uleb128(six_bytes, sizeof(six_bytes), 0U, &val, &consumed)
           == KIRA_DEX_ERR_ULEB128);
    assert(val == 0U && consumed == 0U);

    /* Regression: 5th byte carrying overflow bits (> 0x0F) must be rejected */
    const uint8_t ovf_5th[] = { 0x80U, 0x80U, 0x80U, 0x80U, 0x10U };
    assert(kira_dex_decode_uleb128(ovf_5th, sizeof(ovf_5th), 0U, &val, &consumed)
           == KIRA_DEX_ERR_ULEB128);

    /* Regression: buffer-end overrun (continuation bit set at EOF) */
    const uint8_t trunc1[] = { 0x80U };
    assert(kira_dex_decode_uleb128(trunc1, sizeof(trunc1), 0U, &val, &consumed)
           == KIRA_DEX_ERR_TRUNCATED);

    const uint8_t trunc4[] = { 0x81U, 0x82U, 0x83U, 0x84U };
    assert(kira_dex_decode_uleb128(trunc4, sizeof(trunc4), 0U, &val, &consumed)
           == KIRA_DEX_ERR_TRUNCATED);

    /* Out-of-bounds offset and NULL pointers */
    assert(kira_dex_decode_uleb128(zero, sizeof(zero), 1U, &val, &consumed)
           == KIRA_DEX_ERR_TRUNCATED);
    assert(kira_dex_decode_uleb128(zero, sizeof(zero), 99U, &val, &consumed)
           == KIRA_DEX_ERR_TRUNCATED);
    assert(kira_dex_decode_uleb128(NULL, sizeof(zero), 0U, &val, &consumed)
           == KIRA_DEX_ERR_ARGS);
    assert(kira_dex_decode_uleb128(zero, sizeof(zero), 0U, NULL, &consumed)
           == KIRA_DEX_ERR_ARGS);

    assert(strstr(kira_dex_strerror(KIRA_DEX_ERR_ULEB128), "ULEB128") != NULL);
}

static void test_header_only_and_file_io_and_formatters(void) {
    uint8_t buf[2048];
    synth_dex_spec_t spec = {
        .magic           = "dex\n037\0",
        .string_ids_size = 15U,
        .type_ids_size   = 7U,
        .proto_ids_size  = 4U,
        .field_ids_size  = 5U,
        .method_ids_size = 11U,
        .class_defs_size = 3U,
        .data_size       = 48U,
        .include_map     = true
    };
    size_t len = build_synthetic_dex(buf, sizeof(buf), &spec);

    /* Header-only parse with just the first 112 bytes */
    kira_dex_info_t hdr_info;
    assert(kira_dex_parse_header_only(buf, KIRA_DEX_HEADER_SIZE, &hdr_info) == KIRA_DEX_OK);
    assert(hdr_info.version == 37U);
    assert(hdr_info.file_size == (uint32_t)len);
    assert(!hdr_info.checksum_valid);
    assert(hdr_info.string_ids_size == 15U);
    assert(hdr_info.type_ids_size == 7U);
    assert(hdr_info.method_ids_size == 11U);
    assert(hdr_info.class_defs_size == 3U);

    /* Disk round-trip via kira_dex_parse_file */
    char tmp_path[128];
    char link_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/kira_test_classes_%ld.dex", (long)getpid());
    snprintf(link_path, sizeof(link_path), "/tmp/kira_test_link_%ld.dex", (long)getpid());

    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    assert(fwrite(buf, 1U, len, fp) == len);
    fclose(fp);

    kira_dex_info_t file_info;
    assert(kira_dex_parse_file(tmp_path, &file_info) == KIRA_DEX_OK);
    assert(file_info.checksum_valid);
    assert(file_info.string_ids_size == 15U);
    assert(file_info.type_ids_size == 7U);
    assert(file_info.method_ids_size == 11U);
    assert(file_info.class_defs_size == 3U);

    /* Symlink must be rejected via O_NOFOLLOW */
    unlink(link_path);
    assert(symlink(tmp_path, link_path) == 0);
    kira_dex_info_t link_info;
    assert(kira_dex_parse_file(link_path, &link_info) == KIRA_DEX_ERR_IO);
    unlink(link_path);
    unlink(tmp_path);

    /* Directory (non-regular file) must be rejected via S_ISREG */
    kira_dex_info_t dir_info;
    assert(kira_dex_parse_file("/tmp", &dir_info) == KIRA_DEX_ERR_IO);

    /* Missing file -> IO error */
    kira_dex_info_t missing_info;
    assert(kira_dex_parse_file("/tmp/kira_nonexistent_dex_file_999.dex", &missing_info)
           == KIRA_DEX_ERR_IO);

    /* Path traversal segments must be rejected before open() */
    kira_dex_info_t trav_info;
    assert(kira_dex_parse_file("../evil.dex", &trav_info) != KIRA_DEX_OK);
    assert(kira_dex_parse_file("/tmp/../etc/passwd", &trav_info) != KIRA_DEX_OK);

    /* Signature hex formatter */
    char hex[64];
    assert(kira_dex_format_signature(file_info.signature, hex, sizeof(hex)) == KIRA_DEX_OK);
    assert(strlen(hex) == 40U);
    assert(strncmp(hex, "a0a1a2a3", 8U) == 0);

    /* Summary formatter */
    char summary[256];
    assert(kira_dex_format_summary(&file_info, summary, sizeof(summary)) == KIRA_DEX_OK);
    assert(strstr(summary, "DEX v037") != NULL);
    assert(strstr(summary, "strings=15") != NULL);
    assert(strstr(summary, "types=7") != NULL);
    assert(strstr(summary, "methods=11") != NULL);
    assert(strstr(summary, "classes=3") != NULL);

    /* Error strings */
    assert(strcmp(kira_dex_strerror(KIRA_DEX_OK), "ok") == 0);
    assert(strstr(kira_dex_strerror(KIRA_DEX_ERR_CHECKSUM), "Adler-32") != NULL);
    assert(strstr(kira_dex_strerror(KIRA_DEX_ERR_ENDIAN), "0x12345678") != NULL);
}

int main(void) {
    test_adler32_vectors();
    test_valid_dex_versions_035_to_040();
    test_minimal_112_byte_dex();
    test_checksum_tamper_detection();
    test_endian_and_header_validation();
    test_magic_and_version_errors();
    test_section_bounds_and_overflow();
    test_uleb128_decoding_and_hardening();
    test_header_only_and_file_io_and_formatters();

    printf("test_dex: all 9 test suites passed.\n");
    return 0;
}
