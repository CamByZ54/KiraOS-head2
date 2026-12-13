/*
 * KiraOS v2.1.0 - Unit Tests for Wayland Wire Protocol Encoder/Decoder & Object Registry
 */

#include "kira_wayland_proto.h"

#include <assert.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                        \
        }                                                                    \
        g_checks++;                                                          \
    } while (0)

static double abs_d(double x) {
    return x < 0.0 ? -x : x;
}

/* 1. Test generic wire framing round-trip with all argument types */
static int test_generic_wire_roundtrip(void) {
    uint8_t buf[256];
    size_t  msg_len = 0;

    kira_wlp_writer_t w;
    CHECK(kira_wlp_writer_begin(&w, buf, sizeof(buf), 42u, 7u) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_uint32(&w, 0xDEADBEEFu) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_int32(&w, -1234567) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_fixed(&w, kira_wlp_fixed_from_double(-12.75)) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_string(&w, "kiraos-wayland") == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_string(&w, NULL) == KIRA_WLP_OK);

    const uint8_t payload[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
    CHECK(kira_wlp_writer_put_array(&w, payload, sizeof(payload)) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_finish(&w, &msg_len) == KIRA_WLP_OK);

    /* Verify header layout directly in wire bytes */
    uint32_t raw_obj = 0, raw_sz_op = 0;
    memcpy(&raw_obj, buf, 4);
    memcpy(&raw_sz_op, buf + 4, 4);
    CHECK(raw_obj == 42u);
    CHECK(kira_wlp_unpack_opcode(raw_sz_op) == 7u);
    CHECK(kira_wlp_unpack_size(raw_sz_op) == (uint16_t)msg_len);
    CHECK((msg_len & 3u) == 0u);

    /* Expected length:
     * 8 (hdr) + 4 (u32) + 4 (i32) + 4 (fixed)
     * + 4 + 16 ("kiraos-wayland\0" = 15 -> padded 16)
     * + 4 (NULL string)
     * + 4 + 8 (5-byte array -> padded 8) = 56 bytes
     */
    CHECK(msg_len == 56u);

    /* Decode and verify every field */
    kira_wlp_reader_t r;
    CHECK(kira_wlp_reader_init(&r, buf, msg_len) == KIRA_WLP_OK);
    CHECK(r.header.object_id == 42u);
    CHECK(r.header.opcode == 7u);
    CHECK(r.header.size == 56u);

    uint32_t         u32 = 0;
    int32_t          i32 = 0;
    kira_wlp_fixed_t fix = 0;
    char             str[64];
    char             null_str[16] = "sentinel";
    bool             is_null = true;
    uint8_t          arr[16];
    size_t           arr_len = 0;

    CHECK(kira_wlp_reader_get_uint32(&r, &u32) == KIRA_WLP_OK);
    CHECK(u32 == 0xDEADBEEFu);

    CHECK(kira_wlp_reader_get_int32(&r, &i32) == KIRA_WLP_OK);
    CHECK(i32 == -1234567);

    CHECK(kira_wlp_reader_get_fixed(&r, &fix) == KIRA_WLP_OK);
    CHECK(abs_d(kira_wlp_fixed_to_double(fix) - (-12.75)) < 1e-6);

    CHECK(kira_wlp_reader_get_string(&r, str, sizeof(str), &is_null) == KIRA_WLP_OK);
    CHECK(!is_null);
    CHECK(strcmp(str, "kiraos-wayland") == 0);

    CHECK(kira_wlp_reader_get_string(&r, null_str, sizeof(null_str), &is_null) == KIRA_WLP_OK);
    CHECK(is_null);
    CHECK(null_str[0] == '\0');

    CHECK(kira_wlp_reader_get_array(&r, arr, sizeof(arr), &arr_len) == KIRA_WLP_OK);
    CHECK(arr_len == sizeof(payload));
    CHECK(memcmp(arr, payload, sizeof(payload)) == 0);

    CHECK(kira_wlp_reader_remaining(&r) == 0u);
    CHECK(kira_wlp_reader_expect_eof(&r) == KIRA_WLP_OK);
    return 0;
}

/* 2. Test 4-byte string padding across all modulo-4 lengths */
static int test_string_padding(void) {
    const char *cases[] = {
        "",      /* wire_len = 1 -> padded = 4, total = 8 + 4 + 4 = 16 */
        "a",     /* wire_len = 2 -> padded = 4, total = 16 */
        "ab",    /* wire_len = 3 -> padded = 4, total = 16 */
        "abc",   /* wire_len = 4 -> padded = 4, total = 16 */
        "abcd",  /* wire_len = 5 -> padded = 8, total = 20 */
        "abcde", /* wire_len = 6 -> padded = 8, total = 20 */
    };
    const size_t expected_sizes[] = { 16u, 16u, 16u, 16u, 20u, 20u };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t buf[64];
        memset(buf, 0xAA, sizeof(buf));
        size_t len = 0;

        kira_wlp_writer_t w;
        CHECK(kira_wlp_writer_begin(&w, buf, sizeof(buf), 10u, 1u) == KIRA_WLP_OK);
        CHECK(kira_wlp_writer_put_string(&w, cases[i]) == KIRA_WLP_OK);
        CHECK(kira_wlp_writer_finish(&w, &len) == KIRA_WLP_OK);
        CHECK(len == expected_sizes[i]);
        CHECK((len & 3u) == 0u);

        /* Verify padding bytes after NUL are zeroed */
        size_t wire_len = strlen(cases[i]) + 1u;
        size_t padded   = kira_wlp_align4(wire_len);
        CHECK(buf[12u + wire_len - 1u] == '\0');
        for (size_t p = wire_len; p < padded; ++p) {
            CHECK(buf[12u + p] == 0u);
        }

        kira_wlp_reader_t r;
        char decoded[32];
        bool is_null = true;
        CHECK(kira_wlp_reader_init(&r, buf, len) == KIRA_WLP_OK);
        CHECK(kira_wlp_reader_get_string(&r, decoded, sizeof(decoded), &is_null) == KIRA_WLP_OK);
        CHECK(!is_null);
        CHECK(strcmp(decoded, cases[i]) == 0);
        CHECK(kira_wlp_reader_expect_eof(&r) == KIRA_WLP_OK);
    }
    return 0;
}

/* 3. Test wl_fixed_t (24.8 signed fixed-point) accuracy */
static int test_fixed_point(void) {
    const double exact_vals[] = {
        0.0, 1.0, -1.0, 0.5, -0.5, 0.25, -0.125, 1920.5, -1080.75, 12345.00390625
    };
    for (size_t i = 0; i < sizeof(exact_vals) / sizeof(exact_vals[0]); ++i) {
        kira_wlp_fixed_t f = kira_wlp_fixed_from_double(exact_vals[i]);
        double           d = kira_wlp_fixed_to_double(f);
        CHECK(abs_d(d - exact_vals[i]) < 1e-9);
    }

    /* Non-dyadic values must be within half an LSB (1/512) */
    const double approx_vals[] = { 3.14159265, -2.71828182, 0.1, -0.33333333, 999.99 };
    for (size_t i = 0; i < sizeof(approx_vals) / sizeof(approx_vals[0]); ++i) {
        kira_wlp_fixed_t f = kira_wlp_fixed_from_double(approx_vals[i]);
        double           d = kira_wlp_fixed_to_double(f);
        CHECK(abs_d(d - approx_vals[i]) <= (0.5 / 256.0) + 1e-12);
    }

    CHECK(kira_wlp_fixed_from_int(15) == (15 * 256));
    CHECK(kira_wlp_fixed_from_int(-42) == (-42 * 256));
    CHECK(kira_wlp_fixed_to_int(kira_wlp_fixed_from_int(-42)) == -42);
    CHECK(kira_wlp_fixed_to_int(kira_wlp_fixed_from_double(7.9)) == 7);
    return 0;
}

/* 4. Test protocol helpers: get_registry, registry::global, create_surface, set_title */
static int test_protocol_helpers(void) {
    uint8_t buf[256];
    size_t  len = 0;

    /* wl_display::get_registry */
    CHECK(kira_wlp_encode_get_registry(buf, sizeof(buf), KIRA_WLP_DISPLAY_ID, 2u, &len) == KIRA_WLP_OK);
    CHECK(len == 12u);
    uint32_t disp_id = 0, reg_id = 0;
    CHECK(kira_wlp_decode_get_registry(buf, len, &disp_id, &reg_id) == KIRA_WLP_OK);
    CHECK(disp_id == KIRA_WLP_DISPLAY_ID);
    CHECK(reg_id == 2u);

    /* wl_registry::global */
    CHECK(kira_wlp_encode_registry_global(buf, sizeof(buf), 2u, 100u, "wl_compositor", 5u, &len) == KIRA_WLP_OK);
    uint32_t dec_reg = 0, dec_name = 0, dec_ver = 0;
    char     dec_iface[KIRA_WLP_MAX_IFACE_NAME];
    CHECK(kira_wlp_decode_registry_global(buf, len, &dec_reg, &dec_name,
                                          dec_iface, sizeof(dec_iface), &dec_ver) == KIRA_WLP_OK);
    CHECK(dec_reg == 2u);
    CHECK(dec_name == 100u);
    CHECK(strcmp(dec_iface, "wl_compositor") == 0);
    CHECK(dec_ver == 5u);

    /* wl_compositor::create_surface */
    CHECK(kira_wlp_encode_create_surface(buf, sizeof(buf), 3u, 4u, &len) == KIRA_WLP_OK);
    CHECK(len == 12u);
    uint32_t comp_id = 0, surf_id = 0;
    CHECK(kira_wlp_decode_create_surface(buf, len, &comp_id, &surf_id) == KIRA_WLP_OK);
    CHECK(comp_id == 3u);
    CHECK(surf_id == 4u);

    /* xdg_toplevel::set_title */
    CHECK(kira_wlp_encode_xdg_set_title(buf, sizeof(buf), 9u, "KiraOS Terminal v2.1", &len) == KIRA_WLP_OK);
    uint32_t top_id = 0;
    char     title[64];
    CHECK(kira_wlp_decode_xdg_set_title(buf, len, &top_id, title, sizeof(title)) == KIRA_WLP_OK);
    CHECK(top_id == 9u);
    CHECK(strcmp(title, "KiraOS Terminal v2.1") == 0);

    /* Wrong opcode rejection */
    CHECK(kira_wlp_decode_get_registry(buf, len, &disp_id, &reg_id) == KIRA_WLP_ERR_OPCODE);
    return 0;
}

/* 5. Test lightweight object registry bind / lookup / unbind */
static int test_object_registry(void) {
    kira_wlp_registry_t reg;
    kira_wlp_registry_init(&reg);
    CHECK(kira_wlp_registry_count(&reg) == 0u);

    CHECK(kira_wlp_registry_bind(&reg, 1u, "wl_display", 1u) == KIRA_WLP_OK);
    CHECK(kira_wlp_registry_bind(&reg, 2u, "wl_registry", 1u) == KIRA_WLP_OK);
    CHECK(kira_wlp_registry_bind(&reg, 3u, "wl_compositor", 5u) == KIRA_WLP_OK);
    CHECK(kira_wlp_registry_bind(&reg, 9u, "xdg_toplevel", 4u) == KIRA_WLP_OK);
    CHECK(kira_wlp_registry_count(&reg) == 4u);

    /* Duplicate ID rejected */
    CHECK(kira_wlp_registry_bind(&reg, 3u, "wl_shm", 1u) == KIRA_WLP_ERR_EXISTS);
    /* Invalid arguments rejected */
    CHECK(kira_wlp_registry_bind(&reg, 0u, "wl_shm", 1u) == KIRA_WLP_ERR_INVALID);
    CHECK(kira_wlp_registry_bind(&reg, 4u, "", 1u) == KIRA_WLP_ERR_INVALID);
    CHECK(kira_wlp_registry_bind(&reg, 4u, "wl_shm", 0u) == KIRA_WLP_ERR_INVALID);

    const kira_wlp_object_t *obj = kira_wlp_registry_lookup(&reg, 3u);
    CHECK(obj != NULL);
    CHECK(obj->object_id == 3u);
    CHECK(strcmp(obj->interface_name, "wl_compositor") == 0);
    CHECK(obj->version == 5u);

    const kira_wlp_object_t *by_iface = kira_wlp_registry_find_by_interface(&reg, "xdg_toplevel");
    CHECK(by_iface != NULL);
    CHECK(by_iface->object_id == 9u);
    CHECK(by_iface->version == 4u);

    CHECK(kira_wlp_registry_lookup(&reg, 999u) == NULL);

    CHECK(kira_wlp_registry_unbind(&reg, 3u) == KIRA_WLP_OK);
    CHECK(kira_wlp_registry_count(&reg) == 3u);
    CHECK(kira_wlp_registry_lookup(&reg, 3u) == NULL);
    CHECK(kira_wlp_registry_unbind(&reg, 3u) == KIRA_WLP_ERR_NOT_FOUND);

    /* Re-binding freed ID succeeds */
    CHECK(kira_wlp_registry_bind(&reg, 3u, "wl_seat", 7u) == KIRA_WLP_OK);
    obj = kira_wlp_registry_lookup(&reg, 3u);
    CHECK(obj != NULL && strcmp(obj->interface_name, "wl_seat") == 0 && obj->version == 7u);
    return 0;
}

/* 6. Test malformed, truncated, and oversized packet rejection */
static int test_malformed_and_oversized(void) {
    kira_wlp_reader_t r;
    uint8_t           pkt[64];
    memset(pkt, 0, sizeof(pkt));

    /* Too short for header */
    CHECK(kira_wlp_reader_init(&r, pkt, 4u) == KIRA_WLP_ERR_TRUNCATED);

    /* object_id == 0 */
    uint32_t obj = 0u;
    uint32_t sz_op = kira_wlp_pack_size_opcode(8u, 0u);
    memcpy(pkt, &obj, 4);
    memcpy(pkt + 4, &sz_op, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 8u) == KIRA_WLP_ERR_MALFORMED);

    /* size < 8 */
    obj = 1u;
    sz_op = kira_wlp_pack_size_opcode(4u, 0u);
    memcpy(pkt, &obj, 4);
    memcpy(pkt + 4, &sz_op, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 8u) == KIRA_WLP_ERR_MALFORMED);

    /* Unaligned size (not multiple of 4) */
    sz_op = kira_wlp_pack_size_opcode(10u, 0u);
    memcpy(pkt + 4, &sz_op, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_ERR_MALFORMED);

    /* Oversized packet (> KIRA_WLP_MAX_MSG_SIZE) */
    sz_op = kira_wlp_pack_size_opcode((uint16_t)(KIRA_WLP_MAX_MSG_SIZE + 4u), 0u);
    memcpy(pkt + 4, &sz_op, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, sizeof(pkt)) == KIRA_WLP_ERR_OVERSIZED);

    /* Truncated packet (header claims 32 bytes, buffer has 16) */
    sz_op = kira_wlp_pack_size_opcode(32u, 0u);
    memcpy(pkt + 4, &sz_op, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_ERR_TRUNCATED);

    /* Non-NUL-terminated string in wire packet */
    sz_op = kira_wlp_pack_size_opcode(16u, 2u);
    uint32_t slen = 4u;
    memcpy(pkt, &obj, 4);
    memcpy(pkt + 4, &sz_op, 4);
    memcpy(pkt + 8, &slen, 4);
    memcpy(pkt + 12, "ABCD", 4); /* Missing NUL terminator */
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_OK);
    char sbuf[16];
    CHECK(kira_wlp_reader_get_string(&r, sbuf, sizeof(sbuf), NULL) == KIRA_WLP_ERR_MALFORMED);

    /* Writer overflow rejection on tiny buffer */
    uint8_t tiny[10];
    size_t  out_len = 0;
    CHECK(kira_wlp_encode_get_registry(tiny, sizeof(tiny), 1u, 2u, &out_len) == KIRA_WLP_ERR_OVERFLOW);

    /* Writer oversized payload rejection */
    static uint8_t huge_buf[KIRA_WLP_MAX_MSG_SIZE + 128u];
    static uint8_t big_arr[KIRA_WLP_MAX_MSG_SIZE];
    kira_wlp_writer_t w;
    CHECK(kira_wlp_writer_begin(&w, huge_buf, sizeof(huge_buf), 5u, 1u) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_array(&w, big_arr, sizeof(big_arr)) == KIRA_WLP_ERR_OVERSIZED);
    CHECK(kira_wlp_writer_finish(&w, &out_len) == KIRA_WLP_ERR_OVERSIZED);

    CHECK(kira_wlp_strerror(KIRA_WLP_ERR_OVERSIZED) != NULL);
    return 0;
}

/* 7. Regression tests for RFC-W19-T3-A */
static int test_rfc_w19_t3_a_regressions(void) {
    /* 7a. NaN guard in fixed_from_double and clamping in fixed_from_int */
    CHECK(kira_wlp_fixed_from_double((double)NAN) == 0);
    CHECK(kira_wlp_fixed_from_double((double)INFINITY) == INT32_MAX);
    CHECK(kira_wlp_fixed_from_double(-(double)INFINITY) == INT32_MIN);

    CHECK(kira_wlp_fixed_from_int(KIRA_WLP_FIXED_INT_MAX) == (kira_wlp_fixed_t)0x7FFFFF00u);
    CHECK(kira_wlp_fixed_to_int(kira_wlp_fixed_from_int(KIRA_WLP_FIXED_INT_MAX)) == 8388607);
    CHECK(kira_wlp_fixed_from_int(8388608) == kira_wlp_fixed_from_int(8388607));
    CHECK(kira_wlp_fixed_from_int(INT32_MAX) == kira_wlp_fixed_from_int(8388607));

    CHECK(kira_wlp_fixed_from_int(KIRA_WLP_FIXED_INT_MIN) == INT32_MIN);
    CHECK(kira_wlp_fixed_to_int(kira_wlp_fixed_from_int(KIRA_WLP_FIXED_INT_MIN)) == -8388608);
    CHECK(kira_wlp_fixed_from_int(-8388609) == INT32_MIN);
    CHECK(kira_wlp_fixed_from_int(INT32_MIN) == INT32_MIN);

    /* 7b. Reader rollback & embedded NUL rejection in get_string() */
    uint8_t pkt[64];
    memset(pkt, 0, sizeof(pkt));
    uint32_t obj = 5u;
    uint32_t sz_op = kira_wlp_pack_size_opcode(20u, 1u);
    uint32_t wire_len = 6u; /* "hi\0xy\0" padded to 8 -> total 8 + 4 + 8 = 20 */
    memcpy(pkt, &obj, 4);
    memcpy(pkt + 4, &sz_op, 4);
    memcpy(pkt + 8, &wire_len, 4);
    pkt[12] = 'h';
    pkt[13] = 'i';
    pkt[14] = '\0'; /* Embedded NUL */
    pkt[15] = 'x';
    pkt[16] = 'y';
    pkt[17] = '\0'; /* Trailing NUL */

    kira_wlp_reader_t r;
    char sbuf[32];
    CHECK(kira_wlp_reader_init(&r, pkt, 20u) == KIRA_WLP_OK);
    size_t saved = r.pos;
    CHECK(kira_wlp_reader_get_string(&r, sbuf, sizeof(sbuf), NULL) == KIRA_WLP_ERR_MALFORMED);
    CHECK(r.pos == saved);

    /* Overflow rollback in get_string() allows clean retry with larger buffer */
    uint8_t sbuf_wire[64];
    size_t  smsg_len = 0;
    kira_wlp_writer_t w;
    CHECK(kira_wlp_writer_begin(&w, sbuf_wire, sizeof(sbuf_wire), 7u, 2u) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_string(&w, "hello-wayland") == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_finish(&w, &smsg_len) == KIRA_WLP_OK);
    CHECK(kira_wlp_reader_init(&r, sbuf_wire, smsg_len) == KIRA_WLP_OK);
    saved = r.pos;
    char tiny_s[4];
    CHECK(kira_wlp_reader_get_string(&r, tiny_s, sizeof(tiny_s), NULL) == KIRA_WLP_ERR_OVERFLOW);
    CHECK(r.pos == saved);
    CHECK(kira_wlp_reader_get_string(&r, sbuf, sizeof(sbuf), NULL) == KIRA_WLP_OK);
    CHECK(strcmp(sbuf, "hello-wayland") == 0);
    CHECK(kira_wlp_reader_expect_eof(&r) == KIRA_WLP_OK);

    /* Truncated & oversized string rollback */
    sz_op = kira_wlp_pack_size_opcode(16u, 1u);
    wire_len = 20u;
    memcpy(pkt, &obj, 4);
    memcpy(pkt + 4, &sz_op, 4);
    memcpy(pkt + 8, &wire_len, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_OK);
    saved = r.pos;
    CHECK(kira_wlp_reader_get_string(&r, sbuf, sizeof(sbuf), NULL) == KIRA_WLP_ERR_TRUNCATED);
    CHECK(r.pos == saved);

    wire_len = KIRA_WLP_MAX_MSG_SIZE + 4u;
    memcpy(pkt + 8, &wire_len, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_OK);
    saved = r.pos;
    CHECK(kira_wlp_reader_get_string(&r, sbuf, sizeof(sbuf), NULL) == KIRA_WLP_ERR_OVERSIZED);
    CHECK(r.pos == saved);

    /* 7c. Reader rollback in get_array() */
    const uint8_t arr_in[6] = { 1, 2, 3, 4, 5, 6 };
    CHECK(kira_wlp_writer_begin(&w, sbuf_wire, sizeof(sbuf_wire), 8u, 3u) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_array(&w, arr_in, sizeof(arr_in)) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_finish(&w, &smsg_len) == KIRA_WLP_OK);
    CHECK(kira_wlp_reader_init(&r, sbuf_wire, smsg_len) == KIRA_WLP_OK);
    saved = r.pos;
    uint8_t small_arr[2];
    uint8_t big_arr[16];
    size_t  alen = 0;
    CHECK(kira_wlp_reader_get_array(&r, small_arr, sizeof(small_arr), &alen) == KIRA_WLP_ERR_OVERFLOW);
    CHECK(r.pos == saved);
    CHECK(kira_wlp_reader_get_array(&r, big_arr, sizeof(big_arr), &alen) == KIRA_WLP_OK);
    CHECK(alen == sizeof(arr_in));
    CHECK(memcmp(big_arr, arr_in, sizeof(arr_in)) == 0);
    CHECK(kira_wlp_reader_expect_eof(&r) == KIRA_WLP_OK);

    /* Truncated & oversized array rollback */
    wire_len = 20u;
    memcpy(pkt + 8, &wire_len, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_OK);
    saved = r.pos;
    CHECK(kira_wlp_reader_get_array(&r, big_arr, sizeof(big_arr), &alen) == KIRA_WLP_ERR_TRUNCATED);
    CHECK(r.pos == saved);

    wire_len = KIRA_WLP_MAX_MSG_SIZE + 4u;
    memcpy(pkt + 8, &wire_len, 4);
    CHECK(kira_wlp_reader_init(&r, pkt, 16u) == KIRA_WLP_OK);
    saved = r.pos;
    CHECK(kira_wlp_reader_get_array(&r, big_arr, sizeof(big_arr), &alen) == KIRA_WLP_ERR_OVERSIZED);
    CHECK(r.pos == saved);

    /* 7d. Protect KIRA_WLP_DISPLAY_ID (1) from non-wl_display bind or unbind */
    kira_wlp_registry_t reg;
    kira_wlp_registry_init(&reg);
    CHECK(kira_wlp_registry_bind(&reg, KIRA_WLP_DISPLAY_ID, "wl_compositor", 1u) == KIRA_WLP_ERR_INVALID);
    CHECK(kira_wlp_registry_count(&reg) == 0u);
    CHECK(kira_wlp_registry_unbind(&reg, KIRA_WLP_DISPLAY_ID) == KIRA_WLP_ERR_INVALID);

    CHECK(kira_wlp_registry_bind(&reg, KIRA_WLP_DISPLAY_ID, "wl_display", 1u) == KIRA_WLP_OK);
    CHECK(kira_wlp_registry_count(&reg) == 1u);
    CHECK(kira_wlp_registry_bind(&reg, KIRA_WLP_DISPLAY_ID, "wl_shm", 1u) == KIRA_WLP_ERR_INVALID);
    CHECK(kira_wlp_registry_bind(&reg, KIRA_WLP_DISPLAY_ID, "wl_display", 1u) == KIRA_WLP_ERR_EXISTS);
    CHECK(kira_wlp_registry_unbind(&reg, KIRA_WLP_DISPLAY_ID) == KIRA_WLP_ERR_INVALID);
    const kira_wlp_object_t *disp = kira_wlp_registry_lookup(&reg, KIRA_WLP_DISPLAY_ID);
    CHECK(disp != NULL && strcmp(disp->interface_name, "wl_display") == 0);

    /* 7e. Enforce client new_id in [2, 0xFEFFFFFFu] in decode_get_registry & decode_create_surface */
    const uint32_t bad_ids[] = { 0u, 1u, 0xFF000000u, 0xFFFFFFFFu };
    for (size_t i = 0; i < sizeof(bad_ids) / sizeof(bad_ids[0]); ++i) {
        size_t len = 0;
        uint32_t out_obj = 0, out_new = 0;

        CHECK(kira_wlp_writer_begin(&w, pkt, sizeof(pkt), KIRA_WLP_DISPLAY_ID,
                                    KIRA_WLP_WL_DISPLAY_GET_REGISTRY) == KIRA_WLP_OK);
        CHECK(kira_wlp_writer_put_uint32(&w, bad_ids[i]) == KIRA_WLP_OK);
        CHECK(kira_wlp_writer_finish(&w, &len) == KIRA_WLP_OK);
        CHECK(kira_wlp_decode_get_registry(pkt, len, &out_obj, &out_new) == KIRA_WLP_ERR_MALFORMED);

        CHECK(kira_wlp_writer_begin(&w, pkt, sizeof(pkt), 3u,
                                    KIRA_WLP_WL_COMPOSITOR_CREATE_SURFACE) == KIRA_WLP_OK);
        CHECK(kira_wlp_writer_put_uint32(&w, bad_ids[i]) == KIRA_WLP_OK);
        CHECK(kira_wlp_writer_finish(&w, &len) == KIRA_WLP_OK);
        CHECK(kira_wlp_decode_create_surface(pkt, len, &out_obj, &out_new) == KIRA_WLP_ERR_MALFORMED);
    }

    const uint32_t good_ids[] = { KIRA_WLP_CLIENT_ID_MIN, KIRA_WLP_CLIENT_ID_MAX };
    for (size_t i = 0; i < sizeof(good_ids) / sizeof(good_ids[0]); ++i) {
        size_t len = 0;
        uint32_t out_obj = 0, out_new = 0;

        CHECK(kira_wlp_encode_get_registry(pkt, sizeof(pkt), KIRA_WLP_DISPLAY_ID, good_ids[i], &len) == KIRA_WLP_OK);
        CHECK(kira_wlp_decode_get_registry(pkt, len, &out_obj, &out_new) == KIRA_WLP_OK);
        CHECK(out_new == good_ids[i]);

        CHECK(kira_wlp_encode_create_surface(pkt, sizeof(pkt), 3u, good_ids[i], &len) == KIRA_WLP_OK);
        CHECK(kira_wlp_decode_create_surface(pkt, len, &out_obj, &out_new) == KIRA_WLP_OK);
        CHECK(out_new == good_ids[i]);
    }

    /* 7f. Reject version == 0u in decode_registry_global() */
    size_t g_len = 0;
    CHECK(kira_wlp_writer_begin(&w, pkt, sizeof(pkt), 2u, KIRA_WLP_WL_REGISTRY_GLOBAL) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_uint32(&w, 10u) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_string(&w, "wl_compositor") == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_put_uint32(&w, 0u) == KIRA_WLP_OK);
    CHECK(kira_wlp_writer_finish(&w, &g_len) == KIRA_WLP_OK);

    uint32_t g_reg = 0, g_name = 0, g_ver = 0;
    char g_iface[KIRA_WLP_MAX_IFACE_NAME];
    CHECK(kira_wlp_decode_registry_global(pkt, g_len, &g_reg, &g_name,
                                          g_iface, sizeof(g_iface), &g_ver) == KIRA_WLP_ERR_MALFORMED);
    return 0;
}

int main(void) {
    if (test_generic_wire_roundtrip() != 0)    return 1;
    if (test_string_padding() != 0)            return 1;
    if (test_fixed_point() != 0)               return 1;
    if (test_protocol_helpers() != 0)          return 1;
    if (test_object_registry() != 0)           return 1;
    if (test_malformed_and_oversized() != 0)   return 1;
    if (test_rfc_w19_t3_a_regressions() != 0)  return 1;

    printf("PASS: test_wayland_proto (%d checks)\n", g_checks);
    return 0;
}
