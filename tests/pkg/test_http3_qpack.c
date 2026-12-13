#include "kira_http3_qpack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

/* -------------------------------------------------------------------------
 * 1. RFC 7541 Appendix C.1 / RFC 9204 Section 4.1.1 Prefix Integer Vectors
 * ------------------------------------------------------------------------- */
static void test_prefix_int_rfc_vectors(void)
{
    uint8_t buf[16];
    size_t len = 0U;
    uint64_t val = 0U;
    size_t consumed = 0U;

    /* RFC 7541 C.1.1: Encoding 10 using a 5-bit prefix (with top bits 0xE0) */
    CHECK(kira_qpack_encode_int(10ULL, 5U, 0xE0U, buf, sizeof(buf), &len) == KIRA_QPACK_OK);
    CHECK(len == 1U && buf[0] == 0xEAU);
    CHECK(kira_qpack_decode_int(buf, len, 5U, &val, &consumed) == KIRA_QPACK_OK);
    CHECK(val == 10ULL && consumed == 1U);

    /* RFC 7541 C.1.2: Encoding 1337 using a 5-bit prefix -> {0x1f, 0x9a, 0x0a} */
    const uint8_t exp_1337[3] = {0x1FU, 0x9AU, 0x0AU};
    CHECK(kira_qpack_encode_int(1337ULL, 5U, 0x00U, buf, sizeof(buf), &len) == KIRA_QPACK_OK);
    CHECK(len == 3U && memcmp(buf, exp_1337, 3U) == 0);
    CHECK(kira_qpack_decode_int(buf, len, 5U, &val, &consumed) == KIRA_QPACK_OK);
    CHECK(val == 1337ULL && consumed == 3U);

    /* RFC 7541 C.1.3: Encoding 42 using an 8-bit prefix -> {0x2a} */
    CHECK(kira_qpack_encode_int(42ULL, 8U, 0xFFU, buf, sizeof(buf), &len) == KIRA_QPACK_OK);
    CHECK(len == 1U && buf[0] == 0x2AU);
    CHECK(kira_qpack_decode_int(buf, len, 8U, &val, &consumed) == KIRA_QPACK_OK);
    CHECK(val == 42ULL && consumed == 1U);
}

/* -------------------------------------------------------------------------
 * 2. Exhaustive N=1..8 Boundary, UINT64_MAX & Overflow Protection Tests
 * ------------------------------------------------------------------------- */
static void test_prefix_int_all_widths_and_overflow(void)
{
    uint8_t buf[16];
    size_t len = 0U;
    uint64_t decoded = 0U;
    size_t consumed = 0U;

    const uint64_t test_values[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 14ULL, 15ULL, 16ULL,
        30ULL, 31ULL, 32ULL, 62ULL, 63ULL, 64ULL, 126ULL, 127ULL, 128ULL,
        254ULL, 255ULL, 256ULL, 1337ULL, 65535ULL, 1000000ULL,
        0x0000FFFFFFFFFFFFULL, UINT64_MAX - 255ULL, UINT64_MAX - 1ULL, UINT64_MAX
    };

    for (uint8_t n = 1U; n <= 8U; ++n) {
        const uint8_t flags = (uint8_t)(0xAAU & ~((1U << n) - 1U));
        for (size_t i = 0U; i < sizeof(test_values) / sizeof(test_values[0]); ++i) {
            const uint64_t v = test_values[i];
            CHECK(kira_qpack_encode_int(v, n, flags, buf, sizeof(buf), &len) == KIRA_QPACK_OK);
            CHECK(len >= 1U && len <= 11U);
            CHECK((buf[0] & (uint8_t)(~((1U << n) - 1U))) == flags);
            CHECK(kira_qpack_decode_int(buf, len, n, &decoded, &consumed) == KIRA_QPACK_OK);
            CHECK(decoded == v && consumed == len);
        }
    }

    /* Invalid prefix bit widths */
    CHECK(kira_qpack_encode_int(1ULL, 0U, 0U, buf, sizeof(buf), &len) == KIRA_QPACK_ERR_INVALID_PREFIX_BITS);
    CHECK(kira_qpack_encode_int(1ULL, 9U, 0U, buf, sizeof(buf), &len) == KIRA_QPACK_ERR_INVALID_PREFIX_BITS);
    CHECK(kira_qpack_decode_int(buf, 1U, 0U, &decoded, &consumed) == KIRA_QPACK_ERR_INVALID_PREFIX_BITS);
    CHECK(kira_qpack_decode_int(buf, 1U, 9U, &decoded, &consumed) == KIRA_QPACK_ERR_INVALID_PREFIX_BITS);

    /* Buffer too small & truncated input */
    CHECK(kira_qpack_encode_int(1337ULL, 5U, 0U, buf, 2U, &len) == KIRA_QPACK_ERR_BUFFER_TOO_SMALL);
    CHECK(kira_qpack_decode_int(buf, 0U, 5U, &decoded, &consumed) == KIRA_QPACK_ERR_TRUNCATED);
    const uint8_t trunc_bytes[2] = {0x1FU, 0x9AU};
    CHECK(kira_qpack_decode_int(trunc_bytes, sizeof(trunc_bytes), 5U, &decoded, &consumed) == KIRA_QPACK_ERR_TRUNCATED);

    /* Overflow: UINT64_MAX + 1 on 8-bit prefix (255 + 2^64 - 255 -> overflow) */
    const uint8_t overflow_vec[11] = {
        0xFFU, 0x81U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x01U
    };
    CHECK(kira_qpack_decode_int(overflow_vec, sizeof(overflow_vec), 8U, &decoded, &consumed) == KIRA_QPACK_ERR_INT_OVERFLOW);

    /* Overflow: excessive zero continuation bytes (shift >= 64) */
    const uint8_t overlong_vec[12] = {
        0x1FU, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x00U
    };
    CHECK(kira_qpack_decode_int(overlong_vec, sizeof(overlong_vec), 5U, &decoded, &consumed) == KIRA_QPACK_ERR_INT_OVERFLOW);

    /* NULL arguments */
    CHECK(kira_qpack_encode_int(0ULL, 5U, 0U, NULL, 8U, &len) == KIRA_QPACK_ERR_NULL_ARG);
    CHECK(kira_qpack_decode_int(NULL, 1U, 5U, &decoded, &consumed) == KIRA_QPACK_ERR_NULL_ARG);
}

/* -------------------------------------------------------------------------
 * 3. RFC 9204 Appendix A Static Table Integrity & Lookup Tests
 * ------------------------------------------------------------------------- */
static void test_static_table_entries(void)
{
    CHECK(kira_qpack_static_count() == 99U);
    CHECK(kira_qpack_static_get(99U) == NULL);

    /* Verify every entry has consistent index and string lengths */
    for (uint8_t i = 0U; i < 99U; ++i) {
        const kira_qpack_static_entry_t *e = kira_qpack_static_get(i);
        CHECK(e != NULL);
        CHECK(e->index == i);
        CHECK(e->name != NULL && e->name_len == strlen(e->name) && e->name_len > 0U);
        CHECK(e->value != NULL && e->value_len == strlen(e->value));
    }

    /* Spot-check key RFC 9204 Appendix A entries */
    CHECK(strcmp(kira_qpack_static_get(0U)->name, ":authority") == 0);
    CHECK(strcmp(kira_qpack_static_get(1U)->name, ":path") == 0 &&
          strcmp(kira_qpack_static_get(1U)->value, "/") == 0);
    CHECK(strcmp(kira_qpack_static_get(17U)->name, ":method") == 0 &&
          strcmp(kira_qpack_static_get(17U)->value, "GET") == 0);
    CHECK(strcmp(kira_qpack_static_get(20U)->name, ":method") == 0 &&
          strcmp(kira_qpack_static_get(20U)->value, "POST") == 0);
    CHECK(strcmp(kira_qpack_static_get(23U)->name, ":scheme") == 0 &&
          strcmp(kira_qpack_static_get(23U)->value, "https") == 0);
    CHECK(strcmp(kira_qpack_static_get(25U)->name, ":status") == 0 &&
          strcmp(kira_qpack_static_get(25U)->value, "200") == 0);
    CHECK(strcmp(kira_qpack_static_get(27U)->name, ":status") == 0 &&
          strcmp(kira_qpack_static_get(27U)->value, "404") == 0);
    CHECK(strcmp(kira_qpack_static_get(46U)->name, "content-type") == 0 &&
          strcmp(kira_qpack_static_get(46U)->value, "application/json") == 0);
    CHECK(strcmp(kira_qpack_static_get(50U)->name, "content-type") == 0 &&
          strcmp(kira_qpack_static_get(50U)->value, "image/png") == 0);
    CHECK(strcmp(kira_qpack_static_get(98U)->name, "x-frame-options") == 0 &&
          strcmp(kira_qpack_static_get(98U)->value, "sameorigin") == 0);

    /* Lookup exact, name-only, and miss */
    uint8_t idx = 255U;
    CHECK(kira_qpack_static_find(":method", 7U, "POST", 4U, &idx) == KIRA_QPACK_MATCH_EXACT);
    CHECK(idx == 20U);

    CHECK(kira_qpack_static_find(":path", 5U, "/api/v3/health", 14U, &idx) == KIRA_QPACK_MATCH_NAME_ONLY);
    CHECK(idx == 1U);

    CHECK(kira_qpack_static_find("x-kira-build", 12U, "3.1.0", 5U, &idx) == KIRA_QPACK_MATCH_NONE);
}

/* -------------------------------------------------------------------------
 * 4. RFC 9204 Section 4.5 Field Section Encode / Decode & Wire Format Tests
 * ------------------------------------------------------------------------- */
static void test_field_section_roundtrip_and_wire_bytes(void)
{
    kira_qpack_header_t req[6];
    CHECK(kira_qpack_header_set(&req[0], ":method", "GET", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&req[1], ":scheme", "https", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&req[2], ":path", "/", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&req[3], ":authority", "kiraos.dev", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&req[4], "authorization", "Bearer secret-token", true) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&req[5], "x-kira-node", "lucknow-edge-01", false) == KIRA_QPACK_OK);

    uint8_t wire[512];
    size_t wire_len = 0U;
    CHECK(kira_qpack_encode_headers(req, 6U, wire, sizeof(wire), &wire_len) == KIRA_QPACK_OK);

    /* Verify exact wire prefix & first 3 indexed static field lines:
     * Prefix: 0x00 (RIC=0), 0x00 (S=0, DeltaBase=0)
     * :method GET  -> index 17 -> 0xC0 | 17 = 0xD1
     * :scheme https -> index 23 -> 0xC0 | 23 = 0xD7
     * :path /       -> index 1  -> 0xC0 | 1  = 0xC1
     * :authority kiraos.dev -> name ref index 0 -> 0x50 | 0 = 0x50, len 10 (0x0A), "kiraos.dev"
     */
    CHECK(wire_len > 16U);
    CHECK(wire[0] == 0x00U && wire[1] == 0x00U);
    CHECK(wire[2] == 0xD1U);
    CHECK(wire[3] == 0xD7U);
    CHECK(wire[4] == 0xC1U);
    CHECK(wire[5] == 0x50U && wire[6] == 10U && memcmp(wire + 7, "kiraos.dev", 10U) == 0);

    /* authorization (static index 84 >= 15, N=1, T=1):
     * 0x40 | 0x20 | 0x10 | 0x0F = 0x7F, followed by 84 - 15 = 69 (0x45)
     */
    CHECK(wire[17] == 0x7FU && wire[18] == 69U);

    /* Decode back and verify exact round-trip including never_index flags */
    kira_qpack_header_t decoded[8];
    size_t decoded_count = 0U;
    kira_qpack_section_prefix_t prefix;
    CHECK(kira_qpack_decode_headers(
              wire, wire_len, decoded, 8U, &decoded_count, &prefix) == KIRA_QPACK_OK);
    CHECK(prefix.required_insert_count == 0ULL && !prefix.sign && prefix.delta_base == 0ULL);
    CHECK(decoded_count == 6U);

    for (size_t i = 0U; i < 6U; ++i) {
        CHECK(decoded[i].name_len == req[i].name_len);
        CHECK(strcmp(decoded[i].name, req[i].name) == 0);
        CHECK(decoded[i].value_len == req[i].value_len);
        CHECK(strcmp(decoded[i].value, req[i].value) == 0);
        CHECK(decoded[i].never_index == req[i].never_index);
    }

    /* Response headers including multi-byte static index (>62, e.g. :status 500 = 71, x-frame-options sameorigin = 98) */
    kira_qpack_header_t resp[4];
    CHECK(kira_qpack_header_set(&resp[0], ":status", "200", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&resp[1], "content-type", "application/json", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&resp[2], "x-frame-options", "sameorigin", false) == KIRA_QPACK_OK);
    CHECK(kira_qpack_header_set(&resp[3], "x-secret-tag", "v3.1.0", true) == KIRA_QPACK_OK);

    CHECK(kira_qpack_encode_headers(resp, 4U, wire, sizeof(wire), &wire_len) == KIRA_QPACK_OK);
    /* :status 200 -> 0xC0 | 25 = 0xD9; content-type application/json -> 0xC0 | 46 = 0xEE;
     * x-frame-options sameorigin -> index 98 (>= 63) -> 0xFF, 98 - 63 = 35 (0x23) */
    CHECK(wire[2] == 0xD9U);
    CHECK(wire[3] == 0xEEU);
    CHECK(wire[4] == 0xFFU && wire[5] == 35U);

    CHECK(kira_qpack_decode_headers(
              wire, wire_len, decoded, 8U, &decoded_count, NULL) == KIRA_QPACK_OK);
    CHECK(decoded_count == 4U);
    for (size_t i = 0U; i < 4U; ++i) {
        CHECK(strcmp(decoded[i].name, resp[i].name) == 0);
        CHECK(strcmp(decoded[i].value, resp[i].value) == 0);
        CHECK(decoded[i].never_index == resp[i].never_index);
    }
}

/* -------------------------------------------------------------------------
 * 5. Error Handling (Dynamic Reject, Huffman Reject, Invalid Index, Trunc)
 * ------------------------------------------------------------------------- */
static void test_field_section_error_cases(void)
{
    kira_qpack_header_t decoded[4];
    size_t count = 0U;

    /* Empty section (RIC=0, DeltaBase=0, 0 headers) is valid */
    const uint8_t empty_sec[2] = {0x00U, 0x00U};
    CHECK(kira_qpack_decode_headers(empty_sec, sizeof(empty_sec), decoded, 4U, &count, NULL) == KIRA_QPACK_OK);
    CHECK(count == 0U);

    /* Non-zero Required Insert Count -> UNSUPPORTED_DYNAMIC */
    const uint8_t dyn_ric[2] = {0x01U, 0x00U};
    CHECK(kira_qpack_decode_headers(dyn_ric, sizeof(dyn_ric), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC);

    /* Non-zero Delta Base with RIC=0 -> INVALID_PREFIX */
    const uint8_t bad_base[2] = {0x00U, 0x01U};
    CHECK(kira_qpack_decode_headers(bad_base, sizeof(bad_base), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_INVALID_PREFIX);

    /* Dynamic Indexed Field Line (10xxxxxx, T=0) -> UNSUPPORTED_DYNAMIC */
    const uint8_t dyn_idx[3] = {0x00U, 0x00U, 0x80U};
    CHECK(kira_qpack_decode_headers(dyn_idx, sizeof(dyn_idx), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC);

    /* Post-base Indexed Field Line (0001xxxx) -> UNSUPPORTED_DYNAMIC */
    const uint8_t postbase_idx[3] = {0x00U, 0x00U, 0x10U};
    CHECK(kira_qpack_decode_headers(postbase_idx, sizeof(postbase_idx), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC);

    /* Out-of-range static index (99 = 63 + 36) -> INVALID_STATIC_INDEX */
    const uint8_t bad_static[4] = {0x00U, 0x00U, 0xFFU, 36U};
    CHECK(kira_qpack_decode_headers(bad_static, sizeof(bad_static), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_INVALID_STATIC_INDEX);

    /* Huffman-flagged value string in literal name ref -> UNSUPPORTED_HUFFMAN */
    const uint8_t huff_val[5] = {0x00U, 0x00U, 0x50U, 0x81U, 0x00U};
    CHECK(kira_qpack_decode_headers(huff_val, sizeof(huff_val), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_UNSUPPORTED_HUFFMAN);

    /* Truncated literal value string -> TRUNCATED */
    const uint8_t trunc_val[5] = {0x00U, 0x00U, 0x50U, 0x05U, 'a'};
    CHECK(kira_qpack_decode_headers(trunc_val, sizeof(trunc_val), decoded, 4U, &count, NULL) == KIRA_QPACK_ERR_TRUNCATED);

    /* Too many headers for caller buffer */
    const uint8_t two_hdrs[4] = {0x00U, 0x00U, 0xD1U, 0xD7U};
    CHECK(kira_qpack_decode_headers(two_hdrs, sizeof(two_hdrs), decoded, 1U, &count, NULL) == KIRA_QPACK_ERR_TOO_MANY_HEADERS);

    /* Status string helper */
    CHECK(strcmp(kira_qpack_status_str(KIRA_QPACK_OK), "OK") == 0);
    CHECK(strcmp(kira_qpack_status_str(KIRA_QPACK_ERR_INT_OVERFLOW), "INT_OVERFLOW") == 0);
}

int main(void)
{
    test_prefix_int_rfc_vectors();
    test_prefix_int_all_widths_and_overflow();
    test_static_table_entries();
    test_field_section_roundtrip_and_wire_bytes();
    test_field_section_error_cases();

    printf("PASS: test_http3_qpack (%d checks, 99 static entries, RFC 9204 prefix-int & field section codec)\n",
           g_checks);
    return 0;
}
