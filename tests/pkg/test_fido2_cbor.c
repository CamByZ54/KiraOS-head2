#include "kira_fido2_cbor.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int test_uint_and_canonical_widths(void) {
    struct {
        uint64_t val;
        size_t expected_len;
        uint8_t expected_bytes[9];
    } vectors[] = {
        { 0ULL, 1, { 0x00 } },
        { 1ULL, 1, { 0x01 } },
        { 23ULL, 1, { 0x17 } },
        { 24ULL, 2, { 0x18, 0x18 } },
        { 100ULL, 2, { 0x18, 0x64 } },
        { 255ULL, 2, { 0x18, 0xFF } },
        { 256ULL, 3, { 0x19, 0x01, 0x00 } },
        { 1000ULL, 3, { 0x19, 0x03, 0xE8 } },
        { 65535ULL, 3, { 0x19, 0xFF, 0xFF } },
        { 65536ULL, 5, { 0x1A, 0x00, 0x01, 0x00, 0x00 } },
        { 1000000ULL, 5, { 0x1A, 0x00, 0x0F, 0x42, 0x40 } },
        { 4294967295ULL, 5, { 0x1A, 0xFF, 0xFF, 0xFF, 0xFF } },
        { 4294967296ULL, 9, { 0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 } },
        { 1000000000000ULL, 9, { 0x1B, 0x00, 0x00, 0x00, 0xE8, 0xD4, 0xA5, 0x10, 0x00 } },
        { UINT64_MAX, 9, { 0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } }
    };

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t buf[16];
        kira_cbor_writer_t w;
        CHECK(kira_cbor_writer_init(&w, buf, sizeof(buf)) == KIRA_CBOR_OK);
        CHECK(kira_cbor_encode_uint(&w, vectors[i].val) == KIRA_CBOR_OK);
        CHECK(kira_cbor_writer_len(&w) == vectors[i].expected_len);
        CHECK(memcmp(buf, vectors[i].expected_bytes, vectors[i].expected_len) == 0);

        kira_cbor_reader_t r;
        uint64_t decoded = 0;
        CHECK(kira_cbor_reader_init(&r, buf, kira_cbor_writer_len(&w)) == KIRA_CBOR_OK);
        CHECK(kira_cbor_decode_uint(&r, &decoded) == KIRA_CBOR_OK);
        CHECK(decoded == vectors[i].val);
        CHECK(kira_cbor_reader_remaining(&r) == 0);
    }

    return 0;
}

static int test_nint_and_signed_int(void) {
    struct {
        int64_t val;
        size_t expected_len;
        uint8_t expected_bytes[9];
    } vectors[] = {
        { -1, 1, { 0x20 } },
        { -7, 1, { 0x26 } }, /* COSE ES256 */
        { -8, 1, { 0x27 } }, /* COSE EdDSA */
        { -24, 1, { 0x37 } },
        { -25, 2, { 0x38, 0x18 } },
        { -100, 2, { 0x38, 0x63 } },
        { -1000, 3, { 0x39, 0x03, 0xE7 } },
        { INT64_MIN, 9, { 0x3B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } },
        { INT64_MAX, 9, { 0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } },
        { 0, 1, { 0x00 } }
    };

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t buf[16];
        kira_cbor_writer_t w;
        CHECK(kira_cbor_writer_init(&w, buf, sizeof(buf)) == KIRA_CBOR_OK);
        CHECK(kira_cbor_encode_int(&w, vectors[i].val) == KIRA_CBOR_OK);
        CHECK(kira_cbor_writer_len(&w) == vectors[i].expected_len);
        CHECK(memcmp(buf, vectors[i].expected_bytes, vectors[i].expected_len) == 0);

        kira_cbor_reader_t r;
        int64_t decoded = 0;
        CHECK(kira_cbor_reader_init(&r, buf, kira_cbor_writer_len(&w)) == KIRA_CBOR_OK);
        CHECK(kira_cbor_decode_int(&r, &decoded) == KIRA_CBOR_OK);
        CHECK(decoded == vectors[i].val);
        CHECK(kira_cbor_reader_remaining(&r) == 0);
    }

    /* Full Major Type 1 range: -1 - UINT64_MAX = -2^64 */
    uint8_t max_nint[16];
    kira_cbor_writer_t w;
    CHECK(kira_cbor_writer_init(&w, max_nint, sizeof(max_nint)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_nint(&w, UINT64_MAX) == KIRA_CBOR_OK);
    CHECK(kira_cbor_writer_len(&w) == 9);
    CHECK(max_nint[0] == 0x3B);

    kira_cbor_reader_t r;
    int64_t signed_val = 0;
    uint64_t mag = 0;
    CHECK(kira_cbor_reader_init(&r, max_nint, 9) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_int(&r, &signed_val) == KIRA_CBOR_ERR_OVERFLOW);
    CHECK(kira_cbor_reader_remaining(&r) == 9); /* Position preserved on overflow */
    CHECK(kira_cbor_decode_nint(&r, &mag) == KIRA_CBOR_OK);
    CHECK(mag == UINT64_MAX);

    return 0;
}

static int test_strings_bool_null_containers(void) {
    uint8_t buf[256];
    kira_cbor_writer_t w;
    CHECK(kira_cbor_writer_init(&w, buf, sizeof(buf)) == KIRA_CBOR_OK);

    const uint8_t raw_bytes[] = { 0xDE, 0xAD, 0x00, 0xBE, 0xEF };
    const char *utf8_str = "KiraOS \xE2\x9C\x93 \xF0\x9F\x94\x91";

    /* Encode a CTAP2-like map with 5 entries */
    CHECK(kira_cbor_encode_map_header(&w, 5) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_cstr(&w, "bin") == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&w, raw_bytes, sizeof(raw_bytes)) == KIRA_CBOR_OK);

    CHECK(kira_cbor_encode_cstr(&w, "txt") == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_cstr(&w, utf8_str) == KIRA_CBOR_OK);

    CHECK(kira_cbor_encode_cstr(&w, "arr") == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_array_header(&w, 3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bool(&w, true) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bool(&w, false) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_null(&w) == KIRA_CBOR_OK);

    CHECK(kira_cbor_encode_cstr(&w, "empty_b") == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&w, NULL, 0) == KIRA_CBOR_OK);

    CHECK(kira_cbor_encode_cstr(&w, "empty_t") == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_tstr(&w, NULL, 0) == KIRA_CBOR_OK);

    /* Decode back */
    kira_cbor_reader_t r;
    CHECK(kira_cbor_reader_init(&r, buf, kira_cbor_writer_len(&w)) == KIRA_CBOR_OK);

    uint64_t pairs = 0;
    CHECK(kira_cbor_decode_map_header(&r, &pairs) == KIRA_CBOR_OK);
    CHECK(pairs == 5);

    const char *k = NULL;
    size_t klen = 0;
    const uint8_t *bptr = NULL;
    size_t blen = 0;
    const char *tptr = NULL;
    size_t tlen = 0;

    CHECK(kira_cbor_decode_tstr(&r, &k, &klen) == KIRA_CBOR_OK);
    CHECK(klen == 3 && memcmp(k, "bin", 3) == 0);
    CHECK(kira_cbor_decode_bstr(&r, &bptr, &blen) == KIRA_CBOR_OK);
    CHECK(blen == sizeof(raw_bytes) && memcmp(bptr, raw_bytes, blen) == 0);

    CHECK(kira_cbor_decode_tstr(&r, &k, &klen) == KIRA_CBOR_OK);
    CHECK(klen == 3 && memcmp(k, "txt", 3) == 0);
    CHECK(kira_cbor_decode_tstr(&r, &tptr, &tlen) == KIRA_CBOR_OK);
    CHECK(tlen == strlen(utf8_str) && memcmp(tptr, utf8_str, tlen) == 0);

    CHECK(kira_cbor_decode_tstr(&r, &k, &klen) == KIRA_CBOR_OK);
    CHECK(klen == 3 && memcmp(k, "arr", 3) == 0);
    uint64_t arr_cnt = 0;
    CHECK(kira_cbor_decode_array_header(&r, &arr_cnt) == KIRA_CBOR_OK);
    CHECK(arr_cnt == 3);
    bool bval = false;
    CHECK(kira_cbor_decode_bool(&r, &bval) == KIRA_CBOR_OK && bval == true);
    CHECK(kira_cbor_decode_bool(&r, &bval) == KIRA_CBOR_OK && bval == false);
    CHECK(kira_cbor_decode_null(&r) == KIRA_CBOR_OK);

    CHECK(kira_cbor_decode_tstr(&r, &k, &klen) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_bstr(&r, &bptr, &blen) == KIRA_CBOR_OK);
    CHECK(blen == 0 && bptr == NULL);

    CHECK(kira_cbor_decode_tstr(&r, &k, &klen) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_tstr(&r, &tptr, &tlen) == KIRA_CBOR_OK);
    CHECK(tlen == 0 && tptr == NULL);

    CHECK(kira_cbor_reader_remaining(&r) == 0);

    /* Skip entire map from start */
    CHECK(kira_cbor_reader_init(&r, buf, kira_cbor_writer_len(&w)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_skip_value(&r) == KIRA_CBOR_OK);
    CHECK(kira_cbor_reader_remaining(&r) == 0);

    return 0;
}

static int test_strict_bounds_and_canonical_errors(void) {
    /* Non-canonical integer encodings */
    const uint8_t non_canon_1[] = { 0x18, 0x05 };                   /* 5 in 2 bytes */
    const uint8_t non_canon_2[] = { 0x19, 0x00, 0x19 };             /* 25 in 3 bytes */
    const uint8_t non_canon_3[] = { 0x1A, 0x00, 0x00, 0x01, 0x00 }; /* 256 in 5 bytes */
    const uint8_t non_canon_4[] = { 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };

    kira_cbor_reader_t r;
    uint64_t u = 0;

    CHECK(kira_cbor_reader_init(&r, non_canon_1, sizeof(non_canon_1)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_uint(&r, &u) == KIRA_CBOR_ERR_NON_CANONICAL);

    CHECK(kira_cbor_reader_init(&r, non_canon_2, sizeof(non_canon_2)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_uint(&r, &u) == KIRA_CBOR_ERR_NON_CANONICAL);

    CHECK(kira_cbor_reader_init(&r, non_canon_3, sizeof(non_canon_3)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_uint(&r, &u) == KIRA_CBOR_ERR_NON_CANONICAL);

    CHECK(kira_cbor_reader_init(&r, non_canon_4, sizeof(non_canon_4)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_uint(&r, &u) == KIRA_CBOR_ERR_NON_CANONICAL);

    /* Indefinite length and reserved AI */
    const uint8_t indef_map[] = { 0xBF, 0xFF };
    CHECK(kira_cbor_reader_init(&r, indef_map, sizeof(indef_map)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_map_header(&r, &u) == KIRA_CBOR_ERR_INDEFINITE);

    const uint8_t reserved_ai[] = { 0x1C };
    CHECK(kira_cbor_reader_init(&r, reserved_ai, sizeof(reserved_ai)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_uint(&r, &u) == KIRA_CBOR_ERR_MALFORMED);

    /* Truncated bstr payload */
    const uint8_t trunc_bstr[] = { 0x45, 0x01, 0x02 }; /* claims 5 bytes, only 2 present */
    const uint8_t *bptr = NULL;
    size_t blen = 0;
    CHECK(kira_cbor_reader_init(&r, trunc_bstr, sizeof(trunc_bstr)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_bstr(&r, &bptr, &blen) == KIRA_CBOR_ERR_TRUNCATED);
    CHECK(r.pos == 0);

    /* Invalid UTF-8 in tstr (overlong 2-byte NUL and UTF-16 surrogate) */
    const uint8_t bad_utf8_1[] = { 0x62, 0xC0, 0x80 };
    const uint8_t bad_utf8_2[] = { 0x63, 0xED, 0xA0, 0x80 };
    const char *tptr = NULL;
    size_t tlen = 0;
    CHECK(kira_cbor_reader_init(&r, bad_utf8_1, sizeof(bad_utf8_1)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_tstr(&r, &tptr, &tlen) == KIRA_CBOR_ERR_INVALID_UTF8);
    CHECK(kira_cbor_reader_init(&r, bad_utf8_2, sizeof(bad_utf8_2)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_decode_tstr(&r, &tptr, &tlen) == KIRA_CBOR_ERR_INVALID_UTF8);

    /* Writer buffer-too-small atomic failure */
    uint8_t tiny[3];
    kira_cbor_writer_t w;
    CHECK(kira_cbor_writer_init(&w, tiny, sizeof(tiny)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&w, (const uint8_t *)"abcd", 4) == KIRA_CBOR_ERR_BUFFER_TOO_SMALL);
    CHECK(kira_cbor_writer_len(&w) == 0);

    return 0;
}

static int test_webauthn_authdata_parser(void) {
    /* 1. Minimal 37-byte assertion authData (UP | UV | BE | BS) */
    uint8_t assertion[37];
    for (size_t i = 0; i < 32; i++) {
        assertion[i] = (uint8_t)(0xA0u + i);
    }
    assertion[32] = (uint8_t)(KIRA_CBOR_AUTHDATA_FLAG_UP |
                              KIRA_CBOR_AUTHDATA_FLAG_UV |
                              KIRA_CBOR_AUTHDATA_FLAG_BE |
                              KIRA_CBOR_AUTHDATA_FLAG_BS);
    assertion[33] = 0x01;
    assertion[34] = 0x02;
    assertion[35] = 0x03;
    assertion[36] = 0x04;

    kira_cbor_authdata_t ad;
    CHECK(kira_cbor_parse_authdata(assertion, sizeof(assertion), &ad) == KIRA_CBOR_OK);
    CHECK(memcmp(ad.rp_id_hash, assertion, 32) == 0);
    CHECK((ad.flags & KIRA_CBOR_AUTHDATA_FLAG_UP) != 0);
    CHECK((ad.flags & KIRA_CBOR_AUTHDATA_FLAG_UV) != 0);
    CHECK((ad.flags & KIRA_CBOR_AUTHDATA_FLAG_BE) != 0);
    CHECK((ad.flags & KIRA_CBOR_AUTHDATA_FLAG_BS) != 0);
    CHECK((ad.flags & KIRA_CBOR_AUTHDATA_FLAG_AT) == 0);
    CHECK((ad.flags & KIRA_CBOR_AUTHDATA_FLAG_ED) == 0);
    CHECK(ad.sign_count == 0x01020304u);
    CHECK(!ad.has_attested_cred);
    CHECK(!ad.has_extensions);

    /* 2. Full attestation authData (UP | UV | AT | ED) with AAGUID + cred_id + COSE_Key + Extensions */
    uint8_t full_blob[512];
    size_t pos = 0;
    memcpy(full_blob + pos, assertion, 32);
    pos += 32;
    full_blob[pos++] = (uint8_t)(KIRA_CBOR_AUTHDATA_FLAG_UP |
                                 KIRA_CBOR_AUTHDATA_FLAG_UV |
                                 KIRA_CBOR_AUTHDATA_FLAG_AT |
                                 KIRA_CBOR_AUTHDATA_FLAG_ED);
    full_blob[pos++] = 0x00;
    full_blob[pos++] = 0x00;
    full_blob[pos++] = 0x00;
    full_blob[pos++] = 0x2A; /* sign_count = 42 */

    /* AAGUID (16 bytes) */
    uint8_t expected_aaguid[16] = {
        0x2F, 0xC0, 0x57, 0x9F, 0x81, 0x13, 0x47, 0xEA,
        0xB1, 0x16, 0xBB, 0x5A, 0x8D, 0xB9, 0x20, 0x2A
    };
    memcpy(full_blob + pos, expected_aaguid, 16);
    pos += 16;

    /* cred_id_len (2 bytes BE) + cred_id (16 bytes) */
    const uint8_t expected_cred_id[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
    };
    full_blob[pos++] = 0x00;
    full_blob[pos++] = 0x10;
    memcpy(full_blob + pos, expected_cred_id, sizeof(expected_cred_id));
    pos += sizeof(expected_cred_id);

    /* COSE_Key map: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x[32], -3: y[32]} */
    uint8_t pub_x[32], pub_y[32];
    memset(pub_x, 0x33, sizeof(pub_x));
    memset(pub_y, 0x77, sizeof(pub_y));

    kira_cbor_writer_t cw;
    CHECK(kira_cbor_writer_init(&cw, full_blob + pos, sizeof(full_blob) - pos) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_map_header(&cw, 5) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -7) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&cw, pub_x, sizeof(pub_x)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&cw, pub_y, sizeof(pub_y)) == KIRA_CBOR_OK);
    size_t cose_len = kira_cbor_writer_len(&cw);
    pos += cose_len;

    /* Extensions CBOR map: {"hmac-secret": true} */
    CHECK(kira_cbor_writer_init(&cw, full_blob + pos, sizeof(full_blob) - pos) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_map_header(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_cstr(&cw, "hmac-secret") == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bool(&cw, true) == KIRA_CBOR_OK);
    size_t ext_len = kira_cbor_writer_len(&cw);
    pos += ext_len;

    CHECK(kira_cbor_parse_authdata(full_blob, pos, &ad) == KIRA_CBOR_OK);
    CHECK(ad.sign_count == 42u);
    CHECK(ad.has_attested_cred);
    CHECK(memcmp(ad.aaguid, expected_aaguid, 16) == 0);
    CHECK(ad.cred_id_len == 16);
    CHECK(ad.cred_id != NULL && memcmp(ad.cred_id, expected_cred_id, 16) == 0);
    CHECK(ad.cose_key != NULL && ad.cose_key_len == cose_len);
    CHECK(ad.has_extensions);
    CHECK(ad.extensions != NULL && ad.extensions_len == ext_len);

    /* Parse COSE_Key extracted from authData */
    kira_cbor_cose_key_t ck;
    CHECK(kira_cbor_parse_cose_key(ad.cose_key, ad.cose_key_len, &ck) == KIRA_CBOR_OK);
    CHECK(ck.kty == 2);
    CHECK(ck.alg == -7);
    CHECK(ck.crv == 1);
    CHECK(ck.x_len == 32 && memcmp(ck.x, pub_x, 32) == 0);
    CHECK(ck.y_len == 32 && memcmp(ck.y, pub_y, 32) == 0);

    /* 3. Error cases: truncated, missing ED, trailing bytes */
    CHECK(kira_cbor_parse_authdata(assertion, 36, &ad) == KIRA_CBOR_ERR_TRUNCATED);
    uint8_t trailing[38];
    memcpy(trailing, assertion, 37);
    trailing[37] = 0x00;
    CHECK(kira_cbor_parse_authdata(trailing, sizeof(trailing), &ad) == KIRA_CBOR_ERR_TRAILING_DATA);

    /* Truncated attested credential data */
    CHECK(kira_cbor_parse_authdata(full_blob, 37 + 16 + 2 + 5, &ad) == KIRA_CBOR_ERR_TRUNCATED);

    /* RFC-W17-T1-B: AT=1 without COSE_Key must fail as KIRA_CBOR_ERR_TRUNCATED */
    uint8_t at_only[37 + 16 + 2 + 16];
    memcpy(at_only, full_blob, sizeof(at_only));
    at_only[32] = (uint8_t)(KIRA_CBOR_AUTHDATA_FLAG_UP | KIRA_CBOR_AUTHDATA_FLAG_AT);
    CHECK(kira_cbor_parse_authdata(at_only, sizeof(at_only), &ad) == KIRA_CBOR_ERR_TRUNCATED);

    /* RFC-W17-T1-B: AT=1 with empty COSE_Key map {} must fail as KIRA_CBOR_ERR_MALFORMED */
    uint8_t at_empty_cose[37 + 16 + 2 + 16 + 1];
    memcpy(at_empty_cose, at_only, sizeof(at_only));
    at_empty_cose[sizeof(at_only)] = 0xA0; /* empty CBOR map {} */
    CHECK(kira_cbor_parse_authdata(at_empty_cose, sizeof(at_empty_cose), &ad) == KIRA_CBOR_ERR_MALFORMED);

    /* RFC-W17-T1-B: COSE_Key invariant checks (empty, missing kty/alg, duplicate labels) */
    const uint8_t empty_map[] = { 0xA0 };
    CHECK(kira_cbor_parse_cose_key(empty_map, sizeof(empty_map), &ck) == KIRA_CBOR_ERR_MALFORMED);

    /* Missing alg (only kty: 2) */
    uint8_t bad_ck[128];
    CHECK(kira_cbor_writer_init(&cw, bad_ck, sizeof(bad_ck)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_map_header(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_parse_cose_key(bad_ck, kira_cbor_writer_len(&cw), &ck) == KIRA_CBOR_ERR_MALFORMED);

    /* Missing kty (only alg: -7) */
    CHECK(kira_cbor_writer_init(&cw, bad_ck, sizeof(bad_ck)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_map_header(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -7) == KIRA_CBOR_OK);
    CHECK(kira_cbor_parse_cose_key(bad_ck, kira_cbor_writer_len(&cw), &ck) == KIRA_CBOR_ERR_MALFORMED);

    /* Duplicate COSE_Key label (label 1 / kty repeated) */
    CHECK(kira_cbor_writer_init(&cw, bad_ck, sizeof(bad_ck)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_map_header(&cw, 3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -7) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_parse_cose_key(bad_ck, kira_cbor_writer_len(&cw), &ck) == KIRA_CBOR_ERR_MALFORMED);

    /* Duplicate COSE_Key label (-2 / x repeated) */
    CHECK(kira_cbor_writer_init(&cw, bad_ck, sizeof(bad_ck)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_map_header(&cw, 4) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 1) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, 3) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -7) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&cw, pub_x, sizeof(pub_x)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_int(&cw, -2) == KIRA_CBOR_OK);
    CHECK(kira_cbor_encode_bstr(&cw, pub_y, sizeof(pub_y)) == KIRA_CBOR_OK);
    CHECK(kira_cbor_parse_cose_key(bad_ck, kira_cbor_writer_len(&cw), &ck) == KIRA_CBOR_ERR_MALFORMED);

    return 0;
}

int main(void) {
    if (test_uint_and_canonical_widths() != 0) return 1;
    if (test_nint_and_signed_int() != 0) return 1;
    if (test_strings_bool_null_containers() != 0) return 1;
    if (test_strict_bounds_and_canonical_errors() != 0) return 1;
    if (test_webauthn_authdata_parser() != 0) return 1;

    printf("PASS: test_fido2_cbor (%d assertions, RFC 8949 canonical CBOR + FIDO2 AuthenticatorData & COSE_Key)\n",
           g_checks);
    return 0;
}
