#include "kira_binder.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void test_parcel_primitives_and_alignment(void) {
    uint8_t buf[256];
    kira_binder_parcel_t p;
    kira_binder_parcel_init(&p, buf, sizeof(buf));

    assert(kira_binder_parcel_write_i32(&p, -42) == KIRA_BINDER_OK);
    assert(kira_binder_parcel_size(&p) == 4U);

    assert(kira_binder_parcel_write_i64(&p, 0x1122334455667788LL) == KIRA_BINDER_OK);
    assert(kira_binder_parcel_size(&p) == 12U);

    assert(kira_binder_parcel_write_f32(&p, 3.25f) == KIRA_BINDER_OK);
    assert(kira_binder_parcel_size(&p) == 16U);

    /* Verify little-endian wire representation for -42 (0xFFFFFFD6) */
    assert(buf[0] == 0xD6U && buf[1] == 0xFFU && buf[2] == 0xFFU && buf[3] == 0xFFU);

    /* Verify little-endian wire representation for 0x1122334455667788 */
    assert(buf[4] == 0x88U && buf[5] == 0x77U && buf[11] == 0x11U);

    kira_binder_parcel_rewind(&p);
    int32_t v32 = 0;
    int64_t v64 = 0;
    float vf32 = 0.0f;

    assert(kira_binder_parcel_read_i32(&p, &v32) == KIRA_BINDER_OK);
    assert(v32 == -42);
    assert(kira_binder_parcel_read_i64(&p, &v64) == KIRA_BINDER_OK);
    assert(v64 == 0x1122334455667788LL);
    assert(kira_binder_parcel_read_f32(&p, &vf32) == KIRA_BINDER_OK);
    assert(vf32 == 3.25f);
    assert(kira_binder_parcel_remaining(&p) == 0U);

    /* Bounds check at EOF must fail without moving pos */
    size_t pos_before = kira_binder_parcel_pos(&p);
    assert(kira_binder_parcel_read_i32(&p, &v32) == KIRA_BINDER_ERR_BOUNDS);
    assert(kira_binder_parcel_pos(&p) == pos_before);
}

static void test_parcel_string16_utf16le_and_padding(void) {
    uint8_t buf[512];
    kira_binder_parcel_t p;
    kira_binder_parcel_init(&p, buf, sizeof(buf));

    /* "ABC" -> 3 UTF-16 units + NUL = 4 units = 8 bytes (already 4-byte aligned) */
    assert(kira_binder_parcel_write_string16(&p, "ABC") == KIRA_BINDER_OK);
    assert(kira_binder_parcel_size(&p) == 12U); /* 4 (len) + 8 (4*2) */
    /* Wire check: len=3, 'A', 'B', 'C', '\0' in UTF-16LE */
    assert(buf[0] == 3U && buf[1] == 0U && buf[2] == 0U && buf[3] == 0U);
    assert(buf[4] == 'A' && buf[5] == 0U);
    assert(buf[6] == 'B' && buf[7] == 0U);
    assert(buf[8] == 'C' && buf[9] == 0U);
    assert(buf[10] == 0U && buf[11] == 0U);

    /* "AB" -> 2 UTF-16 units + NUL = 3 units = 6 bytes -> padded to 8 bytes */
    assert(kira_binder_parcel_write_string16(&p, "AB") == KIRA_BINDER_OK);
    assert(kira_binder_parcel_size(&p) == 24U);
    assert(buf[22] == 0U && buf[23] == 0U); /* 2-byte zero padding */

    /* Unicode BMP + supplementary plane emoji (UTF-16 surrogate pair) */
    const char *unicode_str = "KiraOS-\xE2\x9C\x93-\xF0\x9F\x9A\x80"; /* "KiraOS-✓-🚀" */
    assert(kira_binder_parcel_write_string16(&p, unicode_str) == KIRA_BINDER_OK);
    assert((kira_binder_parcel_size(&p) & 3U) == 0U);

    /* NULL string16 -> length -1 */
    assert(kira_binder_parcel_write_string16(&p, NULL) == KIRA_BINDER_OK);

    /* Empty string16 -> length 0, NUL + 2-byte pad = 4 bytes payload */
    assert(kira_binder_parcel_write_string16(&p, "") == KIRA_BINDER_OK);

    kira_binder_parcel_rewind(&p);
    char out[128];
    size_t out_len = 0U;

    assert(kira_binder_parcel_read_string16(&p, out, sizeof(out), &out_len) == KIRA_BINDER_OK);
    assert(out_len == 3U && strcmp(out, "ABC") == 0);

    assert(kira_binder_parcel_read_string16(&p, out, sizeof(out), &out_len) == KIRA_BINDER_OK);
    assert(out_len == 2U && strcmp(out, "AB") == 0);

    /* Output buffer too small must fail atomically without advancing pos */
    size_t saved_pos = kira_binder_parcel_pos(&p);
    assert(kira_binder_parcel_read_string16(&p, out, 4U, &out_len) == KIRA_BINDER_ERR_OVERFLOW);
    assert(kira_binder_parcel_pos(&p) == saved_pos);

    assert(kira_binder_parcel_read_string16(&p, out, sizeof(out), &out_len) == KIRA_BINDER_OK);
    assert(strcmp(out, unicode_str) == 0);

    assert(kira_binder_parcel_read_string16(&p, out, sizeof(out), &out_len) == KIRA_BINDER_ERR_NULL);
    assert(out_len == 0U && out[0] == '\0');

    assert(kira_binder_parcel_read_string16(&p, out, sizeof(out), &out_len) == KIRA_BINDER_OK);
    assert(out_len == 0U && out[0] == '\0');
    assert(kira_binder_parcel_remaining(&p) == 0U);
}

static void test_parcel_bytes_and_bounds(void) {
    uint8_t buf[64];
    kira_binder_parcel_t p;
    kira_binder_parcel_init(&p, buf, sizeof(buf));

    const uint8_t blob[5] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    assert(kira_binder_parcel_write_bytes(&p, blob, sizeof(blob)) == KIRA_BINDER_OK);
    /* 4 (len) + align4(5) = 12 bytes */
    assert(kira_binder_parcel_size(&p) == 12U);
    assert(buf[9] == 0U && buf[10] == 0U && buf[11] == 0U);

    assert(kira_binder_parcel_write_bytes(&p, NULL, 0U) == KIRA_BINDER_OK);
    assert(kira_binder_parcel_size(&p) == 16U);

    kira_binder_parcel_rewind(&p);
    uint8_t out_blob[16];
    size_t out_len = 0U;

    /* Too small output buffer must fail without advancing pos */
    size_t pos0 = kira_binder_parcel_pos(&p);
    assert(kira_binder_parcel_read_bytes(&p, out_blob, 3U, &out_len) == KIRA_BINDER_ERR_OVERFLOW);
    assert(kira_binder_parcel_pos(&p) == pos0);

    assert(kira_binder_parcel_read_bytes(&p, out_blob, sizeof(out_blob), &out_len) == KIRA_BINDER_OK);
    assert(out_len == 5U && memcmp(out_blob, blob, 5U) == 0);

    assert(kira_binder_parcel_read_bytes(&p, out_blob, sizeof(out_blob), &out_len) == KIRA_BINDER_ERR_NULL);
    assert(out_len == 0U);

    /* Truncated / malicious length header bounds check */
    uint8_t bad_buf[8] = { 0xFF, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD };
    kira_binder_parcel_t bad_p;
    kira_binder_parcel_init_ro(&bad_p, bad_buf, sizeof(bad_buf));
    assert(kira_binder_parcel_read_bytes(&bad_p, out_blob, sizeof(out_blob), &out_len) == KIRA_BINDER_ERR_BOUNDS);
    assert(kira_binder_parcel_pos(&bad_p) == 0U);
}

typedef struct {
    int calls;
    int one_way_calls;
    uint32_t last_uid;
    int32_t last_pid;
    int32_t last_arg;
} mock_sf_state_t;

static kira_binder_status_t mock_surfaceflinger_handler(const kira_binder_txn_t *txn,
                                                        kira_binder_parcel_t *reply,
                                                        void *user_ctx) {
    mock_sf_state_t *st = (mock_sf_state_t *)user_ctx;
    st->calls++;
    st->last_uid = txn->sender_uid;
    st->last_pid = txn->sender_pid;

    kira_binder_parcel_t req;
    kira_binder_parcel_init_ro(&req, txn->payload.data, txn->payload.size);
    int32_t arg = 0;
    kira_binder_status_t rc = kira_binder_parcel_read_i32(&req, &arg);
    if (rc != KIRA_BINDER_OK) {
        return rc;
    }
    st->last_arg = arg;

    if (txn->flags & KIRA_BINDER_TF_ONE_WAY) {
        assert(reply == NULL);
        st->one_way_calls++;
        return KIRA_BINDER_OK;
    }

    assert(reply != NULL);
    return kira_binder_parcel_write_i32(reply, arg * 2);
}

static void test_txn_framing_and_service_manager_router(void) {
    kira_binder_sm_t sm;
    kira_binder_sm_init(&sm);

    /* Direct Service Manager registry API */
    assert(kira_binder_sm_add(&sm, "activity", 101U) == KIRA_BINDER_OK);
    assert(kira_binder_sm_add(&sm, "SurfaceFlinger", 102U) == KIRA_BINDER_OK);
    assert(kira_binder_sm_add(&sm, "package", 103U) == KIRA_BINDER_OK);

    /* Handle 0 is reserved for ServiceManager; handle conflict rejected */
    assert(kira_binder_sm_add(&sm, "bad", 0U) == KIRA_BINDER_ERR_INVAL);
    assert(kira_binder_sm_add(&sm, "dup_handle", 102U) == KIRA_BINDER_ERR_CONFLICT);

    uint32_t h = 0U;
    assert(kira_binder_sm_get(&sm, "activity", &h) == KIRA_BINDER_OK && h == 101U);
    assert(kira_binder_sm_get(&sm, "SurfaceFlinger", &h) == KIRA_BINDER_OK && h == 102U);
    assert(kira_binder_sm_get(&sm, "package", &h) == KIRA_BINDER_OK && h == 103U);
    assert(kira_binder_sm_get(&sm, "nonexistent", &h) == KIRA_BINDER_ERR_NOT_FOUND);

    const char *names[8];
    size_t listed = kira_binder_sm_list(&sm, names, 8U);
    assert(listed == 3U);
    assert(kira_binder_sm_list(&sm, NULL, 0U) == 3U);

    /* Built-in Service Manager transaction routing: ADD_SERVICE + GET_SERVICE */
    uint8_t req_buf[256];
    uint8_t frame_buf[512];
    uint8_t reply_buf[256];
    kira_binder_txn_t txn;
    kira_binder_txn_t decoded;
    kira_binder_parcel_t reply;

    kira_binder_txn_init(&txn, KIRA_BINDER_SM_HANDLE, KIRA_BINDER_SM_ADD_SERVICE_TXN,
                         0U, 1000U, 4242, req_buf, sizeof(req_buf));
    assert(kira_binder_parcel_write_interface_token(&txn.payload, KIRA_BINDER_SM_INTERFACE_NAME) == KIRA_BINDER_OK);
    assert(kira_binder_parcel_write_string16(&txn.payload, "window") == KIRA_BINDER_OK);
    assert(kira_binder_parcel_write_i32(&txn.payload, 104) == KIRA_BINDER_OK);

    size_t frame_len = 0U;
    assert(kira_binder_txn_encode(&txn, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_BINDER_OK);
    assert(kira_binder_txn_decode(frame_buf, frame_len, &decoded) == KIRA_BINDER_OK);
    assert(decoded.target_handle == KIRA_BINDER_SM_HANDLE);
    assert(decoded.sender_uid == 1000U && decoded.sender_pid == 4242);

    kira_binder_parcel_init(&reply, reply_buf, sizeof(reply_buf));
    assert(kira_binder_sm_route(&sm, &decoded, &reply) == KIRA_BINDER_OK);
    assert(kira_binder_sm_get(&sm, "window", &h) == KIRA_BINDER_OK && h == 104U);

    /* Route GET_SERVICE over Binder transaction */
    kira_binder_txn_init(&txn, KIRA_BINDER_SM_HANDLE, KIRA_BINDER_SM_GET_SERVICE_TXN,
                         0U, 10001U, 5001, req_buf, sizeof(req_buf));
    assert(kira_binder_parcel_write_interface_token(&txn.payload, KIRA_BINDER_SM_INTERFACE_NAME) == KIRA_BINDER_OK);
    assert(kira_binder_parcel_write_string16(&txn.payload, "SurfaceFlinger") == KIRA_BINDER_OK);
    kira_binder_parcel_reset(&reply);
    assert(kira_binder_sm_route(&sm, &txn, &reply) == KIRA_BINDER_OK);
    kira_binder_parcel_rewind(&reply);
    int32_t resolved_handle = 0;
    assert(kira_binder_parcel_read_i32(&reply, &resolved_handle) == KIRA_BINDER_OK);
    assert(resolved_handle == 102);

    /* Bind handler to SurfaceFlinger and test sync + TF_ONE_WAY dispatch */
    mock_sf_state_t sf_state;
    memset(&sf_state, 0, sizeof(sf_state));
    assert(kira_binder_sm_bind_handler(&sm, 102U, mock_surfaceflinger_handler, &sf_state) == KIRA_BINDER_OK);

    /* Synchronous transaction */
    kira_binder_txn_init(&txn, 102U, KIRA_BINDER_FIRST_CALL_TRANSACTION,
                         0U, 10042U, 7777, req_buf, sizeof(req_buf));
    assert(kira_binder_parcel_write_i32(&txn.payload, 21) == KIRA_BINDER_OK);
    kira_binder_parcel_reset(&reply);
    assert(kira_binder_sm_route(&sm, &txn, &reply) == KIRA_BINDER_OK);
    kira_binder_parcel_rewind(&reply);
    int32_t doubled = 0;
    assert(kira_binder_parcel_read_i32(&reply, &doubled) == KIRA_BINDER_OK);
    assert(doubled == 42);
    assert(sf_state.calls == 1 && sf_state.one_way_calls == 0);
    assert(sf_state.last_uid == 10042U && sf_state.last_pid == 7777);

    /* Asynchronous TF_ONE_WAY transaction */
    kira_binder_txn_init(&txn, 102U, KIRA_BINDER_FIRST_CALL_TRANSACTION + 1U,
                         KIRA_BINDER_TF_ONE_WAY, 10042U, 7778, req_buf, sizeof(req_buf));
    assert(kira_binder_parcel_write_i32(&txn.payload, 99) == KIRA_BINDER_OK);
    assert(kira_binder_sm_route(&sm, &txn, &reply) == KIRA_BINDER_OK);
    assert(sf_state.calls == 2 && sf_state.one_way_calls == 1 && sf_state.last_arg == 99);

    /* Corrupt transaction frame rejection */
    frame_buf[0] ^= 0xFFU;
    assert(kira_binder_txn_decode(frame_buf, frame_len, &decoded) == KIRA_BINDER_ERR_MALFORMED);
    assert(kira_binder_txn_decode(frame_buf, 8U, &decoded) == KIRA_BINDER_ERR_BOUNDS);
}

static void test_adversarial_utf8_utf16_and_txn_bounds(void) {
    /* 1. Truncated 2-byte, 3-byte, and 4-byte UTF-8 sequences must not OOB read past NUL */
    uint8_t buf[128];
    kira_binder_parcel_t p;
    kira_binder_parcel_init(&p, buf, sizeof(buf));

    const char *truncated_utf8[] = {
        "\xC2",             /* truncated 2-byte */
        "\xE2",             /* truncated 3-byte (1 of 3) */
        "\xE2\x9C",        /* truncated 3-byte (2 of 3) */
        "\xF0",             /* truncated 4-byte (1 of 4) */
        "\xF0\x9F",        /* truncated 4-byte (2 of 4) */
        "\xF0\x9F\x9A",   /* truncated 4-byte (3 of 4) */
        "abc\xE2",          /* trailing truncated 3-byte */
        "abc\xF0\x9F"      /* trailing truncated 4-byte */
    };
    for (size_t i = 0U; i < sizeof(truncated_utf8) / sizeof(truncated_utf8[0]); ++i) {
        size_t pos_before = kira_binder_parcel_pos(&p);
        size_t sz_before = kira_binder_parcel_size(&p);
        assert(kira_binder_parcel_write_string16(&p, truncated_utf8[i]) == KIRA_BINDER_ERR_MALFORMED);
        assert(kira_binder_parcel_pos(&p) == pos_before);
        assert(kira_binder_parcel_size(&p) == sz_before);
    }

    /* 2. Embedded UTF-16LE 0x0000 before declared terminator (NUL smuggling) */
    uint8_t nul_smuggle[12] = {
        3U, 0U, 0U, 0U,   /* declared length = 3 UTF-16 units */
        'A', 0U,          /* u[0] = 'A' */
        0U, 0U,           /* u[1] = embedded NUL (0x0000) */
        'B', 0U,          /* u[2] = 'B' */
        0U, 0U            /* declared terminator = 0x0000 */
    };
    kira_binder_parcel_t ro;
    kira_binder_parcel_init_ro(&ro, nul_smuggle, sizeof(nul_smuggle));
    char out[32];
    size_t out_len = 99U;
    assert(kira_binder_parcel_read_string16(&ro, out, sizeof(out), &out_len) == KIRA_BINDER_ERR_MALFORMED);
    assert(kira_binder_parcel_pos(&ro) == 0U);

    uint8_t leading_nul[12] = {
        2U, 0U, 0U, 0U,   /* declared length = 2 UTF-16 units */
        0U, 0U,           /* u[0] = embedded NUL */
        'X', 0U,          /* u[1] = 'X' */
        0U, 0U,           /* declared terminator */
        0U, 0U            /* 2-byte padding */
    };
    kira_binder_parcel_init_ro(&ro, leading_nul, sizeof(leading_nul));
    assert(kira_binder_parcel_read_string16(&ro, out, sizeof(out), &out_len) == KIRA_BINDER_ERR_MALFORMED);
    assert(kira_binder_parcel_pos(&ro) == 0U);

    /* 3. txn_decode must reject data_size > KIRA_BINDER_MAX_BYTES_LEN as MALFORMED */
    uint8_t oversized_hdr[KIRA_BINDER_TXN_HEADER_SIZE];
    memset(oversized_hdr, 0, sizeof(oversized_hdr));
    /* Magic "KBTX" = 0x4B425458 in little-endian */
    oversized_hdr[0] = 0x58U;
    oversized_hdr[1] = 0x54U;
    oversized_hdr[2] = 0x42U;
    oversized_hdr[3] = 0x4BU;
    /* data_size = KIRA_BINDER_MAX_BYTES_LEN + 4 (4-byte aligned, > 16 MiB) */
    uint32_t bad_sz = KIRA_BINDER_MAX_BYTES_LEN + 4U;
    oversized_hdr[24] = (uint8_t)(bad_sz & 0xFFU);
    oversized_hdr[25] = (uint8_t)((bad_sz >> 8) & 0xFFU);
    oversized_hdr[26] = (uint8_t)((bad_sz >> 16) & 0xFFU);
    oversized_hdr[27] = (uint8_t)((bad_sz >> 24) & 0xFFU);
    kira_binder_txn_t decoded;
    assert(kira_binder_txn_decode(oversized_hdr, sizeof(oversized_hdr), &decoded) == KIRA_BINDER_ERR_MALFORMED);
}

int main(void) {
    test_parcel_primitives_and_alignment();
    test_parcel_string16_utf16le_and_padding();
    test_parcel_bytes_and_bounds();
    test_txn_framing_and_service_manager_router();
    test_adversarial_utf8_utf16_and_txn_bounds();
    printf("PASS: test_binder (parcel codec, utf16le, bounds, txn framing, service manager router, adversarial hardening)\n");
    return 0;
}
