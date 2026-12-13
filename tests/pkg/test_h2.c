#include "kira_h2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do {                                                \
    g_tests_run++;                                                            \
    if (!(cond)) {                                                            \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_INT(expected, actual) do {                                  \
    int _e = (expected);                                                      \
    int _a = (actual);                                                        \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected %d (%s), got %d (%s)\n",      \
                __FILE__, __LINE__, _e, kira_h2_strerror(_e),                 \
                _a, kira_h2_strerror(_a));                                    \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_U32(expected, actual) do {                                  \
    uint32_t _e = (uint32_t)(expected);                                       \
    uint32_t _a = (uint32_t)(actual);                                         \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected 0x%08X, got 0x%08X\n",        \
                __FILE__, __LINE__, _e, _a);                                  \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_U64(expected, actual) do {                                  \
    uint64_t _e = (uint64_t)(expected);                                       \
    uint64_t _a = (uint64_t)(actual);                                         \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected %llu, got %llu\n",            \
                __FILE__, __LINE__,                                           \
                (unsigned long long)_e, (unsigned long long)_a);              \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_SIZE(expected, actual) do {                                 \
    size_t _e = (size_t)(expected);                                           \
    size_t _a = (size_t)(actual);                                             \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected %zu, got %zu\n",              \
                __FILE__, __LINE__, _e, _a);                                  \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_STR(expected, actual) do {                                  \
    const char *_e = (expected);                                              \
    const char *_a = (actual);                                                \
    g_tests_run++;                                                            \
    if (strcmp(_e, _a) != 0) {                                                \
        fprintf(stderr, "FAIL [%s:%d]: expected \"%s\", got \"%s\"\n",        \
                __FILE__, __LINE__, _e, _a);                                  \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

/* -------------------------------------------------------------------------
 * 1. Connection Preface & Diagnostics
 * ------------------------------------------------------------------------- */
static void test_preface_and_names(void) {
    const uint8_t preface[24] = {
        'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'
    };
    ASSERT_TRUE(kira_h2_check_preface(preface, sizeof(preface)));
    ASSERT_TRUE(!kira_h2_check_preface(preface, 23));
    ASSERT_TRUE(!kira_h2_check_preface(NULL, 24));

    uint8_t bad_preface[24];
    memcpy(bad_preface, preface, 24);
    bad_preface[20] = 'X';
    ASSERT_TRUE(!kira_h2_check_preface(bad_preface, sizeof(bad_preface)));

    ASSERT_EQ_STR("DATA", kira_h2_frame_type_name(KIRA_H2_FRAME_DATA));
    ASSERT_EQ_STR("HEADERS", kira_h2_frame_type_name(KIRA_H2_FRAME_HEADERS));
    ASSERT_EQ_STR("SETTINGS", kira_h2_frame_type_name(KIRA_H2_FRAME_SETTINGS));
    ASSERT_EQ_STR("PING", kira_h2_frame_type_name(KIRA_H2_FRAME_PING));
    ASSERT_EQ_STR("GOAWAY", kira_h2_frame_type_name(KIRA_H2_FRAME_GOAWAY));
    ASSERT_EQ_STR("WINDOW_UPDATE", kira_h2_frame_type_name(KIRA_H2_FRAME_WINDOW_UPDATE));
    ASSERT_EQ_STR("UNKNOWN", kira_h2_frame_type_name(0xFE));

    ASSERT_EQ_STR("SETTINGS_MAX_FRAME_SIZE",
                  kira_h2_setting_name(KIRA_H2_SETTINGS_MAX_FRAME_SIZE));
    ASSERT_EQ_STR("UNKNOWN", kira_h2_setting_name(0x9999));
}

/* -------------------------------------------------------------------------
 * 2. 9-Byte HTTP/2 Frame Header Encode / Decode
 * ------------------------------------------------------------------------- */
static void test_frame_header_codec(void) {
    /* Encode a HEADERS frame with 24-bit length, flags, and 31-bit stream ID */
    kira_h2_frame_header_t in = {
        .length    = 0x123456U,
        .type      = KIRA_H2_FRAME_HEADERS,
        .flags     = KIRA_H2_FLAG_END_STREAM | KIRA_H2_FLAG_END_HEADERS,
        .stream_id = 0x76543211U
    };
    uint8_t wire[KIRA_H2_FRAME_HEADER_SIZE];
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_encode(&in, wire, sizeof(wire)));

    const uint8_t expected[9] = {
        0x12, 0x34, 0x56,       /* 24-bit length */
        0x01,                   /* HEADERS       */
        0x05,                   /* END_STREAM | END_HEADERS */
        0x76, 0x54, 0x32, 0x11  /* R=0, 31-bit stream ID */
    };
    ASSERT_TRUE(memcmp(wire, expected, sizeof(expected)) == 0);

    kira_h2_frame_header_t out;
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_decode(wire, sizeof(wire), &out));
    ASSERT_EQ_U32(in.length, out.length);
    ASSERT_EQ_U32(in.type, out.type);
    ASSERT_EQ_U32(in.flags, out.flags);
    ASSERT_EQ_U32(in.stream_id, out.stream_id);

    /* Reserved bit (R=1) on incoming wire MUST be ignored */
    uint8_t wire_r_set[9] = { 0x00, 0x00, 0x08, 0x06, 0x01, 0x80, 0x00, 0x00, 0x00 };
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_decode(wire_r_set, sizeof(wire_r_set), &out));
    ASSERT_EQ_U32(8U, out.length);
    ASSERT_EQ_U32(KIRA_H2_FRAME_PING, out.type);
    ASSERT_EQ_U32(KIRA_H2_FLAG_ACK, out.flags);
    ASSERT_EQ_U32(0U, out.stream_id);

    /* Round-trip all 6 core frame types with boundary values */
    const kira_h2_frame_header_t frames[] = {
        { 16384U,               KIRA_H2_FRAME_DATA,          KIRA_H2_FLAG_END_STREAM, 1U },
        { 512U,                 KIRA_H2_FRAME_HEADERS,       KIRA_H2_FLAG_END_HEADERS | KIRA_H2_FLAG_PADDED, 3U },
        { 18U,                  KIRA_H2_FRAME_SETTINGS,      KIRA_H2_FLAG_NONE,       0U },
        { 8U,                   KIRA_H2_FRAME_PING,          KIRA_H2_FLAG_ACK,        0U },
        { 20U,                  KIRA_H2_FRAME_GOAWAY,        KIRA_H2_FLAG_NONE,       0U },
        { 4U,                   KIRA_H2_FRAME_WINDOW_UPDATE, KIRA_H2_FLAG_NONE,       KIRA_H2_MAX_STREAM_ID },
        { KIRA_H2_MAX_LENGTH,   KIRA_H2_FRAME_DATA,          KIRA_H2_FLAG_NONE,       KIRA_H2_MAX_STREAM_ID }
    };

    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
        uint8_t buf[9];
        kira_h2_frame_header_t dec;
        ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_encode(&frames[i], buf, sizeof(buf)));
        ASSERT_TRUE((buf[5] & 0x80U) == 0U); /* R bit cleared on send */
        ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_decode(buf, sizeof(buf), &dec));
        ASSERT_EQ_U32(frames[i].length, dec.length);
        ASSERT_EQ_U32(frames[i].type, dec.type);
        ASSERT_EQ_U32(frames[i].flags, dec.flags);
        ASSERT_EQ_U32(frames[i].stream_id, dec.stream_id);
    }

    /* Error cases */
    kira_h2_frame_header_t bad_len = { 0x01000000U, KIRA_H2_FRAME_DATA, 0, 1 };
    kira_h2_frame_header_t bad_sid = { 0, KIRA_H2_FRAME_DATA, 0, 0x80000001U };
    ASSERT_EQ_INT(KIRA_H2_ERR_OUT_OF_RANGE, kira_h2_frame_header_encode(&bad_len, wire, sizeof(wire)));
    ASSERT_EQ_INT(KIRA_H2_ERR_OUT_OF_RANGE, kira_h2_frame_header_encode(&bad_sid, wire, sizeof(wire)));
    ASSERT_EQ_INT(KIRA_H2_ERR_BUF_TOO_SMALL, kira_h2_frame_header_encode(&in, wire, 8));
    ASSERT_EQ_INT(KIRA_H2_ERR_INCOMPLETE, kira_h2_frame_header_decode(wire, 8, &out));
    ASSERT_EQ_INT(KIRA_H2_ERR_ARGS, kira_h2_frame_header_encode(NULL, wire, sizeof(wire)));
    ASSERT_EQ_INT(KIRA_H2_ERR_ARGS, kira_h2_frame_header_decode(wire, sizeof(wire), NULL));
}

/* -------------------------------------------------------------------------
 * 3. Frame Header Validation Rules (RFC 7540 Section 6)
 * ------------------------------------------------------------------------- */
static void test_frame_header_validation(void) {
    kira_h2_frame_header_t h;

    /* DATA on stream 0 -> PROTOCOL_ERROR */
    h = (kira_h2_frame_header_t){ 10, KIRA_H2_FRAME_DATA, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_frame_header_validate(&h, 16384));

    /* DATA exceeding max_frame_size -> FRAME_SIZE_ERROR */
    h = (kira_h2_frame_header_t){ 16385, KIRA_H2_FRAME_DATA, 0, 1 };
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE, kira_h2_frame_header_validate(&h, 16384));

    /* SETTINGS with non-zero stream -> PROTOCOL_ERROR */
    h = (kira_h2_frame_header_t){ 6, KIRA_H2_FRAME_SETTINGS, 0, 1 };
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_frame_header_validate(&h, 16384));

    /* SETTINGS with ACK and non-zero length -> FRAME_SIZE_ERROR */
    h = (kira_h2_frame_header_t){ 6, KIRA_H2_FRAME_SETTINGS, KIRA_H2_FLAG_ACK, 0 };
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE, kira_h2_frame_header_validate(&h, 16384));

    /* SETTINGS with ACK and length 0 -> OK */
    h = (kira_h2_frame_header_t){ 0, KIRA_H2_FRAME_SETTINGS, KIRA_H2_FLAG_ACK, 0 };
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_validate(&h, 16384));

    /* SETTINGS length not multiple of 6 -> FRAME_SIZE_ERROR */
    h = (kira_h2_frame_header_t){ 7, KIRA_H2_FRAME_SETTINGS, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE, kira_h2_frame_header_validate(&h, 16384));

    /* PING length != 8 -> FRAME_SIZE_ERROR; non-zero stream -> PROTOCOL_ERROR */
    h = (kira_h2_frame_header_t){ 7, KIRA_H2_FRAME_PING, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE, kira_h2_frame_header_validate(&h, 16384));
    h = (kira_h2_frame_header_t){ 8, KIRA_H2_FRAME_PING, 0, 5 };
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_frame_header_validate(&h, 16384));
    h = (kira_h2_frame_header_t){ 8, KIRA_H2_FRAME_PING, KIRA_H2_FLAG_ACK, 0 };
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_validate(&h, 16384));

    /* GOAWAY length < 8 -> FRAME_SIZE_ERROR */
    h = (kira_h2_frame_header_t){ 7, KIRA_H2_FRAME_GOAWAY, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE, kira_h2_frame_header_validate(&h, 16384));
    h = (kira_h2_frame_header_t){ 8, KIRA_H2_FRAME_GOAWAY, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_validate(&h, 16384));

    /* WINDOW_UPDATE length != 4 -> FRAME_SIZE_ERROR; valid on stream 0 or >0 */
    h = (kira_h2_frame_header_t){ 5, KIRA_H2_FRAME_WINDOW_UPDATE, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE, kira_h2_frame_header_validate(&h, 16384));
    h = (kira_h2_frame_header_t){ 4, KIRA_H2_FRAME_WINDOW_UPDATE, 0, 0 };
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_validate(&h, 16384));
    h = (kira_h2_frame_header_t){ 4, KIRA_H2_FRAME_WINDOW_UPDATE, 0, 9 };
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_frame_header_validate(&h, 16384));
}

/* -------------------------------------------------------------------------
 * 4. SETTINGS, PING, GOAWAY & WINDOW_UPDATE Payload Codecs
 * ------------------------------------------------------------------------- */
static void test_settings_and_payload_codecs(void) {
    const kira_h2_setting_t in_pairs[] = {
        { KIRA_H2_SETTINGS_HEADER_TABLE_SIZE,      8192U   },
        { KIRA_H2_SETTINGS_ENABLE_PUSH,            0U      },
        { KIRA_H2_SETTINGS_MAX_CONCURRENT_STREAMS, 100U    },
        { KIRA_H2_SETTINGS_INITIAL_WINDOW_SIZE,    131072U },
        { KIRA_H2_SETTINGS_MAX_FRAME_SIZE,         32768U  },
        { KIRA_H2_SETTINGS_MAX_HEADER_LIST_SIZE,   65536U  },
        { 0x00FFU,                                 42U     } /* Unknown extension ID */
    };

    uint8_t payload[64];
    size_t  encoded_len = 0;
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_settings_encode(in_pairs, 7, payload,
                                                      sizeof(payload), &encoded_len));
    ASSERT_EQ_SIZE(42U, encoded_len);

    kira_h2_setting_t parsed[8];
    size_t            parsed_count = 0;
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_settings_parse(payload, encoded_len,
                                                     parsed, 8, &parsed_count));
    ASSERT_EQ_SIZE(7U, parsed_count);

    for (size_t i = 0; i < 7; i++) {
        ASSERT_EQ_U32(in_pairs[i].id, parsed[i].id);
        ASSERT_EQ_U32(in_pairs[i].value, parsed[i].value);
    }

    /* Apply to defaults (unknown ID 0x00FF must be ignored) */
    kira_h2_settings_t st;
    kira_h2_settings_init_defaults(&st);
    ASSERT_EQ_U32(4096U, st.header_table_size);
    ASSERT_EQ_U32(1U, st.enable_push);
    ASSERT_EQ_U32(65535U, st.initial_window_size);
    ASSERT_EQ_U32(16384U, st.max_frame_size);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_settings_apply(&st, parsed, parsed_count));
    ASSERT_EQ_U32(8192U, st.header_table_size);
    ASSERT_EQ_U32(0U, st.enable_push);
    ASSERT_EQ_U32(100U, st.max_concurrent_streams);
    ASSERT_TRUE(st.has_max_concurrent_streams);
    ASSERT_EQ_U32(131072U, st.initial_window_size);
    ASSERT_EQ_U32(32768U, st.max_frame_size);
    ASSERT_EQ_U32(65536U, st.max_header_list_size);
    ASSERT_TRUE(st.has_max_header_list_size);

    /* Invalid SETTINGS values must fail atomically without mutating state */
    const kira_h2_setting_t bad_push[] = {
        { KIRA_H2_SETTINGS_HEADER_TABLE_SIZE, 1024U },
        { KIRA_H2_SETTINGS_ENABLE_PUSH,       2U    }
    };
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_settings_apply(&st, bad_push, 2));
    ASSERT_EQ_U32(8192U, st.header_table_size); /* Unchanged */

    const kira_h2_setting_t bad_win[] = {
        { KIRA_H2_SETTINGS_INITIAL_WINDOW_SIZE, 0x80000000U }
    };
    ASSERT_EQ_INT(KIRA_H2_ERR_FLOW_CONTROL, kira_h2_settings_apply(&st, bad_win, 1));

    const kira_h2_setting_t bad_fsize[] = {
        { KIRA_H2_SETTINGS_MAX_FRAME_SIZE, 16383U }
    };
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_settings_apply(&st, bad_fsize, 1));

    /* Non-multiple of 6 length fails parse */
    ASSERT_EQ_INT(KIRA_H2_ERR_FRAME_SIZE,
                  kira_h2_settings_parse(payload, 5, parsed, 8, &parsed_count));

    /* WINDOW_UPDATE codec */
    uint8_t wu_buf[4];
    uint32_t wu_inc = 0;
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_window_update_encode(65536U, wu_buf, sizeof(wu_buf)));
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_window_update_decode(wu_buf, sizeof(wu_buf), &wu_inc));
    ASSERT_EQ_U32(65536U, wu_inc);
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_window_update_encode(0U, wu_buf, sizeof(wu_buf)));
    uint8_t wu_zero[4] = { 0x80, 0x00, 0x00, 0x00 }; /* R=1, inc=0 */
    ASSERT_EQ_INT(KIRA_H2_ERR_PROTOCOL, kira_h2_window_update_decode(wu_zero, 4, &wu_inc));

    /* GOAWAY codec */
    const uint8_t dbg[] = "shutdown";
    kira_h2_goaway_t ga_in = {
        .last_stream_id = 17U,
        .error_code     = KIRA_H2_ERRCODE_NO_ERROR,
        .debug_data     = dbg,
        .debug_len      = 8U
    };
    uint8_t ga_buf[32];
    size_t  ga_len = 0;
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_goaway_encode(&ga_in, ga_buf, sizeof(ga_buf), &ga_len));
    ASSERT_EQ_SIZE(16U, ga_len);

    kira_h2_goaway_t ga_out;
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_goaway_decode(ga_buf, ga_len, &ga_out));
    ASSERT_EQ_U32(17U, ga_out.last_stream_id);
    ASSERT_EQ_U32(KIRA_H2_ERRCODE_NO_ERROR, ga_out.error_code);
    ASSERT_EQ_SIZE(8U, ga_out.debug_len);
    ASSERT_TRUE(memcmp(ga_out.debug_data, dbg, 8) == 0);

    /* PING codec */
    const uint8_t ping_in[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04 };
    uint8_t ping_wire[8];
    uint8_t ping_out[8];
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_ping_encode(ping_in, ping_wire, sizeof(ping_wire)));
    ASSERT_EQ_INT(KIRA_H2_OK, kira_h2_ping_decode(ping_wire, sizeof(ping_wire), ping_out));
    ASSERT_TRUE(memcmp(ping_in, ping_out, 8) == 0);
}

/* -------------------------------------------------------------------------
 * 5. RFC 7541 HPACK Static Table (Entries 1..61)
 * ------------------------------------------------------------------------- */
static void test_hpack_static_table(void) {
    kira_hpack_header_t h;

    /* Verify out-of-range bounds */
    ASSERT_EQ_INT(KIRA_H2_ERR_OUT_OF_RANGE, kira_hpack_static_get(0, &h));
    ASSERT_EQ_INT(KIRA_H2_ERR_OUT_OF_RANGE, kira_hpack_static_get(62, &h));
    ASSERT_EQ_INT(KIRA_H2_ERR_ARGS, kira_hpack_static_get(1, NULL));

    /* Verify all 61 entries are non-NULL and key RFC 7541 Appendix A spot checks */
    for (size_t idx = 1; idx <= KIRA_HPACK_STATIC_TABLE_SIZE; idx++) {
        ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(idx, &h));
        ASSERT_TRUE(h.name != NULL && h.name[0] != '\0');
        ASSERT_TRUE(h.value != NULL);
    }

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(1, &h));
    ASSERT_EQ_STR(":authority", h.name);
    ASSERT_EQ_STR("", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(2, &h));
    ASSERT_EQ_STR(":method", h.name);
    ASSERT_EQ_STR("GET", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(3, &h));
    ASSERT_EQ_STR(":method", h.name);
    ASSERT_EQ_STR("POST", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(5, &h));
    ASSERT_EQ_STR(":path", h.name);
    ASSERT_EQ_STR("/index.html", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(7, &h));
    ASSERT_EQ_STR(":scheme", h.name);
    ASSERT_EQ_STR("https", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(8, &h));
    ASSERT_EQ_STR(":status", h.name);
    ASSERT_EQ_STR("200", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(14, &h));
    ASSERT_EQ_STR(":status", h.name);
    ASSERT_EQ_STR("500", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(16, &h));
    ASSERT_EQ_STR("accept-encoding", h.name);
    ASSERT_EQ_STR("gzip, deflate", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(31, &h));
    ASSERT_EQ_STR("content-type", h.name);
    ASSERT_EQ_STR("", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(58, &h));
    ASSERT_EQ_STR("user-agent", h.name);
    ASSERT_EQ_STR("", h.value);

    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_static_get(61, &h));
    ASSERT_EQ_STR("www-authenticate", h.name);
    ASSERT_EQ_STR("", h.value);

    /* Reverse lookup: exact match, name-only match, and miss */
    bool exact = false;
    ASSERT_EQ_SIZE(3U, kira_hpack_static_find(":method", "POST", &exact));
    ASSERT_TRUE(exact);

    ASSERT_EQ_SIZE(16U, kira_hpack_static_find("accept-encoding", "gzip, deflate", &exact));
    ASSERT_TRUE(exact);

    ASSERT_EQ_SIZE(2U, kira_hpack_static_find(":method", "DELETE", &exact));
    ASSERT_TRUE(!exact);

    ASSERT_EQ_SIZE(58U, kira_hpack_static_find("user-agent", "KiraOS/1.8.0", &exact));
    ASSERT_TRUE(!exact);

    ASSERT_EQ_SIZE(0U, kira_hpack_static_find("x-kira-custom", "1", &exact));
    ASSERT_TRUE(!exact);
}

/* -------------------------------------------------------------------------
 * 6. RFC 7541 Section 5.1 / Appendix C.1 HPACK Integer Prefix Codec
 * ------------------------------------------------------------------------- */
static void test_hpack_integer_prefix_codec(void) {
    uint8_t  buf[16];
    size_t   len      = 0;
    uint64_t val      = 0;
    size_t   consumed = 0;

    /* RFC 7541 C.1.1: Encoding 10 using a 5-bit prefix -> 0x0A */
    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_int_encode(10, 5, 0x00, buf, sizeof(buf), &len));
    ASSERT_EQ_SIZE(1U, len);
    ASSERT_EQ_U32(0x0AU, buf[0]);
    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_int_decode(buf, len, 5, &val, &consumed));
    ASSERT_EQ_U64(10U, val);
    ASSERT_EQ_SIZE(1U, consumed);

    /* RFC 7541 C.1.2: Encoding 1337 using a 5-bit prefix -> 0x1F, 0x9A, 0x0A */
    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_int_encode(1337, 5, 0xE0, buf, sizeof(buf), &len));
    ASSERT_EQ_SIZE(3U, len);
    ASSERT_EQ_U32(0xFFU, buf[0]); /* upper 3 flag bits (0xE0) | 0x1F */
    ASSERT_EQ_U32(0x9AU, buf[1]);
    ASSERT_EQ_U32(0x0AU, buf[2]);
    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_int_decode(buf, len, 5, &val, &consumed));
    ASSERT_EQ_U64(1337U, val);
    ASSERT_EQ_SIZE(3U, consumed);

    /* RFC 7541 C.1.3: Encoding 42 using an 8-bit prefix -> 0x2A */
    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_int_encode(42, 8, 0x00, buf, sizeof(buf), &len));
    ASSERT_EQ_SIZE(1U, len);
    ASSERT_EQ_U32(0x2AU, buf[0]);
    ASSERT_EQ_INT(KIRA_H2_OK, kira_hpack_int_decode(buf, len, 8, &val, &consumed));
    ASSERT_EQ_U64(42U, val);
    ASSERT_EQ_SIZE(1U, consumed);

    /* Exhaustive round-trip across all prefix widths 1..8 and edge values */
    const uint64_t values[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 15ULL, 30ULL, 31ULL, 32ULL,
        126ULL, 127ULL, 128ULL, 254ULL, 255ULL, 256ULL,
        16384ULL, 1000000ULL, 0xFFFFFFFFULL, UINT64_MAX - 255ULL, UINT64_MAX
    };
    for (uint8_t p = 1; p <= 8; p++) {
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
            uint8_t flags = (uint8_t)(0xA0U);
            ASSERT_EQ_INT(KIRA_H2_OK,
                          kira_hpack_int_encode(values[i], p, flags, buf, sizeof(buf), &len));
            ASSERT_EQ_INT(KIRA_H2_OK,
                          kira_hpack_int_decode(buf, len, p, &val, &consumed));
            ASSERT_EQ_U64(values[i], val);
            ASSERT_EQ_SIZE(len, consumed);
        }
    }

    /* Truncation, invalid prefix, buffer-too-small, and overflow handling */
    const uint8_t truncated[2] = { 0x1F, 0x9A };
    ASSERT_EQ_INT(KIRA_H2_ERR_INCOMPLETE,
                  kira_hpack_int_decode(truncated, sizeof(truncated), 5, &val, &consumed));
    ASSERT_EQ_INT(KIRA_H2_ERR_INVALID_PREFIX,
                  kira_hpack_int_encode(10, 0, 0, buf, sizeof(buf), &len));
    ASSERT_EQ_INT(KIRA_H2_ERR_INVALID_PREFIX,
                  kira_hpack_int_encode(10, 9, 0, buf, sizeof(buf), &len));
    ASSERT_EQ_INT(KIRA_H2_ERR_INVALID_PREFIX,
                  kira_hpack_int_decode(buf, 1, 0, &val, &consumed));
    ASSERT_EQ_INT(KIRA_H2_ERR_BUF_TOO_SMALL,
                  kira_hpack_int_encode(1337, 5, 0, buf, 2, &len));

    /* Overflowing 64-bit integer */
    const uint8_t overflow_seq[12] = {
        0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01
    };
    ASSERT_EQ_INT(KIRA_H2_ERR_OVERFLOW,
                  kira_hpack_int_decode(overflow_seq, sizeof(overflow_seq), 5, &val, &consumed));
}

int main(void) {
    test_preface_and_names();
    test_frame_header_codec();
    test_frame_header_validation();
    test_settings_and_payload_codecs();
    test_hpack_static_table();
    test_hpack_integer_prefix_codec();

    printf("test_h2: %d assertions run, %d failed\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
