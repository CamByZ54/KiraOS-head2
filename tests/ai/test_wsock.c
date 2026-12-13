#include "kira_wsock.h"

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
                __FILE__, __LINE__, _e, kira_wsock_strerror(_e),              \
                _a, kira_wsock_strerror(_a));                                 \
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
 * 1. RFC 6455 Section 1.3 Sec-WebSocket-Accept Official Test Vector
 * ------------------------------------------------------------------------- */
static void test_rfc6455_accept_vector(void) {
    char accept[KIRA_WSOCK_ACCEPT_BUF_SIZE];
    int rc = kira_wsock_compute_accept("dGhlIHNhbXBsZSBub25jZQ==",
                                       accept, sizeof(accept));
    ASSERT_EQ_INT(KIRA_WSOCK_OK, rc);
    ASSERT_EQ_STR("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept);

    /* Buffer too small */
    char tiny[16];
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_BUF_TOO_SMALL,
                  kira_wsock_compute_accept("dGhlIHNhbXBsZSBub25jZQ==",
                                            tiny, sizeof(tiny)));

    /* Empty / NULL key */
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_BAD_KEY,
                  kira_wsock_compute_accept("", accept, sizeof(accept)));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_compute_accept(NULL, accept, sizeof(accept)));
}

/* -------------------------------------------------------------------------
 * 2. Opening Handshake Request/Response Round-Trip & Error Cases
 * ------------------------------------------------------------------------- */
static void test_handshake_roundtrip(void) {
    const char *key = "dGhlIHNhbXBsZSBub25jZQ==";
    char req_buf[512];
    size_t req_len = 0;

    int rc = kira_wsock_build_handshake_req("kiraos.local:8080", "/ipc/stream",
                                            key, "kira.v1",
                                            req_buf, sizeof(req_buf), &req_len);
    ASSERT_EQ_INT(KIRA_WSOCK_OK, rc);
    ASSERT_TRUE(req_len > 0);

    kira_wsock_handshake_req_t parsed_req;
    rc = kira_wsock_parse_handshake_req(req_buf, req_len, &parsed_req);
    ASSERT_EQ_INT(KIRA_WSOCK_OK, rc);
    ASSERT_EQ_STR("/ipc/stream", parsed_req.uri);
    ASSERT_EQ_STR("kiraos.local:8080", parsed_req.host);
    ASSERT_EQ_STR(key, parsed_req.key);
    ASSERT_EQ_STR("kira.v1", parsed_req.protocol);
    ASSERT_EQ_INT(13, parsed_req.version);
    ASSERT_TRUE(parsed_req.has_upgrade_ws);
    ASSERT_TRUE(parsed_req.has_conn_upgrade);

    /* Server response */
    char resp_buf[512];
    size_t resp_len = 0;
    rc = kira_wsock_build_handshake_resp(parsed_req.key, "kira.v1",
                                         resp_buf, sizeof(resp_buf), &resp_len);
    ASSERT_EQ_INT(KIRA_WSOCK_OK, rc);
    ASSERT_TRUE(strstr(resp_buf, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != NULL);

    /* Client verifies server response */
    kira_wsock_handshake_resp_t parsed_resp;
    rc = kira_wsock_verify_handshake_resp(resp_buf, resp_len, key, &parsed_resp);
    ASSERT_EQ_INT(KIRA_WSOCK_OK, rc);
    ASSERT_EQ_INT(101, parsed_resp.status_code);
    ASSERT_EQ_STR("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", parsed_resp.accept);
    ASSERT_EQ_STR("kira.v1", parsed_resp.protocol);

    /* Multi-token Connection header (e.g. "keep-alive, Upgrade") and mixed case */
    const char *mixed_req =
        "GET /chat HTTP/1.1\r\n"
        "host: example.com\r\n"
        "upgrade: WebSocket\r\n"
        "connection: keep-alive, Upgrade\r\n"
        "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "sec-websocket-version: 13\r\n\r\n";
    rc = kira_wsock_parse_handshake_req(mixed_req, strlen(mixed_req), &parsed_req);
    ASSERT_EQ_INT(KIRA_WSOCK_OK, rc);
    ASSERT_EQ_STR("/chat", parsed_req.uri);

    /* Wrong key verification must fail */
    rc = kira_wsock_verify_handshake_resp(resp_buf, resp_len,
                                          "AAAAAAAAAAAAAAAAAAAAAA==",
                                          &parsed_resp);
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_BAD_KEY, rc);

    /* Incomplete handshake */
    rc = kira_wsock_parse_handshake_req("GET / HTTP/1.1\r\nHost: a\r\n", 25U,
                                        &parsed_req);
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_INCOMPLETE, rc);

    /* Unsupported version */
    const char *bad_ver =
        "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: abc\r\n"
        "Sec-WebSocket-Version: 8\r\n\r\n";
    rc = kira_wsock_parse_handshake_req(bad_ver, strlen(bad_ver), &parsed_req);
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE, rc);
}

/* -------------------------------------------------------------------------
 * 3. RFC 6455 Section 5.7 Wire-Level Examples (Unmasked & Masked TEXT)
 * ------------------------------------------------------------------------- */
static void test_rfc6455_section57_vectors(void) {
    /* RFC 6455 5.7: Single-frame unmasked text message "Hello" */
    const uint8_t rfc_unmasked[] = { 0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f };
    kira_wsock_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.fin = true;
    frame.opcode = KIRA_WSOCK_OP_TEXT;
    frame.masked = false;
    frame.payload_len = 5U;
    frame.payload = (const uint8_t *)"Hello";

    uint8_t wire[32];
    size_t wire_len = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&frame, wire, sizeof(wire), &wire_len));
    ASSERT_EQ_U64(sizeof(rfc_unmasked), wire_len);
    ASSERT_TRUE(memcmp(wire, rfc_unmasked, sizeof(rfc_unmasked)) == 0);

    /* RFC 6455 5.7: Single-frame masked text message "Hello" with key 37 fa 21 3d */
    const uint8_t rfc_masked[] = {
        0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
    };
    frame.masked = true;
    frame.mask_key[0] = 0x37;
    frame.mask_key[1] = 0xfa;
    frame.mask_key[2] = 0x21;
    frame.mask_key[3] = 0x3d;

    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&frame, wire, sizeof(wire), &wire_len));
    ASSERT_EQ_U64(sizeof(rfc_masked), wire_len);
    ASSERT_TRUE(memcmp(wire, rfc_masked, sizeof(rfc_masked)) == 0);

    /* Decode masked RFC vector into output buffer */
    kira_wsock_frame_t dec;
    uint8_t out_payload[16];
    size_t consumed = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(rfc_masked, sizeof(rfc_masked),
                                          &dec, out_payload, sizeof(out_payload),
                                          &consumed));
    ASSERT_EQ_U64(sizeof(rfc_masked), consumed);
    ASSERT_TRUE(dec.fin);
    ASSERT_TRUE(dec.masked);
    ASSERT_EQ_INT(KIRA_WSOCK_OP_TEXT, (int)dec.opcode);
    ASSERT_EQ_U64(5U, dec.payload_len);
    ASSERT_TRUE(memcmp(dec.payload, "Hello", 5U) == 0);

    /* Decode in-place (zero-copy) */
    uint8_t mutable_wire[sizeof(rfc_masked)];
    memcpy(mutable_wire, rfc_masked, sizeof(rfc_masked));
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame_inplace(mutable_wire, sizeof(mutable_wire),
                                                  &dec, &consumed));
    ASSERT_EQ_U64(sizeof(rfc_masked), consumed);
    ASSERT_TRUE(memcmp(dec.payload, "Hello", 5U) == 0);
}

/* -------------------------------------------------------------------------
 * 4. Extended 16-bit (256 bytes, 65535 bytes) & 64-bit (65536+ bytes) BINARY
 * ------------------------------------------------------------------------- */
static void test_extended_lengths_binary(void) {
    /* 16-bit extended length: 256-byte unmasked & masked BINARY */
    uint8_t src256[256];
    for (size_t i = 0; i < sizeof(src256); i++) {
        src256[i] = (uint8_t)(i ^ 0xA5U);
    }

    kira_wsock_frame_t f;
    memset(&f, 0, sizeof(f));
    f.fin = true;
    f.opcode = KIRA_WSOCK_OP_BINARY;
    f.masked = true;
    f.mask_key[0] = 0xDE;
    f.mask_key[1] = 0xAD;
    f.mask_key[2] = 0xBE;
    f.mask_key[3] = 0xEF;
    f.payload_len = sizeof(src256);
    f.payload = src256;

    uint8_t wire256[256 + 16];
    size_t wire_len = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&f, wire256, sizeof(wire256), &wire_len));
    ASSERT_EQ_U64(2U + 2U + 4U + 256U, wire_len);
    ASSERT_EQ_INT(0x82, wire256[0]);
    ASSERT_EQ_INT(0x80 | 126, wire256[1]);
    ASSERT_EQ_INT(0x01, wire256[2]);
    ASSERT_EQ_INT(0x00, wire256[3]);

    kira_wsock_frame_t dec;
    uint8_t out256[256];
    size_t consumed = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire256, wire_len, &dec,
                                          out256, sizeof(out256), &consumed));
    ASSERT_EQ_U64(wire_len, consumed);
    ASSERT_EQ_INT(KIRA_WSOCK_OP_BINARY, (int)dec.opcode);
    ASSERT_EQ_U64(256U, dec.payload_len);
    ASSERT_TRUE(memcmp(out256, src256, sizeof(src256)) == 0);

    /* 64-bit extended length: 65536-byte unmasked & masked BINARY */
    const size_t len64k = 65536U;
    uint8_t *src64k  = (uint8_t *)malloc(len64k);
    uint8_t *wire64k = (uint8_t *)malloc(len64k + 16U);
    uint8_t *out64k  = (uint8_t *)malloc(len64k);
    ASSERT_TRUE(src64k != NULL && wire64k != NULL && out64k != NULL);

    for (size_t i = 0; i < len64k; i++) {
        src64k[i] = (uint8_t)((i * 31U + 7U) & 0xFFU);
    }

    /* Unmasked 64-bit length */
    memset(&f, 0, sizeof(f));
    f.fin = true;
    f.opcode = KIRA_WSOCK_OP_BINARY;
    f.masked = false;
    f.payload_len = len64k;
    f.payload = src64k;

    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&f, wire64k, len64k + 16U, &wire_len));
    ASSERT_EQ_U64(2U + 8U + len64k, wire_len);
    ASSERT_EQ_INT(0x82, wire64k[0]);
    ASSERT_EQ_INT(127, wire64k[1]);
    ASSERT_EQ_INT(0x01, wire64k[7]);
    ASSERT_EQ_INT(0x00, wire64k[8]);
    ASSERT_EQ_INT(0x00, wire64k[9]);

    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire64k, wire_len, &dec,
                                          out64k, len64k, &consumed));
    ASSERT_EQ_U64(wire_len, consumed);
    ASSERT_EQ_U64(len64k, dec.payload_len);
    ASSERT_TRUE(!dec.masked);
    ASSERT_TRUE(memcmp(out64k, src64k, len64k) == 0);

    /* Masked 64-bit length */
    f.masked = true;
    f.mask_key[0] = 0x11;
    f.mask_key[1] = 0x22;
    f.mask_key[2] = 0x33;
    f.mask_key[3] = 0x44;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&f, wire64k, len64k + 16U, &wire_len));
    ASSERT_EQ_U64(2U + 8U + 4U + len64k, wire_len);
    ASSERT_EQ_INT(0x80 | 127, wire64k[1]);

    memset(out64k, 0, len64k);
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire64k, wire_len, &dec,
                                          out64k, len64k, &consumed));
    ASSERT_EQ_U64(wire_len, consumed);
    ASSERT_TRUE(dec.masked);
    ASSERT_TRUE(memcmp(out64k, src64k, len64k) == 0);

    /* Header-only decode for huge 64-bit length (e.g. 5 GiB) */
    const uint8_t huge_hdr[14] = {
        0x82, 0xFF,
        0x00, 0x00, 0x00, 0x01, 0x40, 0x00, 0x00, 0x00, /* 0x140000000 = 5 GiB */
        0xAA, 0xBB, 0xCC, 0xDD
    };
    size_t hdr_len = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_header(huge_hdr, sizeof(huge_hdr),
                                           &dec, &hdr_len));
    ASSERT_EQ_U64(14U, hdr_len);
    ASSERT_EQ_U64(0x140000000ULL, dec.payload_len);
    ASSERT_TRUE(dec.masked);

    free(src64k);
    free(wire64k);
    free(out64k);
}

/* -------------------------------------------------------------------------
 * 5. Control Frames: PING, PONG, CLOSE & Fragmented Data Frames
 * ------------------------------------------------------------------------- */
static void test_control_and_fragmented_frames(void) {
    /* PING -> PONG echo */
    const uint8_t ping_msg[] = "kira-heartbeat";
    kira_wsock_frame_t ping;
    memset(&ping, 0, sizeof(ping));
    ping.fin = true;
    ping.opcode = KIRA_WSOCK_OP_PING;
    ping.masked = true;
    ping.mask_key[0] = 0x01;
    ping.mask_key[1] = 0x02;
    ping.mask_key[2] = 0x03;
    ping.mask_key[3] = 0x04;
    ping.payload_len = sizeof(ping_msg) - 1U;
    ping.payload = ping_msg;

    uint8_t wire[256];
    size_t wire_len = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&ping, wire, sizeof(wire), &wire_len));

    kira_wsock_frame_t dec_ping;
    uint8_t ping_out[64];
    size_t consumed = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire, wire_len, &dec_ping,
                                          ping_out, sizeof(ping_out), &consumed));
    ASSERT_EQ_INT(KIRA_WSOCK_OP_PING, (int)dec_ping.opcode);
    ASSERT_EQ_U64(sizeof(ping_msg) - 1U, dec_ping.payload_len);
    ASSERT_TRUE(memcmp(dec_ping.payload, ping_msg, sizeof(ping_msg) - 1U) == 0);

    /* Build unmasked server PONG for decoded PING */
    uint8_t pong_wire[256];
    size_t pong_len = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_pong_for_ping(&dec_ping, false, NULL,
                                                  pong_wire, sizeof(pong_wire),
                                                  &pong_len));
    kira_wsock_frame_t dec_pong;
    uint8_t pong_out[64];
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(pong_wire, pong_len, &dec_pong,
                                          pong_out, sizeof(pong_out), &consumed));
    ASSERT_EQ_INT(KIRA_WSOCK_OP_PONG, (int)dec_pong.opcode);
    ASSERT_TRUE(!dec_pong.masked);
    ASSERT_EQ_U64(dec_ping.payload_len, dec_pong.payload_len);
    ASSERT_TRUE(memcmp(dec_pong.payload, ping_msg, sizeof(ping_msg) - 1U) == 0);

    /* CLOSE frame with status code + UTF-8 reason */
    const uint8_t cmask[4] = { 0x9A, 0xBC, 0xDE, 0xF0 };
    uint8_t close_wire[256];
    size_t close_len = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_close(KIRA_WSOCK_CLOSE_NORMAL,
                                          "graceful shutdown",
                                          true, cmask,
                                          close_wire, sizeof(close_wire),
                                          &close_len));

    kira_wsock_frame_t dec_close;
    uint8_t close_payload[125];
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(close_wire, close_len, &dec_close,
                                          close_payload, sizeof(close_payload),
                                          &consumed));
    ASSERT_EQ_INT(KIRA_WSOCK_OP_CLOSE, (int)dec_close.opcode);
    ASSERT_TRUE(dec_close.fin);

    uint16_t code = 0;
    char reason[128];
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_parse_close_payload(dec_close.payload,
                                                 (size_t)dec_close.payload_len,
                                                 &code, reason, sizeof(reason)));
    ASSERT_EQ_INT(KIRA_WSOCK_CLOSE_NORMAL, (int)code);
    ASSERT_EQ_STR("graceful shutdown", reason);

    /* Empty CLOSE payload -> 1005 (NO_STATUS) */
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_parse_close_payload(NULL, 0U, &code,
                                                 reason, sizeof(reason)));
    ASSERT_EQ_INT(KIRA_WSOCK_CLOSE_NO_STATUS, (int)code);
    ASSERT_EQ_STR("", reason);

    /* Fragmented TEXT + CONT stream */
    kira_wsock_frame_t f1, f2;
    memset(&f1, 0, sizeof(f1));
    memset(&f2, 0, sizeof(f2));
    f1.fin = false;
    f1.opcode = KIRA_WSOCK_OP_TEXT;
    f1.payload = (const uint8_t *)"Hel";
    f1.payload_len = 3U;

    f2.fin = true;
    f2.opcode = KIRA_WSOCK_OP_CONT;
    f2.payload = (const uint8_t *)"lo!";
    f2.payload_len = 3U;

    size_t l1 = 0, l2 = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&f1, wire, sizeof(wire), &l1));
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&f2, wire + l1, sizeof(wire) - l1, &l2));

    uint8_t combined[16];
    kira_wsock_frame_t d1, d2;
    size_t c1 = 0, c2 = 0;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire, l1 + l2, &d1,
                                          combined, 16U, &c1));
    ASSERT_TRUE(!d1.fin);
    ASSERT_EQ_INT(KIRA_WSOCK_OP_TEXT, (int)d1.opcode);
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire + c1, (l1 + l2) - c1, &d2,
                                          combined + d1.payload_len,
                                          16U - (size_t)d1.payload_len, &c2));
    ASSERT_TRUE(d2.fin);
    ASSERT_EQ_INT(KIRA_WSOCK_OP_CONT, (int)d2.opcode);
    ASSERT_EQ_U64(l1 + l2, c1 + c2);
    ASSERT_TRUE(memcmp(combined, "Hello!", 6U) == 0);
}

/* -------------------------------------------------------------------------
 * 6. Protocol Violations, Non-Canonical Lengths, UTF-8 & Edge Cases
 * ------------------------------------------------------------------------- */
static void test_protocol_validation(void) {
    kira_wsock_frame_t dec;
    size_t hdr_len = 0;

    /* RSV bit set -> protocol error */
    const uint8_t bad_rsv[] = { 0xC1, 0x00 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(bad_rsv, sizeof(bad_rsv), &dec, &hdr_len));

    /* Reserved opcode 0x3 -> protocol error */
    const uint8_t bad_op[] = { 0x83, 0x00 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(bad_op, sizeof(bad_op), &dec, &hdr_len));

    /* Fragmented PING (FIN=0) -> protocol error */
    const uint8_t frag_ping[] = { 0x09, 0x00 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(frag_ping, sizeof(frag_ping), &dec, &hdr_len));

    /* Control frame > 125 bytes (126) -> protocol error */
    const uint8_t big_ping[] = { 0x89, 126, 0x00, 126 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(big_ping, sizeof(big_ping), &dec, &hdr_len));

    /* Non-canonical 16-bit length encoding for 100 bytes -> protocol error */
    const uint8_t noncanon16[] = { 0x82, 126, 0x00, 100 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(noncanon16, sizeof(noncanon16), &dec, &hdr_len));

    /* Non-canonical 64-bit length encoding for 1000 bytes -> protocol error */
    const uint8_t noncanon64[] = { 0x82, 127, 0, 0, 0, 0, 0, 0, 0x03, 0xE8 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(noncanon64, sizeof(noncanon64), &dec, &hdr_len));

    /* 64-bit length with MSB=1 -> protocol error */
    const uint8_t msb_set[] = { 0x82, 127, 0x80, 0, 0, 0, 0, 1, 0, 0 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(msb_set, sizeof(msb_set), &dec, &hdr_len));

    /* Truncated frame -> INCOMPLETE */
    const uint8_t trunc[] = { 0x81, 0x05, 'H', 'e' };
    uint8_t out[16];
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_INCOMPLETE,
                  kira_wsock_decode_frame(trunc, sizeof(trunc), &dec,
                                          out, sizeof(out), NULL));

    /* Reserved close code 1005 / 1006 / 1015 cannot be sent on wire */
    uint8_t close_buf[32];
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_CLOSE_CODE,
                  kira_wsock_encode_close(1005, NULL, false, NULL,
                                          close_buf, sizeof(close_buf), NULL));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_CLOSE_CODE,
                  kira_wsock_encode_close(1006, NULL, false, NULL,
                                          close_buf, sizeof(close_buf), NULL));

    /* 1-byte close payload -> protocol error */
    const uint8_t one_byte[1] = { 0x03 };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_parse_close_payload(one_byte, 1U, NULL, NULL, 0U));

    /* UTF-8 validator */
    const uint8_t valid_utf8[] = { 'O', 'K', ' ', 0xE2, 0x9C, 0x93, 0xF0, 0x9F, 0x9A, 0x80 };
    const uint8_t overlong_utf8[] = { 0xC0, 0xAF };
    const uint8_t surrogate_utf8[] = { 0xED, 0xA0, 0x80 };
    ASSERT_TRUE(kira_wsock_validate_utf8(valid_utf8, sizeof(valid_utf8)));
    ASSERT_TRUE(!kira_wsock_validate_utf8(overlong_utf8, sizeof(overlong_utf8)));
    ASSERT_TRUE(!kira_wsock_validate_utf8(surrogate_utf8, sizeof(surrogate_utf8)));
}


/* -------------------------------------------------------------------------
 * 7. RFC 6455 Adversarial Frame Hardening Regression Suite
 * ------------------------------------------------------------------------- */
static void test_rfc6455_adversarial_frame_hardening(void) {
    kira_wsock_frame_t dec;
    uint8_t payload_out[256];
    uint8_t wire_out[256];
    size_t hdr_len = 0;
    size_t consumed = 0;
    size_t wire_len = 0;

    /* 7a. Fragmented control frames (opcode >= 0x8 && !fin): CLOSE, PING, PONG */
    const uint8_t ctrl_ops[3] = {
        KIRA_WSOCK_OP_CLOSE, KIRA_WSOCK_OP_PING, KIRA_WSOCK_OP_PONG
    };
    for (size_t i = 0; i < 3U; i++) {
        uint8_t frag_ctrl[2] = { ctrl_ops[i], 0x00 }; /* FIN=0 */
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(frag_ctrl, sizeof(frag_ctrl), &dec, &hdr_len));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame(frag_ctrl, sizeof(frag_ctrl), &dec,
                                              payload_out, sizeof(payload_out), &consumed));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_inplace(frag_ctrl, sizeof(frag_ctrl),
                                                      &dec, &consumed));

        /* Truncated 2-byte fragmented control frame with 16-bit ext len must fail
         * immediately with ERR_PROTOCOL (not ERR_INCOMPLETE). */
        uint8_t frag_ctrl_ext[2] = { ctrl_ops[i], 126U };
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(frag_ctrl_ext, sizeof(frag_ctrl_ext),
                                               &dec, &hdr_len));

        /* Encoder must also reject fragmented control frames */
        kira_wsock_frame_t enc;
        memset(&enc, 0, sizeof(enc));
        enc.fin = false;
        enc.opcode = (kira_wsock_opcode_t)ctrl_ops[i];
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_encode_frame(&enc, wire_out, sizeof(wire_out), &wire_len));
    }

    /* 7b. Control frames with payload_len > 125 (RFC 6455 Section 5.5) */
    for (size_t i = 0; i < 3U; i++) {
        /* 2-byte truncated control frame with len7=126 or 127 -> immediate ERR_PROTOCOL */
        const uint8_t ctrl_trunc16[2] = { (uint8_t)(0x80U | ctrl_ops[i]), 126U };
        const uint8_t ctrl_trunc64[2] = { (uint8_t)(0x80U | ctrl_ops[i]), 127U };
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(ctrl_trunc16, sizeof(ctrl_trunc16),
                                               &dec, &hdr_len));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(ctrl_trunc64, sizeof(ctrl_trunc64),
                                               &dec, &hdr_len));

        /* Full 16-bit extended length (126 bytes) on control frame */
        uint8_t ctrl_126[4 + 126];
        memset(ctrl_126, 0x41, sizeof(ctrl_126));
        ctrl_126[0] = (uint8_t)(0x80U | ctrl_ops[i]);
        ctrl_126[1] = 126U;
        ctrl_126[2] = 0x00U;
        ctrl_126[3] = 126U;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame(ctrl_126, sizeof(ctrl_126), &dec,
                                              payload_out, sizeof(payload_out), &consumed));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_inplace(ctrl_126, sizeof(ctrl_126),
                                                      &dec, &consumed));

        /* 64-bit extended length (65536 bytes) on control frame */
        const uint8_t ctrl_64[10] = {
            (uint8_t)(0x80U | ctrl_ops[i]), 127U,
            0, 0, 0, 0, 0, 1, 0, 0
        };
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(ctrl_64, sizeof(ctrl_64), &dec, &hdr_len));

        /* Encoder must reject control frame > 125 bytes */
        uint8_t big_ctrl_payload[126];
        memset(big_ctrl_payload, 'P', sizeof(big_ctrl_payload));
        kira_wsock_frame_t enc;
        memset(&enc, 0, sizeof(enc));
        enc.fin = true;
        enc.opcode = (kira_wsock_opcode_t)ctrl_ops[i];
        enc.payload_len = 126U;
        enc.payload = big_ctrl_payload;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_encode_frame(&enc, wire_out, sizeof(wire_out), &wire_len));
    }

    /* Boundary check: 125-byte PING is valid */
    uint8_t max_ping_payload[125];
    memset(max_ping_payload, 'Z', sizeof(max_ping_payload));
    kira_wsock_frame_t ok_ping;
    memset(&ok_ping, 0, sizeof(ok_ping));
    ok_ping.fin = true;
    ok_ping.opcode = KIRA_WSOCK_OP_PING;
    ok_ping.payload_len = 125U;
    ok_ping.payload = max_ping_payload;
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_encode_frame(&ok_ping, wire_out, sizeof(wire_out), &wire_len));
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_frame(wire_out, wire_len, &dec,
                                          payload_out, sizeof(payload_out), &consumed));
    ASSERT_EQ_U64(125U, dec.payload_len);

    /* 7c. Non-canonical 16-bit extended payload length (< 126: 0, 1, 125) */
    const uint16_t bad16_lens[3] = { 0U, 1U, 125U };
    for (size_t i = 0; i < 3U; i++) {
        uint8_t nc16[4 + 125];
        memset(nc16, 0, sizeof(nc16));
        nc16[0] = 0x82U;
        nc16[1] = 126U;
        nc16[2] = (uint8_t)(bad16_lens[i] >> 8);
        nc16[3] = (uint8_t)(bad16_lens[i] & 0xFFU);
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(nc16, 4U, &dec, &hdr_len));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame(nc16, 4U + bad16_lens[i], &dec,
                                              payload_out, sizeof(payload_out), &consumed));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_inplace(nc16, 4U + bad16_lens[i],
                                                      &dec, &consumed));
    }
    /* Boundary: 16-bit length == 126 is canonical */
    const uint8_t ok16[4] = { 0x82U, 126U, 0x00U, 126U };
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_header(ok16, sizeof(ok16), &dec, &hdr_len));
    ASSERT_EQ_U64(126U, dec.payload_len);

    /* 7d. Non-canonical 64-bit length (< 65536: 0, 126, 65535) & MSB bit 63 set */
    const uint8_t nc64_zero[10]  = { 0x82, 127, 0, 0, 0, 0, 0, 0, 0x00, 0x00 };
    const uint8_t nc64_126[10]   = { 0x82, 127, 0, 0, 0, 0, 0, 0, 0x00, 0x7E };
    const uint8_t nc64_65535[10] = { 0x82, 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
    const uint8_t msb64_min[10]  = { 0x82, 127, 0x80, 0, 0, 0, 0, 0, 0x00, 0x00 };
    const uint8_t msb64_max[10]  = { 0x82, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(nc64_zero, sizeof(nc64_zero), &dec, &hdr_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(nc64_126, sizeof(nc64_126), &dec, &hdr_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(nc64_65535, sizeof(nc64_65535), &dec, &hdr_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(msb64_min, sizeof(msb64_min), &dec, &hdr_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                  kira_wsock_decode_header(msb64_max, sizeof(msb64_max), &dec, &hdr_len));

    /* Boundary: 64-bit length == 65536 is canonical */
    const uint8_t ok64[10] = { 0x82, 127, 0, 0, 0, 0, 0, 1, 0x00, 0x00 };
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_decode_header(ok64, sizeof(ok64), &dec, &hdr_len));
    ASSERT_EQ_U64(65536U, dec.payload_len);

    /* 7e. All reserved opcodes (0x3..0x7, 0xB..0xF) */
    const uint8_t reserved_ops[10] = {
        0x3, 0x4, 0x5, 0x6, 0x7, 0xB, 0xC, 0xD, 0xE, 0xF
    };
    for (size_t i = 0; i < 10U; i++) {
        uint8_t res_fin[2]  = { (uint8_t)(0x80U | reserved_ops[i]), 0x00 };
        uint8_t res_frag[2] = { reserved_ops[i], 0x00 };
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(res_fin, sizeof(res_fin), &dec, &hdr_len));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(res_frag, sizeof(res_frag), &dec, &hdr_len));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame(res_fin, sizeof(res_fin), &dec,
                                              payload_out, sizeof(payload_out), &consumed));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_inplace(res_fin, sizeof(res_fin),
                                                      &dec, &consumed));

        kira_wsock_frame_t enc;
        memset(&enc, 0, sizeof(enc));
        enc.fin = true;
        enc.opcode = (kira_wsock_opcode_t)reserved_ops[i];
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_encode_frame(&enc, wire_out, sizeof(wire_out), &wire_len));
    }
    /* Out-of-range enum value (e.g. 0x101) must not truncate to valid opcode 0x01 */
    {
        kira_wsock_frame_t enc;
        memset(&enc, 0, sizeof(enc));
        enc.fin = true;
        enc.opcode = (kira_wsock_opcode_t)0x101;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_encode_frame(&enc, wire_out, sizeof(wire_out), &wire_len));
    }

    /* 7f. All 7 non-zero RSV1..RSV3 bit combinations */
    for (uint8_t rsv = 1U; rsv <= 7U; rsv++) {
        uint8_t bad_rsv[2] = { (uint8_t)(0x81U | (uint8_t)(rsv << 4)), 0x00 };
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_header(bad_rsv, sizeof(bad_rsv), &dec, &hdr_len));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame(bad_rsv, sizeof(bad_rsv), &dec,
                                              payload_out, sizeof(payload_out), &consumed));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_inplace(bad_rsv, sizeof(bad_rsv),
                                                      &dec, &consumed));

        kira_wsock_frame_t enc;
        memset(&enc, 0, sizeof(enc));
        enc.fin  = true;
        enc.rsv1 = (rsv & 0x4U) != 0;
        enc.rsv2 = (rsv & 0x2U) != 0;
        enc.rsv3 = (rsv & 0x1U) != 0;
        enc.opcode = KIRA_WSOCK_OP_TEXT;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_encode_frame(&enc, wire_out, sizeof(wire_out), &wire_len));
    }
}

/* -------------------------------------------------------------------------
 * 8. RFC-W19-T4-A: CRLF Injection, Handshake Cap/Dupes/Key, Masking Role,
 *    and Fast-Fail 4-EiB Stall Fix
 * ------------------------------------------------------------------------- */
static void test_rfc_w19_t4_a_hardening(void) {
    const char *valid_key = "dGhlIHNhbXBsZSBub25jZQ==";
    char buf[512];
    size_t out_len = 0;

    /* 8a. CRLF / C0 / DEL injection rejection in build_handshake_req() */
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com\r\nX-Injected: 1", "/ws",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com\nX: 1", "/ws",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com\r", "/ws",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil\x01.com", "/ws",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil\x7f.com", "/ws",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws HTTP/1.1\r\nHost: x",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws\x1f",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws\x7f",
                                                 valid_key, NULL, buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws",
                                                 "dGhlIHNhbXBsZSBub25jZQ==\r\nX: 1", NULL,
                                                 buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws",
                                                 valid_key, "chat\r\nX-Injected: 1",
                                                 buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws",
                                                 valid_key, "chat\x0bproto",
                                                 buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_req("evil.com", "/ws",
                                                 valid_key, "chat\x7fproto",
                                                 buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_BAD_KEY,
                  kira_wsock_build_handshake_req("evil.com", "/ws",
                                                 "not-a-valid-24-char-key", NULL,
                                                 buf, sizeof(buf), &out_len));
    /* Valid comma-space subprotocol list must still succeed */
    ASSERT_EQ_INT(KIRA_WSOCK_OK,
                  kira_wsock_build_handshake_req("kiraos.local", "/ws",
                                                 valid_key, "chat, superchat",
                                                 buf, sizeof(buf), &out_len));

    /* 8b. CRLF / C0 / DEL injection rejection in build_handshake_resp() */
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_resp(valid_key, "kira.v1\r\nSet-Cookie: a=1",
                                                  buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_resp(valid_key, "kira.v1\nX: 1",
                                                  buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_resp(valid_key, "kira\x01.v1",
                                                  buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_resp(valid_key, "kira\x7f.v1",
                                                  buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_ARGS,
                  kira_wsock_build_handshake_resp("dGhlIHNhbXBsZSBub25jZQ==\r\n", NULL,
                                                  buf, sizeof(buf), &out_len));
    ASSERT_EQ_INT(KIRA_WSOCK_ERR_BAD_KEY,
                  kira_wsock_build_handshake_resp("short_key", NULL,
                                                  buf, sizeof(buf), &out_len));

    /* 8c. Handshake 8192-byte cap (KIRA_WSOCK_MAX_HANDSHAKE_BYTES) */
    ASSERT_EQ_U64(8192U, KIRA_WSOCK_MAX_HANDSHAKE_BYTES);
    {
        size_t big_sz = KIRA_WSOCK_MAX_HANDSHAKE_BYTES + 256U;
        char *big_req = (char *)malloc(big_sz);
        ASSERT_TRUE(big_req != NULL);

        /* Unterminated >= 8192B request must fail fast with ERR_HANDSHAKE, not ERR_INCOMPLETE */
        memset(big_req, 'A', big_sz);
        memcpy(big_req, "GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ", 32U);
        kira_wsock_handshake_req_t parsed_req;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(big_req, KIRA_WSOCK_MAX_HANDSHAKE_BYTES,
                                                     &parsed_req));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(big_req, big_sz, &parsed_req));

        /* Terminated beyond 8192B must also fail with ERR_HANDSHAKE */
        memcpy(big_req + big_sz - 4U, "\r\n\r\n", 4U);
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(big_req, big_sz, &parsed_req));

        /* Unterminated >= 8192B response must fail fast with ERR_HANDSHAKE */
        memset(big_req, 'B', big_sz);
        memcpy(big_req, "HTTP/1.1 101 Switching Protocols\r\nX-Pad: ", 41U);
        kira_wsock_handshake_resp_t parsed_resp;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_verify_handshake_resp(big_req, KIRA_WSOCK_MAX_HANDSHAKE_BYTES,
                                                       valid_key, &parsed_resp));
        memcpy(big_req + big_sz - 4U, "\r\n\r\n", 4U);
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_verify_handshake_resp(big_req, big_sz,
                                                       valid_key, &parsed_resp));

        free(big_req);
    }

    /* 8d. Embedded NUL & bare LF / DEL rejection in parsed handshakes */
    {
        char nul_req[] =
            "GET /ws HTTP/1.1\r\n"
            "Host: kiraos.local\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "X-Test: a\0b\r\n\r\n";
        kira_wsock_handshake_req_t parsed_req;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(nul_req, sizeof(nul_req) - 1U, &parsed_req));

        const char *bare_lf_req =
            "GET /ws HTTP/1.1\r\n"
            "Host: kiraos.local\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(bare_lf_req, strlen(bare_lf_req), &parsed_req));

        char nul_resp[] =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
            "X-Test: a\0b\r\n\r\n";
        kira_wsock_handshake_resp_t parsed_resp;
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_verify_handshake_resp(nul_resp, sizeof(nul_resp) - 1U,
                                                       valid_key, &parsed_resp));
    }

    /* 8e. Duplicate mandatory headers (Host, Sec-WebSocket-Version, Key, Accept) */
    {
        kira_wsock_handshake_req_t parsed_req;
        const char *dup_host =
            "GET /ws HTTP/1.1\r\n"
            "Host: a.local\r\n"
            "host: b.local\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(dup_host, strlen(dup_host), &parsed_req));

        const char *dup_ver =
            "GET /ws HTTP/1.1\r\n"
            "Host: a.local\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(dup_ver, strlen(dup_ver), &parsed_req));

        const char *dup_key =
            "GET /ws HTTP/1.1\r\n"
            "Host: a.local\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n";
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_parse_handshake_req(dup_key, strlen(dup_key), &parsed_req));

        kira_wsock_handshake_resp_t parsed_resp;
        const char *dup_accept =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_HANDSHAKE,
                      kira_wsock_verify_handshake_resp(dup_accept, strlen(dup_accept),
                                                       valid_key, &parsed_resp));
    }

    /* 8f. Strict 24-char Base64 Sec-WebSocket-Key validation */
    {
        kira_wsock_handshake_req_t parsed_req;
        const char *bad_keys[5] = {
            "short",                       /* < 24 chars */
            "dGhlIHNhbXBsZSBub25jZQ=",     /* 23 chars */
            "dGhlIHNhbXBsZSBub25jZQ===",   /* 25 chars */
            "AAAAAAAAAAAAAAAAAAAAAAAA",    /* missing '==' padding */
            "dGhlIHNhbXBsZSBub25j!Q=="     /* invalid Base64 char '!' */
        };
        for (size_t i = 0; i < 5U; i++) {
            char req[512];
            int n = snprintf(req, sizeof(req),
                             "GET /ws HTTP/1.1\r\n"
                             "Host: a.local\r\n"
                             "Upgrade: websocket\r\n"
                             "Connection: Upgrade\r\n"
                             "Sec-WebSocket-Key: %s\r\n"
                             "Sec-WebSocket-Version: 13\r\n\r\n",
                             bad_keys[i]);
            ASSERT_TRUE(n > 0);
            ASSERT_EQ_INT(KIRA_WSOCK_ERR_BAD_KEY,
                          kira_wsock_parse_handshake_req(req, (size_t)n, &parsed_req));
        }
    }

    /* 8g. kira_wsock_decode_frame_ex(): RFC 6455 §5.1 masking role enforcement */
    {
        const uint8_t masked_hello[] = {
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
        };
        const uint8_t unmasked_hello[] = {
            0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f
        };
        kira_wsock_frame_t dec;
        uint8_t out_payload[64];
        size_t consumed = 0;

        /* Server expects masked client frames (require_masked == true) */
        ASSERT_EQ_INT(KIRA_WSOCK_OK,
                      kira_wsock_decode_frame_ex(masked_hello, sizeof(masked_hello),
                                                 true, sizeof(out_payload),
                                                 &dec, out_payload, sizeof(out_payload),
                                                 &consumed));
        ASSERT_EQ_U64(sizeof(masked_hello), consumed);
        ASSERT_TRUE(dec.masked);
        ASSERT_EQ_U64(5U, dec.payload_len);
        ASSERT_TRUE(memcmp(dec.payload, "Hello", 5U) == 0);

        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_ex(unmasked_hello, sizeof(unmasked_hello),
                                                 true, sizeof(out_payload),
                                                 &dec, out_payload, sizeof(out_payload),
                                                 &consumed));

        /* Client expects unmasked server frames (require_masked == false) */
        ASSERT_EQ_INT(KIRA_WSOCK_OK,
                      kira_wsock_decode_frame_ex(unmasked_hello, sizeof(unmasked_hello),
                                                 false, sizeof(out_payload),
                                                 &dec, out_payload, sizeof(out_payload),
                                                 &consumed));
        ASSERT_EQ_U64(sizeof(unmasked_hello), consumed);
        ASSERT_TRUE(!dec.masked);
        ASSERT_EQ_U64(5U, dec.payload_len);
        ASSERT_TRUE(memcmp(dec.payload, "Hello", 5U) == 0);

        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_ex(masked_hello, sizeof(masked_hello),
                                                 false, sizeof(out_payload),
                                                 &dec, out_payload, sizeof(out_payload),
                                                 &consumed));

        /* Truncated 2-byte prefix with wrong masking bit fails fast with ERR_PROTOCOL */
        const uint8_t trunc_unmasked64[2] = { 0x82, 0x7F };
        const uint8_t trunc_masked64[2]   = { 0x82, 0xFF };
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_ex(trunc_unmasked64, sizeof(trunc_unmasked64),
                                                 true, 1024U, &dec, out_payload,
                                                 sizeof(out_payload), &consumed));
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_PROTOCOL,
                      kira_wsock_decode_frame_ex(trunc_masked64, sizeof(trunc_masked64),
                                                 false, 1024U, &dec, out_payload,
                                                 sizeof(out_payload), &consumed));
    }

    /* 8h. Fast-fail 4-EiB stall fix (payload_len > max_payload || payload_len > payload_cap
     *     MUST return ERR_BUF_TOO_SMALL BEFORE ERR_INCOMPLETE) */
    {
        /* 14-byte masked frame claiming 4 EiB (0x4000000000000000) payload with 0 payload bytes */
        const uint8_t stall_4eib[14] = {
            0x82, 0xFF,
            0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x12, 0x34, 0x56, 0x78
        };
        kira_wsock_frame_t dec;
        uint8_t out_payload[64];
        size_t consumed = 0;

        ASSERT_EQ_INT(KIRA_WSOCK_ERR_BUF_TOO_SMALL,
                      kira_wsock_decode_frame_ex(stall_4eib, sizeof(stall_4eib),
                                                 true, 65536U,
                                                 &dec, out_payload, sizeof(out_payload),
                                                 &consumed));
        /* Legacy decode_frame also fails fast instead of returning ERR_INCOMPLETE */
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_BUF_TOO_SMALL,
                      kira_wsock_decode_frame(stall_4eib, sizeof(stall_4eib),
                                              &dec, out_payload, sizeof(out_payload),
                                              &consumed));

        /* Truncated 16-bit frame (256 bytes declared, only 8-byte header present):
         * payload_len > max_payload (128) while <= payload_cap (512) -> ERR_BUF_TOO_SMALL */
        const uint8_t trunc_256[8] = {
            0x82, 0x80 | 126, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD
        };
        uint8_t big_out[512];
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_BUF_TOO_SMALL,
                      kira_wsock_decode_frame_ex(trunc_256, sizeof(trunc_256),
                                                 true, 128U,
                                                 &dec, big_out, sizeof(big_out),
                                                 &consumed));

        /* payload_len <= max_payload (512) while > payload_cap (64) -> ERR_BUF_TOO_SMALL */
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_BUF_TOO_SMALL,
                      kira_wsock_decode_frame_ex(trunc_256, sizeof(trunc_256),
                                                 true, 512U,
                                                 &dec, out_payload, sizeof(out_payload),
                                                 &consumed));

        /* Within both max_payload and payload_cap, still truncated -> ERR_INCOMPLETE */
        ASSERT_EQ_INT(KIRA_WSOCK_ERR_INCOMPLETE,
                      kira_wsock_decode_frame_ex(trunc_256, sizeof(trunc_256),
                                                 true, 512U,
                                                 &dec, big_out, sizeof(big_out),
                                                 &consumed));

        /* Zero-length payload frame succeeds even when max_payload == 0 and payload_cap == 0 */
        const uint8_t empty_masked[6] = { 0x89, 0x80, 0x01, 0x02, 0x03, 0x04 };
        ASSERT_EQ_INT(KIRA_WSOCK_OK,
                      kira_wsock_decode_frame_ex(empty_masked, sizeof(empty_masked),
                                                 true, 0U,
                                                 &dec, NULL, 0U, &consumed));
        ASSERT_EQ_U64(sizeof(empty_masked), consumed);
        ASSERT_EQ_U64(0U, dec.payload_len);
        ASSERT_TRUE(dec.payload == NULL);
    }
}

int main(void) {
    test_rfc6455_accept_vector();
    test_handshake_roundtrip();
    test_rfc6455_section57_vectors();
    test_extended_lengths_binary();
    test_control_and_fragmented_frames();
    test_protocol_validation();
    test_rfc6455_adversarial_frame_hardening();
    test_rfc_w19_t4_a_hardening();

    printf("test_wsock: %d/%d assertions passed\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
