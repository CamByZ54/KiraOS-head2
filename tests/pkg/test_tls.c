#include "kira_tls.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_record_framing(void) {
    uint8_t wire[256];
    size_t wire_len = 0U;
    kira_tls_record_t rec;

    /* 1. Handshake record encode & decode */
    const uint8_t hs_payload[] = { 0x01, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF };
    assert(kira_tls_record_encode(
               KIRA_TLS_CONTENT_HANDSHAKE,
               KIRA_TLS_VERSION_1_2,
               hs_payload,
               sizeof(hs_payload),
               wire,
               sizeof(wire),
               &wire_len) == KIRA_TLS_OK);
    assert(wire_len == KIRA_TLS_RECORD_HEADER_SIZE + sizeof(hs_payload));
    assert(wire[0] == 0x16U);
    assert(wire[1] == 0x03U && wire[2] == 0x03U);
    assert(wire[3] == 0x00U && wire[4] == 0x08U);

    assert(kira_tls_record_decode(wire, wire_len, &rec) == KIRA_TLS_OK);
    assert(rec.content_type == KIRA_TLS_CONTENT_HANDSHAKE);
    assert(rec.legacy_record_version == KIRA_TLS_VERSION_1_2);
    assert(rec.length == sizeof(hs_payload));
    assert(rec.record_size == wire_len);
    assert(memcmp(rec.payload, hs_payload, sizeof(hs_payload)) == 0);

    /* 2. Alert record encode & decode */
    kira_tls_alert_t alert;
    size_t consumed = 0U;
    assert(kira_tls_alert_encode_record(
               KIRA_TLS_ALERT_LEVEL_FATAL,
               KIRA_TLS_ALERT_HANDSHAKE_FAILURE,
               wire,
               sizeof(wire),
               &wire_len) == KIRA_TLS_OK);
    assert(wire_len == 7U);
    assert(wire[0] == 0x15U && wire[5] == 0x02U && wire[6] == 40U);

    assert(kira_tls_alert_decode_record(wire, wire_len, &alert, &consumed) == KIRA_TLS_OK);
    assert(consumed == 7U);
    assert(alert.level == KIRA_TLS_ALERT_LEVEL_FATAL);
    assert(alert.description == KIRA_TLS_ALERT_HANDSHAKE_FAILURE);

    /* Reject invalid alert level */
    assert(kira_tls_alert_encode_record(3U, 0U, wire, sizeof(wire), &wire_len) == KIRA_TLS_ERR_INVAL);

    /* 3. ApplicationData record encode & decode (non-empty and empty) */
    const uint8_t app_msg[] = "GET /v1/status HTTP/2\r\n";
    const uint8_t *dec_ptr  = NULL;
    size_t dec_len          = 0U;
    assert(kira_tls_appdata_encode_record(
               app_msg, sizeof(app_msg) - 1U, wire, sizeof(wire), &wire_len) == KIRA_TLS_OK);
    assert(wire[0] == 0x17U);
    assert(kira_tls_appdata_decode_record(
               wire, wire_len, &dec_ptr, &dec_len, &consumed) == KIRA_TLS_OK);
    assert(consumed == wire_len);
    assert(dec_len == sizeof(app_msg) - 1U);
    assert(memcmp(dec_ptr, app_msg, dec_len) == 0);

    /* Empty ApplicationData record is permitted in TLS 1.3 */
    assert(kira_tls_appdata_encode_record(NULL, 0U, wire, sizeof(wire), &wire_len) == KIRA_TLS_OK);
    assert(wire_len == 5U);
    assert(kira_tls_appdata_decode_record(
               wire, wire_len, &dec_ptr, &dec_len, &consumed) == KIRA_TLS_OK);
    assert(dec_len == 0U && consumed == 5U);

    /* 4. Record error handling */
    assert(kira_tls_record_encode(
               KIRA_TLS_CONTENT_HANDSHAKE, KIRA_TLS_VERSION_1_2, NULL, 0U,
               wire, sizeof(wire), &wire_len) == KIRA_TLS_ERR_FORMAT);
    assert(kira_tls_record_encode(
               99U, KIRA_TLS_VERSION_1_2, hs_payload, 4U,
               wire, sizeof(wire), &wire_len) == KIRA_TLS_ERR_INVALID_TYPE);
    assert(kira_tls_record_encode(
               KIRA_TLS_CONTENT_HANDSHAKE, 0x0304U, hs_payload, 4U,
               wire, sizeof(wire), &wire_len) == KIRA_TLS_ERR_UNSUPPORTED_VERSION);
    assert(kira_tls_record_encode(
               KIRA_TLS_CONTENT_HANDSHAKE, KIRA_TLS_VERSION_1_2, hs_payload, 8U,
               wire, 6U, &wire_len) == KIRA_TLS_ERR_BUFFER);

    /* Plaintext record overflow (> 16384) vs Ciphertext record overflow (> 16640) */
    const uint8_t overflow_hs[5] = { 0x16, 0x03, 0x03, 0x40, 0x01 }; /* 16385 */
    assert(kira_tls_record_decode(overflow_hs, sizeof(overflow_hs), &rec) ==
           KIRA_TLS_ERR_RECORD_OVERFLOW);

    const uint8_t overflow_app[5] = { 0x17, 0x03, 0x03, 0x41, 0x01 }; /* 16641 */
    assert(kira_tls_record_decode(overflow_app, sizeof(overflow_app), &rec) ==
           KIRA_TLS_ERR_RECORD_OVERFLOW);

    /* Truncated header & truncated body */
    assert(kira_tls_record_decode(overflow_hs, 4U, &rec) == KIRA_TLS_ERR_TRUNCATED);
    const uint8_t trunc_body[7] = { 0x16, 0x03, 0x03, 0x00, 0x10, 0xAA, 0xBB };
    assert(kira_tls_record_decode(trunc_body, sizeof(trunc_body), &rec) == KIRA_TLS_ERR_TRUNCATED);

    printf("[PASS] RFC 8446 TLS 1.3 record framing (Handshake/Alert/ApplicationData)\n");
}

static void test_client_hello_defaults_and_roundtrip(void) {
    kira_tls_client_hello_cfg_t cfg;
    kira_tls_client_hello_cfg_init(&cfg, "api.kiraos.dev");

    uint8_t record_buf[1024];
    size_t record_len = 0U;
    assert(kira_tls_client_hello_build_record(&cfg, record_buf, sizeof(record_buf), &record_len) ==
           KIRA_TLS_OK);

    /* Verify record header */
    assert(record_len > KIRA_TLS_RECORD_HEADER_SIZE + KIRA_TLS_HANDSHAKE_HDR_SIZE);
    assert(record_buf[0] == KIRA_TLS_CONTENT_HANDSHAKE);
    assert(record_buf[1] == 0x03U && record_buf[2] == 0x03U);
    assert(record_buf[5] == KIRA_TLS_HS_CLIENT_HELLO);

    /* Parse back from record */
    kira_tls_client_hello_t parsed;
    size_t consumed = 0U;
    assert(kira_tls_client_hello_parse_record(record_buf, record_len, &parsed, &consumed) ==
           KIRA_TLS_OK);
    assert(consumed == record_len);
    assert(parsed.legacy_version == KIRA_TLS_VERSION_1_2);
    assert(parsed.legacy_session_id_len == 0U);

    /* Default cipher suites: TLS_AES_256_GCM_SHA384 & TLS_CHACHA20_POLY1305_SHA256 */
    assert(parsed.cipher_suite_count == 2U);
    assert(parsed.cipher_suites[0] == KIRA_TLS_AES_256_GCM_SHA384);
    assert(parsed.cipher_suites[1] == KIRA_TLS_CHACHA20_POLY1305_SHA256);

    /* SNI */
    assert(parsed.has_sni);
    assert(strcmp(parsed.sni_hostname, "api.kiraos.dev") == 0);

    /* ALPN: h2, http/1.1 */
    assert(parsed.has_alpn);
    assert(parsed.alpn_count == 2U);
    assert(strcmp(parsed.alpn_protocols[0], "h2") == 0);
    assert(strcmp(parsed.alpn_protocols[1], "http/1.1") == 0);

    /* supported_versions: 0x0304 */
    assert(parsed.has_supported_versions);
    assert(parsed.supported_version_count == 1U);
    assert(parsed.supported_versions[0] == KIRA_TLS_VERSION_1_3);
    assert(parsed.supports_tls13);

    assert(parsed.extension_count == 3U);

    /* Every-byte truncation check on ClientHello handshake buffer */
    const uint8_t *hs_buf = record_buf + KIRA_TLS_RECORD_HEADER_SIZE;
    size_t hs_len         = record_len - KIRA_TLS_RECORD_HEADER_SIZE;
    for (size_t cut = 0U; cut < hs_len; ++cut) {
        kira_tls_client_hello_t tmp;
        kira_tls_err_t err = kira_tls_client_hello_parse(hs_buf, cut, &tmp);
        assert(err != KIRA_TLS_OK);
    }

    printf("[PASS] ClientHello builder & parser (SNI, ALPN h2/http1.1, supported_versions 0x0304, ciphers)\n");
}

static void test_client_hello_custom_with_key_share(void) {
    kira_tls_client_hello_cfg_t cfg;
    kira_tls_client_hello_cfg_init(&cfg, "telemetry.kiraos.internal");

    cfg.has_random = true;
    for (size_t i = 0U; i < KIRA_TLS_RANDOM_LEN; ++i) {
        cfg.random[i] = (uint8_t)(0x10U + i);
    }
    cfg.legacy_session_id_len = 32U;
    for (size_t i = 0U; i < 32U; ++i) {
        cfg.legacy_session_id[i] = (uint8_t)(0xF0U - i);
    }

    const uint16_t custom_ciphers[] = {
        KIRA_TLS_CHACHA20_POLY1305_SHA256,
        KIRA_TLS_AES_256_GCM_SHA384,
        KIRA_TLS_AES_128_GCM_SHA256
    };
    cfg.cipher_suites      = custom_ciphers;
    cfg.cipher_suite_count = 3U;

    const char *const custom_alpn[] = { "h2" };
    cfg.alpn_protocols = custom_alpn;
    cfg.alpn_count     = 1U;

    const uint16_t versions[] = { KIRA_TLS_VERSION_1_3, KIRA_TLS_VERSION_1_2 };
    cfg.supported_versions      = versions;
    cfg.supported_version_count = 2U;

    uint8_t x25519_pub[32];
    memset(x25519_pub, 0x7AU, sizeof(x25519_pub));
    cfg.key_share_group = KIRA_TLS_GROUP_X25519;
    cfg.key_share_data  = x25519_pub;
    cfg.key_share_len   = (uint16_t)sizeof(x25519_pub);

    uint8_t buf[1024];
    size_t len = 0U;
    assert(kira_tls_client_hello_build(&cfg, buf, sizeof(buf), &len) == KIRA_TLS_OK);

    kira_tls_client_hello_t ch;
    assert(kira_tls_client_hello_parse(buf, len, &ch) == KIRA_TLS_OK);
    assert(memcmp(ch.random, cfg.random, KIRA_TLS_RANDOM_LEN) == 0);
    assert(ch.legacy_session_id_len == 32U);
    assert(memcmp(ch.legacy_session_id, cfg.legacy_session_id, 32U) == 0);
    assert(ch.cipher_suite_count == 3U);
    assert(ch.cipher_suites[0] == KIRA_TLS_CHACHA20_POLY1305_SHA256);
    assert(ch.cipher_suites[2] == KIRA_TLS_AES_128_GCM_SHA256);
    assert(ch.alpn_count == 1U && strcmp(ch.alpn_protocols[0], "h2") == 0);
    assert(ch.supported_version_count == 2U && ch.supports_tls13);
    assert(ch.has_key_share);
    assert(ch.key_share_group == KIRA_TLS_GROUP_X25519);
    assert(ch.key_share_len == 32U);
    assert(memcmp(ch.key_share_data, x25519_pub, 32U) == 0);
    assert(ch.extension_count == 4U);

    printf("[PASS] ClientHello custom session_id, cipher list, and X25519 key_share\n");
}

static void test_server_hello_and_hrr(void) {
    /* 1. Normal TLS 1.3 ServerHello with X25519 key_share */
    kira_tls_server_hello_cfg_t cfg;
    kira_tls_server_hello_cfg_init(&cfg, KIRA_TLS_AES_256_GCM_SHA384);

    cfg.has_random = true;
    memset(cfg.random, 0x3CU, KIRA_TLS_RANDOM_LEN);
    cfg.legacy_session_id_len = 16U;
    memset(cfg.legacy_session_id_echo, 0x99U, 16U);

    uint8_t server_pub[32];
    memset(server_pub, 0x55U, sizeof(server_pub));
    cfg.key_share_group = KIRA_TLS_GROUP_X25519;
    cfg.key_share_data  = server_pub;
    cfg.key_share_len   = (uint16_t)sizeof(server_pub);

    uint8_t rec_buf[512];
    size_t rec_len = 0U;
    assert(kira_tls_server_hello_build_record(&cfg, rec_buf, sizeof(rec_buf), &rec_len) ==
           KIRA_TLS_OK);

    kira_tls_server_hello_t sh;
    size_t consumed = 0U;
    assert(kira_tls_server_hello_parse_record(rec_buf, rec_len, &sh, &consumed) == KIRA_TLS_OK);
    assert(consumed == rec_len);
    assert(sh.legacy_version == KIRA_TLS_VERSION_1_2);
    assert(!sh.is_hello_retry_request);
    assert(memcmp(sh.random, cfg.random, KIRA_TLS_RANDOM_LEN) == 0);
    assert(sh.legacy_session_id_len == 16U);
    assert(sh.cipher_suite == KIRA_TLS_AES_256_GCM_SHA384);
    assert(sh.legacy_compression_method == 0x00U);
    assert(sh.has_supported_versions && sh.selected_version == KIRA_TLS_VERSION_1_3 && sh.is_tls13);
    assert(sh.has_key_share && sh.key_share_group == KIRA_TLS_GROUP_X25519);
    assert(sh.key_share_len == 32U && memcmp(sh.key_share_data, server_pub, 32U) == 0);

    /* Every-byte truncation check on ServerHello */
    const uint8_t *hs_buf = rec_buf + KIRA_TLS_RECORD_HEADER_SIZE;
    size_t hs_len         = rec_len - KIRA_TLS_RECORD_HEADER_SIZE;
    for (size_t cut = 0U; cut < hs_len; ++cut) {
        kira_tls_server_hello_t tmp;
        assert(kira_tls_server_hello_parse(hs_buf, cut, &tmp) != KIRA_TLS_OK);
    }

    /* 2. HelloRetryRequest (RFC 8446 Section 4.1.3 magic random + 2-byte selected_group) */
    kira_tls_server_hello_cfg_t hrr_cfg;
    kira_tls_server_hello_cfg_init(&hrr_cfg, KIRA_TLS_CHACHA20_POLY1305_SHA256);
    hrr_cfg.is_hello_retry_request = true;
    hrr_cfg.key_share_group        = KIRA_TLS_GROUP_SECP256R1;

    uint8_t hrr_buf[256];
    size_t hrr_len = 0U;
    assert(kira_tls_server_hello_build(&hrr_cfg, hrr_buf, sizeof(hrr_buf), &hrr_len) ==
           KIRA_TLS_OK);

    kira_tls_server_hello_t hrr;
    assert(kira_tls_server_hello_parse(hrr_buf, hrr_len, &hrr) == KIRA_TLS_OK);
    assert(hrr.is_hello_retry_request);
    assert(hrr.cipher_suite == KIRA_TLS_CHACHA20_POLY1305_SHA256);
    assert(hrr.is_tls13);
    assert(hrr.has_key_share && hrr.key_share_group == KIRA_TLS_GROUP_SECP256R1);
    assert(hrr.key_share_len == 0U);

    printf("[PASS] ServerHello builder/parser & HelloRetryRequest detection\n");
}

static void test_adversarial_and_bounds_checks(void) {
    /* 1. Duplicate extension in ServerHello must be rejected */
    uint8_t dup_sh[4 + 2 + 32 + 1 + 2 + 1 + 2 + 12];
    size_t p = 0U;
    dup_sh[p++] = KIRA_TLS_HS_SERVER_HELLO;
    dup_sh[p++] = 0x00; dup_sh[p++] = 0x00; dup_sh[p++] = 52U;
    dup_sh[p++] = 0x03; dup_sh[p++] = 0x03; /* legacy_version */
    memset(dup_sh + p, 0x11, 32U); p += 32U;
    dup_sh[p++] = 0x00; /* session_id_len */
    dup_sh[p++] = 0x13; dup_sh[p++] = 0x02; /* AES_256_GCM_SHA384 */
    dup_sh[p++] = 0x00; /* compression */
    dup_sh[p++] = 0x00; dup_sh[p++] = 12U; /* extensions len */
    /* supported_versions #1 */
    dup_sh[p++] = 0x00; dup_sh[p++] = 0x2B; dup_sh[p++] = 0x00; dup_sh[p++] = 0x02;
    dup_sh[p++] = 0x03; dup_sh[p++] = 0x04;
    /* duplicate supported_versions #2 */
    dup_sh[p++] = 0x00; dup_sh[p++] = 0x2B; dup_sh[p++] = 0x00; dup_sh[p++] = 0x02;
    dup_sh[p++] = 0x03; dup_sh[p++] = 0x04;
    assert(p == sizeof(dup_sh));

    kira_tls_server_hello_t sh;
    assert(kira_tls_server_hello_parse(dup_sh, sizeof(dup_sh), &sh) == KIRA_TLS_ERR_DUPLICATE_EXT);

    /* 2. Unknown extension in ServerHello should be skipped cleanly */
    dup_sh[p - 6U] = 0xFE; /* Change 2nd extension type to 0xFE2B (unknown) */
    assert(kira_tls_server_hello_parse(dup_sh, sizeof(dup_sh), &sh) == KIRA_TLS_OK);
    assert(sh.extension_count == 2U);
    assert(sh.extensions[1].type == 0xFE2BU);

    /* 3. Non-zero compression method in ServerHello must be rejected */
    dup_sh[4 + 2 + 32 + 1 + 2] = 0x01;
    assert(kira_tls_server_hello_parse(dup_sh, sizeof(dup_sh), &sh) == KIRA_TLS_ERR_FORMAT);
    dup_sh[4 + 2 + 32 + 1 + 2] = 0x00;

    /* 4. Wrong handshake type (ServerHello passed to ClientHello parser) */
    kira_tls_client_hello_t ch;
    assert(kira_tls_client_hello_parse(dup_sh, sizeof(dup_sh), &ch) == KIRA_TLS_ERR_INVALID_TYPE);

    /* 5. Trailing garbage byte after valid ServerHello must be rejected */
    uint8_t trailing[sizeof(dup_sh) + 1U];
    memcpy(trailing, dup_sh, sizeof(dup_sh));
    trailing[sizeof(dup_sh)] = 0xAA;
    assert(kira_tls_server_hello_parse(trailing, sizeof(trailing), &sh) == KIRA_TLS_ERR_FORMAT);

    /* 6. Invalid SNI rejected by builder */
    kira_tls_client_hello_cfg_t bad_cfg;
    kira_tls_client_hello_cfg_init(&bad_cfg, "bad host name!");
    uint8_t out[512];
    size_t out_len = 0U;
    assert(kira_tls_client_hello_build(&bad_cfg, out, sizeof(out), &out_len) == KIRA_TLS_ERR_INVAL);

    /* 7. Alert record passed to ClientHello record parser must fail with INVALID_TYPE */
    assert(kira_tls_alert_encode_record(
               KIRA_TLS_ALERT_LEVEL_WARNING, KIRA_TLS_ALERT_CLOSE_NOTIFY,
               out, sizeof(out), &out_len) == KIRA_TLS_OK);
    assert(kira_tls_client_hello_parse_record(out, out_len, &ch, NULL) ==
           KIRA_TLS_ERR_INVALID_TYPE);

    /* 8. Diagnostic helpers */
    assert(strcmp(kira_tls_strerror(KIRA_TLS_OK), "ok") == 0);
    assert(strcmp(kira_tls_content_type_name(KIRA_TLS_CONTENT_HANDSHAKE), "handshake") == 0);
    assert(strcmp(kira_tls_cipher_suite_name(KIRA_TLS_AES_256_GCM_SHA384),
                  "TLS_AES_256_GCM_SHA384") == 0);
    assert(strcmp(kira_tls_cipher_suite_name(KIRA_TLS_CHACHA20_POLY1305_SHA256),
                  "TLS_CHACHA20_POLY1305_SHA256") == 0);
    assert(strcmp(kira_tls_version_name(KIRA_TLS_VERSION_1_3), "TLS 1.3") == 0);
    assert(strcmp(kira_tls_alert_name(KIRA_TLS_ALERT_CLOSE_NOTIFY), "close_notify") == 0);

    printf("[PASS] Adversarial malformed-frame, duplicate-extension & bounds checks\n");
}

int main(void) {
    printf("=== KiraOS v%s RFC 8446 TLS 1.3 Framing Engine Tests ===\n", KIRA_TLS_VERSION_STR);
    test_record_framing();
    test_client_hello_defaults_and_roundtrip();
    test_client_hello_custom_with_key_share();
    test_server_hello_and_hrr();
    test_adversarial_and_bounds_checks();
    printf("ALL TLS 1.3 TESTS PASSED!\n");
    return 0;
}
