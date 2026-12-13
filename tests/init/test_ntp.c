#include "kira_ntp.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

/* ------------------------------------------------------------------------- */
/* 1. Epoch Conversion Tests (NTP 1900 <-> Unix 1970)                        */
/* ------------------------------------------------------------------------- */

static void test_epoch_conversion(void) {
    kira_ntp_timestamp_t ts;
    int64_t unix_ms = 0;
    int64_t unix_sec = 0;
    uint32_t subsec_ns = 0;

    /* Unix epoch 1970-01-01T00:00:00.000Z -> NTP 2208988800.0 */
    CHECK(kira_ntp_unix_ms_to_ts(0LL, &ts) == KIRA_NTP_OK,
          "convert Unix epoch 0 ms to NTP");
    CHECK(ts.seconds == 2208988800U && ts.fraction == 0U,
          "Unix epoch maps to 2208988800.0");
    CHECK(kira_ntp_ts_to_unix_ms(ts, &unix_ms) == KIRA_NTP_OK && unix_ms == 0LL,
          "NTP 2208988800.0 maps back to 0 ms");

    /* Half-second precision: 1970-01-01T00:00:00.500Z -> fraction 0x80000000 */
    CHECK(kira_ntp_unix_ms_to_ts(500LL, &ts) == KIRA_NTP_OK,
          "convert +500 ms to NTP");
    CHECK(ts.seconds == 2208988800U && ts.fraction == 0x80000000U,
          "500 ms maps to exact 0x80000000 fraction");
    CHECK(kira_ntp_ts_to_unix_ms(ts, &unix_ms) == KIRA_NTP_OK && unix_ms == 500LL,
          "0x80000000 fraction maps back to 500 ms");

    /* Quarter-second precision: 250 ms -> 0x40000000, 750 ms -> 0xC0000000 */
    CHECK(kira_ntp_unix_ms_to_ts(1250LL, &ts) == KIRA_NTP_OK &&
          ts.seconds == 2208988801U && ts.fraction == 0x40000000U,
          "1250 ms maps to +1s and 0x40000000");
    CHECK(kira_ntp_unix_ms_to_ts(1750LL, &ts) == KIRA_NTP_OK &&
          ts.seconds == 2208988801U && ts.fraction == 0xC0000000U,
          "1750 ms maps to +1s and 0xC0000000");

    /* Modern date: 2026-12-06T00:00:00.123Z -> Unix 1796515200123 ms */
    const int64_t modern_ms = 1796515200123LL;
    CHECK(kira_ntp_unix_ms_to_ts(modern_ms, &ts) == KIRA_NTP_OK,
          "convert 2026-12-06 timestamp to NTP");
    CHECK(ts.seconds == (uint32_t)(1796515200ULL + KIRA_NTP_UNIX_EPOCH_DELTA),
          "2026-12-06 NTP seconds exact");
    CHECK(kira_ntp_ts_to_unix_ms(ts, &unix_ms) == KIRA_NTP_OK &&
          unix_ms == modern_ms,
          "2026-12-06 round-trips to exact millisecond");

    /* Pre-1970 (negative Unix ms): 1900-01-01T00:00:00.000Z -> NTP 0.0 */
    const int64_t ntp_origin_unix_ms = -(int64_t)KIRA_NTP_UNIX_EPOCH_DELTA * 1000LL;
    CHECK(kira_ntp_unix_ms_to_ts(ntp_origin_unix_ms, &ts) == KIRA_NTP_OK &&
          ts.seconds == 0U && ts.fraction == 0U,
          "1900-01-01 maps to NTP 0.0");
    CHECK(kira_ntp_ts_to_unix_ms(ts, &unix_ms) == KIRA_NTP_OK &&
          unix_ms == ntp_origin_unix_ms,
          "NTP 0.0 maps back to -2208988800000 ms");

    /* Negative Unix ms with sub-second remainder: -250 ms -> -1s + 750ms */
    CHECK(kira_ntp_unix_ms_to_ts(-250LL, &ts) == KIRA_NTP_OK &&
          ts.seconds == 2208988799U && ts.fraction == 0xC0000000U,
          "-250 ms maps to 2208988799.75");
    CHECK(kira_ntp_ts_to_unix_ms(ts, &unix_ms) == KIRA_NTP_OK && unix_ms == -250LL,
          "2208988799.75 maps back to -250 ms");

    /* Nanosecond conversion round-trip */
    CHECK(kira_ntp_unix_sec_to_ts(1796515200LL, 500000000U, &ts) == KIRA_NTP_OK &&
          ts.fraction == 0x80000000U,
          "500000000 ns -> 0x80000000");
    CHECK(kira_ntp_ts_to_unix_sec(ts, &unix_sec, &subsec_ns) == KIRA_NTP_OK &&
          unix_sec == 1796515200LL && subsec_ns == 500000000U,
          "nanosecond round-trip exact for half second");

    /* Range and argument validation */
    CHECK(kira_ntp_unix_ms_to_ts(ntp_origin_unix_ms - 1000LL, &ts) == KIRA_NTP_ERR_RANGE,
          "pre-1900 rejected as out of range");
    CHECK(kira_ntp_unix_sec_to_ts(2085978496LL, 0U, &ts) == KIRA_NTP_ERR_RANGE,
          "post-2036 Era 0 overflow rejected");
    CHECK(kira_ntp_unix_sec_to_ts(0LL, 1000000000U, &ts) == KIRA_NTP_ERR_RANGE,
          "subsec_ns >= 1e9 rejected");
    CHECK(kira_ntp_unix_ms_to_ts(0LL, NULL) == KIRA_NTP_ERR_ARGS,
          "NULL out_ts rejected");
    CHECK(kira_ntp_ts_to_unix_ms(ts, NULL) == KIRA_NTP_ERR_ARGS,
          "NULL out_unix_ms rejected");
}

/* ------------------------------------------------------------------------- */
/* 2. 48-Byte SNTP v4 Request Builder & Wire Encoding                        */
/* ------------------------------------------------------------------------- */

static void test_request_builder(void) {
    uint8_t buf[KIRA_NTP_PACKET_SIZE];
    kira_ntp_timestamp_t t1 = { 0xEEDDCCBBU, 0x11223344U };

    /* Invalid args & short buffer */
    CHECK(kira_ntp_build_request(NULL, sizeof(buf), t1) == KIRA_NTP_ERR_ARGS,
          "build_request rejects NULL buffer");
    CHECK(kira_ntp_build_request(buf, 47U, t1) == KIRA_NTP_ERR_BUF_TOO_SMALL,
          "build_request rejects 47-byte buffer");

    /* Valid 48-byte SNTP v4 client request */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(kira_ntp_build_request(buf, sizeof(buf), t1) == KIRA_NTP_OK,
          "build_request succeeds for 48-byte buffer");
    CHECK(buf[0] == 0x23U, "byte 0 is 0x23 (LI=0, VN=4, Mode=3)");

    bool middle_zero = true;
    for (size_t i = 1U; i < 40U; i++) {
        if (buf[i] != 0U) {
            middle_zero = false;
            break;
        }
    }
    CHECK(middle_zero, "bytes 1..39 are zeroed in client request");

    /* Verify big-endian Transmit Timestamp at bytes 40..47 */
    CHECK(buf[40] == 0xEEU && buf[41] == 0xDDU &&
          buf[42] == 0xCCU && buf[43] == 0xBBU,
          "Transmit Timestamp seconds big-endian");
    CHECK(buf[44] == 0x11U && buf[45] == 0x22U &&
          buf[46] == 0x33U && buf[47] == 0x44U,
          "Transmit Timestamp fraction big-endian");

    /* Parse back request and verify fields */
    kira_ntp_packet_t parsed;
    CHECK(kira_ntp_parse_packet(buf, sizeof(buf), &parsed) == KIRA_NTP_OK,
          "parse back client request");
    CHECK(parsed.leap_indicator == KIRA_NTP_LI_NONE &&
          parsed.version == KIRA_NTP_VERSION_4 &&
          parsed.mode == KIRA_NTP_MODE_CLIENT &&
          parsed.stratum == 0U &&
          parsed.transmit_ts.seconds == t1.seconds &&
          parsed.transmit_ts.fraction == t1.fraction,
          "parsed request matches encoded fields");

    /* Convenience Unix-ms request builder */
    kira_ntp_timestamp_t out_t1 = { 0U, 0U };
    CHECK(kira_ntp_build_request_unix_ms(buf, sizeof(buf), 1796515200500LL,
                                         &out_t1) == KIRA_NTP_OK,
          "build_request_unix_ms succeeds");
    CHECK(buf[0] == 0x23U && out_t1.fraction == 0x80000000U,
          "build_request_unix_ms returns matching T1");
}

/* ------------------------------------------------------------------------- */
/* 3. Server Response Parsing, Validation & Error Cases                      */
/* ------------------------------------------------------------------------- */

static void test_response_parsing_and_validation(void) {
    kira_ntp_packet_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.leap_indicator  = KIRA_NTP_LI_NONE;
    srv.version         = KIRA_NTP_VERSION_4;
    srv.mode            = KIRA_NTP_MODE_SERVER;
    srv.stratum         = 1U;
    srv.poll            = 6;
    srv.precision       = -20;
    srv.root_delay      = 0x00000400;  /* 1024 / 65536 s = 15.625 ms -> 16 ms */
    srv.root_dispersion = 0x00000800U; /* 2048 / 65536 s = 31.250 ms -> 31 ms */
    memcpy(srv.ref_id, "GPS\0", 4U);

    kira_ntp_timestamp_t t1, t2, t3;
    CHECK(kira_ntp_unix_ms_to_ts(1796515200000LL, &t1) == KIRA_NTP_OK, "t1");
    CHECK(kira_ntp_unix_ms_to_ts(1796515200040LL, &t2) == KIRA_NTP_OK, "t2");
    CHECK(kira_ntp_unix_ms_to_ts(1796515200042LL, &t3) == KIRA_NTP_OK, "t3");
    srv.ref_ts       = t2;
    srv.originate_ts = t1;
    srv.receive_ts   = t2;
    srv.transmit_ts  = t3;

    uint8_t wire[KIRA_NTP_PACKET_SIZE];
    CHECK(kira_ntp_encode_packet(&srv, wire, sizeof(wire)) == KIRA_NTP_OK,
          "encode server response packet");
    CHECK(wire[0] == 0x24U, "server byte 0 is 0x24 (LI=0, VN=4, Mode=4)");

    kira_ntp_packet_t decoded;
    CHECK(kira_ntp_parse_packet(wire, sizeof(wire), &decoded) == KIRA_NTP_OK,
          "decode server response packet");
    CHECK(decoded.leap_indicator == KIRA_NTP_LI_NONE &&
          decoded.version == KIRA_NTP_VERSION_4 &&
          decoded.mode == KIRA_NTP_MODE_SERVER &&
          decoded.stratum == 1U &&
          decoded.poll == 6 &&
          decoded.precision == -20 &&
          decoded.root_delay == 0x00000400 &&
          decoded.root_dispersion == 0x00000800U,
          "all header fields decoded accurately");
    CHECK(decoded.originate_ts.seconds == t1.seconds &&
          decoded.receive_ts.seconds == t2.seconds &&
          decoded.transmit_ts.seconds == t3.seconds,
          "T1/T2/T3 timestamps decoded accurately");
    CHECK(kira_ntp_validate_response(&decoded, &t1) == KIRA_NTP_OK,
          "valid stratum-1 server response accepted");

    /* Reference ID & root metrics formatting */
    char ref_str[32];
    CHECK(kira_ntp_format_ref_id(&decoded, ref_str, sizeof(ref_str)) == KIRA_NTP_OK &&
          strcmp(ref_str, "GPS") == 0,
          "stratum-1 RefID formatted as GPS");
    CHECK(kira_ntp_root_delay_ms(decoded.root_delay) == 16LL,
          "root_delay 0x0400 converts to 16 ms");
    CHECK(kira_ntp_root_dispersion_ms(decoded.root_dispersion) == 31ULL,
          "root_dispersion 0x0800 converts to 31 ms");

    /* Stratum-2 IPv4 RefID */
    kira_ntp_packet_t s2 = decoded;
    s2.stratum = 2U;
    s2.ref_id[0] = 216U; s2.ref_id[1] = 239U; s2.ref_id[2] = 35U; s2.ref_id[3] = 0U;
    CHECK(kira_ntp_format_ref_id(&s2, ref_str, sizeof(ref_str)) == KIRA_NTP_OK &&
          strcmp(ref_str, "216.239.35.0") == 0,
          "stratum-2 RefID formatted as IPv4");

    /* Kiss-o'-Death (Stratum 0, RefID "RATE") */
    kira_ntp_packet_t kod = decoded;
    kod.stratum = KIRA_NTP_STRATUM_KOD;
    memcpy(kod.ref_id, "RATE", 4U);
    char kod_code[5];
    CHECK(kira_ntp_validate_response(&kod, &t1) == KIRA_NTP_ERR_KOD,
          "stratum 0 detected as Kiss-o'-Death");
    CHECK(kira_ntp_kod_code(&kod, kod_code) == KIRA_NTP_OK &&
          strcmp(kod_code, "RATE") == 0,
          "KoD code extracted as RATE");
    CHECK(kira_ntp_kod_code(&decoded, kod_code) == KIRA_NTP_ERR_BAD_PACKET,
          "kod_code rejects non-KoD packet");

    /* Unsynchronized LI=3 */
    kira_ntp_packet_t bad = decoded;
    bad.leap_indicator = KIRA_NTP_LI_ALARM;
    CHECK(kira_ntp_validate_response(&bad, &t1) == KIRA_NTP_ERR_UNSYNC,
          "LI=3 rejected as UNSYNC");

    /* Unsynchronized Stratum=16 */
    bad = decoded;
    bad.stratum = KIRA_NTP_STRATUM_UNSYNC;
    CHECK(kira_ntp_validate_response(&bad, &t1) == KIRA_NTP_ERR_UNSYNC,
          "stratum 16 rejected as UNSYNC");

    /* Wrong Mode (Client=3 instead of Server=4) */
    bad = decoded;
    bad.mode = KIRA_NTP_MODE_CLIENT;
    CHECK(kira_ntp_validate_response(&bad, &t1) == KIRA_NTP_ERR_BAD_MODE,
          "non-server mode rejected");

    /* Bad Version (0 or 5) */
    bad = decoded;
    bad.version = 0U;
    CHECK(kira_ntp_validate_response(&bad, &t1) == KIRA_NTP_ERR_BAD_VERSION,
          "version 0 rejected");
    bad.version = 5U;
    CHECK(kira_ntp_validate_response(&bad, &t1) == KIRA_NTP_ERR_BAD_VERSION,
          "version 5 rejected");

    /* Zero Transmit Timestamp (T3) */
    bad = decoded;
    bad.transmit_ts.seconds = 0U;
    bad.transmit_ts.fraction = 0U;
    CHECK(kira_ntp_validate_response(&bad, &t1) == KIRA_NTP_ERR_BAD_PACKET,
          "zero T3 rejected");

    /* Originate Timestamp (T1) mismatch (anti-spoofing) */
    kira_ntp_timestamp_t wrong_t1 = t1;
    wrong_t1.fraction ^= 1U;
    CHECK(kira_ntp_validate_response(&decoded, &wrong_t1) == KIRA_NTP_ERR_ORIGIN_MISMATCH,
          "mismatched T1 rejected");
}

/* ------------------------------------------------------------------------- */
/* 4. Round-Trip Delay & Signed Clock Offset Calculation                     */
/* ------------------------------------------------------------------------- */

static void test_delay_and_offset(void) {
    kira_ntp_timestamp_t t1, t2, t3, t4;
    kira_ntp_sync_t sync;
    const int64_t base = 1796515200000LL; /* 2026-12-06T00:00:00.000Z */

    /*
     * Case A: Local clock is 250 ms BEHIND server (+250 ms offset).
     * True network latency: 20 ms uplink, 20 ms downlink, 4 ms server proc.
     *   T1 (local send)    = base + 0
     *   T2 (server recv)   = base + 250 + 20 = base + 270
     *   T3 (server send)   = base + 274
     *   T4 (local recv)    = base + 44
     * Expected:
     *   delay  = (44 - 0) - (274 - 270) = 40 ms
     *   offset = ((270 - 0) + (274 - 44)) / 2 = (270 + 230) / 2 = +250 ms
     *   should_step = true (|250| >= 128)
     */
    kira_ntp_unix_ms_to_ts(base + 0LL,   &t1);
    kira_ntp_unix_ms_to_ts(base + 270LL, &t2);
    kira_ntp_unix_ms_to_ts(base + 274LL, &t3);
    kira_ntp_unix_ms_to_ts(base + 44LL,  &t4);

    CHECK(kira_ntp_calc_sync(t1, t2, t3, t4, &sync) == KIRA_NTP_OK,
          "calc_sync Case A succeeds");
    CHECK(sync.delay_ms == 40LL, "Case A delay is 40 ms");
    CHECK(sync.offset_ms == 250LL, "Case A offset is +250 ms");
    CHECK(sync.corrected_unix_ms == base + 294LL, "Case A corrected Unix ms");
    CHECK(sync.should_step == true, "Case A recommends step (>= 128 ms)");

    /*
     * Case B: Local clock is 45 ms AHEAD of server (-45 ms offset).
     * True network latency: 15 ms uplink, 15 ms downlink, 2 ms server proc.
     *   T1 = base + 1000
     *   T2 = base + 1000 - 45 + 15 = base + 970
     *   T3 = base + 972
     *   T4 = base + 1032
     * Expected:
     *   delay  = (1032 - 1000) - (972 - 970) = 30 ms
     *   offset = ((970 - 1000) + (972 - 1032)) / 2 = (-30 + -60) / 2 = -45 ms
     *   should_step = false (|-45| < 128 -> slew)
     */
    kira_ntp_unix_ms_to_ts(base + 1000LL, &t1);
    kira_ntp_unix_ms_to_ts(base + 970LL,  &t2);
    kira_ntp_unix_ms_to_ts(base + 972LL,  &t3);
    kira_ntp_unix_ms_to_ts(base + 1032LL, &t4);

    CHECK(kira_ntp_calc_sync(t1, t2, t3, t4, &sync) == KIRA_NTP_OK,
          "calc_sync Case B succeeds");
    CHECK(sync.delay_ms == 30LL, "Case B delay is 30 ms");
    CHECK(sync.offset_ms == -45LL, "Case B offset is -45 ms");
    CHECK(sync.corrected_unix_ms == base + 987LL, "Case B corrected Unix ms");
    CHECK(sync.should_step == false, "Case B recommends slew (< 128 ms)");

    /*
     * Case C: Large negative clock offset (-3600000 ms = 1 hour ahead)
     * verifies multi-second 64-bit signed arithmetic with zero overflow.
     */
    kira_ntp_unix_ms_to_ts(base + 3600000LL, &t1);
    kira_ntp_unix_ms_to_ts(base + 12LL,      &t2);
    kira_ntp_unix_ms_to_ts(base + 14LL,      &t3);
    kira_ntp_unix_ms_to_ts(base + 3600026LL, &t4);

    CHECK(kira_ntp_calc_sync(t1, t2, t3, t4, &sync) == KIRA_NTP_OK,
          "calc_sync Case C succeeds");
    CHECK(sync.delay_ms == 24LL, "Case C delay is 24 ms");
    CHECK(sync.offset_ms == -3600000LL, "Case C offset is -3600000 ms (-1 hr)");
    CHECK(sync.should_step == true, "Case C recommends step");
}

/* ------------------------------------------------------------------------- */
/* 5. End-to-End Client Pipeline (Request -> Server Reply -> Sync)           */
/* ------------------------------------------------------------------------- */

static void test_end_to_end_pipeline(void) {
    uint8_t req_buf[KIRA_NTP_PACKET_SIZE];
    uint8_t resp_buf[KIRA_NTP_PACKET_SIZE];
    kira_ntp_timestamp_t t1, t2, t3, t4;
    const int64_t base = 1796515200000LL;

    /* 1. Client builds 48-byte SNTP v4 request */
    CHECK(kira_ntp_build_request_unix_ms(req_buf, sizeof(req_buf), base, &t1)
          == KIRA_NTP_OK,
          "e2e build client request");

    /* 2. Simulated SNTP server parses request and crafts reply */
    kira_ntp_packet_t req_pkt;
    CHECK(kira_ntp_parse_packet(req_buf, sizeof(req_buf), &req_pkt) == KIRA_NTP_OK,
          "e2e server parses client request");

    kira_ntp_unix_ms_to_ts(base + 515LL, &t2); /* +500 ms offset, 15 ms one-way */
    kira_ntp_unix_ms_to_ts(base + 517LL, &t3); /* 2 ms server processing */

    kira_ntp_packet_t srv_pkt;
    memset(&srv_pkt, 0, sizeof(srv_pkt));
    srv_pkt.leap_indicator  = KIRA_NTP_LI_NONE;
    srv_pkt.version         = KIRA_NTP_VERSION_4;
    srv_pkt.mode            = KIRA_NTP_MODE_SERVER;
    srv_pkt.stratum         = 2U;
    srv_pkt.poll            = 6;
    srv_pkt.precision       = -23;
    srv_pkt.root_delay      = 0x00000200;
    srv_pkt.root_dispersion = 0x00000300U;
    srv_pkt.ref_id[0] = 162U; srv_pkt.ref_id[1] = 159U;
    srv_pkt.ref_id[2] = 200U; srv_pkt.ref_id[3] = 1U;
    srv_pkt.ref_ts       = t2;
    srv_pkt.originate_ts = req_pkt.transmit_ts;
    srv_pkt.receive_ts   = t2;
    srv_pkt.transmit_ts  = t3;

    CHECK(kira_ntp_encode_packet(&srv_pkt, resp_buf, sizeof(resp_buf)) == KIRA_NTP_OK,
          "e2e server encodes 48-byte response");

    /* 3. Client receives response at T4 = base + 32 ms and processes */
    kira_ntp_unix_ms_to_ts(base + 32LL, &t4);
    kira_ntp_packet_t out_pkt;
    kira_ntp_sync_t sync;
    CHECK(kira_ntp_process_response(resp_buf, sizeof(resp_buf), t1, t4,
                                    &out_pkt, &sync) == KIRA_NTP_OK,
          "e2e client processes server response");
    CHECK(out_pkt.stratum == 2U, "e2e stratum == 2");
    CHECK(sync.delay_ms == 30LL, "e2e delay == 30 ms");
    CHECK(sync.offset_ms == 500LL, "e2e offset == +500 ms");
    CHECK(sync.corrected_unix_ms == base + 532LL, "e2e corrected_unix_ms");
    CHECK(sync.should_step == true, "e2e should_step true");

    /* Error strings non-empty */
    CHECK(strcmp(kira_ntp_strerror(KIRA_NTP_OK), "ok") == 0, "strerror OK");
    CHECK(strlen(kira_ntp_strerror(KIRA_NTP_ERR_KOD)) > 0U, "strerror KOD");
    CHECK(strlen(kira_ntp_strerror(-999)) > 0U, "strerror unknown");
}

/* ------------------------------------------------------------------------- */
/* 6. RFC-W19-T1-B Hardening (Zero T2 & Negative Delay Rejection)            */
/* ------------------------------------------------------------------------- */

static void test_rfc_w19_hardening(void) {
    const int64_t base = 1796515200000LL;
    kira_ntp_timestamp_t t1, t2, t3, t4;
    kira_ntp_unix_ms_to_ts(base + 0LL,   &t1);
    kira_ntp_unix_ms_to_ts(base + 40LL,  &t2);
    kira_ntp_unix_ms_to_ts(base + 42LL,  &t3);
    kira_ntp_unix_ms_to_ts(base + 50LL,  &t4);

    /* Zero Receive Timestamp (T2 == 0) rejected by validate_response */
    kira_ntp_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.leap_indicator = KIRA_NTP_LI_NONE;
    pkt.version        = KIRA_NTP_VERSION_4;
    pkt.mode           = KIRA_NTP_MODE_SERVER;
    pkt.stratum        = 1U;
    pkt.originate_ts   = t1;
    pkt.receive_ts.seconds  = 0U;
    pkt.receive_ts.fraction = 0U;
    pkt.transmit_ts    = t3;
    CHECK(kira_ntp_validate_response(&pkt, &t1) == KIRA_NTP_ERR_BAD_PACKET,
          "zero T2 (receive_ts == 0) rejected with BAD_PACKET");

    /* End-to-end process_response also rejects zero T2 */
    uint8_t wire[KIRA_NTP_PACKET_SIZE];
    kira_ntp_sync_t sync;
    memset(&sync, 0, sizeof(sync));
    CHECK(kira_ntp_encode_packet(&pkt, wire, sizeof(wire)) == KIRA_NTP_OK,
          "encode zero-T2 packet");
    CHECK(kira_ntp_process_response(wire, sizeof(wire), t1, t4, NULL, &sync)
          == KIRA_NTP_ERR_BAD_PACKET,
          "process_response rejects zero T2");

    /* Negative delay_us (< 0) rejected by calc_sync */
    kira_ntp_timestamp_t bad_t2, bad_t3, early_t4;
    kira_ntp_unix_ms_to_ts(base + 100LL, &bad_t2);
    kira_ntp_unix_ms_to_ts(base + 150LL, &bad_t3); /* T3 - T2 = 50 ms */
    kira_ntp_unix_ms_to_ts(base + 10LL,  &early_t4); /* T4 - T1 = 10 ms => delay = -40 ms */
    sync.delay_us = 12345LL;
    CHECK(kira_ntp_calc_sync(t1, bad_t2, bad_t3, early_t4, &sync) == KIRA_NTP_ERR_BAD_PACKET,
          "negative delay_us rejected with BAD_PACKET");
    CHECK(sync.delay_us == 12345LL,
          "out_sync untouched when negative delay rejected");

    /* Zero delay_us (== 0) remains valid */
    kira_ntp_timestamp_t eq_t2, eq_t3, eq_t4;
    kira_ntp_unix_ms_to_ts(base + 100LL, &eq_t2);
    kira_ntp_unix_ms_to_ts(base + 110LL, &eq_t3);
    kira_ntp_unix_ms_to_ts(base + 10LL,  &eq_t4);
    CHECK(kira_ntp_calc_sync(t1, eq_t2, eq_t3, eq_t4, &sync) == KIRA_NTP_OK &&
          sync.delay_us == 0LL,
          "zero delay_us accepted");
}

int main(void) {
    test_epoch_conversion();
    test_request_builder();
    test_response_parsing_and_validation();
    test_delay_and_offset();
    test_end_to_end_pipeline();
    test_rfc_w19_hardening();

    printf("test_ntp: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
