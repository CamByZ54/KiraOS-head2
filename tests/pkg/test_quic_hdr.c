#include "kira_quic_hdr.h"

/* RFC-W13 helpers implemented in src/kira_quic_hdr.c */
extern bool kira_quic_frame_info_allowed_in_pkt(const kira_quic_frame_info_t *info,
                                                kira_quic_pkt_type_t pkt_type);
extern bool kira_quic_raw_frame_allowed_in_pkt(uint64_t raw_type,
                                               kira_quic_pkt_type_t pkt_type);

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
 * 1. RFC 9000 Section 16 & Appendix A.1 Variable-Length Integer Tests
 * ------------------------------------------------------------------------- */
static void test_varint_rfc9000_vectors(void) {
    /* Vector 1 (8-byte): 0xc2197c5eff14e88c <-> 151288809941952652 */
    const uint8_t v8_bytes[8] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c};
    const uint64_t v8_val = 151288809941952652ULL;

    /* Vector 2 (4-byte): 0x9d7f3e7d <-> 494878333 */
    const uint8_t v4_bytes[4] = {0x9d, 0x7f, 0x3e, 0x7d};
    const uint64_t v4_val = 494878333ULL;

    /* Vector 3 (2-byte): 0x7bbd <-> 15293 */
    const uint8_t v2_bytes[2] = {0x7b, 0xbd};
    const uint64_t v2_val = 15293ULL;

    /* Vector 4 (1-byte): 0x25 <-> 37, and non-minimal 2-byte 0x4025 -> 37 */
    const uint8_t v1_bytes[1] = {0x25};
    const uint8_t v1_nonmin[2] = {0x40, 0x25};
    const uint64_t v1_val = 37ULL;

    uint8_t buf[8];
    size_t written = 0U;
    size_t consumed = 0U;
    uint64_t decoded = 0U;

    /* Decode all 4 RFC 9000 Appendix A.1 vectors + non-minimal 37 */
    CHECK(kira_quic_varint_decode(v8_bytes, sizeof(v8_bytes), &decoded, &consumed) == KIRA_QUIC_OK);
    CHECK(decoded == v8_val && consumed == 8U);

    CHECK(kira_quic_varint_decode(v4_bytes, sizeof(v4_bytes), &decoded, &consumed) == KIRA_QUIC_OK);
    CHECK(decoded == v4_val && consumed == 4U);

    CHECK(kira_quic_varint_decode(v2_bytes, sizeof(v2_bytes), &decoded, &consumed) == KIRA_QUIC_OK);
    CHECK(decoded == v2_val && consumed == 2U);

    CHECK(kira_quic_varint_decode(v1_bytes, sizeof(v1_bytes), &decoded, &consumed) == KIRA_QUIC_OK);
    CHECK(decoded == v1_val && consumed == 1U);

    CHECK(kira_quic_varint_decode(v1_nonmin, sizeof(v1_nonmin), &decoded, &consumed) == KIRA_QUIC_OK);
    CHECK(decoded == v1_val && consumed == 2U);

    /* Encode all 4 RFC 9000 Appendix A.1 vectors and compare byte-for-byte */
    CHECK(kira_quic_varint_encode(v8_val, buf, sizeof(buf), &written) == KIRA_QUIC_OK);
    CHECK(written == 8U && memcmp(buf, v8_bytes, 8U) == 0);

    CHECK(kira_quic_varint_encode(v4_val, buf, sizeof(buf), &written) == KIRA_QUIC_OK);
    CHECK(written == 4U && memcmp(buf, v4_bytes, 4U) == 0);

    CHECK(kira_quic_varint_encode(v2_val, buf, sizeof(buf), &written) == KIRA_QUIC_OK);
    CHECK(written == 2U && memcmp(buf, v2_bytes, 2U) == 0);

    CHECK(kira_quic_varint_encode(v1_val, buf, sizeof(buf), &written) == KIRA_QUIC_OK);
    CHECK(written == 1U && memcmp(buf, v1_bytes, 1U) == 0);
}

static void test_varint_boundaries_and_errors(void) {
    const struct {
        uint64_t val;
        size_t expected_len;
    } cases[] = {
        {0ULL, 1U},
        {63ULL, 1U},
        {64ULL, 2U},
        {16383ULL, 2U},
        {16384ULL, 4U},
        {1073741823ULL, 4U},
        {1073741824ULL, 8U},
        {KIRA_QUIC_VARINT_MAX, 8U}
    };

    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t buf[8];
        size_t written = 0U;
        size_t consumed = 0U;
        uint64_t decoded = 0U;

        CHECK(kira_quic_varint_encoded_len(cases[i].val) == cases[i].expected_len);
        CHECK(kira_quic_varint_encode(cases[i].val, buf, sizeof(buf), &written) == KIRA_QUIC_OK);
        CHECK(written == cases[i].expected_len);

        /* Insufficient capacity fails cleanly */
        CHECK(kira_quic_varint_encode(cases[i].val, buf, cases[i].expected_len - 1U, &written) ==
              KIRA_QUIC_ERR_BUFFER_TOO_SMALL);

        /* Truncated decode fails cleanly */
        CHECK(kira_quic_varint_decode(buf, cases[i].expected_len - 1U, &decoded, &consumed) ==
              KIRA_QUIC_ERR_TRUNCATED);

        /* Full round-trip */
        CHECK(kira_quic_varint_decode(buf, written, &decoded, &consumed) == KIRA_QUIC_OK);
        CHECK(decoded == cases[i].val && consumed == written);
    }

    /* Out-of-range value (>= 2^62) */
    uint8_t buf[8];
    CHECK(kira_quic_varint_encoded_len(KIRA_QUIC_VARINT_MAX + 1ULL) == 0U);
    CHECK(kira_quic_varint_encode(KIRA_QUIC_VARINT_MAX + 1ULL, buf, sizeof(buf), NULL) ==
          KIRA_QUIC_ERR_VARINT_RANGE);
    CHECK(kira_quic_varint_encode(UINT64_MAX, buf, sizeof(buf), NULL) ==
          KIRA_QUIC_ERR_VARINT_RANGE);

    /* Null & empty args */
    uint64_t out_v = 0U;
    CHECK(kira_quic_varint_encode(1ULL, NULL, 8U, NULL) == KIRA_QUIC_ERR_NULL_ARG);
    CHECK(kira_quic_varint_decode(NULL, 1U, &out_v, NULL) == KIRA_QUIC_ERR_NULL_ARG);
    CHECK(kira_quic_varint_decode(buf, 1U, NULL, NULL) == KIRA_QUIC_ERR_NULL_ARG);
    CHECK(kira_quic_varint_decode(buf, 0U, &out_v, NULL) == KIRA_QUIC_ERR_TRUNCATED);
}

/* -------------------------------------------------------------------------
 * 2. QUIC v1 Long Header Tests (INITIAL, 0-RTT, HANDSHAKE, RETRY)
 * ------------------------------------------------------------------------- */
static void test_long_hdr_initial(void) {
    const uint8_t dcid[] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    const uint8_t scid[] = {0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5};
    const uint8_t token[] = {0xde, 0xad, 0xbe, 0xef, 0x01, 0x02};

    kira_quic_long_hdr_t in;
    memset(&in, 0, sizeof(in));
    in.pkt_type = KIRA_QUIC_PKT_INITIAL;
    in.type_specific_bits = 0x03U; /* 4-byte PN */
    in.version = KIRA_QUIC_VERSION_1;
    in.dcid_len = sizeof(dcid);
    memcpy(in.dcid, dcid, sizeof(dcid));
    in.scid_len = sizeof(scid);
    memcpy(in.scid, scid, sizeof(scid));
    in.token = token;
    in.token_len = sizeof(token);
    in.payload_length = 1200ULL;

    uint8_t wire[128];
    size_t written = 0U;
    CHECK(kira_quic_long_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);

    /* First byte: Form=1 (0x80) | Fixed=1 (0x40) | Initial=0x00 | Spec=0x03 -> 0xc3 */
    CHECK(wire[0] == 0xC3U);
    CHECK(kira_quic_is_long_header(wire[0]));
    /* Version 0x00000001 big-endian */
    CHECK(wire[1] == 0x00U && wire[2] == 0x00U && wire[3] == 0x00U && wire[4] == 0x01U);

    kira_quic_long_hdr_t out;
    size_t consumed = 0U;
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == written);
    CHECK(out.pkt_type == KIRA_QUIC_PKT_INITIAL);
    CHECK(out.type_specific_bits == 0x03U);
    CHECK(out.version == KIRA_QUIC_VERSION_1);
    CHECK(out.dcid_len == sizeof(dcid) && memcmp(out.dcid, dcid, sizeof(dcid)) == 0);
    CHECK(out.scid_len == sizeof(scid) && memcmp(out.scid, scid, sizeof(scid)) == 0);
    CHECK(out.token_len == sizeof(token) && out.token != NULL &&
          memcmp(out.token, token, sizeof(token)) == 0);
    CHECK(out.payload_length == 1200ULL);

    /* Initial with zero-length token and zero-length SCID */
    in.scid_len = 0U;
    in.token = NULL;
    in.token_len = 0U;
    in.payload_length = 64ULL;
    CHECK(kira_quic_long_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == written);
    CHECK(out.scid_len == 0U && out.token_len == 0U && out.token == NULL);
    CHECK(out.payload_length == 64ULL);
}

static void test_long_hdr_0rtt_handshake_retry(void) {
    uint8_t wire[128];
    size_t written = 0U;
    size_t consumed = 0U;
    kira_quic_long_hdr_t in, out;

    /* 0-RTT */
    memset(&in, 0, sizeof(in));
    in.pkt_type = KIRA_QUIC_PKT_0RTT;
    in.type_specific_bits = 0x01U;
    in.version = KIRA_QUIC_VERSION_1;
    in.dcid_len = 4U;
    memcpy(in.dcid, "\x11\x22\x33\x44", 4U);
    in.scid_len = 2U;
    memcpy(in.scid, "\xaa\xbb", 2U);
    in.payload_length = 4096ULL;

    CHECK(kira_quic_long_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);
    /* Form=1 | Fixed=1 | 0-RTT(1<<4=0x10) | 0x01 => 0xd1 */
    CHECK(wire[0] == 0xD1U);
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == written);
    CHECK(out.pkt_type == KIRA_QUIC_PKT_0RTT);
    CHECK(out.type_specific_bits == 0x01U);
    CHECK(out.payload_length == 4096ULL);

    /* HANDSHAKE */
    memset(&in, 0, sizeof(in));
    in.pkt_type = KIRA_QUIC_PKT_HANDSHAKE;
    in.type_specific_bits = 0x02U;
    in.version = KIRA_QUIC_VERSION_1;
    in.dcid_len = 8U;
    memcpy(in.dcid, "\x01\x02\x03\x04\x05\x06\x07\x08", 8U);
    in.scid_len = 8U;
    memcpy(in.scid, "\x10\x20\x30\x40\x50\x60\x70\x80", 8U);
    in.payload_length = 512ULL;

    CHECK(kira_quic_long_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);
    /* Form=1 | Fixed=1 | Handshake(2<<4=0x20) | 0x02 => 0xe2 */
    CHECK(wire[0] == 0xE2U);
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == written);
    CHECK(out.pkt_type == KIRA_QUIC_PKT_HANDSHAKE);
    CHECK(out.payload_length == 512ULL);

    /* RETRY */
    const uint8_t retry_tok[] = {0x52, 0x45, 0x54, 0x52, 0x59};
    const uint8_t retry_tag[KIRA_QUIC_RETRY_TAG_LEN] = {
        0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82,
        0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba
    };
    memset(&in, 0, sizeof(in));
    in.pkt_type = KIRA_QUIC_PKT_RETRY;
    in.type_specific_bits = 0x00U;
    in.version = KIRA_QUIC_VERSION_1;
    in.dcid_len = 4U;
    memcpy(in.dcid, "\xca\xfe\xba\xbe", 4U);
    in.scid_len = 4U;
    memcpy(in.scid, "\x0d\xf0\xad\xba", 4U);
    in.token = retry_tok;
    in.token_len = sizeof(retry_tok);
    memcpy(in.retry_integrity_tag, retry_tag, KIRA_QUIC_RETRY_TAG_LEN);

    CHECK(kira_quic_long_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);
    /* Form=1 | Fixed=1 | Retry(3<<4=0x30) | 0x00 => 0xf0 */
    CHECK(wire[0] == 0xF0U);
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == written);
    CHECK(out.pkt_type == KIRA_QUIC_PKT_RETRY);
    CHECK(out.token_len == sizeof(retry_tok) &&
          memcmp(out.token, retry_tok, sizeof(retry_tok)) == 0);
    CHECK(memcmp(out.retry_integrity_tag, retry_tag, KIRA_QUIC_RETRY_TAG_LEN) == 0);

    /* Error cases */
    wire[0] &= (uint8_t)~KIRA_QUIC_HDR_FIXED_BIT; /* clear fixed bit */
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, NULL) == KIRA_QUIC_ERR_INVALID_FIXED_BIT);

    wire[0] = 0x40U; /* short header form */
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, NULL) == KIRA_QUIC_ERR_INVALID_HEADER_FORM);

    wire[0] = 0xC0U;
    wire[4] = 0x02U; /* unsupported version 0x00000002 */
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, NULL) == KIRA_QUIC_ERR_UNSUPPORTED_VERSION);

    wire[4] = 0x01U;
    wire[5] = 21U; /* DCID len > 20 */
    CHECK(kira_quic_long_hdr_parse(wire, written, &out, NULL) == KIRA_QUIC_ERR_CID_TOO_LONG);
}

/* -------------------------------------------------------------------------
 * 3. QUIC v1 Short Header (1-RTT) Tests
 * ------------------------------------------------------------------------- */
static void test_short_hdr(void) {
    const uint8_t dcid[] = {0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22};
    kira_quic_short_hdr_t in, out;
    memset(&in, 0, sizeof(in));
    in.spin_bit = true;
    in.reserved_bits = 0U;
    in.key_phase = true;
    in.pn_len_bits = 2U; /* 3-byte packet number */
    in.dcid_len = sizeof(dcid);
    memcpy(in.dcid, dcid, sizeof(dcid));

    uint8_t wire[32];
    size_t written = 0U;
    size_t consumed = 0U;

    CHECK(kira_quic_short_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);
    CHECK(written == 1U + sizeof(dcid));
    /* Form=0 | Fixed=1 (0x40) | Spin=1 (0x20) | Res=0 | KP=1 (0x04) | PN=2 (0x02) -> 0x66 */
    CHECK(wire[0] == 0x66U);
    CHECK(!kira_quic_is_long_header(wire[0]));

    CHECK(kira_quic_short_hdr_parse(wire, written, sizeof(dcid), &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == written);
    CHECK(out.spin_bit == true);
    CHECK(out.reserved_bits == 0U);
    CHECK(out.key_phase == true);
    CHECK(out.pn_len_bits == 2U);
    CHECK(out.dcid_len == sizeof(dcid));
    CHECK(memcmp(out.dcid, dcid, sizeof(dcid)) == 0);

    /* Spin bit = false, 0-byte DCID */
    in.spin_bit = false;
    in.key_phase = false;
    in.pn_len_bits = 0U;
    in.dcid_len = 0U;
    CHECK(kira_quic_short_hdr_build(&in, wire, sizeof(wire), &written) == KIRA_QUIC_OK);
    CHECK(written == 1U && wire[0] == 0x40U);
    CHECK(kira_quic_short_hdr_parse(wire, written, 0U, &out, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == 1U && !out.spin_bit && !out.key_phase && out.dcid_len == 0U);

    /* Error cases: Long header form, missing Fixed bit, truncated DCID */
    uint8_t bad_long[4] = {0xC0, 0x01, 0x02, 0x03};
    CHECK(kira_quic_short_hdr_parse(bad_long, sizeof(bad_long), 3U, &out, NULL) ==
          KIRA_QUIC_ERR_INVALID_HEADER_FORM);

    uint8_t bad_fixed[4] = {0x20, 0x01, 0x02, 0x03};
    CHECK(kira_quic_short_hdr_parse(bad_fixed, sizeof(bad_fixed), 3U, &out, NULL) ==
          KIRA_QUIC_ERR_INVALID_FIXED_BIT);

    CHECK(kira_quic_short_hdr_parse(wire, 1U, 4U, &out, NULL) == KIRA_QUIC_ERR_TRUNCATED);
}

/* -------------------------------------------------------------------------
 * 4. RFC 9000 Frame Type Classifier Tests
 * ------------------------------------------------------------------------- */
static void test_frame_classifier(void) {
    CHECK(kira_quic_frame_classify(0x00ULL) == KIRA_QUIC_FRAME_PADDING);
    CHECK(kira_quic_frame_classify(0x01ULL) == KIRA_QUIC_FRAME_PING);
    CHECK(kira_quic_frame_classify(0x02ULL) == KIRA_QUIC_FRAME_ACK);
    CHECK(kira_quic_frame_classify(0x03ULL) == KIRA_QUIC_FRAME_ACK);
    CHECK(kira_quic_frame_classify(0x06ULL) == KIRA_QUIC_FRAME_CRYPTO);
    for (uint64_t t = 0x08ULL; t <= 0x0FULL; ++t) {
        CHECK(kira_quic_frame_classify(t) == KIRA_QUIC_FRAME_STREAM);
    }
    CHECK(kira_quic_frame_classify(0x1CULL) == KIRA_QUIC_FRAME_CONNECTION_CLOSE);
    CHECK(kira_quic_frame_classify(0x1DULL) == KIRA_QUIC_FRAME_CONNECTION_CLOSE);
    CHECK(kira_quic_frame_classify(0x1EULL) == KIRA_QUIC_FRAME_HANDSHAKE_DONE);
    CHECK(kira_quic_frame_classify(0x30ULL) == KIRA_QUIC_FRAME_UNKNOWN); /* DATAGRAM extension */

    /* Decode wire frame types + flag extraction */
    kira_quic_frame_info_t info;
    size_t consumed = 0U;

    /* STREAM with OFF|LEN|FIN = 0x0f */
    const uint8_t f_stream[1] = {0x0F};
    CHECK(kira_quic_frame_decode_type(f_stream, sizeof(f_stream), &info, &consumed) == KIRA_QUIC_OK);
    CHECK(consumed == 1U && info.frame_class == KIRA_QUIC_FRAME_STREAM);
    CHECK(info.stream_flags == (KIRA_QUIC_STREAM_FLAG_OFF | KIRA_QUIC_STREAM_FLAG_LEN | KIRA_QUIC_STREAM_FLAG_FIN));

    /* ACK with ECN = 0x03 */
    const uint8_t f_ack_ecn[1] = {0x03};
    CHECK(kira_quic_frame_decode_type(f_ack_ecn, sizeof(f_ack_ecn), &info, &consumed) == KIRA_QUIC_OK);
    CHECK(info.frame_class == KIRA_QUIC_FRAME_ACK && info.ack_has_ecn);

    /* CONNECTION_CLOSE app = 0x1d */
    const uint8_t f_cc_app[1] = {0x1D};
    CHECK(kira_quic_frame_decode_type(f_cc_app, sizeof(f_cc_app), &info, &consumed) == KIRA_QUIC_OK);
    CHECK(info.frame_class == KIRA_QUIC_FRAME_CONNECTION_CLOSE && info.close_is_app);

    /* HANDSHAKE_DONE = 0x1e */
    const uint8_t f_hd[1] = {0x1E};
    CHECK(kira_quic_frame_decode_type(f_hd, sizeof(f_hd), &info, &consumed) == KIRA_QUIC_OK);
    CHECK(info.frame_class == KIRA_QUIC_FRAME_HANDSHAKE_DONE);

    /* Packet legality checks per RFC 9000 Table 3 */
    CHECK(kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_CRYPTO, KIRA_QUIC_PKT_INITIAL));
    CHECK(!kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_CRYPTO, KIRA_QUIC_PKT_0RTT));
    CHECK(kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_STREAM, KIRA_QUIC_PKT_0RTT));
    CHECK(kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_STREAM, KIRA_QUIC_PKT_1RTT));
    CHECK(!kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_STREAM, KIRA_QUIC_PKT_INITIAL));
    CHECK(kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_HANDSHAKE_DONE, KIRA_QUIC_PKT_1RTT));
    CHECK(!kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_HANDSHAKE_DONE, KIRA_QUIC_PKT_HANDSHAKE));
    CHECK(!kira_quic_frame_allowed_in_pkt(KIRA_QUIC_FRAME_PADDING, KIRA_QUIC_PKT_RETRY));

    /*
     * RFC-W13 regression tests (RFC 9000 Section 12.5):
     * Application CONNECTION_CLOSE (0x1D) MUST be rejected in Initial, 0-RTT,
     * Handshake, and Retry packets, and allowed ONLY in 1-RTT packets.
     * Transport CONNECTION_CLOSE (0x1C) remains allowed in Initial, Handshake,
     * and 1-RTT packets.
     */
    CHECK(!kira_quic_raw_frame_allowed_in_pkt(0x1DULL, KIRA_QUIC_PKT_INITIAL));
    CHECK(!kira_quic_raw_frame_allowed_in_pkt(0x1DULL, KIRA_QUIC_PKT_0RTT));
    CHECK(!kira_quic_raw_frame_allowed_in_pkt(0x1DULL, KIRA_QUIC_PKT_HANDSHAKE));
    CHECK(!kira_quic_raw_frame_allowed_in_pkt(0x1DULL, KIRA_QUIC_PKT_RETRY));
    CHECK(kira_quic_raw_frame_allowed_in_pkt(0x1DULL, KIRA_QUIC_PKT_1RTT));

    CHECK(kira_quic_raw_frame_allowed_in_pkt(0x1CULL, KIRA_QUIC_PKT_INITIAL));
    CHECK(kira_quic_raw_frame_allowed_in_pkt(0x1CULL, KIRA_QUIC_PKT_HANDSHAKE));
    CHECK(kira_quic_raw_frame_allowed_in_pkt(0x1CULL, KIRA_QUIC_PKT_1RTT));
    CHECK(!kira_quic_raw_frame_allowed_in_pkt(0x1CULL, KIRA_QUIC_PKT_RETRY));

    /* Decoded frame info checks for 0x1D (app) vs 0x1C (transport) */
    kira_quic_frame_info_t cc_app_info;
    CHECK(kira_quic_frame_decode_type(f_cc_app, sizeof(f_cc_app), &cc_app_info, &consumed) == KIRA_QUIC_OK);
    CHECK(cc_app_info.frame_class == KIRA_QUIC_FRAME_CONNECTION_CLOSE && cc_app_info.close_is_app);
    CHECK(!kira_quic_frame_info_allowed_in_pkt(&cc_app_info, KIRA_QUIC_PKT_INITIAL));
    CHECK(!kira_quic_frame_info_allowed_in_pkt(&cc_app_info, KIRA_QUIC_PKT_0RTT));
    CHECK(!kira_quic_frame_info_allowed_in_pkt(&cc_app_info, KIRA_QUIC_PKT_HANDSHAKE));
    CHECK(!kira_quic_frame_info_allowed_in_pkt(&cc_app_info, KIRA_QUIC_PKT_RETRY));
    CHECK(kira_quic_frame_info_allowed_in_pkt(&cc_app_info, KIRA_QUIC_PKT_1RTT));
    CHECK(!kira_quic_frame_info_allowed_in_pkt(NULL, KIRA_QUIC_PKT_1RTT));

    const uint8_t f_cc_transport[1] = {0x1C};
    kira_quic_frame_info_t cc_trans_info;
    CHECK(kira_quic_frame_decode_type(f_cc_transport, sizeof(f_cc_transport), &cc_trans_info, &consumed) == KIRA_QUIC_OK);
    CHECK(cc_trans_info.frame_class == KIRA_QUIC_FRAME_CONNECTION_CLOSE && !cc_trans_info.close_is_app);
    CHECK(kira_quic_frame_info_allowed_in_pkt(&cc_trans_info, KIRA_QUIC_PKT_INITIAL));
    CHECK(kira_quic_frame_info_allowed_in_pkt(&cc_trans_info, KIRA_QUIC_PKT_HANDSHAKE));
    CHECK(kira_quic_frame_info_allowed_in_pkt(&cc_trans_info, KIRA_QUIC_PKT_1RTT));
    CHECK(!kira_quic_frame_info_allowed_in_pkt(&cc_trans_info, KIRA_QUIC_PKT_RETRY));

    /* String helpers */
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_PADDING), "PADDING") == 0);
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_PING), "PING") == 0);
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_ACK), "ACK") == 0);
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_CRYPTO), "CRYPTO") == 0);
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_STREAM), "STREAM") == 0);
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_CONNECTION_CLOSE), "CONNECTION_CLOSE") == 0);
    CHECK(strcmp(kira_quic_frame_class_name(KIRA_QUIC_FRAME_HANDSHAKE_DONE), "HANDSHAKE_DONE") == 0);
    CHECK(strcmp(kira_quic_pkt_type_name(KIRA_QUIC_PKT_INITIAL), "INITIAL") == 0);
    CHECK(strcmp(kira_quic_status_str(KIRA_QUIC_OK), "OK") == 0);
}

int main(void) {
    test_varint_rfc9000_vectors();
    test_varint_boundaries_and_errors();
    test_long_hdr_initial();
    test_long_hdr_0rtt_handshake_retry();
    test_short_hdr();
    test_frame_classifier();

    printf("PASS: test_quic_hdr (%d checks: RFC 9000 varint A.1 vectors, QUIC v1 Long/Short headers, frame classifier)\n",
           g_checks);
    return 0;
}
