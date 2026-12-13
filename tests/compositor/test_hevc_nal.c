#include "kira_hevc_nal.h"

#include <assert.h>
#include <limits.h>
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

static int test_nal_header_codec(void) {
    /* Standard HEVC NAL types: VPS=32, SPS=33, PPS=34, IDR_W_RADL=19, TRAIL_R=1 */
    const struct {
        kira_hevc_nal_type_t type;
        uint8_t              layer_id;
        uint8_t              tid_plus1;
        uint8_t              b0;
        uint8_t              b1;
        bool                 is_vcl;
        bool                 is_irap;
    } cases[] = {
        { KIRA_HEVC_NAL_VPS,        0u,  1u, 0x40u, 0x01u, false, false },
        { KIRA_HEVC_NAL_SPS,        0u,  1u, 0x42u, 0x01u, false, false },
        { KIRA_HEVC_NAL_PPS,        0u,  1u, 0x44u, 0x01u, false, false },
        { KIRA_HEVC_NAL_IDR_W_RADL, 0u,  1u, 0x26u, 0x01u, true,  true  },
        { KIRA_HEVC_NAL_TRAIL_R,    0u,  2u, 0x02u, 0x02u, true,  false },
        /* Layer ID spanning bit 0 of b0 and bits 7..3 of b1 (layer_id = 63 = 0x3F) */
        { KIRA_HEVC_NAL_SPS,        63u, 7u, 0x43u, 0xFFu, false, false },
        /* Layer ID = 32 (0x20): b0 bit 0 = 1, b1 bits 7..3 = 0 */
        { KIRA_HEVC_NAL_TRAIL_R,    32u, 3u, 0x03u, 0x03u, true,  false },
        /* Layer ID = 31 (0x1F): b0 bit 0 = 0, b1 bits 7..3 = 0x1F */
        { KIRA_HEVC_NAL_IDR_W_RADL, 31u, 4u, 0x26u, 0xFCu, true,  true  }
    };

    for (size_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t raw[2] = { cases[i].b0, cases[i].b1 };
        kira_hevc_nal_header_t hdr;
        CHECK(kira_hevc_parse_nal_header(raw, sizeof(raw), &hdr) == KIRA_HEVC_OK);
        CHECK(hdr.forbidden_zero_bit == 0u);
        CHECK(hdr.nal_unit_type == cases[i].type);
        CHECK(hdr.nuh_layer_id == cases[i].layer_id);
        CHECK(hdr.nuh_temporal_id_plus1 == cases[i].tid_plus1);
        CHECK(kira_hevc_nal_is_vcl(hdr.nal_unit_type) == cases[i].is_vcl);
        CHECK(kira_hevc_nal_is_irap(hdr.nal_unit_type) == cases[i].is_irap);

        uint8_t enc[2] = { 0u, 0u };
        CHECK(kira_hevc_encode_nal_header(&hdr, enc) == KIRA_HEVC_OK);
        CHECK(enc[0] == cases[i].b0);
        CHECK(enc[1] == cases[i].b1);
    }

    /* Validation error cases */
    kira_hevc_nal_header_t hdr;
    uint8_t bad_forbidden[2] = { 0xC0u, 0x01u }; /* forbidden_zero_bit = 1 */
    CHECK(kira_hevc_parse_nal_header(bad_forbidden, 2u, &hdr) == KIRA_HEVC_ERR_FORBIDDEN_BIT);

    uint8_t bad_tid[2] = { 0x40u, 0x00u }; /* nuh_temporal_id_plus1 = 0 */
    CHECK(kira_hevc_parse_nal_header(bad_tid, 2u, &hdr) == KIRA_HEVC_ERR_INVALID_TEMPORAL_ID);

    uint8_t short_buf[1] = { 0x40u };
    CHECK(kira_hevc_parse_nal_header(short_buf, 1u, &hdr) == KIRA_HEVC_ERR_TRUNCATED);
    CHECK(kira_hevc_parse_nal_header(NULL, 2u, &hdr) == KIRA_HEVC_ERR_INVALID_ARG);
    CHECK(kira_hevc_parse_nal_header(bad_tid, 2u, NULL) == KIRA_HEVC_ERR_INVALID_ARG);

    CHECK(strcmp(kira_hevc_nal_type_name(KIRA_HEVC_NAL_VPS), "VPS") == 0);
    CHECK(strcmp(kira_hevc_nal_type_name(KIRA_HEVC_NAL_SPS), "SPS") == 0);
    CHECK(strcmp(kira_hevc_nal_type_name(KIRA_HEVC_NAL_PPS), "PPS") == 0);
    CHECK(strcmp(kira_hevc_nal_type_name(KIRA_HEVC_NAL_IDR_W_RADL), "IDR_W_RADL") == 0);
    CHECK(strcmp(kira_hevc_nal_type_name(KIRA_HEVC_NAL_TRAIL_R), "TRAIL_R") == 0);
    return 0;
}

static int test_annexb_scanner(void) {
    /* Synthetic Annex-B stream with mixed 4-byte and 3-byte start codes,
     * leading zero padding, and an embedded 0x00 0x00 0x03 0x01 emulation
     * prevention sequence inside SPS that must NOT trigger a split. */
    const uint8_t stream[] = {
        /* Leading zero padding + 4-byte start code + VPS (32) */
        0x00u, 0x00u, 0x00u, 0x00u, 0x01u,
        0x40u, 0x01u, 0x0Cu, 0x01u, 0xFFu,
        /* 3-byte start code + SPS (33) with embedded EPB 00 00 03 01 */
        0x00u, 0x00u, 0x01u,
        0x42u, 0x01u, 0x00u, 0x00u, 0x03u, 0x01u, 0xAAu,
        /* 4-byte start code + PPS (34) */
        0x00u, 0x00u, 0x00u, 0x01u,
        0x44u, 0x01u, 0xC1u, 0x72u,
        /* 3-byte start code + IDR_W_RADL (19) */
        0x00u, 0x00u, 0x01u,
        0x26u, 0x01u, 0xAFu, 0x11u, 0x22u,
        /* 4-byte start code + TRAIL_R (1) with layer_id=5, tid_plus1=3 */
        0x00u, 0x00u, 0x00u, 0x01u,
        0x02u, 0x2Bu, 0x80u
    };

    /* Count-only mode */
    size_t count = 0u;
    CHECK(kira_hevc_scan_annexb(stream, sizeof(stream), NULL, 0u, &count) == KIRA_HEVC_OK);
    CHECK(count == 5u);

    /* Buffer too small */
    kira_hevc_nal_unit_t small_nals[3];
    CHECK(kira_hevc_scan_annexb(stream, sizeof(stream), small_nals, 3u, &count) ==
          KIRA_HEVC_ERR_BUFFER_TOO_SMALL);

    /* Full scan */
    kira_hevc_nal_unit_t nals[8];
    CHECK(kira_hevc_scan_annexb(stream, sizeof(stream), nals, 8u, &count) == KIRA_HEVC_OK);
    CHECK(count == 5u);

    /* NAL 0: VPS */
    CHECK(nals[0].start_code_len == 4u);
    CHECK(nals[0].start_code_offset == 1u);
    CHECK(nals[0].offset == 5u);
    CHECK(nals[0].size == 5u);
    CHECK(nals[0].payload_size == 3u);
    CHECK(nals[0].header.nal_unit_type == KIRA_HEVC_NAL_VPS);
    CHECK(nals[0].header.nuh_layer_id == 0u);
    CHECK(nals[0].header.nuh_temporal_id_plus1 == 1u);

    /* NAL 1: SPS */
    CHECK(nals[1].start_code_len == 3u);
    CHECK(nals[1].size == 7u);
    CHECK(nals[1].payload_size == 5u);
    CHECK(nals[1].header.nal_unit_type == KIRA_HEVC_NAL_SPS);
    CHECK(nals[1].payload[2] == 0x03u);

    /* NAL 2: PPS */
    CHECK(nals[2].start_code_len == 4u);
    CHECK(nals[2].size == 4u);
    CHECK(nals[2].header.nal_unit_type == KIRA_HEVC_NAL_PPS);

    /* NAL 3: IDR_W_RADL */
    CHECK(nals[3].start_code_len == 3u);
    CHECK(nals[3].size == 5u);
    CHECK(nals[3].header.nal_unit_type == KIRA_HEVC_NAL_IDR_W_RADL);

    /* NAL 4: TRAIL_R */
    CHECK(nals[4].start_code_len == 4u);
    CHECK(nals[4].size == 3u);
    CHECK(nals[4].payload_size == 1u);
    CHECK(nals[4].payload[0] == 0x80u);
    CHECK(nals[4].header.nal_unit_type == KIRA_HEVC_NAL_TRAIL_R);
    CHECK(nals[4].header.nuh_layer_id == 5u);
    CHECK(nals[4].header.nuh_temporal_id_plus1 == 3u);

    /* Error cases */
    const uint8_t no_sc[] = { 0x40u, 0x01u, 0x00u, 0x00u, 0x02u };
    CHECK(kira_hevc_scan_annexb(no_sc, sizeof(no_sc), nals, 8u, &count) ==
          KIRA_HEVC_ERR_NO_START_CODE);

    const uint8_t trunc_nal[] = { 0x00u, 0x00u, 0x01u, 0x40u };
    CHECK(kira_hevc_scan_annexb(trunc_nal, sizeof(trunc_nal), nals, 8u, &count) ==
          KIRA_HEVC_ERR_TRUNCATED);

    const uint8_t bad_hdr_nal[] = { 0x00u, 0x00u, 0x01u, 0xC0u, 0x01u };
    CHECK(kira_hevc_scan_annexb(bad_hdr_nal, sizeof(bad_hdr_nal), nals, 8u, &count) ==
          KIRA_HEVC_ERR_FORBIDDEN_BIT);

    return 0;
}

static int test_ebsp_rbsp(void) {
    /* All four valid EPB patterns: 00 00 03 {00, 01, 02, 03} + single 00 03 + trailing 00 00 03 */
    const uint8_t ebsp[] = {
        0x11u,
        0x00u, 0x00u, 0x03u, 0x00u,
        0x00u, 0x00u, 0x03u, 0x01u,
        0x00u, 0x00u, 0x03u, 0x02u,
        0x00u, 0x00u, 0x03u, 0x03u,
        0x00u, 0x03u, 0x05u,         /* single zero before 0x03 -> must remain untouched */
        0x00u, 0x00u, 0x03u          /* trailing EPB */
    };
    const uint8_t expected_rbsp[] = {
        0x11u,
        0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x01u,
        0x00u, 0x00u, 0x02u,
        0x00u, 0x00u, 0x03u,
        0x00u, 0x03u, 0x05u,
        0x00u, 0x00u
    };

    uint8_t rbsp[64];
    size_t  rbsp_len = 0u;
    CHECK(kira_hevc_ebsp_to_rbsp(ebsp, sizeof(ebsp), rbsp, sizeof(rbsp), &rbsp_len) ==
          KIRA_HEVC_OK);
    CHECK(rbsp_len == sizeof(expected_rbsp));
    CHECK(memcmp(rbsp, expected_rbsp, rbsp_len) == 0);

    /* Consecutive overlapping zeros: 00 00 03 00 00 03 00 -> 00 00 00 00 00 */
    const uint8_t consec_ebsp[] = { 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x03u, 0x00u };
    const uint8_t consec_rbsp[] = { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    CHECK(kira_hevc_ebsp_to_rbsp(consec_ebsp, sizeof(consec_ebsp), rbsp, sizeof(rbsp), &rbsp_len) ==
          KIRA_HEVC_OK);
    CHECK(rbsp_len == sizeof(consec_rbsp));
    CHECK(memcmp(rbsp, consec_rbsp, rbsp_len) == 0);

    /* In-place conversion */
    uint8_t inplace[sizeof(ebsp)];
    memcpy(inplace, ebsp, sizeof(ebsp));
    CHECK(kira_hevc_ebsp_to_rbsp(inplace, sizeof(inplace), inplace, sizeof(inplace), &rbsp_len) ==
          KIRA_HEVC_OK);
    CHECK(rbsp_len == sizeof(expected_rbsp));
    CHECK(memcmp(inplace, expected_rbsp, rbsp_len) == 0);

    /* Round-trip RBSP -> EBSP -> RBSP */
    uint8_t re_ebsp[64];
    size_t  re_ebsp_len = 0u;
    CHECK(kira_hevc_rbsp_to_ebsp(expected_rbsp, sizeof(expected_rbsp),
                                 re_ebsp, sizeof(re_ebsp), &re_ebsp_len) == KIRA_HEVC_OK);
    uint8_t re_rbsp[64];
    size_t  re_rbsp_len = 0u;
    CHECK(kira_hevc_ebsp_to_rbsp(re_ebsp, re_ebsp_len, re_rbsp, sizeof(re_rbsp), &re_rbsp_len) ==
          KIRA_HEVC_OK);
    CHECK(re_rbsp_len == sizeof(expected_rbsp));
    CHECK(memcmp(re_rbsp, expected_rbsp, re_rbsp_len) == 0);

    /* Invalid EPB: 0x00 0x00 0x03 followed by 0x04 or 0xFF */
    const uint8_t bad_epb1[] = { 0x00u, 0x00u, 0x03u, 0x04u };
    CHECK(kira_hevc_ebsp_to_rbsp(bad_epb1, sizeof(bad_epb1), rbsp, sizeof(rbsp), &rbsp_len) ==
          KIRA_HEVC_ERR_INVALID_EPB);

    const uint8_t bad_epb2[] = { 0x00u, 0x00u, 0x03u, 0xFFu };
    CHECK(kira_hevc_ebsp_to_rbsp(bad_epb2, sizeof(bad_epb2), rbsp, sizeof(rbsp), &rbsp_len) ==
          KIRA_HEVC_ERR_INVALID_EPB);

    /* Buffer too small */
    CHECK(kira_hevc_ebsp_to_rbsp(ebsp, sizeof(ebsp), rbsp, 4u, &rbsp_len) ==
          KIRA_HEVC_ERR_BUFFER_TOO_SMALL);

    return 0;
}

static int test_exp_golomb_and_bounds(void) {
    /* Packed ue(v) sequence:
     * 0: 1             (1 bit)
     * 1: 010           (3 bits)
     * 2: 011           (3 bits)
     * 3: 00100         (5 bits)
     * 4: 00101         (5 bits)
     * 5: 00110         (5 bits)
     * 6: 00111         (5 bits)
     * 7: 0001000       (7 bits)
     * 8: 0001001       (7 bits)
     * 9: 0001010       (7 bits)
     * Total = 48 bits = 6 bytes:
     * Bits: 1 010 011 0 | 0100 0010 | 1 00110 00 | 111 00010 | 00 000100 | 1 0001010
     * Hex:  0xA6          0x42        0x98         0xE2        0x04        0x8A
     */
    const uint8_t ue_buf[6] = { 0xA6u, 0x42u, 0x98u, 0xE2u, 0x04u, 0x8Au };
    kira_hevc_bitreader_t br;
    CHECK(kira_hevc_bitreader_init(&br, ue_buf, sizeof(ue_buf)) == KIRA_HEVC_OK);
    CHECK(kira_hevc_bitreader_bits_left(&br) == 48u);

    for (uint32_t expected = 0u; expected <= 9u; ++expected) {
        uint32_t val = 999u;
        CHECK(kira_hevc_read_ue(&br, &val) == KIRA_HEVC_OK);
        CHECK(val == expected);
    }
    CHECK(kira_hevc_bitreader_bits_left(&br) == 0u);

    /* Reading past EOF must fail with KIRA_HEVC_ERR_TRUNCATED */
    uint32_t dummy_u = 0u;
    CHECK(kira_hevc_read_ue(&br, &dummy_u) == KIRA_HEVC_ERR_TRUNCATED);

    /* Re-read the exact same 6 bytes as se(v):
     * ue 0..9 maps to se: 0, +1, -1, +2, -2, +3, -3, +4, -4, +5 */
    const int32_t expected_se[10] = { 0, 1, -1, 2, -2, 3, -3, 4, -4, 5 };
    CHECK(kira_hevc_bitreader_init(&br, ue_buf, sizeof(ue_buf)) == KIRA_HEVC_OK);
    for (size_t i = 0u; i < 10u; ++i) {
        int32_t sval = 999;
        CHECK(kira_hevc_read_se(&br, &sval) == KIRA_HEVC_OK);
        CHECK(sval == expected_se[i]);
    }
    CHECK(kira_hevc_bitreader_bits_left(&br) == 0u);

    /* Boundary: ue(v) == UINT32_MAX (32 zero bits + '1' + 32 zero suffix bits = 65 bits = 9 bytes) */
    uint8_t max_ue_buf[9];
    memset(max_ue_buf, 0, sizeof(max_ue_buf));
    max_ue_buf[4] = 0x80u; /* bit 32 is '1', bits 33..64 are 0 */
    CHECK(kira_hevc_bitreader_init(&br, max_ue_buf, sizeof(max_ue_buf)) == KIRA_HEVC_OK);
    uint32_t max_u = 0u;
    CHECK(kira_hevc_read_ue(&br, &max_u) == KIRA_HEVC_OK);
    CHECK(max_u == UINT32_MAX);
    CHECK(br.bit_pos == 65u);

    /* Boundary: se(v) == INT32_MIN (-2147483648) -> code_num = 0x100000000
     * = 32 zeros + '1' + 31 zeros + '1' (bit 32 = 1, bit 64 = 1 -> byte 8 bit 7 = 0x80) */
    uint8_t min_se_buf[9];
    memset(min_se_buf, 0, sizeof(min_se_buf));
    min_se_buf[4] = 0x80u;
    min_se_buf[8] = 0x80u;
    CHECK(kira_hevc_bitreader_init(&br, min_se_buf, sizeof(min_se_buf)) == KIRA_HEVC_OK);
    int32_t min_s = 0;
    CHECK(kira_hevc_read_se(&br, &min_s) == KIRA_HEVC_OK);
    CHECK(min_s == INT32_MIN);
    CHECK(br.bit_pos == 65u);

    /* Overflow: ue(v) on min_se_buf (code_num = 0x100000000 > UINT32_MAX) */
    CHECK(kira_hevc_bitreader_init(&br, min_se_buf, sizeof(min_se_buf)) == KIRA_HEVC_OK);
    CHECK(kira_hevc_read_ue(&br, &dummy_u) == KIRA_HEVC_ERR_OVERFLOW);
    CHECK(br.bit_pos == 0u); /* bit_pos rolled back cleanly */

    /* Overflow: se(v) on max_ue_buf (code_num = 0xFFFFFFFF -> +2147483648 > INT32_MAX) */
    CHECK(kira_hevc_bitreader_init(&br, max_ue_buf, sizeof(max_ue_buf)) == KIRA_HEVC_OK);
    int32_t dummy_s = 0;
    CHECK(kira_hevc_read_se(&br, &dummy_s) == KIRA_HEVC_ERR_OVERFLOW);
    CHECK(br.bit_pos == 0u);

    /* Overflow: 33 leading zeros */
    uint8_t too_many_zeros[10];
    memset(too_many_zeros, 0, sizeof(too_many_zeros));
    too_many_zeros[4] = 0x40u; /* bit 33 is '1' -> 33 leading zeros */
    CHECK(kira_hevc_bitreader_init(&br, too_many_zeros, sizeof(too_many_zeros)) == KIRA_HEVC_OK);
    CHECK(kira_hevc_read_ue(&br, &dummy_u) == KIRA_HEVC_ERR_OVERFLOW);
    CHECK(br.bit_pos == 0u);

    /* Truncated suffix: 000101 (4-bit prefix + 2 bits of 3-bit suffix; missing 1 bit) */
    const uint8_t trunc_suffix[1] = { 0x05u }; /* 00000101 -> 5 leading zeros, only 2 bits left */
    CHECK(kira_hevc_bitreader_init(&br, trunc_suffix, sizeof(trunc_suffix)) == KIRA_HEVC_OK);
    CHECK(kira_hevc_read_ue(&br, &dummy_u) == KIRA_HEVC_ERR_TRUNCATED);
    CHECK(br.bit_pos == 0u);

    /* All zeros (no stop bit) */
    const uint8_t all_zeros[2] = { 0x00u, 0x00u };
    CHECK(kira_hevc_bitreader_init(&br, all_zeros, sizeof(all_zeros)) == KIRA_HEVC_OK);
    CHECK(kira_hevc_read_ue(&br, &dummy_u) == KIRA_HEVC_ERR_TRUNCATED);
    CHECK(br.bit_pos == 0u);

    /* read_bits & skip_bits bounds */
    CHECK(kira_hevc_bitreader_init(&br, ue_buf, 2u) == KIRA_HEVC_OK);
    uint32_t bval = 0u;
    CHECK(kira_hevc_read_bits(&br, 33u, &bval) == KIRA_HEVC_ERR_INVALID_ARG);
    CHECK(kira_hevc_read_bits(&br, 17u, &bval) == KIRA_HEVC_ERR_TRUNCATED);
    CHECK(kira_hevc_read_bits(&br, 8u, &bval) == KIRA_HEVC_OK);
    CHECK(bval == 0xA6u);
    CHECK(kira_hevc_skip_bits(&br, 9u) == KIRA_HEVC_ERR_TRUNCATED);
    CHECK(kira_hevc_skip_bits(&br, 8u) == KIRA_HEVC_OK);
    CHECK(kira_hevc_bitreader_bits_left(&br) == 0u);

    return 0;
}

static int test_end_to_end_pipeline(void) {
    /* Build an Annex-B SPS NAL unit whose EBSP contains emulation-prevention
     * bytes hiding an Exp-Golomb sequence:
     *   RBSP: 0x00 0x00 0x01 0xA6 0x42
     *     - 24 fixed header bits = 0x000001 (e.g., flags/profile bits)
     *     - followed by ue(0)=1, ue(1)=010, ue(2)=011, ue(3)=00100, ...
     *   EBSP: 0x00 0x00 0x03 0x01 0xA6 0x42
     */
    const uint8_t annexb[] = {
        0x00u, 0x00u, 0x00u, 0x01u,       /* 4-byte Annex-B start code */
        0x42u, 0x01u,                     /* HEVC NAL header: SPS(33), layer=0, tid_plus1=1 */
        0x00u, 0x00u, 0x03u, 0x01u,       /* EBSP with emulation-prevention 0x03 */
        0xA6u, 0x42u                      /* Packed Exp-Golomb ue(0), ue(1), ue(2), ue(3) */
    };

    kira_hevc_nal_unit_t nals[2];
    size_t nal_count = 0u;
    CHECK(kira_hevc_scan_annexb(annexb, sizeof(annexb), nals, 2u, &nal_count) == KIRA_HEVC_OK);
    CHECK(nal_count == 1u);
    CHECK(nals[0].header.nal_unit_type == KIRA_HEVC_NAL_SPS);

    uint8_t rbsp[16];
    size_t  rbsp_len = 0u;
    CHECK(kira_hevc_ebsp_to_rbsp(nals[0].payload, nals[0].payload_size,
                                 rbsp, sizeof(rbsp), &rbsp_len) == KIRA_HEVC_OK);
    CHECK(rbsp_len == 5u);

    kira_hevc_bitreader_t br;
    CHECK(kira_hevc_bitreader_init(&br, rbsp, rbsp_len) == KIRA_HEVC_OK);

    uint32_t prefix24 = 0u;
    CHECK(kira_hevc_read_bits(&br, 24u, &prefix24) == KIRA_HEVC_OK);
    CHECK(prefix24 == 0x000001u);

    uint32_t u0 = 0u, u1 = 0u, u2 = 0u, u3 = 0u;
    CHECK(kira_hevc_read_ue(&br, &u0) == KIRA_HEVC_OK && u0 == 0u);
    CHECK(kira_hevc_read_ue(&br, &u1) == KIRA_HEVC_OK && u1 == 1u);
    CHECK(kira_hevc_read_ue(&br, &u2) == KIRA_HEVC_OK && u2 == 2u);
    CHECK(kira_hevc_read_ue(&br, &u3) == KIRA_HEVC_OK && u3 == 3u);

    return 0;
}

int main(void) {
    if (test_nal_header_codec() != 0)    return 1;
    if (test_annexb_scanner() != 0)      return 1;
    if (test_ebsp_rbsp() != 0)           return 1;
    if (test_exp_golomb_and_bounds() != 0) return 1;
    if (test_end_to_end_pipeline() != 0) return 1;

    printf("PASS: test_hevc_nal (%d checks: Annex-B 3/4B splitter, 2B HEVC NAL header, "
           "EBSP->RBSP 0x000003 remover, ue(v)/se(v) Exp-Golomb & strict bounds)\n",
           g_checks);
    return 0;
}
