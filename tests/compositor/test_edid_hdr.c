#include "kira_edid_hdr.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool approx_eq(double a, double b, double eps) {
    return fabs(a - b) <= eps;
}

static void test_cta_hdr10_roundtrip(void) {
    uint8_t cta[KIRA_HDR_BLOCK_SIZE];
    kira_hdr_cta_build_params_t params;
    memset(&params, 0, sizeof(params));

    params.cta_revision           = 3U;
    params.cta_flags              = 0xF1U; /* Underscan + Audio + YCbCr444/422 + 1 native DTD */
    params.include_dummy_video_db = true;
    params.include_dummy_audio_db = true;
    params.include_hdr_block      = true;
    params.eotf_flags             = KIRA_HDR_EOTF_SDR |
                                    KIRA_HDR_EOTF_SMPTE_ST2084_PQ |
                                    KIRA_HDR_EOTF_HLG;
    params.static_metadata_flags  = KIRA_HDR_SM_TYPE1;
    params.luma_field_count       = 3U;
    params.max_cll_cv             = 128U; /* 50 * 2^(128/32) = 50 * 16 = 800.0 nits */
    params.max_fall_cv            = 96U;  /* 50 * 2^(96/32)  = 50 * 8  = 400.0 nits */
    params.min_luma_cv            = 51U;  /* 800 * (51/255)^2 / 100 = 800 * 0.04 / 100 = 0.32 nits */

    assert(kira_hdr_build_cta_block(&params, cta) == KIRA_HDR_OK);
    assert(cta[0] == KIRA_HDR_CTA_EXT_TAG);
    assert(kira_hdr_verify_checksum(cta));

    kira_hdr_cta_info_t info;
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_OK);
    assert(info.cta_revision == 3U);
    assert(info.cta_flags == 0xF1U);
    assert(info.data_block_count == 3U); /* Video + Audio + HDR Static Metadata */
    assert(info.dtd_offset == 4U + 4U + 4U + 7U);

    assert(info.hdr.present);
    assert(info.hdr.eotf_sdr);
    assert(!info.hdr.eotf_hdr_trad);
    assert(info.hdr.eotf_pq);
    assert(info.hdr.eotf_hlg);
    assert(info.hdr.static_metadata_type1);

    assert(info.hdr.has_max_cll);
    assert(info.hdr.has_max_fall);
    assert(info.hdr.has_min_luma);
    assert(approx_eq(info.hdr.max_cll_nits, 800.0, 1e-6));
    assert(approx_eq(info.hdr.max_fall_nits, 400.0, 1e-6));
    assert(approx_eq(info.hdr.min_luma_nits, 0.32, 1e-6));
}

static void test_luma_formulas_and_partial_hdr_blocks(void) {
    /* Exact powers of two in CTA-861 formula: 50 * 2^(cv/32) */
    assert(approx_eq(kira_hdr_decode_max_luma_nits(0U), 0.0, 1e-9));
    assert(approx_eq(kira_hdr_decode_max_luma_nits(32U), 100.0, 1e-9));
    assert(approx_eq(kira_hdr_decode_max_luma_nits(64U), 200.0, 1e-9));
    assert(approx_eq(kira_hdr_decode_max_luma_nits(128U), 800.0, 1e-9));
    assert(approx_eq(kira_hdr_decode_max_luma_nits(192U), 3200.0, 1e-9));

    /* Encode/decode round-trip for 1000-nit HDR10 panel and 0.05-nit black floor */
    uint8_t cv_1000 = kira_hdr_encode_max_luma_cv(1000.0);
    double nits_1000 = kira_hdr_decode_max_luma_nits(cv_1000);
    assert(approx_eq(nits_1000, 1000.0, 15.0));

    uint8_t cv_min = kira_hdr_encode_min_luma_cv(0.05, nits_1000);
    double min_nits = kira_hdr_decode_min_luma_nits(cv_min, nits_1000);
    assert(approx_eq(min_nits, 0.05, 0.01));

    /* HDR block with 0 optional luminance fields (length == 3) */
    uint8_t cta[KIRA_HDR_BLOCK_SIZE];
    kira_hdr_cta_build_params_t params;
    memset(&params, 0, sizeof(params));
    params.include_hdr_block     = true;
    params.eotf_flags            = KIRA_HDR_EOTF_HDR_TRAD | KIRA_HDR_EOTF_SMPTE_ST2084_PQ;
    params.static_metadata_flags = KIRA_HDR_SM_TYPE1;
    params.luma_field_count      = 0U;

    assert(kira_hdr_build_cta_block(&params, cta) == KIRA_HDR_OK);
    kira_hdr_cta_info_t info;
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_OK);
    assert(info.hdr.present);
    assert(info.hdr.eotf_hdr_trad);
    assert(info.hdr.eotf_pq);
    assert(!info.hdr.eotf_sdr);
    assert(!info.hdr.has_max_cll);
    assert(!info.hdr.has_max_fall);
    assert(!info.hdr.has_min_luma);
    assert(approx_eq(info.hdr.max_cll_nits, 0.0, 1e-9));

    /* CTA block with no Data Block Collection (dtd_offset == 4) */
    memset(&params, 0, sizeof(params));
    params.include_hdr_block = false;
    assert(kira_hdr_build_cta_block(&params, cta) == KIRA_HDR_OK);
    assert(cta[2] == 4U);
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_OK);
    assert(info.data_block_count == 0U);
    assert(!info.hdr.present);
}

static void test_vrr_range_limits_parser(void) {
    /* Case 1: Standard 48-144 Hz FreeSync/Adaptive-Sync panel */
    kira_hdr_vrr_range_t in_vrr;
    memset(&in_vrr, 0, sizeof(in_vrr));
    in_vrr.min_vfreq_hz        = 48U;
    in_vrr.max_vfreq_hz        = 144U;
    in_vrr.min_hfreq_khz       = 30U;
    in_vrr.max_hfreq_khz       = 250U;
    in_vrr.max_pixel_clock_mhz = 600U;
    in_vrr.timing_flags        = 0x01U;

    uint8_t desc[KIRA_HDR_DESC_SIZE];
    assert(kira_hdr_build_range_descriptor(&in_vrr, desc) == KIRA_HDR_OK);

    kira_hdr_vrr_range_t out_vrr;
    assert(kira_hdr_parse_range_descriptor(desc, &out_vrr) == KIRA_HDR_OK);
    assert(out_vrr.present);
    assert(out_vrr.min_vfreq_hz == 48U);
    assert(out_vrr.max_vfreq_hz == 144U);
    assert(out_vrr.min_hfreq_khz == 30U);
    assert(out_vrr.max_hfreq_khz == 250U);
    assert(out_vrr.max_pixel_clock_mhz == 600U);
    assert(out_vrr.is_vrr_capable);

    /* Case 2: Boundary VRR threshold: diff == 20 -> capable; diff == 19 -> not capable */
    in_vrr.min_vfreq_hz = 48U;
    in_vrr.max_vfreq_hz = 68U;
    assert(kira_hdr_build_range_descriptor(&in_vrr, desc) == KIRA_HDR_OK);
    assert(kira_hdr_parse_range_descriptor(desc, &out_vrr) == KIRA_HDR_OK);
    assert(out_vrr.is_vrr_capable);

    in_vrr.min_vfreq_hz = 50U;
    in_vrr.max_vfreq_hz = 69U;
    assert(kira_hdr_build_range_descriptor(&in_vrr, desc) == KIRA_HDR_OK);
    assert(kira_hdr_parse_range_descriptor(desc, &out_vrr) == KIRA_HDR_OK);
    assert(!out_vrr.is_vrr_capable);

    /* Case 3: Fixed 60 Hz panel -> not VRR capable */
    in_vrr.min_vfreq_hz = 60U;
    in_vrr.max_vfreq_hz = 60U;
    assert(kira_hdr_build_range_descriptor(&in_vrr, desc) == KIRA_HDR_OK);
    assert(kira_hdr_parse_range_descriptor(desc, &out_vrr) == KIRA_HDR_OK);
    assert(!out_vrr.is_vrr_capable);

    /* Case 4: High-refresh 48-360 Hz panel using EDID 1.4 +255 Hz offset */
    in_vrr.min_vfreq_hz        = 48U;
    in_vrr.max_vfreq_hz        = 360U;
    in_vrr.min_hfreq_khz       = 30U;
    in_vrr.max_hfreq_khz       = 400U;
    in_vrr.max_pixel_clock_mhz = 1440U;
    assert(kira_hdr_build_range_descriptor(&in_vrr, desc) == KIRA_HDR_OK);
    assert(kira_hdr_parse_range_descriptor(desc, &out_vrr) == KIRA_HDR_OK);
    assert(out_vrr.min_vfreq_hz == 48U);
    assert(out_vrr.max_vfreq_hz == 360U);
    assert(out_vrr.max_hfreq_khz == 400U);
    assert(out_vrr.max_pixel_clock_mhz == 1440U);
    assert(out_vrr.is_vrr_capable);
}

static void test_full_edid_combined_parse(void) {
    uint8_t edid[KIRA_HDR_BLOCK_SIZE * 2U];

    kira_hdr_vrr_range_t vrr_in;
    memset(&vrr_in, 0, sizeof(vrr_in));
    vrr_in.min_vfreq_hz        = 40U;
    vrr_in.max_vfreq_hz        = 240U;
    vrr_in.min_hfreq_khz       = 30U;
    vrr_in.max_hfreq_khz       = 255U;
    vrr_in.max_pixel_clock_mhz = 1200U;
    assert(kira_hdr_build_base_block_with_vrr(&vrr_in, 1U, &edid[0]) == KIRA_HDR_OK);

    kira_hdr_cta_build_params_t cta_in;
    memset(&cta_in, 0, sizeof(cta_in));
    cta_in.include_dummy_video_db = true;
    cta_in.include_hdr_block      = true;
    cta_in.eotf_flags             = KIRA_HDR_EOTF_SDR | KIRA_HDR_EOTF_SMPTE_ST2084_PQ;
    cta_in.static_metadata_flags  = KIRA_HDR_SM_TYPE1;
    cta_in.luma_field_count       = 3U;
    cta_in.max_cll_cv             = 160U; /* 50 * 2^5 = 1600 nits */
    cta_in.max_fall_cv            = 128U; /* 50 * 2^4 = 800 nits */
    cta_in.min_luma_cv            = 25U;
    assert(kira_hdr_build_cta_block(&cta_in, &edid[KIRA_HDR_BLOCK_SIZE]) == KIRA_HDR_OK);

    kira_hdr_capabilities_t caps;
    assert(kira_hdr_parse_edid(edid, sizeof(edid), &caps) == KIRA_HDR_OK);
    assert(caps.has_cta_block);
    assert(caps.cta_blocks_parsed == 1U);
    assert(caps.cta.hdr.present);
    assert(caps.cta.hdr.eotf_pq);
    assert(approx_eq(caps.cta.hdr.max_cll_nits, 1600.0, 1e-6));
    assert(approx_eq(caps.cta.hdr.max_fall_nits, 800.0, 1e-6));
    assert(caps.vrr.present);
    assert(caps.vrr.min_vfreq_hz == 40U);
    assert(caps.vrr.max_vfreq_hz == 240U);
    assert(caps.vrr.max_pixel_clock_mhz == 1200U);
    assert(caps.vrr.is_vrr_capable);
}

static void test_error_handling(void) {
    uint8_t cta[KIRA_HDR_BLOCK_SIZE];
    kira_hdr_cta_build_params_t params;
    memset(&params, 0, sizeof(params));
    params.include_hdr_block = true;
    params.eotf_flags        = KIRA_HDR_EOTF_SMPTE_ST2084_PQ;
    assert(kira_hdr_build_cta_block(&params, cta) == KIRA_HDR_OK);

    kira_hdr_cta_info_t info;

    /* NULL arguments */
    assert(kira_hdr_parse_cta_block(NULL, &info) == KIRA_HDR_ERR_ARGS);
    assert(kira_hdr_parse_cta_block(cta, NULL) == KIRA_HDR_ERR_ARGS);

    /* Bad checksum */
    cta[127] ^= 0x01U;
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_ERR_CHECKSUM);
    cta[127] = kira_hdr_compute_checksum(cta);

    /* Bad extension tag */
    cta[0] = 0x70U; /* DisplayID, not CTA-861 */
    cta[127] = kira_hdr_compute_checksum(cta);
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_ERR_TAG);
    cta[0] = KIRA_HDR_CTA_EXT_TAG;

    /* Invalid dtd_offset (2 is inside the 4-byte CTA header) */
    cta[2] = 2U;
    cta[127] = kira_hdr_compute_checksum(cta);
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_ERR_MALFORMED);

    /* Truncated DBC entry exceeding dtd_offset */
    cta[2] = 6U; /* Header at [4] claims length 3 -> needs bytes [4..7], overflows 6 */
    cta[127] = kira_hdr_compute_checksum(cta);
    assert(kira_hdr_parse_cta_block(cta, &info) == KIRA_HDR_ERR_MALFORMED);

    /* Non-0xFD descriptor rejected */
    uint8_t bad_desc[KIRA_HDR_DESC_SIZE];
    memset(bad_desc, 0, sizeof(bad_desc));
    bad_desc[3] = 0xFCU; /* Monitor Name, not Range Limits */
    kira_hdr_vrr_range_t vrr;
    assert(kira_hdr_parse_range_descriptor(bad_desc, &vrr) == KIRA_HDR_ERR_TAG);

    /* Inverted VRR min/max rejected */
    bad_desc[3] = KIRA_HDR_DESC_TAG_RANGE_LIMITS;
    bad_desc[5] = 144U;
    bad_desc[6] = 60U;
    assert(kira_hdr_parse_range_descriptor(bad_desc, &vrr) == KIRA_HDR_ERR_MALFORMED);
}

int main(void) {
    test_cta_hdr10_roundtrip();
    test_luma_formulas_and_partial_hdr_blocks();
    test_vrr_range_limits_parser();
    test_full_edid_combined_parse();
    test_error_handling();

    printf("PASS: test_edid_hdr (5 suites: CTA-861 HDR10 roundtrip, luminance formulas, VRR/0xFD range limits, full EDID parse, error handling)\n");
    return 0;
}
