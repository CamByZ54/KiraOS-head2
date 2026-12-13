#include "kira_iccp.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool approx_eq(double a, double b, double eps) {
    return fabs(a - b) <= eps;
}

static void test_icc_v4_header_and_tags_roundtrip(void) {
    uint8_t buf[1024];
    size_t profile_len = 0U;

    const uint8_t desc_payload[] = "KiraOS Display P3 v4";
    const uint8_t wtpt_payload[20] = {
        'X', 'Y', 'Z', ' ', 0, 0, 0, 0,
        0x00, 0x00, 0xF3, 0x51, /* D65 X ~ 0.95045 */
        0x00, 0x01, 0x00, 0x00, /* D65 Y = 1.00000 */
        0x00, 0x01, 0x16, 0xCC  /* D65 Z ~ 1.08905 */
    };
    const uint8_t cprt_payload[] = "KiraOS"; /* Non-4-byte multiple to test padding */

    const kira_iccp_build_tag_t tags[] = {
        { KIRA_ICCP_TAG_DESC, desc_payload, (uint32_t)sizeof(desc_payload) },
        { KIRA_ICCP_TAG_WTPT, wtpt_payload, (uint32_t)sizeof(wtpt_payload) },
        { KIRA_ICCP_TAG_CPRT, cprt_payload, (uint32_t)sizeof(cprt_payload) }
    };

    kira_iccp_build_params_t params;
    memset(&params, 0, sizeof(params));
    params.preferred_cmm       = KIRA_ICCP_FOURCC('K', 'I', 'R', 'A');
    params.version_major       = 4U;
    params.version_minor       = 4U;
    params.version_bugfix      = 0U;
    params.device_class        = KIRA_ICCP_CLASS_MNTR;
    params.color_space         = KIRA_ICCP_CS_RGB;
    params.pcs                 = KIRA_ICCP_CS_XYZ;
    params.created.year        = 2026U;
    params.created.month       = 12U;
    params.created.day         = 7U;
    params.created.hour        = 8U;
    params.created.minute      = 22U;
    params.created.second      = 52U;
    params.primary_platform    = KIRA_ICCP_FOURCC('K', 'I', 'R', 'A');
    params.device_manufacturer = KIRA_ICCP_FOURCC('K', 'R', 'O', 'S');
    params.device_model        = KIRA_ICCP_FOURCC('P', '3', 'D', '1');
    params.rendering_intent    = KIRA_ICCP_INTENT_REL_COLORIMETRIC;
    params.profile_creator     = KIRA_ICCP_FOURCC('K', 'I', 'R', 'A');
    for (size_t i = 0U; i < sizeof(params.profile_id); ++i) {
        params.profile_id[i] = (uint8_t)(0xA0U + i);
    }

    assert(kira_iccp_build_profile(&params, tags, 3U, buf, sizeof(buf), &profile_len) == KIRA_ICCP_OK);
    assert(profile_len > KIRA_ICCP_MIN_PROFILE_SIZE);
    /* Verify "acsp" signature at byte offset 36 */
    assert(memcmp(buf + 36, "acsp", 4) == 0);

    kira_iccp_profile_t prof;
    assert(kira_iccp_parse_profile(buf, profile_len, &prof) == KIRA_ICCP_OK);

    assert(prof.header.profile_size == (uint32_t)profile_len);
    assert(prof.header.version_major == 4U);
    assert(prof.header.version_minor == 4U);
    assert(prof.header.version_bugfix == 0U);
    assert(prof.header.device_class == KIRA_ICCP_CLASS_MNTR);
    assert(prof.header.color_space == KIRA_ICCP_CS_RGB);
    assert(prof.header.pcs == KIRA_ICCP_CS_XYZ);
    assert(prof.header.signature == KIRA_ICCP_SIGNATURE_ACSP);
    assert(prof.header.rendering_intent == KIRA_ICCP_INTENT_REL_COLORIMETRIC);
    assert(prof.header.created.year == 2026U && prof.header.created.month == 12U && prof.header.created.day == 7U);
    assert(memcmp(prof.header.profile_id, params.profile_id, 16U) == 0);

    /* Verify D50 PCS illuminant s15Fixed16Number decoding */
    assert(prof.header.pcs_illuminant.raw_x == KIRA_ICCP_D50_X_FIXED);
    assert(prof.header.pcs_illuminant.raw_y == KIRA_ICCP_D50_Y_FIXED);
    assert(prof.header.pcs_illuminant.raw_z == KIRA_ICCP_D50_Z_FIXED);
    assert(kira_iccp_is_d50_illuminant(&prof.header.pcs_illuminant, 1e-4));

    /* Verify 4CC string formatting */
    char fourcc_str[5];
    kira_iccp_fourcc_to_str(prof.header.device_class, fourcc_str);
    assert(strcmp(fourcc_str, "mntr") == 0);
    kira_iccp_fourcc_to_str(prof.header.color_space, fourcc_str);
    assert(strcmp(fourcc_str, "RGB ") == 0);

    /* Verify tag table records and 4-byte alignment */
    assert(prof.tag_count == 3U);
    assert(prof.stored_tag_count == 3U);

    kira_iccp_tag_record_t rec;
    assert(kira_iccp_find_tag(&prof, KIRA_ICCP_TAG_DESC, &rec) == KIRA_ICCP_OK);
    assert(rec.size == (uint32_t)sizeof(desc_payload));
    assert((rec.offset % 4U) == 0U);
    assert(memcmp(buf + rec.offset, desc_payload, rec.size) == 0);

    assert(kira_iccp_find_tag(&prof, KIRA_ICCP_TAG_WTPT, &rec) == KIRA_ICCP_OK);
    assert(rec.size == (uint32_t)sizeof(wtpt_payload));
    assert((rec.offset % 4U) == 0U);

    assert(kira_iccp_find_tag(&prof, KIRA_ICCP_TAG_CPRT, &rec) == KIRA_ICCP_OK);
    assert(rec.size == (uint32_t)sizeof(cprt_payload));
    assert((rec.offset % 4U) == 0U);
    assert(memcmp(buf + rec.offset, cprt_payload, rec.size) == 0);

    assert(kira_iccp_find_tag(&prof, KIRA_ICCP_TAG_CHAD, &rec) == KIRA_ICCP_ERR_NOT_FOUND);
}

static void test_device_classes_and_validation_errors(void) {
    uint8_t buf[256];
    size_t len = 0U;
    kira_iccp_build_params_t params;
    kira_iccp_profile_t prof;

    /* Valid scnr + XYZ + saturation intent */
    memset(&params, 0, sizeof(params));
    params.device_class     = KIRA_ICCP_CLASS_SCNR;
    params.color_space      = KIRA_ICCP_CS_XYZ;
    params.pcs              = KIRA_ICCP_CS_XYZ;
    params.rendering_intent = KIRA_ICCP_INTENT_SATURATION;
    assert(kira_iccp_build_profile(&params, NULL, 0U, buf, sizeof(buf), &len) == KIRA_ICCP_OK);
    assert(len == KIRA_ICCP_MIN_PROFILE_SIZE);
    assert(kira_iccp_parse_profile(buf, len, &prof) == KIRA_ICCP_OK);
    assert(prof.header.device_class == KIRA_ICCP_CLASS_SCNR);
    assert(prof.header.color_space == KIRA_ICCP_CS_XYZ);
    assert(prof.header.rendering_intent == KIRA_ICCP_INTENT_SATURATION);

    /* Valid prtr + RGB + absolute colorimetric intent */
    memset(&params, 0, sizeof(params));
    params.device_class     = KIRA_ICCP_CLASS_PRTR;
    params.color_space      = KIRA_ICCP_CS_RGB;
    params.rendering_intent = KIRA_ICCP_INTENT_ABS_COLORIMETRIC;
    assert(kira_iccp_build_profile(&params, NULL, 0U, buf, sizeof(buf), &len) == KIRA_ICCP_OK);
    assert(kira_iccp_parse_profile(buf, len, &prof) == KIRA_ICCP_OK);
    assert(prof.header.device_class == KIRA_ICCP_CLASS_PRTR);
    assert(prof.header.rendering_intent == KIRA_ICCP_INTENT_ABS_COLORIMETRIC);

    /* Corrupt "acsp" signature */
    uint8_t bad[256];
    memcpy(bad, buf, len);
    bad[36] = 'X';
    assert(kira_iccp_parse_profile(bad, len, &prof) == KIRA_ICCP_ERR_SIGNATURE);

    /* Invalid rendering intent (4) */
    memcpy(bad, buf, len);
    bad[67] = 4U;
    assert(kira_iccp_parse_profile(bad, len, &prof) == KIRA_ICCP_ERR_INTENT);

    /* Non-D50 PCS illuminant */
    memcpy(bad, buf, len);
    bad[68] = 0x00U; bad[69] = 0x02U; bad[70] = 0x00U; bad[71] = 0x00U; /* X = 2.0 */
    assert(kira_iccp_parse_profile(bad, len, &prof) == KIRA_ICCP_ERR_ILLUMINANT);

    /* Invalid device class */
    memcpy(bad, buf, len);
    bad[12] = 'x'; bad[13] = 'y'; bad[14] = 'z'; bad[15] = 'z';
    assert(kira_iccp_parse_profile(bad, len, &prof) == KIRA_ICCP_ERR_DEVICE_CLASS);

    /* Truncated buffer */
    assert(kira_iccp_parse_profile(buf, 64U, &prof) == KIRA_ICCP_ERR_SIZE);

    /* Out-of-bounds tag count */
    memcpy(bad, buf, len);
    bad[131] = 5U; /* Claims 5 tags in a 132-byte profile */
    assert(kira_iccp_parse_profile(bad, len, &prof) == KIRA_ICCP_ERR_TAG_TABLE);
}

static void test_srgb_transfer_functions(void) {
    /* Endpoints and out-of-range clamping */
    assert(approx_eq(kira_iccp_srgb_to_linear(0.0), 0.0, 1e-12));
    assert(approx_eq(kira_iccp_srgb_to_linear(1.0), 1.0, 1e-12));
    assert(approx_eq(kira_iccp_srgb_to_linear(-0.5), 0.0, 1e-12));
    assert(approx_eq(kira_iccp_srgb_to_linear(1.5), 1.0, 1e-12));

    assert(approx_eq(kira_iccp_linear_to_srgb(0.0), 0.0, 1e-12));
    assert(approx_eq(kira_iccp_linear_to_srgb(1.0), 1.0, 1e-12));
    assert(approx_eq(kira_iccp_linear_to_srgb(-0.2), 0.0, 1e-12));
    assert(approx_eq(kira_iccp_linear_to_srgb(2.0), 1.0, 1e-12));

    /* Linear toe segment */
    assert(approx_eq(kira_iccp_srgb_to_linear(0.02584), 0.002, 1e-9));
    assert(approx_eq(kira_iccp_linear_to_srgb(0.002), 0.02584, 1e-9));

    /* Mid-gray sRGB 0.5 -> ~0.21404114 linear */
    double lin_mid = kira_iccp_srgb_to_linear(0.5);
    assert(approx_eq(lin_mid, 0.214041140482, 1e-9));
    assert(approx_eq(kira_iccp_linear_to_srgb(lin_mid), 0.5, 1e-9));

    /* Full sweep round-trip */
    for (int i = 0; i <= 255; ++i) {
        double s = (double)i / 255.0;
        double l = kira_iccp_srgb_to_linear(s);
        double back = kira_iccp_linear_to_srgb(l);
        assert(approx_eq(back, s, 1e-7));
    }
}

static void test_wide_gamut_srgb_p3_matrices(void) {
    kira_iccp_mat3_t m_s2p, m_p2s;
    kira_iccp_get_srgb_to_p3_matrix(&m_s2p);
    kira_iccp_get_p3_to_srgb_matrix(&m_p2s);

    /* Verify M_srgb_to_p3 * M_p3_to_srgb == I */
    for (int r = 0; r < 3; ++r) {
        for (int c = 0; c < 3; ++c) {
            double acc = 0.0;
            for (int k = 0; k < 3; ++k) {
                acc += m_s2p.m[r][k] * m_p2s.m[k][c];
            }
            double expected = (r == c) ? 1.0 : 0.0;
            assert(approx_eq(acc, expected, 1e-8));
        }
    }

    /* D65 White & Black invariance */
    kira_iccp_rgb_t white = { 1.0, 1.0, 1.0 };
    kira_iccp_rgb_t black = { 0.0, 0.0, 0.0 };
    kira_iccp_rgb_t w_p3  = kira_iccp_srgb_to_display_p3(white);
    kira_iccp_rgb_t b_p3  = kira_iccp_srgb_to_display_p3(black);
    assert(approx_eq(w_p3.r, 1.0, 1e-7) && approx_eq(w_p3.g, 1.0, 1e-7) && approx_eq(w_p3.b, 1.0, 1e-7));
    assert(approx_eq(b_p3.r, 0.0, 1e-12) && approx_eq(b_p3.g, 0.0, 1e-12) && approx_eq(b_p3.b, 0.0, 1e-12));

    /* sRGB primary Red (1, 0, 0) lies strictly inside Display P3 gamut */
    kira_iccp_rgb_t srgb_red   = { 1.0, 0.0, 0.0 };
    kira_iccp_rgb_t p3_red_lin = kira_iccp_linear_srgb_to_p3(srgb_red);
    assert(approx_eq(p3_red_lin.r, 0.8224619687, 1e-7));
    assert(approx_eq(p3_red_lin.g, 0.0331941989, 1e-7));
    assert(approx_eq(p3_red_lin.b, 0.0170826307, 1e-7));

    /* Round-trip sRGB -> Display P3 -> sRGB for in-gamut colors */
    kira_iccp_rgb_t srgb_samples[] = {
        { 1.0, 0.0, 0.0 },
        { 0.0, 1.0, 0.0 },
        { 0.0, 0.0, 1.0 },
        { 0.25, 0.50, 0.75 },
        { 0.85, 0.42, 0.19 }
    };
    for (size_t i = 0U; i < sizeof(srgb_samples) / sizeof(srgb_samples[0]); ++i) {
        kira_iccp_rgb_t p3   = kira_iccp_srgb_to_display_p3(srgb_samples[i]);
        kira_iccp_rgb_t back = kira_iccp_display_p3_to_srgb(p3);
        assert(approx_eq(back.r, srgb_samples[i].r, 1e-6));
        assert(approx_eq(back.g, srgb_samples[i].g, 1e-6));
        assert(approx_eq(back.b, srgb_samples[i].b, 1e-6));
    }

    /* Out-of-sRGB-gamut Display P3 pure red (1, 0, 0) clamps cleanly to [0, 1] */
    kira_iccp_rgb_t p3_pure_red = { 1.0, 0.0, 0.0 };
    kira_iccp_rgb_t unclamped   = kira_iccp_mat3_mul_rgb(&m_p2s, p3_pure_red, false);
    assert(unclamped.r > 1.22 && unclamped.g < 0.0 && unclamped.b < 0.0);

    kira_iccp_rgb_t clamped = kira_iccp_display_p3_to_srgb(p3_pure_red);
    assert(approx_eq(clamped.r, 1.0, 1e-12));
    assert(approx_eq(clamped.g, 0.0, 1e-12));
    assert(approx_eq(clamped.b, 0.0, 1e-12));
}

int main(void) {
    test_icc_v4_header_and_tags_roundtrip();
    test_device_classes_and_validation_errors();
    test_srgb_transfer_functions();
    test_wide_gamut_srgb_p3_matrices();

    printf("PASS: test_iccp (ICC v4 header/tags, D50 s15Fixed16, sRGB<->Linear, sRGB<->Display P3)\n");
    return 0;
}
