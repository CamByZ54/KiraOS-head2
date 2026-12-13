/*
 * KiraOS v0.1.0-alpha — Unit tests for RFC-W39 N148 Kira-ColorPipe
 * (Display P3 / sRGB / HDR PQ BT.2020 / TrueTone / Night Shift Q12 Pipeline)
 */

#include "kira_color_pipe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_checks;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void test_identity_srgb(void) {
    kira_cp_cfg_t cfg;
    kira_cp_ctx_t ctx;

    CHECK(kira_cp_default_cfg(&cfg) == KIRA_CP_OK, "default_cfg succeeds");
    CHECK(cfg.src_space == KIRA_CS_SRGB, "default src_space is sRGB");
    CHECK(cfg.dst_space == KIRA_CS_SRGB, "default dst_space is sRGB");
    CHECK(cfg.truetone_kelvin == 6500, "default truetone_kelvin is 6500K");
    CHECK(cfg.night_shift_pct == 0, "default night_shift_pct is 0");
    CHECK(cfg.contrast_boost == 0, "default contrast_boost is 0");

    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_OK, "init default succeeds");
    CHECK(ctx.is_identity, "default sRGB pipeline is identity");
    CHECK(ctx.initialized, "ctx marked initialized");

    /* Out-of-place transform */
    const uint8_t src[16] = {
          0,   0,   0,   0,
        255, 128,  64, 200,
         17,  99, 241, 123,
        255, 255, 255, 255
    };
    uint8_t dst[16];
    memset(dst, 0x5A, sizeof(dst));

    CHECK(kira_cp_transform_rgba8(&ctx, src, dst, 4U) == KIRA_CP_OK,
          "identity out-of-place transform succeeds");
    CHECK(memcmp(src, dst, sizeof(src)) == 0,
          "identity out-of-place output matches input bit-for-bit");

    /* In-place transform */
    uint8_t inplace[16];
    memcpy(inplace, src, sizeof(src));
    CHECK(kira_cp_transform_rgba8(&ctx, inplace, inplace, 4U) == KIRA_CP_OK,
          "identity in-place transform succeeds");
    CHECK(memcmp(src, inplace, sizeof(src)) == 0,
          "identity in-place output matches input bit-for-bit");

    /* Zero pixel count is a clean no-op */
    CHECK(kira_cp_transform_rgba8(&ctx, NULL, NULL, 0U) == KIRA_CP_OK,
          "zero pixel_count returns OK");
}

static void test_display_p3_gamut_mapping(void) {
    kira_cp_cfg_t cfg;
    kira_cp_ctx_t ctx_to_p3;
    kira_cp_ctx_t ctx_to_srgb;

    /* sRGB -> Display P3 */
    CHECK(kira_cp_default_cfg(&cfg) == KIRA_CP_OK, "default cfg for sRGB->P3");
    cfg.src_space = KIRA_CS_SRGB;
    cfg.dst_space = KIRA_CS_DISPLAY_P3;
    CHECK(kira_cp_init(&ctx_to_p3, &cfg) == KIRA_CP_OK, "init sRGB->P3 succeeds");
    CHECK(!ctx_to_p3.is_identity, "sRGB->P3 is not identity");
    CHECK(ctx_to_p3.has_gamut_xform, "sRGB->P3 enables gamut matrix");

    /*
     * Pure sRGB red (255, 0, 0) lies inside Display P3 gamut:
     *   R_p3 ~= 0.8225 * 255 ~= 210
     *   G_p3 ~= 0.0332 * 255 ~= 8
     *   B_p3 ~= 0.0171 * 255 ~= 4
     * Neutral gray (180, 180, 180) must remain exact (180, 180, 180) because
     * every D65 matrix row sums to 4096.
     */
    const uint8_t srgb_in[12] = {
        255,   0,   0, 211,
        180, 180, 180,  77,
        255, 255, 255, 255
    };
    uint8_t p3_out[12] = { 0 };
    CHECK(kira_cp_transform_rgba8(&ctx_to_p3, srgb_in, p3_out, 3U) == KIRA_CP_OK,
          "sRGB->P3 transform succeeds");

    CHECK(p3_out[0] >= 209 && p3_out[0] <= 211, "sRGB red -> P3 R ~= 210");
    CHECK(p3_out[1] >= 7   && p3_out[1] <= 9,   "sRGB red -> P3 G ~= 8");
    CHECK(p3_out[2] >= 3   && p3_out[2] <= 5,   "sRGB red -> P3 B ~= 4");
    CHECK(p3_out[3] == 211, "sRGB->P3 preserves alpha on pixel 0");

    CHECK(p3_out[4] == 180 && p3_out[5] == 180 && p3_out[6] == 180,
          "sRGB->P3 preserves D65 neutral gray exactly");
    CHECK(p3_out[7] == 77, "sRGB->P3 preserves alpha on pixel 1");
    CHECK(p3_out[8] == 255 && p3_out[9] == 255 && p3_out[10] == 255,
          "sRGB->P3 preserves D65 white exactly");

    /* Display P3 -> sRGB round-trip and out-of-gamut clamping */
    cfg.src_space = KIRA_CS_DISPLAY_P3;
    cfg.dst_space = KIRA_CS_SRGB;
    CHECK(kira_cp_init(&ctx_to_srgb, &cfg) == KIRA_CP_OK, "init P3->sRGB succeeds");

    uint8_t rt_srgb[12] = { 0 };
    CHECK(kira_cp_transform_rgba8(&ctx_to_srgb, p3_out, rt_srgb, 3U) == KIRA_CP_OK,
          "P3->sRGB round-trip transform succeeds");
    CHECK(rt_srgb[0] >= 253, "sRGB->P3->sRGB round-trip recovers red R");
    CHECK(rt_srgb[1] <= 2 && rt_srgb[2] <= 2, "sRGB->P3->sRGB round-trip keeps G/B near 0");
    CHECK(rt_srgb[4] == 180 && rt_srgb[5] == 180 && rt_srgb[6] == 180,
          "P3->sRGB preserves D65 neutral gray exactly");

    /* Pure Display P3 primary red (255, 0, 0) exceeds sRGB gamut -> clamps cleanly to (255, 0, 0) */
    uint8_t wide_p3[4] = { 255, 0, 0, 155 };
    CHECK(kira_cp_transform_rgba8(&ctx_to_srgb, wide_p3, wide_p3, 1U) == KIRA_CP_OK,
          "P3->sRGB out-of-gamut in-place succeeds");
    CHECK(wide_p3[0] == 255 && wide_p3[1] == 0 && wide_p3[2] == 0,
          "P3->sRGB out-of-gamut primary clamps cleanly to [0..255]");
    CHECK(wide_p3[3] == 155, "P3->sRGB preserves alpha");

    /* HDR PQ BT.2020 -> sRGB D65 gray invariance */
    cfg.src_space = KIRA_CS_HDR_PQ_BT2020;
    cfg.dst_space = KIRA_CS_SRGB;
    kira_cp_ctx_t ctx_2020;
    CHECK(kira_cp_init(&ctx_2020, &cfg) == KIRA_CP_OK, "init BT.2020->sRGB succeeds");
    uint8_t gray2020[4] = { 100, 100, 100, 88 };
    CHECK(kira_cp_transform_rgba8(&ctx_2020, gray2020, gray2020, 1U) == KIRA_CP_OK,
          "BT.2020->sRGB gray transform succeeds");
    CHECK(gray2020[0] == 100 && gray2020[1] == 100 && gray2020[2] == 100 && gray2020[3] == 88,
          "BT.2020->sRGB preserves D65 gray and alpha");
}

static void test_truetone_kelvin_and_gains(void) {
    uint16_t r = 0U, g = 0U, b = 0U;

    /* 6500K exact neutral */
    CHECK(kira_cp_kelvin_gains_q12(6500U, &r, &g, &b) == KIRA_CP_OK, "6500K gains OK");
    CHECK(r == 4096 && g == 4096 && b == 4096, "6500K gains are exact (4096, 4096, 4096)");

    /* 3200K warm */
    uint16_t r32 = 0U, g32 = 0U, b32 = 0U;
    CHECK(kira_cp_kelvin_gains_q12(3200U, &r32, &g32, &b32) == KIRA_CP_OK, "3200K gains OK");
    CHECK(r32 == 4096, "3200K R gain stays 4096");
    CHECK(g32 < 4096 && g32 > b32, "3200K G gain attenuated less than B");
    CHECK(b32 < 2500 && b32 > 0, "3200K B gain strongly attenuated");

    /* 7500K cool */
    uint16_t r75 = 0U, g75 = 0U, b75 = 0U;
    CHECK(kira_cp_kelvin_gains_q12(7500U, &r75, &g75, &b75) == KIRA_CP_OK, "7500K gains OK");
    CHECK(b75 == 4096 && r75 < g75 && g75 < b75, "7500K cool gains have R < G < B == 4096");

    /* Clamping below 2700K and above 7500K */
    uint16_t r_lo = 0U, g_lo = 0U, b_lo = 0U;
    uint16_t r_27 = 0U, g_27 = 0U, b_27 = 0U;
    CHECK(kira_cp_kelvin_gains_q12(1000U, &r_lo, &g_lo, &b_lo) == KIRA_CP_OK, "1000K clamps cleanly");
    CHECK(kira_cp_kelvin_gains_q12(2700U, &r_27, &g_27, &b_27) == KIRA_CP_OK, "2700K gains OK");
    CHECK(r_lo == r_27 && g_lo == g_27 && b_lo == b_27, "<2700K clamps to 2700K");

    uint16_t r_hi = 0U, g_hi = 0U, b_hi = 0U;
    CHECK(kira_cp_kelvin_gains_q12(12000U, &r_hi, &g_hi, &b_hi) == KIRA_CP_OK, "12000K clamps cleanly");
    CHECK(r_hi == r75 && g_hi == g75 && b_hi == b75, ">7500K clamps to 7500K");

    /* Pixel comparison: 3200K warm vs 6500K neutral on white */
    kira_cp_cfg_t cfg32, cfg65;
    kira_cp_ctx_t ctx32, ctx65;
    CHECK(kira_cp_default_cfg(&cfg32) == KIRA_CP_OK, "default cfg32");
    CHECK(kira_cp_default_cfg(&cfg65) == KIRA_CP_OK, "default cfg65");
    cfg32.truetone_kelvin = 3200U;
    cfg65.truetone_kelvin = 6500U;

    CHECK(kira_cp_init(&ctx32, &cfg32) == KIRA_CP_OK, "init 3200K");
    CHECK(kira_cp_init(&ctx65, &cfg65) == KIRA_CP_OK, "init 6500K");

    const uint8_t white[4] = { 255, 255, 255, 222 };
    uint8_t out32[4] = { 0 };
    uint8_t out65[4] = { 0 };
    CHECK(kira_cp_transform_rgba8(&ctx32, white, out32, 1U) == KIRA_CP_OK, "transform 3200K");
    CHECK(kira_cp_transform_rgba8(&ctx65, white, out65, 1U) == KIRA_CP_OK, "transform 6500K");

    CHECK(out65[0] == 255 && out65[1] == 255 && out65[2] == 255 && out65[3] == 222,
          "6500K neutral preserves white and alpha");
    CHECK(out32[0] == 255 && out32[1] < out65[1] && out32[2] < out32[1] && out32[3] == 222,
          "3200K TrueTone produces warm shift (R > G > B) and preserves alpha");
}

static void test_night_shift_and_contrast_clamping(void) {
    kira_cp_cfg_t cfg;
    kira_cp_ctx_t ctx50, ctx100;

    CHECK(kira_cp_default_cfg(&cfg) == KIRA_CP_OK, "default cfg for night shift");
    cfg.night_shift_pct = 50U;
    CHECK(kira_cp_init(&ctx50, &cfg) == KIRA_CP_OK, "init night shift 50%");

    cfg.night_shift_pct = 100U;
    CHECK(kira_cp_init(&ctx100, &cfg) == KIRA_CP_OK, "init night shift 100%");

    const uint8_t white[4] = { 255, 255, 255, 144 };
    uint8_t ns50[4] = { 0 };
    uint8_t ns100[4] = { 0 };

    CHECK(kira_cp_transform_rgba8(&ctx50, white, ns50, 1U) == KIRA_CP_OK, "transform NS 50%");
    CHECK(kira_cp_transform_rgba8(&ctx100, white, ns100, 1U) == KIRA_CP_OK, "transform NS 100%");

    CHECK(ns50[0] == 255 && ns100[0] == 255, "Night Shift keeps R at 255");
    CHECK(ns100[1] < ns50[1] && ns50[1] < 255, "Night Shift monotonically reduces G");
    CHECK(ns100[2] < ns50[2] && ns50[2] < 255, "Night Shift monotonically reduces B");
    CHECK(ns50[3] == 144 && ns100[3] == 144, "Night Shift preserves alpha");

    /* Contrast boost clamping at endpoints + midpoint preservation */
    CHECK(kira_cp_default_cfg(&cfg) == KIRA_CP_OK, "default cfg for contrast");
    cfg.contrast_boost = 50;
    kira_cp_ctx_t ctx_hi;
    CHECK(kira_cp_init(&ctx_hi, &cfg) == KIRA_CP_OK, "init +50 contrast boost");

    const uint8_t ramp[12] = {
         20,  20,  20,  10,
        128, 128, 128,  20,
        240, 240, 240,  30
    };
    uint8_t out_hi[12] = { 0 };
    CHECK(kira_cp_transform_rgba8(&ctx_hi, ramp, out_hi, 3U) == KIRA_CP_OK,
          "contrast boost transform succeeds");
    CHECK(out_hi[0] == 0, "contrast boost clamps dark shadow cleanly to 0");
    CHECK(out_hi[4] == 128, "contrast boost keeps midpoint 128 fixed");
    CHECK(out_hi[8] == 255, "contrast boost clamps bright highlight cleanly to 255");
    CHECK(out_hi[3] == 10 && out_hi[7] == 20 && out_hi[11] == 30,
          "contrast boost preserves alpha across all pixels");
}

static void test_alpha_preservation_sweep(void) {
    kira_cp_cfg_t cfg;
    kira_cp_ctx_t ctx;
    CHECK(kira_cp_default_cfg(&cfg) == KIRA_CP_OK, "default cfg for alpha sweep");
    cfg.src_space = KIRA_CS_DISPLAY_P3;
    cfg.dst_space = KIRA_CS_SRGB;
    cfg.truetone_kelvin = 3500U;
    cfg.night_shift_pct = 75U;
    cfg.contrast_boost = 20;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_OK, "init combined pipeline");

    uint8_t buf[256 * 4];
    for (size_t i = 0U; i < 256U; ++i) {
        buf[i * 4U + 0U] = (uint8_t)i;
        buf[i * 4U + 1U] = (uint8_t)(255U - i);
        buf[i * 4U + 2U] = (uint8_t)((i * 3U) & 0xFFU);
        buf[i * 4U + 3U] = (uint8_t)i;
    }

    CHECK(kira_cp_transform_rgba8(&ctx, buf, buf, 256U) == KIRA_CP_OK,
          "in-place combined transform on 256 pixels succeeds");
    for (size_t i = 0U; i < 256U; ++i) {
        CHECK(buf[i * 4U + 3U] == (uint8_t)i, "alpha byte preserved for all 0..255");
    }
}

static void test_invalid_args_and_selftest(void) {
    kira_cp_cfg_t cfg;
    kira_cp_ctx_t ctx;
    uint16_t r = 0U, g = 0U, b = 0U;
    uint8_t px[4] = { 10, 20, 30, 40 };

    /* NULL argument rejections */
    CHECK(kira_cp_default_cfg(NULL) == KIRA_CP_ERR_INVAL, "default_cfg(NULL) rejected");
    CHECK(kira_cp_kelvin_gains_q12(6500U, NULL, &g, &b) == KIRA_CP_ERR_INVAL,
          "kelvin_gains NULL r rejected");
    CHECK(kira_cp_kelvin_gains_q12(6500U, &r, NULL, &b) == KIRA_CP_ERR_INVAL,
          "kelvin_gains NULL g rejected");
    CHECK(kira_cp_kelvin_gains_q12(6500U, &r, &g, NULL) == KIRA_CP_ERR_INVAL,
          "kelvin_gains NULL b rejected");

    CHECK(kira_cp_default_cfg(&cfg) == KIRA_CP_OK, "valid cfg for invalid init tests");
    CHECK(kira_cp_init(NULL, &cfg) == KIRA_CP_ERR_INVAL, "init(NULL, cfg) rejected");
    CHECK(kira_cp_init(&ctx, NULL) == KIRA_CP_ERR_INVAL, "init(ctx, NULL) rejected");

    /* Out-of-range cfg parameters */
    cfg.src_space = (kira_color_space_t)99;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "invalid src_space rejected");

    (void)kira_cp_default_cfg(&cfg);
    cfg.dst_space = (kira_color_space_t)99;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "invalid dst_space rejected");

    (void)kira_cp_default_cfg(&cfg);
    cfg.truetone_kelvin = 2699U;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "kelvin < 2700 rejected");

    (void)kira_cp_default_cfg(&cfg);
    cfg.truetone_kelvin = 7501U;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "kelvin > 7500 rejected");

    (void)kira_cp_default_cfg(&cfg);
    cfg.night_shift_pct = 101U;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "night_shift_pct > 100 rejected");

    (void)kira_cp_default_cfg(&cfg);
    cfg.contrast_boost = -51;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "contrast_boost < -50 rejected");

    (void)kira_cp_default_cfg(&cfg);
    cfg.contrast_boost = 51;
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_ERR_RANGE, "contrast_boost > 50 rejected");

    /* Uninitialized / NULL context & buffer rejections */
    memset(&ctx, 0, sizeof(ctx));
    CHECK(kira_cp_transform_rgba8(&ctx, px, px, 1U) == KIRA_CP_ERR_INVAL,
          "uninitialized ctx rejected");
    CHECK(kira_cp_transform_rgba8(NULL, px, px, 1U) == KIRA_CP_ERR_INVAL,
          "NULL ctx rejected");

    (void)kira_cp_default_cfg(&cfg);
    CHECK(kira_cp_init(&ctx, &cfg) == KIRA_CP_OK, "valid ctx initialized");
    CHECK(kira_cp_transform_rgba8(&ctx, NULL, px, 1U) == KIRA_CP_ERR_INVAL,
          "NULL src with count > 0 rejected");
    CHECK(kira_cp_transform_rgba8(&ctx, px, NULL, 1U) == KIRA_CP_ERR_INVAL,
          "NULL dst with count > 0 rejected");
    CHECK(kira_cp_transform_rgba8(&ctx, px, px, (SIZE_MAX / 4U) + 1U) == KIRA_CP_ERR_RANGE,
          "pixel_count overflow rejected");

    /* Built-in selftest */
    CHECK(kira_color_pipe_selftest() == 0, "kira_color_pipe_selftest() == 0");
}

int main(void) {
    test_identity_srgb();
    test_display_p3_gamut_mapping();
    test_truetone_kelvin_and_gains();
    test_night_shift_and_contrast_clamping();
    test_alpha_preservation_sweep();
    test_invalid_args_and_selftest();

    printf("PASS: test_color_pipe (%d checks: sRGB identity, Display P3/BT.2020 gamut, TrueTone Q12, Night Shift, contrast, alpha, selftest)\n",
           g_checks);
    return 0;
}
