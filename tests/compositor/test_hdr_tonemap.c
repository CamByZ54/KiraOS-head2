/*
 * KiraOS v3.0.0 — Unit tests for HDR-to-SDR Tone-Mapping Engine
 */

#include "kira_hdr_tonemap.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static int g_checks = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_checks;                                                           \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

#define CHECK_NEAR(actual, expected, tol, msg)                                \
    do {                                                                      \
        double _a = (double)(actual);                                         \
        double _e = (double)(expected);                                       \
        double _t = (double)(tol);                                            \
        ++g_checks;                                                           \
        if (isnan(_a) || fabs(_a - _e) > _t) {                                \
            fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, expected %.6f)\n",   \
                    __FILE__, __LINE__, (msg), _a, _e);                       \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static void test_pq_eotf_oetf(void) {
    /* Exact endpoints and clamping */
    CHECK_NEAR(kira_tonemap_pq_to_nits(0.0f), 0.0f, 1e-6, "PQ(0) == 0 nits");
    CHECK_NEAR(kira_tonemap_pq_to_nits(1.0f), 10000.0f, 1e-3, "PQ(1) == 10000 nits");
    CHECK_NEAR(kira_tonemap_pq_to_nits(-0.5f), 0.0f, 1e-6, "PQ(<0) clamps to 0");
    CHECK_NEAR(kira_tonemap_pq_to_nits(1.5f), 10000.0f, 1e-3, "PQ(>1) clamps to 10000");
    CHECK_NEAR(kira_tonemap_pq_to_nits(NAN), 0.0f, 1e-6, "PQ(NaN) == 0");

    CHECK_NEAR(kira_tonemap_nits_to_pq(0.0f), 0.0f, 1e-6, "nits_to_pq(0) == 0");
    CHECK_NEAR(kira_tonemap_nits_to_pq(10000.0f), 1.0f, 1e-6, "nits_to_pq(10000) == 1");
    CHECK_NEAR(kira_tonemap_nits_to_pq(-10.0f), 0.0f, 1e-6, "nits_to_pq(<0) == 0");
    CHECK_NEAR(kira_tonemap_nits_to_pq(25000.0f), 1.0f, 1e-6, "nits_to_pq(>10000) == 1");
    CHECK_NEAR(kira_tonemap_nits_to_pq(NAN), 0.0f, 1e-6, "nits_to_pq(NaN) == 0");

    /* Official ST 2084 reference points */
    CHECK_NEAR(kira_tonemap_nits_to_pq(100.0f), 0.5080784f, 1e-5, "100 nits -> ~0.50808 PQ");
    CHECK_NEAR(kira_tonemap_nits_to_pq(203.0f), 0.5806889f, 1e-5, "203 nits -> ~0.58069 PQ");
    CHECK_NEAR(kira_tonemap_nits_to_pq(1000.0f), 0.7518271f, 1e-5, "1000 nits -> ~0.75183 PQ");
    CHECK_NEAR(kira_tonemap_nits_to_pq(4000.0f), 0.9025724f, 1e-5, "4000 nits -> ~0.90257 PQ");

    /* Round-trip accuracy across full dynamic range */
    const float test_nits[] = {
        0.005f, 0.05f, 0.5f, 1.0f, 18.0f, 100.0f, 203.0f, 500.0f,
        1000.0f, 2000.0f, 4000.0f, 7500.0f, 9999.0f
    };
    float prev_pq = -1.0f;
    for (size_t i = 0; i < sizeof(test_nits) / sizeof(test_nits[0]); ++i) {
        float pq = kira_tonemap_nits_to_pq(test_nits[i]);
        float rt = kira_tonemap_pq_to_nits(pq);
        CHECK(pq > prev_pq, "PQ OETF strictly monotonic");
        prev_pq = pq;
        float tol = (test_nits[i] * 1e-4f) + 1e-4f;
        CHECK_NEAR(rt, test_nits[i], tol, "PQ round-trip accuracy");
    }
}

static void test_hlg_transfers(void) {
    CHECK_NEAR(kira_tonemap_hlg_oetf(0.0f), 0.0f, 1e-6, "HLG OETF(0) == 0");
    CHECK_NEAR(kira_tonemap_hlg_oetf(1.0f / 12.0f), 0.5f, 1e-5, "HLG OETF(1/12) == 0.5");
    CHECK_NEAR(kira_tonemap_hlg_oetf(1.0f), 1.0f, 1e-5, "HLG OETF(1) == 1");
    CHECK_NEAR(kira_tonemap_hlg_inv_oetf(0.5f), 1.0f / 12.0f, 1e-5, "HLG inv_oetf(0.5) == 1/12");

    /* Round-trip across both piecewise segments */
    const float samples[] = { 0.01f, 0.05f, 1.0f / 12.0f, 0.2f, 0.5f, 0.85f, 1.0f };
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); ++i) {
        float sig = kira_tonemap_hlg_oetf(samples[i]);
        float rt = kira_tonemap_hlg_inv_oetf(sig);
        CHECK_NEAR(rt, samples[i], 1e-5, "HLG OETF/inv_OETF round-trip");
    }

    /* ITU-R BT.2100 system gamma at 1000 nits is 1.2 */
    CHECK_NEAR(kira_tonemap_hlg_system_gamma(1000.0f), 1.2f, 1e-6, "HLG gamma(1000) == 1.2");

    /* Non-finite nominal_peak_nits falls back cleanly to default 1000 nits (gamma == 1.2) */
    CHECK_NEAR(kira_tonemap_hlg_system_gamma(INFINITY), 1.2f, 1e-6, "HLG gamma(+Inf) falls back to 1.2");
    CHECK_NEAR(kira_tonemap_hlg_system_gamma(-INFINITY), 1.2f, 1e-6, "HLG gamma(-Inf) falls back to 1.2");
    CHECK_NEAR(kira_tonemap_hlg_system_gamma(NAN), 1.2f, 1e-6, "HLG gamma(NaN) falls back to 1.2");

    /* Full HLG EOTF on white produces nominal peak nits */
    kira_tonemap_rgb_t white = { 1.0f, 1.0f, 1.0f };
    kira_tonemap_rgb_t out_w = kira_tonemap_hlg_to_nits_rgb(white, 1000.0f);
    CHECK_NEAR(out_w.r, 1000.0f, 1e-2, "HLG white R == 1000 nits");
    CHECK_NEAR(out_w.g, 1000.0f, 1e-2, "HLG white G == 1000 nits");
    CHECK_NEAR(out_w.b, 1000.0f, 1e-2, "HLG white B == 1000 nits");

    kira_tonemap_rgb_t out_inf = kira_tonemap_hlg_to_nits_rgb(white, INFINITY);
    CHECK_NEAR(out_inf.r, 1000.0f, 1e-2, "HLG white(+Inf peak) falls back to 1000 nits");

    kira_tonemap_rgb_t black = { 0.0f, 0.0f, 0.0f };
    kira_tonemap_rgb_t out_b = kira_tonemap_hlg_to_nits_rgb(black, 1000.0f);
    CHECK_NEAR(out_b.r + out_b.g + out_b.b, 0.0f, 1e-6, "HLG black == 0 nits");
}

static void test_gamut_and_srgb(void) {
    /* D65 white is invariant under BT.2020 -> BT.709 */
    kira_tonemap_rgb_t d65 = { 100.0f, 100.0f, 100.0f };
    kira_tonemap_rgb_t d65_709 = kira_tonemap_bt2020_to_bt709_rgb(d65);
    CHECK_NEAR(d65_709.r, 100.0f, 1e-3, "BT.2020->709 preserves D65 R");
    CHECK_NEAR(d65_709.g, 100.0f, 1e-3, "BT.2020->709 preserves D65 G");
    CHECK_NEAR(d65_709.b, 100.0f, 1e-3, "BT.2020->709 preserves D65 B");

    /* RFC-W16-T2-A regression: negative BT.2020 green must NOT inject phantom positive luminance */
    kira_tonemap_rgb_t neg_green = { 0.0f, -100.0f, 0.0f };
    kira_tonemap_rgb_t ng_709 = kira_tonemap_bt2020_to_bt709_rgb(neg_green);
    CHECK_NEAR(ng_709.r, 0.0f, 1e-6, "BT.2020 negative green -> 0.0 R (no phantom red)");
    CHECK_NEAR(ng_709.g, 0.0f, 1e-6, "BT.2020 negative green -> 0.0 G");
    CHECK_NEAR(ng_709.b, 0.0f, 1e-6, "BT.2020 negative green -> 0.0 B (no phantom blue)");

    kira_tonemap_rgb_t all_neg = { -50.0f, -100.0f, -25.0f };
    kira_tonemap_rgb_t an_709 = kira_tonemap_bt2020_to_bt709_rgb(all_neg);
    CHECK_NEAR(an_709.r, 0.0f, 1e-6, "BT.2020 all negative -> 0.0 R");
    CHECK_NEAR(an_709.g, 0.0f, 1e-6, "BT.2020 all negative -> 0.0 G");
    CHECK_NEAR(an_709.b, 0.0f, 1e-6, "BT.2020 all negative -> 0.0 B");

    /* Non-finite BT.2020 inputs never produce NaN or Inf-Inf black inversion */
    kira_tonemap_rgb_t inf_rgb = { INFINITY, INFINITY, INFINITY };
    kira_tonemap_rgb_t inf_709 = kira_tonemap_bt2020_to_bt709_rgb(inf_rgb);
    CHECK(isfinite(inf_709.r) && inf_709.r > 0.0f, "BT.2020 +Inf white -> finite positive R");
    CHECK(isfinite(inf_709.g) && inf_709.g > 0.0f, "BT.2020 +Inf white -> finite positive G");
    CHECK(isfinite(inf_709.b) && inf_709.b > 0.0f, "BT.2020 +Inf white -> finite positive B");

    kira_tonemap_rgb_t bad_rgb = { -INFINITY, NAN, -1.0f };
    kira_tonemap_rgb_t bad_709 = kira_tonemap_bt2020_to_bt709_rgb(bad_rgb);
    CHECK_NEAR(bad_709.r, 0.0f, 1e-6, "BT.2020 -Inf/NaN -> 0.0 R");
    CHECK_NEAR(bad_709.g, 0.0f, 1e-6, "BT.2020 -Inf/NaN -> 0.0 G");
    CHECK_NEAR(bad_709.b, 0.0f, 1e-6, "BT.2020 -Inf/NaN -> 0.0 B");

    /* sRGB round-trip */
    const float vals[] = { 0.0f, 0.001f, 0.0031308f, 0.18f, 0.5f, 0.9f, 1.0f };
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); ++i) {
        float s = kira_tonemap_linear_to_srgb(vals[i]);
        float l = kira_tonemap_srgb_to_linear(s);
        CHECK_NEAR(l, vals[i], 1e-5, "sRGB OETF/EOTF round-trip");
    }
}

static void test_aces_and_reinhard(void) {
    /* ACES Filmic monotonicity, black point, and highlight compression */
    kira_tonemap_rgb_t zero = { 0.0f, 0.0f, 0.0f };
    kira_tonemap_rgb_t a0 = kira_tonemap_aces_rgb(zero, 1.0f);
    CHECK_NEAR(a0.r, 0.0f, 1e-6, "ACES(0) == 0");

    kira_tonemap_rgb_t mid = { 0.18f, 0.18f, 0.18f };
    kira_tonemap_rgb_t amid = kira_tonemap_aces_rgb(mid, 1.0f);
    CHECK(amid.r > 0.10f && amid.r < 0.45f, "ACES mid-gray in expected SDR range");

    kira_tonemap_rgb_t one = { 1.0f, 1.0f, 1.0f };
    kira_tonemap_rgb_t a1 = kira_tonemap_aces_rgb(one, 1.0f);
    CHECK_NEAR(a1.r, (2.54f / 3.16f), 1e-5, "ACES(1.0) exact rational value");

    kira_tonemap_rgb_t hdr = { 6.0f, 3.0f, 1.0f };
    kira_tonemap_rgb_t ahdr = kira_tonemap_aces_rgb(hdr, 1.0f);
    CHECK(ahdr.r > ahdr.g && ahdr.g > ahdr.b, "ACES preserves channel ordering");
    CHECK(ahdr.r <= 1.0f && ahdr.r > 0.95f, "ACES compresses HDR smoothly into [0..1]");

    kira_tonemap_rgb_t peak = { 20.0f, 20.0f, 20.0f };
    kira_tonemap_rgb_t apeak = kira_tonemap_aces_rgb(peak, 1.0f);
    CHECK_NEAR(apeak.r, 1.0f, 1e-6, "ACES clamps extreme HDR highlights cleanly to 1.0");

    /* RFC-W16-T2-A regression: ACES +Inf maps to 1.0f (no black inversion), NaN/-Inf -> 0.0f */
    kira_tonemap_rgb_t a_inf_in = { INFINITY, INFINITY, INFINITY };
    kira_tonemap_rgb_t a_inf = kira_tonemap_aces_rgb(a_inf_in, 1.0f);
    CHECK_NEAR(a_inf.r, 1.0f, 1e-6, "ACES(+Inf) R == 1.0 (no black inversion)");
    CHECK_NEAR(a_inf.g, 1.0f, 1e-6, "ACES(+Inf) G == 1.0 (no black inversion)");
    CHECK_NEAR(a_inf.b, 1.0f, 1e-6, "ACES(+Inf) B == 1.0 (no black inversion)");

    kira_tonemap_rgb_t a_mixed_in = { INFINITY, -INFINITY, NAN };
    kira_tonemap_rgb_t a_mixed = kira_tonemap_aces_rgb(a_mixed_in, 1.0f);
    CHECK_NEAR(a_mixed.r, 1.0f, 1e-6, "ACES mixed +Inf R == 1.0");
    CHECK_NEAR(a_mixed.g, 0.0f, 1e-6, "ACES mixed -Inf G == 0.0");
    CHECK_NEAR(a_mixed.b, 0.0f, 1e-6, "ACES mixed NaN B == 0.0");

    kira_tonemap_rgb_t a_zero_exp = kira_tonemap_aces_rgb(a_inf_in, 0.0f);
    CHECK_NEAR(a_zero_exp.r, 0.0f, 1e-6, "ACES(+Inf, exp=0) == 0.0");

    /* Extended Reinhard exact white-point mapping: L_in == max_white -> L_out == 1.0 */
    kira_tonemap_rgb_t r_white = { 1000.0f, 1000.0f, 1000.0f };
    kira_tonemap_rgb_t rw_out = kira_tonemap_reinhard_rgb(r_white, 1000.0f, 100.0f);
    CHECK_NEAR(rw_out.r, 1.0f, 1e-5, "Reinhard(max_white) == 1.0 R");
    CHECK_NEAR(rw_out.g, 1.0f, 1e-5, "Reinhard(max_white) == 1.0 G");
    CHECK_NEAR(rw_out.b, 1.0f, 1e-5, "Reinhard(max_white) == 1.0 B");

    /* RFC-W16-T2-A regression: Reinhard +Inf maps to 1.0f, NaN/-Inf -> 0.0f, tiny lw2 safe */
    kira_tonemap_rgb_t r_inf = kira_tonemap_reinhard_rgb(a_inf_in, 1000.0f, 100.0f);
    CHECK_NEAR(r_inf.r, 1.0f, 1e-6, "Reinhard(+Inf) R == 1.0 (no black inversion)");
    CHECK_NEAR(r_inf.g, 1.0f, 1e-6, "Reinhard(+Inf) G == 1.0 (no black inversion)");
    CHECK_NEAR(r_inf.b, 1.0f, 1e-6, "Reinhard(+Inf) B == 1.0 (no black inversion)");

    kira_tonemap_rgb_t r_mixed = kira_tonemap_reinhard_rgb(a_mixed_in, 1000.0f, 100.0f);
    CHECK_NEAR(r_mixed.r, 1.0f, 1e-6, "Reinhard mixed +Inf R == 1.0");
    CHECK_NEAR(r_mixed.g, 0.0f, 1e-6, "Reinhard mixed -Inf G == 0.0");
    CHECK_NEAR(r_mixed.b, 0.0f, 1e-6, "Reinhard mixed NaN B == 0.0");

    kira_tonemap_rgb_t r_tiny_in = { 0.0f, 100.0f, 0.0f };
    kira_tonemap_rgb_t r_tiny = kira_tonemap_reinhard_rgb(r_tiny_in, 1e-20f, 1e20f);
    CHECK_NEAR(r_tiny.r, 0.0f, 1e-6, "Reinhard tiny lw2 zero channel stays 0.0 (no 0*Inf NaN)");
    CHECK(isfinite(r_tiny.g) && r_tiny.g >= 0.0f && r_tiny.g <= 1.0f, "Reinhard tiny lw2 G finite in [0..1]");
    CHECK_NEAR(r_tiny.b, 0.0f, 1e-6, "Reinhard tiny lw2 zero channel B stays 0.0");

    kira_tonemap_rgb_t r_inf_target = kira_tonemap_reinhard_rgb(r_white, 1000.0f, INFINITY);
    CHECK_NEAR(r_inf_target.r, 1.0f, 1e-5, "Reinhard(+Inf target_peak) falls back to default target");

    /* Extended Reinhard preserves chromaticity ratio on unclipped colored HDR pixels */
    kira_tonemap_rgb_t colored = { 200.0f, 100.0f, 50.0f };
    kira_tonemap_rgb_t rc_out = kira_tonemap_reinhard_rgb(colored, 1000.0f, 100.0f);
    CHECK(rc_out.r > 0.0f && rc_out.r < 1.0f, "Reinhard colored R in (0..1)");
    CHECK_NEAR(rc_out.r / rc_out.g, 2.0f, 1e-4, "Reinhard preserves R/G ratio");
    CHECK_NEAR(rc_out.g / rc_out.b, 2.0f, 1e-4, "Reinhard preserves G/B ratio");

    /* Extended Reinhard monotonic with luminance */
    kira_tonemap_rgb_t dim = { 50.0f, 50.0f, 50.0f };
    kira_tonemap_rgb_t bright = { 500.0f, 500.0f, 500.0f };
    kira_tonemap_rgb_t rdim = kira_tonemap_reinhard_rgb(dim, 1000.0f, 100.0f);
    kira_tonemap_rgb_t rbright = kira_tonemap_reinhard_rgb(bright, 1000.0f, 100.0f);
    CHECK(rbright.r > rdim.r && rbright.r < 1.0f, "Reinhard monotonic in (0..1)");
}

static void test_hdr10_and_hlg10_pipelines(void) {
    kira_tonemap_config_t cfg;
    kira_tonemap_config_default(&cfg);

    /* Black pixel -> 0xFF000000 */
    uint32_t blk = kira_tonemap_hdr10_to_srgb_argb32(0, 0, 0, 0xFFU, &cfg);
    CHECK(blk == 0xFF000000U, "HDR10 black -> 0xFF000000");

    /* Peak HDR10 white (1023, 1023, 1023) -> 0xFFFFFFFF */
    uint32_t wht = kira_tonemap_hdr10_to_srgb_argb32(1023, 1023, 1023, 0xFFU, &cfg);
    CHECK(wht == 0xFFFFFFFFU, "HDR10 10000-nit peak -> 0xFFFFFFFF");

    /* Non-finite target_peak_nits and hlg_nominal_peak_nits fall back cleanly */
    kira_tonemap_config_t bad_cfg;
    kira_tonemap_config_default(&bad_cfg);
    bad_cfg.target_peak_nits = INFINITY;
    bad_cfg.hlg_nominal_peak_nits = INFINITY;
    uint32_t hdr_inf_cfg = kira_tonemap_hdr10_to_srgb_argb32(1023, 1023, 1023, 0xFFU, &bad_cfg);
    CHECK(hdr_inf_cfg == 0xFFFFFFFFU, "HDR10 with +Inf target_peak_nits falls back cleanly");
    uint32_t hlg_inf_cfg = kira_tonemap_hlg10_to_srgb_argb32(1023, 1023, 1023, 0xFFU, &bad_cfg);
    uint32_t hlg_def_wht = kira_tonemap_hlg10_to_srgb_argb32(1023, 1023, 1023, 0xFFU, &cfg);
    CHECK(hlg_inf_cfg == hlg_def_wht, "HLG10 with +Inf peak/target matches default config");

    /* Alpha passthrough and neutral gray monotonicity across 10-bit PQ ramp */
    uint8_t prev_r = 0;
    for (uint16_t code = 0; code <= 1023; code = (uint16_t)(code + 64)) {
        uint32_t px = kira_tonemap_hdr10_to_srgb_argb32(code, code, code, 0xABU, &cfg);
        uint8_t a = (uint8_t)((px >> 24) & 0xFFU);
        uint8_t r = (uint8_t)((px >> 16) & 0xFFU);
        uint8_t g = (uint8_t)((px >> 8)  & 0xFFU);
        uint8_t b = (uint8_t)(px & 0xFFU);
        CHECK(a == 0xABU, "HDR10 alpha preserved");
        CHECK(r == g && g == b, "HDR10 neutral gray remains neutral");
        CHECK(r >= prev_r, "HDR10 ACES ramp non-decreasing");
        prev_r = r;
    }

    /* Reinhard mode on 1000-nit white (PQ code ~769) maps to 255 */
    cfg.op = KIRA_TONEMAP_OP_REINHARD;
    cfg.max_white_nits = 1000.0f;
    cfg.target_peak_nits = 100.0f;
    uint16_t pq1000 = (uint16_t)(kira_tonemap_nits_to_pq(1000.0f) * 1023.0f + 0.5f);
    uint32_t rw = kira_tonemap_hdr10_to_srgb_argb32(pq1000, pq1000, pq1000, 0xFFU, &cfg);
    CHECK(((rw >> 16) & 0xFFU) == 255U, "HDR10 Reinhard 1000-nit white -> 255");

    /* HLG 10-bit pipeline */
    kira_tonemap_config_default(&cfg);
    uint32_t hlg_blk = kira_tonemap_hlg10_to_srgb_argb32(0, 0, 0, 0xFFU, &cfg);
    uint32_t hlg_mid = kira_tonemap_hlg10_to_srgb_argb32(512, 512, 512, 0x80U, &cfg);
    uint32_t hlg_wht = kira_tonemap_hlg10_to_srgb_argb32(1023, 1023, 1023, 0xFFU, &cfg);
    CHECK(hlg_blk == 0xFF000000U, "HLG10 black -> 0xFF000000");
    CHECK(((hlg_mid >> 24) & 0xFFU) == 0x80U, "HLG10 alpha preserved");
    CHECK(((hlg_wht >> 16) & 0xFFU) > ((hlg_mid >> 16) & 0xFFU), "HLG10 white > mid");

    /* Batch packed ARGB2101010 scanline buffer conversion */
    uint32_t src_buf[3];
    uint32_t dst_buf[3] = { 0, 0, 0 };
    src_buf[0] = (3U << 30) | (0U << 20)    | (0U << 10)    | 0U;
    src_buf[1] = (2U << 30) | (520U << 20)  | (520U << 10)  | 520U;
    src_buf[2] = (3U << 30) | (1023U << 20) | (1023U << 10) | 1023U;
    size_t n = kira_tonemap_hdr10_argb2101010_buffer(src_buf, dst_buf, 3U, NULL);
    CHECK(n == 3U, "Batch converted 3 pixels");
    CHECK(dst_buf[0] == 0xFF000000U, "Batch pixel 0 black with full alpha");
    CHECK(((dst_buf[1] >> 24) & 0xFFU) == 170U, "Batch pixel 1 2-bit alpha expanded");
    CHECK(dst_buf[2] == 0xFFFFFFFFU, "Batch pixel 2 peak white");
}

int main(void) {
    test_pq_eotf_oetf();
    test_hlg_transfers();
    test_gamut_and_srgb();
    test_aces_and_reinhard();
    test_hdr10_and_hlg10_pipelines();

    printf("PASS: test_hdr_tonemap (%d checks: ST2084 PQ, HLG, BT.2020->709, sRGB, ACES, Reinhard, HDR10->ARGB32)\n",
           g_checks);
    return 0;
}
