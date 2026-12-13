#include "kira_glass_guard.h"

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* Compile-time contract checks */
_Static_assert(sizeof(kira_glass_guard_t) <= 1024U,
               "Q7 kira_glass_guard_t must stay <= 1024 B");
_Static_assert(KIRA_GG_FLAG_PRIMED == (1U << 0), "PRIMED bit mismatch");
_Static_assert(KIRA_GG_FLAG_HIGH_CONTRAST == (1U << 1), "HIGH_CONTRAST bit mismatch");
_Static_assert(KIRA_GG_FLAG_SCRIM_BOOSTED == (1U << 2), "SCRIM_BOOSTED bit mismatch");
_Static_assert(KIRA_GG_FLAG_DARK_INK == (1U << 3), "DARK_INK bit mismatch");

static void fill_solid(uint32_t *fb, uint32_t stride_px, uint32_t w, uint32_t h, uint32_t argb) {
    for (uint32_t y = 0U; y < h; y++) {
        for (uint32_t x = 0U; x < w; x++) {
            fb[(size_t)y * (size_t)stride_px + (size_t)x] = argb;
        }
    }
}

static uint32_t verify_effective_contrast(uint32_t scrim_argb, uint32_t bg_argb, uint32_t ink_argb) {
    uint32_t comp = kira_gg_blend_over(scrim_argb, bg_argb);
    uint32_t comp_luma = kira_gg_srgb_luma_milli(comp);
    uint32_t ink_luma = kira_gg_srgb_luma_milli(ink_argb);
    return kira_gg_contrast_milli(comp_luma, ink_luma);
}

static void test_init_and_luma_contrast(void) {
    kira_glass_guard_t gg;
    memset(&gg, 0xA5, sizeof(gg));

    /* NULL init safety */
    kira_gg_init(NULL, false);
    kira_gg_init(NULL, true);
    CHECK(true, "kira_gg_init(NULL) does not crash");

    /* Default AA init */
    kira_gg_init(&gg, false);
    CHECK(gg.flags == 0U, "AA init sets flags to 0");
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) == 0U, "AA init starts unprimed");
    CHECK((gg.flags & KIRA_GG_FLAG_HIGH_CONTRAST) == 0U, "AA init clears HIGH_CONTRAST");
    CHECK(gg.frame_seq == 0U, "AA init sets frame_seq to 0");
    CHECK(gg.sample_count == 0U, "AA init sets sample_count to 0");
    CHECK(gg.boost_count == 0U, "AA init sets boost_count to 0");

    /* High-contrast AAA init */
    kira_gg_init(&gg, true);
    CHECK(gg.flags == KIRA_GG_FLAG_HIGH_CONTRAST, "AAA init sets only HIGH_CONTRAST");
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) == 0U, "AAA init starts unprimed");

    /* sRGB luminance checks */
    CHECK(kira_gg_srgb_luma_milli(0xFF000000U) == 0U, "black luma == 0");
    CHECK(kira_gg_srgb_luma_milli(0xFFFFFFFFU) == 1000U, "white luma == 1000");
    CHECK(kira_gg_srgb_luma_milli(0x00FFFFFFU) == 1000U, "alpha channel ignored in luma");
    uint32_t l_red = kira_gg_srgb_luma_milli(0xFFFF0000U);
    uint32_t l_green = kira_gg_srgb_luma_milli(0xFF00FF00U);
    uint32_t l_blue = kira_gg_srgb_luma_milli(0xFF0000FFU);
    CHECK(l_red >= 210U && l_red <= 215U, "pure red luma ~213");
    CHECK(l_green >= 713U && l_green <= 717U, "pure green luma ~715");
    CHECK(l_blue >= 70U && l_blue <= 74U, "pure blue luma ~72");

    /* Grayscale monotonicity */
    bool mono = true;
    uint32_t prev_l = 0U;
    for (uint32_t v = 0U; v < 256U; v++) {
        uint32_t c = 0xFF000000U | (v << 16) | (v << 8) | v;
        uint32_t l = kira_gg_srgb_luma_milli(c);
        if (l < prev_l || l > 1000U) {
            mono = false;
            break;
        }
        prev_l = l;
    }
    CHECK(mono, "sRGB luma is monotonically non-decreasing across [0..255]");

    /* Contrast ratio checks */
    CHECK(kira_gg_contrast_milli(0U, 1000U) == 21000U, "black vs white == 21000 (21:1)");
    CHECK(kira_gg_contrast_milli(1000U, 0U) == 21000U, "contrast is symmetric");
    CHECK(kira_gg_contrast_milli(500U, 500U) == 1000U, "equal luma == 1000 (1:1)");
    CHECK(kira_gg_contrast_milli(0U, 0U) == 1000U, "black vs black == 1000");
    CHECK(kira_gg_contrast_milli(9999U, 0U) == 21000U, "luma > 1000 clamped to 1000");
}

static void test_bright_and_dark_backgrounds(void) {
    uint32_t fb[32U * 32U];
    kira_glass_guard_t gg;
    uint32_t ink = 0U;

    /* Pure dark background with subtle dark glass -> light ink, no boost needed */
    fill_solid(fb, 32U, 32U, 32U, 0xFF080C14U);
    kira_gg_init(&gg, false);
    uint32_t base_dark = 0x40101828U;
    uint32_t scrim = kira_gg_evaluate_region(&gg, fb, 32U, 32U, 32U * 4U,
                                             4U, 4U, 20U, 20U, base_dark, &ink);
    CHECK(scrim == base_dark, "dark bg keeps base tint without boost");
    CHECK(ink == KIRA_GG_INK_LIGHT, "dark bg picks light ink 0xFFF8FAFC");
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) != 0U, "frame 0 sets PRIMED");
    CHECK((gg.flags & KIRA_GG_FLAG_DARK_INK) == 0U, "dark bg clears DARK_INK flag");
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) == 0U, "dark bg does not set SCRIM_BOOSTED");
    CHECK(gg.frame_seq == 1U, "frame_seq increments to 1");
    CHECK(gg.sample_count == 9U, "bounded 3x3 grid records 9 taps");
    CHECK(gg.last_contrast_milli >= 4500U, "dark bg meets AA >= 4500");
    CHECK(verify_effective_contrast(scrim, 0xFF080C14U, ink) >= 4500U,
          "dark bg independently verified >= 4500");

    /* Pure bright background with subtle light glass -> dark ink, no boost needed */
    fill_solid(fb, 32U, 32U, 32U, 0xFFFAFAFAU);
    kira_gg_init(&gg, false);
    uint32_t base_light = 0x40F0F4F8U;
    scrim = kira_gg_evaluate_region(&gg, fb, 32U, 32U, 32U * 4U,
                                    4U, 4U, 20U, 20U, base_light, &ink);
    CHECK(scrim == base_light, "bright bg keeps base tint without boost");
    CHECK(ink == KIRA_GG_INK_DARK, "bright bg picks dark ink 0xFF0F172A");
    CHECK((gg.flags & KIRA_GG_FLAG_DARK_INK) != 0U, "bright bg sets DARK_INK flag");
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) == 0U, "bright bg does not boost");
    CHECK(gg.last_contrast_milli >= 4500U, "bright bg meets AA >= 4500");
    CHECK(verify_effective_contrast(scrim, 0xFFFAFAFAU, ink) >= 4500U,
          "bright bg independently verified >= 4500");
}

static void test_aa_and_aaa_contrast_guarantees(void) {
    static const uint32_t k_bgs[] = {
        0xFF000000U, 0xFFFFFFFFU, 0xFF767676U, 0xFF808080U,
        0xFF686868U, 0xFF909090U, 0xFF00FF00U, 0xFFFF00FFU,
        0xFFFFFF00U, 0xFF00FFFFU, 0xFF336699U, 0xFFCC6633U
    };
    static const uint32_t k_tints[] = {
        0x00000000U, 0x20808080U, 0x60203040U, 0x80CCCCCCU, 0xFF808080U
    };
    uint32_t fb[16U * 16U];

    bool all_aa_ok = true;
    bool all_aaa_ok = true;
    uint32_t aa_boosts = 0U;
    uint32_t aaa_boosts = 0U;

    for (size_t bi = 0U; bi < sizeof(k_bgs) / sizeof(k_bgs[0]); bi++) {
        fill_solid(fb, 16U, 16U, 16U, k_bgs[bi]);
        for (size_t ti = 0U; ti < sizeof(k_tints) / sizeof(k_tints[0]); ti++) {
            kira_glass_guard_t gg_aa;
            kira_gg_init(&gg_aa, false);
            uint32_t ink_aa = 0U;
            uint32_t scrim_aa = kira_gg_evaluate_region(
                &gg_aa, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, k_tints[ti], &ink_aa);
            uint32_t eff_aa = verify_effective_contrast(scrim_aa, k_bgs[bi], ink_aa);
            if (eff_aa < 4500U || gg_aa.last_contrast_milli < 4500U) {
                all_aa_ok = false;
            }
            if ((gg_aa.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U) {
                aa_boosts++;
            }

            kira_glass_guard_t gg_aaa;
            kira_gg_init(&gg_aaa, true);
            uint32_t ink_aaa = 0U;
            uint32_t scrim_aaa = kira_gg_evaluate_region(
                &gg_aaa, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, k_tints[ti], &ink_aaa);
            uint32_t eff_aaa = verify_effective_contrast(scrim_aaa, k_bgs[bi], ink_aaa);
            if (eff_aaa < 7000U || gg_aaa.last_contrast_milli < 7000U) {
                all_aaa_ok = false;
            }
            if ((gg_aaa.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U) {
                aaa_boosts++;
            }
        }
    }

    CHECK(all_aa_ok, "every bg/tint pair guarantees WCAG AA >= 4500");
    CHECK(all_aaa_ok, "every bg/tint pair guarantees WCAG AAA >= 7000");
    CHECK(aa_boosts > 0U, "mid-tone pairs trigger AA scrim boost");
    CHECK(aaa_boosts >= aa_boosts, "AAA triggers at least as many boosts as AA");

    /* Specific mid-gray 0xFF767676 where neither ink passes AA without boost */
    fill_solid(fb, 16U, 16U, 16U, 0xFF767676U);
    kira_glass_guard_t gg;
    kira_gg_init(&gg, false);
    uint32_t ink = 0U;
    uint32_t scrim = kira_gg_evaluate_region(&gg, fb, 16U, 16U, 16U * 4U,
                                             0U, 0U, 16U, 16U, 0x20767676U, &ink);
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U, "mid-gray 0x767676 requires boost in AA");
    CHECK(gg.boost_count == 1U, "boost_count incremented on mid-gray");
    CHECK(scrim != 0x20767676U, "boosted scrim differs from weak base tint");
    CHECK(verify_effective_contrast(scrim, 0xFF767676U, ink) >= 4500U,
          "boosted mid-gray meets AA >= 4500");
}

static void test_primed_flag_and_uint32_wrap(void) {
    uint32_t fb[16U * 16U];
    kira_glass_guard_t gg;
    uint32_t ink = 0U;

    /*
     * Frame 0 (unprimed, frame_seq == 0): mid-gray 0x767676 forces a boost.
     */
    fill_solid(fb, 16U, 16U, 16U, 0xFF767676U);
    kira_gg_init(&gg, false);
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) == 0U && gg.frame_seq == 0U,
          "pre-frame-0 is unprimed with frame_seq == 0");

    uint32_t boosted_scrim = kira_gg_evaluate_region(
        &gg, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, 0x20767676U, &ink);
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) != 0U, "PRIMED set after frame 0");
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U, "frame 0 boosted on mid-gray");
    CHECK(gg.frame_seq == 1U, "frame_seq == 1 after frame 0");

    /*
     * Force uint32_t counter wrap: UINT32_MAX -> 0.
     * On background 0xFF808080 with tint 0x00000000, cr_dark == 4508 (within 40 of 4500).
     * Even when frame_seq wraps to 0U, KIRA_GG_FLAG_PRIMED MUST keep hysteresis active!
     */
    gg.frame_seq = UINT32_MAX;
    fill_solid(fb, 16U, 16U, 16U, 0xFF808080U);
    uint32_t wrap_scrim = kira_gg_evaluate_region(
        &gg, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, 0x00000000U, &ink);
    CHECK(gg.frame_seq == 0U, "frame_seq wrapped cleanly from UINT32_MAX to 0");
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) != 0U, "PRIMED remains set after wrap to 0");
    CHECK(wrap_scrim == boosted_scrim, "hysteresis holds scrim during UINT32_MAX -> 0 wrap");

    /* Next frame starts with frame_seq == 0U but PRIMED == 1: hysteresis MUST STILL hold! */
    uint32_t post_wrap_scrim = kira_gg_evaluate_region(
        &gg, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, 0x00000000U, &ink);
    CHECK(gg.frame_seq == 1U, "frame_seq advances from 0 to 1 after wrap");
    CHECK((gg.flags & KIRA_GG_FLAG_PRIMED) != 0U, "PRIMED stays set post-wrap");
    CHECK(post_wrap_scrim == boosted_scrim,
          "hysteresis stays active when entering with frame_seq == 0 and PRIMED == 1");
    CHECK(verify_effective_contrast(post_wrap_scrim, 0xFF808080U, ink) >= 4500U,
          "post-wrap held scrim still meets AA >= 4500");
}

static void test_hysteresis_stability_and_release(void) {
    uint32_t fb[16U * 16U];
    kira_glass_guard_t gg;
    uint32_t ink = 0U;

    /* Step 1: Boost on mid-gray 0xFF7F7F7F (base cr_dark=4440 < 4500) */
    fill_solid(fb, 16U, 16U, 16U, 0xFF7F7F7FU);
    kira_gg_init(&gg, false);
    uint32_t s0 = kira_gg_evaluate_region(
        &gg, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, 0x00000000U, &ink);
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U, "initial mid-gray boosts");

    /* Step 2: Oscillate between 0x7F7F7F (4440) and 0x808080 (4508, within 40 of 4500) */
    bool flapped = false;
    for (int i = 0; i < 6; i++) {
        uint32_t bg = (i % 2 == 0) ? 0xFF808080U : 0xFF7F7F7FU;
        fill_solid(fb, 16U, 16U, 16U, bg);
        uint32_t si = kira_gg_evaluate_region(
            &gg, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, 0x00000000U, &ink);
        if (si != s0) {
            flapped = true;
        }
    }
    CHECK(!flapped, "hysteresis prevents flapping within 40 milli-units of AA threshold");
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U, "boost stays latched during jitter");

    /* Step 3: Move decisively to bright white -> boost cleanly releases */
    fill_solid(fb, 16U, 16U, 16U, 0xFFFFFFFFU);
    uint32_t s_rel = kira_gg_evaluate_region(
        &gg, fb, 16U, 16U, 16U * 4U, 0U, 0U, 16U, 16U, 0x00000000U, &ink);
    CHECK(s_rel == 0x00000000U, "boost releases once background clears threshold + 40");
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) == 0U, "SCRIM_BOOSTED cleared on release");
    CHECK(ink == KIRA_GG_INK_DARK, "released bright white selects dark ink");
    CHECK(gg.last_contrast_milli >= 17000U, "released bright white has high contrast");
}

static void test_padded_pitch_and_invalid_pitch(void) {
    /*
     * Active width = 12 px, padded stride = 20 px (pitch = 80 bytes > 12*4 = 48 bytes).
     * Fill active [0..12) with pure black, and padding [12..20) with bright white poison.
     * If stride_px is wrong (e.g. using fb_w instead of pitch/4), rows 1..11 would sample
     * white padding pixels and corrupt the luminance!
     */
    const uint32_t fb_w = 12U;
    const uint32_t fb_h = 12U;
    const uint32_t stride_px = 20U;
    const uint32_t pitch_bytes = stride_px * (uint32_t)sizeof(uint32_t);
    uint32_t fb[20U * 12U];

    for (uint32_t y = 0U; y < fb_h; y++) {
        for (uint32_t x = 0U; x < stride_px; x++) {
            fb[(size_t)y * (size_t)stride_px + (size_t)x] =
                (x < fb_w) ? 0xFF000000U : 0xFFFFFFFFU;
        }
    }

    kira_glass_guard_t gg;
    kira_gg_init(&gg, false);
    uint32_t ink = 0U;
    uint32_t scrim = kira_gg_evaluate_region(
        &gg, fb, fb_w, fb_h, pitch_bytes, 0U, 0U, fb_w, fb_h, 0x00000000U, &ink);
    CHECK(gg.last_luma_milli == 0U, "padded pitch reads only active black pixels (luma == 0)");
    CHECK(ink == KIRA_GG_INK_LIGHT, "padded pitch selects light ink for black active area");
    CHECK(scrim == 0x00000000U, "padded pitch does not falsely boost from white padding");
    CHECK(gg.sample_count == 9U, "padded pitch records 9 valid taps");

    /* Invalid pitch: fb_pitch_bytes < fb_w * 4 -> must reject safely without sampling */
    kira_gg_init(&gg, false);
    scrim = kira_gg_evaluate_region(
        &gg, fb, fb_w, fb_h, fb_w * 4U - 4U, 0U, 0U, fb_w, fb_h, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "invalid pitch (< fb_w*4) performs 0 FB taps");
    CHECK((gg.flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U, "invalid pitch falls back to safe scrim");
    CHECK(gg.last_contrast_milli >= 7000U, "invalid pitch fallback still meets AAA contrast");
    CHECK(ink == KIRA_GG_INK_LIGHT && scrim == KIRA_GG_INK_DARK,
          "invalid pitch returns deterministic safe dark scrim + light ink");
}

static void test_null_oob_and_overflow_safety(void) {
    uint32_t fb[8U * 8U];
    fill_solid(fb, 8U, 8U, 8U, 0xFFFFFFFFU);

    kira_glass_guard_t gg;
    uint32_t ink = 0U;

    /* NULL fb_pixels */
    kira_gg_init(&gg, false);
    uint32_t scrim = kira_gg_evaluate_region(
        &gg, NULL, 8U, 8U, 32U, 0U, 0U, 8U, 8U, 0x20000000U, &ink);
    CHECK(gg.sample_count == 0U, "NULL fb_pixels performs 0 taps");
    CHECK(scrim == KIRA_GG_INK_DARK && ink == KIRA_GG_INK_LIGHT, "NULL fb_pixels safe fallback");

    /* NULL gg and NULL out_ink_argb */
    scrim = kira_gg_evaluate_region(
        NULL, fb, 8U, 8U, 32U, 0U, 0U, 8U, 8U, 0x00000000U, NULL);
    CHECK(scrim == 0x00000000U, "NULL gg and NULL out_ink_argb execute safely");

    /* Zero dimensions */
    kira_gg_init(&gg, false);
    scrim = kira_gg_evaluate_region(&gg, fb, 0U, 8U, 32U, 0U, 0U, 8U, 8U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "fb_w == 0 performs 0 taps");
    scrim = kira_gg_evaluate_region(&gg, fb, 8U, 0U, 32U, 0U, 0U, 8U, 8U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "fb_h == 0 performs 0 taps");
    scrim = kira_gg_evaluate_region(&gg, fb, 8U, 8U, 32U, 0U, 0U, 0U, 8U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "rw == 0 performs 0 taps");
    scrim = kira_gg_evaluate_region(&gg, fb, 8U, 8U, 32U, 0U, 0U, 8U, 0U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "rh == 0 performs 0 taps");

    /* Completely OOB rx >= fb_w or ry >= fb_h */
    kira_gg_init(&gg, false);
    scrim = kira_gg_evaluate_region(&gg, fb, 8U, 8U, 32U, 8U, 0U, 4U, 4U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "rx == fb_w completely OOB performs 0 taps");
    scrim = kira_gg_evaluate_region(&gg, fb, 8U, 8U, 32U, 0U, 99U, 4U, 4U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 0U, "ry > fb_h completely OOB performs 0 taps");

    /* Partially OOB + uint32 overflow on rx + rw / ry + rh -> safely clamped */
    kira_gg_init(&gg, false);
    scrim = kira_gg_evaluate_region(
        &gg, fb, 8U, 8U, 32U, 6U, 6U, UINT32_MAX, UINT32_MAX, 0x00000000U, &ink);
    CHECK(gg.sample_count == 9U, "partially OOB + overflow clamps safely and samples 9 taps");
    CHECK(gg.last_luma_milli == 1000U, "clamped region reads white FB pixels");
    CHECK(ink == KIRA_GG_INK_DARK, "clamped white region picks dark ink");

    /* 1x1 region boundary */
    kira_gg_init(&gg, false);
    scrim = kira_gg_evaluate_region(&gg, fb, 8U, 8U, 32U, 7U, 7U, 1U, 1U, 0x00000000U, &ink);
    CHECK(gg.sample_count == 9U, "1x1 corner region samples safely");
    CHECK(gg.last_luma_milli == 1000U && ink == KIRA_GG_INK_DARK,
          "1x1 white corner picks dark ink");
    (void)scrim;
}

int main(void) {
    test_init_and_luma_contrast();
    test_bright_and_dark_backgrounds();
    test_aa_and_aaa_contrast_guarantees();
    test_primed_flag_and_uint32_wrap();
    test_hysteresis_stability_and_release();
    test_padded_pitch_and_invalid_pitch();
    test_null_oob_and_overflow_safety();

    printf("test_w31_t2 (Q7 Kira-GlassGuard): %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
