#ifndef KIRA_GLASS_GUARD_H
#define KIRA_GLASS_GUARD_H

/*
 * Q7 Kira-GlassGuard (RFC-W31-T2)
 * Pure C11 header-only post-blur WCAG 2.2 AA (4.5:1) / AAA (7.0:1)
 * glass legibility guard for KiraOS v0.1.0-alpha.
 *
 * Constraints:
 *   - Pure C11, zero malloc, zero libm dependency, <= 1,024 B BSS total.
 *   - Explicit KIRA_GG_FLAG_PRIMED state bit (wrap-safe uint32_t frame_seq).
 *   - Strict fb_pitch_bytes validation and region clamping (zero OOB reads).
 *   - Bounded 3x3 (9-tap) sampling with 40 milli-unit hysteresis.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_GG_FLAG_PRIMED        (1U << 0)
#define KIRA_GG_FLAG_HIGH_CONTRAST (1U << 1)
#define KIRA_GG_FLAG_SCRIM_BOOSTED (1U << 2)
#define KIRA_GG_FLAG_DARK_INK      (1U << 3)

#define KIRA_GG_INK_LIGHT          0xFFF8FAFCU
#define KIRA_GG_INK_DARK           0xFF0F172AU

#define KIRA_GG_CONTRAST_AA_MILLI  4500U
#define KIRA_GG_CONTRAST_AAA_MILLI 7000U
#define KIRA_GG_HYSTERESIS_MILLI   40U

typedef struct {
    uint32_t flags;
    uint32_t frame_seq;
    uint32_t sample_count;
    uint32_t boost_count;
    uint32_t last_luma_milli;
    uint32_t last_contrast_milli;
    uint32_t last_scrim_argb;
    uint32_t last_ink_argb;
} kira_glass_guard_t;

_Static_assert(sizeof(kira_glass_guard_t) <= 1024U,
               "kira_glass_guard_t must remain <= 1024 B");

static inline void kira_gg_init(kira_glass_guard_t *gg, bool high_contrast) {
    if (gg == NULL) {
        return;
    }
    gg->flags = high_contrast ? KIRA_GG_FLAG_HIGH_CONTRAST : 0U;
    gg->frame_seq = 0U;
    gg->sample_count = 0U;
    gg->boost_count = 0U;
    gg->last_luma_milli = 0U;
    gg->last_contrast_milli = 0U;
    gg->last_scrim_argb = 0U;
    gg->last_ink_argb = KIRA_GG_INK_LIGHT;
}

static inline uint32_t kira_gg_srgb_chan_lin10k(uint8_t c) {
    /*
     * Exact WCAG 2.2 sRGB electro-optical transfer LUT scaled to [0..10000]:
     *   s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055)^2.4
     * Stored in .rodata (0 B BSS).
     */
    static const uint16_t k_srgb_lin10k[256] = {
            0U,     3U,     6U,     9U,    12U,    15U,    18U,    21U,    24U,    27U,    30U,    33U,    37U,    40U,    44U,    48U,
           52U,    56U,    60U,    65U,    70U,    75U,    80U,    86U,    91U,    97U,   103U,   110U,   116U,   123U,   130U,   137U,
          144U,   152U,   160U,   168U,   176U,   185U,   194U,   203U,   212U,   222U,   232U,   242U,   252U,   262U,   273U,   284U,
          296U,   307U,   319U,   331U,   343U,   356U,   369U,   382U,   395U,   409U,   423U,   437U,   452U,   467U,   482U,   497U,
          513U,   529U,   545U,   561U,   578U,   595U,   612U,   630U,   648U,   666U,   685U,   704U,   723U,   742U,   762U,   782U,
          802U,   823U,   844U,   865U,   887U,   908U,   931U,   953U,   976U,   999U,  1022U,  1046U,  1070U,  1095U,  1119U,  1144U,
         1170U,  1195U,  1221U,  1248U,  1274U,  1301U,  1329U,  1356U,  1384U,  1413U,  1441U,  1470U,  1500U,  1529U,  1559U,  1590U,
         1620U,  1651U,  1683U,  1714U,  1746U,  1779U,  1812U,  1845U,  1878U,  1912U,  1946U,  1981U,  2016U,  2051U,  2086U,  2122U,
         2159U,  2195U,  2232U,  2270U,  2307U,  2346U,  2384U,  2423U,  2462U,  2502U,  2542U,  2582U,  2623U,  2664U,  2705U,  2747U,
         2789U,  2831U,  2874U,  2918U,  2961U,  3005U,  3050U,  3095U,  3140U,  3185U,  3231U,  3278U,  3325U,  3372U,  3419U,  3467U,
         3515U,  3564U,  3613U,  3663U,  3712U,  3763U,  3813U,  3864U,  3916U,  3968U,  4020U,  4072U,  4125U,  4179U,  4233U,  4287U,
         4342U,  4397U,  4452U,  4508U,  4564U,  4621U,  4678U,  4735U,  4793U,  4851U,  4910U,  4969U,  5029U,  5089U,  5149U,  5210U,
         5271U,  5333U,  5395U,  5457U,  5520U,  5583U,  5647U,  5711U,  5776U,  5841U,  5906U,  5972U,  6038U,  6105U,  6172U,  6240U,
         6308U,  6376U,  6445U,  6514U,  6584U,  6654U,  6724U,  6795U,  6867U,  6939U,  7011U,  7084U,  7157U,  7231U,  7305U,  7379U,
         7454U,  7529U,  7605U,  7682U,  7758U,  7835U,  7913U,  7991U,  8070U,  8148U,  8228U,  8308U,  8388U,  8469U,  8550U,  8632U,
         8714U,  8796U,  8879U,  8963U,  9047U,  9131U,  9216U,  9301U,  9387U,  9473U,  9560U,  9647U,  9734U,  9823U,  9911U, 10000U
    };
    return (uint32_t)k_srgb_lin10k[c];
}

static inline uint32_t kira_gg_srgb_luma_milli(uint32_t argb) {
    uint32_t r = kira_gg_srgb_chan_lin10k((uint8_t)((argb >> 16) & 0xFFU));
    uint32_t g = kira_gg_srgb_chan_lin10k((uint8_t)((argb >> 8) & 0xFFU));
    uint32_t b = kira_gg_srgb_chan_lin10k((uint8_t)(argb & 0xFFU));
    /* L = 0.2126*R + 0.7152*G + 0.0722*B in [0..1000] */
    uint32_t luma = (2126U * r + 7152U * g + 722U * b + 50000U) / 100000U;
    return (luma > 1000U) ? 1000U : luma;
}

static inline uint32_t kira_gg_contrast_milli(uint32_t l1_milli, uint32_t l2_milli) {
    if (l1_milli > 1000U) {
        l1_milli = 1000U;
    }
    if (l2_milli > 1000U) {
        l2_milli = 1000U;
    }
    uint32_t hi = (l1_milli >= l2_milli) ? l1_milli : l2_milli;
    uint32_t lo = (l1_milli >= l2_milli) ? l2_milli : l1_milli;
    /* Conservative floor: ((hi + 0.05) / (lo + 0.05)) * 1000 */
    return ((hi + 50U) * 1000U) / (lo + 50U);
}

static inline uint32_t kira_gg_blend_over(uint32_t fg_argb, uint32_t bg_argb) {
    uint32_t a = (fg_argb >> 24) & 0xFFU;
    uint32_t inv_a = 255U - a;
    uint32_t fr = (fg_argb >> 16) & 0xFFU;
    uint32_t fg = (fg_argb >> 8) & 0xFFU;
    uint32_t fb = fg_argb & 0xFFU;
    uint32_t br = (bg_argb >> 16) & 0xFFU;
    uint32_t bg = (bg_argb >> 8) & 0xFFU;
    uint32_t bb = bg_argb & 0xFFU;

    uint32_t r = (fr * a + br * inv_a + 127U) / 255U;
    uint32_t g = (fg * a + bg * inv_a + 127U) / 255U;
    uint32_t b = (fb * a + bb * inv_a + 127U) / 255U;
    return 0xFF000000U | (r << 16) | (g << 8) | b;
}

static inline uint32_t kira_gg_abs_diff_u32(uint32_t a, uint32_t b) {
    return (a >= b) ? (a - b) : (b - a);
}

static inline uint32_t kira_gg_boost_scrim(
    uint32_t base_tint_argb,
    uint32_t bg_rgb,
    bool use_dark_ink,
    uint32_t target_contrast,
    uint32_t *out_luma_milli,
    uint32_t *out_contrast_milli
) {
    uint32_t ink_argb = use_dark_ink ? KIRA_GG_INK_DARK : KIRA_GG_INK_LIGHT;
    uint32_t ink_luma = kira_gg_srgb_luma_milli(ink_argb);

    uint32_t base_a = (base_tint_argb >> 24) & 0xFFU;
    uint32_t base_r = (base_tint_argb >> 16) & 0xFFU;
    uint32_t base_g = (base_tint_argb >> 8) & 0xFFU;
    uint32_t base_b = base_tint_argb & 0xFFU;

    /* Anchor RGB: lighten toward slate-50 for dark ink, darken toward slate-900 for light ink */
    uint32_t anchor_r = use_dark_ink ? ((KIRA_GG_INK_LIGHT >> 16) & 0xFFU)
                                     : ((KIRA_GG_INK_DARK >> 16) & 0xFFU);
    uint32_t anchor_g = use_dark_ink ? ((KIRA_GG_INK_LIGHT >> 8) & 0xFFU)
                                     : ((KIRA_GG_INK_DARK >> 8) & 0xFFU);
    uint32_t anchor_b = use_dark_ink ? (KIRA_GG_INK_LIGHT & 0xFFU)
                                     : (KIRA_GG_INK_DARK & 0xFFU);

    uint32_t best_scrim = base_tint_argb;
    uint32_t best_luma = kira_gg_srgb_luma_milli(kira_gg_blend_over(base_tint_argb, bg_rgb));
    uint32_t best_contrast = kira_gg_contrast_milli(best_luma, ink_luma);

    if (best_contrast >= target_contrast) {
        *out_luma_milli = best_luma;
        *out_contrast_milli = best_contrast;
        return best_scrim;
    }

    /* Phase 1: Preserve base tint hue and boost alpha up to 255 in bounded steps. */
    for (uint32_t step = 1U; step <= 16U; step++) {
        uint32_t a = base_a + ((255U - base_a) * step + 15U) / 16U;
        if (a > 255U) {
            a = 255U;
        }
        uint32_t cand = (a << 24) | (base_r << 16) | (base_g << 8) | base_b;
        uint32_t comp = kira_gg_blend_over(cand, bg_rgb);
        uint32_t luma = kira_gg_srgb_luma_milli(comp);
        uint32_t cr = kira_gg_contrast_milli(luma, ink_luma);
        if (cr > best_contrast) {
            best_scrim = cand;
            best_luma = luma;
            best_contrast = cr;
        }
        if (cr >= target_contrast) {
            *out_luma_milli = luma;
            *out_contrast_milli = cr;
            return cand;
        }
        if (a == 255U) {
            break;
        }
    }

    /* Phase 2: Progressively pull scrim RGB toward high-contrast anchor while boosting alpha. */
    for (uint32_t step = 1U; step <= 16U; step++) {
        uint32_t inv = 16U - step;
        uint32_t a = base_a + ((255U - base_a) * step + 15U) / 16U;
        if (a < 180U) {
            a = 180U + ((75U * step) / 16U);
        }
        if (a > 255U) {
            a = 255U;
        }
        uint32_t r = (base_r * inv + anchor_r * step + 8U) / 16U;
        uint32_t g = (base_g * inv + anchor_g * step + 8U) / 16U;
        uint32_t b = (base_b * inv + anchor_b * step + 8U) / 16U;

        uint32_t cand = (a << 24) | (r << 16) | (g << 8) | b;
        uint32_t comp = kira_gg_blend_over(cand, bg_rgb);
        uint32_t luma = kira_gg_srgb_luma_milli(comp);
        uint32_t cr = kira_gg_contrast_milli(luma, ink_luma);
        if (cr > best_contrast) {
            best_scrim = cand;
            best_luma = luma;
            best_contrast = cr;
        }
        if (cr >= target_contrast) {
            *out_luma_milli = luma;
            *out_contrast_milli = cr;
            return cand;
        }
    }

    /* Guaranteed fallback: opaque anchor scrim (~17.08:1 contrast >> 7.0:1 AAA). */
    uint32_t fallback_scrim = 0xFF000000U | (anchor_r << 16) | (anchor_g << 8) | anchor_b;
    uint32_t fallback_luma = kira_gg_srgb_luma_milli(fallback_scrim);
    uint32_t fallback_cr = kira_gg_contrast_milli(fallback_luma, ink_luma);
    *out_luma_milli = fallback_luma;
    *out_contrast_milli = fallback_cr;
    return fallback_scrim;
}

static inline uint32_t kira_gg_evaluate_region(
    kira_glass_guard_t *gg,
    const uint32_t *fb_pixels,
    uint32_t fb_w,
    uint32_t fb_h,
    uint32_t fb_pitch_bytes,
    uint32_t rx,
    uint32_t ry,
    uint32_t rw,
    uint32_t rh,
    uint32_t base_tint_argb,
    uint32_t *out_ink_argb
) {
    bool high_contrast = (gg != NULL) && ((gg->flags & KIRA_GG_FLAG_HIGH_CONTRAST) != 0U);
    bool is_primed = (gg != NULL) && ((gg->flags & KIRA_GG_FLAG_PRIMED) != 0U);
    uint32_t target_contrast = high_contrast ? KIRA_GG_CONTRAST_AAA_MILLI
                                             : KIRA_GG_CONTRAST_AA_MILLI;

    /*
     * P0 Fix (b): Validate framebuffer geometry, pitch, and region bounds
     * before ANY pixel tap. Never read OOB on padded or truncated scanlines.
     */
    bool valid_fb = (fb_pixels != NULL) &&
                    (fb_w > 0U) &&
                    (fb_h > 0U) &&
                    (rw > 0U) &&
                    (rh > 0U) &&
                    (rx < fb_w) &&
                    (ry < fb_h) &&
                    ((uint64_t)fb_pitch_bytes >= (uint64_t)fb_w * (uint64_t)sizeof(uint32_t));

    if (!valid_fb) {
        /* Fail-safe opaque dark scrim + light ink: zero FB dereference, ~17.08:1 contrast. */
        uint32_t safe_scrim = KIRA_GG_INK_DARK;
        uint32_t safe_ink = KIRA_GG_INK_LIGHT;
        uint32_t safe_luma = kira_gg_srgb_luma_milli(safe_scrim);
        uint32_t safe_cr = kira_gg_contrast_milli(safe_luma, kira_gg_srgb_luma_milli(safe_ink));
        if (out_ink_argb != NULL) {
            *out_ink_argb = safe_ink;
        }
        if (gg != NULL) {
            gg->flags = (gg->flags & KIRA_GG_FLAG_HIGH_CONTRAST) |
                        KIRA_GG_FLAG_PRIMED |
                        KIRA_GG_FLAG_SCRIM_BOOSTED;
            gg->frame_seq += 1U;
            gg->boost_count += 1U;
            gg->last_luma_milli = safe_luma;
            gg->last_contrast_milli = safe_cr;
            gg->last_scrim_argb = safe_scrim;
            gg->last_ink_argb = safe_ink;
        }
        return safe_scrim;
    }

    uint32_t stride_px = fb_pitch_bytes / (uint32_t)sizeof(uint32_t);
    uint32_t max_w = fb_w - rx;
    uint32_t max_h = fb_h - ry;
    uint32_t cw = (rw < max_w) ? rw : max_w;
    uint32_t ch = (rh < max_h) ? rh : max_h;

    /* Bounded 3x3 (9-tap) grid centered inside clamped [rx..rx+cw) x [ry..ry+ch). */
    uint32_t sum_r = 0U;
    uint32_t sum_g = 0U;
    uint32_t sum_b = 0U;

    for (uint32_t gy = 0U; gy < 3U; gy++) {
        uint32_t oy = (uint32_t)(((uint64_t)ch * (uint64_t)(2U * gy + 1U)) / 6U);
        if (oy >= ch) {
            oy = ch - 1U;
        }
        uint32_t py = ry + oy;
        size_t row_off = (size_t)py * (size_t)stride_px;

        for (uint32_t gx = 0U; gx < 3U; gx++) {
            uint32_t ox = (uint32_t)(((uint64_t)cw * (uint64_t)(2U * gx + 1U)) / 6U);
            if (ox >= cw) {
                ox = cw - 1U;
            }
            uint32_t px = rx + ox;
            uint32_t pixel = fb_pixels[row_off + (size_t)px];
            sum_r += (pixel >> 16) & 0xFFU;
            sum_g += (pixel >> 8) & 0xFFU;
            sum_b += pixel & 0xFFU;
        }
    }

    uint32_t bg_rgb = 0xFF000000U |
                      (((sum_r + 4U) / 9U) << 16) |
                      (((sum_g + 4U) / 9U) << 8) |
                      ((sum_b + 4U) / 9U);

    uint32_t comp_base = kira_gg_blend_over(base_tint_argb, bg_rgb);
    uint32_t luma_base = kira_gg_srgb_luma_milli(comp_base);

    uint32_t luma_light_ink = kira_gg_srgb_luma_milli(KIRA_GG_INK_LIGHT);
    uint32_t luma_dark_ink = kira_gg_srgb_luma_milli(KIRA_GG_INK_DARK);

    uint32_t cr_light = kira_gg_contrast_milli(luma_base, luma_light_ink);
    uint32_t cr_dark = kira_gg_contrast_milli(luma_base, luma_dark_ink);
    uint32_t best_base_cr = (cr_dark > cr_light) ? cr_dark : cr_light;

    uint32_t chosen_scrim = base_tint_argb;
    uint32_t chosen_ink = KIRA_GG_INK_LIGHT;
    uint32_t chosen_luma = luma_base;
    uint32_t chosen_cr = cr_light;
    bool boosted = false;
    bool use_dark_ink = false;
    bool held_by_hysteresis = false;

    /*
     * P0 Fix (a) & (c): Explicit KIRA_GG_FLAG_PRIMED hysteresis.
     * - If previously boosted: hold prior boosted scrim while it still meets
     *   target_contrast AND base_tint_argb has not cleared target_contrast + 40
     *   milli-units (prevents boost/unboost flapping near threshold, while
     *   cleanly releasing boost once background shifts decisively).
     * - If previously unboosted with same base_tint_argb: hold prior ink while
     *   it still meets target_contrast and luma/polarity is within 40 milli-units.
     */
    if (is_primed) {
        bool prev_boosted = (gg->flags & KIRA_GG_FLAG_SCRIM_BOOSTED) != 0U;
        bool prev_dark = (gg->flags & KIRA_GG_FLAG_DARK_INK) != 0U;
        uint32_t prev_ink = prev_dark ? KIRA_GG_INK_DARK : KIRA_GG_INK_LIGHT;
        uint32_t prev_ink_luma = prev_dark ? luma_dark_ink : luma_light_ink;

        uint32_t prev_comp = kira_gg_blend_over(gg->last_scrim_argb, bg_rgb);
        uint32_t prev_luma = kira_gg_srgb_luma_milli(prev_comp);
        uint32_t prev_cr = kira_gg_contrast_milli(prev_luma, prev_ink_luma);

        if (prev_cr >= target_contrast) {
            if (prev_boosted) {
                if (best_base_cr < (target_contrast + KIRA_GG_HYSTERESIS_MILLI)) {
                    chosen_scrim = gg->last_scrim_argb;
                    chosen_ink = prev_ink;
                    chosen_luma = prev_luma;
                    chosen_cr = prev_cr;
                    boosted = true;
                    use_dark_ink = prev_dark;
                    held_by_hysteresis = true;
                }
            } else if (gg->last_scrim_argb == base_tint_argb) {
                bool luma_stable = kira_gg_abs_diff_u32(luma_base, gg->last_luma_milli) <=
                                   KIRA_GG_HYSTERESIS_MILLI;
                bool near_polarity_tie = kira_gg_abs_diff_u32(cr_light, cr_dark) <=
                                         KIRA_GG_HYSTERESIS_MILLI;
                if (luma_stable || near_polarity_tie) {
                    chosen_scrim = base_tint_argb;
                    chosen_ink = prev_ink;
                    chosen_luma = luma_base;
                    chosen_cr = prev_cr;
                    boosted = false;
                    use_dark_ink = prev_dark;
                    held_by_hysteresis = true;
                }
            }
        }
    }

    if (!held_by_hysteresis) {
        if (is_primed && (kira_gg_abs_diff_u32(cr_light, cr_dark) <= KIRA_GG_HYSTERESIS_MILLI)) {
            use_dark_ink = (gg->flags & KIRA_GG_FLAG_DARK_INK) != 0U;
        } else {
            use_dark_ink = (cr_dark > cr_light);
        }

        chosen_ink = use_dark_ink ? KIRA_GG_INK_DARK : KIRA_GG_INK_LIGHT;
        chosen_cr = use_dark_ink ? cr_dark : cr_light;
        chosen_luma = luma_base;

        if (chosen_cr < target_contrast) {
            /* Add small headroom so minor background jitter stays >= target_contrast under hysteresis. */
            uint32_t boost_target = target_contrast + (4U * KIRA_GG_HYSTERESIS_MILLI);
            chosen_scrim = kira_gg_boost_scrim(
                base_tint_argb,
                bg_rgb,
                use_dark_ink,
                boost_target,
                &chosen_luma,
                &chosen_cr
            );
            boosted = true;
        } else {
            chosen_scrim = base_tint_argb;
            boosted = false;
        }
    }

    if (out_ink_argb != NULL) {
        *out_ink_argb = chosen_ink;
    }

    if (gg != NULL) {
        uint32_t new_flags = (gg->flags & KIRA_GG_FLAG_HIGH_CONTRAST) | KIRA_GG_FLAG_PRIMED;
        if (boosted) {
            new_flags |= KIRA_GG_FLAG_SCRIM_BOOSTED;
        }
        if (use_dark_ink) {
            new_flags |= KIRA_GG_FLAG_DARK_INK;
        }
        gg->flags = new_flags;
        gg->frame_seq += 1U;
        gg->sample_count += 9U;
        if (boosted) {
            gg->boost_count += 1U;
        }
        gg->last_luma_milli = chosen_luma;
        gg->last_contrast_milli = chosen_cr;
        gg->last_scrim_argb = chosen_scrim;
        gg->last_ink_argb = chosen_ink;
    }

    return chosen_scrim;
}

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GLASS_GUARD_H */
