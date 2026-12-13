/*
 * KiraOS v0.1.0-alpha — RFC-W39 N148 Kira-ColorPipe
 * Display P3 / sRGB / HDR PQ BT.2020 / TrueTone / Night Shift Color Pipeline
 *
 * Clean-room pure ISO C11 implementation:
 *   - 0 B static .bss (const-only read-only tables, zero mutable globals)
 *   - Zero heap allocation (no malloc/free)
 *   - Zero libm dependency (exact Q12 integer fixed-point arithmetic)
 *   - Stack-safe (<= 4 KiB)
 */

#include "kira_color_pipe.h"

#include <string.h>

/* =========================================================================
 * Read-Only Q12 Gamut Conversion Matrices (D65 White Point, Row Sum = 4096)
 * ========================================================================= */

static const int32_t KIRA_CP_MAT_IDENTITY[9] = {
    4096,    0,    0,
       0, 4096,    0,
       0,    0, 4096
};

/* sRGB (BT.709) -> Display P3 (D65) */
static const int32_t KIRA_CP_MAT_SRGB_TO_P3[9] = {
    3369,  727,    0,
     136, 3960,    0,
      70,  297, 3729
};

/* Display P3 -> sRGB (BT.709) (D65) */
static const int32_t KIRA_CP_MAT_P3_TO_SRGB[9] = {
    5017, -921,    0,
    -172, 4268,    0,
     -80, -322, 4498
};

/* BT.2020 -> sRGB (BT.709) (D65) */
static const int32_t KIRA_CP_MAT_BT2020_TO_SRGB[9] = {
    6801, -2407, -298,
    -510,  4640,  -34,
     -74,  -412, 4582
};

/* sRGB (BT.709) -> BT.2020 (D65) */
static const int32_t KIRA_CP_MAT_SRGB_TO_BT2020[9] = {
    2570, 1349,  177,
     283, 3766,   47,
      67,  361, 3668
};

/* BT.2020 -> Display P3 (D65) */
static const int32_t KIRA_CP_MAT_BT2020_TO_P3[9] = {
    5503, -1156, -251,
    -267,  4406,  -43,
      12,   -80, 4164
};

/* Display P3 -> BT.2020 (D65) */
static const int32_t KIRA_CP_MAT_P3_TO_BT2020[9] = {
    3088,  813,  195,
     187, 3857,   52,
      -5,   72, 4029
};

/* =========================================================================
 * Read-Only TrueTone Planckian Kelvin Knot Table (2700K..7500K, Q12)
 * ========================================================================= */

typedef struct kira_cp_kelvin_knot {
    uint16_t kelvin;
    uint16_t r_q12;
    uint16_t g_q12;
    uint16_t b_q12;
} kira_cp_kelvin_knot_t;

static const kira_cp_kelvin_knot_t KIRA_CP_KELVIN_KNOTS[] = {
    { 2700U, 4096U, 2650U, 1460U },
    { 3200U, 4096U, 2980U, 1920U },
    { 4000U, 4096U, 3360U, 2610U },
    { 5000U, 4096U, 3710U, 3320U },
    { 5800U, 4096U, 3940U, 3780U },
    { 6500U, 4096U, 4096U, 4096U },
    { 7000U, 3920U, 4010U, 4096U },
    { 7500U, 3760U, 3930U, 4096U }
};

/* =========================================================================
 * Internal Integer Fixed-Point Helpers
 * ========================================================================= */

static inline int32_t kira_cp_div_q12_round(int32_t v) {
    if (v >= 0) {
        return (v + 2048) / 4096;
    }
    return -((-v + 2048) / 4096);
}

static inline int32_t kira_cp_clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static inline uint32_t kira_cp_f32_bits(float v) {
    uint32_t b = 0U;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static inline float kira_cp_f32_from_bits(uint32_t bits) {
    float v = 0.0f;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static inline float kira_cp_sanitize_f32(float v, float lo, float hi) {
    uint32_t b = kira_cp_f32_bits(v);
    if ((b & 0x7F800000U) == 0x7F800000U) {
        return ((b & 0x007FFFFFU) != 0U || (b & 0x80000000U) != 0U) ? lo : hi;
    }
    return (v <= lo) ? lo : ((v >= hi) ? hi : v);
}

static inline uint16_t kira_cp_lerp_u16(uint16_t a,
                                        uint16_t b,
                                        int32_t num,
                                        int32_t den) {
    int32_t diff = (int32_t)b - (int32_t)a;
    int32_t scaled = diff * num;
    int32_t delta = (scaled >= 0)
                        ? ((scaled + (den / 2)) / den)
                        : -((-scaled + (den / 2)) / den);
    int32_t res = (int32_t)a + delta;
    res = kira_cp_clamp_i32(res, 0, (int32_t)KIRA_CP_Q12_ONE);
    return (uint16_t)res;
}

static bool kira_cp_valid_space(kira_color_space_t cs) {
    return (cs == KIRA_CS_SRGB) ||
           (cs == KIRA_CS_DISPLAY_P3) ||
           (cs == KIRA_CS_HDR_PQ_BT2020);
}

static const int32_t *kira_cp_select_matrix(kira_color_space_t src,
                                            kira_color_space_t dst) {
    if (src == dst) {
        return KIRA_CP_MAT_IDENTITY;
    }
    if (src == KIRA_CS_SRGB && dst == KIRA_CS_DISPLAY_P3) {
        return KIRA_CP_MAT_SRGB_TO_P3;
    }
    if (src == KIRA_CS_DISPLAY_P3 && dst == KIRA_CS_SRGB) {
        return KIRA_CP_MAT_P3_TO_SRGB;
    }
    if (src == KIRA_CS_HDR_PQ_BT2020 && dst == KIRA_CS_SRGB) {
        return KIRA_CP_MAT_BT2020_TO_SRGB;
    }
    if (src == KIRA_CS_SRGB && dst == KIRA_CS_HDR_PQ_BT2020) {
        return KIRA_CP_MAT_SRGB_TO_BT2020;
    }
    if (src == KIRA_CS_HDR_PQ_BT2020 && dst == KIRA_CS_DISPLAY_P3) {
        return KIRA_CP_MAT_BT2020_TO_P3;
    }
    if (src == KIRA_CS_DISPLAY_P3 && dst == KIRA_CS_HDR_PQ_BT2020) {
        return KIRA_CP_MAT_P3_TO_BT2020;
    }
    return KIRA_CP_MAT_IDENTITY;
}

/* =========================================================================
 * Public API
 * ========================================================================= */

int kira_cp_default_cfg(kira_cp_cfg_t *cfg) {
    if (!cfg) {
        return KIRA_CP_ERR_INVAL;
    }
    cfg->src_space = KIRA_CS_SRGB;
    cfg->dst_space = KIRA_CS_SRGB;
    cfg->truetone_kelvin = (uint16_t)KIRA_CP_KELVIN_NEUTRAL;
    cfg->night_shift_pct = (uint8_t)KIRA_CP_NIGHT_SHIFT_MIN;
    cfg->contrast_boost = 0;
    return KIRA_CP_OK;
}

int kira_cp_kelvin_gains_q12(uint16_t kelvin,
                             uint16_t *out_r_q12,
                             uint16_t *out_g_q12,
                             uint16_t *out_b_q12) {
    if (!out_r_q12 || !out_g_q12 || !out_b_q12) {
        return KIRA_CP_ERR_INVAL;
    }

    const size_t n_knots = sizeof(KIRA_CP_KELVIN_KNOTS) / sizeof(KIRA_CP_KELVIN_KNOTS[0]);

    if (kelvin <= KIRA_CP_KELVIN_KNOTS[0].kelvin) {
        *out_r_q12 = KIRA_CP_KELVIN_KNOTS[0].r_q12;
        *out_g_q12 = KIRA_CP_KELVIN_KNOTS[0].g_q12;
        *out_b_q12 = KIRA_CP_KELVIN_KNOTS[0].b_q12;
        return KIRA_CP_OK;
    }
    if (kelvin >= KIRA_CP_KELVIN_KNOTS[n_knots - 1U].kelvin) {
        *out_r_q12 = KIRA_CP_KELVIN_KNOTS[n_knots - 1U].r_q12;
        *out_g_q12 = KIRA_CP_KELVIN_KNOTS[n_knots - 1U].g_q12;
        *out_b_q12 = KIRA_CP_KELVIN_KNOTS[n_knots - 1U].b_q12;
        return KIRA_CP_OK;
    }

    for (size_t i = 0U; i + 1U < n_knots; ++i) {
        const kira_cp_kelvin_knot_t *lo = &KIRA_CP_KELVIN_KNOTS[i];
        const kira_cp_kelvin_knot_t *hi = &KIRA_CP_KELVIN_KNOTS[i + 1U];
        if (kelvin >= lo->kelvin && kelvin <= hi->kelvin) {
            if (kelvin == lo->kelvin) {
                *out_r_q12 = lo->r_q12;
                *out_g_q12 = lo->g_q12;
                *out_b_q12 = lo->b_q12;
                return KIRA_CP_OK;
            }
            if (kelvin == hi->kelvin) {
                *out_r_q12 = hi->r_q12;
                *out_g_q12 = hi->g_q12;
                *out_b_q12 = hi->b_q12;
                return KIRA_CP_OK;
            }
            int32_t num = (int32_t)kelvin - (int32_t)lo->kelvin;
            int32_t den = (int32_t)hi->kelvin - (int32_t)lo->kelvin;
            *out_r_q12 = kira_cp_lerp_u16(lo->r_q12, hi->r_q12, num, den);
            *out_g_q12 = kira_cp_lerp_u16(lo->g_q12, hi->g_q12, num, den);
            *out_b_q12 = kira_cp_lerp_u16(lo->b_q12, hi->b_q12, num, den);
            return KIRA_CP_OK;
        }
    }

    *out_r_q12 = (uint16_t)KIRA_CP_Q12_ONE;
    *out_g_q12 = (uint16_t)KIRA_CP_Q12_ONE;
    *out_b_q12 = (uint16_t)KIRA_CP_Q12_ONE;
    return KIRA_CP_OK;
}

int kira_cp_init(kira_cp_ctx_t *ctx, const kira_cp_cfg_t *cfg) {
    if (!ctx || !cfg) {
        return KIRA_CP_ERR_INVAL;
    }

    if (!kira_cp_valid_space(cfg->src_space) ||
        !kira_cp_valid_space(cfg->dst_space)) {
        ctx->initialized = false;
        return KIRA_CP_ERR_RANGE;
    }

    if ((uint32_t)cfg->truetone_kelvin < KIRA_CP_KELVIN_MIN ||
        (uint32_t)cfg->truetone_kelvin > KIRA_CP_KELVIN_MAX) {
        ctx->initialized = false;
        return KIRA_CP_ERR_RANGE;
    }

    if ((uint32_t)cfg->night_shift_pct > KIRA_CP_NIGHT_SHIFT_MAX) {
        ctx->initialized = false;
        return KIRA_CP_ERR_RANGE;
    }

    if (cfg->contrast_boost < KIRA_CP_CONTRAST_MIN ||
        cfg->contrast_boost > KIRA_CP_CONTRAST_MAX) {
        ctx->initialized = false;
        return KIRA_CP_ERR_RANGE;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->cfg = *cfg;

    const int32_t *mat = kira_cp_select_matrix(cfg->src_space, cfg->dst_space);
    memcpy(ctx->gamut_m, mat, sizeof(ctx->gamut_m));
    ctx->has_gamut_xform = (cfg->src_space != cfg->dst_space);

    uint16_t tt_r = (uint16_t)KIRA_CP_Q12_ONE;
    uint16_t tt_g = (uint16_t)KIRA_CP_Q12_ONE;
    uint16_t tt_b = (uint16_t)KIRA_CP_Q12_ONE;
    (void)kira_cp_kelvin_gains_q12(cfg->truetone_kelvin, &tt_r, &tt_g, &tt_b);

    /* Night Shift warm channel attenuation: R=1.0, G->0.78 (3195), B->0.40 (1638) */
    int32_t pct = (int32_t)cfg->night_shift_pct;
    int32_t ns_r = (int32_t)KIRA_CP_Q12_ONE;
    int32_t ns_g = (int32_t)KIRA_CP_Q12_ONE - ((pct * (4096 - 3195) + 50) / 100);
    int32_t ns_b = (int32_t)KIRA_CP_Q12_ONE - ((pct * (4096 - 1638) + 50) / 100);

    int32_t eff_r = ((int32_t)tt_r * ns_r + 2048) / 4096;
    int32_t eff_g = ((int32_t)tt_g * ns_g + 2048) / 4096;
    int32_t eff_b = ((int32_t)tt_b * ns_b + 2048) / 4096;

    ctx->gain_r_q12 = (uint16_t)kira_cp_clamp_i32(eff_r, 0, (int32_t)KIRA_CP_Q12_ONE);
    ctx->gain_g_q12 = (uint16_t)kira_cp_clamp_i32(eff_g, 0, (int32_t)KIRA_CP_Q12_ONE);
    ctx->gain_b_q12 = (uint16_t)kira_cp_clamp_i32(eff_b, 0, (int32_t)KIRA_CP_Q12_ONE);

    ctx->has_gains = ((uint32_t)ctx->gain_r_q12 != KIRA_CP_Q12_ONE) ||
                     ((uint32_t)ctx->gain_g_q12 != KIRA_CP_Q12_ONE) ||
                     ((uint32_t)ctx->gain_b_q12 != KIRA_CP_Q12_ONE);

    /* Contrast boost: 0 -> 4096 (1.0x), +/-50 -> ~1.5x / ~0.5x */
    ctx->contrast_q12 = (int32_t)KIRA_CP_Q12_ONE + ((int32_t)cfg->contrast_boost * 41);

    ctx->is_identity = (!ctx->has_gamut_xform) &&
                       (!ctx->has_gains) &&
                       (cfg->contrast_boost == 0);
    ctx->initialized = true;
    return KIRA_CP_OK;
}

int kira_cp_transform_rgba8(const kira_cp_ctx_t *ctx,
                            const uint8_t *src,
                            uint8_t *dst,
                            size_t pixel_count) {
    if (!ctx || !ctx->initialized) {
        return KIRA_CP_ERR_INVAL;
    }
    if (pixel_count == 0U) {
        return KIRA_CP_OK;
    }
    if (!src || !dst) {
        return KIRA_CP_ERR_INVAL;
    }
    if (pixel_count > (SIZE_MAX / 4U)) {
        return KIRA_CP_ERR_RANGE;
    }

    /* Fast path: full identity pipeline */
    if (ctx->is_identity) {
        if (src != dst) {
            memmove(dst, src, pixel_count * 4U);
        }
        return KIRA_CP_OK;
    }

    const int32_t m0 = ctx->gamut_m[0];
    const int32_t m1 = ctx->gamut_m[1];
    const int32_t m2 = ctx->gamut_m[2];
    const int32_t m3 = ctx->gamut_m[3];
    const int32_t m4 = ctx->gamut_m[4];
    const int32_t m5 = ctx->gamut_m[5];
    const int32_t m6 = ctx->gamut_m[6];
    const int32_t m7 = ctx->gamut_m[7];
    const int32_t m8 = ctx->gamut_m[8];

    const int32_t gr = (int32_t)ctx->gain_r_q12;
    const int32_t gg = (int32_t)ctx->gain_g_q12;
    const int32_t gb = (int32_t)ctx->gain_b_q12;

    const bool do_gamut = ctx->has_gamut_xform;
    const bool do_gains = ctx->has_gains;
    const bool do_contrast = (ctx->cfg.contrast_boost != 0);
    const int32_t c_q12 = ctx->contrast_q12;

    for (size_t i = 0U; i < pixel_count; ++i) {
        const size_t off = i * 4U;
        int32_t r = (int32_t)src[off + 0U];
        int32_t g = (int32_t)src[off + 1U];
        int32_t b = (int32_t)src[off + 2U];
        const uint8_t a = src[off + 3U];

        /* Stage 1: 3x3 Q12 gamut matrix + gamut clamping */
        if (do_gamut) {
            int32_t nr = kira_cp_div_q12_round(m0 * r + m1 * g + m2 * b);
            int32_t ng = kira_cp_div_q12_round(m3 * r + m4 * g + m5 * b);
            int32_t nb = kira_cp_div_q12_round(m6 * r + m7 * g + m8 * b);
            r = kira_cp_clamp_i32(nr, 0, 255);
            g = kira_cp_clamp_i32(ng, 0, 255);
            b = kira_cp_clamp_i32(nb, 0, 255);
        }

        /* Stage 2: TrueTone white-point adaptation + Night Shift scaling */
        if (do_gains) {
            r = (r * gr + 2048) / 4096;
            g = (g * gg + 2048) / 4096;
            b = (b * gb + 2048) / 4096;
        }

        /* Stage 3: Contrast boost around midpoint 128 */
        if (do_contrast) {
            r = 128 + kira_cp_div_q12_round((r - 128) * c_q12);
            g = 128 + kira_cp_div_q12_round((g - 128) * c_q12);
            b = 128 + kira_cp_div_q12_round((b - 128) * c_q12);
        }

        /* Stage 4: Final 8-bit saturation clamp + alpha preservation */
        dst[off + 0U] = (uint8_t)kira_cp_clamp_i32(r, 0, 255);
        dst[off + 1U] = (uint8_t)kira_cp_clamp_i32(g, 0, 255);
        dst[off + 2U] = (uint8_t)kira_cp_clamp_i32(b, 0, 255);
        dst[off + 3U] = a;
    }

    return KIRA_CP_OK;
}

int kira_cp_clamp_gamut_rgb32f(kira_color_space_t space, float *rgb, size_t pixel_count) {
    if (!kira_cp_valid_space(space) || pixel_count > (SIZE_MAX / 3U)) return KIRA_CP_ERR_RANGE;
    if (pixel_count == 0U) return KIRA_CP_OK;
    if (!rgb) return KIRA_CP_ERR_INVAL;
    for (size_t i = 0U; i < pixel_count * 3U; ++i) {
        rgb[i] = kira_cp_sanitize_f32(rgb[i], 0.0f, 1.0f);
    }
    return KIRA_CP_OK;
}

int kira_cp_validate_luminance_ceiling(kira_cp_transfer_t transfer, float peak_nits, float *out_nits) {
    if (!out_nits) return KIRA_CP_ERR_INVAL;
    float max_nits = (transfer == KIRA_CP_TF_SDR) ? KIRA_CP_SDR_MAX_NITS :
                     (transfer == KIRA_CP_TF_PQ)  ? KIRA_CP_PQ_MAX_NITS  :
                     (transfer == KIRA_CP_TF_HLG) ? KIRA_CP_HLG_MAX_NITS : 0.0f;
    if (max_nits == 0.0f) {
        *out_nits = KIRA_CP_NITS_MIN;
        return KIRA_CP_ERR_RANGE;
    }
    *out_nits = kira_cp_sanitize_f32(peak_nits, KIRA_CP_NITS_MIN, max_nits);
    if ((kira_cp_f32_bits(peak_nits) & 0x7F800000U) == 0x7F800000U ||
        peak_nits < KIRA_CP_NITS_MIN || peak_nits > max_nits) return KIRA_CP_ERR_RANGE;
    return KIRA_CP_OK;
}

int kira_color_pipe_selftest(void) {
    kira_cp_cfg_t cfg;
    kira_cp_ctx_t ctx;

    /* 1. Default config & sRGB identity */
    if (kira_cp_default_cfg(&cfg) != KIRA_CP_OK) {
        return -10;
    }
    if (kira_cp_init(&ctx, &cfg) != KIRA_CP_OK || !ctx.is_identity) {
        return -11;
    }

    const uint8_t in_id[8] = { 12, 128, 240, 177, 255, 0, 64, 42 };
    uint8_t out_id[8] = { 0 };
    if (kira_cp_transform_rgba8(&ctx, in_id, out_id, 2U) != KIRA_CP_OK) {
        return -12;
    }
    if (memcmp(in_id, out_id, sizeof(in_id)) != 0) {
        return -13;
    }

    /* 2. Kelvin gains: 6500K neutral vs 3200K warm */
    uint16_t r65 = 0U, g65 = 0U, b65 = 0U;
    uint16_t r32 = 0U, g32 = 0U, b32 = 0U;
    if (kira_cp_kelvin_gains_q12(6500U, &r65, &g65, &b65) != KIRA_CP_OK) {
        return -20;
    }
    if (r65 != 4096 || g65 != 4096 || b65 != 4096) {
        return -21;
    }
    if (kira_cp_kelvin_gains_q12(3200U, &r32, &g32, &b32) != KIRA_CP_OK) {
        return -22;
    }
    if (!(r32 == 4096 && g32 < r32 && b32 < g32)) {
        return -23;
    }

    /* 3. sRGB -> Display P3 gamut mapping (pure red desaturates, neutral gray invariant) */
    cfg.src_space = KIRA_CS_SRGB;
    cfg.dst_space = KIRA_CS_DISPLAY_P3;
    if (kira_cp_init(&ctx, &cfg) != KIRA_CP_OK) {
        return -30;
    }
    uint8_t p3_px[8] = { 255, 0, 0, 200, 128, 128, 128, 99 };
    if (kira_cp_transform_rgba8(&ctx, p3_px, p3_px, 2U) != KIRA_CP_OK) {
        return -31;
    }
    if (!(p3_px[0] < 255 && p3_px[1] > 0 && p3_px[3] == 200)) {
        return -32;
    }
    if (!(p3_px[4] == 128 && p3_px[5] == 128 && p3_px[6] == 128 && p3_px[7] == 99)) {
        return -33;
    }

    /* 4. TrueTone 3200K + Night Shift 100% warm shift & alpha preservation */
    (void)kira_cp_default_cfg(&cfg);
    cfg.truetone_kelvin = 3200U;
    cfg.night_shift_pct = 100U;
    if (kira_cp_init(&ctx, &cfg) != KIRA_CP_OK) {
        return -40;
    }
    uint8_t warm_px[4] = { 255, 255, 255, 123 };
    if (kira_cp_transform_rgba8(&ctx, warm_px, warm_px, 1U) != KIRA_CP_OK) {
        return -41;
    }
    if (!(warm_px[0] == 255 && warm_px[1] < warm_px[0] &&
          warm_px[2] < warm_px[1] && warm_px[3] == 123)) {
        return -42;
    }

    /* 5. Invalid argument rejection */
    if (kira_cp_default_cfg(NULL) == KIRA_CP_OK) {
        return -50;
    }
    if (kira_cp_init(NULL, &cfg) == KIRA_CP_OK) {
        return -51;
    }
    cfg.truetone_kelvin = 1000U;
    if (kira_cp_init(&ctx, &cfg) == KIRA_CP_OK) {
        return -52;
    }

    /* 6. In-place HDR/Display-P3/sRGB gamut clamp & PQ/HLG luminance ceiling */
    const float qnan = kira_cp_f32_from_bits(0x7FC00000U);
    const float pinf = kira_cp_f32_from_bits(0x7F800000U);
    const float ninf = kira_cp_f32_from_bits(0xFF800000U);
    float rgb[6] = { qnan, -0.25f, 1.75f, ninf, 0.5f, pinf };
    if (kira_cp_clamp_gamut_rgb32f(KIRA_CS_HDR_PQ_BT2020, rgb, 2U) != KIRA_CP_OK ||
        rgb[0] != 0.0f || rgb[1] != 0.0f || rgb[2] != 1.0f ||
        rgb[3] != 0.0f || rgb[4] != 0.5f || rgb[5] != 1.0f) return -60;
    if (kira_cp_clamp_gamut_rgb32f(KIRA_CS_DISPLAY_P3, NULL, 1U) != KIRA_CP_ERR_INVAL ||
        kira_cp_clamp_gamut_rgb32f((kira_color_space_t)99, rgb, 1U) != KIRA_CP_ERR_RANGE) return -61;
    float nits = 0.0f;
    if (kira_cp_validate_luminance_ceiling(KIRA_CP_TF_PQ, 1000.0f, &nits) != KIRA_CP_OK || nits != 1000.0f ||
        kira_cp_validate_luminance_ceiling(KIRA_CP_TF_HLG, 5000.0f, &nits) != KIRA_CP_ERR_RANGE || nits != KIRA_CP_HLG_MAX_NITS ||
        kira_cp_validate_luminance_ceiling(KIRA_CP_TF_PQ, qnan, &nits) != KIRA_CP_ERR_RANGE || nits != KIRA_CP_NITS_MIN ||
        kira_cp_validate_luminance_ceiling(KIRA_CP_TF_SDR, pinf, &nits) != KIRA_CP_ERR_RANGE || nits != KIRA_CP_SDR_MAX_NITS ||
        kira_cp_validate_luminance_ceiling(KIRA_CP_TF_PQ, -10.0f, &nits) != KIRA_CP_ERR_RANGE || nits != KIRA_CP_NITS_MIN ||
        kira_cp_validate_luminance_ceiling(KIRA_CP_TF_PQ, 1000.0f, NULL) != KIRA_CP_ERR_INVAL) return -62;

    return KIRA_CP_OK;
}
