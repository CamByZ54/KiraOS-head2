/*
 * KiraOS v3.0.0 — HDR-to-SDR Display Compositing Tone-Mapping Engine
 *
 * Implements SMPTE ST 2084 (PQ), ARIB STD-B67 / ITU-R BT.2100 (HLG),
 * BT.2020 -> BT.709 gamut conversion, IEC 61966-2-1 sRGB transfer,
 * ACES Filmic & Extended Reinhard tone-mapping, and 10-bit HDR10/HLG
 * to 8-bit sRGB ARGB32 compositing pipelines.
 */

#include "kira_hdr_tonemap.h"

#include <float.h>
#include <math.h>

static inline float kira_tm_clampf(float v, float lo, float hi) {
    if (isnan(v) || v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static inline double kira_tm_clampd(double v, double lo, double hi) {
    if (isnan(v) || v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static inline double kira_tm_sanitize_nonneg(float v) {
    if (isnan(v) || v <= 0.0f) {
        return 0.0;
    }
    if (!isfinite(v)) {
        return (double)FLT_MAX;
    }
    return (double)v;
}

static inline uint8_t kira_tm_float_to_u8(float v) {
    float c = kira_tm_clampf(v, 0.0f, 1.0f);
    int q = (int)(c * 255.0f + 0.5f);
    if (q < 0) {
        return 0U;
    }
    if (q > 255) {
        return 255U;
    }
    return (uint8_t)q;
}

static inline uint32_t kira_tm_pack_argb32(uint8_t a, uint8_t r, uint8_t g, uint8_t b) {
    return ((uint32_t)a << 24) |
           ((uint32_t)r << 16) |
           ((uint32_t)g << 8)  |
           (uint32_t)b;
}

void kira_tonemap_config_default(kira_tonemap_config_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->op = KIRA_TONEMAP_OP_ACES;
    cfg->max_white_nits = KIRA_TONEMAP_DEFAULT_MAX_WHITE_NITS;
    cfg->target_peak_nits = KIRA_TONEMAP_DEFAULT_TARGET_PEAK_NITS;
    cfg->aces_exposure = 1.0f;
    cfg->hlg_nominal_peak_nits = KIRA_TONEMAP_DEFAULT_HLG_PEAK_NITS;
    cfg->convert_bt2020_to_bt709 = true;
}

/* =========================================================================
 * SMPTE ST 2084 (PQ) EOTF & Inverse EOTF (OETF)
 * ========================================================================= */

float kira_tonemap_pq_to_nits(float pq) {
    if (isnan(pq) || pq <= 0.0f) {
        return 0.0f;
    }
    if (pq >= 1.0f) {
        return KIRA_TONEMAP_PQ_MAX_NITS;
    }

    double ep = (double)pq;
    double n = pow(ep, 1.0 / KIRA_TONEMAP_PQ_M2);
    double num = n - KIRA_TONEMAP_PQ_C1;
    if (num <= 0.0) {
        return 0.0f;
    }
    double den = KIRA_TONEMAP_PQ_C2 - KIRA_TONEMAP_PQ_C3 * n;
    if (den <= 0.0) {
        return KIRA_TONEMAP_PQ_MAX_NITS;
    }

    double y = pow(num / den, 1.0 / KIRA_TONEMAP_PQ_M1);
    double nits = y * (double)KIRA_TONEMAP_PQ_MAX_NITS;
    return (float)kira_tm_clampd(nits, 0.0, (double)KIRA_TONEMAP_PQ_MAX_NITS);
}

float kira_tonemap_nits_to_pq(float nits) {
    if (isnan(nits) || nits <= 0.0f) {
        return 0.0f;
    }
    if (nits >= KIRA_TONEMAP_PQ_MAX_NITS) {
        return 1.0f;
    }

    double y = (double)nits / (double)KIRA_TONEMAP_PQ_MAX_NITS;
    double ym1 = pow(y, KIRA_TONEMAP_PQ_M1);
    double num = KIRA_TONEMAP_PQ_C1 + KIRA_TONEMAP_PQ_C2 * ym1;
    double den = 1.0 + KIRA_TONEMAP_PQ_C3 * ym1;
    double ep = pow(num / den, KIRA_TONEMAP_PQ_M2);
    return (float)kira_tm_clampd(ep, 0.0, 1.0);
}

/* =========================================================================
 * ARIB STD-B67 / ITU-R BT.2100 HLG Transfer Functions
 * ========================================================================= */

float kira_tonemap_hlg_oetf(float scene_linear) {
    if (isnan(scene_linear) || scene_linear <= 0.0f) {
        return 0.0f;
    }
    if (scene_linear >= 1.0f) {
        return 1.0f;
    }

    double e = (double)scene_linear;
    double ep;
    if (e <= (1.0 / 12.0)) {
        ep = sqrt(3.0 * e);
    } else {
        ep = KIRA_TONEMAP_HLG_A * log(12.0 * e - KIRA_TONEMAP_HLG_B) + KIRA_TONEMAP_HLG_C;
    }
    return (float)kira_tm_clampd(ep, 0.0, 1.0);
}

float kira_tonemap_hlg_inv_oetf(float signal) {
    if (isnan(signal) || signal <= 0.0f) {
        return 0.0f;
    }
    if (signal >= 1.0f) {
        return 1.0f;
    }

    double ep = (double)signal;
    double e;
    if (ep <= 0.5) {
        e = (ep * ep) / 3.0;
    } else {
        e = (exp((ep - KIRA_TONEMAP_HLG_C) / KIRA_TONEMAP_HLG_A) + KIRA_TONEMAP_HLG_B) / 12.0;
    }
    return (float)kira_tm_clampd(e, 0.0, 1.0);
}

float kira_tonemap_hlg_system_gamma(float nominal_peak_nits) {
    double lw = (!isfinite(nominal_peak_nits) || nominal_peak_nits <= 0.0f)
                    ? (double)KIRA_TONEMAP_DEFAULT_HLG_PEAK_NITS
                    : (double)nominal_peak_nits;
    double gamma = 1.2 + 0.42 * log10(lw / 1000.0);
    if (gamma < 0.8) {
        gamma = 0.8;
    }
    return (float)gamma;
}

kira_tonemap_rgb_t kira_tonemap_hlg_to_nits_rgb(kira_tonemap_rgb_t hlg_signal,
                                              float nominal_peak_nits) {
    float lw = (!isfinite(nominal_peak_nits) || nominal_peak_nits <= 0.0f)
                   ? KIRA_TONEMAP_DEFAULT_HLG_PEAK_NITS
                   : nominal_peak_nits;

    kira_tonemap_rgb_t scene;
    scene.r = kira_tonemap_hlg_inv_oetf(hlg_signal.r);
    scene.g = kira_tonemap_hlg_inv_oetf(hlg_signal.g);
    scene.b = kira_tonemap_hlg_inv_oetf(hlg_signal.b);

    double ys = (double)kira_tonemap_luma_bt2020(scene);
    kira_tonemap_rgb_t out = { 0.0f, 0.0f, 0.0f };
    if (ys <= 0.0) {
        return out;
    }

    double gamma = (double)kira_tonemap_hlg_system_gamma(lw);
    double gain = (double)lw * pow(ys, gamma - 1.0);
    out.r = (float)kira_tm_clampd((double)scene.r * gain, 0.0, (double)KIRA_TONEMAP_PQ_MAX_NITS);
    out.g = (float)kira_tm_clampd((double)scene.g * gain, 0.0, (double)KIRA_TONEMAP_PQ_MAX_NITS);
    out.b = (float)kira_tm_clampd((double)scene.b * gain, 0.0, (double)KIRA_TONEMAP_PQ_MAX_NITS);
    return out;
}

/* =========================================================================
 * Color-Space Conversion & sRGB Transfer
 * ========================================================================= */

kira_tonemap_rgb_t kira_tonemap_bt2020_to_bt709_rgb(kira_tonemap_rgb_t bt2020_linear) {
    double r = kira_tm_sanitize_nonneg(bt2020_linear.r);
    double g = kira_tm_sanitize_nonneg(bt2020_linear.g);
    double b = kira_tm_sanitize_nonneg(bt2020_linear.b);

    /* Standard ITU-R BT.2020-2 -> BT.709 (D65) linear matrix */
    double r709 =  1.6604910 * r - 0.5876411 * g - 0.0728499 * b;
    double g709 = -0.1245505 * r + 1.1328999 * g - 0.0083494 * b;
    double b709 = -0.0181508 * r - 0.1005789 * g + 1.1187297 * b;

    kira_tonemap_rgb_t out;
    out.r = (r709 > 0.0) ? (float)kira_tm_clampd(r709, 0.0, (double)FLT_MAX) : 0.0f;
    out.g = (g709 > 0.0) ? (float)kira_tm_clampd(g709, 0.0, (double)FLT_MAX) : 0.0f;
    out.b = (b709 > 0.0) ? (float)kira_tm_clampd(b709, 0.0, (double)FLT_MAX) : 0.0f;
    return out;
}

float kira_tonemap_luma_bt2020(kira_tonemap_rgb_t rgb) {
    float r = (isnan(rgb.r) || rgb.r < 0.0f) ? 0.0f : rgb.r;
    float g = (isnan(rgb.g) || rgb.g < 0.0f) ? 0.0f : rgb.g;
    float b = (isnan(rgb.b) || rgb.b < 0.0f) ? 0.0f : rgb.b;
    return 0.2627f * r + 0.6780f * g + 0.0593f * b;
}

float kira_tonemap_luma_bt709(kira_tonemap_rgb_t rgb) {
    float r = (isnan(rgb.r) || rgb.r < 0.0f) ? 0.0f : rgb.r;
    float g = (isnan(rgb.g) || rgb.g < 0.0f) ? 0.0f : rgb.g;
    float b = (isnan(rgb.b) || rgb.b < 0.0f) ? 0.0f : rgb.b;
    return 0.2126f * r + 0.7152f * g + 0.0722f * b;
}

float kira_tonemap_linear_to_srgb(float linear) {
    if (isnan(linear) || linear <= 0.0f) {
        return 0.0f;
    }
    if (linear >= 1.0f) {
        return 1.0f;
    }

    double x = (double)linear;
    double s = (x <= 0.0031308) ? (12.92 * x) : (1.055 * pow(x, 1.0 / 2.4) - 0.055);
    return (float)kira_tm_clampd(s, 0.0, 1.0);
}

float kira_tonemap_srgb_to_linear(float srgb) {
    if (isnan(srgb) || srgb <= 0.0f) {
        return 0.0f;
    }
    if (srgb >= 1.0f) {
        return 1.0f;
    }

    double x = (double)srgb;
    double l = (x <= 0.04045) ? (x / 12.92) : pow((x + 0.055) / 1.055, 2.4);
    return (float)kira_tm_clampd(l, 0.0, 1.0);
}

/* =========================================================================
 * Tone-Mapping Operators: ACES Filmic & Extended Reinhard
 * ========================================================================= */

static inline float kira_tm_aces_channel(float x) {
    if (isnan(x) || x <= 0.0f) {
        return 0.0f;
    }
    if (!isfinite(x)) {
        return 1.0f;
    }
    double v = (double)x;
    /* Krzysztof Narkowicz 2015 ACES Filmic curve fit */
    double num = v * (2.51 * v + 0.03);
    double den = v * (2.43 * v + 0.59) + 0.14;
    if (!isfinite(num) || !isfinite(den)) {
        return 1.0f;
    }
    return (float)kira_tm_clampd(num / den, 0.0, 1.0);
}

kira_tonemap_rgb_t kira_tonemap_aces_rgb(kira_tonemap_rgb_t linear_rgb,
                                         float exposure) {
    if (isnan(exposure) || exposure <= 0.0f) {
        kira_tonemap_rgb_t zero = { 0.0f, 0.0f, 0.0f };
        return zero;
    }
    kira_tonemap_rgb_t out;
    out.r = kira_tm_aces_channel(linear_rgb.r * exposure);
    out.g = kira_tm_aces_channel(linear_rgb.g * exposure);
    out.b = kira_tm_aces_channel(linear_rgb.b * exposure);
    return out;
}

static inline float kira_tm_reinhard_apply_channel(double c_norm, double scale) {
    if (isnan(c_norm) || c_norm <= 0.0) {
        return 0.0f;
    }
    if (!isfinite(c_norm) || !isfinite(scale)) {
        return 1.0f;
    }
    return (float)kira_tm_clampd(c_norm * scale, 0.0, 1.0);
}

kira_tonemap_rgb_t kira_tonemap_reinhard_rgb(kira_tonemap_rgb_t nits_rgb,
                                             float max_white_nits,
                                             float target_peak_nits) {
    double target = (!isfinite(target_peak_nits) || target_peak_nits <= 0.0f)
                        ? (double)KIRA_TONEMAP_DEFAULT_TARGET_PEAK_NITS
                        : (double)target_peak_nits;
    double max_white = (!isfinite(max_white_nits) || max_white_nits <= 0.0f)
                           ? (double)KIRA_TONEMAP_DEFAULT_MAX_WHITE_NITS
                           : (double)max_white_nits;

    double r_norm = (isnan(nits_rgb.r) || nits_rgb.r <= 0.0f)
                        ? 0.0
                        : (isfinite(nits_rgb.r) ? ((double)nits_rgb.r / target) : (double)INFINITY);
    double g_norm = (isnan(nits_rgb.g) || nits_rgb.g <= 0.0f)
                        ? 0.0
                        : (isfinite(nits_rgb.g) ? ((double)nits_rgb.g / target) : (double)INFINITY);
    double b_norm = (isnan(nits_rgb.b) || nits_rgb.b <= 0.0f)
                        ? 0.0
                        : (isfinite(nits_rgb.b) ? ((double)nits_rgb.b / target) : (double)INFINITY);

    double l_in = 0.2126 * r_norm + 0.7152 * g_norm + 0.0722 * b_norm;
    kira_tonemap_rgb_t out = { 0.0f, 0.0f, 0.0f };
    if (isnan(l_in) || l_in <= 0.0) {
        return out;
    }

    double l_white = max_white / target;
    double lw2 = l_white * l_white;
    if (isnan(lw2) || lw2 < 1e-12) {
        lw2 = 1e-12;
    }

    double scale;
    if (!isfinite(l_in)) {
        scale = isinf(lw2) ? 0.0 : (1.0 / lw2);
    } else {
        scale = (1.0 + (l_in / lw2)) / (1.0 + l_in);
    }

    out.r = kira_tm_reinhard_apply_channel(r_norm, scale);
    out.g = kira_tm_reinhard_apply_channel(g_norm, scale);
    out.b = kira_tm_reinhard_apply_channel(b_norm, scale);
    return out;
}

/* =========================================================================
 * 10-bit HDR10 & HLG -> 8-bit sRGB ARGB32 Compositing Pipelines
 * ========================================================================= */

static uint32_t kira_tm_linear_nits_to_srgb_argb32(kira_tonemap_rgb_t nits_rgb,
                                                   uint8_t alpha,
                                                   const kira_tonemap_config_t *cfg) {
    kira_tonemap_config_t local_cfg;
    if (!cfg) {
        kira_tonemap_config_default(&local_cfg);
        cfg = &local_cfg;
    }

    if (cfg->convert_bt2020_to_bt709) {
        nits_rgb = kira_tonemap_bt2020_to_bt709_rgb(nits_rgb);
    }

    float target_peak = (!isfinite(cfg->target_peak_nits) || cfg->target_peak_nits <= 0.0f)
                            ? KIRA_TONEMAP_DEFAULT_TARGET_PEAK_NITS
                            : cfg->target_peak_nits;

    kira_tonemap_rgb_t mapped;
    switch (cfg->op) {
        case KIRA_TONEMAP_OP_REINHARD:
            mapped = kira_tonemap_reinhard_rgb(nits_rgb, cfg->max_white_nits, target_peak);
            break;
        case KIRA_TONEMAP_OP_CLIP:
            mapped.r = kira_tm_clampf(nits_rgb.r / target_peak, 0.0f, 1.0f);
            mapped.g = kira_tm_clampf(nits_rgb.g / target_peak, 0.0f, 1.0f);
            mapped.b = kira_tm_clampf(nits_rgb.b / target_peak, 0.0f, 1.0f);
            break;
        case KIRA_TONEMAP_OP_ACES:
        default: {
            kira_tonemap_rgb_t norm;
            norm.r = nits_rgb.r / target_peak;
            norm.g = nits_rgb.g / target_peak;
            norm.b = nits_rgb.b / target_peak;
            mapped = kira_tonemap_aces_rgb(norm, cfg->aces_exposure);
            break;
        }
    }

    uint8_t r8 = kira_tm_float_to_u8(kira_tonemap_linear_to_srgb(mapped.r));
    uint8_t g8 = kira_tm_float_to_u8(kira_tonemap_linear_to_srgb(mapped.g));
    uint8_t b8 = kira_tm_float_to_u8(kira_tonemap_linear_to_srgb(mapped.b));
    return kira_tm_pack_argb32(alpha, r8, g8, b8);
}

uint32_t kira_tonemap_hdr10_to_srgb_argb32(uint16_t r10,
                                           uint16_t g10,
                                           uint16_t b10,
                                           uint8_t alpha,
                                           const kira_tonemap_config_t *cfg) {
    if (r10 > 1023U) { r10 = 1023U; }
    if (g10 > 1023U) { g10 = 1023U; }
    if (b10 > 1023U) { b10 = 1023U; }

    kira_tonemap_rgb_t nits;
    nits.r = kira_tonemap_pq_to_nits((float)r10 / 1023.0f);
    nits.g = kira_tonemap_pq_to_nits((float)g10 / 1023.0f);
    nits.b = kira_tonemap_pq_to_nits((float)b10 / 1023.0f);

    return kira_tm_linear_nits_to_srgb_argb32(nits, alpha, cfg);
}

uint32_t kira_tonemap_hlg10_to_srgb_argb32(uint16_t r10,
                                           uint16_t g10,
                                           uint16_t b10,
                                           uint8_t alpha,
                                           const kira_tonemap_config_t *cfg) {
    if (r10 > 1023U) { r10 = 1023U; }
    if (g10 > 1023U) { g10 = 1023U; }
    if (b10 > 1023U) { b10 = 1023U; }

    float peak = (cfg && isfinite(cfg->hlg_nominal_peak_nits) && cfg->hlg_nominal_peak_nits > 0.0f)
                     ? cfg->hlg_nominal_peak_nits
                     : KIRA_TONEMAP_DEFAULT_HLG_PEAK_NITS;

    kira_tonemap_rgb_t sig;
    sig.r = (float)r10 / 1023.0f;
    sig.g = (float)g10 / 1023.0f;
    sig.b = (float)b10 / 1023.0f;

    kira_tonemap_rgb_t nits = kira_tonemap_hlg_to_nits_rgb(sig, peak);
    return kira_tm_linear_nits_to_srgb_argb32(nits, alpha, cfg);
}

size_t kira_tonemap_hdr10_argb2101010_buffer(const uint32_t *src_argb2101010,
                                             uint32_t *dst_argb32,
                                             size_t pixel_count,
                                             const kira_tonemap_config_t *cfg) {
    if (!src_argb2101010 || !dst_argb32 || pixel_count == 0U) {
        return 0U;
    }

    kira_tonemap_config_t local_cfg;
    if (!cfg) {
        kira_tonemap_config_default(&local_cfg);
        cfg = &local_cfg;
    }

    for (size_t i = 0; i < pixel_count; ++i) {
        uint32_t p = src_argb2101010[i];
        uint8_t  a2 = (uint8_t)((p >> 30) & 0x3U);
        uint8_t  a8 = (uint8_t)(a2 * 85U); /* 0->0, 1->85, 2->170, 3->255 */
        uint16_t r10 = (uint16_t)((p >> 20) & 0x3FFU);
        uint16_t g10 = (uint16_t)((p >> 10) & 0x3FFU);
        uint16_t b10 = (uint16_t)(p & 0x3FFU);
        dst_argb32[i] = kira_tonemap_hdr10_to_srgb_argb32(r10, g10, b10, a8, cfg);
    }

    return pixel_count;
}
