/*
 * KiraOS v1.0.0 — Display Color Management, Night Light & Tone-Mapping Engine
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 */

#include "kira_color.h"

#include <string.h>

/* =========================================================================
 * Internal Helpers & Planckian Kelvin Table (1900K..6500K, Q12 normalized)
 * ========================================================================= */

typedef struct {
    uint32_t kelvin;
    uint16_t r_q12;
    uint16_t g_q12;
    uint16_t b_q12;
} kira_kelvin_entry_t;

/*
 * Normalized Tanner Helland / CIE Planckian locus approximation for 1900K..6500K.
 * Normalized to D65 (6500K = 4096, 4096, 4096) in Q12 fixed-point.
 * Monotonically non-decreasing in G and B as temperature rises from 1900K to 6500K.
 */
static const kira_kelvin_entry_t KIRA_KELVIN_TABLE[] = {
    { 1900U, 4096U, 2124U,    0U },
    { 2000U, 4096U, 2206U,  228U },
    { 2200U, 4096U, 2359U,  641U },
    { 2400U, 4096U, 2499U,  991U },
    { 2600U, 4096U, 2627U, 1294U },
    { 2800U, 4096U, 2746U, 1562U },
    { 3000U, 4096U, 2856U, 1801U },
    { 3200U, 4096U, 2960U, 2017U },
    { 3400U, 4096U, 3057U, 2214U },
    { 3600U, 4096U, 3149U, 2396U },
    { 3800U, 4096U, 3235U, 2564U },
    { 4000U, 4096U, 3318U, 2721U },
    { 4200U, 4096U, 3396U, 2867U },
    { 4400U, 4096U, 3470U, 3005U },
    { 4600U, 4096U, 3542U, 3134U },
    { 4800U, 4096U, 3610U, 3257U },
    { 5000U, 4096U, 3675U, 3373U },
    { 5200U, 4096U, 3738U, 3484U },
    { 5400U, 4096U, 3799U, 3590U },
    { 5600U, 4096U, 3857U, 3691U },
    { 5800U, 4096U, 3913U, 3787U },
    { 6000U, 4096U, 3968U, 3880U },
    { 6200U, 4096U, 4020U, 3969U },
    { 6500U, 4096U, 4096U, 4096U }
};

#define KIRA_KELVIN_TABLE_LEN \
    (sizeof(KIRA_KELVIN_TABLE) / sizeof(KIRA_KELVIN_TABLE[0]))

static uint8_t clamp_u8_i32(int32_t v)
{
    if (v <= 0) {
        return 0U;
    }
    if (v >= 255) {
        return 255U;
    }
    return (uint8_t)v;
}

static uint32_t clamp_u32(uint32_t v, uint32_t lo, uint32_t hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static int16_t clamp_i16(int16_t v, int16_t lo, int16_t hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static uint16_t lerp_u16(uint16_t a, uint16_t b, uint32_t num, uint32_t den)
{
    if (den == 0U || num == 0U) {
        return a;
    }
    if (num >= den) {
        return b;
    }
    if (b >= a) {
        uint32_t diff = (uint32_t)(b - a);
        return (uint16_t)((uint32_t)a + (diff * num + (den / 2U)) / den);
    } else {
        uint32_t diff = (uint32_t)(a - b);
        return (uint16_t)((uint32_t)a - (diff * num + (den / 2U)) / den);
    }
}

static void sanitize_config(kira_color_config_t *cfg)
{
    cfg->kelvin = clamp_u32(cfg->kelvin, KIRA_COLOR_TEMP_MIN_K, KIRA_COLOR_TEMP_MAX_K);
    cfg->brightness = clamp_i16(cfg->brightness,
                                (int16_t)KIRA_COLOR_BRIGHTNESS_MIN,
                                (int16_t)KIRA_COLOR_BRIGHTNESS_MAX);
    cfg->contrast_q8 = (uint16_t)clamp_u32(cfg->contrast_q8,
                                           KIRA_COLOR_CONTRAST_MIN_Q8,
                                           KIRA_COLOR_CONTRAST_MAX_Q8);
    if (cfg->tonemap_mode > KIRA_TONEMAP_REINHARD_EXTENDED) {
        cfg->tonemap_mode = KIRA_TONEMAP_NONE;
    }
    cfg->exposure_q8 = (uint16_t)clamp_u32(cfg->exposure_q8,
                                           KIRA_COLOR_EXPOSURE_MIN_Q8,
                                           KIRA_COLOR_EXPOSURE_MAX_Q8);
    cfg->white_point_q8 = (uint16_t)clamp_u32(cfg->white_point_q8,
                                              KIRA_COLOR_WHITE_POINT_MIN_Q8,
                                              KIRA_COLOR_WHITE_POINT_MAX_Q8);
}

/* =========================================================================
 * Night Light Kelvin Gains
 * ========================================================================= */

void kira_color_kelvin_to_gains(uint32_t kelvin, kira_color_gains_t *out_gains)
{
    if (!out_gains) {
        return;
    }

    uint32_t k = clamp_u32(kelvin, KIRA_COLOR_TEMP_MIN_K, KIRA_COLOR_TEMP_MAX_K);
    out_gains->kelvin = k;

    if (k <= KIRA_KELVIN_TABLE[0].kelvin) {
        out_gains->r_q12 = KIRA_KELVIN_TABLE[0].r_q12;
        out_gains->g_q12 = KIRA_KELVIN_TABLE[0].g_q12;
        out_gains->b_q12 = KIRA_KELVIN_TABLE[0].b_q12;
        return;
    }

    const size_t last = KIRA_KELVIN_TABLE_LEN - 1U;
    if (k >= KIRA_KELVIN_TABLE[last].kelvin) {
        out_gains->r_q12 = KIRA_KELVIN_TABLE[last].r_q12;
        out_gains->g_q12 = KIRA_KELVIN_TABLE[last].g_q12;
        out_gains->b_q12 = KIRA_KELVIN_TABLE[last].b_q12;
        return;
    }

    for (size_t i = 0; i < last; ++i) {
        const kira_kelvin_entry_t *lo = &KIRA_KELVIN_TABLE[i];
        const kira_kelvin_entry_t *hi = &KIRA_KELVIN_TABLE[i + 1U];
        if (k >= lo->kelvin && k <= hi->kelvin) {
            uint32_t span = hi->kelvin - lo->kelvin;
            uint32_t pos = k - lo->kelvin;
            out_gains->r_q12 = lerp_u16(lo->r_q12, hi->r_q12, pos, span);
            out_gains->g_q12 = lerp_u16(lo->g_q12, hi->g_q12, pos, span);
            out_gains->b_q12 = lerp_u16(lo->b_q12, hi->b_q12, pos, span);
            return;
        }
    }

    out_gains->r_q12 = KIRA_COLOR_GAIN_ONE;
    out_gains->g_q12 = KIRA_COLOR_GAIN_ONE;
    out_gains->b_q12 = KIRA_COLOR_GAIN_ONE;
}

void kira_color_kelvin_blend_gains(uint32_t target_kelvin,
                                   uint16_t strength_q8,
                                   kira_color_gains_t *out_gains)
{
    if (!out_gains) {
        return;
    }

    uint32_t s = clamp_u32(strength_q8, 0U, KIRA_COLOR_Q8_ONE);
    kira_color_gains_t target;
    kira_color_kelvin_to_gains(target_kelvin, &target);

    uint32_t eff_k = KIRA_COLOR_TEMP_MAX_K -
                     (((KIRA_COLOR_TEMP_MAX_K - target.kelvin) * s + 128U) >> 8);
    out_gains->kelvin = eff_k;
    out_gains->r_q12 = lerp_u16(KIRA_COLOR_GAIN_ONE, target.r_q12, s, KIRA_COLOR_Q8_ONE);
    out_gains->g_q12 = lerp_u16(KIRA_COLOR_GAIN_ONE, target.g_q12, s, KIRA_COLOR_Q8_ONE);
    out_gains->b_q12 = lerp_u16(KIRA_COLOR_GAIN_ONE, target.b_q12, s, KIRA_COLOR_Q8_ONE);
}

/* =========================================================================
 * Brightness / Contrast LUT & Integer Reinhard Tone-Mapping
 * ========================================================================= */

void kira_color_build_bc_lut(int16_t brightness,
                             uint16_t contrast_q8,
                             uint8_t out_lut[256])
{
    if (!out_lut) {
        return;
    }

    int32_t br = clamp_i16(brightness,
                           (int16_t)KIRA_COLOR_BRIGHTNESS_MIN,
                           (int16_t)KIRA_COLOR_BRIGHTNESS_MAX);
    int32_t ct = (int32_t)clamp_u32(contrast_q8,
                                    KIRA_COLOR_CONTRAST_MIN_Q8,
                                    KIRA_COLOR_CONTRAST_MAX_Q8);

    for (int32_t i = 0; i < 256; ++i) {
        int32_t centered = (i - 128) * ct;
        /* Round-to-nearest integer division by 256 for both signs */
        int32_t scaled = (centered >= 0) ? ((centered + 128) / 256)
                                         : ((centered - 128) / 256);
        out_lut[i] = clamp_u8_i32(scaled + 128 + br);
    }
}

uint8_t kira_color_reinhard_u8(uint32_t l_q8)
{
    if (l_q8 == 0U) {
        return 0U;
    }
    /* L_out = L / (1 + L) mapped to [0, 255] using 64-bit integer arithmetic */
    uint64_t l = (uint64_t)l_q8;
    uint64_t den = (uint64_t)KIRA_COLOR_Q8_ONE + l;
    uint64_t num = l * 255ULL + (den / 2ULL);
    uint64_t out = num / den;
    return (out > 255ULL) ? 255U : (uint8_t)out;
}

uint8_t kira_color_reinhard_extended_u8(uint32_t l_q8, uint16_t white_point_q8)
{
    if (l_q8 == 0U) {
        return 0U;
    }

    uint64_t w = (uint64_t)clamp_u32(white_point_q8,
                                     KIRA_COLOR_WHITE_POINT_MIN_Q8,
                                     KIRA_COLOR_WHITE_POINT_MAX_Q8);
    uint64_t l = (uint64_t)l_q8;
    if (l >= w) {
        return 255U;
    }

    /*
     * Extended Reinhard:
     *   L_out = L * (1 + L / W^2) / (1 + L)
     * With L = l / 256, W = w / 256:
     *   L_out = [ l * (w^2 + 256 * l) ] / [ w^2 * (256 + l) ]
     */
    uint64_t w2 = w * w;
    uint64_t num = 255ULL * l * (w2 + 256ULL * l);
    uint64_t den = w2 * (256ULL + l);
    uint64_t out = (num + (den / 2ULL)) / den;
    return (out > 255ULL) ? 255U : (uint8_t)out;
}

void kira_color_tonemap_rgb_hdr(uint16_t r_q8,
                                uint16_t g_q8,
                                uint16_t b_q8,
                                kira_tonemap_mode_t mode,
                                uint16_t exposure_q8,
                                uint16_t white_point_q8,
                                uint8_t *out_r,
                                uint8_t *out_g,
                                uint8_t *out_b)
{
    uint32_t exp_q8 = clamp_u32(exposure_q8,
                                KIRA_COLOR_EXPOSURE_MIN_Q8,
                                KIRA_COLOR_EXPOSURE_MAX_Q8);

    /* Apply exposure in Q8 */
    uint32_t er = ((uint32_t)r_q8 * exp_q8 + 128U) >> 8;
    uint32_t eg = ((uint32_t)g_q8 * exp_q8 + 128U) >> 8;
    uint32_t eb = ((uint32_t)b_q8 * exp_q8 + 128U) >> 8;

    uint8_t rr, gg, bb;

    if (mode == KIRA_TONEMAP_NONE) {
        /* Map Q8 [0..256] directly to 8-bit [0..255] with clamp */
        uint32_t mr = (er * 255U + 128U) >> 8;
        uint32_t mg = (eg * 255U + 128U) >> 8;
        uint32_t mb = (eb * 255U + 128U) >> 8;
        rr = (mr > 255U) ? 255U : (uint8_t)mr;
        gg = (mg > 255U) ? 255U : (uint8_t)mg;
        bb = (mb > 255U) ? 255U : (uint8_t)mb;
    } else {
        /* Rec. 709 integer luminance: (54*R + 183*G + 19*B) / 256 */
        uint32_t lum_in = (54U * er + 183U * eg + 19U * eb + 128U) >> 8;
        if (lum_in == 0U) {
            rr = 0U;
            gg = 0U;
            bb = 0U;
        } else {
            uint8_t lum_out = (mode == KIRA_TONEMAP_REINHARD)
                              ? kira_color_reinhard_u8(lum_in)
                              : kira_color_reinhard_extended_u8(lum_in, white_point_q8);
            uint64_t half = (uint64_t)lum_in / 2ULL;
            uint64_t sr = ((uint64_t)er * (uint64_t)lum_out + half) / (uint64_t)lum_in;
            uint64_t sg = ((uint64_t)eg * (uint64_t)lum_out + half) / (uint64_t)lum_in;
            uint64_t sb = ((uint64_t)eb * (uint64_t)lum_out + half) / (uint64_t)lum_in;
            rr = (sr > 255ULL) ? 255U : (uint8_t)sr;
            gg = (sg > 255ULL) ? 255U : (uint8_t)sg;
            bb = (sb > 255ULL) ? 255U : (uint8_t)sb;
        }
    }

    if (out_r) { *out_r = rr; }
    if (out_g) { *out_g = gg; }
    if (out_b) { *out_b = bb; }
}

/* =========================================================================
 * Pipeline Lifecycle & LUT Compilation
 * ========================================================================= */

void kira_color_config_default(kira_color_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    cfg->kelvin              = KIRA_COLOR_TEMP_DEFAULT_K;
    cfg->night_light_enabled = false;
    cfg->brightness          = 0;
    cfg->contrast_q8         = KIRA_COLOR_Q8_ONE;
    cfg->tonemap_mode        = KIRA_TONEMAP_NONE;
    cfg->exposure_q8         = KIRA_COLOR_Q8_ONE;
    cfg->white_point_q8      = 512U; /* 2.0 */
    cfg->preserve_alpha      = true;
}

void kira_color_config_preset(kira_color_config_t *cfg, kira_color_preset_t preset)
{
    if (!cfg) {
        return;
    }
    kira_color_config_default(cfg);

    switch (preset) {
    case KIRA_COLOR_PRESET_STANDARD:
        break;
    case KIRA_COLOR_PRESET_NIGHT_LIGHT:
        cfg->night_light_enabled = true;
        cfg->kelvin              = KIRA_COLOR_TEMP_NIGHT_DEFAULT_K;
        break;
    case KIRA_COLOR_PRESET_DEEP_NIGHT:
        cfg->night_light_enabled = true;
        cfg->kelvin              = 2200U;
        cfg->brightness          = -10;
        break;
    case KIRA_COLOR_PRESET_VIVID:
        cfg->contrast_q8         = 294U; /* ~1.15x */
        cfg->tonemap_mode        = KIRA_TONEMAP_REINHARD_EXTENDED;
        cfg->exposure_q8         = 288U; /* 1.125x */
        cfg->white_point_q8      = 320U; /* 1.25 */
        break;
    case KIRA_COLOR_PRESET_CINEMA:
        cfg->night_light_enabled = true;
        cfg->kelvin              = 5800U;
        cfg->tonemap_mode        = KIRA_TONEMAP_REINHARD_EXTENDED;
        cfg->exposure_q8         = 256U; /* 1.0x */
        cfg->white_point_q8      = 384U; /* 1.5 */
        break;
    case KIRA_COLOR_PRESET_READING:
        cfg->night_light_enabled = true;
        cfg->kelvin              = 4500U;
        cfg->contrast_q8         = 230U; /* ~0.90x */
        cfg->brightness          = -6;
        break;
    default:
        break;
    }
}

void kira_color_init(kira_color_pipeline_t *pipe)
{
    if (!pipe) {
        return;
    }
    memset(pipe, 0, sizeof(*pipe));
    kira_color_config_default(&pipe->config);
    kira_color_rebuild_luts(pipe);
}

void kira_color_init_config(kira_color_pipeline_t *pipe, const kira_color_config_t *cfg)
{
    if (!pipe) {
        return;
    }
    memset(pipe, 0, sizeof(*pipe));
    if (cfg) {
        pipe->config = *cfg;
    } else {
        kira_color_config_default(&pipe->config);
    }
    kira_color_rebuild_luts(pipe);
}

void kira_color_init_preset(kira_color_pipeline_t *pipe, kira_color_preset_t preset)
{
    if (!pipe) {
        return;
    }
    memset(pipe, 0, sizeof(*pipe));
    kira_color_config_preset(&pipe->config, preset);
    kira_color_rebuild_luts(pipe);
}

void kira_color_set_config(kira_color_pipeline_t *pipe, const kira_color_config_t *cfg)
{
    if (!pipe || !cfg) {
        return;
    }
    pipe->config = *cfg;
    kira_color_rebuild_luts(pipe);
}

void kira_color_set_night_light(kira_color_pipeline_t *pipe, bool enabled, uint32_t kelvin)
{
    if (!pipe) {
        return;
    }
    pipe->config.night_light_enabled = enabled;
    pipe->config.kelvin = kelvin;
    kira_color_rebuild_luts(pipe);
}

void kira_color_set_brightness_contrast(kira_color_pipeline_t *pipe,
                                        int16_t brightness,
                                        uint16_t contrast_q8)
{
    if (!pipe) {
        return;
    }
    pipe->config.brightness = brightness;
    pipe->config.contrast_q8 = contrast_q8;
    kira_color_rebuild_luts(pipe);
}

void kira_color_set_tonemap(kira_color_pipeline_t *pipe,
                            kira_tonemap_mode_t mode,
                            uint16_t exposure_q8,
                            uint16_t white_point_q8)
{
    if (!pipe) {
        return;
    }
    pipe->config.tonemap_mode = mode;
    pipe->config.exposure_q8 = exposure_q8;
    pipe->config.white_point_q8 = white_point_q8;
    kira_color_rebuild_luts(pipe);
}

static uint8_t apply_gain_q12(uint8_t value, uint16_t gain_q12)
{
    uint32_t scaled = ((uint32_t)value * (uint32_t)gain_q12 + 2048U) >> 12;
    return (scaled > 255U) ? 255U : (uint8_t)scaled;
}

void kira_color_rebuild_luts(kira_color_pipeline_t *pipe)
{
    if (!pipe) {
        return;
    }

    sanitize_config(&pipe->config);

    if (pipe->config.night_light_enabled) {
        kira_color_kelvin_to_gains(pipe->config.kelvin, &pipe->gains);
    } else {
        pipe->gains.kelvin = KIRA_COLOR_TEMP_DEFAULT_K;
        pipe->gains.r_q12  = KIRA_COLOR_GAIN_ONE;
        pipe->gains.g_q12  = KIRA_COLOR_GAIN_ONE;
        pipe->gains.b_q12  = KIRA_COLOR_GAIN_ONE;
    }

    uint8_t bc_lut[256];
    kira_color_build_bc_lut(pipe->config.brightness, pipe->config.contrast_q8, bc_lut);

    bool identity = pipe->config.preserve_alpha;

    for (uint32_t i = 0; i < 256U; ++i) {
        uint8_t v = bc_lut[i];

        /* Optional tone-mapping stage */
        if (pipe->config.tonemap_mode != KIRA_TONEMAP_NONE) {
            /* Map 8-bit [0..255] to Q8 [0..256] and apply exposure */
            uint32_t v_q8 = ((uint32_t)v * KIRA_COLOR_Q8_ONE + 127U) / 255U;
            uint32_t l_q8 = (v_q8 * (uint32_t)pipe->config.exposure_q8 + 128U) >> 8;

            if (pipe->config.tonemap_mode == KIRA_TONEMAP_REINHARD) {
                v = kira_color_reinhard_u8(l_q8);
            } else {
                v = kira_color_reinhard_extended_u8(l_q8, pipe->config.white_point_q8);
            }
        }

        uint8_t r = apply_gain_q12(v, pipe->gains.r_q12);
        uint8_t g = apply_gain_q12(v, pipe->gains.g_q12);
        uint8_t b = apply_gain_q12(v, pipe->gains.b_q12);

        pipe->lut_r[i] = r;
        pipe->lut_g[i] = g;
        pipe->lut_b[i] = b;

        if (r != (uint8_t)i || g != (uint8_t)i || b != (uint8_t)i) {
            identity = false;
        }
    }

    pipe->is_identity = identity;
    pipe->generation++;
}

/* =========================================================================
 * Fast ARGB32 Pixel, Scanline & Dirty-Rect Transforms
 * ========================================================================= */

uint32_t kira_color_apply_pixel(const kira_color_pipeline_t *pipe, uint32_t argb)
{
    if (!pipe || pipe->is_identity) {
        return argb;
    }

    uint32_t a = pipe->config.preserve_alpha ? (argb & 0xFF000000U) : 0xFF000000U;
    uint32_t r = pipe->lut_r[(argb >> 16) & 0xFFU];
    uint32_t g = pipe->lut_g[(argb >> 8)  & 0xFFU];
    uint32_t b = pipe->lut_b[argb & 0xFFU];

    return a | (r << 16) | (g << 8) | b;
}

void kira_color_apply_scanline(const kira_color_pipeline_t *pipe,
                               uint32_t *pixels,
                               size_t count)
{
    if (!pipe || !pixels || count == 0U || pipe->is_identity) {
        return;
    }

    const uint8_t *lr = pipe->lut_r;
    const uint8_t *lg = pipe->lut_g;
    const uint8_t *lb = pipe->lut_b;

    if (pipe->config.preserve_alpha) {
        size_t i = 0;
        /* 4x unrolled inner loop for high-throughput framebuffer scanlines */
        for (; i + 4U <= count; i += 4U) {
            uint32_t p0 = pixels[i];
            uint32_t p1 = pixels[i + 1U];
            uint32_t p2 = pixels[i + 2U];
            uint32_t p3 = pixels[i + 3U];

            pixels[i] = (p0 & 0xFF000000U) |
                        ((uint32_t)lr[(p0 >> 16) & 0xFFU] << 16) |
                        ((uint32_t)lg[(p0 >> 8)  & 0xFFU] << 8)  |
                        (uint32_t)lb[p0 & 0xFFU];
            pixels[i + 1U] = (p1 & 0xFF000000U) |
                             ((uint32_t)lr[(p1 >> 16) & 0xFFU] << 16) |
                             ((uint32_t)lg[(p1 >> 8)  & 0xFFU] << 8)  |
                             (uint32_t)lb[p1 & 0xFFU];
            pixels[i + 2U] = (p2 & 0xFF000000U) |
                             ((uint32_t)lr[(p2 >> 16) & 0xFFU] << 16) |
                             ((uint32_t)lg[(p2 >> 8)  & 0xFFU] << 8)  |
                             (uint32_t)lb[p2 & 0xFFU];
            pixels[i + 3U] = (p3 & 0xFF000000U) |
                             ((uint32_t)lr[(p3 >> 16) & 0xFFU] << 16) |
                             ((uint32_t)lg[(p3 >> 8)  & 0xFFU] << 8)  |
                             (uint32_t)lb[p3 & 0xFFU];
        }
        for (; i < count; ++i) {
            uint32_t p = pixels[i];
            pixels[i] = (p & 0xFF000000U) |
                        ((uint32_t)lr[(p >> 16) & 0xFFU] << 16) |
                        ((uint32_t)lg[(p >> 8)  & 0xFFU] << 8)  |
                        (uint32_t)lb[p & 0xFFU];
        }
    } else {
        for (size_t i = 0; i < count; ++i) {
            uint32_t p = pixels[i];
            pixels[i] = 0xFF000000U |
                        ((uint32_t)lr[(p >> 16) & 0xFFU] << 16) |
                        ((uint32_t)lg[(p >> 8)  & 0xFFU] << 8)  |
                        (uint32_t)lb[p & 0xFFU];
        }
    }
}

void kira_color_apply_scanline_copy(const kira_color_pipeline_t *pipe,
                                    const uint32_t *src,
                                    uint32_t *dst,
                                    size_t count)
{
    if (!pipe || !src || !dst || count == 0U) {
        return;
    }

    if (src == dst) {
        kira_color_apply_scanline(pipe, dst, count);
        return;
    }

    if (pipe->is_identity) {
        memcpy(dst, src, count * sizeof(uint32_t));
        return;
    }

    const uint8_t *lr = pipe->lut_r;
    const uint8_t *lg = pipe->lut_g;
    const uint8_t *lb = pipe->lut_b;

    if (pipe->config.preserve_alpha) {
        for (size_t i = 0; i < count; ++i) {
            uint32_t p = src[i];
            dst[i] = (p & 0xFF000000U) |
                     ((uint32_t)lr[(p >> 16) & 0xFFU] << 16) |
                     ((uint32_t)lg[(p >> 8)  & 0xFFU] << 8)  |
                     (uint32_t)lb[p & 0xFFU];
        }
    } else {
        for (size_t i = 0; i < count; ++i) {
            uint32_t p = src[i];
            dst[i] = 0xFF000000U |
                     ((uint32_t)lr[(p >> 16) & 0xFFU] << 16) |
                     ((uint32_t)lg[(p >> 8)  & 0xFFU] << 8)  |
                     (uint32_t)lb[p & 0xFFU];
        }
    }
}

void kira_color_apply_rect(const kira_color_pipeline_t *pipe,
                           uint32_t *framebuffer,
                           uint32_t stride_px,
                           uint32_t x,
                           uint32_t y,
                           uint32_t width,
                           uint32_t height)
{
    if (!pipe || !framebuffer || width == 0U || height == 0U ||
        stride_px == 0U || pipe->is_identity) {
        return;
    }

    for (uint32_t row = 0; row < height; ++row) {
        uint32_t *line = framebuffer + (size_t)(y + row) * (size_t)stride_px + (size_t)x;
        kira_color_apply_scanline(pipe, line, (size_t)width);
    }
}
