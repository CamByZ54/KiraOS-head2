/*
 * KiraOS v2.9.0 — FSR-Style Edge-Adaptive Spatial Upscaler & RCAS Kernel
 *
 * Pure C11 implementation. No global mutable state; thread-safe across
 * independent frames.
 */

#include "kira_fsr_upscale.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal Scalar Helpers
 * ========================================================================= */

static inline int kira_fsr_clamp_i(int v, int lo, int hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static inline float kira_fsr_clamp_f(float v, float lo, float hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static inline float kira_fsr_min_f(float a, float b) {
    return (a < b) ? a : b;
}

static inline float kira_fsr_max_f(float a, float b) {
    return (a > b) ? a : b;
}

static inline uint8_t kira_fsr_min_u8(uint8_t a, uint8_t b) {
    return (a < b) ? a : b;
}

static inline uint8_t kira_fsr_max_u8(uint8_t a, uint8_t b) {
    return (a > b) ? a : b;
}

static inline uint8_t kira_fsr_f_to_u8_clamped(float v, uint8_t lo, uint8_t hi, bool *was_clamped) {
    float flo = (float)lo;
    float fhi = (float)hi;
    if (v < flo) {
        if (was_clamped) *was_clamped = true;
        return lo;
    }
    if (v > fhi) {
        if (was_clamped) *was_clamped = true;
        return hi;
    }
    int iv = (int)(v + 0.5f);
    if (iv < (int)lo) {
        if (was_clamped) *was_clamped = true;
        return lo;
    }
    if (iv > (int)hi) {
        if (was_clamped) *was_clamped = true;
        return hi;
    }
    return (uint8_t)iv;
}

/* Fast FSR perceptual luma (0.25*R + 0.50*G + 0.25*B) in [0, 255] */
static inline float kira_fsr_luma_u32(uint32_t px) {
    float r = (float)kira_fsr_argb32_r(px);
    float g = (float)kira_fsr_argb32_g(px);
    float b = (float)kira_fsr_argb32_b(px);
    return 0.25f * r + 0.50f * g + 0.25f * b;
}

/* Catmull-Rom (Keys a = -0.5) 4-tap cubic weights for t in [0, 1] */
static inline void kira_fsr_catmull_rom_weights(float t, float w[4]) {
    float t2 = t * t;
    float t3 = t2 * t;
    w[0] = -0.5f * t + t2 - 0.5f * t3;
    w[1] =  1.0f - 2.5f * t2 + 1.5f * t3;
    w[2] =  0.5f * t + 2.0f * t2 - 1.5f * t3;
    w[3] = -0.5f * t2 + 0.5f * t3;
}

/*
 * Approximate Lanczos2-like directional tap weight for squared distance d2,
 * clamped to [0, clip], matching the FSR EASU polynomial kernel shape.
 */
static inline float kira_fsr_lanczos2_approx(float d2, float lobe, float clip) {
    if (d2 > clip) {
        d2 = clip;
    }
    float w_base = (2.0f / 5.0f) * d2 - 1.0f;
    float w_win  = lobe * d2 - 1.0f;
    w_base = w_base * w_base;
    w_win  = w_win * w_win;
    w_base = (25.0f / 16.0f) * w_base - (25.0f / 16.0f - 1.0f);
    return w_base * w_win;
}

/* Accumulate gradient direction and edge anisotropy from a 5-tap cross */
static inline void kira_fsr_accum_edge(float  weight,
                                       float  l_c,
                                       float  l_n,
                                       float  l_s,
                                       float  l_w,
                                       float  l_e,
                                       float *dir_x,
                                       float *dir_y,
                                       float *len_acc) {
    float dx  = l_e - l_w;
    float dy  = l_s - l_n;

    float dc_x = kira_fsr_max_f(fabsf(l_e - l_c), fabsf(l_c - l_w));
    float dc_y = kira_fsr_max_f(fabsf(l_s - l_c), fabsf(l_c - l_n));

    float len_x = (dc_x > 1e-4f) ? kira_fsr_clamp_f(fabsf(dx) / dc_x, 0.0f, 1.0f) : 0.0f;
    float len_y = (dc_y > 1e-4f) ? kira_fsr_clamp_f(fabsf(dy) / dc_y, 0.0f, 1.0f) : 0.0f;

    len_x *= len_x;
    len_y *= len_y;

    *dir_x   += dx * weight;
    *dir_y   += dy * weight;
    *len_acc += (len_x + len_y) * 0.5f * weight;
}

/* =========================================================================
 * Preset & Render-Resolution API
 * ========================================================================= */

float kira_fsr_preset_scale(kira_fsr_preset_t preset) {
    switch (preset) {
        case KIRA_FSR_PRESET_ULTRA_QUALITY: return KIRA_FSR_SCALE_ULTRA_QUALITY;
        case KIRA_FSR_PRESET_QUALITY:       return KIRA_FSR_SCALE_QUALITY;
        case KIRA_FSR_PRESET_BALANCED:      return KIRA_FSR_SCALE_BALANCED;
        case KIRA_FSR_PRESET_PERFORMANCE:   return KIRA_FSR_SCALE_PERFORMANCE;
        default:                            return 0.0f;
    }
}

const char *kira_fsr_preset_name(kira_fsr_preset_t preset) {
    switch (preset) {
        case KIRA_FSR_PRESET_ULTRA_QUALITY: return "ULTRA_QUALITY";
        case KIRA_FSR_PRESET_QUALITY:       return "QUALITY";
        case KIRA_FSR_PRESET_BALANCED:      return "BALANCED";
        case KIRA_FSR_PRESET_PERFORMANCE:   return "PERFORMANCE";
        default:                            return "UNKNOWN";
    }
}

static uint32_t kira_fsr_align_even_dim(uint32_t display_dim, double scale) {
    double raw = (double)display_dim / scale;
    long pairs = lround(raw * 0.5);
    if (pairs < 1L) {
        pairs = 1L;
    }
    uint32_t even_dim = (uint32_t)(pairs * 2L);
    uint32_t max_even = display_dim & ~1U;
    if (max_even < 2U) {
        max_even = 2U;
    }
    if (even_dim > max_even) {
        even_dim = max_even;
    }
    return even_dim;
}

kira_fsr_status_t kira_fsr_calc_render_res(uint32_t          display_w,
                                           uint32_t          display_h,
                                           kira_fsr_preset_t preset,
                                           uint32_t         *out_render_w,
                                           uint32_t         *out_render_h) {
    if (!out_render_w || !out_render_h) {
        return KIRA_FSR_ERR_INVALID_ARG;
    }
    if (display_w < 2U || display_h < 2U ||
        display_w > KIRA_FSR_MAX_DIM || display_h > KIRA_FSR_MAX_DIM) {
        return KIRA_FSR_ERR_RANGE;
    }

    float scale = kira_fsr_preset_scale(preset);
    if (scale <= 0.0f) {
        return KIRA_FSR_ERR_INVALID_ARG;
    }

    *out_render_w = kira_fsr_align_even_dim(display_w, (double)scale);
    *out_render_h = kira_fsr_align_even_dim(display_h, (double)scale);
    return KIRA_FSR_OK;
}

/* =========================================================================
 * Edge-Adaptive Spatial Upscaler (Catmull-Rom + Directional EASU + 2x2 Clamp)
 * ========================================================================= */

kira_fsr_status_t kira_fsr_upscale_argb32_ex(const uint32_t   *src,
                                             uint32_t          src_w,
                                             uint32_t          src_h,
                                             uint32_t          src_stride,
                                             uint32_t         *dst,
                                             uint32_t          dst_w,
                                             uint32_t          dst_h,
                                             uint32_t          dst_stride,
                                             kira_fsr_stats_t *out_stats) {
    if (!src || !dst) {
        return KIRA_FSR_ERR_INVALID_ARG;
    }
    if (src_w == 0U || src_h == 0U || dst_w == 0U || dst_h == 0U ||
        src_w > KIRA_FSR_MAX_DIM || src_h > KIRA_FSR_MAX_DIM ||
        dst_w > KIRA_FSR_MAX_DIM || dst_h > KIRA_FSR_MAX_DIM) {
        return KIRA_FSR_ERR_RANGE;
    }

    if (src_stride == 0U) src_stride = src_w;
    if (dst_stride == 0U) dst_stride = dst_w;
    if (src_stride < src_w || dst_stride < dst_w) {
        return KIRA_FSR_ERR_RANGE;
    }

    /* Check for aliasing */
    if (src == dst) {
        return KIRA_FSR_ERR_INVALID_ARG;
    }

    uint64_t total_px   = (uint64_t)dst_w * (uint64_t)dst_h;
    uint64_t clamped_px = 0ULL;

    /* Fast path: exact 1:1 identity copy */
    if (src_w == dst_w && src_h == dst_h) {
        for (uint32_t y = 0U; y < dst_h; ++y) {
            memcpy(dst + (size_t)y * dst_stride,
                   src + (size_t)y * src_stride,
                   (size_t)dst_w * sizeof(uint32_t));
        }
        if (out_stats) {
            out_stats->src_w            = src_w;
            out_stats->src_h            = src_h;
            out_stats->dst_w            = dst_w;
            out_stats->dst_h            = dst_h;
            out_stats->pixels_processed = total_px;
            out_stats->pixels_clamped   = 0ULL;
            out_stats->sharpness        = 0.0f;
        }
        return KIRA_FSR_OK;
    }

    const float scale_x = (float)src_w / (float)dst_w;
    const float scale_y = (float)src_h / (float)dst_h;
    const int   max_sx  = (int)src_w - 1;
    const int   max_sy  = (int)src_h - 1;

    for (uint32_t dy = 0U; dy < dst_h; ++dy) {
        float sy = ((float)dy + 0.5f) * scale_y - 0.5f;
        int   iy = (int)floorf(sy);
        float fy = sy - (float)iy;

        float wy[4];
        kira_fsr_catmull_rom_weights(fy, wy);

        int sy_idx[4];
        sy_idx[0] = kira_fsr_clamp_i(iy - 1, 0, max_sy);
        sy_idx[1] = kira_fsr_clamp_i(iy,     0, max_sy);
        sy_idx[2] = kira_fsr_clamp_i(iy + 1, 0, max_sy);
        sy_idx[3] = kira_fsr_clamp_i(iy + 2, 0, max_sy);

        const uint32_t *row0 = src + (size_t)sy_idx[0] * src_stride;
        const uint32_t *row1 = src + (size_t)sy_idx[1] * src_stride;
        const uint32_t *row2 = src + (size_t)sy_idx[2] * src_stride;
        const uint32_t *row3 = src + (size_t)sy_idx[3] * src_stride;
        uint32_t       *drow = dst + (size_t)dy * dst_stride;

        for (uint32_t dx = 0U; dx < dst_w; ++dx) {
            float sx = ((float)dx + 0.5f) * scale_x - 0.5f;
            int   ix = (int)floorf(sx);
            float fx = sx - (float)ix;

            float wx[4];
            kira_fsr_catmull_rom_weights(fx, wx);

            int sx_idx[4];
            sx_idx[0] = kira_fsr_clamp_i(ix - 1, 0, max_sx);
            sx_idx[1] = kira_fsr_clamp_i(ix,     0, max_sx);
            sx_idx[2] = kira_fsr_clamp_i(ix + 1, 0, max_sx);
            sx_idx[3] = kira_fsr_clamp_i(ix + 2, 0, max_sx);

            /* Gather 4x4 neighborhood */
            uint32_t p[4][4];
            p[0][0] = row0[sx_idx[0]]; p[0][1] = row0[sx_idx[1]]; p[0][2] = row0[sx_idx[2]]; p[0][3] = row0[sx_idx[3]];
            p[1][0] = row1[sx_idx[0]]; p[1][1] = row1[sx_idx[1]]; p[1][2] = row1[sx_idx[2]]; p[1][3] = row1[sx_idx[3]];
            p[2][0] = row2[sx_idx[0]]; p[2][1] = row2[sx_idx[1]]; p[2][2] = row2[sx_idx[2]]; p[2][3] = row2[sx_idx[3]];
            p[3][0] = row3[sx_idx[0]]; p[3][1] = row3[sx_idx[1]]; p[3][2] = row3[sx_idx[2]]; p[3][3] = row3[sx_idx[3]];

            /* Local 2x2 neighborhood bounds for strict anti-ringing clamping */
            uint32_t n00 = p[1][1];
            uint32_t n01 = p[1][2];
            uint32_t n10 = p[2][1];
            uint32_t n11 = p[2][2];

            uint8_t min_a = kira_fsr_min_u8(kira_fsr_min_u8(kira_fsr_argb32_a(n00), kira_fsr_argb32_a(n01)),
                                            kira_fsr_min_u8(kira_fsr_argb32_a(n10), kira_fsr_argb32_a(n11)));
            uint8_t max_a = kira_fsr_max_u8(kira_fsr_max_u8(kira_fsr_argb32_a(n00), kira_fsr_argb32_a(n01)),
                                            kira_fsr_max_u8(kira_fsr_argb32_a(n10), kira_fsr_argb32_a(n11)));
            uint8_t min_r = kira_fsr_min_u8(kira_fsr_min_u8(kira_fsr_argb32_r(n00), kira_fsr_argb32_r(n01)),
                                            kira_fsr_min_u8(kira_fsr_argb32_r(n10), kira_fsr_argb32_r(n11)));
            uint8_t max_r = kira_fsr_max_u8(kira_fsr_max_u8(kira_fsr_argb32_r(n00), kira_fsr_argb32_r(n01)),
                                            kira_fsr_max_u8(kira_fsr_argb32_r(n10), kira_fsr_argb32_r(n11)));
            uint8_t min_g = kira_fsr_min_u8(kira_fsr_min_u8(kira_fsr_argb32_g(n00), kira_fsr_argb32_g(n01)),
                                            kira_fsr_min_u8(kira_fsr_argb32_g(n10), kira_fsr_argb32_g(n11)));
            uint8_t max_g = kira_fsr_max_u8(kira_fsr_max_u8(kira_fsr_argb32_g(n00), kira_fsr_argb32_g(n01)),
                                            kira_fsr_max_u8(kira_fsr_argb32_g(n10), kira_fsr_argb32_g(n11)));
            uint8_t min_b = kira_fsr_min_u8(kira_fsr_min_u8(kira_fsr_argb32_b(n00), kira_fsr_argb32_b(n01)),
                                            kira_fsr_min_u8(kira_fsr_argb32_b(n10), kira_fsr_argb32_b(n11)));
            uint8_t max_b = kira_fsr_max_u8(kira_fsr_max_u8(kira_fsr_argb32_b(n00), kira_fsr_argb32_b(n01)),
                                            kira_fsr_max_u8(kira_fsr_argb32_b(n10), kira_fsr_argb32_b(n11)));

            /* Fast path: constant 2x2 neighborhood (zero ringing possible) */
            if (min_a == max_a && min_r == max_r && min_g == max_g && min_b == max_b) {
                drow[dx] = n00;
                continue;
            }

            /* 1) Separable Catmull-Rom 4x4 bicubic estimate */
            float cr_a = 0.0f, cr_r = 0.0f, cr_g = 0.0f, cr_b = 0.0f;
            for (int r = 0; r < 4; ++r) {
                float ra = 0.0f, rr = 0.0f, rg = 0.0f, rb = 0.0f;
                for (int c = 0; c < 4; ++c) {
                    float w = wx[c];
                    uint32_t px = p[r][c];
                    ra += w * (float)kira_fsr_argb32_a(px);
                    rr += w * (float)kira_fsr_argb32_r(px);
                    rg += w * (float)kira_fsr_argb32_g(px);
                    rb += w * (float)kira_fsr_argb32_b(px);
                }
                float wy_r = wy[r];
                cr_a += wy_r * ra;
                cr_r += wy_r * rr;
                cr_g += wy_r * rg;
                cr_b += wy_r * rb;
            }

            /* 2) FSR-style edge-adaptive gradient & anisotropy analysis on 12-tap cross */
            float l[4][4];
            l[0][1] = kira_fsr_luma_u32(p[0][1]);
            l[0][2] = kira_fsr_luma_u32(p[0][2]);
            l[1][0] = kira_fsr_luma_u32(p[1][0]);
            l[1][1] = kira_fsr_luma_u32(p[1][1]);
            l[1][2] = kira_fsr_luma_u32(p[1][2]);
            l[1][3] = kira_fsr_luma_u32(p[1][3]);
            l[2][0] = kira_fsr_luma_u32(p[2][0]);
            l[2][1] = kira_fsr_luma_u32(p[2][1]);
            l[2][2] = kira_fsr_luma_u32(p[2][2]);
            l[2][3] = kira_fsr_luma_u32(p[2][3]);
            l[3][1] = kira_fsr_luma_u32(p[3][1]);
            l[3][2] = kira_fsr_luma_u32(p[3][2]);

            float dir_x = 0.0f, dir_y = 0.0f, len_acc = 0.0f;
            float bil_00 = (1.0f - fx) * (1.0f - fy);
            float bil_01 = fx * (1.0f - fy);
            float bil_10 = (1.0f - fx) * fy;
            float bil_11 = fx * fy;

            kira_fsr_accum_edge(bil_00, l[1][1], l[0][1], l[2][1], l[1][0], l[1][2], &dir_x, &dir_y, &len_acc);
            kira_fsr_accum_edge(bil_01, l[1][2], l[0][2], l[2][2], l[1][1], l[1][3], &dir_x, &dir_y, &len_acc);
            kira_fsr_accum_edge(bil_10, l[2][1], l[1][1], l[3][1], l[2][0], l[2][2], &dir_x, &dir_y, &len_acc);
            kira_fsr_accum_edge(bil_11, l[2][2], l[1][2], l[3][2], l[2][1], l[2][3], &dir_x, &dir_y, &len_acc);

            float out_a = cr_a;
            float out_r = cr_r;
            float out_g = cr_g;
            float out_b = cr_b;

            float dir_sq = dir_x * dir_x + dir_y * dir_y;
            if (dir_sq > 1e-4f && len_acc > 0.05f) {
                float inv_dir = 1.0f / sqrtf(dir_sq);
                /* Edge normal (nx, ny) and tangent (tx, ty) */
                float nx = dir_x * inv_dir;
                float ny = dir_y * inv_dir;
                float tx = -ny;
                float ty =  nx;

                float aniso   = kira_fsr_clamp_f(len_acc * len_acc, 0.0f, 1.0f);
                float stretch = 1.0f / kira_fsr_max_f(fabsf(nx), fabsf(ny));
                float scale_t = 1.0f / (1.0f + (stretch - 1.0f) * aniso);
                float scale_n = 1.0f + 0.5f * aniso;
                float lobe    = 0.5f - 0.29f * aniso;
                float clip    = 1.0f / lobe;

                /* 12-tap FSR directional elliptical Lanczos2 accumulation */
                static const int tap_r[12] = { 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3 };
                static const int tap_c[12] = { 1, 2, 0, 1, 2, 3, 0, 1, 2, 3, 1, 2 };

                float ea_r = 0.0f, ea_g = 0.0f, ea_b = 0.0f, w_sum = 0.0f;
                for (int k = 0; k < 12; ++k) {
                    int tr = tap_r[k];
                    int tc = tap_c[k];
                    float ox = (float)(tc - 1) - fx;
                    float oy = (float)(tr - 1) - fy;

                    float proj_t = (ox * tx + oy * ty) * scale_t;
                    float proj_n = (ox * nx + oy * ny) * scale_n;
                    float d2     = proj_t * proj_t + proj_n * proj_n;
                    float wt     = kira_fsr_lanczos2_approx(d2, lobe, clip);

                    uint32_t px = p[tr][tc];
                    ea_r  += wt * (float)kira_fsr_argb32_r(px);
                    ea_g  += wt * (float)kira_fsr_argb32_g(px);
                    ea_b  += wt * (float)kira_fsr_argb32_b(px);
                    w_sum += wt;
                }

                if (fabsf(w_sum) > 1e-5f) {
                    float inv_w = 1.0f / w_sum;
                    ea_r *= inv_w;
                    ea_g *= inv_w;
                    ea_b *= inv_w;

                    /* Blend edge-adaptive directional result with Catmull-Rom */
                    float blend = aniso;
                    out_r = cr_r + blend * (ea_r - cr_r);
                    out_g = cr_g + blend * (ea_g - cr_g);
                    out_b = cr_b + blend * (ea_b - cr_b);
                }
            }

            /* 3) Strict local 2x2 [min, max] anti-ringing clamp */
            bool was_clamped = false;
            uint8_t fa = kira_fsr_f_to_u8_clamped(out_a, min_a, max_a, &was_clamped);
            uint8_t fr = kira_fsr_f_to_u8_clamped(out_r, min_r, max_r, &was_clamped);
            uint8_t fg = kira_fsr_f_to_u8_clamped(out_g, min_g, max_g, &was_clamped);
            uint8_t fb = kira_fsr_f_to_u8_clamped(out_b, min_b, max_b, &was_clamped);

            if (was_clamped) {
                clamped_px++;
            }
            drow[dx] = KIRA_FSR_ARGB32(fa, fr, fg, fb);
        }
    }

    if (out_stats) {
        out_stats->src_w            = src_w;
        out_stats->src_h            = src_h;
        out_stats->dst_w            = dst_w;
        out_stats->dst_h            = dst_h;
        out_stats->pixels_processed = total_px;
        out_stats->pixels_clamped   = clamped_px;
        out_stats->sharpness        = 0.0f;
    }

    return KIRA_FSR_OK;
}

kira_fsr_status_t kira_fsr_upscale_argb32(const uint32_t *src,
                                          uint32_t        src_w,
                                          uint32_t        src_h,
                                          uint32_t       *dst,
                                          uint32_t        dst_w,
                                          uint32_t        dst_h) {
    return kira_fsr_upscale_argb32_ex(src, src_w, src_h, src_w,
                                      dst, dst_w, dst_h, dst_w,
                                      NULL);
}

/* =========================================================================
 * RCAS (Robust Contrast-Adaptive Sharpening) 5-Tap Cross Filter
 * ========================================================================= */

static inline uint32_t kira_fsr_rcas_pixel(uint32_t px_n,
                                           uint32_t px_w,
                                           uint32_t px_c,
                                           uint32_t px_e,
                                           uint32_t px_s,
                                           float    sharpness) {
    const float inv255 = 1.0f / 255.0f;

    float bR = (float)kira_fsr_argb32_r(px_n) * inv255;
    float bG = (float)kira_fsr_argb32_g(px_n) * inv255;
    float bB = (float)kira_fsr_argb32_b(px_n) * inv255;

    float dR = (float)kira_fsr_argb32_r(px_w) * inv255;
    float dG = (float)kira_fsr_argb32_g(px_w) * inv255;
    float dB = (float)kira_fsr_argb32_b(px_w) * inv255;

    float eR = (float)kira_fsr_argb32_r(px_c) * inv255;
    float eG = (float)kira_fsr_argb32_g(px_c) * inv255;
    float eB = (float)kira_fsr_argb32_b(px_c) * inv255;

    float fR = (float)kira_fsr_argb32_r(px_e) * inv255;
    float fG = (float)kira_fsr_argb32_g(px_e) * inv255;
    float fB = (float)kira_fsr_argb32_b(px_e) * inv255;

    float hR = (float)kira_fsr_argb32_r(px_s) * inv255;
    float hG = (float)kira_fsr_argb32_g(px_s) * inv255;
    float hB = (float)kira_fsr_argb32_b(px_s) * inv255;

    /* Perceptual luma for noise detection */
    float bL = 0.25f * bR + 0.50f * bG + 0.25f * bB;
    float dL = 0.25f * dR + 0.50f * dG + 0.25f * dB;
    float eL = 0.25f * eR + 0.50f * eG + 0.25f * eB;
    float fL = 0.25f * fR + 0.50f * fG + 0.25f * fB;
    float hL = 0.25f * hR + 0.50f * hG + 0.25f * hB;

    float maxL = kira_fsr_max_f(eL, kira_fsr_max_f(kira_fsr_max_f(bL, dL), kira_fsr_max_f(fL, hL)));
    float minL = kira_fsr_min_f(eL, kira_fsr_min_f(kira_fsr_min_f(bL, dL), kira_fsr_min_f(fL, hL)));
    float rngL = maxL - minL;

    float nz = 1.0f;
    if (rngL > 1e-6f) {
        float dev = fabsf(0.25f * (bL + dL + fL + hL) - eL);
        nz = -0.5f * kira_fsr_clamp_f(dev / rngL, 0.0f, 1.0f) + 1.0f;
    }

    /* Min and max of the 4 cardinal neighbors per channel */
    float mn4R = kira_fsr_min_f(kira_fsr_min_f(bR, dR), kira_fsr_min_f(fR, hR));
    float mn4G = kira_fsr_min_f(kira_fsr_min_f(bG, dG), kira_fsr_min_f(fG, hG));
    float mn4B = kira_fsr_min_f(kira_fsr_min_f(bB, dB), kira_fsr_min_f(fB, hB));

    float mx4R = kira_fsr_max_f(kira_fsr_max_f(bR, dR), kira_fsr_max_f(fR, hR));
    float mx4G = kira_fsr_max_f(kira_fsr_max_f(bG, dG), kira_fsr_max_f(fG, hG));
    float mx4B = kira_fsr_max_f(kira_fsr_max_f(bB, dB), kira_fsr_max_f(fB, hB));

    /* Self-limiting negative lobe per channel to prevent clipping below 0 or above 1 */
    float hitMinR = (mx4R > 1e-6f) ? (-kira_fsr_min_f(mn4R, eR) / (4.0f * mx4R)) : 0.0f;
    float hitMinG = (mx4G > 1e-6f) ? (-kira_fsr_min_f(mn4G, eG) / (4.0f * mx4G)) : 0.0f;
    float hitMinB = (mx4B > 1e-6f) ? (-kira_fsr_min_f(mn4B, eB) / (4.0f * mx4B)) : 0.0f;

    float denMaxR = 4.0f * mn4R - 4.0f;
    float denMaxG = 4.0f * mn4G - 4.0f;
    float denMaxB = 4.0f * mn4B - 4.0f;

    float hitMaxR = (denMaxR < -1e-6f) ? ((1.0f - kira_fsr_max_f(mx4R, eR)) / denMaxR) : 0.0f;
    float hitMaxG = (denMaxG < -1e-6f) ? ((1.0f - kira_fsr_max_f(mx4G, eG)) / denMaxG) : 0.0f;
    float hitMaxB = (denMaxB < -1e-6f) ? ((1.0f - kira_fsr_max_f(mx4B, eB)) / denMaxB) : 0.0f;

    float lobeR = kira_fsr_max_f(hitMinR, hitMaxR);
    float lobeG = kira_fsr_max_f(hitMinG, hitMaxG);
    float lobeB = kira_fsr_max_f(hitMinB, hitMaxB);

    float lobe = kira_fsr_clamp_f(kira_fsr_max_f(lobeR, kira_fsr_max_f(lobeG, lobeB)),
                                  -KIRA_FSR_RCAS_LIMIT, 0.0f);

    float w    = lobe * sharpness * nz;
    float rcp  = 1.0f / (4.0f * w + 1.0f);

    float outR = kira_fsr_clamp_f((w * (bR + dR + fR + hR) + eR) * rcp, 0.0f, 1.0f);
    float outG = kira_fsr_clamp_f((w * (bG + dG + fG + hG) + eG) * rcp, 0.0f, 1.0f);
    float outB = kira_fsr_clamp_f((w * (bB + dB + fB + hB) + eB) * rcp, 0.0f, 1.0f);

    uint8_t a  = kira_fsr_argb32_a(px_c);
    uint8_t r8 = (uint8_t)(outR * 255.0f + 0.5f);
    uint8_t g8 = (uint8_t)(outG * 255.0f + 0.5f);
    uint8_t b8 = (uint8_t)(outB * 255.0f + 0.5f);

    return KIRA_FSR_ARGB32(a, r8, g8, b8);
}

kira_fsr_status_t kira_fsr_rcas_argb32(const uint32_t *src,
                                       uint32_t       *dst,
                                       uint32_t        w,
                                       uint32_t        h,
                                       float           sharpness) {
    if (!src || !dst) {
        return KIRA_FSR_ERR_INVALID_ARG;
    }
    if (w == 0U || h == 0U || w > KIRA_FSR_MAX_DIM || h > KIRA_FSR_MAX_DIM) {
        return KIRA_FSR_ERR_RANGE;
    }
    if (isnan(sharpness) || sharpness < 0.0f || sharpness > 1.0f) {
        return KIRA_FSR_ERR_RANGE;
    }

    /* Exact identity pass-through when sharpness == 0.0f */
    if (sharpness == 0.0f) {
        if (src != dst) {
            memcpy(dst, src, (size_t)w * (size_t)h * sizeof(uint32_t));
        }
        return KIRA_FSR_OK;
    }

    /* In-place path uses a 2-scanline rolling buffer to preserve unmodified neighbors */
    if (src == dst) {
        uint32_t *prev_row = (uint32_t *)malloc((size_t)w * sizeof(uint32_t));
        uint32_t *curr_row = (uint32_t *)malloc((size_t)w * sizeof(uint32_t));
        if (!prev_row || !curr_row) {
            free(prev_row);
            free(curr_row);
            return KIRA_FSR_ERR_NOMEM;
        }

        memcpy(prev_row, src, (size_t)w * sizeof(uint32_t));
        for (uint32_t y = 0U; y < h; ++y) {
            const uint32_t *row_n = (y == 0U) ? prev_row : prev_row;
            memcpy(curr_row, src + (size_t)y * w, (size_t)w * sizeof(uint32_t));
            const uint32_t *row_s = (y + 1U < h) ? (src + (size_t)(y + 1U) * w) : curr_row;
            uint32_t       *drow  = dst + (size_t)y * w;

            for (uint32_t x = 0U; x < w; ++x) {
                uint32_t xl = (x > 0U)      ? (x - 1U) : 0U;
                uint32_t xr = (x + 1U < w)  ? (x + 1U) : (w - 1U);
                drow[x] = kira_fsr_rcas_pixel(row_n[x],
                                              curr_row[xl],
                                              curr_row[x],
                                              curr_row[xr],
                                              row_s[x],
                                              sharpness);
            }
            memcpy(prev_row, curr_row, (size_t)w * sizeof(uint32_t));
        }

        free(prev_row);
        free(curr_row);
        return KIRA_FSR_OK;
    }

    /* Out-of-place zero-allocation path */
    for (uint32_t y = 0U; y < h; ++y) {
        uint32_t yn = (y > 0U)     ? (y - 1U) : 0U;
        uint32_t ys = (y + 1U < h) ? (y + 1U) : (h - 1U);

        const uint32_t *row_n = src + (size_t)yn * w;
        const uint32_t *row_c = src + (size_t)y  * w;
        const uint32_t *row_s = src + (size_t)ys * w;
        uint32_t       *drow  = dst + (size_t)y  * w;

        for (uint32_t x = 0U; x < w; ++x) {
            uint32_t xl = (x > 0U)     ? (x - 1U) : 0U;
            uint32_t xr = (x + 1U < w) ? (x + 1U) : (w - 1U);
            drow[x] = kira_fsr_rcas_pixel(row_n[x],
                                          row_c[xl],
                                          row_c[x],
                                          row_c[xr],
                                          row_s[x],
                                          sharpness);
        }
    }

    return KIRA_FSR_OK;
}

/* =========================================================================
 * Combined FSR Pipeline (Upscale + RCAS)
 * ========================================================================= */

kira_fsr_status_t kira_fsr_pipeline_argb32(const uint32_t   *src,
                                           uint32_t          src_w,
                                           uint32_t          src_h,
                                           uint32_t         *dst,
                                           uint32_t          dst_w,
                                           uint32_t          dst_h,
                                           float             sharpness,
                                           kira_fsr_stats_t *out_stats) {
    if (isnan(sharpness) || sharpness < 0.0f || sharpness > 1.0f) {
        return KIRA_FSR_ERR_RANGE;
    }

    kira_fsr_status_t st = kira_fsr_upscale_argb32_ex(src, src_w, src_h, src_w,
                                                      dst, dst_w, dst_h, dst_w,
                                                      out_stats);
    if (st != KIRA_FSR_OK) {
        return st;
    }

    if (sharpness > 0.0f) {
        st = kira_fsr_rcas_argb32(dst, dst, dst_w, dst_h, sharpness);
        if (st != KIRA_FSR_OK) {
            return st;
        }
    }

    if (out_stats) {
        out_stats->sharpness = sharpness;
    }
    return KIRA_FSR_OK;
}
