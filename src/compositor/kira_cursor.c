/*
 * KiraOS v2.0.0 — ARGB32 Vector Cursor & Pointer Theme Renderer
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 */

#include "kira_cursor.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Self-contained scalar math helpers (zero -lm dependency)
 * ------------------------------------------------------------------------- */

#define KC_PI      3.14159265358979323846f
#define KC_HALF_PI 1.57079632679489661923f
#define KC_TWO_PI  6.28318530717958647692f

static inline float kc_fabsf(float x)
{
    return (x < 0.0f) ? -x : x;
}

static inline float kc_minf(float a, float b)
{
    return (a < b) ? a : b;
}

static inline float kc_maxf(float a, float b)
{
    return (a > b) ? a : b;
}

static inline float kc_clampf(float x, float lo, float hi)
{
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static float kc_sqrtf(float x)
{
    if (x <= 0.0f) {
        return 0.0f;
    }
    float g = x;
    if (g > 1.0f) {
        float tmp = g;
        g = 1.0f;
        while (tmp > 4.0f) {
            tmp *= 0.25f;
            g *= 2.0f;
        }
        g *= 0.5f * (tmp + 1.0f);
    } else if (g < 0.25f) {
        float tmp = g;
        g = 1.0f;
        while (tmp < 0.25f) {
            tmp *= 4.0f;
            g *= 0.5f;
        }
        g *= 0.5f * (tmp + 1.0f);
    }
    for (int i = 0; i < 6; i++) {
        g = 0.5f * (g + x / g);
    }
    return g;
}

/* Minimax polynomial for atan(z) on z in [0, 1], max error < 1e-4 rad */
static float kc_atan_01(float z)
{
    float z2 = z * z;
    return z * (0.9998660f +
                z2 * (-0.3302995f +
                      z2 * (0.1801410f +
                            z2 * (-0.0851330f + z2 * 0.0208351f))));
}

/* Returns normalized angle in [0.0, 1.0) corresponding to [0, 2*pi) */
static float kc_atan2_unit(float y, float x)
{
    float ax = kc_fabsf(x);
    float ay = kc_fabsf(y);
    if (ax == 0.0f && ay == 0.0f) {
        return 0.0f;
    }

    float a;
    if (ax >= ay) {
        a = kc_atan_01(ay / ax);
    } else {
        a = KC_HALF_PI - kc_atan_01(ax / ay);
    }

    if (x < 0.0f) {
        a = KC_PI - a;
    }
    if (y < 0.0f) {
        a = -a;
    }

    float u = a / KC_TWO_PI;
    if (u < 0.0f) {
        u += 1.0f;
    }
    if (u >= 1.0f) {
        u -= 1.0f;
    }
    return u;
}

static inline float kc_smoothstep(float edge0, float edge1, float x)
{
    if (edge1 <= edge0) {
        return (x >= edge1) ? 1.0f : 0.0f;
    }
    float t = kc_clampf((x - edge0) / (edge1 - edge0), 0.0f, 1.0f);
    return t * t * (3.0f - 2.0f * t);
}

/* -------------------------------------------------------------------------
 * ARGB32 Color & Porter-Duff Blending Helpers
 * ------------------------------------------------------------------------- */

uint32_t kira_cursor_blend_over(uint32_t dst, uint32_t src)
{
    uint32_t sa = (src >> 24) & 0xFFU;
    if (sa == 0U) {
        return dst;
    }
    if (sa == 255U) {
        return src;
    }

    uint32_t da = (dst >> 24) & 0xFFU;
    if (da == 0U) {
        return src;
    }

    uint32_t inv_sa = 255U - sa;
    uint32_t da_eff = (da * inv_sa + 127U) / 255U;
    uint32_t out_a = sa + da_eff;
    if (out_a == 0U) {
        return 0U;
    }
    if (out_a > 255U) {
        out_a = 255U;
    }

    uint32_t sr = (src >> 16) & 0xFFU;
    uint32_t sg = (src >> 8) & 0xFFU;
    uint32_t sb = src & 0xFFU;

    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >> 8) & 0xFFU;
    uint32_t db = dst & 0xFFU;

    uint32_t half_a = out_a / 2U;
    uint32_t out_r = (sr * sa + dr * da_eff + half_a) / out_a;
    uint32_t out_g = (sg * sa + dg * da_eff + half_a) / out_a;
    uint32_t out_b = (sb * sa + db * da_eff + half_a) / out_a;

    if (out_r > 255U) { out_r = 255U; }
    if (out_g > 255U) { out_g = 255U; }
    if (out_b > 255U) { out_b = 255U; }

    return KIRA_CURSOR_ARGB(out_a, out_r, out_g, out_b);
}

static inline uint32_t kc_scale_alpha(uint32_t argb, float coverage)
{
    if (coverage <= 0.0f) {
        return 0U;
    }
    uint32_t a = (argb >> 24) & 0xFFU;
    if (a == 0U) {
        return 0U;
    }
    float scaled = (float)a * kc_clampf(coverage, 0.0f, 1.0f) + 0.5f;
    uint32_t out_a = (scaled >= 255.0f) ? 255U : (uint32_t)scaled;
    return (out_a << 24) | (argb & 0x00FFFFFFU);
}

static inline uint32_t kc_lerp_argb(uint32_t c0, uint32_t c1, float t)
{
    float tc = kc_clampf(t, 0.0f, 1.0f);
    uint32_t w1 = (uint32_t)(tc * 255.0f + 0.5f);
    uint32_t w0 = 255U - w1;

    uint32_t a = (((c0 >> 24) & 0xFFU) * w0 + ((c1 >> 24) & 0xFFU) * w1 + 127U) / 255U;
    uint32_t r = (((c0 >> 16) & 0xFFU) * w0 + ((c1 >> 16) & 0xFFU) * w1 + 127U) / 255U;
    uint32_t g = (((c0 >> 8)  & 0xFFU) * w0 + ((c1 >> 8)  & 0xFFU) * w1 + 127U) / 255U;
    uint32_t b = ((c0 & 0xFFU) * w0 + (c1 & 0xFFU) * w1 + 127U) / 255U;
    return KIRA_CURSOR_ARGB(a, r, g, b);
}

/* -------------------------------------------------------------------------
 * 2D Signed Distance Field (SDF) Primitives
 * ------------------------------------------------------------------------- */

static float kc_sdf_box(float px, float py, float cx, float cy, float hx, float hy)
{
    float dx = kc_fabsf(px - cx) - hx;
    float dy = kc_fabsf(py - cy) - hy;
    float ox = kc_maxf(dx, 0.0f);
    float oy = kc_maxf(dy, 0.0f);
    float outside = kc_sqrtf(ox * ox + oy * oy);
    float inside = kc_minf(kc_maxf(dx, dy), 0.0f);
    return outside + inside;
}

static float kc_sdf_circle(float px, float py, float cx, float cy, float r)
{
    float dx = px - cx;
    float dy = py - cy;
    return kc_sqrtf(dx * dx + dy * dy) - r;
}

static float kc_sdf_polygon(float px, float py,
                            const float *vx, const float *vy, int n)
{
    float d2 = 1e30f;
    int inside = 0;

    for (int i = 0, j = n - 1; i < n; j = i++) {
        float ex = vx[j] - vx[i];
        float ey = vy[j] - vy[i];
        float wx = px - vx[i];
        float wy = py - vy[i];

        float denom = ex * ex + ey * ey;
        float t = 0.0f;
        if (denom > 1e-12f) {
            t = kc_clampf((wx * ex + wy * ey) / denom, 0.0f, 1.0f);
        }

        float bx = wx - ex * t;
        float by = wy - ey * t;
        float cand = bx * bx + by * by;
        if (cand < d2) {
            d2 = cand;
        }

        bool cond1 = (vy[i] > py);
        bool cond2 = (vy[j] > py);
        if (cond1 != cond2) {
            float x_int = vx[i] + (py - vy[i]) * (vx[j] - vx[i]) / (vy[j] - vy[i]);
            if (px < x_int) {
                inside = !inside;
            }
        }
    }

    float dist = kc_sqrtf(d2);
    return inside ? -dist : dist;
}

/* -------------------------------------------------------------------------
 * Theme & Metadata Helpers
 * ------------------------------------------------------------------------- */

const char *kira_cursor_shape_name(kira_cursor_shape_t shape)
{
    switch (shape) {
        case KIRA_CURSOR_ARROW:     return "ARROW";
        case KIRA_CURSOR_IBEAM:     return "IBEAM";
        case KIRA_CURSOR_CROSSHAIR: return "CROSSHAIR";
        case KIRA_CURSOR_RESIZE_EW: return "RESIZE_EW";
        case KIRA_CURSOR_RESIZE_NS: return "RESIZE_NS";
        case KIRA_CURSOR_BUSY:      return "BUSY";
        default:                    return "UNKNOWN";
    }
}

const char *kira_cursor_theme_name(kira_cursor_theme_preset_t preset)
{
    switch (preset) {
        case KIRA_CURSOR_THEME_DEFAULT:       return "DEFAULT";
        case KIRA_CURSOR_THEME_DARK:          return "DARK";
        case KIRA_CURSOR_THEME_HIGH_CONTRAST: return "HIGH_CONTRAST";
        case KIRA_CURSOR_THEME_MINIMAL:       return "MINIMAL";
        default:                              return "UNKNOWN";
    }
}

int kira_cursor_theme_init(kira_cursor_theme_t *theme,
                           kira_cursor_theme_preset_t preset,
                           uint32_t size_px)
{
    if (theme == NULL) {
        return KIRA_CURSOR_ERR_ARGS;
    }

    uint32_t sz = (size_px == 0U) ? KIRA_CURSOR_DEFAULT_SIZE : size_px;
    if (sz < KIRA_CURSOR_MIN_SIZE || sz > KIRA_CURSOR_MAX_SIZE) {
        return KIRA_CURSOR_ERR_SIZE;
    }

    memset(theme, 0, sizeof(*theme));
    theme->size_px = sz;

    float scale_outline = kc_clampf((float)sz / 20.0f, 1.0f, 2.25f);

    switch (preset) {
        case KIRA_CURSOR_THEME_DEFAULT:
            theme->fill_argb     = KIRA_CURSOR_ARGB(255U, 255U, 255U, 255U);
            theme->outline_argb  = KIRA_CURSOR_ARGB(255U, 14U,  17U,  23U);
            theme->accent_argb   = KIRA_CURSOR_ARGB(255U, 56U,  189U, 248U);
            theme->shadow_argb   = KIRA_CURSOR_ARGB(72U,  0U,   0U,   0U);
            theme->outline_px    = scale_outline;
            theme->shadow_dx     = 1;
            theme->shadow_dy     = 2;
            theme->enable_shadow = true;
            return KIRA_CURSOR_OK;

        case KIRA_CURSOR_THEME_DARK:
            theme->fill_argb     = KIRA_CURSOR_ARGB(255U, 24U,  28U,  38U);
            theme->outline_argb  = KIRA_CURSOR_ARGB(255U, 240U, 244U, 248U);
            theme->accent_argb   = KIRA_CURSOR_ARGB(255U, 52U,  211U, 153U);
            theme->shadow_argb   = KIRA_CURSOR_ARGB(80U,  0U,   0U,   0U);
            theme->outline_px    = scale_outline;
            theme->shadow_dx     = 1;
            theme->shadow_dy     = 2;
            theme->enable_shadow = true;
            return KIRA_CURSOR_OK;

        case KIRA_CURSOR_THEME_HIGH_CONTRAST:
            theme->fill_argb     = KIRA_CURSOR_ARGB(255U, 255U, 230U, 0U);
            theme->outline_argb  = KIRA_CURSOR_ARGB(255U, 0U,   0U,   0U);
            theme->accent_argb   = KIRA_CURSOR_ARGB(255U, 255U, 64U,  64U);
            theme->shadow_argb   = 0U;
            theme->outline_px    = kc_clampf(scale_outline * 1.45f, 1.5f, 3.0f);
            theme->shadow_dx     = 0;
            theme->shadow_dy     = 0;
            theme->enable_shadow = false;
            return KIRA_CURSOR_OK;

        case KIRA_CURSOR_THEME_MINIMAL:
            theme->fill_argb     = KIRA_CURSOR_ARGB(255U, 255U, 255U, 255U);
            theme->outline_argb  = KIRA_CURSOR_ARGB(255U, 18U,  20U,  26U);
            theme->accent_argb   = KIRA_CURSOR_ARGB(255U, 56U,  189U, 248U);
            theme->shadow_argb   = 0U;
            theme->outline_px    = 1.15f;
            theme->shadow_dx     = 0;
            theme->shadow_dy     = 0;
            theme->enable_shadow = false;
            return KIRA_CURSOR_OK;

        default:
            return KIRA_CURSOR_ERR_ARGS;
    }
}

int kira_cursor_get_hotspot(kira_cursor_shape_t shape,
                            uint32_t size_px,
                            int32_t *out_hx,
                            int32_t *out_hy)
{
    if (out_hx == NULL || out_hy == NULL) {
        return KIRA_CURSOR_ERR_ARGS;
    }
    if ((int)shape < 0 || shape >= KIRA_CURSOR_SHAPE_COUNT) {
        return KIRA_CURSOR_ERR_SHAPE;
    }
    if (size_px < KIRA_CURSOR_MIN_SIZE || size_px > KIRA_CURSOR_MAX_SIZE) {
        return KIRA_CURSOR_ERR_SIZE;
    }

    if (shape == KIRA_CURSOR_ARROW) {
        int32_t pad = (size_px >= 36U) ? 3 : 2;
        *out_hx = pad;
        *out_hy = pad;
    } else {
        int32_t mid = (int32_t)(size_px / 2U);
        *out_hx = mid;
        *out_hy = mid;
    }
    return KIRA_CURSOR_OK;
}

/* -------------------------------------------------------------------------
 * Vector Shape SDF Evaluation
 * ------------------------------------------------------------------------- */

typedef struct {
    float sdf;          /* Signed distance to primary shape boundary */
    float accent_blend; /* [0, 1] blend weight toward theme->accent_argb */
} kc_sample_t;

static kc_sample_t kc_eval_shape(kira_cursor_shape_t shape,
                                 uint32_t size_px,
                                 int32_t hx,
                                 int32_t hy,
                                 uint8_t anim_phase,
                                 float px,
                                 float py)
{
    kc_sample_t res;
    res.sdf = 1e6f;
    res.accent_blend = 0.0f;

    float s = (float)size_px;
    float cx = (float)hx + 0.5f;
    float cy = (float)hy + 0.5f;

    switch (shape) {
        case KIRA_CURSOR_ARROW: {
            float ox = (float)hx + 0.30f;
            float oy = (float)hy + 0.30f;
            float L = s - (float)hx - 3.0f;
            const float vx[7] = {
                ox,
                ox,
                ox + 0.21f * L,
                ox + 0.34f * L,
                ox + 0.48f * L,
                ox + 0.35f * L,
                ox + 0.58f * L
            };
            const float vy[7] = {
                oy,
                oy + 0.72f * L,
                oy + 0.56f * L,
                oy + 0.86f * L,
                oy + 0.80f * L,
                oy + 0.50f * L,
                oy + 0.48f * L
            };
            res.sdf = kc_sdf_polygon(px, py, vx, vy, 7);
            break;
        }

        case KIRA_CURSOR_IBEAM: {
            float half_h = s * 0.36f;
            float serif_hw = s * 0.19f;
            float bar_ht = kc_maxf(0.85f, s * 0.045f);
            float d_stem = kc_sdf_box(px, py, cx, cy, bar_ht, half_h);
            float d_top  = kc_sdf_box(px, py, cx, cy - half_h + bar_ht, serif_hw, bar_ht);
            float d_bot  = kc_sdf_box(px, py, cx, cy + half_h - bar_ht, serif_hw, bar_ht);
            res.sdf = kc_minf(d_stem, kc_minf(d_top, d_bot));
            break;
        }

        case KIRA_CURSOR_CROSSHAIR: {
            float r_in = kc_maxf(2.6f, s * 0.13f);
            float r_out = s * 0.40f;
            float arm_mid = 0.5f * (r_in + r_out);
            float arm_hl = 0.5f * (r_out - r_in);
            float arm_ht = kc_maxf(0.85f, s * 0.045f);

            float d_left  = kc_sdf_box(px, py, cx - arm_mid, cy, arm_hl, arm_ht);
            float d_right = kc_sdf_box(px, py, cx + arm_mid, cy, arm_hl, arm_ht);
            float d_top   = kc_sdf_box(px, py, cx, cy - arm_mid, arm_ht, arm_hl);
            float d_bot   = kc_sdf_box(px, py, cx, cy + arm_mid, arm_ht, arm_hl);
            float d_arms  = kc_minf(kc_minf(d_left, d_right), kc_minf(d_top, d_bot));

            float dot_r = kc_maxf(1.10f, s * 0.055f);
            float d_dot = kc_sdf_circle(px, py, cx, cy, dot_r);

            res.sdf = kc_minf(d_arms, d_dot);
            if (d_dot < d_arms) {
                res.accent_blend = 1.0f;
            }
            break;
        }

        case KIRA_CURSOR_RESIZE_EW:
        case KIRA_CURSOR_RESIZE_NS: {
            float rx = s * 0.40f;
            float head_len = s * 0.17f;
            float head_hh = s * 0.17f;
            float shaft_hh = kc_maxf(1.0f, s * 0.055f);

            const float lx[10] = {
                -rx,
                -rx + head_len,
                -rx + head_len,
                 rx - head_len,
                 rx - head_len,
                 rx,
                 rx - head_len,
                 rx - head_len,
                -rx + head_len,
                -rx + head_len
            };
            const float ly[10] = {
                 0.0f,
                -head_hh,
                -shaft_hh,
                -shaft_hh,
                -head_hh,
                 0.0f,
                 head_hh,
                 shaft_hh,
                 shaft_hh,
                 head_hh
            };

            float vx[10];
            float vy[10];
            if (shape == KIRA_CURSOR_RESIZE_EW) {
                for (int i = 0; i < 10; i++) {
                    vx[i] = cx + lx[i];
                    vy[i] = cy + ly[i];
                }
            } else {
                for (int i = 0; i < 10; i++) {
                    vx[i] = cx + ly[i];
                    vy[i] = cy + lx[i];
                }
            }
            res.sdf = kc_sdf_polygon(px, py, vx, vy, 10);
            break;
        }

        case KIRA_CURSOR_BUSY: {
            float dx = px - cx;
            float dy = py - cy;
            float r = kc_sqrtf(dx * dx + dy * dy);
            float r_mid = s * 0.30f;
            float half_t = kc_maxf(1.35f, s * 0.075f);

            res.sdf = kc_fabsf(r - r_mid) - half_t;

            /* Rotating accent arc driven by anim_phase (0..255 -> 0..1 turn) */
            float angle_u = kc_atan2_unit(dy, dx);
            float phase_u = (float)anim_phase / 256.0f;
            float delta = angle_u - phase_u;
            if (delta < 0.0f) {
                delta += 1.0f;
            }
            const float arc_span = 0.32f; /* ~115 degrees */
            float edge_w = kc_clampf(1.0f / (KC_TWO_PI * r_mid), 0.01f, 0.05f);
            float lead = 1.0f - kc_smoothstep(arc_span - edge_w, arc_span + edge_w, delta);
            float trail = kc_smoothstep(0.0f, 0.08f, delta);
            res.accent_blend = lead * trail;
            break;
        }

        default:
            break;
    }

    return res;
}

/* -------------------------------------------------------------------------
 * Public Rasterizer & Blitter
 * ------------------------------------------------------------------------- */

int kira_cursor_render_sprite(const kira_cursor_theme_t *theme,
                              kira_cursor_shape_t shape,
                              uint8_t anim_phase,
                              kira_cursor_sprite_t *out_sprite)
{
    if (out_sprite == NULL) {
        return KIRA_CURSOR_ERR_ARGS;
    }
    if ((int)shape < 0 || shape >= KIRA_CURSOR_SHAPE_COUNT) {
        return KIRA_CURSOR_ERR_SHAPE;
    }

    kira_cursor_theme_t effective;
    if (theme == NULL) {
        int rc = kira_cursor_theme_init(&effective,
                                        KIRA_CURSOR_THEME_DEFAULT,
                                        KIRA_CURSOR_DEFAULT_SIZE);
        if (rc != KIRA_CURSOR_OK) {
            return rc;
        }
    } else {
        effective = *theme;
        if (effective.size_px == 0U) {
            effective.size_px = KIRA_CURSOR_DEFAULT_SIZE;
        }
        if (effective.size_px < KIRA_CURSOR_MIN_SIZE ||
            effective.size_px > KIRA_CURSOR_MAX_SIZE) {
            return KIRA_CURSOR_ERR_SIZE;
        }
    }

    float outline_px = kc_clampf(effective.outline_px, 0.75f, 3.0f);
    uint32_t sz = effective.size_px;
    int32_t hx = 0;
    int32_t hy = 0;
    int hrc = kira_cursor_get_hotspot(shape, sz, &hx, &hy);
    if (hrc != KIRA_CURSOR_OK) {
        return hrc;
    }

    out_sprite->width = sz;
    out_sprite->height = sz;
    out_sprite->hotspot_x = hx;
    out_sprite->hotspot_y = hy;
    out_sprite->shape = shape;
    out_sprite->anim_phase = anim_phase;

    const float aa = 0.55f;

    for (uint32_t y = 0U; y < sz; y++) {
        float py = (float)y + 0.5f;
        uint32_t row_off = y * sz;

        for (uint32_t x = 0U; x < sz; x++) {
            float px = (float)x + 0.5f;
            uint32_t pixel = 0U;

            /* 1. Optional soft drop shadow */
            if (effective.enable_shadow && kira_cursor_argb_a(effective.shadow_argb) > 0U) {
                float spx = px - (float)effective.shadow_dx;
                float spy = py - (float)effective.shadow_dy;
                kc_sample_t sh = kc_eval_shape(shape, sz, hx, hy, anim_phase, spx, spy);
                float sh_cov = 1.0f - kc_smoothstep(outline_px - 0.5f,
                                                    outline_px + 1.75f,
                                                    sh.sdf);
                if (sh_cov > 0.0f) {
                    pixel = kc_scale_alpha(effective.shadow_argb, sh_cov);
                }
            }

            /* 2. Primary shape outline + interior fill */
            kc_sample_t s = kc_eval_shape(shape, sz, hx, hy, anim_phase, px, py);

            float out_cov = 1.0f - kc_smoothstep(outline_px - aa, outline_px + aa, s.sdf);
            if (out_cov > 0.0f) {
                uint32_t out_col = kc_scale_alpha(effective.outline_argb, out_cov);
                pixel = kira_cursor_blend_over(pixel, out_col);
            }

            float fill_cov = 1.0f - kc_smoothstep(-aa, aa, s.sdf);
            if (fill_cov > 0.0f) {
                uint32_t base_fill = effective.fill_argb;
                if (s.accent_blend > 0.0f) {
                    base_fill = kc_lerp_argb(base_fill, effective.accent_argb, s.accent_blend);
                }
                uint32_t fill_col = kc_scale_alpha(base_fill, fill_cov);
                pixel = kira_cursor_blend_over(pixel, fill_col);
            }

            out_sprite->pixels[row_off + x] = pixel;
        }
    }

    return KIRA_CURSOR_OK;
}

int kira_cursor_blit(uint32_t *fb,
                     uint32_t fb_w,
                     uint32_t fb_h,
                     uint32_t fb_stride_px,
                     int32_t cursor_x,
                     int32_t cursor_y,
                     const kira_cursor_sprite_t *sprite,
                     uint8_t opacity,
                     kira_cursor_rect_t *out_dirty)
{
    if (fb == NULL || sprite == NULL || fb_w == 0U || fb_h == 0U || fb_stride_px < fb_w) {
        return KIRA_CURSOR_ERR_ARGS;
    }
    if (sprite->width < KIRA_CURSOR_MIN_SIZE || sprite->width > KIRA_CURSOR_MAX_SIZE ||
        sprite->height < KIRA_CURSOR_MIN_SIZE || sprite->height > KIRA_CURSOR_MAX_SIZE) {
        return KIRA_CURSOR_ERR_SIZE;
    }

    if (out_dirty != NULL) {
        out_dirty->x = 0;
        out_dirty->y = 0;
        out_dirty->w = 0;
        out_dirty->h = 0;
    }

    if (opacity == 0U) {
        return KIRA_CURSOR_OK;
    }

    /* Compute unclipped destination rect using int64_t to prevent signed overflow */
    int64_t dst_x0 = (int64_t)cursor_x - (int64_t)sprite->hotspot_x;
    int64_t dst_y0 = (int64_t)cursor_y - (int64_t)sprite->hotspot_y;
    int64_t dst_x1 = dst_x0 + (int64_t)sprite->width;
    int64_t dst_y1 = dst_y0 + (int64_t)sprite->height;

    int64_t clip_x0 = (dst_x0 < 0) ? 0 : dst_x0;
    int64_t clip_y0 = (dst_y0 < 0) ? 0 : dst_y0;
    int64_t clip_x1 = (dst_x1 > (int64_t)fb_w) ? (int64_t)fb_w : dst_x1;
    int64_t clip_y1 = (dst_y1 > (int64_t)fb_h) ? (int64_t)fb_h : dst_y1;

    if (clip_x0 >= clip_x1 || clip_y0 >= clip_y1) {
        return KIRA_CURSOR_OK;
    }

    uint32_t src_x_start = (uint32_t)(clip_x0 - dst_x0);
    uint32_t src_y_start = (uint32_t)(clip_y0 - dst_y0);
    uint32_t copy_w = (uint32_t)(clip_x1 - clip_x0);
    uint32_t copy_h = (uint32_t)(clip_y1 - clip_y0);

    for (uint32_t row = 0U; row < copy_h; row++) {
        uint32_t dy = (uint32_t)clip_y0 + row;
        uint32_t sy = src_y_start + row;

        uint32_t *dst_row = fb + (size_t)dy * (size_t)fb_stride_px + (size_t)clip_x0;
        const uint32_t *src_row = sprite->pixels + (size_t)sy * (size_t)sprite->width + (size_t)src_x_start;

        for (uint32_t col = 0U; col < copy_w; col++) {
            uint32_t sp = src_row[col];
            uint32_t sa = (sp >> 24) & 0xFFU;
            if (sa == 0U) {
                continue;
            }
            if (opacity < 255U) {
                sa = (sa * (uint32_t)opacity + 127U) / 255U;
                if (sa == 0U) {
                    continue;
                }
                sp = (sa << 24) | (sp & 0x00FFFFFFU);
            }
            dst_row[col] = kira_cursor_blend_over(dst_row[col], sp);
        }
    }

    if (out_dirty != NULL) {
        out_dirty->x = (int32_t)clip_x0;
        out_dirty->y = (int32_t)clip_y0;
        out_dirty->w = (int32_t)copy_w;
        out_dirty->h = (int32_t)copy_h;
    }

    return KIRA_CURSOR_OK;
}

int kira_cursor_draw(uint32_t *fb,
                     uint32_t fb_w,
                     uint32_t fb_h,
                     uint32_t fb_stride_px,
                     int32_t cursor_x,
                     int32_t cursor_y,
                     kira_cursor_shape_t shape,
                     const kira_cursor_theme_t *theme,
                     uint8_t anim_phase,
                     kira_cursor_rect_t *out_dirty)
{
    kira_cursor_sprite_t sprite;
    int rc = kira_cursor_render_sprite(theme, shape, anim_phase, &sprite);
    if (rc != KIRA_CURSOR_OK) {
        return rc;
    }
    return kira_cursor_blit(fb, fb_w, fb_h, fb_stride_px,
                            cursor_x, cursor_y, &sprite, 255U, out_dirty);
}
