/*
 * KiraOS v1.5.0 — Adaptive Wallpaper Color Palette Extractor
 *                 (Silk-Aurora Dynamic Accent Engine)
 *
 * Pure C11, 100% self-contained (zero -lm dependency).
 */

#include "kira_palette.h"

#include <string.h>

/* =========================================================================
 * Precomputed WCAG 2.1 sRGB-to-Linear 256-Entry LUT (scaled to 0..65535)
 *
 * For c in 0..255, s = c / 255.0:
 *   lin = (s <= 0.04045) ? (s / 12.92) : pow((s + 0.055) / 1.055, 2.4)
 *   table[c] = round(lin * 65535.0)
 * ========================================================================= */
static const uint16_t k_srgb_to_linear_u16[256] = {
        0U,    20U,    40U,    60U,    80U,    99U,   119U,   139U,
      159U,   179U,   199U,   219U,   241U,   264U,   288U,   313U,
      340U,   367U,   396U,   427U,   458U,   491U,   526U,   562U,
      599U,   637U,   677U,   718U,   761U,   805U,   851U,   898U,
      947U,   997U,  1048U,  1101U,  1156U,  1212U,  1270U,  1330U,
     1391U,  1453U,  1517U,  1583U,  1651U,  1720U,  1790U,  1863U,
     1937U,  2013U,  2090U,  2170U,  2250U,  2333U,  2418U,  2504U,
     2592U,  2681U,  2773U,  2866U,  2961U,  3058U,  3157U,  3258U,
     3360U,  3464U,  3570U,  3678U,  3788U,  3900U,  4014U,  4129U,
     4247U,  4366U,  4488U,  4611U,  4736U,  4864U,  4993U,  5124U,
     5257U,  5392U,  5530U,  5669U,  5810U,  5953U,  6099U,  6246U,
     6395U,  6547U,  6700U,  6856U,  7014U,  7174U,  7335U,  7500U,
     7666U,  7834U,  8004U,  8177U,  8352U,  8528U,  8708U,  8889U,
     9072U,  9258U,  9445U,  9635U,  9828U, 10022U, 10219U, 10417U,
    10619U, 10822U, 11028U, 11235U, 11446U, 11658U, 11873U, 12090U,
    12309U, 12530U, 12754U, 12980U, 13209U, 13440U, 13673U, 13909U,
    14146U, 14387U, 14629U, 14874U, 15122U, 15371U, 15623U, 15878U,
    16135U, 16394U, 16656U, 16920U, 17187U, 17456U, 17727U, 18001U,
    18277U, 18556U, 18837U, 19121U, 19407U, 19696U, 19987U, 20281U,
    20577U, 20876U, 21177U, 21481U, 21787U, 22096U, 22407U, 22721U,
    23038U, 23357U, 23678U, 24002U, 24329U, 24658U, 24990U, 25325U,
    25662U, 26001U, 26344U, 26688U, 27036U, 27386U, 27739U, 28094U,
    28452U, 28813U, 29176U, 29542U, 29911U, 30282U, 30656U, 31033U,
    31412U, 31794U, 32179U, 32567U, 32957U, 33350U, 33745U, 34143U,
    34544U, 34948U, 35355U, 35764U, 36176U, 36591U, 37008U, 37429U,
    37852U, 38278U, 38706U, 39138U, 39572U, 40009U, 40449U, 40891U,
    41337U, 41785U, 42236U, 42690U, 43147U, 43606U, 44069U, 44534U,
    45002U, 45473U, 45947U, 46423U, 46903U, 47385U, 47871U, 48359U,
    48850U, 49344U, 49841U, 50341U, 50844U, 51349U, 51858U, 52369U,
    52884U, 53401U, 53921U, 54445U, 54971U, 55500U, 56032U, 56567U,
    57105U, 57646U, 58190U, 58737U, 59287U, 59840U, 60396U, 60955U,
    61517U, 62082U, 62650U, 63221U, 63795U, 64372U, 64952U, 65535U
};

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

typedef struct {
    uint64_t sum_r;
    uint64_t sum_g;
    uint64_t sum_b;
    uint32_t count;
} palette_bucket_t;

static uint16_t clamp_u16(uint32_t v, uint16_t lo, uint16_t hi)
{
    if (v < (uint32_t)lo) {
        return lo;
    }
    if (v > (uint32_t)hi) {
        return hi;
    }
    return (uint16_t)v;
}

static uint8_t clamp_u8_i32(int32_t v)
{
    if (v < 0) {
        return 0U;
    }
    if (v > 255) {
        return 255U;
    }
    return (uint8_t)v;
}

/* Integer square root for population weighting (zero -lm). */
static uint32_t isqrt_u32(uint32_t n)
{
    uint32_t x = n;
    uint32_t y = (x + 1U) >> 1;
    while (y < x) {
        x = y;
        y = (x + n / x) >> 1;
    }
    return x;
}

static uint32_t with_alpha(uint32_t rgb, uint8_t alpha)
{
    return (rgb & 0x00FFFFFFU) | ((uint32_t)alpha << 24);
}

/*
 * Score a candidate swatch for Silk-Aurora vibrancy [0..1000].
 * Rewards high saturation/chroma and mid-range lightness (~0.50),
 * with a gentle population bonus so tiny noise specks don't dominate.
 */
static uint16_t compute_vibrancy_score(uint32_t color, uint16_t coverage_pm)
{
    kira_palette_hsl_t hsl;
    kira_palette_rgb_to_hsl(color, &hsl);

    uint8_t r = kira_palette_r(color);
    uint8_t g = kira_palette_g(color);
    uint8_t b = kira_palette_b(color);
    uint8_t cmax = r;
    if (g > cmax) { cmax = g; }
    if (b > cmax) { cmax = b; }
    uint8_t cmin = r;
    if (g < cmin) { cmin = g; }
    if (b < cmin) { cmin = b; }
    uint32_t chroma_pm = ((uint32_t)(cmax - cmin) * 1000U + 127U) / 255U;

    /* Purely achromatic buckets get zero vibrancy */
    if (hsl.s < 60U || chroma_pm < 40U) {
        return 0U;
    }

    /*
     * Lightness bell curve peaking at L = 520 (0.52) with smooth falloff
     * toward black (0) and white (1000).
     */
    uint32_t l_dist = (hsl.l > 520U) ? (uint32_t)(hsl.l - 520U)
                                     : (uint32_t)(520U - hsl.l);
    uint32_t l_score = (l_dist >= 520U) ? 0U : (1000U - (l_dist * 1000U) / 520U);

    /*
     * Population score in [0..1000] using integer sqrt so a 5% vibrant region
     * (coverage_pm = 50 -> sqrt(50*1000)=223) still scores strongly while
     * outranking a 1-pixel outlier.
     */
    uint32_t pop_score = isqrt_u32((uint32_t)coverage_pm * 1000U);
    if (pop_score > 1000U) {
        pop_score = 1000U;
    }

    /* Weighted blend: 45% saturation + 25% raw chroma + 20% lightness + 10% population */
    uint32_t score = ((uint32_t)hsl.s * 45U +
                      chroma_pm * 25U +
                      l_score * 20U +
                      pop_score * 10U + 50U) / 100U;
    return clamp_u16(score, 0U, 1000U);
}

/* Synthesize Silk-Aurora dark_surface and light_surface from anchor colors. */
static void synthesize_surfaces(uint32_t dominant,
                                uint32_t vibrant_accent,
                                bool is_monochrome,
                                uint32_t *out_dark_surface,
                                uint32_t *out_light_surface)
{
    kira_palette_hsl_t dom_hsl;
    kira_palette_hsl_t acc_hsl;
    kira_palette_rgb_to_hsl(dominant, &dom_hsl);
    kira_palette_rgb_to_hsl(vibrant_accent, &acc_hsl);

    /*
     * Use dominant's hue when dominant has noticeable chroma; otherwise borrow
     * vibrant_accent's hue so dark/light glass panels stay harmonically linked
     * to the accent even on dark-gray or bright-white wallpapers.
     */
    uint16_t base_hue = (dom_hsl.s >= 90U) ? dom_hsl.h : acc_hsl.h;
    uint16_t base_sat = (dom_hsl.s >= 90U) ? dom_hsl.s : acc_hsl.s;

    kira_palette_hsl_t dark_hsl;
    kira_palette_hsl_t light_hsl;

    dark_hsl.h  = base_hue;
    light_hsl.h = base_hue;

    if (is_monochrome && acc_hsl.s < 60U) {
        dark_hsl.s  = 40U;   /* Subtle neutral slate */
        light_hsl.s = 30U;   /* Subtle neutral silk */
    } else {
        /* Gentle, refined saturation for frosted glass surfaces */
        dark_hsl.s  = clamp_u16(((uint32_t)base_sat * 35U) / 100U, 100U, 260U);
        light_hsl.s = clamp_u16(((uint32_t)base_sat * 28U) / 100U, 80U,  220U);
    }

    /* Dark obsidian surface (~10-12% lightness) & bright silk surface (~93-95%) */
    dark_hsl.l  = clamp_u16(85U + (dom_hsl.l / 25U), 85U, 130U);
    light_hsl.l = clamp_u16(915U + (dom_hsl.l / 25U), 915U, 955U);

    *out_dark_surface  = kira_palette_hsl_to_rgb(dark_hsl, 0xFFU);
    *out_light_surface = kira_palette_hsl_to_rgb(light_hsl, 0xFFU);
}

static void finalize_tokens(kira_palette_t *out,
                            uint8_t dark_glass_alpha,
                            uint8_t light_glass_alpha)
{
    out->on_accent        = kira_palette_pick_on_color(out->vibrant_accent);
    out->on_dark_surface  = kira_palette_pick_on_color(out->dark_surface);
    out->on_light_surface = kira_palette_pick_on_color(out->light_surface);

    out->dark_glass  = with_alpha(out->dark_surface, dark_glass_alpha);
    out->light_glass = with_alpha(out->light_surface, light_glass_alpha);

    out->accent_contrast_x100 =
        kira_palette_contrast_ratio_x100(out->on_accent, out->vibrant_accent);
    out->dark_surface_contrast_x100 =
        kira_palette_contrast_ratio_x100(out->on_dark_surface, out->dark_surface);
    out->light_surface_contrast_x100 =
        kira_palette_contrast_ratio_x100(out->on_light_surface, out->light_surface);

    /* Relative luminance < 0.25 (16384 / 65535) classifies wallpaper as dark */
    out->is_dark_wallpaper =
        (kira_palette_relative_luminance(out->dominant) < 16384U);
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

void kira_palette_config_default(kira_palette_config_t *cfg)
{
    if (cfg == NULL) {
        return;
    }
    cfg->stride_px              = 0U;
    cfg->sample_step            = 1U;
    cfg->min_alpha              = KIRA_PALETTE_DEFAULT_MIN_ALPHA;
    cfg->dark_glass_alpha       = KIRA_PALETTE_DEFAULT_GLASS_ALPHA;
    cfg->light_glass_alpha      = KIRA_PALETTE_DEFAULT_GLASS_ALPHA;
    cfg->fallback_on_monochrome = true;
    cfg->fallback_accent        = KIRA_PALETTE_DEFAULT_ACCENT;
}

uint16_t kira_palette_relative_luminance(uint32_t argb)
{
    uint32_t r_lin = k_srgb_to_linear_u16[kira_palette_r(argb)];
    uint32_t g_lin = k_srgb_to_linear_u16[kira_palette_g(argb)];
    uint32_t b_lin = k_srgb_to_linear_u16[kira_palette_b(argb)];

    /* WCAG 2.1: L = 0.2126 * R + 0.7152 * G + 0.0722 * B */
    uint32_t lum = (2126U * r_lin + 7152U * g_lin + 722U * b_lin + 5000U) / 10000U;
    if (lum > 65535U) {
        lum = 65535U;
    }
    return (uint16_t)lum;
}

uint32_t kira_palette_contrast_ratio_x100(uint32_t fg, uint32_t bg)
{
    uint32_t l1 = kira_palette_relative_luminance(fg);
    uint32_t l2 = kira_palette_relative_luminance(bg);
    if (l1 < l2) {
        uint32_t tmp = l1;
        l1 = l2;
        l2 = tmp;
    }

    /*
     * CR = (L1 + 0.05) / (L2 + 0.05).
     * Scaled by 4 so 0.05 * 65535 * 4 = 13107 (exact).
     */
    uint64_t num = (uint64_t)(l1 * 4U + 13107U) * 100U;
    uint64_t den = (uint64_t)(l2 * 4U + 13107U);
    return (uint32_t)((num + (den / 2U)) / den);
}

uint32_t kira_palette_pick_on_color(uint32_t background)
{
    uint32_t cr_white =
        kira_palette_contrast_ratio_x100(KIRA_PALETTE_ON_DARK_WHITE, background);
    uint32_t cr_ink =
        kira_palette_contrast_ratio_x100(KIRA_PALETTE_ON_LIGHT_DARK, background);

    if (cr_white >= cr_ink) {
        if (cr_white >= KIRA_PALETTE_WCAG_AA_NORMAL) {
            return KIRA_PALETTE_ON_DARK_WHITE;
        }
        /* Narrow crossover band (~L=0.18..0.20): compare white vs pure black */
        uint32_t cr_black =
            kira_palette_contrast_ratio_x100(KIRA_PALETTE_ON_LIGHT_BLACK, background);
        return (cr_black > cr_white) ? KIRA_PALETTE_ON_LIGHT_BLACK
                                     : KIRA_PALETTE_ON_DARK_WHITE;
    }

    if (cr_ink >= KIRA_PALETTE_WCAG_AA_NORMAL) {
        return KIRA_PALETTE_ON_LIGHT_DARK;
    }
    return KIRA_PALETTE_ON_LIGHT_BLACK;
}

void kira_palette_rgb_to_hsl(uint32_t argb, kira_palette_hsl_t *out)
{
    if (out == NULL) {
        return;
    }

    int32_t r = (int32_t)kira_palette_r(argb);
    int32_t g = (int32_t)kira_palette_g(argb);
    int32_t b = (int32_t)kira_palette_b(argb);

    int32_t cmax = r;
    if (g > cmax) { cmax = g; }
    if (b > cmax) { cmax = b; }

    int32_t cmin = r;
    if (g < cmin) { cmin = g; }
    if (b < cmin) { cmin = b; }

    int32_t delta = cmax - cmin;
    int32_t sum   = cmax + cmin; /* [0..510] */

    /* Lightness in [0..1000] */
    uint32_t l = ((uint32_t)sum * 1000U + 255U) / 510U;
    if (l > 1000U) {
        l = 1000U;
    }

    if (delta == 0) {
        out->h = 0U;
        out->s = 0U;
        out->l = (uint16_t)l;
        return;
    }

    /* Saturation in [0..1000]: delta / (1 - |2L - 1|) = (delta * 255) / (255 - |sum - 255|) */
    int32_t denom = 255 - ((sum > 255) ? (sum - 255) : (255 - sum));
    uint32_t s = 0U;
    if (denom > 0) {
        s = ((uint32_t)delta * 1000U + (uint32_t)(denom / 2)) / (uint32_t)denom;
        if (s > 1000U) {
            s = 1000U;
        }
    }

    /* Hue in [0..359] degrees */
    int32_t h_deg;
    if (cmax == r) {
        h_deg = (60 * (g - b)) / delta;
        if (h_deg < 0) {
            h_deg += 360;
        }
    } else if (cmax == g) {
        h_deg = 120 + (60 * (b - r)) / delta;
    } else {
        h_deg = 240 + (60 * (r - g)) / delta;
    }

    while (h_deg < 0) {
        h_deg += 360;
    }
    h_deg %= 360;

    out->h = (uint16_t)h_deg;
    out->s = (uint16_t)s;
    out->l = (uint16_t)l;
}

uint32_t kira_palette_hsl_to_rgb(kira_palette_hsl_t hsl, uint8_t alpha)
{
    uint32_t h = (uint32_t)(hsl.h % 360U);
    uint32_t s = (hsl.s > 1000U) ? 1000U : (uint32_t)hsl.s;
    uint32_t l = (hsl.l > 1000U) ? 1000U : (uint32_t)hsl.l;

    if (s == 0U) {
        uint8_t gray = clamp_u8_i32((int32_t)((l * 255U + 500U) / 1000U));
        return KIRA_PALETTE_ARGB(alpha, gray, gray, gray);
    }

    /* Chroma C in [0..1000]: (1 - |2L - 1|) * S */
    uint32_t abs_2l_m1 = (2U * l > 1000U) ? (2U * l - 1000U) : (1000U - 2U * l);
    uint32_t c = ((1000U - abs_2l_m1) * s + 500U) / 1000U;

    /* Secondary component X = C * (1 - |(H / 60) mod 2 - 1|) */
    uint32_t h_mod120 = h % 120U;
    uint32_t abs_h = (h_mod120 > 60U) ? (h_mod120 - 60U) : (60U - h_mod120);
    uint32_t x = (c * (60U - abs_h) + 30U) / 60U;

    int32_t m = (int32_t)l - (int32_t)(c / 2U);

    int32_t rp = 0, gp = 0, bp = 0;
    uint32_t sector = h / 60U;
    switch (sector) {
        case 0U: rp = (int32_t)c; gp = (int32_t)x; bp = 0;          break;
        case 1U: rp = (int32_t)x; gp = (int32_t)c; bp = 0;          break;
        case 2U: rp = 0;          gp = (int32_t)c; bp = (int32_t)x; break;
        case 3U: rp = 0;          gp = (int32_t)x; bp = (int32_t)c; break;
        case 4U: rp = (int32_t)x; gp = 0;          bp = (int32_t)c; break;
        default: rp = (int32_t)c; gp = 0;          bp = (int32_t)x; break;
    }

    uint8_t r = clamp_u8_i32(((rp + m) * 255 + 500) / 1000);
    uint8_t g = clamp_u8_i32(((gp + m) * 255 + 500) / 1000);
    uint8_t b = clamp_u8_i32(((bp + m) * 255 + 500) / 1000);

    return KIRA_PALETTE_ARGB(alpha, r, g, b);
}

uint32_t kira_palette_lerp_argb(uint32_t a, uint32_t b, uint8_t t)
{
    uint32_t inv = 255U - (uint32_t)t;
    uint32_t ca = ((uint32_t)kira_palette_a(a) * inv + (uint32_t)kira_palette_a(b) * t + 127U) / 255U;
    uint32_t cr = ((uint32_t)kira_palette_r(a) * inv + (uint32_t)kira_palette_r(b) * t + 127U) / 255U;
    uint32_t cg = ((uint32_t)kira_palette_g(a) * inv + (uint32_t)kira_palette_g(b) * t + 127U) / 255U;
    uint32_t cb = ((uint32_t)kira_palette_b(a) * inv + (uint32_t)kira_palette_b(b) * t + 127U) / 255U;
    return KIRA_PALETTE_ARGB(ca, cr, cg, cb);
}

int kira_palette_extract(const uint32_t *argb_pixels,
                         uint32_t width,
                         uint32_t height,
                         const kira_palette_config_t *cfg,
                         kira_palette_t *out)
{
    if (argb_pixels == NULL || out == NULL || width == 0U || height == 0U) {
        return KIRA_PALETTE_ERR_ARGS;
    }

    kira_palette_config_t local_cfg;
    if (cfg != NULL) {
        local_cfg = *cfg;
    } else {
        kira_palette_config_default(&local_cfg);
    }

    uint32_t stride = (local_cfg.stride_px == 0U) ? width : local_cfg.stride_px;
    if (stride < width) {
        return KIRA_PALETTE_ERR_ARGS;
    }
    uint32_t step = (local_cfg.sample_step == 0U) ? 1U : local_cfg.sample_step;
    uint32_t fallback_accent = (local_cfg.fallback_accent == 0U)
                                   ? KIRA_PALETTE_DEFAULT_ACCENT
                                   : with_alpha(local_cfg.fallback_accent, 0xFFU);

    memset(out, 0, sizeof(*out));

    /* 4x4x4 RGB quantization histogram (64 buckets) */
    palette_bucket_t buckets[KIRA_PALETTE_BUCKETS];
    memset(buckets, 0, sizeof(buckets));

    uint32_t sampled = 0U;
    uint32_t opaque  = 0U;

    for (uint32_t y = 0U; y < height; y += step) {
        const uint32_t *row = argb_pixels + (size_t)y * (size_t)stride;
        for (uint32_t x = 0U; x < width; x += step) {
            uint32_t px = row[x];
            sampled++;

            uint8_t a = kira_palette_a(px);
            if (a < local_cfg.min_alpha) {
                continue;
            }
            opaque++;

            uint8_t r = kira_palette_r(px);
            uint8_t g = kira_palette_g(px);
            uint8_t b = kira_palette_b(px);
            uint8_t idx = kira_palette_bucket_index(r, g, b);

            buckets[idx].sum_r += r;
            buckets[idx].sum_g += g;
            buckets[idx].sum_b += b;
            buckets[idx].count++;
        }
    }

    out->sampled_pixels = sampled;
    out->opaque_pixels  = opaque;

    if (opaque == 0U) {
        /* Fully transparent buffer: populate safe Silk-Aurora fallback theme */
        out->dominant       = KIRA_PALETTE_DEFAULT_DOMINANT;
        out->vibrant_accent = fallback_accent;
        out->is_monochrome  = true;
        synthesize_surfaces(out->dominant, out->vibrant_accent, false,
                            &out->dark_surface, &out->light_surface);
        finalize_tokens(out, local_cfg.dark_glass_alpha, local_cfg.light_glass_alpha);
        return KIRA_PALETTE_ERR_EMPTY;
    }

    /* Build centroid swatches for all populated buckets */
    kira_palette_swatch_t swatches[KIRA_PALETTE_BUCKETS];
    uint8_t active = 0U;

    for (uint8_t i = 0U; i < KIRA_PALETTE_BUCKETS; ++i) {
        uint32_t cnt = buckets[i].count;
        if (cnt == 0U) {
            continue;
        }
        uint8_t avg_r = (uint8_t)((buckets[i].sum_r + (cnt / 2U)) / cnt);
        uint8_t avg_g = (uint8_t)((buckets[i].sum_g + (cnt / 2U)) / cnt);
        uint8_t avg_b = (uint8_t)((buckets[i].sum_b + (cnt / 2U)) / cnt);
        uint32_t col  = KIRA_PALETTE_RGB(avg_r, avg_g, avg_b);
        uint16_t cov  = clamp_u16((uint32_t)(((uint64_t)cnt * 1000U + (opaque / 2U)) / opaque),
                                  0U, 1000U);

        swatches[active].color          = col;
        swatches[active].pixel_count    = cnt;
        swatches[active].coverage_pm    = cov;
        swatches[active].vibrancy_score = compute_vibrancy_score(col, cov);
        swatches[active].bucket_index   = i;
        active++;
    }

    out->active_buckets = active;

    /* Insertion sort swatches by pixel_count descending (deterministic tie-break on bucket_index) */
    for (uint8_t i = 1U; i < active; ++i) {
        kira_palette_swatch_t key = swatches[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 &&
               (swatches[j].pixel_count < key.pixel_count ||
                (swatches[j].pixel_count == key.pixel_count &&
                 swatches[j].bucket_index > key.bucket_index))) {
            swatches[j + 1] = swatches[j];
            j--;
        }
        swatches[j + 1] = key;
    }

    /* Store top swatches */
    uint8_t top_n = (active < KIRA_PALETTE_MAX_SWATCHES) ? active : KIRA_PALETTE_MAX_SWATCHES;
    out->swatch_count = top_n;
    for (uint8_t i = 0U; i < top_n; ++i) {
        out->top_swatches[i] = swatches[i];
    }

    /* 1. Dominant color: highest-population bucket centroid */
    out->dominant = swatches[0].color;

    /* 2. Vibrant accent: highest vibrancy_score among buckets with >= 0.5% coverage
     *    (fallback to any non-empty bucket if none meet 0.5% with vibrancy > 0) */
    int32_t best_vib_idx       = -1;
    uint16_t best_vib_score    = 0U;
    int32_t best_any_vib_idx   = -1;
    uint16_t best_any_vib_score = 0U;

    for (uint8_t i = 0U; i < active; ++i) {
        uint16_t vs = swatches[i].vibrancy_score;
        if (vs > best_any_vib_score) {
            best_any_vib_score = vs;
            best_any_vib_idx   = (int32_t)i;
        }
        if (swatches[i].coverage_pm >= 5U && vs > best_vib_score) {
            best_vib_score = vs;
            best_vib_idx   = (int32_t)i;
        }
    }

    int32_t chosen_vib = (best_vib_idx >= 0) ? best_vib_idx : best_any_vib_idx;
    if (chosen_vib >= 0 && swatches[chosen_vib].vibrancy_score > 0U) {
        out->vibrant_accent = swatches[chosen_vib].color;
        out->is_monochrome  = false;
    } else {
        out->is_monochrome  = true;
        out->vibrant_accent = local_cfg.fallback_on_monochrome
                                  ? fallback_accent
                                  : out->dominant;
    }

    /* 3. Synthesize Silk-Aurora dark_surface & light_surface */
    synthesize_surfaces(out->dominant, out->vibrant_accent, out->is_monochrome,
                        &out->dark_surface, &out->light_surface);

    /* 4. Compute WCAG-legible on_accent, glass alpha tokens, and contrast metrics */
    finalize_tokens(out, local_cfg.dark_glass_alpha, local_cfg.light_glass_alpha);

    return KIRA_PALETTE_OK;
}

int kira_palette_lerp(const kira_palette_t *from,
                      const kira_palette_t *to,
                      uint8_t t,
                      kira_palette_t *out)
{
    if (from == NULL || to == NULL || out == NULL) {
        return KIRA_PALETTE_ERR_ARGS;
    }

    if (t == 0U) {
        *out = *from;
        return KIRA_PALETTE_OK;
    }
    if (t == 255U) {
        *out = *to;
        return KIRA_PALETTE_OK;
    }

    kira_palette_t res;
    memset(&res, 0, sizeof(res));

    res.dominant       = kira_palette_lerp_argb(from->dominant,       to->dominant,       t);
    res.vibrant_accent = kira_palette_lerp_argb(from->vibrant_accent, to->vibrant_accent, t);
    res.dark_surface   = kira_palette_lerp_argb(from->dark_surface,   to->dark_surface,   t);
    res.light_surface  = kira_palette_lerp_argb(from->light_surface,  to->light_surface,  t);

    uint8_t dark_alpha = kira_palette_a(
        kira_palette_lerp_argb(from->dark_glass, to->dark_glass, t));
    uint8_t light_alpha = kira_palette_a(
        kira_palette_lerp_argb(from->light_glass, to->light_glass, t));

    res.is_monochrome = (t < 128U) ? from->is_monochrome : to->is_monochrome;
    finalize_tokens(&res, dark_alpha, light_alpha);

    *out = res;
    return KIRA_PALETTE_OK;
}
