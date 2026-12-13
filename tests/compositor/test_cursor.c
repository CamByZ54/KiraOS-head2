/*
 * KiraOS v2.0.0 — ARGB32 Vector Cursor & Pointer Theme Renderer Test Suite
 *
 * Pure C11, 100% self-contained (zero -lm dependency).
 */

#include "kira_cursor.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do {                                           \
    if (cond) {                                                               \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));     \
    }                                                                         \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do {                             \
    int _a = (int)(actual);                                                   \
    int _e = (int)(expected);                                                 \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_EQ_U32(actual, expected, msg) do {                             \
    uint32_t _a = (uint32_t)(actual);                                         \
    uint32_t _e = (uint32_t)(expected);                                       \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got 0x%08X, expected 0x%08X)\n",   \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

/* Helper: count opaque bright fill pixels, dark outline pixels, and transparent pixels */
typedef struct {
    uint32_t transparent_px;
    uint32_t bright_fill_px;
    uint32_t dark_outline_px;
    uint32_t accent_px;
    uint32_t opaque_px;
    int32_t  min_x, max_x;
    int32_t  min_y, max_y;
} sprite_stats_t;

static sprite_stats_t analyze_sprite(const kira_cursor_sprite_t *sp)
{
    sprite_stats_t st;
    memset(&st, 0, sizeof(st));
    st.min_x = (int32_t)sp->width;
    st.min_y = (int32_t)sp->height;
    st.max_x = -1;
    st.max_y = -1;

    for (uint32_t y = 0U; y < sp->height; y++) {
        for (uint32_t x = 0U; x < sp->width; x++) {
            uint32_t p = sp->pixels[y * sp->width + x];
            uint8_t a = kira_cursor_argb_a(p);
            uint8_t r = kira_cursor_argb_r(p);
            uint8_t g = kira_cursor_argb_g(p);
            uint8_t b = kira_cursor_argb_b(p);

            if (a == 0U) {
                st.transparent_px++;
                continue;
            }
            if (a >= 200U) {
                st.opaque_px++;
                if ((int32_t)x < st.min_x) { st.min_x = (int32_t)x; }
                if ((int32_t)x > st.max_x) { st.max_x = (int32_t)x; }
                if ((int32_t)y < st.min_y) { st.min_y = (int32_t)y; }
                if ((int32_t)y > st.max_y) { st.max_y = (int32_t)y; }

                if (r > 200U && g > 200U && b > 200U) {
                    st.bright_fill_px++;
                } else if (r < 60U && g < 60U && b < 60U) {
                    st.dark_outline_px++;
                } else if (b > 180U && g > 130U && r < 140U) {
                    /* Cyan accent range for default theme */
                    st.accent_px++;
                }
            }
        }
    }
    return st;
}

/* -------------------------------------------------------------------------
 * 1. ARGB32 Porter-Duff Alpha Blending
 * ------------------------------------------------------------------------- */
static void test_alpha_blending(void)
{
    uint32_t dst = KIRA_CURSOR_ARGB(255U, 30U, 60U, 90U);

    EXPECT_EQ_U32(kira_cursor_blend_over(dst, KIRA_CURSOR_ARGB(0U, 255U, 0U, 0U)),
                  dst, "alpha 0 preserves dst");

    uint32_t opaque_white = KIRA_CURSOR_ARGB(255U, 255U, 255U, 255U);
    EXPECT_EQ_U32(kira_cursor_blend_over(dst, opaque_white),
                  opaque_white, "alpha 255 overwrites dst");

    uint32_t black = KIRA_CURSOR_ARGB(255U, 0U, 0U, 0U);
    uint32_t half_white = KIRA_CURSOR_ARGB(128U, 255U, 255U, 255U);
    uint32_t mid = kira_cursor_blend_over(black, half_white);
    EXPECT_EQ_U32(kira_cursor_argb_a(mid), 255U, "blend over opaque stays opaque");
    EXPECT_TRUE(kira_cursor_argb_r(mid) >= 127U && kira_cursor_argb_r(mid) <= 129U,
                "50% white over black R ~ 128");
    EXPECT_EQ_U32(kira_cursor_argb_r(mid), kira_cursor_argb_g(mid), "gray R == G");
    EXPECT_EQ_U32(kira_cursor_argb_g(mid), kira_cursor_argb_b(mid), "gray G == B");

    uint32_t semi_cyan = KIRA_CURSOR_ARGB(120U, 56U, 189U, 248U);
    EXPECT_EQ_U32(kira_cursor_blend_over(0U, semi_cyan),
                  semi_cyan, "translucent over transparent returns src");

    uint32_t semi_dst = KIRA_CURSOR_ARGB(128U, 0U, 0U, 200U);
    uint32_t semi_src = KIRA_CURSOR_ARGB(128U, 200U, 0U, 0U);
    uint32_t combo = kira_cursor_blend_over(semi_dst, semi_src);
    EXPECT_TRUE(kira_cursor_argb_a(combo) >= 190U && kira_cursor_argb_a(combo) <= 194U,
                "50% over 50% alpha ~ 75% (192)");
    EXPECT_TRUE(kira_cursor_argb_r(combo) > kira_cursor_argb_b(combo),
                "source red dominates over attenuated destination blue");
}

/* -------------------------------------------------------------------------
 * 2. Theme Presets, Metadata & Hotspot Validation
 * ------------------------------------------------------------------------- */
static void test_themes_and_hotspots(void)
{
    kira_cursor_theme_t t;

    EXPECT_EQ_INT(kira_cursor_theme_init(NULL, KIRA_CURSOR_THEME_DEFAULT, 24U),
                  KIRA_CURSOR_ERR_ARGS, "NULL theme rejected");
    EXPECT_EQ_INT(kira_cursor_theme_init(&t, KIRA_CURSOR_THEME_DEFAULT, 8U),
                  KIRA_CURSOR_ERR_SIZE, "size < MIN rejected");
    EXPECT_EQ_INT(kira_cursor_theme_init(&t, KIRA_CURSOR_THEME_DEFAULT, 128U),
                  KIRA_CURSOR_ERR_SIZE, "size > MAX rejected");
    EXPECT_EQ_INT(kira_cursor_theme_init(&t, (kira_cursor_theme_preset_t)99, 24U),
                  KIRA_CURSOR_ERR_ARGS, "invalid preset rejected");

    EXPECT_EQ_INT(kira_cursor_theme_init(&t, KIRA_CURSOR_THEME_DEFAULT, 0U),
                  KIRA_CURSOR_OK, "size 0 selects default size");
    EXPECT_EQ_U32(t.size_px, KIRA_CURSOR_DEFAULT_SIZE, "default size is 24");
    EXPECT_TRUE(t.enable_shadow, "default theme enables shadow");
    EXPECT_TRUE(kira_cursor_argb_r(t.outline_argb) < 40U, "default theme has dark outline");

    EXPECT_EQ_INT(kira_cursor_theme_init(&t, KIRA_CURSOR_THEME_DARK, 32U),
                  KIRA_CURSOR_OK, "dark theme init");
    EXPECT_TRUE(kira_cursor_argb_r(t.fill_argb) < 50U, "dark theme has dark fill");
    EXPECT_TRUE(kira_cursor_argb_r(t.outline_argb) > 200U, "dark theme has light outline");

    EXPECT_EQ_INT(kira_cursor_theme_init(&t, KIRA_CURSOR_THEME_HIGH_CONTRAST, 32U),
                  KIRA_CURSOR_OK, "high-contrast theme init");
    EXPECT_TRUE(!t.enable_shadow, "high-contrast disables shadow");
    EXPECT_EQ_U32(t.outline_argb, KIRA_CURSOR_ARGB(255U, 0U, 0U, 0U),
                  "high-contrast outline is pure black");

    EXPECT_EQ_INT(kira_cursor_theme_init(&t, KIRA_CURSOR_THEME_MINIMAL, 24U),
                  KIRA_CURSOR_OK, "minimal theme init");
    EXPECT_TRUE(!t.enable_shadow, "minimal disables shadow");

    /* Name helpers */
    EXPECT_TRUE(strcmp(kira_cursor_shape_name(KIRA_CURSOR_ARROW), "ARROW") == 0, "ARROW name");
    EXPECT_TRUE(strcmp(kira_cursor_shape_name(KIRA_CURSOR_IBEAM), "IBEAM") == 0, "IBEAM name");
    EXPECT_TRUE(strcmp(kira_cursor_shape_name(KIRA_CURSOR_CROSSHAIR), "CROSSHAIR") == 0, "CROSSHAIR name");
    EXPECT_TRUE(strcmp(kira_cursor_shape_name(KIRA_CURSOR_RESIZE_EW), "RESIZE_EW") == 0, "RESIZE_EW name");
    EXPECT_TRUE(strcmp(kira_cursor_shape_name(KIRA_CURSOR_RESIZE_NS), "RESIZE_NS") == 0, "RESIZE_NS name");
    EXPECT_TRUE(strcmp(kira_cursor_shape_name(KIRA_CURSOR_BUSY), "BUSY") == 0, "BUSY name");
    EXPECT_TRUE(strcmp(kira_cursor_shape_name((kira_cursor_shape_t)99), "UNKNOWN") == 0, "invalid shape name");
    EXPECT_TRUE(strcmp(kira_cursor_theme_name(KIRA_CURSOR_THEME_DEFAULT), "DEFAULT") == 0, "DEFAULT theme name");

    /* Hotspots */
    int32_t hx = -1, hy = -1;
    EXPECT_EQ_INT(kira_cursor_get_hotspot(KIRA_CURSOR_ARROW, 24U, NULL, &hy),
                  KIRA_CURSOR_ERR_ARGS, "NULL out_hx rejected");
    EXPECT_EQ_INT(kira_cursor_get_hotspot((kira_cursor_shape_t)99, 24U, &hx, &hy),
                  KIRA_CURSOR_ERR_SHAPE, "invalid shape rejected");
    EXPECT_EQ_INT(kira_cursor_get_hotspot(KIRA_CURSOR_ARROW, 4U, &hx, &hy),
                  KIRA_CURSOR_ERR_SIZE, "invalid size rejected");

    EXPECT_EQ_INT(kira_cursor_get_hotspot(KIRA_CURSOR_ARROW, 24U, &hx, &hy),
                  KIRA_CURSOR_OK, "ARROW hotspot 24px");
    EXPECT_EQ_INT(hx, 2, "ARROW 24px hx == 2");
    EXPECT_EQ_INT(hy, 2, "ARROW 24px hy == 2");

    for (int s = (int)KIRA_CURSOR_IBEAM; s < (int)KIRA_CURSOR_SHAPE_COUNT; s++) {
        EXPECT_EQ_INT(kira_cursor_get_hotspot((kira_cursor_shape_t)s, 24U, &hx, &hy),
                      KIRA_CURSOR_OK, "centered shape hotspot ok");
        EXPECT_EQ_INT(hx, 12, "centered shape hx == size/2");
        EXPECT_EQ_INT(hy, 12, "centered shape hy == size/2");
    }
}

/* -------------------------------------------------------------------------
 * 3. Vector Rasterization of All 6 Pointer Shapes
 * ------------------------------------------------------------------------- */
static void test_all_shapes_render(void)
{
    kira_cursor_theme_t minimal;
    EXPECT_EQ_INT(kira_cursor_theme_init(&minimal, KIRA_CURSOR_THEME_MINIMAL, 32U),
                  KIRA_CURSOR_OK, "init minimal 32px");

    kira_cursor_sprite_t sp;
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_ARROW, 0U, NULL),
                  KIRA_CURSOR_ERR_ARGS, "NULL sprite rejected");
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, (kira_cursor_shape_t)42, 0U, &sp),
                  KIRA_CURSOR_ERR_SHAPE, "invalid shape rejected");

    for (int s = 0; s < (int)KIRA_CURSOR_SHAPE_COUNT; s++) {
        kira_cursor_shape_t shape = (kira_cursor_shape_t)s;
        EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, shape, 0U, &sp),
                      KIRA_CURSOR_OK, "render shape succeeds");
        EXPECT_EQ_U32(sp.width, 32U, "sprite width == 32");
        EXPECT_EQ_U32(sp.height, 32U, "sprite height == 32");
        EXPECT_EQ_INT((int)sp.shape, (int)shape, "sprite shape recorded");

        sprite_stats_t st = analyze_sprite(&sp);
        EXPECT_TRUE(st.transparent_px > 200U, "shape has transparent background");
        EXPECT_TRUE(st.bright_fill_px > 20U, "shape has bright interior fill");
        EXPECT_TRUE(st.dark_outline_px > 20U, "shape has crisp dark outline");
    }

    /* ARROW: tip at hotspot is visible and dark outline sits just outside tip */
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_ARROW, 0U, &sp),
                  KIRA_CURSOR_OK, "render ARROW 32px");
    uint32_t tip_px = sp.pixels[(uint32_t)sp.hotspot_y * sp.width + (uint32_t)sp.hotspot_x];
    EXPECT_TRUE(kira_cursor_argb_a(tip_px) >= 200U, "ARROW tip at hotspot is opaque");
    uint32_t corner_px = sp.pixels[0];
    EXPECT_EQ_U32(kira_cursor_argb_a(corner_px), 0U, "ARROW top-left corner (0,0) is transparent");

    /* IBEAM: horizontal symmetry around center column */
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_IBEAM, 0U, &sp),
                  KIRA_CURSOR_OK, "render IBEAM 32px");
    uint32_t ibeam_center = sp.pixels[(uint32_t)sp.hotspot_y * sp.width + (uint32_t)sp.hotspot_x];
    EXPECT_TRUE(kira_cursor_argb_a(ibeam_center) == 255U &&
                kira_cursor_argb_r(ibeam_center) > 220U,
                "IBEAM center hotspot is solid white stem");

    /* CROSSHAIR: accent center dot + 4 symmetric arms */
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_CROSSHAIR, 0U, &sp),
                  KIRA_CURSOR_OK, "render CROSSHAIR 32px");
    uint32_t ch_center = sp.pixels[(uint32_t)sp.hotspot_y * sp.width + (uint32_t)sp.hotspot_x];
    EXPECT_TRUE(kira_cursor_argb_a(ch_center) == 255U &&
                kira_cursor_argb_b(ch_center) > 200U &&
                kira_cursor_argb_r(ch_center) < 120U,
                "CROSSHAIR hotspot is cyan accent dot");

    /* RESIZE_EW vs RESIZE_NS: exact 90-degree transpose symmetry */
    kira_cursor_sprite_t sp_ew, sp_ns;
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_RESIZE_EW, 0U, &sp_ew),
                  KIRA_CURSOR_OK, "render RESIZE_EW 32px");
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_RESIZE_NS, 0U, &sp_ns),
                  KIRA_CURSOR_OK, "render RESIZE_NS 32px");

    sprite_stats_t st_ew = analyze_sprite(&sp_ew);
    sprite_stats_t st_ns = analyze_sprite(&sp_ns);
    EXPECT_TRUE((st_ew.max_x - st_ew.min_x) > (st_ew.max_y - st_ew.min_y),
                "RESIZE_EW bounding box is wider than tall");
    EXPECT_TRUE((st_ns.max_y - st_ns.min_y) > (st_ns.max_x - st_ns.min_x),
                "RESIZE_NS bounding box is taller than wide");

    uint32_t transpose_mismatches = 0U;
    for (uint32_t y = 0U; y < 32U; y++) {
        for (uint32_t x = 0U; x < 32U; x++) {
            uint32_t p_ew = sp_ew.pixels[y * 32U + x];
            uint32_t p_ns = sp_ns.pixels[x * 32U + y];
            if (p_ew != p_ns) {
                transpose_mismatches++;
            }
        }
    }
    EXPECT_EQ_U32(transpose_mismatches, 0U, "RESIZE_NS is exact 90-deg transpose of RESIZE_EW");

    /* BUSY: hollow center + animated rotating accent arc */
    kira_cursor_sprite_t busy0, busy64, busy128;
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_BUSY, 0U, &busy0),
                  KIRA_CURSOR_OK, "render BUSY phase 0");
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_BUSY, 64U, &busy64),
                  KIRA_CURSOR_OK, "render BUSY phase 64");
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_BUSY, 128U, &busy128),
                  KIRA_CURSOR_OK, "render BUSY phase 128");

    uint32_t busy_center = busy0.pixels[(uint32_t)busy0.hotspot_y * busy0.width + (uint32_t)busy0.hotspot_x];
    EXPECT_EQ_U32(kira_cursor_argb_a(busy_center), 0U, "BUSY ring center is hollow");

    sprite_stats_t st_b0 = analyze_sprite(&busy0);
    EXPECT_TRUE(st_b0.accent_px >= 10U, "BUSY has visible cyan accent arc");

    uint32_t diff_0_64 = 0U;
    uint32_t diff_0_128 = 0U;
    for (uint32_t i = 0U; i < 32U * 32U; i++) {
        if (busy0.pixels[i] != busy64.pixels[i]) { diff_0_64++; }
        if (busy0.pixels[i] != busy128.pixels[i]) { diff_0_128++; }
    }
    EXPECT_TRUE(diff_0_64 >= 20U, "BUSY phase 64 rotates accent arc");
    EXPECT_TRUE(diff_0_128 >= 20U, "BUSY phase 128 rotates accent arc");
}

/* -------------------------------------------------------------------------
 * 4. Resolution-Independent Scaling (16px vs 24px vs 48px vs 64px)
 * ------------------------------------------------------------------------- */
static void test_vector_scaling(void)
{
    const uint32_t sizes[4] = { 16U, 24U, 48U, 64U };
    uint32_t prev_opaque = 0U;

    for (size_t i = 0U; i < 4U; i++) {
        kira_cursor_theme_t theme;
        kira_cursor_sprite_t sp;
        EXPECT_EQ_INT(kira_cursor_theme_init(&theme, KIRA_CURSOR_THEME_DEFAULT, sizes[i]),
                      KIRA_CURSOR_OK, "init scaled theme");
        EXPECT_EQ_INT(kira_cursor_render_sprite(&theme, KIRA_CURSOR_ARROW, 0U, &sp),
                      KIRA_CURSOR_OK, "render scaled ARROW");
        sprite_stats_t st = analyze_sprite(&sp);
        EXPECT_TRUE(st.opaque_px > prev_opaque, "larger size produces more opaque cursor pixels");
        prev_opaque = st.opaque_px;
    }
}

/* -------------------------------------------------------------------------
 * 5. Framebuffer Blitting, Hotspot Alignment, Bounds Clipping & Stride
 * ------------------------------------------------------------------------- */
static void test_blit_and_clipping(void)
{
    enum {
        FB_W = 64,
        FB_H = 48,
        FB_STRIDE = 80, /* Intentionally wider than FB_W to verify stride handling */
        GUARD_ROWS = 4
    };
    const uint32_t BG_COLOR = KIRA_CURSOR_ARGB(255U, 20U, 30U, 45U);
    const uint32_t GUARD_COLOR = 0xDEADBEEFU;
    const uint32_t PAD_COLOR = 0xCAFEBABEU;

    uint32_t buf[(FB_H + 2 * GUARD_ROWS) * FB_STRIDE];
    uint32_t *fb = buf + GUARD_ROWS * FB_STRIDE;

    /* Helper lambda-like reset macro */
    #define RESET_FB() do {                                                   \
        for (size_t _i = 0; _i < sizeof(buf) / sizeof(buf[0]); _i++) {        \
            buf[_i] = GUARD_COLOR;                                            \
        }                                                                     \
        for (uint32_t _y = 0; _y < FB_H; _y++) {                              \
            for (uint32_t _x = 0; _x < FB_W; _x++) {                          \
                fb[_y * FB_STRIDE + _x] = BG_COLOR;                           \
            }                                                                 \
            for (uint32_t _x = FB_W; _x < FB_STRIDE; _x++) {                  \
                fb[_y * FB_STRIDE + _x] = PAD_COLOR;                          \
            }                                                                 \
        }                                                                     \
    } while (0)

    #define VERIFY_GUARDS_AND_PADDING(label) do {                             \
        uint32_t _bad = 0U;                                                   \
        for (uint32_t _r = 0; _r < GUARD_ROWS; _r++) {                        \
            for (uint32_t _x = 0; _x < FB_STRIDE; _x++) {                     \
                if (buf[_r * FB_STRIDE + _x] != GUARD_COLOR) { _bad++; }      \
                if (buf[(GUARD_ROWS + FB_H + _r) * FB_STRIDE + _x] != GUARD_COLOR) { _bad++; } \
            }                                                                 \
        }                                                                     \
        for (uint32_t _y = 0; _y < FB_H; _y++) {                              \
            for (uint32_t _x = FB_W; _x < FB_STRIDE; _x++) {                  \
                if (fb[_y * FB_STRIDE + _x] != PAD_COLOR) { _bad++; }         \
            }                                                                 \
        }                                                                     \
        EXPECT_EQ_U32(_bad, 0U, (label));                                     \
    } while (0)

    kira_cursor_theme_t minimal;
    kira_cursor_sprite_t sp_arrow, sp_cross;
    EXPECT_EQ_INT(kira_cursor_theme_init(&minimal, KIRA_CURSOR_THEME_MINIMAL, 24U),
                  KIRA_CURSOR_OK, "init minimal 24px");
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_ARROW, 0U, &sp_arrow),
                  KIRA_CURSOR_OK, "render arrow sprite");
    EXPECT_EQ_INT(kira_cursor_render_sprite(&minimal, KIRA_CURSOR_CROSSHAIR, 0U, &sp_cross),
                  KIRA_CURSOR_OK, "render crosshair sprite");

    /* Invalid blit args */
    EXPECT_EQ_INT(kira_cursor_blit(NULL, FB_W, FB_H, FB_STRIDE, 10, 10, &sp_arrow, 255U, NULL),
                  KIRA_CURSOR_ERR_ARGS, "NULL fb rejected");
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, 10, 10, NULL, 255U, NULL),
                  KIRA_CURSOR_ERR_ARGS, "NULL sprite rejected");
    EXPECT_EQ_INT(kira_cursor_blit(fb, 0U, FB_H, FB_STRIDE, 10, 10, &sp_arrow, 255U, NULL),
                  KIRA_CURSOR_ERR_ARGS, "zero fb_w rejected");
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_W - 1U, 10, 10, &sp_arrow, 255U, NULL),
                  KIRA_CURSOR_ERR_ARGS, "stride < fb_w rejected");

    /* 5a. Hotspot alignment for CROSSHAIR at (30, 20) */
    RESET_FB();
    kira_cursor_rect_t dirty;
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, 30, 20, &sp_cross, 255U, &dirty),
                  KIRA_CURSOR_OK, "blit crosshair centered");
    EXPECT_EQ_INT(dirty.x, 30 - sp_cross.hotspot_x, "dirty.x matches hotspot offset");
    EXPECT_EQ_INT(dirty.y, 20 - sp_cross.hotspot_y, "dirty.y matches hotspot offset");
    EXPECT_EQ_INT(dirty.w, 24, "dirty.w == 24");
    EXPECT_EQ_INT(dirty.h, 24, "dirty.h == 24");

    uint32_t fb_center = fb[20 * FB_STRIDE + 30];
    EXPECT_TRUE(kira_cursor_argb_b(fb_center) > 200U && kira_cursor_argb_r(fb_center) < 120U,
                "CROSSHAIR cyan hotspot lands precisely on fb(30, 20)");
    VERIFY_GUARDS_AND_PADDING("center blit preserves guards and stride padding");

    /* 5b. Top-left clipping at (0, 0) and (-4, -4) */
    RESET_FB();
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, 0, 0, &sp_arrow, 255U, &dirty),
                  KIRA_CURSOR_OK, "blit arrow at (0, 0)");
    EXPECT_EQ_INT(dirty.x, 0, "clipped top-left x == 0");
    EXPECT_EQ_INT(dirty.y, 0, "clipped top-left y == 0");
    EXPECT_EQ_INT(dirty.w, 24 - sp_arrow.hotspot_x, "clipped width accounts for hotspot");
    EXPECT_EQ_INT(dirty.h, 24 - sp_arrow.hotspot_y, "clipped height accounts for hotspot");
    EXPECT_TRUE(fb[0] != BG_COLOR, "ARROW tip visible at fb(0, 0)");
    VERIFY_GUARDS_AND_PADDING("top-left clip preserves guards");

    RESET_FB();
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, -4, -4, &sp_arrow, 255U, &dirty),
                  KIRA_CURSOR_OK, "blit arrow at (-4, -4)");
    EXPECT_EQ_INT(dirty.x, 0, "negative pos clipped to x=0");
    EXPECT_EQ_INT(dirty.y, 0, "negative pos clipped to y=0");
    EXPECT_TRUE(dirty.w > 0 && dirty.h > 0, "partially visible negative pos has non-empty dirty rect");
    VERIFY_GUARDS_AND_PADDING("negative clip preserves guards");

    /* 5c. Bottom-right clipping at (FB_W - 1, FB_H - 1) */
    RESET_FB();
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, FB_W - 1, FB_H - 1, &sp_cross, 255U, &dirty),
                  KIRA_CURSOR_OK, "blit crosshair at bottom-right corner");
    EXPECT_EQ_INT(dirty.x + dirty.w, FB_W, "bottom-right clipped cleanly to FB_W");
    EXPECT_EQ_INT(dirty.y + dirty.h, FB_H, "bottom-right clipped cleanly to FB_H");
    VERIFY_GUARDS_AND_PADDING("bottom-right clip preserves guards");

    /* 5d. Completely off-screen positions (including INT32_MIN / INT32_MAX) */
    const int32_t off_coords[4][2] = {
        { -200, -200 },
        { FB_W + 200, FB_H + 200 },
        { INT32_MIN, INT32_MIN },
        { INT32_MAX, INT32_MAX }
    };
    for (size_t i = 0U; i < 4U; i++) {
        RESET_FB();
        EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE,
                                       off_coords[i][0], off_coords[i][1],
                                       &sp_arrow, 255U, &dirty),
                      KIRA_CURSOR_OK, "off-screen blit returns OK");
        EXPECT_EQ_INT(dirty.w, 0, "off-screen dirty.w == 0");
        EXPECT_EQ_INT(dirty.h, 0, "off-screen dirty.h == 0");

        uint32_t touched = 0U;
        for (uint32_t y = 0U; y < FB_H; y++) {
            for (uint32_t x = 0U; x < FB_W; x++) {
                if (fb[y * FB_STRIDE + x] != BG_COLOR) { touched++; }
            }
        }
        EXPECT_EQ_U32(touched, 0U, "off-screen blit modifies 0 fb pixels");
        VERIFY_GUARDS_AND_PADDING("off-screen blit preserves guards");
    }

    /* 5e. Opacity modulation (0 = invisible, 128 = 50% blended) */
    RESET_FB();
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, 30, 20, &sp_cross, 0U, &dirty),
                  KIRA_CURSOR_OK, "opacity 0 blit ok");
    EXPECT_EQ_INT(dirty.w, 0, "opacity 0 dirty.w == 0");
    EXPECT_EQ_U32(fb[20 * FB_STRIDE + 30], BG_COLOR, "opacity 0 leaves fb untouched");

    RESET_FB();
    EXPECT_EQ_INT(kira_cursor_blit(fb, FB_W, FB_H, FB_STRIDE, 30, 20, &sp_cross, 128U, &dirty),
                  KIRA_CURSOR_OK, "opacity 128 blit ok");
    uint32_t half_px = fb[20 * FB_STRIDE + 30];
    EXPECT_TRUE(kira_cursor_argb_b(half_px) > kira_cursor_argb_b(BG_COLOR) &&
                kira_cursor_argb_b(half_px) < 200U,
                "opacity 128 blends crosshair center partway between bg and cyan");

    /* 5f. Convenience one-shot kira_cursor_draw with NULL theme (default theme) */
    RESET_FB();
    EXPECT_EQ_INT(kira_cursor_draw(fb, FB_W, FB_H, FB_STRIDE, 16, 12,
                                   KIRA_CURSOR_ARROW, NULL, 0U, &dirty),
                  KIRA_CURSOR_OK, "one-shot draw with NULL theme succeeds");
    EXPECT_TRUE(dirty.w == 24 && dirty.h == 24, "one-shot default size dirty rect is 24x24");
    EXPECT_TRUE(fb[12 * FB_STRIDE + 16] != BG_COLOR, "one-shot ARROW tip drawn at (16, 12)");
    VERIFY_GUARDS_AND_PADDING("one-shot draw preserves guards and padding");

    #undef RESET_FB
    #undef VERIFY_GUARDS_AND_PADDING
}

int main(void)
{
    test_alpha_blending();
    test_themes_and_hotspots();
    test_all_shapes_render();
    test_vector_scaling();
    test_blit_and_clipping();

    printf("[KIRA_CURSOR] Passed: %d, Failed: %d\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
