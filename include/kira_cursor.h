#ifndef KIRA_CURSOR_H
#define KIRA_CURSOR_H

/*
 * KiraOS v2.0.0 — ARGB32 Vector Cursor & Pointer Theme Renderer
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 * Rasterizes crisp, resolution-independent vector pointer shapes with dark
 * outlines, optional soft drop shadows, and exact hotspot offsets into ARGB32
 * (0xAARRGGBB) sprites, and composites them with bounds-clipped Porter-Duff
 * source-over alpha blending onto caller-supplied uint32_t *fb framebuffers.
 *
 * Supported pointer shapes:
 *   - KIRA_CURSOR_ARROW      : Classic angled vector pointer (hotspot at tip)
 *   - KIRA_CURSOR_IBEAM      : Text-selection I-beam with serifs (center hotspot)
 *   - KIRA_CURSOR_CROSSHAIR  : Precision 4-arm crosshair + center dot (center hotspot)
 *   - KIRA_CURSOR_RESIZE_EW  : Horizontal double-headed resize arrow (center hotspot)
 *   - KIRA_CURSOR_RESIZE_NS  : Vertical double-headed resize arrow (center hotspot)
 *   - KIRA_CURSOR_BUSY       : Animated orbital ring spinner (center hotspot)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CURSOR_VERSION         "2.0.0"

/* Status / error codes */
#define KIRA_CURSOR_OK               0
#define KIRA_CURSOR_ERR_ARGS        -1
#define KIRA_CURSOR_ERR_SHAPE       -2
#define KIRA_CURSOR_ERR_SIZE        -3
#define KIRA_CURSOR_ERR_BOUNDS      -4

/* Cursor rasterization size bounds (pixels per side) */
#define KIRA_CURSOR_MIN_SIZE        12U
#define KIRA_CURSOR_DEFAULT_SIZE    24U
#define KIRA_CURSOR_MAX_SIZE        64U

/* Pack / unpack ARGB32 (0xAARRGGBB) channels */
#define KIRA_CURSOR_ARGB(a, r, g, b) \
    (((uint32_t)((a) & 0xFFU) << 24) | \
     ((uint32_t)((r) & 0xFFU) << 16) | \
     ((uint32_t)((g) & 0xFFU) << 8)  | \
     ((uint32_t)((b) & 0xFFU)))

static inline uint8_t kira_cursor_argb_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_cursor_argb_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_cursor_argb_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_cursor_argb_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* Built-in pointer shapes */
typedef enum {
    KIRA_CURSOR_ARROW = 0,
    KIRA_CURSOR_IBEAM = 1,
    KIRA_CURSOR_CROSSHAIR = 2,
    KIRA_CURSOR_RESIZE_EW = 3,
    KIRA_CURSOR_RESIZE_NS = 4,
    KIRA_CURSOR_BUSY = 5,
    KIRA_CURSOR_SHAPE_COUNT = 6
} kira_cursor_shape_t;

/* Built-in pointer theme presets */
typedef enum {
    KIRA_CURSOR_THEME_DEFAULT = 0,       /* Crisp white fill, dark outline, cyan accent */
    KIRA_CURSOR_THEME_DARK = 1,          /* Obsidian fill, light outline, mint accent */
    KIRA_CURSOR_THEME_HIGH_CONTRAST = 2, /* High-visibility yellow fill, thick black outline */
    KIRA_CURSOR_THEME_MINIMAL = 3,       /* Flat white fill, dark outline, no shadow */
    KIRA_CURSOR_THEME_COUNT = 4
} kira_cursor_theme_preset_t;

/* Pointer theme configuration */
typedef struct {
    uint32_t fill_argb;       /* Primary interior fill color */
    uint32_t outline_argb;    /* Contrasting outline color (dark in default theme) */
    uint32_t accent_argb;     /* Accent color (BUSY spinner arc & crosshair center) */
    uint32_t shadow_argb;     /* Drop shadow color (used when enable_shadow == true) */
    uint32_t size_px;         /* Canvas size in pixels [KIRA_CURSOR_MIN_SIZE..MAX_SIZE] */
    float    outline_px;      /* Outline thickness in pixels (clamped to [0.75, 3.0]) */
    int8_t   shadow_dx;       /* Drop shadow horizontal offset in pixels */
    int8_t   shadow_dy;       /* Drop shadow vertical offset in pixels */
    bool     enable_shadow;   /* Enable soft drop shadow beneath the outline */
} kira_cursor_theme_t;

/* Signed pixel-space rectangle (clipped dirty region returned by blit/draw) */
typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_cursor_rect_t;

/* Rasterized ARGB32 cursor sprite (self-contained, zero heap allocation) */
typedef struct {
    uint32_t            width;
    uint32_t            height;
    int32_t             hotspot_x;
    int32_t             hotspot_y;
    kira_cursor_shape_t shape;
    uint8_t             anim_phase;
    uint32_t            pixels[KIRA_CURSOR_MAX_SIZE * KIRA_CURSOR_MAX_SIZE];
} kira_cursor_sprite_t;

/*
 * Porter-Duff source-over ARGB32 alpha blending (non-premultiplied 0xAARRGGBB).
 */
uint32_t kira_cursor_blend_over(uint32_t dst, uint32_t src);

/*
 * Populates a theme structure with a built-in KiraOS preset.
 * If size_px == 0, KIRA_CURSOR_DEFAULT_SIZE is used.
 * Returns KIRA_CURSOR_OK, KIRA_CURSOR_ERR_ARGS, or KIRA_CURSOR_ERR_SIZE.
 */
int kira_cursor_theme_init(kira_cursor_theme_t *theme,
                           kira_cursor_theme_preset_t preset,
                           uint32_t size_px);

/*
 * Returns the human-readable name for a cursor shape or theme preset.
 */
const char *kira_cursor_shape_name(kira_cursor_shape_t shape);
const char *kira_cursor_theme_name(kira_cursor_theme_preset_t preset);

/*
 * Computes the hotspot pixel offset (out_hx, out_hy) within a cursor sprite
 * of dimension size_px x size_px for the requested shape.
 * Returns KIRA_CURSOR_OK, KIRA_CURSOR_ERR_ARGS, KIRA_CURSOR_ERR_SHAPE,
 * or KIRA_CURSOR_ERR_SIZE.
 */
int kira_cursor_get_hotspot(kira_cursor_shape_t shape,
                            uint32_t size_px,
                            int32_t *out_hx,
                            int32_t *out_hy);

/*
 * Rasterizes a vector cursor shape using the supplied theme into out_sprite.
 * If theme == NULL, KIRA_CURSOR_THEME_DEFAULT at KIRA_CURSOR_DEFAULT_SIZE is used.
 * anim_phase (0..255) controls animation rotation for KIRA_CURSOR_BUSY.
 * Returns KIRA_CURSOR_OK or a negative KIRA_CURSOR_ERR_* code.
 */
int kira_cursor_render_sprite(const kira_cursor_theme_t *theme,
                              kira_cursor_shape_t shape,
                              uint8_t anim_phase,
                              kira_cursor_sprite_t *out_sprite);

/*
 * Blits a rasterized cursor sprite onto a caller-supplied ARGB32 framebuffer
 * such that (sprite->hotspot_x, sprite->hotspot_y) aligns with (cursor_x, cursor_y).
 * Performs strict bounds clipping and Porter-Duff source-over alpha blending
 * modulated by opacity (0 = invisible, 255 = full sprite alpha).
 * If out_dirty != NULL, writes the clipped framebuffer rectangle modified
 * (w=0, h=0 if completely clipped or opacity == 0).
 * Returns KIRA_CURSOR_OK or KIRA_CURSOR_ERR_ARGS.
 */
int kira_cursor_blit(uint32_t *fb,
                     uint32_t fb_w,
                     uint32_t fb_h,
                     uint32_t fb_stride_px,
                     int32_t cursor_x,
                     int32_t cursor_y,
                     const kira_cursor_sprite_t *sprite,
                     uint8_t opacity,
                     kira_cursor_rect_t *out_dirty);

/*
 * Convenience one-shot helper: rasterizes the requested vector cursor shape
 * and blits it onto fb at (cursor_x, cursor_y) with full opacity (255).
 * If theme == NULL, uses KIRA_CURSOR_THEME_DEFAULT at KIRA_CURSOR_DEFAULT_SIZE.
 * Returns KIRA_CURSOR_OK or a negative KIRA_CURSOR_ERR_* code.
 */
int kira_cursor_draw(uint32_t *fb,
                     uint32_t fb_w,
                     uint32_t fb_h,
                     uint32_t fb_stride_px,
                     int32_t cursor_x,
                     int32_t cursor_y,
                     kira_cursor_shape_t shape,
                     const kira_cursor_theme_t *theme,
                     uint8_t anim_phase,
                     kira_cursor_rect_t *out_dirty);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CURSOR_H */
