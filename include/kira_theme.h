#ifndef KIRA_THEME_H
#define KIRA_THEME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_THEME_VERSION          "0.6.0"
#define KIRA_DPI_BASE               96U
#define KIRA_DPI_SCALE_MIN          0.5f
#define KIRA_DPI_SCALE_MAX          4.0f

#define KIRA_THEME_DEFAULT_TOPBAR_H 32
#define KIRA_THEME_DEFAULT_DOCK_H   64
#define KIRA_THEME_DEFAULT_GAP      12

/* Pack 8-bit channels into 0xAARRGGBB */
#define KIRA_ARGB(a, r, g, b) \
    (((uint32_t)(a) << 24) | ((uint32_t)(r) << 16) | ((uint32_t)(g) << 8) | (uint32_t)(b))

static inline uint8_t kira_argb_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_argb_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_argb_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_argb_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* Flagship KiraOS v0.6.0 glassmorphic theme identifiers */
typedef enum {
    SILK_AURORA_DARK = 0,
    SILK_AURORA_LIGHT = 1,
    OLED_MIDNIGHT = 2,
    KIRA_THEME_COUNT
} kira_theme_id_t;

/* Curated WCAG-AA accent palette identifiers */
typedef enum {
    KIRA_ACCENT_AURORA_CYAN = 0,
    KIRA_ACCENT_COBALT      = 1,
    KIRA_ACCENT_EMERALD     = 2,
    KIRA_ACCENT_AMBER       = 3,
    KIRA_ACCENT_ROSE        = 4,
    KIRA_ACCENT_VIOLET      = 5,
    KIRA_ACCENT_COUNT
} kira_accent_id_t;

/* Complete ARGB color & material token set for a KiraOS theme */
typedef struct {
    kira_theme_id_t id;
    const char     *name;
    bool            is_dark;

    /* Glassmorphic surface tokens (0xAARRGGBB) */
    uint32_t surface_base;
    uint32_t surface_elevated;
    uint32_t surface_topbar;
    uint32_t surface_dock;
    uint32_t surface_overlay;

    /* Border & divider tokens (0xAARRGGBB) */
    uint32_t border_subtle;
    uint32_t border_focused;
    uint32_t border_divider;

    /* Aurora accent & semantic tokens (0xAARRGGBB) */
    uint32_t accent_primary;
    uint32_t accent_secondary;
    uint32_t accent_hover;
    uint32_t accent_success;
    uint32_t accent_warning;
    uint32_t accent_danger;

    /* Typography tokens (0xAARRGGBB) */
    uint32_t text_primary;
    uint32_t text_secondary;
    uint32_t text_muted;
    uint32_t text_on_accent;

    /* Unscaled base geometry & blur tokens (at 1.0x / 96 DPI) */
    int32_t  blur_radius_px;
    int32_t  corner_radius_px;
    int32_t  window_gap_px;
    int32_t  border_width_px;
    int32_t  topbar_height_px;
    int32_t  dock_height_px;
} kira_theme_t;

/* Responsive tiling zones */
typedef enum {
    TILE_LEFT = 0,
    TILE_RIGHT,
    TILE_TOP_LEFT,
    TILE_TOP_RIGHT,
    TILE_BOTTOM_LEFT,
    TILE_BOTTOM_RIGHT,
    TILE_MAXIMIZE,
    TILE_CENTER
} kira_tile_zone_t;

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_rect_t;

typedef struct {
    int32_t top;    /* Topbar safe inset in pixels */
    int32_t bottom; /* Dock safe inset in pixels */
    int32_t left;   /* Left edge safe inset in pixels */
    int32_t right;  /* Right edge safe inset in pixels */
} kira_insets_t;

typedef struct {
    int32_t       screen_w;
    int32_t       screen_h;
    kira_insets_t insets;
    int32_t       gap_px;
} kira_tile_config_t;

/* Theme lookup & color utilities */
const kira_theme_t *kira_theme_get(kira_theme_id_t id);
const kira_theme_t *kira_theme_get_by_name(const char *name);
const char         *kira_theme_name(kira_theme_id_t id);
const char         *kira_theme_accent_name(kira_accent_id_t accent_id);
uint32_t            kira_theme_blend_argb(uint32_t dst, uint32_t src);
uint32_t            kira_theme_lerp_argb(uint32_t a, uint32_t b, uint8_t t);

/* DPI scaling helpers */
int32_t kira_theme_scale(int32_t base_px, float dpi_scale);
int32_t kira_theme_scale_from_dpi(int32_t base_px, uint32_t dpi);

/* Responsive tiling layout engine */
kira_tile_config_t kira_theme_make_tile_config(int32_t screen_w,
                                               int32_t screen_h,
                                               const kira_theme_t *theme,
                                               float dpi_scale);
bool kira_theme_calc_work_area(const kira_tile_config_t *cfg, kira_rect_t *out_work);
bool kira_theme_calc_tile(const kira_tile_config_t *cfg,
                          kira_tile_zone_t zone,
                          kira_rect_t *out_rect);

/* Geometry predicates */
bool kira_rect_contains(const kira_rect_t *outer, const kira_rect_t *inner);
bool kira_rect_intersects(const kira_rect_t *a, const kira_rect_t *b);

/* =========================================================================
 * Kira-MTR (4096B Sealed Material Token Registry)
 * ========================================================================= */
#define KIRA_MTR_MAGIC            0x52544D4Bu /* "KMTR" */
#define KIRA_MTR_ABI_VER          1u
#define KIRA_MTR_PAGE_SIZE        4096u
#define KIRA_MTR_WCAG_AA_MIN_X100 450u        /* 4.50:1 WCAG 2.1 AA minimum */

#define KIRA_MTR_FLAG_DARK_MODE     (1u << 0)
#define KIRA_MTR_FLAG_HIGH_CONTRAST (1u << 1)
#define KIRA_MTR_FLAG_WCAG_ADJUSTED (1u << 2)

typedef struct {
    uint32_t magic;
    uint32_t abi_ver;
    uint64_t epoch;
    uint32_t flags;
    uint32_t wcag_contrast_x100;
    uint32_t glass_blur_passes;
    uint32_t bg_argb;
    uint32_t fg_argb;
    uint32_t surface_argb;
    uint32_t accent_argb;
    uint32_t border_argb;
    uint32_t text_muted_argb;
    char     theme_name[32];
    uint8_t  reserved[4096u - 84u];
} kira_mtr_page_t;

_Static_assert(sizeof(kira_mtr_page_t) == 4096u, "kira_mtr_page_t must be exactly 4096 bytes");

/* Multi-theme + WCAG-AA accent resolver */
int kira_theme_resolve(kira_theme_id_t base_id,
                       kira_accent_id_t accent_id,
                       bool high_contrast,
                       uint64_t epoch,
                       kira_theme_t *out_theme,
                       kira_mtr_page_t *out_mtr_opt);

/* WCAG 2.1 contrast & sealed memfd token registry API */
uint32_t kira_mtr_wcag_contrast_x100(uint32_t fg_argb, uint32_t surface_argb);
int      kira_mtr_enforce_wcag_aa(kira_mtr_page_t *page);
int      kira_mtr_build_page(kira_mtr_page_t *out,
                             uint64_t epoch,
                             bool dark_mode,
                             bool high_contrast);
int      kira_mtr_publish_sealed_memfd(const kira_mtr_page_t *page);
int      kira_mtr_format_json(const kira_mtr_page_t *page, char *buf, size_t cap);

#endif /* KIRA_THEME_H */
