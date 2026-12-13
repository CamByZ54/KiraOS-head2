#ifndef KIRA_ANNOTATE_H
#define KIRA_ANNOTATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 ARGB32 Screenshot Annotation & Privacy Redaction Engine
 * Pure C11, 100% self-contained, zero external libraries, zero -lm dependency.
 *
 * Operates directly on caller-supplied packed ARGB32 framebuffers
 * (0xAARRGGBB, row-major uint32_t *fb of dimensions w x h):
 *   - Porter-Duff SRC_OVER exact integer alpha blending
 *   - Alpha-blended highlight boxes
 *   - Solid privacy-redaction bars
 *   - Pixelate / mosaic privacy-redaction rectangles (block size 8..16 px)
 *   - Outlined callout frames (non-overlapping border + optional tinted fill)
 *   - Integer Bresenham lines & directional arrows with strict bounds clipping
 *   - Batch annotation pipeline for multi-layer screenshot markup
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Pixelate / mosaic redaction block-size bounds (inclusive) */
#define KIRA_ANNOT_MOSAIC_MIN_BLOCK    8U
#define KIRA_ANNOT_MOSAIC_MAX_BLOCK    16U

/* Dimension & stroke safety caps */
#define KIRA_ANNOT_MAX_DIM             32768U
#define KIRA_ANNOT_MAX_THICKNESS       64U
#define KIRA_ANNOT_DEFAULT_ARROW_HEAD  12U
#define KIRA_ANNOT_MAX_ARROW_HEAD      256U

/* Common ARGB32 preset colors */
#define KIRA_ANNOT_COLOR_HIGHLIGHT_YELLOW  0x80FFE600U
#define KIRA_ANNOT_COLOR_HIGHLIGHT_CYAN    0x6600E5FFU
#define KIRA_ANNOT_COLOR_CALLOUT_RED       0xFFFF3B30U
#define KIRA_ANNOT_COLOR_CALLOUT_BLUE      0xFF0A84FFU
#define KIRA_ANNOT_COLOR_REDACT_BLACK      0xFF000000U

/* Status / error codes */
typedef enum {
    KIRA_ANNOT_OK        =  0,
    KIRA_ANNOT_ERR_ARGS  = -1,
    KIRA_ANNOT_ERR_RANGE = -2,
    KIRA_ANNOT_ERR_OP    = -3
} kira_annot_status_t;

/* Clipped integer rectangle */
typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_annot_rect_t;

/* Batch annotation operation kinds */
typedef enum {
    KIRA_ANNOT_OP_HIGHLIGHT    = 1,
    KIRA_ANNOT_OP_PIXELATE     = 2,
    KIRA_ANNOT_OP_REDACT_SOLID = 3,
    KIRA_ANNOT_OP_CALLOUT      = 4,
    KIRA_ANNOT_OP_LINE         = 5,
    KIRA_ANNOT_OP_ARROW        = 6
} kira_annot_op_type_t;

/* Batch annotation operation descriptor */
typedef struct {
    kira_annot_op_type_t type;
    union {
        struct {
            int32_t  x;
            int32_t  y;
            int32_t  w;
            int32_t  h;
            uint32_t argb;
        } rect;
        struct {
            int32_t  x;
            int32_t  y;
            int32_t  w;
            int32_t  h;
            uint32_t block_size;
        } pixelate;
        struct {
            int32_t  x;
            int32_t  y;
            int32_t  w;
            int32_t  h;
            uint32_t thickness;
            uint32_t border_argb;
            uint32_t fill_argb;
        } callout;
        struct {
            int32_t  x0;
            int32_t  y0;
            int32_t  x1;
            int32_t  y1;
            uint32_t thickness;
            uint32_t head_len;
            uint32_t argb;
        } stroke;
    } u;
} kira_annot_op_t;

/* Packed ARGB32 channel helpers */
static inline uint32_t kira_annot_argb(uint8_t a, uint8_t r, uint8_t g, uint8_t b) {
    return ((uint32_t)a << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static inline uint8_t kira_annot_alpha(uint32_t argb) {
    return (uint8_t)((argb >> 24) & 0xFFU);
}

static inline uint8_t kira_annot_red(uint32_t argb) {
    return (uint8_t)((argb >> 16) & 0xFFU);
}

static inline uint8_t kira_annot_green(uint32_t argb) {
    return (uint8_t)((argb >> 8) & 0xFFU);
}

static inline uint8_t kira_annot_blue(uint32_t argb) {
    return (uint8_t)(argb & 0xFFU);
}

/*
 * Porter-Duff SRC_OVER straight-alpha pixel blend (pure integer arithmetic).
 */
uint32_t kira_annot_blend_pixel(uint32_t dst, uint32_t src);

/*
 * Clip a signed rectangle (x, y, rw, rh) to framebuffer bounds [0, fb_w) x [0, fb_h).
 * Returns true if the clipped intersection is non-empty and writes it to out_clipped.
 */
bool kira_annot_clip_rect(int32_t x, int32_t y, int32_t rw, int32_t rh,
                          uint32_t fb_w, uint32_t fb_h,
                          kira_annot_rect_t *out_clipped);

/*
 * Clip a signed line segment (x0, y0)-(x1, y1) to [0, fb_w - 1] x [0, fb_h - 1]
 * using Liang-Barsky parametric clipping. Returns true if any portion lies in-bounds.
 */
bool kira_annot_clip_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1,
                          uint32_t fb_w, uint32_t fb_h,
                          int32_t *ox0, int32_t *oy0,
                          int32_t *ox1, int32_t *oy1);

/*
 * Alpha-blend a single pixel at (x, y). Out-of-bounds coordinates are clipped silently.
 */
kira_annot_status_t kira_annot_put_pixel(uint32_t *fb, uint32_t w, uint32_t h,
                                         int32_t x, int32_t y, uint32_t argb);

/*
 * Draw an alpha-blended highlight rectangle (x, y, rw, rh) onto fb.
 * Coordinates outside [0, w) x [0, h) are strictly clipped.
 */
kira_annot_status_t kira_annot_highlight_rect(uint32_t *fb, uint32_t w, uint32_t h,
                                              int32_t x, int32_t y,
                                              int32_t rw, int32_t rh,
                                              uint32_t argb);

/*
 * Draw a solid privacy-redaction bar (forces opaque alpha 0xFF) over (x, y, rw, rh).
 * Coordinates outside [0, w) x [0, h) are strictly clipped.
 */
kira_annot_status_t kira_annot_redact_solid(uint32_t *fb, uint32_t w, uint32_t h,
                                            int32_t x, int32_t y,
                                            int32_t rw, int32_t rh,
                                            uint32_t argb);

/*
 * Pixelate / mosaic privacy-redaction rectangle over (x, y, rw, rh).
 * block_size MUST be in [KIRA_ANNOT_MOSAIC_MIN_BLOCK, KIRA_ANNOT_MOSAIC_MAX_BLOCK] (8..16 px);
 * returns KIRA_ANNOT_ERR_RANGE otherwise.
 * Each tile is replaced by the exact rounded arithmetic mean of its ARGB channels.
 */
kira_annot_status_t kira_annot_pixelate_rect(uint32_t *fb, uint32_t w, uint32_t h,
                                             int32_t x, int32_t y,
                                             int32_t rw, int32_t rh,
                                             uint32_t block_size);

/*
 * Draw an outlined callout frame around (x, y, rw, rh) with border thickness
 * in [1, KIRA_ANNOT_MAX_THICKNESS]. Border strips never overlap at corners
 * (preventing double alpha-blending). If fill_argb has alpha > 0, the interior
 * inside the border is alpha-blended with fill_argb.
 */
kira_annot_status_t kira_annot_callout_frame(uint32_t *fb, uint32_t w, uint32_t h,
                                             int32_t x, int32_t y,
                                             int32_t rw, int32_t rh,
                                             uint32_t thickness,
                                             uint32_t border_argb,
                                             uint32_t fill_argb);

/*
 * Draw a Bresenham line from (x0, y0) to (x1, y1) with stroke thickness
 * in [1, KIRA_ANNOT_MAX_THICKNESS] and alpha-blended ARGB color.
 * Strictly clipped to [0, w) x [0, h).
 */
kira_annot_status_t kira_annot_line(uint32_t *fb, uint32_t w, uint32_t h,
                                    int32_t x0, int32_t y0,
                                    int32_t x1, int32_t y1,
                                    uint32_t thickness, uint32_t argb);

/*
 * Draw a directional Bresenham arrow from (x0, y0) pointing to (x1, y1)
 * with stroke thickness in [1, KIRA_ANNOT_MAX_THICKNESS] and arrowhead wing
 * length head_len (0 uses KIRA_ANNOT_DEFAULT_ARROW_HEAD; max KIRA_ANNOT_MAX_ARROW_HEAD).
 * Strictly clipped to [0, w) x [0, h).
 */
kira_annot_status_t kira_annot_arrow(uint32_t *fb, uint32_t w, uint32_t h,
                                     int32_t x0, int32_t y0,
                                     int32_t x1, int32_t y1,
                                     uint32_t thickness, uint32_t head_len,
                                     uint32_t argb);

/*
 * Execute a sequence of annotation/redaction operations in order.
 * Stops on the first error and optionally writes the number of completed ops to out_applied.
 */
kira_annot_status_t kira_annot_apply_batch(uint32_t *fb, uint32_t w, uint32_t h,
                                           const kira_annot_op_t *ops, size_t count,
                                           size_t *out_applied);

/* Human-readable status string */
const char *kira_annot_strerror(kira_annot_status_t st);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANNOTATE_H */
