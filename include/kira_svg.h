#ifndef KIRA_SVG_H
#define KIRA_SVG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 Lightweight SVG Vector Icon Parser
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses SVG icon documents into a compact, flat renderable shape list for
 * `kira-compositor`:
 *   - `<svg viewBox="x y w h">` (with optional `width`/`height` fallback)
 *   - Geometric primitives: `<rect>` (x, y, width, height, rx, ry),
 *     `<circle>` (cx, cy, r), and `<line>` (x1, y1, x2, y2)
 *   - `<g>` group presentation-attribute inheritance (`fill`, `stroke`,
 *     `stroke-width`, `opacity`, `fill-opacity`, `stroke-opacity`, `style`)
 *   - `#RGB`, `#RRGGBB`, `#RGBA`, `#RRGGBBAA` hex colors, `none`/`transparent`,
 *     and standard SVG named colors
 *   - Stroke width, per-shape and inherited opacity, and compositor viewport
 *     mapping + ARGB8888 / premultiplied-ARGB8888 color packing helpers
 *   - Strict XML/attribute/color/range validation with line/col diagnostics
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_SVG_OK              0
#define KIRA_SVG_ERR_ARGS       -1
#define KIRA_SVG_ERR_NOMEM      -2
#define KIRA_SVG_ERR_SYNTAX     -3
#define KIRA_SVG_ERR_NO_SVG     -4
#define KIRA_SVG_ERR_COLOR      -5
#define KIRA_SVG_ERR_NUMBER     -6
#define KIRA_SVG_ERR_RANGE      -7
#define KIRA_SVG_ERR_DEPTH      -8
#define KIRA_SVG_ERR_IO         -9

/* Maximum nested element depth (e.g., nested <g> groups) */
#define KIRA_SVG_MAX_DEPTH      32U

/* Geometric primitive types */
typedef enum {
    KIRA_SVG_SHAPE_RECT   = 1,
    KIRA_SVG_SHAPE_CIRCLE = 2,
    KIRA_SVG_SHAPE_LINE   = 3
} kira_svg_shape_type_t;

/* RGBA color (8 bits per channel) */
typedef struct {
    uint8_t r;
    uint8_t g;
    uint8_t b;
    uint8_t a;
} kira_svg_color_t;

/* SVG viewBox rectangle */
typedef struct {
    float x;
    float y;
    float width;
    float height;
} kira_svg_viewbox_t;

/* Compact paint/style properties resolved for a renderable shape */
typedef struct {
    kira_svg_color_t fill;
    kira_svg_color_t stroke;
    float            stroke_width;
    float            opacity;         /* Combined element + ancestor opacity [0, 1] */
    float            fill_opacity;    /* Effective fill opacity [0, 1] */
    float            stroke_opacity;  /* Effective stroke opacity [0, 1] */
    bool             has_fill;
    bool             has_stroke;
} kira_svg_style_t;

/* Compact renderable geometric primitive */
typedef struct {
    kira_svg_shape_type_t type;
    kira_svg_style_t      style;
    union {
        struct {
            float x;
            float y;
            float width;
            float height;
            float rx;
            float ry;
        } rect;
        struct {
            float cx;
            float cy;
            float r;
        } circle;
        struct {
            float x1;
            float y1;
            float x2;
            float y2;
        } line;
    } geom;
} kira_svg_shape_t;

/* Parse diagnostic information */
typedef struct {
    int    code;
    size_t line;                      /* 1-based line number (0 if N/A) */
    size_t col;                       /* 1-based column number (0 if N/A) */
    char   msg[128];
} kira_svg_error_t;

/* Uniform scale + translation transform from viewBox to compositor pixels */
typedef struct {
    float scale;
    float offset_x;
    float offset_y;
} kira_svg_transform_t;

/* Parsed SVG document containing a flat renderable shape list */
typedef struct {
    kira_svg_viewbox_t viewbox;
    bool               has_viewbox;
    float              width;         /* Explicit <svg width>, or viewBox.width */
    float              height;        /* Explicit <svg height>, or viewBox.height */
    kira_svg_shape_t  *shapes;
    size_t             shape_count;
    size_t             shape_cap;
    kira_svg_error_t   err;
} kira_svg_doc_t;

/* ---- Lifecycle ---- */

/* Initialize an empty SVG document (must be called before first parse). */
void kira_svg_doc_init(kira_svg_doc_t *doc);

/* Free all memory owned by the document and reset it to empty. */
void kira_svg_doc_free(kira_svg_doc_t *doc);

/* ---- Parsing ---- */

/*
 * Parse SVG markup from a byte buffer of length `len`.
 * Any previously parsed shapes in `doc` are freed first.
 * On failure, partial shapes are freed and `doc->err` is populated.
 */
int kira_svg_parse(kira_svg_doc_t *doc, const char *src, size_t len);

/* Convenience wrapper for a NUL-terminated SVG string. */
int kira_svg_parse_str(kira_svg_doc_t *doc, const char *src);

/* Read and parse an SVG icon file from disk. */
int kira_svg_parse_file(kira_svg_doc_t *doc, const char *path);

/*
 * Parse an SVG color string (`#RGB`, `#RRGGBB`, `#RGBA`, `#RRGGBBAA`,
 * `none`, `transparent`, or standard named colors).
 * Sets `*out_is_none = true` for `none` (with zeroed color) and `false` otherwise.
 * Returns KIRA_SVG_OK, KIRA_SVG_ERR_COLOR, or KIRA_SVG_ERR_ARGS.
 */
int kira_svg_parse_color(const char *str,
                         size_t len,
                         kira_svg_color_t *out_color,
                         bool *out_is_none);

/* ---- Inspection ---- */

/* Return the number of renderable shapes in `doc` (0 if doc is NULL). */
size_t kira_svg_shape_count(const kira_svg_doc_t *doc);

/* Return a pointer to the i-th renderable shape, or NULL if out of bounds. */
const kira_svg_shape_t *kira_svg_shape_get(const kira_svg_doc_t *doc, size_t index);

/* Return a human-readable string for a KIRA_SVG_* error code. */
const char *kira_svg_strerror(int err_code);

/* ---- Compositor Helpers ---- */

/*
 * Compute a uniform aspect-ratio-preserving transform that fits `doc->viewbox`
 * centered inside the compositor target rectangle `(dst_x, dst_y, dst_w, dst_h)`.
 * Returns KIRA_SVG_OK, or KIRA_SVG_ERR_ARGS / KIRA_SVG_ERR_RANGE if invalid.
 */
int kira_svg_compute_fit_transform(const kira_svg_doc_t *doc,
                                   float dst_x,
                                   float dst_y,
                                   float dst_w,
                                   float dst_h,
                                   kira_svg_transform_t *out_xform);

/* Map a point from SVG viewBox coordinates into compositor pixel coordinates. */
void kira_svg_map_point(const kira_svg_transform_t *xform,
                        float sx,
                        float sy,
                        float *out_dx,
                        float *out_dy);

/*
 * Pack a color + effective opacity [0, 1] into straight 0xAARRGGBB for kira-compositor.
 */
uint32_t kira_svg_pack_argb(kira_svg_color_t color, float opacity);

/*
 * Pack a color + effective opacity [0, 1] into premultiplied 0xAARRGGBB for kira-compositor.
 */
uint32_t kira_svg_pack_premul_argb(kira_svg_color_t color, float opacity);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SVG_H */
