#ifndef KIRA_EXPOSE_MICA_H
#define KIRA_EXPOSE_MICA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — Wave 21 L7 Salvage (Kira-ExposeMica)
 * Pure C11, zero external libraries, zero heap allocation, zero OpenGL/PBO.
 */

#define KIRA_EXPOSE_MAX_WINDOWS 16U
#define KIRA_MICA_MAX_SAMPLES   64U

typedef struct {
    uint32_t id;
    int32_t src_w, src_h;
    int32_t dst_x, dst_y, dst_w, dst_h;
} kira_expose_tile_t;

typedef struct {
    uint8_t r, g, b, alpha;
    uint32_t luma_x1000;
    bool dark_surface;
    bool wcag_aa_ok;
} kira_mica_tint_t;

/*
 * Pack up to KIRA_EXPOSE_MAX_WINDOWS (16) windows into an Exposé spatial
 * overview grid inside [0, vp_w] x [top_inset, vp_h - bottom_inset].
 *
 * Computes cols = ceil(sqrt(count)), rows = ceil(count / cols), centers each
 * row horizontally, and fits each tile's aspect ratio (defaulting to 16:10
 * when src_w <= 0 || src_h <= 0) strictly inside its cell with gap padding.
 * Guarantees zero pairwise overlap and strict viewport bounds.
 *
 * Returns 0 on success, -1 on invalid arguments or insufficient space.
 */
int kira_expose_pack_grid(int32_t vp_w, int32_t vp_h,
                          int32_t top_inset, int32_t bottom_inset,
                          int32_t gap, kira_expose_tile_t *tiles,
                          size_t count);

/*
 * One-shot wallpaper luminance sampler and WCAG-AA-safe Mica tint selector.
 * Samples up to 64 evenly-strided RGB24 pixels (zero per-frame polling),
 * computes Rec.709 relative luminance in [0..1000], and selects a dark or
 * light frosted-glass tint guaranteeing >= 4.5:1 foreground text contrast.
 *
 * Returns 0 on success, -1 on invalid arguments.
 */
int kira_mica_sample_oneshot(const uint8_t *rgb24, size_t pixel_count,
                             kira_mica_tint_t *out);

/* Self-test for Exposé grid packing and Mica tint selection. Returns 0 on pass. */
int kira_expose_mica_selftest(void);

#endif /* KIRA_EXPOSE_MICA_H */
