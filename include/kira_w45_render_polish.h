#ifndef KIRA_W45_RENDER_POLISH_H
#define KIRA_W45_RENDER_POLISH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Draws a macOS/iOS-style Dynamic Island glass pill centered at (cx, y)
 * into an XRGB8888/ARGB8888 framebuffer with strict pixel-bounds clipping
 * and alpha blending.
 *
 * Renders:
 *  - Dark translucent glass core with subtle vertical depth gradient
 *  - 1px specular rim highlight (tinted by accent_rgb when active)
 *  - Subtle green/cyan Continuity status indicator dot on the left
 */
void kira_w45_draw_dynamic_island_pill(uint32_t *fb,
                                       uint32_t fb_w,
                                       uint32_t fb_h,
                                       int32_t cx,
                                       int32_t y,
                                       uint32_t pill_w,
                                       uint32_t pill_h,
                                       uint32_t accent_rgb,
                                       bool active);

/**
 * Returns the optical kerning adjustment in pixels (range -2..+1) for
 * common display glyph pairs used in top-bar and window-title typography.
 */
int32_t kira_w45_sdf_kern_delta(char left, char right);

/**
 * Runs a self-contained verification of bounds clipping (zero OOB writes on
 * a stack-allocated 32x16 test buffer with guard canaries) and kerning pair
 * deltas. Returns 0 on pass, non-zero on failure.
 */
int kira_w45_render_polish_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_RENDER_POLISH_H */
