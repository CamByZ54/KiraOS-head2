#ifndef NOVAOS_KIRA_SDF_GFX_H
#define NOVAOS_KIRA_SDF_GFX_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "novaos/types.h"

/*
 * KiraOS Bare-Metal 2D SDF Graphics & Smooth Typography Engine (ksdf_*)
 *
 * Freestanding zero-libc x86_64 C11 renderer operating directly on the
 * 32-bit ARGB framebuffer exposed by fb_get_info(). Provides:
 *   - Fast O(1)-per-pixel 2-pass separable box blur (Liquid Glass / Acrylic)
 *   - Analytical subpixel SDF anti-aliased rounded rectangles, specular rims & borders
 *   - Anti-aliased circles, rings, gradients, soft shadows, and Wu lines
 *   - Proportional kerning, clipped ellipsis, & baseline-aligned sub-pixel AA typography
 *   - Anti-aliased modern arrow cursor with 1px white outline & drop shadow
 */

#define KSDF_MAX_BLUR_RADIUS 64U
#define KSDF_MAX_TEXT_SCALE  8U
#define KSDF_LINE_HEIGHT_1X  16U
#define KSDF_BASELINE_1X     9U
#define KSDF_CURSOR_WIDTH    18U
#define KSDF_CURSOR_HEIGHT   24U

typedef struct {
    u32 width;
    u32 height;
    u32 lines;
} ksdf_text_bounds_t;

typedef struct {
    u32 init_done;
    u32 selftest_passed;
    u64 blur_calls;
    u64 rrect_calls;
    u64 text_calls;
} ksdf_stats_t;

/* Lifecycle & verification */
int  ksdf_init(void);
int  ksdf_selftest(void);
void ksdf_get_stats(ksdf_stats_t *out_stats);

/* Color & pixel utilities */
u32  ksdf_blend_argb(u32 dst, u32 src);
u32  ksdf_scale_alpha(u32 argb, u32 cov_0_255);
u32  ksdf_lerp_argb(u32 c0, u32 c1, u32 t_0_255);

/* Fast 2-pass separable O(1)/pixel backdrop blur */
void ksdf_blur_rect(u32 x, u32 y, u32 w, u32 h, u32 radius);

/* Analytical SDF anti-aliased geometry */
void ksdf_fill_rrect_aa(u32 x, u32 y, u32 w, u32 h, u32 r, u32 argb);
void ksdf_draw_rrect_border_aa(u32 x, u32 y, u32 w, u32 h, u32 r, u32 argb);
void ksdf_draw_rrect_stroke_aa(u32 x, u32 y, u32 w, u32 h, u32 r,
                               u32 thickness, u32 argb);
void ksdf_draw_focus_dual_ring_aa(u32 x, u32 y, u32 w, u32 h, u32 r,
                                  u32 outer_px, u32 inner_px,
                                  u32 outer_argb, u32 inner_argb);
void ksdf_fill_rrect_gradient_v_aa(u32 x, u32 y, u32 w, u32 h, u32 r,
                                   u32 top_argb, u32 bot_argb);
void ksdf_fill_rrect_shadow(u32 x, u32 y, u32 w, u32 h, u32 r,
                            u32 spread, u32 shadow_argb);
void ksdf_fill_rrect_glass(u32 x, u32 y, u32 w, u32 h, u32 r,
                           u32 tint_argb, u32 border_argb, u32 blur_radius);

void ksdf_fill_circle_aa(i32 cx, i32 cy, i32 r, u32 argb);
void ksdf_draw_ring_aa(i32 cx, i32 cy, i32 r, u32 thickness, u32 argb);
void ksdf_draw_line_aa(i32 x0, i32 y0, i32 x1, i32 y1, u32 argb);

/* Smooth proportional anti-aliased typography */
void ksdf_draw_text_smooth(u32 x, u32 y, const char *s, u32 fg, u32 scale);
u32  ksdf_draw_text_clipped(u32 x, u32 y, u32 max_width, const char *s,
                            u32 fg, u32 scale);
u32  ksdf_measure_text(const char *s, u32 scale);
void ksdf_measure_text_bounds(const char *s, u32 scale,
                              ksdf_text_bounds_t *out_bounds);
int  kira_sdf_kerning_pair_adjust(char prev, char curr);
int  kira_sdf_w48_selftest(void);

/* Anti-aliased modern pointer cursor */
void ksdf_draw_cursor(u32 x, u32 y);

#endif /* NOVAOS_KIRA_SDF_GFX_H */
