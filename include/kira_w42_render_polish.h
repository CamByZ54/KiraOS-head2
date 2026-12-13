#ifndef KIRA_W42_RENDER_POLISH_H
#define KIRA_W42_RENDER_POLISH_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS Wave 42 Render Polish Primitives (kira_w42_*)
 * Pure ISO C11, 0 B static .bss, zero malloc, zero libm.
 * ========================================================================= */

/* Proportional kerning pair adjustment for SDF/bitmap text rendering.
 * Tightens narrow glyphs ('i','l','1','.',':', etc.) and classic pairs
 * ('A','V'), ('T','o'), ('F','i'), ('W','a'), etc., clamped safely. */
int32_t kira_w42_sdf_kern_advance(char prev_ch, char curr_ch, int32_t base_advance);

/* Draws an anti-aliased rounded obsidian Dynamic Island pill with a 1px
 * Liquid Glass specular top rim and emerald active status LED directly
 * into an ARGB8888 framebuffer, with strict bounds checks. */
void kira_w42_draw_dynamic_island_fb(uint32_t *fb, uint32_t fb_w, uint32_t fb_h,
                                     int32_t x, int32_t y, int32_t w, int32_t h);

/* Draws a crisp 1px Liquid Glass specular highlight border around floating
 * windows or dock surfaces into an ARGB8888 framebuffer. */
void kira_w42_draw_specular_border_fb(uint32_t *fb, uint32_t fb_w, uint32_t fb_h,
                                      int32_t x, int32_t y, int32_t w, int32_t h,
                                      uint8_t alpha);

/* Runs self-contained kerning and stack-framebuffer bounds/render tests.
 * Returns 0 on PASS, non-zero on failure. */
int kira_w42_render_polish_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W42_RENDER_POLISH_H */
