#ifndef KIRA_ALUMINIUM_SHELL_H
#define KIRA_ALUMINIUM_SHELL_H

/*
 * KiraOS RAM-Adaptive Aluminium Shell
 * Pure ISO C11 Aluminium-OS / Liquid Glass Shell Geometry & Specular Rim
 * Module for KiraOS v0.1.0-alpha.
 *
 * Constraints:
 *   - Clean-room pure ISO C11, 0 B static .bss, zero malloc/calloc/realloc,
 *     zero libm / floating-point math.
 *   - Stack-safe (<= 4 KiB), GCC 15 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3
 *     clean.
 *   - Computes strictly bounded, non-overlapping topbar, centered Dynamic
 *     Island pill inside topbar, left Stage Manager strip, bottom floating
 *     Liquid Glass dock, and safe work_area.
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_ALU_MIN_FB_W            640U
#define KIRA_ALU_MIN_FB_H            480U
#define KIRA_ALU_MAX_FB_W            16384U
#define KIRA_ALU_MAX_FB_H            16384U

#define KIRA_ALU_ECO_BLUR_PX         0U
#define KIRA_ALU_BALANCED_BLUR_PX    12U
#define KIRA_ALU_FLAGSHIP_BLUR_PX    24U

#define KIRA_ALU_ECO_SPECULAR_ALPHA      24U
#define KIRA_ALU_BALANCED_SPECULAR_ALPHA 48U
#define KIRA_ALU_FLAGSHIP_SPECULAR_ALPHA 72U

typedef struct {
    int32_t x, y, w, h;
} kira_alu_rect_t;

typedef enum {
    KIRA_ALU_TIER_ECO_2G = 0,
    KIRA_ALU_TIER_BALANCED_4G = 1,
    KIRA_ALU_TIER_FLAGSHIP_HIDPI = 2
} kira_alu_tier_t;

typedef struct {
    uint32_t fb_w, fb_h;
    kira_alu_tier_t tier;
    uint8_t blur_radius_px;
    uint8_t specular_alpha;
    kira_alu_rect_t topbar;
    kira_alu_rect_t dynamic_island;
    kira_alu_rect_t stage_strip;
    kira_alu_rect_t dock;
    kira_alu_rect_t work_area;
} kira_alu_layout_t;

_Static_assert(sizeof(kira_alu_rect_t) == 16U,
               "kira_alu_rect_t must be 16 bytes");
_Static_assert(sizeof(kira_alu_layout_t) <= 128U,
               "kira_alu_layout_t must remain compact (<= 128 B)");

/*
 * Compute non-overlapping Aluminium Shell layout geometry and visual tier.
 * Places:
 *   - topbar across the top edge of the framebuffer,
 *   - dynamic_island centered strictly inside topbar,
 *   - stage_strip along the left edge below topbar and above dock,
 *   - dock centered as a floating bottom pill,
 *   - work_area in the remaining safe region to the right of stage_strip.
 * Returns 0 on success, non-zero on invalid dimensions or NULL out pointer.
 */
int kira_aluminium_shell_compute_layout(uint32_t fb_w, uint32_t fb_h,
                                        uint32_t ram_mb, uint32_t cpu_cores,
                                        kira_alu_layout_t *out);

/*
 * Pure integer ARGB8888 Liquid Glass specular rim highlight blend.
 * Blends a white specular rim highlight of opacity specular_alpha (0..255)
 * over base_argb using Porter-Duff source-over integer arithmetic.
 */
uint32_t kira_aluminium_shell_specular_rim(uint32_t base_argb,
                                           uint8_t specular_alpha);

/*
 * Self-contained deterministic selftest verifying 1024x768, 1920x1080,
 * and 3840x2160 layouts, non-overlapping rects, tier selection, specular
 * rim blending, and NULL/bounds guards. Returns 0 on PASS, non-zero on FAIL.
 */
int kira_aluminium_shell_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ALUMINIUM_SHELL_H */
