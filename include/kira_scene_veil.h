#ifndef KIRA_SCENE_VEIL_H
#define KIRA_SCENE_VEIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N125 Kira-SceneVeil: iOS UIApplicationScene / macOS Stage Manager O(1)
 * pre-warmed privacy veil on applicationWillResignActive, app-switcher,
 * lock-screen, or screencopy capture.
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_VEIL_FLAG_SENSITIVE        (1u << 0)
#define KIRA_VEIL_FLAG_SCREENCOPY_BLOCK (1u << 1)
#define KIRA_VEIL_FLAG_LOCK_REDACT      (1u << 2)

typedef enum {
    KIRA_SCENE_ACTIVE = 0,
    KIRA_SCENE_RESIGN_ACTIVE = 1,
    KIRA_SCENE_APP_SWITCHER = 2,
    KIRA_SCENE_LOCKED = 3
} kira_scene_state_t;

typedef enum {
    KIRA_VEIL_NONE = 0,
    KIRA_VEIL_FROSTED_GLASS = 1,
    KIRA_VEIL_SOLID_MASK = 2
} kira_veil_mode_t;

kira_veil_mode_t kira_scene_veil_eval(uint32_t surface_flags,
                                      kira_scene_state_t scene_state,
                                      bool is_screencopy);

/*
 * O(1) per-pixel privacy veil blend over an ARGB8888 framebuffer rectangle.
 * Clips safely to [0..fb_w, 0..fb_h]; never reads/writes out of bounds.
 */
void kira_scene_veil_apply_rect(uint32_t *fb_argb,
                                uint32_t fb_w,
                                uint32_t fb_h,
                                uint32_t rx,
                                uint32_t ry,
                                uint32_t rw,
                                uint32_t rh,
                                kira_veil_mode_t mode,
                                uint32_t tint_argb);

int kira_scene_veil_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SCENE_VEIL_H */
