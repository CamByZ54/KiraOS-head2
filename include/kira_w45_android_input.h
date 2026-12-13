/*
 * KiraOS v0.1.0-alpha — Module N190: Kira-AndroidDesktopInput
 * Unified Android Desktop / macOS / iOS / Linux input & focus multiplexer.
 *
 * Pure ISO C11, zero heap allocations, 0 B static .bss.
 */

#ifndef KIRA_W45_ANDROID_INPUT_H
#define KIRA_W45_ANDROID_INPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_INMUX_MAX_WINDOWS   16U
#define KIRA_INMUX_SCALE_1X      256U
#define KIRA_INMUX_SCALE_2X      512U
#define KIRA_INMUX_SCALE_MAX_Q8  4096U

#define KIRA_INMUX_OK            0
#define KIRA_INMUX_ERR_INVALID   (-1)
#define KIRA_INMUX_ERR_FULL      (-2)
#define KIRA_INMUX_ERR_NOT_FOUND (-3)
#define KIRA_INMUX_ERR_DENIED    (-4)
#define KIRA_INMUX_ERR_OVERFLOW  (-5)

typedef enum kira_w45_surface_kind {
    KIRA_SURFACE_KIND_NATIVE  = 0U,
    KIRA_SURFACE_KIND_MACOS   = 1U,
    KIRA_SURFACE_KIND_IOS     = 2U,
    KIRA_SURFACE_KIND_ANDROID = 3U
} kira_w45_surface_kind_t;

typedef struct kira_w45_inmux_window {
    uint32_t win_id;
    int32_t  x;
    int32_t  y;
    uint32_t w;
    uint32_t h;
    uint32_t scale_q8;
    uint32_t z_order;
    uint8_t  kind;
    bool     active;
} kira_w45_inmux_window_t;

typedef struct kira_w45_inmux {
    kira_w45_inmux_window_t windows[KIRA_INMUX_MAX_WINDOWS];
    uint32_t window_count;
    uint32_t focused_win_id;
    bool     has_focus;
    uint64_t active_ts_ms;
    uint64_t last_pointer_ts_ms;
    uint64_t focus_grants;
    uint64_t focus_denials;
    uint64_t pointer_hits;
    uint64_t pointer_misses;
} kira_w45_inmux_t;

int kira_w45_inmux_init(kira_w45_inmux_t *mux);

int kira_w45_inmux_register_window(kira_w45_inmux_t *mux,
                                   uint32_t win_id,
                                   int32_t x,
                                   int32_t y,
                                   uint32_t w,
                                   uint32_t h,
                                   uint32_t scale_q8,
                                   uint32_t z_order,
                                   uint8_t kind);

int kira_w45_inmux_route_pointer(kira_w45_inmux_t *mux,
                                 int32_t sx,
                                 int32_t sy,
                                 uint64_t ts_ms,
                                 uint32_t *out_win_id,
                                 int32_t *out_lx,
                                 int32_t *out_ly);

int kira_w45_inmux_request_focus(kira_w45_inmux_t *mux,
                                 uint32_t win_id,
                                 uint64_t user_ts_ms,
                                 bool compositor_override);

int kira_w45_inmux_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_ANDROID_INPUT_H */
