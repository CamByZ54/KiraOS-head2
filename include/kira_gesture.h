#ifndef KIRA_GESTURE_H
#define KIRA_GESTURE_H

/*
 * KiraOS v1.3.0 — Multi-Touch Touchpad Gesture Recognizer
 *
 * Pure C11, 100% self-contained (zero external libraries, zero -lm dependency).
 * Provides:
 *   - Simultaneous tracking for up to 5 touch slots (contact down / move / up)
 *   - 2-finger scroll delta recognition (with optional natural scroll inversion)
 *   - 2-finger pinch-to-zoom scale ratio & incremental scale delta
 *   - 3-finger workspace swipe (SWIPE_LEFT, SWIPE_RIGHT, SWIPE_UP, SWIPE_DOWN)
 *   - Self-contained integer (64-bit) and Newton-Raphson float square root
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_GESTURE_VERSION                  "1.3.0"
#define KIRA_GESTURE_MAX_SLOTS                5U

#define KIRA_GESTURE_DEFAULT_SCROLL_THRESHOLD 4.0f
#define KIRA_GESTURE_DEFAULT_PINCH_THRESHOLD  8.0f
#define KIRA_GESTURE_DEFAULT_SWIPE_THRESHOLD  40.0f
#define KIRA_GESTURE_DEFAULT_MIN_PINCH_DIST   1.0f

typedef enum {
    KIRA_TOUCH_DOWN = 0,
    KIRA_TOUCH_MOVE,
    KIRA_TOUCH_UP
} kira_touch_action_t;

typedef enum {
    KIRA_GESTURE_NONE = 0,
    KIRA_GESTURE_SCROLL,
    KIRA_GESTURE_PINCH,
    KIRA_GESTURE_SWIPE_LEFT,
    KIRA_GESTURE_SWIPE_RIGHT,
    KIRA_GESTURE_SWIPE_UP,
    KIRA_GESTURE_SWIPE_DOWN
} kira_gesture_type_t;

typedef enum {
    KIRA_GESTURE_PHASE_NONE = 0,
    KIRA_GESTURE_PHASE_BEGIN,
    KIRA_GESTURE_PHASE_UPDATE,
    KIRA_GESTURE_PHASE_END,
    KIRA_GESTURE_PHASE_TRIGGERED
} kira_gesture_phase_t;

typedef enum {
    KIRA_GESTURE_LOCK_NONE = 0,
    KIRA_GESTURE_LOCK_SCROLL,
    KIRA_GESTURE_LOCK_PINCH,
    KIRA_GESTURE_LOCK_SWIPE
} kira_gesture_lock_t;

typedef struct {
    bool     active;
    uint32_t slot_id;
    float    x;
    float    y;
    float    start_x;
    float    start_y;
    float    prev_x;
    float    prev_y;
    uint64_t down_ms;
    uint64_t last_ms;
} kira_touch_slot_t;

typedef struct {
    float scroll_threshold; /* Min centroid displacement to begin 2-finger scroll */
    float pinch_threshold;  /* Min finger-spacing change to begin 2-finger pinch */
    float swipe_threshold;  /* Min 3-finger centroid displacement to trigger swipe */
    float min_pinch_dist;   /* Min initial finger distance required for pinch */
    bool  natural_scroll;   /* If true, invert scroll_dx / scroll_dy signs */
} kira_gesture_config_t;

typedef struct {
    kira_gesture_type_t  type;
    kira_gesture_phase_t phase;
    uint32_t             finger_count;
    float                scroll_dx;    /* Incremental X scroll delta */
    float                scroll_dy;    /* Incremental Y scroll delta */
    float                total_dx;     /* Cumulative X displacement from anchor */
    float                total_dy;     /* Cumulative Y displacement from anchor */
    float                pinch_scale;  /* Ratio: current_dist / anchor_dist (1.0 if N/A) */
    float                pinch_delta;  /* Ratio: current_dist / prev_dist (1.0 if N/A) */
    float                centroid_x;
    float                centroid_y;
    uint64_t             timestamp_ms;
} kira_gesture_event_t;

typedef struct {
    kira_gesture_config_t config;
    kira_touch_slot_t     slots[KIRA_GESTURE_MAX_SLOTS];
    uint32_t              active_count;
    kira_gesture_lock_t   lock;
    bool                  gesture_active;
    bool                  swipe_fired;
    float                 anchor_cx;
    float                 anchor_cy;
    float                 prev_cx;
    float                 prev_cy;
    float                 anchor_dist;
    float                 prev_dist;
    float                 last_scale;
    uint64_t              last_timestamp_ms;
    uint64_t              total_events_processed;
    uint64_t              gestures_recognized;
} kira_gesture_ctx_t;

/* Populates cfg with sensible KiraOS touchpad defaults. */
void kira_gesture_config_default(kira_gesture_config_t *cfg);

/* Initializes a gesture recognizer context. If cfg is NULL, defaults are used.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_gesture_init(kira_gesture_ctx_t *ctx, const kira_gesture_config_t *cfg);

/* Resets all active touch slots and gesture state while preserving config. */
void kira_gesture_reset(kira_gesture_ctx_t *ctx);

/* Registers a contact-down event on slot [0..KIRA_GESTURE_MAX_SLOTS-1].
 * Fails with -1 if ctx is NULL, slot is out of range, slot is already active,
 * or coordinates are NaN. out_event may be NULL. */
int kira_gesture_touch_down(kira_gesture_ctx_t *ctx,
                            uint32_t slot,
                            float x,
                            float y,
                            uint64_t timestamp_ms,
                            kira_gesture_event_t *out_event);

/* Registers a contact-move event on an active slot.
 * Fails with -1 if ctx is NULL, slot is out of range/inactive, or coords are NaN.
 * out_event may be NULL. */
int kira_gesture_touch_move(kira_gesture_ctx_t *ctx,
                            uint32_t slot,
                            float x,
                            float y,
                            uint64_t timestamp_ms,
                            kira_gesture_event_t *out_event);

/* Registers a contact-up event on an active slot.
 * Emits KIRA_GESTURE_PHASE_END if an active scroll or pinch terminates.
 * Fails with -1 if ctx is NULL or slot is out of range/inactive.
 * out_event may be NULL. */
int kira_gesture_touch_up(kira_gesture_ctx_t *ctx,
                          uint32_t slot,
                          uint64_t timestamp_ms,
                          kira_gesture_event_t *out_event);

/* Unified contact dispatcher for KIRA_TOUCH_DOWN / MOVE / UP.
 * Returns 0 on success, -1 on error. */
int kira_gesture_process(kira_gesture_ctx_t *ctx,
                         kira_touch_action_t action,
                         uint32_t slot,
                         float x,
                         float y,
                         uint64_t timestamp_ms,
                         kira_gesture_event_t *out_event);

/* Returns the number of currently active touch slots (0..KIRA_GESTURE_MAX_SLOTS). */
uint32_t kira_gesture_active_count(const kira_gesture_ctx_t *ctx);

/* Returns a read-only pointer to slot state, or NULL if invalid. */
const kira_touch_slot_t *kira_gesture_get_slot(const kira_gesture_ctx_t *ctx,
                                               uint32_t slot);

/* Computes the centroid of all currently active touch slots.
 * Returns true if at least one slot is active, false otherwise. */
bool kira_gesture_centroid(const kira_gesture_ctx_t *ctx,
                           float *out_x,
                           float *out_y);

/* Exact floor integer square root for 64-bit unsigned integers (zero -lm). */
uint32_t kira_gesture_isqrt64(uint64_t n);

/* Newton-Raphson single-precision square root (zero -lm).
 * Returns 0.0f for x <= 0.0f or NaN. */
float kira_gesture_sqrtf(float x);

/* Returns human-readable names for gesture types and phases. */
const char *kira_gesture_type_name(kira_gesture_type_t type);
const char *kira_gesture_phase_name(kira_gesture_phase_t phase);

/* Formats a compact human-readable summary of a gesture event.
 * Returns characters written (excluding NUL), or -1 on error. */
int kira_gesture_format_event(const kira_gesture_event_t *ev,
                              char *buf,
                              size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GESTURE_H */
