#ifndef KIRA_TIMER_WHEEL_H
#define KIRA_TIMER_WHEEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v2.9.0 - O(1) 4-Level Hierarchical Hashed Timing Wheel
 *
 * Fixed-pool, zero-allocation-per-tick timing wheel for KiraOS daemons:
 *   - Level 0: 256 slots (1 ms resolution,      0 .. 255 ms)
 *   - Level 1:  64 slots (256 ms resolution,    up to 16.384 s)
 *   - Level 2:  64 slots (16.384 s resolution,  up to ~17.47 min)
 *   - Level 3:  64 slots (~17.47 min resolution, up to ~18.64 h)
 *
 * Timers beyond the 26-bit (~18.64 h) horizon are placed in the farthest
 * Level 3 slot and cleanly re-cascaded until their exact expiry timestamp.
 */

#define KIRA_TW_L0_BITS     8U
#define KIRA_TW_L0_SIZE     (1U << KIRA_TW_L0_BITS)    /* 256 slots */
#define KIRA_TW_L0_MASK     (KIRA_TW_L0_SIZE - 1U)

#define KIRA_TW_LN_BITS     6U
#define KIRA_TW_LN_SIZE     (1U << KIRA_TW_LN_BITS)    /* 64 slots */
#define KIRA_TW_LN_MASK     (KIRA_TW_LN_SIZE - 1U)

#define KIRA_TW_LEVELS      4U
#define KIRA_TW_MAX_TIMERS  1024U

#define KIRA_TW_INVALID_ID  ((kira_tw_id_t)0ULL)
#define KIRA_TW_NO_EXPIRY   UINT64_MAX

typedef uint64_t kira_tw_id_t;

typedef void (*kira_tw_cb_t)(kira_tw_id_t timer_id, void *user);

typedef struct kira_tw_slot {
    uint32_t head;
    uint32_t tail;
} kira_tw_slot_t;

typedef struct kira_tw_node {
    uint64_t expires_ms;
    uint64_t repeat_ms;
    kira_tw_cb_t cb;
    void *user;
    uint32_t prev;
    uint32_t next;
    uint32_t generation;
    uint16_t slot;
    uint8_t level;
    uint8_t state;
} kira_tw_node_t;

typedef struct kira_tw_wheel {
    uint64_t current_ms;
    size_t active_count;
    uint32_t free_head;

    /* Non-empty slot bitmaps for O(1) next-expiry and empty-span skipping. */
    uint64_t l0_bitmap[4];
    uint64_t l1_bitmap;
    uint64_t l2_bitmap;
    uint64_t l3_bitmap;

    /* 4-level hierarchical slot arrays. */
    kira_tw_slot_t l0[KIRA_TW_L0_SIZE];
    kira_tw_slot_t l1[KIRA_TW_LN_SIZE];
    kira_tw_slot_t l2[KIRA_TW_LN_SIZE];
    kira_tw_slot_t l3[KIRA_TW_LN_SIZE];

    /* Fixed-size timer node pool (zero malloc per tick). */
    kira_tw_node_t pool[KIRA_TW_MAX_TIMERS];
} kira_tw_wheel_t;

/* Initialize a timing wheel at start_ms (zero heap allocations). */
void kira_tw_init(kira_tw_wheel_t *tw, uint64_t start_ms);

/* Reset all active timers and set the wheel clock to start_ms. */
void kira_tw_reset(kira_tw_wheel_t *tw, uint64_t start_ms);

/*
 * Schedule a one-shot (repeat_ms == 0) or repeating (repeat_ms > 0) timer.
 * Returns a unique non-zero generational timer ID, or KIRA_TW_INVALID_ID if
 * the pool is full or arguments are invalid.
 */
kira_tw_id_t kira_tw_schedule(kira_tw_wheel_t *tw,
                              uint64_t delay_ms,
                              uint64_t repeat_ms,
                              kira_tw_cb_t cb,
                              void *user);

/*
 * Cancel an active timer in O(1) time. Safe to call with stale IDs or from
 * inside a firing timer callback (including self-cancellation).
 * Returns true if an active timer was cancelled, false otherwise.
 */
bool kira_tw_cancel(kira_tw_wheel_t *tw, kira_tw_id_t timer_id);

/*
 * Advance the wheel clock to now_ms, cascading higher levels down cleanly and
 * firing all expired timers in chronological order.
 * Returns the total number of timer callbacks invoked.
 */
size_t kira_tw_advance(kira_tw_wheel_t *tw, uint64_t now_ms);

/*
 * Return the exact timestamp (in ms) of the earliest scheduled timer expiry,
 * or KIRA_TW_NO_EXPIRY if no timers are active.
 */
uint64_t kira_tw_next_expiry_ms(const kira_tw_wheel_t *tw);

/* Return the wheel's current timestamp in ms. */
uint64_t kira_tw_now_ms(const kira_tw_wheel_t *tw);

/* Return the number of currently active scheduled timers. */
size_t kira_tw_active_count(const kira_tw_wheel_t *tw);

/* Return the fixed pool capacity of the wheel. */
size_t kira_tw_capacity(const kira_tw_wheel_t *tw);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TIMER_WHEEL_H */
