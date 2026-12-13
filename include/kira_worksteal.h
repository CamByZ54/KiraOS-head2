#ifndef KIRA_WORKSTEAL_H
#define KIRA_WORKSTEAL_H

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v3.2.0 — Chase-Lev Lock-Free Work-Stealing Deque (C11 <stdatomic.h>)
 *
 * Bounded power-of-two circular work-stealing deque with explicit C11 memory
 * ordering (relaxed / acquire / release / seq_cst fences) following:
 *   N. M. Le, A. Pop, A. Cohen, and F. Zappa Nardelli,
 *   "Correct and Efficient Work-Stealing for Weak Memory Models", PPoPP 2013.
 *
 * Concurrency contract:
 *   - Single owner thread calls kira_wsdq_push_bottom() and kira_wsdq_pop_bottom()
 *     (LIFO order for cache locality).
 *   - Zero or more thief threads concurrently call kira_wsdq_steal_top()
 *     (FIFO order to steal the oldest/largest work units).
 */

/* Cache-line size used to isolate owner (bottom) and thief (top) indices. */
#define KIRA_WSDQ_CACHE_LINE   64U

/* Power-of-two capacity bounds for bounded work-stealing deques. */
#define KIRA_WSDQ_MIN_CAPACITY 2U
#define KIRA_WSDQ_MAX_CAPACITY (1U << 24)

/* Task handle stored in each deque slot (pointer-sized, lock-free atomic). */
typedef uintptr_t kira_wsdq_task_t;

/* Status codes returned by KiraOS work-stealing deque operations. */
typedef enum kira_wsdq_status {
    KIRA_WSDQ_OK        =  0,  /* Operation succeeded */
    KIRA_WSDQ_EMPTY     =  1,  /* Deque was empty (or last-item race lost) */
    KIRA_WSDQ_ABORT     =  2,  /* Thief CAS failed due to contention; retry */
    KIRA_WSDQ_FULL      = -1,  /* Deque reached bounded capacity */
    KIRA_WSDQ_ERR_INVAL = -2,  /* Invalid argument (NULL or non-power-of-two) */
    KIRA_WSDQ_ERR_NOMEM = -3   /* Buffer allocation failed */
} kira_wsdq_status_t;

/* Returns true if n is a non-zero power of two. */
static inline bool kira_wsdq_is_power_of_two(size_t n) {
    return (n != 0U) && ((n & (n - 1U)) == 0U);
}

/* Bounded power-of-two Chase-Lev work-stealing deque. */
typedef struct kira_wsdq {
    /* Read-mostly configuration cache line. */
    _Alignas(KIRA_WSDQ_CACHE_LINE)
    _Atomic kira_wsdq_task_t *buffer;
    size_t                    capacity;
    size_t                    mask;
    bool                      owns_buffer;

    /* Thief-contended cache line (FIFO steal end, advanced via seq_cst CAS). */
    _Alignas(KIRA_WSDQ_CACHE_LINE)
    _Atomic uint64_t          top;

    /* Owner-exclusive cache line (LIFO push/pop end). */
    _Alignas(KIRA_WSDQ_CACHE_LINE)
    _Atomic uint64_t          bottom;
} kira_wsdq_t;

/* Allocate and initialize a bounded Chase-Lev deque with power-of-two capacity. */
kira_wsdq_status_t kira_wsdq_init(kira_wsdq_t *dq, size_t capacity);

/* Initialize a Chase-Lev deque over a caller-provided atomic slot array. */
kira_wsdq_status_t kira_wsdq_init_static(kira_wsdq_t *dq,
                                         _Atomic kira_wsdq_task_t *storage,
                                         size_t capacity);

/* Release resources owned by the deque and clear its fields. */
void kira_wsdq_destroy(kira_wsdq_t *dq);

/*
 * Reset top and bottom indices to `initial_index` (quiescent use only).
 * Useful for resetting an idle worker deque or testing uint64_t wrap-around.
 */
kira_wsdq_status_t kira_wsdq_reset_at(kira_wsdq_t *dq, uint64_t initial_index);

/*
 * Owner LIFO push at the bottom of the deque.
 * Returns KIRA_WSDQ_OK, KIRA_WSDQ_FULL, or KIRA_WSDQ_ERR_INVAL.
 */
kira_wsdq_status_t kira_wsdq_push_bottom(kira_wsdq_t *dq,
                                         kira_wsdq_task_t task);

/*
 * Owner LIFO pop from the bottom of the deque.
 * Uses a seq_cst fence and atomic_compare_exchange_strong on the last element
 * to arbitrate races with concurrent thieves.
 * Returns KIRA_WSDQ_OK, KIRA_WSDQ_EMPTY, or KIRA_WSDQ_ERR_INVAL.
 */
kira_wsdq_status_t kira_wsdq_pop_bottom(kira_wsdq_t *dq,
                                        kira_wsdq_task_t *out);

/*
 * Thief FIFO steal from the top of the deque.
 * Uses acquire loads, a seq_cst fence, and atomic_compare_exchange_strong to
 * claim the oldest task.
 * Returns KIRA_WSDQ_OK, KIRA_WSDQ_EMPTY, KIRA_WSDQ_ABORT, or KIRA_WSDQ_ERR_INVAL.
 */
kira_wsdq_status_t kira_wsdq_steal_top(kira_wsdq_t *dq,
                                       kira_wsdq_task_t *out);

/* Approximate occupancy and metadata helpers. */
size_t   kira_wsdq_size(const kira_wsdq_t *dq);
size_t   kira_wsdq_capacity(const kira_wsdq_t *dq);
bool     kira_wsdq_is_empty(const kira_wsdq_t *dq);
uint64_t kira_wsdq_top_index(const kira_wsdq_t *dq);
uint64_t kira_wsdq_bottom_index(const kira_wsdq_t *dq);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WORKSTEAL_H */
