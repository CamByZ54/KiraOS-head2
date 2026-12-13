#ifndef KIRA_RING_MPSC_H
#define KIRA_RING_MPSC_H

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Cache-line size used to prevent false sharing between producer/consumer state. */
#define KIRA_RING_CACHE_LINE   64U

/* Power-of-two capacity bounds for bounded ring queues. */
#define KIRA_RING_MIN_CAPACITY 2U
#define KIRA_RING_MAX_CAPACITY (1U << 24)

/* Status codes returned by KiraOS lock-free ring queue operations. */
typedef enum kira_ring_status {
    KIRA_RING_OK        =  0,
    KIRA_RING_ERR_INVAL = -1,
    KIRA_RING_ERR_NOMEM = -2,
    KIRA_RING_ERR_FULL  = -3,
    KIRA_RING_ERR_EMPTY = -4
} kira_ring_status_t;

/* Fixed-size inter-thread message envelope carried in ring slots. */
typedef struct kira_ring_msg {
    uint64_t tag;      /* Message type, opcode, or sequence identifier */
    uint64_t payload;  /* Inline value or uintptr_t pointer payload */
    uint32_t flags;    /* Priority / delivery flags */
    uint32_t src_tid;  /* Sender thread or actor identifier */
} kira_ring_msg_t;

/* Returns true if n is a non-zero power of two. */
static inline bool kira_ring_is_power_of_two(size_t n) {
    return (n != 0U) && ((n & (n - 1U)) == 0U);
}

/* ============================================================================
 * 1. Lock-Free SPSC Bounded Ring Queue (Power-of-Two, Cache-Line Padded)
 * ============================================================================ */

typedef struct kira_ring_spsc {
    /* Read-mostly configuration cache line. */
    _Alignas(KIRA_RING_CACHE_LINE)
    kira_ring_msg_t *slots;
    size_t           capacity;
    size_t           mask;
    bool             owns_buffer;

    /* Producer-owned cache line (acquire/release synchronized head). */
    _Alignas(KIRA_RING_CACHE_LINE)
    atomic_size_t    head;
    size_t           cached_tail;

    /* Consumer-owned cache line (acquire/release synchronized tail). */
    _Alignas(KIRA_RING_CACHE_LINE)
    atomic_size_t    tail;
    size_t           cached_head;
} kira_ring_spsc_t;

/* Allocate and initialize an SPSC ring queue with power-of-two capacity. */
kira_ring_status_t kira_ring_spsc_init(kira_ring_spsc_t *q, size_t capacity);

/* Initialize an SPSC ring queue over a caller-provided buffer of `capacity` slots. */
kira_ring_status_t kira_ring_spsc_init_static(kira_ring_spsc_t *q,
                                              kira_ring_msg_t *storage,
                                              size_t capacity);

/* Release resources owned by an SPSC ring queue. */
void kira_ring_spsc_destroy(kira_ring_spsc_t *q);

/* Reset cursors to empty (must be called only when quiescent). */
void kira_ring_spsc_reset(kira_ring_spsc_t *q);

/* Enqueue a single message (producer thread only). */
kira_ring_status_t kira_ring_spsc_push(kira_ring_spsc_t *q,
                                       const kira_ring_msg_t *msg);

/* Dequeue a single message (consumer thread only). */
kira_ring_status_t kira_ring_spsc_pop(kira_ring_spsc_t *q,
                                      kira_ring_msg_t *out);

/* Enqueue up to `count` messages; returns number of messages enqueued. */
size_t kira_ring_spsc_push_batch(kira_ring_spsc_t *q,
                                 const kira_ring_msg_t *msgs,
                                 size_t count);

/* Dequeue up to `max_count` messages; returns number of messages dequeued. */
size_t kira_ring_spsc_pop_batch(kira_ring_spsc_t *q,
                                kira_ring_msg_t *out,
                                size_t max_count);

/* Approximate occupancy / capacity helpers. */
size_t kira_ring_spsc_size(const kira_ring_spsc_t *q);
size_t kira_ring_spsc_capacity(const kira_ring_spsc_t *q);
bool   kira_ring_spsc_is_empty(const kira_ring_spsc_t *q);
bool   kira_ring_spsc_is_full(const kira_ring_spsc_t *q);

/* ============================================================================
 * 2. Lock-Free Vyukov-Style Bounded MPSC Ring Queue (Per-Slot Sequence Counters)
 * ============================================================================ */

typedef struct kira_ring_mpsc_slot {
    atomic_size_t   seq;
    kira_ring_msg_t msg;
} kira_ring_mpsc_slot_t;

typedef struct kira_ring_mpsc {
    /* Read-mostly configuration cache line. */
    _Alignas(KIRA_RING_CACHE_LINE)
    kira_ring_mpsc_slot_t *slots;
    size_t                 capacity;
    size_t                 mask;
    bool                   owns_buffer;

    /* Shared multi-producer cursor cache line (CAS-claimed). */
    _Alignas(KIRA_RING_CACHE_LINE)
    atomic_size_t          enqueue_pos;

    /* Single-consumer cursor cache line. */
    _Alignas(KIRA_RING_CACHE_LINE)
    atomic_size_t          dequeue_pos;
} kira_ring_mpsc_t;

/* Allocate and initialize a Vyukov-style MPSC ring queue (power-of-two capacity). */
kira_ring_status_t kira_ring_mpsc_init(kira_ring_mpsc_t *q, size_t capacity);

/* Initialize an MPSC ring queue over a caller-provided slot array. */
kira_ring_status_t kira_ring_mpsc_init_static(kira_ring_mpsc_t *q,
                                              kira_ring_mpsc_slot_t *storage,
                                              size_t capacity);

/* Release resources owned by an MPSC ring queue. */
void kira_ring_mpsc_destroy(kira_ring_mpsc_t *q);

/* Reset cursors and per-slot sequence counters (must be called only when quiescent). */
void kira_ring_mpsc_reset(kira_ring_mpsc_t *q);

/* Two-phase zero-copy producer API: reserve a slot via CAS, fill it, then commit. */
kira_ring_status_t kira_ring_mpsc_reserve(kira_ring_mpsc_t *q,
                                          size_t *out_ticket,
                                          kira_ring_msg_t **out_slot_msg);
void kira_ring_mpsc_commit(kira_ring_mpsc_t *q, size_t ticket);

/* Enqueue a single message from any producer thread without mutexes. */
kira_ring_status_t kira_ring_mpsc_push(kira_ring_mpsc_t *q,
                                       const kira_ring_msg_t *msg);

/* Dequeue a single message (single consumer thread only). */
kira_ring_status_t kira_ring_mpsc_pop(kira_ring_mpsc_t *q,
                                      kira_ring_msg_t *out);

/* Atomically reserve and publish up to `count` messages from any producer thread. */
size_t kira_ring_mpsc_push_batch(kira_ring_mpsc_t *q,
                                 const kira_ring_msg_t *msgs,
                                 size_t count);

/* Dequeue up to `max_count` ready messages (single consumer thread only). */
size_t kira_ring_mpsc_pop_batch(kira_ring_mpsc_t *q,
                                kira_ring_msg_t *out,
                                size_t max_count);

/* Approximate occupancy / capacity helpers. */
size_t kira_ring_mpsc_size(const kira_ring_mpsc_t *q);
size_t kira_ring_mpsc_capacity(const kira_ring_mpsc_t *q);
bool   kira_ring_mpsc_is_empty(const kira_ring_mpsc_t *q);
bool   kira_ring_mpsc_is_full(const kira_ring_mpsc_t *q);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_RING_MPSC_H */
