#include "kira_clock_sched.h"

#include <string.h>

/*
 * KiraOS Tickless Coalesced Clock & Seqlock Timebase Implementation
 *
 * Strictly 0 B static .bss: all state is caller-owned.
 * Strictly zero VLAs: fixed KIRA_TIMER_BATCH_MAX stack dispatch buffer.
 */

typedef struct kira_timer_dispatch {
    kira_timer_cb_t callback;
    void           *ctx;
    uint64_t        now_ns;
    uint64_t        overruns;
    uint64_t        period_ns;
} kira_timer_dispatch_t;

static inline uint64_t kira_sat_add_u64(uint64_t a, uint64_t b) {
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static inline uint64_t kira_mul_shift_u64(uint64_t delta, uint64_t mult, uint32_t shift) {
    if (delta == 0ULL || mult == 0ULL) {
        return 0ULL;
    }
#if defined(__SIZEOF_INT128__)
    unsigned __int128 prod = ((unsigned __int128)delta * (unsigned __int128)mult) >> shift;
    if (prod > (unsigned __int128)UINT64_MAX) {
        return UINT64_MAX;
    }
    return (uint64_t)prod;
#else
    uint64_t a_lo = (uint32_t)delta;
    uint64_t a_hi = delta >> 32U;
    uint64_t b_lo = (uint32_t)mult;
    uint64_t b_hi = mult >> 32U;

    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;

    uint64_t mid = (p0 >> 32U) + (uint32_t)p1 + (uint32_t)p2;
    uint64_t hi  = p3 + (p1 >> 32U) + (p2 >> 32U) + (mid >> 32U);
    uint64_t lo  = (mid << 32U) | (uint32_t)p0;

    if (shift == 0U) {
        return (hi != 0ULL) ? UINT64_MAX : lo;
    }
    if (shift >= 64U) {
        return hi >> (shift - 64U);
    }
    if ((hi >> shift) != 0ULL) {
        return UINT64_MAX;
    }
    return (hi << (64U - shift)) | (lo >> shift);
#endif
}

/* --- Seqlock Timebase --- */

int kira_time_calc_scale(uint64_t freq_hz, uint64_t *out_mult, uint32_t *out_shift) {
    if (freq_hz == 0ULL || out_mult == NULL || out_shift == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    uint32_t shift = 32U;
#if defined(__SIZEOF_INT128__)
    unsigned __int128 num = ((unsigned __int128)1000000000ULL << shift) +
                            ((unsigned __int128)freq_hz / 2U);
    unsigned __int128 q = num / (unsigned __int128)freq_hz;
    while (q == 0U && shift < 62U) {
        shift++;
        num = ((unsigned __int128)1000000000ULL << shift) +
              ((unsigned __int128)freq_hz / 2U);
        q = num / (unsigned __int128)freq_hz;
    }
    if (q == 0U || q > (unsigned __int128)UINT64_MAX) {
        return KIRA_CLOCK_ERR_RANGE;
    }
    *out_mult  = (uint64_t)q;
    *out_shift = shift;
    return KIRA_CLOCK_OK;
#else
    uint64_t num = 1000000000ULL << shift;
    uint64_t q = (num + (freq_hz / 2ULL)) / freq_hz;
    if (q == 0ULL) {
        return KIRA_CLOCK_ERR_RANGE;
    }
    *out_mult  = q;
    *out_shift = shift;
    return KIRA_CLOCK_OK;
#endif
}

int kira_time_page_init(kira_time_shared_page_t *page,
                        uint64_t base_cycles,
                        uint64_t base_mono_ns,
                        uint64_t mult,
                        uint32_t shift,
                        uint64_t max_delta_cycles,
                        uint32_t flags) {
    if (page == NULL || shift > 63U || mult == 0ULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    memset(page, 0, sizeof(*page));
    atomic_init(&page->seq, 1U);
    atomic_thread_fence(memory_order_release);

    page->shift            = shift;
    page->base_cycles      = base_cycles;
    page->base_mono_ns     = base_mono_ns;
    page->sleep_offset_ns  = 0ULL;
    page->mult             = mult;
    page->max_delta_cycles = max_delta_cycles;
    page->last_mono_ns     = base_mono_ns;
    page->flags            = flags | KIRA_TIME_FLAG_VALID;
    page->generation       = 1U;

    atomic_store_explicit(&page->seq, 2U, memory_order_release);
    return KIRA_CLOCK_OK;
}

int kira_time_page_update(kira_time_shared_page_t *page,
                          uint64_t base_cycles,
                          uint64_t base_mono_ns,
                          uint64_t sleep_offset_ns,
                          uint64_t mult,
                          uint32_t shift,
                          uint64_t max_delta_cycles,
                          uint32_t flags) {
    if (page == NULL || shift > 63U || mult == 0ULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    uint32_t s = atomic_load_explicit(&page->seq, memory_order_relaxed);
    if ((s & 1U) != 0U) {
        return KIRA_CLOCK_ERR_CONTENDED;
    }

    atomic_store_explicit(&page->seq, s + 1U, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);

    uint64_t floor_mono = (base_mono_ns < page->last_mono_ns)
                              ? page->last_mono_ns
                              : base_mono_ns;

    page->shift            = shift;
    page->base_cycles      = base_cycles;
    page->base_mono_ns     = floor_mono;
    page->sleep_offset_ns  = sleep_offset_ns;
    page->mult             = mult;
    page->max_delta_cycles = max_delta_cycles;
    page->last_mono_ns     = floor_mono;
    page->flags            = flags | KIRA_TIME_FLAG_VALID;
    page->generation       = page->generation + 1U;

    atomic_store_explicit(&page->seq, s + 2U, memory_order_release);
    return KIRA_CLOCK_OK;
}

int kira_time_page_resume_from_suspend(kira_time_shared_page_t *page,
                                       uint64_t new_base_cycles,
                                       uint64_t suspend_duration_ns) {
    if (page == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    uint32_t s = atomic_load_explicit(&page->seq, memory_order_relaxed);
    if ((s & 1U) != 0U) {
        return KIRA_CLOCK_ERR_CONTENDED;
    }

    atomic_store_explicit(&page->seq, s + 1U, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);

    page->base_cycles     = new_base_cycles;
    page->sleep_offset_ns = kira_sat_add_u64(page->sleep_offset_ns, suspend_duration_ns);
    page->flags          &= ~KIRA_TIME_FLAG_SUSPENDED;
    page->flags          |= KIRA_TIME_FLAG_VALID;
    page->generation      = page->generation + 1U;

    atomic_store_explicit(&page->seq, s + 2U, memory_order_release);
    return KIRA_CLOCK_OK;
}

int kira_time_read(const kira_time_shared_page_t *page,
                   uint64_t raw_cycles,
                   kira_time_sample_t *out_sample) {
    if (page == NULL || out_sample == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    uint32_t shift            = 0U;
    uint64_t base_cycles      = 0ULL;
    uint64_t base_mono_ns     = 0ULL;
    uint64_t sleep_offset_ns  = 0ULL;
    uint64_t mult             = 0ULL;
    uint64_t max_delta_cycles = 0ULL;
    uint64_t last_mono_ns     = 0ULL;
    uint32_t flags            = 0U;
    uint32_t generation       = 0U;
    bool     consistent       = false;

    for (uint32_t tries = 0U; tries < KIRA_SEQLOCK_MAX_RETRIES; ++tries) {
        uint32_t s1 = atomic_load_explicit(&page->seq, memory_order_acquire);
        if ((s1 & 1U) != 0U) {
            continue;
        }

        shift            = page->shift;
        base_cycles      = page->base_cycles;
        base_mono_ns     = page->base_mono_ns;
        sleep_offset_ns  = page->sleep_offset_ns;
        mult             = page->mult;
        max_delta_cycles = page->max_delta_cycles;
        last_mono_ns     = page->last_mono_ns;
        flags            = page->flags;
        generation       = page->generation;

        atomic_thread_fence(memory_order_acquire);
        uint32_t s2 = atomic_load_explicit(&page->seq, memory_order_relaxed);
        if (s1 == s2) {
            consistent = true;
            break;
        }
    }

    if (!consistent) {
        return KIRA_CLOCK_ERR_CONTENDED;
    }
    if ((flags & KIRA_TIME_FLAG_VALID) == 0U || shift > 63U) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    bool skew_clamped = false;
    uint64_t delta_cycles = 0ULL;
    if (raw_cycles < base_cycles) {
        delta_cycles = 0ULL;
        skew_clamped = true;
    } else {
        delta_cycles = raw_cycles - base_cycles;
        if (max_delta_cycles != 0ULL && delta_cycles > max_delta_cycles) {
            delta_cycles = max_delta_cycles;
            skew_clamped = true;
        }
    }

    uint64_t delta_ns = kira_mul_shift_u64(delta_cycles, mult, shift);
    uint64_t mono_ns  = kira_sat_add_u64(base_mono_ns, delta_ns);
    if (mono_ns < last_mono_ns) {
        mono_ns      = last_mono_ns;
        skew_clamped = true;
    }

    out_sample->mono_ns       = mono_ns;
    out_sample->continuous_ns = kira_sat_add_u64(mono_ns, sleep_offset_ns);
    out_sample->generation    = generation;
    out_sample->flags         = flags;
    out_sample->skew_clamped  = skew_clamped;
    return KIRA_CLOCK_OK;
}

uint64_t kira_time_read_monotonic_ns(const kira_time_shared_page_t *page,
                                     uint64_t raw_cycles) {
    kira_time_sample_t sample;
    if (kira_time_read(page, raw_cycles, &sample) != KIRA_CLOCK_OK) {
        return 0ULL;
    }
    return sample.mono_ns;
}

uint64_t kira_time_read_continuous_ns(const kira_time_shared_page_t *page,
                                      uint64_t raw_cycles) {
    kira_time_sample_t sample;
    if (kira_time_read(page, raw_cycles, &sample) != KIRA_CLOCK_OK) {
        return 0ULL;
    }
    return sample.continuous_ns;
}

/* --- Primary Min-Heap (keyed by latest_ns) --- */

static inline bool kira_heap_less_latest(const kira_timer_t *a, const kira_timer_t *b) {
    if (a->latest_ns != b->latest_ns) {
        return a->latest_ns < b->latest_ns;
    }
    if (a->earliest_ns != b->earliest_ns) {
        return a->earliest_ns < b->earliest_ns;
    }
    return a->gen < b->gen;
}

static inline void kira_heap_swap(kira_timer_cpu_queue_t *q, uint32_t i, uint32_t j) {
    kira_timer_t *tmp = q->heap[i];
    q->heap[i]        = q->heap[j];
    q->heap[j]        = tmp;
    q->heap[i]->heap_idx = i;
    q->heap[j]->heap_idx = j;
}

static void kira_heap_sift_up(kira_timer_cpu_queue_t *q, uint32_t idx) {
    while (idx > 0U) {
        uint32_t parent = (idx - 1U) / 2U;
        if (!kira_heap_less_latest(q->heap[idx], q->heap[parent])) {
            break;
        }
        kira_heap_swap(q, idx, parent);
        idx = parent;
    }
}

static void kira_heap_sift_down(kira_timer_cpu_queue_t *q, uint32_t idx) {
    for (;;) {
        uint32_t left     = (idx * 2U) + 1U;
        uint32_t right    = left + 1U;
        uint32_t smallest = idx;

        if (left < q->count && kira_heap_less_latest(q->heap[left], q->heap[smallest])) {
            smallest = left;
        }
        if (right < q->count && kira_heap_less_latest(q->heap[right], q->heap[smallest])) {
            smallest = right;
        }
        if (smallest == idx) {
            break;
        }
        kira_heap_swap(q, idx, smallest);
        idx = smallest;
    }
}

static int kira_heap_push(kira_timer_cpu_queue_t *q, kira_timer_t *t) {
    if (q->count >= q->capacity) {
        return KIRA_CLOCK_ERR_FULL;
    }
    uint32_t idx = q->count++;
    q->heap[idx] = t;
    t->heap_idx  = idx;
    kira_heap_sift_up(q, idx);
    return KIRA_CLOCK_OK;
}

static void kira_heap_remove_at(kira_timer_cpu_queue_t *q, uint32_t idx) {
    if (idx >= q->count) {
        return;
    }
    kira_timer_t *removed = q->heap[idx];
    uint32_t last         = --q->count;
    removed->heap_idx     = KIRA_TIMER_IDX_NONE;

    if (idx < last) {
        q->heap[idx]           = q->heap[last];
        q->heap[idx]->heap_idx = idx;
        if (idx > 0U && kira_heap_less_latest(q->heap[idx], q->heap[(idx - 1U) / 2U])) {
            kira_heap_sift_up(q, idx);
        } else {
            kira_heap_sift_down(q, idx);
        }
    }
    q->heap[last] = NULL;
}

/* --- Secondary Coalescing Min-Heap (keyed by earliest_ns) --- */

static inline bool kira_bg_less_earliest(const kira_timer_t *a, const kira_timer_t *b) {
    if (a->earliest_ns != b->earliest_ns) {
        return a->earliest_ns < b->earliest_ns;
    }
    if (a->latest_ns != b->latest_ns) {
        return a->latest_ns < b->latest_ns;
    }
    return a->gen < b->gen;
}

static inline void kira_bg_swap(kira_timer_cpu_queue_t *q, uint32_t i, uint32_t j) {
    kira_timer_t *tmp = q->bg_heap[i];
    q->bg_heap[i]     = q->bg_heap[j];
    q->bg_heap[j]     = tmp;
    q->bg_heap[i]->bg_idx = i;
    q->bg_heap[j]->bg_idx = j;
}

static void kira_bg_sift_up(kira_timer_cpu_queue_t *q, uint32_t idx) {
    while (idx > 0U) {
        uint32_t parent = (idx - 1U) / 2U;
        if (!kira_bg_less_earliest(q->bg_heap[idx], q->bg_heap[parent])) {
            break;
        }
        kira_bg_swap(q, idx, parent);
        idx = parent;
    }
}

static void kira_bg_sift_down(kira_timer_cpu_queue_t *q, uint32_t idx) {
    for (;;) {
        uint32_t left     = (idx * 2U) + 1U;
        uint32_t right    = left + 1U;
        uint32_t smallest = idx;

        if (left < q->bg_count && kira_bg_less_earliest(q->bg_heap[left], q->bg_heap[smallest])) {
            smallest = left;
        }
        if (right < q->bg_count && kira_bg_less_earliest(q->bg_heap[right], q->bg_heap[smallest])) {
            smallest = right;
        }
        if (smallest == idx) {
            break;
        }
        kira_bg_swap(q, idx, smallest);
        idx = smallest;
    }
}

static void kira_bg_try_push(kira_timer_cpu_queue_t *q, kira_timer_t *t) {
    if (q->bg_heap == NULL || q->bg_count >= q->bg_capacity) {
        t->bg_idx = KIRA_TIMER_IDX_NONE;
        return;
    }
    if (t->leeway_ns == 0ULL && (t->flags & KIRA_TIMER_FLAG_DEFERRED) == 0U) {
        t->bg_idx = KIRA_TIMER_IDX_NONE;
        return;
    }
    uint32_t idx    = q->bg_count++;
    q->bg_heap[idx] = t;
    t->bg_idx       = idx;
    kira_bg_sift_up(q, idx);
}

static void kira_bg_remove_at(kira_timer_cpu_queue_t *q, uint32_t idx) {
    if (q->bg_heap == NULL || idx >= q->bg_count) {
        return;
    }
    kira_timer_t *removed = q->bg_heap[idx];
    uint32_t last         = --q->bg_count;
    removed->bg_idx       = KIRA_TIMER_IDX_NONE;

    if (idx < last) {
        q->bg_heap[idx]         = q->bg_heap[last];
        q->bg_heap[idx]->bg_idx = idx;
        if (idx > 0U && kira_bg_less_earliest(q->bg_heap[idx], q->bg_heap[(idx - 1U) / 2U])) {
            kira_bg_sift_up(q, idx);
        } else {
            kira_bg_sift_down(q, idx);
        }
    }
    q->bg_heap[last] = NULL;
}

static void kira_queue_detach_timer(kira_timer_cpu_queue_t *q, kira_timer_t *t) {
    if (t->heap_idx != KIRA_TIMER_IDX_NONE &&
        t->heap_idx < q->count &&
        q->heap[t->heap_idx] == t) {
        kira_heap_remove_at(q, t->heap_idx);
    }
    if (t->bg_idx != KIRA_TIMER_IDX_NONE &&
        q->bg_heap != NULL &&
        t->bg_idx < q->bg_count &&
        q->bg_heap[t->bg_idx] == t) {
        kira_bg_remove_at(q, t->bg_idx);
    }
}

static void kira_queue_refresh_hw_desired(kira_timer_cpu_queue_t *q) {
    uint64_t next_ns = (q->count > 0U) ? q->heap[0]->latest_ns : UINT64_MAX;
    q->hw_desired_ns = next_ns;
    if (q->hw_desired_ns != q->hw_programmed_ns) {
        q->hw_dirty = true;
    } else {
        q->hw_dirty = false;
        q->stat_hw_elided++;
    }
}

/* --- Public Queue & Timer API --- */

int kira_timer_cpu_queue_init(kira_timer_cpu_queue_t *q,
                              uint32_t cpu_id,
                              kira_timer_t **heap_slots,
                              uint32_t capacity,
                              const kira_clock_hw_ops_t *hw_ops) {
    if (q == NULL || heap_slots == NULL || capacity == 0U) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    memset(q, 0, sizeof(*q));
    q->heap             = heap_slots;
    q->capacity         = capacity;
    q->cpu_id           = cpu_id;
    q->hw_programmed_ns = UINT64_MAX;
    q->hw_desired_ns    = UINT64_MAX;
    q->hw_dirty         = false;

    if (hw_ops != NULL) {
        q->hw_ops = *hw_ops;
    }

    for (uint32_t i = 0U; i < capacity; ++i) {
        heap_slots[i] = NULL;
    }
    return KIRA_CLOCK_OK;
}

int kira_timer_cpu_queue_attach_bg_lane(kira_timer_cpu_queue_t *q,
                                        kira_timer_t **bg_slots,
                                        uint32_t bg_capacity) {
    if (q == NULL || bg_slots == NULL || bg_capacity == 0U || q->count > 0U) {
        return KIRA_CLOCK_ERR_INVALID;
    }
    q->bg_heap     = bg_slots;
    q->bg_capacity = bg_capacity;
    q->bg_count    = 0U;
    for (uint32_t i = 0U; i < bg_capacity; ++i) {
        bg_slots[i] = NULL;
    }
    return KIRA_CLOCK_OK;
}

int kira_timer_init(kira_timer_t *timer,
                    kira_clock_domain_t domain,
                    uint32_t flags,
                    kira_timer_cb_t callback,
                    void *ctx) {
    if (timer == NULL || callback == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }
    if (domain != KIRA_CLOCK_MONOTONIC && domain != KIRA_CLOCK_CONTINUOUS) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    memset(timer, 0, sizeof(*timer));
    timer->callback     = callback;
    timer->ctx          = ctx;
    timer->flags        = flags;
    timer->clock_domain = (uint32_t)domain;
    timer->heap_idx     = KIRA_TIMER_IDX_NONE;
    timer->bg_idx       = KIRA_TIMER_IDX_NONE;
    timer->state        = (uint32_t)KIRA_TIMER_STATE_IDLE;
    return KIRA_CLOCK_OK;
}

int kira_timer_arm(kira_timer_cpu_queue_t *q,
                   kira_timer_t *timer,
                   uint64_t earliest_ns,
                   uint64_t leeway_ns,
                   uint64_t period_ns) {
    if (q == NULL || timer == NULL || timer->callback == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }
    if ((timer->flags & KIRA_TIMER_FLAG_PERIODIC) != 0U && period_ns == 0ULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    /* Safe re-arm: detach if already queued on this CPU queue. */
    if (timer->state == (uint32_t)KIRA_TIMER_STATE_ARMED) {
        if (timer->cpu_id != q->cpu_id ||
            timer->heap_idx >= q->count ||
            q->heap[timer->heap_idx] != timer) {
            return KIRA_CLOCK_ERR_INVALID;
        }
        kira_queue_detach_timer(q, timer);
    }

    uint64_t effective_leeway = ((timer->flags & KIRA_TIMER_FLAG_STRICT) != 0U)
                                    ? 0ULL
                                    : leeway_ns;
    timer->earliest_ns = earliest_ns;
    timer->leeway_ns   = effective_leeway;
    timer->latest_ns   = kira_sat_add_u64(earliest_ns, effective_leeway);
    timer->period_ns   = ((timer->flags & KIRA_TIMER_FLAG_PERIODIC) != 0U) ? period_ns : 0ULL;
    timer->cpu_id      = q->cpu_id;
    timer->gen         = timer->gen + 1ULL;

    int rc = kira_heap_push(q, timer);
    if (rc != KIRA_CLOCK_OK) {
        timer->state    = (uint32_t)KIRA_TIMER_STATE_IDLE;
        timer->heap_idx = KIRA_TIMER_IDX_NONE;
        timer->bg_idx   = KIRA_TIMER_IDX_NONE;
        return rc;
    }

    kira_bg_try_push(q, timer);
    timer->state = (uint32_t)KIRA_TIMER_STATE_ARMED;
    kira_queue_refresh_hw_desired(q);
    return KIRA_CLOCK_OK;
}

int kira_timer_cancel(kira_timer_cpu_queue_t *q, kira_timer_t *timer) {
    if (q == NULL || timer == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }
    if (timer->state != (uint32_t)KIRA_TIMER_STATE_ARMED ||
        timer->heap_idx == KIRA_TIMER_IDX_NONE) {
        return KIRA_CLOCK_ERR_NOT_ARMED;
    }
    if (timer->cpu_id != q->cpu_id ||
        timer->heap_idx >= q->count ||
        q->heap[timer->heap_idx] != timer) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    kira_queue_detach_timer(q, timer);
    timer->state = (uint32_t)KIRA_TIMER_STATE_CANCELLED;
    timer->gen   = timer->gen + 1ULL;
    kira_queue_refresh_hw_desired(q);
    return KIRA_CLOCK_OK;
}

uint64_t kira_timer_next_deadline_ns(const kira_timer_cpu_queue_t *q) {
    if (q == NULL || q->count == 0U) {
        return UINT64_MAX;
    }
    return q->heap[0]->latest_ns;
}

static void kira_stage_expired_timer(kira_timer_cpu_queue_t *q,
                                     kira_timer_t *t,
                                     uint64_t now_ns,
                                     bool coalesced,
                                     kira_timer_dispatch_t *slot) {
    uint64_t overruns = 0ULL;

    kira_queue_detach_timer(q, t);

    if (coalesced) {
        q->stat_timers_coalesced++;
    }
    q->stat_timers_fired++;

    if ((t->flags & KIRA_TIMER_FLAG_PERIODIC) != 0U && t->period_ns > 0ULL) {
        /* O(1) periodic catch-up with zero retry spin. */
        uint64_t elapsed = (now_ns > t->earliest_ns) ? (now_ns - t->earliest_ns) : 0ULL;
        uint64_t steps   = (elapsed / t->period_ns) + 1ULL;
        overruns         = steps - 1ULL;
        q->stat_periodic_overruns += overruns;

        uint64_t next_earliest = UINT64_MAX;
        if (steps <= UINT64_MAX / t->period_ns) {
            next_earliest = kira_sat_add_u64(t->earliest_ns, steps * t->period_ns);
        }
        uint64_t effective_leeway = ((t->flags & KIRA_TIMER_FLAG_STRICT) != 0U)
                                        ? 0ULL
                                        : t->leeway_ns;

        slot->callback  = t->callback;
        slot->ctx       = t->ctx;
        slot->now_ns    = now_ns;
        slot->overruns  = overruns;
        slot->period_ns = t->period_ns;

        t->earliest_ns = next_earliest;
        t->latest_ns   = kira_sat_add_u64(next_earliest, effective_leeway);
        t->gen         = t->gen + 1ULL;
        t->state       = (uint32_t)KIRA_TIMER_STATE_ARMED;

        /* Re-insert before dispatching so callback can safely cancel or re-arm. */
        (void)kira_heap_push(q, t);
        kira_bg_try_push(q, t);
    } else {
        /* Stack-safe snapshot: timer is detached and never touched again. */
        slot->callback  = t->callback;
        slot->ctx       = t->ctx;
        slot->now_ns    = now_ns;
        slot->overruns  = 0ULL;
        slot->period_ns = 0ULL;

        t->state = (uint32_t)KIRA_TIMER_STATE_IDLE;
    }
}

int kira_clock_expire(kira_timer_cpu_queue_t *q, uint64_t now_ns) {
    if (q == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    int total_fired = 0;
    uint32_t max_batches = (q->capacity / KIRA_TIMER_BATCH_MAX) + 4U;

    for (uint32_t round = 0U; round < max_batches; ++round) {
        kira_timer_dispatch_t batch[KIRA_TIMER_BATCH_MAX];
        uint32_t batch_n = 0U;

        /* 1. Drain all timers whose latest_ns deadline has been reached. */
        while (batch_n < KIRA_TIMER_BATCH_MAX &&
               q->count > 0U &&
               q->heap[0]->latest_ns <= now_ns) {
            kira_timer_t *t = q->heap[0];
            kira_stage_expired_timer(q, t, now_ns, false, &batch[batch_n++]);
        }

        /* 2. Coalesce eligible timers from the secondary earliest_ns lane in O(log N). */
        while (batch_n < KIRA_TIMER_BATCH_MAX &&
               q->bg_heap != NULL &&
               q->bg_count > 0U &&
               q->bg_heap[0]->earliest_ns <= now_ns) {
            kira_timer_t *t = q->bg_heap[0];
            bool early = (now_ns < t->latest_ns);
            kira_stage_expired_timer(q, t, now_ns, early, &batch[batch_n++]);
        }

        /* 3. Coalesce any remaining primary-heap timers with earliest_ns <= now_ns. */
        if (batch_n < KIRA_TIMER_BATCH_MAX && q->count > 0U) {
            uint32_t idx = 0U;
            while (idx < q->count && batch_n < KIRA_TIMER_BATCH_MAX) {
                kira_timer_t *t = q->heap[idx];
                if (t->earliest_ns <= now_ns) {
                    bool early = (now_ns < t->latest_ns);
                    kira_stage_expired_timer(q, t, now_ns, early, &batch[batch_n++]);
                    /* Element at idx changed; re-check same idx. */
                } else {
                    idx++;
                }
            }
        }

        if (batch_n == 0U) {
            break;
        }

        kira_queue_refresh_hw_desired(q);

        /* 4. Dispatch from stack snapshot without dereferencing timer pointers. */
        for (uint32_t i = 0U; i < batch_n; ++i) {
            if (batch[i].callback != NULL) {
                batch[i].callback(batch[i].ctx, batch[i].now_ns, batch[i].overruns);
            }
        }

        total_fired += (int)batch_n;
        if (batch_n < KIRA_TIMER_BATCH_MAX) {
            break;
        }
    }

    return total_fired;
}

int kira_clock_commit_hw(kira_timer_cpu_queue_t *q) {
    if (q == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    q->hw_desired_ns = (q->count > 0U) ? q->heap[0]->latest_ns : UINT64_MAX;
    if (!q->hw_dirty || q->hw_desired_ns == q->hw_programmed_ns) {
        q->hw_dirty = false;
        q->stat_hw_elided++;
        return KIRA_CLOCK_OK;
    }

    if (q->hw_desired_ns == UINT64_MAX) {
        if (q->hw_ops.disarm != NULL) {
            int rc = q->hw_ops.disarm(q->hw_ops.hw_ctx, q->cpu_id);
            if (rc != 0) {
                return KIRA_CLOCK_ERR_HW_FAIL;
            }
        }
        q->hw_programmed_ns = UINT64_MAX;
        q->hw_dirty         = false;
        q->stat_hw_disarms++;
        return KIRA_CLOCK_OK;
    }

    if (q->hw_ops.program_deadline != NULL) {
        int rc = q->hw_ops.program_deadline(q->hw_ops.hw_ctx, q->cpu_id, q->hw_desired_ns);
        if (rc != 0) {
            return KIRA_CLOCK_ERR_HW_FAIL;
        }
    }

    q->hw_programmed_ns = q->hw_desired_ns;
    q->hw_dirty         = false;
    q->stat_hw_programs++;
    return KIRA_CLOCK_OK;
}

int kira_clock_scan_suspend_wake(const kira_timer_cpu_queue_t *queues,
                                 uint32_t cpu_count,
                                 uint64_t now_mono_ns,
                                 uint64_t now_cont_ns,
                                 kira_rtc_wake_plan_t *out_plan) {
    if (queues == NULL || cpu_count == 0U || out_plan == NULL) {
        return KIRA_CLOCK_ERR_INVALID;
    }

    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->has_wake            = false;
    out_plan->wake_earliest_ns    = UINT64_MAX;
    out_plan->wake_latest_ns      = UINT64_MAX;
    out_plan->remaining_latest_ns = UINT64_MAX;

    for (uint32_t c = 0U; c < cpu_count; ++c) {
        const kira_timer_cpu_queue_t *q = &queues[c];
        if (q->heap == NULL || q->count > q->capacity) {
            return KIRA_CLOCK_ERR_INVALID;
        }
        for (uint32_t i = 0U; i < q->count; ++i) {
            const kira_timer_t *t = q->heap[i];
            if (t == NULL || (t->flags & KIRA_TIMER_FLAG_WAKE_RTC) == 0U) {
                continue;
            }
            out_plan->rtc_timer_count++;

            uint64_t domain_now = (t->clock_domain == (uint32_t)KIRA_CLOCK_CONTINUOUS)
                                      ? now_cont_ns
                                      : now_mono_ns;
            uint64_t rem_latest = (t->latest_ns > domain_now)
                                      ? (t->latest_ns - domain_now)
                                      : 0ULL;

            if (!out_plan->has_wake || rem_latest < out_plan->remaining_latest_ns) {
                out_plan->has_wake            = true;
                out_plan->wake_earliest_ns    = t->earliest_ns;
                out_plan->wake_latest_ns      = t->latest_ns;
                out_plan->remaining_latest_ns = rem_latest;
                out_plan->owner_cpu           = q->cpu_id;
                out_plan->clock_domain        = t->clock_domain;
            }
        }
    }

    return KIRA_CLOCK_OK;
}

/* --- Built-in Deterministic Self-Test (0 B static BSS) --- */

typedef struct kira_selftest_hw {
    uint64_t last_deadline;
    uint32_t programs;
    uint32_t disarms;
} kira_selftest_hw_t;

typedef struct kira_selftest_cb {
    uint32_t calls;
    uint64_t last_now;
    uint64_t last_overruns;
} kira_selftest_cb_t;

static int kira_selftest_hw_program(void *ctx, uint32_t cpu_id, uint64_t deadline_ns) {
    kira_selftest_hw_t *hw = (kira_selftest_hw_t *)ctx;
    (void)cpu_id;
    hw->last_deadline = deadline_ns;
    hw->programs++;
    return 0;
}

static int kira_selftest_hw_disarm(void *ctx, uint32_t cpu_id) {
    kira_selftest_hw_t *hw = (kira_selftest_hw_t *)ctx;
    (void)cpu_id;
    hw->last_deadline = UINT64_MAX;
    hw->disarms++;
    return 0;
}

static void kira_selftest_cb_fn(void *ctx, uint64_t now_ns, uint64_t overruns) {
    kira_selftest_cb_t *st = (kira_selftest_cb_t *)ctx;
    st->calls++;
    st->last_now      = now_ns;
    st->last_overruns = overruns;
}

int kira_clock_sched_selftest(void) {
    /* 1. Seqlock timebase: scaling, continuous offset, and TSC skew clamp. */
    uint64_t mult = 0ULL;
    uint32_t shift = 0U;
    if (kira_time_calc_scale(1000000000ULL, &mult, &shift) != KIRA_CLOCK_OK) {
        return -1;
    }

    kira_time_shared_page_t page;
    if (kira_time_page_init(&page, 10000ULL, 50000ULL, mult, shift, 0ULL,
                            KIRA_TIME_FLAG_INVARIANT) != KIRA_CLOCK_OK) {
        return -2;
    }

    kira_time_sample_t s;
    if (kira_time_read(&page, 12500ULL, &s) != KIRA_CLOCK_OK ||
        s.mono_ns != 52500ULL || s.continuous_ns != 52500ULL || s.skew_clamped) {
        return -3;
    }

    /* Backward TSC skew must clamp to base_mono_ns rather than regressing. */
    if (kira_time_read(&page, 9000ULL, &s) != KIRA_CLOCK_OK ||
        s.mono_ns != 50000ULL || !s.skew_clamped) {
        return -4;
    }

    /* Suspend resume advances continuous clock without advancing monotonic. */
    if (kira_time_page_resume_from_suspend(&page, 20000ULL, 5000000ULL) != KIRA_CLOCK_OK) {
        return -5;
    }
    if (kira_time_read(&page, 21000ULL, &s) != KIRA_CLOCK_OK ||
        s.mono_ns != 51000ULL || s.continuous_ns != 5051000ULL) {
        return -6;
    }

    /* 2. Per-CPU queue, coalescing, deferred HW commit, periodic O(1) catch-up, RTC scan. */
    kira_timer_t *slots[8];
    kira_timer_t *bg_slots[8];
    kira_selftest_hw_t hw = { UINT64_MAX, 0U, 0U };
    kira_clock_hw_ops_t ops = { kira_selftest_hw_program, kira_selftest_hw_disarm, &hw };
    kira_timer_cpu_queue_t q;

    if (kira_timer_cpu_queue_init(&q, 0U, slots, 8U, &ops) != KIRA_CLOCK_OK) {
        return -7;
    }
    if (kira_timer_cpu_queue_attach_bg_lane(&q, bg_slots, 8U) != KIRA_CLOCK_OK) {
        return -8;
    }

    kira_selftest_cb_t c1 = { 0U, 0ULL, 0ULL };
    kira_selftest_cb_t c2 = { 0U, 0ULL, 0ULL };
    kira_selftest_cb_t c3 = { 0U, 0ULL, 0ULL };
    kira_timer_t t_strict, t_coal, t_periodic;

    if (kira_timer_init(&t_strict, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_STRICT,
                        kira_selftest_cb_fn, &c1) != KIRA_CLOCK_OK ||
        kira_timer_init(&t_coal, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_DEFERRED,
                        kira_selftest_cb_fn, &c2) != KIRA_CLOCK_OK ||
        kira_timer_init(&t_periodic, KIRA_CLOCK_CONTINUOUS,
                        KIRA_TIMER_FLAG_PERIODIC | KIRA_TIMER_FLAG_WAKE_RTC,
                        kira_selftest_cb_fn, &c3) != KIRA_CLOCK_OK) {
        return -9;
    }

    /* Arm 3 timers without committing HW yet: HW writes must remain 0. */
    if (kira_timer_arm(&q, &t_strict, 1000ULL, 500ULL, 0ULL) != KIRA_CLOCK_OK ||
        kira_timer_arm(&q, &t_coal, 900ULL, 2000ULL, 0ULL) != KIRA_CLOCK_OK ||
        kira_timer_arm(&q, &t_periodic, 5000ULL, 0ULL, 1000ULL) != KIRA_CLOCK_OK) {
        return -10;
    }
    if (hw.programs != 0U || kira_timer_next_deadline_ns(&q) != 1000ULL) {
        return -11;
    }
    if (kira_clock_commit_hw(&q) != KIRA_CLOCK_OK ||
        hw.programs != 1U || hw.last_deadline != 1000ULL) {
        return -12;
    }

    /* Expire at 1000: strict timer fires AND overlapping t_coal [900, 2900] coalesces. */
    if (kira_clock_expire(&q, 1000ULL) != 2 || c1.calls != 1U || c2.calls != 1U ||
        q.stat_timers_coalesced != 1ULL) {
        return -13;
    }

    /* Suspend RTC scan should find t_periodic. */
    kira_rtc_wake_plan_t plan;
    if (kira_clock_scan_suspend_wake(&q, 1U, 1000ULL, 1000ULL, &plan) != KIRA_CLOCK_OK ||
        !plan.has_wake || plan.wake_latest_ns != 5000ULL || plan.rtc_timer_count != 1U) {
        return -14;
    }

    /* Periodic O(1) overrun catch-up: jump straight to 15250 -> 10 missed periods. */
    if (kira_clock_expire(&q, 15250ULL) != 1 || c3.calls != 1U ||
        c3.last_overruns != 10ULL || t_periodic.earliest_ns != 16000ULL) {
        return -15;
    }

    if (kira_timer_cancel(&q, &t_periodic) != KIRA_CLOCK_OK ||
        kira_clock_commit_hw(&q) != KIRA_CLOCK_OK || hw.disarms != 1U) {
        return -16;
    }

    return 0;
}
