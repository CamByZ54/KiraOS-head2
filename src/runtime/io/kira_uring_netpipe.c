#include "kira_uring_netpipe.h"
#include "kira_hugepage.h"

#include <stdatomic.h>
#include <string.h>

#define KIRA_L3_RING_MAGIC        0x4B4C3352u /* "KL3R" */
#define KIRA_L3_RING_MIN_CAP      4096u
#define KIRA_L3_Q7_IDLE_SHRINK    16
#define KIRA_L3_Q7_FLUSH_BATCH    96
#define KIRA_L3_Q7_BACKPRESSURE   120

typedef enum {
    KIRA_L3_BP_NONE         = 0,
    KIRA_L3_BP_IDLE_SHRINK  = 1,
    KIRA_L3_BP_FLUSH_BATCH  = 2,
    KIRA_L3_BP_BACKPRESSURE = 3
} kira_l3_bp_action_t;

typedef struct {
    uint32_t        magic;
    uint32_t        flags;
    size_t          cap_bytes; /* Unbounded power-of-two >= 4096 (no 4 MiB cap) */
    size_t          mask;
    kira_huge_buf_t arena;
    _Alignas(64) _Atomic size_t head;
    _Alignas(64) _Atomic size_t tail;
} kira_l3_ring_t;

_Static_assert(sizeof(kira_unp_ctx_t) < 65536u,
               "kira_unp_ctx_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_unp_caps_t) < 65536u,
               "kira_unp_caps_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_unp_spa_t) < 65536u,
               "kira_unp_spa_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_l3_ring_t) < 4096u,
               "kira_l3_ring_t descriptor must stay < 4 KiB");
_Static_assert(sizeof(kira_l3_ring_t) < 65536u,
               "kira_l3_ring_t must stay below 64 KiB stack frame limit");

/*
 * Contract: kira_unp_valid_quantum
 *   requires:   true (any uint32_t value q).
 *   ensures:    returns true iff q is a power of two within
 *               [KIRA_UNP_SPA_QUANTUM_MIN, KIRA_UNP_SPA_QUANTUM_MAX]
 *               (i.e. 128, 256, 512, or 1024), preventing zero-sized or
 *               non-power-of-two ring/quantum wraparound.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static bool kira_unp_valid_quantum(uint32_t q) {
    return (q >= KIRA_UNP_SPA_QUANTUM_MIN) &&
           (q <= KIRA_UNP_SPA_QUANTUM_MAX) &&
           ((q & (q - 1u)) == 0u);
}

/*
 * Contract: kira_unp_valid_ctx
 *   requires:   true (ctx may be NULL or point to caller-owned storage).
 *   ensures:    returns true iff ctx is non-NULL, carries KIRA_UNP_MAGIC and
 *               KIRA_UNP_VERSION, and has a valid kira_unp_backend_t tag.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (read-only inspection of *ctx).
 */
static bool kira_unp_valid_ctx(const kira_unp_ctx_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    if ((ctx->magic != KIRA_UNP_MAGIC) || (ctx->version != KIRA_UNP_VERSION)) {
        return false;
    }
    if ((uint32_t)ctx->backend > (uint32_t)KIRA_UNP_BACKEND_URING_ZCRX) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_unp_init
 *   requires:   ctx points to writable caller-owned kira_unp_ctx_t storage, or NULL.
 *   ensures:    if ctx == NULL, returns KIRA_UNP_ERR_INVAL without memory writes;
 *               otherwise zeroes *ctx, sets magic/version, defaults backend to
 *               KIRA_UNP_BACKEND_EPOLL with zeroed ring/SQE flags, initializes SPA
 *               quantum to KIRA_UNP_SPA_QUANTUM_MIN @ KIRA_UNP_SPA_RATE_HZ, and
 *               returns KIRA_UNP_OK.
 *   terminates: always (constant-time, loop-free).
 *   effects:    writes *ctx when ctx != NULL; zero heap or static .bss allocation.
 */
int kira_unp_init(kira_unp_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->magic = KIRA_UNP_MAGIC;
    ctx->version = KIRA_UNP_VERSION;
    ctx->backend = KIRA_UNP_BACKEND_EPOLL;
    ctx->effective_setup_flags = 0u;
    ctx->effective_sqe_flags = 0u;
    ctx->has_send_zc = false;
    ctx->send_zc_enabled = false;
    ctx->has_provided_buf_ring = false;

    ctx->spa.sample_rate_hz = KIRA_UNP_SPA_RATE_HZ;
    ctx->spa.quantum_frames = KIRA_UNP_SPA_QUANTUM_MIN;
    ctx->spa.xrun_streak = 0u;
    ctx->spa.clean_streak = 0u;
    ctx->spa.total_xruns = 0u;
    ctx->spa.step_up_count = 0u;
    ctx->spa.step_down_count = 0u;
    ctx->spa.xrun_up_threshold = KIRA_UNP_SPA_XRUN_UP_STREAK;
    ctx->spa.clean_down_threshold = KIRA_UNP_SPA_CLEAN_DOWN_STREAK;

    return KIRA_UNP_OK;
}

/*
 * Contract: kira_unp_select_backend
 *   requires:   kira_unp_valid_ctx(ctx) and caps != NULL for success.
 *   ensures:    - returns KIRA_UNP_ERR_INVAL if ctx is invalid or caps == NULL.
 *               - resets backend-derived fields in *ctx prior to cap evaluation.
 *               - returns KIRA_UNP_ERR_FORBIDDEN_SQPOLL if SQPOLL is requested.
 *               - returns KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF if IOSQE_ASYNC is
 *                 combined with a provided buffer ring or BUFFER_SELECT.
 *               - falls back to KIRA_UNP_BACKEND_EPOLL with cleared ring/ZC flags
 *                 if io_uring or SINGLE_ISSUER | DEFER_TASKRUN is unavailable.
 *               - on any io_uring backend, enforces KIRA_UNP_SETUP_REQUIRED_FLAGS,
 *                 clears KIRA_UNP_SETUP_SQPOLL, strips IOSQE_ASYNC when provided
 *                 buffer rings are active, and enables send_zc_enabled iff
 *                 has_send_zc && payload_bytes >= KIRA_UNP_SEND_ZC_MIN_BYTES.
 *   terminates: always (constant-time, loop-free).
 *   effects:    mutates backend, flag, and ZC fields of *ctx when ctx is valid.
 */
int kira_unp_select_backend(kira_unp_ctx_t *ctx, const kira_unp_caps_t *caps) {
    if (!kira_unp_valid_ctx(ctx) || (caps == NULL)) {
        return KIRA_UNP_ERR_INVAL;
    }

    /* Validate landlock_abi and forbidden flags BEFORE mutating *ctx */
    if (caps->landlock_abi > KIRA_UNP_LL_ABI_MAX) {
        return KIRA_UNP_ERR_INVAL;
    }

    /* Hard invariant 1: SQPOLL is strictly forbidden */
    if ((caps->uring_setup_flags & KIRA_UNP_SETUP_SQPOLL) != 0u) {
        return KIRA_UNP_ERR_FORBIDDEN_SQPOLL;
    }

    /* Hard invariant 2: IOSQE_ASYNC is strictly forbidden on provided buffer rings */
    if (((caps->sqe_flags & KIRA_UNP_SQE_ASYNC) != 0u) &&
        (((caps->sqe_flags & KIRA_UNP_SQE_BUFFER_SELECT) != 0u) ||
         caps->has_provided_buf_ring)) {
        return KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF;
    }

    /* Validation passed; reset backend-derived state before applying caps */
    ctx->backend = KIRA_UNP_BACKEND_EPOLL;
    ctx->effective_setup_flags = 0u;
    ctx->effective_sqe_flags = 0u;
    ctx->has_send_zc = false;
    ctx->send_zc_enabled = false;
    ctx->has_provided_buf_ring = false;
    ctx->landlock_abi = 0u;
    ctx->landlock_requested = 0u;
    ctx->landlock_effective = 0u;
    ctx->landlock_degraded = 0u;
    if (caps->landlock_abi != 0u) {
        (void)kira_unp_landlock_mask(ctx, caps->landlock_abi, KIRA_UNP_LL_ALL_MASK);
    }

    /*
     * Hard invariant 3: Any io_uring backend requires SINGLE_ISSUER | DEFER_TASKRUN.
     * If io_uring or either required flag is unavailable on host, fall back cleanly to EPOLL.
     */
    if (!caps->has_uring || !caps->has_single_issuer || !caps->has_defer_taskrun) {
        ctx->backend = KIRA_UNP_BACKEND_EPOLL;
        ctx->effective_setup_flags = 0u;
        ctx->effective_sqe_flags = 0u;
        ctx->has_send_zc = false;
        ctx->send_zc_enabled = false;
        ctx->has_provided_buf_ring = false;
        return KIRA_UNP_OK;
    }

    ctx->has_provided_buf_ring = caps->has_provided_buf_ring;

    if (caps->has_zcrx && caps->has_registered_ring) {
        ctx->backend = KIRA_UNP_BACKEND_URING_ZCRX;
    } else if (caps->has_registered_ring) {
        ctx->backend = KIRA_UNP_BACKEND_URING_REG;
    } else {
        ctx->backend = KIRA_UNP_BACKEND_URING_BASE;
    }

    /* Always enforce SINGLE_ISSUER | DEFER_TASKRUN and guarantee SQPOLL stays clear */
    ctx->effective_setup_flags =
        (caps->uring_setup_flags | KIRA_UNP_SETUP_REQUIRED_FLAGS) &
        ~KIRA_UNP_SETUP_SQPOLL;

    /* Guarantee IOSQE_ASYNC is never active alongside provided buffer rings */
    if (caps->has_provided_buf_ring ||
        ((caps->sqe_flags & KIRA_UNP_SQE_BUFFER_SELECT) != 0u)) {
        ctx->effective_sqe_flags = caps->sqe_flags & ~KIRA_UNP_SQE_ASYNC;
    } else {
        ctx->effective_sqe_flags = caps->sqe_flags;
    }

    /* Hard invariant 4: SEND_ZC enabled only for payloads >= 4096u bytes */
    ctx->has_send_zc = caps->has_send_zc;
    ctx->send_zc_enabled =
        caps->has_send_zc && (caps->payload_bytes >= KIRA_UNP_SEND_ZC_MIN_BYTES);

    return KIRA_UNP_OK;
}

/*
 * Contract: kira_unp_validate_sqe
 *   requires:   kira_unp_valid_ctx(ctx) for valid SQE validation.
 *   ensures:    returns KIRA_UNP_ERR_INVAL if ctx is invalid;
 *               returns KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF if sqe_flags sets
 *               KIRA_UNP_SQE_ASYNC while uses_pbuf_ring is true or
 *               KIRA_UNP_SQE_BUFFER_SELECT is set; otherwise returns KIRA_UNP_OK.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (read-only validation of ctx and SQE flags).
 */
int kira_unp_validate_sqe(const kira_unp_ctx_t *ctx,
                          uint32_t sqe_flags,
                          bool uses_pbuf_ring) {
    if (!kira_unp_valid_ctx(ctx)) {
        return KIRA_UNP_ERR_INVAL;
    }

    if (((sqe_flags & KIRA_UNP_SQE_ASYNC) != 0u) &&
        (uses_pbuf_ring || ((sqe_flags & KIRA_UNP_SQE_BUFFER_SELECT) != 0u))) {
        return KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF;
    }

    return KIRA_UNP_OK;
}

/*
 * Contract: kira_unp_should_send_zc
 *   requires:   true (ctx may be NULL or uninitialized; payload_bytes in [0, SIZE_MAX]).
 *   ensures:    returns true iff kira_unp_valid_ctx(ctx), backend != EPOLL,
 *               effective_setup_flags enforces SINGLE_ISSUER | DEFER_TASKRUN
 *               with SQPOLL clear, has_send_zc is true, and
 *               payload_bytes >= KIRA_UNP_SEND_ZC_MIN_BYTES (4096).
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (read-only).
 */
bool kira_unp_should_send_zc(const kira_unp_ctx_t *ctx, size_t payload_bytes) {
    if (!kira_unp_valid_ctx(ctx)) {
        return false;
    }
    if (ctx->backend == KIRA_UNP_BACKEND_EPOLL) {
        return false;
    }
    if (((ctx->effective_setup_flags & KIRA_UNP_SETUP_REQUIRED_FLAGS) !=
         KIRA_UNP_SETUP_REQUIRED_FLAGS) ||
        ((ctx->effective_setup_flags & KIRA_UNP_SETUP_SQPOLL) != 0u)) {
        return false;
    }
    return ctx->has_send_zc && (payload_bytes >= KIRA_UNP_SEND_ZC_MIN_BYTES);
}

/*
 * Contract: kira_unp_landlock_mask
 *   requires:   true (ctx may be NULL; host_abi and requested_mask are uint32_t).
 *   ensures:    returns (requested_mask & KIRA_UNP_LL_ALL_MASK) masked to
 *               capabilities supported by host_abi (SCOPE_* for ABI >= 6,
 *               TSYNC for ABI >= 8). If kira_unp_valid_ctx(ctx), records
 *               landlock_abi, requested, effective, and degraded bitmasks.
 *   terminates: always (constant-time, loop-free).
 *   effects:    updates landlock_* fields in *ctx when ctx is valid; otherwise none.
 */
uint32_t kira_unp_landlock_mask(kira_unp_ctx_t *ctx,
                                uint32_t host_abi,
                                uint32_t requested_mask) {
    uint32_t supported = 0u;
    uint32_t req = requested_mask & KIRA_UNP_LL_ALL_MASK;

    if (host_abi >= KIRA_UNP_LL_ABI_SCOPE_MIN) {
        supported |= KIRA_UNP_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_UNP_LL_SCOPE_SIGNAL;
    }
    if (host_abi >= KIRA_UNP_LL_ABI_TSYNC_MIN) {
        supported |= KIRA_UNP_LL_TSYNC;
    }

    uint32_t effective = req & supported;
    uint32_t degraded = req & ~effective;

    if (kira_unp_valid_ctx(ctx)) {
        ctx->landlock_abi = host_abi;
        ctx->landlock_requested = req;
        ctx->landlock_effective = effective;
        ctx->landlock_degraded = degraded;
    }

    return effective;
}

/*
 * Contract: kira_unp_spa_step
 *   requires:   kira_unp_valid_ctx(ctx) for non-zero return.
 *   ensures:    - returns 0u if ctx is invalid.
 *               - repairs invalid sample_rate_hz or non-power-of-two/out-of-range
 *                 quantum_frames to safe defaults before stepping.
 *               - saturates total_xruns, xrun_streak, clean_streak, step_up_count,
 *                 and step_down_count at UINT32_MAX (no unsigned wraparound).
 *               - keeps spa.quantum_frames within [KIRA_UNP_SPA_QUANTUM_MIN,
 *                 KIRA_UNP_SPA_QUANTUM_MAX] as a power of two and returns it.
 *   terminates: always (constant-time, loop-free).
 *   effects:    mutates ctx->spa when ctx is valid.
 */
uint32_t kira_unp_spa_step(kira_unp_ctx_t *ctx, uint32_t window_xruns) {
    if (!kira_unp_valid_ctx(ctx)) {
        return 0u;
    }

    kira_unp_spa_t *spa = &ctx->spa;
    if (spa->sample_rate_hz == 0u) {
        spa->sample_rate_hz = KIRA_UNP_SPA_RATE_HZ;
    }
    if (!kira_unp_valid_quantum(spa->quantum_frames)) {
        spa->quantum_frames = KIRA_UNP_SPA_QUANTUM_MIN;
    }

    uint32_t up_thresh = (spa->xrun_up_threshold > 0u)
                             ? spa->xrun_up_threshold
                             : KIRA_UNP_SPA_XRUN_UP_STREAK;
    uint32_t down_thresh = (spa->clean_down_threshold > 0u)
                               ? spa->clean_down_threshold
                               : KIRA_UNP_SPA_CLEAN_DOWN_STREAK;

    if (window_xruns > 0u) {
        spa->clean_streak = 0u;
        if (UINT32_MAX - spa->total_xruns < window_xruns) {
            spa->total_xruns = UINT32_MAX;
        } else {
            spa->total_xruns += window_xruns;
        }
        if (spa->xrun_streak < UINT32_MAX) {
            spa->xrun_streak++;
        }

        if (spa->xrun_streak >= up_thresh) {
            if (spa->quantum_frames <= (KIRA_UNP_SPA_QUANTUM_MAX >> 1u)) {
                spa->quantum_frames <<= 1u;
                if (spa->step_up_count < UINT32_MAX) {
                    spa->step_up_count++;
                }
            }
            spa->xrun_streak = 0u;
        }
    } else {
        spa->xrun_streak = 0u;
        if (spa->clean_streak < UINT32_MAX) {
            spa->clean_streak++;
        }

        if (spa->clean_streak >= down_thresh) {
            if (spa->quantum_frames >= (KIRA_UNP_SPA_QUANTUM_MIN << 1u)) {
                spa->quantum_frames >>= 1u;
                if (spa->step_down_count < UINT32_MAX) {
                    spa->step_down_count++;
                }
            }
            spa->clean_streak = 0u;
        }
    }

    return spa->quantum_frames;
}

/*
 * Contract: kira_unp_spa_latency_us
 *   requires:   kira_unp_valid_ctx(ctx) && ctx->spa.sample_rate_hz > 0u.
 *   ensures:    returns 0u if ctx is invalid or sample_rate_hz == 0u; otherwise
 *               computes (quantum_frames * 1000000ULL) / sample_rate_hz in
 *               uint64_t (overflow-free) and saturates at UINT32_MAX on return.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (read-only).
 */
uint32_t kira_unp_spa_latency_us(const kira_unp_ctx_t *ctx) {
    if (!kira_unp_valid_ctx(ctx) || (ctx->spa.sample_rate_hz == 0u)) {
        return 0u;
    }
    uint64_t us = ((uint64_t)ctx->spa.quantum_frames * 1000000ULL) /
                  (uint64_t)ctx->spa.sample_rate_hz;
    if (us > (uint64_t)UINT32_MAX) {
        return UINT32_MAX;
    }
    return (uint32_t)us;
}

/*
 * Contract: kira_unp_backend_name
 *   requires:   true (any kira_unp_backend_t value).
 *   ensures:    returns a non-NULL NUL-terminated static string literal naming
 *               the backend, or "unknown" for out-of-range enum values.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
const char *kira_unp_backend_name(kira_unp_backend_t backend) {
    switch (backend) {
        case KIRA_UNP_BACKEND_EPOLL:
            return "epoll";
        case KIRA_UNP_BACKEND_URING_BASE:
            return "uring_base";
        case KIRA_UNP_BACKEND_URING_REG:
            return "uring_reg";
        case KIRA_UNP_BACKEND_URING_ZCRX:
            return "uring_zcrx";
        default:
            return "unknown";
    }
}

/*
 * Contract: kira_l3_ring_init_huge
 *   requires:   ring != NULL; cap_bytes is a power of two >= KIRA_L3_RING_MIN_CAP (4096).
 *               No 4 MiB cap is imposed.
 *   ensures:    allocates 2 MiB HugePage tier arena via kira_huge_alloc_tier, verifies
 *               kira_huge_truss_buf_valid, initializes cacheline-padded atomic head/tail = 0.
 *   terminates: always, in O(1) syscall time.
 *   effects:    mutates *ring; allocates HugePage-backed anonymous arena.
 */
static int kira_l3_ring_init_huge(kira_l3_ring_t *ring, size_t cap_bytes) {
    if (ring == NULL || cap_bytes < KIRA_L3_RING_MIN_CAP ||
        !kira_huge_truss_is_pow2(cap_bytes)) {
        return KIRA_UNP_ERR_INVAL;
    }
    memset(ring, 0, sizeof(*ring));
    if (!kira_huge_alloc_tier(cap_bytes, KIRA_HUGE_TIER_2M, true, &ring->arena)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&ring->arena, cap_bytes)) {
        kira_huge_free(&ring->arena);
        return KIRA_UNP_ERR_INVAL;
    }
    ring->magic = KIRA_L3_RING_MAGIC;
    ring->cap_bytes = cap_bytes;
    ring->mask = cap_bytes - 1u;
    atomic_init(&ring->head, 0u);
    atomic_init(&ring->tail, 0u);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ring_destroy
 *   requires:   ring may be NULL or initialized.
 *   ensures:    releases HugePage arena via kira_huge_free and zeroes *ring.
 *   terminates: always, in O(1) time.
 *   effects:    frees ring->arena and clears *ring.
 */
static void kira_l3_ring_destroy(kira_l3_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->arena);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_l3_ring_is_valid
 *   requires:   ring may be NULL or point to a kira_l3_ring_t.
 *   ensures:    returns true iff ring carries KIRA_L3_RING_MAGIC, power-of-two
 *               cap_bytes >= KIRA_L3_RING_MIN_CAP, matching mask, and valid
 *               backing arena spanning at least cap_bytes without wraparound.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only validation).
 */
static bool kira_l3_ring_is_valid(const kira_l3_ring_t *ring) {
    if (ring == NULL || ring->magic != KIRA_L3_RING_MAGIC) {
        return false;
    }
    if (ring->cap_bytes < KIRA_L3_RING_MIN_CAP ||
        !kira_huge_truss_is_pow2(ring->cap_bytes) ||
        ring->mask != (ring->cap_bytes - 1u)) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(&ring->arena, ring->cap_bytes) ||
        !kira_huge_truss_range_valid(ring->arena.ptr, ring->cap_bytes)) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_l3_ring_pressure_q7
 *   requires:   ring != NULL and initialized with power-of-two cap_bytes > 0.
 *   ensures:    returns 0-float INT8 Q7 pressure in [0, 127] as
 *               (used_bytes * 127ULL) / cap_bytes, or 127 fail-closed on invalid ring.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure atomic acquire load of head and tail).
 */
static int8_t kira_l3_ring_pressure_q7(const kira_l3_ring_t *ring) {
    if (!kira_l3_ring_is_valid(ring)) {
        return (int8_t)127;
    }
    size_t head = atomic_load_explicit(&ring->head, memory_order_acquire);
    size_t tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    size_t used = head - tail;
    if (used > ring->cap_bytes) {
        return (int8_t)127;
    }
    uint64_t q7 = ((uint64_t)used * 127ULL) / (uint64_t)ring->cap_bytes;
    if (q7 > 127ULL) {
        q7 = 127ULL;
    }
    return (int8_t)q7;
}

/*
 * Contract: kira_l3_ring_backpressure_action
 *   requires:   ring != NULL (or NULL for fail-closed BACKPRESSURE).
 *   ensures:    maps Q7 pressure to {BACKPRESSURE (>=120), FLUSH_BATCH (>=96),
 *               IDLE_SHRINK (<16), NONE}.
 *   terminates: always, in O(1) time.
 *   effects:    none (read-only).
 */
static kira_l3_bp_action_t kira_l3_ring_backpressure_action(const kira_l3_ring_t *ring) {
    int8_t q7 = kira_l3_ring_pressure_q7(ring);
    if (q7 >= KIRA_L3_Q7_BACKPRESSURE) {
        return KIRA_L3_BP_BACKPRESSURE;
    }
    if (q7 >= KIRA_L3_Q7_FLUSH_BATCH) {
        return KIRA_L3_BP_FLUSH_BATCH;
    }
    if (q7 < KIRA_L3_Q7_IDLE_SHRINK) {
        return KIRA_L3_BP_IDLE_SHRINK;
    }
    return KIRA_L3_BP_NONE;
}

/*
 * Contract: kira_l3_ring_write
 *   requires:   ring != NULL, src != NULL (len readable bytes).
 *   ensures:    copies up to min(len, free_space) bytes in at most 2 contiguous
 *               wraparound memcpy segments and publishes head with memory_order_release.
 *   terminates: always, in O(1) memcpy segments.
 *   effects:    mutates ring->arena.ptr and ring->head.
 */
static size_t kira_l3_ring_write(kira_l3_ring_t *ring, const void *src, size_t len) {
    if (!kira_l3_ring_is_valid(ring) || src == NULL || len == 0u) {
        return 0u;
    }
    size_t head = atomic_load_explicit(&ring->head, memory_order_relaxed);
    size_t tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    size_t used = head - tail;
    if (used >= ring->cap_bytes) {
        return 0u;
    }
    size_t avail = ring->cap_bytes - used;
    size_t to_write = (len < avail) ? len : avail;
    size_t off = head & ring->mask;
    size_t first = ring->cap_bytes - off;
    if (first > to_write) {
        first = to_write;
    }
    uint8_t *dst = (uint8_t *)ring->arena.ptr;
    const uint8_t *s = (const uint8_t *)src;
    memcpy(dst + off, s, first);
    if (to_write > first) {
        memcpy(dst, s + first, to_write - first);
    }
    atomic_store_explicit(&ring->head, head + to_write, memory_order_release);
    return to_write;
}

/*
 * Contract: kira_l3_ring_read
 *   requires:   ring != NULL, dst != NULL (len writable bytes).
 *   ensures:    copies up to min(len, used_bytes) bytes in at most 2 contiguous
 *               wraparound memcpy segments and publishes tail with memory_order_release.
 *   terminates: always, in O(1) memcpy segments.
 *   effects:    mutates dst and ring->tail.
 */
static size_t kira_l3_ring_read(kira_l3_ring_t *ring, void *dst, size_t len) {
    if (!kira_l3_ring_is_valid(ring) || dst == NULL || len == 0u) {
        return 0u;
    }
    size_t tail = atomic_load_explicit(&ring->tail, memory_order_relaxed);
    size_t head = atomic_load_explicit(&ring->head, memory_order_acquire);
    size_t used = head - tail;
    if (used == 0u || used > ring->cap_bytes) {
        return 0u;
    }
    size_t to_read = (len < used) ? len : used;
    size_t off = tail & ring->mask;
    size_t first = ring->cap_bytes - off;
    if (first > to_read) {
        first = to_read;
    }
    const uint8_t *src = (const uint8_t *)ring->arena.ptr;
    uint8_t *d = (uint8_t *)dst;
    memcpy(d, src + off, first);
    if (to_read > first) {
        memcpy(d + first, src, to_read - first);
    }
    atomic_store_explicit(&ring->tail, tail + to_read, memory_order_release);
    return to_read;
}

/*
 * Contract: kira_l3_ring_bridge_send_zc
 *   requires:   ring != NULL, unp != NULL.
 *   ensures:    returns true iff ring has >= KIRA_UNP_SEND_ZC_MIN_BYTES (4096) queued
 *               or Q7 pressure >= 96 (FLUSH_BATCH) and kira_unp_should_send_zc(unp, used) holds.
 *               Issues kira_huge_dontneed when ring is empty and mapped_len >= KIRA_HUGEPAGE_SIZE.
 *   terminates: always, in O(1) time.
 *   effects:    optional MADV_DONTNEED advisory when idle and empty.
 */
static bool kira_l3_ring_bridge_send_zc(kira_l3_ring_t *ring, const kira_unp_ctx_t *unp) {
    if (!kira_l3_ring_is_valid(ring) || unp == NULL) {
        return false;
    }
    size_t head = atomic_load_explicit(&ring->head, memory_order_acquire);
    size_t tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    size_t used = head - tail;
    if (used > ring->cap_bytes) {
        return false;
    }
    if (used == 0u && ring->arena.mapped_len >= KIRA_HUGEPAGE_SIZE) {
        (void)kira_huge_dontneed(ring->arena.ptr, ring->arena.mapped_len);
        return false;
    }
    return kira_unp_should_send_zc(unp, used);
}

/*
 * Contract: kira_unp_selftest
 *   requires:   true (self-contained; allocates only small stack structs < 1 KiB).
 *   ensures:    verifies initialization, EPOLL fallback, SQPOLL prohibition,
 *               IOSQE_ASYNC+pbuf prohibition, SINGLE_ISSUER|DEFER_TASKRUN
 *               enforcement, SEND_ZC 4096-byte threshold, Landlock ABI v1..v8
 *               masking, SPA quantum escalation/hysteresis, and saturating
 *               wraparound guards; returns KIRA_UNP_OK (0) iff all pass.
 *   terminates: always (bounded fixed-count loops only).
 *   effects:    none external (stack-local ctx and caps only; zero heap/I/O).
 */
int kira_unp_selftest(void) {
    kira_unp_ctx_t ctx;
    kira_unp_caps_t caps;

    if (kira_unp_init(NULL) != KIRA_UNP_ERR_INVAL) {
        return -1;
    }
    if (kira_unp_init(&ctx) != KIRA_UNP_OK) {
        return -2;
    }
    if ((ctx.backend != KIRA_UNP_BACKEND_EPOLL) ||
        (ctx.spa.sample_rate_hz != KIRA_UNP_SPA_RATE_HZ) ||
        (ctx.spa.quantum_frames != KIRA_UNP_SPA_QUANTUM_MIN)) {
        return -3;
    }

    /* 1. Fallback to EPOLL when io_uring or SINGLE_ISSUER|DEFER_TASKRUN missing */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = false;
    caps.has_send_zc = true;
    caps.payload_bytes = 8192u;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_OK) ||
        (ctx.backend != KIRA_UNP_BACKEND_EPOLL) ||
        ctx.send_zc_enabled ||
        kira_unp_should_send_zc(&ctx, 8192u)) {
        return -4;
    }

    /* 2. Forbid SQPOLL */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.uring_setup_flags = KIRA_UNP_SETUP_SQPOLL | KIRA_UNP_SETUP_REQUIRED_FLAGS;
    if (kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_ERR_FORBIDDEN_SQPOLL) {
        return -5;
    }

    /* 3. Forbid IOSQE_ASYNC on provided buffer rings */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_provided_buf_ring = true;
    caps.sqe_flags = KIRA_UNP_SQE_ASYNC | KIRA_UNP_SQE_BUFFER_SELECT;
    if (kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF) {
        return -6;
    }

    /* 4. URING_BASE selection + SINGLE_ISSUER|DEFER_TASKRUN enforcement + SEND_ZC < 4096 disabled */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_send_zc = true;
    caps.payload_bytes = 4095u;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_OK) ||
        (ctx.backend != KIRA_UNP_BACKEND_URING_BASE) ||
        ((ctx.effective_setup_flags & KIRA_UNP_SETUP_REQUIRED_FLAGS) !=
         KIRA_UNP_SETUP_REQUIRED_FLAGS) ||
        ((ctx.effective_setup_flags & KIRA_UNP_SETUP_SQPOLL) != 0u) ||
        ctx.send_zc_enabled ||
        kira_unp_should_send_zc(&ctx, 4095u) ||
        !kira_unp_should_send_zc(&ctx, 4096u)) {
        return -7;
    }

    /* 5. URING_REG selection + SEND_ZC == 4096 enabled */
    caps.has_registered_ring = true;
    caps.payload_bytes = 4096u;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_OK) ||
        (ctx.backend != KIRA_UNP_BACKEND_URING_REG) ||
        !ctx.send_zc_enabled) {
        return -8;
    }

    /* 6. URING_ZCRX selection + SQE validation */
    caps.has_zcrx = true;
    caps.has_provided_buf_ring = true;
    caps.sqe_flags = KIRA_UNP_SQE_BUFFER_SELECT;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_OK) ||
        (ctx.backend != KIRA_UNP_BACKEND_URING_ZCRX) ||
        (kira_unp_validate_sqe(&ctx, KIRA_UNP_SQE_ASYNC, true) !=
         KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF) ||
        (kira_unp_validate_sqe(&ctx, KIRA_UNP_SQE_BUFFER_SELECT, true) !=
         KIRA_UNP_OK)) {
        return -9;
    }

    /* 7. Landlock ABI v1..v8 masking */
    for (uint32_t abi = 0u; abi <= 5u; abi++) {
        uint32_t m = kira_unp_landlock_mask(&ctx, abi, KIRA_UNP_LL_ALL_MASK);
        if ((m != 0u) || (ctx.landlock_degraded != KIRA_UNP_LL_ALL_MASK)) {
            return -10;
        }
    }
    for (uint32_t abi = 6u; abi <= 7u; abi++) {
        uint32_t m = kira_unp_landlock_mask(&ctx, abi, KIRA_UNP_LL_ALL_MASK);
        uint32_t expected =
            KIRA_UNP_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_UNP_LL_SCOPE_SIGNAL;
        if ((m != expected) || (ctx.landlock_degraded != KIRA_UNP_LL_TSYNC)) {
            return -11;
        }
    }
    if ((kira_unp_landlock_mask(&ctx, 8u, KIRA_UNP_LL_ALL_MASK) !=
         KIRA_UNP_LL_ALL_MASK) ||
        (ctx.landlock_degraded != 0u)) {
        return -12;
    }

    /* 8. PipeWire SPA adaptive quantum controller (128->256->512->1024 and step-down) */
    if (kira_unp_spa_latency_us(&ctx) != 2666u) {
        return -13;
    }
    /* Single xrun does not escalate; clean window resets streak */
    if ((kira_unp_spa_step(&ctx, 1u) != 128u) ||
        (kira_unp_spa_step(&ctx, 0u) != 128u)) {
        return -14;
    }
    /* Consecutive xrun windows escalate 128 -> 256 -> 512 -> 1024 and clamp */
    if ((kira_unp_spa_step(&ctx, 1u) != 128u) ||
        (kira_unp_spa_step(&ctx, 1u) != 256u)) {
        return -15;
    }
    if ((kira_unp_spa_step(&ctx, 1u) != 256u) ||
        (kira_unp_spa_step(&ctx, 2u) != 512u)) {
        return -16;
    }
    if ((kira_unp_spa_step(&ctx, 1u) != 512u) ||
        (kira_unp_spa_step(&ctx, 1u) != 1024u)) {
        return -17;
    }
    if ((kira_unp_spa_step(&ctx, 1u) != 1024u) ||
        (kira_unp_spa_step(&ctx, 1u) != 1024u)) {
        return -18;
    }

    /* Hysteresis step-down: 7 clean windows hold at 1024, 8th drops to 512 */
    for (uint32_t i = 0u; i < KIRA_UNP_SPA_CLEAN_DOWN_STREAK - 1u; i++) {
        if (kira_unp_spa_step(&ctx, 0u) != 1024u) {
            return -19;
        }
    }
    if (kira_unp_spa_step(&ctx, 0u) != 512u) {
        return -20;
    }
    /* Step down 512 -> 256 -> 128 and clamp at 128 */
    for (uint32_t i = 0u; i < KIRA_UNP_SPA_CLEAN_DOWN_STREAK; i++) {
        (void)kira_unp_spa_step(&ctx, 0u);
    }
    if (ctx.spa.quantum_frames != 256u) {
        return -21;
    }
    for (uint32_t i = 0u; i < KIRA_UNP_SPA_CLEAN_DOWN_STREAK; i++) {
        (void)kira_unp_spa_step(&ctx, 0u);
    }
    if (ctx.spa.quantum_frames != 128u) {
        return -22;
    }
    for (uint32_t i = 0u; i < KIRA_UNP_SPA_CLEAN_DOWN_STREAK; i++) {
        (void)kira_unp_spa_step(&ctx, 0u);
    }
    if (ctx.spa.quantum_frames != 128u) {
        return -23;
    }

    /* 9. Ring/quantum repair & saturating wraparound checks */
    ctx.spa.quantum_frames = 300u; /* non-power-of-two invalid ring/quantum */
    ctx.spa.total_xruns = UINT32_MAX - 1u;
    ctx.spa.step_up_count = UINT32_MAX;
    ctx.spa.xrun_streak = KIRA_UNP_SPA_XRUN_UP_STREAK - 1u;
    if ((kira_unp_spa_step(&ctx, 5u) != 256u) ||
        (ctx.spa.total_xruns != UINT32_MAX) ||
        (ctx.spa.step_up_count != UINT32_MAX)) {
        return -24;
    }
    ctx.spa.sample_rate_hz = 1u;
    if (kira_unp_spa_latency_us(&ctx) != 256000000u) {
        return -25;
    }

    /* 10. Validate flags/landlock_abi before mutating *ctx on error */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_registered_ring = true;
    caps.landlock_abi = KIRA_UNP_LL_ABI_MAX;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_OK) ||
        (ctx.backend != KIRA_UNP_BACKEND_URING_REG) ||
        (ctx.landlock_abi != KIRA_UNP_LL_ABI_MAX)) {
        return -26;
    }
    caps.uring_setup_flags = KIRA_UNP_SETUP_SQPOLL;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_ERR_FORBIDDEN_SQPOLL) ||
        (ctx.backend != KIRA_UNP_BACKEND_URING_REG)) {
        return -27;
    }
    caps.uring_setup_flags = 0u;
    caps.landlock_abi = KIRA_UNP_LL_ABI_MAX + 1u;
    if ((kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_ERR_INVAL) ||
        (ctx.backend != KIRA_UNP_BACKEND_URING_REG) ||
        (ctx.landlock_abi != KIRA_UNP_LL_ABI_MAX)) {
        return -28;
    }

    /* 11. R8 Layer-3 2 MiB HugePage SPSC ring, 2-segment wraparound, Q7 backpressure, SEND_ZC */
    kira_l3_ring_t ring;
    if (kira_l3_ring_init_huge(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_UNP_OK) {
        return -29;
    }
    uint8_t blk[4096];
    memset(blk, 0xA5, sizeof(blk));

    /* Advance head/tail near end of 2 MiB ring to exercise 2-segment wraparound memcpy */
    atomic_store_explicit(&ring.head, KIRA_HUGEPAGE_SIZE - 2048u, memory_order_relaxed);
    atomic_store_explicit(&ring.tail, KIRA_HUGEPAGE_SIZE - 2048u, memory_order_relaxed);
    if (kira_l3_ring_write(&ring, blk, sizeof(blk)) != sizeof(blk)) {
        kira_l3_ring_destroy(&ring);
        return -30;
    }
    if (kira_l3_ring_backpressure_action(&ring) != KIRA_L3_BP_IDLE_SHRINK) {
        kira_l3_ring_destroy(&ring);
        return -31;
    }
    /* Enable send_zc on ctx and verify 4096-byte SEND_ZC bridge */
    caps.uring_setup_flags = 0u;
    caps.landlock_abi = KIRA_UNP_LL_ABI_MAX;
    caps.has_send_zc = true;
    caps.payload_bytes = 4096u;
    if (kira_unp_select_backend(&ctx, &caps) != KIRA_UNP_OK ||
        !kira_l3_ring_bridge_send_zc(&ring, &ctx)) {
        kira_l3_ring_destroy(&ring);
        return -32;
    }
    uint8_t out_blk[4096];
    if (kira_l3_ring_read(&ring, out_blk, sizeof(out_blk)) != sizeof(out_blk) ||
        memcmp(blk, out_blk, sizeof(blk)) != 0) {
        kira_l3_ring_destroy(&ring);
        return -33;
    }
    /* Empty ring triggers idle MADV_DONTNEED and returns false for SEND_ZC */
    if (kira_l3_ring_bridge_send_zc(&ring, &ctx)) {
        kira_l3_ring_destroy(&ring);
        return -34;
    }
    /* Simulate >= 96 and >= 120 Q7 pressure thresholds */
    atomic_store_explicit(&ring.tail, 0u, memory_order_relaxed);
    atomic_store_explicit(&ring.head, (KIRA_HUGEPAGE_SIZE * 3u) / 4u + 65536u, memory_order_relaxed);
    if (kira_l3_ring_backpressure_action(&ring) != KIRA_L3_BP_FLUSH_BATCH) {
        kira_l3_ring_destroy(&ring);
        return -35;
    }
    atomic_store_explicit(&ring.head, KIRA_HUGEPAGE_SIZE - 4096u, memory_order_relaxed);
    if (kira_l3_ring_backpressure_action(&ring) != KIRA_L3_BP_BACKPRESSURE) {
        kira_l3_ring_destroy(&ring);
        return -36;
    }
    /* Corrupted ring header (head - tail > cap_bytes) must fail closed */
    atomic_store_explicit(&ring.tail, 0u, memory_order_relaxed);
    atomic_store_explicit(&ring.head, KIRA_HUGEPAGE_SIZE + 4096u, memory_order_relaxed);
    if (kira_l3_ring_read(&ring, out_blk, sizeof(out_blk)) != 0u ||
        kira_l3_ring_pressure_q7(&ring) != 127) {
        kira_l3_ring_destroy(&ring);
        return -37;
    }
    kira_l3_ring_destroy(&ring);

    return KIRA_UNP_OK;
}
