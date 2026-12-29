#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_uring_netpipe.h"

#include <stdatomic.h>
#include <string.h>

#define KIRA_L3_REQ_CLAIMING      5u
#define KIRA_L3_ERR_ECANCELED     (-125)

_Static_assert(sizeof(kira_unp_ctx_t) < 65536u,
               "kira_unp_ctx_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_unp_caps_t) < 65536u,
               "kira_unp_caps_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_unp_spa_t) < 65536u,
               "kira_unp_spa_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_l3_csq_slot_t) == 32u,
               "kira_l3_csq_slot_t must be 32 bytes");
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
 * Contract: kira_l3_csq_pack_sg
 *   requires:   slot_gen in [1, KIRA_L3_CSQ_GEN_MASK], slot_idx < KIRA_L3_CSQ_SLOTS.
 *   ensures:    packs [63:40]=slot_gen | [39:32]=slot_idx | [31:0]=state.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static uint64_t kira_l3_csq_pack_sg(uint32_t slot_gen, uint32_t slot_idx, uint32_t state) {
    return (((uint64_t)slot_gen & KIRA_L3_CSQ_GEN_MASK) << KIRA_L3_CSQ_GEN_SHIFT) |
           (((uint64_t)slot_idx & 0xFFULL) << KIRA_L3_CSQ_SLOT_SHIFT) |
           (uint64_t)state;
}

/*
 * Contract: kira_l3_csq_pack_token
 *   requires:   slot_gen in [1, KIRA_L3_CSQ_GEN_MASK], slot_idx < KIRA_L3_CSQ_SLOTS,
 *               ring_gen != 0.
 *   ensures:    returns non-zero generation-tagged 64-bit cancel token.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static kira_l3_cancel_token_t kira_l3_csq_pack_token(uint32_t slot_gen,
                                                     uint32_t slot_idx,
                                                     uint32_t ring_gen) {
    return (((uint64_t)slot_gen & KIRA_L3_CSQ_GEN_MASK) << KIRA_L3_CSQ_GEN_SHIFT) |
           (((uint64_t)slot_idx & 0xFFULL) << KIRA_L3_CSQ_SLOT_SHIFT) |
           (uint64_t)ring_gen;
}

/*
 * Contract: kira_l3_csq_next_gen
 *   requires:   true (any uint32_t gen).
 *   ensures:    returns next 24-bit non-zero generation in [1, KIRA_L3_CSQ_GEN_MASK].
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static uint32_t kira_l3_csq_next_gen(uint32_t gen) {
    uint32_t next = (gen + 1u) & (uint32_t)KIRA_L3_CSQ_GEN_MASK;
    return (next == 0u) ? 1u : next;
}

/*
 * Contract: kira_l3_atomic_inc_sat_u32
 *   requires:   val != NULL.
 *   ensures:    atomically increments *val by 1, saturating at UINT32_MAX
 *               without unsigned wraparound.
 *   terminates: always (bounded by concurrent CAS progress).
 *   effects:    atomically mutates *val.
 */
static void kira_l3_atomic_inc_sat_u32(_Atomic uint32_t *val) {
    uint32_t cur = atomic_load_explicit(val, memory_order_relaxed);
    while (cur < UINT32_MAX) {
        if (atomic_compare_exchange_weak_explicit(
                val, &cur, cur + 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }
}

/*
 * Contract: kira_l3_atomic_dec_sat_u32
 *   requires:   val != NULL.
 *   ensures:    atomically decrements *val by 1, saturating at 0u without
 *               unsigned underflow/wraparound.
 *   terminates: always (bounded by concurrent CAS progress).
 *   effects:    atomically mutates *val.
 */
static void kira_l3_atomic_dec_sat_u32(_Atomic uint32_t *val) {
    uint32_t cur = atomic_load_explicit(val, memory_order_relaxed);
    while (cur > 0u) {
        if (atomic_compare_exchange_weak_explicit(
                val, &cur, cur - 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }
}

/*
 * Contract: kira_l3_ring_init_huge
 *   requires:   ring != NULL; cap_bytes is a power of two >= KIRA_L3_RING_MIN_CAP (4096).
 *               No 4 MiB cap is imposed.
 *   ensures:    allocates 2 MiB HugePage tier arena via kira_huge_alloc_tier, verifies
 *               kira_huge_truss_buf_valid, increments non-zero ring_gen across re-init,
 *               initializes cacheline-padded atomic head/tail = 0 and empty IoCsq slots.
 *   terminates: always, in O(KIRA_L3_CSQ_SLOTS) + O(1) syscall time.
 *   effects:    mutates *ring; allocates HugePage-backed anonymous arena.
 */
int kira_l3_ring_init_huge(kira_l3_ring_t *ring, size_t cap_bytes) {
    if (ring == NULL || cap_bytes < KIRA_L3_RING_MIN_CAP ||
        !kira_huge_truss_is_pow2(cap_bytes)) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t next_rgen = 1u;
    if (ring->magic == KIRA_L3_RING_MAGIC) {
        uint32_t prev = atomic_load_explicit(&ring->ring_gen, memory_order_relaxed);
        next_rgen = prev + 1u;
        if (next_rgen == 0u) {
            next_rgen = 1u;
        }
        (void)kira_l3_ring_csq_cancel_all(ring);
        kira_huge_free(&ring->arena);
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
    atomic_init(&ring->ring_gen, next_rgen);
    atomic_init(&ring->removing, false);
    atomic_init(&ring->csq_inflight, 0u);
    atomic_init(&ring->csq_canceled_total, 0u);
    atomic_init(&ring->head, 0u);
    atomic_init(&ring->tail, 0u);
    for (uint32_t i = 0u; i < KIRA_L3_CSQ_SLOTS; i++) {
        atomic_init(&ring->csq_slots[i].state_gen, 0ULL);
    }
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ring_destroy
 *   requires:   ring may be NULL or initialized.
 *   ensures:    sets removing=true and cancels all active IoCsq slots, releases
 *               HugePage arena via kira_huge_free, and zeroes *ring.
 *   terminates: always, in O(KIRA_L3_CSQ_SLOTS) time.
 *   effects:    cancels active requests, frees ring->arena, and clears *ring.
 */
void kira_l3_ring_destroy(kira_l3_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    if (ring->magic == KIRA_L3_RING_MAGIC) {
        (void)kira_l3_ring_csq_cancel_all(ring);
    }
    kira_huge_free(&ring->arena);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_l3_ring_is_valid
 *   requires:   ring may be NULL or point to a kira_l3_ring_t.
 *   ensures:    returns true iff ring carries KIRA_L3_RING_MAGIC, non-zero ring_gen,
 *               power-of-two cap_bytes >= KIRA_L3_RING_MIN_CAP, matching mask, and valid
 *               backing arena spanning at least cap_bytes without wraparound.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only validation).
 */
bool kira_l3_ring_is_valid(const kira_l3_ring_t *ring) {
    if (ring == NULL || ring->magic != KIRA_L3_RING_MAGIC) {
        return false;
    }
    if (atomic_load_explicit(&ring->ring_gen, memory_order_acquire) == 0u) {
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
 *   requires:   ring != NULL and initialized with power-of-two cap_bytes >= 4096.
 *   ensures:    returns overflow-free 0-float INT8 Q7 pressure in [0, 127] as
 *               floor((used_bytes * 127) / cap_bytes), or 127 fail-closed on invalid
 *               ring, teardown, or corrupted indices.
 *   terminates: always, in O(1) time.
 *   effects:    none (SPSC-ordered atomic acquire load of tail then head).
 */
int8_t kira_l3_ring_pressure_q7(const kira_l3_ring_t *ring) {
    if (!kira_l3_ring_is_valid(ring)) {
        return (int8_t)127;
    }
    if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
        return (int8_t)127;
    }
    size_t tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    size_t head = atomic_load_explicit(&ring->head, memory_order_acquire);
    size_t used = head - tail;
    if (used > ring->cap_bytes) {
        return (int8_t)127;
    }
    uint64_t u = (uint64_t)used;
    uint64_t c = (uint64_t)ring->cap_bytes;
    uint64_t q7;
    if (u > (UINT64_MAX / 127ULL)) {
        q7 = ((u >> 7u) * 127ULL) / (c >> 7u);
    } else {
        q7 = (u * 127ULL) / c;
    }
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
kira_l3_bp_action_t kira_l3_ring_backpressure_action(const kira_l3_ring_t *ring) {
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
 * Contract: kira_l3_ring_anomaly_guard_i8
 *   requires:   ring may be NULL; unp may be NULL (if non-NULL, must be valid ctx);
 *               sqe_flags and op_bytes represent the candidate I/O operation.
 *   ensures:    returns 0-float INT8 Q7 anomaly score in [0, 127] (fail-closed 127 on
 *               invalid ring, active removing/teardown, invalid unp, ring index
 *               corruption, op_bytes > cap_bytes wraparound, SQPOLL, missing
 *               SINGLE_ISSUER|DEFER_TASKRUN, or IOSQE_ASYNC with provided buffer ring).
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
int8_t kira_l3_ring_anomaly_guard_i8(const kira_l3_ring_t *ring,
                                     const kira_unp_ctx_t *unp,
                                     uint32_t sqe_flags,
                                     size_t op_bytes) {
    if (!kira_l3_ring_is_valid(ring)) {
        return (int8_t)127;
    }
    if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
        return (int8_t)127;
    }
    if (op_bytes > ring->cap_bytes) {
        return (int8_t)127;
    }
    if (unp != NULL) {
        if (!kira_unp_valid_ctx(unp)) {
            return (int8_t)127;
        }
        if ((unp->effective_setup_flags & KIRA_UNP_SETUP_SQPOLL) != 0u) {
            return (int8_t)127;
        }
        if (unp->backend != KIRA_UNP_BACKEND_EPOLL &&
            (unp->effective_setup_flags & KIRA_UNP_SETUP_REQUIRED_FLAGS) !=
                KIRA_UNP_SETUP_REQUIRED_FLAGS) {
            return (int8_t)127;
        }
        if (((sqe_flags & KIRA_UNP_SQE_ASYNC) != 0u) &&
            (unp->has_provided_buf_ring ||
             ((sqe_flags & KIRA_UNP_SQE_BUFFER_SELECT) != 0u))) {
            return (int8_t)127;
        }
    } else if (((sqe_flags & KIRA_UNP_SQE_ASYNC) != 0u) &&
               ((sqe_flags & KIRA_UNP_SQE_BUFFER_SELECT) != 0u)) {
        return (int8_t)127;
    }

    int8_t pressure = kira_l3_ring_pressure_q7(ring);
    if (pressure >= 127) {
        return (int8_t)127;
    }

    int32_t score = (int32_t)(pressure >> 1);
    if (pressure >= KIRA_L3_Q7_BACKPRESSURE) {
        score += 64;
    } else if (pressure >= KIRA_L3_Q7_FLUSH_BATCH) {
        score += 24;
    }

    if (ring->cap_bytes >= KIRA_HUGEPAGE_SIZE && !ring->arena.hugepage_hint) {
        score += 8;
    }
    if (unp != NULL) {
        if (unp->send_zc_enabled && op_bytes > 0u && op_bytes < KIRA_UNP_SEND_ZC_MIN_BYTES) {
            score += 32;
        }
        if (unp->landlock_degraded != 0u) {
            score += 12;
        }
    }
    uint32_t inflight = atomic_load_explicit(&ring->csq_inflight, memory_order_acquire);
    if (inflight >= (KIRA_L3_CSQ_SLOTS - 4u)) {
        score += 24;
    }

    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_l3_ring_write
 *   requires:   ring != NULL, src != NULL (len readable bytes).
 *   ensures:    returns 0u if ring is invalid, removing, full, or src == NULL;
 *               otherwise copies up to min(len, free_space) bytes in at most 2
 *               contiguous wraparound memcpy segments and publishes head with release.
 *   terminates: always, in O(1) memcpy segments.
 *   effects:    mutates ring->arena.ptr and ring->head.
 */
size_t kira_l3_ring_write(kira_l3_ring_t *ring, const void *src, size_t len) {
    if (!kira_l3_ring_is_valid(ring) || src == NULL || len == 0u) {
        return 0u;
    }
    if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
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
size_t kira_l3_ring_read(kira_l3_ring_t *ring, void *dst, size_t len) {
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
 *   ensures:    returns true iff ring is valid, not removing, has valid used bytes,
 *               and kira_unp_should_send_zc(unp, used) holds (used >= 4096).
 *               Issues kira_huge_dontneed when ring is empty and mapped_len >= 2 MiB.
 *   terminates: always, in O(1) time.
 *   effects:    optional MADV_DONTNEED advisory when idle and empty.
 */
bool kira_l3_ring_bridge_send_zc(kira_l3_ring_t *ring, const kira_unp_ctx_t *unp) {
    if (!kira_l3_ring_is_valid(ring) || unp == NULL) {
        return false;
    }
    if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
        return false;
    }
    size_t tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    size_t head = atomic_load_explicit(&ring->head, memory_order_acquire);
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
 * Contract: kira_l3_ring_csq_insert
 *   requires:   kira_l3_ring_is_valid(ring), out_token != NULL.
 *   ensures:    - zeroes *out_token whenever out_token != NULL on entry.
 *               - returns KIRA_UNP_ERR_INVAL if ring is invalid or out_token == NULL.
 *               - returns KIRA_UNP_ERR_REMOVING if ring teardown is active.
 *               - returns KIRA_UNP_ERR_FULL if all KIRA_L3_CSQ_SLOTS (64) are active.
 *               - otherwise claims a free/terminal slot, bumps its 24-bit non-zero
 *                 generation, publishes KIRA_L3_REQ_QUEUED, increments csq_inflight,
 *                 writes a non-zero generation-tagged *out_token, returns KIRA_UNP_OK.
 *   terminates: always, in at most KIRA_L3_CSQ_SLOTS (64) iterations.
 *   effects:    mutates one csq_slots[i] and csq_inflight; writes *out_token.
 */
int kira_l3_ring_csq_insert(kira_l3_ring_t *ring,
                            uint64_t user_ctx,
                            uint32_t len,
                            uint32_t sqe_flags,
                            kira_l3_cancel_token_t *out_token) {
    if (out_token != NULL) {
        *out_token = 0u;
    }
    if (!kira_l3_ring_is_valid(ring) || out_token == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }

    uint32_t rgen = atomic_load_explicit(&ring->ring_gen, memory_order_acquire);
    for (uint32_t i = 0u; i < KIRA_L3_CSQ_SLOTS; i++) {
        kira_l3_csq_slot_t *slot = &ring->csq_slots[i];
        uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
        uint32_t st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
        if (st == KIRA_L3_REQ_EMPTY ||
            st == KIRA_L3_REQ_COMPLETED ||
            st == KIRA_L3_REQ_CANCELED) {
            uint32_t old_gen =
                (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
            uint32_t new_gen = kira_l3_csq_next_gen(old_gen);
            uint64_t claiming_sg = kira_l3_csq_pack_sg(new_gen, i, KIRA_L3_REQ_CLAIMING);
            if (atomic_compare_exchange_strong_explicit(
                    &slot->state_gen, &cur_sg, claiming_sg,
                    memory_order_acq_rel, memory_order_acquire)) {
                if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
                    atomic_store_explicit(
                        &slot->state_gen,
                        kira_l3_csq_pack_sg(new_gen, i, KIRA_L3_REQ_EMPTY),
                        memory_order_release);
                    return KIRA_UNP_ERR_REMOVING;
                }
                slot->user_ctx = user_ctx;
                slot->len = len;
                slot->sqe_flags = sqe_flags;
                slot->result = 0;
                slot->_pad = 0u;
                kira_l3_atomic_inc_sat_u32(&ring->csq_inflight);
                atomic_store_explicit(
                    &slot->state_gen,
                    kira_l3_csq_pack_sg(new_gen, i, KIRA_L3_REQ_QUEUED),
                    memory_order_release);
                *out_token = kira_l3_csq_pack_token(new_gen, i, rgen);
                return KIRA_UNP_OK;
            }
        }
    }
    return KIRA_UNP_ERR_FULL;
}

/*
 * Contract: kira_l3_ring_csq_acquire
 *   requires:   kira_l3_ring_is_valid(ring), token != 0.
 *   ensures:    transitions matching QUEUED slot to DISPATCHED; rejects stale
 *               ring_gen or slot_gen with KIRA_UNP_ERR_STALE, terminal states with
 *               KIRA_UNP_ERR_DONE, teardown with KIRA_UNP_ERR_REMOVING.
 *   terminates: always (constant-time, loop-free).
 *   effects:    atomically updates slot->state_gen on success.
 */
int kira_l3_ring_csq_acquire(kira_l3_ring_t *ring, kira_l3_cancel_token_t token) {
    if (!kira_l3_ring_is_valid(ring) || token == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_rgen = (uint32_t)(token & 0xFFFFFFFFu);
    if (tok_rgen != atomic_load_explicit(&ring->ring_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_SLOT_SHIFT) & 0xFFu);
    if (idx >= KIRA_L3_CSQ_SLOTS) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&ring->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }
    uint32_t tok_sgen =
        (uint32_t)((token >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    kira_l3_csq_slot_t *slot = &ring->csq_slots[idx];
    uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_sgen =
        (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
    if (st == KIRA_L3_REQ_COMPLETED || st == KIRA_L3_REQ_CANCELED) {
        return KIRA_UNP_ERR_DONE;
    }
    if (st != KIRA_L3_REQ_QUEUED) {
        return KIRA_UNP_ERR_RACE;
    }
    uint64_t next_sg = kira_l3_csq_pack_sg(tok_sgen, idx, KIRA_L3_REQ_DISPATCHED);
    if (atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur_sg, next_sg,
            memory_order_acq_rel, memory_order_acquire)) {
        return KIRA_UNP_OK;
    }
    return KIRA_UNP_ERR_RACE;
}

/*
 * Contract: kira_l3_ring_csq_complete
 *   requires:   kira_l3_ring_is_valid(ring), token != 0.
 *   ensures:    atomically claims exclusive completion ownership
 *               (QUEUED|DISPATCHED -> COMPLETED), records result, and decrements
 *               csq_inflight exactly once. Rejects ABA generation mismatch with
 *               KIRA_UNP_ERR_STALE and already terminal slots with KIRA_UNP_ERR_DONE.
 *   terminates: always (constant-time, loop-free).
 *   effects:    mutates slot->state_gen, slot->result, and ring->csq_inflight.
 */
int kira_l3_ring_csq_complete(kira_l3_ring_t *ring,
                              kira_l3_cancel_token_t token,
                              int32_t result) {
    if (!kira_l3_ring_is_valid(ring) || token == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_rgen = (uint32_t)(token & 0xFFFFFFFFu);
    if (tok_rgen != atomic_load_explicit(&ring->ring_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_SLOT_SHIFT) & 0xFFu);
    if (idx >= KIRA_L3_CSQ_SLOTS) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_sgen =
        (uint32_t)((token >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    kira_l3_csq_slot_t *slot = &ring->csq_slots[idx];
    uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_sgen =
        (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
    if (st == KIRA_L3_REQ_COMPLETED || st == KIRA_L3_REQ_CANCELED) {
        return KIRA_UNP_ERR_DONE;
    }
    if (st != KIRA_L3_REQ_QUEUED && st != KIRA_L3_REQ_DISPATCHED) {
        return KIRA_UNP_ERR_RACE;
    }
    uint64_t next_sg = kira_l3_csq_pack_sg(tok_sgen, idx, KIRA_L3_REQ_COMPLETED);
    if (atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur_sg, next_sg,
            memory_order_acq_rel, memory_order_acquire)) {
        slot->result = result;
        kira_l3_atomic_dec_sat_u32(&ring->csq_inflight);
        return KIRA_UNP_OK;
    }
    uint32_t after_sgen =
        (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (after_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t after_st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
    if (after_st == KIRA_L3_REQ_COMPLETED || after_st == KIRA_L3_REQ_CANCELED) {
        return KIRA_UNP_ERR_DONE;
    }
    return KIRA_UNP_ERR_RACE;
}

/*
 * Contract: kira_l3_ring_csq_cancel
 *   requires:   kira_l3_ring_is_valid(ring), token != 0.
 *   ensures:    atomically claims exclusive cancellation ownership
 *               (QUEUED|DISPATCHED -> CANCELED), sets result = -125 (-ECANCELED),
 *               decrements csq_inflight exactly once, and increments csq_canceled_total.
 *               Returns KIRA_UNP_ERR_STALE on ABA generation mismatch and
 *               KIRA_UNP_ERR_DONE if already COMPLETED or CANCELED.
 *   terminates: always (constant-time, loop-free).
 *   effects:    mutates slot->state_gen, slot->result, csq_inflight, csq_canceled_total.
 */
int kira_l3_ring_csq_cancel(kira_l3_ring_t *ring, kira_l3_cancel_token_t token) {
    if (!kira_l3_ring_is_valid(ring) || token == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_rgen = (uint32_t)(token & 0xFFFFFFFFu);
    if (tok_rgen != atomic_load_explicit(&ring->ring_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_SLOT_SHIFT) & 0xFFu);
    if (idx >= KIRA_L3_CSQ_SLOTS) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_sgen =
        (uint32_t)((token >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    kira_l3_csq_slot_t *slot = &ring->csq_slots[idx];
    uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_sgen =
        (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
    if (st == KIRA_L3_REQ_COMPLETED || st == KIRA_L3_REQ_CANCELED) {
        return KIRA_UNP_ERR_DONE;
    }
    if (st != KIRA_L3_REQ_QUEUED && st != KIRA_L3_REQ_DISPATCHED) {
        return KIRA_UNP_ERR_RACE;
    }
    uint64_t next_sg = kira_l3_csq_pack_sg(tok_sgen, idx, KIRA_L3_REQ_CANCELED);
    if (atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur_sg, next_sg,
            memory_order_acq_rel, memory_order_acquire)) {
        slot->result = KIRA_L3_ERR_ECANCELED;
        kira_l3_atomic_dec_sat_u32(&ring->csq_inflight);
        kira_l3_atomic_inc_sat_u32(&ring->csq_canceled_total);
        return KIRA_UNP_OK;
    }
    uint32_t after_sgen =
        (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (after_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t after_st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
    if (after_st == KIRA_L3_REQ_COMPLETED || after_st == KIRA_L3_REQ_CANCELED) {
        return KIRA_UNP_ERR_DONE;
    }
    return KIRA_UNP_ERR_RACE;
}

/*
 * Contract: kira_l3_ring_csq_cancel_all
 *   requires:   ring != NULL (or NULL for 0 return).
 *   ensures:    sets ring->removing = true and atomically cancels all active
 *               QUEUED/DISPATCHED slots, returning the number of slots canceled.
 *   terminates: always, in KIRA_L3_CSQ_SLOTS (64) iterations.
 *   effects:    mutates removing, active csq_slots, csq_inflight, csq_canceled_total.
 */
size_t kira_l3_ring_csq_cancel_all(kira_l3_ring_t *ring) {
    if (!kira_l3_ring_is_valid(ring)) {
        return 0u;
    }
    atomic_store_explicit(&ring->removing, true, memory_order_release);
    size_t canceled = 0u;
    for (uint32_t i = 0u; i < KIRA_L3_CSQ_SLOTS; i++) {
        kira_l3_csq_slot_t *slot = &ring->csq_slots[i];
        uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
        uint32_t st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
        if (st == KIRA_L3_REQ_QUEUED || st == KIRA_L3_REQ_DISPATCHED) {
            uint32_t sgen =
                (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
            if (sgen == 0u) {
                continue;
            }
            uint64_t next_sg = kira_l3_csq_pack_sg(sgen, i, KIRA_L3_REQ_CANCELED);
            if (atomic_compare_exchange_strong_explicit(
                    &slot->state_gen, &cur_sg, next_sg,
                    memory_order_acq_rel, memory_order_acquire)) {
                slot->result = KIRA_L3_ERR_ECANCELED;
                kira_l3_atomic_dec_sat_u32(&ring->csq_inflight);
                kira_l3_atomic_inc_sat_u32(&ring->csq_canceled_total);
                canceled++;
            }
        }
    }
    return canceled;
}

/*
 * Contract: kira_l3_ring_csq_state
 *   requires:   true (ring may be NULL; token may be 0 or stale).
 *   ensures:    returns current kira_l3_req_state_t if ring is valid and both
 *               ring_gen and slot_gen match token; otherwise KIRA_L3_REQ_EMPTY.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
kira_l3_req_state_t kira_l3_ring_csq_state(const kira_l3_ring_t *ring,
                                           kira_l3_cancel_token_t token) {
    if (!kira_l3_ring_is_valid(ring) || token == 0u) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t tok_rgen = (uint32_t)(token & 0xFFFFFFFFu);
    if (tok_rgen != atomic_load_explicit(&ring->ring_gen, memory_order_acquire)) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_SLOT_SHIFT) & 0xFFu);
    if (idx >= KIRA_L3_CSQ_SLOTS) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t tok_sgen =
        (uint32_t)((token >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint64_t cur_sg =
        atomic_load_explicit(&ring->csq_slots[idx].state_gen, memory_order_acquire);
    uint32_t cur_sgen =
        (uint32_t)((cur_sg >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t st = (uint32_t)(cur_sg & 0xFFFFFFFFu);
    if (st > (uint32_t)KIRA_L3_REQ_CANCELED) {
        return KIRA_L3_REQ_EMPTY;
    }
    return (kira_l3_req_state_t)st;
}

/* =========================================================================
 * P1: io_uring zcrx Refill Ring Descriptor & Portable Fallback Helpers
 * ========================================================================= */

#define KIRA_UNP_ZCRX_MAGIC          0x5A435258u /* "ZCRX" */
#define KIRA_UNP_ZCRX_VERSION        1u
#define KIRA_UNP_ZCRX_MIN_SLOTS      64u
#define KIRA_UNP_ZCRX_MAX_SLOTS      65536u

typedef struct kira_unp_zcrx_rqe {
    uint64_t off;
    uint32_t len;
    uint32_t _pad;
} kira_unp_zcrx_rqe_t;

_Static_assert(sizeof(kira_unp_zcrx_rqe_t) == 16u,
               "kira_unp_zcrx_rqe_t must be 16 bytes");

typedef struct kira_unp_zcrx_ring {
    uint32_t         magic;
    uint32_t         version;
    uint32_t         ring_entries;
    uint32_t         ring_mask;
    uint32_t         rq_head;
    uint32_t         rq_tail;
    bool             kernel_zcrx_supported;
    bool             fallback_active;
    kira_huge_buf_t  area_buf;
    kira_huge_buf_t  rq_buf;
    _Atomic uint64_t refilled_count;
    _Atomic uint64_t dropped_count;
} kira_unp_zcrx_ring_t;

_Static_assert(sizeof(kira_unp_zcrx_ring_t) < 256u,
               "kira_unp_zcrx_ring_t descriptor must stay < 256 B");

/*
 * Contract: kira_unp_zcrx_probe_kernel
 *   requires:   true.
 *   ensures:    returns true iff host headers/kernel expose IORING_REGISTER_ZCRX_IFQ;
 *               returns false cleanly when host lacks zcrx so callers fall back
 *               to portable HugePage ring mode without failing.
 *   terminates: always (O(1)).
 *   effects:    none (pure compile/runtime capability probe).
 */
static bool kira_unp_zcrx_probe_kernel(void) {
#ifdef IORING_REGISTER_ZCRX_IFQ
    return true;
#else
    return false;
#endif
}

/*
 * Contract: kira_unp_zcrx_ring_init
 *   requires:   zcrx != NULL; entries is a power of two in
 *               [KIRA_UNP_ZCRX_MIN_SLOTS, KIRA_UNP_ZCRX_MAX_SLOTS];
 *               area_bytes >= KIRA_MTHP_64K_SIZE and is power-of-two aligned
 *               (no 4 MiB cap).
 *   ensures:    allocates area_buf and rq_buf via kira_huge_alloc_tier, probes
 *               kernel zcrx availability, sets fallback_active when host lacks
 *               zcrx or ctx backend != KIRA_UNP_BACKEND_URING_ZCRX, and returns
 *               KIRA_UNP_OK; on failure frees any partial allocation and returns
 *               negative KIRA_UNP_ERR_*.
 *   terminates: always (O(1) allocator calls).
 *   effects:    mutates *zcrx; allocates mTHP/HugePage memory.
 */
static int kira_unp_zcrx_ring_init(kira_unp_zcrx_ring_t *zcrx,
                                   const kira_unp_ctx_t *unp,
                                   uint32_t entries,
                                   size_t area_bytes) {
    if (zcrx == NULL ||
        entries < KIRA_UNP_ZCRX_MIN_SLOTS ||
        entries > KIRA_UNP_ZCRX_MAX_SLOTS ||
        !kira_huge_truss_is_pow2(entries) ||
        area_bytes < KIRA_MTHP_64K_SIZE ||
        !kira_huge_truss_is_pow2(area_bytes)) {
        return KIRA_UNP_ERR_INVAL;
    }

    size_t rq_bytes = (size_t)entries * sizeof(kira_unp_zcrx_rqe_t);
    if ((rq_bytes / sizeof(kira_unp_zcrx_rqe_t)) != (size_t)entries) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (zcrx->magic == KIRA_UNP_ZCRX_MAGIC) {
        kira_huge_free(&zcrx->rq_buf);
        kira_huge_free(&zcrx->area_buf);
    }
    memset(zcrx, 0, sizeof(*zcrx));

    if (!kira_huge_alloc_tier(area_bytes, KIRA_HUGE_TIER_2M, true, &zcrx->area_buf)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&zcrx->area_buf, area_bytes)) {
        kira_huge_free(&zcrx->area_buf);
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_alloc_tier(rq_bytes, KIRA_HUGE_TIER_64K, true, &zcrx->rq_buf)) {
        kira_huge_free(&zcrx->area_buf);
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&zcrx->rq_buf, rq_bytes)) {
        kira_huge_free(&zcrx->rq_buf);
        kira_huge_free(&zcrx->area_buf);
        return KIRA_UNP_ERR_INVAL;
    }

    zcrx->magic = KIRA_UNP_ZCRX_MAGIC;
    zcrx->version = KIRA_UNP_ZCRX_VERSION;
    zcrx->ring_entries = entries;
    zcrx->ring_mask = entries - 1u;
    zcrx->rq_head = 0u;
    zcrx->rq_tail = 0u;
    zcrx->kernel_zcrx_supported = kira_unp_zcrx_probe_kernel();
    zcrx->fallback_active = !zcrx->kernel_zcrx_supported ||
                            (unp == NULL) ||
                            (unp->magic != KIRA_UNP_MAGIC) ||
                            (unp->backend != KIRA_UNP_BACKEND_URING_ZCRX);
    atomic_init(&zcrx->refilled_count, 0ULL);
    atomic_init(&zcrx->dropped_count, 0ULL);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_unp_zcrx_is_valid
 *   requires:   true (zcrx may be NULL or malformed).
 *   ensures:    returns true iff zcrx carries valid magic/version, power-of-two
 *               ring_entries in [MIN_SLOTS, MAX_SLOTS], matching ring_mask,
 *               and valid non-wrapping rq_buf and area_buf backing buffers.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
static bool kira_unp_zcrx_is_valid(const kira_unp_zcrx_ring_t *zcrx) {
    if (zcrx == NULL ||
        zcrx->magic != KIRA_UNP_ZCRX_MAGIC ||
        zcrx->version != KIRA_UNP_ZCRX_VERSION) {
        return false;
    }
    if (zcrx->ring_entries < KIRA_UNP_ZCRX_MIN_SLOTS ||
        zcrx->ring_entries > KIRA_UNP_ZCRX_MAX_SLOTS ||
        !kira_huge_truss_is_pow2(zcrx->ring_entries) ||
        zcrx->ring_mask != (zcrx->ring_entries - 1u)) {
        return false;
    }
    size_t rq_bytes = (size_t)zcrx->ring_entries * sizeof(kira_unp_zcrx_rqe_t);
    if (!kira_huge_truss_buf_valid(&zcrx->rq_buf, rq_bytes) ||
        !kira_huge_truss_range_valid(zcrx->rq_buf.ptr, rq_bytes) ||
        !kira_huge_truss_buf_valid(&zcrx->area_buf, KIRA_MTHP_64K_SIZE) ||
        !kira_huge_truss_range_valid(zcrx->area_buf.ptr, KIRA_MTHP_64K_SIZE)) {
        return false;
    }
    if ((uint32_t)(zcrx->rq_tail - zcrx->rq_head) > zcrx->ring_entries) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_unp_zcrx_ring_destroy
 *   requires:   zcrx may be NULL or initialized via kira_unp_zcrx_ring_init.
 *   ensures:    releases rq_buf and area_buf via kira_huge_free and zeroes *zcrx.
 *   terminates: always (O(1)).
 *   effects:    frees HugePage/heap buffers and zeroes *zcrx.
 */
static void kira_unp_zcrx_ring_destroy(kira_unp_zcrx_ring_t *zcrx) {
    if (zcrx == NULL) {
        return;
    }
    kira_huge_free(&zcrx->rq_buf);
    kira_huge_free(&zcrx->area_buf);
    memset(zcrx, 0, sizeof(*zcrx));
}

/*
 * Contract: kira_unp_zcrx_refill_push
 *   requires:   zcrx != NULL and initialized; len > 0.
 *   ensures:    validates zcrx descriptor and [area_off, area_off + len) within
 *               area_buf without overflow; if ring has space, enqueues RQE and
 *               increments refilled_count, returning KIRA_UNP_OK; returns
 *               KIRA_UNP_ERR_FULL (incrementing dropped_count) if ring is full,
 *               or KIRA_UNP_ERR_INVAL on invalid/corrupted descriptor or range.
 *   terminates: always (O(1)).
 *   effects:    mutates zcrx->rq_buf, rq_tail, and counters.
 */
static int kira_unp_zcrx_refill_push(kira_unp_zcrx_ring_t *zcrx,
                                     uint64_t area_off,
                                     uint32_t len) {
    if (!kira_unp_zcrx_is_valid(zcrx) || len == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }
    size_t area_cap = (zcrx->area_buf.mapped_len > 0u)
                          ? zcrx->area_buf.mapped_len
                          : KIRA_MTHP_64K_SIZE;
    if (area_off > (uint64_t)area_cap || (size_t)len > area_cap - (size_t)area_off) {
        return KIRA_UNP_ERR_INVAL;
    }
    if ((uint32_t)(zcrx->rq_tail - zcrx->rq_head) >= zcrx->ring_entries) {
        atomic_fetch_add_explicit(&zcrx->dropped_count, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_FULL;
    }

    kira_unp_zcrx_rqe_t *rqes = (kira_unp_zcrx_rqe_t *)zcrx->rq_buf.ptr;
    uint32_t idx = zcrx->rq_tail & zcrx->ring_mask;
    rqes[idx].off = area_off;
    rqes[idx].len = len;
    rqes[idx]._pad = 0u;
    zcrx->rq_tail++;
    atomic_fetch_add_explicit(&zcrx->refilled_count, 1ULL, memory_order_relaxed);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_unp_zcrx_refill_consume
 *   requires:   zcrx != NULL, out_off != NULL, out_len != NULL.
 *   ensures:    if zcrx is valid and rq_head != rq_tail, dequeues next RQE into
 *               *out_off and *out_len, advances rq_head, and returns KIRA_UNP_OK;
 *               returns KIRA_UNP_ERR_DONE when empty or KIRA_UNP_ERR_INVAL on
 *               invalid/corrupted descriptor or NULL args.
 *   terminates: always (O(1)).
 *   effects:    mutates zcrx->rq_head, *out_off, and *out_len.
 */
static int kira_unp_zcrx_refill_consume(kira_unp_zcrx_ring_t *zcrx,
                                        uint64_t *out_off,
                                        uint32_t *out_len) {
    if (out_off != NULL) {
        *out_off = 0ULL;
    }
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (!kira_unp_zcrx_is_valid(zcrx) || out_off == NULL || out_len == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (zcrx->rq_head == zcrx->rq_tail) {
        return KIRA_UNP_ERR_DONE;
    }
    const kira_unp_zcrx_rqe_t *rqes = (const kira_unp_zcrx_rqe_t *)zcrx->rq_buf.ptr;
    uint32_t idx = zcrx->rq_head & zcrx->ring_mask;
    uint32_t rqe_len = rqes[idx].len;
    uint64_t rqe_off = rqes[idx].off;
    size_t area_cap = (zcrx->area_buf.mapped_len > 0u)
                          ? zcrx->area_buf.mapped_len
                          : KIRA_MTHP_64K_SIZE;
    if (rqe_len == 0u || rqe_off > (uint64_t)area_cap ||
        (size_t)rqe_len > area_cap - (size_t)rqe_off) {
        return KIRA_UNP_ERR_INVAL;
    }
    *out_off = rqe_off;
    *out_len = rqe_len;
    zcrx->rq_head++;
    return KIRA_UNP_OK;
}

/* =========================================================================
 * P1: 65,536-Slot HugePage CSQ Arena (65,536 * 32 B = 2 MiB; 0 >=64 KiB stack)
 * ========================================================================= */

#define KIRA_L3_CSQ_ARENA_MAGIC      0x4B435351u /* "KCSQ" */
#define KIRA_L3_CSQ_ARENA_SLOTS      65536u
#define KIRA_L3_CSQ_ARENA_SLOT_MASK  0xFFFFu
#define KIRA_L3_CSQ_ARENA_SLOT_SHIFT 24u
#define KIRA_L3_CSQ_ARENA_GEN_SHIFT  40u
#define KIRA_L3_CSQ_ARENA_GEN_MASK   0x00FFFFFFULL
#define KIRA_L3_CSQ_ARENA_LOW_MASK   0x00FFFFFFULL

typedef struct kira_l3_csq_arena {
    uint32_t         magic;
    uint32_t         slot_count;
    uint32_t         slot_mask;
    _Atomic uint32_t arena_gen;
    _Atomic bool     removing;
    _Atomic uint32_t inflight;
    _Atomic uint32_t canceled_total;
    _Atomic uint32_t next_hint;
    kira_huge_buf_t  slots_buf;
} kira_l3_csq_arena_t;

_Static_assert(sizeof(kira_l3_csq_arena_t) < 256u,
               "kira_l3_csq_arena_t descriptor must stay < 256 B");

/*
 * Contract: kira_l3_csq_arena_pack_sg
 *   requires:   slot_gen in [1, 0x00FFFFFF], slot_idx < KIRA_L3_CSQ_ARENA_SLOTS.
 *   ensures:    packs [63:40]=slot_gen | [39:24]=slot_idx | [23:0]=state.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static uint64_t kira_l3_csq_arena_pack_sg(uint32_t slot_gen,
                                          uint32_t slot_idx,
                                          uint32_t state) {
    return (((uint64_t)(slot_gen & 0x00FFFFFFu)) << KIRA_L3_CSQ_ARENA_GEN_SHIFT) |
           (((uint64_t)(slot_idx & KIRA_L3_CSQ_ARENA_SLOT_MASK)) << KIRA_L3_CSQ_ARENA_SLOT_SHIFT) |
           ((uint64_t)(state & 0x00FFFFFFu));
}

/*
 * Contract: kira_l3_csq_arena_pack_token
 *   requires:   slot_gen in [1, 0x00FFFFFF], slot_idx < KIRA_L3_CSQ_ARENA_SLOTS,
 *               agen != 0.
 *   ensures:    returns non-zero generation-tagged 64-bit arena cancel token.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static kira_l3_cancel_token_t kira_l3_csq_arena_pack_token(uint32_t slot_gen,
                                                           uint32_t slot_idx,
                                                           uint32_t agen) {
    return (((uint64_t)(slot_gen & 0x00FFFFFFu)) << KIRA_L3_CSQ_ARENA_GEN_SHIFT) |
           (((uint64_t)(slot_idx & KIRA_L3_CSQ_ARENA_SLOT_MASK)) << KIRA_L3_CSQ_ARENA_SLOT_SHIFT) |
           ((uint64_t)(agen & 0x00FFFFFFu));
}

/*
 * Contract: kira_l3_csq_arena_is_valid
 *   requires:   true (arena may be NULL or malformed).
 *   ensures:    returns true iff arena carries KIRA_L3_CSQ_ARENA_MAGIC,
 *               slot_count == KIRA_L3_CSQ_ARENA_SLOTS, matching slot_mask,
 *               non-zero arena_gen, and valid 2 MiB slots_buf backing.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
static bool kira_l3_csq_arena_is_valid(const kira_l3_csq_arena_t *arena) {
    if (arena == NULL ||
        arena->magic != KIRA_L3_CSQ_ARENA_MAGIC ||
        arena->slot_count != KIRA_L3_CSQ_ARENA_SLOTS ||
        arena->slot_mask != KIRA_L3_CSQ_ARENA_SLOT_MASK) {
        return false;
    }
    if (atomic_load_explicit(&arena->arena_gen, memory_order_acquire) == 0u) {
        return false;
    }
    size_t req_bytes = (size_t)KIRA_L3_CSQ_ARENA_SLOTS * sizeof(kira_l3_csq_slot_t);
    return kira_huge_truss_buf_valid(&arena->slots_buf, req_bytes) &&
           kira_huge_truss_range_valid(arena->slots_buf.ptr, req_bytes);
}

/*
 * Contract: kira_l3_csq_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates a 2 MiB HugePage arena for 65,536 x 32 B CSQ slots
 *               via kira_huge_alloc_tier (zero stack bloat), increments non-zero
 *               arena_gen, resets inflight/canceled_total, and returns KIRA_UNP_OK.
 *   terminates: always (O(1) HugePage allocation).
 *   effects:    mutates *arena and allocates 2 MiB HugePage backing.
 */
static int kira_l3_csq_arena_init(kira_l3_csq_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t prev_gen = atomic_load_explicit(&arena->arena_gen, memory_order_relaxed);
    uint32_t next_gen = (prev_gen + 1u) & 0x00FFFFFFu;
    if (next_gen == 0u) {
        next_gen = 1u;
    }

    size_t bytes = (size_t)KIRA_L3_CSQ_ARENA_SLOTS * sizeof(kira_l3_csq_slot_t);
    if (arena->magic == KIRA_L3_CSQ_ARENA_MAGIC) {
        kira_huge_free(&arena->slots_buf);
    }
    memset(arena, 0, sizeof(*arena));
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &arena->slots_buf)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&arena->slots_buf, bytes)) {
        kira_huge_free(&arena->slots_buf);
        return KIRA_UNP_ERR_INVAL;
    }

    arena->magic = KIRA_L3_CSQ_ARENA_MAGIC;
    arena->slot_count = KIRA_L3_CSQ_ARENA_SLOTS;
    arena->slot_mask = KIRA_L3_CSQ_ARENA_SLOT_MASK;
    atomic_init(&arena->arena_gen, next_gen);
    atomic_init(&arena->removing, false);
    atomic_init(&arena->inflight, 0u);
    atomic_init(&arena->canceled_total, 0u);
    atomic_init(&arena->next_hint, 0u);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_csq_arena_destroy
 *   requires:   arena may be NULL or initialized via kira_l3_csq_arena_init.
 *   ensures:    releases HugePage slots_buf via kira_huge_free and zeroes *arena
 *               while preserving bumped arena_gen against stale tokens.
 *   terminates: always (O(1)).
 *   effects:    frees HugePage memory and clears *arena.
 */
static void kira_l3_csq_arena_destroy(kira_l3_csq_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    uint32_t next_gen = (atomic_load_explicit(&arena->arena_gen, memory_order_relaxed) + 1u) &
                        0x00FFFFFFu;
    if (next_gen == 0u) {
        next_gen = 1u;
    }
    kira_huge_free(&arena->slots_buf);
    memset(arena, 0, sizeof(*arena));
    atomic_init(&arena->arena_gen, next_gen);
}

/*
 * Contract: kira_l3_csq_arena_insert
 *   requires:   arena != NULL and initialized; out_token != NULL.
 *   ensures:    zeroes *out_token whenever out_token != NULL on entry; claims a
 *               free slot across the 65,536-slot HugePage CSQ arena, bumps its
 *               24-bit slot generation, publishes KIRA_L3_REQ_QUEUED, increments
 *               inflight, and writes *out_token; rejects when removing.
 *   terminates: bounded by at most KIRA_L3_CSQ_ARENA_SLOTS probes.
 *   effects:    mutates one slot in slots_buf, inflight, next_hint, and *out_token.
 */
static int kira_l3_csq_arena_insert(kira_l3_csq_arena_t *arena,
                                    uint64_t user_ctx,
                                    uint32_t len,
                                    uint32_t sqe_flags,
                                    kira_l3_cancel_token_t *out_token) {
    if (out_token != NULL) {
        *out_token = 0ULL;
    }
    if (!kira_l3_csq_arena_is_valid(arena) || out_token == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&arena->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }
    if (atomic_load_explicit(&arena->inflight, memory_order_acquire) >=
        KIRA_L3_CSQ_ARENA_SLOTS) {
        return KIRA_UNP_ERR_FULL;
    }

    kira_l3_csq_slot_t *slots = (kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    uint32_t agen = atomic_load_explicit(&arena->arena_gen, memory_order_acquire);
    uint32_t start = atomic_load_explicit(&arena->next_hint, memory_order_relaxed) &
                     KIRA_L3_CSQ_ARENA_SLOT_MASK;

    for (uint32_t step = 0u; step < KIRA_L3_CSQ_ARENA_SLOTS; step++) {
        uint32_t idx = (start + step) & KIRA_L3_CSQ_ARENA_SLOT_MASK;
        kira_l3_csq_slot_t *slot = &slots[idx];
        uint64_t sg = atomic_load_explicit(&slot->state_gen, memory_order_relaxed);
        uint32_t st = (uint32_t)(sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
        if (st == KIRA_L3_REQ_EMPTY ||
            st == KIRA_L3_REQ_COMPLETED ||
            st == KIRA_L3_REQ_CANCELED) {
            uint32_t old_gen =
                (uint32_t)((sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) & KIRA_L3_CSQ_ARENA_GEN_MASK);
            uint32_t new_gen = (old_gen + 1u) & 0x00FFFFFFu;
            if (new_gen == 0u) {
                new_gen = 1u;
            }
            uint64_t claiming = kira_l3_csq_arena_pack_sg(new_gen, idx, KIRA_L3_REQ_CLAIMING);
            if (atomic_compare_exchange_strong_explicit(
                    &slot->state_gen, &sg, claiming,
                    memory_order_acq_rel, memory_order_acquire)) {
                if (atomic_load_explicit(&arena->removing, memory_order_acquire)) {
                    atomic_store_explicit(
                        &slot->state_gen,
                        kira_l3_csq_arena_pack_sg(new_gen, idx, KIRA_L3_REQ_EMPTY),
                        memory_order_release);
                    return KIRA_UNP_ERR_REMOVING;
                }
                slot->user_ctx = user_ctx;
                slot->len = len;
                slot->result = 0;
                slot->sqe_flags = sqe_flags;
                slot->_pad = 0u;
                kira_l3_atomic_inc_sat_u32(&arena->inflight);
                atomic_store_explicit(
                    &slot->state_gen,
                    kira_l3_csq_arena_pack_sg(new_gen, idx, KIRA_L3_REQ_QUEUED),
                    memory_order_release);
                atomic_store_explicit(&arena->next_hint,
                                      (idx + 1u) & KIRA_L3_CSQ_ARENA_SLOT_MASK,
                                      memory_order_relaxed);
                *out_token = kira_l3_csq_arena_pack_token(new_gen, idx, agen);
                return KIRA_UNP_OK;
            }
        }
    }
    return KIRA_UNP_ERR_FULL;
}

/*
 * Contract: kira_l3_csq_arena_acquire
 *   requires:   arena != NULL and initialized.
 *   ensures:    transitions matching QUEUED slot to DISPATCHED; rejects teardown
 *               with KIRA_UNP_ERR_REMOVING and stale generation/arena_gen tokens
 *               with KIRA_UNP_ERR_STALE.
 *   terminates: always (O(1)).
 *   effects:    mutates slot->state_gen on success.
 */
static int kira_l3_csq_arena_acquire(kira_l3_csq_arena_t *arena,
                                     kira_l3_cancel_token_t token) {
    if (!kira_l3_csq_arena_is_valid(arena) || token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_agen = (uint32_t)(token & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (tok_agen != atomic_load_explicit(&arena->arena_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_SLOT_SHIFT) &
                              KIRA_L3_CSQ_ARENA_SLOT_MASK);
    if (atomic_load_explicit(&arena->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }
    uint32_t tok_sgen = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_STALE;
    }

    kira_l3_csq_slot_t *slots = (kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    kira_l3_csq_slot_t *slot = &slots[idx];
    uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t cur_st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (cur_st != KIRA_L3_REQ_QUEUED) {
        return (cur_st == KIRA_L3_REQ_EMPTY) ? KIRA_UNP_ERR_STALE : KIRA_UNP_ERR_DONE;
    }
    uint64_t next_sg = kira_l3_csq_arena_pack_sg(tok_sgen, idx, KIRA_L3_REQ_DISPATCHED);
    if (!atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur_sg, next_sg,
            memory_order_acq_rel, memory_order_acquire)) {
        return KIRA_UNP_ERR_RACE;
    }
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_csq_arena_complete
 *   requires:   arena != NULL and initialized.
 *   ensures:    transitions matching QUEUED/DISPATCHED slot to COMPLETED,
 *               stores result, decrements inflight once; rejects stale tokens.
 *   terminates: always (O(1)).
 *   effects:    mutates slot->state_gen, slot->result, and arena->inflight.
 */
static int kira_l3_csq_arena_complete(kira_l3_csq_arena_t *arena,
                                      kira_l3_cancel_token_t token,
                                      int32_t result) {
    if (!kira_l3_csq_arena_is_valid(arena) || token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_agen = (uint32_t)(token & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (tok_agen != atomic_load_explicit(&arena->arena_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_SLOT_SHIFT) &
                              KIRA_L3_CSQ_ARENA_SLOT_MASK);
    uint32_t tok_sgen = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_STALE;
    }

    kira_l3_csq_slot_t *slots = (kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    kira_l3_csq_slot_t *slot = &slots[idx];
    uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t cur_st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (cur_st != KIRA_L3_REQ_QUEUED && cur_st != KIRA_L3_REQ_DISPATCHED) {
        return (cur_st == KIRA_L3_REQ_EMPTY) ? KIRA_UNP_ERR_STALE : KIRA_UNP_ERR_DONE;
    }
    uint64_t next_sg = kira_l3_csq_arena_pack_sg(tok_sgen, idx, KIRA_L3_REQ_COMPLETED);
    if (!atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur_sg, next_sg,
            memory_order_acq_rel, memory_order_acquire)) {
        uint32_t after_sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                         KIRA_L3_CSQ_ARENA_GEN_MASK);
        if (after_sgen != tok_sgen) {
            return KIRA_UNP_ERR_STALE;
        }
        uint32_t after_st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
        if (after_st == KIRA_L3_REQ_COMPLETED || after_st == KIRA_L3_REQ_CANCELED) {
            return KIRA_UNP_ERR_DONE;
        }
        return KIRA_UNP_ERR_RACE;
    }
    slot->result = result;
    kira_l3_atomic_dec_sat_u32(&arena->inflight);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_csq_arena_cancel
 *   requires:   arena != NULL and initialized.
 *   ensures:    transitions matching QUEUED/DISPATCHED slot to CANCELED,
 *               stores KIRA_L3_ERR_ECANCELED, decrements inflight once, and
 *               increments canceled_total; rejects stale tokens.
 *   terminates: always (O(1)).
 *   effects:    mutates slot->state_gen, slot->result, inflight, canceled_total.
 */
static int kira_l3_csq_arena_cancel(kira_l3_csq_arena_t *arena,
                                    kira_l3_cancel_token_t token) {
    if (!kira_l3_csq_arena_is_valid(arena) || token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_agen = (uint32_t)(token & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (tok_agen != atomic_load_explicit(&arena->arena_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_SLOT_SHIFT) &
                              KIRA_L3_CSQ_ARENA_SLOT_MASK);
    uint32_t tok_sgen = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_STALE;
    }

    kira_l3_csq_slot_t *slots = (kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    kira_l3_csq_slot_t *slot = &slots[idx];
    uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t cur_st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (cur_st != KIRA_L3_REQ_QUEUED && cur_st != KIRA_L3_REQ_DISPATCHED) {
        return (cur_st == KIRA_L3_REQ_EMPTY) ? KIRA_UNP_ERR_STALE : KIRA_UNP_ERR_DONE;
    }
    uint64_t next_sg = kira_l3_csq_arena_pack_sg(tok_sgen, idx, KIRA_L3_REQ_CANCELED);
    if (!atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur_sg, next_sg,
            memory_order_acq_rel, memory_order_acquire)) {
        uint32_t after_sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                         KIRA_L3_CSQ_ARENA_GEN_MASK);
        if (after_sgen != tok_sgen) {
            return KIRA_UNP_ERR_STALE;
        }
        uint32_t after_st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
        if (after_st == KIRA_L3_REQ_COMPLETED || after_st == KIRA_L3_REQ_CANCELED) {
            return KIRA_UNP_ERR_DONE;
        }
        return KIRA_UNP_ERR_RACE;
    }
    slot->result = KIRA_L3_ERR_ECANCELED;
    kira_l3_atomic_dec_sat_u32(&arena->inflight);
    kira_l3_atomic_inc_sat_u32(&arena->canceled_total);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_csq_arena_cancel_all
 *   requires:   arena != NULL and initialized.
 *   ensures:    sets arena->removing = true and cancels all QUEUED/DISPATCHED
 *               slots across the 65,536-slot HugePage CSQ arena.
 *   terminates: always (bounded by KIRA_L3_CSQ_ARENA_SLOTS).
 *   effects:    mutates removing, active slots, inflight, and canceled_total.
 */
static size_t kira_l3_csq_arena_cancel_all(kira_l3_csq_arena_t *arena) {
    if (!kira_l3_csq_arena_is_valid(arena)) {
        return 0u;
    }
    atomic_store_explicit(&arena->removing, true, memory_order_release);
    if (atomic_load_explicit(&arena->inflight, memory_order_acquire) == 0u) {
        return 0u;
    }
    kira_l3_csq_slot_t *slots = (kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    size_t canceled = 0u;
    for (uint32_t i = 0u; i < KIRA_L3_CSQ_ARENA_SLOTS; i++) {
        kira_l3_csq_slot_t *slot = &slots[i];
        uint64_t cur_sg = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
        uint32_t cur_st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
        if (cur_st == KIRA_L3_REQ_QUEUED || cur_st == KIRA_L3_REQ_DISPATCHED) {
            uint32_t sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                       KIRA_L3_CSQ_ARENA_GEN_MASK);
            if (sgen == 0u) {
                continue;
            }
            uint64_t next_sg = kira_l3_csq_arena_pack_sg(sgen, i, KIRA_L3_REQ_CANCELED);
            if (atomic_compare_exchange_strong_explicit(
                    &slot->state_gen, &cur_sg, next_sg,
                    memory_order_acq_rel, memory_order_acquire)) {
                slot->result = KIRA_L3_ERR_ECANCELED;
                kira_l3_atomic_dec_sat_u32(&arena->inflight);
                kira_l3_atomic_inc_sat_u32(&arena->canceled_total);
                canceled++;
            }
        }
    }
    return canceled;
}

/*
 * Contract: kira_l3_csq_arena_state
 *   requires:   true (NULL-safe).
 *   ensures:    returns slot state iff arena and token match, else KIRA_L3_REQ_EMPTY.
 *   terminates: always (O(1)).
 *   effects:    none (read-only).
 */
static kira_l3_req_state_t kira_l3_csq_arena_state(const kira_l3_csq_arena_t *arena,
                                                   kira_l3_cancel_token_t token) {
    if (!kira_l3_csq_arena_is_valid(arena) || token == 0ULL) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t tok_agen = (uint32_t)(token & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (tok_agen != atomic_load_explicit(&arena->arena_gen, memory_order_acquire)) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_SLOT_SHIFT) &
                              KIRA_L3_CSQ_ARENA_SLOT_MASK);
    uint32_t tok_sgen = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_L3_REQ_EMPTY;
    }
    const kira_l3_csq_slot_t *slots = (const kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    uint64_t cur_sg = atomic_load_explicit(&slots[idx].state_gen, memory_order_acquire);
    uint32_t cur_sgen = (uint32_t)((cur_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (cur_sgen != tok_sgen) {
        return KIRA_L3_REQ_EMPTY;
    }
    uint32_t st = (uint32_t)(cur_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (st > (uint32_t)KIRA_L3_REQ_CANCELED) {
        return KIRA_L3_REQ_EMPTY;
    }
    return (kira_l3_req_state_t)st;
}

/* =========================================================================
 * Layer-3 HugePage Completion Port (2 MiB+ MADV_HUGEPAGE, ABA-safe CSQ bridge)
 * ========================================================================= */

#define KIRA_L3_IOPORT_MAGIC   0x4B494F50u /* "KIOP" */
#define KIRA_L3_IOPORT_MIN_CAP 65536u
#define KIRA_L3_CQE_F_CANCELED (1u << 0)

typedef struct kira_l3_cqe {
    uint64_t token;
    uint64_t user_ctx;
    uint64_t sem_point;
    int32_t  result;
    uint32_t flags;
} kira_l3_cqe_t;

_Static_assert(sizeof(kira_l3_cqe_t) == 32u,
               "kira_l3_cqe_t must be 32 bytes");

typedef struct kira_l3_ioport {
    uint32_t         magic;
    uint32_t         cqe_cap;
    uint32_t         cqe_mask;
    uint32_t         _pad;
    _Atomic bool     removing;
    kira_huge_buf_t  cqe_buf;
    _Alignas(64) _Atomic uint64_t head;
    _Atomic uint64_t drained_total;
    _Alignas(64) _Atomic uint64_t tail;
    _Atomic uint64_t posted_total;
    _Atomic uint64_t dropped_total;
    _Atomic uint64_t last_sem_point;
} kira_l3_ioport_t;

_Static_assert(sizeof(kira_l3_ioport_t) < 256u,
               "kira_l3_ioport_t descriptor must stay < 256 B");
_Static_assert(offsetof(kira_l3_ioport_t, tail) - offsetof(kira_l3_ioport_t, head) >= 64u,
               "kira_l3_ioport_t head and tail must occupy distinct 64 B cache lines");
_Static_assert(sizeof(kira_l3_ioport_t) < 65536u,
               "kira_l3_ioport_t must stay below 64 KiB stack frame limit");

/*
 * Contract: kira_l3_ioport_is_valid
 *   requires:   true (port may be NULL or malformed).
 *   ensures:    returns true iff port carries KIRA_L3_IOPORT_MAGIC, power-of-two
 *               cqe_cap >= KIRA_L3_IOPORT_MIN_CAP (65536), matching cqe_mask,
 *               overflow-free byte span, and valid 2 MiB+ cqe_buf backing.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
static bool kira_l3_ioport_is_valid(const kira_l3_ioport_t *port) {
    if (port == NULL || port->magic != KIRA_L3_IOPORT_MAGIC) {
        return false;
    }
    if (port->cqe_cap < KIRA_L3_IOPORT_MIN_CAP ||
        !kira_huge_truss_is_pow2((size_t)port->cqe_cap) ||
        port->cqe_mask != (port->cqe_cap - 1u)) {
        return false;
    }
    size_t req_bytes = (size_t)port->cqe_cap * sizeof(kira_l3_cqe_t);
    if ((req_bytes / sizeof(kira_l3_cqe_t)) != (size_t)port->cqe_cap) {
        return false;
    }
    return kira_huge_truss_buf_valid(&port->cqe_buf, req_bytes) &&
           kira_huge_truss_range_valid(port->cqe_buf.ptr, req_bytes);
}

/*
 * Contract: kira_l3_ioport_init
 *   requires:   port != NULL; cqe_cap is a power of two >= KIRA_L3_IOPORT_MIN_CAP
 *               (65536). No 4 MiB cap is imposed.
 *   ensures:    allocates a 2 MiB+ MADV_HUGEPAGE CQE ring via kira_huge_alloc_tier,
 *               verifies kira_huge_truss_buf_valid, initializes atomic head/tail
 *               and counters to 0, and returns KIRA_UNP_OK; returns
 *               KIRA_UNP_ERR_INVAL on invalid args or allocation failure.
 *   terminates: always (O(1) HugePage allocation).
 *   effects:    mutates *port and allocates 2 MiB+ HugePage-backed memory.
 */
static int kira_l3_ioport_init(kira_l3_ioport_t *port, uint32_t cqe_cap) {
    if (port == NULL ||
        cqe_cap < KIRA_L3_IOPORT_MIN_CAP ||
        !kira_huge_truss_is_pow2((size_t)cqe_cap)) {
        return KIRA_UNP_ERR_INVAL;
    }

    size_t bytes = (size_t)cqe_cap * sizeof(kira_l3_cqe_t);
    if ((bytes / sizeof(kira_l3_cqe_t)) != (size_t)cqe_cap) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (port->magic == KIRA_L3_IOPORT_MAGIC) {
        kira_huge_free(&port->cqe_buf);
    }
    memset(port, 0, sizeof(*port));
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &port->cqe_buf)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&port->cqe_buf, bytes)) {
        kira_huge_free(&port->cqe_buf);
        return KIRA_UNP_ERR_INVAL;
    }

    port->magic = KIRA_L3_IOPORT_MAGIC;
    port->cqe_cap = cqe_cap;
    port->cqe_mask = cqe_cap - 1u;
    atomic_init(&port->removing, false);
    atomic_init(&port->head, 0ULL);
    atomic_init(&port->tail, 0ULL);
    atomic_init(&port->posted_total, 0ULL);
    atomic_init(&port->drained_total, 0ULL);
    atomic_init(&port->dropped_total, 0ULL);
    atomic_init(&port->last_sem_point, 0ULL);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ioport_complete_and_post
 *   requires:   kira_l3_ioport_is_valid(port), kira_l3_csq_arena_is_valid(arena),
 *               token != 0ULL.
 *   ensures:    atomically claims exclusive completion/cancellation ownership
 *               in arena so double-complete and ABA stale tokens never post a CQE.
 *               On ownership success, appends one kira_l3_cqe_t to port's
 *               HugePage ring with release ordering and updates last_sem_point.
 *               Returns KIRA_UNP_ERR_REMOVING on teardown, KIRA_UNP_ERR_FULL if
 *               ring is full, or arena's KIRA_UNP_ERR_DONE/STALE/RACE/INVAL.
 *   terminates: always (constant-time, loop-free).
 *   effects:    mutates arena slot/inflight and port CQE ring/tail/counters.
 */
static int kira_l3_ioport_complete_and_post(kira_l3_ioport_t *port,
                                            kira_l3_csq_arena_t *arena,
                                            kira_l3_cancel_token_t token,
                                            int32_t result,
                                            bool is_cancel,
                                            uint64_t sem_point) {
    if (!kira_l3_ioport_is_valid(port) ||
        !kira_l3_csq_arena_is_valid(arena) ||
        token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }

    uint64_t tail = atomic_load_explicit(&port->tail, memory_order_relaxed);
    uint64_t head = atomic_load_explicit(&port->head, memory_order_acquire);
    uint64_t used = tail - head;
    if (used > (uint64_t)port->cqe_cap) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (used == (uint64_t)port->cqe_cap) {
        atomic_fetch_add_explicit(&port->dropped_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_FULL;
    }

    uint32_t tok_agen = (uint32_t)(token & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (tok_agen != atomic_load_explicit(&arena->arena_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_SLOT_SHIFT) &
                              KIRA_L3_CSQ_ARENA_SLOT_MASK);
    uint32_t tok_sgen = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_STALE;
    }

    const kira_l3_csq_slot_t *slots =
        (const kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    uint64_t pre_sg = atomic_load_explicit(&slots[idx].state_gen, memory_order_acquire);
    uint32_t pre_sgen = (uint32_t)((pre_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (pre_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t pre_st = (uint32_t)(pre_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (pre_st != KIRA_L3_REQ_QUEUED && pre_st != KIRA_L3_REQ_DISPATCHED) {
        return (pre_st == KIRA_L3_REQ_EMPTY) ? KIRA_UNP_ERR_STALE : KIRA_UNP_ERR_DONE;
    }
    /* Capture user_ctx while slot is still owned in QUEUED/DISPATCHED state. */
    uint64_t user_ctx = slots[idx].user_ctx;

    int rc = is_cancel
                 ? kira_l3_csq_arena_cancel(arena, token)
                 : kira_l3_csq_arena_complete(arena, token, result);
    if (rc != KIRA_UNP_OK) {
        return rc;
    }

    kira_l3_cqe_t *cqes = (kira_l3_cqe_t *)port->cqe_buf.ptr;
    uint32_t ring_idx = (uint32_t)(tail & (uint64_t)port->cqe_mask);
    cqes[ring_idx].token = token;
    cqes[ring_idx].user_ctx = user_ctx;
    cqes[ring_idx].sem_point = sem_point;
    cqes[ring_idx].result = is_cancel ? KIRA_L3_ERR_ECANCELED : result;
    cqes[ring_idx].flags = is_cancel ? KIRA_L3_CQE_F_CANCELED : 0u;

    atomic_store_explicit(&port->last_sem_point, sem_point, memory_order_relaxed);
    atomic_fetch_add_explicit(&port->posted_total, 1ULL, memory_order_relaxed);
    atomic_store_explicit(&port->tail, tail + 1ULL, memory_order_release);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ioport_drain_batch
 *   requires:   kira_l3_ioport_is_valid(port), out_cqes != NULL (max_cqes
 *               writable entries), max_cqes > 0, out_count != NULL.
 *   ensures:    drains up to min(max_cqes, available) CQEs in strict FIFO order
 *               into out_cqes, publishes head with memory_order_release, writes
 *               drained count to *out_count, and returns KIRA_UNP_OK; returns
 *               KIRA_UNP_ERR_INVAL on invalid args or corrupted indices.
 *   terminates: always (bounded by min(max_cqes, cqe_cap), O(1) memcpy segments).
 *   effects:    mutates out_cqes[0..*out_count-1], *out_count, port->head,
 *               and port->drained_total.
 */
static int kira_l3_ioport_drain_batch(kira_l3_ioport_t *port,
                                      kira_l3_cqe_t *out_cqes,
                                      uint32_t max_cqes,
                                      uint32_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0u;
    }
    if (!kira_l3_ioport_is_valid(port) ||
        out_cqes == NULL ||
        out_count == NULL ||
        max_cqes == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }

    uint64_t head = atomic_load_explicit(&port->head, memory_order_relaxed);
    uint64_t tail = atomic_load_explicit(&port->tail, memory_order_acquire);
    uint64_t used = tail - head;
    if (used > (uint64_t)port->cqe_cap) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (used == 0ULL) {
        *out_count = 0u;
        return KIRA_UNP_OK;
    }

    uint32_t to_drain = (used < (uint64_t)max_cqes) ? (uint32_t)used : max_cqes;
    uint32_t start_idx = (uint32_t)(head & (uint64_t)port->cqe_mask);
    uint32_t first = port->cqe_cap - start_idx;
    if (first > to_drain) {
        first = to_drain;
    }

    const kira_l3_cqe_t *cqes = (const kira_l3_cqe_t *)port->cqe_buf.ptr;
    memcpy(out_cqes, cqes + start_idx, (size_t)first * sizeof(kira_l3_cqe_t));
    if (to_drain > first) {
        memcpy(out_cqes + first, cqes,
               (size_t)(to_drain - first) * sizeof(kira_l3_cqe_t));
    }

    atomic_fetch_add_explicit(&port->drained_total, (uint64_t)to_drain, memory_order_relaxed);
    atomic_store_explicit(&port->head, head + (uint64_t)to_drain, memory_order_release);
    *out_count = to_drain;
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ioport_pressure_i8
 *   requires:   true (port may be NULL or uninitialized; fails closed to 127).
 *   ensures:    returns 0-float INT8 Q7 pressure in [0, 127] computed as
 *               floor((used * 127) / cqe_cap), or 127 fail-closed on invalid
 *               port, active teardown, or corrupted head/tail indices.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
static int8_t kira_l3_ioport_pressure_i8(const kira_l3_ioport_t *port) {
    if (!kira_l3_ioport_is_valid(port)) {
        return (int8_t)127;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire)) {
        return (int8_t)127;
    }
    uint64_t head = atomic_load_explicit(&port->head, memory_order_acquire);
    uint64_t tail = atomic_load_explicit(&port->tail, memory_order_acquire);
    uint64_t used = tail - head;
    if (used > (uint64_t)port->cqe_cap) {
        return (int8_t)127;
    }
    uint64_t q7 = (used * 127ULL) / (uint64_t)port->cqe_cap;
    if (q7 > 127ULL) {
        q7 = 127ULL;
    }
    return (int8_t)q7;
}

/*
 * Contract: kira_l3_bp_latency_guard_i8
 *   requires:   true (ring and port may be NULL; spa_latency_us in [0, UINT32_MAX]).
 *   ensures:    returns a 0-float INT8 Q7 composite backpressure/latency score in
 *               [0, 127], failing closed to 127 on NULL/invalid/removing ring or
 *               invalid/removing non-NULL port. When valid, takes the maximum of
 *               ring Q7 pressure and optional ioport Q7 pressure, then adds a
 *               bounded integer latency penalty when spa_latency_us exceeds the
 *               nominal 2666 us (128f @ 48 kHz) target up to 21333 us (1024f @ 48 kHz).
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
static int8_t kira_l3_bp_latency_guard_i8(const kira_l3_ring_t *ring,
                                          const kira_l3_ioport_t *port,
                                          uint32_t spa_latency_us) {
    int8_t ring_p = kira_l3_ring_pressure_q7(ring);
    if (ring_p >= 127) {
        return (int8_t)127;
    }
    int32_t score = (int32_t)ring_p;
    if (port != NULL) {
        int8_t port_p = kira_l3_ioport_pressure_i8(port);
        if (port_p >= 127) {
            return (int8_t)127;
        }
        if ((int32_t)port_p > score) {
            score = (int32_t)port_p;
        }
    }
    if (spa_latency_us > 2666u) {
        uint32_t excess = spa_latency_us - 2666u;
        uint32_t penalty = (excess >= 18667u) ? 32u : ((excess * 32u) / 18667u);
        score += (int32_t)penalty;
    }
    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_l3_ioport_destroy
 *   requires:   port may be NULL or initialized; arena may be NULL or valid.
 *   ensures:    sets removing=true, cancels all active requests in arena if
 *               valid, releases HugePage cqe_buf via kira_huge_free, and zeroes *port.
 *   terminates: always (bounded by KIRA_L3_CSQ_ARENA_SLOTS if arena != NULL).
 *   effects:    cancels active arena requests, frees HugePage memory, zeroes *port.
 */
static void kira_l3_ioport_destroy(kira_l3_ioport_t *port,
                                   kira_l3_csq_arena_t *arena) {
    if (port == NULL) {
        return;
    }
    if (port->magic == KIRA_L3_IOPORT_MAGIC) {
        atomic_store_explicit(&port->removing, true, memory_order_release);
    }
    if (arena != NULL && kira_l3_csq_arena_is_valid(arena)) {
        (void)kira_l3_csq_arena_cancel_all(arena);
    }
    kira_huge_free(&port->cqe_buf);
    memset(port, 0, sizeof(*port));
}

/* =========================================================================
 * P2: Deterministic Replayable Proof/Contract Record (kira_l3_proof_rec_t)
 * ========================================================================= */

#define KIRA_L3_PROOF_MAGIC   0x4B4C3350u /* "KL3P" */
#define KIRA_L3_PROOF_VERSION 1u
#define KIRA_L3_LANE_UNP      4u

typedef struct kira_l3_proof_rec {
    uint32_t magic;
    uint16_t version;
    uint16_t lane_id;
    uint32_t op_count;
    uint32_t policy_flags;
    int32_t  last_status;
    int8_t   anomaly_score_i8;
    uint8_t  sealed;
    uint8_t  wx_enforced;
    uint8_t  hugepage_active;
    uint64_t state_digest;
    uint64_t prev_chain_digest;
    uint64_t proof_chain_digest;
} kira_l3_proof_rec_t;

_Static_assert(sizeof(kira_l3_proof_rec_t) == 48u,
               "kira_l3_proof_rec_t must be compact 48-byte proof record");

/*
 * Contract: kira_unp_fnv1a64_bytes
 *   requires:   data is NULL (only when len == 0) or points to len readable bytes.
 *   ensures:    returns deterministic 64-bit FNV-1a digest over [data, data + len)
 *               seeded from seed (or FNV offset basis when seed == 0); returns
 *               initialized seed without dereferencing when data == NULL.
 *   terminates: always, in len iterations.
 *   effects:    none (pure read-only hash).
 */
static uint64_t kira_unp_fnv1a64_bytes(uint64_t seed, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = (seed == 0ULL) ? 0xcbf29ce484222325ULL : seed;
    if (p == NULL) {
        return h;
    }
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/*
 * Contract: kira_l3_proof_rec_emit
 *   requires:   kira_unp_valid_ctx(unp), kira_l3_ring_is_valid(ring), out_rec != NULL.
 *   ensures:    zero-initializes *out_rec, computes deterministic state_digest
 *               and chained proof_chain_digest over validated netpipe/ring/zcrx/CSQ
 *               state (saturating zcrx->refilled_count at UINT32_MAX for op_count),
 *               and returns KIRA_UNP_OK; returns KIRA_UNP_ERR_INVAL on invalid args.
 *   terminates: always (O(1)).
 *   effects:    mutates *out_rec only; zero heap allocation, zero syscalls.
 */
static int kira_l3_proof_rec_emit(const kira_unp_ctx_t *unp,
                                  const kira_l3_ring_t *ring,
                                  const kira_unp_zcrx_ring_t *zcrx,
                                  const kira_l3_csq_arena_t *arena,
                                  int8_t anomaly_score_i8,
                                  uint64_t prev_chain_digest,
                                  kira_l3_proof_rec_t *out_rec) {
    if (out_rec == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    memset(out_rec, 0, sizeof(*out_rec));
    if (!kira_unp_valid_ctx(unp) || !kira_l3_ring_is_valid(ring)) {
        return KIRA_UNP_ERR_INVAL;
    }
    out_rec->magic = KIRA_L3_PROOF_MAGIC;
    out_rec->version = KIRA_L3_PROOF_VERSION;
    out_rec->lane_id = KIRA_L3_LANE_UNP;
    if (kira_unp_zcrx_is_valid(zcrx)) {
        uint64_t refilled = atomic_load_explicit(&zcrx->refilled_count,
                                                 memory_order_relaxed);
        out_rec->op_count = (refilled > (uint64_t)UINT32_MAX)
                                ? UINT32_MAX
                                : (uint32_t)refilled;
    } else {
        out_rec->op_count = 0u;
    }
    out_rec->policy_flags = unp->effective_setup_flags | unp->landlock_effective;
    out_rec->last_status = KIRA_UNP_OK;
    out_rec->anomaly_score_i8 = anomaly_score_i8;
    out_rec->sealed = (uint8_t)(atomic_load_explicit(&ring->removing, memory_order_acquire) ? 1u : 0u);
    out_rec->wx_enforced = 1u;
    out_rec->hugepage_active = (uint8_t)(ring->arena.hugepage_hint ? 1u : 0u);

    uint64_t sdig = 0xcbf29ce484222325ULL;
    sdig = kira_unp_fnv1a64_bytes(sdig, &unp->backend, sizeof(unp->backend));
    sdig = kira_unp_fnv1a64_bytes(sdig, &ring->cap_bytes, sizeof(ring->cap_bytes));
    if (kira_unp_zcrx_is_valid(zcrx)) {
        sdig = kira_unp_fnv1a64_bytes(sdig, &zcrx->ring_entries, sizeof(zcrx->ring_entries));
        sdig = kira_unp_fnv1a64_bytes(sdig, &zcrx->fallback_active, sizeof(zcrx->fallback_active));
    }
    if (kira_l3_csq_arena_is_valid(arena)) {
        uint32_t inf = atomic_load_explicit(&arena->inflight, memory_order_acquire);
        sdig = kira_unp_fnv1a64_bytes(sdig, &arena->slot_count, sizeof(arena->slot_count));
        sdig = kira_unp_fnv1a64_bytes(sdig, &inf, sizeof(inf));
    }
    out_rec->state_digest = sdig;
    out_rec->prev_chain_digest = prev_chain_digest;
    out_rec->proof_chain_digest = kira_unp_fnv1a64_bytes(
        0ULL, out_rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_proof_rec_verify
 *   requires:   true (NULL-safe).
 *   ensures:    returns true iff rec != NULL, magic/version/lane match,
 *               wx_enforced == 1, 0 <= anomaly_score_i8 < KIRA_L3_Q7_ANOMALY_BLOCK,
 *               and recomputed proof_chain_digest matches rec->proof_chain_digest.
 *   terminates: always (O(1) constant-time byte pass).
 *   effects:    none (pure read-only verification).
 */
static bool kira_l3_proof_rec_verify(const kira_l3_proof_rec_t *rec) {
    if (rec == NULL ||
        rec->magic != KIRA_L3_PROOF_MAGIC ||
        rec->version != KIRA_L3_PROOF_VERSION ||
        rec->lane_id != KIRA_L3_LANE_UNP ||
        rec->wx_enforced != 1u ||
        rec->anomaly_score_i8 < 0 ||
        rec->anomaly_score_i8 >= KIRA_L3_Q7_ANOMALY_BLOCK) {
        return false;
    }
    uint64_t expected = kira_unp_fnv1a64_bytes(
        0ULL, rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));
    uint64_t diff = expected ^ rec->proof_chain_digest;
    return diff == 0ULL;
}

/* =========================================================================
 * Vyukov MPSC Completion Port v2 (_KQUEUE workers + NPFS byte quota)
 * ========================================================================= */

#define KIRA_L3_IOPORT_V2_MAGIC           0x4B494F32u /* "KIO2" */
#define KIRA_L3_IOPORT_V2_DEFAULT_WORKERS 16u
#define KIRA_L3_IOPORT_V2_MAX_CAS_SPINS   65536u
#define KIRA_L3_CQE_F_ZERO_COPY           (1u << 1)

typedef struct kira_l3_cqe_v2 {
    _Atomic uint64_t seq;
    uint64_t         token;
    uint64_t         user_ctx;
    uint64_t         sem_point;
    int32_t          result;
    uint32_t         flags;
} kira_l3_cqe_v2_t;

_Static_assert(sizeof(kira_l3_cqe_v2_t) == 40u,
               "kira_l3_cqe_v2_t must be 40 bytes");

typedef struct kira_l3_ioport_v2 {
    uint32_t         magic;
    uint32_t         cqe_cap;
    uint32_t         cqe_mask;
    uint32_t         max_workers;
    _Atomic bool     removing;
    _Atomic uint32_t active_workers;
    uint64_t         pipe_quota_bytes;
    _Atomic uint64_t quota_used_bytes;
    _Atomic uint64_t quota_rejects_total;
    _Atomic uint64_t zc_bypass_total;
    kira_huge_buf_t  cqe_buf;
    _Alignas(64) _Atomic uint64_t head;
    _Atomic uint64_t drained_total;
    _Alignas(64) _Atomic uint64_t tail;
    _Atomic uint64_t posted_total;
    _Atomic uint64_t dropped_total;
    _Atomic uint64_t last_sem_point;
    _Atomic uint64_t cas_retries_total;
} kira_l3_ioport_v2_t;

_Static_assert(sizeof(kira_l3_ioport_v2_t) < 512u,
               "kira_l3_ioport_v2_t descriptor must stay < 512 B");
_Static_assert(offsetof(kira_l3_ioport_v2_t, tail) - offsetof(kira_l3_ioport_v2_t, head) >= 64u,
               "kira_l3_ioport_v2_t head and tail must occupy distinct 64 B cache lines");
_Static_assert(sizeof(kira_l3_ioport_v2_t) < 65536u,
               "kira_l3_ioport_v2_t must stay below 64 KiB stack frame limit");

/*
 * Contract: kira_l3_ioport_v2_is_valid
 *   requires:   true (port may be NULL or malformed).
 *   ensures:    returns true iff port carries KIRA_L3_IOPORT_V2_MAGIC,
 *               power-of-two cqe_cap >= KIRA_L3_IOPORT_MIN_CAP, matching
 *               cqe_mask, max_workers > 0, overflow-free byte span, and
 *               valid cqe_buf backing.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
static bool kira_l3_ioport_v2_is_valid(const kira_l3_ioport_v2_t *port) {
    if (port == NULL || port->magic != KIRA_L3_IOPORT_V2_MAGIC) {
        return false;
    }
    if (port->cqe_cap < KIRA_L3_IOPORT_MIN_CAP ||
        !kira_huge_truss_is_pow2((size_t)port->cqe_cap) ||
        port->cqe_mask != (port->cqe_cap - 1u) ||
        port->max_workers == 0u) {
        return false;
    }
    size_t req_bytes = (size_t)port->cqe_cap * sizeof(kira_l3_cqe_v2_t);
    if ((req_bytes / sizeof(kira_l3_cqe_v2_t)) != (size_t)port->cqe_cap) {
        return false;
    }
    return kira_huge_truss_buf_valid(&port->cqe_buf, req_bytes) &&
           kira_huge_truss_range_valid(port->cqe_buf.ptr, req_bytes);
}

/*
 * Contract: kira_l3_ioport_v2_init
 *   requires:   port != NULL; cqe_cap is a power of two >= KIRA_L3_IOPORT_MIN_CAP.
 *               No 4 MiB cap is imposed.
 *   ensures:    allocates a 2 MiB+ MADV_HUGEPAGE CQE ring, initializes per-slot
 *               Vyukov sequence numbers to slot indices, resets counters and
 *               quota usage, defaults max_workers when 0, returns KIRA_UNP_OK
 *               or KIRA_UNP_ERR_INVAL on invalid args / allocation failure.
 *   terminates: always, in O(cqe_cap) sequence initialization.
 *   effects:    mutates *port and allocates HugePage-backed memory.
 */
static int kira_l3_ioport_v2_init(kira_l3_ioport_v2_t *port,
                                  uint32_t cqe_cap,
                                  uint32_t max_workers,
                                  uint64_t pipe_quota_bytes) {
    if (port == NULL ||
        cqe_cap < KIRA_L3_IOPORT_MIN_CAP ||
        !kira_huge_truss_is_pow2((size_t)cqe_cap)) {
        return KIRA_UNP_ERR_INVAL;
    }
    size_t bytes = (size_t)cqe_cap * sizeof(kira_l3_cqe_v2_t);
    if ((bytes / sizeof(kira_l3_cqe_v2_t)) != (size_t)cqe_cap) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (port->magic == KIRA_L3_IOPORT_V2_MAGIC) {
        kira_huge_free(&port->cqe_buf);
    }
    memset(port, 0, sizeof(*port));
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &port->cqe_buf)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&port->cqe_buf, bytes)) {
        kira_huge_free(&port->cqe_buf);
        return KIRA_UNP_ERR_INVAL;
    }

    kira_l3_cqe_v2_t *cqes = (kira_l3_cqe_v2_t *)port->cqe_buf.ptr;
    if (port->cqe_buf.mapped_len > 0u) {
        for (uint32_t i = 0u; i < cqe_cap; i++) {
            atomic_init(&cqes[i].seq, (uint64_t)i);
        }
    } else {
        for (uint32_t i = 0u; i < cqe_cap; i++) {
            atomic_init(&cqes[i].seq, (uint64_t)i);
            cqes[i].token = 0ULL;
            cqes[i].user_ctx = 0ULL;
            cqes[i].sem_point = 0ULL;
            cqes[i].result = 0;
            cqes[i].flags = 0u;
        }
    }

    port->magic = KIRA_L3_IOPORT_V2_MAGIC;
    port->cqe_cap = cqe_cap;
    port->cqe_mask = cqe_cap - 1u;
    port->max_workers = (max_workers == 0u) ? KIRA_L3_IOPORT_V2_DEFAULT_WORKERS : max_workers;
    port->pipe_quota_bytes = pipe_quota_bytes;
    atomic_init(&port->removing, false);
    atomic_init(&port->active_workers, 0u);
    atomic_init(&port->head, 0ULL);
    atomic_init(&port->tail, 0ULL);
    atomic_init(&port->posted_total, 0ULL);
    atomic_init(&port->drained_total, 0ULL);
    atomic_init(&port->dropped_total, 0ULL);
    atomic_init(&port->last_sem_point, 0ULL);
    atomic_init(&port->cas_retries_total, 0ULL);
    atomic_init(&port->quota_used_bytes, 0ULL);
    atomic_init(&port->quota_rejects_total, 0ULL);
    atomic_init(&port->zc_bypass_total, 0ULL);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ioport_v2_worker_enter
 *   requires:   port != NULL (or NULL for KIRA_UNP_ERR_INVAL).
 *   ensures:    atomically increments active_workers iff active_workers <
 *               max_workers and port is valid and not removing; returns
 *               KIRA_UNP_OK, KIRA_UNP_ERR_FULL, KIRA_UNP_ERR_REMOVING, or
 *               KIRA_UNP_ERR_INVAL.
 *   terminates: always (bounded by concurrent CAS progress).
 *   effects:    atomically mutates port->active_workers on success.
 */
static int kira_l3_ioport_v2_worker_enter(kira_l3_ioport_v2_t *port) {
    if (!kira_l3_ioport_v2_is_valid(port)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }
    uint32_t cur = atomic_load_explicit(&port->active_workers, memory_order_relaxed);
    for (;;) {
        if (cur >= port->max_workers) {
            return KIRA_UNP_ERR_FULL;
        }
        if (atomic_compare_exchange_weak_explicit(
                &port->active_workers, &cur, cur + 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            return KIRA_UNP_OK;
        }
    }
}

/*
 * Contract: kira_l3_ioport_v2_worker_leave
 *   requires:   true (NULL-safe).
 *   ensures:    atomically decrements active_workers saturating at 0u without
 *               underflow when port is valid.
 *   terminates: always (bounded by concurrent CAS progress).
 *   effects:    atomically mutates port->active_workers.
 */
static void kira_l3_ioport_v2_worker_leave(kira_l3_ioport_v2_t *port) {
    if (!kira_l3_ioport_v2_is_valid(port)) {
        return;
    }
    uint32_t cur = atomic_load_explicit(&port->active_workers, memory_order_relaxed);
    while (cur > 0u) {
        if (atomic_compare_exchange_weak_explicit(
                &port->active_workers, &cur, cur - 1u,
                memory_order_release, memory_order_relaxed)) {
            return;
        }
    }
}

/*
 * Contract: kira_l3_ioport_v2_quota_charge
 *   requires:   kira_l3_ioport_v2_is_valid(port).
 *   ensures:    if zero_copy is true, increments zc_bypass_total and returns
 *               KIRA_UNP_OK; if pipe_quota_bytes == 0 or bytes == 0, returns
 *               KIRA_UNP_OK; otherwise atomically charges bytes iff
 *               used + bytes <= pipe_quota_bytes (overflow-free) or increments
 *               quota_rejects_total and returns KIRA_UNP_ERR_FULL.
 *   terminates: always (bounded by concurrent CAS progress).
 *   effects:    atomically mutates quota_used_bytes, quota_rejects_total, or
 *               zc_bypass_total.
 */
static int kira_l3_ioport_v2_quota_charge(kira_l3_ioport_v2_t *port,
                                          uint64_t bytes,
                                          bool zero_copy) {
    if (zero_copy) {
        atomic_fetch_add_explicit(&port->zc_bypass_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_OK;
    }
    if (port->pipe_quota_bytes == 0ULL || bytes == 0ULL) {
        return KIRA_UNP_OK;
    }
    uint64_t used = atomic_load_explicit(&port->quota_used_bytes, memory_order_relaxed);
    for (;;) {
        if (bytes > port->pipe_quota_bytes || used > (port->pipe_quota_bytes - bytes)) {
            atomic_fetch_add_explicit(&port->quota_rejects_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_ERR_FULL;
        }
        if (atomic_compare_exchange_weak_explicit(
                &port->quota_used_bytes, &used, used + bytes,
                memory_order_acq_rel, memory_order_relaxed)) {
            return KIRA_UNP_OK;
        }
    }
}

/*
 * Contract: kira_l3_ioport_v2_quota_release
 *   requires:   kira_l3_ioport_v2_is_valid(port).
 *   ensures:    no-op if zero_copy or bytes == 0; otherwise atomically
 *               subtracts bytes from quota_used_bytes saturating at 0ULL.
 *   terminates: always (bounded by concurrent CAS progress).
 *   effects:    atomically mutates port->quota_used_bytes.
 */
static void kira_l3_ioport_v2_quota_release(kira_l3_ioport_v2_t *port,
                                            uint64_t bytes,
                                            bool zero_copy) {
    if (zero_copy || bytes == 0ULL) {
        return;
    }
    uint64_t used = atomic_load_explicit(&port->quota_used_bytes, memory_order_relaxed);
    for (;;) {
        uint64_t next = (bytes >= used) ? 0ULL : (used - bytes);
        if (atomic_compare_exchange_weak_explicit(
                &port->quota_used_bytes, &used, next,
                memory_order_release, memory_order_relaxed)) {
            return;
        }
    }
}

/*
 * Contract: kira_l3_ioport_v2_enqueue_raw
 *   requires:   kira_l3_ioport_v2_is_valid(port), token != 0ULL.
 *   ensures:    claims a free slot via bounded Vyukov MPSC CAS loop
 *               (at most KIRA_L3_IOPORT_V2_MAX_CAS_SPINS retries), writes the
 *               CQE payload, publishes slot->seq = pos + 1 with release order,
 *               updates last_sem_point and posted_total; returns KIRA_UNP_OK,
 *               ERR_INVAL, ERR_REMOVING, ERR_FULL, or ERR_RACE.
 *   terminates: always (bounded by KIRA_L3_IOPORT_V2_MAX_CAS_SPINS + 1 spins).
 *   effects:    mutates one cqe slot, port->tail, counters, last_sem_point.
 */
static int kira_l3_ioport_v2_enqueue_raw(kira_l3_ioport_v2_t *port,
                                         kira_l3_cancel_token_t token,
                                         uint64_t user_ctx,
                                         int32_t result,
                                         uint32_t flags,
                                         uint64_t sem_point) {
    if (!kira_l3_ioport_v2_is_valid(port) || token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }

    kira_l3_cqe_v2_t *cqes = (kira_l3_cqe_v2_t *)port->cqe_buf.ptr;
    kira_l3_cqe_v2_t *slot = NULL;
    uint64_t pos = atomic_load_explicit(&port->tail, memory_order_relaxed);
    uint32_t spins = 0u;

    for (;;) {
        slot = &cqes[(uint32_t)(pos & (uint64_t)port->cqe_mask)];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int64_t diff = (int64_t)(seq - pos);
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &port->tail, &pos, pos + 1ULL,
                    memory_order_acq_rel, memory_order_relaxed)) {
                break;
            }
            atomic_fetch_add_explicit(&port->cas_retries_total, 1ULL,
                                      memory_order_relaxed);
        } else if (diff < 0) {
            atomic_fetch_add_explicit(&port->dropped_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_ERR_FULL;
        } else {
            pos = atomic_load_explicit(&port->tail, memory_order_relaxed);
            atomic_fetch_add_explicit(&port->cas_retries_total, 1ULL,
                                      memory_order_relaxed);
        }
        if (++spins > KIRA_L3_IOPORT_V2_MAX_CAS_SPINS) {
            atomic_fetch_add_explicit(&port->dropped_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_ERR_RACE;
        }
    }

    slot->token = token;
    slot->user_ctx = user_ctx;
    slot->sem_point = sem_point;
    slot->result = result;
    slot->flags = flags;
    atomic_store_explicit(&slot->seq, pos + 1ULL, memory_order_release);

    atomic_store_explicit(&port->last_sem_point, sem_point, memory_order_relaxed);
    atomic_fetch_add_explicit(&port->posted_total, 1ULL, memory_order_relaxed);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ioport_v2_complete_and_post
 *   requires:   kira_l3_ioport_v2_is_valid(port),
 *               kira_l3_csq_arena_is_valid(arena), token != 0ULL.
 *   ensures:    validates arena/slot generation and state, performs a read-only
 *               NPFS byte quota pre-check when charging is required, then uses
 *               Win-Before-Charge ordering: wins exclusive completion/cancellation
 *               ownership in arena BEFORE charging pipe_quota_bytes (so a lost
 *               CAS race never charges or rolls back quota), and enqueues a v2
 *               CQE; releases quota on post-charge enqueue failure.
 *   terminates: always (bounded by enqueue_raw CAS spin limit).
 *   effects:    mutates arena slot/inflight, port quota, and port CQE ring.
 */
static int kira_l3_ioport_v2_complete_and_post(kira_l3_ioport_v2_t *port,
                                               kira_l3_csq_arena_t *arena,
                                               kira_l3_cancel_token_t token,
                                               int32_t result,
                                               bool is_cancel,
                                               bool zero_copy,
                                               uint64_t sem_point) {
    if (!kira_l3_ioport_v2_is_valid(port) ||
        !kira_l3_csq_arena_is_valid(arena) ||
        token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }

    uint32_t tok_agen = (uint32_t)(token & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (tok_agen != atomic_load_explicit(&arena->arena_gen, memory_order_acquire)) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t idx = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_SLOT_SHIFT) &
                              KIRA_L3_CSQ_ARENA_SLOT_MASK);
    uint32_t tok_sgen = (uint32_t)((token >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (tok_sgen == 0u) {
        return KIRA_UNP_ERR_STALE;
    }

    const kira_l3_csq_slot_t *slots =
        (const kira_l3_csq_slot_t *)arena->slots_buf.ptr;
    uint64_t pre_sg = atomic_load_explicit(&slots[idx].state_gen, memory_order_acquire);
    uint32_t pre_sgen = (uint32_t)((pre_sg >> KIRA_L3_CSQ_ARENA_GEN_SHIFT) &
                                   KIRA_L3_CSQ_ARENA_GEN_MASK);
    if (pre_sgen != tok_sgen) {
        return KIRA_UNP_ERR_STALE;
    }
    uint32_t pre_st = (uint32_t)(pre_sg & KIRA_L3_CSQ_ARENA_LOW_MASK);
    if (pre_st != KIRA_L3_REQ_QUEUED && pre_st != KIRA_L3_REQ_DISPATCHED) {
        return (pre_st == KIRA_L3_REQ_EMPTY) ? KIRA_UNP_ERR_STALE : KIRA_UNP_ERR_DONE;
    }
    uint64_t user_ctx = slots[idx].user_ctx;

    /* Non-mutating quota pre-check so an obviously exhausted quota leaves the
     * arena slot QUEUED instead of completing it uncharged. */
    uint64_t charge = (!is_cancel && result > 0) ? (uint64_t)result : 0ULL;
    if (!zero_copy && port->pipe_quota_bytes > 0ULL && charge > 0ULL) {
        uint64_t used_pre = atomic_load_explicit(&port->quota_used_bytes,
                                                 memory_order_acquire);
        if (charge > port->pipe_quota_bytes ||
            used_pre > (port->pipe_quota_bytes - charge)) {
            atomic_fetch_add_explicit(&port->quota_rejects_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_ERR_FULL;
        }
    }

    /* Win-Before-Charge: claim exclusive arena ownership BEFORE charging quota. */
    int rc = is_cancel
                 ? kira_l3_csq_arena_cancel(arena, token)
                 : kira_l3_csq_arena_complete(arena, token, result);
    if (rc != KIRA_UNP_OK) {
        return rc;
    }

    int qrc = kira_l3_ioport_v2_quota_charge(port, charge, zero_copy);
    if (qrc != KIRA_UNP_OK) {
        return qrc;
    }

    uint32_t flags = (is_cancel ? KIRA_L3_CQE_F_CANCELED : 0u) |
                     (zero_copy ? KIRA_L3_CQE_F_ZERO_COPY : 0u);
    rc = kira_l3_ioport_v2_enqueue_raw(
        port, token, user_ctx,
        is_cancel ? KIRA_L3_ERR_ECANCELED : result,
        flags, sem_point);
    if (rc != KIRA_UNP_OK) {
        kira_l3_ioport_v2_quota_release(port, charge, zero_copy);
        return rc;
    }
    return KIRA_UNP_OK;
}

/* ============================================================================
 * Generation-Tagged Zero-Copy MDL Pin & Probe Table (65,536 * 32 B = 2 MiB)
 * ============================================================================ */

#define KIRA_L3_MDL_TABLE_MAGIC   0x4B4D444Cu  /* "KMDL" */
#define KIRA_L3_MDL_SLOT_COUNT    65536u
#define KIRA_L3_MDL_SLOT_MASK     (KIRA_L3_MDL_SLOT_COUNT - 1u)
#define KIRA_L3_MDL_TABLE_BYTES   ((size_t)KIRA_L3_MDL_SLOT_COUNT * 32u)

#define KIRA_L3_MDL_F_READ        (1u << 0)
#define KIRA_L3_MDL_F_WRITE       (1u << 1)
#define KIRA_L3_MDL_F_EXEC        (1u << 2)
#define KIRA_L3_MDL_F_RW_MASK     (KIRA_L3_MDL_F_READ | KIRA_L3_MDL_F_WRITE)

#define KIRA_L3_MDL_ST_FREE       0u
#define KIRA_L3_MDL_ST_PINNING    1u
#define KIRA_L3_MDL_ST_PINNED     2u

#define KIRA_L3_MDL_GEN_SHIFT     32u
#define KIRA_L3_MDL_FLAGS_SHIFT   16u
#define KIRA_L3_MDL_SLOT_SHIFT    16u
#define KIRA_L3_MDL_LOW_MASK      0xFFFFULL

typedef uint64_t kira_l3_mdl_token_t;

typedef struct kira_l3_mdl_slot {
    _Atomic uint64_t state_gen;  /* [63:32]=gen, [31:16]=flags, [15:0]=state */
    uint64_t         buf_addr;   /* pinned virtual base address */
    uint64_t         buf_len;    /* pinned byte length (> 0) */
    uint64_t         owner_ctx;  /* caller correlation tag */
} kira_l3_mdl_slot_t;

_Static_assert(sizeof(kira_l3_mdl_slot_t) == 32u,
               "kira_l3_mdl_slot_t must be exactly 32 bytes");
_Static_assert(KIRA_L3_MDL_TABLE_BYTES == KIRA_HUGEPAGE_SIZE,
               "kira_l3_mdl_table_t slot array must equal 2 MiB");

typedef struct kira_l3_mdl_table {
    uint32_t         magic;
    uint32_t         slot_count;
    kira_huge_buf_t  slots_buf;
    _Atomic uint32_t table_gen;
    _Atomic bool     removing;
    _Atomic uint32_t pinned_count;
    _Atomic uint32_t cursor;
    _Atomic uint64_t pinned_bytes;
    _Atomic uint64_t pin_total;
    _Atomic uint64_t unlock_total;
    _Atomic uint64_t exec_reject_total;
    _Atomic uint64_t stale_reject_total;
    _Atomic uint64_t double_unlock_total;
} kira_l3_mdl_table_t;

_Static_assert(sizeof(kira_l3_mdl_table_t) < 65536u,
               "kira_l3_mdl_table_t must stay below 64 KiB stack frame limit");

/*
 * Contract: kira_l3_mdl_pack_sg
 *   requires:   true (flags and state are masked to KIRA_L3_MDL_LOW_MASK).
 *   ensures:    packs [63:32]=gen | [31:16]=flags | [15:0]=state into a 64-bit word.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static inline uint64_t kira_l3_mdl_pack_sg(uint32_t gen, uint32_t flags, uint32_t state) {
    return ((uint64_t)gen << KIRA_L3_MDL_GEN_SHIFT) |
           (((uint64_t)flags & KIRA_L3_MDL_LOW_MASK) << KIRA_L3_MDL_FLAGS_SHIFT) |
           ((uint64_t)state & KIRA_L3_MDL_LOW_MASK);
}

/*
 * Contract: kira_l3_mdl_pack_token
 *   requires:   true (slot_idx and table_gen are masked to KIRA_L3_MDL_LOW_MASK).
 *   ensures:    packs [63:32]=slot_gen | [31:16]=slot_idx | [15:0]=table_gen into a token.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static inline kira_l3_mdl_token_t kira_l3_mdl_pack_token(uint32_t slot_gen,
                                                         uint32_t slot_idx,
                                                         uint32_t table_gen) {
    return ((uint64_t)slot_gen << KIRA_L3_MDL_GEN_SHIFT) |
           (((uint64_t)slot_idx & KIRA_L3_MDL_LOW_MASK) << KIRA_L3_MDL_SLOT_SHIFT) |
           ((uint64_t)table_gen & KIRA_L3_MDL_LOW_MASK);
}

/*
 * Contract: kira_l3_mdl_next_gen
 *   requires:   true (any uint32_t prev).
 *   ensures:    returns next non-zero 32-bit generation (wraps 0 -> 1).
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static inline uint32_t kira_l3_mdl_next_gen(uint32_t prev) {
    uint32_t next = prev + 1u;
    return (next == 0u) ? 1u : next;
}

/*
 * Contract: kira_l3_mdl_table_is_valid
 *   requires:   true (tbl may be NULL or malformed).
 *   ensures:    returns true iff tbl carries KIRA_L3_MDL_TABLE_MAGIC,
 *               slot_count == KIRA_L3_MDL_SLOT_COUNT, non-zero 16-bit table_gen,
 *               and a valid 2 MiB backing buffer in tbl->slots_buf.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
static inline bool kira_l3_mdl_table_is_valid(const kira_l3_mdl_table_t *tbl) {
    if (tbl == NULL || tbl->magic != KIRA_L3_MDL_TABLE_MAGIC ||
        tbl->slot_count != KIRA_L3_MDL_SLOT_COUNT) {
        return false;
    }
    uint32_t tgen = atomic_load_explicit(&tbl->table_gen, memory_order_acquire);
    if (tgen == 0u || tgen > (uint32_t)KIRA_L3_MDL_LOW_MASK) {
        return false;
    }
    return kira_huge_truss_buf_valid(&tbl->slots_buf, KIRA_L3_MDL_TABLE_BYTES);
}

/*
 * Contract: kira_l3_mdl_table_init
 *   requires:   tbl points to writable caller-owned kira_l3_mdl_table_t storage, or NULL.
 *   ensures:    allocates 65,536 * 32 B (2 MiB) zero-initialized MDL slot backing via
 *               kira_huge_alloc, validates backing range/alignment, assigns a non-zero
 *               16-bit table_gen (incremented across re-init), and sets pinned_count = 0.
 *               Returns KIRA_UNP_ERR_INVAL if tbl == NULL or allocation fails.
 *   terminates: always, in O(1) allocation time.
 *   effects:    mutates *tbl; allocates 2 MiB backing buffer via kira_huge_alloc.
 */
static int kira_l3_mdl_table_init(kira_l3_mdl_table_t *tbl) {
    if (tbl == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t next_tgen = 1u;
    if (tbl->magic == KIRA_L3_MDL_TABLE_MAGIC) {
        uint32_t prev = atomic_load_explicit(&tbl->table_gen, memory_order_relaxed);
        next_tgen = (prev + 1u) & (uint32_t)KIRA_L3_MDL_LOW_MASK;
        if (next_tgen == 0u) {
            next_tgen = 1u;
        }
        kira_huge_free(&tbl->slots_buf);
    }
    memset(tbl, 0, sizeof(*tbl));
    if (!kira_huge_alloc(KIRA_L3_MDL_TABLE_BYTES, true, &tbl->slots_buf)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&tbl->slots_buf, KIRA_L3_MDL_TABLE_BYTES)) {
        kira_huge_free(&tbl->slots_buf);
        return KIRA_UNP_ERR_INVAL;
    }
    tbl->magic = KIRA_L3_MDL_TABLE_MAGIC;
    tbl->slot_count = KIRA_L3_MDL_SLOT_COUNT;
    atomic_init(&tbl->table_gen, next_tgen);
    atomic_init(&tbl->removing, false);
    atomic_init(&tbl->pinned_count, 0u);
    atomic_init(&tbl->cursor, 0u);
    atomic_init(&tbl->pinned_bytes, 0ULL);
    atomic_init(&tbl->pin_total, 0ULL);
    atomic_init(&tbl->unlock_total, 0ULL);
    atomic_init(&tbl->exec_reject_total, 0ULL);
    atomic_init(&tbl->stale_reject_total, 0ULL);
    atomic_init(&tbl->double_unlock_total, 0ULL);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_mdl_table_destroy
 *   requires:   tbl may be NULL or initialized.
 *   ensures:    marks removing = true, releases 2 MiB backing buffer via kira_huge_free,
 *               and zeroes *tbl.
 *   terminates: always, in O(1) time.
 *   effects:    frees tbl->slots_buf and clears *tbl.
 */
static void kira_l3_mdl_table_destroy(kira_l3_mdl_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    if (tbl->magic == KIRA_L3_MDL_TABLE_MAGIC) {
        atomic_store_explicit(&tbl->removing, true, memory_order_release);
    }
    kira_huge_free(&tbl->slots_buf);
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_l3_mdl_probe_and_pin
 *   requires:   kira_l3_mdl_table_is_valid(tbl), kira_huge_truss_range_valid(buf, len),
 *               access_flags != 0 with only W^X read/write bits (no KIRA_L3_MDL_F_EXEC),
 *               out_token != NULL.
 *   ensures:    clears *out_token on entry; rejects NULL/invalid range, teardown, or any
 *               EXEC/unknown flag without pinning; otherwise claims one free slot via
 *               CAS with a bumped non-zero generation, stores (buf, len, owner_ctx),
 *               publishes ST_PINNED with release ordering, updates pinned counters, and
 *               writes a non-zero (slot_gen, slot_idx, table_gen) token to *out_token.
 *   terminates: always, scanning at most KIRA_L3_MDL_SLOT_COUNT (65,536) slots.
 *   effects:    mutates one MDL slot and atomic table counters; writes *out_token.
 */
static int kira_l3_mdl_probe_and_pin(kira_l3_mdl_table_t *tbl,
                                     const void *buf,
                                     size_t len,
                                     uint32_t access_flags,
                                     uint64_t owner_ctx,
                                     kira_l3_mdl_token_t *out_token) {
    if (out_token != NULL) {
        *out_token = 0ULL;
    }
    if (!kira_l3_mdl_table_is_valid(tbl) || out_token == NULL ||
        !kira_huge_truss_range_valid(buf, len)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&tbl->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }
    if ((access_flags & KIRA_L3_MDL_F_EXEC) != 0u) {
        atomic_fetch_add_explicit(&tbl->exec_reject_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_INVAL;
    }
    if (access_flags == 0u || (access_flags & ~KIRA_L3_MDL_F_RW_MASK) != 0u) {
        return KIRA_UNP_ERR_INVAL;
    }

    kira_l3_mdl_slot_t *slots = (kira_l3_mdl_slot_t *)tbl->slots_buf.ptr;
    uint32_t start = atomic_fetch_add_explicit(&tbl->cursor, 1u, memory_order_relaxed);
    uint32_t tgen = atomic_load_explicit(&tbl->table_gen, memory_order_acquire);

    for (uint32_t i = 0u; i < KIRA_L3_MDL_SLOT_COUNT; i++) {
        uint32_t idx = (start + i) & KIRA_L3_MDL_SLOT_MASK;
        kira_l3_mdl_slot_t *slot = &slots[idx];
        uint64_t cur = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
        uint32_t cur_st = (uint32_t)(cur & KIRA_L3_MDL_LOW_MASK);
        if (cur_st != KIRA_L3_MDL_ST_FREE) {
            continue;
        }
        uint32_t cur_gen = (uint32_t)(cur >> KIRA_L3_MDL_GEN_SHIFT);
        uint32_t next_gen = kira_l3_mdl_next_gen(cur_gen);
        uint64_t claim = kira_l3_mdl_pack_sg(next_gen, 0u, KIRA_L3_MDL_ST_PINNING);
        if (atomic_compare_exchange_strong_explicit(
                &slot->state_gen, &cur, claim,
                memory_order_acq_rel, memory_order_relaxed)) {
            if (atomic_load_explicit(&tbl->removing, memory_order_acquire)) {
                atomic_store_explicit(
                    &slot->state_gen,
                    kira_l3_mdl_pack_sg(next_gen, 0u, KIRA_L3_MDL_ST_FREE),
                    memory_order_release);
                return KIRA_UNP_ERR_REMOVING;
            }
            slot->buf_addr = (uint64_t)(uintptr_t)buf;
            slot->buf_len = (uint64_t)len;
            slot->owner_ctx = owner_ctx;
            atomic_store_explicit(
                &slot->state_gen,
                kira_l3_mdl_pack_sg(next_gen, access_flags, KIRA_L3_MDL_ST_PINNED),
                memory_order_release);
            kira_l3_atomic_inc_sat_u32(&tbl->pinned_count);
            uint64_t add_len = (uint64_t)len;
            uint64_t pb = atomic_load_explicit(&tbl->pinned_bytes, memory_order_relaxed);
            for (;;) {
                uint64_t next = (pb > UINT64_MAX - add_len) ? UINT64_MAX : (pb + add_len);
                if (atomic_compare_exchange_weak_explicit(
                        &tbl->pinned_bytes, &pb, next,
                        memory_order_relaxed, memory_order_relaxed)) {
                    break;
                }
            }
            atomic_fetch_add_explicit(&tbl->pin_total, 1ULL, memory_order_relaxed);
            *out_token = kira_l3_mdl_pack_token(next_gen, idx, tgen);
            return KIRA_UNP_OK;
        }
    }
    return KIRA_UNP_ERR_FULL;
}

/*
 * Contract: kira_l3_mdl_unlock
 *   requires:   kira_l3_mdl_table_is_valid(tbl), token != 0ULL.
 *   ensures:    validates table_gen and slot generation; rejects stale generations with
 *               KIRA_UNP_ERR_STALE and already-unlocked or double-unlock attempts with
 *               KIRA_UNP_ERR_DONE; transitions ST_PINNED -> ST_PINNING via exactly-once
 *               CAS, clears slot payload fields, publishes ST_FREE with release ordering,
 *               and decrements pinned_count/pinned_bytes.
 *   terminates: always, in O(1) time.
 *   effects:    mutates the target MDL slot and atomic table counters.
 */
static int kira_l3_mdl_unlock(kira_l3_mdl_table_t *tbl, kira_l3_mdl_token_t token) {
    if (!kira_l3_mdl_table_is_valid(tbl) || token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    uint32_t tok_tgen = (uint32_t)(token & KIRA_L3_MDL_LOW_MASK);
    uint32_t tok_idx = (uint32_t)((token >> KIRA_L3_MDL_SLOT_SHIFT) & KIRA_L3_MDL_LOW_MASK);
    uint32_t tok_gen = (uint32_t)(token >> KIRA_L3_MDL_GEN_SHIFT);
    if (tok_gen == 0u ||
        tok_tgen != atomic_load_explicit(&tbl->table_gen, memory_order_acquire)) {
        atomic_fetch_add_explicit(&tbl->stale_reject_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_STALE;
    }

    kira_l3_mdl_slot_t *slots = (kira_l3_mdl_slot_t *)tbl->slots_buf.ptr;
    kira_l3_mdl_slot_t *slot = &slots[tok_idx];
    uint64_t cur = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_gen = (uint32_t)(cur >> KIRA_L3_MDL_GEN_SHIFT);
    uint32_t cur_st = (uint32_t)(cur & KIRA_L3_MDL_LOW_MASK);
    if (cur_gen != tok_gen) {
        atomic_fetch_add_explicit(&tbl->stale_reject_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_STALE;
    }
    if (cur_st != KIRA_L3_MDL_ST_PINNED) {
        atomic_fetch_add_explicit(&tbl->double_unlock_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_DONE;
    }

    uint64_t unlocking = kira_l3_mdl_pack_sg(tok_gen, 0u, KIRA_L3_MDL_ST_PINNING);
    if (!atomic_compare_exchange_strong_explicit(
            &slot->state_gen, &cur, unlocking,
            memory_order_acq_rel, memory_order_acquire)) {
        uint32_t after_gen = (uint32_t)(cur >> KIRA_L3_MDL_GEN_SHIFT);
        if (after_gen != tok_gen) {
            atomic_fetch_add_explicit(&tbl->stale_reject_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_ERR_STALE;
        }
        atomic_fetch_add_explicit(&tbl->double_unlock_total, 1ULL, memory_order_relaxed);
        return KIRA_UNP_ERR_DONE;
    }

    uint64_t len = slot->buf_len;
    slot->buf_addr = 0ULL;
    slot->buf_len = 0ULL;
    slot->owner_ctx = 0ULL;
    atomic_store_explicit(
        &slot->state_gen,
        kira_l3_mdl_pack_sg(tok_gen, 0u, KIRA_L3_MDL_ST_FREE),
        memory_order_release);

    kira_l3_atomic_dec_sat_u32(&tbl->pinned_count);
    uint64_t pb = atomic_load_explicit(&tbl->pinned_bytes, memory_order_relaxed);
    for (;;) {
        uint64_t next = (len >= pb) ? 0ULL : (pb - len);
        if (atomic_compare_exchange_weak_explicit(
                &tbl->pinned_bytes, &pb, next,
                memory_order_release, memory_order_relaxed)) {
            break;
        }
    }
    atomic_fetch_add_explicit(&tbl->unlock_total, 1ULL, memory_order_relaxed);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_mdl_token_is_pinned
 *   requires:   tbl may be NULL; token is any uint64_t; min_bytes in [0, UINT64_MAX].
 *   ensures:    returns true iff tbl is valid and not removing, token matches active
 *               (table_gen, slot_idx, slot_gen), slot is ST_PINNED with W^X RW-only
 *               flags (no EXEC), buf_addr != 0, and buf_len >= min_bytes.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only atomic inspection).
 */
static bool kira_l3_mdl_token_is_pinned(const kira_l3_mdl_table_t *tbl,
                                        kira_l3_mdl_token_t token,
                                        uint64_t min_bytes) {
    if (!kira_l3_mdl_table_is_valid(tbl) || token == 0ULL) {
        return false;
    }
    if (atomic_load_explicit(&tbl->removing, memory_order_acquire)) {
        return false;
    }
    uint32_t tok_tgen = (uint32_t)(token & KIRA_L3_MDL_LOW_MASK);
    uint32_t tok_idx = (uint32_t)((token >> KIRA_L3_MDL_SLOT_SHIFT) & KIRA_L3_MDL_LOW_MASK);
    uint32_t tok_gen = (uint32_t)(token >> KIRA_L3_MDL_GEN_SHIFT);
    if (tok_gen == 0u ||
        tok_tgen != atomic_load_explicit(&tbl->table_gen, memory_order_acquire)) {
        return false;
    }

    const kira_l3_mdl_slot_t *slots = (const kira_l3_mdl_slot_t *)tbl->slots_buf.ptr;
    const kira_l3_mdl_slot_t *slot = &slots[tok_idx];
    uint64_t cur = atomic_load_explicit(&slot->state_gen, memory_order_acquire);
    uint32_t cur_gen = (uint32_t)(cur >> KIRA_L3_MDL_GEN_SHIFT);
    uint32_t cur_flags = (uint32_t)((cur >> KIRA_L3_MDL_FLAGS_SHIFT) & KIRA_L3_MDL_LOW_MASK);
    uint32_t cur_st = (uint32_t)(cur & KIRA_L3_MDL_LOW_MASK);
    if (cur_gen != tok_gen || cur_st != KIRA_L3_MDL_ST_PINNED) {
        return false;
    }
    if ((cur_flags & KIRA_L3_MDL_F_EXEC) != 0u ||
        (cur_flags & KIRA_L3_MDL_F_RW_MASK) == 0u) {
        return false;
    }
    if (slot->buf_addr == 0ULL || slot->buf_len < min_bytes) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_l3_mdl_pressure_guard_i8
 *   requires:   tbl may be NULL or uninitialized (fails closed to 127).
 *   ensures:    returns 0-float INT8 Q7 pressure in [0..126] proportional to
 *               pinned_count / 65536, or 127 fail-closed when tbl is invalid,
 *               removing, saturated (pinned_count >= slot_count), or corrupted.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
static int8_t kira_l3_mdl_pressure_guard_i8(const kira_l3_mdl_table_t *tbl) {
    if (!kira_l3_mdl_table_is_valid(tbl)) {
        return (int8_t)127;
    }
    if (atomic_load_explicit(&tbl->removing, memory_order_acquire)) {
        return (int8_t)127;
    }
    uint32_t pinned = atomic_load_explicit(&tbl->pinned_count, memory_order_acquire);
    if (pinned >= KIRA_L3_MDL_SLOT_COUNT) {
        return (int8_t)127;
    }
    uint64_t q7 = ((uint64_t)pinned * 127ULL) / (uint64_t)KIRA_L3_MDL_SLOT_COUNT;
    if (q7 > 126ULL) {
        q7 = 126ULL;
    }
    return (int8_t)q7;
}

/*
 * Contract: kira_l3_ioport_v2_complete_and_post_mdl
 *   requires:   kira_l3_ioport_v2_is_valid(port), kira_l3_csq_arena_is_valid(arena),
 *               token != 0ULL; if mdl_token != 0ULL, mdl_tbl must be valid.
 *   ensures:    never trusts caller-supplied bare bool zero_copy; permits NPFS byte
 *               quota bypass iff mdl_token != 0ULL AND verifies as an actively pinned
 *               W^X RW-only (slot, generation) entry covering result bytes. Invalid or
 *               stale non-zero mdl_token fails closed with KIRA_UNP_ERR_STALE (or
 *               KIRA_UNP_ERR_INVAL if mdl_tbl == NULL) without mutating quota or arena.
 *               Zero mdl_token enforces normal quota charging.
 *   terminates: always (bounded by enqueue_raw CAS spin limit).
 *   effects:    mutates arena slot/inflight, port quota, and port CQE ring.
 */
static int kira_l3_ioport_v2_complete_and_post_mdl(kira_l3_ioport_v2_t *port,
                                                   kira_l3_csq_arena_t *arena,
                                                   kira_l3_mdl_table_t *mdl_tbl,
                                                   kira_l3_cancel_token_t token,
                                                   kira_l3_mdl_token_t mdl_token,
                                                   int32_t result,
                                                   bool is_cancel,
                                                   uint64_t sem_point) {
    if (!kira_l3_ioport_v2_is_valid(port) ||
        !kira_l3_csq_arena_is_valid(arena) ||
        token == 0ULL) {
        return KIRA_UNP_ERR_INVAL;
    }

    bool verified_zc = false;
    if (mdl_token != 0ULL) {
        if (!kira_l3_mdl_table_is_valid(mdl_tbl)) {
            return KIRA_UNP_ERR_INVAL;
        }
        uint64_t req_bytes = (!is_cancel && result > 0) ? (uint64_t)result : 0ULL;
        if (!kira_l3_mdl_token_is_pinned(mdl_tbl, mdl_token, req_bytes)) {
            atomic_fetch_add_explicit(&mdl_tbl->stale_reject_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_ERR_STALE;
        }
        verified_zc = true;
    }

    return kira_l3_ioport_v2_complete_and_post(
        port, arena, token, result, is_cancel, verified_zc, sem_point);
}

/*
 * Contract: kira_l3_ioport_v2_drain_batch
 *   requires:   kira_l3_ioport_v2_is_valid(port), out_cqes != NULL (max_cqes
 *               writable entries), max_cqes > 0, out_count != NULL.
 *   ensures:    drains up to max_cqes contiguous ready CQEs in strict FIFO
 *               Vyukov sequence order, releases non-zero-copy byte quota,
 *               republishes slot->seq = pos + cqe_cap, updates head and
 *               drained_total, and writes count to *out_count.
 *   terminates: always (at most max_cqes iterations).
 *   effects:    mutates out_cqes, *out_count, slot->seq, head, drained_total,
 *               and quota_used_bytes.
 */
static int kira_l3_ioport_v2_drain_batch(kira_l3_ioport_v2_t *port,
                                         kira_l3_cqe_v2_t *out_cqes,
                                         uint32_t max_cqes,
                                         uint32_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0u;
    }
    if (!kira_l3_ioport_v2_is_valid(port) ||
        out_cqes == NULL ||
        out_count == NULL ||
        max_cqes == 0u) {
        return KIRA_UNP_ERR_INVAL;
    }

    kira_l3_cqe_v2_t *cqes = (kira_l3_cqe_v2_t *)port->cqe_buf.ptr;
    uint64_t pos = atomic_load_explicit(&port->head, memory_order_relaxed);
    uint32_t count = 0u;

    while (count < max_cqes) {
        kira_l3_cqe_v2_t *slot = &cqes[(uint32_t)(pos & (uint64_t)port->cqe_mask)];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int64_t diff = (int64_t)(seq - (pos + 1ULL));
        if (diff != 0) {
            break;
        }
        atomic_init(&out_cqes[count].seq, seq);
        out_cqes[count].token = slot->token;
        out_cqes[count].user_ctx = slot->user_ctx;
        out_cqes[count].sem_point = slot->sem_point;
        out_cqes[count].result = slot->result;
        out_cqes[count].flags = slot->flags;
        if ((slot->flags & KIRA_L3_CQE_F_ZERO_COPY) == 0u && slot->result > 0) {
            kira_l3_ioport_v2_quota_release(port, (uint64_t)slot->result, false);
        }
        atomic_store_explicit(&slot->seq, pos + (uint64_t)port->cqe_cap,
                              memory_order_release);
        pos++;
        count++;
    }

    if (count > 0u) {
        atomic_store_explicit(&port->head, pos, memory_order_release);
        atomic_fetch_add_explicit(&port->drained_total, (uint64_t)count,
                                  memory_order_relaxed);
    }
    *out_count = count;
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_ioport_v2_pressure_i8
 *   requires:   true (port may be NULL or uninitialized; fails closed to 127).
 *   ensures:    returns overflow-free 0-float INT8 Q7 pressure in [0, 127] as
 *               max(ring_q7, quota_q7), or 127 fail-closed on invalid port,
 *               active teardown, or corrupted head/tail indices.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
static int8_t kira_l3_ioport_v2_pressure_i8(const kira_l3_ioport_v2_t *port) {
    if (!kira_l3_ioport_v2_is_valid(port)) {
        return (int8_t)127;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire)) {
        return (int8_t)127;
    }
    uint64_t head = atomic_load_explicit(&port->head, memory_order_acquire);
    uint64_t tail = atomic_load_explicit(&port->tail, memory_order_acquire);
    uint64_t used = tail - head;
    if (used > (uint64_t)port->cqe_cap) {
        return (int8_t)127;
    }
    uint64_t q7 = (used * 127ULL) / (uint64_t)port->cqe_cap;
    if (port->pipe_quota_bytes > 0ULL) {
        uint64_t qused = atomic_load_explicit(&port->quota_used_bytes,
                                              memory_order_acquire);
        uint64_t qq7;
        if (qused >= port->pipe_quota_bytes) {
            qq7 = 127ULL;
        } else if (qused > (UINT64_MAX / 127ULL)) {
            qq7 = ((qused >> 7u) * 127ULL) / (port->pipe_quota_bytes >> 7u);
        } else {
            qq7 = (qused * 127ULL) / port->pipe_quota_bytes;
        }
        if (qq7 > q7) {
            q7 = qq7;
        }
    }
    return (q7 > 127ULL) ? (int8_t)127 : (int8_t)q7;
}

/*
 * Contract: kira_l3_ioport_v2_destroy
 *   requires:   port may be NULL or initialized; arena may be NULL or valid.
 *   ensures:    sets removing=true, cancels all active requests in arena if
 *               valid, releases HugePage cqe_buf via kira_huge_free, and zeroes *port.
 *   terminates: always (bounded by KIRA_L3_CSQ_ARENA_SLOTS if arena != NULL).
 *   effects:    cancels active arena requests, frees HugePage memory, zeroes *port.
 */
static void kira_l3_ioport_v2_destroy(kira_l3_ioport_v2_t *port,
                                      kira_l3_csq_arena_t *arena) {
    if (port == NULL) {
        return;
    }
    if (port->magic == KIRA_L3_IOPORT_V2_MAGIC) {
        atomic_store_explicit(&port->removing, true, memory_order_release);
    }
    if (arena != NULL && kira_l3_csq_arena_is_valid(arena)) {
        (void)kira_l3_csq_arena_cancel_all(arena);
    }
    kira_huge_free(&port->cqe_buf);
    memset(port, 0, sizeof(*port));
}

/* ============================================================================
 * ABA-Safe Treiber LIFO Idle-Worker Stack & 0-Float INT8 Wake Guard
 * ============================================================================ */

#define KIRA_L3_WORKER_STACK_MAGIC    0x4B4C3357u  /* "KL3W" */
#define KIRA_L3_WORKER_IDX_NONE       0xFFFFFFFFu
#define KIRA_L3_WORKER_TAG_SHIFT      32u
#define KIRA_L3_WORKER_IDX_MASK       0xFFFFFFFFULL
#define KIRA_L3_WORKER_STATE_FREE     0u
#define KIRA_L3_WORKER_STATE_PARKED   1u
#define KIRA_L3_WORKER_STATE_WOKEN    2u
#define KIRA_L3_WORKER_MAX_CAS_SPINS  1024u

typedef struct kira_l3_worker_node {
    _Atomic uint64_t next_tag;     /* [63:32]=ABA tag, [31:0]=next node idx */
    uint64_t         wake_seq;     /* monotonic wake sequence assigned on pop */
    uint32_t         worker_tid;   /* logical/OS worker identifier */
    uint32_t         min_complete; /* minimum pending CQEs required to wake */
    uint32_t         state;        /* KIRA_L3_WORKER_STATE_* */
    uint32_t         flags;        /* reserved flags (must be 0) */
} kira_l3_worker_node_t;

_Static_assert(sizeof(kira_l3_worker_node_t) == 32u,
               "kira_l3_worker_node_t must be 32 bytes");

typedef struct kira_l3_worker_stack {
    uint32_t              magic;
    uint32_t              capacity;
    _Atomic bool          removing;
    uint32_t              reserved;
    kira_huge_buf_t       nodes_buf;
    _Alignas(64) _Atomic uint64_t head_tag;
    _Atomic uint64_t      next_wake_seq;
    _Atomic uint32_t      parked_count;
    _Atomic uint64_t      push_total;
    _Atomic uint64_t      pop_total;
    _Atomic uint64_t      cas_retries_total;
} kira_l3_worker_stack_t;

_Static_assert(sizeof(kira_l3_worker_stack_t) < 512u,
               "kira_l3_worker_stack_t descriptor must stay < 512 B");
_Static_assert(sizeof(kira_l3_worker_stack_t) < 65536u,
               "kira_l3_worker_stack_t must stay below 64 KiB stack frame limit");

/*
 * Contract: kira_l3_worker_pack_tag
 *   requires:   true (any uint32_t tag and node index).
 *   ensures:    packs [63:32]=tag | [31:0]=idx for ABA-safe Treiber CAS.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure function).
 */
static uint64_t kira_l3_worker_pack_tag(uint32_t tag, uint32_t idx) {
    return ((uint64_t)tag << KIRA_L3_WORKER_TAG_SHIFT) | (uint64_t)idx;
}

/*
 * Contract: kira_l3_worker_stack_is_valid
 *   requires:   true (stk may be NULL or malformed).
 *   ensures:    returns true iff stk carries KIRA_L3_WORKER_STACK_MAGIC,
 *               0 < capacity < KIRA_L3_WORKER_IDX_NONE, overflow-free byte span,
 *               and valid nodes_buf backing for capacity * 32 bytes.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
static bool kira_l3_worker_stack_is_valid(const kira_l3_worker_stack_t *stk) {
    if (stk == NULL || stk->magic != KIRA_L3_WORKER_STACK_MAGIC) {
        return false;
    }
    if (stk->capacity == 0u || stk->capacity >= KIRA_L3_WORKER_IDX_NONE) {
        return false;
    }
    size_t req_bytes = (size_t)stk->capacity * sizeof(kira_l3_worker_node_t);
    if ((req_bytes / sizeof(kira_l3_worker_node_t)) != (size_t)stk->capacity) {
        return false;
    }
    return kira_huge_truss_buf_valid(&stk->nodes_buf, req_bytes) &&
           kira_huge_truss_range_valid(stk->nodes_buf.ptr, req_bytes);
}

/*
 * Contract: kira_l3_worker_stack_init
 *   requires:   stk != NULL; 0 < capacity < KIRA_L3_WORKER_IDX_NONE.
 *               No 4 MiB cap is imposed.
 *   ensures:    allocates 2 MiB HugePage-tier backing for capacity 32-byte
 *               worker nodes via kira_huge_alloc_tier, initializes head_tag
 *               to empty (idx = KIRA_L3_WORKER_IDX_NONE), and returns KIRA_UNP_OK
 *               or KIRA_UNP_ERR_INVAL on invalid args or allocation failure.
 *   terminates: always, in O(capacity) node initialization.
 *   effects:    mutates *stk and allocates HugePage-backed memory.
 */
static int kira_l3_worker_stack_init(kira_l3_worker_stack_t *stk,
                                     uint32_t capacity) {
    if (stk == NULL || capacity == 0u || capacity >= KIRA_L3_WORKER_IDX_NONE) {
        return KIRA_UNP_ERR_INVAL;
    }
    size_t bytes = (size_t)capacity * sizeof(kira_l3_worker_node_t);
    if ((bytes / sizeof(kira_l3_worker_node_t)) != (size_t)capacity) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (stk->magic == KIRA_L3_WORKER_STACK_MAGIC) {
        kira_huge_free(&stk->nodes_buf);
    }
    memset(stk, 0, sizeof(*stk));
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, true, &stk->nodes_buf)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (!kira_huge_truss_buf_valid(&stk->nodes_buf, bytes)) {
        kira_huge_free(&stk->nodes_buf);
        return KIRA_UNP_ERR_INVAL;
    }
    kira_l3_worker_node_t *nodes = (kira_l3_worker_node_t *)stk->nodes_buf.ptr;
    for (uint32_t i = 0u; i < capacity; i++) {
        atomic_init(&nodes[i].next_tag,
                    kira_l3_worker_pack_tag(0u, KIRA_L3_WORKER_IDX_NONE));
        nodes[i].wake_seq = 0ULL;
        nodes[i].worker_tid = 0u;
        nodes[i].min_complete = 1u;
        nodes[i].state = KIRA_L3_WORKER_STATE_FREE;
        nodes[i].flags = 0u;
    }
    stk->magic = KIRA_L3_WORKER_STACK_MAGIC;
    stk->capacity = capacity;
    atomic_init(&stk->removing, false);
    atomic_init(&stk->head_tag,
                kira_l3_worker_pack_tag(0u, KIRA_L3_WORKER_IDX_NONE));
    atomic_init(&stk->next_wake_seq, 1ULL);
    atomic_init(&stk->parked_count, 0u);
    atomic_init(&stk->push_total, 0ULL);
    atomic_init(&stk->pop_total, 0ULL);
    atomic_init(&stk->cas_retries_total, 0ULL);
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_l3_worker_stack_destroy
 *   requires:   true (stk may be NULL or initialized).
 *   ensures:    sets removing=true, releases HugePage nodes_buf via
 *               kira_huge_free, and zeroes *stk.
 *   terminates: always (constant-time).
 *   effects:    frees HugePage memory and zeroes *stk.
 */
static void kira_l3_worker_stack_destroy(kira_l3_worker_stack_t *stk) {
    if (stk == NULL) {
        return;
    }
    if (stk->magic == KIRA_L3_WORKER_STACK_MAGIC) {
        atomic_store_explicit(&stk->removing, true, memory_order_release);
    }
    kira_huge_free(&stk->nodes_buf);
    memset(stk, 0, sizeof(*stk));
}

/*
 * Contract: kira_l3_worker_stack_push
 *   requires:   kira_l3_worker_stack_is_valid(stk), node_idx < stk->capacity.
 *   ensures:    rejects NULL/invalid stack, active removing, out-of-bounds
 *               node_idx, or already-parked node; otherwise publishes node as
 *               new LIFO head via ABA-safe tagged CAS bounded by
 *               KIRA_L3_WORKER_MAX_CAS_SPINS retries.
 *   terminates: always (bounded by KIRA_L3_WORKER_MAX_CAS_SPINS + 1 spins).
 *   effects:    mutates nodes[node_idx], stk->head_tag, parked_count, push_total.
 */
static int kira_l3_worker_stack_push(kira_l3_worker_stack_t *stk,
                                     uint32_t node_idx,
                                     uint32_t worker_tid,
                                     uint32_t min_complete) {
    if (!kira_l3_worker_stack_is_valid(stk) || node_idx >= stk->capacity) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&stk->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }
    kira_l3_worker_node_t *nodes = (kira_l3_worker_node_t *)stk->nodes_buf.ptr;
    kira_l3_worker_node_t *node = &nodes[node_idx];
    if (node->state == KIRA_L3_WORKER_STATE_PARKED) {
        return KIRA_UNP_ERR_INVAL;
    }

    node->worker_tid = worker_tid;
    node->min_complete = (min_complete == 0u) ? 1u : min_complete;
    node->wake_seq = 0ULL;
    node->state = KIRA_L3_WORKER_STATE_PARKED;
    node->flags = 0u;

    uint64_t head = atomic_load_explicit(&stk->head_tag, memory_order_acquire);
    uint32_t spins = 0u;
    for (;;) {
        uint32_t old_tag = (uint32_t)(head >> KIRA_L3_WORKER_TAG_SHIFT);
        uint32_t old_idx = (uint32_t)(head & KIRA_L3_WORKER_IDX_MASK);
        if (old_idx != KIRA_L3_WORKER_IDX_NONE && old_idx >= stk->capacity) {
            node->state = KIRA_L3_WORKER_STATE_FREE;
            return KIRA_UNP_ERR_INVAL;
        }
        atomic_store_explicit(&node->next_tag,
                              kira_l3_worker_pack_tag(old_tag, old_idx),
                              memory_order_release);
        uint64_t next_head = kira_l3_worker_pack_tag(old_tag + 1u, node_idx);
        if (atomic_compare_exchange_weak_explicit(
                &stk->head_tag, &head, next_head,
                memory_order_acq_rel, memory_order_acquire)) {
            atomic_fetch_add_explicit(&stk->parked_count, 1u,
                                      memory_order_relaxed);
            atomic_fetch_add_explicit(&stk->push_total, 1ULL,
                                      memory_order_relaxed);
            return KIRA_UNP_OK;
        }
        atomic_fetch_add_explicit(&stk->cas_retries_total, 1ULL,
                                  memory_order_relaxed);
        if (++spins > KIRA_L3_WORKER_MAX_CAS_SPINS) {
            node->state = KIRA_L3_WORKER_STATE_FREE;
            return KIRA_UNP_ERR_RACE;
        }
    }
}

/*
 * Contract: kira_l3_worker_stack_pop
 *   requires:   kira_l3_worker_stack_is_valid(stk); output pointers may be NULL.
 *   ensures:    pops at most one parked worker from the LIFO head via ABA-safe
 *               tagged CAS iff pending_cqes >= node->min_complete; assigns a
 *               monotonic wake_seq, decrements parked_count, and writes optional
 *               out_* fields. Returns KIRA_UNP_ERR_DONE if empty or below
 *               min_complete threshold, ERR_REMOVING on teardown, ERR_INVAL on
 *               corruption, or ERR_RACE on CAS spin exhaustion.
 *   terminates: always (bounded by KIRA_L3_WORKER_MAX_CAS_SPINS + 1 spins).
 *   effects:    mutates stk->head_tag, popped node state/wake_seq, counters.
 */
static int kira_l3_worker_stack_pop(kira_l3_worker_stack_t *stk,
                                    uint32_t pending_cqes,
                                    uint32_t *out_node_idx,
                                    uint32_t *out_worker_tid,
                                    uint64_t *out_wake_seq) {
    if (!kira_l3_worker_stack_is_valid(stk)) {
        return KIRA_UNP_ERR_INVAL;
    }
    if (atomic_load_explicit(&stk->removing, memory_order_acquire)) {
        return KIRA_UNP_ERR_REMOVING;
    }

    kira_l3_worker_node_t *nodes = (kira_l3_worker_node_t *)stk->nodes_buf.ptr;
    uint64_t head = atomic_load_explicit(&stk->head_tag, memory_order_acquire);
    uint32_t spins = 0u;
    for (;;) {
        uint32_t cur_tag = (uint32_t)(head >> KIRA_L3_WORKER_TAG_SHIFT);
        uint32_t cur_idx = (uint32_t)(head & KIRA_L3_WORKER_IDX_MASK);
        if (cur_idx == KIRA_L3_WORKER_IDX_NONE) {
            return KIRA_UNP_ERR_DONE;
        }
        if (cur_idx >= stk->capacity) {
            return KIRA_UNP_ERR_INVAL;
        }
        kira_l3_worker_node_t *node = &nodes[cur_idx];
        if (pending_cqes < node->min_complete) {
            return KIRA_UNP_ERR_DONE;
        }
        uint64_t nt = atomic_load_explicit(&node->next_tag, memory_order_acquire);
        uint32_t next_idx = (uint32_t)(nt & KIRA_L3_WORKER_IDX_MASK);
        if (next_idx != KIRA_L3_WORKER_IDX_NONE && next_idx >= stk->capacity) {
            return KIRA_UNP_ERR_INVAL;
        }
        uint64_t next_head = kira_l3_worker_pack_tag(cur_tag + 1u, next_idx);
        if (atomic_compare_exchange_weak_explicit(
                &stk->head_tag, &head, next_head,
                memory_order_acq_rel, memory_order_acquire)) {
            uint64_t wseq = atomic_fetch_add_explicit(&stk->next_wake_seq, 1ULL,
                                                      memory_order_relaxed);
            node->wake_seq = wseq;
            node->state = KIRA_L3_WORKER_STATE_WOKEN;
            kira_l3_atomic_dec_sat_u32(&stk->parked_count);
            atomic_fetch_add_explicit(&stk->pop_total, 1ULL,
                                      memory_order_relaxed);
            if (out_node_idx != NULL) {
                *out_node_idx = cur_idx;
            }
            if (out_worker_tid != NULL) {
                *out_worker_tid = node->worker_tid;
            }
            if (out_wake_seq != NULL) {
                *out_wake_seq = wseq;
            }
            return KIRA_UNP_OK;
        }
        atomic_fetch_add_explicit(&stk->cas_retries_total, 1ULL,
                                  memory_order_relaxed);
        if (++spins > KIRA_L3_WORKER_MAX_CAS_SPINS) {
            return KIRA_UNP_ERR_RACE;
        }
    }
}

/*
 * Contract: kira_l3_ioport_wake_guard_i8
 *   requires:   true (port and stk may be NULL or uninitialized; fails closed to 127).
 *   ensures:    returns overflow-free 0-float INT8 Q7 wake urgency score in [0..126]
 *               for healthy port/stack state, or 127 fail-closed when port is invalid
 *               or removing, port pressure is 127, stk is invalid or removing, or
 *               stk->parked_count > stk->capacity.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only atomic inspection).
 */
static int8_t kira_l3_ioport_wake_guard_i8(const kira_l3_ioport_v2_t *port,
                                           const kira_l3_worker_stack_t *stk,
                                           uint32_t pending_cqes) {
    if (!kira_l3_ioport_v2_is_valid(port) || !kira_l3_worker_stack_is_valid(stk)) {
        return (int8_t)127;
    }
    if (atomic_load_explicit(&port->removing, memory_order_acquire) ||
        atomic_load_explicit(&stk->removing, memory_order_acquire)) {
        return (int8_t)127;
    }
    int8_t pressure = kira_l3_ioport_v2_pressure_i8(port);
    if (pressure < 0 || pressure >= 127) {
        return (int8_t)127;
    }
    uint32_t parked = atomic_load_explicit(&stk->parked_count, memory_order_acquire);
    if (parked > stk->capacity) {
        return (int8_t)127;
    }

    int32_t score = (int32_t)pressure;
    if (pending_cqes > 0u && parked > 0u) {
        int32_t demand = (pending_cqes >= 16u) ? 24 : (int32_t)((pending_cqes * 24u) / 16u);
        score += demand;
    }
    if (parked == 0u && pending_cqes > 0u) {
        score += 16;
    }
    if (score < 0) {
        score = 0;
    } else if (score > 126) {
        score = 126;
    }
    return (int8_t)score;
}

int kira_l3_proof_emit_public(uint64_t posted_total,
                              uint64_t drained_total,
                              uint64_t dropped_total,
                              uint64_t quota_used_bytes,
                              uint32_t active_workers,
                              int8_t   pressure_i8,
                              bool     sealed,
                              uint64_t prev_chain_digest,
                              uint8_t  out_rec_48b[48],
                              uint64_t *out_chain_digest);

/*
 * Contract: kira_l3_proof_emit_public
 *   requires:   out_rec_48b != NULL (48 writable bytes); out_chain_digest may be NULL.
 *   ensures:    emits a deterministic 48-byte kira_l3_proof_rec_t completion proof
 *               record with FNV-1a state and chain digests into out_rec_48b,
 *               writes proof_chain_digest to *out_chain_digest when non-NULL,
 *               and returns KIRA_UNP_OK; returns KIRA_UNP_ERR_INVAL if NULL.
 *   terminates: always (O(1)).
 *   effects:    mutates out_rec_48b and optionally *out_chain_digest only.
 */
int kira_l3_proof_emit_public(uint64_t posted_total,
                              uint64_t drained_total,
                              uint64_t dropped_total,
                              uint64_t quota_used_bytes,
                              uint32_t active_workers,
                              int8_t   pressure_i8,
                              bool     sealed,
                              uint64_t prev_chain_digest,
                              uint8_t  out_rec_48b[48],
                              uint64_t *out_chain_digest) {
    if (out_rec_48b == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    kira_l3_proof_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = KIRA_L3_PROOF_MAGIC;
    rec.version = KIRA_L3_PROOF_VERSION;
    rec.lane_id = KIRA_L3_LANE_UNP;
    rec.op_count = (posted_total > (uint64_t)UINT32_MAX)
                       ? UINT32_MAX
                       : (uint32_t)posted_total;
    rec.policy_flags = (active_workers & 0xFFFFu) |
                       ((dropped_total > 0ULL) ? (1u << 16) : 0u);
    rec.last_status = (dropped_total > 0ULL) ? KIRA_UNP_ERR_FULL : KIRA_UNP_OK;
    rec.anomaly_score_i8 = (pressure_i8 < 0) ? 0 : pressure_i8;
    rec.sealed = sealed ? 1u : 0u;
    rec.wx_enforced = 1u;
    rec.hugepage_active = 1u;

    uint64_t sdig = 0xcbf29ce484222325ULL;
    sdig = kira_unp_fnv1a64_bytes(sdig, &posted_total, sizeof(posted_total));
    sdig = kira_unp_fnv1a64_bytes(sdig, &drained_total, sizeof(drained_total));
    sdig = kira_unp_fnv1a64_bytes(sdig, &dropped_total, sizeof(dropped_total));
    sdig = kira_unp_fnv1a64_bytes(sdig, &quota_used_bytes, sizeof(quota_used_bytes));
    sdig = kira_unp_fnv1a64_bytes(sdig, &active_workers, sizeof(active_workers));
    rec.state_digest = sdig;
    rec.prev_chain_digest = prev_chain_digest;
    rec.proof_chain_digest = kira_unp_fnv1a64_bytes(
        0ULL, &rec, offsetof(kira_l3_proof_rec_t, proof_chain_digest));

    memcpy(out_rec_48b, &rec, sizeof(rec));
    if (out_chain_digest != NULL) {
        *out_chain_digest = rec.proof_chain_digest;
    }
    return KIRA_UNP_OK;
}

/*
 * Contract: kira_unp_selftest
 *   requires:   true (self-contained; stack usage < 16 KiB, well below 64 KiB).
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

    /* 11. Layer-3 2 MiB HugePage SPSC ring, 2-segment wraparound, Q7 backpressure, SEND_ZC */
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
    memset(blk, 0, sizeof(blk));
    if (kira_l3_ring_read(&ring, blk, sizeof(blk)) != sizeof(blk)) {
        kira_l3_ring_destroy(&ring);
        return -33;
    }
    for (size_t i = 0u; i < sizeof(blk); i++) {
        if (blk[i] != 0xA5u) {
            kira_l3_ring_destroy(&ring);
            return -33;
        }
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
    if (kira_l3_ring_read(&ring, blk, sizeof(blk)) != 0u ||
        kira_l3_ring_pressure_q7(&ring) != 127 ||
        kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, 4096u) != 127) {
        kira_l3_ring_destroy(&ring);
        return -37;
    }

    /* 12. 0-float INT8 Q7 anomaly guard checks */
    atomic_store_explicit(&ring.tail, 0u, memory_order_relaxed);
    atomic_store_explicit(&ring.head, 0u, memory_order_relaxed);
    if (kira_l3_ring_anomaly_guard_i8(NULL, &ctx, 0u, 4096u) != 127 ||
        kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, KIRA_HUGEPAGE_SIZE + 1u) != 127 ||
        kira_l3_ring_anomaly_guard_i8(&ring, &ctx,
            KIRA_UNP_SQE_ASYNC | KIRA_UNP_SQE_BUFFER_SELECT, 4096u) != 127 ||
        kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, 4096u) >= KIRA_L3_Q7_ANOMALY_BLOCK) {
        kira_l3_ring_destroy(&ring);
        return -38;
    }
    /* Sub-4 KiB SEND_ZC anomaly increases score */
    if (kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, 512u) < 32) {
        kira_l3_ring_destroy(&ring);
        return -39;
    }

    /* 13. IoCsq-style generation-token cancel safety & ABA rejection */
    kira_l3_cancel_token_t tok1 = 0u;
    kira_l3_cancel_token_t tok2 = 0u;
    if (kira_l3_ring_csq_insert(&ring, 0x1111ULL, 4096u, 0u, &tok1) != KIRA_UNP_OK ||
        tok1 == 0u ||
        kira_l3_ring_csq_state(&ring, tok1) != KIRA_L3_REQ_QUEUED ||
        kira_l3_ring_csq_acquire(&ring, tok1) != KIRA_UNP_OK ||
        kira_l3_ring_csq_state(&ring, tok1) != KIRA_L3_REQ_DISPATCHED ||
        kira_l3_ring_csq_cancel(&ring, tok1) != KIRA_UNP_OK ||
        kira_l3_ring_csq_state(&ring, tok1) != KIRA_L3_REQ_CANCELED ||
        kira_l3_ring_csq_complete(&ring, tok1, 0) != KIRA_UNP_ERR_DONE ||
        kira_l3_ring_csq_cancel(&ring, tok1) != KIRA_UNP_ERR_DONE) {
        kira_l3_ring_destroy(&ring);
        return -40;
    }
    /* Reusing the slot increments generation; old tok1 must be rejected as STALE */
    if (kira_l3_ring_csq_insert(&ring, 0x2222ULL, 4096u, 0u, &tok2) != KIRA_UNP_OK ||
        tok2 == tok1 ||
        kira_l3_ring_csq_complete(&ring, tok1, 0) != KIRA_UNP_ERR_STALE ||
        kira_l3_ring_csq_cancel(&ring, tok1) != KIRA_UNP_ERR_STALE ||
        kira_l3_ring_csq_complete(&ring, tok2, 4096) != KIRA_UNP_OK ||
        kira_l3_ring_csq_state(&ring, tok2) != KIRA_L3_REQ_COMPLETED) {
        kira_l3_ring_destroy(&ring);
        return -41;
    }
    /* Teardown cancel_all blocks new inserts and cancels active requests */
    kira_l3_cancel_token_t tok3 = 0u;
    if (kira_l3_ring_csq_insert(&ring, 0x3333ULL, 4096u, 0u, &tok3) != KIRA_UNP_OK ||
        kira_l3_ring_csq_cancel_all(&ring) != 1u ||
        kira_l3_ring_csq_state(&ring, tok3) != KIRA_L3_REQ_CANCELED ||
        kira_l3_ring_pressure_q7(&ring) != 127 ||
        kira_l3_ring_backpressure_action(&ring) != KIRA_L3_BP_BACKPRESSURE ||
        kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, 4096u) != 127 ||
        kira_l3_ring_csq_insert(&ring, 0x4444ULL, 4096u, 0u, &tok3) != KIRA_UNP_ERR_REMOVING) {
        kira_l3_ring_destroy(&ring);
        return -42;
    }
    kira_l3_ring_destroy(&ring);

    /* Re-init at same address bumps ring_gen; old tok2 must remain invalid/stale */
    if (kira_l3_ring_init_huge(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_UNP_OK ||
        kira_l3_ring_csq_state(&ring, tok2) != KIRA_L3_REQ_EMPTY) {
        kira_l3_ring_destroy(&ring);
        return -43;
    }

    /* 14. zcrx refill ring (8 MiB > 4 MiB HugePage area, portable fallback) */
    kira_unp_zcrx_ring_t zcrx;
    if (kira_unp_zcrx_ring_init(&zcrx, &ctx, 64u, (size_t)8U * 1024U * 1024U) != KIRA_UNP_OK) {
        kira_l3_ring_destroy(&ring);
        return -44;
    }
    uint64_t rqe_off = 0ULL;
    uint32_t rqe_len = 0u;
    if (kira_unp_zcrx_refill_push(&zcrx, 0ULL, 4096u) != KIRA_UNP_OK ||
        kira_unp_zcrx_refill_push(&zcrx, (uint64_t)8U * 1024U * 1024U, 4096u) != KIRA_UNP_ERR_INVAL ||
        kira_unp_zcrx_refill_consume(&zcrx, &rqe_off, &rqe_len) != KIRA_UNP_OK ||
        rqe_off != 0ULL || rqe_len != 4096u ||
        kira_unp_zcrx_refill_consume(&zcrx, &rqe_off, &rqe_len) != KIRA_UNP_ERR_DONE) {
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -45;
    }

    /* 15. 65,536-slot HugePage CSQ arena (2 MiB, 0 >=64 KiB stack frames) */
    kira_l3_csq_arena_t arena;
    if (kira_l3_csq_arena_init(&arena) != KIRA_UNP_OK) {
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -46;
    }
    kira_l3_cancel_token_t atok1 = 0ULL;
    kira_l3_cancel_token_t atok2 = 0ULL;
    if (kira_l3_csq_arena_insert(&arena, 0xAAAAULL, 4096u, 0u, &atok1) != KIRA_UNP_OK ||
        kira_l3_csq_arena_state(&arena, atok1) != KIRA_L3_REQ_QUEUED ||
        kira_l3_csq_arena_acquire(&arena, atok1) != KIRA_UNP_OK ||
        kira_l3_csq_arena_state(&arena, atok1) != KIRA_L3_REQ_DISPATCHED ||
        kira_l3_csq_arena_complete(&arena, atok1, 4096) != KIRA_UNP_OK ||
        kira_l3_csq_arena_state(&arena, atok1) != KIRA_L3_REQ_COMPLETED ||
        kira_l3_csq_arena_insert(&arena, 0xBBBBULL, 4096u, 0u, &atok2) != KIRA_UNP_OK ||
        kira_l3_csq_arena_cancel(&arena, atok2) != KIRA_UNP_OK ||
        kira_l3_csq_arena_state(&arena, atok2) != KIRA_L3_REQ_CANCELED) {
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -47;
    }

    /* 16. Replayable kira_l3_proof_rec_t emission, verification, and tamper check */
    kira_l3_proof_rec_t prec;
    if (kira_l3_proof_rec_emit(&ctx, &ring, &zcrx, &arena, 0, 0ULL, &prec) != KIRA_UNP_OK ||
        !kira_l3_proof_rec_verify(&prec)) {
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -48;
    }
    prec.state_digest ^= 1ULL;
    if (kira_l3_proof_rec_verify(&prec) || kira_l3_proof_rec_verify(NULL)) {
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -49;
    }

    /* Negative anomaly_score_i8 must fail-closed even with valid digest */
    kira_l3_proof_rec_t neg_rec;
    if (kira_l3_proof_rec_emit(&ctx, &ring, &zcrx, &arena, -1, 0ULL, &neg_rec) != KIRA_UNP_OK ||
        kira_l3_proof_rec_verify(&neg_rec)) {
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -52;
    }

    /* refilled_count > UINT32_MAX must saturate op_count instead of wrapping */
    uint64_t saved_refilled = atomic_load_explicit(&zcrx.refilled_count,
                                                   memory_order_relaxed);
    atomic_store_explicit(&zcrx.refilled_count,
                          (uint64_t)UINT32_MAX + 5ULL,
                          memory_order_relaxed);
    kira_l3_proof_rec_t sat_rec;
    int sat_rc = kira_l3_proof_rec_emit(&ctx, &ring, &zcrx, &arena, 0, 0ULL, &sat_rec);
    atomic_store_explicit(&zcrx.refilled_count, saved_refilled, memory_order_relaxed);
    if (sat_rc != KIRA_UNP_OK ||
        sat_rec.op_count != UINT32_MAX ||
        !kira_l3_proof_rec_verify(&sat_rec)) {
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -65;
    }

    /* Malformed zcrx/arena descriptors must fail-closed */
    uint32_t saved_zmask = zcrx.ring_mask;
    zcrx.ring_mask = 0xFFFFFFFFu;
    if (kira_unp_zcrx_refill_push(&zcrx, 0ULL, 4096u) != KIRA_UNP_ERR_INVAL ||
        kira_unp_zcrx_refill_consume(&zcrx, &rqe_off, &rqe_len) != KIRA_UNP_ERR_INVAL) {
        zcrx.ring_mask = saved_zmask;
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -53;
    }
    zcrx.ring_mask = saved_zmask;

    uint32_t saved_amask = arena.slot_mask;
    arena.slot_mask = 0u;
    if (kira_l3_csq_arena_insert(&arena, 0xCCCCULL, 4096u, 0u, &atok1) != KIRA_UNP_ERR_INVAL ||
        kira_l3_csq_arena_state(&arena, atok2) != KIRA_L3_REQ_EMPTY) {
        arena.slot_mask = saved_amask;
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -54;
    }
    arena.slot_mask = saved_amask;

    if (kira_l3_csq_arena_cancel_all(&arena) != 0u) {
        kira_l3_csq_arena_destroy(&arena);
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -50;
    }
    kira_l3_csq_arena_destroy(&arena);
    if (kira_l3_csq_arena_state(&arena, atok2) != KIRA_L3_REQ_EMPTY) {
        kira_unp_zcrx_ring_destroy(&zcrx);
        kira_l3_ring_destroy(&ring);
        return -51;
    }
    kira_unp_zcrx_ring_destroy(&zcrx);
    kira_l3_ring_destroy(&ring);

    /* 17. HugePage Completion Port (2 MiB+ MADV_HUGEPAGE, ABA-safe CSQ bridge) */
    kira_l3_ioport_t port;
    if (kira_l3_ioport_init(NULL, KIRA_L3_IOPORT_MIN_CAP) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_init(&port, 32768u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_init(&port, 65537u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_pressure_i8(NULL) != 127) {
        return -55;
    }
    /* Verify > 4 MiB CQE ring (262144 * 32 B = 8 MiB) succeeds without cap */
    if (kira_l3_ioport_init(&port, 262144u) != KIRA_UNP_OK ||
        port.cqe_buf.mapped_len < ((size_t)8U * 1024U * 1024U)) {
        kira_l3_ioport_destroy(&port, NULL);
        return -56;
    }
    kira_l3_ioport_destroy(&port, NULL);

    if (kira_l3_ioport_init(&port, KIRA_L3_IOPORT_MIN_CAP) != KIRA_UNP_OK ||
        kira_l3_ioport_pressure_i8(&port) != 0 ||
        kira_l3_csq_arena_init(&arena) != KIRA_UNP_OK) {
        kira_l3_ioport_destroy(&port, NULL);
        return -57;
    }

    kira_l3_cancel_token_t ptok1 = 0ULL;
    kira_l3_cancel_token_t ptok2 = 0ULL;
    kira_l3_cancel_token_t ptok3 = 0ULL;
    kira_l3_cancel_token_t ptok_reuse = 0ULL;
    kira_l3_cancel_token_t ptok_active = 0ULL;
    if (kira_l3_csq_arena_insert(&arena, 0x1001ULL, 4096u, 0u, &ptok1) != KIRA_UNP_OK ||
        kira_l3_csq_arena_insert(&arena, 0x1002ULL, 4096u, 0u, &ptok2) != KIRA_UNP_OK ||
        kira_l3_csq_arena_insert(&arena, 0x1003ULL, 4096u, 0u, &ptok3) != KIRA_UNP_OK ||
        kira_l3_csq_arena_acquire(&arena, ptok1) != KIRA_UNP_OK ||
        kira_l3_ioport_complete_and_post(&port, &arena, ptok1, 4096, false, 101ULL) != KIRA_UNP_OK ||
        kira_l3_ioport_complete_and_post(&port, &arena, ptok2, 0, true, 102ULL) != KIRA_UNP_OK ||
        kira_l3_ioport_complete_and_post(&port, &arena, ptok3, 8192, false, 103ULL) != KIRA_UNP_OK) {
        kira_l3_ioport_destroy(&port, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -58;
    }

    /* Double-complete and ABA stale token must be rejected and never post */
    atomic_store_explicit(&arena.next_hint, 0u, memory_order_relaxed);
    if (kira_l3_ioport_complete_and_post(&port, &arena, ptok1, 999, false, 999ULL) != KIRA_UNP_ERR_DONE ||
        kira_l3_ioport_complete_and_post(&port, &arena, ptok2, 999, false, 999ULL) != KIRA_UNP_ERR_DONE ||
        kira_l3_csq_arena_insert(&arena, 0x2001ULL, 4096u, 0u, &ptok_reuse) != KIRA_UNP_OK ||
        kira_l3_ioport_complete_and_post(&port, &arena, ptok1, 111, false, 200ULL) != KIRA_UNP_ERR_STALE ||
        atomic_load_explicit(&port.posted_total, memory_order_relaxed) != 3ULL) {
        kira_l3_ioport_destroy(&port, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -59;
    }

    /* Batch FIFO drain (including wraparound check) */
    kira_l3_cqe_t cqes[4];
    uint32_t drained = 0u;
    if (kira_l3_ioport_drain_batch(&port, cqes, 4u, &drained) != KIRA_UNP_OK ||
        drained != 3u ||
        cqes[0].token != ptok1 || cqes[0].user_ctx != 0x1001ULL ||
        cqes[0].result != 4096 || cqes[0].flags != 0u || cqes[0].sem_point != 101ULL ||
        cqes[1].token != ptok2 || cqes[1].user_ctx != 0x1002ULL ||
        cqes[1].result != KIRA_L3_ERR_ECANCELED || cqes[1].flags != KIRA_L3_CQE_F_CANCELED ||
        cqes[1].sem_point != 102ULL ||
        cqes[2].token != ptok3 || cqes[2].user_ctx != 0x1003ULL ||
        cqes[2].result != 8192 || cqes[2].flags != 0u || cqes[2].sem_point != 103ULL) {
        kira_l3_ioport_destroy(&port, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -60;
    }
    if (kira_l3_ioport_drain_batch(&port, cqes, 4u, &drained) != KIRA_UNP_OK ||
        drained != 0u) {
        kira_l3_ioport_destroy(&port, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -61;
    }

    /* pressure_i8 bounds: 0 empty, ~63 half-full, 127 full, 127 corrupted */
    atomic_store_explicit(&port.head, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&port.tail, (uint64_t)(port.cqe_cap / 2u), memory_order_relaxed);
    int8_t half_p = kira_l3_ioport_pressure_i8(&port);
    atomic_store_explicit(&port.tail, (uint64_t)port.cqe_cap, memory_order_relaxed);
    int8_t full_p = kira_l3_ioport_pressure_i8(&port);
    atomic_store_explicit(&port.tail, (uint64_t)port.cqe_cap + 1ULL, memory_order_relaxed);
    int8_t bad_p = kira_l3_ioport_pressure_i8(&port);
    if (half_p < 63 || half_p > 64 || full_p != 127 || bad_p != 127) {
        kira_l3_ioport_destroy(&port, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -62;
    }

    /* Destroy cancels active arena requests and frees HugePage backing */
    if (kira_l3_csq_arena_insert(&arena, 0x3001ULL, 4096u, 0u, &ptok_active) != KIRA_UNP_OK) {
        kira_l3_ioport_destroy(&port, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -63;
    }
    kira_l3_ioport_destroy(&port, &arena);
    if (port.cqe_buf.ptr != NULL ||
        kira_l3_csq_arena_state(&arena, ptok_active) != KIRA_L3_REQ_CANCELED) {
        kira_l3_csq_arena_destroy(&arena);
        return -64;
    }
    kira_l3_csq_arena_destroy(&arena);

    /* 18. 0-float INT8 backpressure/latency guard & in-place re-init leak safety */
    if (kira_l3_bp_latency_guard_i8(NULL, NULL, 0u) != 127) {
        return -66;
    }
    if (kira_l3_ring_init_huge(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_UNP_OK ||
        kira_l3_ring_init_huge(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_UNP_OK ||
        kira_l3_bp_latency_guard_i8(&ring, NULL, 2666u) != 0 ||
        kira_l3_bp_latency_guard_i8(&ring, NULL, 21333u) != 32 ||
        kira_l3_bp_latency_guard_i8(&ring, NULL, 50000u) != 32) {
        kira_l3_ring_destroy(&ring);
        return -67;
    }
    atomic_store_explicit(&ring.tail, 0u, memory_order_relaxed);
    atomic_store_explicit(&ring.head, KIRA_HUGEPAGE_SIZE + 4096u, memory_order_relaxed);
    if (kira_l3_bp_latency_guard_i8(&ring, NULL, 2666u) != 127) {
        kira_l3_ring_destroy(&ring);
        return -68;
    }
    kira_l3_ring_destroy(&ring);

    /* 19. Defensive negative bounds/NULL/overflow-wrap regression checks */
    if (kira_l3_ring_write(NULL, blk, sizeof(blk)) != 0u ||
        kira_l3_ring_read(NULL, blk, sizeof(blk)) != 0u ||
        kira_l3_ring_init_huge(&ring, 2048u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ring_init_huge(&ring, 5000u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ring_write(&ring, blk, sizeof(blk)) != 0u ||
        kira_l3_ring_read(&ring, blk, sizeof(blk)) != 0u) {
        return -69;
    }
    if (kira_unp_zcrx_ring_init(&zcrx, &ctx, 64u, KIRA_MTHP_64K_SIZE) != KIRA_UNP_OK) {
        return -70;
    }
    size_t zcrx_cap = (zcrx.area_buf.mapped_len > 0u)
                          ? zcrx.area_buf.mapped_len
                          : KIRA_MTHP_64K_SIZE;
    if (kira_unp_zcrx_refill_push(&zcrx, 0ULL, 0u) != KIRA_UNP_ERR_INVAL ||
        kira_unp_zcrx_refill_push(&zcrx, UINT64_MAX, 1u) != KIRA_UNP_ERR_INVAL ||
        kira_unp_zcrx_refill_push(&zcrx, (uint64_t)zcrx_cap - 1ULL, 2u) !=
            KIRA_UNP_ERR_INVAL ||
        kira_unp_zcrx_refill_consume(&zcrx, NULL, &rqe_len) != KIRA_UNP_ERR_INVAL ||
        kira_unp_zcrx_refill_consume(&zcrx, &rqe_off, NULL) != KIRA_UNP_ERR_INVAL) {
        kira_unp_zcrx_ring_destroy(&zcrx);
        return -71;
    }
    kira_unp_zcrx_ring_destroy(&zcrx);
    if (kira_l3_ioport_complete_and_post(NULL, NULL, 0ULL, 0, false, 0ULL) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_drain_batch(NULL, cqes, 4u, &drained) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_drain_batch(&port, NULL, 4u, &drained) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_drain_batch(&port, cqes, 0u, &drained) != KIRA_UNP_ERR_INVAL) {
        return -72;
    }

    kira_l3_cancel_token_t stale_tok = 0xDEADBEEFULL;
    if (kira_l3_ring_csq_insert(NULL, 0ULL, 4096u, 0u, &stale_tok) != KIRA_UNP_ERR_INVAL ||
        stale_tok != 0ULL) {
        return -73;
    }
    stale_tok = 0xDEADBEEFULL;
    if (kira_l3_csq_arena_insert(NULL, 0ULL, 4096u, 0u, &stale_tok) != KIRA_UNP_ERR_INVAL ||
        stale_tok != 0ULL) {
        return -74;
    }
    if (kira_l3_ring_init_huge(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_UNP_OK ||
        kira_l3_ring_csq_insert(&ring, 0x5555ULL, 4096u, 0u, &stale_tok) != KIRA_UNP_OK ||
        kira_l3_ring_init_huge(&ring, KIRA_HUGEPAGE_SIZE) != KIRA_UNP_OK ||
        kira_l3_ring_csq_state(&ring, stale_tok) != KIRA_L3_REQ_EMPTY ||
        atomic_load_explicit(&ring.csq_inflight, memory_order_relaxed) != 0u) {
        kira_l3_ring_destroy(&ring);
        return -75;
    }
    kira_l3_ring_destroy(&ring);

    /* 20. Vyukov MPSC Completion Port v2, worker cap, NPFS quota & public proof */
    kira_l3_ioport_v2_t port2;
    if (kira_l3_ioport_v2_init(NULL, KIRA_L3_IOPORT_MIN_CAP, 2u, 8192ULL) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_v2_init(&port2, 32768u, 2u, 8192ULL) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_v2_init(&port2, 65537u, 2u, 8192ULL) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_v2_pressure_i8(NULL) != 127) {
        return -76;
    }
    /* Verify > 4 MiB v2 CQE ring (131072 * 40 B = 5 MiB) succeeds without cap */
    if (kira_l3_ioport_v2_init(&port2, 131072u, 4u, 0ULL) != KIRA_UNP_OK ||
        port2.cqe_buf.mapped_len < ((size_t)5U * 1024U * 1024U)) {
        kira_l3_ioport_v2_destroy(&port2, NULL);
        return -77;
    }
    kira_l3_ioport_v2_destroy(&port2, NULL);

    if (kira_l3_ioport_v2_init(&port2, KIRA_L3_IOPORT_MIN_CAP, 2u, 8192ULL) != KIRA_UNP_OK ||
        kira_l3_csq_arena_init(&arena) != KIRA_UNP_OK) {
        kira_l3_ioport_v2_destroy(&port2, NULL);
        return -78;
    }

    /* _KQUEUE-style worker concurrency cap */
    if (kira_l3_ioport_v2_worker_enter(&port2) != KIRA_UNP_OK ||
        kira_l3_ioport_v2_worker_enter(&port2) != KIRA_UNP_OK ||
        kira_l3_ioport_v2_worker_enter(&port2) != KIRA_UNP_ERR_FULL ||
        atomic_load_explicit(&port2.active_workers, memory_order_relaxed) != 2u) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -79;
    }
    kira_l3_ioport_v2_worker_leave(&port2);
    kira_l3_ioport_v2_worker_leave(&port2);
    kira_l3_ioport_v2_worker_leave(&port2); /* saturates at 0 */
    if (atomic_load_explicit(&port2.active_workers, memory_order_relaxed) != 0u) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -80;
    }

    /* NPFS byte quota (zero-copy bypasses quota) */
    kira_l3_cancel_token_t v2_tok1 = 0ULL;
    kira_l3_cancel_token_t v2_tok2 = 0ULL;
    kira_l3_cancel_token_t v2_tok3 = 0ULL;
    if (kira_l3_csq_arena_insert(&arena, 0xA001ULL, 4096u, 0u, &v2_tok1) != KIRA_UNP_OK ||
        kira_l3_csq_arena_insert(&arena, 0xA002ULL, 4097u, 0u, &v2_tok2) != KIRA_UNP_OK ||
        kira_l3_csq_arena_insert(&arena, 0xA003ULL, 16384u, 0u, &v2_tok3) != KIRA_UNP_OK ||
        kira_l3_ioport_v2_complete_and_post(&port2, &arena, v2_tok1, 4096, false, false, 1ULL) != KIRA_UNP_OK ||
        kira_l3_ioport_v2_complete_and_post(&port2, &arena, v2_tok2, 4097, false, false, 2ULL) != KIRA_UNP_ERR_FULL ||
        kira_l3_csq_arena_state(&arena, v2_tok2) != KIRA_L3_REQ_QUEUED ||
        kira_l3_ioport_v2_complete_and_post(&port2, &arena, v2_tok3, 16384, false, true, 3ULL) != KIRA_UNP_OK ||
        atomic_load_explicit(&port2.quota_used_bytes, memory_order_relaxed) != 4096ULL ||
        atomic_load_explicit(&port2.quota_rejects_total, memory_order_relaxed) != 1ULL ||
        atomic_load_explicit(&port2.zc_bypass_total, memory_order_relaxed) != 1ULL ||
        kira_l3_ioport_v2_pressure_i8(&port2) < 63) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -81;
    }

    kira_l3_cqe_v2_t v2_cqes[4];
    uint32_t v2_drained = 0u;
    if (kira_l3_ioport_v2_drain_batch(&port2, v2_cqes, 4u, &v2_drained) != KIRA_UNP_OK ||
        v2_drained != 2u ||
        v2_cqes[0].token != v2_tok1 || v2_cqes[0].result != 4096 ||
        v2_cqes[1].token != v2_tok3 || (v2_cqes[1].flags & KIRA_L3_CQE_F_ZERO_COPY) == 0u ||
        atomic_load_explicit(&port2.quota_used_bytes, memory_order_relaxed) != 0ULL) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -82;
    }

    /* Multi-producer interleaving simulation:
     * Producer A claims pos=2 via tail CAS but has NOT yet published slot[2].seq;
     * Producer B claims pos=3 and publishes slot[3].seq=4.
     * Consumer must stop at pos=2 until Producer A publishes slot[2].seq=3,
     * then drain both in strict FIFO order without dropping either completion. */
    kira_l3_cqe_v2_t *v2_ring = (kira_l3_cqe_v2_t *)port2.cqe_buf.ptr;
    uint64_t pos_a = atomic_fetch_add_explicit(&port2.tail, 1ULL, memory_order_acq_rel);
    if (kira_l3_ioport_v2_enqueue_raw(&port2, 0xB002ULL, 0x2222ULL, 200,
                                      KIRA_L3_CQE_F_ZERO_COPY, 20ULL) != KIRA_UNP_OK) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -83;
    }
    if (kira_l3_ioport_v2_drain_batch(&port2, v2_cqes, 4u, &v2_drained) != KIRA_UNP_OK ||
        v2_drained != 0u) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -84;
    }
    kira_l3_cqe_v2_t *slot_a = &v2_ring[(uint32_t)(pos_a & (uint64_t)port2.cqe_mask)];
    slot_a->token = 0xB001ULL;
    slot_a->user_ctx = 0x1111ULL;
    slot_a->sem_point = 10ULL;
    slot_a->result = 100;
    slot_a->flags = KIRA_L3_CQE_F_ZERO_COPY;
    atomic_store_explicit(&slot_a->seq, pos_a + 1ULL, memory_order_release);
    atomic_fetch_add_explicit(&port2.posted_total, 1ULL, memory_order_relaxed);
    if (kira_l3_ioport_v2_drain_batch(&port2, v2_cqes, 4u, &v2_drained) != KIRA_UNP_OK ||
        v2_drained != 2u ||
        v2_cqes[0].token != 0xB001ULL || v2_cqes[1].token != 0xB002ULL ||
        v2_cqes[0].sem_point != 10ULL || v2_cqes[1].sem_point != 20ULL) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -85;
    }

    /* Public replayable proof emission & tamper check */
    uint8_t proof_bytes[48];
    uint64_t chain1 = 0ULL;
    uint64_t chain2 = 0ULL;
    if (kira_l3_proof_emit_public(0ULL, 0ULL, 0ULL, 0ULL, 0u, 0, false, 0ULL, NULL, &chain1) != KIRA_UNP_ERR_INVAL ||
        kira_l3_proof_emit_public(
            atomic_load_explicit(&port2.posted_total, memory_order_relaxed),
            atomic_load_explicit(&port2.drained_total, memory_order_relaxed),
            atomic_load_explicit(&port2.dropped_total, memory_order_relaxed),
            atomic_load_explicit(&port2.quota_used_bytes, memory_order_relaxed),
            atomic_load_explicit(&port2.active_workers, memory_order_relaxed),
            kira_l3_ioport_v2_pressure_i8(&port2),
            false, 0ULL, proof_bytes, &chain1) != KIRA_UNP_OK) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -86;
    }
    kira_l3_proof_rec_t proof_chk;
    memcpy(&proof_chk, proof_bytes, sizeof(proof_chk));
    if (!kira_l3_proof_rec_verify(&proof_chk) || chain1 == 0ULL ||
        kira_l3_proof_emit_public(4ULL, 4ULL, 0ULL, 0ULL, 0u, 0, true, chain1, proof_bytes, &chain2) != KIRA_UNP_OK ||
        chain2 == chain1) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -87;
    }
    proof_bytes[12] ^= 0xFFu;
    memcpy(&proof_chk, proof_bytes, sizeof(proof_chk));
    if (kira_l3_proof_rec_verify(&proof_chk)) {
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -88;
    }

    kira_l3_ioport_v2_destroy(&port2, &arena);
    kira_l3_csq_arena_destroy(&arena);

    /* 21. Generation-tagged 2 MiB MDL Pin & Probe Table (6 replayable checks) */
    kira_l3_mdl_table_t mdl_tbl;
    uint8_t mdl_buf[8192];
    memset(mdl_buf, 0x5Au, sizeof(mdl_buf));
    kira_l3_mdl_token_t mdl_tok = 0ULL;
    kira_l3_mdl_token_t mdl_tok_old = 0ULL;

    /* 21a. Init / destroy & NULL guards */
    if (kira_l3_mdl_table_init(NULL) != KIRA_UNP_ERR_INVAL ||
        kira_l3_mdl_table_init(&mdl_tbl) != KIRA_UNP_OK ||
        mdl_tbl.slot_count != KIRA_L3_MDL_SLOT_COUNT ||
        !kira_huge_truss_buf_valid(&mdl_tbl.slots_buf, KIRA_L3_MDL_TABLE_BYTES) ||
        kira_l3_mdl_pressure_guard_i8(&mdl_tbl) != 0) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -89;
    }

    /* 21b. W^X EXEC-flag reject (and zero/invalid flags reject) */
    if (kira_l3_mdl_probe_and_pin(&mdl_tbl, mdl_buf, sizeof(mdl_buf),
                                  KIRA_L3_MDL_F_EXEC, 0xC001ULL, &mdl_tok) != KIRA_UNP_ERR_INVAL ||
        mdl_tok != 0ULL ||
        kira_l3_mdl_probe_and_pin(&mdl_tbl, mdl_buf, sizeof(mdl_buf),
                                  KIRA_L3_MDL_F_READ | KIRA_L3_MDL_F_EXEC, 0xC002ULL, &mdl_tok) != KIRA_UNP_ERR_INVAL ||
        kira_l3_mdl_probe_and_pin(&mdl_tbl, mdl_buf, sizeof(mdl_buf),
                                  0u, 0xC003ULL, &mdl_tok) != KIRA_UNP_ERR_INVAL ||
        atomic_load_explicit(&mdl_tbl.exec_reject_total, memory_order_relaxed) != 2ULL ||
        atomic_load_explicit(&mdl_tbl.pinned_count, memory_order_relaxed) != 0u) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -90;
    }

    /* 21c. Pin, double-unlock reject */
    if (kira_l3_mdl_probe_and_pin(&mdl_tbl, mdl_buf, sizeof(mdl_buf),
                                  KIRA_L3_MDL_F_READ | KIRA_L3_MDL_F_WRITE,
                                  0xC004ULL, &mdl_tok) != KIRA_UNP_OK ||
        mdl_tok == 0ULL ||
        atomic_load_explicit(&mdl_tbl.pinned_count, memory_order_relaxed) != 1u ||
        kira_l3_mdl_unlock(&mdl_tbl, mdl_tok) != KIRA_UNP_OK ||
        atomic_load_explicit(&mdl_tbl.pinned_count, memory_order_relaxed) != 0u ||
        kira_l3_mdl_unlock(&mdl_tbl, mdl_tok) != KIRA_UNP_ERR_DONE ||
        atomic_load_explicit(&mdl_tbl.double_unlock_total, memory_order_relaxed) != 1ULL) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -91;
    }

    /* 21d. Stale generation reject across slot reuse and table re-init */
    mdl_tok_old = mdl_tok;
    if (kira_l3_mdl_table_init(&mdl_tbl) != KIRA_UNP_OK ||
        kira_l3_mdl_unlock(&mdl_tbl, mdl_tok_old) != KIRA_UNP_ERR_STALE ||
        atomic_load_explicit(&mdl_tbl.stale_reject_total, memory_order_relaxed) != 1ULL) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -92;
    }

    /* 21e. Quota-bypass reject without valid MDL token; allow with pinned token */
    if (kira_l3_ioport_v2_init(&port2, KIRA_L3_IOPORT_MIN_CAP, 2u, 4096ULL) != KIRA_UNP_OK ||
        kira_l3_csq_arena_init(&arena) != KIRA_UNP_OK) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        kira_l3_ioport_v2_destroy(&port2, NULL);
        return -93;
    }
    kira_l3_cancel_token_t mdl_io1 = 0ULL;
    kira_l3_cancel_token_t mdl_io2 = 0ULL;
    if (kira_l3_csq_arena_insert(&arena, 0xD001ULL, 8192u, 0u, &mdl_io1) != KIRA_UNP_OK ||
        kira_l3_csq_arena_insert(&arena, 0xD002ULL, 8192u, 0u, &mdl_io2) != KIRA_UNP_OK ||
        /* No MDL token -> cannot bypass 4096 B quota with 8192 B completion */
        kira_l3_ioport_v2_complete_and_post_mdl(&port2, &arena, &mdl_tbl,
                                                mdl_io1, 0ULL, 8192, false, 100ULL) != KIRA_UNP_ERR_FULL ||
        /* Stale MDL token -> rejected fail-closed */
        kira_l3_ioport_v2_complete_and_post_mdl(&port2, &arena, &mdl_tbl,
                                                mdl_io1, mdl_tok_old, 8192, false, 101ULL) != KIRA_UNP_ERR_STALE ||
        /* Valid pinned RW MDL token -> zero-copy quota bypass permitted */
        kira_l3_mdl_probe_and_pin(&mdl_tbl, mdl_buf, sizeof(mdl_buf),
                                  KIRA_L3_MDL_F_READ | KIRA_L3_MDL_F_WRITE,
                                  0xD002ULL, &mdl_tok) != KIRA_UNP_OK ||
        kira_l3_ioport_v2_complete_and_post_mdl(&port2, &arena, &mdl_tbl,
                                                mdl_io2, mdl_tok, 8192, false, 102ULL) != KIRA_UNP_OK ||
        atomic_load_explicit(&port2.zc_bypass_total, memory_order_relaxed) != 1ULL ||
        atomic_load_explicit(&port2.quota_used_bytes, memory_order_relaxed) != 0ULL) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -94;
    }
    kira_l3_ioport_v2_destroy(&port2, &arena);
    kira_l3_csq_arena_destroy(&arena);

    /* 21f. INT8 pressure guard fail-closed (NULL, saturated, removing) */
    int8_t p_active = kira_l3_mdl_pressure_guard_i8(&mdl_tbl);
    if (kira_l3_mdl_pressure_guard_i8(NULL) != 127 ||
        p_active < 0 || p_active > 126) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -95;
    }
    atomic_store_explicit(&mdl_tbl.pinned_count, KIRA_L3_MDL_SLOT_COUNT, memory_order_relaxed);
    if (kira_l3_mdl_pressure_guard_i8(&mdl_tbl) != 127) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -96;
    }
    atomic_store_explicit(&mdl_tbl.pinned_count, 1u, memory_order_relaxed);
    atomic_store_explicit(&mdl_tbl.removing, true, memory_order_release);
    if (kira_l3_mdl_pressure_guard_i8(&mdl_tbl) != 127) {
        kira_l3_mdl_table_destroy(&mdl_tbl);
        return -97;
    }
    kira_l3_mdl_table_destroy(&mdl_tbl);
    if (kira_l3_mdl_pressure_guard_i8(&mdl_tbl) != 127) {
        return -98;
    }

    /* 22. Treiber LIFO idle-worker stack, INT8 wake guard & Win-Before-Charge */
    kira_l3_worker_stack_t wstk;
    if (kira_l3_worker_stack_init(NULL, 16u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_worker_stack_init(&wstk, 0u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_worker_stack_init(&wstk, KIRA_L3_WORKER_IDX_NONE) != KIRA_UNP_ERR_INVAL ||
        kira_l3_worker_stack_push(NULL, 0u, 100u, 1u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_worker_stack_pop(NULL, 1u, NULL, NULL, NULL) != KIRA_UNP_ERR_INVAL ||
        kira_l3_ioport_wake_guard_i8(NULL, NULL, 1u) != 127 ||
        kira_l3_worker_stack_init(&wstk, 16u) != KIRA_UNP_OK) {
        return -99;
    }

    uint32_t w_idx = 0u, w_tid = 0u;
    uint64_t w_seq1 = 0ULL, w_seq2 = 0ULL;
    if (kira_l3_worker_stack_push(&wstk, 16u, 101u, 1u) != KIRA_UNP_ERR_INVAL ||
        kira_l3_worker_stack_push(&wstk, 0u, 101u, 1u) != KIRA_UNP_OK ||
        kira_l3_worker_stack_push(&wstk, 0u, 101u, 1u) != KIRA_UNP_ERR_INVAL || /* double-push */
        kira_l3_worker_stack_push(&wstk, 1u, 202u, 4u) != KIRA_UNP_OK ||
        atomic_load_explicit(&wstk.parked_count, memory_order_relaxed) != 2u ||
        /* Top node (idx=1) requires min_complete=4 -> pending=2 must leave parked */
        kira_l3_worker_stack_pop(&wstk, 2u, &w_idx, &w_tid, &w_seq1) != KIRA_UNP_ERR_DONE ||
        /* pending=4 pops idx=1 first (LIFO), then idx=0 */
        kira_l3_worker_stack_pop(&wstk, 4u, &w_idx, &w_tid, &w_seq1) != KIRA_UNP_OK ||
        w_idx != 1u || w_tid != 202u || w_seq1 == 0ULL ||
        kira_l3_worker_stack_pop(&wstk, 1u, &w_idx, &w_tid, &w_seq2) != KIRA_UNP_OK ||
        w_idx != 0u || w_tid != 101u || w_seq2 <= w_seq1 ||
        kira_l3_worker_stack_pop(&wstk, 1u, &w_idx, &w_tid, NULL) != KIRA_UNP_ERR_DONE ||
        atomic_load_explicit(&wstk.parked_count, memory_order_relaxed) != 0u) {
        kira_l3_worker_stack_destroy(&wstk);
        return -100;
    }

    if (kira_l3_ioport_v2_init(&port2, KIRA_L3_IOPORT_MIN_CAP, 2u, 4096ULL) != KIRA_UNP_OK ||
        kira_l3_csq_arena_init(&arena) != KIRA_UNP_OK) {
        kira_l3_worker_stack_destroy(&wstk);
        kira_l3_ioport_v2_destroy(&port2, NULL);
        return -101;
    }

    int8_t wg_ok = kira_l3_ioport_wake_guard_i8(&port2, &wstk, 4u);
    if (wg_ok < 0 || wg_ok > 126 ||
        kira_l3_ioport_wake_guard_i8(&port2, NULL, 4u) != 127 ||
        kira_l3_ioport_wake_guard_i8(NULL, &wstk, 4u) != 127) {
        kira_l3_worker_stack_destroy(&wstk);
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -102;
    }

    /* Win-Before-Charge: losing a CAS race on an already-completed token
     * must return ERR_DONE without charging quota_used_bytes. */
    kira_l3_cancel_token_t wbc_tok = 0ULL;
    if (kira_l3_csq_arena_insert(&arena, 0xE001ULL, 1024u, 0u, &wbc_tok) != KIRA_UNP_OK ||
        kira_l3_csq_arena_complete(&arena, wbc_tok, 1024) != KIRA_UNP_OK ||
        kira_l3_ioport_v2_complete_and_post(&port2, &arena, wbc_tok, 1024, false, false, 7ULL) != KIRA_UNP_ERR_DONE ||
        atomic_load_explicit(&port2.quota_used_bytes, memory_order_relaxed) != 0ULL ||
        atomic_load_explicit(&port2.quota_rejects_total, memory_order_relaxed) != 0ULL) {
        kira_l3_worker_stack_destroy(&wstk);
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -103;
    }

    atomic_store_explicit(&wstk.removing, true, memory_order_release);
    if (kira_l3_ioport_wake_guard_i8(&port2, &wstk, 1u) != 127 ||
        kira_l3_worker_stack_push(&wstk, 0u, 101u, 1u) != KIRA_UNP_ERR_REMOVING) {
        kira_l3_worker_stack_destroy(&wstk);
        kira_l3_ioport_v2_destroy(&port2, &arena);
        kira_l3_csq_arena_destroy(&arena);
        return -104;
    }

    kira_l3_worker_stack_destroy(&wstk);
    kira_l3_ioport_v2_destroy(&port2, &arena);
    kira_l3_csq_arena_destroy(&arena);

    return KIRA_UNP_OK;
}
