/*
 * KiraOS Runtime IO Adversarial & Deterministic Fuzz Harness
 *
 * Exercises src/runtime/io/kira_uring_netpipe.c and include/kira_uring_netpipe.h
 * against:
 *   1. Targeted deterministic adversarial edge cases:
 *      - NULL pointers and corrupted/malformed ctx headers (magic, version, backend)
 *      - Forbidden io_uring flags (SQPOLL, IOSQE_ASYNC + provided buffer rings)
 *      - Atomicity on error and stale-state reset on EPOLL fallback / ABI 0
 *      - Payload boundary around KIRA_UNP_SEND_ZC_MIN_BYTES (0..SIZE_MAX)
 *      - Landlock ABI v0..v16 masking and degraded bitmasks
 *      - SPA quantum repair, UINT32_MAX counter saturation, and latency_us overflow guard
 *   2. Deterministic, replayable mutational fuzzing (5,000 iterations, fixed seed)
 *      verifying all hard invariants under arbitrary inputs.
 */

#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_uring_netpipe.h"

#define FUZZ_ITERATIONS 5000U
#define FUZZ_SEED       0x9E3779B97F4A7C15ULL

static uint64_t next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t next_u32(uint64_t *state) {
    return (uint32_t)(next_u64(state) >> 32);
}

static bool is_valid_spa_quantum(uint32_t q) {
    return (q >= KIRA_UNP_SPA_QUANTUM_MIN) &&
           (q <= KIRA_UNP_SPA_QUANTUM_MAX) &&
           ((q & (q - 1u)) == 0u);
}

static void test_null_and_malformed_ctx(void) {
    kira_unp_ctx_t ctx;
    kira_unp_caps_t caps;
    memset(&caps, 0, sizeof(caps));

    assert(kira_unp_init(NULL) == KIRA_UNP_ERR_INVAL);
    assert(kira_unp_select_backend(NULL, &caps) == KIRA_UNP_ERR_INVAL);
    assert(kira_unp_validate_sqe(NULL, 0u, false) == KIRA_UNP_ERR_INVAL);
    assert(!kira_unp_should_send_zc(NULL, KIRA_UNP_SEND_ZC_MIN_BYTES));
    assert(kira_unp_spa_step(NULL, 0u) == 0u);
    assert(kira_unp_spa_latency_us(NULL) == 0u);

    /* Uninitialized / zeroed ctx must be rejected */
    memset(&ctx, 0, sizeof(ctx));
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_INVAL);
    assert(kira_unp_validate_sqe(&ctx, 0u, false) == KIRA_UNP_ERR_INVAL);
    assert(!kira_unp_should_send_zc(&ctx, SIZE_MAX));
    assert(kira_unp_spa_step(&ctx, 1u) == 0u);
    assert(kira_unp_spa_latency_us(&ctx) == 0u);

    /* landlock_mask on invalid ctx still computes mask without mutating ctx */
    uint32_t m = kira_unp_landlock_mask(&ctx, 8u, KIRA_UNP_LL_ALL_MASK);
    assert(m == KIRA_UNP_LL_ALL_MASK);
    assert(ctx.landlock_abi == 0u);
    assert(kira_unp_landlock_mask(NULL, 6u, KIRA_UNP_LL_ALL_MASK) ==
           (KIRA_UNP_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_UNP_LL_SCOPE_SIGNAL));

    /* NULL caps */
    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);
    assert(kira_unp_select_backend(&ctx, NULL) == KIRA_UNP_ERR_INVAL);

    /* Corrupted magic, version, and backend tags */
    ctx.magic ^= 1u;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_INVAL);
    assert(kira_unp_validate_sqe(&ctx, 0u, false) == KIRA_UNP_ERR_INVAL);
    assert(kira_unp_spa_step(&ctx, 0u) == 0u);

    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);
    ctx.version = KIRA_UNP_VERSION + 1u;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_INVAL);

    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);
    ctx.backend = (kira_unp_backend_t)-1;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_INVAL);

    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);
    ctx.backend = (kira_unp_backend_t)(KIRA_UNP_BACKEND_URING_ZCRX + 1);
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_INVAL);

    /* Backend name bounds */
    assert(strcmp(kira_unp_backend_name(KIRA_UNP_BACKEND_EPOLL), "epoll") == 0);
    assert(strcmp(kira_unp_backend_name(KIRA_UNP_BACKEND_URING_BASE), "uring_base") == 0);
    assert(strcmp(kira_unp_backend_name(KIRA_UNP_BACKEND_URING_REG), "uring_reg") == 0);
    assert(strcmp(kira_unp_backend_name(KIRA_UNP_BACKEND_URING_ZCRX), "uring_zcrx") == 0);
    assert(strcmp(kira_unp_backend_name((kira_unp_backend_t)-99), "unknown") == 0);
    assert(strcmp(kira_unp_backend_name((kira_unp_backend_t)99), "unknown") == 0);
}

static void test_backend_invariants_and_state_reset(void) {
    kira_unp_ctx_t ctx;
    kira_unp_caps_t caps;
    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);

    /* Establish URING_ZCRX with Landlock ABI 8 and provided buffer ring */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_registered_ring = true;
    caps.has_zcrx = true;
    caps.has_send_zc = true;
    caps.has_provided_buf_ring = true;
    caps.payload_bytes = SIZE_MAX;
    caps.landlock_abi = 8u;
    caps.sqe_flags = KIRA_UNP_SQE_BUFFER_SELECT | KIRA_UNP_SQE_FIXED_FILE;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_OK);
    assert(ctx.backend == KIRA_UNP_BACKEND_URING_ZCRX);
    assert(ctx.send_zc_enabled);
    assert(ctx.has_provided_buf_ring);
    assert(ctx.landlock_abi == 8u);
    assert(ctx.landlock_effective == KIRA_UNP_LL_ALL_MASK);
    assert(ctx.landlock_degraded == 0u);

    /* Error must leave ctx completely unchanged (atomicity) */
    kira_unp_ctx_t snapshot = ctx;
    caps.uring_setup_flags = KIRA_UNP_SETUP_SQPOLL;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_FORBIDDEN_SQPOLL);
    assert(memcmp(&ctx, &snapshot, sizeof(ctx)) == 0);

    caps.uring_setup_flags = 0u;
    caps.sqe_flags = KIRA_UNP_SQE_ASYNC;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF);
    assert(memcmp(&ctx, &snapshot, sizeof(ctx)) == 0);

    caps.sqe_flags = 0u;
    caps.landlock_abi = KIRA_UNP_LL_ABI_MAX + 1u;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_ERR_INVAL);
    assert(memcmp(&ctx, &snapshot, sizeof(ctx)) == 0);

    /* Fallback to EPOLL with landlock_abi == 0 must clear stale Landlock & buf ring */
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = false;
    caps.has_provided_buf_ring = true;
    caps.landlock_abi = 0u;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_OK);
    assert(ctx.backend == KIRA_UNP_BACKEND_EPOLL);
    assert(!ctx.has_provided_buf_ring);
    assert(ctx.landlock_abi == 0u);
    assert(ctx.landlock_requested == 0u);
    assert(ctx.landlock_effective == 0u);
    assert(ctx.landlock_degraded == 0u);
    assert(!kira_unp_should_send_zc(&ctx, SIZE_MAX));

    /* Tampered effective_setup_flags in ctx must block send_zc */
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_send_zc = true;
    caps.has_provided_buf_ring = false;
    caps.payload_bytes = KIRA_UNP_SEND_ZC_MIN_BYTES;
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_OK);
    assert(kira_unp_should_send_zc(&ctx, 4096u));
    assert(!kira_unp_should_send_zc(&ctx, 4095u));
    assert(!kira_unp_should_send_zc(&ctx, 0u));

    ctx.effective_setup_flags |= KIRA_UNP_SETUP_SQPOLL;
    assert(!kira_unp_should_send_zc(&ctx, 8192u));

    ctx.effective_setup_flags = KIRA_UNP_SETUP_SINGLE_ISSUER;
    assert(!kira_unp_should_send_zc(&ctx, 8192u));
}

static void test_spa_overflow_and_repair(void) {
    kira_unp_ctx_t ctx;
    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);

    /* Corrupt SPA fields and verify repair */
    ctx.spa.sample_rate_hz = 0u;
    assert(kira_unp_spa_latency_us(&ctx) == 0u);
    ctx.spa.quantum_frames = 0u;
    assert(kira_unp_spa_step(&ctx, 0u) == KIRA_UNP_SPA_QUANTUM_MIN);
    assert(ctx.spa.sample_rate_hz == KIRA_UNP_SPA_RATE_HZ);

    ctx.spa.quantum_frames = 384u; /* non-power-of-two */
    assert(kira_unp_spa_step(&ctx, 0u) == KIRA_UNP_SPA_QUANTUM_MIN);

    ctx.spa.quantum_frames = 2048u; /* above max */
    assert(kira_unp_spa_step(&ctx, 0u) == KIRA_UNP_SPA_QUANTUM_MIN);

    /* Saturating addition on UINT32_MAX */
    ctx.spa.total_xruns = UINT32_MAX - 10u;
    ctx.spa.xrun_streak = UINT32_MAX;
    ctx.spa.step_up_count = UINT32_MAX;
    ctx.spa.xrun_up_threshold = 1u;
    assert(kira_unp_spa_step(&ctx, 100u) == 256u);
    assert(ctx.spa.total_xruns == UINT32_MAX);
    assert(ctx.spa.step_up_count == UINT32_MAX);
    assert(ctx.spa.xrun_streak == 0u);

    /* Latency calculation saturates cleanly at UINT32_MAX without UB */
    ctx.spa.sample_rate_hz = 1u;
    ctx.spa.quantum_frames = 5000u; /* 5000 * 1e6 > UINT32_MAX */
    assert(kira_unp_spa_latency_us(&ctx) == UINT32_MAX);
}

static void test_deterministic_fuzz(void) {
    uint64_t rng = FUZZ_SEED;
    kira_unp_ctx_t ctx;

    for (uint32_t i = 0U; i < FUZZ_ITERATIONS; i++) {
        assert(kira_unp_init(&ctx) == KIRA_UNP_OK);

        /* Populate caps with pseudo-random values across full bit widths */
        kira_unp_caps_t caps;
        caps.kernel_major = next_u32(&rng);
        caps.kernel_minor = next_u32(&rng);
        caps.uring_setup_flags = next_u32(&rng);
        caps.sqe_flags = next_u32(&rng);
        caps.payload_bytes = (size_t)next_u64(&rng);
        caps.landlock_abi = next_u32(&rng) % 16u; /* mix valid (0..8) and invalid (9..15) */
        caps.has_uring = (next_u32(&rng) & 1u) != 0u;
        caps.has_single_issuer = (next_u32(&rng) & 1u) != 0u;
        caps.has_defer_taskrun = (next_u32(&rng) & 1u) != 0u;
        caps.has_registered_ring = (next_u32(&rng) & 1u) != 0u;
        caps.has_zcrx = (next_u32(&rng) & 1u) != 0u;
        caps.has_send_zc = (next_u32(&rng) & 1u) != 0u;
        caps.has_provided_buf_ring = (next_u32(&rng) & 1u) != 0u;

        kira_unp_ctx_t before = ctx;
        int rc = kira_unp_select_backend(&ctx, &caps);
        if (rc != KIRA_UNP_OK) {
            /* Failed select_backend must preserve ctx */
            assert(memcmp(&ctx, &before, sizeof(ctx)) == 0);
        } else {
            assert((ctx.effective_setup_flags & KIRA_UNP_SETUP_SQPOLL) == 0u);
            if (ctx.backend == KIRA_UNP_BACKEND_EPOLL) {
                assert(ctx.effective_setup_flags == 0u);
                assert(ctx.effective_sqe_flags == 0u);
                assert(!ctx.send_zc_enabled);
                assert(!ctx.has_provided_buf_ring);
            } else {
                assert((ctx.effective_setup_flags & KIRA_UNP_SETUP_REQUIRED_FLAGS) ==
                       KIRA_UNP_SETUP_REQUIRED_FLAGS);
                if (caps.payload_bytes < KIRA_UNP_SEND_ZC_MIN_BYTES) {
                    assert(!ctx.send_zc_enabled);
                }
            }
        }

        /* Fuzz SQE validation */
        uint32_t sqe_flags = next_u32(&rng);
        bool uses_pbuf = (next_u32(&rng) & 1u) != 0u;
        int sqe_rc = kira_unp_validate_sqe(&ctx, sqe_flags, uses_pbuf);
        if (((sqe_flags & KIRA_UNP_SQE_ASYNC) != 0u) &&
            (uses_pbuf || ((sqe_flags & KIRA_UNP_SQE_BUFFER_SELECT) != 0u))) {
            assert(sqe_rc == KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF);
        } else {
            assert(sqe_rc == KIRA_UNP_OK);
        }

        /* Fuzz Landlock mask */
        uint32_t host_abi = next_u32(&rng);
        uint32_t req_mask = next_u32(&rng);
        uint32_t eff = kira_unp_landlock_mask(&ctx, host_abi, req_mask);
        assert((eff & ~KIRA_UNP_LL_ALL_MASK) == 0u);
        assert((eff & ctx.landlock_degraded) == 0u);
        assert((eff | ctx.landlock_degraded) == (req_mask & KIRA_UNP_LL_ALL_MASK));

        /* Fuzz SPA step and latency */
        ctx.spa.quantum_frames = next_u32(&rng);
        ctx.spa.sample_rate_hz = next_u32(&rng);
        uint32_t q = kira_unp_spa_step(&ctx, next_u32(&rng));
        assert(is_valid_spa_quantum(q));
        (void)kira_unp_spa_latency_us(&ctx);
    }
}

static void test_l3_malformed_ring_headers(void) {
    kira_l3_ring_t ring;
    kira_l3_cancel_token_t tok = 0u;
    uint8_t buf[64];
    memset(buf, 0x5Au, sizeof(buf));

    /* NULL and zeroed ring */
    assert(!kira_l3_ring_is_valid(NULL));
    assert(kira_l3_ring_pressure_q7(NULL) == 127);
    assert(kira_l3_ring_backpressure_action(NULL) == KIRA_L3_BP_BACKPRESSURE);
    assert(kira_l3_ring_anomaly_guard_i8(NULL, NULL, 0u, 0u) == 127);
    assert(kira_l3_ring_write(NULL, buf, sizeof(buf)) == 0u);
    assert(kira_l3_ring_read(NULL, buf, sizeof(buf)) == 0u);
    assert(!kira_l3_ring_bridge_send_zc(NULL, NULL));
    assert(kira_l3_ring_csq_insert(NULL, 1ULL, 64u, 0u, &tok) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_cancel_all(NULL) == 0u);
    assert(kira_l3_ring_csq_state(NULL, 1ULL) == KIRA_L3_REQ_EMPTY);

    memset(&ring, 0, sizeof(ring));
    assert(!kira_l3_ring_is_valid(&ring));
    assert(kira_l3_ring_init_huge(NULL, KIRA_L3_RING_MIN_CAP) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_init_huge(&ring, 0u) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_init_huge(&ring, 2048u) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_init_huge(&ring, 4097u) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_init_huge(&ring, SIZE_MAX) == KIRA_UNP_ERR_INVAL);

    /* Initialize valid 4096-byte ring then corrupt each header field */
    assert(kira_l3_ring_init_huge(&ring, KIRA_L3_RING_MIN_CAP) == KIRA_UNP_OK);
    assert(kira_l3_ring_is_valid(&ring));

    /* Wrong magic */
    ring.magic ^= 1u;
    assert(!kira_l3_ring_is_valid(&ring));
    assert(kira_l3_ring_write(&ring, buf, sizeof(buf)) == 0u);
    ring.magic = KIRA_L3_RING_MAGIC;

    /* Zero ring_gen */
    atomic_store_explicit(&ring.ring_gen, 0u, memory_order_relaxed);
    assert(!kira_l3_ring_is_valid(&ring));
    atomic_store_explicit(&ring.ring_gen, 1u, memory_order_relaxed);

    /* Mismatched mask */
    ring.mask ^= 1u;
    assert(!kira_l3_ring_is_valid(&ring));
    ring.mask = ring.cap_bytes - 1u;

    /* Non-power-of-two cap_bytes */
    ring.cap_bytes = 6000u;
    ring.mask = 5999u;
    assert(!kira_l3_ring_is_valid(&ring));
    ring.cap_bytes = KIRA_L3_RING_MIN_CAP;
    ring.mask = KIRA_L3_RING_MIN_CAP - 1u;

    /* Truncated mapped_len and wrapping arena.ptr */
    kira_huge_buf_t saved_arena = ring.arena;
    ring.arena.mapped_len = KIRA_L3_RING_MIN_CAP - 1u;
    if (saved_arena.mapped_len > 0u) {
        assert(!kira_l3_ring_is_valid(&ring));
    }
    ring.arena.ptr = (void *)(uintptr_t)(UINTPTR_MAX - 100u);
    ring.arena.mapped_len = 0u;
    assert(!kira_l3_ring_is_valid(&ring));
    ring.arena = saved_arena;

    /* Corrupted head/tail (tail > head -> modular diff > cap_bytes) */
    atomic_store_explicit(&ring.head, 100u, memory_order_relaxed);
    atomic_store_explicit(&ring.tail, 200u, memory_order_relaxed);
    assert(kira_l3_ring_pressure_q7(&ring) == 127);
    assert(kira_l3_ring_write(&ring, buf, sizeof(buf)) == 0u);
    assert(kira_l3_ring_read(&ring, buf, sizeof(buf)) == 0u);
    assert(!kira_l3_ring_bridge_send_zc(&ring, NULL));

    kira_l3_ring_destroy(&ring);
}

static void test_l3_overflow_wraparound_and_no_4mib_cap(void) {
    /* Verify > 4 MiB ring (8 MiB) works without artificial cap */
    const size_t cap_8m = (size_t)8u * 1024u * 1024u;
    kira_l3_ring_t ring;
    assert(kira_l3_ring_init_huge(&ring, cap_8m) == KIRA_UNP_OK);
    assert(kira_l3_ring_is_valid(&ring));
    assert(ring.cap_bytes == cap_8m);

    /* Exercise SIZE_MAX modular index wraparound */
    uint8_t tx[512];
    uint8_t rx[512];
    for (size_t i = 0u; i < sizeof(tx); i++) {
        tx[i] = (uint8_t)(i ^ 0xA5u);
    }
    atomic_store_explicit(&ring.head, SIZE_MAX - 255u, memory_order_relaxed);
    atomic_store_explicit(&ring.tail, SIZE_MAX - 255u, memory_order_relaxed);

    assert(kira_l3_ring_write(&ring, tx, sizeof(tx)) == sizeof(tx));
    assert(kira_l3_ring_pressure_q7(&ring) == 0);
    assert(kira_l3_ring_read(&ring, rx, sizeof(rx)) == sizeof(rx));
    assert(memcmp(tx, rx, sizeof(tx)) == 0);
    assert(atomic_load_explicit(&ring.head, memory_order_relaxed) == (size_t)256u);
    assert(atomic_load_explicit(&ring.tail, memory_order_relaxed) == (size_t)256u);

    kira_l3_ring_destroy(&ring);
}

static void test_l3_csq_crafted_tokens_and_saturation(void) {
    kira_l3_ring_t ring;
    assert(kira_l3_ring_init_huge(&ring, KIRA_L3_RING_MIN_CAP) == KIRA_UNP_OK);

    uint32_t rgen = atomic_load_explicit(&ring.ring_gen, memory_order_acquire);
    assert(rgen != 0u);

    /* Crafted tokens: 0, wrong ring_gen, out-of-range slot, zero slot_gen */
    assert(kira_l3_ring_csq_acquire(&ring, 0u) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_complete(&ring, 0u, 0) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_cancel(&ring, 0u) == KIRA_UNP_ERR_INVAL);

    kira_l3_cancel_token_t bad_rgen =
        ((uint64_t)1u << KIRA_L3_CSQ_GEN_SHIFT) | (uint64_t)(rgen + 1u);
    assert(kira_l3_ring_csq_acquire(&ring, bad_rgen) == KIRA_UNP_ERR_STALE);
    assert(kira_l3_ring_csq_complete(&ring, bad_rgen, 0) == KIRA_UNP_ERR_STALE);
    assert(kira_l3_ring_csq_cancel(&ring, bad_rgen) == KIRA_UNP_ERR_STALE);
    assert(kira_l3_ring_csq_state(&ring, bad_rgen) == KIRA_L3_REQ_EMPTY);

    kira_l3_cancel_token_t bad_idx =
        ((uint64_t)1u << KIRA_L3_CSQ_GEN_SHIFT) |
        ((uint64_t)KIRA_L3_CSQ_SLOTS << KIRA_L3_CSQ_SLOT_SHIFT) |
        (uint64_t)rgen;
    assert(kira_l3_ring_csq_acquire(&ring, bad_idx) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_complete(&ring, bad_idx, 0) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_cancel(&ring, bad_idx) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_state(&ring, bad_idx) == KIRA_L3_REQ_EMPTY);

    kira_l3_cancel_token_t zero_sgen = (uint64_t)rgen; /* slot_gen == 0 */
    assert(kira_l3_ring_csq_acquire(&ring, zero_sgen) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_complete(&ring, zero_sgen, 0) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_cancel(&ring, zero_sgen) == KIRA_UNP_ERR_INVAL);
    assert(kira_l3_ring_csq_state(&ring, zero_sgen) == KIRA_L3_REQ_EMPTY);

    /* Saturating decrement when csq_inflight is corrupted to 0 */
    kira_l3_cancel_token_t tok = 0u;
    assert(kira_l3_ring_csq_insert(&ring, 0x1ULL, 64u, 0u, &tok) == KIRA_UNP_OK);
    atomic_store_explicit(&ring.csq_inflight, 0u, memory_order_relaxed);
    assert(kira_l3_ring_csq_complete(&ring, tok, 64) == KIRA_UNP_OK);
    assert(atomic_load_explicit(&ring.csq_inflight, memory_order_relaxed) == 0u);

    /* Saturating increment when csq_inflight and csq_canceled_total are UINT32_MAX */
    atomic_store_explicit(&ring.csq_inflight, UINT32_MAX, memory_order_relaxed);
    atomic_store_explicit(&ring.csq_canceled_total, UINT32_MAX, memory_order_relaxed);
    assert(kira_l3_ring_csq_insert(&ring, 0x2ULL, 64u, 0u, &tok) == KIRA_UNP_OK);
    assert(atomic_load_explicit(&ring.csq_inflight, memory_order_relaxed) == UINT32_MAX);
    assert(kira_l3_ring_csq_cancel(&ring, tok) == KIRA_UNP_OK);
    assert(atomic_load_explicit(&ring.csq_canceled_total, memory_order_relaxed) == UINT32_MAX);

    /* 24-bit slot generation wraparound: GEN_MASK -> 1 (never 0) */
    uint64_t max_gen_empty =
        (KIRA_L3_CSQ_GEN_MASK << KIRA_L3_CSQ_GEN_SHIFT) | (uint64_t)KIRA_L3_REQ_COMPLETED;
    atomic_store_explicit(&ring.csq_slots[0].state_gen, max_gen_empty, memory_order_relaxed);
    for (uint32_t i = 1u; i < KIRA_L3_CSQ_SLOTS; i++) {
        uint64_t busy =
            ((uint64_t)1u << KIRA_L3_CSQ_GEN_SHIFT) |
            ((uint64_t)i << KIRA_L3_CSQ_SLOT_SHIFT) |
            (uint64_t)KIRA_L3_REQ_QUEUED;
        atomic_store_explicit(&ring.csq_slots[i].state_gen, busy, memory_order_relaxed);
    }
    assert(kira_l3_ring_csq_insert(&ring, 0x3ULL, 64u, 0u, &tok) == KIRA_UNP_OK);
    assert(((tok >> KIRA_L3_CSQ_GEN_SHIFT) & KIRA_L3_CSQ_GEN_MASK) == 1ULL);
    assert(kira_l3_ring_csq_state(&ring, tok) == KIRA_L3_REQ_QUEUED);

    kira_l3_ring_destroy(&ring);
}

static void test_l3_deterministic_fuzz(void) {
    uint64_t rng = FUZZ_SEED ^ 0xA5A55A5A12345678ULL;
    kira_l3_ring_t ring;
    assert(kira_l3_ring_init_huge(&ring, 16384u) == KIRA_UNP_OK);

    kira_l3_cancel_token_t tokens[KIRA_L3_CSQ_SLOTS];
    memset(tokens, 0, sizeof(tokens));

    uint8_t wbuf[1024];
    uint8_t rbuf[1024];
    uint8_t expected_next = 0u;
    uint8_t write_next = 0u;

    for (uint32_t i = 0u; i < 2000u; i++) {
        uint32_t op = next_u32(&rng) % 5u;
        if (op == 0u) {
            size_t len = (size_t)(next_u32(&rng) % sizeof(wbuf));
            for (size_t j = 0u; j < len; j++) {
                wbuf[j] = (uint8_t)(write_next + (uint8_t)j);
            }
            size_t wrote = kira_l3_ring_write(&ring, wbuf, len);
            write_next = (uint8_t)(write_next + (uint8_t)wrote);
        } else if (op == 1u) {
            size_t len = (size_t)(next_u32(&rng) % sizeof(rbuf));
            size_t got = kira_l3_ring_read(&ring, rbuf, len);
            for (size_t j = 0u; j < got; j++) {
                assert(rbuf[j] == (uint8_t)(expected_next + (uint8_t)j));
            }
            expected_next = (uint8_t)(expected_next + (uint8_t)got);
        } else if (op == 2u) {
            kira_l3_cancel_token_t t = 0u;
            int rc = kira_l3_ring_csq_insert(&ring, (uint64_t)i, next_u32(&rng), 0u, &t);
            if (rc == KIRA_UNP_OK) {
                uint32_t idx = (uint32_t)((t >> KIRA_L3_CSQ_SLOT_SHIFT) & 0xFFu);
                assert(idx < KIRA_L3_CSQ_SLOTS);
                tokens[idx] = t;
            }
        } else if (op == 3u) {
            uint32_t idx = next_u32(&rng) % KIRA_L3_CSQ_SLOTS;
            if (tokens[idx] != 0u) {
                (void)kira_l3_ring_csq_acquire(&ring, tokens[idx]);
            }
        } else {
            uint32_t idx = next_u32(&rng) % KIRA_L3_CSQ_SLOTS;
            if (tokens[idx] != 0u) {
                if ((next_u32(&rng) & 1u) != 0u) {
                    (void)kira_l3_ring_csq_complete(&ring, tokens[idx], 0);
                } else {
                    (void)kira_l3_ring_csq_cancel(&ring, tokens[idx]);
                }
            }
        }

        int8_t q7 = kira_l3_ring_pressure_q7(&ring);
        assert(q7 >= 0);
        int8_t guard = kira_l3_ring_anomaly_guard_i8(&ring, NULL, next_u32(&rng), next_u32(&rng));
        assert(guard >= 0);
        assert(atomic_load_explicit(&ring.csq_inflight, memory_order_relaxed) <= KIRA_L3_CSQ_SLOTS);
    }

    kira_l3_ring_destroy(&ring);
}

static void test_l3_anomaly_guard_ctx_invariants(void) {
    kira_unp_ctx_t ctx;
    kira_unp_caps_t caps;
    kira_l3_ring_t ring;

    assert(kira_unp_init(&ctx) == KIRA_UNP_OK);
    assert(kira_l3_ring_init_huge(&ring, KIRA_L3_RING_MIN_CAP) == KIRA_UNP_OK);

    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_registered_ring = true;
    caps.has_send_zc = true;
    caps.payload_bytes = KIRA_UNP_SEND_ZC_MIN_BYTES;
    caps.landlock_abi = 6u; /* TSYNC degraded */
    assert(kira_unp_select_backend(&ctx, &caps) == KIRA_UNP_OK);

    /* Valid ctx + 4096 B payload + degraded TSYNC (+12) < block threshold */
    int8_t ok_score = kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, 4096u);
    assert(ok_score >= 12 && ok_score < KIRA_L3_Q7_ANOMALY_BLOCK);

    /* Sub-4 KiB payload when send_zc_enabled adds +32 */
    assert(kira_l3_ring_anomaly_guard_i8(&ring, &ctx, 0u, 64u) >= 44);

    /* Tampered ctx: SQPOLL, missing required flags, bad magic -> fail-closed 127 */
    kira_unp_ctx_t bad = ctx;
    bad.effective_setup_flags |= KIRA_UNP_SETUP_SQPOLL;
    assert(kira_l3_ring_anomaly_guard_i8(&ring, &bad, 0u, 4096u) == 127);

    bad = ctx;
    bad.effective_setup_flags &= ~KIRA_UNP_SETUP_DEFER_TASKRUN;
    assert(kira_l3_ring_anomaly_guard_i8(&ring, &bad, 0u, 4096u) == 127);

    bad = ctx;
    bad.magic ^= 1u;
    assert(kira_l3_ring_anomaly_guard_i8(&ring, &bad, 0u, 4096u) == 127);

    /* IOSQE_ASYNC + provided buffer ring -> fail-closed 127 */
    bad = ctx;
    bad.has_provided_buf_ring = true;
    assert(kira_l3_ring_anomaly_guard_i8(&ring, &bad, KIRA_UNP_SQE_ASYNC, 4096u) == 127);

    kira_l3_ring_destroy(&ring);
}

int main(void) {
    assert(kira_unp_selftest() == KIRA_UNP_OK);
    test_null_and_malformed_ctx();
    test_backend_invariants_and_state_reset();
    test_spa_overflow_and_repair();
    test_deterministic_fuzz();
    test_l3_malformed_ring_headers();
    test_l3_overflow_wraparound_and_no_4mib_cap();
    test_l3_csq_crafted_tokens_and_saturation();
    test_l3_deterministic_fuzz();
    test_l3_anomaly_guard_ctx_invariants();

    printf("test_adversarial_io: PASS (selftest + targeted + %u fuzz iterations + L3 ring/CSQ)\n",
           FUZZ_ITERATIONS);
    return 0;
}
