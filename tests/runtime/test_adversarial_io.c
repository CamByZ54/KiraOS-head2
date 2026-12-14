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

int main(void) {
    assert(kira_unp_selftest() == KIRA_UNP_OK);
    test_null_and_malformed_ctx();
    test_backend_invariants_and_state_reset();
    test_spa_overflow_and_repair();
    test_deterministic_fuzz();

    printf("test_adversarial_io: PASS (selftest + targeted + %u fuzz iterations)\n",
           FUZZ_ITERATIONS);
    return 0;
}
