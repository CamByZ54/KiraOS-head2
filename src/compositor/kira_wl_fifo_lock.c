#include "kira_wl_fifo_lock.h"

#include <string.h>

/* =========================================================================
 * 1. wp_fifo_v1 4-slot frame-pacing ring
 * ========================================================================= */

void kira_fifo_init(kira_fifo_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    memset(ring, 0, sizeof(*ring));
}

int kira_fifo_set_barrier(kira_fifo_ring_t *ring) {
    if (ring == NULL) {
        return -1;
    }
    ring->barrier_armed = true;
    return 0;
}

bool kira_fifo_wait_barrier(const kira_fifo_ring_t *ring) {
    if (ring == NULL) {
        return false;
    }
    return ring->barrier_armed;
}

int kira_fifo_commit_frame(kira_fifo_ring_t *ring,
                           uint64_t surface_id,
                           uint64_t commit_seq) {
    if (ring == NULL || ring->count >= KIRA_FIFO_RING_SLOTS) {
        return -1;
    }
    ring->surface_ids[ring->tail] = surface_id;
    ring->commit_seq[ring->tail] = commit_seq;
    ring->tail = (uint8_t)((ring->tail + 1U) % KIRA_FIFO_RING_SLOTS);
    ring->count++;
    return 0;
}

int kira_fifo_retire_frame(kira_fifo_ring_t *ring,
                           uint64_t *out_surface_id,
                           uint64_t *out_commit_seq) {
    if (ring == NULL) {
        return -1;
    }
    if (ring->count == 0U) {
        ring->barrier_armed = false;
        ring->gpu_idle_skips++;
        return 0;
    }

    if (out_surface_id != NULL) {
        *out_surface_id = ring->surface_ids[ring->head];
    }
    if (out_commit_seq != NULL) {
        *out_commit_seq = ring->commit_seq[ring->head];
    }

    ring->surface_ids[ring->head] = 0U;
    ring->commit_seq[ring->head] = 0U;
    ring->head = (uint8_t)((ring->head + 1U) % KIRA_FIFO_RING_SLOTS);
    ring->count--;

    if (ring->count == 0U) {
        ring->barrier_armed = false;
    }
    return 1;
}

/* =========================================================================
 * 2. Fail-closed ext-session-lock-v1 state machine
 * ========================================================================= */

void kira_slock_init(kira_slock_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = KIRA_SLOCK_UNLOCKED;
}

int kira_slock_authorize_client(kira_slock_ctx_t *ctx, int32_t pid) {
    if (ctx == NULL) {
        return -1;
    }
    if (pid <= 0) {
        ctx->unauthorized_rejects++;
        return -1;
    }
    if (ctx->state == KIRA_SLOCK_DEAD_FAILCLOSED ||
        ((ctx->state == KIRA_SLOCK_LOCKING || ctx->state == KIRA_SLOCK_LOCKED) &&
         ctx->authorized_pid != pid)) {
        ctx->unauthorized_rejects++;
        return -1;
    }
    ctx->authorized_pid = pid;
    return 0;
}

int kira_slock_request_lock(kira_slock_ctx_t *ctx, int32_t caller_pid) {
    if (ctx == NULL) {
        return -1;
    }
    if (ctx->state != KIRA_SLOCK_UNLOCKED ||
        caller_pid <= 0 || ctx->authorized_pid <= 0 ||
        caller_pid != ctx->authorized_pid) {
        ctx->unauthorized_rejects++;
        return -1;
    }
    ctx->state = KIRA_SLOCK_LOCKING;
    ctx->vt_switch_locked = true;
    ctx->state = KIRA_SLOCK_LOCKED;
    return 0;
}

void kira_slock_client_died(kira_slock_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->state == KIRA_SLOCK_LOCKED || ctx->state == KIRA_SLOCK_LOCKING) {
        ctx->state = KIRA_SLOCK_DEAD_FAILCLOSED;
        ctx->vt_switch_locked = true;
    }
}

int kira_slock_unlock(kira_slock_ctx_t *ctx, int32_t caller_pid) {
    if (ctx == NULL) {
        return -1;
    }
    if (caller_pid <= 0 || ctx->authorized_pid <= 0 ||
        caller_pid != ctx->authorized_pid) {
        ctx->unauthorized_rejects++;
        return -1;
    }
    if (ctx->state != KIRA_SLOCK_LOCKED) {
        return -1;
    }
    ctx->vt_switch_locked = false;
    ctx->state = KIRA_SLOCK_UNLOCKED;
    return 0;
}

bool kira_slock_screencopy_allowed(kira_slock_ctx_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    if (ctx->state == KIRA_SLOCK_UNLOCKED) {
        return true;
    }
    ctx->screencopy_blocks++;
    return false;
}

/* =========================================================================
 * 3. PipeWire 3-state adaptive quantum policy
 * ========================================================================= */

uint32_t kira_pw_quantum_for_mode(kira_pw_qmode_t mode) {
    switch (mode) {
    case KIRA_PW_MODE_GAMING:
        return 256U;
    case KIRA_PW_MODE_NORMAL:
        return 1024U;
    case KIRA_PW_MODE_BATTERY:
        return 2048U;
    default:
        return 1024U;
    }
}

uint32_t kira_pw_irq_rate_x10(uint32_t sample_rate_hz, uint32_t quantum) {
    if (quantum == 0U) {
        return 0U;
    }
    return (uint32_t)(((uint64_t)sample_rate_hz * 10ULL) / (uint64_t)quantum);
}

/* =========================================================================
 * 4. Built-in self-test
 * ========================================================================= */

int kira_wl_fifo_lock_selftest(void) {
    /* --- Test 1: wp_fifo_v1 4-slot frame-pacing ring --- */
    kira_fifo_ring_t ring;
    kira_fifo_init(&ring);

    if (ring.count != 0U || ring.head != 0U || ring.tail != 0U ||
        ring.barrier_armed || ring.gpu_idle_skips != 0U) {
        return -1;
    }

    /* Retiring on an empty ring increments gpu_idle_skips without waking GPU */
    if (kira_fifo_retire_frame(&ring, NULL, NULL) != 0 ||
        ring.gpu_idle_skips != 1U) {
        return -2;
    }

    /* Fill all 4 slots */
    for (uint64_t i = 0U; i < KIRA_FIFO_RING_SLOTS; i++) {
        if (kira_fifo_commit_frame(&ring, 100U + i, 1000U + i) != 0) {
            return -3;
        }
    }
    /* 5th commit must fail (-1) because ring is full */
    if (kira_fifo_commit_frame(&ring, 999U, 9999U) != -1 ||
        ring.count != KIRA_FIFO_RING_SLOTS) {
        return -4;
    }

    /* Arm barrier and verify wait_barrier */
    if (kira_fifo_set_barrier(&ring) != 0 || !kira_fifo_wait_barrier(&ring)) {
        return -5;
    }

    /* Retire first 3 frames in FIFO order; barrier remains armed until empty */
    for (uint64_t i = 0U; i < KIRA_FIFO_RING_SLOTS - 1U; i++) {
        uint64_t sid = 0U;
        uint64_t seq = 0U;
        if (kira_fifo_retire_frame(&ring, &sid, &seq) != 1 ||
            sid != (100U + i) || seq != (1000U + i) ||
            !kira_fifo_wait_barrier(&ring)) {
            return -6;
        }
    }

    /* Retire 4th (final) frame: ring becomes empty and barrier clears */
    {
        uint64_t sid = 0U;
        uint64_t seq = 0U;
        if (kira_fifo_retire_frame(&ring, &sid, &seq) != 1 ||
            sid != 103U || seq != 1003U || ring.count != 0U ||
            kira_fifo_wait_barrier(&ring)) {
            return -7;
        }
    }

    /* Wrap-around commit & retire */
    if (kira_fifo_commit_frame(&ring, 42U, 77U) != 0) {
        return -8;
    }
    {
        uint64_t sid = 0U;
        uint64_t seq = 0U;
        if (kira_fifo_retire_frame(&ring, &sid, &seq) != 1 ||
            sid != 42U || seq != 77U || ring.count != 0U) {
            return -9;
        }
    }

    /* --- Test 2: Fail-closed ext-session-lock-v1 state machine --- */
    kira_slock_ctx_t slock;
    kira_slock_init(&slock);

    if (slock.state != KIRA_SLOCK_UNLOCKED || slock.vt_switch_locked ||
        !kira_slock_screencopy_allowed(&slock)) {
        return -10;
    }

    /* Reject invalid PIDs (<= 0) */
    if (kira_slock_authorize_client(&slock, 0) != -1 ||
        kira_slock_authorize_client(&slock, -5) != -1 ||
        slock.unauthorized_rejects != 2U) {
        return -11;
    }

    /* Reject lock request before authorization */
    if (kira_slock_request_lock(&slock, 1234) != -1 ||
        slock.unauthorized_rejects != 3U) {
        return -12;
    }

    /* Authorize legitimate lockscreen PID */
    if (kira_slock_authorize_client(&slock, 4242) != 0 ||
        slock.authorized_pid != 4242) {
        return -13;
    }

    /* Reject unauthorized caller PID */
    if (kira_slock_request_lock(&slock, 9999) != -1 ||
        slock.state != KIRA_SLOCK_UNLOCKED ||
        slock.unauthorized_rejects != 4U) {
        return -14;
    }

    /* Authorized lock succeeds */
    if (kira_slock_request_lock(&slock, 4242) != 0 ||
        slock.state != KIRA_SLOCK_LOCKED || !slock.vt_switch_locked) {
        return -15;
    }

    /* Screencopy blocked while locked */
    if (kira_slock_screencopy_allowed(&slock) || slock.screencopy_blocks != 1U) {
        return -16;
    }

    /* Unauthorized unlock rejected */
    if (kira_slock_unlock(&slock, 9999) != -1 ||
        slock.state != KIRA_SLOCK_LOCKED || !slock.vt_switch_locked ||
        slock.unauthorized_rejects != 5U) {
        return -17;
    }

    /* Authorized unlock succeeds */
    if (kira_slock_unlock(&slock, 4242) != 0 ||
        slock.state != KIRA_SLOCK_UNLOCKED || slock.vt_switch_locked ||
        !kira_slock_screencopy_allowed(&slock)) {
        return -18;
    }

    /* Re-lock and simulate lockscreen crash -> fail-closed */
    if (kira_slock_request_lock(&slock, 4242) != 0) {
        return -19;
    }
    kira_slock_client_died(&slock);
    if (slock.state != KIRA_SLOCK_DEAD_FAILCLOSED || !slock.vt_switch_locked) {
        return -20;
    }

    /* Screencopy remains blocked and unlock fails in DEAD_FAILCLOSED */
    if (kira_slock_screencopy_allowed(&slock) || slock.screencopy_blocks != 2U ||
        kira_slock_unlock(&slock, 4242) != -1 ||
        slock.state != KIRA_SLOCK_DEAD_FAILCLOSED || !slock.vt_switch_locked) {
        return -21;
    }

    /* --- Test 3: PipeWire 3-state adaptive quantum policy --- */
    if (kira_pw_quantum_for_mode(KIRA_PW_MODE_GAMING) != 256U ||
        kira_pw_quantum_for_mode(KIRA_PW_MODE_NORMAL) != 1024U ||
        kira_pw_quantum_for_mode(KIRA_PW_MODE_BATTERY) != 2048U) {
        return -22;
    }
    if (kira_pw_irq_rate_x10(48000U, 256U) != 1875U ||
        kira_pw_irq_rate_x10(48000U, 1024U) != 468U ||
        kira_pw_irq_rate_x10(48000U, 2048U) != 234U ||
        kira_pw_irq_rate_x10(48000U, 0U) != 0U) {
        return -23;
    }

    return 0;
}
