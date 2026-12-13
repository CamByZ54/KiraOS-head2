#include "kira_wl_fifo_lock.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

static void test_wp_fifo_ring(void) {
    /* NULL-safety checks */
    kira_fifo_init(NULL);
    assert(kira_fifo_set_barrier(NULL) == -1);
    assert(!kira_fifo_wait_barrier(NULL));
    assert(kira_fifo_commit_frame(NULL, 1U, 1U) == -1);
    assert(kira_fifo_retire_frame(NULL, NULL, NULL) == -1);

    kira_fifo_ring_t ring;
    kira_fifo_init(&ring);
    assert(ring.head == 0U);
    assert(ring.tail == 0U);
    assert(ring.count == 0U);
    assert(!ring.barrier_armed);
    assert(!kira_fifo_wait_barrier(&ring));
    assert(ring.gpu_idle_skips == 0U);

    /* Idle retire on empty ring increments GPU-skip counter */
    uint64_t sid = 0xDEADBEEFULL;
    uint64_t seq = 0xCAFEBABEULL;
    assert(kira_fifo_retire_frame(&ring, &sid, &seq) == 0);
    assert(ring.gpu_idle_skips == 1U);
    assert(ring.count == 0U);
    assert(sid == 0xDEADBEEFULL);
    assert(seq == 0xCAFEBABEULL);

    /* Arming barrier on empty ring and retiring idle clears barrier & counts skip */
    assert(kira_fifo_set_barrier(&ring) == 0);
    assert(kira_fifo_wait_barrier(&ring));
    assert(kira_fifo_retire_frame(&ring, NULL, NULL) == 0);
    assert(ring.gpu_idle_skips == 2U);
    assert(!kira_fifo_wait_barrier(&ring));

    /* Fill all 4 ring slots */
    for (uint64_t i = 0U; i < KIRA_FIFO_RING_SLOTS; ++i) {
        assert(kira_fifo_commit_frame(&ring, 100U + i, 1000U + i) == 0);
        assert(ring.count == (uint8_t)(i + 1U));
    }
    assert(ring.count == 4U);

    /* 5th commit must be rejected (overflow protection at count == 4) */
    assert(kira_fifo_commit_frame(&ring, 999U, 9999U) == -1);
    assert(ring.count == 4U);
    assert(ring.gpu_idle_skips == 2U);

    /* Arm barrier and verify wait_barrier remains true until drained */
    assert(kira_fifo_set_barrier(&ring) == 0);
    assert(kira_fifo_wait_barrier(&ring));

    for (uint64_t i = 0U; i < KIRA_FIFO_RING_SLOTS; ++i) {
        sid = 0U;
        seq = 0U;
        assert(kira_fifo_retire_frame(&ring, &sid, &seq) == 1);
        assert(sid == 100U + i);
        assert(seq == 1000U + i);
        assert(ring.count == (uint8_t)(KIRA_FIFO_RING_SLOTS - 1U - i));
        if (ring.count > 0U) {
            assert(kira_fifo_wait_barrier(&ring));
        } else {
            assert(!kira_fifo_wait_barrier(&ring));
        }
    }

    /* Ring wrap-around fill, overflow rejection, retire order, and idle skip */
    assert(kira_fifo_commit_frame(&ring, 200U, 2000U) == 0);
    assert(kira_fifo_commit_frame(&ring, 201U, 2001U) == 0);
    assert(kira_fifo_retire_frame(&ring, &sid, &seq) == 1);
    assert(sid == 200U && seq == 2000U);
    assert(ring.count == 1U);

    assert(kira_fifo_commit_frame(&ring, 202U, 2002U) == 0);
    assert(kira_fifo_commit_frame(&ring, 203U, 2003U) == 0);
    assert(kira_fifo_commit_frame(&ring, 204U, 2004U) == 0);
    assert(ring.count == 4U);
    assert(kira_fifo_commit_frame(&ring, 205U, 2005U) == -1);
    assert(ring.count == 4U);

    for (uint64_t expected = 201U; expected <= 204U; ++expected) {
        assert(kira_fifo_retire_frame(&ring, &sid, &seq) == 1);
        assert(sid == expected);
        assert(seq == 1800U + expected);
    }
    assert(ring.count == 0U);
    assert(kira_fifo_retire_frame(&ring, NULL, NULL) == 0);
    assert(ring.gpu_idle_skips == 3U);
}

static void test_ext_session_lock_failclosed(void) {
    /* NULL-safety checks */
    kira_slock_init(NULL);
    assert(kira_slock_authorize_client(NULL, 4242) == -1);
    assert(kira_slock_request_lock(NULL, 4242) == -1);
    kira_slock_client_died(NULL);
    assert(kira_slock_unlock(NULL, 4242) == -1);
    assert(!kira_slock_screencopy_allowed(NULL));

    kira_slock_ctx_t ctx;
    kira_slock_init(&ctx);
    assert(ctx.state == KIRA_SLOCK_UNLOCKED);
    assert(ctx.authorized_pid == 0);
    assert(!ctx.vt_switch_locked);
    assert(ctx.screencopy_blocks == 0U);
    assert(ctx.unauthorized_rejects == 0U);
    assert(kira_slock_screencopy_allowed(&ctx));
    assert(ctx.screencopy_blocks == 0U);

    /* Invalid PIDs rejected */
    assert(kira_slock_authorize_client(&ctx, 0) == -1);
    assert(kira_slock_authorize_client(&ctx, -42) == -1);
    assert(ctx.unauthorized_rejects == 2U);

    /* Lock request before authorization rejected */
    assert(kira_slock_request_lock(&ctx, 1111) == -1);
    assert(ctx.state == KIRA_SLOCK_UNLOCKED);
    assert(!ctx.vt_switch_locked);
    assert(ctx.unauthorized_rejects == 3U);

    /* client_died while UNLOCKED is a no-op */
    kira_slock_client_died(&ctx);
    assert(ctx.state == KIRA_SLOCK_UNLOCKED);
    assert(!ctx.vt_switch_locked);

    /* Authorize lockscreen PID 4242 */
    assert(kira_slock_authorize_client(&ctx, 4242) == 0);
    assert(ctx.authorized_pid == 4242);

    /* Unauthorized PID cannot lock */
    assert(kira_slock_request_lock(&ctx, 9999) == -1);
    assert(ctx.state == KIRA_SLOCK_UNLOCKED);
    assert(!ctx.vt_switch_locked);
    assert(ctx.unauthorized_rejects == 4U);

    /* Unlock fails while already UNLOCKED */
    assert(kira_slock_unlock(&ctx, 4242) == -1);
    assert(ctx.state == KIRA_SLOCK_UNLOCKED);

    /* Authorized PID locks and sets vt_switch_locked */
    assert(kira_slock_request_lock(&ctx, 4242) == 0);
    assert(ctx.state == KIRA_SLOCK_LOCKED);
    assert(ctx.vt_switch_locked);

    /* Hijacking authorization while LOCKED is rejected */
    assert(kira_slock_authorize_client(&ctx, 9999) == -1);
    assert(ctx.authorized_pid == 4242);
    assert(ctx.unauthorized_rejects == 5U);

    /* Screencopy blocked while LOCKED */
    assert(!kira_slock_screencopy_allowed(&ctx));
    assert(ctx.screencopy_blocks == 1U);

    /* Unauthorized PID cannot unlock */
    assert(kira_slock_unlock(&ctx, 9999) == -1);
    assert(ctx.state == KIRA_SLOCK_LOCKED);
    assert(ctx.vt_switch_locked);
    assert(ctx.unauthorized_rejects == 6U);

    /* Authorized unlock restores UNLOCKED and allows screencopy */
    assert(kira_slock_unlock(&ctx, 4242) == 0);
    assert(ctx.state == KIRA_SLOCK_UNLOCKED);
    assert(!ctx.vt_switch_locked);
    assert(kira_slock_screencopy_allowed(&ctx));
    assert(ctx.screencopy_blocks == 1U);

    /* Re-lock, then simulate lockscreen crash -> DEAD_FAILCLOSED */
    assert(kira_slock_request_lock(&ctx, 4242) == 0);
    assert(ctx.state == KIRA_SLOCK_LOCKED);
    assert(ctx.vt_switch_locked);

    kira_slock_client_died(&ctx);
    assert(ctx.state == KIRA_SLOCK_DEAD_FAILCLOSED);
    assert(ctx.vt_switch_locked);

    /* Screencopy remains blocked and unlock is rejected in DEAD_FAILCLOSED */
    assert(!kira_slock_screencopy_allowed(&ctx));
    assert(ctx.screencopy_blocks == 2U);
    assert(kira_slock_unlock(&ctx, 4242) == -1);
    assert(kira_slock_unlock(&ctx, 9999) == -1);
    assert(ctx.state == KIRA_SLOCK_DEAD_FAILCLOSED);
    assert(ctx.vt_switch_locked);
    assert(ctx.unauthorized_rejects == 7U);

    /* P0 Fail-Closed Invariant: DEAD_FAILCLOSED must reject re-auth & re-lock bypass */
    assert(kira_slock_authorize_client(&ctx, 5151) == -1);
    assert(kira_slock_request_lock(&ctx, 5151) == -1);
    assert(ctx.state == KIRA_SLOCK_DEAD_FAILCLOSED);
    assert(ctx.vt_switch_locked);
    assert(!kira_slock_screencopy_allowed(&ctx));
    assert(ctx.screencopy_blocks == 3U);
}

static void test_pipewire_quantum_and_irq_rate(void) {
    uint32_t q_gaming = kira_pw_quantum_for_mode(KIRA_PW_MODE_GAMING);
    uint32_t q_normal = kira_pw_quantum_for_mode(KIRA_PW_MODE_NORMAL);
    uint32_t q_battery = kira_pw_quantum_for_mode(KIRA_PW_MODE_BATTERY);

    assert(q_gaming == 256U);
    assert(q_normal == 1024U);
    assert(q_battery == 2048U);
    assert(kira_pw_quantum_for_mode((kira_pw_qmode_t)99) == 1024U);

    uint32_t irq_gaming_x10 = kira_pw_irq_rate_x10(48000U, q_gaming);
    uint32_t irq_normal_x10 = kira_pw_irq_rate_x10(48000U, q_normal);
    uint32_t irq_battery_x10 = kira_pw_irq_rate_x10(48000U, q_battery);

    assert(irq_gaming_x10 == 1875U);
    assert(irq_normal_x10 == 468U);
    assert(irq_battery_x10 == 234U);
    assert(irq_gaming_x10 / irq_battery_x10 == 8U);
    assert(q_battery / q_gaming == 8U);
    assert(kira_pw_irq_rate_x10(48000U, 0U) == 0U);
}

int main(void) {
    test_wp_fifo_ring();
    test_ext_session_lock_failclosed();
    test_pipewire_quantum_and_irq_rate();
    assert(kira_wl_fifo_lock_selftest() == 0);

    printf("PASS: test_wl_fifo_lock (all Wave 21 L2 assertions passed)\n");
    return 0;
}
