#ifndef KIRA_WL_FIFO_LOCK_H
#define KIRA_WL_FIFO_LOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Wave 21 L2 (Kira-WaylandFifoLock)
 * Pure C11, zero external libraries, zero dynamic heap allocation,
 * zero wp_commit_timing_v1 timerfd (deferred per Critic C2).
 * ========================================================================= */

/* -------------------------------------------------------------------------
 * 1. wp_fifo_v1 4-slot frame-pacing ring
 * ------------------------------------------------------------------------- */
#define KIRA_FIFO_RING_SLOTS 4U

typedef struct {
    uint64_t surface_ids[KIRA_FIFO_RING_SLOTS];
    uint64_t commit_seq[KIRA_FIFO_RING_SLOTS];
    uint8_t head;
    uint8_t tail;
    uint8_t count;
    bool barrier_armed;
    uint32_t gpu_idle_skips;
} kira_fifo_ring_t;

void kira_fifo_init(kira_fifo_ring_t *ring);
int kira_fifo_set_barrier(kira_fifo_ring_t *ring);
bool kira_fifo_wait_barrier(const kira_fifo_ring_t *ring);
int kira_fifo_commit_frame(kira_fifo_ring_t *ring,
                           uint64_t surface_id,
                           uint64_t commit_seq);
int kira_fifo_retire_frame(kira_fifo_ring_t *ring,
                           uint64_t *out_surface_id,
                           uint64_t *out_commit_seq);

/* -------------------------------------------------------------------------
 * 2. Fail-closed ext-session-lock-v1 state machine
 * ------------------------------------------------------------------------- */
typedef enum {
    KIRA_SLOCK_UNLOCKED = 0,
    KIRA_SLOCK_LOCKING = 1,
    KIRA_SLOCK_LOCKED = 2,
    KIRA_SLOCK_DEAD_FAILCLOSED = 3
} kira_slock_state_t;

typedef struct {
    kira_slock_state_t state;
    int32_t authorized_pid;
    bool vt_switch_locked;
    uint32_t screencopy_blocks;
    uint32_t unauthorized_rejects;
} kira_slock_ctx_t;

void kira_slock_init(kira_slock_ctx_t *ctx);
int kira_slock_authorize_client(kira_slock_ctx_t *ctx, int32_t pid);
int kira_slock_request_lock(kira_slock_ctx_t *ctx, int32_t caller_pid);
void kira_slock_client_died(kira_slock_ctx_t *ctx);
int kira_slock_unlock(kira_slock_ctx_t *ctx, int32_t caller_pid);
bool kira_slock_screencopy_allowed(kira_slock_ctx_t *ctx);

/* -------------------------------------------------------------------------
 * 3. PipeWire 3-state adaptive quantum policy
 * ------------------------------------------------------------------------- */
typedef enum {
    KIRA_PW_MODE_GAMING = 0,
    KIRA_PW_MODE_NORMAL = 1,
    KIRA_PW_MODE_BATTERY = 2
} kira_pw_qmode_t;

uint32_t kira_pw_quantum_for_mode(kira_pw_qmode_t mode);
uint32_t kira_pw_irq_rate_x10(uint32_t sample_rate_hz, uint32_t quantum);

/* -------------------------------------------------------------------------
 * 4. Built-in self-test
 * ------------------------------------------------------------------------- */
int kira_wl_fifo_lock_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WL_FIFO_LOCK_H */
