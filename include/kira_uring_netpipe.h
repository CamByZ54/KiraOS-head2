#ifndef KIRA_URING_NETPIPE_H
#define KIRA_URING_NETPIPE_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS Kira-UringNetPipe
 *
 * Pure ISO C11, 0 B static .bss (all state in caller-owned kira_unp_ctx_t and
 * kira_l3_ring_t), zero libm/float dependencies, 0 >= 64 KiB stack frames.
 *
 * Implements:
 *   - Backend selection ladder: EPOLL -> URING_BASE -> URING_REG -> URING_ZCRX
 *   - Mandatory io_uring invariants: SINGLE_ISSUER | DEFER_TASKRUN enforced,
 *     SQPOLL forbidden, IOSQE_ASYNC forbidden on provided buffer rings,
 *     SEND_ZC enabled only for payloads >= 4096 bytes
 *   - Landlock ABI v1..v8 scope/TSYNC masking
 *     (SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL | TSYNC)
 *   - PipeWire SPA adaptive quantum controller (128 -> 256 -> 512 -> 1024
 *     frames @ 48000 Hz) with hysteresis step-down on clean windows
 *   - Public 2 MiB HugePage SPSC ring (kira_l3_ring_t, no 4 MiB cap) with
 *     IoCsq-style generation-token cancel safety and 0-float INT8 Q7 anomaly guard
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_UNP_MAGIC                   0x504E554BU /* "KUNP" */
#define KIRA_UNP_VERSION                 1u

/* io_uring setup flags (matching Linux io_uring ABI bit positions) */
#define KIRA_UNP_SETUP_SQPOLL            (1u << 1)
#define KIRA_UNP_SETUP_COOP_TASKRUN      (1u << 8)
#define KIRA_UNP_SETUP_SINGLE_ISSUER     (1u << 12)
#define KIRA_UNP_SETUP_DEFER_TASKRUN     (1u << 13)
#define KIRA_UNP_SETUP_REQUIRED_FLAGS \
    (KIRA_UNP_SETUP_SINGLE_ISSUER | KIRA_UNP_SETUP_DEFER_TASKRUN)

/* io_uring SQE flags (matching Linux io_uring ABI bit positions) */
#define KIRA_UNP_SQE_FIXED_FILE          (1u << 0)
#define KIRA_UNP_SQE_ASYNC               (1u << 4)
#define KIRA_UNP_SQE_BUFFER_SELECT       (1u << 5)

/* Zero-copy send threshold */
#define KIRA_UNP_SEND_ZC_MIN_BYTES       4096u

/* io_uring_register(2) opcode for registered ring FDs (Linux 5.18+) */
#ifndef KIRA_UNP_IORING_REGISTER_RING_FDS
#define KIRA_UNP_IORING_REGISTER_RING_FDS 20u
#endif

/* Landlock ABI v1..v8 scope & TSYNC capability bits */
#define KIRA_UNP_LL_ABI_MIN              1u
#define KIRA_UNP_LL_ABI_SCOPE_MIN        6u
#define KIRA_UNP_LL_ABI_TSYNC_MIN        8u
#define KIRA_UNP_LL_ABI_MAX              8u

#define KIRA_UNP_LL_SCOPE_ABSTRACT_UNIX_SOCKET (1u << 0) /* ABI v6+ */
#define KIRA_UNP_LL_SCOPE_SIGNAL               (1u << 1) /* ABI v6+ */
#define KIRA_UNP_LL_TSYNC                      (1u << 2) /* ABI v8+ */
#define KIRA_UNP_LL_ALL_MASK \
    (KIRA_UNP_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_UNP_LL_SCOPE_SIGNAL | KIRA_UNP_LL_TSYNC)

/* PipeWire SPA adaptive quantum controller constants (48000 Hz) */
#define KIRA_UNP_SPA_RATE_HZ             48000u
#define KIRA_UNP_SPA_QUANTUM_MIN         128u
#define KIRA_UNP_SPA_QUANTUM_MAX         1024u
#define KIRA_UNP_SPA_XRUN_UP_STREAK      2u
#define KIRA_UNP_SPA_CLEAN_DOWN_STREAK   8u

/* Layer-3 2 MiB HugePage SPSC ring, Q7 pressure/anomaly, and IoCsq constants */
#define KIRA_L3_RING_MAGIC               0x4B4C3352u /* "KL3R" */
#define KIRA_L3_RING_MIN_CAP             4096u
#define KIRA_L3_Q7_IDLE_SHRINK           16
#define KIRA_L3_Q7_ANOMALY_BLOCK         64
#define KIRA_L3_Q7_FLUSH_BATCH           96
#define KIRA_L3_Q7_BACKPRESSURE          120

#define KIRA_L3_CSQ_SLOTS                64u
#define KIRA_L3_CSQ_SLOT_MASK            0x3Fu
#define KIRA_L3_CSQ_GEN_MASK             0x00FFFFFFULL
#define KIRA_L3_CSQ_GEN_SHIFT            40u
#define KIRA_L3_CSQ_SLOT_SHIFT           32u

typedef enum kira_unp_backend {
    KIRA_UNP_BACKEND_EPOLL = 0,
    KIRA_UNP_BACKEND_URING_BASE = 1,
    KIRA_UNP_BACKEND_URING_REG = 2,
    KIRA_UNP_BACKEND_URING_ZCRX = 3
} kira_unp_backend_t;

typedef enum kira_unp_status {
    KIRA_UNP_OK = 0,
    KIRA_UNP_ERR_INVAL = -1,
    KIRA_UNP_ERR_FORBIDDEN_SQPOLL = -2,
    KIRA_UNP_ERR_FORBIDDEN_ASYNC_PBUF = -3,
    KIRA_UNP_ERR_MISSING_SINGLE_DEFER = -4,
    KIRA_UNP_ERR_STALE = -5,
    KIRA_UNP_ERR_FULL = -6,
    KIRA_UNP_ERR_DONE = -7,
    KIRA_UNP_ERR_RACE = -8,
    KIRA_UNP_ERR_REMOVING = -9
} kira_unp_status_t;

typedef enum kira_l3_bp_action {
    KIRA_L3_BP_NONE         = 0,
    KIRA_L3_BP_IDLE_SHRINK  = 1,
    KIRA_L3_BP_FLUSH_BATCH  = 2,
    KIRA_L3_BP_BACKPRESSURE = 3
} kira_l3_bp_action_t;

typedef enum kira_l3_req_state {
    KIRA_L3_REQ_EMPTY      = 0u,
    KIRA_L3_REQ_QUEUED     = 1u,
    KIRA_L3_REQ_DISPATCHED = 2u,
    KIRA_L3_REQ_COMPLETED  = 3u,
    KIRA_L3_REQ_CANCELED   = 4u
} kira_l3_req_state_t;

typedef uint64_t kira_l3_cancel_token_t;

typedef struct kira_l3_csq_slot {
    _Atomic uint64_t state_gen; /* [63:40]=24b gen | [39:32]=8b slot | [31:0]=state */
    uint64_t         user_ctx;
    uint32_t         len;
    int32_t          result;
    uint32_t         sqe_flags;
    uint32_t         _pad;
} kira_l3_csq_slot_t;

typedef struct kira_l3_ring {
    uint32_t           magic;
    uint32_t           flags;
    size_t             cap_bytes; /* Unbounded power-of-two >= 4096 (no 4 MiB cap) */
    size_t             mask;
    kira_huge_buf_t    arena;
    _Atomic uint32_t   ring_gen;
    _Atomic bool       removing;
    _Atomic uint32_t   csq_inflight;
    _Atomic uint32_t   csq_canceled_total;
    _Alignas(64) _Atomic size_t head;
    _Alignas(64) _Atomic size_t tail;
    _Alignas(64) kira_l3_csq_slot_t csq_slots[KIRA_L3_CSQ_SLOTS];
} kira_l3_ring_t;

typedef struct kira_unp_caps {
    uint32_t kernel_major;
    uint32_t kernel_minor;
    uint32_t uring_setup_flags;
    uint32_t sqe_flags;
    size_t payload_bytes;
    uint32_t landlock_abi;
    bool has_uring;
    bool has_single_issuer;
    bool has_defer_taskrun;
    bool has_registered_ring;
    bool has_zcrx;
    bool has_send_zc;
    bool has_provided_buf_ring;
} kira_unp_caps_t;

typedef struct kira_unp_spa {
    uint32_t sample_rate_hz;
    uint32_t quantum_frames;
    uint32_t xrun_streak;
    uint32_t clean_streak;
    uint32_t total_xruns;
    uint32_t step_up_count;
    uint32_t step_down_count;
    uint32_t xrun_up_threshold;
    uint32_t clean_down_threshold;
} kira_unp_spa_t;

typedef struct kira_unp_ctx {
    uint32_t magic;
    uint32_t version;
    kira_unp_backend_t backend;
    uint32_t effective_setup_flags;
    uint32_t effective_sqe_flags;
    bool has_send_zc;
    bool send_zc_enabled;
    bool has_provided_buf_ring;
    uint32_t landlock_abi;
    uint32_t landlock_requested;
    uint32_t landlock_effective;
    uint32_t landlock_degraded;
    kira_unp_spa_t spa;
} kira_unp_ctx_t;

int kira_unp_init(kira_unp_ctx_t *ctx);
int kira_unp_select_backend(kira_unp_ctx_t *ctx, const kira_unp_caps_t *caps);
int kira_unp_validate_sqe(const kira_unp_ctx_t *ctx, uint32_t sqe_flags, bool uses_pbuf_ring);
bool kira_unp_should_send_zc(const kira_unp_ctx_t *ctx, size_t payload_bytes);
uint32_t kira_unp_landlock_mask(kira_unp_ctx_t *ctx, uint32_t host_abi, uint32_t requested_mask);
uint32_t kira_unp_spa_step(kira_unp_ctx_t *ctx, uint32_t window_xruns);
uint32_t kira_unp_spa_latency_us(const kira_unp_ctx_t *ctx);
const char *kira_unp_backend_name(kira_unp_backend_t backend);

/* Public Layer-3 2 MiB HugePage SPSC ring runtime APIs */
int kira_l3_ring_init_huge(kira_l3_ring_t *ring, size_t cap_bytes);
void kira_l3_ring_destroy(kira_l3_ring_t *ring);
bool kira_l3_ring_is_valid(const kira_l3_ring_t *ring);
int8_t kira_l3_ring_pressure_q7(const kira_l3_ring_t *ring);
kira_l3_bp_action_t kira_l3_ring_backpressure_action(const kira_l3_ring_t *ring);
int8_t kira_l3_ring_anomaly_guard_i8(const kira_l3_ring_t *ring,
                                     const kira_unp_ctx_t *unp,
                                     uint32_t sqe_flags,
                                     size_t op_bytes);
size_t kira_l3_ring_write(kira_l3_ring_t *ring, const void *src, size_t len);
size_t kira_l3_ring_read(kira_l3_ring_t *ring, void *dst, size_t len);
bool kira_l3_ring_bridge_send_zc(kira_l3_ring_t *ring, const kira_unp_ctx_t *unp);

/* IoCsq-style generation-token cancel-safe request APIs */
int kira_l3_ring_csq_insert(kira_l3_ring_t *ring,
                            uint64_t user_ctx,
                            uint32_t len,
                            uint32_t sqe_flags,
                            kira_l3_cancel_token_t *out_token);
int kira_l3_ring_csq_acquire(kira_l3_ring_t *ring, kira_l3_cancel_token_t token);
int kira_l3_ring_csq_complete(kira_l3_ring_t *ring,
                              kira_l3_cancel_token_t token,
                              int32_t result);
int kira_l3_ring_csq_cancel(kira_l3_ring_t *ring, kira_l3_cancel_token_t token);
size_t kira_l3_ring_csq_cancel_all(kira_l3_ring_t *ring);
kira_l3_req_state_t kira_l3_ring_csq_state(const kira_l3_ring_t *ring,
                                           kira_l3_cancel_token_t token);

int kira_unp_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_URING_NETPIPE_H */
