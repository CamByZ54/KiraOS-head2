#ifndef KIRA_IOURING_H
#define KIRA_IOURING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum supported ring capacity (power of two). */
#define KIRA_IOURING_MIN_ENTRIES 2U
#define KIRA_IOURING_MAX_ENTRIES 65536U

/* Setup flags for kira_iouring_init_flags(). */
#define KIRA_IOURING_SETUP_SINGLE_ISSUER  (1U << 0) /* Restrict submissions to creator TID */
#define KIRA_IOURING_SETUP_DEFER_TASKRUN  (1U << 1) /* Run completions strictly on issuer submit */
#define KIRA_IOURING_SETUP_SQPOLL         (1U << 2) /* Kernel SQPOLL thread; rejected (-EPERM) by default */
#define KIRA_IOURING_SETUP_REQUIRE_KERNEL (1U << 3) /* Fail closed if kernel io_uring is unavailable */

/* Active execution backend for a kira_iouring_t instance. */
typedef enum kira_iouring_backend {
    KIRA_IOURING_BACKEND_POSIX  = 0,
    KIRA_IOURING_BACKEND_KERNEL = 1
} kira_iouring_backend_t;

/* Submission Queue Entry (SQE) flags. */
#define KIRA_IOURING_SQE_FLAG_NONE    0U
#define KIRA_IOURING_SQE_FLAG_IO_LINK (1U << 0) /* Cancel subsequent linked SQEs on error */

/* Operation-specific flags. */
#define KIRA_IOURING_FSYNC_DATASYNC   (1U << 0) /* Use fdatasync() instead of fsync() */

/* Completion Queue Entry (CQE) flags. */
#define KIRA_IOURING_CQE_FLAG_NONE    0U

/* Supported asynchronous I/O opcodes. */
typedef enum kira_iouring_op {
    KIRA_IOURING_OP_NOP   = 0,
    KIRA_IOURING_OP_READ  = 1,
    KIRA_IOURING_OP_WRITE = 2,
    KIRA_IOURING_OP_FSYNC = 3
} kira_iouring_op_t;

/* Bitmask helper for kira_iouring_restrictions_t.allowed_ops_mask. */
#define KIRA_IOURING_OP_BIT(op) (1U << (uint32_t)(op))

/* One-way opcode and SQE flag allowlist. */
typedef struct kira_iouring_restrictions {
    uint32_t allowed_ops_mask;
    uint8_t  allowed_sqe_flags;
    bool     sealed;
} kira_iouring_restrictions_t;

/* Submission Queue Entry (SQE). */
typedef struct kira_iouring_sqe {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t op_flags;
    int32_t  fd;
    uint64_t offset;
    union {
        void       *read_buf;
        const void *write_buf;
    } buf;
    uint32_t len;
    uint32_t reserved;
    uint64_t user_data;
    uint64_t intent_epoch;
} kira_iouring_sqe_t;

/* Completion Queue Entry (CQE). */
typedef struct kira_iouring_cqe {
    uint64_t user_data;
    int32_t  res;   /* >= 0 byte count or 0 on success; negative -errno on error */
    uint32_t flags;
} kira_iouring_cqe_t;

/* Power-of-two Submission Queue ring buffer. */
typedef struct kira_iouring_sq {
    kira_iouring_sqe_t *ring;
    uint32_t            entries;
    uint32_t            mask;
    uint32_t            head;
    uint32_t            tail;
} kira_iouring_sq_t;

/* Power-of-two Completion Queue ring buffer. */
typedef struct kira_iouring_cq {
    kira_iouring_cqe_t *ring;
    uint32_t            entries;
    uint32_t            mask;
    uint32_t            head;
    uint32_t            tail;
} kira_iouring_cq_t;

/* Runtime telemetry counters. */
typedef struct kira_iouring_stats {
    uint64_t submitted;
    uint64_t completed;
    uint64_t errors;
    uint64_t cq_overflow;
    uint64_t bytes_read;
    uint64_t bytes_written;
} kira_iouring_stats_t;

/* Main KiraOS io_uring instance. */
typedef struct kira_iouring {
    kira_iouring_sq_t           sq;
    kira_iouring_cq_t           cq;
    kira_iouring_stats_t        stats;
    bool                        initialized;
    bool                        link_cancel_active;
    uint32_t                    setup_flags;
    uint64_t                    owner_tid;
    kira_iouring_restrictions_t restrictions;
    uint64_t                    revoked_before_epoch;
    /* Kernel io_uring backend state (Linux 6.12-7.0 registered ring fast path). */
    int                         ring_fd;
    int32_t                     reg_ring_idx;
    int                         kernel_errno;
    uint8_t                     backend;
    bool                        ring_fd_registered;
    void                       *sq_mmap;
    size_t                      sq_mmap_len;
    void                       *cq_mmap;
    size_t                      cq_mmap_len;
    void                       *sqes_mmap;
    size_t                      sqes_mmap_len;
    uint32_t                   *k_sq_head;
    uint32_t                   *k_sq_tail;
    uint32_t                   *k_sq_mask;
    uint32_t                   *k_sq_array;
    uint32_t                   *k_cq_head;
    uint32_t                   *k_cq_tail;
    uint32_t                   *k_cq_mask;
    void                       *k_cqes;
} kira_iouring_t;

/*
 * Initialize an io_uring instance with identical power-of-two SQ and CQ sizes.
 * Returns 0 on success, or negative -errno (-EINVAL, -ENOMEM).
 */
int kira_iouring_init(kira_iouring_t *ring, uint32_t entries);

/*
 * Initialize an io_uring instance with independent power-of-two SQ and CQ sizes.
 * Returns 0 on success, or negative -errno (-EINVAL, -ENOMEM).
 */
int kira_iouring_init_ex(kira_iouring_t *ring, uint32_t sq_entries, uint32_t cq_entries);

/*
 * Initialize an io_uring instance with independent power-of-two SQ/CQ sizes and setup flags.
 * Rejects KIRA_IOURING_SETUP_SQPOLL with -EPERM by default.
 * When KIRA_IOURING_SETUP_REQUIRE_KERNEL is set, fails closed with -errno if kernel io_uring
 * cannot be initialized; otherwise falls back to the POSIX backend and records kernel_errno.
 * Returns 0 on success, or negative -errno (-EINVAL, -EPERM, -ENOMEM, -ENOSYS).
 */
int kira_iouring_init_flags(kira_iouring_t *ring, uint32_t sq, uint32_t cq, uint32_t flags);

/*
 * Register a one-way opcode and SQE flag allowlist on an initialized ring.
 * Once sealed, subsequent calls return -EEXIST.
 * Disallowed ops/flags fail in kira_iouring_submit() with an -EACCES CQE.
 * Returns 0 on success, -EEXIST if already sealed (or wrong thread under SINGLE_ISSUER),
 * or -EINVAL on invalid arguments.
 */
int kira_iouring_register_restrictions(kira_iouring_t *ring,
                                       const kira_iouring_restrictions_t *r);

/* Release ring memory and kernel mappings, and reset state. Safe on zeroed or destroyed rings. */
void kira_iouring_destroy(kira_iouring_t *ring);

/* Ring occupancy and free-space inspection helpers. */
uint32_t kira_iouring_sq_ready(const kira_iouring_t *ring);
uint32_t kira_iouring_sq_space_left(const kira_iouring_t *ring);
uint32_t kira_iouring_cq_ready(const kira_iouring_t *ring);
uint32_t kira_iouring_cq_space_left(const kira_iouring_t *ring);

/*
 * Acquire the next available SQE slot in the submission ring and advance sq.tail.
 * Returns NULL if ring is invalid/uninitialized or the SQ is full.
 */
kira_iouring_sqe_t *kira_iouring_get_sqe(kira_iouring_t *ring);

/*
 * Enqueue operations directly into the Submission Queue.
 * Returns 0 on success, -EAGAIN if SQ is full, or -EINVAL on invalid arguments.
 */
int kira_iouring_prep_nop(kira_iouring_t *ring, uint64_t user_data);

int kira_iouring_prep_read(kira_iouring_t *ring,
                           int fd,
                           void *buf,
                           uint32_t len,
                           uint64_t offset,
                           uint64_t user_data);

int kira_iouring_prep_write(kira_iouring_t *ring,
                            int fd,
                            const void *buf,
                            uint32_t len,
                            uint64_t offset,
                            uint64_t user_data);

int kira_iouring_prep_fsync(kira_iouring_t *ring,
                            int fd,
                            uint16_t fsync_flags,
                            uint64_t user_data);

/*
 * Execute all pending SQEs in batch order using the kernel io_uring fast path (when active)
 * or POSIX pread/pwrite/fsync/fdatasync fallback, posting exact CQEs (res + user_data) into
 * the Completion Queue.
 * Returns the number of submitted & completed SQEs (>= 0), -EAGAIN if CQ is already full
 * while SQEs are pending, -EEXIST if called from a non-owner thread on a SINGLE_ISSUER ring,
 * or -EINVAL if ring is invalid.
 */
int kira_iouring_submit(kira_iouring_t *ring);

/*
 * Epoch-bound submission.
 * Rejects submissions with intent_epoch <= ring->revoked_before_epoch with -ESHUTDOWN.
 * Stamps untagged (intent_epoch == 0) pending SQEs with intent_epoch before submission.
 * Returns the number of submitted & completed SQEs (>= 0), or negative -errno
 * (-EINVAL, -EEXIST, -ESHUTDOWN, -EAGAIN).
 */
int kira_iouring_submit_epoch(kira_iouring_t *ring, uint64_t intent_epoch);

/*
 * Atomic epoch revocation and cancellation.
 * Monotonically advances ring->revoked_before_epoch to max_epoch, cancels all pending
 * SQEs with sqe.intent_epoch <= ring->revoked_before_epoch by emitting -ECANCELED CQEs,
 * and leaves newer-epoch SQEs intact in FIFO order.
 * Returns the number of pending SQEs canceled.
 */
size_t kira_iouring_cancel_epoch(kira_iouring_t *ring, uint64_t max_epoch);

/*
 * Pop a single CQE from the Completion Queue head.
 * Returns 0 on success, -EAGAIN if CQ is empty, or -EINVAL on invalid arguments.
 */
int kira_iouring_pop_cqe(kira_iouring_t *ring, kira_iouring_cqe_t *out_cqe);

/*
 * Peek at the next CQE without advancing cq.head.
 * Returns 0 on success, -EAGAIN if CQ is empty, or -EINVAL on invalid arguments.
 */
int kira_iouring_peek_cqe(const kira_iouring_t *ring, kira_iouring_cqe_t *out_cqe);

/*
 * Pop up to max_count CQEs from the Completion Queue.
 * Returns the number of CQEs popped (>= 0), or -EINVAL on invalid arguments.
 */
int kira_iouring_pop_cqe_batch(kira_iouring_t *ring,
                               kira_iouring_cqe_t *out_cqes,
                               uint32_t max_count);

/* Copy runtime statistics snapshot. Returns 0 on success or -EINVAL. */
int kira_iouring_get_stats(const kira_iouring_t *ring, kira_iouring_stats_t *out_stats);

/* ============================================================================
 * Kira-AsyncIO-Port: Unified Bounded Completion Port & Concurrency-Capped Queue
 * ============================================================================
 *
 * Caller-owned completion port with zero heap allocations and zero static .bss:
 *   - Concurrency cap bounded by min(max_active_workers, cpu_count) for both
 *     low-core (2C/2T) and multi-core CPUs.
 *   - Active/blocked/parked worker accounting with LIFO hot-cache wakeup stack
 *     and blocker handoff replacement wakeups.
 *   - Priority lanes (REALTIME > NORMAL > BACKGROUND) with power-of-two rings.
 *   - Generation + keyed-cookie cancel tokens preventing stale/forged cancels.
 *   - Explicit -EAGAIN ring backpressure and overflow-safe saturating counters.
 */

#define KIRA_ASYNCIO_MIN_LANE_CAPACITY 2U
#define KIRA_ASYNCIO_MAX_LANE_CAPACITY 64U
#define KIRA_ASYNCIO_MAX_WORKERS       64U
#define KIRA_ASYNCIO_DEFAULT_CPUS      2U

/* Priority lanes drained in strict order: REALTIME -> NORMAL -> BACKGROUND. */
typedef enum kira_asyncio_priority {
    KIRA_ASYNCIO_PRIO_REALTIME   = 0,
    KIRA_ASYNCIO_PRIO_NORMAL     = 1,
    KIRA_ASYNCIO_PRIO_BACKGROUND = 2,
    KIRA_ASYNCIO_PRIO_COUNT      = 3
} kira_asyncio_priority_t;

/* Operation classes governed by the per-port capability bitmask. */
typedef enum kira_asyncio_op {
    KIRA_ASYNCIO_OP_USER    = 0,
    KIRA_ASYNCIO_OP_READ    = 1,
    KIRA_ASYNCIO_OP_WRITE   = 2,
    KIRA_ASYNCIO_OP_NET     = 3,
    KIRA_ASYNCIO_OP_TIMER   = 4,
    KIRA_ASYNCIO_OP_IOURING = 5
} kira_asyncio_op_t;

#define KIRA_ASYNCIO_OP_BIT(op) (1U << (uint32_t)(op))
#define KIRA_ASYNCIO_CAP_ALL                                       \
    (KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_USER) |                   \
     KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_READ) |                   \
     KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_WRITE) |                  \
     KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_NET) |                    \
     KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_TIMER) |                  \
     KIRA_ASYNCIO_OP_BIT(KIRA_ASYNCIO_OP_IOURING))

/* Packet flags. */
#define KIRA_ASYNCIO_PKT_FLAG_NONE     0U
#define KIRA_ASYNCIO_PKT_FLAG_CANCELED (1U << 0)

/* Internal slot lifecycle states. */
typedef enum kira_asyncio_slot_state {
    KIRA_ASYNCIO_SLOT_EMPTY    = 0,
    KIRA_ASYNCIO_SLOT_QUEUED   = 1,
    KIRA_ASYNCIO_SLOT_CANCELED = 2
} kira_asyncio_slot_state_t;

/* Configuration for kira_asyncio_port_init_ex(). */
typedef struct kira_asyncio_port_config {
    uint32_t max_active_workers; /* Requested concurrency cap (0 -> cpu_count) */
    uint32_t cpu_count;          /* Host logical CPUs (0 -> KIRA_ASYNCIO_DEFAULT_CPUS) */
    uint32_t lane_capacity;      /* Per-lane power-of-two capacity (0 -> MAX_LANE_CAPACITY) */
    uint32_t allowed_ops_mask;   /* Default-deny opcode bitmask (0 denies all ops) */
    uint32_t cookie_seed;        /* Optional entropy seed for cancel token validation */
} kira_asyncio_port_config_t;

/* Completion packet stored in a priority lane ring. */
typedef struct kira_asyncio_packet {
    uint64_t completion_key;
    uint64_t user_data;
    uint64_t cancel_id;
    int32_t  result;
    uint32_t bytes_transferred;
    uint16_t op_kind;
    uint8_t  priority;
    uint8_t  state;
    uint32_t flags;
} kira_asyncio_packet_t;

/* Single priority lane bounded ring buffer. */
typedef struct kira_asyncio_lane {
    kira_asyncio_packet_t slots[KIRA_ASYNCIO_MAX_LANE_CAPACITY];
    uint32_t              capacity;
    uint32_t              mask;
    uint32_t              head;
    uint32_t              tail;
} kira_asyncio_lane_t;

/* Overflow-safe saturating telemetry counters for a completion port. */
typedef struct kira_asyncio_stats {
    uint64_t posted;
    uint64_t dequeued;
    uint64_t canceled;
    uint64_t cancel_stale;
    uint64_t cancel_invalid;
    uint64_t backpressure_drops;
    uint64_t concurrency_throttled;
    uint64_t policy_denied;
    uint64_t lifo_wakeups;
    uint64_t blocker_handoffs;
    uint64_t lane_posted[KIRA_ASYNCIO_PRIO_COUNT];
    uint64_t lane_dequeued[KIRA_ASYNCIO_PRIO_COUNT];
    uint32_t peak_active_workers;
    uint32_t peak_queue_depth;
} kira_asyncio_stats_t;

/* Caller-owned bounded completion port (zero heap, zero static .bss). */
typedef struct kira_asyncio_port {
    kira_asyncio_lane_t  lanes[KIRA_ASYNCIO_PRIO_COUNT];
    uint64_t             active_worker_ids[KIRA_ASYNCIO_MAX_WORKERS];
    uint64_t             blocked_worker_ids[KIRA_ASYNCIO_MAX_WORKERS];
    uint64_t             parked_stack[KIRA_ASYNCIO_MAX_WORKERS];
    uint32_t             max_active_workers;
    uint32_t             cpu_count;
    uint32_t             lane_capacity;
    uint32_t             allowed_ops_mask;
    uint32_t             active_workers;
    uint32_t             blocked_workers;
    uint32_t             parked_count;
    uint32_t             total_queued;
    uint32_t             port_cookie;
    uint32_t             next_generation;
    kira_asyncio_stats_t stats;
    bool                 initialized;
} kira_asyncio_port_t;

/*
 * Initialize a caller-owned completion port with explicit configuration.
 * Enforces effective max_active_workers = min(requested, cpu_count), clamped to
 * [1, KIRA_ASYNCIO_MAX_WORKERS].
 * Returns 0 on success or -EINVAL on invalid parameters.
 */
int kira_asyncio_port_init_ex(kira_asyncio_port_t *port,
                              const kira_asyncio_port_config_t *cfg);

/*
 * Convenience initializer enabling all standard op classes (KIRA_ASYNCIO_CAP_ALL).
 * Returns 0 on success or -EINVAL on invalid parameters.
 */
int kira_asyncio_port_init(kira_asyncio_port_t *port,
                           uint32_t max_active_workers,
                           uint32_t cpu_count,
                           uint32_t lane_capacity);

/* Reset and scrub a caller-owned completion port. Safe on NULL or zeroed ports. */
void kira_asyncio_port_reset(kira_asyncio_port_t *port);

/*
 * Post a completion packet into the specified priority lane.
 * Enforces allowed_ops_mask (-EACCES) and bounded lane capacity (-EAGAIN).
 * Optionally outputs a generation + cookie validated cancel_id token.
 */
int kira_asyncio_port_post(kira_asyncio_port_t *port,
                           kira_asyncio_priority_t priority,
                           uint16_t op_kind,
                           uint64_t completion_key,
                           uint64_t user_data,
                           int32_t result,
                           uint32_t bytes_transferred,
                           uint64_t *out_cancel_id);

/*
 * Cancel a pending packet by its generation + cookie validated cancel_id.
 * Marks the queued packet with -ECANCELED and KIRA_ASYNCIO_PKT_FLAG_CANCELED so
 * the caller can safely reclaim associated buffers when the terminal packet is reaped.
 * Returns 0 on success, -EALREADY if already canceled, -ENOENT if stale/already
 * dequeued, or -EINVAL if the token or cookie is invalid.
 */
int kira_asyncio_port_cancel(kira_asyncio_port_t *port, uint64_t cancel_id);

/*
 * Park an idle worker on the LIFO hot-cache waiter stack.
 * Releases the worker's active or blocked slot if it held one.
 * Returns 0 on success, -EEXIST if already parked, -ENOSPC if waiter stack is full,
 * or -EINVAL on invalid arguments.
 */
int kira_asyncio_port_worker_park(kira_asyncio_port_t *port, uint64_t worker_id);

/*
 * Wake the most recently parked worker (strict LIFO) if active_workers < max_active_workers.
 * Returns 0 on success, -EBUSY if at concurrency cap, -EAGAIN if no parked workers,
 * or -EINVAL on invalid arguments.
 */
int kira_asyncio_port_wake_next(kira_asyncio_port_t *port, uint64_t *out_worker_id);

/*
 * Transition an active worker into blocked state and, if work is queued and a parked
 * worker is available below the concurrency cap, hand off execution to the LIFO top
 * parked worker (returned via out_replacement_worker_id, or 0 if none woken).
 * Returns 0 on success, -ENOENT if worker_id is not active, or -EINVAL on invalid args.
 */
int kira_asyncio_port_worker_block(kira_asyncio_port_t *port,
                                   uint64_t worker_id,
                                   uint64_t *out_replacement_worker_id);

/*
 * Unblock a previously blocked worker.
 * Promotes directly to active if active_workers < max_active_workers (returns 0),
 * or defers to the LIFO parked stack to prevent oversubscription (returns -EBUSY).
 * Returns -ENOENT if worker_id is not blocked, or -EINVAL on invalid arguments.
 */
int kira_asyncio_port_worker_unblock(kira_asyncio_port_t *port, uint64_t worker_id);

/*
 * Remove a worker from active, blocked, or parked tracking when it exits.
 * Returns 0 on success, -ENOENT if not tracked, or -EINVAL on invalid arguments.
 */
int kira_asyncio_port_worker_leave(kira_asyncio_port_t *port, uint64_t worker_id);

/*
 * Dequeue the highest-priority pending completion packet for worker_id.
 * Enforces the active worker concurrency cap (-EBUSY for inactive workers when full)
 * and drains lanes strictly in REALTIME -> NORMAL -> BACKGROUND order.
 * Returns 0 on success, -EAGAIN if all lanes are empty, -EBUSY if throttled,
 * or -EINVAL on invalid arguments.
 */
int kira_asyncio_port_dequeue(kira_asyncio_port_t *port,
                              uint64_t worker_id,
                              kira_asyncio_packet_t *out_pkt);

/*
 * Bridge up to max_items ready CQEs from a kira_iouring_t instance into a completion
 * port lane without losing CQEs on port backpressure.
 * Returns the number of bridged items (>= 0), -EAGAIN if the target lane is already
 * full while CQEs are ready, -EACCES if KIRA_ASYNCIO_OP_IOURING is denied, or -EINVAL.
 */
int kira_asyncio_port_drain_iouring(kira_asyncio_port_t *port,
                                    kira_iouring_t *ring,
                                    kira_asyncio_priority_t priority,
                                    uint64_t completion_key,
                                    uint32_t max_items);

/* Port inspection helpers. */
uint32_t kira_asyncio_port_lane_depth(const kira_asyncio_port_t *port,
                                      kira_asyncio_priority_t priority);
uint32_t kira_asyncio_port_total_depth(const kira_asyncio_port_t *port);
uint32_t kira_asyncio_port_active_workers(const kira_asyncio_port_t *port);
uint32_t kira_asyncio_port_parked_workers(const kira_asyncio_port_t *port);
int      kira_asyncio_port_get_stats(const kira_asyncio_port_t *port,
                                     kira_asyncio_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IOURING_H */
