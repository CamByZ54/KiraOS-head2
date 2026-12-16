/*
 * KiraOS v3.0.0 - Vulkan Timeline Semaphore (VK_KHR_timeline_semaphore) &
 * Render-Graph Barrier Dependency Scheduler (VK_KHR_synchronization2)
 *
 * Production-grade C11 graphics synchronization subsystem:
 *   - Monotonic 64-bit timeline semaphore pool:
 *       create, destroy, signal (strictly monotonic; rejects decreases),
 *       pending/materialized tracking, poison propagation, intrusive waiter
 *       ring with deadline/callback, query, is_signaled, wait_all, wait_any
 *   - Multi-queue Render-Graph pass scheduler (GRAPHICS, COMPUTE, TRANSFER):
 *       - 2 MiB HugePage-backed graph arena (<= 64 B stack handle)
 *       - Buffer & image resource tracking with layout transitions
 *       - Automatic RAW, WAR, and WAW hazard detection across passes
 *       - Cyclic wait deadlock detection (resource, explicit, and timeline
 *         semaphore cycles) with cycle-member diagnostics
 *       - Deterministic topological pass ordering (Kahn's algorithm)
 *       - Minimal VK_PIPELINE_STAGE_2 / VK_ACCESS_2 barrier emission
 *         (execution-only WAR barriers, zero-barrier RAR, barrier coalescing,
 *          and split barriers for non-adjacent same-queue dependencies)
 *       - Automatic cross-queue timeline semaphore signal/wait synthesis
 *       - Full 256-bit schedule_sha256[32] integrity digest
 *       - End-to-end schedule execution verifier against a semaphore pool
 */

#ifndef KIRA_VK_SYNC2_H
#define KIRA_VK_SYNC2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Compile-time pool & graph capacity limits */
#define KIRA_VKSYNC_MAX_SEMAPHORES        64u
#define KIRA_VKSYNC_MAX_RESOURCES         32u
#define KIRA_VKSYNC_MAX_PASSES            32u
#define KIRA_VKSYNC_MAX_USAGES_PER_PASS   16u
#define KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS  4u
#define KIRA_VKSYNC_MAX_EXPLICIT_DEPS     128u
#define KIRA_VKSYNC_MAX_BARRIERS          256u
#define KIRA_VKSYNC_MAX_SEM_TRANSFERS     128u
#define KIRA_VKSYNC_NAME_MAX              32u
#define KIRA_VKSYNC_SHA256_SIZE           32u

#define KIRA_VKSYNC_INVALID_ID            UINT32_MAX
#define KIRA_VKSYNC_GRAPH_ARENA_MAGIC     0x4B564741u /* "KVGA" */

/* Status / error codes */
typedef enum {
    KIRA_VKSYNC_OK = 0,
    KIRA_VKSYNC_ERR_INVALID_ARG = -1,
    KIRA_VKSYNC_ERR_NOT_FOUND = -2,
    KIRA_VKSYNC_ERR_CAPACITY = -3,
    KIRA_VKSYNC_ERR_NON_MONOTONIC = -4,
    KIRA_VKSYNC_ERR_CYCLE_DEADLOCK = -5,
    KIRA_VKSYNC_ERR_UNSATISFIED_WAIT = -6,
    KIRA_VKSYNC_ERR_INVALID_STAGE = -7,
    KIRA_VKSYNC_ERR_POISONED = -8,
    KIRA_VKSYNC_ERR_TIMEOUT = -9
} kira_vksync_status_t;

/* Queue families supported by the multi-queue render-graph scheduler */
typedef enum {
    KIRA_VKSYNC_QUEUE_GRAPHICS = 0,
    KIRA_VKSYNC_QUEUE_COMPUTE = 1,
    KIRA_VKSYNC_QUEUE_TRANSFER = 2,
    KIRA_VKSYNC_QUEUE_COUNT = 3
} kira_vksync_queue_t;

/* Resource kinds */
typedef enum {
    KIRA_VKSYNC_RES_BUFFER = 0,
    KIRA_VKSYNC_RES_IMAGE = 1
} kira_vksync_res_type_t;

/* Resource access mode within a pass */
typedef enum {
    KIRA_VKSYNC_USAGE_READ = 1,
    KIRA_VKSYNC_USAGE_WRITE = 2,
    KIRA_VKSYNC_USAGE_READ_WRITE = 3
} kira_vksync_usage_t;

/* Hazard classification */
typedef enum {
    KIRA_VKSYNC_HAZARD_NONE = 0,
    KIRA_VKSYNC_HAZARD_RAW = 1,    /* Read-After-Write  (memory + execution) */
    KIRA_VKSYNC_HAZARD_WAR = 2,    /* Write-After-Read  (execution-only if same layout) */
    KIRA_VKSYNC_HAZARD_WAW = 3,    /* Write-After-Write (memory + execution) */
    KIRA_VKSYNC_HAZARD_LAYOUT = 4  /* Layout transition on image */
} kira_vksync_hazard_t;

/* Vulkan image layouts */
typedef enum {
    KIRA_VKSYNC_LAYOUT_UNDEFINED = 0,
    KIRA_VKSYNC_LAYOUT_GENERAL = 1,
    KIRA_VKSYNC_LAYOUT_COLOR_ATTACHMENT = 2,
    KIRA_VKSYNC_LAYOUT_DEPTH_STENCIL_ATTACHMENT = 3,
    KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY = 4,
    KIRA_VKSYNC_LAYOUT_TRANSFER_SRC = 5,
    KIRA_VKSYNC_LAYOUT_TRANSFER_DST = 6,
    KIRA_VKSYNC_LAYOUT_PRESENT_SRC = 7
} kira_vksync_layout_t;

/*
 * 64-bit VK_PIPELINE_STAGE_2 flags (Khronos VkPipelineStageFlagBits2 values)
 */
typedef uint64_t kira_vksync_stage2_t;

#define KIRA_VKSYNC_STAGE2_NONE                     (0ULL)
#define KIRA_VKSYNC_STAGE2_TOP_OF_PIPE              (1ULL << 0)
#define KIRA_VKSYNC_STAGE2_DRAW_INDIRECT            (1ULL << 1)
#define KIRA_VKSYNC_STAGE2_VERTEX_INPUT             (1ULL << 2)
#define KIRA_VKSYNC_STAGE2_VERTEX_SHADER            (1ULL << 3)
#define KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER          (1ULL << 7)
#define KIRA_VKSYNC_STAGE2_EARLY_FRAGMENT_TESTS     (1ULL << 8)
#define KIRA_VKSYNC_STAGE2_LATE_FRAGMENT_TESTS      (1ULL << 9)
#define KIRA_VKSYNC_STAGE2_COLOR_ATTACHMENT_OUTPUT  (1ULL << 10)
#define KIRA_VKSYNC_STAGE2_COMPUTE_SHADER           (1ULL << 11)
#define KIRA_VKSYNC_STAGE2_ALL_TRANSFER             (1ULL << 12)
#define KIRA_VKSYNC_STAGE2_BOTTOM_OF_PIPE           (1ULL << 13)
#define KIRA_VKSYNC_STAGE2_HOST                     (1ULL << 14)
#define KIRA_VKSYNC_STAGE2_ALL_GRAPHICS             (1ULL << 15)
#define KIRA_VKSYNC_STAGE2_ALL_COMMANDS             (1ULL << 16)
#define KIRA_VKSYNC_STAGE2_COPY                     (1ULL << 32)
#define KIRA_VKSYNC_STAGE2_RESOLVE                  (1ULL << 33)
#define KIRA_VKSYNC_STAGE2_BLIT                     (1ULL << 34)
#define KIRA_VKSYNC_STAGE2_CLEAR                    (1ULL << 35)

/*
 * 64-bit VK_ACCESS_2 flags (Khronos VkAccessFlagBits2 values)
 */
typedef uint64_t kira_vksync_access2_t;

#define KIRA_VKSYNC_ACCESS2_NONE                        (0ULL)
#define KIRA_VKSYNC_ACCESS2_INDIRECT_COMMAND_READ       (1ULL << 0)
#define KIRA_VKSYNC_ACCESS2_INDEX_READ                  (1ULL << 1)
#define KIRA_VKSYNC_ACCESS2_VERTEX_ATTRIBUTE_READ       (1ULL << 2)
#define KIRA_VKSYNC_ACCESS2_UNIFORM_READ                (1ULL << 3)
#define KIRA_VKSYNC_ACCESS2_INPUT_ATTACHMENT_READ       (1ULL << 4)
#define KIRA_VKSYNC_ACCESS2_SHADER_READ                 (1ULL << 5)
#define KIRA_VKSYNC_ACCESS2_SHADER_WRITE                (1ULL << 6)
#define KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_READ       (1ULL << 7)
#define KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_WRITE      (1ULL << 8)
#define KIRA_VKSYNC_ACCESS2_DEPTH_STENCIL_READ          (1ULL << 9)
#define KIRA_VKSYNC_ACCESS2_DEPTH_STENCIL_WRITE         (1ULL << 10)
#define KIRA_VKSYNC_ACCESS2_TRANSFER_READ               (1ULL << 11)
#define KIRA_VKSYNC_ACCESS2_TRANSFER_WRITE              (1ULL << 12)
#define KIRA_VKSYNC_ACCESS2_HOST_READ                   (1ULL << 13)
#define KIRA_VKSYNC_ACCESS2_HOST_WRITE                  (1ULL << 14)
#define KIRA_VKSYNC_ACCESS2_MEMORY_READ                 (1ULL << 15)
#define KIRA_VKSYNC_ACCESS2_MEMORY_WRITE                (1ULL << 16)
#define KIRA_VKSYNC_ACCESS2_SHADER_SAMPLED_READ         (1ULL << 32)
#define KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_READ         (1ULL << 33)
#define KIRA_VKSYNC_ACCESS2_SHADER_STORAGE_WRITE        (1ULL << 34)

/* =========================================================================
 * Part 1: Monotonic 64-bit Timeline Semaphore Pool (VK_KHR_timeline_semaphore)
 * ========================================================================= */

typedef struct kira_vksync_waiter kira_vksync_waiter_t;

typedef void (*kira_vksync_wait_cb_t)(kira_vksync_waiter_t *waiter,
                                      kira_vksync_status_t status,
                                      uint64_t current_value,
                                      void *user_ctx);

/* Intrusive waiter node linked into semaphore waiter rings */
struct kira_vksync_waiter {
    struct kira_vksync_waiter *next;
    struct kira_vksync_waiter *prev;
    uint32_t sem_id;
    uint64_t wait_value;
    uint64_t deadline_ns; /* 0 = unbounded, >0 = monotonic ns deadline */
    bool wait_avail;      /* true = require materialized_value >= wait_value */
    bool completed;
    kira_vksync_status_t result;
    kira_vksync_wait_cb_t callback;
    void *user_ctx;
};

typedef kira_vksync_status_t (*kira_vksync_timeline_signal_hook_t)(
    uint32_t sem_id,
    uint64_t value,
    int event_fd,
    void *user_ctx);

typedef kira_vksync_status_t (*kira_vksync_timeline_wait_hook_t)(
    uint32_t sem_id,
    uint64_t wait_value,
    uint64_t timeout_ns,
    bool wait_avail,
    int event_fd,
    void *user_ctx);

typedef struct {
    bool active;
    uint32_t id;
    uint64_t value;
    uint64_t materialized_value;
    uint64_t signal_count;
    int32_t poison_status;
    bool has_event_fd;
    int event_fd;
    kira_vksync_timeline_signal_hook_t signal_hook;
    kira_vksync_timeline_wait_hook_t wait_hook;
    void *hook_ctx;
    kira_vksync_waiter_t *waiter_head;
    char name[KIRA_VKSYNC_NAME_MAX];
} kira_vksync_sem_t;

typedef struct {
    kira_vksync_sem_t slots[KIRA_VKSYNC_MAX_SEMAPHORES];
    uint32_t active_count;
} kira_vksync_sem_pool_t;

/*
 * Contract: kira_vksync_sem_pool_init
 *   requires:   pool != NULL (no-op if NULL).
 *   ensures:    zero-initializes all semaphore slots and active_count.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_SEMAPHORES) steps.
 *   effects:    mutates *pool.
 */
void kira_vksync_sem_pool_init(kira_vksync_sem_pool_t *pool);

/*
 * Contract: kira_vksync_sem_create
 *   requires:   pool != NULL && out_sem_id != NULL.
 *   ensures:    allocates free semaphore slot with initial_value or returns ERR_CAPACITY.
 *   terminates: always, in O(KIRA_VKSYNC_MAX_SEMAPHORES) steps.
 *   effects:    mutates *pool and *out_sem_id.
 */
kira_vksync_status_t kira_vksync_sem_create(kira_vksync_sem_pool_t *pool,
                                            uint64_t initial_value,
                                            const char *name,
                                            uint32_t *out_sem_id);

/*
 * Contract: kira_vksync_sem_destroy
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    cancels/unlinks active waiters with ERR_NOT_FOUND and clears slot.
 *   terminates: always, bounded by active waiters on slot.
 *   effects:    mutates *pool and invokes waiter callbacks.
 */
kira_vksync_status_t kira_vksync_sem_destroy(kira_vksync_sem_pool_t *pool,
                                             uint32_t sem_id);

/*
 * Contract: kira_vksync_sem_signal
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    monotonically advances timeline semaphore to value (rejecting <= current
 *               with ERR_NON_MONOTONIC or poisoned with ERR_POISONED) and dispatches waiters.
 *   terminates: always, bounded by active waiters on slot.
 *   effects:    mutates slot value, notifies eventfd/signal_hook, invokes waiter callbacks.
 */
kira_vksync_status_t kira_vksync_sem_signal(kira_vksync_sem_pool_t *pool,
                                            uint32_t sem_id,
                                            uint64_t value);

/*
 * Contract: kira_vksync_sem_submit_pending
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    advances pending_value monotonically without advancing materialized value,
 *               dispatching wait_avail waiters.
 *   terminates: always, bounded by active waiters on slot.
 *   effects:    mutates slot pending_value and invokes wait_avail callbacks.
 */
kira_vksync_status_t kira_vksync_sem_submit_pending(kira_vksync_sem_pool_t *pool,
                                                    uint32_t sem_id,
                                                    uint64_t value);

/*
 * Contract: kira_vksync_sem_materialize
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    advances materialized value monotonically up to pending_value and dispatches waiters.
 *   terminates: always, bounded by active waiters on slot.
 *   effects:    mutates slot value, notifies eventfd, invokes waiter callbacks.
 */
kira_vksync_status_t kira_vksync_sem_materialize(kira_vksync_sem_pool_t *pool,
                                                 uint32_t sem_id,
                                                 uint64_t materialized_value);

/*
 * Contract: kira_vksync_sem_poison
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES && reason != KIRA_VKSYNC_OK.
 *   ensures:    marks semaphore poisoned and dispatches all pending waiters with reason.
 *   terminates: always, bounded by active waiters on slot.
 *   effects:    mutates slot poison_status and invokes waiter callbacks.
 */
kira_vksync_status_t kira_vksync_sem_poison(kira_vksync_sem_pool_t *pool,
                                            uint32_t sem_id,
                                            kira_vksync_status_t reason);

/*
 * Contract: kira_vksync_sem_query_poison
 *   requires:   pool != NULL && out_poison_status != NULL.
 *   ensures:    writes slot poison_status to *out_poison_status on valid active sem_id.
 *   terminates: always (constant-time).
 *   effects:    writes *out_poison_status.
 */
kira_vksync_status_t kira_vksync_sem_query_poison(const kira_vksync_sem_pool_t *pool,
                                                  uint32_t sem_id,
                                                  int32_t *out_poison_status);

/*
 * Contract: kira_vksync_sem_query
 *   requires:   pool != NULL && out_value != NULL.
 *   ensures:    writes current materialized value to *out_value on valid active sem_id.
 *   terminates: always (constant-time).
 *   effects:    writes *out_value.
 */
kira_vksync_status_t kira_vksync_sem_query(const kira_vksync_sem_pool_t *pool,
                                           uint32_t sem_id,
                                           uint64_t *out_value);

/*
 * Contract: kira_vksync_sem_is_signaled
 *   requires:   pool != NULL.
 *   ensures:    returns true iff sem_id is active, unpoisoned, and value >= wait_value.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vksync_sem_is_signaled(const kira_vksync_sem_pool_t *pool,
                                 uint32_t sem_id,
                                 uint64_t wait_value);

/*
 * Contract: kira_vksync_sem_wait_all
 *   requires:   pool != NULL; sem_ids != NULL && wait_values != NULL when count > 0.
 *   ensures:    returns true iff all count semaphores are signaled >= wait_values[i].
 *   terminates: always, in O(count) steps.
 *   effects:    none (pure).
 */
bool kira_vksync_sem_wait_all(const kira_vksync_sem_pool_t *pool,
                              const uint32_t *sem_ids,
                              const uint64_t *wait_values,
                              size_t count);

/*
 * Contract: kira_vksync_sem_wait_any
 *   requires:   pool != NULL; sem_ids != NULL && wait_values != NULL when count > 0.
 *   ensures:    returns true iff at least one semaphore is signaled >= wait_values[i].
 *   terminates: always, in O(count) steps.
 *   effects:    none (pure).
 */
bool kira_vksync_sem_wait_any(const kira_vksync_sem_pool_t *pool,
                              const uint32_t *sem_ids,
                              const uint64_t *wait_values,
                              size_t count);

/*
 * Contract: kira_vksync_sem_wait_arm
 *   requires:   pool != NULL && out_waiter != NULL.
 *   ensures:    either completes immediately (invoking cb if already satisfied/poisoned)
 *               or links *out_waiter into semaphore waiter ring.
 *   terminates: always (constant-time).
 *   effects:    mutates *out_waiter, semaphore waiter ring, and invokes cb if satisfied.
 */
kira_vksync_status_t kira_vksync_sem_wait_arm(kira_vksync_sem_pool_t *pool,
                                              uint32_t sem_id,
                                              uint64_t wait_value,
                                              uint64_t deadline_ns,
                                              bool wait_avail,
                                              kira_vksync_wait_cb_t cb,
                                              void *user_ctx,
                                              kira_vksync_waiter_t *out_waiter);

/*
 * Contract: kira_vksync_sem_wait_cancel
 *   requires:   pool != NULL && waiter != NULL.
 *   ensures:    unlinks waiter from its semaphore waiter ring if active.
 *   terminates: always, bounded by waiter ring length.
 *   effects:    mutates waiter ring and *waiter.
 */
kira_vksync_status_t kira_vksync_sem_wait_cancel(kira_vksync_sem_pool_t *pool,
                                                 kira_vksync_waiter_t *waiter);

/*
 * Contract: kira_vksync_sem_poll_deadlines
 *   requires:   pool != NULL.
 *   ensures:    unlinks and expires all armed waiters with deadline_ns <= now_ns.
 *   terminates: always, bounded by total armed waiters across all slots.
 *   effects:    mutates waiter rings and invokes expired waiter callbacks.
 */
uint32_t kira_vksync_sem_poll_deadlines(kira_vksync_sem_pool_t *pool,
                                        uint64_t now_ns);

/*
 * Contract: kira_vksync_sem_attach_eventfd
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    attaches event_fd (>= 0) or detaches (< 0) on active semaphore slot.
 *   terminates: always (constant-time).
 *   effects:    mutates slot event_fd.
 */
kira_vksync_status_t kira_vksync_sem_attach_eventfd(kira_vksync_sem_pool_t *pool,
                                                    uint32_t sem_id,
                                                    int event_fd);

/*
 * Contract: kira_vksync_sem_set_timeline_hooks
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    installs external signal/wait hooks and hook_ctx on active semaphore slot.
 *   terminates: always (constant-time).
 *   effects:    mutates slot hook pointers.
 */
kira_vksync_status_t kira_vksync_sem_set_timeline_hooks(
    kira_vksync_sem_pool_t *pool,
    uint32_t sem_id,
    kira_vksync_timeline_signal_hook_t signal_hook,
    kira_vksync_timeline_wait_hook_t wait_hook,
    void *hook_ctx);

/*
 * Contract: kira_vksync_sem_wait_eventfd
 *   requires:   pool != NULL && sem_id < KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    returns OK iff semaphore reaches wait_value via fast path, wait_hook,
 *               or eventfd poll within timeout_ns; ERR_TIMEOUT or ERR_POISONED otherwise.
 *   terminates: bounded by timeout_ns.
 *   effects:    polls eventfd and/or invokes external wait_hook.
 */
kira_vksync_status_t kira_vksync_sem_wait_eventfd(kira_vksync_sem_pool_t *pool,
                                                  uint32_t sem_id,
                                                  uint64_t wait_value,
                                                  uint64_t timeout_ns,
                                                  bool wait_avail);

/* =========================================================================
 * Part 1b: DRM Syncobj Timeline Point Validation
 * ========================================================================= */

#define KIRA_VKSYNC_DRM_POINT_FLAG_TIMELINE   (0u)
#define KIRA_VKSYNC_DRM_POINT_FLAG_BINARY     (1u << 0)
#define KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL (1u << 1)
#define KIRA_VKSYNC_DRM_POINT_FLAG_VALID_MASK \
    (KIRA_VKSYNC_DRM_POINT_FLAG_BINARY | KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL)

typedef struct {
    uint32_t syncobj_handle; /* DRM syncobj handle (must be non-zero) */
    uint32_t sem_id;         /* Semaphore ID in kira_vksync_sem_pool_t */
    uint64_t point;          /* Timeline point (>0 on signal; 0 for binary) */
    uint32_t flags;          /* KIRA_VKSYNC_DRM_POINT_FLAG_* bitmask */
    bool is_signal;          /* true = signal operation, false = wait operation */
} kira_vksync_drm_point_t;

/*
 * Contract: kira_vksync_drm_point_validate
 *   requires:   pool != NULL && pt != NULL.
 *   ensures:    validates DRM syncobj handle, flags, sem_id, poison state, binary/timeline
 *               point rules, and strict monotonicity for timeline signals.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
kira_vksync_status_t kira_vksync_drm_point_validate(
    const kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt);

/*
 * Contract: kira_vksync_drm_point_is_ready
 *   requires:   pool != NULL && pt != NULL.
 *   ensures:    returns true iff pt is a valid wait point already satisfied in pool.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vksync_drm_point_is_ready(
    const kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt);

/*
 * Contract: kira_vksync_drm_point_signal
 *   requires:   pool != NULL && pt != NULL && pt->is_signal.
 *   ensures:    validates DRM syncobj signal point and advances timeline semaphore.
 *   terminates: always, bounded by active waiters on slot.
 *   effects:    mutates semaphore state and notifies waiters/eventfd.
 */
kira_vksync_status_t kira_vksync_drm_point_signal(
    kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt);

/*
 * Contract: kira_vksync_drm_point_wait
 *   requires:   pool != NULL && pt != NULL && !pt->is_signal.
 *   ensures:    validates DRM syncobj wait point and waits via fast path, wait_hook, or eventfd.
 *   terminates: bounded by timeout_ns.
 *   effects:    polls eventfd / invokes wait_hook.
 */
kira_vksync_status_t kira_vksync_drm_point_wait(
    kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt,
    uint64_t timeout_ns);

/* =========================================================================
 * Part 2: Multi-Queue Render-Graph & Barrier Dependency Scheduler
 * ========================================================================= */

typedef struct {
    uint32_t id;
    kira_vksync_res_type_t type;
    kira_vksync_layout_t initial_layout;
    kira_vksync_queue_t initial_queue;
    char name[KIRA_VKSYNC_NAME_MAX];
} kira_vksync_resource_t;

typedef struct {
    uint32_t resource_id;
    kira_vksync_usage_t usage;
    kira_vksync_stage2_t stage_mask;
    kira_vksync_access2_t access_mask;
    kira_vksync_layout_t layout;
} kira_vksync_res_use_t;

typedef struct {
    uint32_t sem_id;
    uint64_t value;
    kira_vksync_stage2_t stage_mask;
} kira_vksync_sem_op_t;

typedef struct {
    uint32_t id;
    kira_vksync_queue_t queue;
    char name[KIRA_VKSYNC_NAME_MAX];

    kira_vksync_res_use_t uses[KIRA_VKSYNC_MAX_USAGES_PER_PASS];
    uint32_t use_count;

    kira_vksync_sem_op_t waits[KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS];
    uint32_t wait_count;

    kira_vksync_sem_op_t signals[KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS];
    uint32_t signal_count;
} kira_vksync_pass_t;

typedef struct {
    uint32_t src_pass;
    uint32_t dst_pass;
} kira_vksync_edge_t;

typedef struct {
    kira_vksync_resource_t resources[KIRA_VKSYNC_MAX_RESOURCES];
    uint32_t resource_count;

    kira_vksync_pass_t passes[KIRA_VKSYNC_MAX_PASSES];
    uint32_t pass_count;

    kira_vksync_edge_t explicit_deps[KIRA_VKSYNC_MAX_EXPLICIT_DEPS];
    uint32_t explicit_dep_count;
} kira_vksync_graph_t;

/* Compact <= 64 B handle owning a 2 MiB HugePage-backed render graph */
typedef struct {
    void *arena_ptr;
    size_t mapped_len;
    bool hugepage_hint;
    uint32_t tier;
    kira_vksync_graph_t *graph;
    uint32_t magic;
    uint32_t flags;
} kira_vksync_graph_arena_t;

/* Emitted minimal VK_KHR_synchronization2 barrier (emitted before dst_pass) */
typedef struct {
    uint32_t src_pass;
    uint32_t dst_pass;
    uint32_t resource_id;
    kira_vksync_hazard_t hazard;

    kira_vksync_stage2_t src_stage_mask;
    kira_vksync_access2_t src_access_mask;
    kira_vksync_stage2_t dst_stage_mask;
    kira_vksync_access2_t dst_access_mask;

    kira_vksync_layout_t old_layout;
    kira_vksync_layout_t new_layout;

    kira_vksync_queue_t src_queue;
    kira_vksync_queue_t dst_queue;
    bool is_queue_transfer;
    bool is_split_barrier;
    uint32_t split_event_id;
} kira_vksync_barrier2_t;

/* Synthesized cross-queue timeline semaphore synchronization */
typedef struct {
    uint32_t src_pass;
    uint32_t dst_pass;
    kira_vksync_queue_t src_queue;
    kira_vksync_queue_t dst_queue;
    uint32_t sem_id;
    uint64_t signal_value;
    kira_vksync_stage2_t src_stage_mask;
    kira_vksync_stage2_t dst_stage_mask;
} kira_vksync_queue_sync_t;

/* Compiled schedule output */
typedef struct {
    uint32_t ordered_passes[KIRA_VKSYNC_MAX_PASSES];
    uint32_t ordered_count;

    kira_vksync_barrier2_t barriers[KIRA_VKSYNC_MAX_BARRIERS];
    uint32_t barrier_count;

    kira_vksync_queue_sync_t queue_syncs[KIRA_VKSYNC_MAX_SEM_TRANSFERS];
    uint32_t queue_sync_count;

    /* Per-queue auto-allocated timeline semaphores (one per queue if used) */
    uint32_t queue_sem_ids[KIRA_VKSYNC_QUEUE_COUNT];

    /* Hazard counters for telemetry & verification */
    uint32_t raw_count;
    uint32_t war_count;
    uint32_t waw_count;
    uint32_t coalesced_count;
    uint32_t split_barrier_count;

    /* Deadlock diagnostics (populated when compile returns CYCLE_DEADLOCK) */
    uint32_t cycle_passes[KIRA_VKSYNC_MAX_PASSES];
    uint32_t cycle_pass_count;

    /* Full 256-bit deterministic SHA-256 digest of compiled schedule */
    uint8_t schedule_sha256[KIRA_VKSYNC_SHA256_SIZE];
} kira_vksync_schedule_t;

/* HugePage-backed render-graph arena API (<= 64 B stack handle) */
/*
 * Contract: kira_vksync_graph_arena_create
 *   requires:   arena != NULL.
 *   ensures:    allocates 2 MiB HugePage-backed render graph and initializes it.
 *   terminates: always (constant-time).
 *   effects:    maps/allocates memory and mutates *arena.
 */
kira_vksync_status_t kira_vksync_graph_arena_create(kira_vksync_graph_arena_t *arena);

/*
 * Contract: kira_vksync_graph_arena_destroy
 *   requires:   none (safe on NULL or zeroed arena).
 *   ensures:    unmaps/frees arena backing buffer and zeroes *arena.
 *   terminates: always (constant-time).
 *   effects:    frees backing memory and mutates *arena.
 */
void kira_vksync_graph_arena_destroy(kira_vksync_graph_arena_t *arena);

/*
 * Contract: kira_vksync_graph_arena_reset
 *   requires:   arena != NULL with valid magic and backing graph.
 *   ensures:    resets the backing render-graph to empty state.
 *   terminates: always, in O(sizeof(kira_vksync_graph_t)) steps.
 *   effects:    zeroes backing graph.
 */
void kira_vksync_graph_arena_reset(kira_vksync_graph_arena_t *arena);

/*
 * Contract: kira_vksync_graph_arena_ptr
 *   requires:   none (returns NULL if arena invalid).
 *   ensures:    returns validated kira_vksync_graph_t* or NULL.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
kira_vksync_graph_t *kira_vksync_graph_arena_ptr(const kira_vksync_graph_arena_t *arena);

/*
 * Contract: kira_vksync_graph_arena_compile
 *   requires:   arena != NULL && out_schedule != NULL.
 *   ensures:    compiles arena's render graph into *out_schedule.
 *   terminates: always, bounded by graph pass/resource counts.
 *   effects:    writes *out_schedule and optional sem_pool queue semaphores.
 */
kira_vksync_status_t kira_vksync_graph_arena_compile(
    const kira_vksync_graph_arena_t *arena,
    kira_vksync_sem_pool_t *sem_pool,
    kira_vksync_schedule_t *out_schedule);

/* Render-graph construction API */
/*
 * Contract: kira_vksync_graph_init
 *   requires:   graph != NULL (no-op if NULL).
 *   ensures:    zeroes *graph.
 *   terminates: always (constant-time).
 *   effects:    mutates *graph.
 */
void kira_vksync_graph_init(kira_vksync_graph_t *graph);

/*
 * Contract: kira_vksync_graph_add_resource
 *   requires:   graph != NULL && out_res_id != NULL.
 *   ensures:    registers resource if capacity and enum values are valid; writes *out_res_id.
 *   terminates: always (constant-time).
 *   effects:    mutates *graph and *out_res_id.
 */
kira_vksync_status_t kira_vksync_graph_add_resource(
    kira_vksync_graph_t *graph,
    const char *name,
    kira_vksync_res_type_t type,
    kira_vksync_layout_t initial_layout,
    kira_vksync_queue_t initial_queue,
    uint32_t *out_res_id);

/*
 * Contract: kira_vksync_graph_add_pass
 *   requires:   graph != NULL && out_pass_id != NULL.
 *   ensures:    registers render/compute/transfer pass if capacity and queue are valid.
 *   terminates: always (constant-time).
 *   effects:    mutates *graph and *out_pass_id.
 */
kira_vksync_status_t kira_vksync_graph_add_pass(
    kira_vksync_graph_t *graph,
    const char *name,
    kira_vksync_queue_t queue,
    uint32_t *out_pass_id);

/*
 * Contract: kira_vksync_graph_pass_use_resource
 *   requires:   graph != NULL && pass_id < pass_count && resource_id < resource_count.
 *   ensures:    validates usage/access/stage/layout and appends resource usage to pass.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[pass_id].
 */
kira_vksync_status_t kira_vksync_graph_pass_use_resource(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t resource_id,
    kira_vksync_usage_t usage,
    kira_vksync_stage2_t stage_mask,
    kira_vksync_access2_t access_mask,
    kira_vksync_layout_t layout);

/*
 * Contract: kira_vksync_graph_add_dependency
 *   requires:   graph != NULL && src_pass_id < pass_count && dst_pass_id < pass_count.
 *   ensures:    records explicit pass-to-pass dependency edge (rejecting self-cycles).
 *   terminates: always (constant-time).
 *   effects:    mutates graph->explicit_deps.
 */
kira_vksync_status_t kira_vksync_graph_add_dependency(
    kira_vksync_graph_t *graph,
    uint32_t src_pass_id,
    uint32_t dst_pass_id);

/*
 * Contract: kira_vksync_graph_pass_wait_sem
 *   requires:   graph != NULL && pass_id < pass_count && sem_id != INVALID_ID.
 *   ensures:    validates stage_mask for pass queue and appends semaphore wait op.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[pass_id].waits.
 */
kira_vksync_status_t kira_vksync_graph_pass_wait_sem(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t sem_id,
    uint64_t wait_value,
    kira_vksync_stage2_t stage_mask);

/*
 * Contract: kira_vksync_graph_pass_signal_sem
 *   requires:   graph != NULL && pass_id < pass_count && sem_id != INVALID_ID.
 *   ensures:    validates stage_mask for pass queue and appends semaphore signal op.
 *   terminates: always (constant-time).
 *   effects:    mutates graph->passes[pass_id].signals.
 */
kira_vksync_status_t kira_vksync_graph_pass_signal_sem(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t sem_id,
    uint64_t signal_value,
    kira_vksync_stage2_t stage_mask);

/*
 * Contract: kira_vksync_graph_compile
 *   requires:   graph != NULL && out_schedule != NULL.
 *   ensures:    validates graph bounds/stages/accesses, detects cycles, emits minimal
 *               Sync2 barriers and cross-queue timeline syncs, and computes SHA-256 digest.
 *   terminates: always, bounded by O(pass_count^2 + resource_count * pass_count).
 *   effects:    allocates/frees HugePage workspace, writes *out_schedule, mutates sem_pool.
 */
kira_vksync_status_t kira_vksync_graph_compile(
    const kira_vksync_graph_t *graph,
    kira_vksync_sem_pool_t *sem_pool,
    kira_vksync_schedule_t *out_schedule);

/*
 * Contract: kira_vksync_schedule_verify_digest
 *   requires:   schedule != NULL.
 *   ensures:    returns true iff schedule counts are in bounds and SHA-256 digest matches.
 *   terminates: always, in O(ordered_count + barrier_count + queue_sync_count) steps.
 *   effects:    none (pure).
 */
bool kira_vksync_schedule_verify_digest(const kira_vksync_schedule_t *schedule);

/*
 * Contract: kira_vksync_schedule_execute
 *   requires:   graph != NULL && schedule != NULL && sem_pool != NULL.
 *   ensures:    verifies schedule digest, pass/queue bounds, and wait satisfaction before
 *               advancing pass and cross-queue signal semaphores monotonically.
 *   terminates: always, bounded by schedule->ordered_count.
 *   effects:    mutates *sem_pool.
 */
kira_vksync_status_t kira_vksync_schedule_execute(
    const kira_vksync_graph_t *graph,
    const kira_vksync_schedule_t *schedule,
    kira_vksync_sem_pool_t *sem_pool);

/*
 * Contract: kira_vksync_selftest_layer3
 *   requires:   none.
 *   ensures:    returns KIRA_VKSYNC_OK iff all timeline, syncobj, hazard, and DAG tests pass.
 *   terminates: always (fixed test sequence).
 *   effects:    allocates/frees temporary HugePage arena and pipe/eventfd resources.
 */
kira_vksync_status_t kira_vksync_selftest_layer3(void);

/* Utility & diagnostics helpers */
/*
 * Contract: kira_vksync_stage_valid_for_queue
 *   requires:   none.
 *   ensures:    returns true iff stage_mask != 0 and contains only stages valid for queue.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vksync_stage_valid_for_queue(kira_vksync_queue_t queue,
                                       kira_vksync_stage2_t stage_mask);

/*
 * Contract: kira_vksync_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated status diagnostic string.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vksync_status_str(kira_vksync_status_t status);

/*
 * Contract: kira_vksync_queue_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated queue name string.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vksync_queue_name(kira_vksync_queue_t queue);

/*
 * Contract: kira_vksync_hazard_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated hazard name string.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vksync_hazard_name(kira_vksync_hazard_t hazard);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VK_SYNC2_H */
