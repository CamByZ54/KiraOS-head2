#ifndef KIRA_DEV_TREE_H
#define KIRA_DEV_TREE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Clean-Room PnP Device Tree & Bounded Two-Phase Transactional Resource Arbiter
 *
 * Design invariants:
 * - Pure C11, zero heap allocation, 0 B static .bss (100% caller-owned structs).
 * - Strict 10-state device lifecycle validated via a const uint16_t bitmask table.
 * - Generation-tagged 32-bit handles ((generation << 16) | slot) for O(1) -ESTALE rejection.
 * - Iterative cycle-checked supplier-consumer DAG (POWER_SUPPLIER, IOMMU_SUPPLIER, TUNNEL_HOST).
 * - Bounded two-phase commit (2PC) scratch-staged interval arbiter with overflow checks
 *   and an explicit max_arb_steps budget.
 * - Immediate SURPRISE_GONE cascading revocation across descendants and DAG consumers
 *   without waiting for leaked user handles.
 */

#define KIRA_DEV_MAX_NODES             64U
#define KIRA_DEV_MAX_EDGES            128U
#define KIRA_DEV_MAX_RANGES           128U
#define KIRA_DEV_NAME_MAX              32U
#define KIRA_DEV_SLOT_NONE         0xFFFFU
#define KIRA_DEV_DEFAULT_MAX_ARB_STEPS 4096U

/* Generation-tagged opaque device handle: (generation << 16) | slot */
typedef uint32_t kira_dev_handle_t;
#define KIRA_DEV_HANDLE_INVALID ((kira_dev_handle_t)0U)

static inline kira_dev_handle_t kira_dev_handle_make(uint16_t slot, uint16_t gen)
{
    return ((uint32_t)gen << 16U) | (uint32_t)slot;
}

static inline uint16_t kira_dev_handle_slot(kira_dev_handle_t h)
{
    return (uint16_t)(h & 0xFFFFU);
}

static inline uint16_t kira_dev_handle_gen(kira_dev_handle_t h)
{
    return (uint16_t)((h >> 16U) & 0xFFFFU);
}

/* Strict 10-state PnP device lifecycle */
typedef enum {
    KIRA_DEV_STATE_FREE           = 0,
    KIRA_DEV_STATE_DISCOVERED     = 1,
    KIRA_DEV_STATE_RESOURCES_HELD = 2,
    KIRA_DEV_STATE_STARTING       = 3,
    KIRA_DEV_STATE_ACTIVE         = 4,
    KIRA_DEV_STATE_QUIESCING      = 5,
    KIRA_DEV_STATE_STOPPED        = 6,
    KIRA_DEV_STATE_SURPRISE_GONE  = 7,
    KIRA_DEV_STATE_DRAINING       = 8,
    KIRA_DEV_STATE_FAULTED        = 9,
    KIRA_DEV_STATE_COUNT          = 10
} kira_dev_state_t;

_Static_assert(KIRA_DEV_STATE_COUNT == 10, "PnP device state machine must have 10 states");

/* Cross-branch supplier-consumer DAG edge kinds */
typedef enum {
    KIRA_DEV_EDGE_POWER_SUPPLIER = 1,
    KIRA_DEV_EDGE_IOMMU_SUPPLIER = 2,
    KIRA_DEV_EDGE_TUNNEL_HOST    = 3
} kira_dev_edge_kind_t;

/* Arbitrated hardware resource types */
typedef enum {
    KIRA_DEV_RES_MMIO       = 1,
    KIRA_DEV_RES_IRQ        = 2,
    KIRA_DEV_RES_IOPORT     = 3,
    KIRA_DEV_RES_IOMMU_IOVA = 4
} kira_dev_res_type_t;

/* Resource range flags */
#define KIRA_DEV_RES_FLAG_NONE           0U
#define KIRA_DEV_RES_FLAG_SHARED         (1U << 0)
#define KIRA_DEV_RES_FLAG_BOOT_ALLOCATED (1U << 1)

/* Single device node in the flat caller-owned arena */
typedef struct {
    uint16_t generation;
    uint16_t parent_slot;
    uint16_t open_handles;
    uint16_t resource_count;
    uint8_t  state;
    uint8_t  mappings_revoked;
    uint8_t  pad[2];
    uint32_t bus_id;
    char     name[KIRA_DEV_NAME_MAX];
} kira_dev_node_t;

/* Directed dependency edge: supplier_slot -> consumer_slot */
typedef struct {
    uint16_t supplier_slot;
    uint16_t consumer_slot;
    uint8_t  kind;
    uint8_t  active;
    uint8_t  pad[2];
} kira_dev_edge_t;

/* Committed or staged resource interval [base, base + length) */
typedef struct {
    uint64_t          base;
    uint64_t          length;
    uint64_t          align;
    kira_dev_handle_t owner;
    uint8_t           type;
    uint8_t           flags;
    uint8_t           active;
    uint8_t           pad;
} kira_dev_res_range_t;

/* Resource allocation request submitted to the 2PC arbiter */
typedef struct {
    kira_dev_handle_t owner;
    uint64_t          min_base;
    uint64_t          max_end;
    uint64_t          length;
    uint64_t          align;
    uint8_t           type;
    uint8_t           flags;
    uint8_t           fixed;
    uint8_t           pad;
} kira_dev_res_req_t;

/* Telemetry returned by surprise-removal cascading revocation */
typedef struct {
    uint32_t cascaded_nodes;
    uint32_t revoked_ranges;
    uint32_t leaked_handle_nodes;
} kira_dev_revoke_stats_t;

/* Caller-owned PnP device tree & transactional resource arbiter */
typedef struct {
    kira_dev_node_t      nodes[KIRA_DEV_MAX_NODES];
    kira_dev_edge_t      edges[KIRA_DEV_MAX_EDGES];
    kira_dev_res_range_t live_ranges[KIRA_DEV_MAX_RANGES];
    kira_dev_res_range_t scratch_ranges[KIRA_DEV_MAX_RANGES];
    uint32_t             node_count;
    uint32_t             edge_count;
    uint32_t             live_range_count;
    uint32_t             scratch_range_count;
    uint32_t             max_arb_steps;
    uint32_t             last_arb_steps;
    uint32_t             commit_count;
    uint32_t             rollback_count;
    uint32_t             surprise_revocations;
    uint8_t              tx_active;
    uint8_t              pad[3];
} kira_dev_tree_t;

/* Initialize a caller-owned device tree arena (sets default max_arb_steps = 4096). */
void kira_dev_tree_init(kira_dev_tree_t *tree);

/* Configure the bounded step budget for 2PC resource arbitration (0 resets to default). */
void kira_dev_tree_set_arb_budget(kira_dev_tree_t *tree, uint32_t max_steps);

/* Validate whether a transition from -> to is permitted by the 10-state bitmask table. */
bool kira_dev_state_transition_valid(kira_dev_state_t from, kira_dev_state_t to);

/*
 * Allocate and register a new device node in KIRA_DEV_STATE_DISCOVERED.
 * Pass parent == KIRA_DEV_HANDLE_INVALID for a root bus/controller.
 * Returns 0 on success and writes the generation-tagged handle to *out_handle.
 * Returns -EINVAL, -ESTALE (stale parent), or -ENOSPC (arena full).
 */
int kira_dev_add_node(kira_dev_tree_t *tree,
                      kira_dev_handle_t parent,
                      const char *name,
                      uint32_t bus_id,
                      kira_dev_handle_t *out_handle);

/* Query current state of a device handle. Returns -ESTALE if handle is stale/freed. */
int kira_dev_get_state(const kira_dev_tree_t *tree,
                       kira_dev_handle_t handle,
                       kira_dev_state_t *out_state);

/* Read-only lookup of a node by generation-tagged handle (NULL if invalid or stale). */
const kira_dev_node_t *kira_dev_lookup(const kira_dev_tree_t *tree,
                                       kira_dev_handle_t handle);

/*
 * Perform a validated state transition on a device node.
 * Transitioning to KIRA_DEV_STATE_FREE releases the slot, unlinks edges,
 * revokes any remaining ranges, and bumps generation so old handles yield -ESTALE.
 * Transitioning to KIRA_DEV_STATE_SURPRISE_GONE delegates to immediate cascading revocation.
 */
int kira_dev_transition(kira_dev_tree_t *tree,
                        kira_dev_handle_t handle,
                        kira_dev_state_t next_state);

/* Track open userspace handles on a device (for testing leaked handles on surprise removal). */
int kira_dev_acquire_user_handle(kira_dev_tree_t *tree, kira_dev_handle_t handle);
int kira_dev_release_user_handle(kira_dev_tree_t *tree, kira_dev_handle_t handle);

/*
 * Add a directed supplier -> consumer dependency edge (POWER_SUPPLIER, IOMMU_SUPPLIER,
 * or TUNNEL_HOST). Runs a mandatory iterative cycle check across both tree and DAG edges.
 * Returns 0 on success, -ELOOP on cycle/self-loop, -EEXIST on duplicate,
 * -ESTALE on stale handle, -EINVAL on invalid kind/state, or -ENOSPC if edge table full.
 */
int kira_dev_add_edge(kira_dev_tree_t *tree,
                      kira_dev_handle_t supplier,
                      kira_dev_handle_t consumer,
                      kira_dev_edge_kind_t kind);

/* Remove a specific directed supplier -> consumer dependency edge. */
int kira_dev_remove_edge(kira_dev_tree_t *tree,
                         kira_dev_handle_t supplier,
                         kira_dev_handle_t consumer,
                         kira_dev_edge_kind_t kind);

/*
 * Two-Phase Commit (2PC) bounded resource arbiter.
 * 1. kira_dev_arb_begin() stages live_ranges into scratch_ranges.
 * 2. kira_dev_arb_test_alloc() validates overflow bounds, sorts requests by descending
 *    alignment/size, and places them into scratch_ranges within max_arb_steps.
 *    Supports exclusive vs KIRA_DEV_RES_FLAG_SHARED sharing and preserves BOOT_ALLOCATED ranges.
 * 3. kira_dev_arb_commit() atomically promotes scratch_ranges to live_ranges.
 *    kira_dev_arb_rollback() discards scratch_ranges leaving live_ranges untouched.
 */
int kira_dev_arb_begin(kira_dev_tree_t *tree);

int kira_dev_arb_test_alloc(kira_dev_tree_t *tree,
                            const kira_dev_res_req_t *reqs,
                            size_t req_count,
                            kira_dev_res_range_t *out_assigned);

int kira_dev_arb_commit(kira_dev_tree_t *tree);
int kira_dev_arb_rollback(kira_dev_tree_t *tree);

/* Count currently committed live resource ranges owned by handle (-ESTALE if stale). */
int kira_dev_count_resources(const kira_dev_tree_t *tree,
                             kira_dev_handle_t handle,
                             uint32_t *out_count);

/*
 * Immediate SURPRISE_GONE cascading revocation.
 * Iteratively walks all descendants (parent->child) and DAG consumers (supplier->consumer),
 * immediately revokes all committed MMIO/IRQ/IOPORT/IOMMU ranges (even if open_handles > 0),
 * invalidates any in-flight 2PC transaction, and transitions affected nodes to SURPRISE_GONE.
 */
int kira_dev_surprise_remove(kira_dev_tree_t *tree,
                             kira_dev_handle_t handle,
                             kira_dev_revoke_stats_t *out_stats);

/* Built-in self-test suite; returns 0 on PASS, negative errno on FAIL. */
int kira_dev_tree_selftest(void);

#endif /* KIRA_DEV_TREE_H */
