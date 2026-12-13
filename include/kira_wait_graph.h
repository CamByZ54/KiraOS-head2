#ifndef KIRA_WAIT_GRAPH_H
#define KIRA_WAIT_GRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * N153 Kira-WaitGraph: Clean-room bounded Wait-For Deadlock Detection Graph
 * and Priority Inheritance Chain Guard for the kira-init core kernel boundary
 * in pure ISO C11.
 *
 * Guarantees:
 *   - 0 B static .bss: all state is caller-owned inside kira_wait_graph_t
 *   - Zero heap allocations, zero recursion
 *   - Bounded graph capacity: <= KIRA_WAIT_GRAPH_MAX_NODES (64) nodes
 *   - Iterative O(V) cycle detection using 64-bit visited bitmasks
 *   - Bounded priority-inheritance propagation (depth <= 8 hops)
 *   - Deterministic victim selection on cycle detection
 *     (lowest base_prio -> newest wait_seq -> highest tid)
 *   - Safe node removal and lock-owner handoff without stale edges or PI leaks
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_WAIT_GRAPH_MAX_NODES 64U
#define KIRA_WAIT_PI_MAX_DEPTH     8U
#define KIRA_WAIT_TID_NONE         0U
#define KIRA_WAIT_RESOURCE_NONE    0U
#define KIRA_WAIT_SLOT_NONE        0xFFU

typedef enum {
    KIRA_WAIT_OK                  =  0,
    KIRA_WAIT_ERR_INVALID         = -1, /* NULL pointer or zero TID/resource */
    KIRA_WAIT_ERR_FULL            = -2, /* Graph reached 64-node capacity */
    KIRA_WAIT_ERR_EXISTS          = -3, /* TID already registered in graph */
    KIRA_WAIT_ERR_NOT_FOUND       = -4, /* TID not found in graph */
    KIRA_WAIT_ERR_ALREADY_WAITING = -5, /* Waiter already has an active edge */
    KIRA_WAIT_ERR_DEADLOCK        = -6  /* Edge or handoff would form a cycle */
} kira_wait_err_t;

typedef struct {
    uint64_t wait_seq;
    uint32_t tid;
    uint32_t wait_resource_id;
    uint8_t  base_prio;
    uint8_t  eff_prio;
    uint8_t  waiting_on_slot;
    uint8_t  active;
    uint32_t reserved;
} kira_wait_node_t;

typedef struct {
    uint64_t edges_added;
    uint64_t edges_cleared;
    uint64_t deadlocks_detected;
    uint64_t pi_recomputes;
    uint64_t pi_depth_clamps;
} kira_wait_graph_stats_t;

typedef struct {
    kira_wait_node_t        nodes[KIRA_WAIT_GRAPH_MAX_NODES];
    uint64_t                next_seq;
    uint32_t                node_count;
    uint32_t                edge_count;
    kira_wait_graph_stats_t stats;
} kira_wait_graph_t;

typedef struct {
    uint32_t tid;
    uint32_t waiting_on_tid;
    uint32_t wait_resource_id;
    uint64_t wait_seq;
    uint8_t  base_prio;
    uint8_t  eff_prio;
    bool     is_waiting;
} kira_wait_node_info_t;

typedef struct {
    uint32_t cycle_tids[KIRA_WAIT_GRAPH_MAX_NODES];
    size_t   cycle_len;
    uint32_t victim_tid;
} kira_wait_cycle_info_t;

_Static_assert(KIRA_WAIT_GRAPH_MAX_NODES <= 64U,
               "kira_wait_graph_t bitmasks require <= 64 nodes");
_Static_assert(KIRA_WAIT_PI_MAX_DEPTH <= 8U,
               "Priority-inheritance propagation depth must be <= 8");

/* Initialize a caller-owned wait-for graph to empty state. */
kira_wait_err_t kira_wait_graph_init(kira_wait_graph_t *g);

/* Register a task/thread node with a unique non-zero TID and base priority. */
kira_wait_err_t kira_wait_graph_add_node(kira_wait_graph_t *g,
                                         uint32_t tid,
                                         uint8_t base_prio);

/*
 * Remove a task/thread node, clearing its outgoing edge and any incoming
 * waiter edges targeting it so no stale edges or priority boosts remain.
 */
kira_wait_err_t kira_wait_graph_remove_node(kira_wait_graph_t *g,
                                            uint32_t tid);

/* Update a node's base priority and recompute bounded PI chains. */
kira_wait_err_t kira_wait_graph_set_base_prio(kira_wait_graph_t *g,
                                              uint32_t tid,
                                              uint8_t new_base_prio);

/*
 * Add a directed wait edge (waiter_tid -> owner_tid) for resource_id.
 * Performs iterative O(V) cycle detection before committing the edge.
 * On cycle detection, leaves the graph unchanged, populates out_cycle (if
 * non-NULL) with the cycle members and deterministic victim_tid, and returns
 * KIRA_WAIT_ERR_DEADLOCK.
 */
kira_wait_err_t kira_wait_graph_add_wait(kira_wait_graph_t *g,
                                         uint32_t waiter_tid,
                                         uint32_t owner_tid,
                                         uint32_t resource_id,
                                         kira_wait_cycle_info_t *out_cycle);

/* Clear waiter_tid's outgoing wait edge and recompute bounded PI chains. */
kira_wait_err_t kira_wait_graph_clear_wait(kira_wait_graph_t *g,
                                           uint32_t waiter_tid);

/*
 * Atomically transfer ownership of resource_id from old_owner_tid to
 * new_owner_tid: clears new_owner_tid's wait on (old_owner_tid, resource_id)
 * if present, retargets other waiters on (old_owner_tid, resource_id) to
 * new_owner_tid after verifying cycle-freedom, and recomputes PI chains.
 */
kira_wait_err_t kira_wait_graph_transfer_owner(kira_wait_graph_t *g,
                                               uint32_t resource_id,
                                               uint32_t old_owner_tid,
                                               uint32_t new_owner_tid,
                                               kira_wait_cycle_info_t *out_cycle);

/*
 * Iterative O(V) full-graph cycle check. Returns true if any cycle exists
 * (populating out_cycle when non-NULL), false if the graph is acyclic or NULL.
 */
bool kira_wait_graph_detect_cycle(const kira_wait_graph_t *g,
                                  kira_wait_cycle_info_t *out_cycle);

/*
 * Deterministic victim selection over a cycle of TIDs:
 *   1. Lowest base_prio
 *   2. Newest wait_seq (highest sequence number)
 *   3. Highest tid
 */
kira_wait_err_t kira_wait_graph_select_victim(const kira_wait_graph_t *g,
                                              const uint32_t *cycle_tids,
                                              size_t cycle_len,
                                              uint32_t *out_victim_tid);

/* Inspection helpers. */
kira_wait_err_t kira_wait_graph_get_node(const kira_wait_graph_t *g,
                                         uint32_t tid,
                                         kira_wait_node_info_t *out_info);

kira_wait_err_t kira_wait_graph_effective_prio(const kira_wait_graph_t *g,
                                               uint32_t tid,
                                               uint8_t *out_prio);

kira_wait_err_t kira_wait_graph_get_stats(const kira_wait_graph_t *g,
                                          kira_wait_graph_stats_t *out_stats);

uint32_t kira_wait_graph_node_count(const kira_wait_graph_t *g);
uint32_t kira_wait_graph_edge_count(const kira_wait_graph_t *g);

/* Built-in deterministic self-test (returns 0 on PASS). */
int kira_wait_graph_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAIT_GRAPH_H */
