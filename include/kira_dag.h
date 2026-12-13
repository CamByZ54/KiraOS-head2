#ifndef KIRA_DAG_H
#define KIRA_DAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.8.0 Parallel Boot-Wave Service Dependency DAG Planner (kira-init PID 1)
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Directed Acyclic Graph (DAG) model of boot services with `depends_on`
 *     edges, estimated startup latency (ms), and service flags
 *   - Levelized topological sort (Kahn's algorithm) grouping independent
 *     services into deterministic parallel boot waves
 *   - Exact Critical Path Method (CPM) timing analysis (earliest/latest
 *     start & finish, slack, critical-path chain, and total critical-path
 *     boot time vs. wave-barrier and sequential boot times)
 *   - Deterministic cycle detection and exact cycle-path extraction (DFS)
 *   - Bounded-worker boot-time simulation and human-readable plan formatting
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_DAG_OK                0
#define KIRA_DAG_ERR_ARGS         -1
#define KIRA_DAG_ERR_FULL         -2
#define KIRA_DAG_ERR_DUP_SERVICE  -3
#define KIRA_DAG_ERR_NOT_FOUND    -4
#define KIRA_DAG_ERR_SELF_DEP     -5
#define KIRA_DAG_ERR_DUP_EDGE     -6
#define KIRA_DAG_ERR_CYCLE        -7
#define KIRA_DAG_ERR_EMPTY        -8
#define KIRA_DAG_ERR_BUFSIZE      -9

/* Static capacity limits (zero heap allocations) */
#define KIRA_DAG_MAX_SERVICES     64U
#define KIRA_DAG_MAX_DEPS         16U
#define KIRA_DAG_NAME_MAX         48U
#define KIRA_DAG_MAX_WAVES        KIRA_DAG_MAX_SERVICES

/* Service classification flags */
#define KIRA_DAG_FLAG_NONE        0x00000000U
#define KIRA_DAG_FLAG_CRITICAL    0x00000001U
#define KIRA_DAG_FLAG_ONESHOT     0x00000002U
#define KIRA_DAG_FLAG_DAEMON      0x00000004U

/* Single boot service node */
typedef struct {
    char     name[KIRA_DAG_NAME_MAX];
    uint32_t startup_ms;
    uint32_t flags;
    uint16_t dep_indices[KIRA_DAG_MAX_DEPS]; /* Indices this service depends_on */
    uint16_t dep_count;
} kira_dag_service_t;

/* Service dependency graph */
typedef struct {
    kira_dag_service_t services[KIRA_DAG_MAX_SERVICES];
    uint16_t           service_count;
} kira_dag_t;

/* Single parallel boot wave (all services in a wave are mutually independent) */
typedef struct {
    uint16_t wave_index;
    uint16_t service_indices[KIRA_DAG_MAX_SERVICES];
    uint16_t count;
    uint32_t wave_duration_ms; /* max(startup_ms) within this wave */
    uint32_t wave_sum_ms;      /* sum(startup_ms) within this wave */
} kira_dag_wave_t;

/* Per-service Critical Path Method (CPM) schedule metrics */
typedef struct {
    uint16_t service_index;
    uint16_t wave_index;
    uint32_t earliest_start_ms;
    uint32_t earliest_finish_ms;
    uint32_t latest_start_ms;
    uint32_t latest_finish_ms;
    uint32_t slack_ms;
    bool     is_critical;
} kira_dag_node_timing_t;

/*
 * Detected dependency cycle chain.
 * For each i in [0, length - 1], node_indices[i] depends_on
 * node_indices[(i + 1) % length].
 */
typedef struct {
    bool     has_cycle;
    uint16_t node_indices[KIRA_DAG_MAX_SERVICES];
    uint16_t length;
} kira_dag_cycle_t;

/* Complete parallel boot plan produced by kira_dag_plan() */
typedef struct {
    kira_dag_wave_t        waves[KIRA_DAG_MAX_WAVES];
    uint16_t               wave_count;
    uint16_t               topo_order[KIRA_DAG_MAX_SERVICES];
    uint16_t               topo_count;
    kira_dag_node_timing_t timings[KIRA_DAG_MAX_SERVICES];
    uint16_t               critical_path[KIRA_DAG_MAX_SERVICES];
    uint16_t               critical_path_len;
    uint32_t               critical_path_ms;     /* Event-driven DAG critical path */
    uint32_t               wave_barrier_boot_ms; /* Sum of wave_duration_ms */
    uint32_t               sequential_boot_ms;   /* Sum of all startup_ms */
    uint16_t               max_parallelism;      /* Max services in any wave */
    double                 speedup_factor;       /* sequential / critical_path */
    kira_dag_cycle_t       cycle;                /* Populated on KIRA_DAG_ERR_CYCLE */
} kira_dag_plan_t;

/* Initialize an empty service dependency DAG */
void kira_dag_init(kira_dag_t *dag);

/* Register a boot service with estimated startup latency (ms) and flags */
int kira_dag_add_service(kira_dag_t *dag,
                         const char *name,
                         uint32_t    startup_ms,
                         uint32_t    flags,
                         uint16_t   *out_index);

/* Look up a service index by name */
int kira_dag_find_service(const kira_dag_t *dag,
                          const char       *name,
                          uint16_t         *out_index);

/*
 * Add a directed dependency edge: `service_name` depends_on `depends_on_name`
 * (so `depends_on_name` must complete before `service_name` can start).
 */
int kira_dag_add_dependency(kira_dag_t *dag,
                            const char *service_name,
                            const char *depends_on_name);

/* Add a directed dependency edge using service indices */
int kira_dag_add_dependency_by_index(kira_dag_t *dag,
                                     uint16_t    service_idx,
                                     uint16_t    depends_on_idx);

/*
 * Detect whether the graph contains any dependency cycle.
 * Returns KIRA_DAG_OK if acyclic, or KIRA_DAG_ERR_CYCLE if a cycle is found
 * (populating `out_cycle` when non-NULL).
 */
int kira_dag_detect_cycle(const kira_dag_t *dag, kira_dag_cycle_t *out_cycle);

/*
 * Compute the full levelized parallel boot-wave plan and CPM critical-path
 * schedule. Returns KIRA_DAG_OK on success, or KIRA_DAG_ERR_CYCLE if a cycle
 * prevents topological ordering (populating `out_plan->cycle`).
 */
int kira_dag_plan(const kira_dag_t *dag, kira_dag_plan_t *out_plan);

/*
 * Simulate event-driven execution with a fixed pool of `max_workers` parallel
 * service launchers (using latest-start-time priority).
 * With max_workers == 1, matches sequential_boot_ms.
 * With max_workers >= service_count, matches critical_path_ms.
 */
int kira_dag_simulate_workers(const kira_dag_t      *dag,
                              const kira_dag_plan_t *plan,
                              uint16_t               max_workers,
                              uint32_t              *out_boot_ms);

/* Format a human-readable boot-wave summary into `buf` */
int kira_dag_format_plan(const kira_dag_t      *dag,
                         const kira_dag_plan_t *plan,
                         char                  *buf,
                         size_t                 buf_size,
                         size_t                *out_len);

/* Return a static human-readable string for a KIRA_DAG_* status code */
const char *kira_dag_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DAG_H */
