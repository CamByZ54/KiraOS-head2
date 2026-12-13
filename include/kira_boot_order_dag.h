/*
 * KiraOS v0.1.0-alpha — N162 Kira-BootOrderDAG
 * Clean-Room Deterministic PID-1 Boot Dependency DAG:
 *   - Iterative Kahn's topological sort with deterministic cycle detection
 *   - Parallel boot-wave scheduler (<= 64 units, O(N^2) bounded, zero heap)
 *   - Critical-path latency estimator (earliest start/finish + critical chain)
 *   - A/B slot boot-attempt automatic rollback FSM
 *
 * Pure ISO C11, 0 B static .bss, caller-owned stack-safe structures.
 */

#ifndef KIRA_BOOT_ORDER_DAG_H
#define KIRA_BOOT_ORDER_DAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Capacity Limits, Flags, and Status Codes
 * ============================================================================ */

#define KIRA_BOD_MAX_UNITS        64u
#define KIRA_BOD_NAME_MAX         32u
#define KIRA_BOD_NO_UNIT          0xFFFFu

/* Unit classification flags */
#define KIRA_BOD_FLAG_NONE        0x00000000u
#define KIRA_BOD_FLAG_CRITICAL    0x00000001u
#define KIRA_BOD_FLAG_EARLY       0x00000002u
#define KIRA_BOD_FLAG_DAEMON      0x00000004u
#define KIRA_BOD_FLAG_ONESHOT     0x00000008u

/* Status / error codes */
typedef enum {
    KIRA_BOD_OK                   =  0,
    KIRA_BOD_ERR_INVALID          = -1,
    KIRA_BOD_ERR_FULL             = -2,
    KIRA_BOD_ERR_DUP_UNIT         = -3,
    KIRA_BOD_ERR_NOT_FOUND        = -4,
    KIRA_BOD_ERR_SELF_DEP         = -5,
    KIRA_BOD_ERR_DUP_EDGE         = -6,
    KIRA_BOD_ERR_CYCLE            = -7,
    KIRA_BOD_ERR_EMPTY            = -8,
    KIRA_BOD_ERR_ROLLBACK         = -9,
    KIRA_BOD_ERR_NO_BOOTABLE_SLOT = -10
} kira_bod_status_t;

/* A/B slot identifiers */
typedef enum {
    KIRA_BOD_SLOT_A    = 0u,
    KIRA_BOD_SLOT_B    = 1u,
    KIRA_BOD_SLOT_NONE = 2u
} kira_bod_slot_id_t;

/* A/B slot health states */
typedef enum {
    KIRA_BOD_SLOT_UNBOOTABLE = 0u,
    KIRA_BOD_SLOT_TRIAL      = 1u,
    KIRA_BOD_SLOT_GOOD       = 2u,
    KIRA_BOD_SLOT_BAD        = 3u
} kira_bod_slot_state_t;

/* ============================================================================
 * Caller-Owned Data Structures (0 B Static .bss, Stack-Safe <= 4 KiB)
 * ============================================================================ */

/* Single PID-1 boot unit node */
typedef struct {
    char     name[KIRA_BOD_NAME_MAX];
    uint64_t dep_mask;       /* Bit j set => this unit depends on unit j */
    uint32_t est_latency_ms; /* Estimated startup latency in milliseconds */
    uint32_t flags;          /* KIRA_BOD_FLAG_* bitmask */
} kira_bod_unit_t;

_Static_assert(sizeof(kira_bod_unit_t) == 48u,
               "kira_bod_unit_t must be 48 bytes");

/* Caller-owned boot dependency DAG (<= 64 units) */
typedef struct {
    kira_bod_unit_t units[KIRA_BOD_MAX_UNITS];
    uint16_t        unit_count;
    uint16_t        _pad[3];
} kira_boot_dag_t;

_Static_assert(sizeof(kira_boot_dag_t) <= 4096u,
               "kira_boot_dag_t must remain stack-safe (<= 4 KiB)");

/* Single parallel boot wave descriptor */
typedef struct {
    uint64_t unit_mask;       /* Bitmask of units executing in this wave */
    uint32_t wave_latency_ms; /* max(est_latency_ms) across units in wave */
    uint16_t start_offset;    /* Offset into kira_bod_schedule_t.topo_order */
    uint16_t count;           /* Number of units in this wave */
} kira_bod_wave_t;

_Static_assert(sizeof(kira_bod_wave_t) == 16u,
               "kira_bod_wave_t must be 16 bytes");

/* Deterministic topological schedule, parallel waves, and critical-path metrics */
typedef struct {
    uint16_t        unit_count;
    uint16_t        topo_count;
    uint16_t        wave_count;
    uint16_t        max_parallelism;
    uint16_t        critical_path_len;
    uint16_t        cycle_unit_count;
    uint32_t        critical_path_ms;
    uint32_t        wave_barrier_ms;
    uint32_t        sequential_ms;
    uint64_t        cycle_unit_mask;
    uint16_t        topo_order[KIRA_BOD_MAX_UNITS];
    uint16_t        unit_wave[KIRA_BOD_MAX_UNITS];
    uint16_t        critical_pred[KIRA_BOD_MAX_UNITS];
    uint16_t        critical_path[KIRA_BOD_MAX_UNITS];
    uint32_t        earliest_start_ms[KIRA_BOD_MAX_UNITS];
    uint32_t        earliest_finish_ms[KIRA_BOD_MAX_UNITS];
    kira_bod_wave_t waves[KIRA_BOD_MAX_UNITS];
} kira_bod_schedule_t;

_Static_assert(sizeof(kira_bod_schedule_t) <= 4096u,
               "kira_bod_schedule_t must remain stack-safe (<= 4 KiB)");

/* Per-slot metadata for A/B rollback FSM */
typedef struct {
    uint8_t state;              /* kira_bod_slot_state_t */
    uint8_t attempts;           /* Boot attempts consumed in TRIAL state */
    uint8_t max_attempts;       /* Threshold at which slot is marked BAD */
    uint8_t boot_success_count; /* Saturating count of verified good boots */
} kira_bod_slot_info_t;

_Static_assert(sizeof(kira_bod_slot_info_t) == 4u,
               "kira_bod_slot_info_t must be 4 bytes");

/* Caller-owned A/B slot boot-attempt automatic rollback FSM */
typedef struct {
    uint8_t              active_slot;     /* kira_bod_slot_id_t */
    uint8_t              fallback_slot;   /* kira_bod_slot_id_t */
    uint8_t              rollback_count;  /* Total automatic rollbacks */
    uint8_t              halted;          /* 1 => no bootable slot remains */
    uint8_t              in_boot_attempt; /* 1 => begin_boot pending outcome */
    uint8_t              _pad[3];
    kira_bod_slot_info_t slots[2];
} kira_bod_ab_fsm_t;

_Static_assert(sizeof(kira_bod_ab_fsm_t) == 16u,
               "kira_bod_ab_fsm_t must be 16 bytes");

/* ============================================================================
 * Boot Dependency DAG & Critical-Path Scheduler API
 * ============================================================================ */

/* Initialize an empty caller-owned boot dependency DAG. */
void kira_boot_order_dag_init(kira_boot_dag_t *dag);

/* Add a boot unit with estimated startup latency (ms) and flags. */
int kira_boot_order_dag_add_unit(kira_boot_dag_t *dag,
                                 const char      *name,
                                 uint32_t         est_latency_ms,
                                 uint32_t         flags,
                                 uint16_t        *out_id);

/* Look up a boot unit ID by exact name. */
int kira_boot_order_dag_find_unit(const kira_boot_dag_t *dag,
                                  const char            *name,
                                  uint16_t              *out_id);

/* Add directed dependency: `unit_id` depends on `depends_on_id`. */
int kira_boot_order_dag_add_dep(kira_boot_dag_t *dag,
                                uint16_t         unit_id,
                                uint16_t         depends_on_id);

/* Add directed dependency by unit names: `unit_name` depends on `depends_on_name`. */
int kira_boot_order_dag_add_dep_by_name(kira_boot_dag_t *dag,
                                        const char      *unit_name,
                                        const char      *depends_on_name);

/*
 * Run iterative Kahn's topological sort, parallel boot-wave scheduler, and
 * critical-path latency estimator.
 * Returns KIRA_BOD_OK on success, or KIRA_BOD_ERR_CYCLE if a cycle is detected
 * (populating out_sched->cycle_unit_count and out_sched->cycle_unit_mask).
 */
int kira_boot_order_dag_schedule(const kira_boot_dag_t *dag,
                                 kira_bod_schedule_t   *out_sched);

/* ============================================================================
 * A/B Slot Boot-Attempt Automatic Rollback FSM API
 * ============================================================================ */

/*
 * Initialize A/B rollback FSM with `active_slot` in TRIAL state (max_attempts)
 * and the alternate slot in GOOD state as the fallback target.
 */
int kira_boot_order_dag_ab_init(kira_bod_ab_fsm_t *fsm,
                                kira_bod_slot_id_t active_slot,
                                uint8_t            max_attempts);

/* Stage an OTA update into `target_slot` in TRIAL state with `max_attempts`. */
int kira_boot_order_dag_ab_stage_update(kira_bod_ab_fsm_t *fsm,
                                        kira_bod_slot_id_t target_slot,
                                        uint8_t            max_attempts);

/*
 * Begin a boot attempt on the current active slot.
 * Increments trial attempt counter when active slot is in TRIAL state.
 */
int kira_boot_order_dag_ab_begin_boot(kira_bod_ab_fsm_t  *fsm,
                                      kira_bod_slot_id_t *out_slot);

/* Mark the current active slot GOOD and reset its trial attempt counter. */
int kira_boot_order_dag_ab_mark_good(kira_bod_ab_fsm_t *fsm);

/*
 * Record a failed boot attempt on the active slot.
 * When attempts >= max_attempts, marks active slot BAD and switches to the
 * alternate slot (returning KIRA_BOD_ERR_ROLLBACK), or halts if no bootable
 * slot remains (returning KIRA_BOD_ERR_NO_BOOTABLE_SLOT).
 */
int kira_boot_order_dag_ab_record_failure(kira_bod_ab_fsm_t  *fsm,
                                          kira_bod_slot_id_t *out_next_slot);

/* Return a static human-readable description for a KIRA_BOD_* status code. */
const char *kira_boot_order_dag_strerror(int err);

/* Built-in deterministic selftest (returns 0 on pass). */
int kira_boot_order_dag_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BOOT_ORDER_DAG_H */
