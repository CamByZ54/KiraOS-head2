/*
 * KiraOS v0.1.0-alpha — N162 Kira-BootOrderDAG Implementation
 * Pure ISO C11, 0 B static .bss, zero heap allocations, deterministic O(N^2).
 */

#include "kira_boot_order_dag.h"

#include <string.h>

/* ============================================================================
 * Internal Pure Helpers (Zero Static Mutable State)
 * ============================================================================ */

static uint32_t bod_sat_add_u32(uint32_t a, uint32_t b)
{
    if (a > UINT32_MAX - b) {
        return UINT32_MAX;
    }
    return a + b;
}

static uint16_t bod_popcount64(uint64_t mask)
{
    uint16_t count = 0u;
    while (mask != 0u) {
        mask &= (mask - 1u);
        count++;
    }
    return count;
}

static uint64_t bod_valid_mask(uint16_t unit_count)
{
    if (unit_count == 0u) {
        return 0u;
    }
    if (unit_count >= KIRA_BOD_MAX_UNITS) {
        return UINT64_MAX;
    }
    return (1ULL << unit_count) - 1ULL;
}

static bool bod_copy_name(char dst[KIRA_BOD_NAME_MAX], const char *src)
{
    size_t len = 0u;
    if (src == NULL || src[0] == '\0') {
        return false;
    }
    while (src[len] != '\0') {
        if (len >= (KIRA_BOD_NAME_MAX - 1u)) {
            return false;
        }
        dst[len] = src[len];
        len++;
    }
    dst[len] = '\0';
    return true;
}

static bool bod_slot_is_valid(kira_bod_slot_id_t slot)
{
    return (slot == KIRA_BOD_SLOT_A || slot == KIRA_BOD_SLOT_B);
}

static kira_bod_slot_id_t bod_other_slot(kira_bod_slot_id_t slot)
{
    return (slot == KIRA_BOD_SLOT_A) ? KIRA_BOD_SLOT_B : KIRA_BOD_SLOT_A;
}

static bool bod_slot_is_bootable(const kira_bod_slot_info_t *info)
{
    if (info->state == (uint8_t)KIRA_BOD_SLOT_GOOD) {
        return true;
    }
    if (info->state == (uint8_t)KIRA_BOD_SLOT_TRIAL &&
        info->attempts < info->max_attempts) {
        return true;
    }
    return false;
}

/* ============================================================================
 * Boot Dependency DAG & Critical-Path Scheduler API
 * ============================================================================ */

void kira_boot_order_dag_init(kira_boot_dag_t *dag)
{
    if (dag == NULL) {
        return;
    }
    memset(dag, 0, sizeof(*dag));
}

int kira_boot_order_dag_find_unit(const kira_boot_dag_t *dag,
                                  const char            *name,
                                  uint16_t              *out_id)
{
    uint16_t i;

    if (dag == NULL || name == NULL || name[0] == '\0' || out_id == NULL) {
        return KIRA_BOD_ERR_INVALID;
    }
    if (dag->unit_count > KIRA_BOD_MAX_UNITS) {
        return KIRA_BOD_ERR_INVALID;
    }

    for (i = 0u; i < dag->unit_count; i++) {
        if (strcmp(dag->units[i].name, name) == 0) {
            *out_id = i;
            return KIRA_BOD_OK;
        }
    }

    return KIRA_BOD_ERR_NOT_FOUND;
}

int kira_boot_order_dag_add_unit(kira_boot_dag_t *dag,
                                 const char      *name,
                                 uint32_t         est_latency_ms,
                                 uint32_t         flags,
                                 uint16_t        *out_id)
{
    uint16_t existing = 0u;
    uint16_t idx;
    kira_bod_unit_t *unit;

    if (dag == NULL || name == NULL || name[0] == '\0') {
        return KIRA_BOD_ERR_INVALID;
    }
    if (dag->unit_count > KIRA_BOD_MAX_UNITS) {
        return KIRA_BOD_ERR_INVALID;
    }
    if (dag->unit_count == KIRA_BOD_MAX_UNITS) {
        return KIRA_BOD_ERR_FULL;
    }
    if (kira_boot_order_dag_find_unit(dag, name, &existing) == KIRA_BOD_OK) {
        return KIRA_BOD_ERR_DUP_UNIT;
    }

    idx = dag->unit_count;
    unit = &dag->units[idx];
    memset(unit, 0, sizeof(*unit));

    if (!bod_copy_name(unit->name, name)) {
        memset(unit, 0, sizeof(*unit));
        return KIRA_BOD_ERR_INVALID;
    }

    unit->dep_mask       = 0u;
    unit->est_latency_ms = est_latency_ms;
    unit->flags          = flags;
    dag->unit_count      = (uint16_t)(idx + 1u);

    if (out_id != NULL) {
        *out_id = idx;
    }

    return KIRA_BOD_OK;
}

int kira_boot_order_dag_add_dep(kira_boot_dag_t *dag,
                                uint16_t         unit_id,
                                uint16_t         depends_on_id)
{
    uint64_t dep_bit;

    if (dag == NULL || dag->unit_count > KIRA_BOD_MAX_UNITS) {
        return KIRA_BOD_ERR_INVALID;
    }
    if (unit_id >= dag->unit_count || depends_on_id >= dag->unit_count) {
        return KIRA_BOD_ERR_NOT_FOUND;
    }
    if (unit_id == depends_on_id) {
        return KIRA_BOD_ERR_SELF_DEP;
    }

    dep_bit = (1ULL << depends_on_id);
    if ((dag->units[unit_id].dep_mask & dep_bit) != 0u) {
        return KIRA_BOD_ERR_DUP_EDGE;
    }

    dag->units[unit_id].dep_mask |= dep_bit;
    return KIRA_BOD_OK;
}

int kira_boot_order_dag_add_dep_by_name(kira_boot_dag_t *dag,
                                        const char      *unit_name,
                                        const char      *depends_on_name)
{
    uint16_t unit_id = 0u;
    uint16_t dep_id  = 0u;
    int rc;

    if (dag == NULL || unit_name == NULL || depends_on_name == NULL) {
        return KIRA_BOD_ERR_INVALID;
    }

    rc = kira_boot_order_dag_find_unit(dag, unit_name, &unit_id);
    if (rc != KIRA_BOD_OK) {
        return rc;
    }

    rc = kira_boot_order_dag_find_unit(dag, depends_on_name, &dep_id);
    if (rc != KIRA_BOD_OK) {
        return rc;
    }

    return kira_boot_order_dag_add_dep(dag, unit_id, dep_id);
}

int kira_boot_order_dag_schedule(const kira_boot_dag_t *dag,
                                 kira_bod_schedule_t   *out_sched)
{
    uint16_t n;
    uint64_t valid_bits;
    uint16_t in_degree[KIRA_BOD_MAX_UNITS];
    uint64_t rev_adj[KIRA_BOD_MAX_UNITS];
    uint64_t ready_mask = 0u;
    uint64_t scheduled_mask = 0u;
    uint16_t topo_pos = 0u;
    uint16_t wave_idx = 0u;
    uint16_t i;
    uint16_t u;

    if (dag == NULL || out_sched == NULL) {
        return KIRA_BOD_ERR_INVALID;
    }

    n = dag->unit_count;
    if (n == 0u) {
        memset(out_sched, 0, sizeof(*out_sched));
        return KIRA_BOD_ERR_EMPTY;
    }
    if (n > KIRA_BOD_MAX_UNITS) {
        return KIRA_BOD_ERR_INVALID;
    }

    memset(out_sched, 0, sizeof(*out_sched));
    memset(in_degree, 0, sizeof(in_degree));
    memset(rev_adj, 0, sizeof(rev_adj));

    out_sched->unit_count = n;
    valid_bits = bod_valid_mask(n);

    /* Validate dependency bitmasks and construct reverse adjacency + in-degrees */
    for (u = 0u; u < n; u++) {
        uint64_t mask = dag->units[u].dep_mask;
        uint64_t self_bit = (1ULL << u);

        out_sched->critical_pred[u] = KIRA_BOD_NO_UNIT;

        if ((mask & (~valid_bits)) != 0u) {
            return KIRA_BOD_ERR_INVALID;
        }
        if ((mask & self_bit) != 0u) {
            out_sched->cycle_unit_mask  = self_bit;
            out_sched->cycle_unit_count = 1u;
            return KIRA_BOD_ERR_CYCLE;
        }

        in_degree[u] = bod_popcount64(mask);
        if (in_degree[u] == 0u) {
            ready_mask |= self_bit;
        }

        for (i = 0u; i < n; i++) {
            if ((mask & (1ULL << i)) != 0u) {
                rev_adj[i] |= self_bit;
            }
        }
    }

    /* Iterative wave-levelized Kahn's topological sort (strictly bounded by n waves) */
    while (ready_mask != 0u && wave_idx < n) {
        uint64_t current_wave = ready_mask;
        uint64_t next_ready   = 0u;
        kira_bod_wave_t *wave = &out_sched->waves[wave_idx];

        wave->unit_mask       = current_wave;
        wave->start_offset    = topo_pos;
        wave->count           = 0u;
        wave->wave_latency_ms = 0u;

        for (u = 0u; u < n; u++) {
            uint64_t u_bit = (1ULL << u);
            uint64_t dependents;
            uint16_t v;

            if ((current_wave & u_bit) == 0u) {
                continue;
            }

            out_sched->topo_order[topo_pos++] = u;
            out_sched->unit_wave[u]           = wave_idx;
            wave->count++;
            scheduled_mask |= u_bit;

            if (dag->units[u].est_latency_ms > wave->wave_latency_ms) {
                wave->wave_latency_ms = dag->units[u].est_latency_ms;
            }

            dependents = rev_adj[u];
            for (v = 0u; v < n; v++) {
                if ((dependents & (1ULL << v)) != 0u) {
                    if (in_degree[v] > 0u) {
                        in_degree[v]--;
                        if (in_degree[v] == 0u) {
                            next_ready |= (1ULL << v);
                        }
                    }
                }
            }
        }

        if (wave->count > out_sched->max_parallelism) {
            out_sched->max_parallelism = wave->count;
        }
        out_sched->wave_barrier_ms =
            bod_sat_add_u32(out_sched->wave_barrier_ms, wave->wave_latency_ms);

        wave_idx++;
        ready_mask = next_ready;
    }

    out_sched->topo_count = topo_pos;
    out_sched->wave_count = wave_idx;

    /* Deterministic cycle detection: any unscheduled unit is part of or blocked by a cycle */
    if (topo_pos < n) {
        out_sched->cycle_unit_mask  = valid_bits & (~scheduled_mask);
        out_sched->cycle_unit_count = (uint16_t)(n - topo_pos);
        return KIRA_BOD_ERR_CYCLE;
    }

    /* Forward DP critical-path latency estimator along topological order */
    uint16_t end_unit = out_sched->topo_order[0];
    uint32_t max_finish = 0u;

    for (i = 0u; i < n; i++) {
        uint64_t deps;
        uint32_t best_start = 0u;
        uint16_t best_pred  = KIRA_BOD_NO_UNIT;
        uint16_t d;

        u = out_sched->topo_order[i];
        deps = dag->units[u].dep_mask;

        for (d = 0u; d < n; d++) {
            if ((deps & (1ULL << d)) != 0u) {
                uint32_t dep_finish = out_sched->earliest_finish_ms[d];
                if (best_pred == KIRA_BOD_NO_UNIT || dep_finish > best_start) {
                    best_start = dep_finish;
                    best_pred  = d;
                }
            }
        }

        out_sched->earliest_start_ms[u] = best_start;
        out_sched->earliest_finish_ms[u] =
            bod_sat_add_u32(best_start, dag->units[u].est_latency_ms);
        out_sched->critical_pred[u] = best_pred;
        out_sched->sequential_ms =
            bod_sat_add_u32(out_sched->sequential_ms, dag->units[u].est_latency_ms);

        if (i == 0u || out_sched->earliest_finish_ms[u] > max_finish) {
            max_finish = out_sched->earliest_finish_ms[u];
            end_unit   = u;
        }
    }

    out_sched->critical_path_ms = max_finish;

    /* Reconstruct critical path chain from root to end_unit */
    {
        uint16_t rev_chain[KIRA_BOD_MAX_UNITS];
        uint16_t chain_len = 0u;
        uint16_t curr = end_unit;

        while (curr != KIRA_BOD_NO_UNIT && chain_len < n) {
            rev_chain[chain_len++] = curr;
            curr = out_sched->critical_pred[curr];
        }

        out_sched->critical_path_len = chain_len;
        for (i = 0u; i < chain_len; i++) {
            out_sched->critical_path[i] = rev_chain[chain_len - 1u - i];
        }
    }

    return KIRA_BOD_OK;
}

/* ============================================================================
 * A/B Slot Boot-Attempt Automatic Rollback FSM API
 * ============================================================================ */

int kira_boot_order_dag_ab_init(kira_bod_ab_fsm_t *fsm,
                                kira_bod_slot_id_t active_slot,
                                uint8_t            max_attempts)
{
    kira_bod_slot_id_t fallback;

    if (fsm == NULL || !bod_slot_is_valid(active_slot) || max_attempts == 0u) {
        return KIRA_BOD_ERR_INVALID;
    }

    fallback = bod_other_slot(active_slot);
    memset(fsm, 0, sizeof(*fsm));

    fsm->active_slot     = (uint8_t)active_slot;
    fsm->fallback_slot   = (uint8_t)fallback;
    fsm->rollback_count  = 0u;
    fsm->halted          = 0u;
    fsm->in_boot_attempt = 0u;

    fsm->slots[active_slot].state              = (uint8_t)KIRA_BOD_SLOT_TRIAL;
    fsm->slots[active_slot].attempts           = 0u;
    fsm->slots[active_slot].max_attempts       = max_attempts;
    fsm->slots[active_slot].boot_success_count = 0u;

    fsm->slots[fallback].state              = (uint8_t)KIRA_BOD_SLOT_GOOD;
    fsm->slots[fallback].attempts           = 0u;
    fsm->slots[fallback].max_attempts       = max_attempts;
    fsm->slots[fallback].boot_success_count = 1u;

    return KIRA_BOD_OK;
}

int kira_boot_order_dag_ab_stage_update(kira_bod_ab_fsm_t *fsm,
                                        kira_bod_slot_id_t target_slot,
                                        uint8_t            max_attempts)
{
    kira_bod_slot_id_t fallback;

    if (fsm == NULL || !bod_slot_is_valid(target_slot) || max_attempts == 0u) {
        return KIRA_BOD_ERR_INVALID;
    }

    fallback = bod_other_slot(target_slot);
    fsm->active_slot     = (uint8_t)target_slot;
    fsm->fallback_slot   = (uint8_t)fallback;
    fsm->halted          = 0u;
    fsm->in_boot_attempt = 0u;

    fsm->slots[target_slot].state              = (uint8_t)KIRA_BOD_SLOT_TRIAL;
    fsm->slots[target_slot].attempts           = 0u;
    fsm->slots[target_slot].max_attempts       = max_attempts;
    fsm->slots[target_slot].boot_success_count = 0u;

    return KIRA_BOD_OK;
}

int kira_boot_order_dag_ab_begin_boot(kira_bod_ab_fsm_t  *fsm,
                                      kira_bod_slot_id_t *out_slot)
{
    kira_bod_slot_id_t active;
    kira_bod_slot_info_t *info;

    if (fsm == NULL) {
        return KIRA_BOD_ERR_INVALID;
    }

    if (fsm->halted != 0u || !bod_slot_is_valid((kira_bod_slot_id_t)fsm->active_slot)) {
        if (out_slot != NULL) {
            *out_slot = KIRA_BOD_SLOT_NONE;
        }
        return KIRA_BOD_ERR_NO_BOOTABLE_SLOT;
    }

    active = (kira_bod_slot_id_t)fsm->active_slot;
    info   = &fsm->slots[active];

    if (!bod_slot_is_bootable(info)) {
        kira_bod_slot_id_t other = bod_other_slot(active);
        if (info->state == (uint8_t)KIRA_BOD_SLOT_TRIAL &&
            info->attempts >= info->max_attempts) {
            info->state = (uint8_t)KIRA_BOD_SLOT_BAD;
        }
        if (bod_slot_is_bootable(&fsm->slots[other])) {
            fsm->active_slot   = (uint8_t)other;
            fsm->fallback_slot = (uint8_t)active;
            if (fsm->rollback_count < UINT8_MAX) {
                fsm->rollback_count++;
            }
            active = other;
            info   = &fsm->slots[active];
        } else {
            fsm->halted      = 1u;
            fsm->active_slot = (uint8_t)KIRA_BOD_SLOT_NONE;
            if (out_slot != NULL) {
                *out_slot = KIRA_BOD_SLOT_NONE;
            }
            return KIRA_BOD_ERR_NO_BOOTABLE_SLOT;
        }
    }

    if (info->state == (uint8_t)KIRA_BOD_SLOT_TRIAL) {
        if (info->attempts < UINT8_MAX) {
            info->attempts++;
        }
    }

    fsm->in_boot_attempt = 1u;
    if (out_slot != NULL) {
        *out_slot = active;
    }
    return KIRA_BOD_OK;
}

int kira_boot_order_dag_ab_mark_good(kira_bod_ab_fsm_t *fsm)
{
    kira_bod_slot_id_t active;
    kira_bod_slot_info_t *info;

    if (fsm == NULL) {
        return KIRA_BOD_ERR_INVALID;
    }
    if (fsm->halted != 0u || !bod_slot_is_valid((kira_bod_slot_id_t)fsm->active_slot)) {
        return KIRA_BOD_ERR_NO_BOOTABLE_SLOT;
    }

    active = (kira_bod_slot_id_t)fsm->active_slot;
    info   = &fsm->slots[active];

    info->state    = (uint8_t)KIRA_BOD_SLOT_GOOD;
    info->attempts = 0u;
    if (info->boot_success_count < UINT8_MAX) {
        info->boot_success_count++;
    }
    fsm->in_boot_attempt = 0u;

    return KIRA_BOD_OK;
}

int kira_boot_order_dag_ab_record_failure(kira_bod_ab_fsm_t  *fsm,
                                          kira_bod_slot_id_t *out_next_slot)
{
    kira_bod_slot_id_t active;
    kira_bod_slot_id_t other;
    kira_bod_slot_info_t *info;
    uint8_t was_in_attempt;

    if (fsm == NULL) {
        return KIRA_BOD_ERR_INVALID;
    }
    if (fsm->halted != 0u || !bod_slot_is_valid((kira_bod_slot_id_t)fsm->active_slot)) {
        if (out_next_slot != NULL) {
            *out_next_slot = KIRA_BOD_SLOT_NONE;
        }
        return KIRA_BOD_ERR_NO_BOOTABLE_SLOT;
    }

    active         = (kira_bod_slot_id_t)fsm->active_slot;
    other          = bod_other_slot(active);
    info           = &fsm->slots[active];
    was_in_attempt = fsm->in_boot_attempt;
    fsm->in_boot_attempt = 0u;

    /*
     * If active slot was GOOD (so begin_boot did not increment attempts) or
     * record_failure was called directly without begin_boot, count this failure.
     */
    if (info->state == (uint8_t)KIRA_BOD_SLOT_GOOD) {
        info->state = (uint8_t)KIRA_BOD_SLOT_TRIAL;
        if (info->attempts < UINT8_MAX) {
            info->attempts++;
        }
    } else if (was_in_attempt == 0u) {
        if (info->attempts < UINT8_MAX) {
            info->attempts++;
        }
    }

    if (info->attempts >= info->max_attempts) {
        info->state = (uint8_t)KIRA_BOD_SLOT_BAD;

        if (bod_slot_is_bootable(&fsm->slots[other])) {
            fsm->active_slot   = (uint8_t)other;
            fsm->fallback_slot = (uint8_t)active;
            if (fsm->rollback_count < UINT8_MAX) {
                fsm->rollback_count++;
            }
            if (out_next_slot != NULL) {
                *out_next_slot = other;
            }
            return KIRA_BOD_ERR_ROLLBACK;
        }

        fsm->halted      = 1u;
        fsm->active_slot = (uint8_t)KIRA_BOD_SLOT_NONE;
        if (out_next_slot != NULL) {
            *out_next_slot = KIRA_BOD_SLOT_NONE;
        }
        return KIRA_BOD_ERR_NO_BOOTABLE_SLOT;
    }

    if (out_next_slot != NULL) {
        *out_next_slot = active;
    }
    return KIRA_BOD_OK;
}

const char *kira_boot_order_dag_strerror(int err)
{
    switch (err) {
    case KIRA_BOD_OK:
        return "ok";
    case KIRA_BOD_ERR_INVALID:
        return "invalid argument";
    case KIRA_BOD_ERR_FULL:
        return "boot DAG capacity full (max 64 units)";
    case KIRA_BOD_ERR_DUP_UNIT:
        return "duplicate boot unit name";
    case KIRA_BOD_ERR_NOT_FOUND:
        return "boot unit not found";
    case KIRA_BOD_ERR_SELF_DEP:
        return "self dependency not permitted";
    case KIRA_BOD_ERR_DUP_EDGE:
        return "duplicate dependency edge";
    case KIRA_BOD_ERR_CYCLE:
        return "dependency cycle detected";
    case KIRA_BOD_ERR_EMPTY:
        return "boot DAG is empty";
    case KIRA_BOD_ERR_ROLLBACK:
        return "A/B trial exhausted; rolled back to fallback slot";
    case KIRA_BOD_ERR_NO_BOOTABLE_SLOT:
        return "no bootable A/B slot remains";
    default:
        return "unknown error";
    }
}

/* ============================================================================
 * Built-in Deterministic Selftest (0 B Static .bss)
 * ============================================================================ */

int kira_boot_order_dag_selftest(void)
{
    kira_boot_dag_t dag;
    kira_bod_schedule_t sched;
    kira_bod_ab_fsm_t fsm;
    kira_bod_slot_id_t slot = KIRA_BOD_SLOT_NONE;
    uint16_t u_fs = 0u, u_verity = 0u, u_cgroup = 0u, u_sec = 0u, u_shell = 0u;
    int rc;

    /* 1. Diamond PID-1 DAG: waves, topological order, critical-path latency */
    kira_boot_order_dag_init(&dag);
    if (kira_boot_order_dag_add_unit(&dag, "early-fs",  40u, KIRA_BOD_FLAG_EARLY | KIRA_BOD_FLAG_CRITICAL, &u_fs) != KIRA_BOD_OK) {
        return -1;
    }
    if (kira_boot_order_dag_add_unit(&dag, "dm-verity", 90u, KIRA_BOD_FLAG_CRITICAL, &u_verity) != KIRA_BOD_OK) {
        return -2;
    }
    if (kira_boot_order_dag_add_unit(&dag, "cgroupv2",  30u, KIRA_BOD_FLAG_EARLY, &u_cgroup) != KIRA_BOD_OK) {
        return -3;
    }
    if (kira_boot_order_dag_add_unit(&dag, "sec-pol",   50u, KIRA_BOD_FLAG_CRITICAL, &u_sec) != KIRA_BOD_OK) {
        return -4;
    }
    if (kira_boot_order_dag_add_unit(&dag, "kira-shell", 60u, KIRA_BOD_FLAG_DAEMON, &u_shell) != KIRA_BOD_OK) {
        return -5;
    }

    if (kira_boot_order_dag_add_dep(&dag, u_verity, u_fs) != KIRA_BOD_OK) {
        return -6;
    }
    if (kira_boot_order_dag_add_dep(&dag, u_cgroup, u_fs) != KIRA_BOD_OK) {
        return -7;
    }
    if (kira_boot_order_dag_add_dep(&dag, u_sec, u_verity) != KIRA_BOD_OK) {
        return -8;
    }
    if (kira_boot_order_dag_add_dep(&dag, u_sec, u_cgroup) != KIRA_BOD_OK) {
        return -9;
    }
    if (kira_boot_order_dag_add_dep(&dag, u_shell, u_sec) != KIRA_BOD_OK) {
        return -10;
    }

    rc = kira_boot_order_dag_schedule(&dag, &sched);
    if (rc != KIRA_BOD_OK) {
        return -11;
    }
    /* Waves: [early-fs] -> [dm-verity, cgroupv2] -> [sec-pol] -> [kira-shell] */
    if (sched.wave_count != 4u || sched.max_parallelism != 2u || sched.topo_count != 5u) {
        return -12;
    }
    /* Critical path: early-fs(40) -> dm-verity(90) -> sec-pol(50) -> kira-shell(60) = 240 ms */
    if (sched.critical_path_ms != 240u || sched.sequential_ms != 270u || sched.critical_path_len != 4u) {
        return -13;
    }

    /* 2. Cycle detection must fail deterministically without infinite loop */
    if (kira_boot_order_dag_add_dep(&dag, u_fs, u_shell) != KIRA_BOD_OK) {
        return -14;
    }
    rc = kira_boot_order_dag_schedule(&dag, &sched);
    if (rc != KIRA_BOD_ERR_CYCLE || sched.cycle_unit_count != 5u) {
        return -15;
    }

    /* 3. A/B slot trial exhaustion -> automatic rollback + mark BAD */
    if (kira_boot_order_dag_ab_init(&fsm, KIRA_BOD_SLOT_A, 2u) != KIRA_BOD_OK) {
        return -16;
    }
    if (kira_boot_order_dag_ab_begin_boot(&fsm, &slot) != KIRA_BOD_OK || slot != KIRA_BOD_SLOT_A) {
        return -17;
    }
    if (kira_boot_order_dag_ab_record_failure(&fsm, &slot) != KIRA_BOD_OK || slot != KIRA_BOD_SLOT_A) {
        return -18;
    }
    if (kira_boot_order_dag_ab_begin_boot(&fsm, &slot) != KIRA_BOD_OK || slot != KIRA_BOD_SLOT_A) {
        return -19;
    }
    if (kira_boot_order_dag_ab_record_failure(&fsm, &slot) != KIRA_BOD_ERR_ROLLBACK ||
        slot != KIRA_BOD_SLOT_B) {
        return -20;
    }
    if (fsm.slots[KIRA_BOD_SLOT_A].state != (uint8_t)KIRA_BOD_SLOT_BAD ||
        fsm.active_slot != (uint8_t)KIRA_BOD_SLOT_B ||
        fsm.rollback_count != 1u) {
        return -21;
    }

    return 0;
}
