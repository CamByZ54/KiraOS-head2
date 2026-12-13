/*
 * KiraOS Freestanding O(1) Capability-Gated Kernel / vCPU Scheduler
 * Zero heap allocation, 64-level priority bitmask + EDF deadline tie-breaker,
 * and Ring -1 fault domain quarantine.
 */

#include "kira_ksched.h"

static uint32_t ctz64_portable(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(x);
#else
    uint32_t n = 0U;
    while ((x & 1ULL) == 0ULL && n < 64U) {
        x >>= 1;
        n++;
    }
    return n;
#endif
}

static void recompute_prio_bit(kira_ksched_t *sched, uint8_t prio) {
    bool any_ready = false;
    for (uint32_t i = 0; i < KIRA_KSCHED_MAX_TASKS; i++) {
        if (sched->tasks[i].state == KIRA_TASK_READY &&
            sched->tasks[i].priority == prio) {
            any_ready = true;
            break;
        }
    }
    if (any_ready) {
        sched->prio_bitmap |= (1ULL << prio);
    } else {
        sched->prio_bitmap &= ~(1ULL << prio);
    }
}

void kira_ksched_init(kira_ksched_t *sched) {
    if (sched == NULL) {
        return;
    }
    for (uint32_t i = 0; i < KIRA_KSCHED_MAX_TASKS; i++) {
        sched->tasks[i].task_id = i + 1U;
        sched->tasks[i].domain_id = 0U;
        sched->tasks[i].priority = 63U;
        sched->tasks[i].state = KIRA_TASK_FREE;
        sched->tasks[i].cap_mask = KIRA_CAP_NONE;
        sched->tasks[i].deadline_tick = 0ULL;
        sched->tasks[i].runtime_ticks = 0ULL;
        sched->tasks[i].fault_strikes = 0U;
    }
    sched->prio_bitmap = 0ULL;
    sched->now_tick = 0ULL;
    sched->current_task_idx = -1;
    sched->active_count = 0U;
}

int kira_ksched_spawn(kira_ksched_t *sched, uint32_t domain_id, uint8_t priority,
                      uint64_t cap_mask, uint64_t deadline_tick,
                      uint32_t *out_task_id) {
    if (sched == NULL || domain_id == 0U || priority >= KIRA_KSCHED_NUM_PRIOS ||
        out_task_id == NULL) {
        return KIRA_KSCHED_ERR_INVAL;
    }
    for (uint32_t i = 0; i < KIRA_KSCHED_MAX_TASKS; i++) {
        if (sched->tasks[i].state == KIRA_TASK_FREE) {
            kira_ktask_t *t = &sched->tasks[i];
            t->task_id = i + 1U;
            t->domain_id = domain_id;
            t->priority = priority;
            t->state = KIRA_TASK_READY;
            t->cap_mask = cap_mask;
            t->deadline_tick = deadline_tick;
            t->runtime_ticks = 0ULL;
            t->fault_strikes = 0U;
            sched->prio_bitmap |= (1ULL << priority);
            sched->active_count++;
            *out_task_id = t->task_id;
            return KIRA_KSCHED_OK;
        }
    }
    return KIRA_KSCHED_ERR_FULL;
}

int kira_ksched_check_cap(const kira_ksched_t *sched, uint32_t task_id,
                          uint64_t required_cap) {
    const kira_ktask_t *t = kira_ksched_get_task(sched, task_id);
    if (t == NULL) {
        return KIRA_KSCHED_ERR_NOTFOUND;
    }
    if (t->state == KIRA_TASK_QUARANTINED) {
        return KIRA_KSCHED_ERR_CAP;
    }
    if ((t->cap_mask & required_cap) != required_cap) {
        return KIRA_KSCHED_ERR_CAP;
    }
    return KIRA_KSCHED_OK;
}

int kira_ksched_pick_next(kira_ksched_t *sched, uint32_t *out_task_id) {
    if (sched == NULL || out_task_id == NULL) {
        return KIRA_KSCHED_ERR_INVAL;
    }
    /* Re-queue previously running task if still healthy */
    if (sched->current_task_idx >= 0 &&
        sched->current_task_idx < (int32_t)KIRA_KSCHED_MAX_TASKS) {
        kira_ktask_t *cur = &sched->tasks[sched->current_task_idx];
        if (cur->state == KIRA_TASK_RUNNING) {
            cur->state = KIRA_TASK_READY;
            sched->prio_bitmap |= (1ULL << cur->priority);
        }
        sched->current_task_idx = -1;
    }

    if (sched->prio_bitmap == 0ULL) {
        return KIRA_KSCHED_ERR_EMPTY;
    }

    /* O(1) highest-priority selection via trailing-zero count */
    uint8_t best_prio = (uint8_t)ctz64_portable(sched->prio_bitmap);
    int32_t best_idx = -1;
    uint64_t best_deadline = UINT64_MAX;

    for (uint32_t i = 0; i < KIRA_KSCHED_MAX_TASKS; i++) {
        const kira_ktask_t *t = &sched->tasks[i];
        if (t->state == KIRA_TASK_READY && t->priority == best_prio) {
            if (best_idx < 0 || t->deadline_tick < best_deadline) {
                best_idx = (int32_t)i;
                best_deadline = t->deadline_tick;
            }
        }
    }

    if (best_idx < 0) {
        sched->prio_bitmap &= ~(1ULL << best_prio);
        return KIRA_KSCHED_ERR_EMPTY;
    }

    sched->tasks[best_idx].state = KIRA_TASK_RUNNING;
    sched->current_task_idx = best_idx;
    recompute_prio_bit(sched, best_prio);
    *out_task_id = sched->tasks[best_idx].task_id;
    return KIRA_KSCHED_OK;
}

int kira_ksched_tick(kira_ksched_t *sched, uint64_t delta_ticks) {
    if (sched == NULL) {
        return KIRA_KSCHED_ERR_INVAL;
    }
    sched->now_tick += delta_ticks;
    if (sched->current_task_idx >= 0 &&
        sched->current_task_idx < (int32_t)KIRA_KSCHED_MAX_TASKS) {
        kira_ktask_t *cur = &sched->tasks[sched->current_task_idx];
        if (cur->state == KIRA_TASK_RUNNING) {
            cur->runtime_ticks += delta_ticks;
        }
    }
    return KIRA_KSCHED_OK;
}

int kira_ksched_quarantine_domain(kira_ksched_t *sched, uint32_t domain_id) {
    if (sched == NULL || domain_id == 0U) {
        return KIRA_KSCHED_ERR_INVAL;
    }
    int quarantined = 0;
    for (uint32_t i = 0; i < KIRA_KSCHED_MAX_TASKS; i++) {
        kira_ktask_t *t = &sched->tasks[i];
        if (t->state != KIRA_TASK_FREE && t->domain_id == domain_id) {
            uint8_t p = t->priority;
            t->state = KIRA_TASK_QUARANTINED;
            t->cap_mask = KIRA_CAP_NONE;
            t->fault_strikes++;
            if (sched->current_task_idx == (int32_t)i) {
                sched->current_task_idx = -1;
            }
            recompute_prio_bit(sched, p);
            quarantined++;
        }
    }
    return quarantined;
}

int kira_ksched_despawn(kira_ksched_t *sched, uint32_t task_id) {
    if (sched == NULL || task_id == 0U || task_id > KIRA_KSCHED_MAX_TASKS) {
        return KIRA_KSCHED_ERR_INVAL;
    }
    uint32_t idx = task_id - 1U;
    if (sched->tasks[idx].state == KIRA_TASK_FREE) {
        return KIRA_KSCHED_ERR_NOTFOUND;
    }
    uint8_t p = sched->tasks[idx].priority;
    sched->tasks[idx].state = KIRA_TASK_FREE;
    sched->tasks[idx].domain_id = 0U;
    sched->tasks[idx].cap_mask = KIRA_CAP_NONE;
    if (sched->current_task_idx == (int32_t)idx) {
        sched->current_task_idx = -1;
    }
    if (sched->active_count > 0U) {
        sched->active_count--;
    }
    recompute_prio_bit(sched, p);
    return KIRA_KSCHED_OK;
}

const kira_ktask_t *kira_ksched_get_task(const kira_ksched_t *sched, uint32_t task_id) {
    if (sched == NULL || task_id == 0U || task_id > KIRA_KSCHED_MAX_TASKS) {
        return NULL;
    }
    uint32_t idx = task_id - 1U;
    if (sched->tasks[idx].state == KIRA_TASK_FREE) {
        return NULL;
    }
    return &sched->tasks[idx];
}
