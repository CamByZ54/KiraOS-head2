#ifndef KIRA_KERNEL_KSCHED_H
#define KIRA_KERNEL_KSCHED_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_KSCHED_MAX_TASKS    64U
#define KIRA_KSCHED_NUM_PRIOS    64U

/* Capability bitmask for kernel/vCPU tasks */
#define KIRA_CAP_NONE            0ULL
#define KIRA_CAP_VCPU_RUN        (1ULL << 0)
#define KIRA_CAP_MMIO_ACCESS     (1ULL << 1)
#define KIRA_CAP_IPC_SEND        (1ULL << 2)
#define KIRA_CAP_ADMIN_SCHED     (1ULL << 3)

typedef enum {
    KIRA_TASK_FREE        = 0,
    KIRA_TASK_READY       = 1,
    KIRA_TASK_RUNNING     = 2,
    KIRA_TASK_BLOCKED     = 3,
    KIRA_TASK_QUARANTINED = 4
} kira_task_state_t;

/* Error codes */
#define KIRA_KSCHED_OK            0
#define KIRA_KSCHED_ERR_INVAL    -1
#define KIRA_KSCHED_ERR_FULL     -2
#define KIRA_KSCHED_ERR_CAP      -3
#define KIRA_KSCHED_ERR_NOTFOUND -4
#define KIRA_KSCHED_ERR_EMPTY    -5

typedef struct {
    uint32_t          task_id;
    uint32_t          domain_id;
    uint8_t           priority;        /* 0 = highest, 63 = lowest */
    kira_task_state_t state;
    uint64_t          cap_mask;
    uint64_t          deadline_tick;   /* EDF tie-breaker within same priority */
    uint64_t          runtime_ticks;
    uint32_t          fault_strikes;
} kira_ktask_t;

typedef struct {
    kira_ktask_t tasks[KIRA_KSCHED_MAX_TASKS];
    uint64_t     prio_bitmap;          /* Bit p set iff >=1 READY task at priority p */
    uint64_t     now_tick;
    int32_t      current_task_idx;
    uint32_t     active_count;
} kira_ksched_t;

void kira_ksched_init(kira_ksched_t *sched);
int  kira_ksched_spawn(kira_ksched_t *sched, uint32_t domain_id, uint8_t priority,
                       uint64_t cap_mask, uint64_t deadline_tick,
                       uint32_t *out_task_id);
int  kira_ksched_check_cap(const kira_ksched_t *sched, uint32_t task_id,
                           uint64_t required_cap);
int  kira_ksched_pick_next(kira_ksched_t *sched, uint32_t *out_task_id);
int  kira_ksched_tick(kira_ksched_t *sched, uint64_t delta_ticks);
int  kira_ksched_quarantine_domain(kira_ksched_t *sched, uint32_t domain_id);
int  kira_ksched_despawn(kira_ksched_t *sched, uint32_t task_id);
const kira_ktask_t *kira_ksched_get_task(const kira_ksched_t *sched, uint32_t task_id);

#endif /* KIRA_KERNEL_KSCHED_H */
