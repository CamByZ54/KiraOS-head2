#ifndef KIRA_POWER_TREE_H
#define KIRA_POWER_TREE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N131 Kira-PowerTree: Two-phase power-action & idle-DPC state machine
 * (ACTIVE -> QUIESCE -> FROZEN -> S0IX_SLEEP / THERMAL_THROTTLE) with
 * GameMode & critical-service veto guards for dual-core laptops.
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

typedef enum {
    KIRA_PWR_ACTIVE = 0,
    KIRA_PWR_QUIESCE = 1,
    KIRA_PWR_FROZEN = 2,
    KIRA_PWR_S0IX_SLEEP = 3,
    KIRA_PWR_THERMAL_THROTTLE = 4
} kira_pwr_state_t;

typedef enum {
    KIRA_PWR_OK = 0,
    KIRA_PWR_ERR_INVALID = -1,
    KIRA_PWR_ERR_VETOED = -2,
    KIRA_PWR_ERR_BAD_TRANSITION = -3
} kira_pwr_err_t;

typedef struct {
    kira_pwr_state_t state;
    uint32_t         idle_seconds;
    uint32_t         idle_threshold_sec;
    int32_t          temp_millic;
    int32_t          throttle_millic;
    uint32_t         veto_mask; /* bit 0: GameMode, bit 1: OTA/Pkg, bit 2: Audio/Call */
    uint32_t         transitions;
} kira_power_tree_t;

#define KIRA_PWR_VETO_GAMEMODE (1u << 0)
#define KIRA_PWR_VETO_TXPKG    (1u << 1)
#define KIRA_PWR_VETO_MEDIA    (1u << 2)

void kira_power_tree_init(kira_power_tree_t *pt,
                          uint32_t idle_threshold_sec,
                          int32_t throttle_millic);
void kira_power_tree_set_veto(kira_power_tree_t *pt, uint32_t veto_bit, bool enable);
kira_pwr_err_t kira_power_tree_tick_idle(kira_power_tree_t *pt, uint32_t delta_sec);
kira_pwr_err_t kira_power_tree_update_thermal(kira_power_tree_t *pt, int32_t temp_millic);
kira_pwr_err_t kira_power_tree_advance_sleep(kira_power_tree_t *pt);
kira_pwr_err_t kira_power_tree_wake(kira_power_tree_t *pt);
int kira_power_tree_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_POWER_TREE_H */
