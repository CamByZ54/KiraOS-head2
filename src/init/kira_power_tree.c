#include "kira_power_tree.h"

#include <string.h>

void kira_power_tree_init(kira_power_tree_t *pt,
                          uint32_t idle_threshold_sec,
                          int32_t throttle_millic) {
    if (pt == NULL) {
        return;
    }
    memset(pt, 0, sizeof(*pt));
    pt->state = KIRA_PWR_ACTIVE;
    pt->idle_threshold_sec = idle_threshold_sec > 0u ? idle_threshold_sec : 300u;
    pt->throttle_millic = throttle_millic > 0 ? throttle_millic : 85000;
}

void kira_power_tree_set_veto(kira_power_tree_t *pt, uint32_t veto_bit, bool enable) {
    if (pt == NULL) {
        return;
    }
    if (enable) {
        pt->veto_mask |= veto_bit;
    } else {
        pt->veto_mask &= ~veto_bit;
    }
}

kira_pwr_err_t kira_power_tree_tick_idle(kira_power_tree_t *pt, uint32_t delta_sec) {
    if (pt == NULL) {
        return KIRA_PWR_ERR_INVALID;
    }
    if (pt->veto_mask != 0u) {
        pt->idle_seconds = 0u;
        return KIRA_PWR_ERR_VETOED;
    }
    pt->idle_seconds += delta_sec;
    if (pt->state == KIRA_PWR_ACTIVE && pt->idle_seconds >= pt->idle_threshold_sec) {
        pt->state = KIRA_PWR_QUIESCE;
        pt->transitions++;
    }
    return KIRA_PWR_OK;
}

kira_pwr_err_t kira_power_tree_update_thermal(kira_power_tree_t *pt, int32_t temp_millic) {
    if (pt == NULL) {
        return KIRA_PWR_ERR_INVALID;
    }
    pt->temp_millic = temp_millic;
    if (temp_millic >= pt->throttle_millic && pt->state != KIRA_PWR_THERMAL_THROTTLE) {
        pt->state = KIRA_PWR_THERMAL_THROTTLE;
        pt->transitions++;
    } else if (temp_millic <= pt->throttle_millic - 5000 && pt->state == KIRA_PWR_THERMAL_THROTTLE) {
        pt->state = KIRA_PWR_ACTIVE;
        pt->transitions++;
    }
    return KIRA_PWR_OK;
}

kira_pwr_err_t kira_power_tree_advance_sleep(kira_power_tree_t *pt) {
    if (pt == NULL) {
        return KIRA_PWR_ERR_INVALID;
    }
    if (pt->veto_mask != 0u) {
        return KIRA_PWR_ERR_VETOED;
    }
    if (pt->state == KIRA_PWR_QUIESCE) {
        pt->state = KIRA_PWR_FROZEN;
        pt->transitions++;
        return KIRA_PWR_OK;
    }
    if (pt->state == KIRA_PWR_FROZEN) {
        pt->state = KIRA_PWR_S0IX_SLEEP;
        pt->transitions++;
        return KIRA_PWR_OK;
    }
    return KIRA_PWR_ERR_BAD_TRANSITION;
}

kira_pwr_err_t kira_power_tree_wake(kira_power_tree_t *pt) {
    if (pt == NULL) {
        return KIRA_PWR_ERR_INVALID;
    }
    pt->idle_seconds = 0u;
    if (pt->state != KIRA_PWR_ACTIVE) {
        pt->state = KIRA_PWR_ACTIVE;
        pt->transitions++;
    }
    return KIRA_PWR_OK;
}

int kira_power_tree_selftest(void) {
    kira_power_tree_t pt;
    kira_power_tree_init(&pt, 60u, 85000);
    kira_power_tree_set_veto(&pt, KIRA_PWR_VETO_GAMEMODE, true);
    if (kira_power_tree_tick_idle(&pt, 120u) != KIRA_PWR_ERR_VETOED || pt.state != KIRA_PWR_ACTIVE) {
        return -1;
    }
    kira_power_tree_set_veto(&pt, KIRA_PWR_VETO_GAMEMODE, false);
    if (kira_power_tree_tick_idle(&pt, 60u) != KIRA_PWR_OK || pt.state != KIRA_PWR_QUIESCE) {
        return -2;
    }
    if (kira_power_tree_advance_sleep(&pt) != KIRA_PWR_OK || pt.state != KIRA_PWR_FROZEN) {
        return -3;
    }
    if (kira_power_tree_advance_sleep(&pt) != KIRA_PWR_OK || pt.state != KIRA_PWR_S0IX_SLEEP) {
        return -4;
    }
    if (kira_power_tree_wake(&pt) != KIRA_PWR_OK || pt.state != KIRA_PWR_ACTIVE) {
        return -5;
    }
    if (kira_power_tree_update_thermal(&pt, 90000) != KIRA_PWR_OK || pt.state != KIRA_PWR_THERMAL_THROTTLE) {
        return -6;
    }
    if (kira_power_tree_update_thermal(&pt, 78000) != KIRA_PWR_OK || pt.state != KIRA_PWR_ACTIVE) {
        return -7;
    }
    return 0;
}
