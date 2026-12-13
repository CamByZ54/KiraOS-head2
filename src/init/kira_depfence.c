#include "kira_depfence.h"

#include <string.h>

static uint32_t df_valid_mask(const kira_depfence_t *df) {
    return (df->service_count >= KIRA_DF_MAX_SERVICES)
               ? ((1U << KIRA_DF_MAX_SERVICES) - 1U)
               : ((1U << df->service_count) - 1U);
}

static bool df_service_quorum_ok(const kira_df_service_t *s) {
    return (s->state == KIRA_DF_READY) ||
           (((s->flags & KIRA_DF_FLAG_LEGACY_SPAWN) != 0U) && (s->alive != 0U));
}

static void df_set_state(kira_depfence_t *df, uint8_t id,
                         kira_df_state_t st, uint64_t now_ms) {
    uint32_t bit = 1U << id;
    kira_df_service_t *s = &df->services[id];

    s->state = (uint8_t)st;
    s->state_enter_ms = now_ms;
    df->ready_mask &= ~bit;
    df->parked_mask &= ~bit;
    df->faulted_mask &= ~bit;
    if (st == KIRA_DF_READY) {
        df->ready_mask |= bit;
        s->ready_since_ms = now_ms;
    } else if (st == KIRA_DF_PARKED_UPSTREAM) {
        df->parked_mask |= bit;
    } else if (st == KIRA_DF_FAULTED) {
        df->faulted_mask |= bit;
    }
}

static void df_refresh_quorum(kira_depfence_t *df, uint64_t now_ms) {
    if (df->critical_mask == 0U) {
        df->quorum_active = 0U;
        df->quorum_since_ms = 0U;
        return;
    }
    for (uint8_t i = 0U; i < df->service_count; ++i) {
        if ((df->critical_mask & (1U << i)) != 0U &&
            !df_service_quorum_ok(&df->services[i])) {
            df->quorum_active = 0U;
            df->quorum_since_ms = 0U;
            return;
        }
    }
    if (df->quorum_active == 0U) {
        df->quorum_active = 1U;
        df->quorum_since_ms = now_ms;
    }
}

static uint32_t df_closure(const kira_depfence_t *df, uint8_t id, bool reverse) {
    uint32_t valid = df_valid_mask(df);
    uint32_t visited = (reverse ? df->services[id].rdep_mask : df->services[id].dep_mask) & valid;
    for (uint32_t frontier = visited; frontier != 0U;) {
        uint32_t next = 0U;
        for (uint8_t i = 0U; i < df->service_count; ++i) {
            if ((frontier & (1U << i)) != 0U) {
                next |= (reverse ? df->services[i].rdep_mask : df->services[i].dep_mask) & ~visited;
            }
        }
        next &= valid;
        visited |= next;
        frontier = next;
    }
    return visited;
}

void kira_depfence_init(kira_depfence_t *df, uint64_t boot_ms, uint64_t soak_sec) {
    if (df == NULL) return;
    memset(df, 0, sizeof(*df));
    df->boot_start_ms = boot_ms;
    df->shield_window_ms = KIRA_DF_UPSTREAM_SHIELD_MS;
    df->soak_sec = (soak_sec > 0U) ? soak_sec : KIRA_DF_DEFAULT_SOAK_SEC;
}

int kira_depfence_register(kira_depfence_t *df, uint8_t flags,
                           uint32_t dep_mask, uint16_t restart_budget) {
    if (df == NULL || df->service_count >= KIRA_DF_MAX_SERVICES) return -1;
    uint8_t id = df->service_count;
    uint32_t bit = 1U << id;
    uint32_t max_mask = (1U << KIRA_DF_MAX_SERVICES) - 1U;
    if ((dep_mask & ~max_mask) != 0U || (dep_mask & bit) != 0U) return -1;

    kira_df_service_t *s = &df->services[id];
    memset(s, 0, sizeof(*s));
    s->dep_mask = dep_mask;
    s->restart_budget = (restart_budget > 0U) ? restart_budget : KIRA_DF_DEFAULT_RESTART_BUDGET;
    s->state = KIRA_DF_BOOTING;
    s->flags = flags;
    s->in_use = 1U;
    df->service_count++;

    for (uint8_t i = 0U; i < df->service_count; ++i) {
        if ((dep_mask & (1U << i)) != 0U) df->services[i].rdep_mask |= bit;
        if ((df->services[i].dep_mask & bit) != 0U) s->rdep_mask |= (1U << i);
    }
    if ((flags & KIRA_DF_FLAG_CRITICAL) != 0U) df->critical_mask |= bit;
    df_refresh_quorum(df, df->boot_start_ms);
    return (int)id;
}

int kira_depfence_validate_acyclic(const kira_depfence_t *df) {
    if (df == NULL) return -1;
    uint32_t resolved = 0U;
    uint32_t all = df_valid_mask(df);

    for (uint8_t pass = 0U; pass < df->service_count; ++pass) {
        uint32_t added = 0U;
        for (uint8_t i = 0U; i < df->service_count; ++i) {
            uint32_t bit = 1U << i;
            if ((resolved & bit) == 0U && (df->services[i].dep_mask & ~resolved) == 0U) {
                added |= bit;
            }
        }
        resolved |= added;
        if (resolved == all) return 0;
        if (added == 0U) return -1;
    }
    return (resolved == all) ? 0 : -1;
}

bool kira_depfence_deps_ready(const kira_depfence_t *df, uint8_t id) {
    if (df == NULL || id >= df->service_count) return false;
    uint32_t deps = df->services[id].dep_mask;
    return (deps & df->ready_mask) == deps;
}

uint32_t kira_depfence_on_spawn(kira_depfence_t *df, uint8_t id, uint64_t now_ms) {
    if (df == NULL || id >= df->service_count) return 0U;
    kira_df_service_t *s = &df->services[id];
    if (s->restart_count >= s->restart_budget) return 0U;
    if (!kira_depfence_deps_ready(df, id)) {
        df_set_state(df, id, KIRA_DF_PARKED_UPSTREAM, now_ms);
        df_refresh_quorum(df, now_ms);
        return 0U;
    }

    s->alive = 1U;
    s->spawn_epoch = (s->spawn_epoch + 1U == 0U) ? 1U : (s->spawn_epoch + 1U);
    kira_df_state_t next = ((s->flags & KIRA_DF_FLAG_LEGACY_SPAWN) != 0U)
                               ? KIRA_DF_READY
                               : KIRA_DF_BOOTING;
    df_set_state(df, id, next, now_ms);
    df_refresh_quorum(df, now_ms);
    return s->spawn_epoch;
}

int kira_depfence_on_ready(kira_depfence_t *df, uint8_t id, uint32_t epoch, uint64_t now_ms) {
    if (df == NULL || id >= df->service_count) return -1;
    kira_df_service_t *s = &df->services[id];
    if (s->alive == 0U || epoch == 0U || epoch != s->spawn_epoch) return -1;
    df_set_state(df, id, KIRA_DF_READY, now_ms);
    df_refresh_quorum(df, now_ms);
    return 0;
}

int kira_depfence_on_fault(kira_depfence_t *df, uint8_t id, uint64_t now_ms) {
    if (df == NULL || id >= df->service_count) return -1;
    kira_df_service_t *s = &df->services[id];
    s->alive = 0U;

    uint32_t ups = df_closure(df, id, false);
    bool shielded = false;
    for (uint8_t u = 0U; u < df->service_count; ++u) {
        if ((ups & (1U << u)) != 0U && df->services[u].has_fault_ts != 0U) {
            uint64_t u_ts = df->services[u].last_fault_ms;
            if (now_ms >= u_ts && (now_ms - u_ts) <= df->shield_window_ms) {
                shielded = true;
                break;
            }
        }
    }

    if (shielded) {
        s->blame_cascades++;
        df->total_shielded_faults++;
        df_set_state(df, id, KIRA_DF_PARKED_UPSTREAM, now_ms);
    } else {
        s->last_fault_ms = now_ms;
        s->has_fault_ts = 1U;
        if (s->restart_count < UINT16_MAX) s->restart_count++;
        df_set_state(df, id, KIRA_DF_FAULTED, now_ms);

        uint32_t rdeps = df_closure(df, id, true);
        for (uint8_t d = 0U; d < df->service_count; ++d) {
            if ((rdeps & (1U << d)) != 0U && df->services[d].state != KIRA_DF_FAULTED) {
                df_set_state(df, d, KIRA_DF_PARKED_UPSTREAM, now_ms);
            }
        }
    }
    df_refresh_quorum(df, now_ms);
    return shielded ? 1 : 0;
}

bool kira_depfence_can_commit_ota(const kira_depfence_t *df, uint64_t now_ms, uint64_t soak_sec) {
    if (df == NULL || df->critical_mask == 0U || df->quorum_active == 0U) return false;
    for (uint8_t i = 0U; i < df->service_count; ++i) {
        if ((df->critical_mask & (1U << i)) != 0U && !df_service_quorum_ok(&df->services[i])) {
            return false;
        }
    }
    uint64_t req_sec = (soak_sec > 0U) ? soak_sec : df->soak_sec;
    if (req_sec == 0U) req_sec = KIRA_DF_DEFAULT_SOAK_SEC;
    return (now_ms >= df->quorum_since_ms) && ((now_ms - df->quorum_since_ms) >= req_sec * 1000ULL);
}

int kira_depfence_selftest(void) {
    kira_depfence_t df;
    kira_depfence_init(&df, 1000ULL, KIRA_DF_DEFAULT_SOAK_SEC);

    int s_bus = kira_depfence_register(&df, KIRA_DF_FLAG_CRITICAL, 0U, 2U);
    int s_ui  = kira_depfence_register(&df, KIRA_DF_FLAG_CRITICAL, (1U << s_bus), 2U);
    int s_leg = kira_depfence_register(&df, KIRA_DF_FLAG_CRITICAL | KIRA_DF_FLAG_LEGACY_SPAWN, 0U, 2U);
    int s_aux = kira_depfence_register(&df, 0U, (1U << s_bus), 2U);
    if (s_bus != 0 || s_ui != 1 || s_leg != 2 || s_aux != 3) return -1;
    if (kira_depfence_validate_acyclic(&df) != 0) return -2;

    uint32_t ep_bus = kira_depfence_on_spawn(&df, (uint8_t)s_bus, 1010ULL);
    uint32_t ep_leg = kira_depfence_on_spawn(&df, (uint8_t)s_leg, 1020ULL);
    if (ep_bus == 0U || ep_leg == 0U || df.services[s_leg].state != KIRA_DF_READY) return -3;
    if (kira_depfence_on_ready(&df, (uint8_t)s_bus, ep_bus + 1U, 1030ULL) == 0) return -4;
    if (kira_depfence_on_ready(&df, (uint8_t)s_bus, ep_bus, 1040ULL) != 0) return -5;

    uint32_t ep_ui  = kira_depfence_on_spawn(&df, (uint8_t)s_ui, 1050ULL);
    uint32_t ep_aux = kira_depfence_on_spawn(&df, (uint8_t)s_aux, 1050ULL);
    if (kira_depfence_on_ready(&df, (uint8_t)s_ui, ep_ui, 1060ULL) != 0 ||
        kira_depfence_on_ready(&df, (uint8_t)s_aux, ep_aux, 1060ULL) != 0) return -6;
    if (kira_depfence_can_commit_ota(&df, 1060ULL + 299999ULL, 300ULL)) return -7;
    if (!kira_depfence_can_commit_ota(&df, 1060ULL + 300000ULL, 300ULL)) return -8;

    /* Upstream fault + 500 ms blame shield vs >500 ms own fault */
    if (kira_depfence_on_fault(&df, (uint8_t)s_bus, 2000ULL) != 0) return -9;
    if (kira_depfence_on_fault(&df, (uint8_t)s_ui, 2300ULL) != 1 ||
        df.services[s_ui].state != KIRA_DF_PARKED_UPSTREAM ||
        df.services[s_ui].restart_count != 0U || df.services[s_ui].blame_cascades != 1U) return -10;
    if (kira_depfence_on_fault(&df, (uint8_t)s_aux, 2600ULL) != 0 ||
        df.services[s_aux].state != KIRA_DF_FAULTED || df.services[s_aux].restart_count != 1U) return -11;
    if (kira_depfence_can_commit_ota(&df, 2600ULL + 400000ULL, 300ULL)) return -12;

    /* Cycle detection check */
    kira_depfence_t cyc;
    kira_depfence_init(&cyc, 0ULL, 300ULL);
    (void)kira_depfence_register(&cyc, 0U, (1U << 1), 2U);
    (void)kira_depfence_register(&cyc, 0U, (1U << 0), 2U);
    return (kira_depfence_validate_acyclic(&cyc) == 0) ? -13 : 0;
}
