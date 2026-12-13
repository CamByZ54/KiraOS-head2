#include "kira_focus_vault.h"

#include <string.h>

static bool fv_tier_valid(kira_focus_tier_t tier) {
    return tier == KIRA_FOCUS_TIER_SANDBOX ||
           tier == KIRA_FOCUS_TIER_APP ||
           tier == KIRA_FOCUS_TIER_SYSTEM;
}

static const kira_fv_surface_t *fv_find_surface(const kira_focus_vault_t *fv,
                                                uint32_t surface_id) {
    if (fv == NULL || surface_id == KIRA_FV_SURFACE_NONE) {
        return NULL;
    }
    for (uint32_t i = 0U; i < fv->surface_count && i < KIRA_FV_MAX_SURFACES; ++i) {
        if (fv->surfaces[i].active && fv->surfaces[i].surface_id == surface_id) {
            return &fv->surfaces[i];
        }
    }
    return NULL;
}

static uint64_t fv_advance_monotonic(kira_focus_vault_t *fv, uint64_t now_ms) {
    if (now_ms > fv->last_tick_ms) {
        fv->last_tick_ms = now_ms;
    }
    return fv->last_tick_ms;
}

static void fv_release_vault_state(kira_focus_vault_t *fv) {
    uint32_t restore_id = fv->pre_vault_surface_id;
    fv->secure_vault_active = false;
    fv->vault_owner_id = KIRA_FV_SURFACE_NONE;
    fv->vault_owner_tier = KIRA_FOCUS_TIER_SANDBOX;
    fv->vault_lease_start_ms = 0ULL;
    fv->vault_lease_expiry_ms = 0ULL;
    fv->pre_vault_surface_id = KIRA_FV_SURFACE_NONE;

    if (restore_id != KIRA_FV_SURFACE_NONE && fv_find_surface(fv, restore_id) != NULL) {
        fv->focused_surface_id = restore_id;
    } else {
        fv->focused_surface_id = KIRA_FV_SURFACE_NONE;
    }
}

int kira_fv_init(kira_focus_vault_t *fv, uint64_t now_ms) {
    if (fv == NULL) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    memset(fv, 0, sizeof(*fv));
    fv->last_tick_ms = now_ms;
    return KIRA_FV_OK;
}

int kira_fv_register_surface(kira_focus_vault_t *fv,
                             uint32_t surface_id,
                             kira_focus_tier_t tier,
                             uint32_t flags) {
    if (fv == NULL || surface_id == KIRA_FV_SURFACE_NONE || !fv_tier_valid(tier)) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    if (fv_find_surface(fv, surface_id) != NULL) {
        return KIRA_FV_ERR_DUPLICATE;
    }
    if (fv->surface_count >= KIRA_FV_MAX_SURFACES) {
        return KIRA_FV_ERR_FULL;
    }

    kira_fv_surface_t *slot = &fv->surfaces[fv->surface_count];
    slot->surface_id = surface_id;
    slot->tier = tier;
    slot->flags = flags;
    slot->active = true;
    fv->surface_count++;
    return KIRA_FV_OK;
}

int kira_fv_tick_leases(kira_focus_vault_t *fv, uint64_t now_ms) {
    if (fv == NULL) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    uint64_t effective_now = fv_advance_monotonic(fv, now_ms);
    if (fv->secure_vault_active && effective_now >= fv->vault_lease_expiry_ms) {
        fv_release_vault_state(fv);
        fv->expired_grabs++;
        return 1;
    }
    return 0;
}

int kira_fv_request_focus(kira_focus_vault_t *fv,
                          uint32_t surface_id,
                          uint64_t now_ms) {
    if (fv == NULL || surface_id == KIRA_FV_SURFACE_NONE) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    (void)kira_fv_tick_leases(fv, now_ms);

    const kira_fv_surface_t *surf = fv_find_surface(fv, surface_id);
    if (surf == NULL) {
        return KIRA_FV_ERR_NOT_FOUND;
    }
    if ((surf->flags & KIRA_FV_FLAG_BACKGROUND_ONLY) != 0U) {
        fv->denied_steals++;
        return KIRA_FV_ERR_DENIED_POLICY;
    }
    if (fv->secure_vault_active) {
        if (surface_id == fv->vault_owner_id) {
            fv->focused_surface_id = surface_id;
            return KIRA_FV_OK;
        }
        fv->denied_steals++;
        return KIRA_FV_ERR_DENIED_VAULT;
    }

    fv->focused_surface_id = surface_id;
    return KIRA_FV_OK;
}

int kira_fv_enter_secure_vault(kira_focus_vault_t *fv,
                               uint32_t surface_id,
                               uint64_t now_ms,
                               uint64_t lease_ms) {
    if (fv == NULL || surface_id == KIRA_FV_SURFACE_NONE) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    (void)kira_fv_tick_leases(fv, now_ms);

    const kira_fv_surface_t *surf = fv_find_surface(fv, surface_id);
    if (surf == NULL) {
        return KIRA_FV_ERR_NOT_FOUND;
    }
    if ((surf->flags & KIRA_FV_FLAG_BACKGROUND_ONLY) != 0U) {
        fv->denied_steals++;
        return KIRA_FV_ERR_DENIED_POLICY;
    }
    if (surf->tier == KIRA_FOCUS_TIER_SANDBOX) {
        fv->denied_steals++;
        return KIRA_FV_ERR_DENIED_TIER;
    }
    if (surf->tier == KIRA_FOCUS_TIER_APP &&
        (surf->flags & KIRA_FV_FLAG_CAN_SECURE_VAULT) == 0U) {
        fv->denied_steals++;
        return KIRA_FV_ERR_DENIED_POLICY;
    }

    if (fv->secure_vault_active) {
        if (surface_id != fv->vault_owner_id && surf->tier <= fv->vault_owner_tier) {
            fv->denied_steals++;
            return KIRA_FV_ERR_DENIED_VAULT;
        }
    } else {
        fv->pre_vault_surface_id = fv->focused_surface_id;
    }

    uint64_t clamped_lease = (lease_ms == 0ULL) ? KIRA_FV_DEFAULT_LEASE_MS : lease_ms;
    if (clamped_lease > KIRA_FV_MAX_LEASE_MS) {
        clamped_lease = KIRA_FV_MAX_LEASE_MS;
    }

    uint64_t effective_now = fv->last_tick_ms;
    uint64_t expiry = (UINT64_MAX - effective_now < clamped_lease)
                          ? UINT64_MAX
                          : (effective_now + clamped_lease);

    fv->secure_vault_active = true;
    fv->vault_owner_id = surface_id;
    fv->vault_owner_tier = surf->tier;
    fv->vault_lease_start_ms = effective_now;
    fv->vault_lease_expiry_ms = expiry;
    fv->focused_surface_id = surface_id;
    return KIRA_FV_OK;
}

int kira_fv_exit_secure_vault(kira_focus_vault_t *fv,
                              uint32_t requester_surface_id) {
    if (fv == NULL) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    if (!fv->secure_vault_active) {
        return KIRA_FV_OK;
    }
    const kira_fv_surface_t *req = fv_find_surface(fv, requester_surface_id);
    if (req == NULL) {
        fv->denied_steals++;
        return KIRA_FV_ERR_NOT_FOUND;
    }
    if (requester_surface_id != fv->vault_owner_id &&
        req->tier != KIRA_FOCUS_TIER_SYSTEM) {
        fv->denied_steals++;
        return KIRA_FV_ERR_DENIED_VAULT;
    }

    fv_release_vault_state(fv);
    return KIRA_FV_OK;
}

int kira_fv_route_key_event(kira_focus_vault_t *fv,
                            uint32_t candidate_surface_id,
                            const kira_fv_key_event_t *ev,
                            uint64_t now_ms,
                            kira_fv_route_result_t *out) {
    if (fv == NULL || ev == NULL || out == NULL) {
        return KIRA_FV_ERR_INVALID_ARG;
    }
    (void)kira_fv_tick_leases(fv, now_ms);

    out->delivered = false;
    out->target_surface_id = KIRA_FV_SURFACE_NONE;
    out->ime_suppressed = false;
    out->status = KIRA_FV_OK;

    if (fv->secure_vault_active) {
        if (candidate_surface_id != KIRA_FV_SURFACE_NONE &&
            candidate_surface_id != fv->vault_owner_id) {
            fv->blocked_events++;
            fv->denied_steals++;
            out->status = KIRA_FV_ERR_DENIED_VAULT;
            return KIRA_FV_ERR_DENIED_VAULT;
        }
        if (ev->kind == KIRA_FV_KEY_IME) {
            fv->blocked_events++;
            out->ime_suppressed = true;
            out->status = KIRA_FV_ERR_DENIED_VAULT;
            return KIRA_FV_ERR_DENIED_VAULT;
        }
        out->delivered = true;
        out->target_surface_id = fv->vault_owner_id;
        out->status = KIRA_FV_OK;
        fv->routed_events++;
        return KIRA_FV_OK;
    }

    if (fv->focused_surface_id == KIRA_FV_SURFACE_NONE) {
        fv->blocked_events++;
        out->status = KIRA_FV_ERR_NO_FOCUS;
        return KIRA_FV_ERR_NO_FOCUS;
    }
    if (candidate_surface_id != KIRA_FV_SURFACE_NONE &&
        candidate_surface_id != fv->focused_surface_id) {
        fv->blocked_events++;
        out->status = KIRA_FV_ERR_DENIED_POLICY;
        return KIRA_FV_ERR_DENIED_POLICY;
    }

    out->delivered = true;
    out->target_surface_id = fv->focused_surface_id;
    out->status = KIRA_FV_OK;
    fv->routed_events++;
    return KIRA_FV_OK;
}

int kira_focus_vault_selftest(void) {
    kira_focus_vault_t fv;
    if (kira_fv_init(&fv, 1000ULL) != KIRA_FV_OK) {
        return -1;
    }
    if (kira_fv_register_surface(&fv, 10U, KIRA_FOCUS_TIER_SYSTEM, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 20U, KIRA_FOCUS_TIER_APP, KIRA_FV_FLAG_CAN_SECURE_VAULT) != KIRA_FV_OK ||
        kira_fv_register_surface(&fv, 30U, KIRA_FOCUS_TIER_SANDBOX, KIRA_FV_FLAG_NONE) != KIRA_FV_OK) {
        return -2;
    }
    if (kira_fv_request_focus(&fv, 20U, 1010ULL) != KIRA_FV_OK || fv.focused_surface_id != 20U) {
        return -3;
    }
    if (kira_fv_enter_secure_vault(&fv, 10U, 1020ULL, 500ULL) != KIRA_FV_OK ||
        !fv.secure_vault_active || fv.vault_owner_id != 10U) {
        return -4;
    }
    if (kira_fv_request_focus(&fv, 30U, 1030ULL) != KIRA_FV_ERR_DENIED_VAULT ||
        fv.denied_steals != 1ULL) {
        return -5;
    }

    kira_fv_key_event_t normal_key = { .keycode = 42U, .modifiers = 0U, .kind = KIRA_FV_KEY_NORMAL, .pressed = true };
    kira_fv_key_event_t ime_key = { .keycode = 43U, .modifiers = 0U, .kind = KIRA_FV_KEY_IME, .pressed = true };
    kira_fv_route_result_t res;

    if (kira_fv_route_key_event(&fv, KIRA_FV_SURFACE_NONE, &normal_key, 1040ULL, &res) != KIRA_FV_OK ||
        !res.delivered || res.target_surface_id != 10U) {
        return -6;
    }
    if (kira_fv_route_key_event(&fv, 20U, &normal_key, 1045ULL, &res) != KIRA_FV_ERR_DENIED_VAULT ||
        res.delivered) {
        return -7;
    }
    if (kira_fv_route_key_event(&fv, 10U, &ime_key, 1050ULL, &res) != KIRA_FV_ERR_DENIED_VAULT ||
        !res.ime_suppressed || res.delivered) {
        return -8;
    }

    /* Advance past 1020 + 500 = 1520 ms lease expiry */
    if (kira_fv_tick_leases(&fv, 1600ULL) != 1 || fv.secure_vault_active ||
        fv.expired_grabs != 1ULL || fv.focused_surface_id != 20U) {
        return -9;
    }

    /* Re-enter and verify explicit exit */
    if (kira_fv_enter_secure_vault(&fv, 20U, 1700ULL, 1000ULL) != KIRA_FV_OK) {
        return -10;
    }
    if (kira_fv_exit_secure_vault(&fv, 30U) != KIRA_FV_ERR_DENIED_VAULT) {
        return -11;
    }
    if (kira_fv_exit_secure_vault(&fv, 20U) != KIRA_FV_OK || fv.secure_vault_active) {
        return -12;
    }
    return 0;
}
