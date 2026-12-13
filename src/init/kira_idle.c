#include "kira_idle.h"

#include <string.h>

static void copy_str_bounded(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0U;
    while (i + 1U < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static bool validate_config(const kira_idle_config_t *cfg) {
    if (cfg == NULL) {
        return false;
    }
    if (cfg->active_brightness_pct == 0U || cfg->active_brightness_pct > 100U) {
        return false;
    }
    if (cfg->dim_brightness_pct > 100U ||
        cfg->dim_brightness_pct > cfg->active_brightness_pct) {
        return false;
    }
    if (cfg->dim_timeout_ms > 0U && cfg->lock_timeout_ms > 0U &&
        cfg->lock_timeout_ms < cfg->dim_timeout_ms) {
        return false;
    }
    if (cfg->lock_timeout_ms > 0U && cfg->suspend_timeout_ms > 0U &&
        cfg->suspend_timeout_ms < cfg->lock_timeout_ms) {
        return false;
    }
    if (cfg->dim_timeout_ms > 0U && cfg->suspend_timeout_ms > 0U &&
        cfg->suspend_timeout_ms < cfg->dim_timeout_ms) {
        return false;
    }
    return true;
}

static bool is_valid_inhibit_kind(kira_inhibit_kind_t kind) {
    return (int)kind >= 0 && kind < INHIBIT_KIND_COUNT;
}

static uint32_t state_to_block_bit(kira_idle_state_t state) {
    switch (state) {
        case KIRA_IDLE_DIMMED:    return KIRA_INHIBIT_BLOCK_DIM;
        case KIRA_IDLE_LOCKED:    return KIRA_INHIBIT_BLOCK_LOCK;
        case KIRA_IDLE_SUSPENDED: return KIRA_INHIBIT_BLOCK_SUSPEND;
        default:                  return KIRA_INHIBIT_BLOCK_NONE;
    }
}

static void account_time_locked(kira_idle_manager_t *mgr, uint64_t now_ms) {
    if (now_ms > mgr->last_tick_ms) {
        uint64_t delta = now_ms - mgr->last_tick_ms;
        if ((int)mgr->state >= 0 && mgr->state < KIRA_IDLE_STATE_COUNT) {
            mgr->stats.time_in_state_ms[mgr->state] += delta;
        }
        mgr->last_tick_ms = now_ms;
    }
}

static void transition_to(kira_idle_manager_t *mgr,
                          kira_idle_state_t next_state,
                          kira_idle_reason_t reason,
                          uint64_t timestamp_ms) {
    if (mgr->state == next_state) {
        return;
    }
    kira_idle_state_t prev = mgr->state;
    mgr->state = next_state;
    mgr->state_entered_ms = timestamp_ms;
    mgr->stats.total_transitions++;

    switch (next_state) {
        case KIRA_IDLE_DIMMED:
            mgr->stats.dim_count++;
            break;
        case KIRA_IDLE_LOCKED:
            mgr->stats.lock_count++;
            if (prev == KIRA_IDLE_SUSPENDED && reason == KIRA_IDLE_REASON_RESUME) {
                mgr->stats.resume_count++;
            }
            break;
        case KIRA_IDLE_SUSPENDED:
            mgr->stats.suspend_count++;
            break;
        case KIRA_IDLE_ACTIVE:
            if (prev == KIRA_IDLE_LOCKED && reason == KIRA_IDLE_REASON_UNLOCK) {
                mgr->stats.unlock_count++;
            } else if (prev == KIRA_IDLE_SUSPENDED && reason == KIRA_IDLE_REASON_RESUME) {
                mgr->stats.resume_count++;
            }
            break;
        default:
            break;
    }

    if (mgr->on_transition != NULL) {
        mgr->on_transition(prev, next_state, reason, timestamp_ms, mgr->cb_user_data);
    }
}

static bool expire_stale_tokens(kira_idle_manager_t *mgr, uint64_t now_ms) {
    bool any_expired = false;
    uint32_t prev_total = kira_idle_inhibit_total_count(mgr);

    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        kira_inhibit_token_t *tok = &mgr->tokens[i];
        if (!tok->in_use) {
            continue;
        }
        if (tok->expires_at_ms > 0U && now_ms >= tok->expires_at_ms) {
            if (is_valid_inhibit_kind(tok->kind)) {
                if (mgr->category_ref_count[tok->kind] >= tok->ref_count) {
                    mgr->category_ref_count[tok->kind] -= tok->ref_count;
                } else {
                    mgr->category_ref_count[tok->kind] = 0U;
                }
            }
            mgr->stats.inhibits_expired += tok->ref_count;
            memset(tok, 0, sizeof(*tok));
            if (mgr->active_token_count > 0U) {
                mgr->active_token_count--;
            }
            any_expired = true;
        }
    }

    if (any_expired && prev_total > 0U &&
        kira_idle_inhibit_total_count(mgr) == 0U &&
        mgr->config.reset_idle_on_uninhibit) {
        mgr->last_activity_ms = now_ms;
    }

    return any_expired;
}

static kira_inhibit_token_t *find_token(kira_idle_manager_t *mgr,
                                        uint32_t token_id) {
    if (token_id == 0U) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        if (mgr->tokens[i].in_use && mgr->tokens[i].token_id == token_id) {
            return &mgr->tokens[i];
        }
    }
    return NULL;
}

static const kira_inhibit_token_t *find_token_const(const kira_idle_manager_t *mgr,
                                                    uint32_t token_id) {
    if (token_id == 0U) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        if (mgr->tokens[i].in_use && mgr->tokens[i].token_id == token_id) {
            return &mgr->tokens[i];
        }
    }
    return NULL;
}

void kira_idle_default_config(kira_idle_config_t *out_cfg) {
    if (out_cfg == NULL) {
        return;
    }
    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->dim_timeout_ms           = 60000ULL;   /* 1 minute */
    out_cfg->lock_timeout_ms          = 300000ULL;  /* 5 minutes */
    out_cfg->suspend_timeout_ms       = 900000ULL;  /* 15 minutes */
    out_cfg->active_brightness_pct    = 100U;
    out_cfg->dim_brightness_pct       = 20U;
    out_cfg->require_unlock_from_lock = true;
    out_cfg->lock_on_resume           = true;
    out_cfg->reset_idle_on_uninhibit  = false;
}

int kira_idle_init(kira_idle_manager_t *mgr,
                   const kira_idle_config_t *cfg,
                   uint64_t now_ms) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    kira_idle_config_t local_cfg;
    if (cfg != NULL) {
        if (!validate_config(cfg)) {
            return KIRA_IDLE_ERR_CONFIG;
        }
        local_cfg = *cfg;
    } else {
        kira_idle_default_config(&local_cfg);
    }

    memset(mgr, 0, sizeof(*mgr));
    mgr->config             = local_cfg;
    mgr->state              = KIRA_IDLE_ACTIVE;
    mgr->last_activity_ms   = now_ms;
    mgr->last_tick_ms       = now_ms;
    mgr->state_entered_ms   = now_ms;
    mgr->last_activity_kind = KIRA_ACTIVITY_SYSTEM;
    mgr->next_token_id      = 1U;
    return KIRA_IDLE_OK;
}

int kira_idle_set_config(kira_idle_manager_t *mgr,
                         const kira_idle_config_t *cfg) {
    if (mgr == NULL || cfg == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (!validate_config(cfg)) {
        return KIRA_IDLE_ERR_CONFIG;
    }
    mgr->config = *cfg;
    return KIRA_IDLE_OK;
}

int kira_idle_set_callback(kira_idle_manager_t *mgr,
                           kira_idle_transition_cb_t cb,
                           void *user_data) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    mgr->on_transition = cb;
    mgr->cb_user_data  = user_data;
    return KIRA_IDLE_OK;
}

int kira_idle_report_activity(kira_idle_manager_t *mgr,
                              uint64_t now_ms,
                              kira_activity_kind_t kind) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }

    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    mgr->stats.total_activities++;
    mgr->last_activity_kind = kind;

    if (mgr->state == KIRA_IDLE_SUSPENDED) {
        /* Suspended system must be explicitly resumed via kira_idle_resume(). */
        return KIRA_IDLE_OK;
    }

    if (now_ms >= mgr->last_activity_ms) {
        mgr->last_activity_ms = now_ms;
    }

    if (mgr->state == KIRA_IDLE_DIMMED) {
        transition_to(mgr, KIRA_IDLE_ACTIVE, KIRA_IDLE_REASON_ACTIVITY, now_ms);
    } else if (mgr->state == KIRA_IDLE_LOCKED && !mgr->config.require_unlock_from_lock) {
        transition_to(mgr, KIRA_IDLE_ACTIVE, KIRA_IDLE_REASON_ACTIVITY, now_ms);
    }

    return KIRA_IDLE_OK;
}

int kira_idle_tick(kira_idle_manager_t *mgr, uint64_t now_ms) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }

    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    if (mgr->state == KIRA_IDLE_SUSPENDED) {
        return KIRA_IDLE_OK;
    }

    uint32_t block_mask = kira_idle_effective_block_mask(mgr);

    /* If currently dimmed and an active inhibitor blocks dimming, restore ACTIVE. */
    if (mgr->state == KIRA_IDLE_DIMMED &&
        (block_mask & KIRA_INHIBIT_BLOCK_DIM) != 0U) {
        transition_to(mgr, KIRA_IDLE_ACTIVE, KIRA_IDLE_REASON_INHIBIT, now_ms);
        return KIRA_IDLE_OK;
    }

    uint64_t idle_ms = (now_ms >= mgr->last_activity_ms)
                           ? (now_ms - mgr->last_activity_ms)
                           : 0ULL;

    /*
     * Advance sequentially through ACTIVE -> DIMMED -> LOCKED -> SUSPENDED
     * so every intermediate transition fires in order and respects inhibitors.
     */
    if (mgr->state == KIRA_IDLE_ACTIVE) {
        if (mgr->config.dim_timeout_ms > 0U &&
            idle_ms >= mgr->config.dim_timeout_ms &&
            (block_mask & KIRA_INHIBIT_BLOCK_DIM) == 0U) {
            transition_to(mgr, KIRA_IDLE_DIMMED, KIRA_IDLE_REASON_TIMEOUT, now_ms);
        }
    }

    if (mgr->state == KIRA_IDLE_ACTIVE || mgr->state == KIRA_IDLE_DIMMED) {
        if (mgr->config.lock_timeout_ms > 0U &&
            idle_ms >= mgr->config.lock_timeout_ms &&
            (block_mask & KIRA_INHIBIT_BLOCK_LOCK) == 0U) {
            transition_to(mgr, KIRA_IDLE_LOCKED, KIRA_IDLE_REASON_TIMEOUT, now_ms);
        }
    }

    if (mgr->state == KIRA_IDLE_ACTIVE ||
        mgr->state == KIRA_IDLE_DIMMED ||
        mgr->state == KIRA_IDLE_LOCKED) {
        if (mgr->config.suspend_timeout_ms > 0U &&
            idle_ms >= mgr->config.suspend_timeout_ms &&
            (block_mask & KIRA_INHIBIT_BLOCK_SUSPEND) == 0U) {
            transition_to(mgr, KIRA_IDLE_SUSPENDED, KIRA_IDLE_REASON_TIMEOUT, now_ms);
        }
    }

    return KIRA_IDLE_OK;
}

int kira_idle_lock_now(kira_idle_manager_t *mgr, uint64_t now_ms) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }
    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    if (mgr->state == KIRA_IDLE_SUSPENDED) {
        return KIRA_IDLE_ERR_STATE;
    }
    if (mgr->state != KIRA_IDLE_LOCKED) {
        transition_to(mgr, KIRA_IDLE_LOCKED, KIRA_IDLE_REASON_MANUAL, now_ms);
    }
    return KIRA_IDLE_OK;
}

int kira_idle_unlock(kira_idle_manager_t *mgr, uint64_t now_ms) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }
    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    if (mgr->state != KIRA_IDLE_LOCKED) {
        return KIRA_IDLE_ERR_STATE;
    }

    mgr->last_activity_ms = now_ms;
    transition_to(mgr, KIRA_IDLE_ACTIVE, KIRA_IDLE_REASON_UNLOCK, now_ms);
    return KIRA_IDLE_OK;
}

int kira_idle_suspend_now(kira_idle_manager_t *mgr,
                          uint64_t now_ms,
                          bool force) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }
    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    if (mgr->state == KIRA_IDLE_SUSPENDED) {
        return KIRA_IDLE_OK;
    }
    if (!force && kira_idle_is_inhibited(mgr, KIRA_IDLE_SUSPENDED)) {
        return KIRA_IDLE_ERR_INHIBITED;
    }

    if (mgr->config.lock_on_resume && mgr->state != KIRA_IDLE_LOCKED) {
        transition_to(mgr, KIRA_IDLE_LOCKED, KIRA_IDLE_REASON_MANUAL, now_ms);
    }
    transition_to(mgr, KIRA_IDLE_SUSPENDED, KIRA_IDLE_REASON_MANUAL, now_ms);
    return KIRA_IDLE_OK;
}

int kira_idle_resume(kira_idle_manager_t *mgr, uint64_t now_ms) {
    if (mgr == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }
    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    if (mgr->state != KIRA_IDLE_SUSPENDED) {
        return KIRA_IDLE_ERR_STATE;
    }

    mgr->last_activity_ms = now_ms;
    kira_idle_state_t wake_state = mgr->config.lock_on_resume
                                       ? KIRA_IDLE_LOCKED
                                       : KIRA_IDLE_ACTIVE;
    transition_to(mgr, wake_state, KIRA_IDLE_REASON_RESUME, now_ms);
    return KIRA_IDLE_OK;
}

int kira_idle_inhibit_acquire_ex(kira_idle_manager_t *mgr,
                                 kira_inhibit_kind_t kind,
                                 uint32_t block_mask,
                                 uint64_t ttl_ms,
                                 const char *owner,
                                 const char *reason,
                                 uint64_t now_ms,
                                 uint32_t *out_token_id) {
    if (mgr == NULL || out_token_id == NULL || !is_valid_inhibit_kind(kind)) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if ((block_mask & KIRA_INHIBIT_BLOCK_ALL) == 0U ||
        (block_mask & ~KIRA_INHIBIT_BLOCK_ALL) != 0U) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }

    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    kira_inhibit_token_t *slot = NULL;
    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        if (!mgr->tokens[i].in_use) {
            slot = &mgr->tokens[i];
            break;
        }
    }
    if (slot == NULL) {
        return KIRA_IDLE_ERR_FULL;
    }

    /* Generate a non-zero unique token ID (wrap safely if ever exhausted). */
    uint32_t id = mgr->next_token_id;
    for (size_t attempts = 0U; attempts <= KIRA_IDLE_MAX_INHIBITORS; attempts++) {
        if (id == 0U) {
            id = 1U;
        }
        if (find_token(mgr, id) == NULL) {
            break;
        }
        id++;
    }
    mgr->next_token_id = (id == UINT32_MAX) ? 1U : (id + 1U);

    memset(slot, 0, sizeof(*slot));
    slot->token_id       = id;
    slot->kind           = kind;
    slot->block_mask     = block_mask;
    slot->ref_count      = 1U;
    slot->acquired_at_ms = now_ms;
    if (ttl_ms > 0U) {
        slot->expires_at_ms = (ttl_ms > UINT64_MAX - now_ms)
                                  ? UINT64_MAX
                                  : (now_ms + ttl_ms);
    } else {
        slot->expires_at_ms = 0ULL;
    }
    slot->in_use         = true;
    copy_str_bounded(slot->owner, sizeof(slot->owner), owner);
    copy_str_bounded(slot->reason, sizeof(slot->reason), reason);

    mgr->active_token_count++;
    mgr->category_ref_count[kind]++;
    mgr->stats.inhibits_acquired++;
    *out_token_id = id;

    /* Acquiring a dim-blocking inhibitor while DIMMED restores ACTIVE immediately. */
    if (mgr->state == KIRA_IDLE_DIMMED &&
        (block_mask & KIRA_INHIBIT_BLOCK_DIM) != 0U) {
        transition_to(mgr, KIRA_IDLE_ACTIVE, KIRA_IDLE_REASON_INHIBIT, now_ms);
    }

    return KIRA_IDLE_OK;
}

int kira_idle_inhibit_acquire(kira_idle_manager_t *mgr,
                              kira_inhibit_kind_t kind,
                              const char *owner,
                              const char *reason,
                              uint64_t now_ms,
                              uint32_t *out_token_id) {
    return kira_idle_inhibit_acquire_ex(mgr,
                                        kind,
                                        KIRA_INHIBIT_BLOCK_ALL,
                                        0ULL,
                                        owner,
                                        reason,
                                        now_ms,
                                        out_token_id);
}

int kira_idle_inhibit_addref(kira_idle_manager_t *mgr, uint32_t token_id) {
    if (mgr == NULL || token_id == 0U) {
        return KIRA_IDLE_ERR_ARGS;
    }
    kira_inhibit_token_t *tok = find_token(mgr, token_id);
    if (tok == NULL) {
        return KIRA_IDLE_ERR_NOT_FOUND;
    }
    if (tok->ref_count == UINT32_MAX ||
        mgr->category_ref_count[tok->kind] == UINT32_MAX) {
        return KIRA_IDLE_ERR_FULL;
    }
    tok->ref_count++;
    mgr->category_ref_count[tok->kind]++;
    mgr->stats.inhibits_acquired++;
    return KIRA_IDLE_OK;
}

int kira_idle_inhibit_release(kira_idle_manager_t *mgr,
                              uint32_t token_id,
                              uint64_t now_ms) {
    if (mgr == NULL || token_id == 0U) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (now_ms < mgr->last_tick_ms) {
        return KIRA_IDLE_ERR_TIME;
    }
    account_time_locked(mgr, now_ms);
    expire_stale_tokens(mgr, now_ms);

    kira_inhibit_token_t *tok = find_token(mgr, token_id);
    if (tok == NULL) {
        return KIRA_IDLE_ERR_NOT_FOUND;
    }

    if (tok->ref_count > 0U) {
        tok->ref_count--;
    }
    if (is_valid_inhibit_kind(tok->kind) &&
        mgr->category_ref_count[tok->kind] > 0U) {
        mgr->category_ref_count[tok->kind]--;
    }
    mgr->stats.inhibits_released++;

    if (tok->ref_count == 0U) {
        memset(tok, 0, sizeof(*tok));
        if (mgr->active_token_count > 0U) {
            mgr->active_token_count--;
        }
    }

    if (kira_idle_inhibit_total_count(mgr) == 0U &&
        mgr->config.reset_idle_on_uninhibit) {
        mgr->last_activity_ms = now_ms;
    }

    return KIRA_IDLE_OK;
}

int kira_idle_inhibit_get(const kira_idle_manager_t *mgr,
                          uint32_t token_id,
                          kira_inhibit_token_t *out_token) {
    if (mgr == NULL || out_token == NULL || token_id == 0U) {
        return KIRA_IDLE_ERR_ARGS;
    }
    const kira_inhibit_token_t *tok = find_token_const(mgr, token_id);
    if (tok == NULL) {
        return KIRA_IDLE_ERR_NOT_FOUND;
    }
    *out_token = *tok;
    return KIRA_IDLE_OK;
}

uint32_t kira_idle_inhibit_count(const kira_idle_manager_t *mgr,
                                 kira_inhibit_kind_t kind) {
    if (mgr == NULL || !is_valid_inhibit_kind(kind)) {
        return 0U;
    }
    return mgr->category_ref_count[kind];
}

uint32_t kira_idle_inhibit_total_count(const kira_idle_manager_t *mgr) {
    if (mgr == NULL) {
        return 0U;
    }
    uint32_t total = 0U;
    for (size_t i = 0U; i < INHIBIT_KIND_COUNT; i++) {
        uint32_t count = mgr->category_ref_count[i];
        if (count > UINT32_MAX - total) {
            return UINT32_MAX;
        }
        total += count;
    }
    return total;
}

uint32_t kira_idle_effective_block_mask(const kira_idle_manager_t *mgr) {
    if (mgr == NULL) {
        return KIRA_INHIBIT_BLOCK_NONE;
    }
    uint32_t mask = KIRA_INHIBIT_BLOCK_NONE;
    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        if (mgr->tokens[i].in_use && mgr->tokens[i].ref_count > 0U) {
            mask |= mgr->tokens[i].block_mask;
        }
    }
    return mask;
}

bool kira_idle_is_inhibited(const kira_idle_manager_t *mgr,
                            kira_idle_state_t target_state) {
    uint32_t bit = state_to_block_bit(target_state);
    if (bit == KIRA_INHIBIT_BLOCK_NONE) {
        return false;
    }
    return (kira_idle_effective_block_mask(mgr) & bit) != 0U;
}

kira_idle_state_t kira_idle_get_state(const kira_idle_manager_t *mgr) {
    if (mgr == NULL) {
        return KIRA_IDLE_ACTIVE;
    }
    return mgr->state;
}

uint64_t kira_idle_get_idle_ms(const kira_idle_manager_t *mgr,
                               uint64_t now_ms) {
    if (mgr == NULL || now_ms < mgr->last_activity_ms) {
        return 0ULL;
    }
    return now_ms - mgr->last_activity_ms;
}

uint8_t kira_idle_get_brightness_pct(const kira_idle_manager_t *mgr) {
    if (mgr == NULL) {
        return 100U;
    }
    switch (mgr->state) {
        case KIRA_IDLE_ACTIVE:    return mgr->config.active_brightness_pct;
        case KIRA_IDLE_DIMMED:    return mgr->config.dim_brightness_pct;
        case KIRA_IDLE_LOCKED:    return mgr->config.dim_brightness_pct;
        case KIRA_IDLE_SUSPENDED: return 0U;
        default:                  return mgr->config.active_brightness_pct;
    }
}

int kira_idle_time_until_next_ms(const kira_idle_manager_t *mgr,
                                 uint64_t now_ms,
                                 uint64_t *out_wait_ms,
                                 kira_idle_state_t *out_next_state) {
    if (mgr == NULL || out_wait_ms == NULL || out_next_state == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    if (mgr->state == KIRA_IDLE_SUSPENDED) {
        *out_wait_ms    = UINT64_MAX;
        *out_next_state = KIRA_IDLE_SUSPENDED;
        return KIRA_IDLE_OK;
    }

    uint32_t block_mask = kira_idle_effective_block_mask(mgr);
    uint64_t idle_ms = kira_idle_get_idle_ms(mgr, now_ms);

    kira_idle_state_t candidate_state = mgr->state;
    uint64_t candidate_timeout = 0ULL;
    bool found = false;

    if (mgr->state == KIRA_IDLE_ACTIVE &&
        mgr->config.dim_timeout_ms > 0U &&
        (block_mask & KIRA_INHIBIT_BLOCK_DIM) == 0U) {
        candidate_state   = KIRA_IDLE_DIMMED;
        candidate_timeout = mgr->config.dim_timeout_ms;
        found = true;
    } else if ((mgr->state == KIRA_IDLE_ACTIVE || mgr->state == KIRA_IDLE_DIMMED) &&
               mgr->config.lock_timeout_ms > 0U &&
               (block_mask & KIRA_INHIBIT_BLOCK_LOCK) == 0U) {
        candidate_state   = KIRA_IDLE_LOCKED;
        candidate_timeout = mgr->config.lock_timeout_ms;
        found = true;
    } else if (mgr->config.suspend_timeout_ms > 0U &&
               (block_mask & KIRA_INHIBIT_BLOCK_SUSPEND) == 0U) {
        candidate_state   = KIRA_IDLE_SUSPENDED;
        candidate_timeout = mgr->config.suspend_timeout_ms;
        found = true;
    }

    uint64_t wait_ms = UINT64_MAX;
    kira_idle_state_t next_state = mgr->state;

    if (found) {
        next_state = candidate_state;
        wait_ms    = (idle_ms >= candidate_timeout) ? 0ULL : (candidate_timeout - idle_ms);
    }

    for (size_t i = 0U; i < KIRA_IDLE_MAX_INHIBITORS; i++) {
        const kira_inhibit_token_t *tok = &mgr->tokens[i];
        if (!tok->in_use || tok->ref_count == 0U) {
            continue;
        }
        if (tok->expires_at_ms > 0U && tok->expires_at_ms > now_ms) {
            uint64_t exp_wait = tok->expires_at_ms - now_ms;
            if (exp_wait < wait_ms) {
                wait_ms    = exp_wait;
                next_state = mgr->state;
            }
        }
    }

    *out_wait_ms    = wait_ms;
    *out_next_state = next_state;
    return KIRA_IDLE_OK;
}

int kira_idle_get_stats(const kira_idle_manager_t *mgr,
                        kira_idle_stats_t *out_stats) {
    if (mgr == NULL || out_stats == NULL) {
        return KIRA_IDLE_ERR_ARGS;
    }
    *out_stats = mgr->stats;
    return KIRA_IDLE_OK;
}

const char *kira_idle_state_name(kira_idle_state_t state) {
    switch (state) {
        case KIRA_IDLE_ACTIVE:    return "ACTIVE";
        case KIRA_IDLE_DIMMED:    return "DIMMED";
        case KIRA_IDLE_LOCKED:    return "LOCKED";
        case KIRA_IDLE_SUSPENDED: return "SUSPENDED";
        default:                  return "UNKNOWN";
    }
}

const char *kira_inhibit_kind_name(kira_inhibit_kind_t kind) {
    switch (kind) {
        case INHIBIT_GAMING:   return "INHIBIT_GAMING";
        case INHIBIT_MEDIA:    return "INHIBIT_MEDIA";
        case INHIBIT_DOWNLOAD: return "INHIBIT_DOWNLOAD";
        default:               return "UNKNOWN";
    }
}

const char *kira_idle_reason_name(kira_idle_reason_t reason) {
    switch (reason) {
        case KIRA_IDLE_REASON_TIMEOUT:  return "TIMEOUT";
        case KIRA_IDLE_REASON_ACTIVITY: return "ACTIVITY";
        case KIRA_IDLE_REASON_INHIBIT:  return "INHIBIT";
        case KIRA_IDLE_REASON_MANUAL:   return "MANUAL";
        case KIRA_IDLE_REASON_UNLOCK:   return "UNLOCK";
        case KIRA_IDLE_REASON_RESUME:   return "RESUME";
        default:                        return "UNKNOWN";
    }
}
