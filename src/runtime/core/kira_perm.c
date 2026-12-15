#include "kira_perm.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define KIRA_PERM_TOKEN_NAME_MAX 32u

/* --------------------------------------------------------------------------
 * Internal Helpers
 * -------------------------------------------------------------------------- */

/*
 * Contract: is_valid_perm
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static bool is_valid_perm(kira_perm_t perm) {
    return (int)perm >= 0 && perm < KIRA_PERM_COUNT;
}

/*
 * Contract: is_valid_state
 *   requires:   true.
 *   ensures:    returns true iff state is DENIED, GRANTED, ONCE, or PROMPT.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool is_valid_state(kira_perm_state_t state) {
    return state == KIRA_PERM_STATE_DENIED ||
           state == KIRA_PERM_STATE_GRANTED ||
           state == KIRA_PERM_STATE_ONCE ||
           state == KIRA_PERM_STATE_PROMPT;
}

/*
 * Contract: is_valid_app_id
 *   requires:   app_id == NULL or NUL-terminated string.
 *   ensures:    returns true iff app_id is 1..KIRA_PERM_APP_ID_MAX-1 printable non-space ASCII bytes.
 *   terminates: always (bounded by KIRA_PERM_APP_ID_MAX).
 *   effects:    none (pure).
 */
static bool is_valid_app_id(const char *app_id) {
    if (app_id == NULL || app_id[0] == '\0') {
        return false;
    }
    size_t len = 0;
    while (app_id[len] != '\0') {
        if (len >= KIRA_PERM_APP_ID_MAX - 1u) {
            return false;
        }
        unsigned char c = (unsigned char)app_id[len];
        if (c < 0x21u || c > 0x7Eu) {
            return false;
        }
        len++;
    }
    return len > 0;
}

/*
 * Contract: is_valid_reason
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_valid_reason(const char *reason) {
    if (reason == NULL) {
        return true;
    }
    size_t len = 0;
    while (reason[len] != '\0') {
        if (len >= KIRA_PERM_DETAIL_MAX - 1u) {
            return false;
        }
        unsigned char c = (unsigned char)reason[len];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
        len++;
    }
    return true;
}

/*
 * Contract: is_valid_token_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_valid_token_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    size_t len = 0;
    while (name[len] != '\0') {
        if (len >= KIRA_PERM_TOKEN_NAME_MAX) {
            return false;
        }
        unsigned char c = (unsigned char)name[len];
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              c == '_')) {
            return false;
        }
        len++;
    }
    return len > 0;
}

/*
 * Contract: is_bounded_printable_field
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool is_bounded_printable_field(const char *buf, size_t cap) {
    if (buf == NULL || cap == 0) {
        return false;
    }
    size_t i = 0;
    for (; i < cap; i++) {
        if (buf[i] == '\0') {
            return true;
        }
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    /* Not NUL-terminated within fixed buffer */
    return false;
}

/*
 * Contract: init_decision_deny
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
static void init_decision_deny(kira_perm_decision_t *out_decision) {
    if (out_decision == NULL) {
        return;
    }
    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->allowed = false;
    out_decision->code = KIRA_PERM_DECISION_DENY;
    out_decision->prev_state = KIRA_PERM_STATE_DENIED;
    out_decision->next_state = KIRA_PERM_STATE_DENIED;
}

/*
 * Contract: safe_copy_str
 *   requires:   dst == NULL or writable for dst_size bytes.
 *   ensures:    copies up to dst_size-1 bytes from src (or "" if NULL) and NUL-terminates dst.
 *   terminates: always (bounded by strlen(src)).
 *   effects:    writes dst[0..dst_size-1] if dst != NULL and dst_size > 0.
 */
static void safe_copy_str(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/*
 * Contract: ascii_ieq
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool ascii_ieq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Contract: find_app_mut
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static kira_perm_app_t *find_app_mut(kira_perm_broker_t *broker, const char *app_id) {
    if (broker == NULL || app_id == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PERM_MAX_APPS; i++) {
        if (broker->apps[i].active && strcmp(broker->apps[i].app_id, app_id) == 0) {
            return &broker->apps[i];
        }
    }
    return NULL;
}

/*
 * Contract: find_app_const
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static const kira_perm_app_t *find_app_const(const kira_perm_broker_t *broker, const char *app_id) {
    if (broker == NULL || app_id == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PERM_MAX_APPS; i++) {
        if (broker->apps[i].active && strcmp(broker->apps[i].app_id, app_id) == 0) {
            return &broker->apps[i];
        }
    }
    return NULL;
}

/*
 * Contract: next_token
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static uint64_t next_token(kira_perm_broker_t *broker) {
    if (broker->next_token_id == 0) {
        broker->next_token_id = 1;
    }
    return broker->next_token_id++;
}

/*
 * Contract: compute_expiry
 *   requires:   true.
 *   ensures:    returns 0 if ttl_ms == 0, else saturating now_ms + ttl_ms.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static uint64_t compute_expiry(uint64_t now_ms, uint64_t ttl_ms) {
    if (ttl_ms == 0) {
        return 0;
    }
    if (UINT64_MAX - now_ms < ttl_ms) {
        return UINT64_MAX;
    }
    return now_ms + ttl_ms;
}

/*
 * Contract: slot_is_expired
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool slot_is_expired(const kira_perm_slot_t *slot, uint64_t now_ms) {
    if (slot == NULL) {
        return false;
    }
    if (slot->state != KIRA_PERM_STATE_GRANTED && slot->state != KIRA_PERM_STATE_ONCE) {
        return false;
    }
    return slot->expires_at_ms > 0 && now_ms >= slot->expires_at_ms;
}

/*
 * Contract: audit_append
 *   requires:   broker != NULL.
 *   ensures:    appends bounded audit entry to broker->audit ring, incrementing total_events and dropped on wrap.
 *   terminates: always (O(1)).
 *   effects:    mutates broker->audit.
 */
static uint64_t audit_append(
    kira_perm_broker_t *broker,
    uint64_t timestamp_ms,
    const char *app_id,
    kira_perm_t perm,
    kira_perm_audit_action_t action,
    kira_perm_state_t prev_state,
    kira_perm_state_t new_state,
    bool allowed,
    uint64_t token_id,
    const char *detail
) {
    kira_perm_audit_log_t *log = &broker->audit;
    if (log->head >= KIRA_PERM_AUDIT_CAPACITY) {
        log->head %= KIRA_PERM_AUDIT_CAPACITY;
    }
    if (log->count > KIRA_PERM_AUDIT_CAPACITY) {
        log->count = KIRA_PERM_AUDIT_CAPACITY;
    }
    log->total_events++;

    kira_perm_audit_entry_t *entry = &log->entries[log->head];
    memset(entry, 0, sizeof(*entry));
    entry->seq = log->total_events;
    entry->timestamp_ms = timestamp_ms;
    safe_copy_str(entry->app_id, sizeof(entry->app_id), app_id);
    entry->perm = perm;
    entry->action = action;
    entry->prev_state = prev_state;
    entry->new_state = new_state;
    entry->allowed = allowed;
    entry->token_id = token_id;
    safe_copy_str(entry->detail, sizeof(entry->detail), detail);

    log->head = (log->head + 1u) % KIRA_PERM_AUDIT_CAPACITY;
    if (log->count < KIRA_PERM_AUDIT_CAPACITY) {
        log->count++;
    } else {
        log->dropped++;
    }
    return entry->seq;
}

/* --------------------------------------------------------------------------
 * Broker Lifecycle & Configuration
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_perm_broker_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
kira_perm_err_t kira_perm_broker_init(kira_perm_broker_t *broker) {
    if (broker == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    memset(broker, 0, sizeof(*broker));
    broker->next_token_id = 1;
    return KIRA_PERM_OK;
}

kira_perm_err_t kira_perm_set_prompt_callback(
    kira_perm_broker_t *broker,
    kira_perm_prompt_cb_t cb,
    void *user_data
) {
    if (broker == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    broker->prompt_cb = cb;
    broker->prompt_user_data = user_data;
    return KIRA_PERM_OK;
}

/* --------------------------------------------------------------------------
 * Application Registration
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_perm_register_app
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_register_app(
    kira_perm_broker_t *broker,
    const char *app_id,
    uint32_t uid,
    uint64_t now_ms
) {
    if (broker == NULL || !is_valid_app_id(app_id)) {
        return KIRA_PERM_ERR_INVALID;
    }
    if (find_app_mut(broker, app_id) != NULL) {
        return KIRA_PERM_ERR_EXISTS;
    }

    kira_perm_app_t *free_slot = NULL;
    for (size_t i = 0; i < KIRA_PERM_MAX_APPS; i++) {
        if (!broker->apps[i].active) {
            free_slot = &broker->apps[i];
            break;
        }
    }
    if (free_slot == NULL) {
        return KIRA_PERM_ERR_FULL;
    }

    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->active = true;
    safe_copy_str(free_slot->app_id, sizeof(free_slot->app_id), app_id);
    free_slot->uid = uid;
    free_slot->registered_at_ms = now_ms;

    /* Default-deny policy: every permission starts in KIRA_PERM_STATE_DENIED. */
    for (int p = 0; p < KIRA_PERM_COUNT; p++) {
        free_slot->slots[p].state = KIRA_PERM_STATE_DENIED;
        free_slot->slots[p].updated_at_ms = now_ms;
    }

    broker->app_count++;
    audit_append(
        broker,
        now_ms,
        app_id,
        KIRA_PERM_COUNT,
        KIRA_PERM_AUDIT_APP_REGISTERED,
        KIRA_PERM_STATE_DENIED,
        KIRA_PERM_STATE_DENIED,
        false,
        0,
        "default-deny initialized"
    );
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_unregister_app
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_unregister_app(
    kira_perm_broker_t *broker,
    const char *app_id,
    uint64_t now_ms
) {
    if (broker == NULL || !is_valid_app_id(app_id)) {
        return KIRA_PERM_ERR_INVALID;
    }
    kira_perm_app_t *app = find_app_mut(broker, app_id);
    if (app == NULL) {
        return KIRA_PERM_ERR_NOT_FOUND;
    }

    audit_append(
        broker,
        now_ms,
        app->app_id,
        KIRA_PERM_COUNT,
        KIRA_PERM_AUDIT_APP_UNREGISTERED,
        KIRA_PERM_STATE_DENIED,
        KIRA_PERM_STATE_DENIED,
        false,
        0,
        "app unregistered"
    );

    memset(app, 0, sizeof(*app));
    if (broker->app_count > 0) {
        broker->app_count--;
    }
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_has_app
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
bool kira_perm_has_app(const kira_perm_broker_t *broker, const char *app_id) {
    if (broker == NULL || !is_valid_app_id(app_id)) {
        return false;
    }
    return find_app_const(broker, app_id) != NULL;
}

size_t kira_perm_app_count(const kira_perm_broker_t *broker) {
    if (broker == NULL) {
        return 0;
    }
    return broker->app_count;
}

/*
 * Contract: kira_perm_get_app
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_get_app(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_app_t *out_app
) {
    if (broker == NULL || !is_valid_app_id(app_id) || out_app == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    const kira_perm_app_t *app = find_app_const(broker, app_id);
    if (app == NULL) {
        return KIRA_PERM_ERR_NOT_FOUND;
    }
    *out_app = *app;
    return KIRA_PERM_OK;
}

/* --------------------------------------------------------------------------
 * Permission Policy Management
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_perm_set_state
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_set_state(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    kira_perm_state_t state,
    uint64_t now_ms,
    uint64_t ttl_ms,
    const char *reason
) {
    if (broker == NULL || !is_valid_app_id(app_id) ||
        !is_valid_perm(perm) || !is_valid_state(state) ||
        !is_valid_reason(reason)) {
        return KIRA_PERM_ERR_INVALID;
    }

    kira_perm_app_t *app = find_app_mut(broker, app_id);
    if (app == NULL) {
        return KIRA_PERM_ERR_NOT_FOUND;
    }

    kira_perm_slot_t *slot = &app->slots[perm];
    kira_perm_state_t prev = slot->state;

    slot->state = state;
    slot->updated_at_ms = now_ms;

    if (state == KIRA_PERM_STATE_GRANTED || state == KIRA_PERM_STATE_ONCE) {
        slot->token_id = next_token(broker);
        slot->expires_at_ms = compute_expiry(now_ms, ttl_ms);
    } else {
        slot->token_id = 0;
        slot->expires_at_ms = 0;
    }

    audit_append(
        broker,
        now_ms,
        app->app_id,
        perm,
        KIRA_PERM_AUDIT_STATE_CHANGED,
        prev,
        state,
        (state == KIRA_PERM_STATE_GRANTED || state == KIRA_PERM_STATE_ONCE),
        slot->token_id,
        reason != NULL ? reason : "policy updated"
    );
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_get_state
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_get_state(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    kira_perm_state_t *out_state
) {
    if (out_state != NULL) {
        *out_state = KIRA_PERM_STATE_DENIED;
    }
    if (broker == NULL || !is_valid_app_id(app_id) ||
        !is_valid_perm(perm) || out_state == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    const kira_perm_app_t *app = find_app_const(broker, app_id);
    if (app == NULL) {
        return KIRA_PERM_ERR_NOT_FOUND;
    }
    *out_state = app->slots[perm].state;
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_grant
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_grant(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
) {
    return kira_perm_set_state(
        broker, app_id, perm, KIRA_PERM_STATE_GRANTED, now_ms, 0, "granted"
    );
}

kira_perm_err_t kira_perm_grant_once(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
) {
    return kira_perm_set_state(
        broker, app_id, perm, KIRA_PERM_STATE_ONCE, now_ms, 0, "granted once"
    );
}

/*
 * Contract: kira_perm_deny
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_deny(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
) {
    return kira_perm_set_state(
        broker, app_id, perm, KIRA_PERM_STATE_DENIED, now_ms, 0, "denied"
    );
}

kira_perm_err_t kira_perm_set_prompt(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
) {
    return kira_perm_set_state(
        broker, app_id, perm, KIRA_PERM_STATE_PROMPT, now_ms, 0, "set prompt"
    );
}

/*
 * Contract: kira_perm_revoke_all
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_revoke_all(
    kira_perm_broker_t *broker,
    const char *app_id,
    uint64_t now_ms,
    const char *reason
) {
    if (broker == NULL || !is_valid_app_id(app_id) || !is_valid_reason(reason)) {
        return KIRA_PERM_ERR_INVALID;
    }
    kira_perm_app_t *app = find_app_mut(broker, app_id);
    if (app == NULL) {
        return KIRA_PERM_ERR_NOT_FOUND;
    }

    for (int p = 0; p < KIRA_PERM_COUNT; p++) {
        app->slots[p].state = KIRA_PERM_STATE_DENIED;
        app->slots[p].token_id = 0;
        app->slots[p].expires_at_ms = 0;
        app->slots[p].updated_at_ms = now_ms;
    }

    audit_append(
        broker,
        now_ms,
        app->app_id,
        KIRA_PERM_COUNT,
        KIRA_PERM_AUDIT_REVOKED_ALL,
        KIRA_PERM_STATE_GRANTED,
        KIRA_PERM_STATE_DENIED,
        false,
        0,
        reason != NULL ? reason : "revoked all permissions"
    );
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_prune_expired
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_prune_expired(
    kira_perm_broker_t *broker,
    uint64_t now_ms,
    size_t *out_expired
) {
    if (broker == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    size_t expired_count = 0;

    for (size_t i = 0; i < KIRA_PERM_MAX_APPS; i++) {
        if (!broker->apps[i].active) {
            continue;
        }
        kira_perm_app_t *app = &broker->apps[i];
        for (int p = 0; p < KIRA_PERM_COUNT; p++) {
            kira_perm_slot_t *slot = &app->slots[p];
            if (slot_is_expired(slot, now_ms)) {
                kira_perm_state_t prev = slot->state;
                uint64_t old_token = slot->token_id;
                slot->state = KIRA_PERM_STATE_DENIED;
                slot->token_id = 0;
                slot->expires_at_ms = 0;
                slot->updated_at_ms = now_ms;
                expired_count++;

                audit_append(
                    broker,
                    now_ms,
                    app->app_id,
                    (kira_perm_t)p,
                    KIRA_PERM_AUDIT_DENY_EXPIRED,
                    prev,
                    KIRA_PERM_STATE_DENIED,
                    false,
                    old_token,
                    "grant expired"
                );
            }
        }
    }

    if (out_expired != NULL) {
        *out_expired = expired_count;
    }
    return KIRA_PERM_OK;
}

/* --------------------------------------------------------------------------
 * Runtime Capability Enforcement
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_perm_check
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_check(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms,
    kira_perm_decision_t *out_decision
) {
    init_decision_deny(out_decision);
    if (broker == NULL || !is_valid_app_id(app_id) ||
        !is_valid_perm(perm) || out_decision == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }

    const kira_perm_app_t *app = find_app_const(broker, app_id);
    if (app == NULL) {
        return KIRA_PERM_OK;
    }

    const kira_perm_slot_t *slot = &app->slots[perm];
    out_decision->prev_state = slot->state;
    out_decision->token_id = slot->token_id;

    if (slot_is_expired(slot, now_ms)) {
        out_decision->allowed = false;
        out_decision->code = KIRA_PERM_DECISION_DENY;
        out_decision->next_state = KIRA_PERM_STATE_DENIED;
        return KIRA_PERM_OK;
    }

    switch (slot->state) {
        case KIRA_PERM_STATE_GRANTED:
            out_decision->allowed = true;
            out_decision->code = KIRA_PERM_DECISION_ALLOW;
            out_decision->next_state = KIRA_PERM_STATE_GRANTED;
            break;

        case KIRA_PERM_STATE_ONCE:
            out_decision->allowed = true;
            out_decision->code = KIRA_PERM_DECISION_ALLOW;
            out_decision->next_state = KIRA_PERM_STATE_PROMPT;
            break;

        case KIRA_PERM_STATE_PROMPT:
            out_decision->allowed = false;
            out_decision->code = KIRA_PERM_DECISION_PROMPT_REQUIRED;
            out_decision->next_state = KIRA_PERM_STATE_PROMPT;
            break;

        case KIRA_PERM_STATE_DENIED:
        default:
            out_decision->allowed = false;
            out_decision->code = KIRA_PERM_DECISION_DENY;
            out_decision->next_state = KIRA_PERM_STATE_DENIED;
            break;
    }

    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_request
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_request(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms,
    kira_perm_decision_t *out_decision
) {
    init_decision_deny(out_decision);
    if (broker == NULL || !is_valid_app_id(app_id) ||
        !is_valid_perm(perm) || out_decision == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }

    kira_perm_app_t *app = find_app_mut(broker, app_id);
    if (app == NULL) {
        /* Default-deny for unregistered applications. */
        broker->total_denies++;
        out_decision->allowed = false;
        out_decision->code = KIRA_PERM_DECISION_DENY;
        out_decision->prev_state = KIRA_PERM_STATE_DENIED;
        out_decision->next_state = KIRA_PERM_STATE_DENIED;
        out_decision->audit_seq = audit_append(
            broker,
            now_ms,
            app_id,
            perm,
            KIRA_PERM_AUDIT_DENY_UNREGISTERED,
            KIRA_PERM_STATE_DENIED,
            KIRA_PERM_STATE_DENIED,
            false,
            0,
            "unregistered app denied"
        );
        return KIRA_PERM_OK;
    }

    kira_perm_slot_t *slot = &app->slots[perm];
    kira_perm_state_t prev = slot->state;
    out_decision->prev_state = prev;

    if (slot_is_expired(slot, now_ms)) {
        uint64_t expired_token = slot->token_id;
        slot->state = KIRA_PERM_STATE_DENIED;
        slot->token_id = 0;
        slot->expires_at_ms = 0;
        slot->updated_at_ms = now_ms;
        broker->total_denies++;

        out_decision->allowed = false;
        out_decision->code = KIRA_PERM_DECISION_DENY;
        out_decision->next_state = KIRA_PERM_STATE_DENIED;
        out_decision->token_id = expired_token;
        out_decision->audit_seq = audit_append(
            broker,
            now_ms,
            app->app_id,
            perm,
            KIRA_PERM_AUDIT_DENY_EXPIRED,
            prev,
            KIRA_PERM_STATE_DENIED,
            false,
            expired_token,
            "capability grant expired"
        );
        return KIRA_PERM_OK;
    }

    switch (slot->state) {
        case KIRA_PERM_STATE_GRANTED:
            slot->use_count++;
            slot->last_used_ms = now_ms;
            broker->total_allows++;

            out_decision->allowed = true;
            out_decision->code = KIRA_PERM_DECISION_ALLOW;
            out_decision->next_state = KIRA_PERM_STATE_GRANTED;
            out_decision->token_id = slot->token_id;
            out_decision->audit_seq = audit_append(
                broker,
                now_ms,
                app->app_id,
                perm,
                KIRA_PERM_AUDIT_ALLOW,
                KIRA_PERM_STATE_GRANTED,
                KIRA_PERM_STATE_GRANTED,
                true,
                slot->token_id,
                "capability allowed"
            );
            return KIRA_PERM_OK;

        case KIRA_PERM_STATE_ONCE: {
            /* Consume one-time token: ONCE -> PROMPT immediately after use. */
            uint64_t consumed_token = slot->token_id;
            slot->state = KIRA_PERM_STATE_PROMPT;
            slot->token_id = 0;
            slot->expires_at_ms = 0;
            slot->updated_at_ms = now_ms;
            slot->last_used_ms = now_ms;
            slot->use_count++;

            broker->total_allows++;
            broker->total_once_consumed++;

            out_decision->allowed = true;
            out_decision->code = KIRA_PERM_DECISION_ALLOW;
            out_decision->next_state = KIRA_PERM_STATE_PROMPT;
            out_decision->token_id = consumed_token;
            out_decision->audit_seq = audit_append(
                broker,
                now_ms,
                app->app_id,
                perm,
                KIRA_PERM_AUDIT_ALLOW_ONCE_CONSUMED,
                KIRA_PERM_STATE_ONCE,
                KIRA_PERM_STATE_PROMPT,
                true,
                consumed_token,
                "one-time token consumed (ONCE -> PROMPT)"
            );
            return KIRA_PERM_OK;
        }

        case KIRA_PERM_STATE_PROMPT: {
            broker->total_prompts++;
            if (broker->prompt_cb == NULL) {
                broker->total_denies++;
                out_decision->allowed = false;
                out_decision->code = KIRA_PERM_DECISION_PROMPT_REQUIRED;
                out_decision->next_state = KIRA_PERM_STATE_PROMPT;
                out_decision->audit_seq = audit_append(
                    broker,
                    now_ms,
                    app->app_id,
                    perm,
                    KIRA_PERM_AUDIT_PROMPT_REQUIRED,
                    KIRA_PERM_STATE_PROMPT,
                    KIRA_PERM_STATE_PROMPT,
                    false,
                    0,
                    "interactive approval required"
                );
                return KIRA_PERM_OK;
            }

            kira_perm_state_t choice = broker->prompt_cb(
                app->app_id, perm, broker->prompt_user_data
            );
            if (!is_valid_state(choice)) {
                choice = KIRA_PERM_STATE_DENIED;
            }

            if (choice == KIRA_PERM_STATE_GRANTED) {
                slot->state = KIRA_PERM_STATE_GRANTED;
                slot->token_id = next_token(broker);
                slot->expires_at_ms = 0;
                slot->updated_at_ms = now_ms;
                slot->last_used_ms = now_ms;
                slot->use_count++;
                broker->total_allows++;

                out_decision->allowed = true;
                out_decision->code = KIRA_PERM_DECISION_ALLOW;
                out_decision->next_state = KIRA_PERM_STATE_GRANTED;
                out_decision->token_id = slot->token_id;
                out_decision->audit_seq = audit_append(
                    broker,
                    now_ms,
                    app->app_id,
                    perm,
                    KIRA_PERM_AUDIT_PROMPT_GRANTED,
                    KIRA_PERM_STATE_PROMPT,
                    KIRA_PERM_STATE_GRANTED,
                    true,
                    slot->token_id,
                    "prompt approved (GRANTED)"
                );
                return KIRA_PERM_OK;
            }

            if (choice == KIRA_PERM_STATE_ONCE) {
                /* User approved for this request only; issue and immediately consume. */
                uint64_t one_shot_token = next_token(broker);
                slot->state = KIRA_PERM_STATE_PROMPT;
                slot->token_id = 0;
                slot->expires_at_ms = 0;
                slot->updated_at_ms = now_ms;
                slot->last_used_ms = now_ms;
                slot->use_count++;
                broker->total_allows++;
                broker->total_once_consumed++;

                out_decision->allowed = true;
                out_decision->code = KIRA_PERM_DECISION_ALLOW;
                out_decision->next_state = KIRA_PERM_STATE_PROMPT;
                out_decision->token_id = one_shot_token;
                out_decision->audit_seq = audit_append(
                    broker,
                    now_ms,
                    app->app_id,
                    perm,
                    KIRA_PERM_AUDIT_PROMPT_ALLOW_ONCE,
                    KIRA_PERM_STATE_PROMPT,
                    KIRA_PERM_STATE_PROMPT,
                    true,
                    one_shot_token,
                    "prompt approved once (consumed -> PROMPT)"
                );
                return KIRA_PERM_OK;
            }

            if (choice == KIRA_PERM_STATE_DENIED) {
                slot->state = KIRA_PERM_STATE_DENIED;
                slot->token_id = 0;
                slot->expires_at_ms = 0;
                slot->updated_at_ms = now_ms;
                broker->total_denies++;

                out_decision->allowed = false;
                out_decision->code = KIRA_PERM_DECISION_DENY;
                out_decision->next_state = KIRA_PERM_STATE_DENIED;
                out_decision->audit_seq = audit_append(
                    broker,
                    now_ms,
                    app->app_id,
                    perm,
                    KIRA_PERM_AUDIT_PROMPT_DENIED,
                    KIRA_PERM_STATE_PROMPT,
                    KIRA_PERM_STATE_DENIED,
                    false,
                    0,
                    "prompt denied by user"
                );
                return KIRA_PERM_OK;
            }

            /* Dismissed / deferred (choice == KIRA_PERM_STATE_PROMPT). */
            broker->total_denies++;
            out_decision->allowed = false;
            out_decision->code = KIRA_PERM_DECISION_PROMPT_REQUIRED;
            out_decision->next_state = KIRA_PERM_STATE_PROMPT;
            out_decision->audit_seq = audit_append(
                broker,
                now_ms,
                app->app_id,
                perm,
                KIRA_PERM_AUDIT_PROMPT_DEFERRED,
                KIRA_PERM_STATE_PROMPT,
                KIRA_PERM_STATE_PROMPT,
                false,
                0,
                "prompt dismissed"
            );
            return KIRA_PERM_OK;
        }

        case KIRA_PERM_STATE_DENIED:
        default:
            broker->total_denies++;
            out_decision->allowed = false;
            out_decision->code = KIRA_PERM_DECISION_DENY;
            out_decision->next_state = KIRA_PERM_STATE_DENIED;
            out_decision->audit_seq = audit_append(
                broker,
                now_ms,
                app->app_id,
                perm,
                KIRA_PERM_AUDIT_DENY,
                KIRA_PERM_STATE_DENIED,
                KIRA_PERM_STATE_DENIED,
                false,
                0,
                "capability denied"
            );
            return KIRA_PERM_OK;
    }
}

/*
 * Contract: kira_perm_effective_mask
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint32_t kira_perm_effective_mask(
    const kira_perm_broker_t *broker,
    const char *app_id,
    uint64_t now_ms
) {
    if (broker == NULL || !is_valid_app_id(app_id)) {
        return 0;
    }
    const kira_perm_app_t *app = find_app_const(broker, app_id);
    if (app == NULL) {
        return 0;
    }

    uint32_t mask = 0;
    for (int p = 0; p < KIRA_PERM_COUNT; p++) {
        const kira_perm_slot_t *slot = &app->slots[p];
        if ((slot->state == KIRA_PERM_STATE_GRANTED || slot->state == KIRA_PERM_STATE_ONCE) &&
            !slot_is_expired(slot, now_ms)) {
            mask |= KIRA_PERM_BIT(p);
        }
    }
    return mask;
}

/* --------------------------------------------------------------------------
 * Bounded Audit Trail & Statistics
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_perm_audit_count
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
size_t kira_perm_audit_count(const kira_perm_broker_t *broker) {
    if (broker == NULL) {
        return 0;
    }
    return broker->audit.count;
}

uint64_t kira_perm_audit_total(const kira_perm_broker_t *broker) {
    if (broker == NULL) {
        return 0;
    }
    return broker->audit.total_events;
}

/*
 * Contract: kira_perm_audit_dropped
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint64_t kira_perm_audit_dropped(const kira_perm_broker_t *broker) {
    if (broker == NULL) {
        return 0;
    }
    return broker->audit.dropped;
}

kira_perm_err_t kira_perm_audit_get(
    const kira_perm_broker_t *broker,
    size_t index,
    kira_perm_audit_entry_t *out_entry
) {
    if (broker == NULL || out_entry == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    const kira_perm_audit_log_t *log = &broker->audit;
    if (log->count > KIRA_PERM_AUDIT_CAPACITY || log->head >= KIRA_PERM_AUDIT_CAPACITY) {
        return KIRA_PERM_ERR_INVALID;
    }
    if (index >= log->count) {
        return KIRA_PERM_ERR_NOT_FOUND;
    }

    size_t oldest = (log->head + KIRA_PERM_AUDIT_CAPACITY - log->count) % KIRA_PERM_AUDIT_CAPACITY;
    size_t pos = (oldest + index) % KIRA_PERM_AUDIT_CAPACITY;
    *out_entry = log->entries[pos];
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_audit_get_recent
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_audit_get_recent(
    const kira_perm_broker_t *broker,
    kira_perm_audit_entry_t *out_entries,
    size_t max_entries,
    size_t *out_count
) {
    if (broker == NULL || out_count == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    if (max_entries > 0 && out_entries == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }

    const kira_perm_audit_log_t *log = &broker->audit;
    if (log->count > KIRA_PERM_AUDIT_CAPACITY || log->head >= KIRA_PERM_AUDIT_CAPACITY) {
        return KIRA_PERM_ERR_INVALID;
    }
    size_t n = log->count < max_entries ? log->count : max_entries;
    for (size_t i = 0; i < n; i++) {
        size_t pos = (log->head + KIRA_PERM_AUDIT_CAPACITY - 1u - i) % KIRA_PERM_AUDIT_CAPACITY;
        out_entries[i] = log->entries[pos];
    }
    *out_count = n;
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_audit_filter_app
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_perm_err_t kira_perm_audit_filter_app(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_audit_entry_t *out_entries,
    size_t max_entries,
    size_t *out_count
) {
    if (broker == NULL || !is_valid_app_id(app_id) || out_count == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    if (max_entries > 0 && out_entries == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }

    const kira_perm_audit_log_t *log = &broker->audit;
    if (log->count > KIRA_PERM_AUDIT_CAPACITY || log->head >= KIRA_PERM_AUDIT_CAPACITY) {
        return KIRA_PERM_ERR_INVALID;
    }
    size_t oldest = (log->head + KIRA_PERM_AUDIT_CAPACITY - log->count) % KIRA_PERM_AUDIT_CAPACITY;
    size_t matched = 0;

    for (size_t i = 0; i < log->count && matched < max_entries; i++) {
        size_t pos = (oldest + i) % KIRA_PERM_AUDIT_CAPACITY;
        if (strcmp(log->entries[pos].app_id, app_id) == 0) {
            out_entries[matched++] = log->entries[pos];
        }
    }
    *out_count = matched;
    return KIRA_PERM_OK;
}

/*
 * Contract: kira_perm_audit_clear
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
kira_perm_err_t kira_perm_audit_clear(kira_perm_broker_t *broker) {
    if (broker == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    memset(&broker->audit, 0, sizeof(broker->audit));
    return KIRA_PERM_OK;
}

kira_perm_err_t kira_perm_get_stats(
    const kira_perm_broker_t *broker,
    kira_perm_stats_t *out_stats
) {
    if (broker == NULL || out_stats == NULL) {
        return KIRA_PERM_ERR_INVALID;
    }
    out_stats->registered_apps = broker->app_count;
    out_stats->total_allows = broker->total_allows;
    out_stats->total_denies = broker->total_denies;
    out_stats->total_once_consumed = broker->total_once_consumed;
    out_stats->total_prompts = broker->total_prompts;
    out_stats->audit_stored = broker->audit.count;
    out_stats->audit_total = broker->audit.total_events;
    out_stats->audit_dropped = broker->audit.dropped;
    return KIRA_PERM_OK;
}

/* --------------------------------------------------------------------------
 * String & Formatting Helpers
 * -------------------------------------------------------------------------- */

/*
 * Contract: kira_perm_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_perm_name(kira_perm_t perm) {
    switch (perm) {
        case KIRA_PERM_CAMERA:    return "CAMERA";
        case KIRA_PERM_MIC:       return "MIC";
        case KIRA_PERM_LOCATION:  return "LOCATION";
        case KIRA_PERM_FILES:     return "FILES";
        case KIRA_PERM_NETWORK:   return "NETWORK";
        case KIRA_PERM_GPU:       return "GPU";
        case KIRA_PERM_CLIPBOARD: return "CLIPBOARD";
        case KIRA_PERM_COUNT:     return "ALL";
        default:                  return "UNKNOWN";
    }
}

/*
 * Contract: kira_perm_from_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
bool kira_perm_from_name(const char *name, kira_perm_t *out_perm) {
    if (out_perm != NULL) {
        *out_perm = KIRA_PERM_COUNT;
    }
    if (out_perm == NULL || !is_valid_token_name(name)) {
        return false;
    }
    for (int p = 0; p < KIRA_PERM_COUNT; p++) {
        if (ascii_ieq(name, kira_perm_name((kira_perm_t)p))) {
            *out_perm = (kira_perm_t)p;
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_perm_state_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_perm_state_name(kira_perm_state_t state) {
    switch (state) {
        case KIRA_PERM_STATE_DENIED:  return "DENIED";
        case KIRA_PERM_STATE_GRANTED: return "GRANTED";
        case KIRA_PERM_STATE_ONCE:    return "ONCE";
        case KIRA_PERM_STATE_PROMPT:  return "PROMPT";
        default:                      return "UNKNOWN";
    }
}

bool kira_perm_state_from_name(const char *name, kira_perm_state_t *out_state) {
    if (out_state != NULL) {
        *out_state = KIRA_PERM_STATE_DENIED;
    }
    if (out_state == NULL || !is_valid_token_name(name)) {
        return false;
    }
    const kira_perm_state_t states[] = {
        KIRA_PERM_STATE_DENIED,
        KIRA_PERM_STATE_GRANTED,
        KIRA_PERM_STATE_ONCE,
        KIRA_PERM_STATE_PROMPT
    };
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        if (ascii_ieq(name, kira_perm_state_name(states[i]))) {
            *out_state = states[i];
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_perm_decision_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_perm_decision_name(kira_perm_decision_code_t code) {
    switch (code) {
        case KIRA_PERM_DECISION_DENY:            return "DENY";
        case KIRA_PERM_DECISION_ALLOW:           return "ALLOW";
        case KIRA_PERM_DECISION_PROMPT_REQUIRED: return "PROMPT_REQUIRED";
        default:                                 return "UNKNOWN";
    }
}

const char *kira_perm_audit_action_name(kira_perm_audit_action_t action) {
    switch (action) {
        case KIRA_PERM_AUDIT_APP_REGISTERED:      return "APP_REGISTERED";
        case KIRA_PERM_AUDIT_APP_UNREGISTERED:    return "APP_UNREGISTERED";
        case KIRA_PERM_AUDIT_STATE_CHANGED:       return "STATE_CHANGED";
        case KIRA_PERM_AUDIT_REVOKED_ALL:         return "REVOKED_ALL";
        case KIRA_PERM_AUDIT_ALLOW:               return "ALLOW";
        case KIRA_PERM_AUDIT_ALLOW_ONCE_CONSUMED: return "ALLOW_ONCE_CONSUMED";
        case KIRA_PERM_AUDIT_DENY:                return "DENY";
        case KIRA_PERM_AUDIT_DENY_UNREGISTERED:   return "DENY_UNREGISTERED";
        case KIRA_PERM_AUDIT_DENY_EXPIRED:        return "DENY_EXPIRED";
        case KIRA_PERM_AUDIT_PROMPT_REQUIRED:     return "PROMPT_REQUIRED";
        case KIRA_PERM_AUDIT_PROMPT_GRANTED:      return "PROMPT_GRANTED";
        case KIRA_PERM_AUDIT_PROMPT_ALLOW_ONCE:   return "PROMPT_ALLOW_ONCE";
        case KIRA_PERM_AUDIT_PROMPT_DENIED:       return "PROMPT_DENIED";
        case KIRA_PERM_AUDIT_PROMPT_DEFERRED:     return "PROMPT_DEFERRED";
        default:                                  return "UNKNOWN";
    }
}

/*
 * Contract: kira_perm_err_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_perm_err_name(kira_perm_err_t err) {
    switch (err) {
        case KIRA_PERM_OK:                return "OK";
        case KIRA_PERM_ERR_INVALID:       return "ERR_INVALID";
        case KIRA_PERM_ERR_NOT_FOUND:     return "ERR_NOT_FOUND";
        case KIRA_PERM_ERR_EXISTS:        return "ERR_EXISTS";
        case KIRA_PERM_ERR_FULL:          return "ERR_FULL";
        case KIRA_PERM_ERR_DENIED:        return "ERR_DENIED";
        case KIRA_PERM_ERR_BUF_TOO_SMALL: return "ERR_BUF_TOO_SMALL";
        default:                          return "ERR_UNKNOWN";
    }
}

/*
 * Contract: kira_perm_format_audit_entry
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
kira_perm_err_t kira_perm_format_audit_entry(
    const kira_perm_audit_entry_t *entry,
    char *buf,
    size_t buf_size
) {
    if (entry == NULL || buf == NULL || buf_size == 0) {
        return KIRA_PERM_ERR_INVALID;
    }
    if (!is_bounded_printable_field(entry->app_id, sizeof(entry->app_id)) ||
        !is_bounded_printable_field(entry->detail, sizeof(entry->detail))) {
        return KIRA_PERM_ERR_INVALID;
    }

    int n = snprintf(
        buf,
        buf_size,
        "#%llu t=%llu app=%s perm=%s action=%s %s->%s allow=%s tok=%llu (%s)",
        (unsigned long long)entry->seq,
        (unsigned long long)entry->timestamp_ms,
        entry->app_id,
        kira_perm_name(entry->perm),
        kira_perm_audit_action_name(entry->action),
        kira_perm_state_name(entry->prev_state),
        kira_perm_state_name(entry->new_state),
        entry->allowed ? "yes" : "no",
        (unsigned long long)entry->token_id,
        entry->detail
    );

    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_PERM_ERR_BUF_TOO_SMALL;
    }
    return KIRA_PERM_OK;
}
