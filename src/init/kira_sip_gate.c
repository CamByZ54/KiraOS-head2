/*
 * KiraOS v0.1.0-alpha — N166 Kira-SIPGate (Wave 41 Core & Security)
 *
 * Clean-room macOS Sequoia/Tahoe 26 SIP csr_config_t policy bitmask,
 * AMFI entitlement & 32-byte fs-verity digest allowlist, and synchronous
 * fanotify pre-content/permission AUTH gate with fail-closed timeout and
 * dual-core self-recursion deadlock guard.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_sip_gate.h"

#include <string.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/stat.h>
#endif

#define KIRA_SIP_PREFIX_COUNT 5u

/* Read-only protected prefix table (.rodata only, 0 B .bss / 0 relocations). */
static const char k_protected_prefixes[KIRA_SIP_PREFIX_COUNT][16] = {
    "/System",
    "/usr",
    "/sbin",
    "/boot",
    "/etc/kira"
};

static const size_t k_protected_prefix_lens[KIRA_SIP_PREFIX_COUNT] = {
    7u,
    4u,
    5u,
    5u,
    9u
};

static void kira_sip_volatile_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

static size_t kira_sip_strnlen(const char *s, size_t max_len) {
    size_t n = 0u;
    if (s == NULL) {
        return 0u;
    }
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static bool kira_sip_ct_digest_is_zero(const uint8_t d[KIRA_SIP_DIGEST_LEN]) {
    if (d == NULL) {
        return true;
    }
    volatile uint8_t acc = 0u;
    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        acc = (uint8_t)(acc | d[i]);
    }
    return acc == 0u;
}

static bool kira_sip_is_worker_pid(const kira_sip_gate_t *gate, int32_t pid) {
    if (gate == NULL || pid <= 0) {
        return false;
    }
    for (uint32_t i = 0u; i < KIRA_SIP_MAX_CORES; ++i) {
        if (gate->worker_pids[i] > 0 && gate->worker_pids[i] == pid) {
            return true;
        }
    }
    return false;
}

static bool kira_sip_is_protected_normalized(const char *norm_path) {
    if (norm_path == NULL || norm_path[0] != '/') {
        return true; /* Fail-closed on invalid path. */
    }
    for (size_t i = 0u; i < KIRA_SIP_PREFIX_COUNT; ++i) {
        size_t plen = k_protected_prefix_lens[i];
        if (strncmp(norm_path, k_protected_prefixes[i], plen) == 0) {
            char boundary = norm_path[plen];
            if (boundary == '\0' || boundary == '/') {
                return true;
            }
        }
    }
    return false;
}

bool kira_sip_ct_digest_eq(const uint8_t a[KIRA_SIP_DIGEST_LEN],
                           const uint8_t b[KIRA_SIP_DIGEST_LEN]) {
    if (a == NULL || b == NULL) {
        return false;
    }
    volatile uint8_t acc = 0u;
    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        acc = (uint8_t)(acc | (uint8_t)(a[i] ^ b[i]));
    }
    return acc == 0u;
}

static bool kira_sip_has_protected_symlink(const char *norm) {
#if defined(__unix__) || defined(__APPLE__)
    if (!kira_sip_is_protected_normalized(norm)) { return false; }
    char probe[KIRA_SIP_MAX_PATH_LEN];
    size_t n = kira_sip_strnlen(norm, sizeof(probe));
    if (n == 0u || n >= sizeof(probe)) { return true; }
    for (size_t i = 1u; i <= n; ++i) {
        if (i == n || norm[i] == '/') {
            struct stat st;
            memcpy(probe, norm, i);
            probe[i] = '\0';
            if (lstat(probe, &st) == 0 && S_ISLNK(st.st_mode)) { return true; }
        }
    }
#else
    (void)norm;
#endif
    return false;
}

static int kira_sip_canon_impl(const char *raw, size_t len, bool strict,
                               char *out, size_t cap) {
    if (raw == NULL || out == NULL || cap < 2u || len == 0u || len >= cap ||
        raw[0] != '/' || (strict && memchr(raw, '\0', len) != NULL)) {
        return KIRA_SIP_ERR_INVAL;
    }
    size_t seg_starts[128], depth = 0u, out_len = 0u, i = 0u;
    while (i < len) {
        while (i < len && raw[i] == '/') { i++; }
        if (i >= len) { break; }
        size_t start = i;
        while (i < len && raw[i] != '/') { i++; }
        size_t clen = i - start;
        if (clen == 1u && raw[start] == '.') { continue; }
        if (clen == 2u && raw[start] == '.' && raw[start + 1u] == '.') {
            if (strict) { return KIRA_SIP_ERR_INVAL; }
            if (depth > 0u) { out_len = seg_starts[--depth]; }
            continue;
        }
        if (depth >= 128u || out_len + 1u + clen >= cap) { return KIRA_SIP_ERR_OVERFLOW; }
        seg_starts[depth++] = out_len;
        out[out_len++] = '/';
        memcpy(out + out_len, raw + start, clen);
        out_len += clen;
    }
    if (out_len == 0u) { out[0] = '/'; out[1] = '\0'; } else { out[out_len] = '\0'; }
    return (strict && kira_sip_has_protected_symlink(out)) ? KIRA_SIP_ERR_INVAL : KIRA_SIP_OK;
}

int kira_sip_normalize_path(const char *raw_path, char *out_buf, size_t out_cap) {
    return kira_sip_canon_impl(raw_path, kira_sip_strnlen(raw_path, out_cap), false, out_buf, out_cap);
}

int kira_sip_validate_canonical_path(const char *raw_path, size_t raw_len,
                                     char *out_buf, size_t out_cap) {
    return kira_sip_canon_impl(raw_path, raw_len, true, out_buf, out_cap);
}

bool kira_sip_is_protected_path(const char *raw_path) {
    char norm[KIRA_SIP_MAX_PATH_LEN];
    size_t len = kira_sip_strnlen(raw_path, sizeof(norm));
    if (kira_sip_validate_canonical_path(raw_path, len, norm, sizeof(norm)) != KIRA_SIP_OK) {
        return true; /* Fail-closed: malformed, traversal, or symlink path is protected. */
    }
    return kira_sip_is_protected_normalized(norm);
}

int kira_sip_gate_init(kira_sip_gate_t *gate,
                       int32_t self_pid,
                       kira_csr_config_t initial_csr,
                       uint32_t timeout_ms) {
    if (gate == NULL || self_pid <= 0) {
        return KIRA_SIP_ERR_INVAL;
    }
    if ((initial_csr & ~KIRA_CSR_VALID_FLAGS) != 0u) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (timeout_ms > KIRA_SIP_MAX_TIMEOUT_MS) {
        return KIRA_SIP_ERR_INVAL;
    }

    memset(gate, 0, sizeof(*gate));
    gate->magic = KIRA_SIP_MAGIC;
    gate->csr_config = initial_csr;
    gate->csr_locked = false;
    gate->self_pid = self_pid;
    gate->timeout_ms = (timeout_ms == 0u) ? KIRA_SIP_DEFAULT_TIMEOUT_MS : timeout_ms;
    return KIRA_SIP_OK;
}

int kira_sip_register_worker_pid(kira_sip_gate_t *gate,
                                 uint32_t core_id,
                                 int32_t worker_pid) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (core_id >= KIRA_SIP_MAX_CORES || worker_pid <= 0) {
        return KIRA_SIP_ERR_INVAL;
    }
    gate->worker_pids[core_id] = worker_pid;
    return KIRA_SIP_OK;
}

int kira_sip_core_enter(kira_sip_gate_t *gate, uint32_t core_id) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || core_id >= KIRA_SIP_MAX_CORES) {
        return KIRA_SIP_ERR_INVAL;
    }
    gate->active_core_mask |= (1u << core_id);
    return KIRA_SIP_OK;
}

int kira_sip_core_leave(kira_sip_gate_t *gate, uint32_t core_id) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || core_id >= KIRA_SIP_MAX_CORES) {
        return KIRA_SIP_ERR_INVAL;
    }
    gate->active_core_mask &= ~(1u << core_id);
    return KIRA_SIP_OK;
}

int kira_sip_set_csr_config(kira_sip_gate_t *gate, kira_csr_config_t csr_config) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC) {
        return KIRA_SIP_ERR_INVAL;
    }
    if ((csr_config & ~KIRA_CSR_VALID_FLAGS) != 0u) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (gate->csr_locked) {
        return KIRA_SIP_ERR_LOCKED;
    }
    gate->csr_config = csr_config;
    return KIRA_SIP_OK;
}

int kira_sip_lock_csr(kira_sip_gate_t *gate) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC) {
        return KIRA_SIP_ERR_INVAL;
    }
    gate->csr_locked = true;
    return KIRA_SIP_OK;
}

bool kira_sip_csr_check(const kira_sip_gate_t *gate, kira_csr_config_t mask) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC) {
        return false;
    }
    if (mask == 0u || (mask & ~KIRA_CSR_VALID_FLAGS) != 0u) {
        return false;
    }
    return (gate->csr_config & mask) == mask;
}

int kira_sip_allowlist_add(kira_sip_gate_t *gate,
                           const uint8_t digest[KIRA_SIP_DIGEST_LEN],
                           kira_amfi_entitlement_t entitlements,
                           uint32_t flags,
                           const char *path_hint) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || digest == NULL) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (kira_sip_ct_digest_is_zero(digest)) {
        return KIRA_SIP_ERR_INVAL;
    }
    if ((entitlements & ~KIRA_AMFI_ENT_VALID_MASK) != 0ULL) {
        return KIRA_SIP_ERR_INVAL;
    }

    size_t free_idx = KIRA_SIP_MAX_ALLOWLIST;
    for (size_t i = 0u; i < KIRA_SIP_MAX_ALLOWLIST; ++i) {
        const kira_sip_allow_entry_t *e = &gate->allowlist[i];
        bool is_active = ((e->flags & KIRA_SIP_ALLOW_FLAG_ACTIVE) != 0u) &&
                         ((e->flags & KIRA_SIP_ALLOW_FLAG_REVOKED) == 0u);
        if (is_active) {
            if (kira_sip_ct_digest_eq(e->digest, digest)) {
                return KIRA_SIP_ERR_EXISTS;
            }
        } else if (free_idx == KIRA_SIP_MAX_ALLOWLIST) {
            free_idx = i;
        }
    }

    if (free_idx == KIRA_SIP_MAX_ALLOWLIST) {
        return KIRA_SIP_ERR_FULL;
    }

    kira_sip_allow_entry_t *slot = &gate->allowlist[free_idx];
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->digest, digest, KIRA_SIP_DIGEST_LEN);
    slot->entitlements = entitlements;
    slot->flags = (flags & ~KIRA_SIP_ALLOW_FLAG_REVOKED) | KIRA_SIP_ALLOW_FLAG_ACTIVE;

    if (path_hint != NULL) {
        size_t hlen = kira_sip_strnlen(path_hint, KIRA_SIP_PATH_HINT_LEN - 1u);
        if (hlen > 0u) {
            memcpy(slot->path_hint, path_hint, hlen);
        }
        slot->path_hint[hlen] = '\0';
    }

    gate->allow_count++;
    return KIRA_SIP_OK;
}

int kira_sip_allowlist_revoke(kira_sip_gate_t *gate,
                              const uint8_t digest[KIRA_SIP_DIGEST_LEN]) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || digest == NULL) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (kira_sip_ct_digest_is_zero(digest)) {
        return KIRA_SIP_ERR_INVAL;
    }

    size_t match_idx = KIRA_SIP_MAX_ALLOWLIST;
    for (size_t i = 0u; i < KIRA_SIP_MAX_ALLOWLIST; ++i) {
        const kira_sip_allow_entry_t *e = &gate->allowlist[i];
        bool is_active = ((e->flags & KIRA_SIP_ALLOW_FLAG_ACTIVE) != 0u) &&
                         ((e->flags & KIRA_SIP_ALLOW_FLAG_REVOKED) == 0u);
        bool eq = kira_sip_ct_digest_eq(e->digest, digest);
        if (is_active && eq && match_idx == KIRA_SIP_MAX_ALLOWLIST) {
            match_idx = i;
        }
    }

    if (match_idx == KIRA_SIP_MAX_ALLOWLIST) {
        return KIRA_SIP_ERR_NOT_FOUND;
    }

    kira_sip_allow_entry_t *slot = &gate->allowlist[match_idx];
    kira_sip_volatile_zero(slot->digest, KIRA_SIP_DIGEST_LEN);
    slot->entitlements = KIRA_AMFI_ENT_NONE;
    slot->flags = KIRA_SIP_ALLOW_FLAG_REVOKED;
    slot->path_hint[0] = '\0';
    if (gate->allow_count > 0u) {
        gate->allow_count--;
    }
    return KIRA_SIP_OK;
}

int kira_sip_verify_digest(const kira_sip_gate_t *gate,
                           const uint8_t digest[KIRA_SIP_DIGEST_LEN],
                           kira_amfi_entitlement_t required_entitlements,
                           kira_amfi_entitlement_t *out_granted) {
    if (out_granted != NULL) {
        *out_granted = KIRA_AMFI_ENT_NONE;
    }
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || digest == NULL) {
        return KIRA_SIP_ERR_INVAL;
    }
    if ((required_entitlements & ~KIRA_AMFI_ENT_VALID_MASK) != 0ULL) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (kira_sip_ct_digest_is_zero(digest)) {
        return KIRA_SIP_ERR_DENIED;
    }

    /* Full scan with constant-time compare across all slots (no early exit). */
    bool found = false;
    kira_amfi_entitlement_t granted = KIRA_AMFI_ENT_NONE;
    for (size_t i = 0u; i < KIRA_SIP_MAX_ALLOWLIST; ++i) {
        const kira_sip_allow_entry_t *e = &gate->allowlist[i];
        bool is_active = ((e->flags & KIRA_SIP_ALLOW_FLAG_ACTIVE) != 0u) &&
                         ((e->flags & KIRA_SIP_ALLOW_FLAG_REVOKED) == 0u);
        bool eq = kira_sip_ct_digest_eq(e->digest, digest);
        if (is_active && eq) {
            found = true;
            granted = e->entitlements;
        }
    }

    if (!found) {
        return KIRA_SIP_ERR_NOT_FOUND;
    }
    if (out_granted != NULL) {
        *out_granted = granted;
    }
    if ((granted & required_entitlements) != required_entitlements) {
        return KIRA_SIP_ERR_DENIED;
    }
    return KIRA_SIP_OK;
}

int kira_sip_evaluate_event(kira_sip_gate_t *gate,
                            const kira_sip_fanotify_event_t *ev,
                            uint64_t now_ms,
                            kira_sip_response_t *out_resp) {
    if (out_resp != NULL) {
        memset(out_resp, 0, sizeof(*out_resp));
        out_resp->decision = KIRA_SIP_DECISION_DENY;
        out_resp->fan_response = KIRA_FAN_DENY;
        out_resp->reason = KIRA_SIP_REASON_INVALID_INPUT;
    }
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || ev == NULL || out_resp == NULL) {
        return KIRA_SIP_ERR_INVAL;
    }

    gate->stats.total_evals++;

    /* 1. Self-PID and dual-core worker PID bypass to prevent fanotify deadlock. */
    if (ev->pid > 0 &&
        (ev->pid == gate->self_pid || kira_sip_is_worker_pid(gate, ev->pid))) {
        out_resp->decision = KIRA_SIP_DECISION_ALLOW;
        out_resp->fan_response = KIRA_FAN_ALLOW;
        out_resp->reason = KIRA_SIP_REASON_SELF_PID_BYPASS;
        gate->stats.self_bypass_count++;
        gate->stats.total_allowed++;
        return KIRA_SIP_OK;
    }

    if (ev->core_id >= KIRA_SIP_MAX_CORES) {
        gate->stats.total_denied++;
        return KIRA_SIP_ERR_INVAL;
    }

    /* 2. Dual-core same-core reentrancy deadlock guard. */
    uint32_t core_bit = (1u << ev->core_id);
    if ((gate->active_core_mask & core_bit) != 0u) {
        out_resp->decision = KIRA_SIP_DECISION_ALLOW;
        out_resp->fan_response = KIRA_FAN_ALLOW;
        out_resp->reason = KIRA_SIP_REASON_RECURSION_BYPASS;
        gate->stats.recursion_bypass_count++;
        gate->stats.total_allowed++;
        return KIRA_SIP_OK;
    }

    gate->active_core_mask |= core_bit;

    /* 3. Fail-closed timeout & backward clock-skew check. */
    if (now_ms < ev->event_ts_ms ||
        (now_ms - ev->event_ts_ms) > (uint64_t)gate->timeout_ms) {
        out_resp->decision = KIRA_SIP_DECISION_DENY;
        out_resp->fan_response = KIRA_FAN_DENY;
        out_resp->reason = KIRA_SIP_REASON_TIMEOUT_FAIL_CLOSED;
        gate->stats.timeout_deny_count++;
        gate->stats.total_denied++;
        gate->active_core_mask &= ~core_bit;
        return KIRA_SIP_OK;
    }

    /* 4. Path normalization & protected prefix classification. */
    char norm_path[KIRA_SIP_MAX_PATH_LEN];
    size_t raw_len = kira_sip_strnlen(ev->path, sizeof(ev->path));
    if (kira_sip_validate_canonical_path(ev->path, raw_len, norm_path, sizeof(norm_path)) != KIRA_SIP_OK) {
        out_resp->decision = KIRA_SIP_DECISION_DENY;
        out_resp->fan_response = KIRA_FAN_DENY;
        out_resp->reason = KIRA_SIP_REASON_INVALID_PATH;
        out_resp->is_protected_path = true;
        gate->stats.total_denied++;
        gate->active_core_mask &= ~core_bit;
        return KIRA_SIP_OK;
    }

    bool is_protected = kira_sip_is_protected_normalized(norm_path);
    out_resp->is_protected_path = is_protected;

    /* 5. Operation-specific SIP + AMFI/fs-verity policy enforcement. */
    switch (ev->op) {
        case KIRA_SIP_OP_WRITE_PERM:
            if (is_protected &&
                !kira_sip_csr_check(gate, KIRA_CSR_ALLOW_UNRESTRICTED_FS)) {
                out_resp->decision = KIRA_SIP_DECISION_DENY;
                out_resp->fan_response = KIRA_FAN_DENY;
                out_resp->reason = KIRA_SIP_REASON_SIP_PROTECTED_PATH;
                gate->stats.sip_path_deny_count++;
                gate->stats.total_denied++;
            } else {
                out_resp->decision = KIRA_SIP_DECISION_ALLOW;
                out_resp->fan_response = KIRA_FAN_ALLOW;
                out_resp->reason = is_protected
                    ? KIRA_SIP_REASON_CSR_OVERRIDE_ALLOW
                    : KIRA_SIP_REASON_ALLOWED;
                if (is_protected) {
                    gate->stats.csr_override_allow_count++;
                }
                gate->stats.total_allowed++;
            }
            break;

        case KIRA_SIP_OP_EXEC_PERM:
        case KIRA_SIP_OP_PRE_CONTENT: {
            kira_amfi_entitlement_t req = ev->required_entitlements;
            if (ev->op == KIRA_SIP_OP_EXEC_PERM) {
                req |= KIRA_AMFI_ENT_EXEC_SIGNED;
            }
            kira_amfi_entitlement_t granted = KIRA_AMFI_ENT_NONE;
            int vrc = KIRA_SIP_ERR_NOT_FOUND;
            if (ev->has_verity_digest) {
                vrc = kira_sip_verify_digest(gate, ev->verity_digest, req, &granted);
            }
            if (vrc == KIRA_SIP_OK) {
                out_resp->decision = KIRA_SIP_DECISION_ALLOW;
                out_resp->fan_response = KIRA_FAN_ALLOW;
                out_resp->reason = KIRA_SIP_REASON_VERITY_ALLOWLIST_MATCH;
                out_resp->granted_entitlements = granted;
                gate->stats.verity_allow_count++;
                gate->stats.total_allowed++;
            } else if (kira_sip_csr_check(gate, KIRA_CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE)) {
                out_resp->decision = KIRA_SIP_DECISION_ALLOW;
                out_resp->fan_response = KIRA_FAN_ALLOW;
                out_resp->reason = KIRA_SIP_REASON_CSR_OVERRIDE_ALLOW;
                out_resp->granted_entitlements = granted;
                gate->stats.csr_override_allow_count++;
                gate->stats.total_allowed++;
            } else {
                out_resp->decision = KIRA_SIP_DECISION_DENY;
                out_resp->fan_response = KIRA_FAN_DENY;
                out_resp->reason = (vrc == KIRA_SIP_ERR_DENIED && ev->has_verity_digest)
                    ? KIRA_SIP_REASON_AMFI_ENTITLEMENT_DENY
                    : KIRA_SIP_REASON_AMFI_DIGEST_DENY;
                out_resp->granted_entitlements = granted;
                gate->stats.amfi_deny_count++;
                gate->stats.total_denied++;
            }
            break;
        }

        case KIRA_SIP_OP_READ_PERM:
            if (ev->required_entitlements != KIRA_AMFI_ENT_NONE) {
                kira_amfi_entitlement_t granted = KIRA_AMFI_ENT_NONE;
                int vrc = ev->has_verity_digest
                    ? kira_sip_verify_digest(gate, ev->verity_digest,
                                             ev->required_entitlements, &granted)
                    : KIRA_SIP_ERR_NOT_FOUND;
                if (vrc == KIRA_SIP_OK) {
                    out_resp->decision = KIRA_SIP_DECISION_ALLOW;
                    out_resp->fan_response = KIRA_FAN_ALLOW;
                    out_resp->reason = KIRA_SIP_REASON_VERITY_ALLOWLIST_MATCH;
                    out_resp->granted_entitlements = granted;
                    gate->stats.verity_allow_count++;
                    gate->stats.total_allowed++;
                } else {
                    out_resp->decision = KIRA_SIP_DECISION_DENY;
                    out_resp->fan_response = KIRA_FAN_DENY;
                    out_resp->reason = KIRA_SIP_REASON_AMFI_ENTITLEMENT_DENY;
                    gate->stats.amfi_deny_count++;
                    gate->stats.total_denied++;
                }
            } else {
                out_resp->decision = KIRA_SIP_DECISION_ALLOW;
                out_resp->fan_response = KIRA_FAN_ALLOW;
                out_resp->reason = KIRA_SIP_REASON_ALLOWED;
                gate->stats.total_allowed++;
            }
            break;

        default:
            out_resp->decision = KIRA_SIP_DECISION_DENY;
            out_resp->fan_response = KIRA_FAN_DENY;
            out_resp->reason = KIRA_SIP_REASON_INVALID_INPUT;
            gate->stats.total_denied++;
            break;
    }

    gate->active_core_mask &= ~core_bit;
    return KIRA_SIP_OK;
}

int kira_sip_enqueue_pending(kira_sip_gate_t *gate,
                             const kira_sip_fanotify_event_t *ev) {
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC || ev == NULL) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (gate->pending_count >= KIRA_SIP_MAX_PENDING) {
        gate->stats.overflow_deny_count++;
        gate->stats.total_denied++;
        return KIRA_SIP_ERR_OVERFLOW;
    }
    uint32_t tail = (gate->pending_head + gate->pending_count) % KIRA_SIP_MAX_PENDING;
    gate->pending[tail] = *ev;
    gate->pending_count++;
    return KIRA_SIP_OK;
}

int kira_sip_drain_pending(kira_sip_gate_t *gate,
                           uint64_t now_ms,
                           kira_sip_response_t *out_resps,
                           size_t max_resps,
                           size_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0u;
    }
    if (gate == NULL || gate->magic != KIRA_SIP_MAGIC ||
        gate->pending_head >= KIRA_SIP_MAX_PENDING ||
        gate->pending_count > KIRA_SIP_MAX_PENDING ||
        (max_resps > 0u && out_resps == NULL)) {
        return KIRA_SIP_ERR_INVAL;
    }

    size_t processed = 0u;
    while (gate->pending_count > 0u && processed < max_resps) {
        uint32_t head = gate->pending_head;
        kira_sip_fanotify_event_t ev = gate->pending[head];
        kira_sip_volatile_zero(&gate->pending[head], sizeof(gate->pending[head]));
        gate->pending_head = (head + 1u) % KIRA_SIP_MAX_PENDING;
        gate->pending_count--;

        (void)kira_sip_evaluate_event(gate, &ev, now_ms, &out_resps[processed]);
        kira_sip_volatile_zero(&ev, sizeof(ev));
        processed++;
    }

    if (out_count != NULL) {
        *out_count = processed;
    }
    return KIRA_SIP_OK;
}

int kira_sip_gate_selftest(void) {
    kira_sip_gate_t gate;
    if (kira_sip_gate_init(&gate, 42, KIRA_CSR_ENFORCING_DEFAULT, 100u) != KIRA_SIP_OK) {
        return -1;
    }
    if (kira_sip_register_worker_pid(&gate, 1u, 43) != KIRA_SIP_OK) {
        return -2;
    }

    /* 1. Protected path enforcement + traversal normalization. */
    if (!kira_sip_is_protected_path("/System/Library/CoreServices") ||
        !kira_sip_is_protected_path("/usr/bin/sh") ||
        !kira_sip_is_protected_path("/boot/vmlinuz") ||
        !kira_sip_is_protected_path("/etc/kira/policy.conf") ||
        !kira_sip_is_protected_path("/tmp/../etc/kira/policy.conf") ||
        kira_sip_is_protected_path("/etc/kira_other") ||
        kira_sip_is_protected_path("/tmp/scratch")) {
        return -3;
    }

    /* 2. Protected write denied under enforcing CSR. */
    kira_sip_fanotify_event_t ev;
    kira_sip_response_t resp;
    memset(&ev, 0, sizeof(ev));
    ev.pid = 500;
    ev.core_id = 0u;
    ev.op = KIRA_SIP_OP_WRITE_PERM;
    ev.event_ts_ms = 1000ULL;
    memcpy(ev.path, "/etc/kira/sip.conf", 19u);

    if (kira_sip_evaluate_event(&gate, &ev, 1050ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_DENY ||
        resp.fan_response != KIRA_FAN_DENY ||
        resp.reason != KIRA_SIP_REASON_SIP_PROTECTED_PATH) {
        return -4;
    }

    /* 3. Self-PID and worker-PID bypass prevents fanotify deadlock. */
    ev.pid = 42;
    if (kira_sip_evaluate_event(&gate, &ev, 9999ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_ALLOW ||
        resp.reason != KIRA_SIP_REASON_SELF_PID_BYPASS) {
        return -5;
    }
    ev.pid = 43;
    if (kira_sip_evaluate_event(&gate, &ev, 9999ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_ALLOW ||
        resp.reason != KIRA_SIP_REASON_SELF_PID_BYPASS) {
        return -6;
    }

    /* 4. Fail-closed timeout and backward clock skew. */
    ev.pid = 500;
    if (kira_sip_evaluate_event(&gate, &ev, 1101ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_DENY ||
        resp.reason != KIRA_SIP_REASON_TIMEOUT_FAIL_CLOSED) {
        return -7;
    }
    if (kira_sip_evaluate_event(&gate, &ev, 999ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_DENY ||
        resp.reason != KIRA_SIP_REASON_TIMEOUT_FAIL_CLOSED) {
        return -8;
    }

    /* 5. Constant-time fs-verity digest & AMFI entitlement allowlist. */
    uint8_t digest[KIRA_SIP_DIGEST_LEN];
    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        digest[i] = (uint8_t)(0xA0u + (uint8_t)i);
    }
    if (kira_sip_allowlist_add(&gate, digest,
                               KIRA_AMFI_ENT_EXEC_SIGNED | KIRA_AMFI_ENT_PLATFORM_BINARY,
                               KIRA_SIP_ALLOW_FLAG_PLATFORM,
                               "/usr/bin/kira-init") != KIRA_SIP_OK) {
        return -9;
    }

    memset(&ev, 0, sizeof(ev));
    ev.pid = 600;
    ev.core_id = 1u;
    ev.op = KIRA_SIP_OP_EXEC_PERM;
    ev.event_ts_ms = 2000ULL;
    ev.required_entitlements = KIRA_AMFI_ENT_PLATFORM_BINARY;
    ev.has_verity_digest = true;
    memcpy(ev.verity_digest, digest, KIRA_SIP_DIGEST_LEN);
    memcpy(ev.path, "/usr/bin/kira-init", 19u);

    if (kira_sip_evaluate_event(&gate, &ev, 2020ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_ALLOW ||
        resp.reason != KIRA_SIP_REASON_VERITY_ALLOWLIST_MATCH) {
        return -10;
    }

    /* Flip last byte of digest -> must fail closed. */
    ev.verity_digest[KIRA_SIP_DIGEST_LEN - 1u] ^= 0x01u;
    if (kira_sip_evaluate_event(&gate, &ev, 2020ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_DENY ||
        resp.reason != KIRA_SIP_REASON_AMFI_DIGEST_DENY) {
        return -11;
    }

    /* 6. CSR override + one-way lock latch. */
    if (kira_sip_set_csr_config(&gate, KIRA_CSR_ALLOW_UNRESTRICTED_FS) != KIRA_SIP_OK ||
        kira_sip_lock_csr(&gate) != KIRA_SIP_OK ||
        kira_sip_set_csr_config(&gate, KIRA_CSR_ENFORCING_DEFAULT) != KIRA_SIP_ERR_LOCKED) {
        return -12;
    }

    return 0;
}

int kira_seclave_sip_w48_selftest(void) {
    kira_sip_gate_t gate;
    uint8_t tag[KIRA_SIP_DIGEST_LEN], bad[KIRA_SIP_DIGEST_LEN];
    char norm[KIRA_SIP_MAX_PATH_LEN];
    kira_sip_fanotify_event_t ev;
    kira_sip_response_t resp;
    int rc = 0;

    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        tag[i] = (uint8_t)(0x5Au ^ (uint8_t)i);
        bad[i] = tag[i];
    }
    bad[KIRA_SIP_DIGEST_LEN - 1u] ^= 0x01u;
    if (!kira_sip_ct_digest_eq(tag, tag) || kira_sip_ct_digest_eq(tag, bad)) { rc = -1; goto out; }
    if (kira_sip_gate_init(&gate, 77, KIRA_CSR_ENFORCING_DEFAULT, 100u) != KIRA_SIP_OK ||
        kira_sip_allowlist_add(&gate, tag, KIRA_AMFI_ENT_EXEC_SIGNED, 0u, "/usr/bin/t") != KIRA_SIP_OK ||
        kira_sip_verify_digest(&gate, bad, KIRA_AMFI_ENT_EXEC_SIGNED, NULL) != KIRA_SIP_ERR_NOT_FOUND ||
        kira_sip_allowlist_revoke(&gate, tag) != KIRA_SIP_OK) { rc = -2; goto out; }

    kira_sip_volatile_zero(tag, sizeof(tag));
    const volatile uint8_t *vt = (const volatile uint8_t *)tag;
    const volatile uint8_t *vd = (const volatile uint8_t *)gate.allowlist[0].digest;
    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        if (vt[i] != 0u || vd[i] != 0u) { rc = -3; goto out; }
    }

    const char emb_nul[] = "/tmp/ok\0/etc/kira";
    if (kira_sip_validate_canonical_path("/System/../etc/kira/vault", 25u, norm, sizeof(norm)) != KIRA_SIP_ERR_INVAL ||
        kira_sip_validate_canonical_path("/usr//bin/..", 12u, norm, sizeof(norm)) != KIRA_SIP_ERR_INVAL ||
        kira_sip_validate_canonical_path(emb_nul, sizeof(emb_nul) - 1u, norm, sizeof(norm)) != KIRA_SIP_ERR_INVAL ||
        !kira_sip_is_protected_path("/System/") || !kira_sip_is_protected_path("/sbin/init")) { rc = -4; goto out; }

    memset(&ev, 0, sizeof(ev));
    ev.pid = 900; ev.op = KIRA_SIP_OP_WRITE_PERM; ev.event_ts_ms = 500ULL;
    memcpy(ev.path, "/System/../etc/kira/vault", 26u);
    if (kira_sip_evaluate_event(&gate, &ev, 510ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_DENY || resp.reason != KIRA_SIP_REASON_INVALID_PATH) { rc = -5; goto out; }
    memcpy(ev.path, "/usr//bin/..", 13u);
    if (kira_sip_evaluate_event(&gate, &ev, 510ULL, &resp) != KIRA_SIP_OK ||
        resp.decision != KIRA_SIP_DECISION_DENY || resp.reason != KIRA_SIP_REASON_INVALID_PATH) { rc = -6; goto out; }

out:
    kira_sip_volatile_zero(tag, sizeof(tag));
    kira_sip_volatile_zero(bad, sizeof(bad));
    kira_sip_volatile_zero(&ev, sizeof(ev));
    kira_sip_volatile_zero(&gate, sizeof(gate));
    return rc;
}

/* =========================================================================
 * CodeDirectory Enforcement, Canonical DER Entitlements, Page Hash & JIT W^X
 * ========================================================================= */

static const uint32_t k_codedir_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t kira_sha256_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void kira_codedir_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0u; i < 16u; ++i) {
        size_t j = i * 4u;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1u] << 16) |
               ((uint32_t)block[j + 2u] << 8) |
               ((uint32_t)block[j + 3u]);
    }
    for (size_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = kira_sha256_rotr(w[i - 15u], 7u) ^
                      kira_sha256_rotr(w[i - 15u], 18u) ^
                      (w[i - 15u] >> 3);
        uint32_t s1 = kira_sha256_rotr(w[i - 2u], 17u) ^
                      kira_sha256_rotr(w[i - 2u], 19u) ^
                      (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (size_t i = 0u; i < 64u; ++i) {
        uint32_t s1 = kira_sha256_rotr(e, 6u) ^
                      kira_sha256_rotr(e, 11u) ^
                      kira_sha256_rotr(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + k_codedir_sha256_k[i] + w[i];
        uint32_t s0 = kira_sha256_rotr(a, 2u) ^
                      kira_sha256_rotr(a, 13u) ^
                      kira_sha256_rotr(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    kira_sip_volatile_zero(w, sizeof(w));
}

static void kira_codedir_sha256(const uint8_t *data,
                                size_t len,
                                uint8_t out[KIRA_SIP_DIGEST_LEN]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t block[64];
    size_t offset = 0u;

    while (len - offset >= 64u) {
        kira_codedir_sha256_compress(state, data + offset);
        offset += 64u;
    }

    size_t rem = len - offset;
    memset(block, 0, sizeof(block));
    if (rem > 0u) {
        memcpy(block, data + offset, rem);
    }
    block[rem] = 0x80u;

    if (rem >= 56u) {
        kira_codedir_sha256_compress(state, block);
        memset(block, 0, sizeof(block));
    }

    uint64_t bit_len = (uint64_t)len * 8ULL;
    block[56] = (uint8_t)(bit_len >> 56);
    block[57] = (uint8_t)(bit_len >> 48);
    block[58] = (uint8_t)(bit_len >> 40);
    block[59] = (uint8_t)(bit_len >> 32);
    block[60] = (uint8_t)(bit_len >> 24);
    block[61] = (uint8_t)(bit_len >> 16);
    block[62] = (uint8_t)(bit_len >> 8);
    block[63] = (uint8_t)(bit_len);
    kira_codedir_sha256_compress(state, block);

    for (size_t i = 0u; i < 8u; ++i) {
        out[i * 4u]      = (uint8_t)(state[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(state[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(state[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)(state[i]);
    }

    kira_sip_volatile_zero(block, sizeof(block));
    kira_sip_volatile_zero(state, sizeof(state));
}

uint32_t kira_codedir_hash_key(const uint8_t *key, size_t key_len) {
    uint32_t h = 0x811C9DC5u; /* FNV-1a 32-bit offset basis. */
    if (key == NULL) {
        return 0u;
    }
    for (size_t i = 0u; i < key_len; ++i) {
        h ^= (uint32_t)key[i];
        h *= 0x01000193u;
    }
    return h;
}

static bool kira_codedir_valid_utf8_key(const uint8_t *s, size_t len) {
    if (s == NULL || len == 0u) {
        return false;
    }
    size_t i = 0u;
    while (i < len) {
        uint8_t b0 = s[i];
        if (b0 == 0x00u) {
            return false; /* Reject embedded NUL bytes. */
        }
        if (b0 < 0x80u) {
            i += 1u;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (i + 1u >= len) { return false; }
            uint8_t b1 = s[i + 1u];
            if ((b1 & 0xC0u) != 0x80u || b0 < 0xC2u) { return false; }
            i += 2u;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2u >= len) { return false; }
            uint8_t b1 = s[i + 1u], b2 = s[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) { return false; }
            if (b0 == 0xE0u && b1 < 0xA0u) { return false; }
            if (b0 == 0xEDu && b1 >= 0xA0u) { return false; }
            i += 3u;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3u >= len) { return false; }
            uint8_t b1 = s[i + 1u], b2 = s[i + 2u], b3 = s[i + 3u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return false;
            }
            if (b0 == 0xF0u && b1 < 0x90u) { return false; }
            if (b0 > 0xF4u || (b0 == 0xF4u && b1 >= 0x90u)) { return false; }
            i += 4u;
        } else {
            return false;
        }
    }
    return true;
}

static bool kira_codedir_der_read_tlv(const uint8_t *buf,
                                      size_t buf_len,
                                      size_t *pos,
                                      uint8_t expected_tag,
                                      const uint8_t **out_val,
                                      size_t *out_len) {
    if (buf == NULL || pos == NULL || out_val == NULL || out_len == NULL) {
        return false;
    }
    if (*pos >= buf_len || buf[*pos] != expected_tag) {
        return false;
    }
    (*pos)++;

    if (*pos >= buf_len) {
        return false;
    }
    uint8_t lb = buf[(*pos)++];
    size_t len = 0u;

    if (lb == 0x80u) {
        /* Reject BER indefinite length encoding. */
        return false;
    } else if ((lb & 0x80u) == 0u) {
        len = (size_t)lb;
    } else {
        uint8_t nbytes = (uint8_t)(lb & 0x7Fu);
        if (nbytes == 0u || nbytes > 4u || nbytes > (buf_len - *pos)) {
            return false;
        }
        /* Reject non-minimal length with leading zero octet. */
        if (buf[*pos] == 0x00u) {
            return false;
        }
        for (uint8_t i = 0u; i < nbytes; ++i) {
            len = (len << 8) | (size_t)buf[(*pos)++];
        }
        /* Reject long-form length for values representable in short form. */
        if (len < 128u) {
            return false;
        }
    }

    if (len > (buf_len - *pos)) {
        return false;
    }
    *out_val = buf + *pos;
    *out_len = len;
    *pos += len;
    return true;
}

int kira_codedir_init(kira_codedir_ctx_t *ctx,
                      const uint8_t cdhash[KIRA_SIP_DIGEST_LEN],
                      uint32_t cs_flags) {
    if (ctx == NULL || cdhash == NULL) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (kira_sip_ct_digest_is_zero(cdhash)) {
        return KIRA_SIP_ERR_INVAL;
    }
    if ((cs_flags & ~KIRA_CS_VALID_FLAGS) != 0u) {
        return KIRA_SIP_ERR_INVAL;
    }
    if ((cs_flags & (KIRA_CS_HARD | KIRA_CS_KILL)) != (KIRA_CS_HARD | KIRA_CS_KILL)) {
        return KIRA_SIP_ERR_DENIED;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->magic = KIRA_CODEDIR_MAGIC;
    ctx->cs_flags = cs_flags;
    ctx->page_size = KIRA_CODEDIR_PAGE_SIZE;
    ctx->entitlement_count = 0u;
    ctx->der_parsed = false;
    memcpy(ctx->cdhash, cdhash, KIRA_SIP_DIGEST_LEN);
    return KIRA_SIP_OK;
}

int kira_codedir_parse_der_entitlements(kira_codedir_ctx_t *ctx,
                                        const uint8_t *der,
                                        size_t der_len) {
    if (ctx == NULL || ctx->magic != KIRA_CODEDIR_MAGIC ||
        der == NULL || der_len < 2u) {
        return KIRA_SIP_ERR_INVAL;
    }

    size_t outer_pos = 0u;
    const uint8_t *seq_val = NULL;
    size_t seq_len = 0u;
    if (!kira_codedir_der_read_tlv(der, der_len, &outer_pos, 0x30u, &seq_val, &seq_len)) {
        return KIRA_SIP_ERR_INVAL;
    }
    /* Reject trailing bytes after the outer DER SEQUENCE. */
    if (outer_pos != der_len) {
        return KIRA_SIP_ERR_INVAL;
    }

    kira_codedir_ent_entry_t parsed[KIRA_CODEDIR_MAX_ENTITLEMENTS];
    memset(parsed, 0, sizeof(parsed));
    uint32_t count = 0u;

    size_t inner_pos = 0u;
    while (inner_pos < seq_len) {
        const uint8_t *pair_val = NULL;
        size_t pair_len = 0u;
        if (!kira_codedir_der_read_tlv(seq_val, seq_len, &inner_pos, 0x30u,
                                       &pair_val, &pair_len)) {
            return KIRA_SIP_ERR_INVAL;
        }

        size_t pair_pos = 0u;
        const uint8_t *key_val = NULL;
        size_t key_len = 0u;
        if (!kira_codedir_der_read_tlv(pair_val, pair_len, &pair_pos, 0x0Cu,
                                       &key_val, &key_len)) {
            return KIRA_SIP_ERR_INVAL;
        }
        if (!kira_codedir_valid_utf8_key(key_val, key_len)) {
            return KIRA_SIP_ERR_INVAL;
        }

        const uint8_t *bool_val = NULL;
        size_t bool_len = 0u;
        if (!kira_codedir_der_read_tlv(pair_val, pair_len, &pair_pos, 0x01u,
                                       &bool_val, &bool_len)) {
            return KIRA_SIP_ERR_INVAL;
        }
        /* Reject trailing bytes inside pair SEQUENCE or non-canonical BOOLEAN. */
        if (pair_pos != pair_len || bool_len != 1u ||
            (bool_val[0] != 0x00u && bool_val[0] != 0xFFu)) {
            return KIRA_SIP_ERR_INVAL;
        }

        if (count >= KIRA_CODEDIR_MAX_ENTITLEMENTS) {
            return KIRA_SIP_ERR_OVERFLOW;
        }

        uint32_t kh = kira_codedir_hash_key(key_val, key_len);
        for (uint32_t i = 0u; i < count; ++i) {
            if (parsed[i].key_hash == kh) {
                return KIRA_SIP_ERR_EXISTS;
            }
        }

        parsed[count].key_hash = kh;
        parsed[count].bool_val = (bool_val[0] == 0xFFu) ? 1u : 0u;
        count++;
    }

    memset(ctx->entitlements, 0, sizeof(ctx->entitlements));
    if (count > 0u) {
        memcpy(ctx->entitlements, parsed, (size_t)count * sizeof(kira_codedir_ent_entry_t));
    }
    ctx->entitlement_count = count;
    ctx->der_parsed = true;
    return KIRA_SIP_OK;
}

int kira_codedir_verify_xml_der_parity(const kira_codedir_ctx_t *ctx,
                                       const uint32_t *xml_key_hashes,
                                       const uint8_t *xml_bool_vals,
                                       size_t xml_count) {
    if (ctx == NULL || ctx->magic != KIRA_CODEDIR_MAGIC ||
        ctx->entitlement_count > KIRA_CODEDIR_MAX_ENTITLEMENTS) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (!ctx->der_parsed) {
        return KIRA_SIP_ERR_DENIED;
    }
    if (xml_count > 0u && (xml_key_hashes == NULL || xml_bool_vals == NULL)) {
        return KIRA_SIP_ERR_INVAL;
    }
    if (xml_count != (size_t)ctx->entitlement_count) {
        return KIRA_SIP_ERR_DENIED;
    }

    for (size_t i = 0u; i < xml_count; ++i) {
        if (xml_bool_vals[i] > 1u) {
            return KIRA_SIP_ERR_INVAL;
        }
        for (size_t j = i + 1u; j < xml_count; ++j) {
            if (xml_key_hashes[i] == xml_key_hashes[j]) {
                return KIRA_SIP_ERR_DENIED;
            }
        }
    }

    uint32_t matched_mask = 0u;
    for (uint32_t i = 0u; i < ctx->entitlement_count; ++i) {
        bool found = false;
        for (size_t j = 0u; j < xml_count; ++j) {
            uint32_t bit = (1u << j);
            if ((matched_mask & bit) == 0u &&
                xml_key_hashes[j] == ctx->entitlements[i].key_hash) {
                if (xml_bool_vals[j] != ctx->entitlements[i].bool_val) {
                    return KIRA_SIP_ERR_DENIED;
                }
                matched_mask |= bit;
                found = true;
                break;
            }
        }
        if (!found) {
            return KIRA_SIP_ERR_DENIED;
        }
    }

    return KIRA_SIP_OK;
}

int kira_codedir_verify_page_fd(const kira_codedir_ctx_t *ctx,
                                int fd,
                                bool verity_measured,
                                const uint8_t *page_data,
                                size_t page_len,
                                const uint8_t expected_page_sha256[KIRA_SIP_DIGEST_LEN],
                                uint32_t *out_action) {
    if (out_action != NULL) {
        *out_action = 0u;
    }
    if (ctx == NULL || ctx->magic != KIRA_CODEDIR_MAGIC ||
        page_data == NULL || expected_page_sha256 == NULL || out_action == NULL) {
        if (out_action != NULL) {
            *out_action = KIRA_CS_KILL;
        }
        return KIRA_SIP_ERR_INVAL;
    }
    if ((ctx->cs_flags & (KIRA_CS_HARD | KIRA_CS_KILL)) != (KIRA_CS_HARD | KIRA_CS_KILL)) {
        *out_action = KIRA_CS_KILL;
        return KIRA_SIP_ERR_DENIED;
    }
    if (fd < 0 || !verity_measured) {
        *out_action = KIRA_CS_KILL;
        return KIRA_SIP_ERR_DENIED;
    }
    if (page_len == 0u || page_len > (size_t)ctx->page_size) {
        *out_action = KIRA_CS_KILL;
        return KIRA_SIP_ERR_INVAL;
    }

    uint8_t actual_sha256[KIRA_SIP_DIGEST_LEN];
    kira_codedir_sha256(page_data, page_len, actual_sha256);
    bool eq = kira_sip_ct_digest_eq(actual_sha256, expected_page_sha256);
    kira_sip_volatile_zero(actual_sha256, sizeof(actual_sha256));

    if (!eq) {
        *out_action = KIRA_CS_KILL;
        return KIRA_SIP_ERR_DENIED;
    }

    *out_action = 0u;
    return KIRA_SIP_OK;
}

int kira_codedir_jit_wx_gate(kira_amfi_entitlement_t ent,
                             uint32_t prot_flags,
                             bool dual_memfd_alias,
                             bool callback_allowlist_frozen,
                             bool is_third_party) {
    if ((ent & ~KIRA_AMFI_ENT_VALID_MASK) != 0ULL ||
        (prot_flags & ~KIRA_PROT_VALID_MASK) != 0u) {
        return KIRA_SIP_ERR_INVAL;
    }

    /* Deny simultaneous Write + Execute globally (W^X invariant). */
    if ((prot_flags & (KIRA_PROT_WRITE | KIRA_PROT_EXEC)) ==
        (KIRA_PROT_WRITE | KIRA_PROT_EXEC)) {
        return KIRA_SIP_ERR_DENIED;
    }

    /* Third-party bundles may never hold unsigned executable memory entitlement. */
    if (is_third_party && ((ent & KIRA_AMFI_ENT_ALLOW_UNSIGNED_MEM) != 0ULL)) {
        return KIRA_SIP_ERR_DENIED;
    }

    /* Executable JIT mappings require entitlement, dual memfd alias, and frozen allowlist. */
    if ((prot_flags & KIRA_PROT_EXEC) != 0u) {
        if ((ent & KIRA_AMFI_ENT_ALLOW_JIT) == 0ULL ||
            !dual_memfd_alias ||
            !callback_allowlist_frozen) {
            return KIRA_SIP_ERR_DENIED;
        }
    }

    return KIRA_SIP_OK;
}
