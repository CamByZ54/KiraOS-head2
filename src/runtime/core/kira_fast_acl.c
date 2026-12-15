#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fast_acl.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>

/* --------------------------------------------------------------------------
 * Internal pure C11 helpers (0 B data, 0 B BSS, zero heap)
 * -------------------------------------------------------------------------- */

/*
 * Truss contract:
 *   requires:   prefix != NULL, target != NULL.
 *   ensures:    returns true iff target is equal to prefix or a strict path descendant.
 *   terminates: always (O(prefix_len)).
 *   effects:    none (pure).
 */
static bool kira_acl_is_ancestor(const char *prefix, size_t prefix_len,
                                 const char *target, size_t target_len) {
    if (prefix_len == 1U && prefix[0] == '/') {
        return target_len >= 1U && target[0] == '/';
    }
    if (target_len < prefix_len || memcmp(target, prefix, prefix_len) != 0) {
        return false;
    }
    return (target_len == prefix_len) || (target[prefix_len] == '/');
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    converts ASCII 'A'..'Z' to 'a'..'z'; leaves all other bytes unchanged.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline unsigned char kira_acl_ascii_tolower(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
               ? (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'))
               : c;
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    returns true iff c is ASCII alphanumeric.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline bool kira_acl_ascii_isalnum(unsigned char c) {
    return (c >= (unsigned char)'0' && c <= (unsigned char)'9') ||
           (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
           (c >= (unsigned char)'a' && c <= (unsigned char)'z');
}

/*
 * Truss contract:
 *   requires:   (nlen == 0) || (haystack != NULL && needle != NULL).
 *   ensures:    returns true iff needle[0..nlen) occurs case-insensitively in haystack[0..hlen).
 *   terminates: always (bounded by (hlen - nlen + 1) * nlen).
 *   effects:    none (pure).
 */
static bool kira_acl_contains_ci_n(const char *haystack, size_t hlen,
                                   const char *needle, size_t nlen) {
    if (nlen == 0U) {
        return true;
    }
    if (nlen > hlen) {
        return false;
    }
    const size_t limit = hlen - nlen;
    for (size_t pos = 0U; pos <= limit; ++pos) {
        size_t i = 0U;
        while (i < nlen &&
               kira_acl_ascii_tolower((unsigned char)haystack[pos + i]) ==
                   kira_acl_ascii_tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

/*
 * Truss contract:
 *   requires:   dom == NULL or readable for len bytes.
 *   ensures:    returns true iff dom is a valid non-empty reverse-DNS domain < KIRA_ACL_MAX_DOMAIN_LEN
 *               with no leading/trailing/consecutive dots.
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static bool kira_acl_domain_valid(const char *dom, size_t len) {
    if (dom == NULL || len == 0U || len >= KIRA_ACL_MAX_DOMAIN_LEN ||
        dom[0] == '.' || dom[len - 1U] == '.') {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)dom[i];
        if (!kira_acl_ascii_isalnum(c) && c != '.' && c != '-' && c != '_') {
            return false;
        }
        if (c == '.' && i + 1U < len && dom[i + 1U] == '.') {
            return false;
        }
    }
    return true;
}

typedef struct {
    char    str[36];
    uint8_t len;
} kira_acl_lit_t;

/*
 * Hardcoded Landlock ABI 6 pathname AF_UNIX residual denylist.
 * Pre-sized .rodata entries avoid repeated runtime strlen() calls (0 B .bss).
 */
static const kira_acl_lit_t KIRA_ACL_RESIDUAL_EXACT[] = {
    { "/var/run/docker.sock",               20U },
    { "/run/docker.sock",                   16U },
    { "/var/run/containerd/containerd.sock",35U },
    { "/run/containerd/containerd.sock",    31U },
    { "/var/run/podman/podman.sock",        27U },
    { "/run/podman/podman.sock",            23U },
    { "/run/systemd/private",               20U },
    { "/var/run/systemd/private",           24U },
    { "/run/dbus/system_bus_socket",        27U },
    { "/var/run/dbus/system_bus_socket",    31U },
    { "/run/libvirt/libvirt-sock",          25U },
    { "/var/run/libvirt/libvirt-sock",      29U }
};

static const kira_acl_lit_t KIRA_ACL_RESIDUAL_SUBSTR[] = {
    { "ssh-agent",     9U },
    { "ssh_agent",     9U },
    { "openssh_agent",13U },
    { "/keyring/ssh", 12U },
    { "/gcr/ssh",      8U },
    { "gpg-agent",     9U },
    { "s.gpg-agent",  11U }
};

/*
 * Truss contract:
 *   requires:   norm != NULL for norm_len bytes.
 *   ensures:    returns true iff norm matches any hardcoded Landlock ABI 6 residual socket path/pattern.
 *   terminates: always (fixed finite table scan).
 *   effects:    none (pure).
 */
static bool kira_acl_is_residual_denied_sock(const char *norm, size_t norm_len) {
    const size_t exact_n = sizeof(KIRA_ACL_RESIDUAL_EXACT) / sizeof(KIRA_ACL_RESIDUAL_EXACT[0]);
    for (size_t i = 0U; i < exact_n; ++i) {
        if (kira_acl_is_ancestor(KIRA_ACL_RESIDUAL_EXACT[i].str,
                                 (size_t)KIRA_ACL_RESIDUAL_EXACT[i].len,
                                 norm, norm_len)) {
            return true;
        }
    }
    const size_t sub_n = sizeof(KIRA_ACL_RESIDUAL_SUBSTR) / sizeof(KIRA_ACL_RESIDUAL_SUBSTR[0]);
    for (size_t i = 0U; i < sub_n; ++i) {
        if (kira_acl_contains_ci_n(norm, norm_len,
                                   KIRA_ACL_RESIDUAL_SUBSTR[i].str,
                                   (size_t)KIRA_ACL_RESIDUAL_SUBSTR[i].len)) {
            return true;
        }
    }
    /* OpenSSH temp agent pattern: /tmp/ssh-XXXXXX/agent.<pid> */
    return kira_acl_contains_ci_n(norm, norm_len, "/ssh-", 5U) &&
           kira_acl_contains_ci_n(norm, norm_len, "/agent.", 7U);
}

/*
 * Truss contract:
 *   requires:   norm != NULL, norm_len > 0 && norm_len < KIRA_ACL_MAX_PATH_LEN.
 *   ensures:    walks every path prefix component with lstat(); returns true if any component
 *               is a symlink or fails with an unexpected error (fail-closed).
 *   terminates: always (bounded by norm_len < KIRA_ACL_MAX_PATH_LEN).
 *   effects:    read-only lstat() syscalls.
 */
static bool kira_acl_path_has_symlink(const char *norm, size_t norm_len) {
    char probe[KIRA_ACL_MAX_PATH_LEN];
    if (norm_len == 0U || norm_len >= sizeof(probe)) {
        return true;
    }
    memcpy(probe, norm, norm_len + 1U);
    for (size_t i = 1U; i <= norm_len; ++i) {
        if (i != norm_len && probe[i] != '/') {
            continue;
        }
        char saved = probe[i];
        probe[i] = '\0';

        struct stat st;
        if (lstat(probe, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                return true;
            }
        } else {
            if (errno == ENOENT || errno == ENOTDIR) {
                return false;
            }
            return true;
        }
        probe[i] = saved;
    }
    return false;
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    returns true iff mask != 0 and (mask & ~KIRA_ACL_CAP_ALL) == 0.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool kira_acl_cap_mask_valid(uint32_t mask) {
    return mask != 0U && (mask & ~KIRA_ACL_CAP_ALL) == 0U;
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    returns true iff effect is DENY or ALLOW.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool kira_acl_effect_valid(uint8_t effect) {
    return effect == (uint8_t)KIRA_ACL_EFFECT_DENY ||
           effect == (uint8_t)KIRA_ACL_EFFECT_ALLOW;
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    returns true iff match_kind is ANY, PRINCIPAL, or GROUP.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool kira_acl_match_kind_valid(uint8_t match_kind) {
    return match_kind == (uint8_t)KIRA_ACL_MATCH_ANY ||
           match_kind == (uint8_t)KIRA_ACL_MATCH_PRINCIPAL ||
           match_kind == (uint8_t)KIRA_ACL_MATCH_GROUP;
}

/*
 * Truss contract (0-float INT8 ACL anomaly scorer):
 *   requires:   true.
 *   ensures:    returns deterministic INT8 anomaly score in [0, 127]; 0 on ALLOW with 0 prior denies.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
static int8_t kira_acl_score_anomaly_i8(kira_acl_decision_t dec, uint32_t prior_denies) {
    uint32_t base = 0U;
    switch (dec) {
    case KIRA_ACL_DECISION_ALLOW:
        base = 0U;
        break;
    case KIRA_ACL_DECISION_DENY_DEFAULT:
        base = 16U;
        break;
    case KIRA_ACL_DECISION_DENY_EXPLICIT:
    case KIRA_ACL_DECISION_DENY_RESTRICTED:
        base = 32U;
        break;
    case KIRA_ACL_DECISION_DENY_SYMLINK:
    case KIRA_ACL_DECISION_DENY_TRAVERSAL:
        base = 64U;
        break;
    case KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK:
    case KIRA_ACL_DECISION_DENY_PREF_DOMAIN:
    case KIRA_ACL_DECISION_DENY_INVALID:
    default:
        base = 80U;
        break;
    }
    uint32_t hist = (prior_denies > 8U ? 8U : prior_denies) * 8U;
    uint32_t total = base + hist;
    if (total > 127U) {
        total = 127U;
    }
    return (int8_t)total;
}

/*
 * Truss contract: kira_acl_token_matches_ace
 *   requires:   tok != NULL && ace != NULL
 *               tok->group_count <= KIRA_ACL_MAX_GROUPS
 *               ace->match_kind in {KIRA_ACL_MATCH_ANY, KIRA_ACL_MATCH_PRINCIPAL, KIRA_ACL_MATCH_GROUP}
 *   ensures:    returns true iff (match_kind == ANY) ||
 *               (match_kind == PRINCIPAL && tok->principal_id == ace->subject_id) ||
 *               (match_kind == GROUP && exists i < tok->group_count: tok->group_ids[i] == ace->subject_id)
 *   terminates: always (bounded by KIRA_ACL_MAX_GROUPS)
 *   effects:    none (pure read-only predicate; no heap, no globals)
 */
static bool kira_acl_token_matches_ace(const kira_acl_token_t *tok,
                                       const kira_acl_ace_t *ace) {
    if (tok == NULL || ace == NULL || tok->group_count > KIRA_ACL_MAX_GROUPS) {
        return false;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_ANY) {
        return true;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_PRINCIPAL) {
        return tok->principal_id == ace->subject_id;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_GROUP) {
        for (uint8_t i = 0U; i < tok->group_count; ++i) {
            if (tok->group_ids[i] == ace->subject_id) {
                return true;
            }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Token & ACL Lifecycle
 * -------------------------------------------------------------------------- */

/*
 * Truss contract: kira_acl_token_init
 *   requires:   tok == NULL or writable kira_acl_token_t.
 *   ensures:    zero-initializes *tok, sets principal_id, masks restricted_mask, and copies valid app_domain.
 *   terminates: always (O(strlen(app_domain))).
 *   effects:    writes *tok if non-NULL.
 */
void kira_acl_token_init(kira_acl_token_t *tok,
                         uint32_t principal_id,
                         uint32_t restricted_mask,
                         const char *app_domain) {
    if (tok == NULL) {
        return;
    }
    memset(tok, 0, sizeof(*tok));
    tok->principal_id = principal_id;
    tok->restricted_mask = restricted_mask & KIRA_ACL_CAP_ALL;
    if (app_domain != NULL) {
        size_t len = strlen(app_domain);
        if (kira_acl_domain_valid(app_domain, len)) {
            memcpy(tok->app_domain, app_domain, len + 1U);
        }
    }
}

/*
 * Truss contract: kira_acl_token_add_group
 *   requires:   tok != NULL && tok->group_count <= KIRA_ACL_MAX_GROUPS.
 *   ensures:    adds group_id if not already present and capacity remains; returns OK, ERR_FULL, or ERR_ARGS.
 *   terminates: always (bounded by KIRA_ACL_MAX_GROUPS).
 *   effects:    mutates tok->group_ids and tok->group_count.
 */
kira_acl_err_t kira_acl_token_add_group(kira_acl_token_t *tok, uint32_t group_id) {
    if (tok == NULL || tok->group_count > KIRA_ACL_MAX_GROUPS) {
        return KIRA_ACL_ERR_ARGS;
    }
    for (uint8_t i = 0U; i < tok->group_count; ++i) {
        if (tok->group_ids[i] == group_id) {
            return KIRA_ACL_OK;
        }
    }
    if (tok->group_count >= KIRA_ACL_MAX_GROUPS) {
        return KIRA_ACL_ERR_FULL;
    }
    tok->group_ids[tok->group_count++] = group_id;
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_acl_init
 *   requires:   acl == NULL or writable kira_acl_t.
 *   ensures:    zero-initializes *acl with KIRA_ACL_DENY_FIRST enforced.
 *   terminates: always (O(1)).
 *   effects:    writes *acl if non-NULL.
 */
void kira_acl_init(kira_acl_t *acl, uint32_t flags) {
    if (acl == NULL) {
        return;
    }
    memset(acl, 0, sizeof(*acl));
    acl->flags = flags | KIRA_ACL_DENY_FIRST;
}

/*
 * Truss contract: kira_acl_add_ace
 *   requires:   acl != NULL, valid effect, match_kind, and non-zero cap_mask <= KIRA_ACL_CAP_ALL.
 *   ensures:    appends ACE if ace_count < KIRA_ACL_MAX_ACES; returns OK, ERR_FULL, or ERR_ARGS.
 *   terminates: always (O(1)).
 *   effects:    mutates acl->aces and acl->ace_count.
 */
kira_acl_err_t kira_acl_add_ace(kira_acl_t *acl,
                                kira_acl_effect_t effect,
                                kira_acl_match_kind_t match_kind,
                                uint32_t subject_id,
                                uint32_t cap_mask) {
    if (acl == NULL || !kira_acl_cap_mask_valid(cap_mask) ||
        !kira_acl_effect_valid((uint8_t)effect) ||
        !kira_acl_match_kind_valid((uint8_t)match_kind)) {
        return KIRA_ACL_ERR_ARGS;
    }
    if (acl->ace_count >= KIRA_ACL_MAX_ACES) {
        return KIRA_ACL_ERR_FULL;
    }

    kira_acl_ace_t *slot = &acl->aces[acl->ace_count++];
    slot->effect = (uint8_t)effect;
    slot->match_kind = (uint8_t)match_kind;
    slot->subject_id = subject_id;
    slot->cap_mask = cap_mask & KIRA_ACL_CAP_ALL;
    return KIRA_ACL_OK;
}

/* --------------------------------------------------------------------------
 * Deterministic Deny-First Capability Evaluator
 * -------------------------------------------------------------------------- */

/*
 * Truss contract: kira_acl_evaluate
 *   requires:   acl != NULL && tok != NULL
 *               acl->ace_count <= KIRA_ACL_MAX_ACES
 *               tok->group_count <= KIRA_ACL_MAX_GROUPS
 *               desired_mask != 0U && (desired_mask & ~KIRA_ACL_CAP_ALL) == 0U
 *   ensures:    out_granted != NULL ==> *out_granted == 0U on DENY_INVALID / DENY_RESTRICTED / DENY_EXPLICIT,
 *                 and *out_granted == (allowed & ~denied & tok->restricted_mask & KIRA_ACL_CAP_ALL) otherwise;
 *               returns DENY_INVALID, DENY_RESTRICTED, DENY_EXPLICIT, ALLOW, or DENY_DEFAULT.
 *   terminates: always (bounded by KIRA_ACL_MAX_ACES * KIRA_ACL_MAX_GROUPS)
 *   effects:    writes *out_granted if non-NULL; no heap allocations, no global state mutation
 */
kira_acl_decision_t kira_acl_evaluate(const kira_acl_t *acl,
                                      const kira_acl_token_t *tok,
                                      uint32_t desired_mask,
                                      uint32_t *out_granted) {
    if (out_granted != NULL) {
        *out_granted = 0U;
    }
    if (acl == NULL || tok == NULL || !kira_acl_cap_mask_valid(desired_mask) ||
        acl->ace_count > KIRA_ACL_MAX_ACES ||
        tok->group_count > KIRA_ACL_MAX_GROUPS) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }

    uint32_t subject_ceiling = tok->restricted_mask & KIRA_ACL_CAP_ALL;
    if ((desired_mask & ~subject_ceiling) != 0U) {
        return KIRA_ACL_DECISION_DENY_RESTRICTED;
    }
    if (acl->ace_count == 0U) {
        return KIRA_ACL_DECISION_DENY_DEFAULT;
    }

    uint32_t denied = 0U;
    uint32_t allowed = 0U;

    for (uint8_t i = 0U; i < acl->ace_count; ++i) {
        const kira_acl_ace_t *ace = &acl->aces[i];
        if (!kira_acl_effect_valid(ace->effect) ||
            !kira_acl_match_kind_valid(ace->match_kind) ||
            !kira_acl_cap_mask_valid(ace->cap_mask)) {
            return KIRA_ACL_DECISION_DENY_INVALID;
        }
        uint32_t ace_caps = ace->cap_mask & KIRA_ACL_CAP_ALL;
        if (out_granted == NULL && (ace_caps & desired_mask) == 0U) {
            continue;
        }
        if (!kira_acl_token_matches_ace(tok, ace)) {
            continue;
        }
        if (ace->effect == (uint8_t)KIRA_ACL_EFFECT_DENY) {
            denied |= ace_caps;
        } else {
            allowed |= ace_caps;
        }
    }

    if ((denied & desired_mask) != 0U) {
        return KIRA_ACL_DECISION_DENY_EXPLICIT;
    }

    uint32_t granted = (allowed & ~denied) & subject_ceiling;
    if (out_granted != NULL) {
        *out_granted = granted;
    }
    return ((granted & desired_mask) == desired_mask)
               ? KIRA_ACL_DECISION_ALLOW
               : KIRA_ACL_DECISION_DENY_DEFAULT;
}

/* --------------------------------------------------------------------------
 * Strict Path Normalization (rejects relative paths, control chars, '..')
 * -------------------------------------------------------------------------- */

/*
 * Truss contract: kira_acl_normalize_path
 *   requires:   raw_path != NULL, out_buf != NULL, out_cap >= 2.
 *   ensures:    normalizes absolute raw_path into out_buf, rejecting relative paths, control chars,
 *               '..', and overflow; writes *out_len if non-NULL.
 *   terminates: always (O(strlen(raw_path))).
 *   effects:    writes out_buf and optional *out_len.
 */
kira_acl_err_t kira_acl_normalize_path(const char *raw_path,
                                       char *out_buf,
                                       size_t out_cap,
                                       size_t *out_len) {
    if (raw_path == NULL || out_buf == NULL || out_cap < 2U) {
        return KIRA_ACL_ERR_ARGS;
    }
    if (raw_path[0] != '/') {
        return KIRA_ACL_ERR_INVALID_PATH;
    }

    size_t wpos = 0U;
    const char *p = raw_path;

    while (*p != '\0') {
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU) {
                return KIRA_ACL_ERR_INVALID_PATH;
            }
            ++p;
        }
        size_t slen = (size_t)(p - seg);

        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            return KIRA_ACL_ERR_TRAVERSAL;
        }
        if (slen == 1U && seg[0] == '.') {
            continue;
        }
        if (slen >= out_cap || wpos >= out_cap - 1U - slen) {
            return KIRA_ACL_ERR_PATH_TOO_LONG;
        }
        out_buf[wpos++] = '/';
        memcpy(out_buf + wpos, seg, slen);
        wpos += slen;
    }

    if (wpos == 0U) {
        out_buf[0] = '/';
        wpos = 1U;
    }
    out_buf[wpos] = '\0';
    if (out_len != NULL) {
        *out_len = wpos;
    }
    return KIRA_ACL_OK;
}

/* --------------------------------------------------------------------------
 * Pathname AF_UNIX Socket Residual Gate + Preference Domain Isolation
 * -------------------------------------------------------------------------- */

/*
 * Truss contract: kira_acl_unix_gate_init
 *   requires:   gate == NULL or writable kira_acl_unix_gate_t.
 *   ensures:    zero-initializes *gate with gate_flags and KIRA_ACL_DENY_FIRST inner ACL.
 *   terminates: always (O(1)).
 *   effects:    writes *gate if non-NULL.
 */
void kira_acl_unix_gate_init(kira_acl_unix_gate_t *gate, uint32_t gate_flags) {
    if (gate == NULL) {
        return;
    }
    memset(gate, 0, sizeof(*gate));
    gate->gate_flags = gate_flags;
    kira_acl_init(&gate->acl, KIRA_ACL_DENY_FIRST);
}

/*
 * Truss contract: kira_acl_unix_gate_add_rule
 *   requires:   gate != NULL, path_prefix != NULL, valid cap_mask and effect.
 *   ensures:    normalizes path_prefix and appends socket rule if < KIRA_ACL_MAX_SOCK_RULES; returns OK or error.
 *   terminates: always (O(strlen(path_prefix))).
 *   effects:    mutates gate->sock_rules and gate->sock_rule_count.
 */
kira_acl_err_t kira_acl_unix_gate_add_rule(kira_acl_unix_gate_t *gate,
                                           kira_acl_effect_t effect,
                                           const char *path_prefix,
                                           uint32_t cap_mask) {
    if (gate == NULL || path_prefix == NULL || !kira_acl_cap_mask_valid(cap_mask) ||
        !kira_acl_effect_valid((uint8_t)effect)) {
        return KIRA_ACL_ERR_ARGS;
    }
    if (gate->sock_rule_count >= KIRA_ACL_MAX_SOCK_RULES) {
        return KIRA_ACL_ERR_FULL;
    }

    char norm[KIRA_ACL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    kira_acl_err_t rc = kira_acl_normalize_path(path_prefix, norm, sizeof(norm), &norm_len);
    if (rc != KIRA_ACL_OK) {
        return rc;
    }

    kira_acl_sock_rule_t *slot = &gate->sock_rules[gate->sock_rule_count++];
    memcpy(slot->prefix, norm, norm_len + 1U);
    slot->prefix_len = norm_len;
    slot->effect = (uint8_t)effect;
    slot->cap_mask = cap_mask & KIRA_ACL_CAP_ALL;
    return KIRA_ACL_OK;
}

/*
 * Truss contract:
 *   requires:   tok != NULL, norm != NULL for norm_len bytes.
 *   ensures:    rejects /cfprefsd and cross-app /run/kira/prefs/<domain>.sock accesses;
 *               returns ALLOW iff preference socket path matches tok->app_domain or is non-pref.
 *   terminates: always (O(norm_len)).
 *   effects:    none (pure).
 */
static kira_acl_decision_t kira_acl_check_pref_socket_path(const kira_acl_token_t *tok,
                                                           const char *norm,
                                                           size_t norm_len) {
    if (kira_acl_contains_ci_n(norm, norm_len, "/cfprefsd", 9U)) {
        return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
    }

    static const kira_acl_lit_t PREF_DIRS[] = {
        { "/run/kira/prefs/",     16U },
        { "/var/run/kira/prefs/", 20U }
    };
    for (size_t i = 0U; i < 2U; ++i) {
        size_t dlen = (size_t)PREF_DIRS[i].len;
        if (norm_len > dlen && memcmp(norm, PREF_DIRS[i].str, dlen) == 0) {
            const char *rest = norm + dlen;
            size_t rlen = norm_len - dlen;
            if (memchr(rest, '/', rlen) != NULL || rlen <= 5U ||
                memcmp(rest + rlen - 5U, ".sock", 5U) != 0) {
                return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
            }
            size_t dom_len = rlen - 5U;
            size_t tok_dom_len = strnlen(tok->app_domain, sizeof(tok->app_domain));
            if (!kira_acl_domain_valid(rest, dom_len) ||
                tok_dom_len == 0U ||
                tok_dom_len >= sizeof(tok->app_domain) ||
                tok_dom_len != dom_len ||
                memcmp(tok->app_domain, rest, dom_len) != 0) {
                return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
            }
            return KIRA_ACL_DECISION_ALLOW;
        }
    }
    return KIRA_ACL_DECISION_ALLOW;
}

/*
 * Truss contract: kira_acl_check_unix_socket
 *   requires:   gate != NULL && tok != NULL && sock_path != NULL
 *               gate->sock_rule_count <= KIRA_ACL_MAX_SOCK_RULES
 *               desired_cap != 0U && (desired_cap & ~(KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_UNIX_BIND)) == 0U
 *   ensures:    fail-closed: returns DENY_INVALID on malformed inputs/rules, DENY_TRAVERSAL on '..',
 *               DENY_RESIDUAL_SOCK on Landlock ABI 6 residual sockets, DENY_PREF_DOMAIN on cfprefsd/cross-app
 *               preference socket violation, DENY_SYMLINK if NO_SYMLINKS is set and any prefix is a symlink,
 *               or the deny-first capability + path-rule decision (ALLOW iff both gate->acl and path rules allow)
 *   terminates: always (bounded by path length, KIRA_ACL_MAX_ACES * KIRA_ACL_MAX_GROUPS, and KIRA_ACL_MAX_SOCK_RULES)
 *   effects:    read-only lstat() syscalls when KIRA_ACL_GATE_NO_SYMLINKS is set; no heap, no state mutation
 */
kira_acl_decision_t kira_acl_check_unix_socket(const kira_acl_unix_gate_t *gate,
                                               const kira_acl_token_t *tok,
                                               const char *sock_path,
                                               uint32_t desired_cap) {
    if (gate == NULL || tok == NULL || sock_path == NULL || desired_cap == 0U ||
        gate->sock_rule_count > KIRA_ACL_MAX_SOCK_RULES ||
        (desired_cap & ~(KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_UNIX_BIND)) != 0U) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }

    char norm[KIRA_ACL_MAX_PATH_LEN];
    size_t norm_len = 0U;
    kira_acl_err_t rc = kira_acl_normalize_path(sock_path, norm, sizeof(norm), &norm_len);
    if (rc == KIRA_ACL_ERR_TRAVERSAL) {
        return KIRA_ACL_DECISION_DENY_TRAVERSAL;
    }
    if (rc != KIRA_ACL_OK) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }

    if (kira_acl_is_residual_denied_sock(norm, norm_len)) {
        return KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK;
    }

    if ((gate->gate_flags & KIRA_ACL_GATE_STRICT_PREF) != 0U) {
        kira_acl_decision_t pref_dec = kira_acl_check_pref_socket_path(tok, norm, norm_len);
        if (pref_dec != KIRA_ACL_DECISION_ALLOW) {
            return pref_dec;
        }
    }

    if ((gate->gate_flags & KIRA_ACL_GATE_NO_SYMLINKS) != 0U &&
        kira_acl_path_has_symlink(norm, norm_len)) {
        return KIRA_ACL_DECISION_DENY_SYMLINK;
    }

    kira_acl_decision_t cap_dec = kira_acl_evaluate(&gate->acl, tok, desired_cap, NULL);
    if (cap_dec != KIRA_ACL_DECISION_ALLOW) {
        return cap_dec;
    }

    uint32_t path_denied = 0U;
    uint32_t path_allowed = 0U;
    for (uint8_t i = 0U; i < gate->sock_rule_count; ++i) {
        const kira_acl_sock_rule_t *rule = &gate->sock_rules[i];
        if (!kira_acl_effect_valid(rule->effect) ||
            !kira_acl_cap_mask_valid(rule->cap_mask) ||
            rule->prefix_len == 0U ||
            rule->prefix_len >= KIRA_ACL_MAX_PATH_LEN ||
            rule->prefix[0] != '/' ||
            rule->prefix[rule->prefix_len] != '\0') {
            return KIRA_ACL_DECISION_DENY_INVALID;
        }
        if (!kira_acl_is_ancestor(rule->prefix, rule->prefix_len, norm, norm_len)) {
            continue;
        }
        uint32_t rule_caps = rule->cap_mask & KIRA_ACL_CAP_ALL;
        if (rule->effect == (uint8_t)KIRA_ACL_EFFECT_DENY) {
            path_denied |= rule_caps;
        } else {
            path_allowed |= rule_caps;
        }
    }

    if ((path_denied & desired_cap) != 0U) {
        return KIRA_ACL_DECISION_DENY_EXPLICIT;
    }
    return ((path_allowed & desired_cap) == desired_cap)
               ? KIRA_ACL_DECISION_ALLOW
               : KIRA_ACL_DECISION_DENY_DEFAULT;
}

/*
 * Truss contract: kira_acl_check_pref_domain
 *   requires:   acl != NULL && tok != NULL && target_domain != NULL
 *               desired_cap != 0U && (desired_cap & ~(KIRA_ACL_CAP_PREF_READ | KIRA_ACL_CAP_PREF_WRITE)) == 0U
 *   ensures:    returns DENY_INVALID on invalid args, cap mask, or domain syntax;
 *               returns DENY_PREF_DOMAIN iff tok->app_domain is empty or != target_domain;
 *               otherwise delegates to kira_acl_evaluate(acl, tok, desired_cap, NULL)
 *   terminates: always (bounded by domain length and KIRA_ACL_MAX_ACES * KIRA_ACL_MAX_GROUPS)
 *   effects:    none (pure read-only evaluation; no heap, no state mutation)
 */
kira_acl_decision_t kira_acl_check_pref_domain(const kira_acl_t *acl,
                                               const kira_acl_token_t *tok,
                                               const char *target_domain,
                                               uint32_t desired_cap) {
    if (acl == NULL || tok == NULL || target_domain == NULL || desired_cap == 0U ||
        (desired_cap & ~(KIRA_ACL_CAP_PREF_READ | KIRA_ACL_CAP_PREF_WRITE)) != 0U ||
        !kira_acl_domain_valid(target_domain, strlen(target_domain))) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    size_t tok_dom_len = strnlen(tok->app_domain, sizeof(tok->app_domain));
    if (tok_dom_len == 0U || tok_dom_len >= sizeof(tok->app_domain) ||
        strcmp(tok->app_domain, target_domain) != 0) {
        return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
    }
    return kira_acl_evaluate(acl, tok, desired_cap, NULL);
}

/*
 * Truss contract: kira_fast_acl_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff residual socket denylist, traversal, allow, pref-domain,
 *               bitmask, and 0-float INT8 anomaly scorer checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    none outside stack frame.
 */
int kira_fast_acl_selftest(void) {
    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 1000U, KIRA_ACL_CAP_ALL, "org.kiraos.notes");

    kira_acl_unix_gate_t gate;
    kira_acl_unix_gate_init(&gate, KIRA_ACL_GATE_DEFAULT);

    if (kira_acl_add_ace(&gate.acl, KIRA_ACL_EFFECT_ALLOW,
                         KIRA_ACL_MATCH_PRINCIPAL, 1000U,
                         KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_PREF_READ) != KIRA_ACL_OK ||
        kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_ALLOW,
                                    "/run/user/1000/wayland-0",
                                    KIRA_ACL_CAP_UNIX_CONNECT) != KIRA_ACL_OK) {
        return -1;
    }
    if (kira_acl_check_unix_socket(&gate, &tok, "/var/run/docker.sock",
                                   KIRA_ACL_CAP_UNIX_CONNECT) != KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK ||
        kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/../docker.sock",
                                   KIRA_ACL_CAP_UNIX_CONNECT) != KIRA_ACL_DECISION_DENY_TRAVERSAL ||
        kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/wayland-0",
                                   KIRA_ACL_CAP_UNIX_CONNECT) != KIRA_ACL_DECISION_ALLOW ||
        kira_acl_check_pref_domain(&gate.acl, &tok, "org.kiraos.vault",
                                   KIRA_ACL_CAP_PREF_READ) != KIRA_ACL_DECISION_DENY_PREF_DOMAIN ||
        kira_acl_check_pref_domain(&gate.acl, &tok, "org.kiraos.notes",
                                   KIRA_ACL_CAP_PREF_READ) != KIRA_ACL_DECISION_ALLOW) {
        return -2;
    }

    uint32_t granted = 1U;
    if (kira_acl_evaluate(&gate.acl, &tok, (1U << 31), &granted) != KIRA_ACL_DECISION_DENY_INVALID ||
        granted != 0U) {
        return -3;
    }

    if (kira_acl_score_anomaly_i8(KIRA_ACL_DECISION_ALLOW, 0U) != 0 ||
        kira_acl_score_anomaly_i8(KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK, 8U) != 127) {
        return -4;
    }
    return 0;
}
