#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fast_acl.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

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
    case KIRA_ACL_DECISION_DENY_IMPERSONATION:
    case KIRA_ACL_DECISION_DENY_PRIVILEGE:
        base = 48U;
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
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }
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
            if (c < 0x20U || c == 0x7FU || c == '\\') {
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
 *   requires:   app_domain != NULL for app_domain_cap bytes, norm != NULL for norm_len bytes.
 *   ensures:    rejects /cfprefsd and cross-app /run/kira/prefs/<domain>.sock accesses;
 *               returns ALLOW iff preference socket path matches app_domain or is non-pref.
 *   terminates: always (O(norm_len)).
 *   effects:    none (pure).
 */
static kira_acl_decision_t kira_acl_check_pref_socket_path(const char *app_domain,
                                                           size_t app_domain_cap,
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
            size_t tok_dom_len = strnlen(app_domain, app_domain_cap);
            if (!kira_acl_domain_valid(rest, dom_len) ||
                tok_dom_len == 0U ||
                tok_dom_len >= app_domain_cap ||
                tok_dom_len != dom_len ||
                memcmp(app_domain, rest, dom_len) != 0) {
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
        kira_acl_decision_t pref_dec = kira_acl_check_pref_socket_path(
            tok->app_domain, sizeof(tok->app_domain), norm, norm_len);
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

/* --------------------------------------------------------------------------
 * Layer-3 Security Reference Monitor (SRM) Arena & Impersonation
 * -------------------------------------------------------------------------- */

#define KIRA_L3_SRM_FLAG_RESTRICTED_PASS (1U << 0)
#define KIRA_L3_SRM_FLAG_UNIX_GATE       (1U << 1)
#define KIRA_L3_SRM_FLAG_MIC_CHECKED     (1U << 2)

/* Study 156: Internal-linkage Mandatory Integrity Control (MIC) model */
typedef enum {
    KIRA_L3_IL_UNTRUSTED = 0,
    KIRA_L3_IL_LOW       = 1,
    KIRA_L3_IL_MEDIUM    = 2,
    KIRA_L3_IL_HIGH      = 3,
    KIRA_L3_IL_SYSTEM    = 4
} kira_l3_integrity_level_t;

#define KIRA_L3_MIC_NO_WRITE_UP       (1U << 0)
#define KIRA_L3_MIC_NO_READ_UP        (1U << 1)
#define KIRA_L3_MIC_NO_EXECUTE_UP     (1U << 2)
#define KIRA_L3_MIC_POLICY_ALL        (KIRA_L3_MIC_NO_WRITE_UP | \
                                       KIRA_L3_MIC_NO_READ_UP | \
                                       KIRA_L3_MIC_NO_EXECUTE_UP)
#define KIRA_L3_MIC_DENY_ANOMALY_BASE 64U

#define KIRA_L3_MIC_WRITE_CAPS (KIRA_ACL_CAP_WRITE | KIRA_ACL_CAP_DELETE | \
                                KIRA_ACL_CAP_PREF_WRITE | KIRA_ACL_CAP_UNIX_BIND | \
                                KIRA_ACL_CAP_ADMIN)
#define KIRA_L3_MIC_READ_CAPS  (KIRA_ACL_CAP_READ | KIRA_ACL_CAP_PREF_READ | \
                                KIRA_ACL_CAP_IPC_RECV)
#define KIRA_L3_MIC_EXEC_CAPS  (KIRA_ACL_CAP_EXEC | KIRA_ACL_CAP_UNIX_CONNECT | \
                                KIRA_ACL_CAP_IPC_SEND | KIRA_ACL_CAP_SIGNAL)

/* Study 156: Compile-time proof ABI & stack-frame size guards (< 64 KiB) */
_Static_assert(sizeof(kira_l3_srm_proof_entry_t) == 64U,
               "kira_l3_srm_proof_entry_t must remain 64 bytes");
_Static_assert(sizeof(kira_l3_srm_arena_t) < 65536U,
               "kira_l3_srm_arena_t must fit under 64 KiB");

/*
 * Truss contract: kira_l3_mic_score_anomaly_i8
 *   requires:   true.
 *   ensures:    returns deterministic 0-float INT8 anomaly score in [0, 127];
 *               uses base anomaly 64U for MIC denials plus bounded history penalty.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
static int8_t kira_l3_mic_score_anomaly_i8(kira_acl_decision_t dec, uint32_t prior_denies) {
    if (dec == KIRA_ACL_DECISION_ALLOW) {
        return kira_acl_score_anomaly_i8(dec, prior_denies);
    }
    uint32_t hist = (prior_denies > 8U ? 8U : prior_denies) * 8U;
    uint32_t total = KIRA_L3_MIC_DENY_ANOMALY_BASE + hist;
    if (total > 127U) {
        total = 127U;
    }
    return (int8_t)total;
}

/*
 * Truss contract: kira_l3_srm_check_mic
 *   requires:   subj_il and obj_il expected in [KIRA_L3_IL_UNTRUSTED..KIRA_L3_IL_SYSTEM],
 *               obj_mic_policy subset of KIRA_L3_MIC_POLICY_ALL,
 *               desired_caps non-zero subset of KIRA_ACL_CAP_ALL.
 *   ensures:    fail-closed: returns KIRA_ACL_DECISION_DENY_INVALID on out-of-range
 *               integrity level, unknown policy bits, or invalid desired_caps;
 *               returns KIRA_ACL_DECISION_DENY_EXPLICIT when subj_il < obj_il and
 *               desired_caps violates an enabled NO_WRITE_UP/NO_READ_UP/NO_EXECUTE_UP rule;
 *               otherwise returns KIRA_ACL_DECISION_ALLOW.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_acl_decision_t kira_l3_srm_check_mic(kira_l3_integrity_level_t subj_il,
                                                 kira_l3_integrity_level_t obj_il,
                                                 uint32_t obj_mic_policy,
                                                 uint32_t desired_caps) {
    if ((int)subj_il < (int)KIRA_L3_IL_UNTRUSTED ||
        (int)subj_il > (int)KIRA_L3_IL_SYSTEM ||
        (int)obj_il < (int)KIRA_L3_IL_UNTRUSTED ||
        (int)obj_il > (int)KIRA_L3_IL_SYSTEM ||
        (obj_mic_policy & ~KIRA_L3_MIC_POLICY_ALL) != 0U ||
        !kira_acl_cap_mask_valid(desired_caps)) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    if ((int)subj_il < (int)obj_il) {
        if ((obj_mic_policy & KIRA_L3_MIC_NO_WRITE_UP) != 0U &&
            (desired_caps & KIRA_L3_MIC_WRITE_CAPS) != 0U) {
            return KIRA_ACL_DECISION_DENY_EXPLICIT;
        }
        if ((obj_mic_policy & KIRA_L3_MIC_NO_READ_UP) != 0U &&
            (desired_caps & KIRA_L3_MIC_READ_CAPS) != 0U) {
            return KIRA_ACL_DECISION_DENY_EXPLICIT;
        }
        if ((obj_mic_policy & KIRA_L3_MIC_NO_EXECUTE_UP) != 0U &&
            (desired_caps & KIRA_L3_MIC_EXEC_CAPS) != 0U) {
            return KIRA_ACL_DECISION_DENY_EXPLICIT;
        }
    }
    return KIRA_ACL_DECISION_ALLOW;
}

/*
 * Truss contract: kira_l3_srm_fnv1a_bytes
 *   requires:   len == 0U || data != NULL.
 *   ensures:    returns deterministic 64-bit FNV-1a digest of data[0..len).
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static uint64_t kira_l3_srm_fnv1a_bytes(const void *data, size_t len, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = seed;
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Truss contract: kira_l3_srm_hash_proof_entry
 *   requires:   entry != NULL.
 *   ensures:    computes 64-bit FNV-1a hash over all 64 bytes of *entry with entry_hash zeroed.
 *   terminates: always (O(1), fixed 64 bytes).
 *   effects:    none (pure).
 */
static uint64_t kira_l3_srm_hash_proof_entry(const kira_l3_srm_proof_entry_t *entry) {
    kira_l3_srm_proof_entry_t tmp;
    memcpy(&tmp, entry, sizeof(tmp));
    tmp.entry_hash = 0ULL;
    return kira_l3_srm_fnv1a_bytes(&tmp, sizeof(tmp), KIRA_L3_SRM_CHAIN_SEED);
}

/*
 * Truss contract: kira_l3_token_init
 *   requires:   tok == NULL or writable kira_l3_token_t.
 *   ensures:    zero-initializes *tok, sets principal_id, masks restricted_mask,
 *               defaults imp_level to KIRA_L3_IMP_IMPERSONATION (non-impersonating),
 *               and copies valid app_domain.
 *   terminates: always (O(strlen(app_domain))).
 *   effects:    writes *tok if non-NULL.
 */
void kira_l3_token_init(kira_l3_token_t *tok,
                        uint32_t principal_id,
                        uint32_t restricted_mask,
                        const char *app_domain) {
    if (tok == NULL) {
        return;
    }
    memset(tok, 0, sizeof(*tok));
    tok->principal_id = principal_id;
    tok->restricted_mask = restricted_mask & KIRA_ACL_CAP_ALL;
    tok->imp_level = KIRA_L3_IMP_IMPERSONATION;
    tok->is_impersonating = false;
    if (app_domain != NULL) {
        size_t len = strlen(app_domain);
        if (kira_acl_domain_valid(app_domain, len)) {
            memcpy(tok->app_domain, app_domain, len + 1U);
        }
    }
}

/*
 * Truss contract: kira_l3_token_add_group
 *   requires:   tok != NULL && tok->group_count <= KIRA_L3_MAX_GROUPS.
 *   ensures:    adds or updates group_id with attrs; returns OK, ERR_FULL, or ERR_ARGS.
 *   terminates: always (bounded by KIRA_L3_MAX_GROUPS).
 *   effects:    mutates tok->groups and tok->group_count.
 */
kira_acl_err_t kira_l3_token_add_group(kira_l3_token_t *tok,
                                       uint32_t group_id,
                                       uint32_t attrs) {
    if (tok == NULL || tok->group_count > KIRA_L3_MAX_GROUPS) {
        return KIRA_ACL_ERR_ARGS;
    }
    uint32_t clean_attrs = attrs & (KIRA_L3_GRP_ENABLED | KIRA_L3_GRP_DENY_ONLY);
    for (uint8_t i = 0U; i < tok->group_count; ++i) {
        if (tok->groups[i].id == group_id) {
            tok->groups[i].attrs = clean_attrs;
            return KIRA_ACL_OK;
        }
    }
    if (tok->group_count >= KIRA_L3_MAX_GROUPS) {
        return KIRA_ACL_ERR_FULL;
    }
    tok->groups[tok->group_count].id = group_id;
    tok->groups[tok->group_count].attrs = clean_attrs;
    tok->group_count++;
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_token_add_restricted_sid
 *   requires:   tok != NULL && tok->restricted_sid_count <= KIRA_L3_MAX_RESTRICTED_SIDS.
 *   ensures:    adds sid if not already present and capacity remains; returns OK, ERR_FULL, or ERR_ARGS.
 *   terminates: always (bounded by KIRA_L3_MAX_RESTRICTED_SIDS).
 *   effects:    mutates tok->restricted_sids and tok->restricted_sid_count.
 */
kira_acl_err_t kira_l3_token_add_restricted_sid(kira_l3_token_t *tok,
                                                uint32_t sid) {
    if (tok == NULL || tok->restricted_sid_count > KIRA_L3_MAX_RESTRICTED_SIDS) {
        return KIRA_ACL_ERR_ARGS;
    }
    for (uint8_t i = 0U; i < tok->restricted_sid_count; ++i) {
        if (tok->restricted_sids[i] == sid) {
            return KIRA_ACL_OK;
        }
    }
    if (tok->restricted_sid_count >= KIRA_L3_MAX_RESTRICTED_SIDS) {
        return KIRA_ACL_ERR_FULL;
    }
    tok->restricted_sids[tok->restricted_sid_count++] = sid;
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_srm_arena_init
 *   requires:   arena != NULL.
 *   ensures:    initializes *arena with KIRA_ACL_GATE_DEFAULT and >= 2 MiB MADV_HUGEPAGE
 *               proof buffer (no 4 MiB cap); returns KIRA_ACL_OK or KIRA_ACL_ERR_ARGS.
 *   terminates: always (O(1) mmap + madvise).
 *   effects:    allocates hugepage-backed proof buffer and initializes *arena.
 */
kira_acl_err_t kira_l3_srm_arena_init(kira_l3_srm_arena_t *arena, size_t min_bytes) {
    if (arena == NULL) {
        return KIRA_ACL_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));
    kira_acl_unix_gate_init(&arena->gate, KIRA_ACL_GATE_DEFAULT);

    size_t target = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    size_t alloc_bytes = kira_huge_align_up(target, KIRA_HUGEPAGE_SIZE);
    if (alloc_bytes == 0U) {
        return KIRA_ACL_ERR_ARGS;
    }
    if (!kira_huge_alloc(alloc_bytes, true, &arena->proof_buf)) {
        return KIRA_ACL_ERR_ARGS;
    }

    arena->proof_capacity = alloc_bytes / sizeof(kira_l3_srm_proof_entry_t);
    if (arena->proof_capacity == 0U) {
        kira_huge_free(&arena->proof_buf);
        return KIRA_ACL_ERR_ARGS;
    }
    arena->magic = KIRA_L3_SRM_ARENA_MAGIC;
    arena->total_proofs = 0ULL;
    arena->chain_hash = KIRA_L3_SRM_CHAIN_SEED;
    arena->prior_denies = 0U;
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_srm_arena_destroy
 *   requires:   arena == NULL or initialized kira_l3_srm_arena_t.
 *   ensures:    releases hugepage-backed proof buffer and zeroes *arena.
 *   terminates: always (O(1)).
 *   effects:    unmaps/frees proof_buf and clears *arena.
 */
void kira_l3_srm_arena_destroy(kira_l3_srm_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->proof_buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Truss contract: kira_l3_srm_token_matches_primary
 *   requires:   tok != NULL, ace != NULL, tok->group_count <= KIRA_L3_MAX_GROUPS.
 *   ensures:    returns true iff ACE matches primary token:
 *               - ANY matches all ACEs
 *               - PRINCIPAL matches tok->principal_id
 *               - GROUP with KIRA_L3_GRP_DENY_ONLY matches DENY ACEs only
 *               - GROUP with KIRA_L3_GRP_ENABLED (and not DENY_ONLY) matches ALLOW and DENY ACEs.
 *   terminates: always (bounded by KIRA_L3_MAX_GROUPS).
 *   effects:    none (pure).
 */
static bool kira_l3_srm_token_matches_primary(const kira_l3_token_t *tok,
                                              const kira_acl_ace_t *ace) {
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_ANY) {
        return true;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_PRINCIPAL) {
        return tok->principal_id == ace->subject_id;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_GROUP) {
        bool is_deny = (ace->effect == (uint8_t)KIRA_ACL_EFFECT_DENY);
        for (uint8_t i = 0U; i < tok->group_count; ++i) {
            if (tok->groups[i].id != ace->subject_id) {
                continue;
            }
            uint32_t attrs = tok->groups[i].attrs;
            if (is_deny) {
                if ((attrs & (KIRA_L3_GRP_ENABLED | KIRA_L3_GRP_DENY_ONLY)) != 0U) {
                    return true;
                }
            } else {
                if ((attrs & KIRA_L3_GRP_ENABLED) != 0U &&
                    (attrs & KIRA_L3_GRP_DENY_ONLY) == 0U) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * Truss contract: kira_l3_srm_token_matches_restricted
 *   requires:   tok != NULL, ace != NULL, tok->restricted_sid_count <= KIRA_L3_MAX_RESTRICTED_SIDS.
 *   ensures:    returns true iff ACE is ANY or matches any entry in tok->restricted_sids[].
 *   terminates: always (bounded by KIRA_L3_MAX_RESTRICTED_SIDS).
 *   effects:    none (pure).
 */
static bool kira_l3_srm_token_matches_restricted(const kira_l3_token_t *tok,
                                                 const kira_acl_ace_t *ace) {
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_ANY) {
        return true;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_PRINCIPAL ||
        ace->match_kind == (uint8_t)KIRA_ACL_MATCH_GROUP) {
        for (uint8_t i = 0U; i < tok->restricted_sid_count; ++i) {
            if (tok->restricted_sids[i] == ace->subject_id) {
                return true;
            }
        }
    }
    return false;
}

/*
 * Truss contract: kira_l3_srm_eval_acl_pass
 *   requires:   acl != NULL, tok != NULL, out_granted != NULL, acl->ace_count <= KIRA_ACL_MAX_ACES.
 *   ensures:    evaluates deny-first ACL pass for either primary token or restricted_sids;
 *               sets *out_granted = 0 on invalid/explicit-deny, else (allowed & ~denied) & ceiling.
 *   terminates: always (bounded by KIRA_ACL_MAX_ACES * max(KIRA_L3_MAX_GROUPS, KIRA_L3_MAX_RESTRICTED_SIDS)).
 *   effects:    writes *out_granted.
 */
static kira_acl_decision_t kira_l3_srm_eval_acl_pass(const kira_acl_t *acl,
                                                     const kira_l3_token_t *tok,
                                                     uint32_t desired_caps,
                                                     bool restricted_pass,
                                                     uint32_t *out_granted) {
    *out_granted = 0U;
    uint32_t subject_ceiling = tok->restricted_mask & KIRA_ACL_CAP_ALL;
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
        bool matched = restricted_pass
                           ? kira_l3_srm_token_matches_restricted(tok, ace)
                           : kira_l3_srm_token_matches_primary(tok, ace);
        if (!matched) {
            continue;
        }
        uint32_t ace_caps = ace->cap_mask & KIRA_ACL_CAP_ALL;
        if (ace->effect == (uint8_t)KIRA_ACL_EFFECT_DENY) {
            denied |= ace_caps;
        } else {
            allowed |= ace_caps;
        }
    }

    if ((denied & desired_caps) != 0U) {
        return KIRA_ACL_DECISION_DENY_EXPLICIT;
    }

    uint32_t granted = (allowed & ~denied) & subject_ceiling;
    *out_granted = granted;
    return ((granted & desired_caps) == desired_caps)
               ? KIRA_ACL_DECISION_ALLOW
               : (restricted_pass ? KIRA_ACL_DECISION_DENY_RESTRICTED
                                  : KIRA_ACL_DECISION_DENY_DEFAULT);
}

/*
 * Truss contract: kira_l3_srm_emit_proof
 *   requires:   arena != NULL && arena->magic == KIRA_L3_SRM_ARENA_MAGIC &&
 *               arena->proof_buf.ptr != NULL && arena->proof_capacity > 0U.
 *   ensures:    computes 0-float INT8 anomaly score, appends hash-chained 64 B proof entry
 *               into arena->proof_buf ring, updates chain_hash/total_proofs/prior_denies,
 *               and populates *out_verdict if non-NULL.
 *   terminates: always (O(1)).
 *   effects:    mutates arena->proof_buf, arena->chain_hash, arena->total_proofs, arena->prior_denies,
 *               and optional *out_verdict.
 */
static kira_acl_decision_t kira_l3_srm_emit_proof(kira_l3_srm_arena_t *arena,
                                                  const kira_l3_token_t *tok,
                                                  kira_acl_decision_t decision,
                                                  uint32_t desired_caps,
                                                  uint32_t granted_caps,
                                                  uint64_t required_privs,
                                                  uint64_t missing_privs,
                                                  uint64_t path_hash,
                                                  uint8_t eval_flags,
                                                  kira_l3_srm_verdict_t *out_verdict) {
    int8_t score = kira_acl_score_anomaly_i8(decision, arena->prior_denies);
    if (decision != KIRA_ACL_DECISION_ALLOW && arena->prior_denies < UINT32_MAX) {
        arena->prior_denies++;
    }

    kira_l3_srm_proof_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.magic = KIRA_L3_SRM_PROOF_MAGIC;
    entry.principal_id = (tok != NULL) ? tok->principal_id : 0U;
    entry.seq = arena->total_proofs;
    entry.prev_hash = arena->chain_hash;
    entry.desired_caps = desired_caps;
    entry.granted_caps = granted_caps;
    entry.required_privs = required_privs;
    entry.path_hash = path_hash;
    entry.decision = (int32_t)decision;
    entry.imp_level = (tok != NULL) ? (uint8_t)tok->imp_level : 0U;
    entry.is_impersonating = (tok != NULL && tok->is_impersonating) ? 1U : 0U;
    entry.anomaly_score = score;
    entry.eval_flags = eval_flags;
    entry.entry_hash = kira_l3_srm_hash_proof_entry(&entry);

    kira_l3_srm_proof_entry_t *ring = (kira_l3_srm_proof_entry_t *)arena->proof_buf.ptr;
    size_t idx = (size_t)(entry.seq % (uint64_t)arena->proof_capacity);
    ring[idx] = entry;

    arena->chain_hash = entry.entry_hash;
    arena->total_proofs++;

    if (out_verdict != NULL) {
        out_verdict->decision = decision;
        out_verdict->granted_caps = granted_caps;
        out_verdict->missing_privs = missing_privs;
        out_verdict->anomaly_score = score;
        out_verdict->restricted_pass_checked = (eval_flags & KIRA_L3_SRM_FLAG_RESTRICTED_PASS) != 0U;
        out_verdict->unix_gate_checked = (eval_flags & KIRA_L3_SRM_FLAG_UNIX_GATE) != 0U;
        out_verdict->proof_seq = entry.seq;
        out_verdict->proof_hash = entry.entry_hash;
    }
    return decision;
}

/*
 * Truss contract: kira_l3_srm_evaluate
 *   requires:   arena != NULL (initialized), tok != NULL, desired_caps valid non-zero mask.
 *   ensures:    enforces impersonation level floor (< SecurityImpersonation when impersonating),
 *               required enabled privileges, restricted_mask ceiling, deny-first primary ACL
 *               (with DENY_ONLY groups matching DENY ACEs only), dual-pass restricted_sids
 *               intersection, optional AF_UNIX residual gate on opt_path, and emits a chained
 *               64 B proof record + 0-float INT8 anomaly score.
 *   terminates: always (bounded by ACL/group/restricted_sid/path capacities).
 *   effects:    read-only lstat() when opt_path != NULL and NO_SYMLINKS is set; appends 1 proof
 *               entry to arena->proof_buf and writes *out_verdict if non-NULL.
 */
kira_acl_decision_t kira_l3_srm_evaluate(kira_l3_srm_arena_t *arena,
                                         const kira_l3_token_t *tok,
                                         uint32_t desired_caps,
                                         uint64_t required_privs,
                                         const char *opt_path,
                                         kira_l3_srm_verdict_t *out_verdict) {
    if (out_verdict != NULL) {
        memset(out_verdict, 0, sizeof(*out_verdict));
        out_verdict->decision = KIRA_ACL_DECISION_DENY_INVALID;
    }
    if (arena == NULL || arena->magic != KIRA_L3_SRM_ARENA_MAGIC ||
        arena->proof_buf.ptr == NULL || arena->proof_capacity == 0U) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }

    uint64_t path_hash = 0ULL;
    uint8_t eval_flags = 0U;
    if (opt_path != NULL) {
        eval_flags |= KIRA_L3_SRM_FLAG_UNIX_GATE;
        path_hash = kira_l3_srm_fnv1a_bytes(opt_path, strlen(opt_path), KIRA_L3_SRM_CHAIN_SEED);
    }

    if (tok == NULL || !kira_acl_cap_mask_valid(desired_caps) ||
        tok->group_count > KIRA_L3_MAX_GROUPS ||
        tok->restricted_sid_count > KIRA_L3_MAX_RESTRICTED_SIDS ||
        arena->gate.acl.ace_count > KIRA_ACL_MAX_ACES ||
        arena->gate.sock_rule_count > KIRA_ACL_MAX_SOCK_RULES ||
        (int)tok->imp_level < (int)KIRA_L3_IMP_ANONYMOUS ||
        (int)tok->imp_level > (int)KIRA_L3_IMP_DELEGATION) {
        return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_INVALID,
                                      desired_caps, 0U, required_privs, 0ULL,
                                      path_hash, eval_flags, out_verdict);
    }

    if (tok->is_impersonating && tok->imp_level < KIRA_L3_IMP_IMPERSONATION) {
        return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_IMPERSONATION,
                                      desired_caps, 0U, required_privs, 0ULL,
                                      path_hash, eval_flags, out_verdict);
    }

    uint64_t effective_privs = tok->priv_present & tok->priv_enabled;
    uint64_t missing_privs = required_privs & ~effective_privs;
    if (missing_privs != 0ULL) {
        return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_PRIVILEGE,
                                      desired_caps, 0U, required_privs, missing_privs,
                                      path_hash, eval_flags, out_verdict);
    }

    uint32_t subject_ceiling = tok->restricted_mask & KIRA_ACL_CAP_ALL;
    if ((desired_caps & ~subject_ceiling) != 0U) {
        return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_RESTRICTED,
                                      desired_caps, 0U, required_privs, 0ULL,
                                      path_hash, eval_flags, out_verdict);
    }

    uint32_t granted_primary = 0U;
    kira_acl_decision_t dec = kira_l3_srm_eval_acl_pass(&arena->gate.acl, tok,
                                                        desired_caps, false,
                                                        &granted_primary);
    if (dec != KIRA_ACL_DECISION_ALLOW) {
        return kira_l3_srm_emit_proof(arena, tok, dec, desired_caps, 0U,
                                      required_privs, 0ULL, path_hash,
                                      eval_flags, out_verdict);
    }

    uint32_t effective_granted = granted_primary;
    if (tok->restricted_sid_count > 0U) {
        eval_flags |= KIRA_L3_SRM_FLAG_RESTRICTED_PASS;
        uint32_t granted_restricted = 0U;
        kira_acl_decision_t rdec = kira_l3_srm_eval_acl_pass(&arena->gate.acl, tok,
                                                             desired_caps, true,
                                                             &granted_restricted);
        if (rdec != KIRA_ACL_DECISION_ALLOW) {
            return kira_l3_srm_emit_proof(arena, tok, rdec, desired_caps, 0U,
                                          required_privs, 0ULL, path_hash,
                                          eval_flags, out_verdict);
        }
        effective_granted &= granted_restricted;
        if ((effective_granted & desired_caps) != desired_caps) {
            return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_RESTRICTED,
                                          desired_caps, 0U, required_privs, 0ULL,
                                          path_hash, eval_flags, out_verdict);
        }
    }

    if (opt_path != NULL) {
        char norm[KIRA_ACL_MAX_PATH_LEN];
        size_t norm_len = 0U;
        kira_acl_err_t rc = kira_acl_normalize_path(opt_path, norm, sizeof(norm), &norm_len);
        if (rc == KIRA_ACL_ERR_TRAVERSAL) {
            return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_TRAVERSAL,
                                          desired_caps, 0U, required_privs, 0ULL,
                                          path_hash, eval_flags, out_verdict);
        }
        if (rc != KIRA_ACL_OK) {
            return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_INVALID,
                                          desired_caps, 0U, required_privs, 0ULL,
                                          path_hash, eval_flags, out_verdict);
        }
        path_hash = kira_l3_srm_fnv1a_bytes(norm, norm_len, KIRA_L3_SRM_CHAIN_SEED);

        if (kira_acl_is_residual_denied_sock(norm, norm_len)) {
            return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK,
                                          desired_caps, 0U, required_privs, 0ULL,
                                          path_hash, eval_flags, out_verdict);
        }
        if ((arena->gate.gate_flags & KIRA_ACL_GATE_STRICT_PREF) != 0U) {
            kira_acl_decision_t pref_dec = kira_acl_check_pref_socket_path(
                tok->app_domain, sizeof(tok->app_domain), norm, norm_len);
            if (pref_dec != KIRA_ACL_DECISION_ALLOW) {
                return kira_l3_srm_emit_proof(arena, tok, pref_dec,
                                              desired_caps, 0U, required_privs, 0ULL,
                                              path_hash, eval_flags, out_verdict);
            }
        }
        if ((arena->gate.gate_flags & KIRA_ACL_GATE_NO_SYMLINKS) != 0U &&
            kira_acl_path_has_symlink(norm, norm_len)) {
            return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_SYMLINK,
                                          desired_caps, 0U, required_privs, 0ULL,
                                          path_hash, eval_flags, out_verdict);
        }

        uint32_t sock_caps = desired_caps & (KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_UNIX_BIND);
        if (sock_caps != 0U) {
            uint32_t path_denied = 0U;
            uint32_t path_allowed = 0U;
            for (uint8_t i = 0U; i < arena->gate.sock_rule_count; ++i) {
                const kira_acl_sock_rule_t *rule = &arena->gate.sock_rules[i];
                if (!kira_acl_effect_valid(rule->effect) ||
                    !kira_acl_cap_mask_valid(rule->cap_mask) ||
                    rule->prefix_len == 0U ||
                    rule->prefix_len >= KIRA_ACL_MAX_PATH_LEN ||
                    rule->prefix[0] != '/' ||
                    rule->prefix[rule->prefix_len] != '\0') {
                    return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_INVALID,
                                                  desired_caps, 0U, required_privs, 0ULL,
                                                  path_hash, eval_flags, out_verdict);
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
            if ((path_denied & sock_caps) != 0U) {
                return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_EXPLICIT,
                                              desired_caps, 0U, required_privs, 0ULL,
                                              path_hash, eval_flags, out_verdict);
            }
            if ((path_allowed & sock_caps) != sock_caps) {
                return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_DENY_DEFAULT,
                                              desired_caps, 0U, required_privs, 0ULL,
                                              path_hash, eval_flags, out_verdict);
            }
        }
    }

    return kira_l3_srm_emit_proof(arena, tok, KIRA_ACL_DECISION_ALLOW,
                                  desired_caps, effective_granted, required_privs,
                                  0ULL, path_hash, eval_flags, out_verdict);
}

/*
 * Truss contract: kira_l3_srm_verify_proof_chain
 *   requires:   arena == NULL or initialized kira_l3_srm_arena_t.
 *   ensures:    returns true iff arena is valid and every retained proof entry in the ring
 *               matches KIRA_L3_SRM_PROOF_MAGIC, monotonic seq, prev_hash chaining,
 *               recomputed FNV-1a entry_hash, and final arena->chain_hash.
 *   terminates: always (bounded by arena->proof_capacity).
 *   effects:    none (pure read-only verification).
 */
bool kira_l3_srm_verify_proof_chain(const kira_l3_srm_arena_t *arena) {
    if (arena == NULL || arena->magic != KIRA_L3_SRM_ARENA_MAGIC ||
        arena->proof_buf.ptr == NULL || arena->proof_capacity == 0U) {
        return false;
    }
    if (arena->total_proofs == 0ULL) {
        return arena->chain_hash == KIRA_L3_SRM_CHAIN_SEED;
    }

    const kira_l3_srm_proof_entry_t *ring =
        (const kira_l3_srm_proof_entry_t *)arena->proof_buf.ptr;
    uint64_t cap = (uint64_t)arena->proof_capacity;
    uint64_t count = (arena->total_proofs < cap) ? arena->total_proofs : cap;
    uint64_t first_seq = arena->total_proofs - count;
    uint64_t expected_prev = (first_seq == 0ULL) ? KIRA_L3_SRM_CHAIN_SEED : 0ULL;

    for (uint64_t i = 0ULL; i < count; ++i) {
        uint64_t seq = first_seq + i;
        size_t idx = (size_t)(seq % cap);
        const kira_l3_srm_proof_entry_t *e = &ring[idx];
        if (e->magic != KIRA_L3_SRM_PROOF_MAGIC || e->seq != seq) {
            return false;
        }
        if ((i > 0ULL || first_seq == 0ULL) && e->prev_hash != expected_prev) {
            return false;
        }
        if (kira_l3_srm_hash_proof_entry(e) != e->entry_hash) {
            return false;
        }
        expected_prev = e->entry_hash;
    }
    return expected_prev == arena->chain_hash;
}

/* --------------------------------------------------------------------------
 * Study 157 Q4: Layer-3 Generation-Tagged Handle Namespace & Silo Directory
 *   - 2 MiB chained slabs (up to 64 slabs = 8,388,608 handles; no 4 MiB cap)
 *   - 16 B generation-tagged handle entries with O(1) cached granted_caps
 *   - 32 B directory entries with 37-bucket FNV-1a silo + shadow fallback
 *   - Monotonic dup attenuation, delayed-reuse FIFO, PROTECT_CLOSE, audit digest
 * -------------------------------------------------------------------------- */

#define KIRA_L3_HNS_MAGIC            0x4B484E31U /* 'KHN1' */
#define KIRA_L3_HNS_DIR_BUCKETS      37U
#define KIRA_L3_HNS_SLAB_BYTES       KIRA_HUGEPAGE_SIZE
#define KIRA_L3_HNS_LEVEL_CODE_MASK  3U
#define KIRA_L3_HNS_MAX_SLABS        64U
#define KIRA_L3_HNS_REUSE_FIFO_CAP   64U
#define KIRA_L3_HNS_INVALID_IDX      UINT32_MAX

#define KIRA_L3_HFLAG_LIVE           (1U << 0)
#define KIRA_L3_HFLAG_PROTECT_CLOSE  (1U << 1)
#define KIRA_L3_HFLAG_INHERIT        (1U << 2)
#define KIRA_L3_HFLAG_AUDIT_CLOSE    (1U << 3)
#define KIRA_L3_HFLAG_VALID_MASK     0x0FU

#define KIRA_L3_DIR_FLAG_LIVE        (1U << 0)
#define KIRA_L3_DIR_FLAG_SHADOW      (1U << 1)

#define KIRA_L3_HNS_OP_OPEN          1U
#define KIRA_L3_HNS_OP_CHECK         2U
#define KIRA_L3_HNS_OP_DUP           3U
#define KIRA_L3_HNS_OP_CLOSE         4U
#define KIRA_L3_HNS_OP_EPOCH         5U
#define KIRA_L3_HNS_OP_DIR_BIND      6U
#define KIRA_L3_HNS_OP_DIR_LOOKUP    7U

typedef uint64_t kira_l3_handle_t;

typedef struct {
    uint32_t obj_id;       /* Target object identifier */
    uint32_t granted_caps; /* O(1) cached effective capability mask */
    uint32_t gen;          /* Generation tag (matches handle upper 32 bits) */
    uint16_t token_epoch;  /* Token epoch at which granted_caps was cached */
    uint16_t flags;        /* KIRA_L3_HFLAG_* */
} kira_l3_handle_entry_t;

typedef struct {
    uint64_t name_hash;    /* FNV-1a 64-bit hash of object name */
    uint32_t obj_id;       /* Target object identifier */
    uint32_t silo_id;      /* Silo namespace ID (0 = global/shadow) */
    uint32_t next_idx;     /* Next directory entry index or INVALID_IDX */
    uint32_t flags;        /* KIRA_L3_DIR_FLAG_* */
    uint32_t ref_count;    /* Live binding reference count */
    uint32_t reserved;     /* Reserved for future attributes */
} kira_l3_dir_entry_t;

#define KIRA_L3_HNS_ENTRIES_PER_SLAB \
    ((uint32_t)(KIRA_L3_HNS_SLAB_BYTES / sizeof(kira_l3_handle_entry_t)))

typedef struct {
    uint32_t        magic;
    uint32_t        slab_count;
    uint32_t        bump_next;
    uint32_t        live_count;
    uint32_t        dir_capacity;
    uint32_t        dir_used;
    uint32_t        token_epoch;
    uint32_t        prior_denies;
    uint32_t        reuse_head;
    uint32_t        reuse_tail;
    uint32_t        reuse_count;
    uint32_t        reuse_fifo[KIRA_L3_HNS_REUSE_FIFO_CAP];
    uint32_t        dir_buckets[KIRA_L3_HNS_DIR_BUCKETS];
    uint32_t        shadow_buckets[KIRA_L3_HNS_DIR_BUCKETS];
    kira_huge_buf_t slabs[KIRA_L3_HNS_MAX_SLABS];
    kira_huge_buf_t dir_slab;
    uint64_t        audit_digest;
    uint64_t        audit_seq;
} kira_l3_handle_ns_t;

_Static_assert(sizeof(kira_l3_handle_entry_t) == 16U,
               "kira_l3_handle_entry_t must be 16 bytes");
_Static_assert(sizeof(kira_l3_dir_entry_t) == 32U,
               "kira_l3_dir_entry_t must be 32 bytes");
_Static_assert(sizeof(kira_l3_handle_ns_t) < 65536U,
               "kira_l3_handle_ns_t must fit under 64 KiB");

/*
 * Truss contract: kira_l3_handle_make
 *   requires:   true.
 *   ensures:    packs 32-bit gen (high) and 32-bit slot (low) into a 64-bit handle.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline kira_l3_handle_t kira_l3_handle_make(uint32_t slot, uint32_t gen) {
    return ((uint64_t)gen << 32) | (uint64_t)slot;
}

/*
 * Truss contract: kira_l3_handle_slot
 *   requires:   true.
 *   ensures:    extracts lower 32-bit slot index from 64-bit handle h.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline uint32_t kira_l3_handle_slot(kira_l3_handle_t h) {
    return (uint32_t)(h & 0xFFFFFFFFULL);
}

/*
 * Truss contract: kira_l3_handle_gen
 *   requires:   true.
 *   ensures:    extracts upper 32-bit generation counter from 64-bit handle h.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline uint32_t kira_l3_handle_gen(kira_l3_handle_t h) {
    return (uint32_t)(h >> 32);
}

/*
 * Truss contract: kira_l3_next_gen
 *   requires:   true.
 *   ensures:    returns (gen + 1) mod 2^32, skipping 0 so valid generations are non-zero.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline uint32_t kira_l3_next_gen(uint32_t gen) {
    uint32_t next = gen + 1U;
    return (next == 0U) ? 1U : next;
}

/*
 * Truss contract: kira_l3_hns_audit_step
 *   requires:   ns != NULL.
 *   ensures:    folds (op, handle, obj_id, caps, decision, seq, score) into
 *               ns->audit_digest via FNV-1a64 and returns 0-float INT8 anomaly score.
 *   terminates: always (O(1)).
 *   effects:    mutates ns->audit_digest, ns->audit_seq, and ns->prior_denies on deny.
 */
static int8_t kira_l3_hns_audit_step(kira_l3_handle_ns_t *ns,
                                     uint32_t op,
                                     kira_l3_handle_t handle,
                                     uint32_t obj_id,
                                     uint32_t caps,
                                     kira_acl_decision_t dec) {
    int8_t score = kira_acl_score_anomaly_i8(dec, ns->prior_denies);
    if (dec != KIRA_ACL_DECISION_ALLOW && ns->prior_denies < UINT32_MAX) {
        ns->prior_denies++;
    }
    struct {
        uint64_t seq;
        uint64_t handle;
        uint32_t op;
        uint32_t obj_id;
        uint32_t caps;
        int32_t  dec;
        int8_t   score;
        uint8_t  pad[7];
    } rec;
    memset(&rec, 0, sizeof(rec));
    rec.seq = ns->audit_seq++;
    rec.handle = handle;
    rec.op = op;
    rec.obj_id = obj_id;
    rec.caps = caps;
    rec.dec = (int32_t)dec;
    rec.score = score;
    ns->audit_digest = kira_l3_srm_fnv1a_bytes(&rec, sizeof(rec), ns->audit_digest);
    return score;
}

/*
 * Truss contract: kira_l3_hns_grow_slab
 *   requires:   ns != NULL.
 *   ensures:    allocates one 2 MiB slab via kira_huge_alloc up to KIRA_L3_HNS_MAX_SLABS.
 *   terminates: always (O(1) mmap + madvise).
 *   effects:    appends slab to ns->slabs[] and increments ns->slab_count.
 */
static bool kira_l3_hns_grow_slab(kira_l3_handle_ns_t *ns) {
    if (ns->slab_count >= KIRA_L3_HNS_MAX_SLABS) {
        return false;
    }
    kira_huge_buf_t slab;
    if (!kira_huge_alloc(KIRA_L3_HNS_SLAB_BYTES, true, &slab)) {
        return false;
    }
    ns->slabs[ns->slab_count++] = slab;
    return true;
}

/*
 * Truss contract: kira_l3_hns_entry_ptr
 *   requires:   ns != NULL.
 *   ensures:    returns pointer to entry at slot if its slab is allocated, else NULL.
 *   terminates: always (O(1)).
 *   effects:    none (read-only slab index calculation).
 */
static kira_l3_handle_entry_t *kira_l3_hns_entry_ptr(const kira_l3_handle_ns_t *ns,
                                                     uint32_t slot) {
    uint32_t slab_idx = slot / KIRA_L3_HNS_ENTRIES_PER_SLAB;
    uint32_t entry_idx = slot % KIRA_L3_HNS_ENTRIES_PER_SLAB;
    if (slab_idx >= ns->slab_count || ns->slabs[slab_idx].ptr == NULL) {
        return NULL;
    }
    kira_l3_handle_entry_t *base = (kira_l3_handle_entry_t *)ns->slabs[slab_idx].ptr;
    return &base[entry_idx];
}

/*
 * Truss contract: kira_l3_hns_init
 *   requires:   ns != NULL.
 *   ensures:    zeroes *ns, initializes bucket heads, allocates initial handle and dir slabs,
 *               sets magic/token_epoch/audit_digest; returns KIRA_ACL_OK or error.
 *   terminates: always (bounded by KIRA_L3_HNS_DIR_BUCKETS).
 *   effects:    mutates *ns and allocates 2 MiB slabs via kira_huge_alloc.
 */
static kira_acl_err_t kira_l3_hns_init(kira_l3_handle_ns_t *ns) {
    if (ns == NULL) {
        return KIRA_ACL_ERR_ARGS;
    }
    memset(ns, 0, sizeof(*ns));
    for (uint32_t i = 0U; i < KIRA_L3_HNS_DIR_BUCKETS; ++i) {
        ns->dir_buckets[i] = KIRA_L3_HNS_INVALID_IDX;
        ns->shadow_buckets[i] = KIRA_L3_HNS_INVALID_IDX;
    }
    if (!kira_l3_hns_grow_slab(ns)) {
        return KIRA_ACL_ERR_FULL;
    }
    if (!kira_huge_alloc(KIRA_L3_HNS_SLAB_BYTES, true, &ns->dir_slab)) {
        kira_huge_free(&ns->slabs[0]);
        ns->slab_count = 0U;
        return KIRA_ACL_ERR_FULL;
    }
    ns->magic = KIRA_L3_HNS_MAGIC;
    ns->dir_capacity = (uint32_t)(KIRA_L3_HNS_SLAB_BYTES / sizeof(kira_l3_dir_entry_t));
    ns->token_epoch = 1U;
    ns->audit_digest = KIRA_L3_SRM_CHAIN_SEED;
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_hns_destroy
 *   requires:   ns == NULL or initialized kira_l3_handle_ns_t.
 *   ensures:    frees all allocated slabs and zeroes *ns (no-op if ns == NULL).
 *   terminates: always (bounded by KIRA_L3_HNS_MAX_SLABS).
 *   effects:    releases slab mappings and zeroes *ns.
 */
static void kira_l3_hns_destroy(kira_l3_handle_ns_t *ns) {
    if (ns == NULL) {
        return;
    }
    for (uint32_t i = 0U; i < ns->slab_count && i < KIRA_L3_HNS_MAX_SLABS; ++i) {
        kira_huge_free(&ns->slabs[i]);
    }
    kira_huge_free(&ns->dir_slab);
    memset(ns, 0, sizeof(*ns));
}

/*
 * Truss contract: kira_l3_hns_alloc_slot
 *   requires:   ns != NULL, out_slot != NULL.
 *   ensures:    assigns a reusable or freshly bumped slot index to *out_slot without
 *               integer overflow; returns KIRA_ACL_OK, KIRA_ACL_ERR_ARGS, or KIRA_ACL_ERR_FULL.
 *   terminates: always (O(1)).
 *   effects:    mutates reuse FIFO or bump_next, and may append one slab.
 */
static kira_acl_err_t kira_l3_hns_alloc_slot(kira_l3_handle_ns_t *ns,
                                             uint32_t *out_slot) {
    if (ns == NULL || out_slot == NULL) {
        return KIRA_ACL_ERR_ARGS;
    }
    if (ns->reuse_count >= KIRA_L3_HNS_REUSE_FIFO_CAP) {
        uint32_t slot = ns->reuse_fifo[ns->reuse_head];
        ns->reuse_head = (ns->reuse_head + 1U) % KIRA_L3_HNS_REUSE_FIFO_CAP;
        ns->reuse_count--;
        *out_slot = slot;
        return KIRA_ACL_OK;
    }
    if (ns->slab_count > (UINT32_MAX / KIRA_L3_HNS_ENTRIES_PER_SLAB)) {
        return KIRA_ACL_ERR_FULL;
    }
    uint32_t capacity = ns->slab_count * KIRA_L3_HNS_ENTRIES_PER_SLAB;
    if (ns->bump_next >= capacity) {
        if (!kira_l3_hns_grow_slab(ns)) {
            if (ns->reuse_count > 0U) {
                uint32_t slot = ns->reuse_fifo[ns->reuse_head];
                ns->reuse_head = (ns->reuse_head + 1U) % KIRA_L3_HNS_REUSE_FIFO_CAP;
                ns->reuse_count--;
                *out_slot = slot;
                return KIRA_ACL_OK;
            }
            return KIRA_ACL_ERR_FULL;
        }
    }
    *out_slot = ns->bump_next++;
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_hns_open
 *   requires:   ns initialized, out_handle != NULL, flags within KIRA_L3_HFLAG_VALID_MASK,
 *               granted_caps valid capability mask.
 *   ensures:    allocates a slot with bumped non-zero generation, stores metadata,
 *               writes packed handle to *out_handle, and records an audit step.
 *   terminates: always (O(1)).
 *   effects:    mutates handle entry table, live_count, audit_digest, and *out_handle.
 */
static kira_acl_err_t kira_l3_hns_open(kira_l3_handle_ns_t *ns,
                                       uint32_t obj_id,
                                       uint32_t granted_caps,
                                       uint16_t flags,
                                       kira_l3_handle_t *out_handle) {
    if (ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC || out_handle == NULL ||
        (flags & ~KIRA_L3_HFLAG_VALID_MASK) != 0U ||
        !kira_acl_cap_mask_valid(granted_caps)) {
        return KIRA_ACL_ERR_ARGS;
    }
    uint32_t slot = 0U;
    kira_acl_err_t rc = kira_l3_hns_alloc_slot(ns, &slot);
    if (rc != KIRA_ACL_OK) {
        return rc;
    }
    kira_l3_handle_entry_t *e = kira_l3_hns_entry_ptr(ns, slot);
    if (e == NULL) {
        return KIRA_ACL_ERR_FULL;
    }
    e->gen = kira_l3_next_gen(e->gen);
    e->obj_id = obj_id;
    e->granted_caps = granted_caps & KIRA_ACL_CAP_ALL;
    e->token_epoch = (uint16_t)(ns->token_epoch & 0xFFFFU);
    e->flags = (uint16_t)(flags | KIRA_L3_HFLAG_LIVE);
    ns->live_count++;

    kira_l3_handle_t h = kira_l3_handle_make(slot, e->gen);
    *out_handle = h;
    (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_OPEN, h, obj_id,
                                 e->granted_caps, KIRA_ACL_DECISION_ALLOW);
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_hns_check
 *   requires:   ns initialized, desired_caps valid non-zero mask.
 *   ensures:    O(1) fast path when entry->token_epoch matches ns->token_epoch.
 *               On epoch mismatch, re-evaluates via SRM if srm_opt && tok_opt
 *               (monotonically attenuating cached granted_caps); otherwise fails closed.
 *   terminates: always (O(1) on cache hit).
 *   effects:    may refresh cached granted_caps/token_epoch; updates audit_digest on deny.
 */
static kira_acl_decision_t kira_l3_hns_check(kira_l3_handle_ns_t *ns,
                                             kira_l3_handle_t handle,
                                             uint32_t desired_caps,
                                             kira_l3_srm_arena_t *srm_opt,
                                             const kira_l3_token_t *tok_opt,
                                             uint32_t *out_caps) {
    if (out_caps != NULL) {
        *out_caps = 0U;
    }
    if (ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC ||
        !kira_acl_cap_mask_valid(desired_caps)) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    uint32_t slot = kira_l3_handle_slot(handle);
    uint32_t gen = kira_l3_handle_gen(handle);
    if (gen == 0U || slot >= ns->bump_next) {
        (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CHECK, handle, 0U,
                                     desired_caps, KIRA_ACL_DECISION_DENY_INVALID);
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    kira_l3_handle_entry_t *e = kira_l3_hns_entry_ptr(ns, slot);
    if (e == NULL || (e->flags & KIRA_L3_HFLAG_LIVE) == 0U || e->gen != gen) {
        (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CHECK, handle, 0U,
                                     desired_caps, KIRA_ACL_DECISION_DENY_INVALID);
        return KIRA_ACL_DECISION_DENY_INVALID;
    }

    uint16_t cur_epoch = (uint16_t)(ns->token_epoch & 0xFFFFU);
    if (e->token_epoch != cur_epoch) {
        if (srm_opt == NULL || tok_opt == NULL) {
            (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CHECK, handle, e->obj_id,
                                         desired_caps, KIRA_ACL_DECISION_DENY_INVALID);
            return KIRA_ACL_DECISION_DENY_INVALID;
        }
        kira_l3_srm_verdict_t verdict;
        kira_acl_decision_t sdec = kira_l3_srm_evaluate(srm_opt, tok_opt, desired_caps,
                                                        KIRA_L3_PRIV_NONE, NULL, &verdict);
        if (sdec != KIRA_ACL_DECISION_ALLOW) {
            (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CHECK, handle, e->obj_id,
                                         desired_caps, sdec);
            return sdec;
        }
        e->granted_caps &= verdict.granted_caps;
        e->token_epoch = cur_epoch;
    }

    if (out_caps != NULL) {
        *out_caps = e->granted_caps;
    }
    if ((e->granted_caps & desired_caps) != desired_caps) {
        (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CHECK, handle, e->obj_id,
                                     desired_caps, KIRA_ACL_DECISION_DENY_DEFAULT);
        return KIRA_ACL_DECISION_DENY_DEFAULT;
    }
    return KIRA_ACL_DECISION_ALLOW;
}

/*
 * Truss contract: kira_l3_hns_dup
 *   requires:   ns initialized, out_handle != NULL, req_caps valid capability mask,
 *               extra_flags within KIRA_L3_HFLAG_VALID_MASK.
 *   ensures:    checks src_handle for req_caps, monotonically attenuates capabilities,
 *               preserves KIRA_L3_HFLAG_PROTECT_CLOSE, opens new handle, and audits.
 *   terminates: always (O(1)).
 *   effects:    allocates new handle slot, updates audit_digest, writes *out_handle.
 */
static kira_acl_decision_t kira_l3_hns_dup(kira_l3_handle_ns_t *ns,
                                           kira_l3_handle_t src_handle,
                                           uint32_t req_caps,
                                           uint16_t extra_flags,
                                           kira_l3_handle_t *out_handle) {
    if (out_handle == NULL || ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC ||
        !kira_acl_cap_mask_valid(req_caps) ||
        (extra_flags & ~KIRA_L3_HFLAG_VALID_MASK) != 0U) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    *out_handle = 0ULL;
    uint32_t src_caps = 0U;
    kira_acl_decision_t cdec = kira_l3_hns_check(ns, src_handle, req_caps,
                                                 NULL, NULL, &src_caps);
    if (cdec != KIRA_ACL_DECISION_ALLOW) {
        (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_DUP, src_handle, 0U,
                                     req_caps, cdec);
        return cdec;
    }
    kira_l3_handle_entry_t *src = kira_l3_hns_entry_ptr(ns, kira_l3_handle_slot(src_handle));
    if (src == NULL || (req_caps & ~src_caps) != 0U) {
        return KIRA_ACL_DECISION_DENY_RESTRICTED;
    }
    uint32_t atten_caps = src_caps & req_caps;
    uint16_t dup_flags = (uint16_t)((src->flags & KIRA_L3_HFLAG_PROTECT_CLOSE) |
                                    extra_flags);
    kira_acl_err_t rc = kira_l3_hns_open(ns, src->obj_id, atten_caps, dup_flags, out_handle);
    if (rc != KIRA_ACL_OK) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_DUP, *out_handle, src->obj_id,
                                 atten_caps, KIRA_ACL_DECISION_ALLOW);
    return KIRA_ACL_DECISION_ALLOW;
}

/*
 * Truss contract: kira_l3_hns_close
 *   requires:   ns initialized.
 *   ensures:    validates handle slot/generation and rejects handles with PROTECT_CLOSE;
 *               otherwise clears entry, bumps generation, queues slot for FIFO reuse, and audits.
 *   terminates: always (O(1)).
 *   effects:    mutates entry metadata, live_count, reuse FIFO, and audit_digest.
 */
static kira_acl_decision_t kira_l3_hns_close(kira_l3_handle_ns_t *ns,
                                             kira_l3_handle_t handle) {
    if (ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    uint32_t slot = kira_l3_handle_slot(handle);
    uint32_t gen = kira_l3_handle_gen(handle);
    if (gen == 0U || slot >= ns->bump_next) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    kira_l3_handle_entry_t *e = kira_l3_hns_entry_ptr(ns, slot);
    if (e == NULL || (e->flags & KIRA_L3_HFLAG_LIVE) == 0U || e->gen != gen) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    if ((e->flags & KIRA_L3_HFLAG_PROTECT_CLOSE) != 0U) {
        (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CLOSE, handle, e->obj_id,
                                     e->granted_caps, KIRA_ACL_DECISION_DENY_EXPLICIT);
        return KIRA_ACL_DECISION_DENY_EXPLICIT;
    }

    uint32_t obj_id = e->obj_id;
    e->flags = 0U;
    e->granted_caps = 0U;
    e->gen = kira_l3_next_gen(e->gen);
    if (ns->live_count > 0U) {
        ns->live_count--;
    }

    if (ns->reuse_count == KIRA_L3_HNS_REUSE_FIFO_CAP) {
        ns->reuse_head = (ns->reuse_head + 1U) % KIRA_L3_HNS_REUSE_FIFO_CAP;
        ns->reuse_count--;
    }
    ns->reuse_fifo[ns->reuse_tail] = slot;
    ns->reuse_tail = (ns->reuse_tail + 1U) % KIRA_L3_HNS_REUSE_FIFO_CAP;
    ns->reuse_count++;

    (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_CLOSE, handle, obj_id,
                                 0U, KIRA_ACL_DECISION_ALLOW);
    return KIRA_ACL_DECISION_ALLOW;
}

/*
 * Truss contract: kira_l3_hns_invalidate_epoch
 *   requires:   ns initialized (no-op if NULL or bad magic).
 *   ensures:    advances ns->token_epoch skipping 0 modulo 2^16; on 16-bit
 *               wraparound, zeroes all allocated entries' cached token_epoch
 *               so stale handles can never silently match a recycled epoch.
 *   terminates: always (O(1) steady-state; O(bump_next) on wraparound).
 *   effects:    mutates ns->token_epoch, audit state, and cached epochs on wrap.
 */
static void kira_l3_hns_invalidate_epoch(kira_l3_handle_ns_t *ns) {
    if (ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC) {
        return;
    }
    ns->token_epoch++;
    if ((ns->token_epoch & 0xFFFFU) == 0U) {
        ns->token_epoch++;
        for (uint32_t s = 0U; s < ns->bump_next; ++s) {
            kira_l3_handle_entry_t *e = kira_l3_hns_entry_ptr(ns, s);
            if (e != NULL) {
                e->token_epoch = 0U;
            }
        }
    }
    (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_EPOCH, 0ULL,
                                 ns->token_epoch, 0U, KIRA_ACL_DECISION_ALLOW);
}

/*
 * Truss contract: kira_l3_hns_dir_bind
 *   requires:   ns initialized, name non-empty NUL-terminated string.
 *   ensures:    binds (silo_id, hash(name)) -> obj_id in primary or shadow
 *               bucket if capacity permits; otherwise returns KIRA_ACL_ERR_ARGS.
 *   terminates: always (O(strlen(name))).
 *   effects:    appends one dir entry to ns->dir_slab and updates audit digest.
 */
static kira_acl_err_t kira_l3_hns_dir_bind(kira_l3_handle_ns_t *ns,
                                           uint32_t silo_id,
                                           const char *name,
                                           uint32_t obj_id,
                                           bool is_shadow) {
    if (ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC || name == NULL ||
        name[0] == '\0' || ns->dir_slab.ptr == NULL ||
        ns->dir_used >= ns->dir_capacity) {
        return KIRA_ACL_ERR_ARGS;
    }
    uint64_t hash = kira_l3_srm_fnv1a_bytes(name, strlen(name), KIRA_L3_SRM_CHAIN_SEED);
    uint32_t bucket = (uint32_t)(hash % (uint64_t)KIRA_L3_HNS_DIR_BUCKETS);
    uint32_t *heads = is_shadow ? ns->shadow_buckets : ns->dir_buckets;

    uint32_t idx = ns->dir_used++;
    kira_l3_dir_entry_t *entries = (kira_l3_dir_entry_t *)ns->dir_slab.ptr;
    kira_l3_dir_entry_t *de = &entries[idx];
    de->name_hash = hash;
    de->obj_id = obj_id;
    de->silo_id = silo_id;
    de->next_idx = heads[bucket];
    de->flags = KIRA_L3_DIR_FLAG_LIVE | (is_shadow ? KIRA_L3_DIR_FLAG_SHADOW : 0U);
    de->ref_count = 1U;
    de->reserved = 0U;
    heads[bucket] = idx;

    (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_DIR_BIND, 0ULL,
                                 obj_id, silo_id, KIRA_ACL_DECISION_ALLOW);
    return KIRA_ACL_OK;
}

/*
 * Truss contract: kira_l3_hns_dir_lookup
 *   requires:   ns initialized, name non-empty NUL-terminated string.
 *   ensures:    returns true and populates out_obj_id/out_from_shadow iff a live
 *               matching primary (same silo_id) or shadow entry is found; fails
 *               closed on invalid args or dir_used > dir_capacity.
 *   terminates: always (bounded by ns->dir_used per chain walk).
 *   effects:    updates audit digest on match; writes optional outputs.
 */
static bool kira_l3_hns_dir_lookup(kira_l3_handle_ns_t *ns,
                                   uint32_t silo_id,
                                   const char *name,
                                   uint32_t *out_obj_id,
                                   bool *out_from_shadow) {
    if (out_obj_id != NULL) {
        *out_obj_id = 0U;
    }
    if (out_from_shadow != NULL) {
        *out_from_shadow = false;
    }
    if (ns == NULL || ns->magic != KIRA_L3_HNS_MAGIC || name == NULL ||
        name[0] == '\0' || ns->dir_slab.ptr == NULL ||
        ns->dir_used > ns->dir_capacity) {
        return false;
    }
    uint64_t hash = kira_l3_srm_fnv1a_bytes(name, strlen(name), KIRA_L3_SRM_CHAIN_SEED);
    uint32_t bucket = (uint32_t)(hash % (uint64_t)KIRA_L3_HNS_DIR_BUCKETS);
    const kira_l3_dir_entry_t *entries = (const kira_l3_dir_entry_t *)ns->dir_slab.ptr;

    uint32_t steps = 0U;
    for (uint32_t idx = ns->dir_buckets[bucket];
         idx != KIRA_L3_HNS_INVALID_IDX && idx < ns->dir_used && steps < ns->dir_used;
         idx = entries[idx].next_idx, ++steps) {
        const kira_l3_dir_entry_t *de = &entries[idx];
        if ((de->flags & KIRA_L3_DIR_FLAG_LIVE) != 0U &&
            de->silo_id == silo_id && de->name_hash == hash) {
            if (out_obj_id != NULL) {
                *out_obj_id = de->obj_id;
            }
            (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_DIR_LOOKUP, 0ULL,
                                         de->obj_id, silo_id, KIRA_ACL_DECISION_ALLOW);
            return true;
        }
    }

    steps = 0U;
    for (uint32_t idx = ns->shadow_buckets[bucket];
         idx != KIRA_L3_HNS_INVALID_IDX && idx < ns->dir_used && steps < ns->dir_used;
         idx = entries[idx].next_idx, ++steps) {
        const kira_l3_dir_entry_t *de = &entries[idx];
        if ((de->flags & KIRA_L3_DIR_FLAG_LIVE) != 0U &&
            (de->flags & KIRA_L3_DIR_FLAG_SHADOW) != 0U &&
            de->name_hash == hash) {
            if (out_obj_id != NULL) {
                *out_obj_id = de->obj_id;
            }
            if (out_from_shadow != NULL) {
                *out_from_shadow = true;
            }
            (void)kira_l3_hns_audit_step(ns, KIRA_L3_HNS_OP_DIR_LOOKUP, 0ULL,
                                         de->obj_id, silo_id, KIRA_ACL_DECISION_ALLOW);
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Layer-3 Unified MIC + PRIVILEGE_SET (ANY/ALL) + 0-float INT8 Guard Policy
 * -------------------------------------------------------------------------- */

#define KIRA_L3_PRIV_MODE_ALL       0U
#define KIRA_L3_PRIV_MODE_ANY       1U
#define KIRA_L3_GUARD_MAX_DIM       32U
#define KIRA_L3_GUARD_FAIL_CLOSED   ((int8_t)127)

#define KIRA_L3_POLICY_FLAG_MIC     (1U << 0)
#define KIRA_L3_POLICY_FLAG_PRIV    (1U << 1)
#define KIRA_L3_POLICY_FLAG_GUARD   (1U << 2)
#define KIRA_L3_POLICY_FLAG_VALID   (KIRA_L3_POLICY_FLAG_MIC | \
                                     KIRA_L3_POLICY_FLAG_PRIV | \
                                     KIRA_L3_POLICY_FLAG_GUARD)

typedef struct {
    uint64_t      required_privs;  /* Privilege bitmask to satisfy */
    const int8_t *guard_feat;      /* Optional INT8 feature vector */
    const int8_t *guard_wt;        /* Optional INT8 weight vector */
    uint32_t      obj_mic_policy;  /* KIRA_L3_MIC_* policy bits */
    uint16_t      subj_il;         /* kira_l3_integrity_level_t */
    uint16_t      obj_il;          /* kira_l3_integrity_level_t */
    uint8_t       priv_mode;       /* KIRA_L3_PRIV_MODE_ALL or ANY */
    uint8_t       guard_dim;       /* Vector length [0..KIRA_L3_GUARD_MAX_DIM] */
    int8_t        guard_threshold; /* Deny if score >= threshold (<= 126) */
    uint8_t       flags;           /* KIRA_L3_POLICY_FLAG_* */
    uint32_t      reserved;        /* Explicit padding (zero) */
} kira_l3_policy_ctx_t;

typedef struct {
    uint64_t used_privs;    /* Satisfied privilege bitmask used for access */
    uint64_t missing_privs; /* Unsatisfied required privilege bits */
    uint64_t proof_seq;     /* Chained proof sequence number */
    uint64_t proof_hash;    /* Chained proof FNV-1a digest */
    int32_t  decision;      /* kira_acl_decision_t */
    uint32_t granted_caps;  /* Effective granted capability mask */
    uint32_t epoch_seen;    /* Handle namespace token_epoch snapshot */
    int8_t   anomaly_score; /* 0-float INT8 anomaly score [0..127] */
    int8_t   guard_score;   /* 0-float INT8 dot guard [0..126] or 127 fail-closed */
    uint8_t  mic_checked;   /* 1 iff MIC check executed */
    uint8_t  priv_checked;  /* 1 iff PRIVILEGE_SET check executed */
    uint8_t  guard_checked; /* 1 iff INT8 dot guard executed */
    uint8_t  restricted_ok; /* 1 iff restricted_sids pass executed */
    uint8_t  unix_gate_ok;  /* 1 iff AF_UNIX gate executed */
    uint8_t  reserved;      /* Explicit padding (zero) */
    uint32_t reserved2;     /* Explicit padding (zero) */
} kira_l3_srm_policy_verdict_t;

_Static_assert(sizeof(kira_l3_policy_ctx_t) <= 40U,
               "kira_l3_policy_ctx_t must be <= 40 bytes");
_Static_assert(sizeof(kira_l3_srm_policy_verdict_t) <= 64U,
               "kira_l3_srm_policy_verdict_t must be <= 64 bytes");

/*
 * Truss contract: kira_l3_srm_guard_dot_i8
 *   requires:   features != NULL && weights != NULL && 1 <= dim <= KIRA_L3_GUARD_MAX_DIM.
 *   ensures:    0-float INT8xINT8 dot product clamped to [0..126] for valid inputs;
 *               returns KIRA_L3_GUARD_FAIL_CLOSED (127) on NULL or invalid dim.
 *   terminates: always (bounded by KIRA_L3_GUARD_MAX_DIM).
 *   effects:    none (pure).
 */
static int8_t kira_l3_srm_guard_dot_i8(const int8_t *features,
                                       const int8_t *weights,
                                       uint8_t dim) {
    if (features == NULL || weights == NULL ||
        dim == 0U || dim > KIRA_L3_GUARD_MAX_DIM) {
        return KIRA_L3_GUARD_FAIL_CLOSED;
    }
    int32_t acc = 0;
    for (uint8_t i = 0U; i < dim; ++i) {
        acc += (int32_t)features[i] * (int32_t)weights[i];
    }
    if (acc < 0) {
        return 0;
    }
    if (acc > 126) {
        return 126;
    }
    return (int8_t)acc;
}

/*
 * Truss contract: kira_l3_srm_check_privileges
 *   requires:   tok != NULL, mode in {KIRA_L3_PRIV_MODE_ALL, KIRA_L3_PRIV_MODE_ANY}.
 *   ensures:    evaluates effective privileges (priv_present & priv_enabled) against
 *               required_privs under ALL or ANY semantics; populates *out_used_privs
 *               with the matched bits on pass and *out_missing_privs on fail.
 *   terminates: always (O(1)).
 *   effects:    writes optional *out_used_privs and *out_missing_privs.
 */
static bool kira_l3_srm_check_privileges(const kira_l3_token_t *tok,
                                         uint64_t required_privs,
                                         uint8_t mode,
                                         uint64_t *out_used_privs,
                                         uint64_t *out_missing_privs) {
    if (out_used_privs != NULL) {
        *out_used_privs = 0ULL;
    }
    if (out_missing_privs != NULL) {
        *out_missing_privs = 0ULL;
    }
    if (tok == NULL ||
        (mode != KIRA_L3_PRIV_MODE_ALL && mode != KIRA_L3_PRIV_MODE_ANY)) {
        if (out_missing_privs != NULL) {
            *out_missing_privs = required_privs;
        }
        return false;
    }
    if (required_privs == KIRA_L3_PRIV_NONE) {
        return true;
    }
    uint64_t effective = tok->priv_present & tok->priv_enabled;
    uint64_t matched = required_privs & effective;
    if (mode == KIRA_L3_PRIV_MODE_ALL) {
        uint64_t missing = required_privs & ~effective;
        if (missing == 0ULL) {
            if (out_used_privs != NULL) {
                *out_used_privs = matched;
            }
            return true;
        }
        if (out_missing_privs != NULL) {
            *out_missing_privs = missing;
        }
        return false;
    }
    /* KIRA_L3_PRIV_MODE_ANY */
    if (matched != 0ULL) {
        if (out_used_privs != NULL) {
            *out_used_privs = matched;
        }
        return true;
    }
    if (out_missing_privs != NULL) {
        *out_missing_privs = required_privs;
    }
    return false;
}

/*
 * Truss contract: kira_l3_srm_evaluate_policy
 *   requires:   arena initialized, tok != NULL, ctx != NULL, valid desired_caps.
 *   ensures:    enforces impersonation floor, MIC (via kira_l3_srm_check_mic) BEFORE DACL,
 *               PRIVILEGE_SET (ALL/ANY + used_privs), 0-float INT8xINT8 guard (127 fail-closed),
 *               and delegates DACL / restricted_sids / AF_UNIX gate to kira_l3_srm_evaluate;
 *               snapshots opt_ns->token_epoch when opt_ns is initialized.
 *   terminates: always (bounded by ACL/group/restricted_sid/guard/path capacities).
 *   effects:    emits chained proof record into arena->proof_buf and writes *out_verdict if non-NULL.
 */
static kira_acl_decision_t kira_l3_srm_evaluate_policy(
    kira_l3_srm_arena_t *arena,
    const kira_l3_token_t *tok,
    const kira_l3_policy_ctx_t *ctx,
    uint32_t desired_caps,
    const char *opt_path,
    const kira_l3_handle_ns_t *opt_ns,
    kira_l3_srm_policy_verdict_t *out_verdict) {
    if (out_verdict != NULL) {
        memset(out_verdict, 0, sizeof(*out_verdict));
        out_verdict->decision = (int32_t)KIRA_ACL_DECISION_DENY_INVALID;
        out_verdict->guard_score = KIRA_L3_GUARD_FAIL_CLOSED;
    }
    if (arena == NULL || arena->magic != KIRA_L3_SRM_ARENA_MAGIC ||
        arena->proof_buf.ptr == NULL || arena->proof_capacity == 0U ||
        tok == NULL || ctx == NULL ||
        (ctx->flags & ~KIRA_L3_POLICY_FLAG_VALID) != 0U ||
        !kira_acl_cap_mask_valid(desired_caps)) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }

    uint32_t epoch_seen = (opt_ns != NULL && opt_ns->magic == KIRA_L3_HNS_MAGIC)
                              ? opt_ns->token_epoch
                              : 0U;
    uint64_t path_hash = 0ULL;
    uint8_t eval_flags = 0U;
    if (opt_path != NULL) {
        eval_flags |= KIRA_L3_SRM_FLAG_UNIX_GATE;
        path_hash = kira_l3_srm_fnv1a_bytes(opt_path, strlen(opt_path), KIRA_L3_SRM_CHAIN_SEED);
    }

    kira_l3_srm_verdict_t base_v;
    memset(&base_v, 0, sizeof(base_v));

    /* 1. Impersonation floor check */
    if (tok->is_impersonating && tok->imp_level < KIRA_L3_IMP_IMPERSONATION) {
        kira_acl_decision_t dec = kira_l3_srm_emit_proof(
            arena, tok, KIRA_ACL_DECISION_DENY_IMPERSONATION,
            desired_caps, 0U, ctx->required_privs, 0ULL,
            path_hash, eval_flags, &base_v);
        if (out_verdict != NULL) {
            out_verdict->decision = (int32_t)dec;
            out_verdict->epoch_seen = epoch_seen;
            out_verdict->anomaly_score = base_v.anomaly_score;
            out_verdict->proof_seq = base_v.proof_seq;
            out_verdict->proof_hash = base_v.proof_hash;
        }
        return dec;
    }

    /* 2. Mandatory Integrity Control (MIC) checked strictly BEFORE DACL */
    uint8_t mic_checked = 0U;
    if ((ctx->flags & KIRA_L3_POLICY_FLAG_MIC) != 0U) {
        mic_checked = 1U;
        eval_flags |= KIRA_L3_SRM_FLAG_MIC_CHECKED;
        kira_acl_decision_t mic_dec = kira_l3_srm_check_mic(
            (kira_l3_integrity_level_t)ctx->subj_il,
            (kira_l3_integrity_level_t)ctx->obj_il,
            ctx->obj_mic_policy,
            desired_caps);
        if (mic_dec != KIRA_ACL_DECISION_ALLOW) {
            int8_t mic_score = kira_l3_mic_score_anomaly_i8(mic_dec, arena->prior_denies);
            (void)kira_l3_srm_emit_proof(
                arena, tok, mic_dec,
                desired_caps, 0U, ctx->required_privs, 0ULL,
                path_hash, eval_flags, &base_v);
            if (out_verdict != NULL) {
                out_verdict->decision = (int32_t)mic_dec;
                out_verdict->epoch_seen = epoch_seen;
                out_verdict->anomaly_score = mic_score;
                out_verdict->mic_checked = mic_checked;
                out_verdict->proof_seq = base_v.proof_seq;
                out_verdict->proof_hash = base_v.proof_hash;
            }
            return mic_dec;
        }
    }

    /* 3. PRIVILEGE_SET (ALL / ANY) + used_privs bitmask */
    uint8_t priv_checked = 0U;
    uint64_t used_privs = 0ULL;
    uint64_t missing_privs = 0ULL;
    if ((ctx->flags & KIRA_L3_POLICY_FLAG_PRIV) != 0U) {
        priv_checked = 1U;
        if (!kira_l3_srm_check_privileges(tok, ctx->required_privs, ctx->priv_mode,
                                          &used_privs, &missing_privs)) {
            kira_acl_decision_t pdec = kira_l3_srm_emit_proof(
                arena, tok, KIRA_ACL_DECISION_DENY_PRIVILEGE,
                desired_caps, 0U, ctx->required_privs, missing_privs,
                path_hash, eval_flags, &base_v);
            if (out_verdict != NULL) {
                out_verdict->decision = (int32_t)pdec;
                out_verdict->missing_privs = missing_privs;
                out_verdict->epoch_seen = epoch_seen;
                out_verdict->anomaly_score = base_v.anomaly_score;
                out_verdict->mic_checked = mic_checked;
                out_verdict->priv_checked = priv_checked;
                out_verdict->proof_seq = base_v.proof_seq;
                out_verdict->proof_hash = base_v.proof_hash;
            }
            return pdec;
        }
    }

    /* 4. 0-float INT8xINT8 risk guard (127 = fail-closed) */
    uint8_t guard_checked = 0U;
    int8_t guard_score = 0;
    if ((ctx->flags & KIRA_L3_POLICY_FLAG_GUARD) != 0U) {
        guard_checked = 1U;
        guard_score = kira_l3_srm_guard_dot_i8(ctx->guard_feat, ctx->guard_wt, ctx->guard_dim);
        if (guard_score == KIRA_L3_GUARD_FAIL_CLOSED) {
            kira_acl_decision_t gdec = kira_l3_srm_emit_proof(
                arena, tok, KIRA_ACL_DECISION_DENY_INVALID,
                desired_caps, 0U, ctx->required_privs, 0ULL,
                path_hash, eval_flags, &base_v);
            if (out_verdict != NULL) {
                out_verdict->decision = (int32_t)gdec;
                out_verdict->used_privs = used_privs;
                out_verdict->epoch_seen = epoch_seen;
                out_verdict->anomaly_score = base_v.anomaly_score;
                out_verdict->guard_score = guard_score;
                out_verdict->mic_checked = mic_checked;
                out_verdict->priv_checked = priv_checked;
                out_verdict->guard_checked = guard_checked;
                out_verdict->proof_seq = base_v.proof_seq;
                out_verdict->proof_hash = base_v.proof_hash;
            }
            return gdec;
        }
        if (ctx->guard_threshold > 0 && guard_score >= ctx->guard_threshold) {
            kira_acl_decision_t gdec = kira_l3_srm_emit_proof(
                arena, tok, KIRA_ACL_DECISION_DENY_EXPLICIT,
                desired_caps, 0U, ctx->required_privs, 0ULL,
                path_hash, eval_flags, &base_v);
            if (out_verdict != NULL) {
                out_verdict->decision = (int32_t)gdec;
                out_verdict->used_privs = used_privs;
                out_verdict->epoch_seen = epoch_seen;
                out_verdict->anomaly_score = base_v.anomaly_score;
                out_verdict->guard_score = guard_score;
                out_verdict->mic_checked = mic_checked;
                out_verdict->priv_checked = priv_checked;
                out_verdict->guard_checked = guard_checked;
                out_verdict->proof_seq = base_v.proof_seq;
                out_verdict->proof_hash = base_v.proof_hash;
            }
            return gdec;
        }
    }

    /* 5. DACL + dual-pass restricted_sids + optional AF_UNIX gate */
    kira_acl_decision_t final_dec = kira_l3_srm_evaluate(
        arena, tok, desired_caps, KIRA_L3_PRIV_NONE, opt_path, &base_v);
    if (out_verdict != NULL) {
        out_verdict->decision = (int32_t)final_dec;
        out_verdict->granted_caps = base_v.granted_caps;
        out_verdict->used_privs = used_privs;
        out_verdict->missing_privs = base_v.missing_privs;
        out_verdict->epoch_seen = epoch_seen;
        out_verdict->anomaly_score = base_v.anomaly_score;
        out_verdict->guard_score = guard_score;
        out_verdict->mic_checked = mic_checked;
        out_verdict->priv_checked = priv_checked;
        out_verdict->guard_checked = guard_checked;
        out_verdict->restricted_ok = base_v.restricted_pass_checked ? 1U : 0U;
        out_verdict->unix_gate_ok = base_v.unix_gate_checked ? 1U : 0U;
        out_verdict->proof_seq = base_v.proof_seq;
        out_verdict->proof_hash = base_v.proof_hash;
    }
    return final_dec;
}

/* --------------------------------------------------------------------------
 * Layer-3 DENY_ONLY / LPAC / QUIET Flag Helpers & Landlock ABI v6 IPC Scope
 * -------------------------------------------------------------------------- */

#define KIRA_L3_TOK_FLAG_LPAC          (1U << 0) /* Opt-out of ALL_APP_PKGS (S-1-15-2-1) */
#define KIRA_L3_TOK_FLAG_DEBUG_ALLOWED (1U << 1) /* TCC-style debug attachment guard */
#define KIRA_L3_TOK_FLAG_VALID         (KIRA_L3_TOK_FLAG_LPAC | KIRA_L3_TOK_FLAG_DEBUG_ALLOWED)
#define KIRA_L3_TOK_SID_ALL_APP_PKGS   0x11500001U /* Sentinel for S-1-15-2-1 */

#define KIRA_ACL_RULE_QUIET            (1U << 0) /* Suppress repetitive deny audit logs */
#define KIRA_ACL_RULE_VALID_FLAGS      (KIRA_ACL_RULE_QUIET)

#define KIRA_L3_SCOPE_ABSTRACT_UNIX    (1U << 0) /* Landlock ABI v6 abstract AF_UNIX scope */
#define KIRA_L3_SCOPE_SIGNAL           (1U << 1) /* Landlock ABI v6 signal scope */
#define KIRA_L3_SCOPE_VALID_MASK       (KIRA_L3_SCOPE_ABSTRACT_UNIX | KIRA_L3_SCOPE_SIGNAL)

/*
 * Truss contract: kira_l3_grp_is_deny_only
 *   requires:   true (any 32-bit group attribute bitmask).
 *   ensures:    returns true iff KIRA_L3_GRP_DENY_ONLY is set in attrs.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline bool kira_l3_grp_is_deny_only(uint32_t attrs) {
    return (attrs & KIRA_L3_GRP_DENY_ONLY) != 0U;
}

/*
 * Truss contract: kira_l3_token_is_lpac
 *   requires:   true (any 32-bit token flag bitmask).
 *   ensures:    returns true iff KIRA_L3_TOK_FLAG_LPAC is set in tok_flags.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline bool kira_l3_token_is_lpac(uint32_t tok_flags) {
    return (tok_flags & KIRA_L3_TOK_FLAG_LPAC) != 0U;
}

/*
 * Truss contract: kira_l3_token_allows_all_app_pkgs
 *   requires:   true (any tok_flags and SID sentinel).
 *   ensures:    fails closed (returns false) if unknown tok_flags bits are set or if
 *               KIRA_L3_TOK_FLAG_LPAC is set and sid == KIRA_L3_TOK_SID_ALL_APP_PKGS;
 *               returns true otherwise.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool kira_l3_token_allows_all_app_pkgs(uint32_t tok_flags, uint32_t sid) {
    if ((tok_flags & ~KIRA_L3_TOK_FLAG_VALID) != 0U) {
        return false;
    }
    if ((tok_flags & KIRA_L3_TOK_FLAG_LPAC) != 0U &&
        sid == KIRA_L3_TOK_SID_ALL_APP_PKGS) {
        return false;
    }
    return true;
}

/*
 * Truss contract: kira_l3_rule_should_log_deny
 *   requires:   true (any rule_flags and decision enum).
 *   ensures:    returns false on KIRA_ACL_DECISION_ALLOW or when KIRA_ACL_RULE_QUIET
 *               is set (anti-log-flood); returns true for unmuted deny decisions.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool kira_l3_rule_should_log_deny(uint32_t rule_flags, kira_acl_decision_t dec) {
    if (dec == KIRA_ACL_DECISION_ALLOW) {
        return false;
    }
    if ((rule_flags & KIRA_ACL_RULE_QUIET) != 0U) {
        return false;
    }
    return true;
}

/*
 * Truss contract: kira_l3_ipc_scope_check
 *   requires:   caller_pid != 0, target_pid != 0,
 *               scope_kind is a single valid bit in KIRA_L3_SCOPE_VALID_MASK,
 *               (caller_scope_flags & ~KIRA_L3_SCOPE_VALID_MASK) == 0.
 *   ensures:    fails closed with DENY_INVALID on malformed arguments;
 *               grants same-PID thread exemption (ALLOW iff caller_pid == target_pid);
 *               for cross-PID IPC when (caller_scope_flags & scope_kind) != 0, enforces
 *               strict one-way Landlock-ABI-v6 containment (ALLOW iff caller_domain_id != 0
 *               and caller_domain_id == target_domain_id, else DENY_EXPLICIT).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_acl_decision_t kira_l3_ipc_scope_check(uint32_t caller_pid,
                                                   uint32_t target_pid,
                                                   uint64_t caller_domain_id,
                                                   uint64_t target_domain_id,
                                                   uint32_t caller_scope_flags,
                                                   uint32_t scope_kind) {
    if (caller_pid == 0U || target_pid == 0U ||
        (caller_scope_flags & ~KIRA_L3_SCOPE_VALID_MASK) != 0U ||
        (scope_kind != KIRA_L3_SCOPE_ABSTRACT_UNIX &&
         scope_kind != KIRA_L3_SCOPE_SIGNAL)) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    /* Same-PID thread exemption */
    if (caller_pid == target_pid) {
        return KIRA_ACL_DECISION_ALLOW;
    }
    if ((caller_scope_flags & scope_kind) == 0U) {
        return KIRA_ACL_DECISION_ALLOW;
    }
    if (caller_domain_id != 0ULL && caller_domain_id == target_domain_id) {
        return KIRA_ACL_DECISION_ALLOW;
    }
    return KIRA_ACL_DECISION_DENY_EXPLICIT;
}

/* --------------------------------------------------------------------------
 * Layer-3 Extended ACEs, Post-MIC Privilege Bridge & Dim-General INT8 Guard
 * -------------------------------------------------------------------------- */

#define KIRA_L3_EXT_ACE_FLAG_INHERIT_ONLY   (1U << 0)
#define KIRA_L3_EXT_ACE_FLAG_OBJECT_TYPE    (1U << 1)
#define KIRA_L3_EXT_ACE_FLAG_PRINCIPAL_SELF (1U << 2)
#define KIRA_L3_EXT_ACE_FLAG_COMPOUND       (1U << 3)
#define KIRA_L3_EXT_ACE_FLAG_VALID_MASK     (KIRA_L3_EXT_ACE_FLAG_INHERIT_ONLY | \
                                             KIRA_L3_EXT_ACE_FLAG_OBJECT_TYPE | \
                                             KIRA_L3_EXT_ACE_FLAG_PRINCIPAL_SELF | \
                                             KIRA_L3_EXT_ACE_FLAG_COMPOUND)

#define KIRA_L3_PRINCIPAL_SELF_SID          0xFFFFFFFFU

typedef struct {
    uint8_t  effect;         /* KIRA_ACL_EFFECT_DENY or KIRA_ACL_EFFECT_ALLOW */
    uint8_t  match_kind;     /* KIRA_ACL_MATCH_ANY / PRINCIPAL / GROUP */
    uint16_t ext_flags;      /* KIRA_L3_EXT_ACE_FLAG_* */
    uint32_t subject_id;     /* Primary SID/GID or KIRA_L3_PRINCIPAL_SELF_SID */
    uint32_t cap_mask;       /* Capability bitmask subset of KIRA_ACL_CAP_ALL */
    uint32_t object_type_id; /* Object-type tag (OBJECT_TYPE) or client SID (COMPOUND) */
} kira_l3_ext_ace_t;

_Static_assert(sizeof(kira_l3_ext_ace_t) == 16U,
               "kira_l3_ext_ace_t must be 16 bytes");

/*
 * Contract: kira_l3_srm_eval_ext_aces
 *   requires:   tok != NULL; aces readable for ace_count elements when non-NULL;
 *               client_tok_opt == NULL or valid kira_l3_token_t.
 *   ensures:    fail-closed on absent or empty ACL (never adopts allow-all NULL DACL):
 *               returns DENY_INVALID on NULL aces/tok or malformed ACE/mask,
 *               DENY_DEFAULT on empty ACL (ace_count == 0) or missing ALLOW,
 *               DENY_RESTRICTED on desired_caps outside tok->restricted_mask,
 *               DENY_EXPLICIT on matching DENY ACE, or ALLOW when desired_caps are granted;
 *               skips INHERIT_ONLY ACEs, filters OBJECT_TYPE by object_type_id,
 *               substitutes owner_id for PRINCIPAL_SELF (fail-closed if owner_id == 0),
 *               and requires dual-token match for COMPOUND ACEs (fail-closed if client_tok_opt == NULL).
 *   terminates: always (O(ace_count * KIRA_L3_MAX_GROUPS)).
 *   effects:    writes *out_granted if non-NULL; no heap allocations, no global state mutation.
 */
static int kira_l3_srm_eval_ext_aces(const kira_l3_ext_ace_t *aces,
                                     size_t ace_count,
                                     const kira_l3_token_t *tok,
                                     const kira_l3_token_t *client_tok_opt,
                                     uint32_t owner_id,
                                     uint32_t object_type_id,
                                     uint32_t desired_caps,
                                     uint32_t *out_granted) {
    if (out_granted != NULL) {
        *out_granted = 0U;
    }
    if (tok == NULL || !kira_acl_cap_mask_valid(desired_caps) ||
        tok->group_count > KIRA_L3_MAX_GROUPS) {
        return (int)KIRA_ACL_DECISION_DENY_INVALID;
    }
    if (aces == NULL || ace_count == 0U) {
        return (int)KIRA_ACL_DECISION_DENY_DEFAULT;
    }

    uint32_t subject_ceiling = tok->restricted_mask & KIRA_ACL_CAP_ALL;
    if ((desired_caps & ~subject_ceiling) != 0U) {
        return (int)KIRA_ACL_DECISION_DENY_RESTRICTED;
    }

    uint32_t denied = 0U;
    uint32_t allowed = 0U;

    for (size_t i = 0U; i < ace_count; ++i) {
        const kira_l3_ext_ace_t *ace = &aces[i];
        if (!kira_acl_effect_valid(ace->effect) ||
            !kira_acl_match_kind_valid(ace->match_kind) ||
            !kira_acl_cap_mask_valid(ace->cap_mask) ||
            (ace->ext_flags & ~KIRA_L3_EXT_ACE_FLAG_VALID_MASK) != 0U) {
            return (int)KIRA_ACL_DECISION_DENY_INVALID;
        }
        if ((ace->ext_flags & (KIRA_L3_EXT_ACE_FLAG_OBJECT_TYPE |
                               KIRA_L3_EXT_ACE_FLAG_COMPOUND)) ==
            (KIRA_L3_EXT_ACE_FLAG_OBJECT_TYPE | KIRA_L3_EXT_ACE_FLAG_COMPOUND)) {
            return (int)KIRA_ACL_DECISION_DENY_INVALID;
        }
        if ((ace->ext_flags & KIRA_L3_EXT_ACE_FLAG_INHERIT_ONLY) != 0U) {
            continue;
        }
        if ((ace->ext_flags & KIRA_L3_EXT_ACE_FLAG_OBJECT_TYPE) != 0U &&
            ace->object_type_id != 0U &&
            ace->object_type_id != object_type_id) {
            continue;
        }

        kira_acl_ace_t eff;
        eff.effect = ace->effect;
        eff.match_kind = ace->match_kind;
        eff.cap_mask = ace->cap_mask;
        if ((ace->ext_flags & KIRA_L3_EXT_ACE_FLAG_PRINCIPAL_SELF) != 0U ||
            ace->subject_id == KIRA_L3_PRINCIPAL_SELF_SID) {
            if (owner_id == 0U) {
                continue;
            }
            eff.subject_id = owner_id;
        } else {
            eff.subject_id = ace->subject_id;
        }

        if (!kira_l3_srm_token_matches_primary(tok, &eff)) {
            continue;
        }

        if ((ace->ext_flags & KIRA_L3_EXT_ACE_FLAG_COMPOUND) != 0U) {
            if (client_tok_opt == NULL ||
                client_tok_opt->group_count > KIRA_L3_MAX_GROUPS) {
                continue;
            }
            kira_acl_ace_t client_p;
            client_p.effect = ace->effect;
            client_p.match_kind = (uint8_t)KIRA_ACL_MATCH_PRINCIPAL;
            client_p.subject_id = ace->object_type_id;
            client_p.cap_mask = ace->cap_mask;
            kira_acl_ace_t client_g = client_p;
            client_g.match_kind = (uint8_t)KIRA_ACL_MATCH_GROUP;
            if (!kira_l3_srm_token_matches_primary(client_tok_opt, &client_p) &&
                !kira_l3_srm_token_matches_primary(client_tok_opt, &client_g)) {
                continue;
            }
        }

        uint32_t ace_caps = ace->cap_mask & KIRA_ACL_CAP_ALL;
        if (ace->effect == (uint8_t)KIRA_ACL_EFFECT_DENY) {
            denied |= ace_caps;
        } else {
            allowed |= ace_caps;
        }
    }

    if ((denied & desired_caps) != 0U) {
        return (int)KIRA_ACL_DECISION_DENY_EXPLICIT;
    }

    uint32_t granted = (allowed & ~denied) & subject_ceiling;
    if (out_granted != NULL) {
        *out_granted = granted;
    }
    return ((granted & desired_caps) == desired_caps)
               ? (int)KIRA_ACL_DECISION_ALLOW
               : (int)KIRA_ACL_DECISION_DENY_DEFAULT;
}

/*
 * Contract: kira_l3_srm_apply_priv_policy
 *   requires:   tok != NULL, io_remaining_caps != NULL;
 *               subj_il/obj_il in [KIRA_L3_IL_UNTRUSTED..KIRA_L3_IL_SYSTEM].
 *   ensures:    strictly enforces MIC via kira_l3_srm_check_mic BEFORE bridging any
 *               remaining rights to enabled token privileges; never bypasses
 *               tok->restricted_mask; records bridged privileges in *out_used_privs
 *               and clears satisfied bits from *io_remaining_caps; returns ALLOW iff
 *               *io_remaining_caps == 0U after bridging.
 *   terminates: always (O(1)).
 *   effects:    mutates *io_remaining_caps and optional *out_used_privs.
 */
static int kira_l3_srm_apply_priv_policy(const kira_l3_token_t *tok,
                                         kira_l3_integrity_level_t subj_il,
                                         kira_l3_integrity_level_t obj_il,
                                         uint32_t obj_mic_policy,
                                         uint32_t *io_remaining_caps,
                                         uint64_t *out_used_privs) {
    if (out_used_privs != NULL) {
        *out_used_privs = 0ULL;
    }
    if (tok == NULL || io_remaining_caps == NULL) {
        return (int)KIRA_ACL_DECISION_DENY_INVALID;
    }
    if (*io_remaining_caps == 0U) {
        return (int)KIRA_ACL_DECISION_ALLOW;
    }
    if (!kira_acl_cap_mask_valid(*io_remaining_caps)) {
        return (int)KIRA_ACL_DECISION_DENY_INVALID;
    }

    /* Strictly post-MIC: reject integrity violations before any privilege bridge */
    kira_acl_decision_t mic_dec = kira_l3_srm_check_mic(
        subj_il, obj_il, obj_mic_policy, *io_remaining_caps);
    if (mic_dec != KIRA_ACL_DECISION_ALLOW) {
        return (int)mic_dec;
    }

    uint64_t eff_privs = tok->priv_present & tok->priv_enabled;
    uint32_t ceiling = tok->restricted_mask & KIRA_ACL_CAP_ALL;
    uint64_t used_privs = 0ULL;

    uint32_t dac_rights = (*io_remaining_caps &
                           (KIRA_ACL_CAP_READ | KIRA_ACL_CAP_WRITE | KIRA_ACL_CAP_DELETE)) &
                          ceiling;
    if (dac_rights != 0U && (eff_privs & KIRA_L3_PRIV_DAC_OVERRIDE) != 0ULL) {
        *io_remaining_caps &= ~dac_rights;
        used_privs |= KIRA_L3_PRIV_DAC_OVERRIDE;
    }

    uint32_t admin_rights = (*io_remaining_caps & KIRA_ACL_CAP_ADMIN) & ceiling;
    if (admin_rights != 0U && (eff_privs & KIRA_L3_PRIV_SECURITY) != 0ULL) {
        *io_remaining_caps &= ~admin_rights;
        used_privs |= KIRA_L3_PRIV_SECURITY;
    }

    if (out_used_privs != NULL) {
        *out_used_privs = used_privs;
    }
    return (*io_remaining_caps == 0U)
               ? (int)KIRA_ACL_DECISION_ALLOW
               : (int)KIRA_ACL_DECISION_DENY_PRIVILEGE;
}

/*
 * Contract: kira_l3_srm_guard_dot_i8_ex
 *   requires:   features == NULL or readable for dim bytes; weights == NULL or readable for dim bytes.
 *   ensures:    0-float exact INT8xINT8 dot product for arbitrary dim, clamped to [0..126];
 *               returns KIRA_L3_GUARD_FAIL_CLOSED (127) on NULL pointer or dim == 0U;
 *               uses AVX2 widening multiply-add when __AVX2__ is defined with bit-exact
 *               ISO C11 scalar parity across all int8_t values including -128.
 *   terminates: always (O(dim)).
 *   effects:    none (pure).
 */
static int8_t kira_l3_srm_guard_dot_i8_ex(const int8_t *features,
                                          const int8_t *weights,
                                          size_t dim) {
    if (features == NULL || weights == NULL || dim == 0U) {
        return KIRA_L3_GUARD_FAIL_CLOSED;
    }

    int64_t acc = 0;
    size_t i = 0U;

#if defined(__AVX2__)
    while (i + 16U <= dim) {
        __m256i vsum = _mm256_setzero_si256();
        size_t chunk_end = dim - ((dim - i) % 16U);
        /* Drain every 4096 chunks (65536 elems) to keep 32-bit lanes overflow-free */
        size_t max_elems = (chunk_end - i > 65536U) ? (i + 65536U) : chunk_end;
        while (i + 16U <= max_elems) {
            __m128i f8 = _mm_loadu_si128((const __m128i *)(const void *)(features + i));
            __m128i w8 = _mm_loadu_si128((const __m128i *)(const void *)(weights + i));
            __m256i f16 = _mm256_cvtepi8_epi16(f8);
            __m256i w16 = _mm256_cvtepi8_epi16(w8);
            __m256i prod32 = _mm256_madd_epi16(f16, w16);
            vsum = _mm256_add_epi32(vsum, prod32);
            i += 16U;
        }
        int32_t lanes[8];
        _mm256_storeu_si256((__m256i *)(void *)lanes, vsum);
        for (size_t k = 0U; k < 8U; ++k) {
            acc += (int64_t)lanes[k];
        }
    }
#endif

    for (; i < dim; ++i) {
        acc += (int64_t)features[i] * (int64_t)weights[i];
    }

    if (acc < 0) {
        return 0;
    }
    if (acc > 126) {
        return 126;
    }
    return (int8_t)acc;
}

/*
 * Truss contract: kira_fast_acl_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff residual socket denylist, traversal, allow, pref-domain,
 *               bitmask, 0-float INT8 anomaly scorer, Layer-3 SRM impersonation,
 *               DENY_ONLY group, restricted_sids, privilege, proof-chain, MIC,
 *               handle namespace / silo directory, unified policy (P1-P5),
 *               LPAC/QUIET flag helpers, Landlock ABI v6 IPC scope, extended ACEs,
 *               post-MIC privilege bridge, and dim-general INT8 guard checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    none outside stack frame and temporary SRM/handle hugepage arenas.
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

    /* Layer-3 SRM Arena & ACL Impersonation selftest */
    kira_l3_srm_arena_t srm;
    if (kira_l3_srm_arena_init(&srm, KIRA_HUGEPAGE_SIZE) != KIRA_ACL_OK ||
        srm.proof_buf.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_l3_srm_arena_destroy(&srm);
        return -5;
    }

    if (kira_acl_add_ace(&srm.gate.acl, KIRA_ACL_EFFECT_ALLOW,
                         KIRA_ACL_MATCH_GROUP, 200U,
                         KIRA_ACL_CAP_READ | KIRA_ACL_CAP_UNIX_CONNECT) != KIRA_ACL_OK ||
        kira_acl_add_ace(&srm.gate.acl, KIRA_ACL_EFFECT_ALLOW,
                         KIRA_ACL_MATCH_GROUP, 300U,
                         KIRA_ACL_CAP_WRITE) != KIRA_ACL_OK ||
        kira_acl_add_ace(&srm.gate.acl, KIRA_ACL_EFFECT_DENY,
                         KIRA_ACL_MATCH_GROUP, 400U,
                         KIRA_ACL_CAP_DELETE) != KIRA_ACL_OK ||
        kira_acl_add_ace(&srm.gate.acl, KIRA_ACL_EFFECT_ALLOW,
                         KIRA_ACL_MATCH_GROUP, 400U,
                         KIRA_ACL_CAP_DELETE) != KIRA_ACL_OK ||
        kira_acl_unix_gate_add_rule(&srm.gate, KIRA_ACL_EFFECT_ALLOW,
                                    "/run/user/1000/wayland-0",
                                    KIRA_ACL_CAP_UNIX_CONNECT) != KIRA_ACL_OK) {
        kira_l3_srm_arena_destroy(&srm);
        return -6;
    }

    kira_l3_token_t l3tok;
    kira_l3_token_init(&l3tok, 1000U, KIRA_ACL_CAP_ALL, "org.kiraos.notes");
    if (kira_l3_token_add_group(&l3tok, 200U, KIRA_L3_GRP_ENABLED) != KIRA_ACL_OK ||
        kira_l3_token_add_group(&l3tok, 300U, KIRA_L3_GRP_DENY_ONLY) != KIRA_ACL_OK ||
        kira_l3_token_add_group(&l3tok, 400U, KIRA_L3_GRP_DENY_ONLY) != KIRA_ACL_OK) {
        kira_l3_srm_arena_destroy(&srm);
        return -7;
    }

    kira_l3_srm_verdict_t verdict;

    /* 1. Impersonation level floor deny */
    l3tok.is_impersonating = true;
    l3tok.imp_level = KIRA_L3_IMP_IDENTIFICATION;
    if (kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_READ,
                             KIRA_L3_PRIV_NONE, NULL, &verdict) != KIRA_ACL_DECISION_DENY_IMPERSONATION) {
        kira_l3_srm_arena_destroy(&srm);
        return -8;
    }
    l3tok.imp_level = KIRA_L3_IMP_IMPERSONATION;

    /* 2. Missing / disabled privilege deny */
    l3tok.priv_present = KIRA_L3_PRIV_IMPERSONATE;
    l3tok.priv_enabled = 0ULL;
    if (kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_READ,
                             KIRA_L3_PRIV_IMPERSONATE, NULL, &verdict) != KIRA_ACL_DECISION_DENY_PRIVILEGE ||
        verdict.missing_privs != KIRA_L3_PRIV_IMPERSONATE) {
        kira_l3_srm_arena_destroy(&srm);
        return -9;
    }
    l3tok.priv_enabled = KIRA_L3_PRIV_IMPERSONATE;

    /* 3. DENY_ONLY group: cannot grant ALLOW (group 300) and DOES match DENY (group 400) */
    if (kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_WRITE,
                             KIRA_L3_PRIV_IMPERSONATE, NULL, &verdict) != KIRA_ACL_DECISION_DENY_DEFAULT ||
        kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_DELETE,
                             KIRA_L3_PRIV_IMPERSONATE, NULL, &verdict) != KIRA_ACL_DECISION_DENY_EXPLICIT) {
        kira_l3_srm_arena_destroy(&srm);
        return -10;
    }

    /* 4. Dual-pass restricted_sids intersection + AF_UNIX residual gate */
    if (kira_l3_token_add_restricted_sid(&l3tok, 999U) != KIRA_ACL_OK) {
        kira_l3_srm_arena_destroy(&srm);
        return -11;
    }
    if (kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_READ,
                             KIRA_L3_PRIV_IMPERSONATE, NULL, &verdict) != KIRA_ACL_DECISION_DENY_RESTRICTED ||
        !verdict.restricted_pass_checked) {
        kira_l3_srm_arena_destroy(&srm);
        return -12;
    }

    if (kira_l3_token_add_restricted_sid(&l3tok, 200U) != KIRA_ACL_OK) {
        kira_l3_srm_arena_destroy(&srm);
        return -13;
    }
    if (kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_UNIX_CONNECT,
                             KIRA_L3_PRIV_IMPERSONATE, "/var/run/docker.sock",
                             &verdict) != KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK ||
        !verdict.unix_gate_checked) {
        kira_l3_srm_arena_destroy(&srm);
        return -14;
    }
    if (kira_l3_srm_evaluate(&srm, &l3tok, KIRA_ACL_CAP_UNIX_CONNECT,
                             KIRA_L3_PRIV_IMPERSONATE, "/run/user/1000/wayland-0",
                             &verdict) != KIRA_ACL_DECISION_ALLOW ||
        (verdict.granted_caps & KIRA_ACL_CAP_UNIX_CONNECT) == 0U) {
        kira_l3_srm_arena_destroy(&srm);
        return -15;
    }

    /* 5. Proof-chain integrity & tamper/replay detection */
    if (!kira_l3_srm_verify_proof_chain(&srm)) {
        kira_l3_srm_arena_destroy(&srm);
        return -16;
    }
    kira_l3_srm_proof_entry_t *entries = (kira_l3_srm_proof_entry_t *)srm.proof_buf.ptr;
    uint32_t saved_caps = entries[0].granted_caps;
    entries[0].granted_caps ^= 1U;
    if (kira_l3_srm_verify_proof_chain(&srm)) {
        kira_l3_srm_arena_destroy(&srm);
        return -17;
    }
    entries[0].granted_caps = saved_caps;
    uint64_t saved_seq = entries[1].seq;
    entries[1].seq = 0ULL;
    if (kira_l3_srm_verify_proof_chain(&srm)) {
        kira_l3_srm_arena_destroy(&srm);
        return -18;
    }
    entries[1].seq = saved_seq;
    if (!kira_l3_srm_verify_proof_chain(&srm)) {
        kira_l3_srm_arena_destroy(&srm);
        return -19;
    }

    /* 6. Study 156 Mandatory Integrity Control (MIC) selftest */
    _Static_assert(sizeof(kira_acl_token_t) + sizeof(kira_acl_unix_gate_t) +
                       sizeof(kira_l3_srm_arena_t) + sizeof(kira_l3_token_t) +
                       sizeof(kira_l3_srm_verdict_t) < 65536U,
                   "kira_fast_acl_selftest stack frame must stay under 64 KiB");

    if ((KIRA_L3_SRM_FLAG_MIC_CHECKED &
         (KIRA_L3_SRM_FLAG_RESTRICTED_PASS | KIRA_L3_SRM_FLAG_UNIX_GATE)) != 0U) {
        kira_l3_srm_arena_destroy(&srm);
        return -20;
    }
    kira_acl_decision_t mic_w = kira_l3_srm_check_mic(
        KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH, KIRA_L3_MIC_NO_WRITE_UP, KIRA_ACL_CAP_WRITE);
    if (mic_w != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        kira_l3_mic_score_anomaly_i8(mic_w, 0U) != 64 ||
        kira_l3_mic_score_anomaly_i8(mic_w, 8U) != 127) {
        kira_l3_srm_arena_destroy(&srm);
        return -21;
    }
    kira_acl_decision_t mic_r_ok = kira_l3_srm_check_mic(
        KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH, KIRA_L3_MIC_NO_WRITE_UP, KIRA_ACL_CAP_READ);
    if (mic_r_ok != KIRA_ACL_DECISION_ALLOW ||
        kira_l3_mic_score_anomaly_i8(mic_r_ok, 0U) != 0) {
        kira_l3_srm_arena_destroy(&srm);
        return -22;
    }
    if (kira_l3_srm_check_mic(KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH,
                              KIRA_L3_MIC_NO_READ_UP,
                              KIRA_ACL_CAP_READ) != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        kira_l3_srm_check_mic(KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH,
                              KIRA_L3_MIC_NO_EXECUTE_UP,
                              KIRA_ACL_CAP_EXEC) != KIRA_ACL_DECISION_DENY_EXPLICIT) {
        kira_l3_srm_arena_destroy(&srm);
        return -23;
    }
    if (kira_l3_srm_check_mic((kira_l3_integrity_level_t)-1, KIRA_L3_IL_HIGH,
                              KIRA_L3_MIC_NO_WRITE_UP,
                              KIRA_ACL_CAP_READ) != KIRA_ACL_DECISION_DENY_INVALID ||
        kira_l3_srm_check_mic(KIRA_L3_IL_LOW, (kira_l3_integrity_level_t)5,
                              KIRA_L3_MIC_NO_WRITE_UP,
                              KIRA_ACL_CAP_READ) != KIRA_ACL_DECISION_DENY_INVALID ||
        kira_l3_srm_check_mic(KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH,
                              (1U << 3),
                              KIRA_ACL_CAP_READ) != KIRA_ACL_DECISION_DENY_INVALID ||
        kira_l3_srm_check_mic(KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH,
                              KIRA_L3_MIC_NO_WRITE_UP,
                              0U) != KIRA_ACL_DECISION_DENY_INVALID) {
        kira_l3_srm_arena_destroy(&srm);
        return -24;
    }

    /* 7. Study 157 Q4 Handle Namespace & Silo Directory selftest */
    _Static_assert(sizeof(kira_acl_token_t) + sizeof(kira_acl_unix_gate_t) +
                       sizeof(kira_l3_srm_arena_t) + sizeof(kira_l3_token_t) +
                       sizeof(kira_l3_srm_verdict_t) + sizeof(kira_l3_handle_ns_t) < 65536U,
                   "kira_fast_acl_selftest stack frame with handle_ns must stay under 64 KiB");

    kira_l3_handle_ns_t hns;
    if (kira_l3_hns_init(&hns) != KIRA_ACL_OK ||
        (KIRA_L3_HNS_LEVEL_CODE_MASK != 3U) ||
        hns.slab_count != 1U ||
        hns.slabs[0].mapped_len < KIRA_L3_HNS_SLAB_BYTES ||
        hns.dir_slab.mapped_len < KIRA_L3_HNS_SLAB_BYTES) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -25;
    }

    kira_l3_handle_t h_prot = 0ULL;
    kira_l3_handle_t h_dup = 0ULL;
    kira_l3_handle_t h_tmp = 0ULL;
    kira_l3_handle_t h_next = 0ULL;
    uint32_t cached_caps = 0U;

    /* Open handle with READ | UNIX_CONNECT | PROTECT_CLOSE and check O(1) cache */
    if (kira_l3_hns_open(&hns, 42U,
                         KIRA_ACL_CAP_READ | KIRA_ACL_CAP_UNIX_CONNECT,
                         KIRA_L3_HFLAG_PROTECT_CLOSE | KIRA_L3_HFLAG_INHERIT |
                             KIRA_L3_HFLAG_AUDIT_CLOSE,
                         &h_prot) != KIRA_ACL_OK ||
        kira_l3_hns_check(&hns, h_prot, KIRA_ACL_CAP_READ, NULL, NULL, &cached_caps) != KIRA_ACL_DECISION_ALLOW ||
        cached_caps != (KIRA_ACL_CAP_READ | KIRA_ACL_CAP_UNIX_CONNECT) ||
        kira_l3_hns_check(&hns, h_prot, KIRA_ACL_CAP_DELETE, NULL, NULL, NULL) != KIRA_ACL_DECISION_DENY_DEFAULT) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -26;
    }

    /* Monotonic dup attenuation (escalation denied; subset allowed & inherits PROTECT_CLOSE) */
    if (kira_l3_hns_dup(&hns, h_prot, KIRA_ACL_CAP_READ | KIRA_ACL_CAP_DELETE, 0U, &h_dup) == KIRA_ACL_DECISION_ALLOW ||
        kira_l3_hns_dup(&hns, h_prot, KIRA_ACL_CAP_READ, 0U, &h_dup) != KIRA_ACL_DECISION_ALLOW ||
        kira_l3_hns_check(&hns, h_dup, KIRA_ACL_CAP_UNIX_CONNECT, NULL, NULL, NULL) != KIRA_ACL_DECISION_DENY_DEFAULT) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -27;
    }

    /* PROTECT_CLOSE enforcement on both original and duplicated handle */
    if (kira_l3_hns_close(&hns, h_prot) != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        kira_l3_hns_close(&hns, h_dup) != KIRA_ACL_DECISION_DENY_EXPLICIT) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -28;
    }

    /* Unprotected close + stale generation reject + delayed-reuse FIFO check */
    if (kira_l3_hns_open(&hns, 99U, KIRA_ACL_CAP_READ, 0U, &h_tmp) != KIRA_ACL_OK ||
        kira_l3_hns_close(&hns, h_tmp) != KIRA_ACL_DECISION_ALLOW ||
        kira_l3_hns_check(&hns, h_tmp, KIRA_ACL_CAP_READ, NULL, NULL, NULL) != KIRA_ACL_DECISION_DENY_INVALID ||
        kira_l3_hns_open(&hns, 100U, KIRA_ACL_CAP_READ, 0U, &h_next) != KIRA_ACL_OK ||
        kira_l3_handle_slot(h_next) == kira_l3_handle_slot(h_tmp) ||
        hns.reuse_count != 1U) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -29;
    }

    /* token_epoch invalidation: fail-closed without SRM, refresh with SRM */
    kira_l3_hns_invalidate_epoch(&hns);
    if (kira_l3_hns_check(&hns, h_prot, KIRA_ACL_CAP_READ, NULL, NULL, NULL) != KIRA_ACL_DECISION_DENY_INVALID ||
        kira_l3_hns_check(&hns, h_prot, KIRA_ACL_CAP_READ, &srm, &l3tok, &cached_caps) != KIRA_ACL_DECISION_ALLOW ||
        (cached_caps & KIRA_ACL_CAP_READ) == 0U) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -30;
    }

    /* 37-bucket FNV-1a silo directory + shadow fallback */
    uint32_t found_obj = 0U;
    bool from_shadow = false;
    if (kira_l3_hns_dir_bind(&hns, 0U, "\\BaseNamedObjects\\KiraEvt", 700U, true) != KIRA_ACL_OK ||
        kira_l3_hns_dir_bind(&hns, 7U, "\\BaseNamedObjects\\KiraEvt", 707U, false) != KIRA_ACL_OK ||
        !kira_l3_hns_dir_lookup(&hns, 7U, "\\BaseNamedObjects\\KiraEvt", &found_obj, &from_shadow) ||
        found_obj != 707U || from_shadow ||
        !kira_l3_hns_dir_lookup(&hns, 8U, "\\BaseNamedObjects\\KiraEvt", &found_obj, &from_shadow) ||
        found_obj != 700U || !from_shadow ||
        hns.audit_seq == 0ULL || hns.audit_digest == KIRA_L3_SRM_CHAIN_SEED) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -31;
    }

    /* 8. Unified MIC + PRIVILEGE_SET (ALL/ANY) + 0-float INT8 guard proofs (P1-P5) */
    _Static_assert(sizeof(kira_acl_token_t) + sizeof(kira_acl_unix_gate_t) +
                       sizeof(kira_l3_srm_arena_t) + sizeof(kira_l3_token_t) +
                       sizeof(kira_l3_srm_verdict_t) + sizeof(kira_l3_handle_ns_t) +
                       sizeof(kira_l3_policy_ctx_t) + sizeof(kira_l3_srm_policy_verdict_t) < 65536U,
                   "kira_fast_acl_selftest stack frame with policy ctx must stay under 64 KiB");

    kira_l3_policy_ctx_t pctx;
    kira_l3_srm_policy_verdict_t pv;

    /* P1: MIC deny strictly BEFORE DACL (even when DACL ALLOW ACE grants KIRA_ACL_CAP_WRITE) */
    if (kira_acl_add_ace(&srm.gate.acl, KIRA_ACL_EFFECT_ALLOW,
                         KIRA_ACL_MATCH_GROUP, 200U,
                         KIRA_ACL_CAP_WRITE) != KIRA_ACL_OK) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -32;
    }
    memset(&pctx, 0, sizeof(pctx));
    pctx.obj_mic_policy = KIRA_L3_MIC_NO_WRITE_UP;
    pctx.subj_il = (uint16_t)KIRA_L3_IL_LOW;
    pctx.obj_il = (uint16_t)KIRA_L3_IL_HIGH;
    pctx.flags = KIRA_L3_POLICY_FLAG_MIC;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_WRITE,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        pv.mic_checked != 1U || pv.granted_caps != 0U) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -33;
    }

    /* P2: ALL privilege semantics pass/fail */
    l3tok.priv_present = KIRA_L3_PRIV_IMPERSONATE | KIRA_L3_PRIV_AUDIT;
    l3tok.priv_enabled = KIRA_L3_PRIV_IMPERSONATE;
    memset(&pctx, 0, sizeof(pctx));
    pctx.required_privs = KIRA_L3_PRIV_IMPERSONATE | KIRA_L3_PRIV_AUDIT;
    pctx.priv_mode = KIRA_L3_PRIV_MODE_ALL;
    pctx.flags = KIRA_L3_POLICY_FLAG_PRIV;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_DENY_PRIVILEGE ||
        pv.priv_checked != 1U || pv.missing_privs != KIRA_L3_PRIV_AUDIT ||
        pv.used_privs != 0ULL) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -34;
    }
    l3tok.priv_enabled = KIRA_L3_PRIV_IMPERSONATE | KIRA_L3_PRIV_AUDIT;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_ALLOW ||
        pv.used_privs != (KIRA_L3_PRIV_IMPERSONATE | KIRA_L3_PRIV_AUDIT) ||
        pv.missing_privs != 0ULL) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -35;
    }

    /* P3: ANY privilege semantics + exact used_privs bitmask */
    l3tok.priv_enabled = KIRA_L3_PRIV_AUDIT;
    pctx.required_privs = KIRA_L3_PRIV_AUDIT | KIRA_L3_PRIV_SECURITY;
    pctx.priv_mode = KIRA_L3_PRIV_MODE_ANY;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_ALLOW ||
        pv.used_privs != KIRA_L3_PRIV_AUDIT) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -36;
    }
    l3tok.priv_enabled = 0ULL;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_DENY_PRIVILEGE ||
        pv.missing_privs != (KIRA_L3_PRIV_AUDIT | KIRA_L3_PRIV_SECURITY)) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -37;
    }

    /* P4: 0-float INT8xINT8 guard fail-closed (127) and threshold deny */
    static const int8_t feat_ok[4] = { 2, 3, 1, 0 };
    static const int8_t wt_ok[4]   = { 4, 5, 2, 0 }; /* dot = 25 */
    static const int8_t wt_hi[4]   = { 10, 10, 10, 0 }; /* dot = 60 */
    if (kira_l3_srm_guard_dot_i8(NULL, wt_ok, 4U) != KIRA_L3_GUARD_FAIL_CLOSED ||
        kira_l3_srm_guard_dot_i8(feat_ok, wt_ok, 0U) != KIRA_L3_GUARD_FAIL_CLOSED ||
        kira_l3_srm_guard_dot_i8(feat_ok, wt_ok, (uint8_t)(KIRA_L3_GUARD_MAX_DIM + 1U)) !=
            KIRA_L3_GUARD_FAIL_CLOSED ||
        kira_l3_srm_guard_dot_i8(feat_ok, wt_ok, 4U) != 25) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -38;
    }
    memset(&pctx, 0, sizeof(pctx));
    pctx.guard_feat = feat_ok;
    pctx.guard_wt = wt_ok;
    pctx.guard_dim = 4U;
    pctx.guard_threshold = 40;
    pctx.flags = KIRA_L3_POLICY_FLAG_GUARD;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_ALLOW ||
        pv.guard_checked != 1U || pv.guard_score != 25) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -39;
    }
    pctx.guard_wt = wt_hi;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        pv.guard_score != 60) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -40;
    }
    pctx.guard_feat = NULL;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_DENY_INVALID ||
        pv.guard_score != KIRA_L3_GUARD_FAIL_CLOSED) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -41;
    }

    /* P5: Epoch safety snapshot & wraparound invariant */
    uint32_t epoch_before = pv.epoch_seen;
    kira_l3_hns_invalidate_epoch(&hns);
    pctx.guard_feat = feat_ok;
    pctx.guard_wt = wt_ok;
    if (kira_l3_srm_evaluate_policy(&srm, &l3tok, &pctx, KIRA_ACL_CAP_READ,
                                    NULL, &hns, &pv) != KIRA_ACL_DECISION_ALLOW ||
        pv.epoch_seen == epoch_before ||
        (pv.epoch_seen & 0xFFFFU) == 0U ||
        !kira_l3_srm_verify_proof_chain(&srm)) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -42;
    }

    /* P6: DENY_ONLY / LPAC / QUIET flag helpers & Landlock ABI v6 one-way IPC scope */
    if (!kira_l3_grp_is_deny_only(KIRA_L3_GRP_DENY_ONLY) ||
        kira_l3_grp_is_deny_only(KIRA_L3_GRP_ENABLED) ||
        !kira_l3_token_is_lpac(KIRA_L3_TOK_FLAG_LPAC) ||
        kira_l3_token_is_lpac(0U) ||
        kira_l3_token_allows_all_app_pkgs(KIRA_L3_TOK_FLAG_LPAC, KIRA_L3_TOK_SID_ALL_APP_PKGS) ||
        !kira_l3_token_allows_all_app_pkgs(0U, KIRA_L3_TOK_SID_ALL_APP_PKGS) ||
        kira_l3_token_allows_all_app_pkgs((1U << 3), KIRA_L3_TOK_SID_ALL_APP_PKGS) ||
        kira_l3_rule_should_log_deny(KIRA_ACL_RULE_QUIET, KIRA_ACL_DECISION_DENY_EXPLICIT) ||
        kira_l3_rule_should_log_deny(0U, KIRA_ACL_DECISION_ALLOW) ||
        !kira_l3_rule_should_log_deny(0U, KIRA_ACL_DECISION_DENY_EXPLICIT)) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -43;
    }
    if (kira_l3_ipc_scope_check(100U, 100U, 1ULL, 2ULL,
                                KIRA_L3_SCOPE_SIGNAL, KIRA_L3_SCOPE_SIGNAL) != KIRA_ACL_DECISION_ALLOW ||
        kira_l3_ipc_scope_check(100U, 200U, 1ULL, 1ULL,
                                KIRA_L3_SCOPE_ABSTRACT_UNIX, KIRA_L3_SCOPE_ABSTRACT_UNIX) != KIRA_ACL_DECISION_ALLOW ||
        kira_l3_ipc_scope_check(100U, 200U, 1ULL, 2ULL,
                                KIRA_L3_SCOPE_ABSTRACT_UNIX, KIRA_L3_SCOPE_ABSTRACT_UNIX) != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        kira_l3_ipc_scope_check(100U, 200U, 0ULL, 0ULL,
                                KIRA_L3_SCOPE_SIGNAL, KIRA_L3_SCOPE_SIGNAL) != KIRA_ACL_DECISION_DENY_EXPLICIT ||
        kira_l3_ipc_scope_check(100U, 200U, 1ULL, 2ULL,
                                0U, KIRA_L3_SCOPE_SIGNAL) != KIRA_ACL_DECISION_ALLOW ||
        kira_l3_ipc_scope_check(0U, 200U, 1ULL, 1ULL,
                                KIRA_L3_SCOPE_SIGNAL, KIRA_L3_SCOPE_SIGNAL) != KIRA_ACL_DECISION_DENY_INVALID) {
        kira_l3_hns_destroy(&hns);
        kira_l3_srm_arena_destroy(&srm);
        return -44;
    }

    /* P7: Extended ACEs, post-MIC privilege bridge, and dim-general INT8 guard */
    {
        kira_l3_token_t srv_tok;
        kira_l3_token_t cli_tok;
        kira_l3_token_init(&srv_tok, 500U, KIRA_ACL_CAP_ALL, "org.kiraos.srv");
        kira_l3_token_init(&cli_tok, 600U, KIRA_ACL_CAP_ALL, "org.kiraos.cli");

        static const kira_l3_ext_ace_t ext_aces[4] = {
            { (uint8_t)KIRA_ACL_EFFECT_ALLOW, (uint8_t)KIRA_ACL_MATCH_PRINCIPAL,
              KIRA_L3_EXT_ACE_FLAG_INHERIT_ONLY, 500U, KIRA_ACL_CAP_DELETE, 0U },
            { (uint8_t)KIRA_ACL_EFFECT_ALLOW, (uint8_t)KIRA_ACL_MATCH_PRINCIPAL,
              KIRA_L3_EXT_ACE_FLAG_OBJECT_TYPE, 500U, KIRA_ACL_CAP_READ, 77U },
            { (uint8_t)KIRA_ACL_EFFECT_ALLOW, (uint8_t)KIRA_ACL_MATCH_PRINCIPAL,
              KIRA_L3_EXT_ACE_FLAG_PRINCIPAL_SELF, KIRA_L3_PRINCIPAL_SELF_SID,
              KIRA_ACL_CAP_WRITE, 0U },
            { (uint8_t)KIRA_ACL_EFFECT_ALLOW, (uint8_t)KIRA_ACL_MATCH_PRINCIPAL,
              KIRA_L3_EXT_ACE_FLAG_COMPOUND, 500U, KIRA_ACL_CAP_IPC_SEND, 600U }
        };
        uint32_t ext_granted = 0U;
        if (kira_l3_srm_eval_ext_aces(NULL, 0U, &srv_tok, NULL, 500U, 77U,
                                      KIRA_ACL_CAP_READ, &ext_granted) !=
                (int)KIRA_ACL_DECISION_DENY_DEFAULT ||
            kira_l3_srm_eval_ext_aces(ext_aces, 0U, &srv_tok, NULL, 500U, 77U,
                                      KIRA_ACL_CAP_READ, &ext_granted) !=
                (int)KIRA_ACL_DECISION_DENY_DEFAULT ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, NULL, 500U, 77U,
                                      KIRA_ACL_CAP_DELETE, &ext_granted) !=
                (int)KIRA_ACL_DECISION_DENY_DEFAULT ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, NULL, 500U, 88U,
                                      KIRA_ACL_CAP_READ, &ext_granted) !=
                (int)KIRA_ACL_DECISION_DENY_DEFAULT ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, NULL, 500U, 77U,
                                      KIRA_ACL_CAP_READ, &ext_granted) !=
                (int)KIRA_ACL_DECISION_ALLOW ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, NULL, 0U, 77U,
                                      KIRA_ACL_CAP_WRITE, &ext_granted) !=
                (int)KIRA_ACL_DECISION_DENY_DEFAULT ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, NULL, 500U, 77U,
                                      KIRA_ACL_CAP_WRITE, &ext_granted) !=
                (int)KIRA_ACL_DECISION_ALLOW ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, NULL, 500U, 77U,
                                      KIRA_ACL_CAP_IPC_SEND, &ext_granted) !=
                (int)KIRA_ACL_DECISION_DENY_DEFAULT ||
            kira_l3_srm_eval_ext_aces(ext_aces, 4U, &srv_tok, &cli_tok, 500U, 77U,
                                      KIRA_ACL_CAP_IPC_SEND, &ext_granted) !=
                (int)KIRA_ACL_DECISION_ALLOW) {
            kira_l3_hns_destroy(&hns);
            kira_l3_srm_arena_destroy(&srm);
            return -45;
        }

        srv_tok.priv_present = KIRA_L3_PRIV_DAC_OVERRIDE;
        srv_tok.priv_enabled = KIRA_L3_PRIV_DAC_OVERRIDE;
        uint32_t rem = KIRA_ACL_CAP_WRITE;
        uint64_t used = 0ULL;
        if (kira_l3_srm_apply_priv_policy(&srv_tok, KIRA_L3_IL_LOW, KIRA_L3_IL_HIGH,
                                          KIRA_L3_MIC_NO_WRITE_UP, &rem, &used) !=
                (int)KIRA_ACL_DECISION_DENY_EXPLICIT ||
            used != 0ULL || rem != KIRA_ACL_CAP_WRITE) {
            kira_l3_hns_destroy(&hns);
            kira_l3_srm_arena_destroy(&srm);
            return -46;
        }
        if (kira_l3_srm_apply_priv_policy(&srv_tok, KIRA_L3_IL_HIGH, KIRA_L3_IL_HIGH,
                                          KIRA_L3_MIC_NO_WRITE_UP, &rem, &used) !=
                (int)KIRA_ACL_DECISION_ALLOW ||
            used != KIRA_L3_PRIV_DAC_OVERRIDE || rem != 0U) {
            kira_l3_hns_destroy(&hns);
            kira_l3_srm_arena_destroy(&srm);
            return -47;
        }

        static const int8_t ex_f[36] = {
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            2, 2, 2, 2
        };
        static const int8_t ex_w[36] = {
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            3, 3, 3, 3
        };
        if (kira_l3_srm_guard_dot_i8_ex(NULL, ex_w, 36U) != KIRA_L3_GUARD_FAIL_CLOSED ||
            kira_l3_srm_guard_dot_i8_ex(ex_f, ex_w, 0U) != KIRA_L3_GUARD_FAIL_CLOSED ||
            kira_l3_srm_guard_dot_i8_ex(ex_f, ex_w, 36U) != 56) {
            kira_l3_hns_destroy(&hns);
            kira_l3_srm_arena_destroy(&srm);
            return -48;
        }
    }

    kira_l3_hns_destroy(&hns);
    kira_l3_srm_arena_destroy(&srm);
    return 0;
}
