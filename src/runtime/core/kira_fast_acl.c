#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fast_acl.h"

#include <ctype.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>

/* --------------------------------------------------------------------------
 * Internal pure C11 helpers (0 B data, 0 B BSS, zero heap)
 * -------------------------------------------------------------------------- */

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

static bool kira_acl_contains_ci(const char *haystack, const char *needle) {
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h != '\0'; ++h) {
        size_t i = 0U;
        while (i < nlen && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool kira_acl_domain_valid(const char *dom, size_t len) {
    if (dom == NULL || len == 0U || len >= KIRA_ACL_MAX_DOMAIN_LEN ||
        dom[0] == '.' || dom[len - 1U] == '.') {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)dom[i];
        if (!isalnum(c) && c != '.' && c != '-' && c != '_') {
            return false;
        }
        if (c == '.' && i + 1U < len && dom[i + 1U] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Hardcoded Landlock ABI 6 pathname AF_UNIX residual denylist.
 * Stored as double-NUL-terminated flat strings in .rodata (0 B .data, 0 B .bss).
 */
static const char KIRA_ACL_RESIDUAL_EXACT[] =
    "/var/run/docker.sock\0"
    "/run/docker.sock\0"
    "/var/run/containerd/containerd.sock\0"
    "/run/containerd/containerd.sock\0"
    "/var/run/podman/podman.sock\0"
    "/run/podman/podman.sock\0"
    "/run/systemd/private\0"
    "/var/run/systemd/private\0"
    "/run/dbus/system_bus_socket\0"
    "/var/run/dbus/system_bus_socket\0"
    "/var/run/libvirt/libvirt-sock\0"
    "/run/libvirt/libvirt-sock\0";

static const char KIRA_ACL_RESIDUAL_SUBSTR[] =
    "ssh-agent\0"
    "ssh_agent\0"
    "openssh_agent\0"
    "/keyring/ssh\0"
    "/gcr/ssh\0"
    "gpg-agent\0"
    "s.gpg-agent\0";

static bool kira_acl_is_residual_denied_sock(const char *norm, size_t norm_len) {
    for (const char *p = KIRA_ACL_RESIDUAL_EXACT; *p != '\0'; p += strlen(p) + 1U) {
        if (kira_acl_is_ancestor(p, strlen(p), norm, norm_len)) {
            return true;
        }
    }
    for (const char *p = KIRA_ACL_RESIDUAL_SUBSTR; *p != '\0'; p += strlen(p) + 1U) {
        if (kira_acl_contains_ci(norm, p)) {
            return true;
        }
    }
    /* OpenSSH temp agent pattern: /tmp/ssh-XXXXXX/agent.<pid> */
    return kira_acl_contains_ci(norm, "/ssh-") && kira_acl_contains_ci(norm, "/agent.");
}

/* Walk every path prefix component with lstat() to detect symlinks. */
static bool kira_acl_path_has_symlink(const char *norm, size_t norm_len) {
    char probe[KIRA_ACL_MAX_PATH_LEN];
    if (norm_len == 0U || norm_len >= sizeof(probe)) {
        return true;
    }
    for (size_t i = 1U; i <= norm_len; ++i) {
        if (i != norm_len && norm[i] != '/') {
            continue;
        }
        memcpy(probe, norm, i);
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
    }
    return false;
}

static bool kira_acl_token_matches_ace(const kira_acl_token_t *tok,
                                       const kira_acl_ace_t *ace) {
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_ANY) {
        return true;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_PRINCIPAL) {
        return tok->principal_id == ace->subject_id;
    }
    if (ace->match_kind == (uint8_t)KIRA_ACL_MATCH_GROUP) {
        uint8_t cnt = tok->group_count > KIRA_ACL_MAX_GROUPS
                          ? KIRA_ACL_MAX_GROUPS
                          : tok->group_count;
        for (uint8_t i = 0U; i < cnt; ++i) {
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

kira_acl_err_t kira_acl_token_add_group(kira_acl_token_t *tok, uint32_t group_id) {
    if (tok == NULL) {
        return KIRA_ACL_ERR_ARGS;
    }
    for (uint8_t i = 0U; i < tok->group_count && i < KIRA_ACL_MAX_GROUPS; ++i) {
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

void kira_acl_init(kira_acl_t *acl, uint32_t flags) {
    if (acl == NULL) {
        return;
    }
    memset(acl, 0, sizeof(*acl));
    acl->flags = flags | KIRA_ACL_DENY_FIRST;
}

kira_acl_err_t kira_acl_add_ace(kira_acl_t *acl,
                                kira_acl_effect_t effect,
                                kira_acl_match_kind_t match_kind,
                                uint32_t subject_id,
                                uint32_t cap_mask) {
    if (acl == NULL || cap_mask == 0U || (cap_mask & ~KIRA_ACL_CAP_ALL) != 0U ||
        (effect != KIRA_ACL_EFFECT_DENY && effect != KIRA_ACL_EFFECT_ALLOW) ||
        (match_kind != KIRA_ACL_MATCH_ANY &&
         match_kind != KIRA_ACL_MATCH_PRINCIPAL &&
         match_kind != KIRA_ACL_MATCH_GROUP)) {
        return KIRA_ACL_ERR_ARGS;
    }
    if (acl->ace_count >= KIRA_ACL_MAX_ACES) {
        return KIRA_ACL_ERR_FULL;
    }

    kira_acl_ace_t *slot = &acl->aces[acl->ace_count++];
    slot->effect = (uint8_t)effect;
    slot->match_kind = (uint8_t)match_kind;
    slot->subject_id = subject_id;
    slot->cap_mask = cap_mask;
    return KIRA_ACL_OK;
}

/* --------------------------------------------------------------------------
 * Deterministic Deny-First Capability Evaluator
 * -------------------------------------------------------------------------- */

kira_acl_decision_t kira_acl_evaluate(const kira_acl_t *acl,
                                      const kira_acl_token_t *tok,
                                      uint32_t desired_mask,
                                      uint32_t *out_granted) {
    if (out_granted != NULL) {
        *out_granted = 0U;
    }
    if (acl == NULL || tok == NULL || desired_mask == 0U ||
        (desired_mask & ~KIRA_ACL_CAP_ALL) != 0U) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    if ((desired_mask & ~tok->restricted_mask) != 0U) {
        return KIRA_ACL_DECISION_DENY_RESTRICTED;
    }

    uint8_t cnt = acl->ace_count > KIRA_ACL_MAX_ACES ? KIRA_ACL_MAX_ACES : acl->ace_count;
    uint32_t denied = 0U;
    uint32_t allowed = 0U;

    for (uint8_t i = 0U; i < cnt; ++i) {
        const kira_acl_ace_t *ace = &acl->aces[i];
        if (!kira_acl_token_matches_ace(tok, ace)) {
            continue;
        }
        if (ace->effect == (uint8_t)KIRA_ACL_EFFECT_DENY) {
            denied |= ace->cap_mask;
        } else if (ace->effect == (uint8_t)KIRA_ACL_EFFECT_ALLOW) {
            allowed |= ace->cap_mask;
        } else {
            return KIRA_ACL_DECISION_DENY_INVALID;
        }
    }

    if ((denied & desired_mask) != 0U) {
        return KIRA_ACL_DECISION_DENY_EXPLICIT;
    }

    uint32_t granted = (allowed & ~denied) & tok->restricted_mask;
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
        if (wpos + 1U + slen >= out_cap) {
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

void kira_acl_unix_gate_init(kira_acl_unix_gate_t *gate, uint32_t gate_flags) {
    if (gate == NULL) {
        return;
    }
    memset(gate, 0, sizeof(*gate));
    gate->gate_flags = gate_flags;
    kira_acl_init(&gate->acl, KIRA_ACL_DENY_FIRST);
}

kira_acl_err_t kira_acl_unix_gate_add_rule(kira_acl_unix_gate_t *gate,
                                           kira_acl_effect_t effect,
                                           const char *path_prefix,
                                           uint32_t cap_mask) {
    if (gate == NULL || path_prefix == NULL || cap_mask == 0U ||
        (cap_mask & ~KIRA_ACL_CAP_ALL) != 0U ||
        (effect != KIRA_ACL_EFFECT_DENY && effect != KIRA_ACL_EFFECT_ALLOW)) {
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
    slot->cap_mask = cap_mask;
    return KIRA_ACL_OK;
}

static kira_acl_decision_t kira_acl_check_pref_socket_path(const kira_acl_token_t *tok,
                                                           const char *norm,
                                                           size_t norm_len) {
    if (kira_acl_contains_ci(norm, "/cfprefsd")) {
        return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
    }

    static const char PREF_DIRS[] = "/run/kira/prefs/\0/var/run/kira/prefs/\0";
    for (const char *dir = PREF_DIRS; *dir != '\0'; dir += strlen(dir) + 1U) {
        size_t dlen = strlen(dir);
        if (norm_len > dlen && memcmp(norm, dir, dlen) == 0) {
            const char *rest = norm + dlen;
            size_t rlen = norm_len - dlen;
            if (memchr(rest, '/', rlen) != NULL || rlen <= 5U ||
                memcmp(rest + rlen - 5U, ".sock", 5U) != 0) {
                return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
            }
            size_t dom_len = rlen - 5U;
            if (!kira_acl_domain_valid(rest, dom_len) ||
                tok->app_domain[0] == '\0' ||
                strlen(tok->app_domain) != dom_len ||
                memcmp(tok->app_domain, rest, dom_len) != 0) {
                return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
            }
            return KIRA_ACL_DECISION_ALLOW;
        }
    }
    return KIRA_ACL_DECISION_ALLOW;
}

kira_acl_decision_t kira_acl_check_unix_socket(const kira_acl_unix_gate_t *gate,
                                               const kira_acl_token_t *tok,
                                               const char *sock_path,
                                               uint32_t desired_cap) {
    if (gate == NULL || tok == NULL || sock_path == NULL || desired_cap == 0U ||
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

    /* 1. Hardcoded Landlock ABI 6 pathname AF_UNIX residual denylist */
    if (kira_acl_is_residual_denied_sock(norm, norm_len)) {
        return KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK;
    }

    /* 2. Cross-app preference socket isolation */
    if ((gate->gate_flags & KIRA_ACL_GATE_STRICT_PREF) != 0U) {
        kira_acl_decision_t pref_dec = kira_acl_check_pref_socket_path(tok, norm, norm_len);
        if (pref_dec != KIRA_ACL_DECISION_ALLOW) {
            return pref_dec;
        }
    }

    /* 3. Symlink rejection across all path prefix components */
    if ((gate->gate_flags & KIRA_ACL_GATE_NO_SYMLINKS) != 0U &&
        kira_acl_path_has_symlink(norm, norm_len)) {
        return KIRA_ACL_DECISION_DENY_SYMLINK;
    }

    /* 4. Capability bitmask ACL check (deny-first) */
    kira_acl_decision_t cap_dec = kira_acl_evaluate(&gate->acl, tok, desired_cap, NULL);
    if (cap_dec != KIRA_ACL_DECISION_ALLOW) {
        return cap_dec;
    }

    /* 5. Socket path rules evaluation (deny-first, default-deny) */
    uint8_t rcnt = gate->sock_rule_count > KIRA_ACL_MAX_SOCK_RULES
                       ? KIRA_ACL_MAX_SOCK_RULES
                       : gate->sock_rule_count;

    uint32_t path_denied = 0U;
    uint32_t path_allowed = 0U;
    for (uint8_t i = 0U; i < rcnt; ++i) {
        const kira_acl_sock_rule_t *rule = &gate->sock_rules[i];
        if (!kira_acl_is_ancestor(rule->prefix, rule->prefix_len, norm, norm_len)) {
            continue;
        }
        if (rule->effect == (uint8_t)KIRA_ACL_EFFECT_DENY) {
            path_denied |= rule->cap_mask;
        } else if (rule->effect == (uint8_t)KIRA_ACL_EFFECT_ALLOW) {
            path_allowed |= rule->cap_mask;
        }
    }

    if ((path_denied & desired_cap) != 0U) {
        return KIRA_ACL_DECISION_DENY_EXPLICIT;
    }
    return ((path_allowed & desired_cap) == desired_cap)
               ? KIRA_ACL_DECISION_ALLOW
               : KIRA_ACL_DECISION_DENY_DEFAULT;
}

kira_acl_decision_t kira_acl_check_pref_domain(const kira_acl_t *acl,
                                               const kira_acl_token_t *tok,
                                               const char *target_domain,
                                               uint32_t desired_cap) {
    if (acl == NULL || tok == NULL || target_domain == NULL || desired_cap == 0U ||
        (desired_cap & ~(KIRA_ACL_CAP_PREF_READ | KIRA_ACL_CAP_PREF_WRITE)) != 0U ||
        !kira_acl_domain_valid(target_domain, strlen(target_domain))) {
        return KIRA_ACL_DECISION_DENY_INVALID;
    }
    if (tok->app_domain[0] == '\0' || strcmp(tok->app_domain, target_domain) != 0) {
        return KIRA_ACL_DECISION_DENY_PREF_DOMAIN;
    }
    return kira_acl_evaluate(acl, tok, desired_cap, NULL);
}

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
    return 0;
}
