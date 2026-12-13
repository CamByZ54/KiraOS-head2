#ifndef KIRA_FAST_ACL_H
#define KIRA_FAST_ACL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * N134 Kira-FastACL: Deterministic deny-first capability bitmask ACL evaluator
 * (clean-room NT SeAccessCheck / NtAccessCheck model) + pathname AF_UNIX
 * socket residual gate closing the Linux Landlock ABI 6 pathname-socket gap
 * and macOS cfprefsd cross-app preference domain bypasses.
 *
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity limits (zero heap allocations) */
#define KIRA_ACL_MAX_ACES        32U
#define KIRA_ACL_MAX_GROUPS       8U
#define KIRA_ACL_MAX_SOCK_RULES  16U
#define KIRA_ACL_MAX_PATH_LEN   256U
#define KIRA_ACL_MAX_DOMAIN_LEN  64U

/* ACL policy flags */
#define KIRA_ACL_DENY_FIRST       (1U << 0) /* Explicit DENY always overrides ALLOW */

/* Unix socket residual gate flags */
#define KIRA_ACL_GATE_NO_SYMLINKS (1U << 0) /* Reject any symlink prefix via lstat() */
#define KIRA_ACL_GATE_STRICT_PREF (1U << 1) /* Enforce per-app preference isolation */
#define KIRA_ACL_GATE_DEFAULT     (KIRA_ACL_GATE_NO_SYMLINKS | KIRA_ACL_GATE_STRICT_PREF)

/* 32-bit deterministic capability bitmask */
#define KIRA_ACL_CAP_READ         (1U << 0)
#define KIRA_ACL_CAP_WRITE        (1U << 1)
#define KIRA_ACL_CAP_EXEC         (1U << 2)
#define KIRA_ACL_CAP_DELETE       (1U << 3)
#define KIRA_ACL_CAP_UNIX_CONNECT (1U << 4)
#define KIRA_ACL_CAP_UNIX_BIND    (1U << 5)
#define KIRA_ACL_CAP_PREF_READ    (1U << 6)
#define KIRA_ACL_CAP_PREF_WRITE   (1U << 7)
#define KIRA_ACL_CAP_IPC_SEND     (1U << 8)
#define KIRA_ACL_CAP_IPC_RECV     (1U << 9)
#define KIRA_ACL_CAP_SIGNAL       (1U << 10)
#define KIRA_ACL_CAP_ADMIN        (1U << 11)
#define KIRA_ACL_CAP_ALL          0x00000FFFU

typedef enum {
    KIRA_ACL_OK              =  0,
    KIRA_ACL_ERR_ARGS        = -1,
    KIRA_ACL_ERR_FULL        = -2,
    KIRA_ACL_ERR_INVALID_PATH = -3,
    KIRA_ACL_ERR_TRAVERSAL   = -4,
    KIRA_ACL_ERR_PATH_TOO_LONG = -5,
    KIRA_ACL_ERR_INVALID_DOMAIN = -6
} kira_acl_err_t;

typedef enum {
    KIRA_ACL_EFFECT_DENY  = 0,
    KIRA_ACL_EFFECT_ALLOW = 1
} kira_acl_effect_t;

typedef enum {
    KIRA_ACL_MATCH_ANY       = 0, /* Wildcard: matches every token */
    KIRA_ACL_MATCH_PRINCIPAL = 1, /* Matches token->principal_id */
    KIRA_ACL_MATCH_GROUP     = 2  /* Matches any entry in token->group_ids */
} kira_acl_match_kind_t;

typedef enum {
    KIRA_ACL_DECISION_ALLOW              =  1,
    KIRA_ACL_DECISION_DENY_DEFAULT       =  0, /* Not granted by any ALLOW ACE/rule */
    KIRA_ACL_DECISION_DENY_EXPLICIT      = -1, /* Blocked by explicit DENY ACE/rule */
    KIRA_ACL_DECISION_DENY_RESTRICTED    = -2, /* Outside token->restricted_mask */
    KIRA_ACL_DECISION_DENY_TRAVERSAL     = -3, /* Path contains '..' traversal */
    KIRA_ACL_DECISION_DENY_SYMLINK       = -4, /* Path or ancestor is a symlink */
    KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK = -5, /* Blocked by Landlock ABI 6 residual denylist */
    KIRA_ACL_DECISION_DENY_PREF_DOMAIN   = -6, /* Cross-app preference domain violation */
    KIRA_ACL_DECISION_DENY_INVALID       = -7  /* NULL / malformed argument */
} kira_acl_decision_t;

/* Caller security token (principal + groups + restricted ceiling + app domain) */
typedef struct {
    uint32_t principal_id;
    uint32_t group_ids[KIRA_ACL_MAX_GROUPS];
    uint8_t  group_count;
    uint32_t restricted_mask;
    char     app_domain[KIRA_ACL_MAX_DOMAIN_LEN];
} kira_acl_token_t;

/* Single Access Control Entry */
typedef struct {
    uint8_t  effect;     /* kira_acl_effect_t */
    uint8_t  match_kind; /* kira_acl_match_kind_t */
    uint32_t subject_id;
    uint32_t cap_mask;
} kira_acl_ace_t;

/* Deterministic deny-first capability ACL */
typedef struct {
    uint32_t       flags;
    kira_acl_ace_t aces[KIRA_ACL_MAX_ACES];
    uint8_t        ace_count;
} kira_acl_t;

/* Pathname AF_UNIX socket policy rule */
typedef struct {
    char     prefix[KIRA_ACL_MAX_PATH_LEN];
    size_t   prefix_len;
    uint8_t  effect;   /* kira_acl_effect_t */
    uint32_t cap_mask; /* KIRA_ACL_CAP_UNIX_CONNECT / BIND */
} kira_acl_sock_rule_t;

/* Combined ACL + pathname AF_UNIX residual gate */
typedef struct {
    uint32_t             gate_flags;
    kira_acl_t           acl;
    kira_acl_sock_rule_t sock_rules[KIRA_ACL_MAX_SOCK_RULES];
    uint8_t              sock_rule_count;
} kira_acl_unix_gate_t;

/* Token helpers */
void kira_acl_token_init(kira_acl_token_t *tok,
                         uint32_t principal_id,
                         uint32_t restricted_mask,
                         const char *app_domain);
kira_acl_err_t kira_acl_token_add_group(kira_acl_token_t *tok, uint32_t group_id);

/* ACL lifecycle & evaluation */
void kira_acl_init(kira_acl_t *acl, uint32_t flags);
kira_acl_err_t kira_acl_add_ace(kira_acl_t *acl,
                                kira_acl_effect_t effect,
                                kira_acl_match_kind_t match_kind,
                                uint32_t subject_id,
                                uint32_t cap_mask);

/*
 * Evaluate `desired_mask` for `tok` against `acl` with strict deny-first
 * semantics. If `out_granted` is non-NULL, writes the effective granted mask
 * (0 on any explicit deny or restricted violation).
 */
kira_acl_decision_t kira_acl_evaluate(const kira_acl_t *acl,
                                      const kira_acl_token_t *tok,
                                      uint32_t desired_mask,
                                      uint32_t *out_granted);

/* Path normalization (rejects relative paths, control chars, and '..') */
kira_acl_err_t kira_acl_normalize_path(const char *raw_path,
                                       char *out_buf,
                                       size_t out_cap,
                                       size_t *out_len);

/* Pathname AF_UNIX socket residual gate */
void kira_acl_unix_gate_init(kira_acl_unix_gate_t *gate, uint32_t gate_flags);
kira_acl_err_t kira_acl_unix_gate_add_rule(kira_acl_unix_gate_t *gate,
                                           kira_acl_effect_t effect,
                                           const char *path_prefix,
                                           uint32_t cap_mask);

/*
 * Gate a pathname AF_UNIX socket operation (connect/bind):
 *   1. Normalize path & reject '..' traversal.
 *   2. Reject any symlink component via lstat() when KIRA_ACL_GATE_NO_SYMLINKS set.
 *   3. Block hardcoded Landlock ABI 6 residual sockets (Docker, containerd,
 *      podman, systemd, system dbus, SSH agent, GPG agent).
 *   4. Block centralized / cross-app preference sockets (cfprefsd bypass).
 *   5. Evaluate capability ACL (deny-first) and socket path rules (deny-first).
 */
kira_acl_decision_t kira_acl_check_unix_socket(const kira_acl_unix_gate_t *gate,
                                               const kira_acl_token_t *tok,
                                               const char *sock_path,
                                               uint32_t desired_cap);

/*
 * Cross-app preference domain gate (closes macOS cfprefsd user-preference-read
 * leak): enforces exact app_domain match + capability ACL check.
 */
kira_acl_decision_t kira_acl_check_pref_domain(const kira_acl_t *acl,
                                               const kira_acl_token_t *tok,
                                               const char *target_domain,
                                               uint32_t desired_cap);

/* Built-in deterministic self-test (returns 0 on PASS). */
int kira_fast_acl_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FAST_ACL_H */
