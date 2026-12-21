#ifndef KIRA_LANDLOCK_H
#define KIRA_LANDLOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Linux Landlock LSM Filesystem, Network & IPC Scope Sandbox
 * Policy Compiler & Evaluator
 *
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 *
 * Implements:
 *   - Linux Landlock ABI v1-v9 access-rights, flags & IPC scope bitmasks
 *   - 0-float INT8 Landlock LSM policy risk scorer
 *     (filesystem, TCP network, ABI v5 IOCTL_DEV, ABI v6 IPC scoping)
 *   - Strict ABI v4/v5/v6 enforcement / explicit degradation reporting
 *   - Strict path normalization with '..' traversal rejection
 *   - Ancestor directory rule union matching (default-deny for handled rights)
 *   - TCP bind/connect port rule evaluation (ABI v4+)
 *   - Monotonic stacked Landlock domain evaluation (layered sandboxing)
 *   - Declarative text policy compiler (kira_ll_compile_policy)
 *   - Human-readable access-right formatters
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Supported Linux Landlock ABI versions */
#define KIRA_LL_ABI_V1                   1U  /* Linux 5.13: core FS rights */
#define KIRA_LL_ABI_V2                   2U  /* Linux 5.19: + FS_REFER */
#define KIRA_LL_ABI_V3                   3U  /* Linux 6.2:  + FS_TRUNCATE */
#define KIRA_LL_ABI_V4                   4U  /* Linux 6.7:  + NET_BIND_TCP, NET_CONNECT_TCP */
#define KIRA_LL_ABI_V5                   5U  /* Linux 6.10: + FS_IOCTL_DEV */
#define KIRA_LL_ABI_V6                   6U  /* Linux 6.12: + IPC scoping (ABSTRACT_UNIX_SOCKET, SIGNAL) */
#define KIRA_LL_ABI_V7                   7U  /* Linux 6.15: + RESTRICT_LOG_NEW_EXEC_ON */
#define KIRA_LL_ABI_V8                   8U  /* Linux 6.16+: + RULE_FLAG_QUIET */
#define KIRA_LL_ABI_V9                   9U  /* Linux 6.17+: + ABI v9 delta */
#define KIRA_LL_ABI_MIN                  KIRA_LL_ABI_V1
#define KIRA_LL_ABI_MAX                  KIRA_LL_ABI_V9

/* Linux Landlock ABI v7+ restrict_self flags & ABI v8+ rule flags */
#define KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON (1U << 1)   /* ABI v7 */
#define KIRA_LL_RULE_FLAG_QUIET          (1U << 0)   /* ABI v8 */
#ifndef LANDLOCK_RESTRICT_SELF_TSYNC
#define LANDLOCK_RESTRICT_SELF_TSYNC     (1U << 3)   /* ABI v8 */
#endif

/* Linux Landlock Filesystem Access Rights (matching <linux/landlock.h>) */
#define KIRA_LL_FS_EXECUTE               (1ULL << 0)   /* ABI v1 */
#define KIRA_LL_FS_WRITE_FILE            (1ULL << 1)   /* ABI v1 */
#define KIRA_LL_FS_READ_FILE             (1ULL << 2)   /* ABI v1 */
#define KIRA_LL_FS_READ_DIR              (1ULL << 3)   /* ABI v1 */
#define KIRA_LL_FS_REMOVE_DIR            (1ULL << 4)   /* ABI v1 */
#define KIRA_LL_FS_REMOVE_FILE           (1ULL << 5)   /* ABI v1 */
#define KIRA_LL_FS_MAKE_CHAR             (1ULL << 6)   /* ABI v1 */
#define KIRA_LL_FS_MAKE_DIR              (1ULL << 7)   /* ABI v1 */
#define KIRA_LL_FS_MAKE_REG              (1ULL << 8)   /* ABI v1 */
#define KIRA_LL_FS_MAKE_SOCK             (1ULL << 9)   /* ABI v1 */
#define KIRA_LL_FS_MAKE_FIFO             (1ULL << 10)  /* ABI v1 */
#define KIRA_LL_FS_MAKE_BLOCK            (1ULL << 11)  /* ABI v1 */
#define KIRA_LL_FS_MAKE_SYM              (1ULL << 12)  /* ABI v1 */
#define KIRA_LL_FS_REFER                 (1ULL << 13)  /* ABI v2 */
#define KIRA_LL_FS_TRUNCATE              (1ULL << 14)  /* ABI v3 */
#define KIRA_LL_FS_IOCTL_DEV             (1ULL << 15)  /* ABI v5 */

/* Convenience filesystem right bundles */
#define KIRA_LL_FS_RO \
    (KIRA_LL_FS_EXECUTE | KIRA_LL_FS_READ_FILE | KIRA_LL_FS_READ_DIR)

#define KIRA_LL_FS_RW \
    (KIRA_LL_FS_RO | KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_REMOVE_DIR | \
     KIRA_LL_FS_REMOVE_FILE | KIRA_LL_FS_MAKE_DIR | KIRA_LL_FS_MAKE_REG | \
     KIRA_LL_FS_MAKE_SYM)

/* Linux Landlock Network Access Rights (ABI v4+, matching <linux/landlock.h>) */
#define KIRA_LL_NET_BIND_TCP             (1ULL << 0)   /* ABI v4 */
#define KIRA_LL_NET_CONNECT_TCP          (1ULL << 1)   /* ABI v4 */

/* Linux Landlock IPC Scope Flags (ABI v6+, matching <linux/landlock.h>) */
#define KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0) /* ABI v6 */
#define KIRA_LL_SCOPE_SIGNAL               (1ULL << 1) /* ABI v6 */

/* Per-ABI aggregate bitmasks */
#define KIRA_LL_ABI_V1_FS_MASK           ((1ULL << 13) - 1ULL)
#define KIRA_LL_ABI_V2_FS_MASK           (KIRA_LL_ABI_V1_FS_MASK | KIRA_LL_FS_REFER)
#define KIRA_LL_ABI_V3_FS_MASK           (KIRA_LL_ABI_V2_FS_MASK | KIRA_LL_FS_TRUNCATE)
#define KIRA_LL_ABI_V4_FS_MASK           (KIRA_LL_ABI_V3_FS_MASK)
#define KIRA_LL_ABI_V5_FS_MASK           (KIRA_LL_ABI_V4_FS_MASK | KIRA_LL_FS_IOCTL_DEV)
#define KIRA_LL_ABI_V6_FS_MASK           (KIRA_LL_ABI_V5_FS_MASK)
#define KIRA_LL_ABI_V7_FS_MASK           (KIRA_LL_ABI_V6_FS_MASK)
#define KIRA_LL_ABI_V8_FS_MASK           (KIRA_LL_ABI_V7_FS_MASK)
#define KIRA_LL_ABI_V9_FS_MASK           (KIRA_LL_ABI_V8_FS_MASK)

#define KIRA_LL_ABI_V4_NET_MASK          (KIRA_LL_NET_BIND_TCP | KIRA_LL_NET_CONNECT_TCP)
#define KIRA_LL_ABI_V5_NET_MASK          (KIRA_LL_ABI_V4_NET_MASK)
#define KIRA_LL_ABI_V6_NET_MASK          (KIRA_LL_ABI_V5_NET_MASK)
#define KIRA_LL_ABI_V7_NET_MASK          (KIRA_LL_ABI_V6_NET_MASK)
#define KIRA_LL_ABI_V8_NET_MASK          (KIRA_LL_ABI_V7_NET_MASK)
#define KIRA_LL_ABI_V9_NET_MASK          (KIRA_LL_ABI_V8_NET_MASK)

#define KIRA_LL_ABI_V6_SCOPE_MASK        (KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_LL_SCOPE_SIGNAL)
#define KIRA_LL_ABI_V7_SCOPE_MASK        (KIRA_LL_ABI_V6_SCOPE_MASK)
#define KIRA_LL_ABI_V8_SCOPE_MASK        (KIRA_LL_ABI_V7_SCOPE_MASK)
#define KIRA_LL_ABI_V9_SCOPE_MASK        (KIRA_LL_ABI_V8_SCOPE_MASK)

/* Status / error codes */
#define KIRA_LL_DEGRADED_NET              1  /* Non-fatal: ABI v1-v3 cannot enforce TCP network rules */
#define KIRA_LL_OK                        0
#define KIRA_LL_ERR_ARGS                 -1  /* NULL pointer or invalid argument */
#define KIRA_LL_ERR_UNSUPPORTED_ABI      -2  /* ABI outside v1..v9, invalid ruleset, or strict ABI requirement unmet */
#define KIRA_LL_ERR_UNSUPPORTED_RIGHT    -3  /* Access right or scope not supported by ruleset ABI */
#define KIRA_LL_ERR_INVALID_PATH         -4  /* Empty, relative, or malformed path */
#define KIRA_LL_ERR_TRAVERSAL            -5  /* Path contains '..' traversal component */
#define KIRA_LL_ERR_PATH_TOO_LONG        -6  /* Path exceeds KIRA_LL_MAX_PATH_LEN - 1 */
#define KIRA_LL_ERR_FULL                 -7  /* Rule or domain layer capacity exceeded */
#define KIRA_LL_ERR_PARSE                -8  /* Declarative policy syntax error */
#define KIRA_LL_ERR_BUFSIZE              -9  /* Output buffer too small */
#define KIRA_LL_ERR_SYSCALL              -10 /* Kernel Landlock or prctl syscall failed */
#define KIRA_LL_ERR_ANOMALY              -11 /* LSM syscall anomaly guard blocked operation */

/* ABI negotiation / enforcement status */
typedef enum {
    KIRA_LL_ABI_STATUS_OK           = 0,  /* Requested FS+NET+SCOPE (or subset) rights enforceable */
    KIRA_LL_ABI_STATUS_DEGRADED_NET = 1,  /* ABI v1-v3 best-effort: FS enforced, TCP network degraded */
    KIRA_LL_ABI_STATUS_UNSUPPORTED  = 2   /* ABI < 1, invalid ruleset, or strict ABI requirement unmet */
} kira_ll_abi_status_t;

/* Negotiated kernel enforcement plan */
typedef struct {
    uint32_t             effective_abi;   /* Clamped kernel ABI in [1..KIRA_LL_ABI_MAX], or 0 on error */
    uint64_t             effective_fs;    /* Effective kernel handled_access_fs bitmask */
    uint64_t             effective_net;   /* Effective kernel handled_access_net bitmask */
    uint64_t             effective_scope; /* Effective kernel scoped bitmask (ABI v6+) */
    kira_ll_abi_status_t status;          /* OK, DEGRADED_NET, or UNSUPPORTED */
    bool                 net_degraded;    /* True when handled_net was dropped on ABI v1-v3 (!require) */
    bool                 ioctl_degraded;  /* True when FS_IOCTL_DEV was dropped on ABI v1-v4 (!require) */
    bool                 scope_degraded;  /* True when scoped IPC flags were dropped on ABI v1-v5 (!require) */
} kira_ll_abi_plan_t;

/* Evaluation decisions */
typedef enum {
    KIRA_LL_DENY_INVALID   = -2,
    KIRA_LL_DENY_TRAVERSAL = -1,
    KIRA_LL_DENY           =  0,
    KIRA_LL_ALLOW          =  1
} kira_ll_decision_t;

/* Static capacity limits (zero heap allocations) */
#define KIRA_LL_MAX_PATH_LEN             256U
#define KIRA_LL_MAX_PATH_RULES           64U
#define KIRA_LL_MAX_NET_RULES            64U
#define KIRA_LL_MAX_DOMAIN_LAYERS        16U
#define KIRA_LL_MAX_CAPSULE_TCP_RULES    32U

/* Single filesystem path-beneath rule */
typedef struct {
    char     path[KIRA_LL_MAX_PATH_LEN];
    size_t   path_len;
    uint64_t allowed_access;
    uint32_t rule_flags;
} kira_ll_path_rule_t;

/* Single TCP network port rule */
typedef struct {
    uint16_t port;
    uint64_t allowed_access;
} kira_ll_net_rule_t;

/* Landlock ruleset (single policy layer) */
typedef struct {
    uint32_t            abi_version;
    bool                valid;
    uint64_t            handled_fs;
    uint64_t            handled_net;
    uint64_t            scoped;
    kira_ll_path_rule_t path_rules[KIRA_LL_MAX_PATH_RULES];
    size_t              path_rule_count;
    kira_ll_net_rule_t  net_rules[KIRA_LL_MAX_NET_RULES];
    size_t              net_rule_count;
} kira_ll_ruleset_t;

/* Stacked Landlock domain (monotonic intersection of layers) */
typedef struct {
    kira_ll_ruleset_t layers[KIRA_LL_MAX_DOMAIN_LAYERS];
    size_t            layer_count;
} kira_ll_domain_t;

/* ABI helpers
 *
 * Contract:
 *   requires:   Any uint32_t abi_version.
 *   ensures:    Returns cumulative Landlock FS/NET/SCOPE access bitmask for abi_version (0 if < 1).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no memory mutations or I/O.
 */
uint64_t kira_ll_abi_fs_mask(uint32_t abi_version);
uint64_t kira_ll_abi_net_mask(uint32_t abi_version);
uint64_t kira_ll_abi_scope_mask(uint32_t abi_version);

/*
 * Strict Landlock ABI enforcement check (prevents silent ABI < 4 network downgrade):
 *   - Returns KIRA_LL_ERR_UNSUPPORTED_ABI when abi < 1, or when
 *     require_landlock == true && handled_net != 0ULL && abi < 4 (fail closed).
 *   - Returns KIRA_LL_DEGRADED_NET (> 0) when require_landlock == false &&
 *     handled_net != 0ULL && abi >= 1 && abi < 4 (graceful degradation with status).
 *   - Returns KIRA_LL_OK (0) when abi >= 4, or when handled_net == 0ULL && abi >= 1.
 *
 * Contract:
 *   requires:   rs/out_plan NULL-checked for _check_ruleset_abi/_prepare_enforcement.
 *   ensures:    Enforces strict ABI >= 4 for network rules when require_landlock is true.
 *   terminates: Always terminates in O(1) time.
 *   effects:    _check_abi_strict/_check_ruleset_abi are pure; _prepare_enforcement writes *out_plan.
 */
int kira_landlock_check_abi_strict(int abi, uint64_t handled_net, bool require_landlock);
int kira_ll_check_ruleset_abi(const kira_ll_ruleset_t *rs,
                              int kernel_abi,
                              bool require_landlock);
int kira_ll_prepare_enforcement(const kira_ll_ruleset_t *rs,
                                int kernel_abi,
                                bool require_landlock,
                                kira_ll_abi_plan_t *out_plan);

/* Path normalization (rejects relative paths and '..' traversal segments)
 *
 * Contract:
 *   requires:   raw_path/out_buf NULL-checked; out_cap >= 2.
 *   ensures:    Normalizes canonical absolute path without '..' or control bytes into out_buf.
 *   terminates: Always terminates in O(strlen(raw_path)) time.
 *   effects:    Mutates out_buf and optional *out_len.
 */
int kira_ll_normalize_path(const char *raw_path, char *out_buf, size_t out_cap, size_t *out_len);

/* Core ruleset lifecycle & rule registration
 *
 * Contract:
 *   requires:   rs/path NULL-checked.
 *   ensures:    Initializes rulesets and appends validated path/net rules within capacity.
 *   terminates: Always terminates in O(1) + O(strlen(path)) time.
 *   effects:    Mutates *rs.
 */
kira_ll_ruleset_t kira_ll_ruleset_init(uint32_t abi_version);
int kira_ll_ruleset_init_at(kira_ll_ruleset_t *rs, uint32_t abi_version);
int kira_ll_hugepage_init_selftest(void);
int kira_ll_ruleset_init_scoped(kira_ll_ruleset_t *rs,
                                uint32_t abi_version,
                                uint64_t handled_fs,
                                uint64_t handled_net);
int kira_ll_ruleset_set_scope(kira_ll_ruleset_t *rs, uint64_t scope_mask);

int kira_ll_add_path_rule(kira_ll_ruleset_t *rs, const char *path, uint64_t rights);
int kira_ll_add_net_rule(kira_ll_ruleset_t *rs, uint16_t port, uint64_t rights);

/* Core policy evaluation
 *
 * Contract:
 *   requires:   rs/target_path NULL-checked.
 *   ensures:    Evaluates longest-prefix path or port rule against handled masks (fail-closed).
 *   terminates: Always terminates in O(path_rule_count * strlen(target_path) + net_rule_count).
 *   effects:    Pure read-only evaluation.
 */
kira_ll_decision_t kira_ll_check_path(const kira_ll_ruleset_t *rs,
                                      const char *target_path,
                                      uint64_t req_rights);
kira_ll_decision_t kira_ll_check_net(const kira_ll_ruleset_t *rs,
                                     uint16_t port,
                                     uint64_t req_rights);

/* Stacked domain evaluation (Landlock monotonic layering)
 *
 * Contract:
 *   requires:   dom/rs/target_path NULL-checked.
 *   ensures:    Enforces monotonic intersection across stacked rulesets (all layers must allow).
 *   terminates: Always terminates bounded by KIRA_LL_MAX_DOMAIN_LAYERS.
 *   effects:    _init/_push_ruleset mutate *dom; _check_* are pure.
 */
void kira_ll_domain_init(kira_ll_domain_t *dom);
int  kira_ll_domain_push_ruleset(kira_ll_domain_t *dom, const kira_ll_ruleset_t *rs);
kira_ll_decision_t kira_ll_domain_check_path(const kira_ll_domain_t *dom,
                                             const char *target_path,
                                             uint64_t req_rights);
kira_ll_decision_t kira_ll_domain_check_net(const kira_ll_domain_t *dom,
                                            uint16_t port,
                                            uint64_t req_rights);

/*
 * 2 MiB MADV_HUGEPAGE arena allocator for kira_ll_domain_t (~304 KiB; never stack-allocate).
 *   kira_ll_domain_arena_init:
 *     requires:   arena != NULL.
 *     ensures:    allocates a 2 MiB MADV_HUGEPAGE arena via kira_huge_alloc_tier
 *                 (KIRA_HUGE_TIER_2M) and zero-initializes arena->dom; returns
 *                 KIRA_LL_OK on success or KIRA_LL_ERR_ARGS / KIRA_LL_ERR_BUFSIZE.
 *     terminates: always (O(1) mmap + madvise).
 *     effects:    allocates 2 MiB HugePage-advised mapping and writes *arena.
 *   kira_ll_domain_arena_free:
 *     requires:   arena == NULL or initialized kira_ll_domain_arena_t.
 *     ensures:    unmaps/frees the 2 MiB arena and zeroes *arena.
 *     terminates: always (O(1)).
 *     effects:    releases mapping/memory and clears *arena.
 *   kira_ll_domain_arena_valid / _get / _reset:
 *     requires:   arena may be NULL (_valid/_get) or non-NULL (_reset).
 *     ensures:    _valid/_get check 2 MiB alignment and domain bounds; _reset
 *                 zeroes *arena->dom in place without unmapping.
 *     terminates: always (O(1)).
 *     effects:    _valid/_get are pure; _reset zeroes *arena->dom on KIRA_LL_OK.
 */
typedef struct {
    kira_ll_domain_t *dom;
    void             *arena_ptr;
    size_t            arena_mapped_len;
    bool              arena_hugepage;
} kira_ll_domain_arena_t;

int               kira_ll_domain_arena_init(kira_ll_domain_arena_t *arena);
void              kira_ll_domain_arena_free(kira_ll_domain_arena_t *arena);
bool              kira_ll_domain_arena_valid(const kira_ll_domain_arena_t *arena);
kira_ll_domain_t *kira_ll_domain_arena_get(kira_ll_domain_arena_t *arena);
int               kira_ll_domain_arena_reset(kira_ll_domain_arena_t *arena);

/* Declarative text policy compiler
 *
 * Contract:
 *   requires:   policy_text/out_rs NULL-checked; out_error_line == NULL || writable.
 *   ensures:    Parses directives/rules into *out_rs atomically; sets *out_error_line on error.
 *   terminates: Always terminates in O(strlen(policy_text)) time.
 *   effects:    Mutates *out_rs and optional *out_error_line; no I/O.
 */
int kira_ll_compile_policy(const char *policy_text,
                           kira_ll_ruleset_t *out_rs,
                           size_t *out_error_line);

/* Human-readable rights formatting
 *
 * Contract:
 *   requires:   buf NULL-checked; buf[0..buf_cap-1] writable.
 *   ensures:    Formats NUL-terminated pipe-delimited rights string into buf on KIRA_LL_OK.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates buf[0..buf_cap-1].
 */
int kira_ll_format_fs_rights(uint64_t rights, char *buf, size_t buf_cap);
int kira_ll_format_net_rights(uint64_t rights, char *buf, size_t buf_cap);

/* KiraNetCapsule TCP egress/bind port scoping (Landlock ABI v4+) */
typedef struct {
    uint16_t port;
    uint8_t  allow_connect;
    uint8_t  allow_bind;
} kira_ll_tcp_rule_t;

/*
 * Contract:
 *   requires:   rules == NULL || rules[0..count-1] readable; handled_access_net_out NULL-checked.
 *   ensures:    Validates port != 0 and non-zero flags; enforces ABI >= 4 for TCP scoping.
 *   terminates: Always terminates in O(count) time.
 *   effects:    _validate_tcp_rules/_supports_tcp_scoping are pure; _build writes *handled_access_net_out.
 */
int kira_ll_validate_tcp_rules(const kira_ll_tcp_rule_t *rules, size_t count);
int kira_ll_supports_tcp_scoping(int detected_abi_version);
int kira_ll_build_capsule_tcp_policy(const kira_ll_tcp_rule_t *rules,
                                     size_t count,
                                     int detected_abi_version,
                                     uint64_t *handled_access_net_out);

/* Landlock ABI v6 IPC scope flags & portal root guard
 *
 * Contract:
 *   requires:   root_dir == NULL || NUL-terminated.
 *   ensures:    v6_ipc_scope_flags returns 0 if abi < 6 else SCOPE_MASK; validate_portal_root
 *               enforces canonical directory without '..' or symlink traversal.
 *   terminates: Always terminates in O(strlen(root_dir)) time.
 *   effects:    v6_ipc_scope_flags is pure; validate_portal_root performs read-only stat/open.
 */
uint64_t kira_landlock_v6_ipc_scope_flags(int abi_version);
int      kira_landlock_validate_portal_root(const char *root_dir, int writable);

/* Landlock ABI v7-v9 delta
 *
 * Contract:
 *   requires:   rs/path NULL-checked.
 *   ensures:    select_restrict_flags masks audit flags by ABI; add_path_rule_ex validates rule_flags.
 *   terminates: Always terminates in O(strlen(path)) time.
 *   effects:    add_path_rule_ex mutates *rs.
 */
uint32_t kira_ll_select_restrict_flags(uint32_t effective_abi, bool debug_audit);
int      kira_ll_add_path_rule_ex(kira_ll_ruleset_t *rs,
                                  const char *path,
                                  uint64_t rights,
                                  uint32_t rule_flags);
int      kira_ll_w29_selftest(void);

/* Linux 6.7+ Landlock ABI v4 network rule constants (Kira-LanGate) */
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP     (1ULL << 0)
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP  (1ULL << 1)
#endif
#ifndef LANDLOCK_RULE_NET_PORT
#define LANDLOCK_RULE_NET_PORT           2U
#endif

struct kira_landlock_net_port_attr {
    uint64_t allowed_access;
    uint64_t port;
};

/* Kira-LanGate: ABI v4+ TCP loopback pin & SSRF guard
 *
 * Contract:
 *   requires:   ruleset_fd >= 0; host == NULL || NUL-terminated.
 *   ensures:    Pins loopback TCP port on ruleset_fd; ssrf_is_loopback_callback rejects non-loopback.
 *   terminates: Always terminates in O(1) time.
 *   effects:    pin_loopback_tcp invokes landlock_add_rule; ssrf_is_loopback_callback is pure.
 */
int  kira_landlock_pin_loopback_tcp(int ruleset_fd,
                                    uint16_t port,
                                    bool allow_bind,
                                    bool allow_connect);
bool kira_landlock_ssrf_is_loopback_callback(const char *host,
                                             uint16_t port,
                                             uint16_t allowed_ai_port);
int  kira_landlock_w31_selftest(void);

/* Deep ABI v1..v9 ruleset validation (header, masks, paths, ports, flags)
 *
 * Contract:
 *   requires:   rs == NULL || readable.
 *   ensures:    Returns KIRA_LL_OK iff ABI, masks, path/net rules, and flags are valid.
 *   terminates: Always terminates in O(path_rule_count + net_rule_count) time.
 *   effects:    Pure read-only validation.
 */
int kira_ll_validate_ruleset(const kira_ll_ruleset_t *rs);

/* 0-float INT8 Landlock LSM policy risk scorer */
typedef enum {
    KIRA_LL_RISK_LOW      = 0,  /* score in [0, 24]   */
    KIRA_LL_RISK_MODERATE = 1,  /* score in [25, 49]  */
    KIRA_LL_RISK_HIGH     = 2,  /* score in [50, 74]  */
    KIRA_LL_RISK_CRITICAL = 3   /* score in [75, 100] */
} kira_ll_risk_level_t;

#define KIRA_LL_RISK_FLAG_INVALID_RULESET   (1U << 0)
#define KIRA_LL_RISK_FLAG_ROOT_WRITE        (1U << 1)
#define KIRA_LL_RISK_FLAG_ROOT_EXEC         (1U << 2)
#define KIRA_LL_RISK_FLAG_SENSITIVE_WRITE   (1U << 3)
#define KIRA_LL_RISK_FLAG_RWX_RULE          (1U << 4)
#define KIRA_LL_RISK_FLAG_IOCTL_DEV         (1U << 5)
#define KIRA_LL_RISK_FLAG_NET_UNSCOPED      (1U << 6)
#define KIRA_LL_RISK_FLAG_NET_PRIV_BIND     (1U << 7)
#define KIRA_LL_RISK_FLAG_NET_WIDE_EGRESS   (1U << 8)
#define KIRA_LL_RISK_FLAG_NO_IPC_SCOPE      (1U << 9)

typedef struct {
    int8_t               score;
    kira_ll_risk_level_t level;
    uint32_t             flags;
    uint16_t             rwx_rule_count;
    uint16_t             root_rule_count;
    uint16_t             sensitive_path_count;
    uint16_t             net_priv_bind_count;
} kira_ll_risk_report_t;

/*
 * Contract:
 *   requires:   rs/dom/out_report NULL-checked.
 *   ensures:    Computes 0-float INT8 risk score in [0, 100] (fail-closed 100 on invalid/NULL).
 *   terminates: Always terminates bounded by rule counts and domain layers.
 *   effects:    Writes *out_report on _score_*; no I/O.
 */
int kira_ll_score_ruleset_risk(const kira_ll_ruleset_t *rs,
                               kira_ll_risk_report_t *out_report);
int kira_ll_score_domain_risk(const kira_ll_domain_t *dom,
                              kira_ll_risk_report_t *out_report);
int kira_ll_risk_selftest(void);

/* Kernel Landlock ABI probe, O_NOFOLLOW/O_PATH confinement, and real enforcement */
#define KIRA_LL_CREATE_RULESET_VERSION   (1U << 0)
#define KIRA_LL_RULE_PATH_BENEATH        1U
#define KIRA_LL_RULE_NET_PORT            2U

/*
 * Contract:
 *   requires:   raw_path/out_fd/out_buf/rs/dom NULL-checked as appropriate.
 *   ensures:    open_confined_path/canonicalize_confined_path walk segments with O_NOFOLLOW;
 *               enforce_* validates ABI/rulesets and calls landlock_restrict_self().
 *   terminates: Always terminates bounded by path length and rule counts.
 *   effects:    Opens/closes O_PATH fds; enforce_* restricts calling thread/process on Linux.
 */
int kira_ll_probe_kernel_abi(void);
int kira_ll_open_confined_path(const char *raw_path,
                               bool allow_symlink_leaf,
                               int *out_fd);
int kira_ll_canonicalize_confined_path(const char *raw_path,
                                       char *out_buf,
                                       size_t out_cap,
                                       size_t *out_len);
int kira_ll_enforce_ruleset(const kira_ll_ruleset_t *rs,
                            bool require_landlock,
                            bool debug_audit,
                            kira_ll_abi_plan_t *out_plan);
int kira_ll_enforce_domain(const kira_ll_domain_t *dom,
                           bool require_landlock,
                           bool debug_audit,
                           kira_ll_abi_plan_t *out_plan);

/* 0-float INT8 LSM syscall anomaly guard & 2 MiB MADV_HUGEPAGE audit table */
typedef enum {
    KIRA_LL_OP_PATH_ACCESS  = 0,
    KIRA_LL_OP_NET_BIND     = 1,
    KIRA_LL_OP_NET_CONNECT  = 2,
    KIRA_LL_OP_IOCTL_DEV    = 3,
    KIRA_LL_OP_IPC_SCOPE    = 4,
    KIRA_LL_OP_RULESET_LOAD = 5
} kira_ll_syscall_op_t;

#define KIRA_LL_ANOM_FLAG_TRAVERSAL      (1U << 0)
#define KIRA_LL_ANOM_FLAG_SYMLINK_ELOOP  (1U << 1)
#define KIRA_LL_ANOM_FLAG_PRIV_PORT_BIND (1U << 2)
#define KIRA_LL_ANOM_FLAG_IOCTL_PROBE    (1U << 3)
#define KIRA_LL_ANOM_FLAG_ABI_DOWNGRADE  (1U << 4)
#define KIRA_LL_ANOM_FLAG_DENY_BURST     (1U << 5)
#define KIRA_LL_ANOM_FLAG_UNSCOPED_IPC   (1U << 6)
#define KIRA_LL_ANOM_FLAG_INVALID_EVENT  (1U << 7)

typedef struct {
    kira_ll_syscall_op_t op;
    kira_ll_decision_t   decision;
    uint16_t             port;
    uint64_t             req_rights;
    int32_t              abi_version;
    int32_t              syscall_errno;
    bool                 symlink_eloop;
    bool                 traversal_detected;
    bool                 require_landlock;
} kira_ll_syscall_event_t;

typedef struct {
    int8_t               score;
    kira_ll_risk_level_t level;
    uint32_t             flags;
    bool                 block;
} kira_ll_anomaly_verdict_t;

typedef struct {
    uint64_t             seq;
    kira_ll_syscall_op_t op;
    kira_ll_decision_t   decision;
    uint16_t             port;
    int8_t               score;
    uint8_t              level;
    uint32_t             flags;
    uint64_t             req_rights;
} kira_ll_audit_entry_t;

typedef struct {
    void     *arena_ptr;
    size_t    arena_mapped_len;
    bool      arena_hugepage;
    size_t    capacity;
    size_t    write_idx;
    uint64_t  total_events;
    uint32_t  recent_denials;
} kira_ll_audit_table_t;

/*
 * 0-float INT8 LSM syscall anomaly guard & 2 MiB MADV_HUGEPAGE audit table (NO 4 MiB cap):
 *   kira_ll_eval_syscall_anomaly:
 *     requires:   out_verdict != NULL (ev may be NULL -> fail-closed CRITICAL block).
 *     ensures:    computes 0-float INT8 score in [0, 100], level, flags, and
 *                 block (true when score >= 50 or ev invalid); returns
 *                 KIRA_LL_ERR_ANOMALY when blocked, else KIRA_LL_OK.
 *     terminates: always (O(1)).
 *     effects:    writes *out_verdict.
 *   kira_ll_audit_table_init / _free / _record:
 *     requires:   tbl != NULL (_init/_record), ev != NULL (_record).
 *     ensures:    allocates >= 2 MiB MADV_HUGEPAGE arena (unbounded above 4 MiB),
 *                 records anomaly-scored events in circular ring, and releases
 *                 the mapping on _free.
 *     terminates: always (O(1)).
 *     effects:    manages 2 MiB HugePage arena and updates *tbl / *out_verdict.
 */
int  kira_ll_eval_syscall_anomaly(const kira_ll_syscall_event_t *ev,
                                  uint32_t recent_denials,
                                  kira_ll_anomaly_verdict_t *out_verdict);
int  kira_ll_audit_table_init(kira_ll_audit_table_t *tbl, size_t min_bytes);
void kira_ll_audit_table_free(kira_ll_audit_table_t *tbl);
int  kira_ll_audit_table_record(kira_ll_audit_table_t *tbl,
                                const kira_ll_syscall_event_t *ev,
                                kira_ll_anomaly_verdict_t *out_verdict);
int  kira_ll_enforcement_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LANDLOCK_H */
