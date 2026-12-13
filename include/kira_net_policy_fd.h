/*
 * KiraOS v0.1.0-alpha — Kira-NetPolicyFD
 *
 * Clean-room per-FD socket/network capability policy engine:
 *   - Caller-owned kira_net_policy_fd_t state (0 B static .bss, 0 B .data)
 *   - Fail-closed BOOT_LOCKED / ENFORCING / EMERGENCY_BLOCK lifecycle
 *   - Mandatory global deny tier (cannot be overridden by allowlist rules)
 *   - O(1) epoch-tagged direct-mapped IPv4 flow cache
 *   - 64-bit sliding replay window and 64-bit monotonic anti-replay counter
 *   - Landlock ABI v6-v8 abstract-UNIX-socket blocking (leading NUL byte)
 *   - IPv4 CIDR/port allowlist with overflow-safe /0../32 bitmasks
 *   - Landlock TCP port export helper for kernel ruleset enforcement
 *   - io_uring DEFER_TASKRUN capability gate strictly forbidding
 *     IORING_SETUP_SQPOLL on <= 2-core hosts
 */

#ifndef KIRA_NET_POLICY_FD_H
#define KIRA_NET_POLICY_FD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_NET_POLICY_FD_MAX_RULES                 32U
#define KIRA_NET_POLICY_FD_MAX_MANDATORY_DENY_RULES  16U
#define KIRA_NPFD_FLOW_CACHE_SLOTS                   64U
#define KIRA_NPFD_REPLAY_SOFT_REKEY_SEQ              0x80000000U
#define KIRA_NPFD_REPLAY_HARD_LIMIT_SEQ              0xFFFFFFFFU
#define KIRA_NET_POLICY_FD_UNIX_PATH_MAX             108U
#define KIRA_NET_POLICY_FD_MAX_URING_ENTRIES         4096U
#define KIRA_NET_POLICY_FD_LANDLOCK_ABI_V6           6U
#define KIRA_NET_POLICY_FD_LANDLOCK_ABI_V8           8U
#define KIRA_NET_POLICY_FD_MIN_SQPOLL_CORES          3U

/* Per-FD capability flags */
#define KIRA_NPFD_CAP_NONE                    (0U)
#define KIRA_NPFD_CAP_UNIX_PATH               (1U << 0)
#define KIRA_NPFD_CAP_UNIX_ABSTRACT           (1U << 1)
#define KIRA_NPFD_CAP_IPV4_CONNECT            (1U << 2)
#define KIRA_NPFD_CAP_IPV4_BIND               (1U << 3)
#define KIRA_NPFD_CAP_IO_URING                (1U << 4)
#define KIRA_NPFD_CAP_IO_URING_DEFER_TASKRUN  (1U << 5)
#define KIRA_NPFD_CAP_IO_URING_SQPOLL         (1U << 6)
#define KIRA_NPFD_CAP_ALL_MASK                (0x7FU)

/* Clean-room io_uring setup flags (matching Linux ABI bit positions) */
#define KIRA_NPFD_IORING_SETUP_IOPOLL         (1U << 0)
#define KIRA_NPFD_IORING_SETUP_SQPOLL         (1U << 1)
#define KIRA_NPFD_IORING_SETUP_SQ_AFF         (1U << 2)
#define KIRA_NPFD_IORING_SETUP_COOP_TASKRUN   (1U << 8)
#define KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER  (1U << 12)
#define KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN  (1U << 13)
#define KIRA_NPFD_IORING_SETUP_KNOWN_MASK     \
    (KIRA_NPFD_IORING_SETUP_IOPOLL |          \
     KIRA_NPFD_IORING_SETUP_SQPOLL |          \
     KIRA_NPFD_IORING_SETUP_SQ_AFF |          \
     KIRA_NPFD_IORING_SETUP_COOP_TASKRUN |    \
     KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER |   \
     KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN)

typedef enum {
    KIRA_NPFD_STATE_BOOT_LOCKED     = 0,
    KIRA_NPFD_STATE_ENFORCING       = 1,
    KIRA_NPFD_STATE_EMERGENCY_BLOCK = 2
} kira_npfd_state_t;

typedef enum {
    KIRA_NPFD_PROTO_ANY = 0,
    KIRA_NPFD_PROTO_TCP = 6,
    KIRA_NPFD_PROTO_UDP = 17
} kira_net_policy_fd_proto_t;

typedef enum {
    KIRA_NPFD_VERDICT_ALLOW                        = 0,
    KIRA_NPFD_VERDICT_DENY_INVALID                 = 1,
    KIRA_NPFD_VERDICT_DENY_CAP_MISSING             = 2,
    KIRA_NPFD_VERDICT_DENY_LANDLOCK_ABSTRACT_UNIX  = 3,
    KIRA_NPFD_VERDICT_DENY_UNIX_PATH_UNSAFE        = 4,
    KIRA_NPFD_VERDICT_DENY_CIDR_NO_MATCH           = 5,
    KIRA_NPFD_VERDICT_DENY_SQPOLL_LOW_CORES        = 6,
    KIRA_NPFD_VERDICT_DENY_DEFER_TASKRUN_REQUIRED  = 7,
    KIRA_NPFD_VERDICT_DENY_MISSING_SINGLE_ISSUER   = 8,
    KIRA_NPFD_VERDICT_DENY_CONFLICTING_FLAGS       = 9,
    KIRA_NPFD_VERDICT_DENY_BOOT_LOCKED             = 10,
    KIRA_NPFD_VERDICT_DENY_MANDATORY_GLOBAL        = 11,
    KIRA_NPFD_VERDICT_DENY_REPLAY                  = 12
} kira_net_policy_fd_verdict_t;

typedef struct {
    uint32_t network_host;
    uint8_t  prefix_len;
    uint8_t  proto;
    uint16_t port_min;
    uint16_t port_max;
} kira_net_policy_fd_cidr_rule_t;

typedef struct {
    uint32_t setup_flags;
    uint32_t sq_entries;
} kira_net_policy_fd_uring_req_t;

typedef struct {
    uint64_t bitmap;
    uint64_t monotonic_counter;
    uint32_t last_seq;
    bool     initialized;
    bool     rekey_needed;
    bool     exhausted;
} kira_npfd_replay_win_t;

typedef struct {
    uint64_t epoch;
    uint32_t addr_host;
    uint16_t port;
    uint8_t  proto;
    uint8_t  verdict;
} kira_npfd_flow_cache_entry_t;

/*
 * Caller-owned per-FD network policy state (0 B static .bss, 0 B .data).
 * Named kira_net_policy_fd_t to avoid any collision with kira_net_iso.h.
 */
typedef struct {
    int32_t                        fd;
    uint32_t                       landlock_abi;
    uint32_t                       cpu_cores;
    uint32_t                       cap_flags;
    bool                           require_defer_taskrun;
    size_t                         rule_count;
    kira_net_policy_fd_cidr_rule_t rules[KIRA_NET_POLICY_FD_MAX_RULES];
    uint64_t                       allow_count;
    uint64_t                       deny_count;
    kira_npfd_state_t              state;
    uint64_t                       policy_epoch;
    size_t                         mandatory_deny_count;
    kira_net_policy_fd_cidr_rule_t mandatory_deny_rules[KIRA_NET_POLICY_FD_MAX_MANDATORY_DENY_RULES];
    kira_npfd_flow_cache_entry_t   flow_cache[KIRA_NPFD_FLOW_CACHE_SLOTS];
    uint64_t                       flow_cache_hits;
    kira_npfd_replay_win_t         replay_win;
    uint64_t                       replay_monotonic_seq;
} kira_net_policy_fd_t;

/*
 * Initializes a caller-owned per-FD network policy in ENFORCING state
 * (preserving legacy caller contract; require_defer_taskrun = true).
 * When landlock_abi == 0, automatically probes the live kernel Landlock ABI.
 * Returns 0 on success, or -EINVAL on invalid parameters.
 */
int kira_net_policy_fd_init(kira_net_policy_fd_t *policy,
                            int32_t fd,
                            uint32_t landlock_abi,
                            uint32_t cpu_cores,
                            uint32_t cap_flags);

/*
 * Initializes a caller-owned per-FD network policy in fail-closed BOOT_LOCKED
 * state (policy_epoch = 0), dropping all non-loopback IPv4 traffic until
 * kira_net_policy_fd_commit() atomically promotes policy_epoch >= 1.
 * When landlock_abi == 0, automatically probes the live kernel Landlock ABI.
 * Returns 0 on success, or -EINVAL on invalid parameters.
 */
int kira_net_policy_fd_init_boot_locked(kira_net_policy_fd_t *policy,
                                        int32_t fd,
                                        uint32_t landlock_abi,
                                        uint32_t cpu_cores,
                                        uint32_t cap_flags);

/*
 * Atomically commits staged policy rules, increments policy_epoch (>= 1),
 * invalidates stale O(1) flow cache entries, and transitions BOOT_LOCKED to
 * ENFORCING. Returns -EPERM if currently in EMERGENCY_BLOCK.
 */
int kira_net_policy_fd_commit(kira_net_policy_fd_t *policy);

/*
 * Latches the policy into fail-closed EMERGENCY_BLOCK, dropping all IPv4
 * traffic (including loopback) and invalidating the O(1) flow cache.
 * Returns 0 on success, or -EINVAL if policy is NULL.
 */
int kira_net_policy_fd_emergency_block(kira_net_policy_fd_t *policy);

/*
 * Configures whether non-SQPOLL io_uring requests must enable DEFER_TASKRUN.
 * Returns 0 on success, or -EINVAL if policy is NULL.
 */
int kira_net_policy_fd_set_require_defer_taskrun(kira_net_policy_fd_t *policy,
                                                 bool required);

/*
 * Computes an overflow-safe IPv4 host-order subnet mask for prefix_len [0..32].
 * Safely handles /0 (0x00000000U) and /32 (0xFFFFFFFFU) without UB shifts.
 */
uint32_t kira_net_policy_fd_prefix_mask(uint8_t prefix_len);

/*
 * Packs four IPv4 octets into host byte order: (a << 24) | (b << 16) | (c << 8) | d.
 */
uint32_t kira_net_policy_fd_ipv4_make(uint8_t a, uint8_t b, uint8_t c, uint8_t d);

/*
 * Strictly parses an IPv4 CIDR string ("A.B.C.D/P") into canonical masked
 * host-order network address and prefix length [0..32].
 * Returns 0 on success, or -EINVAL on malformed input.
 */
int kira_net_policy_fd_parse_ipv4_cidr(const char *cidr_str,
                                       uint32_t *out_network_host,
                                       uint8_t *out_prefix_len);

/*
 * Adds a numeric IPv4 CIDR + port-range + protocol allowlist rule.
 * Returns 0 on success, -EINVAL on invalid arguments, or -ENOSPC when full.
 */
int kira_net_policy_fd_add_cidr_rule(kira_net_policy_fd_t *policy,
                                     uint32_t network_host,
                                     uint8_t prefix_len,
                                     uint16_t port_min,
                                     uint16_t port_max,
                                     kira_net_policy_fd_proto_t proto);

/*
 * Parses cidr_str and adds an IPv4 CIDR + port-range + protocol allowlist rule.
 * Returns 0 on success, -EINVAL on invalid arguments, or -ENOSPC when full.
 */
int kira_net_policy_fd_add_cidr_rule_str(kira_net_policy_fd_t *policy,
                                         const char *cidr_str,
                                         uint16_t port_min,
                                         uint16_t port_max,
                                         kira_net_policy_fd_proto_t proto);

/*
 * Adds a mandatory global deny rule evaluated ahead of all allowlist rules.
 * Cannot be overridden by any allowlist entry.
 * Returns 0 on success, -EINVAL on invalid arguments, or -ENOSPC when full.
 */
int kira_net_policy_fd_add_mandatory_deny_rule(kira_net_policy_fd_t *policy,
                                               uint32_t network_host,
                                               uint8_t prefix_len,
                                               uint16_t port_min,
                                               uint16_t port_max,
                                               kira_net_policy_fd_proto_t proto);

/*
 * Parses cidr_str and adds a mandatory global deny rule.
 * Returns 0 on success, -EINVAL on invalid arguments, or -ENOSPC when full.
 */
int kira_net_policy_fd_add_mandatory_deny_rule_str(kira_net_policy_fd_t *policy,
                                                   const char *cidr_str,
                                                   uint16_t port_min,
                                                   uint16_t port_max,
                                                   kira_net_policy_fd_proto_t proto);

/*
 * Initializes a standalone 64-bit sliding anti-replay window.
 */
void kira_npfd_replay_init(kira_npfd_replay_win_t *win);

/*
 * Evaluates a 32-bit sequence number against a 64-bit sliding replay window.
 * Sets rekey_needed at >= 0x80000000U and hard-drops at UINT32_MAX (exhausted).
 * Returns 0 on accept, -EINVAL on NULL win, or -EACCES on replay/exhaustion.
 */
int kira_npfd_replay_check(kira_npfd_replay_win_t *win, uint32_t seq);

/*
 * Evaluates a 32-bit sequence number against policy->replay_win.
 * Returns 0 on allow, -EINVAL on NULL policy, or -EACCES on replay/exhaustion.
 */
int kira_net_policy_fd_check_replay(kira_net_policy_fd_t *policy,
                                    uint32_t seq,
                                    kira_net_policy_fd_verdict_t *out_verdict);

/*
 * Evaluates a strict 64-bit monotonic anti-replay counter against
 * policy->replay_monotonic_seq (rejecting 0, <= last_seq, and UINT64_MAX).
 * Returns 0 on allow, -EINVAL on NULL policy, or -EACCES on replay/exhaustion.
 */
int kira_net_policy_fd_check_monotonic_u64(kira_net_policy_fd_t *policy,
                                           uint64_t seq,
                                           kira_net_policy_fd_verdict_t *out_verdict);

/*
 * Exports deduplicated TCP ports from allowlist rules for Landlock
 * LANDLOCK_RULE_NET_PORT enforcement. Exports 0 ports when not ENFORCING.
 * Returns 0 on success, -EINVAL on invalid args, or -ENOSPC if max_ports is exceeded.
 */
int kira_net_policy_fd_export_tcp_ports(const kira_net_policy_fd_t *policy,
                                        uint16_t *out_ports,
                                        size_t max_ports,
                                        size_t *out_count);

/*
 * Returns true if Landlock ABI v6+ abstract-UNIX-socket isolation is active.
 */
bool kira_net_policy_fd_landlock_blocks_abstract_unix(const kira_net_policy_fd_t *policy);

/*
 * Evaluates a UNIX domain socket path against Landlock ABI v6-v8 abstract
 * namespace blocking (leading NUL byte) and path safety / capability rules.
 * Returns 0 on allow, -EINVAL on invalid args, or -EACCES on policy denial.
 */
int kira_net_policy_fd_check_unix_socket(kira_net_policy_fd_t *policy,
                                         const char *path,
                                         size_t path_len,
                                         kira_net_policy_fd_verdict_t *out_verdict);

/*
 * Evaluates an IPv4 address (host byte order), port, and protocol against:
 *   1. BOOT_LOCKED / EMERGENCY_BLOCK fail-closed lifecycle gate
 *   2. Mandatory global deny tier (cannot be overridden by allow rules)
 *   3. O(1) epoch-tagged flow cache + CIDR/port allowlist -> default-deny
 * Returns 0 on allow, -EINVAL on invalid args, or -EACCES on policy denial.
 */
int kira_net_policy_fd_check_ipv4(kira_net_policy_fd_t *policy,
                                  uint32_t addr_host,
                                  uint16_t port,
                                  kira_net_policy_fd_proto_t proto,
                                  kira_net_policy_fd_verdict_t *out_verdict);

/*
 * Evaluates an io_uring setup request against DEFER_TASKRUN capability rules
 * and strictly forbids IORING_SETUP_SQPOLL on <= 2-core hosts (-EPERM).
 * Returns 0 on allow, -EINVAL on invalid/conflicting flags, -EPERM on
 * low-core SQPOLL denial, or -EACCES on capability denial.
 */
int kira_net_policy_fd_check_io_uring(kira_net_policy_fd_t *policy,
                                      const kira_net_policy_fd_uring_req_t *req,
                                      kira_net_policy_fd_verdict_t *out_verdict);

/*
 * Built-in self-test verifying fail-closed lifecycle, mandatory global deny,
 * 64-bit anti-replay window/counter, TCP port export, abstract UNIX blocking,
 * /0../32 CIDR matching, and io_uring DEFER_TASKRUN / SQPOLL enforcement.
 * Returns 0 on pass, -1 on failure.
 */
int kira_net_policy_fd_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_NET_POLICY_FD_H */
