/*
 * KiraOS v0.1.0-alpha — Kira-NetPolicyFD Implementation
 *
 * Pure ISO C11, 0 B static .bss, 0 B static .data, fail-closed per-FD network
 * capability policy with BOOT_LOCKED lifecycle, mandatory global deny tier,
 * O(1) epoch-tagged flow cache, 64-bit anti-replay window & monotonic counter,
 * and Landlock TCP port export.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_net_policy_fd.h"

#include <errno.h>
#include <string.h>

#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef EACCES
#define EACCES 13
#endif
#ifndef EPERM
#define EPERM 1
#endif
#ifndef ENOSPC
#define ENOSPC 28
#endif

#ifndef KIRA_NPFD_SYS_LANDLOCK_CREATE_RULESET
#if defined(SYS_landlock_create_ruleset)
#define KIRA_NPFD_SYS_LANDLOCK_CREATE_RULESET SYS_landlock_create_ruleset
#else
#define KIRA_NPFD_SYS_LANDLOCK_CREATE_RULESET 444
#endif
#endif

#ifndef KIRA_NPFD_LANDLOCK_CREATE_RULESET_VERSION
#define KIRA_NPFD_LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif

static void set_verdict(kira_net_policy_fd_verdict_t *out_verdict,
                        kira_net_policy_fd_verdict_t verdict) {
    if (out_verdict != NULL) {
        *out_verdict = verdict;
    }
}

static bool is_valid_proto(kira_net_policy_fd_proto_t proto) {
    return (proto == KIRA_NPFD_PROTO_ANY ||
            proto == KIRA_NPFD_PROTO_TCP ||
            proto == KIRA_NPFD_PROTO_UDP);
}

static bool is_power_of_two_u32(uint32_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static bool is_ipv4_loopback(uint32_t addr_host) {
    return (addr_host & 0xFF000000U) == 0x7F000000U;
}

static uint32_t probe_kernel_landlock_abi(void) {
#if defined(__linux__)
    long abi = syscall(KIRA_NPFD_SYS_LANDLOCK_CREATE_RULESET,
                       (const void *)NULL,
                       (size_t)0U,
                       (uint32_t)KIRA_NPFD_LANDLOCK_CREATE_RULESET_VERSION);
    if (abi > 0L) {
        return (uint32_t)abi;
    }
#endif
    return 0U;
}

static void bump_policy_epoch(kira_net_policy_fd_t *policy) {
    policy->policy_epoch += 1ULL;
    if (policy->policy_epoch == 0ULL) {
        policy->policy_epoch = 1ULL;
        memset(policy->flow_cache, 0, sizeof(policy->flow_cache));
    }
}

static size_t flow_cache_slot(uint32_t addr_host, uint16_t port, uint8_t proto) {
    uint32_t h = addr_host ^ ((uint32_t)port * 0x9E3779B1U) ^ ((uint32_t)proto * 0x85EBCA6BU);
    h ^= h >> 16;
    h *= 0x7FEB352DU;
    h ^= h >> 15;
    return (size_t)(h & (KIRA_NPFD_FLOW_CACHE_SLOTS - 1U));
}

static bool cidr_rule_matches(const kira_net_policy_fd_cidr_rule_t *rule,
                              uint32_t addr_host,
                              uint16_t port,
                              kira_net_policy_fd_proto_t proto) {
    uint32_t mask = kira_net_policy_fd_prefix_mask(rule->prefix_len);
    bool ip_match = (addr_host & mask) == (rule->network_host & mask);
    bool port_match = (port >= rule->port_min) && (port <= rule->port_max);
    bool proto_match = (rule->proto == (uint8_t)KIRA_NPFD_PROTO_ANY) ||
                       (rule->proto == (uint8_t)proto);
    return ip_match && port_match && proto_match;
}

static bool unix_path_is_safe(const char *path, size_t path_len) {
    size_t i = 0U;

    if (path == NULL || path_len == 0U || path_len > KIRA_NET_POLICY_FD_UNIX_PATH_MAX) {
        return false;
    }

    for (i = 0U; i < path_len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
    }

    /* Reject ".." path traversal segments */
    i = 0U;
    while (i < path_len) {
        size_t seg_start = i;
        size_t seg_len = 0U;

        while (i < path_len && path[i] != '/') {
            ++i;
        }
        seg_len = i - seg_start;
        if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
            return false;
        }
        if (i < path_len && path[i] == '/') {
            ++i;
        }
    }

    return true;
}

static int parse_decimal_u32(const char *s,
                             size_t max_digits,
                             uint32_t max_val,
                             char expected_term,
                             uint32_t *out_val,
                             const char **out_next) {
    uint32_t val = 0U;
    size_t digits = 0U;

    if (s == NULL || out_val == NULL || out_next == NULL) {
        return -EINVAL;
    }

    while (s[digits] >= '0' && s[digits] <= '9') {
        uint32_t d = (uint32_t)(s[digits] - '0');
        if (digits == 1U && val == 0U) {
            /* Reject leading zeros such as "01" or "00" */
            return -EINVAL;
        }
        if (digits >= max_digits) {
            return -EINVAL;
        }
        val = (val * 10U) + d;
        if (val > max_val) {
            return -EINVAL;
        }
        ++digits;
    }

    if (digits == 0U || s[digits] != expected_term) {
        return -EINVAL;
    }

    *out_val = val;
    *out_next = (expected_term == '\0') ? (s + digits) : (s + digits + 1U);
    return 0;
}

static int init_common(kira_net_policy_fd_t *policy,
                       int32_t fd,
                       uint32_t landlock_abi,
                       uint32_t cpu_cores,
                       uint32_t cap_flags,
                       kira_npfd_state_t initial_state,
                       uint64_t initial_epoch) {
    uint32_t effective_abi = landlock_abi;

    if (policy == NULL || fd < -1 || cpu_cores == 0U) {
        return -EINVAL;
    }
    if ((cap_flags & ~KIRA_NPFD_CAP_ALL_MASK) != 0U) {
        return -EINVAL;
    }

    if (effective_abi == 0U) {
        effective_abi = probe_kernel_landlock_abi();
    }

    memset(policy, 0, sizeof(*policy));
    policy->fd = fd;
    policy->landlock_abi = effective_abi;
    policy->cpu_cores = cpu_cores;
    policy->cap_flags = cap_flags;
    policy->require_defer_taskrun = true;
    policy->state = initial_state;
    policy->policy_epoch = initial_epoch;
    return 0;
}

int kira_net_policy_fd_init(kira_net_policy_fd_t *policy,
                            int32_t fd,
                            uint32_t landlock_abi,
                            uint32_t cpu_cores,
                            uint32_t cap_flags) {
    return init_common(policy, fd, landlock_abi, cpu_cores, cap_flags,
                       KIRA_NPFD_STATE_ENFORCING, 1ULL);
}

int kira_net_policy_fd_init_boot_locked(kira_net_policy_fd_t *policy,
                                        int32_t fd,
                                        uint32_t landlock_abi,
                                        uint32_t cpu_cores,
                                        uint32_t cap_flags) {
    return init_common(policy, fd, landlock_abi, cpu_cores, cap_flags,
                       KIRA_NPFD_STATE_BOOT_LOCKED, 0ULL);
}

int kira_net_policy_fd_commit(kira_net_policy_fd_t *policy) {
    if (policy == NULL) {
        return -EINVAL;
    }
    if (policy->state == KIRA_NPFD_STATE_EMERGENCY_BLOCK) {
        return -EPERM;
    }
    bump_policy_epoch(policy);
    policy->state = KIRA_NPFD_STATE_ENFORCING;
    return 0;
}

int kira_net_policy_fd_emergency_block(kira_net_policy_fd_t *policy) {
    if (policy == NULL) {
        return -EINVAL;
    }
    policy->state = KIRA_NPFD_STATE_EMERGENCY_BLOCK;
    bump_policy_epoch(policy);
    return 0;
}

int kira_net_policy_fd_set_require_defer_taskrun(kira_net_policy_fd_t *policy,
                                                 bool required) {
    if (policy == NULL) {
        return -EINVAL;
    }
    policy->require_defer_taskrun = required;
    return 0;
}

uint32_t kira_net_policy_fd_prefix_mask(uint8_t prefix_len) {
    if (prefix_len == 0U) {
        return 0U;
    }
    if (prefix_len >= 32U) {
        return 0xFFFFFFFFU;
    }
    return 0xFFFFFFFFU << (32U - (uint32_t)prefix_len);
}

uint32_t kira_net_policy_fd_ipv4_make(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) |
           ((uint32_t)b << 16) |
           ((uint32_t)c << 8)  |
           (uint32_t)d;
}

int kira_net_policy_fd_parse_ipv4_cidr(const char *cidr_str,
                                       uint32_t *out_network_host,
                                       uint8_t *out_prefix_len) {
    const char *p = cidr_str;
    uint32_t oct[4] = {0U, 0U, 0U, 0U};
    uint32_t prefix = 0U;
    size_t i = 0U;

    if (cidr_str == NULL || out_network_host == NULL || out_prefix_len == NULL) {
        return -EINVAL;
    }

    for (i = 0U; i < 4U; ++i) {
        char term = (i < 3U) ? '.' : '/';
        if (parse_decimal_u32(p, 3U, 255U, term, &oct[i], &p) != 0) {
            return -EINVAL;
        }
    }

    if (parse_decimal_u32(p, 2U, 32U, '\0', &prefix, &p) != 0) {
        return -EINVAL;
    }

    {
        uint32_t raw_ip = kira_net_policy_fd_ipv4_make((uint8_t)oct[0],
                                                       (uint8_t)oct[1],
                                                       (uint8_t)oct[2],
                                                       (uint8_t)oct[3]);
        uint32_t mask = kira_net_policy_fd_prefix_mask((uint8_t)prefix);
        *out_network_host = raw_ip & mask;
        *out_prefix_len = (uint8_t)prefix;
    }

    return 0;
}

int kira_net_policy_fd_add_cidr_rule(kira_net_policy_fd_t *policy,
                                     uint32_t network_host,
                                     uint8_t prefix_len,
                                     uint16_t port_min,
                                     uint16_t port_max,
                                     kira_net_policy_fd_proto_t proto) {
    uint32_t mask = 0U;
    kira_net_policy_fd_cidr_rule_t *slot = NULL;

    if (policy == NULL || prefix_len > 32U || port_min > port_max || !is_valid_proto(proto)) {
        return -EINVAL;
    }
    if (policy->rule_count >= KIRA_NET_POLICY_FD_MAX_RULES) {
        return -ENOSPC;
    }

    mask = kira_net_policy_fd_prefix_mask(prefix_len);
    slot = &policy->rules[policy->rule_count];
    slot->network_host = network_host & mask;
    slot->prefix_len = prefix_len;
    slot->proto = (uint8_t)proto;
    slot->port_min = port_min;
    slot->port_max = port_max;
    policy->rule_count += 1U;
    if (policy->policy_epoch != 0ULL) {
        bump_policy_epoch(policy);
    }
    return 0;
}

int kira_net_policy_fd_add_cidr_rule_str(kira_net_policy_fd_t *policy,
                                         const char *cidr_str,
                                         uint16_t port_min,
                                         uint16_t port_max,
                                         kira_net_policy_fd_proto_t proto) {
    uint32_t net_host = 0U;
    uint8_t prefix_len = 0U;
    int rc = 0;

    if (policy == NULL || cidr_str == NULL) {
        return -EINVAL;
    }

    rc = kira_net_policy_fd_parse_ipv4_cidr(cidr_str, &net_host, &prefix_len);
    if (rc != 0) {
        return rc;
    }

    return kira_net_policy_fd_add_cidr_rule(policy,
                                            net_host,
                                            prefix_len,
                                            port_min,
                                            port_max,
                                            proto);
}

int kira_net_policy_fd_add_mandatory_deny_rule(kira_net_policy_fd_t *policy,
                                               uint32_t network_host,
                                               uint8_t prefix_len,
                                               uint16_t port_min,
                                               uint16_t port_max,
                                               kira_net_policy_fd_proto_t proto) {
    uint32_t mask = 0U;
    kira_net_policy_fd_cidr_rule_t *slot = NULL;

    if (policy == NULL || prefix_len > 32U || port_min > port_max || !is_valid_proto(proto)) {
        return -EINVAL;
    }
    if (policy->mandatory_deny_count >= KIRA_NET_POLICY_FD_MAX_MANDATORY_DENY_RULES) {
        return -ENOSPC;
    }

    mask = kira_net_policy_fd_prefix_mask(prefix_len);
    slot = &policy->mandatory_deny_rules[policy->mandatory_deny_count];
    slot->network_host = network_host & mask;
    slot->prefix_len = prefix_len;
    slot->proto = (uint8_t)proto;
    slot->port_min = port_min;
    slot->port_max = port_max;
    policy->mandatory_deny_count += 1U;
    if (policy->policy_epoch != 0ULL) {
        bump_policy_epoch(policy);
    }
    return 0;
}

int kira_net_policy_fd_add_mandatory_deny_rule_str(kira_net_policy_fd_t *policy,
                                                   const char *cidr_str,
                                                   uint16_t port_min,
                                                   uint16_t port_max,
                                                   kira_net_policy_fd_proto_t proto) {
    uint32_t net_host = 0U;
    uint8_t prefix_len = 0U;
    int rc = 0;

    if (policy == NULL || cidr_str == NULL) {
        return -EINVAL;
    }

    rc = kira_net_policy_fd_parse_ipv4_cidr(cidr_str, &net_host, &prefix_len);
    if (rc != 0) {
        return rc;
    }

    return kira_net_policy_fd_add_mandatory_deny_rule(policy,
                                                      net_host,
                                                      prefix_len,
                                                      port_min,
                                                      port_max,
                                                      proto);
}

void kira_npfd_replay_init(kira_npfd_replay_win_t *win) {
    if (win == NULL) {
        return;
    }
    memset(win, 0, sizeof(*win));
}

int kira_npfd_replay_check(kira_npfd_replay_win_t *win, uint32_t seq) {
    if (win == NULL) {
        return -EINVAL;
    }
    if (win->exhausted || seq == KIRA_NPFD_REPLAY_HARD_LIMIT_SEQ) {
        win->exhausted = true;
        win->rekey_needed = true;
        return -EACCES;
    }

    if (!win->initialized) {
        win->initialized = true;
        win->last_seq = seq;
        win->bitmap = UINT64_C(1);
        win->monotonic_counter += 1ULL;
        if (seq >= KIRA_NPFD_REPLAY_SOFT_REKEY_SEQ) {
            win->rekey_needed = true;
        }
        return 0;
    }

    if (seq > win->last_seq) {
        uint32_t shift = seq - win->last_seq;
        if (shift >= 64U) {
            win->bitmap = UINT64_C(1);
        } else {
            win->bitmap = (win->bitmap << shift) | UINT64_C(1);
        }
        win->last_seq = seq;
        win->monotonic_counter += 1ULL;
        if (seq >= KIRA_NPFD_REPLAY_SOFT_REKEY_SEQ) {
            win->rekey_needed = true;
        }
        return 0;
    }

    {
        uint32_t diff = win->last_seq - seq;
        uint64_t bit = 0ULL;

        if (diff >= 64U) {
            return -EACCES;
        }
        bit = UINT64_C(1) << diff;
        if ((win->bitmap & bit) != 0ULL) {
            return -EACCES;
        }
        win->bitmap |= bit;
        win->monotonic_counter += 1ULL;
        return 0;
    }
}

int kira_net_policy_fd_check_replay(kira_net_policy_fd_t *policy,
                                    uint32_t seq,
                                    kira_net_policy_fd_verdict_t *out_verdict) {
    int rc = 0;

    if (policy == NULL) {
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    rc = kira_npfd_replay_check(&policy->replay_win, seq);
    if (rc != 0) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_REPLAY);
        return rc;
    }

    policy->allow_count += 1U;
    set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
    return 0;
}

int kira_net_policy_fd_check_monotonic_u64(kira_net_policy_fd_t *policy,
                                           uint64_t seq,
                                           kira_net_policy_fd_verdict_t *out_verdict) {
    if (policy == NULL) {
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }
    if (seq == 0ULL || seq == UINT64_MAX || seq <= policy->replay_monotonic_seq) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_REPLAY);
        return -EACCES;
    }

    policy->replay_monotonic_seq = seq;
    policy->allow_count += 1U;
    set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
    return 0;
}

int kira_net_policy_fd_export_tcp_ports(const kira_net_policy_fd_t *policy,
                                        uint16_t *out_ports,
                                        size_t max_ports,
                                        size_t *out_count) {
    size_t count = 0U;
    size_t i = 0U;

    if (policy == NULL || out_count == NULL || (max_ports > 0U && out_ports == NULL)) {
        return -EINVAL;
    }

    *out_count = 0U;
    if (policy->state != KIRA_NPFD_STATE_ENFORCING) {
        return 0;
    }

    for (i = 0U; i < policy->rule_count; ++i) {
        const kira_net_policy_fd_cidr_rule_t *rule = &policy->rules[i];
        uint32_t p = 0U;

        if (rule->proto != (uint8_t)KIRA_NPFD_PROTO_TCP &&
            rule->proto != (uint8_t)KIRA_NPFD_PROTO_ANY) {
            continue;
        }

        for (p = (uint32_t)rule->port_min; p <= (uint32_t)rule->port_max; ++p) {
            size_t j = 0U;
            bool exists = false;

            if (p == 0U) {
                continue;
            }
            for (j = 0U; j < count; ++j) {
                if (out_ports[j] == (uint16_t)p) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                if (count >= max_ports) {
                    *out_count = count;
                    return -ENOSPC;
                }
                out_ports[count] = (uint16_t)p;
                count += 1U;
            }
        }
    }

    *out_count = count;
    return 0;
}

bool kira_net_policy_fd_landlock_blocks_abstract_unix(const kira_net_policy_fd_t *policy) {
    if (policy == NULL) {
        return true;
    }
    return policy->landlock_abi >= KIRA_NET_POLICY_FD_LANDLOCK_ABI_V6;
}

int kira_net_policy_fd_check_unix_socket(kira_net_policy_fd_t *policy,
                                         const char *path,
                                         size_t path_len,
                                         kira_net_policy_fd_verdict_t *out_verdict) {
    if (policy == NULL) {
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    if (path == NULL || path_len == 0U || path_len > KIRA_NET_POLICY_FD_UNIX_PATH_MAX) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    /* Leading NUL byte denotes Linux abstract UNIX socket namespace */
    if (path[0] == '\0') {
        if (kira_net_policy_fd_landlock_blocks_abstract_unix(policy)) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_LANDLOCK_ABSTRACT_UNIX);
            return -EACCES;
        }
        if ((policy->cap_flags & KIRA_NPFD_CAP_UNIX_ABSTRACT) == 0U) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CAP_MISSING);
            return -EACCES;
        }
        policy->allow_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
        return 0;
    }

    /* Filesystem-backed UNIX socket path */
    if ((policy->cap_flags & KIRA_NPFD_CAP_UNIX_PATH) == 0U) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CAP_MISSING);
        return -EACCES;
    }

    if (!unix_path_is_safe(path, path_len)) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_UNIX_PATH_UNSAFE);
        return -EACCES;
    }

    policy->allow_count += 1U;
    set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
    return 0;
}

int kira_net_policy_fd_check_ipv4(kira_net_policy_fd_t *policy,
                                  uint32_t addr_host,
                                  uint16_t port,
                                  kira_net_policy_fd_proto_t proto,
                                  kira_net_policy_fd_verdict_t *out_verdict) {
    size_t i = 0U;
    size_t cache_idx = 0U;

    if (policy == NULL) {
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    if (!is_valid_proto(proto)) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    if ((policy->cap_flags & (KIRA_NPFD_CAP_IPV4_CONNECT | KIRA_NPFD_CAP_IPV4_BIND)) == 0U) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CAP_MISSING);
        return -EACCES;
    }

    /* Tier 1: Fail-closed BOOT_LOCKED / EMERGENCY_BLOCK lifecycle gate */
    if (policy->state == KIRA_NPFD_STATE_EMERGENCY_BLOCK) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_BOOT_LOCKED);
        return -EACCES;
    }
    if (policy->state == KIRA_NPFD_STATE_BOOT_LOCKED && !is_ipv4_loopback(addr_host)) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_BOOT_LOCKED);
        return -EACCES;
    }

    /* Tier 2: Mandatory global deny rules (cannot be overridden by allowlist) */
    for (i = 0U; i < policy->mandatory_deny_count; ++i) {
        if (cidr_rule_matches(&policy->mandatory_deny_rules[i], addr_host, port, proto)) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_MANDATORY_GLOBAL);
            return -EACCES;
        }
    }

    /* Tier 3: O(1) epoch-tagged flow cache lookup (active when policy_epoch >= 1) */
    if (policy->policy_epoch != 0ULL) {
        kira_npfd_flow_cache_entry_t *entry = NULL;

        cache_idx = flow_cache_slot(addr_host, port, (uint8_t)proto);
        entry = &policy->flow_cache[cache_idx];
        if (entry->epoch == policy->policy_epoch &&
            entry->addr_host == addr_host &&
            entry->port == port &&
            entry->proto == (uint8_t)proto) {
            policy->flow_cache_hits += 1U;
            if (entry->verdict == (uint8_t)KIRA_NPFD_VERDICT_ALLOW) {
                policy->allow_count += 1U;
                set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
                return 0;
            }
            policy->deny_count += 1U;
            set_verdict(out_verdict, (kira_net_policy_fd_verdict_t)entry->verdict);
            return -EACCES;
        }
    }

    for (i = 0U; i < policy->rule_count; ++i) {
        if (cidr_rule_matches(&policy->rules[i], addr_host, port, proto)) {
            if (policy->policy_epoch != 0ULL) {
                kira_npfd_flow_cache_entry_t *entry = &policy->flow_cache[cache_idx];
                entry->epoch = policy->policy_epoch;
                entry->addr_host = addr_host;
                entry->port = port;
                entry->proto = (uint8_t)proto;
                entry->verdict = (uint8_t)KIRA_NPFD_VERDICT_ALLOW;
            }
            policy->allow_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
            return 0;
        }
    }

    if (policy->policy_epoch != 0ULL) {
        kira_npfd_flow_cache_entry_t *entry = &policy->flow_cache[cache_idx];
        entry->epoch = policy->policy_epoch;
        entry->addr_host = addr_host;
        entry->port = port;
        entry->proto = (uint8_t)proto;
        entry->verdict = (uint8_t)KIRA_NPFD_VERDICT_DENY_CIDR_NO_MATCH;
    }

    policy->deny_count += 1U;
    set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CIDR_NO_MATCH);
    return -EACCES;
}

int kira_net_policy_fd_check_io_uring(kira_net_policy_fd_t *policy,
                                      const kira_net_policy_fd_uring_req_t *req,
                                      kira_net_policy_fd_verdict_t *out_verdict) {
    bool want_sqpoll = false;
    bool want_defer = false;
    bool want_single = false;
    bool want_sq_aff = false;

    if (policy == NULL) {
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    if (req == NULL ||
        policy->cpu_cores == 0U ||
        req->sq_entries == 0U ||
        req->sq_entries > KIRA_NET_POLICY_FD_MAX_URING_ENTRIES ||
        !is_power_of_two_u32(req->sq_entries) ||
        (req->setup_flags & ~KIRA_NPFD_IORING_SETUP_KNOWN_MASK) != 0U) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_INVALID);
        return -EINVAL;
    }

    if ((policy->cap_flags & KIRA_NPFD_CAP_IO_URING) == 0U) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CAP_MISSING);
        return -EACCES;
    }

    want_sqpoll = (req->setup_flags & KIRA_NPFD_IORING_SETUP_SQPOLL) != 0U;
    want_defer  = (req->setup_flags & KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN) != 0U;
    want_single = (req->setup_flags & KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER) != 0U;
    want_sq_aff = (req->setup_flags & KIRA_NPFD_IORING_SETUP_SQ_AFF) != 0U;

    if (want_sqpoll) {
        /* Strictly forbid SQPOLL on <= 2-core hosts regardless of capabilities */
        if (policy->cpu_cores <= 2U) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_SQPOLL_LOW_CORES);
            return -EPERM;
        }
        if ((policy->cap_flags & KIRA_NPFD_CAP_IO_URING_SQPOLL) == 0U) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CAP_MISSING);
            return -EACCES;
        }
        if (want_defer) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CONFLICTING_FLAGS);
            return -EINVAL;
        }
    }

    if (want_sq_aff && !want_sqpoll) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CONFLICTING_FLAGS);
        return -EINVAL;
    }

    if (want_defer) {
        if ((policy->cap_flags & KIRA_NPFD_CAP_IO_URING_DEFER_TASKRUN) == 0U) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_CAP_MISSING);
            return -EACCES;
        }
        if (!want_single) {
            policy->deny_count += 1U;
            set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_MISSING_SINGLE_ISSUER);
            return -EINVAL;
        }
    } else if (!want_sqpoll && policy->require_defer_taskrun) {
        policy->deny_count += 1U;
        set_verdict(out_verdict, KIRA_NPFD_VERDICT_DENY_DEFER_TASKRUN_REQUIRED);
        return -EACCES;
    }

    policy->allow_count += 1U;
    set_verdict(out_verdict, KIRA_NPFD_VERDICT_ALLOW);
    return 0;
}

int kira_net_policy_fd_selftest(void) {
    kira_net_policy_fd_t pol;
    kira_net_policy_fd_verdict_t verdict = KIRA_NPFD_VERDICT_ALLOW;
    kira_net_policy_fd_uring_req_t req;
    uint16_t exported_ports[8];
    size_t exported_count = 0U;
    const char abstract_sock[] = "\0kira_ipc_bus";
    const char fs_sock[] = "/run/kira/ipc.sock";

    /* 1. Verify overflow-safe prefix masks for /0, /24, /32 */
    if (kira_net_policy_fd_prefix_mask(0U) != 0U ||
        kira_net_policy_fd_prefix_mask(24U) != 0xFFFFFF00U ||
        kira_net_policy_fd_prefix_mask(32U) != 0xFFFFFFFFU) {
        return -1;
    }

    /* 2. Init 2-core host with Landlock ABI v6 and all capabilities */
    if (kira_net_policy_fd_init(&pol, 7, KIRA_NET_POLICY_FD_LANDLOCK_ABI_V6, 2U,
                                KIRA_NPFD_CAP_ALL_MASK) != 0) {
        return -1;
    }

    /* 3. Abstract UNIX socket must be rejected under Landlock v6+ */
    if (kira_net_policy_fd_check_unix_socket(&pol, abstract_sock,
                                             sizeof(abstract_sock) - 1U, &verdict) != -EACCES ||
        verdict != KIRA_NPFD_VERDICT_DENY_LANDLOCK_ABSTRACT_UNIX) {
        return -1;
    }

    /* 4. Valid filesystem UNIX socket must be allowed */
    if (kira_net_policy_fd_check_unix_socket(&pol, fs_sock,
                                             sizeof(fs_sock) - 1U, &verdict) != 0 ||
        verdict != KIRA_NPFD_VERDICT_ALLOW) {
        return -1;
    }

    /* 5. CIDR /32 exact match and fail-closed non-match */
    if (kira_net_policy_fd_add_cidr_rule_str(&pol, "127.0.0.1/32",
                                             443U, 443U, KIRA_NPFD_PROTO_TCP) != 0) {
        return -1;
    }
    if (kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(127, 0, 0, 1),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != 0) {
        return -1;
    }
    if (kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(127, 0, 0, 2),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != -EACCES) {
        return -1;
    }

    /* 6. SQPOLL strictly forbidden on <= 2-core host */
    req.setup_flags = KIRA_NPFD_IORING_SETUP_SQPOLL;
    req.sq_entries = 64U;
    if (kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) != -EPERM ||
        verdict != KIRA_NPFD_VERDICT_DENY_SQPOLL_LOW_CORES) {
        return -1;
    }

    /* 7. DEFER_TASKRUN + SINGLE_ISSUER allowed on 2-core host */
    req.setup_flags = KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN |
                      KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER;
    req.sq_entries = 64U;
    if (kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) != 0 ||
        verdict != KIRA_NPFD_VERDICT_ALLOW) {
        return -1;
    }

    /* 8. Fail-closed BOOT_LOCKED -> commit() -> mandatory global deny -> EMERGENCY_BLOCK */
    if (kira_net_policy_fd_init_boot_locked(&pol, 8, KIRA_NET_POLICY_FD_LANDLOCK_ABI_V6, 4U,
                                            KIRA_NPFD_CAP_IPV4_CONNECT) != 0) {
        return -1;
    }
    if (kira_net_policy_fd_add_cidr_rule_str(&pol, "10.0.0.0/24",
                                             443U, 444U, KIRA_NPFD_PROTO_TCP) != 0) {
        return -1;
    }
    if (kira_net_policy_fd_add_mandatory_deny_rule_str(&pol, "10.0.0.99/32",
                                                       443U, 443U, KIRA_NPFD_PROTO_TCP) != 0) {
        return -1;
    }
    /* Non-loopback must drop while BOOT_LOCKED */
    if (kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 0, 0, 10),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != -EACCES ||
        verdict != KIRA_NPFD_VERDICT_DENY_BOOT_LOCKED) {
        return -1;
    }
    /* Commit transitions to ENFORCING (policy_epoch >= 1) */
    if (kira_net_policy_fd_commit(&pol) != 0 || pol.policy_epoch < 1ULL) {
        return -1;
    }
    /* Allowed host passes (twice to exercise O(1) epoch flow cache hit) */
    if (kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 0, 0, 10),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != 0 ||
        kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 0, 0, 10),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != 0 ||
        pol.flow_cache_hits == 0U) {
        return -1;
    }
    /* Mandatory global deny cannot be overridden by allowlist */
    if (kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 0, 0, 99),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != -EACCES ||
        verdict != KIRA_NPFD_VERDICT_DENY_MANDATORY_GLOBAL) {
        return -1;
    }
    /* Export TCP ports for Landlock LANDLOCK_RULE_NET_PORT */
    if (kira_net_policy_fd_export_tcp_ports(&pol, exported_ports, 8U, &exported_count) != 0 ||
        exported_count != 2U || exported_ports[0] != 443U || exported_ports[1] != 444U) {
        return -1;
    }
    /* 64-bit sliding anti-replay window: diff == 63 boundary, duplicate, soft-rekey, exhaustion */
    if (kira_net_policy_fd_check_replay(&pol, 100U, &verdict) != 0 ||
        kira_net_policy_fd_check_replay(&pol, 37U, &verdict) != 0 ||
        kira_net_policy_fd_check_replay(&pol, 37U, &verdict) != -EACCES ||
        verdict != KIRA_NPFD_VERDICT_DENY_REPLAY ||
        kira_net_policy_fd_check_replay(&pol, 36U, &verdict) != -EACCES ||
        kira_net_policy_fd_check_replay(&pol, KIRA_NPFD_REPLAY_SOFT_REKEY_SEQ, &verdict) != 0 ||
        !pol.replay_win.rekey_needed ||
        kira_net_policy_fd_check_replay(&pol, KIRA_NPFD_REPLAY_HARD_LIMIT_SEQ, &verdict) != -EACCES ||
        !pol.replay_win.exhausted) {
        return -1;
    }
    /* Strict 64-bit monotonic anti-replay counter */
    if (kira_net_policy_fd_check_monotonic_u64(&pol, 0ULL, &verdict) != -EACCES ||
        kira_net_policy_fd_check_monotonic_u64(&pol, 1ULL, &verdict) != 0 ||
        kira_net_policy_fd_check_monotonic_u64(&pol, 1ULL, &verdict) != -EACCES ||
        kira_net_policy_fd_check_monotonic_u64(&pol, 2ULL, &verdict) != 0 ||
        kira_net_policy_fd_check_monotonic_u64(&pol, UINT64_MAX, &verdict) != -EACCES) {
        return -1;
    }
    /* EMERGENCY_BLOCK drops all IPv4 and blocks commit() */
    if (kira_net_policy_fd_emergency_block(&pol) != 0 ||
        kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(127, 0, 0, 1),
                                      443U, KIRA_NPFD_PROTO_TCP, &verdict) != -EACCES ||
        verdict != KIRA_NPFD_VERDICT_DENY_BOOT_LOCKED ||
        kira_net_policy_fd_commit(&pol) != -EPERM) {
        return -1;
    }

    return 0;
}
