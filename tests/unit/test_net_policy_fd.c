/*
 * KiraOS v0.1.0-alpha — N158 Kira-NetPolicyFD Unit & Adversarial Test Suite
 *
 * Pure ISO C11, compiles cleanly under:
 *   -std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror
 */

#include "kira_net_policy_fd.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_init_and_invalid_args(void) {
    kira_net_policy_fd_t pol;

    CHECK(kira_net_policy_fd_init(NULL, 3, 6U, 4U, KIRA_NPFD_CAP_NONE) == -EINVAL);
    CHECK(kira_net_policy_fd_init(&pol, -2, 6U, 4U, KIRA_NPFD_CAP_NONE) == -EINVAL);
    CHECK(kira_net_policy_fd_init(&pol, 3, 6U, 0U, KIRA_NPFD_CAP_NONE) == -EINVAL);
    CHECK(kira_net_policy_fd_init(&pol, 3, 6U, 4U, 0x8000U) == -EINVAL);
    CHECK(kira_net_policy_fd_set_require_defer_taskrun(NULL, false) == -EINVAL);

    CHECK(kira_net_policy_fd_init(&pol, -1, 8U, 4U, KIRA_NPFD_CAP_IPV4_CONNECT) == 0);
    CHECK(pol.fd == -1);
    CHECK(pol.landlock_abi == 8U);
    CHECK(pol.cpu_cores == 4U);
    CHECK(pol.require_defer_taskrun == true);
    CHECK(pol.rule_count == 0U);
    CHECK(pol.allow_count == 0U);
    CHECK(pol.deny_count == 0U);
    return 0;
}

static int test_landlock_abstract_unix_blocking(void) {
    kira_net_policy_fd_t pol;
    kira_net_policy_fd_verdict_t verdict = KIRA_NPFD_VERDICT_ALLOW;
    const char abstract_named[] = "\0org.kira.dbus";
    const char abstract_single_nul[] = "\0";
    const char valid_path[] = "/run/kira/service.sock";
    const char traversal_path[] = "/run/kira/../etc/shadow";
    const char embedded_nul[] = "/run/kira\0evil.sock";
    const char ctrl_char[] = "/run/kira/\x07" "bell.sock";
    char overlong_path[KIRA_NET_POLICY_FD_UNIX_PATH_MAX + 2U];

    /* Landlock ABI v6, v7, v8 must strictly block abstract UNIX sockets even with CAP_UNIX_ABSTRACT */
    for (uint32_t abi = 6U; abi <= 8U; ++abi) {
        CHECK(kira_net_policy_fd_init(&pol, 10, abi, 4U, KIRA_NPFD_CAP_ALL_MASK) == 0);
        CHECK(kira_net_policy_fd_landlock_blocks_abstract_unix(&pol) == true);

        CHECK(kira_net_policy_fd_check_unix_socket(&pol, abstract_named,
                                                   sizeof(abstract_named) - 1U, &verdict) == -EACCES);
        CHECK(verdict == KIRA_NPFD_VERDICT_DENY_LANDLOCK_ABSTRACT_UNIX);

        CHECK(kira_net_policy_fd_check_unix_socket(&pol, abstract_single_nul,
                                                   1U, &verdict) == -EACCES);
        CHECK(verdict == KIRA_NPFD_VERDICT_DENY_LANDLOCK_ABSTRACT_UNIX);

        /* Valid filesystem UNIX socket still allowed */
        CHECK(kira_net_policy_fd_check_unix_socket(&pol, valid_path,
                                                   sizeof(valid_path) - 1U, &verdict) == 0);
        CHECK(verdict == KIRA_NPFD_VERDICT_ALLOW);
    }

    /* Landlock ABI v5 (pre-v6): governed by CAP_UNIX_ABSTRACT */
    CHECK(kira_net_policy_fd_init(&pol, 11, 5U, 4U, KIRA_NPFD_CAP_UNIX_PATH) == 0);
    CHECK(kira_net_policy_fd_landlock_blocks_abstract_unix(&pol) == false);
    CHECK(kira_net_policy_fd_check_unix_socket(&pol, abstract_named,
                                               sizeof(abstract_named) - 1U, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_CAP_MISSING);

    CHECK(kira_net_policy_fd_init(&pol, 12, 5U, 4U, KIRA_NPFD_CAP_UNIX_ABSTRACT) == 0);
    CHECK(kira_net_policy_fd_check_unix_socket(&pol, abstract_named,
                                               sizeof(abstract_named) - 1U, &verdict) == 0);
    CHECK(verdict == KIRA_NPFD_VERDICT_ALLOW);

    /* Adversarial filesystem UNIX paths */
    CHECK(kira_net_policy_fd_init(&pol, 13, 8U, 4U, KIRA_NPFD_CAP_UNIX_PATH) == 0);
    CHECK(kira_net_policy_fd_check_unix_socket(&pol, traversal_path,
                                               sizeof(traversal_path) - 1U, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_UNIX_PATH_UNSAFE);

    CHECK(kira_net_policy_fd_check_unix_socket(&pol, embedded_nul,
                                               sizeof(embedded_nul) - 1U, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_UNIX_PATH_UNSAFE);

    CHECK(kira_net_policy_fd_check_unix_socket(&pol, ctrl_char,
                                               sizeof(ctrl_char) - 1U, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_UNIX_PATH_UNSAFE);

    memset(overlong_path, 'a', sizeof(overlong_path));
    overlong_path[0] = '/';
    CHECK(kira_net_policy_fd_check_unix_socket(&pol, overlong_path,
                                               KIRA_NET_POLICY_FD_UNIX_PATH_MAX + 1U, &verdict) == -EINVAL);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_INVALID);

    CHECK(kira_net_policy_fd_check_unix_socket(&pol, NULL, 4U, &verdict) == -EINVAL);
    CHECK(kira_net_policy_fd_check_unix_socket(&pol, valid_path, 0U, &verdict) == -EINVAL);
    return 0;
}

static int test_cidr_masks_and_allowlist(void) {
    kira_net_policy_fd_t pol;
    kira_net_policy_fd_verdict_t verdict = KIRA_NPFD_VERDICT_ALLOW;
    uint32_t net = 0U;
    uint8_t prefix = 0U;

    /* Overflow-safe mask boundaries: /0, /1, /31, /32, >32 */
    CHECK(kira_net_policy_fd_prefix_mask(0U) == 0x00000000U);
    CHECK(kira_net_policy_fd_prefix_mask(1U) == 0x80000000U);
    CHECK(kira_net_policy_fd_prefix_mask(8U) == 0xFF000000U);
    CHECK(kira_net_policy_fd_prefix_mask(31U) == 0xFFFFFFFEU);
    CHECK(kira_net_policy_fd_prefix_mask(32U) == 0xFFFFFFFFU);
    CHECK(kira_net_policy_fd_prefix_mask(64U) == 0xFFFFFFFFU);

    /* Strict CIDR parser tests (valid & adversarial) */
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("0.0.0.0/0", &net, &prefix) == 0);
    CHECK(net == 0U && prefix == 0U);

    CHECK(kira_net_policy_fd_parse_ipv4_cidr("192.168.1.99/24", &net, &prefix) == 0);
    CHECK(net == kira_net_policy_fd_ipv4_make(192, 168, 1, 0) && prefix == 24U);

    CHECK(kira_net_policy_fd_parse_ipv4_cidr("10.20.30.40/32", &net, &prefix) == 0);
    CHECK(net == kira_net_policy_fd_ipv4_make(10, 20, 30, 40) && prefix == 32U);

    /* Reject malformed CIDRs */
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("10.0.0.1/33", &net, &prefix) == -EINVAL);
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("256.0.0.1/24", &net, &prefix) == -EINVAL);
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("01.0.0.1/24", &net, &prefix) == -EINVAL);
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("10.0.0.1/08", &net, &prefix) == -EINVAL);
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("10.0.0.1", &net, &prefix) == -EINVAL);
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("10.0.0.1/24 ", &net, &prefix) == -EINVAL);
    CHECK(kira_net_policy_fd_parse_ipv4_cidr("-1.0.0.1/24", &net, &prefix) == -EINVAL);

    /* Fail-closed empty allowlist */
    CHECK(kira_net_policy_fd_init(&pol, 20, 7U, 4U, KIRA_NPFD_CAP_IPV4_CONNECT) == 0);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 0, 0, 1),
                                        443U, KIRA_NPFD_PROTO_TCP, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_CIDR_NO_MATCH);

    /* Add /24 TCP range + /32 UDP DNS */
    CHECK(kira_net_policy_fd_add_cidr_rule_str(&pol, "10.42.0.0/24",
                                               8000U, 8080U, KIRA_NPFD_PROTO_TCP) == 0);
    CHECK(kira_net_policy_fd_add_cidr_rule_str(&pol, "1.1.1.1/32",
                                               53U, 53U, KIRA_NPFD_PROTO_UDP) == 0);

    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 42, 0, 254),
                                        8080U, KIRA_NPFD_PROTO_TCP, &verdict) == 0);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 42, 1, 1),
                                        8080U, KIRA_NPFD_PROTO_TCP, &verdict) == -EACCES);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 42, 0, 1),
                                        8081U, KIRA_NPFD_PROTO_TCP, &verdict) == -EACCES);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(10, 42, 0, 1),
                                        8000U, KIRA_NPFD_PROTO_UDP, &verdict) == -EACCES);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(1, 1, 1, 1),
                                        53U, KIRA_NPFD_PROTO_UDP, &verdict) == 0);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(1, 1, 1, 2),
                                        53U, KIRA_NPFD_PROTO_UDP, &verdict) == -EACCES);

    /* Test /0 wildcard CIDR safely matches any IPv4 on allowed port */
    CHECK(kira_net_policy_fd_init(&pol, 21, 7U, 4U, KIRA_NPFD_CAP_IPV4_CONNECT) == 0);
    CHECK(kira_net_policy_fd_add_cidr_rule_str(&pol, "0.0.0.0/0",
                                               443U, 443U, KIRA_NPFD_PROTO_TCP) == 0);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(203, 0, 113, 9),
                                        443U, KIRA_NPFD_PROTO_TCP, &verdict) == 0);
    CHECK(kira_net_policy_fd_check_ipv4(&pol, kira_net_policy_fd_ipv4_make(203, 0, 113, 9),
                                        80U, KIRA_NPFD_PROTO_TCP, &verdict) == -EACCES);

    /* Inverted port range rejected, and capacity limit enforced (-ENOSPC) */
    CHECK(kira_net_policy_fd_add_cidr_rule(&pol, 0U, 0U, 9000U, 8000U, KIRA_NPFD_PROTO_TCP) == -EINVAL);
    CHECK(kira_net_policy_fd_init(&pol, 22, 7U, 4U, KIRA_NPFD_CAP_IPV4_CONNECT) == 0);
    for (size_t i = 0U; i < KIRA_NET_POLICY_FD_MAX_RULES; ++i) {
        CHECK(kira_net_policy_fd_add_cidr_rule(&pol,
                                               kira_net_policy_fd_ipv4_make(10, 0, 0, (uint8_t)i),
                                               32U, 443U, 443U, KIRA_NPFD_PROTO_TCP) == 0);
    }
    CHECK(kira_net_policy_fd_add_cidr_rule(&pol, kira_net_policy_fd_ipv4_make(10, 0, 1, 1),
                                           32U, 443U, 443U, KIRA_NPFD_PROTO_TCP) == -ENOSPC);

    return 0;
}

static int test_io_uring_defer_taskrun_and_sqpoll_gate(void) {
    kira_net_policy_fd_t pol;
    kira_net_policy_fd_verdict_t verdict = KIRA_NPFD_VERDICT_ALLOW;
    kira_net_policy_fd_uring_req_t req;

    /* 1-core and 2-core hosts MUST strictly forbid SQPOLL even with ALL caps */
    for (uint32_t cores = 1U; cores <= 2U; ++cores) {
        CHECK(kira_net_policy_fd_init(&pol, 30, 8U, cores, KIRA_NPFD_CAP_ALL_MASK) == 0);
        req.setup_flags = KIRA_NPFD_IORING_SETUP_SQPOLL;
        req.sq_entries = 128U;
        CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EPERM);
        CHECK(verdict == KIRA_NPFD_VERDICT_DENY_SQPOLL_LOW_CORES);

        /* Even SQPOLL + SQ_AFF forbidden on <= 2 cores */
        req.setup_flags = KIRA_NPFD_IORING_SETUP_SQPOLL | KIRA_NPFD_IORING_SETUP_SQ_AFF;
        CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EPERM);
        CHECK(verdict == KIRA_NPFD_VERDICT_DENY_SQPOLL_LOW_CORES);

        /* DEFER_TASKRUN without SINGLE_ISSUER rejected */
        req.setup_flags = KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN;
        CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);
        CHECK(verdict == KIRA_NPFD_VERDICT_DENY_MISSING_SINGLE_ISSUER);

        /* DEFER_TASKRUN + SINGLE_ISSUER allowed */
        req.setup_flags = KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN |
                          KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER;
        CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == 0);
        CHECK(verdict == KIRA_NPFD_VERDICT_ALLOW);

        /* Plain io_uring without DEFER_TASKRUN denied when require_defer_taskrun=true */
        req.setup_flags = 0U;
        CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EACCES);
        CHECK(verdict == KIRA_NPFD_VERDICT_DENY_DEFER_TASKRUN_REQUIRED);
    }

    /* 3-core+ host: SQPOLL requires CAP_IO_URING_SQPOLL */
    CHECK(kira_net_policy_fd_init(&pol, 31, 8U, 3U,
                                  KIRA_NPFD_CAP_IO_URING | KIRA_NPFD_CAP_IO_URING_DEFER_TASKRUN) == 0);
    req.setup_flags = KIRA_NPFD_IORING_SETUP_SQPOLL;
    req.sq_entries = 64U;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_CAP_MISSING);

    /* 4-core host with CAP_IO_URING_SQPOLL: SQPOLL allowed, but SQPOLL+DEFER_TASKRUN conflicts */
    CHECK(kira_net_policy_fd_init(&pol, 32, 8U, 4U, KIRA_NPFD_CAP_ALL_MASK) == 0);
    req.setup_flags = KIRA_NPFD_IORING_SETUP_SQPOLL;
    req.sq_entries = 256U;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == 0);
    CHECK(verdict == KIRA_NPFD_VERDICT_ALLOW);

    req.setup_flags = KIRA_NPFD_IORING_SETUP_SQPOLL |
                      KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN |
                      KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_CONFLICTING_FLAGS);

    /* SQ_AFF without SQPOLL conflicts */
    req.setup_flags = KIRA_NPFD_IORING_SETUP_SQ_AFF;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_CONFLICTING_FLAGS);

    /* Non-power-of-two, zero, oversized sq_entries, and unknown flags rejected */
    req.setup_flags = KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN | KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER;
    req.sq_entries = 0U;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);
    req.sq_entries = 48U;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);
    req.sq_entries = 8192U;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);
    req.sq_entries = 64U;
    req.setup_flags = (1U << 31);
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EINVAL);

    /* Missing DEFER_TASKRUN capability rejected */
    CHECK(kira_net_policy_fd_init(&pol, 33, 8U, 4U, KIRA_NPFD_CAP_IO_URING) == 0);
    req.setup_flags = KIRA_NPFD_IORING_SETUP_DEFER_TASKRUN | KIRA_NPFD_IORING_SETUP_SINGLE_ISSUER;
    req.sq_entries = 64U;
    CHECK(kira_net_policy_fd_check_io_uring(&pol, &req, &verdict) == -EACCES);
    CHECK(verdict == KIRA_NPFD_VERDICT_DENY_CAP_MISSING);

    return 0;
}

int main(void) {
    CHECK(test_init_and_invalid_args() == 0);
    CHECK(test_landlock_abstract_unix_blocking() == 0);
    CHECK(test_cidr_masks_and_allowlist() == 0);
    CHECK(test_io_uring_defer_taskrun_and_sqpoll_gate() == 0);
    CHECK(kira_net_policy_fd_selftest() == 0);
    printf("test_kira_net_policy_fd: ALL PASS\n");
    return 0;
}
