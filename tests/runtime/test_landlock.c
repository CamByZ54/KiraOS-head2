#include "kira_landlock.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define LL_ASSERT(cond)       \
    do {                      \
        assert(cond);         \
        ++g_checks;           \
    } while (0)

static void test_abi_bitmasks_and_init(void) {
    LL_ASSERT(kira_ll_abi_fs_mask(0U) == 0ULL);
    LL_ASSERT(kira_ll_abi_fs_mask(10U) == 0ULL);
    LL_ASSERT(kira_ll_abi_net_mask(1U) == 0ULL);
    LL_ASSERT(kira_ll_abi_net_mask(2U) == 0ULL);
    LL_ASSERT(kira_ll_abi_net_mask(3U) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(0U) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(5U) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(10U) == 0ULL);

    /* ABI v1: core FS rights only, no REFER/TRUNCATE/IOCTL_DEV/NET */
    uint64_t v1_fs = kira_ll_abi_fs_mask(KIRA_LL_ABI_V1);
    LL_ASSERT((v1_fs & KIRA_LL_FS_EXECUTE) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_WRITE_FILE) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_READ_FILE) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_READ_DIR) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_REMOVE_DIR) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_REMOVE_FILE) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_MAKE_REG) != 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_REFER) == 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_TRUNCATE) == 0ULL);
    LL_ASSERT((v1_fs & KIRA_LL_FS_IOCTL_DEV) == 0ULL);

    /* ABI v2 adds REFER */
    uint64_t v2_fs = kira_ll_abi_fs_mask(KIRA_LL_ABI_V2);
    LL_ASSERT((v2_fs & KIRA_LL_FS_REFER) != 0ULL);
    LL_ASSERT((v2_fs & KIRA_LL_FS_TRUNCATE) == 0ULL);

    /* ABI v3 adds TRUNCATE */
    uint64_t v3_fs = kira_ll_abi_fs_mask(KIRA_LL_ABI_V3);
    LL_ASSERT((v3_fs & KIRA_LL_FS_TRUNCATE) != 0ULL);
    LL_ASSERT((v3_fs & KIRA_LL_FS_IOCTL_DEV) == 0ULL);

    /* ABI v4 adds TCP network rights */
    uint64_t v4_net = kira_ll_abi_net_mask(KIRA_LL_ABI_V4);
    LL_ASSERT(v4_net == (KIRA_LL_NET_BIND_TCP | KIRA_LL_NET_CONNECT_TCP));

    /* ABI v5 adds IOCTL_DEV */
    uint64_t v5_fs = kira_ll_abi_fs_mask(KIRA_LL_ABI_V5);
    LL_ASSERT((v5_fs & KIRA_LL_FS_IOCTL_DEV) != 0ULL);
    LL_ASSERT(kira_ll_abi_net_mask(KIRA_LL_ABI_V5) == v4_net);

    /* ABI v6 adds IPC scoping (ABSTRACT_UNIX_SOCKET | SIGNAL) */
    uint64_t v6_scope = kira_ll_abi_scope_mask(KIRA_LL_ABI_V6);
    LL_ASSERT(v6_scope == (KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_LL_SCOPE_SIGNAL));
    LL_ASSERT(kira_ll_abi_fs_mask(KIRA_LL_ABI_V6) == v5_fs);
    LL_ASSERT(kira_ll_abi_net_mask(KIRA_LL_ABI_V6) == v4_net);

    /* Invalid ABI ruleset init */
    kira_ll_ruleset_t bad = kira_ll_ruleset_init(0U);
    LL_ASSERT(!bad.valid);
    LL_ASSERT(kira_ll_add_path_rule(&bad, "/usr", KIRA_LL_FS_READ_FILE) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_ll_check_path(&bad, "/usr/bin", KIRA_LL_FS_READ_FILE) == KIRA_LL_DENY_INVALID);

    /* ABI v1 rejects v3 TRUNCATE right in rule registration */
    kira_ll_ruleset_t rs_v1 = kira_ll_ruleset_init(KIRA_LL_ABI_V1);
    LL_ASSERT(rs_v1.valid);
    LL_ASSERT(rs_v1.scoped == 0ULL);
    LL_ASSERT(kira_ll_add_path_rule(&rs_v1, "/tmp", KIRA_LL_FS_TRUNCATE) == KIRA_LL_ERR_UNSUPPORTED_RIGHT);
    /* Unhandled TRUNCATE right is not restricted by ABI v1 */
    LL_ASSERT(kira_ll_check_path(&rs_v1, "/tmp/file", KIRA_LL_FS_TRUNCATE) == KIRA_LL_ALLOW);

    /* ABI v6 ruleset init populates full IPC scope mask */
    kira_ll_ruleset_t rs_v6 = kira_ll_ruleset_init(KIRA_LL_ABI_V6);
    LL_ASSERT(rs_v6.valid);
    LL_ASSERT(rs_v6.scoped == KIRA_LL_ABI_V6_SCOPE_MASK);
}

static void test_path_normalization_and_traversal(void) {
    char out[KIRA_LL_MAX_PATH_LEN];
    size_t len = 0U;

    LL_ASSERT(kira_ll_normalize_path("/", out, sizeof(out), &len) == KIRA_LL_OK);
    LL_ASSERT(strcmp(out, "/") == 0 && len == 1U);

    LL_ASSERT(kira_ll_normalize_path("///", out, sizeof(out), &len) == KIRA_LL_OK);
    LL_ASSERT(strcmp(out, "/") == 0 && len == 1U);

    LL_ASSERT(kira_ll_normalize_path("/././", out, sizeof(out), &len) == KIRA_LL_OK);
    LL_ASSERT(strcmp(out, "/") == 0 && len == 1U);

    LL_ASSERT(kira_ll_normalize_path("/usr//local/./bin/", out, sizeof(out), &len) == KIRA_LL_OK);
    LL_ASSERT(strcmp(out, "/usr/local/bin") == 0 && len == 14U);

    /* Legitimate dotted filenames must be preserved */
    LL_ASSERT(kira_ll_normalize_path("/home/kira/.bashrc", out, sizeof(out), &len) == KIRA_LL_OK);
    LL_ASSERT(strcmp(out, "/home/kira/.bashrc") == 0);

    LL_ASSERT(kira_ll_normalize_path("/tmp/foo..bar/..hidden/a...", out, sizeof(out), &len) == KIRA_LL_OK);
    LL_ASSERT(strcmp(out, "/tmp/foo..bar/..hidden/a...") == 0);

    /* Relative paths rejected */
    LL_ASSERT(kira_ll_normalize_path("relative/path", out, sizeof(out), &len) == KIRA_LL_ERR_INVALID_PATH);
    LL_ASSERT(kira_ll_normalize_path("", out, sizeof(out), &len) == KIRA_LL_ERR_INVALID_PATH);

    /* '..' traversal rejected in every position */
    LL_ASSERT(kira_ll_normalize_path("/..", out, sizeof(out), &len) == KIRA_LL_ERR_TRAVERSAL);
    LL_ASSERT(kira_ll_normalize_path("/../etc/passwd", out, sizeof(out), &len) == KIRA_LL_ERR_TRAVERSAL);
    LL_ASSERT(kira_ll_normalize_path("/usr/../etc/passwd", out, sizeof(out), &len) == KIRA_LL_ERR_TRAVERSAL);
    LL_ASSERT(kira_ll_normalize_path("/var/log/app/..", out, sizeof(out), &len) == KIRA_LL_ERR_TRAVERSAL);
    LL_ASSERT(kira_ll_normalize_path("/var/log/../../etc/shadow", out, sizeof(out), &len) == KIRA_LL_ERR_TRAVERSAL);
}

static void test_longest_ancestor_and_prefix_safety(void) {
    kira_ll_ruleset_t rs = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    LL_ASSERT(rs.valid);

    /* Layered hierarchy: / (read_dir) -> /var (RO) -> /var/log (RW+TRUNCATE) -> /var/log/audit (READ_FILE only) */
    LL_ASSERT(kira_ll_add_path_rule(&rs, "/", KIRA_LL_FS_READ_DIR) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_path_rule(&rs, "/var/", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_READ_DIR) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_path_rule(&rs, "/var//log/.", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_MAKE_REG) == KIRA_LL_OK);
    /* Merge TRUNCATE into existing /var/log rule */
    LL_ASSERT(kira_ll_add_path_rule(&rs, "/var/log", KIRA_LL_FS_TRUNCATE) == KIRA_LL_OK);
    LL_ASSERT(rs.path_rule_count == 3U);

    /* Child rule on /var/log/audit unions with ancestor rules (Linux Landlock
     * union semantics within a single ruleset: child rules cannot revoke rights
     * already granted to an ancestor; narrowing requires a stacked domain). */
    LL_ASSERT(kira_ll_add_path_rule(&rs, "/var/log/audit", KIRA_LL_FS_READ_FILE) == KIRA_LL_OK);
    LL_ASSERT(rs.path_rule_count == 4U);

    /* Exact & descendant matches */
    LL_ASSERT(kira_ll_check_path(&rs, "/etc", KIRA_LL_FS_READ_DIR) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/etc/passwd", KIRA_LL_FS_READ_FILE) == KIRA_LL_DENY);

    LL_ASSERT(kira_ll_check_path(&rs, "/var/cache/pkg.db", KIRA_LL_FS_READ_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/var/cache/pkg.db", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_DENY);

    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/app/syslog.txt",
                                 KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_TRUNCATE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/app/syslog.txt", KIRA_LL_FS_REMOVE_FILE) == KIRA_LL_DENY);

    /* Linux Landlock union semantics: /var/log/audit inherits all rights from
     * matching ancestors (/, /var, /var/log) in addition to its own rule. */
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/audit/events.log", KIRA_LL_FS_READ_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/audit/events.log", KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_TRUNCATE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/audit/events.log", KIRA_LL_FS_READ_DIR) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/audit/events.log", KIRA_LL_FS_REMOVE_FILE) == KIRA_LL_DENY);

    /* Prefix-boundary safety: /var/log_secret must match /var (RO), NOT /var/log (RW) */
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log_secret/key.pem", KIRA_LL_FS_READ_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log_secret/key.pem", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_DENY);

    /* Traversal attack from allowed directory must be denied with DENY_TRAVERSAL */
    LL_ASSERT(kira_ll_check_path(&rs, "/var/log/../../etc/shadow", KIRA_LL_FS_READ_FILE) == KIRA_LL_DENY_TRAVERSAL);
    LL_ASSERT(kira_ll_add_path_rule(&rs, "/var/log/../etc", KIRA_LL_FS_READ_FILE) == KIRA_LL_ERR_TRAVERSAL);
}

static void test_network_rules(void) {
    /* ABI v3 does not support TCP network rules */
    kira_ll_ruleset_t rs_v3 = kira_ll_ruleset_init(KIRA_LL_ABI_V3);
    LL_ASSERT(kira_ll_add_net_rule(&rs_v3, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    /* Unhandled on v3 -> allowed */
    LL_ASSERT(kira_ll_check_net(&rs_v3, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ALLOW);

    /* ABI v4+ enforces TCP bind & connect rules */
    kira_ll_ruleset_t rs_v4 = kira_ll_ruleset_init(KIRA_LL_ABI_V4);
    LL_ASSERT(kira_ll_add_net_rule(&rs_v4, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_net_rule(&rs_v4, 8080U, KIRA_LL_NET_BIND_TCP) == KIRA_LL_OK);
    /* Merge CONNECT_TCP into existing port 8080 rule */
    LL_ASSERT(kira_ll_add_net_rule(&rs_v4, 8080U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);
    LL_ASSERT(rs_v4.net_rule_count == 2U);

    LL_ASSERT(kira_ll_check_net(&rs_v4, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_net(&rs_v4, 443U, KIRA_LL_NET_BIND_TCP) == KIRA_LL_DENY);
    LL_ASSERT(kira_ll_check_net(&rs_v4, 8080U, KIRA_LL_NET_BIND_TCP | KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_net(&rs_v4, 22U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_DENY);
    LL_ASSERT(kira_ll_check_net(&rs_v4, 80U, KIRA_LL_NET_BIND_TCP) == KIRA_LL_DENY);
}

static void test_stacked_domain_monotonicity(void) {
    kira_ll_ruleset_t *parent = (kira_ll_ruleset_t *)malloc(sizeof(*parent));
    LL_ASSERT(parent != NULL);
    *parent = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    LL_ASSERT(kira_ll_add_path_rule(parent, "/usr", KIRA_LL_FS_RO) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_path_rule(parent, "/tmp", KIRA_LL_FS_RW) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_net_rule(parent, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_net_rule(parent, 80U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);

    /* Child tries to widen / to RW and allow port 22, while dropping port 80 */
    kira_ll_ruleset_t *child = (kira_ll_ruleset_t *)malloc(sizeof(*child));
    LL_ASSERT(child != NULL);
    *child = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    LL_ASSERT(kira_ll_add_path_rule(child, "/", KIRA_LL_FS_RW) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_net_rule(child, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_net_rule(child, 22U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);

    kira_ll_domain_t *dom = (kira_ll_domain_t *)calloc(1, sizeof(*dom));
    LL_ASSERT(dom != NULL);
    kira_ll_domain_init(dom);
    LL_ASSERT(kira_ll_domain_push_ruleset(dom, parent) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_domain_push_ruleset(dom, child) == KIRA_LL_OK);

    /* Intersection preserved: /usr is RO only, /etc still denied, /tmp is RW */
    LL_ASSERT(kira_ll_domain_check_path(dom, "/usr/bin/ls", KIRA_LL_FS_EXECUTE | KIRA_LL_FS_READ_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_domain_check_path(dom, "/usr/bin/ls", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_DENY);
    LL_ASSERT(kira_ll_domain_check_path(dom, "/etc/passwd", KIRA_LL_FS_READ_FILE) == KIRA_LL_DENY);
    LL_ASSERT(kira_ll_domain_check_path(dom, "/tmp/work.dat", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);

    /* Network intersection: only port 443 allowed by both layers */
    LL_ASSERT(kira_ll_domain_check_net(dom, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_domain_check_net(dom, 80U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_DENY);
    LL_ASSERT(kira_ll_domain_check_net(dom, 22U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_DENY);

    free(dom);
    free(child);
    free(parent);
}

static void test_policy_compiler_and_formatters(void) {
    const char *policy =
        "# KiraOS Web Worker Sandbox Policy\n"
        "abi 5\n"
        "fs /usr ro\n"
        "fs /tmp/worker rw|truncate|refer\n"
        "net 443 connect_tcp\n"
        "net 8443 bind_tcp|connect_tcp # local TLS listener\n";

    kira_ll_ruleset_t rs;
    size_t err_line = 999U;
    LL_ASSERT(kira_ll_compile_policy(policy, &rs, &err_line) == KIRA_LL_OK);
    LL_ASSERT(err_line == 0U);
    LL_ASSERT(rs.abi_version == KIRA_LL_ABI_V5);
    LL_ASSERT(rs.scoped == 0ULL);
    LL_ASSERT(rs.path_rule_count == 2U);
    LL_ASSERT(rs.net_rule_count == 2U);

    LL_ASSERT(kira_ll_check_path(&rs, "/usr/lib/libc.so", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_EXECUTE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(&rs, "/tmp/worker/cache.bin", KIRA_LL_FS_WRITE_FILE | KIRA_LL_FS_TRUNCATE | KIRA_LL_FS_REFER) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_net(&rs, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_net(&rs, 8443U, KIRA_LL_NET_BIND_TCP) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_net(&rs, 9000U, KIRA_LL_NET_BIND_TCP) == KIRA_LL_DENY);

    /* Policy with traversal error reports exact line */
    const char *bad_policy =
        "abi 4\n"
        "fs /usr ro\n"
        "fs /tmp/../etc ro\n";
    LL_ASSERT(kira_ll_compile_policy(bad_policy, &rs, &err_line) == KIRA_LL_ERR_TRAVERSAL);
    LL_ASSERT(err_line == 3U);

    /* Rights formatters */
    char buf[128];
    LL_ASSERT(kira_ll_format_fs_rights(KIRA_LL_FS_READ_FILE | KIRA_LL_FS_TRUNCATE, buf, sizeof(buf)) == KIRA_LL_OK);
    LL_ASSERT(strcmp(buf, "read_file|truncate") == 0);
    LL_ASSERT(kira_ll_format_net_rights(KIRA_LL_NET_BIND_TCP | KIRA_LL_NET_CONNECT_TCP, buf, sizeof(buf)) == KIRA_LL_OK);
    LL_ASSERT(strcmp(buf, "bind_tcp|connect_tcp") == 0);
    LL_ASSERT(kira_ll_format_net_rights(0ULL, buf, sizeof(buf)) == KIRA_LL_OK);
    LL_ASSERT(strcmp(buf, "none") == 0);
    LL_ASSERT(kira_ll_format_net_rights(KIRA_LL_NET_BIND_TCP, buf, 4U) == KIRA_LL_ERR_BUFSIZE);
}

static void test_strict_abi_network_enforcement(void) {
    const uint64_t net_mask = KIRA_LL_NET_CONNECT_TCP | KIRA_LL_NET_BIND_TCP;

    /* 1. abi = 1, 2, 3 with handled_net != 0 and require_landlock = true -> FAILS CLOSED */
    LL_ASSERT(kira_landlock_check_abi_strict(1, net_mask, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_landlock_check_abi_strict(2, net_mask, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_landlock_check_abi_strict(3, net_mask, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_landlock_check_abi_strict(3, KIRA_LL_NET_CONNECT_TCP, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_landlock_check_abi_strict(0, net_mask, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_landlock_check_abi_strict(-1, net_mask, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);

    /* 2. abi = 4, 5, 6 with handled_net != 0 and require_landlock = true -> PASSES */
    LL_ASSERT(kira_landlock_check_abi_strict(4, net_mask, true) == KIRA_LL_OK);
    LL_ASSERT(kira_landlock_check_abi_strict(5, net_mask, true) == KIRA_LL_OK);
    LL_ASSERT(kira_landlock_check_abi_strict(6, net_mask, true) == KIRA_LL_OK);

    /* 3. abi = 1..3 with handled_net != 0 and require_landlock = false -> gracefully degrades */
    LL_ASSERT(kira_landlock_check_abi_strict(1, net_mask, false) == KIRA_LL_DEGRADED_NET);
    LL_ASSERT(kira_landlock_check_abi_strict(2, net_mask, false) == KIRA_LL_DEGRADED_NET);
    LL_ASSERT(kira_landlock_check_abi_strict(3, net_mask, false) == KIRA_LL_DEGRADED_NET);

    /* 4. abi = 1..3 with handled_net == 0 and require_landlock = true -> PASSES (FS-only profile) */
    LL_ASSERT(kira_landlock_check_abi_strict(1, 0ULL, true) == KIRA_LL_OK);
    LL_ASSERT(kira_landlock_check_abi_strict(2, 0ULL, true) == KIRA_LL_OK);
    LL_ASSERT(kira_landlock_check_abi_strict(3, 0ULL, true) == KIRA_LL_OK);

    /* Ruleset-level enforcement planning & status reporting */
    kira_ll_ruleset_t *rs_net_v4 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_net_v4));
    kira_ll_ruleset_t *rs_net = (kira_ll_ruleset_t *)malloc(sizeof(*rs_net));
    LL_ASSERT(rs_net_v4 != NULL && rs_net != NULL);
    *rs_net_v4 = kira_ll_ruleset_init(KIRA_LL_ABI_V4);
    *rs_net = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    LL_ASSERT(rs_net->valid && rs_net->handled_net != 0ULL);
    kira_ll_abi_plan_t plan;

    /* Strict mode on kernel ABI 3 with network-scoped ruleset -> fails closed */
    LL_ASSERT(kira_ll_check_ruleset_abi(rs_net, 3, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_ll_prepare_enforcement(rs_net, 3, true, &plan) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_UNSUPPORTED);
    LL_ASSERT(plan.effective_abi == 0U);
    LL_ASSERT(plan.effective_fs == 0ULL);
    LL_ASSERT(plan.effective_net == 0ULL);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(!plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* Best-effort mode on kernel ABI 3 with ABI v5 ruleset -> degrades net + ioctl cleanly */
    LL_ASSERT(kira_ll_check_ruleset_abi(rs_net, 3, false) == KIRA_LL_DEGRADED_NET);
    LL_ASSERT(kira_ll_prepare_enforcement(rs_net, 3, false, &plan) == KIRA_LL_DEGRADED_NET);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_DEGRADED_NET);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V3);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V3_FS_MASK);
    LL_ASSERT(plan.effective_net == 0ULL);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(plan.net_degraded);
    LL_ASSERT(plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* Strict mode on kernel ABI 4 with ABI v4 ruleset -> passes with full net mask */
    LL_ASSERT(kira_ll_prepare_enforcement(rs_net_v4, 4, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V4);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V4_FS_MASK);
    LL_ASSERT(plan.effective_net == KIRA_LL_ABI_V4_NET_MASK);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(!plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* Strict mode on kernel ABI 5 with ABI v5 ruleset -> passes with IOCTL_DEV + net */
    LL_ASSERT(kira_ll_prepare_enforcement(rs_net, 5, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V5);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V5_FS_MASK);
    LL_ASSERT(plan.effective_net == KIRA_LL_ABI_V5_NET_MASK);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(!plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* FS-only ruleset on kernel ABI 3 with require_landlock = true -> passes */
    kira_ll_ruleset_t *rs_fs_only = (kira_ll_ruleset_t *)malloc(sizeof(*rs_fs_only));
    LL_ASSERT(rs_fs_only != NULL);
    *rs_fs_only = kira_ll_ruleset_init(KIRA_LL_ABI_V3);
    LL_ASSERT(rs_fs_only->valid && rs_fs_only->handled_net == 0ULL);
    LL_ASSERT(kira_ll_check_ruleset_abi(rs_fs_only, 3, true) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_prepare_enforcement(rs_fs_only, 3, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V3);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V3_FS_MASK);
    LL_ASSERT(plan.effective_net == 0ULL);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(!plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* Invalid / NULL argument guards */
    kira_ll_ruleset_t *bad = (kira_ll_ruleset_t *)malloc(sizeof(*bad));
    LL_ASSERT(bad != NULL);
    *bad = kira_ll_ruleset_init(0U);
    LL_ASSERT(kira_ll_check_ruleset_abi(NULL, 5, true) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(kira_ll_check_ruleset_abi(bad, 5, true) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_ll_prepare_enforcement(NULL, 5, true, &plan) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(kira_ll_prepare_enforcement(rs_net, 5, true, NULL) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(kira_ll_prepare_enforcement(bad, 5, true, &plan) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_UNSUPPORTED);

    free(bad);
    free(rs_fs_only);
    free(rs_net);
    free(rs_net_v4);
}

static void test_abi_v5_ioctl_and_v6_ipc_scoping(void) {
    /* 1. Scope bitmask helper across ABI 0..7 */
    LL_ASSERT(kira_ll_abi_scope_mask(0U) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V1) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V2) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V3) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V4) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V5) == 0ULL);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V6) ==
              (KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_LL_SCOPE_SIGNAL));
    LL_ASSERT(kira_ll_abi_scope_mask(10U) == 0ULL);

    /* 2. kira_ll_ruleset_set_scope() validation */
    kira_ll_ruleset_t *bad = (kira_ll_ruleset_t *)malloc(sizeof(*bad));
    kira_ll_ruleset_t *rs_v5 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_v5));
    kira_ll_ruleset_t *rs_v6 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_v6));
    LL_ASSERT(bad != NULL && rs_v5 != NULL && rs_v6 != NULL);
    *bad = kira_ll_ruleset_init(0U);
    *rs_v5 = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    *rs_v6 = kira_ll_ruleset_init(KIRA_LL_ABI_V6);

    LL_ASSERT(kira_ll_ruleset_set_scope(NULL, KIRA_LL_SCOPE_SIGNAL) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(kira_ll_ruleset_set_scope(bad, KIRA_LL_SCOPE_SIGNAL) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v5, KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v5, 0ULL) == KIRA_LL_OK);
    LL_ASSERT(rs_v5->scoped == 0ULL);

    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v6, (1ULL << 2)) == KIRA_LL_ERR_UNSUPPORTED_RIGHT);
    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v6, KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET) == KIRA_LL_OK);
    LL_ASSERT(rs_v6->scoped == KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET);
    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v6, KIRA_LL_SCOPE_SIGNAL) == KIRA_LL_OK);
    LL_ASSERT(rs_v6->scoped == KIRA_LL_SCOPE_SIGNAL);
    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v6, KIRA_LL_ABI_V6_SCOPE_MASK) == KIRA_LL_OK);
    LL_ASSERT(rs_v6->scoped == KIRA_LL_ABI_V6_SCOPE_MASK);

    /* 3. ABI v5 IOCTL_DEV: ABI 4 fail-closed vs best-effort degraded */
    kira_ll_abi_plan_t plan;
    LL_ASSERT(kira_ll_prepare_enforcement(rs_v5, 4, true, &plan) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_UNSUPPORTED);
    LL_ASSERT(plan.effective_abi == 0U);
    LL_ASSERT(!plan.ioctl_degraded);

    LL_ASSERT(kira_ll_prepare_enforcement(rs_v5, 4, false, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V4);
    LL_ASSERT((plan.effective_fs & KIRA_LL_FS_IOCTL_DEV) == 0ULL);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V4_FS_MASK);
    LL_ASSERT(plan.effective_net == KIRA_LL_ABI_V4_NET_MASK);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* 4. ABI v6 IPC scoping: ABI 4/5 fail-closed vs best-effort degraded vs ABI 6/7 full */
    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 5, true, &plan) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_UNSUPPORTED);
    LL_ASSERT(plan.effective_abi == 0U);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.scope_degraded);

    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 5, false, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V5);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V5_FS_MASK);
    LL_ASSERT(plan.effective_net == KIRA_LL_ABI_V5_NET_MASK);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(!plan.ioctl_degraded);
    LL_ASSERT(plan.scope_degraded);

    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 4, true, &plan) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_UNSUPPORTED);

    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 4, false, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V4);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V4_FS_MASK);
    LL_ASSERT(plan.effective_net == KIRA_LL_ABI_V4_NET_MASK);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(plan.ioctl_degraded);
    LL_ASSERT(plan.scope_degraded);

    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 6, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.status == KIRA_LL_ABI_STATUS_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V6);
    LL_ASSERT(plan.effective_fs == KIRA_LL_ABI_V6_FS_MASK);
    LL_ASSERT(plan.effective_net == KIRA_LL_ABI_V6_NET_MASK);
    LL_ASSERT(plan.effective_scope == KIRA_LL_ABI_V6_SCOPE_MASK);
    LL_ASSERT(!plan.net_degraded);
    LL_ASSERT(!plan.ioctl_degraded);
    LL_ASSERT(!plan.scope_degraded);

    /* Kernel ABI 7 negotiates cleanly to KIRA_LL_ABI_V7; future ABI 10 clamps to KIRA_LL_ABI_V9 */
    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 7, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V7);
    LL_ASSERT(plan.effective_scope == KIRA_LL_ABI_V7_SCOPE_MASK);
    LL_ASSERT(!plan.ioctl_degraded && !plan.scope_degraded && !plan.net_degraded);

    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 10, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V9);
    LL_ASSERT(plan.effective_scope == KIRA_LL_ABI_V9_SCOPE_MASK);
    LL_ASSERT(!plan.ioctl_degraded && !plan.scope_degraded && !plan.net_degraded);

    /* Clearing scoped on ABI v6 ruleset allows strict enforcement on kernel ABI 5 */
    LL_ASSERT(kira_ll_ruleset_set_scope(rs_v6, 0ULL) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_prepare_enforcement(rs_v6, 5, true, &plan) == KIRA_LL_OK);
    LL_ASSERT(plan.effective_abi == KIRA_LL_ABI_V5);
    LL_ASSERT(plan.effective_scope == 0ULL);
    LL_ASSERT(!plan.scope_degraded);

    /* 5. DSL scope abstract_unix_socket / scope signal */
    const char *policy_v6 =
        "abi 6\n"
        "fs /usr ro\n"
        "fs /dev/dri ioctl_dev|read_file\n"
        "scope abstract_unix_socket\n"
        "scope signal\n";
    kira_ll_ruleset_t *compiled = (kira_ll_ruleset_t *)calloc(1, sizeof(*compiled));
    LL_ASSERT(compiled != NULL);
    size_t err_line = 999U;
    LL_ASSERT(kira_ll_compile_policy(policy_v6, compiled, &err_line) == KIRA_LL_OK);
    LL_ASSERT(err_line == 0U);
    LL_ASSERT(compiled->abi_version == KIRA_LL_ABI_V6);
    LL_ASSERT(compiled->scoped == (KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_LL_SCOPE_SIGNAL));
    LL_ASSERT(kira_ll_check_path(compiled, "/dev/dri/renderD128", KIRA_LL_FS_IOCTL_DEV) == KIRA_LL_ALLOW);

    /* Single scope directive sets only that flag */
    const char *policy_sig_only =
        "abi 6\n"
        "scope signal\n";
    LL_ASSERT(kira_ll_compile_policy(policy_sig_only, compiled, &err_line) == KIRA_LL_OK);
    LL_ASSERT(compiled->scoped == KIRA_LL_SCOPE_SIGNAL);

    /* Combined scope expression with '|' */
    const char *policy_pipe =
        "abi 6\n"
        "scope abstract_unix_socket|signal\n";
    LL_ASSERT(kira_ll_compile_policy(policy_pipe, compiled, &err_line) == KIRA_LL_OK);
    LL_ASSERT(compiled->scoped == KIRA_LL_ABI_V6_SCOPE_MASK);

    /* DSL scope rejected on ABI < 6 with exact error line */
    const char *policy_bad_abi =
        "abi 5\n"
        "fs /usr ro\n"
        "scope abstract_unix_socket\n";
    LL_ASSERT(kira_ll_compile_policy(policy_bad_abi, compiled, &err_line) == KIRA_LL_ERR_UNSUPPORTED_ABI);
    LL_ASSERT(err_line == 3U);

    /* DSL unknown scope token fails with KIRA_LL_ERR_PARSE */
    const char *policy_bad_tok =
        "abi 6\n"
        "scope unknown_ipc\n";
    LL_ASSERT(kira_ll_compile_policy(policy_bad_tok, compiled, &err_line) == KIRA_LL_ERR_PARSE);
    LL_ASSERT(err_line == 2U);

    free(compiled);
    free(rs_v6);
    free(rs_v5);
    free(bad);
}

static void test_union_semantics_and_stacked_intersection(void) {
    /* Within a single ruleset, granting RW on /tmp and RO on /tmp/sub must
     * union all matching ancestor rules so write on /tmp/sub is ALLOWED. */
    kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)malloc(sizeof(*rs));
    LL_ASSERT(rs != NULL);
    *rs = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    LL_ASSERT(rs->valid);
    LL_ASSERT(kira_ll_add_path_rule(rs, "/tmp", KIRA_LL_FS_RW) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_add_path_rule(rs, "/tmp/sub", KIRA_LL_FS_RO) == KIRA_LL_OK);

    LL_ASSERT(kira_ll_check_path(rs, "/tmp/sub", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(rs, "/tmp/sub/file.txt", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(rs, "/tmp/sub/file.txt", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_path(rs, "/tmp/sub/file.txt", KIRA_LL_FS_TRUNCATE) == KIRA_LL_DENY);

    /* Stacked domains still intersect across layers: pushing a second layer
     * with RO on /tmp/sub restricts /tmp/sub to read-only. */
    kira_ll_ruleset_t *ro_layer = (kira_ll_ruleset_t *)malloc(sizeof(*ro_layer));
    LL_ASSERT(ro_layer != NULL);
    *ro_layer = kira_ll_ruleset_init(KIRA_LL_ABI_V5);
    LL_ASSERT(ro_layer->valid);
    LL_ASSERT(kira_ll_add_path_rule(ro_layer, "/tmp/sub", KIRA_LL_FS_RO) == KIRA_LL_OK);

    kira_ll_domain_t *dom = (kira_ll_domain_t *)calloc(1, sizeof(*dom));
    LL_ASSERT(dom != NULL);
    kira_ll_domain_init(dom);
    LL_ASSERT(kira_ll_domain_push_ruleset(dom, rs) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_domain_push_ruleset(dom, ro_layer) == KIRA_LL_OK);

    LL_ASSERT(kira_ll_domain_check_path(dom, "/tmp/sub/file.txt", KIRA_LL_FS_READ_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_domain_check_path(dom, "/tmp/sub/file.txt", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_DENY);
    LL_ASSERT(kira_ll_domain_check_path(dom, "/tmp/other.txt", KIRA_LL_FS_READ_FILE) == KIRA_LL_DENY);

    /* Defensive clamping of corrupted rule/layer counts to struct array limits */
    kira_ll_ruleset_t *clamped_rs = (kira_ll_ruleset_t *)malloc(sizeof(*clamped_rs));
    LL_ASSERT(clamped_rs != NULL);
    *clamped_rs = *rs;
    clamped_rs->path_rule_count = KIRA_LL_MAX_PATH_RULES + 100U;
    clamped_rs->net_rule_count = KIRA_LL_MAX_NET_RULES + 100U;
    LL_ASSERT(kira_ll_check_path(clamped_rs, "/tmp/sub/file.txt", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_check_net(clamped_rs, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_DENY);

    kira_ll_ruleset_t *net_ok = (kira_ll_ruleset_t *)malloc(sizeof(*net_ok));
    LL_ASSERT(net_ok != NULL);
    *net_ok = *rs;
    LL_ASSERT(kira_ll_add_net_rule(net_ok, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_OK);
    kira_ll_domain_t *clamped_dom = (kira_ll_domain_t *)calloc(1, sizeof(*clamped_dom));
    LL_ASSERT(clamped_dom != NULL);
    kira_ll_domain_init(clamped_dom);
    for (size_t i = 0; i < KIRA_LL_MAX_DOMAIN_LAYERS; ++i) {
        LL_ASSERT(kira_ll_domain_push_ruleset(clamped_dom, net_ok) == KIRA_LL_OK);
    }
    clamped_dom->layer_count = KIRA_LL_MAX_DOMAIN_LAYERS + 50U;
    LL_ASSERT(kira_ll_domain_check_path(clamped_dom, "/tmp/sub/file.txt", KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);
    LL_ASSERT(kira_ll_domain_check_net(clamped_dom, 443U, KIRA_LL_NET_CONNECT_TCP) == KIRA_LL_ALLOW);

    free(clamped_dom);
    free(net_ok);
    free(clamped_rs);
    free(dom);
    free(ro_layer);
    free(rs);
}

static void test_capsule_tcp_scoping(void) {
    /* 1. Runtime ABI probe gate: < 4 -> 0, >= 4 -> 1 */
    LL_ASSERT(kira_ll_supports_tcp_scoping(-1) == 0);
    LL_ASSERT(kira_ll_supports_tcp_scoping(0) == 0);
    LL_ASSERT(kira_ll_supports_tcp_scoping(1) == 0);
    LL_ASSERT(kira_ll_supports_tcp_scoping(2) == 0);
    LL_ASSERT(kira_ll_supports_tcp_scoping(3) == 0);
    LL_ASSERT(kira_ll_supports_tcp_scoping(4) == 1);
    LL_ASSERT(kira_ll_supports_tcp_scoping(5) == 1);
    LL_ASSERT(kira_ll_supports_tcp_scoping(6) == 1);
    LL_ASSERT(kira_ll_supports_tcp_scoping(7) == 1);

    /* 2. Rule validation */
    LL_ASSERT(kira_ll_validate_tcp_rules(NULL, 0U) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_validate_tcp_rules(NULL, 1U) == KIRA_LL_ERR_ARGS);

    const kira_ll_tcp_rule_t valid_connect[] = {
        { 443U, 1U, 0U },
        { 80U,  1U, 0U }
    };
    const kira_ll_tcp_rule_t valid_bind[] = {
        { 8080U, 0U, 1U }
    };
    const kira_ll_tcp_rule_t valid_both[] = {
        { 443U,  1U, 0U },
        { 8443U, 0U, 1U }
    };
    const kira_ll_tcp_rule_t bad_port[] = {
        { 443U, 1U, 0U },
        { 0U,   1U, 0U }
    };
    const kira_ll_tcp_rule_t bad_no_flags[] = {
        { 443U, 0U, 0U }
    };

    LL_ASSERT(kira_ll_validate_tcp_rules(valid_connect, 2U) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_validate_tcp_rules(valid_bind, 1U) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_validate_tcp_rules(valid_both, 2U) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_validate_tcp_rules(bad_port, 2U) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(kira_ll_validate_tcp_rules(bad_no_flags, 1U) == KIRA_LL_ERR_ARGS);

    /* Capacity boundary: 32 rules allowed, 33 rejected */
    kira_ll_tcp_rule_t bulk[33];
    for (size_t i = 0U; i < 33U; ++i) {
        bulk[i].port = (uint16_t)(1000U + i);
        bulk[i].allow_connect = 1U;
        bulk[i].allow_bind = 0U;
    }
    LL_ASSERT(kira_ll_validate_tcp_rules(bulk, 32U) == KIRA_LL_OK);
    LL_ASSERT(kira_ll_validate_tcp_rules(bulk, 33U) == KIRA_LL_ERR_FULL);

    /* 3. Policy builder: ABI >= 4 sets exact bits, ABI < 4 yields 0 cleanly */
    uint64_t handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_connect, 2U, 4, NULL) == KIRA_LL_ERR_ARGS);

    /* Invalid rules rejected even on ABI < 4 and output is cleared */
    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(bad_port, 2U, 3, &handled) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(handled == 0ULL);

    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(bad_no_flags, 1U, 4, &handled) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(handled == 0ULL);

    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(bulk, 33U, 5, &handled) == KIRA_LL_ERR_FULL);
    LL_ASSERT(handled == 0ULL);

    /* Older kernels (ABI < 4) degrade gracefully to 0 with KIRA_LL_OK */
    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_both, 2U, 3, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == 0ULL);

    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_both, 2U, 1, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == 0ULL);

    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_both, 2U, 0, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == 0ULL);

    /* ABI >= 4 sets CONNECT_TCP (1ULL<<1), BIND_TCP (1ULL<<0), or both */
    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_connect, 2U, 4, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == (1ULL << 1));
    LL_ASSERT(handled == KIRA_LL_NET_CONNECT_TCP);

    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_bind, 1U, 5, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == (1ULL << 0));
    LL_ASSERT(handled == KIRA_LL_NET_BIND_TCP);

    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(valid_both, 2U, 6, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == ((1ULL << 0) | (1ULL << 1)));
    LL_ASSERT(handled == (KIRA_LL_NET_BIND_TCP | KIRA_LL_NET_CONNECT_TCP));

    /* Empty rule list on ABI >= 4 sets 0 cleanly */
    handled = 0xDEADBEEFULL;
    LL_ASSERT(kira_ll_build_capsule_tcp_policy(NULL, 0U, 6, &handled) == KIRA_LL_OK);
    LL_ASSERT(handled == 0ULL);
}

static void test_v6_ipc_scope_flags_and_portal_root_guard(void) {
    /* 1. kira_landlock_v6_ipc_scope_flags(): 0x3ULL when abi >= 6, else 0ULL */
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(-1) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(0) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(1) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(2) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(3) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(4) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(5) == 0ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(6) == 0x3ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(6) ==
              (KIRA_LL_SCOPE_ABSTRACT_UNIX_SOCKET | KIRA_LL_SCOPE_SIGNAL));
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(7) == 0x3ULL);
    LL_ASSERT(kira_landlock_v6_ipc_scope_flags(100) == 0x3ULL);

    /* 2. kira_landlock_validate_portal_root(): reject NULL, empty, relative, and '..' */
    LL_ASSERT(kira_landlock_validate_portal_root(NULL, 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root(NULL, 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("", 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("relative/dir", 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("relative/dir", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("./local", 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("../home", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/..", 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/../etc", 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/../etc", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/docs/..", 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/docs/..", 1) == -1);

    /* 3. Overlong path rejected */
    char long_path[KIRA_LL_MAX_PATH_LEN + 16U];
    long_path[0] = '/';
    memset(long_path + 1U, 'a', sizeof(long_path) - 2U);
    long_path[sizeof(long_path) - 1U] = '\0';
    LL_ASSERT(kira_landlock_validate_portal_root(long_path, 0) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root(long_path, 1) == -1);

    /* 4. Strictly block /, /proc, /sys, /etc, /boot, /dev (and subtrees/unnormalized variants) when writable != 0 */
    LL_ASSERT(kira_landlock_validate_portal_root("/", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("///", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/./", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/proc", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/proc/", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/proc/self", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/sys", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("//sys/./fs/cgroup", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/etc", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/etc/systemd", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/boot", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/boot/efi", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/dev", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/dev/shm", 1) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/etc", 2) == -1);
    LL_ASSERT(kira_landlock_validate_portal_root("/", -1) == -1);

    /* 5. Read-only (writable == 0) allows system roots when path is valid and traversal-free */
    LL_ASSERT(kira_landlock_validate_portal_root("/", 0) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/proc", 0) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/sys", 0) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/etc", 0) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/boot", 0) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/dev", 0) == 0);

    /* 6. Safe writable portal roots and prefix-boundary safety */
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/Documents", 0) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/Documents", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/home/kira/.local/share/app", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/tmp/portal_workspace", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/etc_backup/portal", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/dev_projects/kira", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/proc_data", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/sysroot/home/kira", 1) == 0);
    LL_ASSERT(kira_landlock_validate_portal_root("/bootstrap/cache", 1) == 0);
}


static void test_w29_abi_v7_v9_delta(void) {
    /* 1. Constants & ABI v7-v9 bitmasks */
    LL_ASSERT(KIRA_LL_ABI_V7 == 7U);
    LL_ASSERT(KIRA_LL_ABI_V8 == 8U);
    LL_ASSERT(KIRA_LL_ABI_V9 == 9U);
    LL_ASSERT(KIRA_LL_ABI_MAX == 9U);
    LL_ASSERT(KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON == (1U << 1));
    LL_ASSERT(KIRA_LL_RULE_FLAG_QUIET == (1U << 0));

    LL_ASSERT(kira_ll_abi_fs_mask(KIRA_LL_ABI_V7) == KIRA_LL_ABI_V6_FS_MASK);
    LL_ASSERT(kira_ll_abi_fs_mask(KIRA_LL_ABI_V8) == KIRA_LL_ABI_V6_FS_MASK);
    LL_ASSERT(kira_ll_abi_fs_mask(KIRA_LL_ABI_V9) == KIRA_LL_ABI_V6_FS_MASK);
    LL_ASSERT(kira_ll_abi_net_mask(KIRA_LL_ABI_V7) == KIRA_LL_ABI_V6_NET_MASK);
    LL_ASSERT(kira_ll_abi_net_mask(KIRA_LL_ABI_V8) == KIRA_LL_ABI_V6_NET_MASK);
    LL_ASSERT(kira_ll_abi_net_mask(KIRA_LL_ABI_V9) == KIRA_LL_ABI_V6_NET_MASK);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V7) == KIRA_LL_ABI_V6_SCOPE_MASK);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V8) == KIRA_LL_ABI_V6_SCOPE_MASK);
    LL_ASSERT(kira_ll_abi_scope_mask(KIRA_LL_ABI_V9) == KIRA_LL_ABI_V6_SCOPE_MASK);

    /* 2. kira_ll_select_restrict_flags(): LOG_NEW_EXEC_ON iff debug_audit && abi >= v7 */
    LL_ASSERT(kira_ll_select_restrict_flags(0U, true) == 0U);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V6, false) == 0U);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V6, true) == 0U);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V7, false) == 0U);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V7, true) == KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V8, false) == 0U);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V8, true) == KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V9, false) == 0U);
    LL_ASSERT(kira_ll_select_restrict_flags(KIRA_LL_ABI_V9, true) == KIRA_LL_RESTRICT_LOG_NEW_EXEC_ON);

    /* 3. kira_ll_add_path_rule_ex(): NULL/invalid guards + QUIET masking on < v8 vs preserving on >= v8 */
    LL_ASSERT(kira_ll_add_path_rule_ex(NULL, "/usr", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_ERR_ARGS);

    kira_ll_ruleset_t *rs_v6 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_v6));
    kira_ll_ruleset_t *rs_v7 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_v7));
    kira_ll_ruleset_t *rs_v8 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_v8));
    kira_ll_ruleset_t *rs_v9 = (kira_ll_ruleset_t *)malloc(sizeof(*rs_v9));
    LL_ASSERT(rs_v6 != NULL && rs_v7 != NULL && rs_v8 != NULL && rs_v9 != NULL);
    *rs_v6 = kira_ll_ruleset_init(KIRA_LL_ABI_V6);
    *rs_v7 = kira_ll_ruleset_init(KIRA_LL_ABI_V7);
    *rs_v8 = kira_ll_ruleset_init(KIRA_LL_ABI_V8);
    *rs_v9 = kira_ll_ruleset_init(KIRA_LL_ABI_V9);

    LL_ASSERT(kira_ll_add_path_rule_ex(rs_v8, NULL, KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_ERR_ARGS);
    LL_ASSERT(kira_ll_add_path_rule_ex(rs_v8, "/tmp/../etc", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_ERR_TRAVERSAL);

    LL_ASSERT(kira_ll_add_path_rule_ex(rs_v6, "/var/cache", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_OK);
    LL_ASSERT(rs_v6->path_rule_count == 1U);
    LL_ASSERT(rs_v6->path_rules[0].rule_flags == 0U);

    LL_ASSERT(kira_ll_add_path_rule_ex(rs_v7, "/var/cache", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_OK);
    LL_ASSERT(rs_v7->path_rule_count == 1U);
    LL_ASSERT(rs_v7->path_rules[0].rule_flags == 0U);

    LL_ASSERT(kira_ll_add_path_rule_ex(rs_v8, "/var/cache", KIRA_LL_FS_RO, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_OK);
    LL_ASSERT(rs_v8->path_rule_count == 1U);
    LL_ASSERT(rs_v8->path_rules[0].rule_flags == KIRA_LL_RULE_FLAG_QUIET);
    LL_ASSERT(kira_ll_check_path(rs_v8, "/var/cache/index.bin", KIRA_LL_FS_READ_FILE) == KIRA_LL_ALLOW);

    /* Merging rights onto an existing path preserves/unions QUIET on v9 */
    LL_ASSERT(kira_ll_add_path_rule(rs_v9, "/var/cache", KIRA_LL_FS_READ_FILE) == KIRA_LL_OK);
    LL_ASSERT(rs_v9->path_rules[0].rule_flags == 0U);
    LL_ASSERT(kira_ll_add_path_rule_ex(rs_v9, "/var/cache", KIRA_LL_FS_WRITE_FILE, KIRA_LL_RULE_FLAG_QUIET) == KIRA_LL_OK);
    LL_ASSERT(rs_v9->path_rule_count == 1U);
    LL_ASSERT(rs_v9->path_rules[0].rule_flags == KIRA_LL_RULE_FLAG_QUIET);
    LL_ASSERT(kira_ll_check_path(rs_v9, "/var/cache/index.bin", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) == KIRA_LL_ALLOW);

    free(rs_v9);
    free(rs_v8);
    free(rs_v7);
    free(rs_v6);

    /* 4. Built-in W29 selftest */
    LL_ASSERT(kira_ll_w29_selftest() == KIRA_LL_OK);
}

static uint64_t ll_xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void test_adversarial_replay(void) {
    uint64_t rng = 0x1A2D10C4CAFEBEEFULL;
    char raw[128];
    char norm[KIRA_LL_MAX_PATH_LEN];
    size_t norm_len = 0U;

    const char *bad_paths[] = {
        "relative/path",
        "/var/../etc/passwd",
        "/var/..//etc",
        "/var/foo\\bar",
        "/var/%00/etc",
        "/var/\x01/bad",
        "/var/\x7f/bad",
        "..",
        ""
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        int rc = kira_ll_normalize_path(bad_paths[i], norm, sizeof(norm), &norm_len);
        LL_ASSERT(rc != KIRA_LL_OK);
        LL_ASSERT(norm[0] == '\0');
        LL_ASSERT(norm_len == 0U);
    }

    for (int iter = 0; iter < 128; iter++) {
        size_t len = 1U + (size_t)(ll_xorshift64(&rng) % 64U);
        raw[0] = '/';
        for (size_t i = 1U; i < len; i++) {
            static const char alphabet[] = "abc012./\\%_-\x01";
            raw[i] = alphabet[ll_xorshift64(&rng) % (sizeof(alphabet) - 1U)];
        }
        raw[len] = '\0';
        int rc = kira_ll_normalize_path(raw, norm, sizeof(norm), &norm_len);
        LL_ASSERT(rc == KIRA_LL_OK || rc < 0);
        if (rc == KIRA_LL_OK) {
            LL_ASSERT(norm[0] == '/');
            LL_ASSERT(strstr(norm, "/..") == NULL);
            LL_ASSERT(strchr(norm, '\\') == NULL);
        } else {
            LL_ASSERT(norm[0] == '\0');
        }
    }

    kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)calloc(1U, sizeof(*rs));
    LL_ASSERT(rs != NULL);
    const char *bad_policies[] = {
        "abi 99999999999\n",
        "path /var/../etc read_file\n",
        "net 99999 bind_tcp\n",
        "net 0 connect_tcp\n",
        "unknown_directive foo\n"
    };
    for (size_t i = 0; i < sizeof(bad_policies) / sizeof(bad_policies[0]); i++) {
        size_t err_line = 0U;
        int rc = kira_ll_compile_policy(bad_policies[i], rs, &err_line);
        LL_ASSERT(rc != KIRA_LL_OK);
    }
    free(rs);
}

int main(void) {
    test_abi_bitmasks_and_init();
    test_path_normalization_and_traversal();
    test_longest_ancestor_and_prefix_safety();
    test_network_rules();
    test_stacked_domain_monotonicity();
    test_union_semantics_and_stacked_intersection();
    test_policy_compiler_and_formatters();
    test_strict_abi_network_enforcement();
    test_abi_v5_ioctl_and_v6_ipc_scoping();
    test_capsule_tcp_scoping();
    test_v6_ipc_scope_flags_and_portal_root_guard();
    test_w29_abi_v7_v9_delta();
    test_adversarial_replay();

    printf("PASS: test_landlock (%d assertions, ABI v1-v9 FS+NET+SCOPE+W29, strict ABI<4/5/6 guards, traversal guard, domain stacking, DSL compiler)\n",
           g_checks);
    return 0;
}
