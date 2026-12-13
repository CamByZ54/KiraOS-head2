/*
 * KiraOS v0.1.0-alpha — Wave 41 Team 1 kira-ctl Unified CLI Probe Bridge
 *
 * Invokes the 3 Wave 41 Team 1 CLI-facing selftests via extern declarations
 * (no header coupling with sibling subagents) and formats a bounds-checked
 * JSON status payload.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */
#include "kira_w41_t1_bridge.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/* Wave 41 Team 1 selftests declared extern to avoid sibling header coupling. */
extern int kira_darling_mach_selftest(void);
extern int kira_net_policy_fd_selftest(void);
extern int kira_trust_chain_selftest(void);

int kira_w41_t1_ctl_run_all(void) {
    int failures = 0;
    int rc = 0;

    rc = kira_darling_mach_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-ctl] W41-T1 FAIL: kira_darling_mach_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_net_policy_fd_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-ctl] W41-T1 FAIL: kira_net_policy_fd_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_trust_chain_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-ctl] W41-T1 FAIL: kira_trust_chain_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    if (failures != 0) {
        return -failures;
    }

    printf("[kira-ctl] W41-T1 BRIDGE PASS "
           "(darling_mach=ok net_policy_fd=ok trust_chain=ok)\n");
    return 0;
}

int kira_w41_t1_ctl_format_json(char *buf, size_t cap) {
    if (buf == NULL || cap == 0U) {
        return -1;
    }

    const bool darling_mach_ok = (kira_darling_mach_selftest() == 0);
    const bool net_policy_fd_ok = (kira_net_policy_fd_selftest() == 0);
    const bool trust_chain_ok = (kira_trust_chain_selftest() == 0);
    const bool all_ok = darling_mach_ok && net_policy_fd_ok && trust_chain_ok;

    int n = snprintf(
        buf,
        cap,
        "{\"wave\":41,\"team\":1,\"darling_mach\":%s,\"net_policy_fd\":%s,"
        "\"trust_chain\":%s,\"all_ok\":%s}",
        darling_mach_ok ? "true" : "false",
        net_policy_fd_ok ? "true" : "false",
        trust_chain_ok ? "true" : "false",
        all_ok ? "true" : "false");

    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return -2;
    }

    return n;
}
