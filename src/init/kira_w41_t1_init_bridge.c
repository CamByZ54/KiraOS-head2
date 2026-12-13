/*
 * KiraOS v0.1.0-alpha — Wave 41 Team 1 kira-init Unified Live Bridge
 *
 * Invokes all 8 Wave 41 Team 1 Core & Security selftests via extern
 * declarations (no header coupling with sibling subagents) so all modules
 * remain reachable under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */
#include "kira_w41_t1_bridge.h"

#include <stdio.h>

/* Wave 41 Team 1 selftests declared extern to avoid sibling header coupling. */
extern int kira_apfs_clone_selftest(void);
extern int kira_sip_gate_selftest(void);
extern int kira_springboard_selftest(void);
extern int kira_darling_mach_selftest(void);
extern int kira_wait_graph_selftest(void);
extern int kira_task_coalition_selftest(void);
extern int kira_net_policy_fd_selftest(void);
extern int kira_boot_order_dag_selftest(void);

int kira_w41_t1_init_run_all(void) {
    int failures = 0;
    int rc = 0;

    rc = kira_apfs_clone_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_apfs_clone_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_sip_gate_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_sip_gate_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_springboard_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_springboard_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_darling_mach_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_darling_mach_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_wait_graph_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_wait_graph_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_task_coalition_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_task_coalition_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_net_policy_fd_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_net_policy_fd_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    rc = kira_boot_order_dag_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] W41-T1 FAIL: kira_boot_order_dag_selftest (rc=%d)\n",
                rc);
        failures++;
    }

    if (failures != 0) {
        return -failures;
    }

    printf("[kira-init] W41-T1 BRIDGE PASS "
           "(apfs_clone=ok sip_gate=ok springboard=ok darling_mach=ok "
           "wait_graph=ok task_coalition=ok net_policy_fd=ok boot_order_dag=ok)\n");
    return 0;
}
