/*
 * KiraOS v0.1.0-alpha — Wave 41 Team 1 Unified Live Bridge & CLI Probe
 *
 * Bridges Wave 41 Team 1 Core & Security selftests into kira-init and
 * kira-ctl without header coupling across sibling modules.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */
#ifndef KIRA_W41_T1_BRIDGE_H
#define KIRA_W41_T1_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Run all 8 Wave 41 Team 1 kira-init selftests:
 *   kira_apfs_clone, kira_sip_gate, kira_springboard, kira_darling_mach,
 *   kira_wait_graph, kira_task_coalition, kira_net_policy_fd,
 *   kira_boot_order_dag.
 * Returns 0 iff all 8 return 0, negative on failure.
 */
int kira_w41_t1_init_run_all(void);

/*
 * Run all 3 Wave 41 Team 1 kira-ctl selftests:
 *   kira_darling_mach, kira_net_policy_fd, kira_trust_chain.
 * Returns 0 iff all 3 return 0, negative on failure.
 */
int kira_w41_t1_ctl_run_all(void);

/*
 * Execute the 3 Wave 41 Team 1 kira-ctl selftests and format a JSON status
 * object into buf (up to cap bytes, including NUL terminator):
 *   {"wave":41,"team":1,"darling_mach":true,"net_policy_fd":true,
 *    "trust_chain":true,"all_ok":true}
 * Returns the number of bytes written (excluding NUL) on success, or a
 * negative value if buf is NULL, cap is 0, or the output would truncate.
 */
int kira_w41_t1_ctl_format_json(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W41_T1_BRIDGE_H */
