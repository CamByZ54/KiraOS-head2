/*
 * KiraOS v0.1.0-alpha — Team 1 Daemon Selftest & Runtime Wiring Bridge
 *
 * Keeps Wave 37 (kira_rundown, kira_hive_wal) and Wave 39 (kira_miniboot,
 * kira_cancelq, kira_mach_cap, kira_prov_gate) genuinely reachable from
 * build/kira-init and build/kira-pkg under -Wl,--gc-sections.
 */
#ifndef KIRA_T1_DAEMON_WIRING_H
#define KIRA_T1_DAEMON_WIRING_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Run Wave 37 (kira_rundown) + Wave 39 (kira_miniboot, kira_cancelq,
 * kira_mach_cap) runtime wiring and selftest bridge inside kira-init.
 * Returns 0 on PASS, negative on failure.
 */
int kira_init_w39_selftest(void);

/*
 * Run Wave 37 (kira_hive_wal) + Wave 39 (kira_prov_gate) runtime wiring
 * and selftest bridge inside kira-pkg.
 * Returns 0 on PASS, negative on failure.
 */
int kira_pkg_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T1_DAEMON_WIRING_H */
