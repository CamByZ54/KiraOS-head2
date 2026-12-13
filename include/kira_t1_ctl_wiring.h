#ifndef KIRA_T1_CTL_WIRING_H
#define KIRA_T1_CTL_WIRING_H

/*
 * KiraOS v0.1.0-alpha Team 1 CLI & Selftest Wiring Bridge for kira-ctl.
 * Anchors Wave 37 (kira_scx_guard, kira_scx_watch) and Wave 39
 * (kira_rundown, kira_mach_cap) into build/kira-ctl so live subcommands
 * and --selftest exercise all four subsystems without dead-stripping.
 *
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Run live Wave 37 + Wave 39 subsystem diagnostics and print JSON status.
 * Returns 0 if all checks pass, non-zero otherwise.
 */
int kira_ctl_cmd_w39_status(int argc, char **argv);
int kira_ctl_cmd_w41_status(int argc, char **argv);
int kira_ctl_cmd_w45_status(int argc, char **argv);

/*
 * Execute the deterministic Wave 37 + Wave 39 selftest bridge.
 * Returns 0 on pass, non-zero on failure.
 */
int kira_ctl_w39_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_T1_CTL_WIRING_H */
