/*
 * KiraOS v0.1.0-alpha — Team 3 Wave 42 Live Runtime Wiring Bridge
 *
 * Bridges all 6 Wave 42 Team 3 runtime modules (abins, fault_bridge,
 * uring_netpipe, waydroid_art16, cros_mvm, dyld4_fixups) into build/kira-run
 * so every module is live-tested and retained under -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, zero libm,
 * GCC 15 clean (-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror).
 */

#include "kira_t3_w42_wiring.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/* Wave 42 Team 3 selftests declared extern to avoid parallel header races. */
extern int kira_abins_selftest(void);
extern int kira_fb_selftest(void);
extern int kira_unp_selftest(void);
extern int kira_wart_selftest(void);
extern int kira_mvm_selftest(void);
extern int kira_dyld4_fixups_selftest(void);

/*
 * Contract: kira_run_w42_selftest
 *   requires:   runtime subsystems are linkable with valid static state.
 *   ensures:    runs all six runtime module selftests; returns 0 if all pass, or negative index on first failure.
 *   terminates: always (bounded sequence of six deterministic selftest calls).
 *   effects:    emits pass/fail diagnostic lines to stdout/stderr; no heap allocation.
 */
int kira_run_w42_selftest(void) {
    int rc = kira_abins_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W42-T3 FAIL: kira_abins_selftest (rc=%d)\n", rc);
        return -1;
    }

    rc = kira_fb_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W42-T3 FAIL: kira_fb_selftest (rc=%d)\n", rc);
        return -2;
    }

    rc = kira_unp_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W42-T3 FAIL: kira_unp_selftest (rc=%d)\n", rc);
        return -3;
    }

    rc = kira_wart_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W42-T3 FAIL: kira_wart_selftest (rc=%d)\n", rc);
        return -4;
    }

    rc = kira_mvm_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W42-T3 FAIL: kira_mvm_selftest (rc=%d)\n", rc);
        return -5;
    }

    rc = kira_dyld4_fixups_selftest();
    if (rc != 0) {
        fprintf(stderr, "[kira-run] W42-T3 FAIL: kira_dyld4_fixups_selftest (rc=%d)\n", rc);
        return -6;
    }

    printf("[kira-run] W42-T3 WIRING PASS "
           "(abins=ok fault_bridge=ok uring_netpipe=ok "
           "waydroid_art16=ok cros_mvm=ok dyld4_fixups=ok)\n");
    return 0;
}

/*
 * Contract: kira_run_w42_status_json
 *   requires:   buf != NULL and cap > 0.
 *   ensures:    writes NUL-terminated JSON status within cap bytes and returns 0, or sets buf[0] = '\0' and returns -2 on truncation; returns -1 on invalid args.
 *   terminates: always (bounded sequence of six selftest calls and one snprintf).
 *   effects:    writes caller-owned buf only; no heap allocation.
 */
int kira_run_w42_status_json(char *buf, size_t cap) {
    if (buf == NULL || cap == 0u) {
        return -1;
    }

    const bool abins_ok = (kira_abins_selftest() == 0);
    const bool fb_ok = (kira_fb_selftest() == 0);
    const bool unp_ok = (kira_unp_selftest() == 0);
    const bool wart_ok = (kira_wart_selftest() == 0);
    const bool mvm_ok = (kira_mvm_selftest() == 0);
    const bool dyld4_ok = (kira_dyld4_fixups_selftest() == 0);
    const bool all_ok = abins_ok && fb_ok && unp_ok &&
                        wart_ok && mvm_ok && dyld4_ok;

    const int written = snprintf(
        buf, cap,
        "{\"wave\":42,\"team\":3,\"abins\":%s,\"fault_bridge\":%s,"
        "\"uring_netpipe\":%s,\"waydroid_art16\":%s,\"cros_mvm\":%s,"
        "\"dyld4_fixups\":%s,\"all_ok\":%s}",
        abins_ok ? "true" : "false",
        fb_ok ? "true" : "false",
        unp_ok ? "true" : "false",
        wart_ok ? "true" : "false",
        mvm_ok ? "true" : "false",
        dyld4_ok ? "true" : "false",
        all_ok ? "true" : "false");
    if (written < 0 || (size_t)written >= cap) {
        buf[0] = '\0';
        return -2;
    }

    return 0;
}
