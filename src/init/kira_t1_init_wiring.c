/*
 * KiraOS v0.1.0-alpha — Team 1 kira-init Wave 37 + Wave 39 Wiring Bridge
 *
 * Bridges Wave 37 (kira_rundown) and Wave 39 (kira_miniboot, kira_cancelq,
 * kira_mach_cap) into build/kira-init so all modules are live-tested and
 * retained across -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */
#include "kira_t1_daemon_wiring.h"
#include "kira_rundown.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

/* Wave 39 Team 1 selftests declared extern to avoid header coupling races. */
extern int kira_miniboot_selftest(void);
extern int kira_cancelq_selftest(void);
extern int kira_mach_cap_selftest(void);
extern int kira_w41_t1_init_run_all(void);
extern int kira_w45_t1_init_run_all(void);

static int kira_init_verify_rundown_bridge(void) {
    kira_rundown_ref_t ref;
    kira_rundown_init(&ref);

    if (kira_rundown_is_active(&ref) || kira_rundown_active_count(&ref) != 0U) {
        return -1;
    }
    if (!kira_rundown_acquire(&ref)) {
        return -2;
    }
    if (kira_rundown_acquire_bulk(&ref, (uintptr_t)2U) != KIRA_RUNDOWN_OK) {
        return -3;
    }
    if (kira_rundown_active_count(&ref) != (uintptr_t)3U ||
        kira_rundown_is_active(&ref)) {
        return -4;
    }
    if (kira_rundown_release(&ref) != KIRA_RUNDOWN_OK) {
        return -5;
    }
    if (kira_rundown_release_bulk(&ref, (uintptr_t)2U) != KIRA_RUNDOWN_OK) {
        return -6;
    }
    if (kira_rundown_wait_for_release_timeout(&ref, 0ULL) != KIRA_RUNDOWN_OK) {
        return -7;
    }
    if (!kira_rundown_is_active(&ref) || kira_rundown_acquire(&ref)) {
        return -8;
    }
    if (kira_rundown_mark_completed(&ref) != KIRA_RUNDOWN_OK) {
        return -9;
    }
    if (kira_rundown_reinit(&ref) != KIRA_RUNDOWN_OK ||
        kira_rundown_is_active(&ref) ||
        kira_rundown_active_count(&ref) != 0U) {
        return -10;
    }
    return 0;
}

int kira_init_w39_selftest(void) {
    int rc = kira_rundown_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_rundown_selftest failed (rc=%d)\n",
                rc);
        return -1;
    }

    rc = kira_init_verify_rundown_bridge();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_rundown runtime bridge failed (rc=%d)\n",
                rc);
        return -2;
    }

    rc = kira_miniboot_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_miniboot_selftest failed (rc=%d)\n",
                rc);
        return -3;
    }

    rc = kira_cancelq_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_cancelq_selftest failed (rc=%d)\n",
                rc);
        return -4;
    }

    rc = kira_mach_cap_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_mach_cap_selftest failed (rc=%d)\n",
                rc);
        return -5;
    }

    rc = kira_w41_t1_init_run_all();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_w41_t1_init_run_all failed (rc=%d)\n",
                rc);
        return -6;
    }

    rc = kira_w45_t1_init_run_all();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-init] SELFTEST FAIL: kira_w45_t1_init_run_all failed (rc=%d)\n",
                rc);
        return -7;
    }

    printf("[kira-init] W37+W39+W41+W45-T1 WIRING PASS "
           "(kira_rundown=ok kira_miniboot=ok kira_cancelq=ok kira_mach_cap=ok w41_t1=ok w45_t1=ok)\n");
    return 0;
}
