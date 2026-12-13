/*
 * KiraOS v0.1.0-alpha — Wave 45 Team 1 Adversarial Core & Security Test Suite
 * Pure ISO C11 | GCC 15 -std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3
 * Zero static .bss footprint.
 */

#include <stddef.h>
#include <stdio.h>
#include "kira_ios_ext_host.h"
#include "kira_seclave_vault.h"
#include "kira_firmware_recovery.h"
#include "kira_tcc_audit.h"
#include "kira_mach_voucher.h"
#include "kira_linux7_landlock.h"
#include "kira_w45_t1_bridge.h"

#include <string.h>



static int run_zero_check(const char *name, int (*fn)(void), int *passed) {
    int rc = fn();
    if (rc != 0) {
        fprintf(stderr, "[FAIL] %s returned %d (expected 0)\n", name, rc);
        return -1;
    }
    (*passed)++;
    return 0;
}

int main(void) {
    int passed = 0;
    int failed = 0;
    char buf[1024];

    /* Checks 1-6: Individual Wave 45 Team 1 subsystem selftests */
    if (run_zero_check("kira_ios_ext_host_selftest",
                       kira_ios_ext_host_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_seclave_vault_selftest",
                       kira_seclave_vault_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_firmware_recovery_selftest",
                       kira_firmware_recovery_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_tcc_audit_selftest",
                       kira_tcc_audit_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_mach_voucher_selftest",
                       kira_mach_voucher_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_linux7_landlock_selftest",
                       kira_linux7_landlock_selftest, &passed) != 0) {
        failed++;
    }

    /* Checks 7-8: Aggregated init & ctl runners */
    if (run_zero_check("kira_w45_t1_init_run_all",
                       kira_w45_t1_init_run_all, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_w45_t1_ctl_run_all",
                       kira_w45_t1_ctl_run_all, &passed) != 0) {
        failed++;
    }

    /* Check 9: Adversarial fail-closed buffer bounds on status JSON */
    memset(buf, 0, sizeof(buf));
    {
        int rc_null = kira_w45_t1_ctl_status_json(NULL, 256U);
        int rc_tiny = kira_w45_t1_ctl_status_json(buf, 16U);
        if (rc_null < 0 && rc_tiny < 0) {
            passed++;
        } else {
            fprintf(stderr,
                    "[FAIL] fail-closed bounds check failed: "
                    "null_rc=%d tiny_rc=%d (both expected < 0)\n",
                    rc_null, rc_tiny);
            failed++;
        }
    }

    /* Check 10: Valid status JSON output & required payload keys */
    memset(buf, 0, sizeof(buf));
    {
        int rc_json = kira_w45_t1_ctl_status_json(buf, sizeof(buf));
        buf[sizeof(buf) - 1U] = '\0';
        if (rc_json > 0 &&
            strstr(buf, "\"wave\":45") != NULL &&
            strstr(buf, "\"all_ok\":true") != NULL) {
            passed++;
        } else {
            fprintf(stderr,
                    "[FAIL] status JSON check failed: rc=%d payload=\"%s\"\n",
                    rc_json, buf);
            failed++;
        }
    }

    if (failed != 0 || passed != 10) {
        fprintf(stderr,
                "[FAIL] Wave 45 Team 1 Core & Security: %d/10 checks passed (%d failed)\n",
                passed, failed);
        return 1;
    }

    printf("[PASS] Wave 45 Team 1 Core & Security: 10/10 checks passed\n");
    return 0;
}
