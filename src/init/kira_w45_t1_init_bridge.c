/*
 * KiraOS v0.1.0-alpha — Wave 45 Team 1 kira-init Live Bridge
 *
 * ISO C11 | 0 B static .bss | zero heap allocations | zero sibling header coupling
 * Retains all 6 live Wave 45 Team 1 selftest symbols under -Wl,--gc-sections.
 */

#include "kira_w45_t1_bridge.h"

extern int kira_ios_ext_host_selftest(void);
extern int kira_seclave_vault_selftest(void);
extern int kira_firmware_recovery_selftest(void);
extern int kira_tcc_audit_selftest(void);
extern int kira_mach_voucher_selftest(void);
extern int kira_linux7_landlock_selftest(void);

int kira_w45_t1_init_run_all(void)
{
    int failures = 0;

    if (kira_ios_ext_host_selftest() != 0) {
        failures++;
    }
    if (kira_seclave_vault_selftest() != 0) {
        failures++;
    }
    if (kira_firmware_recovery_selftest() != 0) {
        failures++;
    }
    if (kira_tcc_audit_selftest() != 0) {
        failures++;
    }
    if (kira_mach_voucher_selftest() != 0) {
        failures++;
    }
    if (kira_linux7_landlock_selftest() != 0) {
        failures++;
    }

    return failures;
}
