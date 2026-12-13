/*
 * KiraOS Wave 42 Team 3 Standalone Unit Test:
 * N160 AbiNamespace + N161 FaultBridge + N167-lite Dyld4Fixups
 *
 * Pure ISO C11, zero dynamic allocation, self-contained extern linkage.
 */

#include <stddef.h>
#include <stdio.h>

extern int kira_abins_selftest(void);
extern int kira_fb_selftest(void);
extern int kira_dyld4_fixups_selftest(void);

typedef int (*kira_selftest_fn)(void);

typedef struct {
    const char *name;
    kira_selftest_fn fn;
} kira_selftest_entry;

int main(void) {
    static const kira_selftest_entry tests[] = {
        { "N160 AbiNamespace (kira_abins_selftest)", kira_abins_selftest },
        { "N161 FaultBridge (kira_fb_selftest)", kira_fb_selftest },
        { "N167-lite Dyld4Fixups (kira_dyld4_fixups_selftest)", kira_dyld4_fixups_selftest }
    };
    const size_t count = sizeof(tests) / sizeof(tests[0]);
    int failures = 0;

    for (size_t i = 0; i < count; ++i) {
        int rc = tests[i].fn();
        if (rc != 0) {
            (void)fprintf(stderr, "[FAIL] test_w42_t3_abi_apple: %s returned %d\n",
                          tests[i].name, rc);
            ++failures;
        }
    }

    if (failures != 0) {
        (void)fprintf(stderr, "[FAIL] test_w42_t3_abi_apple: %d/%zu selftest(s) failed\n",
                      failures, count);
        return 1;
    }

    (void)puts("[PASS] test_w42_t3_abi_apple: N160 AbiNamespace + N161 FaultBridge + N167-lite Dyld4Fixups (macOS/iOS + Win32 + ELF)");
    return 0;
}
