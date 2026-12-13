/*
 * KiraOS Wave 42 Team 3 Standalone Unit Test:
 * N169 UringNetPipe + N170 WaydroidART16 + N171 CrOSMicroVM
 */

#include <stdio.h>

extern int kira_unp_selftest(void);
extern int kira_wart_selftest(void);
extern int kira_mvm_selftest(void);

int main(void) {
    int rc;

    rc = kira_unp_selftest();
    if (rc != 0) {
        fprintf(stderr, "[FAIL] test_w42_t3_io_android_vm: kira_unp_selftest returned %d\n", rc);
        return 1;
    }

    rc = kira_wart_selftest();
    if (rc != 0) {
        fprintf(stderr, "[FAIL] test_w42_t3_io_android_vm: kira_wart_selftest returned %d\n", rc);
        return 2;
    }

    rc = kira_mvm_selftest();
    if (rc != 0) {
        fprintf(stderr, "[FAIL] test_w42_t3_io_android_vm: kira_mvm_selftest returned %d\n", rc);
        return 3;
    }

    puts("[PASS] test_w42_t3_io_android_vm: N169 UringNetPipe + N170 WaydroidART16 + N171 CrOSMicroVM");
    return 0;
}
