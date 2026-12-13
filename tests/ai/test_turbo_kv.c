#include "kira_turbo_kv.h"

#include <stdio.h>

int main(void) {
    if (kira_turbo_kv_selftest() != 0) {
        fprintf(stderr, "test_turbo_kv: selftest failed\n");
        return 1;
    }
    printf("test_turbo_kv: PASS (FWHT + 3-bit Lloyd-Max + 1-bit QJL cos_sim >= 0.97 + NaN guard)\n");
    return 0;
}
