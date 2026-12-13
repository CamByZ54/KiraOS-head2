#include "kira_fast_lpc.h"

#include <stdio.h>

int main(void) {
    if (kira_fast_lpc_selftest() != 0) {
        fprintf(stderr, "test_fast_lpc: selftest failed\n");
        return 1;
    }
    printf("test_fast_lpc: PASS (inline + sealed-memfd + 8-fd quota + HUP reclaim)\n");
    return 0;
}
