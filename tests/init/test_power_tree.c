#include "kira_power_tree.h"

#include <stdio.h>

int main(void) {
    if (kira_power_tree_selftest() != 0) {
        fprintf(stderr, "test_power_tree: selftest failed\n");
        return 1;
    }
    printf("test_power_tree: PASS (GameMode veto + quiesce/freeze/S0ix + thermal hysteresis)\n");
    return 0;
}
