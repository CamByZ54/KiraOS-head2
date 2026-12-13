#include "kira_mach_bridge.h"

#include <stdio.h>

int main(void) {
    if (kira_mach_bridge_selftest() != 0) {
        fprintf(stderr, "test_mach_bridge: selftest failed\n");
        return 1;
    }
    printf("test_mach_bridge: PASS (XPC bootstrap + SEND/RECV + EPERM task_for_pid + EXC_BAD_ACCESS)\n");
    return 0;
}
