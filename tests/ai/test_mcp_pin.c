#include "kira_mcp_pin.h"

#include <stdio.h>

int main(void) {
    if (kira_mcp_pin_selftest() != 0) {
        fprintf(stderr, "test_mcp_pin: selftest failed\n");
        return 1;
    }
    printf("test_mcp_pin: PASS (SHA-256 manifest pin + rug-pull + shadowing + volatile clear)\n");
    return 0;
}
