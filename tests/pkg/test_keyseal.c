#include "kira_keyseal.h"

#include <stdio.h>

int main(void) {
    if (kira_keyseal_selftest() != 0) {
        fprintf(stderr, "test_keyseal: selftest failed\n");
        return 1;
    }
    printf("test_keyseal: PASS (uid+app scope + tamper-reject + volatile wipe)\n");
    return 0;
}
