#include "kira_syncobj.h"

#include <stdio.h>

int main(void) {
    if (kira_syncobj_selftest() != 0) {
        fprintf(stderr, "test_syncobj: selftest failed\n");
        return 1;
    }
    kira_syncobj_table_t tbl;
    kira_syncobj_init(&tbl);
    /* Fill all 16 slots, verify 17th fails closed */
    for (uint32_t i = 1u; i <= KIRA_SYNCOBJ_MAX_SLOTS; ++i) {
        if (kira_syncobj_set_acquire(&tbl, i, (int32_t)(10 + i), 1u) != KIRA_SYNCOBJ_OK ||
            kira_syncobj_set_release(&tbl, i, (int32_t)(40 + i), 2u) != KIRA_SYNCOBJ_OK ||
            kira_syncobj_validate_commit(&tbl, i, true) != KIRA_SYNCOBJ_OK) {
            fprintf(stderr, "test_syncobj: slot %u failed\n", i);
            return 2;
        }
    }
    if (kira_syncobj_set_acquire(&tbl, 99u, 80, 1u) != KIRA_SYNCOBJ_ERR_FULL) {
        fprintf(stderr, "test_syncobj: expected FULL\n");
        return 3;
    }
    printf("test_syncobj: PASS (16 slots + monotonic + deadlock guard)\n");
    return 0;
}
