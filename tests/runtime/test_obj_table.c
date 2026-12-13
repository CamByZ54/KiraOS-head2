#include "kira_obj_table.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); g_fail++; } \
} while (0)

static void test_cross_os_alloc_and_access(void) {
    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t h_nt = KIRA_HANDLE_INVALID;
    kira_handle_t h_mach = KIRA_HANDLE_INVALID;
    kira_handle_t h_binder = KIRA_HANDLE_INVALID;
    kira_handle_t h_fd = KIRA_HANDLE_INVALID;

    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_NT_HANDLE, 0x101u, 10, 1000u,
                         KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WAIT | KIRA_OBJ_RIGHT_CLOSE,
                         &h_nt) == KIRA_OBJ_OK,
          "alloc NT handle");
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_MACH_PORT, 0x202u, 0x100, 1000u,
                         KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_RECEIVE | KIRA_OBJ_RIGHT_CLOSE,
                         &h_mach) == KIRA_OBJ_OK,
          "alloc Darwin Mach port handle");
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_BINDER_REF, 0x303u, 7, 1000u,
                         KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_QUERY_INFO | KIRA_OBJ_RIGHT_CLOSE,
                         &h_binder) == KIRA_OBJ_OK,
          "alloc Android Binder ref handle");
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_LINUX_FD, 0x404u, 3, 1000u,
                         KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE | KIRA_OBJ_RIGHT_CLOSE,
                         &h_fd) == KIRA_OBJ_OK,
          "alloc Linux fd handle");

    CHECK(tbl.active_count == 4u, "4 active handles across 4 OS ABIs");

    /* O(1) bitmask checks */
    CHECK(kira_obj_check_access(&tbl, h_nt, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WAIT) == KIRA_OBJ_OK,
          "NT handle multi-bit access granted");
    CHECK(kira_obj_check_access(&tbl, h_nt, KIRA_OBJ_RIGHT_WRITE) == KIRA_OBJ_ERR_ACCESS_DENIED,
          "NT handle ungranted WRITE denied");
    CHECK(kira_obj_check_access(&tbl, h_mach, KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_RECEIVE) == KIRA_OBJ_OK,
          "Mach port SEND|RECEIVE granted");
    CHECK(kira_obj_check_access(&tbl, h_mach, KIRA_OBJ_RIGHT_SEND_ONCE) == KIRA_OBJ_ERR_ACCESS_DENIED,
          "Mach port ungranted SEND_ONCE denied");
    CHECK(kira_obj_check_access(&tbl, h_binder, KIRA_OBJ_RIGHT_SEND) == KIRA_OBJ_OK,
          "Binder ref SEND granted");
    CHECK(kira_obj_check_access(&tbl, h_fd, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE) == KIRA_OBJ_OK,
          "Linux fd READ|WRITE granted");

    /* Invalid / reserved right bits rejected */
    CHECK(kira_obj_check_access(&tbl, h_fd, 0u) == KIRA_OBJ_ERR_INVALID,
          "zero required_rights rejected");
    CHECK(kira_obj_check_access(&tbl, h_fd, (1u << 31)) == KIRA_OBJ_ERR_INVALID,
          "reserved right bit rejected");

    /* Validated lookup */
    kira_obj_info_t info;
    memset(&info, 0, sizeof(info));
    CHECK(kira_obj_lookup(&tbl, h_binder, KIRA_OBJ_RIGHT_QUERY_INFO, &info) == KIRA_OBJ_OK &&
          info.type == KIRA_OBJ_BINDER_REF && info.object_id == 0x303u && info.native_id == 7 &&
          info.refcount == 1u,
          "lookup returns full Binder metadata");
    CHECK(kira_obj_lookup(&tbl, h_binder, KIRA_OBJ_RIGHT_EXEC, &info) == KIRA_OBJ_ERR_ACCESS_DENIED,
          "lookup enforces required_rights");
}

static void test_generation_uaf_and_forgery(void) {
    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t h1 = KIRA_HANDLE_INVALID;
    kira_handle_t h2 = KIRA_HANDLE_INVALID;
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_NT_HANDLE, 0xAAAu, 11, 1000u,
                         KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &h1) == KIRA_OBJ_OK,
          "alloc initial handle");
    CHECK(kira_obj_close(&tbl, h1) == KIRA_OBJ_OK, "close initial handle");

    /* Immediate stale handle check on empty slot */
    CHECK(kira_obj_check_access(&tbl, h1, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_STALE_HANDLE,
          "stale handle blocked after close");
    CHECK(kira_obj_close(&tbl, h1) == KIRA_OBJ_ERR_STALE_HANDLE,
          "double close blocked as stale handle");
    CHECK(tbl.stale_uaf_blocked == 1u, "stale_uaf_blocked incremented");

    /* Reallocate same slot with same type; generation-ID must differ */
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_NT_HANDLE, 0xBBBu, 22, 2000u,
                         KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &h2) == KIRA_OBJ_OK,
          "realloc same slot");
    CHECK((h1 & 0xFFFFu) == (h2 & 0xFFFFu), "slot index was reused");
    CHECK((h1 >> 32) != (h2 >> 32), "generation-ID changed on reuse");
    CHECK(kira_obj_check_access(&tbl, h1, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_STALE_HANDLE,
          "stale handle blocked after slot reuse (UAF prevented)");
    CHECK(kira_obj_check_access(&tbl, h2, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_OK,
          "new handle valid on reused slot");

    /* Forged handle tokens */
    CHECK(kira_obj_check_access(&tbl, KIRA_HANDLE_INVALID, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_INVALID,
          "KIRA_HANDLE_INVALID rejected");
    kira_handle_t forged_idx0 = ((uint64_t)1u << 32) | ((uint64_t)KIRA_OBJ_NT_HANDLE << 16) | 0u;
    CHECK(kira_obj_check_access(&tbl, forged_idx0, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_INVALID,
          "forged slot index 0 rejected");
    kira_handle_t forged_oob = ((uint64_t)1u << 32) | ((uint64_t)KIRA_OBJ_NT_HANDLE << 16) | (KIRA_OBJ_MAX_SLOTS + 1u);
    CHECK(kira_obj_check_access(&tbl, forged_oob, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_INVALID,
          "forged OOB slot index rejected");
    kira_handle_t forged_type = (h2 & ~(0xFFFFULL << 16)) | ((uint64_t)KIRA_OBJ_LINUX_FD << 16);
    CHECK(kira_obj_check_access(&tbl, forged_type, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_STALE_HANDLE,
          "forged type tag rejected");

    /* Generation-ID wraparound skips 0 */
    tbl.slots[0].gen_id = UINT32_MAX;
    kira_handle_t h_wrap = KIRA_HANDLE_INVALID;
    CHECK(kira_obj_close(&tbl, h2) == KIRA_OBJ_ERR_STALE_HANDLE,
          "modified gen_id causes stale mismatch");
    tbl.slots[0].active = false;
    tbl.active_count = 0u;
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_LINUX_FD, 0xCCCu, 5, 1000u,
                         KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &h_wrap) == KIRA_OBJ_OK,
          "alloc across UINT32_MAX gen wraparound");
    CHECK((h_wrap >> 32) == 1u, "wrapped generation-ID skips 0 and becomes 1");
}

static void test_duplication_and_attenuation(void) {
    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t h_src = KIRA_HANDLE_INVALID;
    kira_handle_t h_dup = KIRA_HANDLE_INVALID;
    kira_handle_t h_same = KIRA_HANDLE_INVALID;
    kira_handle_t h_nodup = KIRA_HANDLE_INVALID;

    uint32_t src_rights = KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE |
                          KIRA_OBJ_RIGHT_DUP | KIRA_OBJ_RIGHT_CLOSE;
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_NT_HANDLE, 0x777u, 99, 1000u, src_rights, &h_src) == KIRA_OBJ_OK,
          "alloc duplicable handle");

    /* Attempt escalation: requesting EXEC or SEND not held by src */
    CHECK(kira_obj_duplicate(&tbl, h_src, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_EXEC,
                             KIRA_OBJ_DUP_NONE, &h_dup) == KIRA_OBJ_ERR_ESCALATION,
          "duplicate rejects EXEC escalation");
    CHECK(kira_obj_duplicate(&tbl, h_src, KIRA_OBJ_RIGHT_SEND,
                             KIRA_OBJ_DUP_NONE, &h_dup) == KIRA_OBJ_ERR_ESCALATION,
          "duplicate rejects SEND escalation");
    CHECK(tbl.denied_escalations == 2u, "denied_escalations counter tracks attempts");

    /* Valid attenuation: drop WRITE and DUP */
    CHECK(kira_obj_duplicate(&tbl, h_src, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                             KIRA_OBJ_DUP_NONE, &h_dup) == KIRA_OBJ_OK,
          "duplicate with attenuated READ|CLOSE");
    CHECK(kira_obj_check_access(&tbl, h_dup, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_OK,
          "duplicated handle has READ");
    CHECK(kira_obj_check_access(&tbl, h_dup, KIRA_OBJ_RIGHT_WRITE) == KIRA_OBJ_ERR_ACCESS_DENIED,
          "duplicated handle dropped WRITE");

    /* Duplicating a handle without RIGHT_DUP must fail closed */
    CHECK(kira_obj_duplicate(&tbl, h_dup, KIRA_OBJ_RIGHT_READ,
                             KIRA_OBJ_DUP_NONE, &h_nodup) == KIRA_OBJ_ERR_ACCESS_DENIED,
          "duplicate fails without RIGHT_DUP");

    /* SAME_ACCESS flag preserves exact rights without escalating */
    CHECK(kira_obj_duplicate(&tbl, h_src, 0u, KIRA_OBJ_DUP_SAME_ACCESS, &h_same) == KIRA_OBJ_OK,
          "duplicate with SAME_ACCESS succeeds");
    CHECK(kira_obj_check_access(&tbl, h_same, src_rights) == KIRA_OBJ_OK,
          "SAME_ACCESS preserves source rights");
    CHECK(kira_obj_count_by_object(&tbl, 0x777u) == 3u, "3 handles reference object 0x777");

    /* In-place attenuation */
    CHECK(kira_obj_attenuate(&tbl, h_same, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_EXEC) == KIRA_OBJ_ERR_ESCALATION,
          "in-place attenuate rejects escalation");
    CHECK(kira_obj_attenuate(&tbl, h_same, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_OK,
          "in-place attenuate to READ-only succeeds");
    CHECK(kira_obj_close(&tbl, h_same) == KIRA_OBJ_ERR_ACCESS_DENIED,
          "close denied after RIGHT_CLOSE attenuated away");

    /* Revoke all handles for object_id 0x777 */
    uint32_t revoked = 0u;
    CHECK(kira_obj_revoke_object(&tbl, 0x777u, &revoked) == KIRA_OBJ_OK && revoked == 3u,
          "revoke_object invalidates all 3 handles");
    CHECK(tbl.active_count == 0u, "table empty after revoke");
    CHECK(kira_obj_check_access(&tbl, h_src, KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_STALE_HANDLE,
          "revoked source handle is stale");
}

static void test_refcount_overflow_underflow_and_capacity(void) {
    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t h = KIRA_HANDLE_INVALID;
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_MACH_PORT, 0x555u, 1, 1000u,
                         KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_CLOSE, &h) == KIRA_OBJ_OK,
          "alloc handle for refcount test");

    /* Retain all the way up to KIRA_OBJ_REFCOUNT_MAX */
    uint32_t rc_val = 0u;
    bool all_ok = true;
    for (uint32_t i = 1u; i < KIRA_OBJ_REFCOUNT_MAX; ++i) {
        if (kira_obj_retain(&tbl, h, &rc_val) != KIRA_OBJ_OK) {
            all_ok = false;
            break;
        }
    }
    CHECK(all_ok && rc_val == KIRA_OBJ_REFCOUNT_MAX, "retain reaches exact KIRA_OBJ_REFCOUNT_MAX");

    /* Next retain must trigger overflow guard without wrapping */
    CHECK(kira_obj_retain(&tbl, h, &rc_val) == KIRA_OBJ_ERR_OVERFLOW,
          "retain past KIRA_OBJ_REFCOUNT_MAX returns OVERFLOW");

    /* Release back down to 1 */
    for (uint32_t i = 1u; i < KIRA_OBJ_REFCOUNT_MAX; ++i) {
        if (kira_obj_release(&tbl, h, &rc_val) != KIRA_OBJ_OK) {
            all_ok = false;
            break;
        }
    }
    CHECK(all_ok && rc_val == 1u, "release drains cleanly back to 1");

    /* Defensive underflow guard on corrupted zero-refcount active slot */
    uint32_t slot_idx = (uint32_t)(h & 0xFFFFu) - 1u;
    tbl.slots[slot_idx].refcount = 0u;
    CHECK(kira_obj_release(&tbl, h, &rc_val) == KIRA_OBJ_ERR_UNDERFLOW,
          "release on 0-refcount active slot returns UNDERFLOW");
    CHECK(kira_obj_close(&tbl, h) == KIRA_OBJ_ERR_UNDERFLOW,
          "close on 0-refcount active slot returns UNDERFLOW");
    CHECK(kira_obj_retain(&tbl, h, &rc_val) == KIRA_OBJ_ERR_UNDERFLOW,
          "retain on 0-refcount active slot returns UNDERFLOW");

    /* Restore refcount=1 and close cleanly */
    tbl.slots[slot_idx].refcount = 1u;
    CHECK(kira_obj_release(&tbl, h, &rc_val) == KIRA_OBJ_OK && rc_val == 0u,
          "final release frees slot");
    CHECK(kira_obj_release(&tbl, h, &rc_val) == KIRA_OBJ_ERR_STALE_HANDLE,
          "release after free returns STALE_HANDLE");

    /* Capacity saturation: fill all 128 slots */
    kira_handle_t handles[KIRA_OBJ_MAX_SLOTS];
    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS; ++i) {
        handles[i] = KIRA_HANDLE_INVALID;
        if (kira_obj_alloc(&tbl, KIRA_OBJ_LINUX_FD, (uint64_t)(i + 1u), (int64_t)i, 1000u,
                           KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &handles[i]) != KIRA_OBJ_OK) {
            all_ok = false;
        }
    }
    CHECK(all_ok && tbl.active_count == KIRA_OBJ_MAX_SLOTS, "fill all 128 handle slots");

    kira_handle_t extra = KIRA_HANDLE_INVALID;
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_LINUX_FD, 9999u, 99, 1000u,
                         KIRA_OBJ_RIGHT_READ, &extra) == KIRA_OBJ_ERR_FULL,
          "129th alloc fails with FULL");

    /* NULL / invalid parameter checks */
    CHECK(kira_obj_alloc(NULL, KIRA_OBJ_NT_HANDLE, 1u, 1, 0u, KIRA_OBJ_RIGHT_READ, &extra) == KIRA_OBJ_ERR_INVALID,
          "NULL table rejected");
    CHECK(kira_obj_alloc(&tbl, KIRA_OBJ_NONE, 1u, 1, 0u, KIRA_OBJ_RIGHT_READ, &extra) == KIRA_OBJ_ERR_INVALID,
          "KIRA_OBJ_NONE rejected");
}

int main(void) {
    CHECK(kira_obj_table_selftest() == 0, "built-in kira_obj_table_selftest");
    test_cross_os_alloc_and_access();
    test_generation_uaf_and_forgery();
    test_duplication_and_attenuation();
    test_refcount_overflow_underflow_and_capacity();

    printf("test_obj_table: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
