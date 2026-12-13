/*
 * KiraOS Nested Process & Job Sandbox Engine — Unit Test Suite
 *
 * Pure ISO C11, zero heap allocations, zero VLAs, GCC -Wvla -Wall -Wextra -Werror clean.
 */

#include "kira_proc_sandbox.h"

#include <stdio.h>
#include <string.h>

#define ASSERT_TRUE(cond)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_normal_ops_and_max_depth(void) {
    kira_psb_arena_t arena;
    ASSERT_TRUE(kira_psb_arena_init(&arena) == KIRA_PSB_OK);

    /* Validate max nesting depth 8 (levels 0..7 succeed, level 8 fails) */
    uint32_t ids[KIRA_PSB_MAX_DEPTH];
    uint32_t parent = KIRA_PSB_NO_PARENT;
    for (uint32_t d = 0U; d < KIRA_PSB_MAX_DEPTH; ++d) {
        char name[16];
        snprintf(name, sizeof(name), "lvl_%u", d);
        uint32_t flags = (d == 0U) ? KIRA_PSB_FLAG_KILL_ON_CLOSE : KIRA_PSB_FLAG_NONE;
        ASSERT_TRUE(kira_psb_sandbox_create(&arena, parent, name, flags, NULL, &ids[d]) == KIRA_PSB_OK);
        const kira_sandbox_t *sb = kira_psb_sandbox_get(&arena, ids[d]);
        ASSERT_TRUE(sb != NULL && sb->depth == d && sb->open_handles == 1U);
        parent = ids[d];
    }

    uint32_t too_deep = 0U;
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, ids[KIRA_PSB_MAX_DEPTH - 1U], "lvl_8",
                                        KIRA_PSB_FLAG_NONE, NULL, &too_deep) == KIRA_PSB_ERR_DEPTH);

    /* Two-stage thread spawn/exit, freeze/thaw, non-fatal signal, and reap */
    kira_proc_token_t tok = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, ids[KIRA_PSB_MAX_DEPTH - 1U],
                                     KIRA_PSB_ROLE_LEADER, 4096ULL, &tok) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_spawn_thread(&arena, tok) == KIRA_PSB_OK);

    const kira_proc_node_t *node = kira_psb_proc_inspect(&arena, tok);
    ASSERT_TRUE(node != NULL && node->active_threads == 2U);

    ASSERT_TRUE(kira_psb_proc_freeze(&arena, tok) == KIRA_PSB_OK);
    ASSERT_TRUE((atomic_load(&node->flags) & KIRA_PSB_PROC_FROZEN) != 0U);
    ASSERT_TRUE(kira_psb_proc_thaw(&arena, tok) == KIRA_PSB_OK);
    ASSERT_TRUE((atomic_load(&node->flags) & KIRA_PSB_PROC_FROZEN) == 0U);

    ASSERT_TRUE(kira_psb_proc_signal(&arena, tok, 10U, 1000ULL) == KIRA_PSB_OK);
    ASSERT_TRUE(node->last_signal == 10U);

    /* Exiting first of two threads keeps process alive */
    ASSERT_TRUE(kira_psb_proc_exit_thread(&arena, tok, 0, 2000ULL) == KIRA_PSB_OK);
    ASSERT_TRUE((atomic_load(&node->flags) & KIRA_PSB_PROC_EXITING) == 0U);
    ASSERT_TRUE(kira_psb_proc_reap(&arena, tok, NULL) == KIRA_PSB_ERR_BUSY);

    /* Exiting final thread transitions to EXITING and populates exit_record */
    ASSERT_TRUE(kira_psb_proc_exit_thread(&arena, tok, 7, 3000ULL) == KIRA_PSB_OK);
    ASSERT_TRUE((atomic_load(&node->flags) & KIRA_PSB_PROC_EXITING) != 0U);

    /* Cannot spawn thread into exiting process */
    ASSERT_TRUE(kira_psb_proc_spawn_thread(&arena, tok) == KIRA_PSB_ERR_TERMINATING);

    kira_exit_record_t rec;
    ASSERT_TRUE(kira_psb_proc_reap(&arena, tok, &rec) == KIRA_PSB_OK);
    ASSERT_TRUE(rec.valid && rec.exit_code == 7 && rec.reason == KIRA_PSB_EXIT_NORMAL);
    ASSERT_TRUE(rec.exit_timestamp_ns == 3000ULL && rec.peak_mem_bytes == 4096ULL);

    /* Verify KILL_ON_CLOSE across nested subtree when last handle closes */
    kira_proc_token_t p_root = {0U, 0U};
    kira_proc_token_t p_leaf = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, ids[0], KIRA_PSB_ROLE_LEADER, 1024ULL, &p_root) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, ids[3], KIRA_PSB_ROLE_EXTENSION, 2048ULL, &p_leaf) == KIRA_PSB_OK);

    ASSERT_TRUE(kira_psb_sandbox_open_handle(&arena, ids[0]) == KIRA_PSB_OK);
    uint32_t killed = 99U;
    ASSERT_TRUE(kira_psb_sandbox_close_handle(&arena, ids[0], 4000ULL, &killed) == KIRA_PSB_OK);
    ASSERT_TRUE(killed == 0U); /* One handle still open */

    ASSERT_TRUE(kira_psb_sandbox_close_handle(&arena, ids[0], 5000ULL, &killed) == KIRA_PSB_OK);
    ASSERT_TRUE(killed == 2U); /* Last handle dropped -> subtree killed */

    kira_exit_record_t krec;
    ASSERT_TRUE(kira_psb_proc_reap(&arena, p_leaf, &krec) == KIRA_PSB_OK);
    ASSERT_TRUE(krec.valid && krec.reason == KIRA_PSB_EXIT_KILL_ON_CLOSE && krec.term_signal == 9U);
    ASSERT_TRUE(kira_psb_proc_reap(&arena, p_root, &krec) == KIRA_PSB_OK);
    ASSERT_TRUE(krec.valid && krec.reason == KIRA_PSB_EXIT_KILL_ON_CLOSE);

    /* Closing sandbox rejects new process creation */
    kira_proc_token_t p_denied = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, ids[3], KIRA_PSB_ROLE_BACKGROUND, 64ULL, &p_denied) == KIRA_PSB_ERR_CLOSING);

    /* Destroy leaf-to-root after closing remaining handles */
    for (uint32_t idx = KIRA_PSB_MAX_DEPTH; idx > 0U; --idx) {
        uint32_t sid = ids[idx - 1U];
        if (idx > 1U) {
            ASSERT_TRUE(kira_psb_sandbox_close_handle(&arena, sid, 6000ULL, NULL) == KIRA_PSB_OK);
        }
        ASSERT_TRUE(kira_psb_sandbox_destroy(&arena, sid) == KIRA_PSB_OK);
    }
    ASSERT_TRUE(arena.sandbox_count == 0U && arena.proc_count == 0U);
    return 0;
}

static int test_quota_breach_rollback_and_mem_alert_latch(void) {
    kira_psb_arena_t arena;
    ASSERT_TRUE(kira_psb_arena_init(&arena) == KIRA_PSB_OK);

    kira_psb_quota_t q_root = { .max_procs = 5U, .mem_soft_bytes = 600ULL, .mem_hard_bytes = 1000ULL };
    kira_psb_quota_t q_mid  = { .max_procs = 4U, .mem_soft_bytes = 500ULL, .mem_hard_bytes = 900ULL };
    kira_psb_quota_t q_leaf = { .max_procs = 2U, .mem_soft_bytes = 400ULL, .mem_hard_bytes = 800ULL };

    uint32_t root_id = 0U, mid_id = 0U, leaf_id = 0U;
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, KIRA_PSB_NO_PARENT, "root", 0U, &q_root, &root_id) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, root_id, "mid", 0U, &q_mid, &mid_id) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, mid_id, "leaf", 0U, &q_leaf, &leaf_id) == KIRA_PSB_OK);

    kira_proc_token_t p1 = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, leaf_id, KIRA_PSB_ROLE_LEADER, 300ULL, &p1) == KIRA_PSB_OK);

    /* 1. Leaf memory hard-cap breach must roll back root and mid completely */
    kira_proc_token_t p_breach = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, leaf_id, KIRA_PSB_ROLE_EXTENSION, 501ULL, &p_breach) == KIRA_PSB_ERR_MEM_LIMIT);

    const kira_sandbox_t *s_root = kira_psb_sandbox_get(&arena, root_id);
    const kira_sandbox_t *s_mid  = kira_psb_sandbox_get(&arena, mid_id);
    const kira_sandbox_t *s_leaf = kira_psb_sandbox_get(&arena, leaf_id);
    ASSERT_TRUE(s_root->active_procs == 1U && s_root->mem_current_bytes == 300ULL && s_root->mem_peak_bytes == 300ULL);
    ASSERT_TRUE(s_mid->active_procs  == 1U && s_mid->mem_current_bytes  == 300ULL && s_mid->mem_peak_bytes  == 300ULL);
    ASSERT_TRUE(s_leaf->active_procs == 1U && s_leaf->mem_current_bytes == 300ULL && s_leaf->mem_peak_bytes == 300ULL);

    /* 2. Leaf proc-limit breach must roll back root and mid completely */
    kira_proc_token_t p2 = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, leaf_id, KIRA_PSB_ROLE_BACKGROUND, 50ULL, &p2) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, leaf_id, KIRA_PSB_ROLE_BACKGROUND, 50ULL, &p_breach) == KIRA_PSB_ERR_PROC_LIMIT);
    ASSERT_TRUE(s_root->active_procs == 2U && s_root->mem_current_bytes == 350ULL);
    ASSERT_TRUE(s_mid->active_procs  == 2U && s_mid->mem_current_bytes  == 350ULL);
    ASSERT_TRUE(s_leaf->active_procs == 2U && s_leaf->mem_current_bytes == 350ULL);

    /* 3. Memory charge overflow & hard-cap breach rollback */
    bool alert = false;
    ASSERT_TRUE(kira_psb_proc_charge_mem(&arena, p1, UINT64_MAX, &alert) == KIRA_PSB_ERR_OVERFLOW);
    ASSERT_TRUE(!alert && s_root->mem_current_bytes == 350ULL);

    ASSERT_TRUE(kira_psb_proc_charge_mem(&arena, p1, 451ULL, &alert) == KIRA_PSB_ERR_MEM_LIMIT);
    ASSERT_TRUE(!alert && s_root->mem_current_bytes == 350ULL && s_mid->mem_current_bytes == 350ULL);
    ASSERT_TRUE(s_leaf->mem_current_bytes == 350ULL && s_leaf->mem_alert_count == 0ULL);

    /* 4. Exactly-once MEM_ALERT_SENT latch on soft-limit crossing */
    ASSERT_TRUE(kira_psb_proc_charge_mem(&arena, p1, 100ULL, &alert) == KIRA_PSB_OK); /* total 450 > leaf soft 400 */
    ASSERT_TRUE(alert);
    ASSERT_TRUE(s_leaf->mem_alert_count == 1ULL);

    /* Subsequent charges above soft limit must NOT fire duplicate alerts */
    alert = true;
    ASSERT_TRUE(kira_psb_proc_charge_mem(&arena, p1, 100ULL, &alert) == KIRA_PSB_OK); /* total 550 */
    ASSERT_TRUE(!alert);
    ASSERT_TRUE(s_leaf->mem_alert_count == 1ULL);
    return 0;
}

static int test_stale_token_rejection(void) {
    kira_psb_arena_t arena;
    ASSERT_TRUE(kira_psb_arena_init(&arena) == KIRA_PSB_OK);

    uint32_t sb_id = 0U;
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, KIRA_PSB_NO_PARENT, "stale_sb", 0U, NULL, &sb_id) == KIRA_PSB_OK);

    kira_proc_token_t old_tok = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, sb_id, KIRA_PSB_ROLE_XPC_SERVICE, 128ULL, &old_tok) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_exit_thread(&arena, old_tok, 0, 100ULL) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_reap(&arena, old_tok, NULL) == KIRA_PSB_OK);

    /* Re-allocate the exact same slot/PID with bumped generation */
    kira_proc_token_t new_tok = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, sb_id, KIRA_PSB_ROLE_LEADER, 256ULL, &new_tok) == KIRA_PSB_OK);
    ASSERT_TRUE(new_tok.pid == old_tok.pid);
    ASSERT_TRUE(new_tok.generation == old_tok.generation + 1U);

    /* Every operation with the stale token must fail closed with KIRA_PSB_ERR_STALE */
    ASSERT_TRUE(kira_psb_proc_inspect(&arena, old_tok) == NULL);
    ASSERT_TRUE(kira_psb_proc_spawn_thread(&arena, old_tok) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_exit_thread(&arena, old_tok, 1, 200ULL) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_charge_mem(&arena, old_tok, 64ULL, NULL) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_record_usage(&arena, old_tok, 10ULL, 10ULL, 10ULL) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_signal(&arena, old_tok, 9U, 200ULL) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_freeze(&arena, old_tok) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_thaw(&arena, old_tok) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_terminate(&arena, old_tok, 1, 9U, KIRA_PSB_EXIT_SIGNAL, 200ULL) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_fold_accounting(&arena, old_tok, NULL) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_acquire_rundown(&arena, old_tok) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_release_rundown(&arena, old_tok) == KIRA_PSB_ERR_STALE);
    ASSERT_TRUE(kira_psb_proc_reap(&arena, old_tok, NULL) == KIRA_PSB_ERR_STALE);

    /* Meanwhile the live generation-tagged token remains completely unaffected */
    const kira_proc_node_t *live = kira_psb_proc_inspect(&arena, new_tok);
    ASSERT_TRUE(live != NULL && live->mem_bytes == 256ULL && live->active_threads == 1U);
    ASSERT_TRUE(kira_psb_proc_signal(&arena, new_tok, 10U, 250ULL) == KIRA_PSB_OK);
    return 0;
}

static int test_rundown_during_exit(void) {
    kira_psb_arena_t arena;
    ASSERT_TRUE(kira_psb_arena_init(&arena) == KIRA_PSB_OK);

    uint32_t sb_id = 0U;
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, KIRA_PSB_NO_PARENT, "rundown_sb", 0U, NULL, &sb_id) == KIRA_PSB_OK);

    kira_proc_token_t tok = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, sb_id, KIRA_PSB_ROLE_XPC_SERVICE, 512ULL, &tok) == KIRA_PSB_OK);

    /* Two concurrent in-flight readers acquire rundown protection */
    ASSERT_TRUE(kira_psb_proc_acquire_rundown(&arena, tok) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_acquire_rundown(&arena, tok) == KIRA_PSB_OK);

    const kira_proc_node_t *node = kira_psb_proc_inspect(&arena, tok);
    ASSERT_TRUE(node != NULL && kira_psb_rundown_active_count(&node->rundown) == 2ULL);
    ASSERT_TRUE(!kira_psb_rundown_is_active(&node->rundown));

    /* Process exits while both readers are active */
    ASSERT_TRUE(kira_psb_proc_exit_thread(&arena, tok, 42, 9999ULL) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_rundown_is_active(&node->rundown));
    ASSERT_TRUE(!kira_psb_rundown_is_drained(&node->rundown));
    ASSERT_TRUE(kira_psb_rundown_active_count(&node->rundown) == 2ULL);

    /* New rundown acquisitions and operations must fail closed during exit */
    ASSERT_TRUE(kira_psb_proc_acquire_rundown(&arena, tok) == KIRA_PSB_ERR_TERMINATING);
    ASSERT_TRUE(kira_psb_proc_signal(&arena, tok, 10U, 10000ULL) == KIRA_PSB_ERR_TERMINATING);
    ASSERT_TRUE(kira_psb_proc_freeze(&arena, tok) == KIRA_PSB_ERR_TERMINATING);
    ASSERT_TRUE(kira_psb_proc_charge_mem(&arena, tok, 16ULL, NULL) == KIRA_PSB_ERR_TERMINATING);

    /* Reap must block/fail with BUSY until all in-flight readers drain */
    kira_exit_record_t rec;
    ASSERT_TRUE(kira_psb_proc_reap(&arena, tok, &rec) == KIRA_PSB_ERR_BUSY);

    /* Release first reader -> still 1 active -> still BUSY */
    ASSERT_TRUE(kira_psb_proc_release_rundown(&arena, tok) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_rundown_active_count(&node->rundown) == 1ULL);
    ASSERT_TRUE(!kira_psb_rundown_is_drained(&node->rundown));
    ASSERT_TRUE(kira_psb_proc_reap(&arena, tok, &rec) == KIRA_PSB_ERR_BUSY);

    /* Release final reader -> drained; extra release fails with UNDERFLOW */
    ASSERT_TRUE(kira_psb_proc_release_rundown(&arena, tok) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_rundown_is_drained(&node->rundown));
    ASSERT_TRUE(kira_psb_proc_release_rundown(&arena, tok) == KIRA_PSB_ERR_UNDERFLOW);

    /* Reap now succeeds and returns the preserved immutable exit record */
    ASSERT_TRUE(kira_psb_proc_reap(&arena, tok, &rec) == KIRA_PSB_OK);
    ASSERT_TRUE(rec.valid && rec.exit_code == 42 && rec.exit_timestamp_ns == 9999ULL);
    return 0;
}

static int test_exactly_once_accounting_fold(void) {
    kira_psb_arena_t arena;
    ASSERT_TRUE(kira_psb_arena_init(&arena) == KIRA_PSB_OK);

    uint32_t root_id = 0U, mid_id = 0U, leaf_id = 0U;
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, KIRA_PSB_NO_PARENT, "root", 0U, NULL, &root_id) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, root_id, "mid", 0U, NULL, &mid_id) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, mid_id, "leaf", 0U, NULL, &leaf_id) == KIRA_PSB_OK);

    kira_proc_token_t tok = {0U, 0U};
    ASSERT_TRUE(kira_psb_proc_create(&arena, leaf_id, KIRA_PSB_ROLE_EXTENSION, 256ULL, &tok) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_record_usage(&arena, tok, 12345ULL, 678ULL, 910ULL) == KIRA_PSB_OK);

    /* Explicit fold before exit latches ACCT_FOLDED exactly once */
    bool folded_now = false;
    ASSERT_TRUE(kira_psb_proc_fold_accounting(&arena, tok, &folded_now) == KIRA_PSB_OK);
    ASSERT_TRUE(folded_now);

    /* Second explicit fold is a no-op */
    folded_now = true;
    ASSERT_TRUE(kira_psb_proc_fold_accounting(&arena, tok, &folded_now) == KIRA_PSB_OK);
    ASSERT_TRUE(!folded_now);

    /* Process exit and redundant terminate must NOT double-fold */
    ASSERT_TRUE(kira_psb_proc_exit_thread(&arena, tok, 0, 5000ULL) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_terminate(&arena, tok, -9, 9U, KIRA_PSB_EXIT_SIGNAL, 6000ULL) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_fold_accounting(&arena, tok, &folded_now) == KIRA_PSB_OK);
    ASSERT_TRUE(!folded_now);

    const uint32_t ids[3] = { root_id, mid_id, leaf_id };
    for (size_t i = 0U; i < 3U; ++i) {
        const kira_sandbox_t *sb = kira_psb_sandbox_get(&arena, ids[i]);
        ASSERT_TRUE(sb != NULL);
        ASSERT_TRUE(sb->folded_cpu_ns == 12345ULL);
        ASSERT_TRUE(sb->folded_io_read_bytes == 678ULL);
        ASSERT_TRUE(sb->folded_io_write_bytes == 910ULL);
        ASSERT_TRUE(sb->folded_exits == 1ULL);
        ASSERT_TRUE(sb->active_procs == 0U && sb->mem_current_bytes == 0ULL);
    }
    return 0;
}

static int test_jetsam_eviction_ordering(void) {
    kira_psb_arena_t arena;
    ASSERT_TRUE(kira_psb_arena_init(&arena) == KIRA_PSB_OK);

    uint32_t root_id = 0U, child_id = 0U;
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, KIRA_PSB_NO_PARENT, "coalition_root", 0U, NULL, &root_id) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_sandbox_create(&arena, root_id, "coalition_helpers", 0U, NULL, &child_id) == KIRA_PSB_OK);

    /* Populate coalition with all 4 roles, varied memory sizes, and frozen states */
    kira_proc_token_t leader      = {0U, 0U};
    kira_proc_token_t xpc         = {0U, 0U};
    kira_proc_token_t ext_small   = {0U, 0U};
    kira_proc_token_t ext_large   = {0U, 0U};
    kira_proc_token_t bg_active   = {0U, 0U};
    kira_proc_token_t bg_frozen   = {0U, 0U};

    ASSERT_TRUE(kira_psb_proc_create(&arena, root_id,  KIRA_PSB_ROLE_LEADER,      9000ULL, &leader)    == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_XPC_SERVICE, 8000ULL, &xpc)       == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_EXTENSION,   1000ULL, &ext_small) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_EXTENSION,   4000ULL, &ext_large) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_BACKGROUND,  5000ULL, &bg_active) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_BACKGROUND,   500ULL, &bg_frozen) == KIRA_PSB_OK);
    ASSERT_TRUE(kira_psb_proc_freeze(&arena, bg_frozen) == KIRA_PSB_OK);

    /*
     * Expected coalition Jetsam eviction order:
     * 1. bg_frozen  (BACKGROUND + FROZEN)
     * 2. bg_active  (BACKGROUND + active)
     * 3. ext_large  (EXTENSION + larger RSS)
     * 4. ext_small  (EXTENSION + smaller RSS)
     * 5. xpc        (XPC_SERVICE)
     * 6. leader     (LEADER — evicted last)
     */
    const kira_proc_token_t expected[6] = {
        bg_frozen, bg_active, ext_large, ext_small, xpc, leader
    };

    for (size_t i = 0U; i < 6U; ++i) {
        kira_psb_jetsam_victim_t v;
        ASSERT_TRUE(kira_psb_select_jetsam_victim(&arena, root_id, &v) == KIRA_PSB_OK);
        ASSERT_TRUE(v.token.pid == expected[i].pid && v.token.generation == expected[i].generation);
        ASSERT_TRUE(kira_psb_proc_terminate(&arena, v.token, -9, 9U,
                                            KIRA_PSB_EXIT_JETSAM, 7000ULL + i) == KIRA_PSB_OK);
    }

    kira_psb_jetsam_victim_t none;
    ASSERT_TRUE(kira_psb_select_jetsam_victim(&arena, root_id, &none) == KIRA_PSB_ERR_NOT_FOUND);
    return 0;
}

int main(void) {
    if (test_normal_ops_and_max_depth() != 0) {
        return 1;
    }
    if (test_quota_breach_rollback_and_mem_alert_latch() != 0) {
        return 1;
    }
    if (test_stale_token_rejection() != 0) {
        return 1;
    }
    if (test_rundown_during_exit() != 0) {
        return 1;
    }
    if (test_exactly_once_accounting_fold() != 0) {
        return 1;
    }
    if (test_jetsam_eviction_ordering() != 0) {
        return 1;
    }
    if (kira_proc_sandbox_selftest() != 0) {
        fprintf(stderr, "[FAIL] kira_proc_sandbox_selftest returned non-zero\n");
        return 1;
    }

    printf("[PASS] test_proc_sandbox: 7/7 suites passed (normal_ops, quota_rollback, stale_token, rundown_exit, acct_fold, jetsam_order, selftest)\n");
    return 0;
}
