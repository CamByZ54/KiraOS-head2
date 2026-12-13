#include "kira_task_coalition.h"

#include <stdio.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int test_laptop_watermarks_2g_4g(void) {
    kira_coal_budget_t b2;
    kira_coal_budget_t b4;

    CHECK(kira_coal_compute_laptop_watermarks(KIRA_COAL_LAPTOP_2G_BYTES,
                                              KIRA_COAL_ROLE_UI_APP,
                                              &b2) == KIRA_COAL_OK);
    CHECK(b2.mem_min_bytes <= b2.mem_high_bytes);
    CHECK(b2.mem_high_bytes <= b2.mem_max_bytes);
    CHECK(b2.mem_max_bytes <= KIRA_COAL_LAPTOP_2G_BYTES);
    CHECK(b2.pid_max == 32U);

    CHECK(kira_coal_compute_laptop_watermarks(KIRA_COAL_LAPTOP_4G_BYTES,
                                              KIRA_COAL_ROLE_SANDBOX,
                                              &b4) == KIRA_COAL_OK);
    CHECK(b4.mem_min_bytes == 0ULL);
    CHECK(b4.mem_high_bytes < b4.mem_max_bytes);
    CHECK(b4.mem_max_bytes <= KIRA_COAL_LAPTOP_4G_BYTES);

    /* Adversarial: below minimum RAM and invalid role */
    CHECK(kira_coal_compute_laptop_watermarks(1024ULL, KIRA_COAL_ROLE_SYSTEM,
                                              &b2) == KIRA_COAL_ERR_INVALID);
    CHECK(kira_coal_compute_laptop_watermarks(KIRA_COAL_LAPTOP_2G_BYTES,
                                              (kira_coal_role_t)99,
                                              &b2) == KIRA_COAL_ERR_INVALID);
    return 0;
}

static int test_hierarchical_caps_and_updates(void) {
    kira_coalition_mgr_t mgr;
    kira_coal_budget_t root_b;
    kira_coal_budget_t child_b;
    kira_coal_budget_t bad_b;
    uint32_t root_id = 0U;
    uint32_t child_id = 0U;
    uint32_t gchild_id = 0U;
    uint32_t ggchild_id = 0U;
    uint32_t too_deep_id = 0U;

    CHECK(kira_coal_mgr_init(&mgr, KIRA_COAL_LAPTOP_4G_BYTES, 2U) == KIRA_COAL_OK);

    root_b.mem_min_bytes = 64ULL * 1024ULL * 1024ULL;
    root_b.mem_high_bytes = 512ULL * 1024ULL * 1024ULL;
    root_b.mem_max_bytes = 1024ULL * 1024ULL * 1024ULL;
    root_b.pid_max = 16U;
    CHECK(kira_coal_create(&mgr, 0U, "root.slice", KIRA_COAL_ROLE_SYSTEM,
                           &root_b, KIRA_COAL_FLAG_KILL_ON_CLOSE,
                           &root_id) == KIRA_COAL_OK);

    /* Child exceeding parent mem_max_bytes must fail. */
    bad_b = root_b;
    bad_b.mem_max_bytes = root_b.mem_max_bytes + 1ULL;
    CHECK(kira_coal_create(&mgr, root_id, "over-mem", KIRA_COAL_ROLE_UI_APP,
                           &bad_b, KIRA_COAL_FLAG_NONE,
                           &child_id) == KIRA_COAL_ERR_BUDGET);

    /* Child exceeding parent pid_max must fail. */
    bad_b = root_b;
    bad_b.pid_max = root_b.pid_max + 1U;
    CHECK(kira_coal_create(&mgr, root_id, "over-pid", KIRA_COAL_ROLE_UI_APP,
                           &bad_b, KIRA_COAL_FLAG_NONE,
                           &child_id) == KIRA_COAL_ERR_BUDGET);

    /* Valid child + grandchildren up to KIRA_COAL_MAX_DEPTH (depth 0..3). */
    child_b.mem_min_bytes = 16ULL * 1024ULL * 1024ULL;
    child_b.mem_high_bytes = 256ULL * 1024ULL * 1024ULL;
    child_b.mem_max_bytes = 512ULL * 1024ULL * 1024ULL;
    child_b.pid_max = 8U;
    CHECK(kira_coal_create(&mgr, root_id, "app.slice", KIRA_COAL_ROLE_UI_APP,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &child_id) == KIRA_COAL_OK);

    /* Parent cannot shrink below existing child's mem_max_bytes or pid_max. */
    bad_b = root_b;
    bad_b.mem_high_bytes = 256ULL * 1024ULL * 1024ULL;
    bad_b.mem_max_bytes = 256ULL * 1024ULL * 1024ULL;
    CHECK(kira_coal_update_budget(&mgr, root_id, &bad_b) == KIRA_COAL_ERR_BUDGET);

    bad_b = root_b;
    bad_b.pid_max = 4U;
    CHECK(kira_coal_update_budget(&mgr, root_id, &bad_b) == KIRA_COAL_ERR_BUDGET);

    /* Depth limit check: 0 -> 1 -> 2 -> 3 allowed, depth 4 rejected. */
    CHECK(kira_coal_create(&mgr, child_id, "sub-2", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &gchild_id) == KIRA_COAL_OK);
    CHECK(kira_coal_create(&mgr, gchild_id, "sub-3", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &ggchild_id) == KIRA_COAL_OK);
    CHECK(kira_coal_create(&mgr, ggchild_id, "sub-4", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &too_deep_id) == KIRA_COAL_ERR_DEPTH);

    /* Adversarial names: path traversal, slash, empty. */
    CHECK(kira_coal_create(&mgr, 0U, "../escape", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &too_deep_id) == KIRA_COAL_ERR_INVALID);
    CHECK(kira_coal_create(&mgr, 0U, "bad/name", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &too_deep_id) == KIRA_COAL_ERR_INVALID);
    CHECK(kira_coal_create(&mgr, 0U, "", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &too_deep_id) == KIRA_COAL_ERR_INVALID);
    return 0;
}

static int test_pid_limits_and_breakaway_forbid(void) {
    kira_coalition_mgr_t mgr;
    kira_coal_budget_t root_b;
    kira_coal_budget_t child_b;
    uint32_t root_id = 0U;
    uint32_t child_id = 0U;

    CHECK(kira_coal_mgr_init(&mgr, KIRA_COAL_LAPTOP_2G_BYTES, 2U) == KIRA_COAL_OK);

    root_b.mem_min_bytes = 0ULL;
    root_b.mem_high_bytes = 256ULL * 1024ULL * 1024ULL;
    root_b.mem_max_bytes = 512ULL * 1024ULL * 1024ULL;
    root_b.pid_max = 3U;
    CHECK(kira_coal_create(&mgr, 0U, "job-root", KIRA_COAL_ROLE_UI_APP,
                           &root_b, KIRA_COAL_FLAG_BREAKAWAY_FORBID,
                           &root_id) == KIRA_COAL_OK);

    child_b = root_b;
    child_b.pid_max = 2U;
    CHECK(kira_coal_create(&mgr, root_id, "job-child", KIRA_COAL_ROLE_SANDBOX,
                           &child_b, KIRA_COAL_FLAG_NONE,
                           &child_id) == KIRA_COAL_OK);

    CHECK(kira_coal_attach_task(&mgr, child_id, 2001U, KIRA_COAL_BAND_VISIBLE,
                                0, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, child_id, 2002U, KIRA_COAL_BAND_BACKGROUND,
                                100, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);

    /* Child pid_max == 2 enforced. */
    CHECK(kira_coal_attach_task(&mgr, child_id, 2003U, KIRA_COAL_BAND_BACKGROUND,
                                100, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_ERR_PID_LIMIT);

    /* Root still has 1 PID slot left (tree_pids == 2 < 3). */
    CHECK(kira_coal_attach_task(&mgr, root_id, 2003U, KIRA_COAL_BAND_VISIBLE,
                                0, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, root_id, 2004U, KIRA_COAL_BAND_VISIBLE,
                                0, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_ERR_PID_LIMIT);

    /* Duplicate PID rejected. */
    CHECK(kira_coal_attach_task(&mgr, root_id, 2001U, KIRA_COAL_BAND_VISIBLE,
                                0, 1024ULL) == KIRA_COAL_ERR_EXISTS);

    /* Breakaway-forbid inherited by child blocks detach. */
    CHECK(kira_coal_detach_task(&mgr, 2001U) == KIRA_COAL_ERR_PERM);
    return 0;
}

static int test_accounting_watermarks_and_psi(void) {
    kira_coalition_mgr_t mgr;
    kira_coal_budget_t b;
    kira_coal_watermark_t wm = KIRA_COAL_WM_BELOW_MIN;
    kira_coal_psi_decision_t psi;
    kira_coal_stats_t stats;
    uint32_t cid = 0U;

    CHECK(kira_coal_mgr_init(&mgr, KIRA_COAL_LAPTOP_2G_BYTES, 2U) == KIRA_COAL_OK);

    b.mem_min_bytes = 32ULL * 1024ULL * 1024ULL;
    b.mem_high_bytes = 128ULL * 1024ULL * 1024ULL;
    b.mem_max_bytes = 256ULL * 1024ULL * 1024ULL;
    b.pid_max = 8U;
    CHECK(kira_coal_create(&mgr, 0U, "browser", KIRA_COAL_ROLE_UI_APP,
                           &b, KIRA_COAL_FLAG_NONE, &cid) == KIRA_COAL_OK);

    CHECK(kira_coal_attach_task(&mgr, cid, 3001U, KIRA_COAL_BAND_VISIBLE,
                                0, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);

    /* Below min -> nominal -> high breach -> max exceeded (rejected). */
    CHECK(kira_coal_charge_resources(&mgr, 3001U, 64ULL * 1024ULL * 1024ULL,
                                     1000ULL, 2048ULL, 512ULL, 300ULL,
                                     &wm) == KIRA_COAL_OK);
    CHECK(wm == KIRA_COAL_WM_NOMINAL);

    CHECK(kira_coal_charge_resources(&mgr, 3001U, 160ULL * 1024ULL * 1024ULL,
                                     2000ULL, 4096ULL, 1024ULL, 700ULL,
                                     &wm) == KIRA_COAL_OK);
    CHECK(wm == KIRA_COAL_WM_HIGH_BREACH);

    /* Attempting to exceed mem_max_bytes is rejected and preserves old RSS. */
    CHECK(kira_coal_charge_resources(&mgr, 3001U, 300ULL * 1024ULL * 1024ULL,
                                     500ULL, 0ULL, 0ULL, 0ULL,
                                     &wm) == KIRA_COAL_ERR_MEM_LIMIT);
    CHECK(wm == KIRA_COAL_WM_MAX_EXCEEDED);

    /* PSI with nominal inputs still escalates to THROTTLED due to high watermark. */
    CHECK(kira_coal_update_psi(&mgr, cid, 100U, 0U, &psi) == KIRA_COAL_OK);
    CHECK(psi.state == KIRA_COAL_PSI_THROTTLED);
    CHECK(psi.should_throttle);
    CHECK(psi.cpu_throttle_pct == 50U);

    /* PSI critical triggers OOM kill recommendation and 15% CPU cap. */
    CHECK(kira_coal_update_psi(&mgr, cid, 4500U, 1200U, &psi) == KIRA_COAL_OK);
    CHECK(psi.state == KIRA_COAL_PSI_CRITICAL);
    CHECK(psi.should_oom_kill);
    CHECK(psi.cpu_throttle_pct == 15U);

    /* Invalid PSI > 10000 bp rejected. */
    CHECK(kira_coal_update_psi(&mgr, cid, 10001U, 0U, &psi) == KIRA_COAL_ERR_INVALID);

    CHECK(kira_coal_get_stats(&mgr, cid, &stats) == KIRA_COAL_OK);
    CHECK(stats.mem_current_bytes == 160ULL * 1024ULL * 1024ULL);
    CHECK(stats.cpu_time_us == 3000ULL);
    CHECK(stats.io_read_bytes == 6144ULL);
    CHECK(stats.io_write_bytes == 1536ULL);
    CHECK(stats.energy_uj == 1000ULL);
    CHECK(stats.oom_events == 1U);
    return 0;
}

static int test_deterministic_oom_ranking(void) {
    kira_coalition_mgr_t mgr;
    kira_coal_budget_t b;
    kira_coal_victim_t v;
    uint32_t root_id = 0U;
    uint32_t prot_id = 0U;

    CHECK(kira_coal_mgr_init(&mgr, KIRA_COAL_LAPTOP_4G_BYTES, 2U) == KIRA_COAL_OK);

    b.mem_min_bytes = 0ULL;
    b.mem_high_bytes = 512ULL * 1024ULL * 1024ULL;
    b.mem_max_bytes = 1024ULL * 1024ULL * 1024ULL;
    b.pid_max = 16U;
    CHECK(kira_coal_create(&mgr, 0U, "apps", KIRA_COAL_ROLE_UI_APP,
                           &b, KIRA_COAL_FLAG_NONE, &root_id) == KIRA_COAL_OK);
    CHECK(kira_coal_create(&mgr, root_id, "compositor", KIRA_COAL_ROLE_SYSTEM,
                           &b, KIRA_COAL_FLAG_JETSAM_PROTECTED,
                           &prot_id) == KIRA_COAL_OK);

    /* Protected coalition task + critical task + oom_score_adj=-1000 task: never killed. */
    CHECK(kira_coal_attach_task(&mgr, prot_id, 4001U, KIRA_COAL_BAND_SUSPENDED,
                                900, 128ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, root_id, 4002U, KIRA_COAL_BAND_CRITICAL,
                                500, 128ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, root_id, 4003U, KIRA_COAL_BAND_SUSPENDED,
                                -1000, 128ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);

    /* Killable candidates testing full tie-break order: band -> oom_adj -> rss -> seq. */
    CHECK(kira_coal_attach_task(&mgr, root_id, 4010U, KIRA_COAL_BAND_BACKGROUND,
                                200, 64ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, root_id, 4011U, KIRA_COAL_BAND_SUSPENDED,
                                400, 32ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, root_id, 4012U, KIRA_COAL_BAND_SUSPENDED,
                                400, 64ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, root_id, 4013U, KIRA_COAL_BAND_SUSPENDED,
                                400, 64ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);

    /* 4013 beats 4012 by newer attach_seq; then 4012; then 4011; then 4010; then none. */
    CHECK(kira_coal_reap_oom_victim(&mgr, root_id, true, &v) == KIRA_COAL_OK);
    CHECK(v.pid == 4013U);

    CHECK(kira_coal_reap_oom_victim(&mgr, root_id, true, &v) == KIRA_COAL_OK);
    CHECK(v.pid == 4012U);

    CHECK(kira_coal_reap_oom_victim(&mgr, root_id, true, &v) == KIRA_COAL_OK);
    CHECK(v.pid == 4011U);

    CHECK(kira_coal_reap_oom_victim(&mgr, root_id, true, &v) == KIRA_COAL_OK);
    CHECK(v.pid == 4010U);

    CHECK(kira_coal_select_oom_victim(&mgr, root_id, true, &v) == KIRA_COAL_ERR_NOT_FOUND);
    return 0;
}

static int test_atomic_kill_on_close(void) {
    kira_coalition_mgr_t mgr;
    kira_coal_budget_t b;
    kira_coal_close_report_t report;
    kira_coal_stats_t stats;
    uint32_t root_id = 0U;
    uint32_t sub_id = 0U;
    uint32_t leaf_id = 0U;
    uint32_t busy_id = 0U;

    CHECK(kira_coal_mgr_init(&mgr, KIRA_COAL_LAPTOP_4G_BYTES, 2U) == KIRA_COAL_OK);

    b.mem_min_bytes = 0ULL;
    b.mem_high_bytes = 512ULL * 1024ULL * 1024ULL;
    b.mem_max_bytes = 1024ULL * 1024ULL * 1024ULL;
    b.pid_max = 16U;

    CHECK(kira_coal_create(&mgr, 0U, "session", KIRA_COAL_ROLE_SYSTEM,
                           &b, KIRA_COAL_FLAG_NONE, &root_id) == KIRA_COAL_OK);
    CHECK(kira_coal_create(&mgr, root_id, "sandbox-tree", KIRA_COAL_ROLE_SANDBOX,
                           &b, KIRA_COAL_FLAG_KILL_ON_CLOSE, &sub_id) == KIRA_COAL_OK);
    CHECK(kira_coal_create(&mgr, sub_id, "worker-leaf", KIRA_COAL_ROLE_SANDBOX,
                           &b, KIRA_COAL_FLAG_NONE, &leaf_id) == KIRA_COAL_OK);
    CHECK(kira_coal_create(&mgr, root_id, "no-kill-close", KIRA_COAL_ROLE_DAEMON,
                           &b, KIRA_COAL_FLAG_NONE, &busy_id) == KIRA_COAL_OK);

    CHECK(kira_coal_attach_task(&mgr, sub_id, 5001U, KIRA_COAL_BAND_VISIBLE,
                                0, 32ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, leaf_id, 5002U, KIRA_COAL_BAND_CRITICAL,
                                -1000, 48ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);
    CHECK(kira_coal_attach_task(&mgr, busy_id, 5003U, KIRA_COAL_BAND_BACKGROUND,
                                0, 16ULL * 1024ULL * 1024ULL) == KIRA_COAL_OK);

    /* Non-kill-on-close coalition with active task returns BUSY. */
    CHECK(kira_coal_close(&mgr, busy_id, &report) == KIRA_COAL_ERR_BUSY);

    /* Atomic kill-on-close reaps both sub_id and leaf_id tasks and reclaims parent RSS/PIDs. */
    CHECK(kira_coal_close(&mgr, sub_id, &report) == KIRA_COAL_OK);
    CHECK(report.killed_tasks == 2U);
    CHECK(report.closed_coalitions == 2U);
    CHECK(report.reclaimed_bytes == 80ULL * 1024ULL * 1024ULL);

    CHECK(kira_coal_get_stats(&mgr, root_id, &stats) == KIRA_COAL_OK);
    CHECK(stats.tree_pids == 1U);
    CHECK(stats.mem_tree_bytes == 16ULL * 1024ULL * 1024ULL);

    /* Closed coalition is no longer addressable. */
    CHECK(kira_coal_get_stats(&mgr, sub_id, &stats) == KIRA_COAL_ERR_NOT_FOUND);
    CHECK(kira_coal_get_stats(&mgr, leaf_id, &stats) == KIRA_COAL_ERR_NOT_FOUND);

    /* Detach remaining task and close busy_id cleanly. */
    CHECK(kira_coal_detach_task(&mgr, 5003U) == KIRA_COAL_OK);
    CHECK(kira_coal_close(&mgr, busy_id, &report) == KIRA_COAL_OK);
    CHECK(report.killed_tasks == 0U);
    CHECK(report.closed_coalitions == 1U);
    return 0;
}

int main(void) {
    CHECK(kira_task_coalition_selftest() == 0);
    CHECK(test_laptop_watermarks_2g_4g() == 0);
    CHECK(test_hierarchical_caps_and_updates() == 0);
    CHECK(test_pid_limits_and_breakaway_forbid() == 0);
    CHECK(test_accounting_watermarks_and_psi() == 0);
    CHECK(test_deterministic_oom_ranking() == 0);
    CHECK(test_atomic_kill_on_close() == 0);

    printf("test_kira_task_coalition: ALL PASS (psi=%s, wm=%s)\n",
           kira_coal_psi_state_name(KIRA_COAL_PSI_THROTTLED),
           kira_coal_watermark_name(KIRA_COAL_WM_HIGH_BREACH));
    return 0;
}
