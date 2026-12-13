#include "kira_ws.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static bool id_in_list(const uint32_t *ids, size_t count, uint32_t target) {
    for (size_t i = 0; i < count; i++) {
        if (ids[i] == target) {
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* 1. Initialization, 8-workspace capacity, rename, swap & destroy           */
/* ------------------------------------------------------------------------- */

static void test_workspace_lifecycle(void) {
    kira_ws_mgr_t mgr;
    CHECK(kira_ws_init(NULL) == KIRA_WS_ERR_ARGS, "init NULL rejected");
    CHECK(kira_ws_init(&mgr) == KIRA_WS_OK, "init default workspaces");
    CHECK(kira_ws_count(&mgr) == 4U, "4 default workspaces created");
    CHECK(kira_ws_get_active(&mgr) == 0U, "active defaults to index 0");
    CHECK(strcmp(kira_ws_get_active_name(&mgr), "Main") == 0,
          "default active workspace is Main");
    CHECK(kira_ws_find_by_name(&mgr, "Gaming") == 1U, "Gaming at index 1");
    CHECK(kira_ws_find_by_name(&mgr, "Dev") == 2U, "Dev at index 2");
    CHECK(kira_ws_find_by_name(&mgr, "Media") == 3U, "Media at index 3");

    /* Duplicate & empty name rejections */
    CHECK(kira_ws_create(&mgr, "Dev", NULL) == KIRA_WS_ERR_EXISTS,
          "reject duplicate workspace name");
    CHECK(kira_ws_create(&mgr, "", NULL) == KIRA_WS_ERR_ARGS,
          "reject empty workspace name");
    CHECK(kira_ws_create(&mgr, NULL, NULL) == KIRA_WS_ERR_ARGS,
          "reject NULL workspace name");

    /* Fill up to 8 workspaces */
    size_t idx = 0U;
    CHECK(kira_ws_create(&mgr, "Comms", &idx) == KIRA_WS_OK && idx == 4U,
          "create 5th workspace Comms");
    CHECK(kira_ws_create(&mgr, "Design", &idx) == KIRA_WS_OK && idx == 5U,
          "create 6th workspace Design");
    CHECK(kira_ws_create(&mgr, "Lab", &idx) == KIRA_WS_OK && idx == 6U,
          "create 7th workspace Lab");
    CHECK(kira_ws_create(&mgr, "Archive", &idx) == KIRA_WS_OK && idx == 7U,
          "create 8th workspace Archive");
    CHECK(kira_ws_count(&mgr) == KIRA_WS_MAX_WORKSPACES, "count is 8");
    CHECK(kira_ws_create(&mgr, "Overflow", NULL) == KIRA_WS_ERR_FULL,
          "9th workspace rejected as FULL");

    /* Rename & swap */
    CHECK(kira_ws_rename(&mgr, 7U, "Scratch") == KIRA_WS_OK,
          "rename Archive -> Scratch");
    CHECK(strcmp(kira_ws_get_name(&mgr, 7U), "Scratch") == 0,
          "renamed workspace is Scratch");
    CHECK(kira_ws_rename(&mgr, 7U, "Main") == KIRA_WS_ERR_EXISTS,
          "reject rename collision");
    CHECK(kira_ws_rename(&mgr, 99U, "Nope") == KIRA_WS_ERR_RANGE,
          "reject out-of-range rename");

    CHECK(kira_ws_swap(&mgr, 0U, 2U) == KIRA_WS_OK, "swap Main(0) and Dev(2)");
    CHECK(strcmp(kira_ws_get_name(&mgr, 0U), "Dev") == 0, "index 0 is now Dev");
    CHECK(strcmp(kira_ws_get_name(&mgr, 2U), "Main") == 0,
          "index 2 is now Main");
    CHECK(kira_ws_get_active(&mgr) == 2U, "active followed Main to index 2");

    /* Cannot destroy last remaining workspace */
    kira_ws_mgr_t single;
    CHECK(kira_ws_init_empty(&single) == KIRA_WS_OK, "init empty manager");
    CHECK(kira_ws_count(&single) == 0U, "empty manager has 0 workspaces");
    CHECK(kira_ws_create(&single, "Solo", NULL) == KIRA_WS_OK,
          "create single workspace");
    CHECK(kira_ws_destroy(&single, 0U, KIRA_WS_INVALID_INDEX) ==
              KIRA_WS_ERR_STATE,
          "cannot destroy last remaining workspace");
}

/* ------------------------------------------------------------------------- */
/* 2. Active workspace switching (index, name, next/prev, wrap, last)        */
/* ------------------------------------------------------------------------- */

static void test_workspace_switching(void) {
    kira_ws_mgr_t mgr;
    CHECK(kira_ws_init(&mgr) == KIRA_WS_OK, "init for switching");

    CHECK(kira_ws_switch(&mgr, 2U) == KIRA_WS_OK, "switch to Dev (2)");
    CHECK(kira_ws_get_active(&mgr) == 2U, "active is 2");
    CHECK(kira_ws_get_prev_active(&mgr) == 0U, "prev_active is 0");

    CHECK(kira_ws_switch_by_name(&mgr, "Media") == KIRA_WS_OK,
          "switch by name to Media");
    CHECK(kira_ws_get_active(&mgr) == 3U, "active is 3 (Media)");
    CHECK(kira_ws_get_prev_active(&mgr) == 2U, "prev_active is 2 (Dev)");

    /* Next without wrap stays at 3; with wrap goes to 0 */
    CHECK(kira_ws_switch_next(&mgr, false) == KIRA_WS_OK,
          "switch_next without wrap at end");
    CHECK(kira_ws_get_active(&mgr) == 3U, "still at 3 without wrap");
    CHECK(kira_ws_switch_next(&mgr, true) == KIRA_WS_OK,
          "switch_next with wrap");
    CHECK(kira_ws_get_active(&mgr) == 0U, "wrapped to 0 (Main)");

    /* Prev without wrap stays at 0; with wrap goes to 3 */
    CHECK(kira_ws_switch_prev(&mgr, false) == KIRA_WS_OK,
          "switch_prev without wrap at 0");
    CHECK(kira_ws_get_active(&mgr) == 0U, "still at 0 without wrap");
    CHECK(kira_ws_switch_prev(&mgr, true) == KIRA_WS_OK,
          "switch_prev with wrap");
    CHECK(kira_ws_get_active(&mgr) == 3U, "wrapped to 3 (Media)");

    /* Last-visited toggle */
    CHECK(kira_ws_switch_last(&mgr) == KIRA_WS_OK, "switch_last back to 0");
    CHECK(kira_ws_get_active(&mgr) == 0U, "active is 0 again");
    CHECK(kira_ws_switch_last(&mgr) == KIRA_WS_OK, "switch_last back to 3");
    CHECK(kira_ws_get_active(&mgr) == 3U, "active is 3 again");

    /* Invalid switches */
    CHECK(kira_ws_switch(&mgr, 8U) == KIRA_WS_ERR_RANGE,
          "out-of-range switch rejected");
    CHECK(kira_ws_switch_by_name(&mgr, "Ghost") == KIRA_WS_ERR_NOT_FOUND,
          "unknown workspace name rejected");
}

/* ------------------------------------------------------------------------- */
/* 3. Per-workspace window assignment, visibility & sticky windows           */
/* ------------------------------------------------------------------------- */

static void test_windows_and_sticky(void) {
    kira_ws_mgr_t mgr;
    CHECK(kira_ws_init(&mgr) == KIRA_WS_OK, "init for windows & sticky");

    /* Invalid window ops */
    CHECK(kira_ws_window_add(&mgr, 0U, 0U) == KIRA_WS_ERR_ARGS,
          "reject win_id 0");
    CHECK(kira_ws_window_add(&mgr, 101U, 10U) == KIRA_WS_ERR_RANGE,
          "reject out-of-range workspace");

    /* Add windows across workspaces */
    CHECK(kira_ws_window_add(&mgr, 101U, 0U) == KIRA_WS_OK, "add 101 to Main");
    CHECK(kira_ws_window_add(&mgr, 102U, 0U) == KIRA_WS_OK, "add 102 to Main");
    CHECK(kira_ws_window_add(&mgr, 201U, 1U) == KIRA_WS_OK,
          "add 201 to Gaming");
    CHECK(kira_ws_window_add(&mgr, 301U, 2U) == KIRA_WS_OK, "add 301 to Dev");
    CHECK(kira_ws_window_add(&mgr, 401U, 3U) == KIRA_WS_OK, "add 401 to Media");
    CHECK(kira_ws_window_add(&mgr, 101U, 1U) == KIRA_WS_ERR_EXISTS,
          "reject duplicate win_id 101");

    /* Active is Main (0): 101 & 102 visible, 201/301/401 not visible */
    CHECK(kira_ws_window_is_visible(&mgr, 101U), "101 visible on Main");
    CHECK(kira_ws_window_is_visible(&mgr, 102U), "102 visible on Main");
    CHECK(!kira_ws_window_is_visible(&mgr, 201U), "201 hidden on Main");
    CHECK(!kira_ws_window_is_visible(&mgr, 401U), "401 hidden on Main");

    /* Make 401 (Media PiP player) sticky -> visible on ALL workspaces */
    CHECK(kira_ws_window_set_sticky(&mgr, 401U, true) == KIRA_WS_OK,
          "set 401 sticky");
    CHECK(kira_ws_window_is_sticky(&mgr, 401U), "401 reports sticky");
    for (size_t ws = 0; ws < kira_ws_count(&mgr); ws++) {
        CHECK(kira_ws_window_is_visible_on(&mgr, 401U, ws),
              "sticky 401 visible on every workspace");
    }

    /* Check visible window listing on Main (101, 102, 401) */
    uint32_t ids[16];
    size_t cnt = 0U;
    CHECK(kira_ws_get_visible_windows(&mgr, 0U, ids, 16U, &cnt) == KIRA_WS_OK,
          "list visible on Main");
    CHECK(cnt == 3U, "Main has 3 visible windows (101, 102, sticky 401)");
    CHECK(id_in_list(ids, cnt, 101U) && id_in_list(ids, cnt, 102U) &&
              id_in_list(ids, cnt, 401U),
          "Main visible set contains 101, 102, 401");

    /* On Media (3), sticky 401 must appear ONCE (no duplication!) */
    CHECK(kira_ws_get_visible_windows(&mgr, 3U, ids, 16U, &cnt) == KIRA_WS_OK,
          "list visible on Media");
    CHECK(cnt == 1U && ids[0] == 401U,
          "Media lists sticky home window 401 exactly once");

    /* Sticky list query */
    CHECK(kira_ws_get_sticky_windows(&mgr, ids, 16U, &cnt) == KIRA_WS_OK,
          "list sticky windows");
    CHECK(cnt == 1U && ids[0] == 401U, "sticky list contains only 401");

    /* Focus sticky window on Main, then un-sticky it -> Main focus falls back */
    CHECK(kira_ws_window_focus(&mgr, 401U) == KIRA_WS_OK,
          "focus sticky 401 on Main");
    CHECK(kira_ws_get_focused_window(&mgr, 0U) == 401U,
          "Main focused window is 401");
    CHECK(kira_ws_window_set_sticky(&mgr, 401U, false) == KIRA_WS_OK,
          "unset sticky on 401");
    CHECK(!kira_ws_window_is_visible(&mgr, 401U),
          "401 no longer visible on Main after un-stickying");
    CHECK(kira_ws_get_focused_window(&mgr, 0U) == 102U,
          "Main focus fell back to MRU window 102");
}

/* ------------------------------------------------------------------------- */
/* 4. Moving windows across workspaces, focus memory & workspace destroy     */
/* ------------------------------------------------------------------------- */

static void test_move_and_destroy_migration(void) {
    kira_ws_mgr_t mgr;
    CHECK(kira_ws_init(&mgr) == KIRA_WS_OK, "init for move & migration");

    CHECK(kira_ws_window_add_active(&mgr, 10U) == KIRA_WS_OK, "add 10 to Main");
    CHECK(kira_ws_window_add_active(&mgr, 20U) == KIRA_WS_OK, "add 20 to Main");
    CHECK(kira_ws_window_add(&mgr, 30U, 2U) == KIRA_WS_OK, "add 30 to Dev");

    /* Move 20 from Main -> Dev by name */
    CHECK(kira_ws_window_move_by_name(&mgr, 20U, "Dev") == KIRA_WS_OK,
          "move 20 to Dev by name");
    size_t ws_idx = 99U;
    CHECK(kira_ws_window_get_workspace(&mgr, 20U, &ws_idx) == KIRA_WS_OK &&
              ws_idx == 2U,
          "20 is now on Dev (2)");
    CHECK(kira_ws_get_focused_window(&mgr, 0U) == 10U,
          "Main focus fell back to 10 after 20 moved away");

    /* Move 10 to Gaming (1) and follow */
    CHECK(kira_ws_window_move_and_follow(&mgr, 10U, 1U) == KIRA_WS_OK,
          "move 10 to Gaming and follow");
    CHECK(kira_ws_get_active(&mgr) == 1U, "active workspace is now Gaming (1)");
    CHECK(kira_ws_get_focused_window(&mgr, 1U) == 10U,
          "10 is focused on Gaming");

    /* Cannot focus window on an inactive workspace */
    CHECK(kira_ws_window_focus(&mgr, 30U) == KIRA_WS_ERR_STATE,
          "reject focusing hidden window 30 on Gaming");

    /* Urgency hint clears when focused */
    CHECK(kira_ws_window_set_urgent(&mgr, 30U, true) == KIRA_WS_OK,
          "mark 30 urgent");
    CHECK(kira_ws_has_urgent(&mgr, 2U), "Dev workspace reports urgent");
    CHECK(kira_ws_switch(&mgr, 2U) == KIRA_WS_OK, "switch to Dev");
    CHECK(kira_ws_window_focus(&mgr, 30U) == KIRA_WS_OK, "focus 30 on Dev");
    CHECK(!kira_ws_has_urgent(&mgr, 2U), "urgency cleared on focus");

    /* Destroy Dev (2) and migrate its windows (20, 30) to Main (0) */
    CHECK(kira_ws_destroy(&mgr, 2U, 0U) == KIRA_WS_OK,
          "destroy Dev migrating to Main");
    CHECK(kira_ws_count(&mgr) == 3U, "workspace count reduced to 3");
    CHECK(kira_ws_get_active(&mgr) == 0U, "active switched to fallback Main");
    CHECK(kira_ws_window_get_workspace(&mgr, 20U, &ws_idx) == KIRA_WS_OK &&
              ws_idx == 0U,
          "window 20 migrated to Main");
    CHECK(kira_ws_window_get_workspace(&mgr, 30U, &ws_idx) == KIRA_WS_OK &&
              ws_idx == 0U,
          "window 30 migrated to Main");

    /* Remove window and verify stats + summary formatting */
    CHECK(kira_ws_window_remove(&mgr, 20U) == KIRA_WS_OK, "remove window 20");
    CHECK(!kira_ws_window_exists(&mgr, 20U), "window 20 no longer exists");
    CHECK(kira_ws_window_remove(&mgr, 20U) == KIRA_WS_ERR_NOT_FOUND,
          "double remove returns NOT_FOUND");

    kira_ws_stats_t stats;
    CHECK(kira_ws_get_stats(&mgr, &stats) == KIRA_WS_OK, "get stats");
    CHECK(stats.workspace_count == 3U, "stats: 3 workspaces");
    CHECK(stats.total_windows == 2U, "stats: 2 total windows (10, 30)");
    CHECK(stats.active_visible_windows == 1U, "stats: 1 visible on Main (30)");
    CHECK(stats.switch_count >= 2U, "stats: switch_count tracked");

    char summary[256];
    int len = kira_ws_format_summary(&mgr, summary, sizeof(summary));
    CHECK(len > 0, "summary formatted");
    CHECK(strstr(summary, "[1:Main* (1)]") != NULL,
          "summary marks active Main with count 1");
    CHECK(strstr(summary, "[2:Gaming (1)]") != NULL,
          "summary includes Gaming with count 1");
    CHECK(strstr(summary, "[3:Media (0)]") != NULL,
          "summary includes Media with count 0");
}

/* ------------------------------------------------------------------------- */
/* 5. Stress test: max 256 windows across 8 workspaces                       */
/* ------------------------------------------------------------------------- */

static void test_capacity_stress(void) {
    kira_ws_mgr_t mgr;
    CHECK(kira_ws_init(&mgr) == KIRA_WS_OK, "init for stress test");
    CHECK(kira_ws_create(&mgr, "W5", NULL) == KIRA_WS_OK, "add W5");
    CHECK(kira_ws_create(&mgr, "W6", NULL) == KIRA_WS_OK, "add W6");
    CHECK(kira_ws_create(&mgr, "W7", NULL) == KIRA_WS_OK, "add W7");
    CHECK(kira_ws_create(&mgr, "W8", NULL) == KIRA_WS_OK, "add W8");

    for (uint32_t i = 0; i < KIRA_WS_MAX_WINDOWS; i++) {
        int rc = kira_ws_window_add(&mgr, 1000U + i, i % KIRA_WS_MAX_WORKSPACES);
        if (rc != KIRA_WS_OK) {
            CHECK(false, "failed adding window within 256 limit");
            return;
        }
    }
    CHECK(true, "added 256 windows across 8 workspaces");
    CHECK(kira_ws_window_add(&mgr, 9999U, 0U) == KIRA_WS_ERR_FULL,
          "257th window rejected as FULL");

    /* Each of the 8 workspaces should have 32 assigned windows */
    for (size_t ws = 0; ws < KIRA_WS_MAX_WORKSPACES; ws++) {
        kira_ws_info_t info;
        CHECK(kira_ws_get_info(&mgr, ws, &info) == KIRA_WS_OK &&
                  info.assigned_count == 32U,
              "each workspace has 32 windows");
    }
}

int main(void) {
    test_workspace_lifecycle();
    test_workspace_switching();
    test_windows_and_sticky();
    test_move_and_destroy_migration();
    test_capacity_stress();

    printf("test_ws: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
