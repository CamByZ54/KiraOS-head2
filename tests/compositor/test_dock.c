#include "kira_dock.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

/* ------------------------------------------------------------------------- */
/* 1. Initialization & pinned/running slot management                        */
/* ------------------------------------------------------------------------- */

static void test_init_and_slots(void) {
    kira_dock_config_t cfg;
    kira_dock_config_default(&cfg, 1920, 1080);

    kira_dock_t dock;
    CHECK(kira_dock_init(&dock, &cfg) == KIRA_DOCK_OK, "init default config");
    CHECK(dock.slot_count == 0U, "initial slot count is 0");
    CHECK(dock.pinned_count == 0U, "initial pinned count is 0");
    CHECK(dock.hovered_slot == -1, "initial hovered slot is -1");

    /* Invalid args */
    CHECK(kira_dock_init(NULL, &cfg) == KIRA_DOCK_ERR_ARGS, "init NULL dock");
    CHECK(kira_dock_init(&dock, NULL) == KIRA_DOCK_ERR_ARGS, "init NULL cfg");
    kira_dock_config_t bad_cfg = cfg;
    bad_cfg.max_scale_q16 = KIRA_DOCK_Q16_ONE - 1;
    CHECK(kira_dock_init(&dock, &bad_cfg) == KIRA_DOCK_ERR_ARGS,
          "reject max_scale_q16 < 1.0x");

    /* Pin 3 apps */
    CHECK(kira_dock_pin(&dock, "org.kira.files", "Files", "folder") ==
              KIRA_DOCK_OK,
          "pin Files");
    CHECK(kira_dock_pin(&dock, "org.kira.browser", "Browser", "web") ==
              KIRA_DOCK_OK,
          "pin Browser");
    CHECK(kira_dock_pin(&dock, "org.kira.term", "Terminal", "terminal") ==
              KIRA_DOCK_OK,
          "pin Terminal");
    CHECK(dock.slot_count == 3U && dock.pinned_count == 3U,
          "3 pinned slots");

    /* Launch one pinned app and two unpinned transient apps */
    CHECK(kira_dock_app_launch(&dock, "org.kira.term", NULL, NULL) ==
              KIRA_DOCK_OK,
          "launch pinned Terminal");
    CHECK(kira_dock_app_launch(&dock, "org.kira.music", "Music", "audio") ==
              KIRA_DOCK_OK,
          "launch unpinned Music");
    CHECK(kira_dock_app_launch(&dock, "org.kira.chat", "Chat", "chat") ==
              KIRA_DOCK_OK,
          "launch unpinned Chat");

    CHECK(dock.slot_count == 5U, "3 pinned + 2 transient running = 5");
    CHECK(dock.pinned_count == 3U, "pinned_count stays 3");
    CHECK(kira_dock_running_count(&dock) == 3U, "3 running apps");
    CHECK(strcmp(dock.slots[3].app_id, "org.kira.music") == 0,
          "Music in transient slot 3");
    CHECK(strcmp(dock.slots[4].app_id, "org.kira.chat") == 0,
          "Chat in transient slot 4");

    /* Promote transient running app (Chat) to pinned; preserves running & MRU */
    uint64_t chat_seq_before = dock.slots[4].mru_seq;
    CHECK(kira_dock_pin(&dock, "org.kira.chat", NULL, NULL) == KIRA_DOCK_OK,
          "promote running Chat to pinned");
    CHECK(dock.pinned_count == 4U, "pinned_count becomes 4");
    CHECK(strcmp(dock.slots[3].app_id, "org.kira.chat") == 0,
          "Chat moved to pinned slot 3");
    CHECK(dock.slots[3].pinned && dock.slots[3].running &&
              dock.slots[3].mru_seq == chat_seq_before,
          "Chat preserved running state & MRU seq on pin");

    /* Reorder pinned apps: move Chat (3) -> index 0 */
    CHECK(kira_dock_move_pinned(&dock, "org.kira.chat", 0U) == KIRA_DOCK_OK,
          "move pinned Chat to index 0");
    CHECK(strcmp(dock.slots[0].app_id, "org.kira.chat") == 0,
          "Chat is now at index 0");
    CHECK(strcmp(dock.slots[1].app_id, "org.kira.files") == 0,
          "Files shifted to index 1");

    /* Unpin non-running app (Files) removes it completely */
    CHECK(kira_dock_unpin(&dock, "org.kira.files") == KIRA_DOCK_OK,
          "unpin non-running Files");
    CHECK(kira_dock_find_slot(&dock, "org.kira.files") == -1,
          "unpinned non-running Files removed");
    CHECK(dock.slot_count == 4U && dock.pinned_count == 3U,
          "slot_count=4, pinned_count=3");

    /* Unpin running app (Chat) moves it to unpinned running section */
    CHECK(kira_dock_unpin(&dock, "org.kira.chat") == KIRA_DOCK_OK,
          "unpin running Chat");
    CHECK(dock.pinned_count == 2U && dock.slot_count == 4U,
          "unpinned running Chat stays in dock");
    CHECK(strcmp(dock.slots[3].app_id, "org.kira.chat") == 0 &&
              !dock.slots[3].pinned && dock.slots[3].running,
          "Chat moved to end of transient section");

    /* Multi-window close vs terminate */
    CHECK(kira_dock_app_launch(&dock, "org.kira.chat", NULL, NULL) ==
              KIRA_DOCK_OK,
          "open 2nd window for Chat");
    int32_t chat_idx = kira_dock_find_slot(&dock, "org.kira.chat");
    CHECK(chat_idx >= 0 && dock.slots[chat_idx].window_count == 2U,
          "Chat window_count == 2");
    CHECK(kira_dock_app_close_window(&dock, "org.kira.chat") == KIRA_DOCK_OK,
          "close 1 window of Chat");
    CHECK(dock.slots[chat_idx].running &&
              dock.slots[chat_idx].window_count == 1U,
          "Chat still running with 1 window");
    CHECK(kira_dock_app_close_window(&dock, "org.kira.chat") == KIRA_DOCK_OK,
          "close last window of unpinned Chat");
    CHECK(kira_dock_find_slot(&dock, "org.kira.chat") == -1,
          "unpinned Chat removed when last window closes");

    /* Focus automatically transferred to next MRU running app (Music) */
    int32_t music_idx = kira_dock_find_slot(&dock, "org.kira.music");
    CHECK(music_idx >= 0 && dock.slots[music_idx].focused,
          "focus fell back to next MRU running app (Music)");
}

/* ------------------------------------------------------------------------- */
/* 2. Unread badge counters                                                  */
/* ------------------------------------------------------------------------- */

static void test_unread_badges(void) {
    kira_dock_config_t cfg;
    kira_dock_config_default(&cfg, 1920, 1080);

    kira_dock_t dock;
    kira_dock_init(&dock, &cfg);
    kira_dock_pin(&dock, "org.kira.mail", "Mail", "mail");
    kira_dock_pin(&dock, "org.kira.chat", "Chat", "chat");

    CHECK(kira_dock_set_unread(&dock, "org.kira.mail", 5U) == KIRA_DOCK_OK,
          "set Mail unread to 5");
    CHECK(kira_dock_add_unread(&dock, "org.kira.mail", 7) == KIRA_DOCK_OK,
          "add +7 unread to Mail");
    CHECK(kira_dock_add_unread(&dock, "org.kira.mail", -3) == KIRA_DOCK_OK,
          "subtract 3 unread from Mail");
    CHECK(dock.slots[0].unread_count == 9U, "Mail unread == 9");

    /* Underflow clamps to 0 */
    CHECK(kira_dock_add_unread(&dock, "org.kira.mail", -100) == KIRA_DOCK_OK,
          "underflow clamp to 0");
    CHECK(dock.slots[0].unread_count == 0U, "Mail unread clamped at 0");

    /* Overflow clamps to UINT32_MAX */
    CHECK(kira_dock_set_unread(&dock, "org.kira.chat", UINT32_MAX - 2U) ==
              KIRA_DOCK_OK,
          "set Chat near UINT32_MAX");
    CHECK(kira_dock_add_unread(&dock, "org.kira.chat", 50) == KIRA_DOCK_OK,
          "overflow clamp to UINT32_MAX");
    CHECK(dock.slots[1].unread_count == UINT32_MAX,
          "Chat unread clamped at UINT32_MAX");

    CHECK(kira_dock_set_unread(&dock, "org.kira.mail", 12U) == KIRA_DOCK_OK,
          "set Mail unread to 12");
    CHECK(kira_dock_set_unread(&dock, "org.kira.chat", 150U) == KIRA_DOCK_OK,
          "set Chat unread to 150");
    CHECK(kira_dock_total_unread(&dock) == 162U, "total unread == 162");

    CHECK(kira_dock_clear_unread(&dock, "org.kira.mail") == KIRA_DOCK_OK,
          "clear Mail unread");
    CHECK(kira_dock_total_unread(&dock) == 150U, "total unread == 150");

    /* Badge string formatting */
    char buf[8];
    CHECK(kira_dock_format_badge(0U, buf, sizeof(buf)) == KIRA_DOCK_OK &&
              strcmp(buf, "") == 0,
          "format 0 -> empty string");
    CHECK(kira_dock_format_badge(42U, buf, sizeof(buf)) == KIRA_DOCK_OK &&
              strcmp(buf, "42") == 0,
          "format 42 -> \"42\"");
    CHECK(kira_dock_format_badge(99U, buf, sizeof(buf)) == KIRA_DOCK_OK &&
              strcmp(buf, "99") == 0,
          "format 99 -> \"99\"");
    CHECK(kira_dock_format_badge(100U, buf, sizeof(buf)) == KIRA_DOCK_OK &&
              strcmp(buf, "99+") == 0,
          "format 100 -> \"99+\"");
    CHECK(kira_dock_format_badge(100U, buf, 3U) == KIRA_DOCK_ERR_ARGS,
          "reject too-small buffer for \"99+\"");
}

/* ------------------------------------------------------------------------- */
/* 3. Smooth integer/fixed-point hover magnification curve                   */
/* ------------------------------------------------------------------------- */

static void test_magnification_curve(void) {
    const int32_t max_scale = KIRA_DOCK_Q16_ONE * 2; /* 2.0x = 131072 */
    const int32_t radius = 120;

    /* Peak at d = 0 */
    CHECK(kira_dock_magnify_curve_q16(0, radius, max_scale) == max_scale,
          "curve at d=0 equals exact max_scale_q16");

    /* Midpoint at d = R/2 equals 1.5x (exact symmetry of cubic Hermite) */
    int32_t mid = kira_dock_magnify_curve_q16(radius / 2, radius, max_scale);
    CHECK(mid == KIRA_DOCK_Q16_ONE + KIRA_DOCK_Q16_HALF,
          "curve at d=R/2 equals exact 1.5x");

    /* Boundary & outside radius equals 1.0x */
    CHECK(kira_dock_magnify_curve_q16(radius, radius, max_scale) ==
              KIRA_DOCK_Q16_ONE,
          "curve at d=R equals 1.0x");
    CHECK(kira_dock_magnify_curve_q16(radius + 50, radius, max_scale) ==
              KIRA_DOCK_Q16_ONE,
          "curve at d>R equals 1.0x");

    /* Symmetry and monotonic non-increasing decay from d=0 to d=R */
    int32_t prev = max_scale;
    bool monotonic = true;
    bool symmetric = true;
    for (int32_t d = 1; d <= radius; ++d) {
        int32_t s_pos = kira_dock_magnify_curve_q16(d, radius, max_scale);
        int32_t s_neg = kira_dock_magnify_curve_q16(-d, radius, max_scale);
        if (s_pos != s_neg) {
            symmetric = false;
        }
        if (s_pos > prev) {
            monotonic = false;
        }
        prev = s_pos;
    }
    CHECK(symmetric, "magnification curve is perfectly symmetric");
    CHECK(monotonic, "magnification curve is monotonically non-increasing");

    /* Verify C1 smooth bell slope: tiny drop near peak and near radius */
    int32_t near_peak_drop =
        max_scale - kira_dock_magnify_curve_q16(2, radius, max_scale);
    int32_t mid_drop =
        kira_dock_magnify_curve_q16(radius / 2 - 1, radius, max_scale) -
        kira_dock_magnify_curve_q16(radius / 2 + 1, radius, max_scale);
    CHECK(near_peak_drop < mid_drop,
          "smooth zero-derivative bell (flatter at peak than midpoint)");
}

/* ------------------------------------------------------------------------- */
/* 4. Dock layout, pointer hover magnification, and hit-testing              */
/* ------------------------------------------------------------------------- */

static void test_layout_and_hittest(void) {
    kira_dock_config_t cfg;
    kira_dock_config_default(&cfg, 1920, 1080);
    cfg.base_icon_size = 48;
    cfg.max_scale_q16 = KIRA_DOCK_Q16_ONE + (KIRA_DOCK_Q16_ONE / 2); /* 1.5x = 72px */
    cfg.influence_radius = 120;

    kira_dock_t dock;
    kira_dock_init(&dock, &cfg);

    const char *apps[5] = {
        "org.kira.a", "org.kira.b", "org.kira.c", "org.kira.d", "org.kira.e"
    };
    for (int i = 0; i < 5; ++i) {
        kira_dock_pin(&dock, apps[i], apps[i], apps[i]);
    }

    /* At rest, all 5 slots should have exact base_icon_size (48x48) */
    bool all_base = true;
    for (size_t i = 0U; i < 5U; ++i) {
        if (dock.slots[i].rect.width != 48 || dock.slots[i].rect.height != 48 ||
            dock.slots[i].scale_q16 != KIRA_DOCK_Q16_ONE) {
            all_base = false;
        }
    }
    CHECK(all_base, "all slots at rest are 48x48 at 1.0x scale");

    /* Dock bar should be horizontally centered on 1920px screen */
    int32_t bar_center_x = dock.bar_rect.x + (dock.bar_rect.width / 2);
    CHECK(bar_center_x >= 959 && bar_center_x <= 961,
          "bottom dock is centered horizontally");

    /* Move pointer directly onto middle slot (index 2) */
    int32_t target_x = dock.slots[2].center_x;
    int32_t target_y = dock.slots[2].center_y;
    int32_t hovered = kira_dock_pointer_move(&dock, target_x, target_y);
    CHECK(hovered == 2, "hovering slot 2 center returns slot 2");
    CHECK(dock.slots[2].scale_q16 == cfg.max_scale_q16,
          "hovered slot 2 reaches exact peak scale 1.5x");
    CHECK(dock.slots[2].rect.width == 72 && dock.slots[2].rect.height == 72,
          "hovered slot 2 expands to 72x72");

    /* Neighbors (1 and 3) should magnify symmetrically, less than center */
    CHECK(dock.slots[1].scale_q16 == dock.slots[3].scale_q16,
          "adjacent neighbors 1 and 3 magnify symmetrically");
    CHECK(dock.slots[1].scale_q16 > KIRA_DOCK_Q16_ONE &&
              dock.slots[1].scale_q16 < dock.slots[2].scale_q16,
          "adjacent neighbors strictly between 1.0x and 1.5x");
    CHECK(dock.slots[0].scale_q16 < dock.slots[1].scale_q16,
          "outer neighbors smaller than inner neighbors");

    /* Clicking slot 2 launches it (since it was pinned, not running) */
    int32_t clicked_idx = -1;
    kira_dock_click_action_t act =
        kira_dock_pointer_click(&dock, target_x, target_y, &clicked_idx);
    CHECK(act == KIRA_DOCK_CLICK_LAUNCHED && clicked_idx == 2,
          "first click on non-running slot 2 launches it");
    CHECK(dock.slots[2].running && dock.slots[2].focused,
          "slot 2 is now running and focused");

    /* Clicking slot 2 again focuses it without adding a new window */
    act = kira_dock_pointer_click(&dock, target_x, target_y, &clicked_idx);
    CHECK(act == KIRA_DOCK_CLICK_FOCUSED && clicked_idx == 2,
          "second click on running slot 2 focuses it");
    CHECK(dock.slots[2].window_count == 1U,
          "focus click preserves window_count == 1");

    /* Clicking outside dock returns NONE and -1 */
    act = kira_dock_pointer_click(&dock, 10, 10, &clicked_idx);
    CHECK(act == KIRA_DOCK_CLICK_NONE && clicked_idx == -1,
          "click outside dock returns NONE and -1");

    /* Pointer leave resets all scales to 1.0x */
    kira_dock_pointer_leave(&dock);
    CHECK(dock.hovered_slot == -1 &&
              dock.slots[2].scale_q16 == KIRA_DOCK_Q16_ONE &&
              dock.slots[2].rect.width == 48,
          "pointer leave resets hover and magnification");

    /* Test vertical (left-edge) dock layout and hit-testing */
    cfg.edge = KIRA_DOCK_EDGE_LEFT;
    kira_dock_init(&dock, &cfg);
    kira_dock_pin(&dock, "org.kira.top", "Top", "top");
    kira_dock_pin(&dock, "org.kira.mid", "Mid", "mid");
    kira_dock_pin(&dock, "org.kira.bot", "Bot", "bot");

    int32_t left_hit = kira_dock_pointer_move(&dock,
                                              dock.slots[1].center_x,
                                              dock.slots[1].center_y);
    CHECK(left_hit == 1, "left-edge dock hit-tests slot 1");
    CHECK(dock.slots[1].rect.width == 72 && dock.slots[1].rect.height == 72,
          "left-edge dock magnifies slot 1 to 72x72");
}

/* ------------------------------------------------------------------------- */
/* 5. MRU (Alt+Tab) app switcher ordering                                    */
/* ------------------------------------------------------------------------- */

static void test_mru_alt_tab_switcher(void) {
    kira_dock_config_t cfg;
    kira_dock_config_default(&cfg, 1920, 1080);

    kira_dock_t dock;
    kira_dock_init(&dock, &cfg);

    /* Switcher on empty dock fails cleanly */
    CHECK(kira_dock_switcher_begin(&dock, false) == KIRA_DOCK_ERR_EMPTY,
          "switcher begin with 0 running apps returns EMPTY");

    /* Launch 4 apps in order: A -> B -> C -> D */
    kira_dock_app_launch(&dock, "app.a", "A", "a");
    kira_dock_app_launch(&dock, "app.b", "B", "b");
    kira_dock_app_launch(&dock, "app.c", "C", "c");
    kira_dock_app_launch(&dock, "app.d", "D", "d");

    /* MRU order must be: D, C, B, A */
    int32_t mru[8];
    size_t n = kira_dock_get_mru(&dock, mru, 8U);
    CHECK(n == 4U, "4 running apps in MRU");
    CHECK(strcmp(dock.slots[mru[0]].app_id, "app.d") == 0 &&
              strcmp(dock.slots[mru[1]].app_id, "app.c") == 0 &&
              strcmp(dock.slots[mru[2]].app_id, "app.b") == 0 &&
              strcmp(dock.slots[mru[3]].app_id, "app.a") == 0,
          "initial MRU order is D, C, B, A");

    /* Alt+Tab (quick tap): begin -> commit switches to previous app (C) */
    CHECK(kira_dock_switcher_begin(&dock, false) == KIRA_DOCK_OK,
          "Alt+Tab begin");
    CHECK(strcmp(kira_dock_switcher_selected_id(&dock), "app.c") == 0,
          "Alt+Tab selects 2nd MRU app (C)");

    char committed[KIRA_DOCK_ID_MAX];
    CHECK(kira_dock_switcher_commit(&dock, committed, sizeof(committed)) ==
              KIRA_DOCK_OK,
          "Alt+Tab commit");
    CHECK(strcmp(committed, "app.c") == 0, "committed app is C");

    /* New MRU order must be: C, D, B, A */
    n = kira_dock_get_mru(&dock, mru, 8U);
    CHECK(n == 4U &&
              strcmp(dock.slots[mru[0]].app_id, "app.c") == 0 &&
              strcmp(dock.slots[mru[1]].app_id, "app.d") == 0 &&
              strcmp(dock.slots[mru[2]].app_id, "app.b") == 0 &&
              strcmp(dock.slots[mru[3]].app_id, "app.a") == 0,
          "post-commit MRU order is C, D, B, A");

    /* Alt+Tab with multiple steps + wrap-around: C(0), D(1), B(2), A(3) */
    CHECK(kira_dock_switcher_begin(&dock, false) == KIRA_DOCK_OK,
          "Alt+Tab begin #2");
    CHECK(strcmp(kira_dock_switcher_selected_id(&dock), "app.d") == 0,
          "starts at index 1 (D)");
    CHECK(kira_dock_switcher_step(&dock, 2) == KIRA_DOCK_OK,
          "step +2 to index 3 (A)");
    CHECK(strcmp(kira_dock_switcher_selected_id(&dock), "app.a") == 0,
          "selected is A");
    CHECK(kira_dock_switcher_step(&dock, 1) == KIRA_DOCK_OK,
          "step +1 wraps to index 0 (C)");
    CHECK(strcmp(kira_dock_switcher_selected_id(&dock), "app.c") == 0,
          "wrapped forward to C");
    CHECK(kira_dock_switcher_step(&dock, -2) == KIRA_DOCK_OK,
          "step -2 wraps backward to index 2 (B)");
    CHECK(strcmp(kira_dock_switcher_selected_id(&dock), "app.b") == 0,
          "wrapped backward to B");

    /* Cancel leaves MRU order completely unchanged */
    kira_dock_switcher_cancel(&dock);
    CHECK(!dock.switcher.active && kira_dock_switcher_selected_id(&dock) == NULL,
          "cancel deactivates switcher");
    n = kira_dock_get_mru(&dock, mru, 8U);
    CHECK(n == 4U && strcmp(dock.slots[mru[0]].app_id, "app.c") == 0,
          "cancel preserved MRU head (C)");

    /* Reverse Alt+Shift+Tab starts at least-recently-used app (A) */
    CHECK(kira_dock_switcher_begin(&dock, true) == KIRA_DOCK_OK,
          "Alt+Shift+Tab reverse begin");
    CHECK(strcmp(kira_dock_switcher_selected_id(&dock), "app.a") == 0,
          "reverse begin selects oldest MRU app (A)");

    /* Terminating an app while switcher is open prunes it safely */
    CHECK(kira_dock_app_terminate(&dock, "app.a") == KIRA_DOCK_OK,
          "terminate A while switcher active");
    CHECK(dock.switcher.active && dock.switcher.count == 3U,
          "switcher pruned A cleanly (count=3)");
    CHECK(kira_dock_switcher_commit(&dock, committed, sizeof(committed)) ==
              KIRA_DOCK_OK,
          "commit after prune succeeds");
    CHECK(strcmp(committed, "app.b") == 0,
          "selection clamped to B and committed");

    /* Final MRU order must be: B, C, D */
    n = kira_dock_get_mru(&dock, mru, 8U);
    CHECK(n == 3U &&
              strcmp(dock.slots[mru[0]].app_id, "app.b") == 0 &&
              strcmp(dock.slots[mru[1]].app_id, "app.c") == 0 &&
              strcmp(dock.slots[mru[2]].app_id, "app.d") == 0,
          "final MRU order is B, C, D");
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

int main(void) {
    test_init_and_slots();
    test_unread_badges();
    test_magnification_curve();
    test_layout_and_hittest();
    test_mru_alt_tab_switcher();

    printf("test_dock: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
