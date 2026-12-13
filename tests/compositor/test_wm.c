/*
 * test_wm.c — Comprehensive unit tests for KiraOS v0.5.0 Window Manager
 */

#include "kira_wm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return 0; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    int64_t _a = (int64_t)(a); \
    int64_t _b = (int64_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: expected %lld == %lld (%s == %s)\n", \
                __FILE__, __LINE__, (long long)_a, (long long)_b, #a, #b); \
        return 0; \
    } \
} while (0)

#define ASSERT_STREQ(a, b) do { \
    if (strcmp((a), (b)) != 0) { \
        fprintf(stderr, "FAIL %s:%d: expected \"%s\" == \"%s\"\n", __FILE__, __LINE__, (a), (b)); \
        return 0; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    g_tests_run++; \
    if (fn()) { \
        g_tests_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

typedef struct {
    uint32_t ids[KIRA_WM_MAX_WINDOWS];
    uint32_t z_orders[KIRA_WM_MAX_WINDOWS];
    size_t   count;
} iter_capture_t;

static void capture_cb(const kira_window_t *win, void *userdata) {
    iter_capture_t *cap = (iter_capture_t *)userdata;
    if (cap->count < KIRA_WM_MAX_WINDOWS) {
        cap->ids[cap->count]      = win->id;
        cap->z_orders[cap->count] = win->z_order;
        cap->count++;
    }
}

static int test_init_and_create_windows(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1280, 720);

    ASSERT_EQ_INT(kira_wm_window_count(&wm), 0);
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);

    uint32_t id1 = kira_wm_create_window(&wm, "Terminal", 100, 80, 500, 350);
    uint32_t id2 = kira_wm_create_window(&wm, "Files", 200, 120, 600, 400);
    ASSERT_TRUE(id1 != KIRA_WM_INVALID_ID);
    ASSERT_TRUE(id2 != KIRA_WM_INVALID_ID);
    ASSERT_TRUE(id1 != id2);
    ASSERT_EQ_INT(kira_wm_window_count(&wm), 2);

    const kira_window_t *w1 = kira_wm_get_window_const(&wm, id1);
    const kira_window_t *w2 = kira_wm_get_window_const(&wm, id2);
    ASSERT_TRUE(w1 != NULL && w2 != NULL);

    ASSERT_STREQ(w1->title, "Terminal");
    ASSERT_EQ_INT(w1->x, 100);
    ASSERT_EQ_INT(w1->y, 80);
    ASSERT_EQ_INT(w1->w, 500);
    ASSERT_EQ_INT(w1->h, 350);
    ASSERT_EQ_INT(w1->z_order, 0);
    ASSERT_TRUE(!w1->focused);
    ASSERT_TRUE(!w1->minimized);
    ASSERT_TRUE(!w1->maximized);
    ASSERT_TRUE(!w1->dragging);

    ASSERT_STREQ(w2->title, "Files");
    ASSERT_EQ_INT(w2->z_order, 1);
    ASSERT_TRUE(w2->focused);
    ASSERT_TRUE(kira_wm_get_focused(&wm) == w2);

    /* Creation geometry clamping (out-of-bounds and too-small) */
    uint32_t id3 = kira_wm_create_window(&wm, NULL, -50, -30, 10, 10);
    const kira_window_t *w3 = kira_wm_get_window_const(&wm, id3);
    ASSERT_TRUE(w3 != NULL);
    ASSERT_STREQ(w3->title, "");
    ASSERT_EQ_INT(w3->x, 0);
    ASSERT_EQ_INT(w3->y, 0);
    ASSERT_EQ_INT(w3->w, KIRA_WM_MIN_WIDTH);
    ASSERT_EQ_INT(w3->h, KIRA_WM_MIN_HEIGHT);

    uint32_t id4 = kira_wm_create_window(&wm, "Oversized", 1200, 700, 5000, 5000);
    const kira_window_t *w4 = kira_wm_get_window_const(&wm, id4);
    ASSERT_EQ_INT(w4->w, 1280);
    ASSERT_EQ_INT(w4->h, 720);
    ASSERT_EQ_INT(w4->x, 0);
    ASSERT_EQ_INT(w4->y, 0);

    return 1;
}

static int test_z_order_focus_and_raise(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1920, 1080);

    uint32_t a = kira_wm_create_window(&wm, "A", 10, 10, 300, 200);
    uint32_t b = kira_wm_create_window(&wm, "B", 50, 50, 300, 200);
    uint32_t c = kira_wm_create_window(&wm, "C", 90, 90, 300, 200);

    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, a)->z_order, 0);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, b)->z_order, 1);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, c)->z_order, 2);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, c);

    /* Focus A -> z_order becomes B:0, C:1, A:2 */
    ASSERT_TRUE(kira_wm_focus(&wm, a));
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, b)->z_order, 0);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, c)->z_order, 1);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, a)->z_order, 2);
    ASSERT_TRUE(kira_wm_get_window_const(&wm, a)->focused);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, b)->focused);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, c)->focused);

    /* Raise B without changing focus -> C:0, A:1, B:2, focus stays A */
    ASSERT_TRUE(kira_wm_raise(&wm, b));
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, c)->z_order, 0);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, a)->z_order, 1);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, b)->z_order, 2);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, a);

    /* Invalid ID returns false */
    ASSERT_TRUE(!kira_wm_focus(&wm, 9999U));
    ASSERT_TRUE(!kira_wm_raise(&wm, KIRA_WM_INVALID_ID));

    return 1;
}

static int test_titlebar_hit_test_and_occlusion(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1280, 720);
    kira_wm_set_titlebar_height(&wm, 32);

    /* Window A at (100, 100) 400x300, titlebar y in [100, 132) */
    uint32_t a = kira_wm_create_window(&wm, "Back", 100, 100, 400, 300);
    /* Window B overlaps right half of A's titlebar, positioned at (250, 80) 300x300 */
    uint32_t b = kira_wm_create_window(&wm, "Front", 250, 80, 300, 300);

    /* Exposed portion of A's titlebar */
    ASSERT_EQ_INT(kira_wm_hit_test(&wm, 150, 110), a);
    ASSERT_EQ_INT(kira_wm_hit_test_titlebar(&wm, 150, 110), a);

    /* Exposed portion of A's client body (below titlebar) */
    ASSERT_EQ_INT(kira_wm_hit_test(&wm, 150, 150), a);
    ASSERT_EQ_INT(kira_wm_hit_test_titlebar(&wm, 150, 150), KIRA_WM_INVALID_ID);

    /* Point (300, 120) is inside A's titlebar, but OCCLUDED by B's client body (B titlebar is [80,112)) */
    ASSERT_EQ_INT(kira_wm_hit_test(&wm, 300, 120), b);
    ASSERT_EQ_INT(kira_wm_hit_test_titlebar(&wm, 300, 120), KIRA_WM_INVALID_ID);

    /* Point (300, 95) is inside B's titlebar */
    ASSERT_EQ_INT(kira_wm_hit_test_titlebar(&wm, 300, 95), b);

    /* Outside all windows */
    ASSERT_EQ_INT(kira_wm_hit_test(&wm, 10, 10), KIRA_WM_INVALID_ID);
    ASSERT_EQ_INT(kira_wm_hit_test_titlebar(&wm, 10, 10), KIRA_WM_INVALID_ID);

    /* Minimize B -> A's titlebar at (300, 120) is now exposed! */
    ASSERT_TRUE(kira_wm_toggle_minimize(&wm, b));
    ASSERT_EQ_INT(kira_wm_hit_test_titlebar(&wm, 300, 120), a);

    return 1;
}

static int test_drag_and_screen_bounds_clamping(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1000, 600);
    /* Reserve 32px topbar and 64px dock */
    kira_wm_set_work_area(&wm, 0, 32, 1000, 504);

    uint32_t a = kira_wm_create_window(&wm, "Draggable", 200, 100, 300, 200);
    uint32_t b = kira_wm_create_window(&wm, "Other", 600, 100, 300, 200);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, b);

    /* Clicking client body should NOT start drag */
    ASSERT_EQ_INT(kira_wm_drag_start(&wm, 250, 180), KIRA_WM_INVALID_ID);

    /* Start drag on A's titlebar at (250, 110) -> offset (50, 10), focuses & raises A */
    ASSERT_EQ_INT(kira_wm_drag_start(&wm, 250, 110), a);
    const kira_window_t *wa = kira_wm_get_window_const(&wm, a);
    ASSERT_TRUE(wa->dragging);
    ASSERT_TRUE(wa->focused);
    ASSERT_EQ_INT(wa->z_order, 1);

    /* Normal move to (400, 210) -> window moves to (350, 200) */
    ASSERT_TRUE(kira_wm_drag_move(&wm, 400, 210));
    ASSERT_EQ_INT(wa->x, 350);
    ASSERT_EQ_INT(wa->y, 200);

    /* Drag past top-left work area -> clamped to (0, 32) */
    ASSERT_TRUE(kira_wm_drag_move(&wm, -500, -500));
    ASSERT_EQ_INT(wa->x, 0);
    ASSERT_EQ_INT(wa->y, 32);

    /* Drag past bottom-right work area -> clamped to (1000 - 300, 32 + 504 - 200) = (700, 336) */
    ASSERT_TRUE(kira_wm_drag_move(&wm, 5000, 5000));
    ASSERT_EQ_INT(wa->x, 700);
    ASSERT_EQ_INT(wa->y, 336);

    /* End drag */
    kira_wm_drag_end(&wm);
    ASSERT_TRUE(!wa->dragging);
    ASSERT_TRUE(!kira_wm_drag_move(&wm, 100, 100));
    ASSERT_EQ_INT(wa->x, 700);
    ASSERT_EQ_INT(wa->y, 336);

    return 1;
}

static int test_minimize_maximize_and_close_toggles(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1280, 720);
    kira_wm_set_work_area(&wm, 0, 32, 1280, 624);

    uint32_t a = kira_wm_create_window(&wm, "Editor", 100, 100, 400, 300);
    uint32_t b = kira_wm_create_window(&wm, "Browser", 200, 150, 500, 350);

    const kira_window_t *wb = kira_wm_get_window_const(&wm, b);
    ASSERT_TRUE(wb->focused);

    /* Maximize B */
    ASSERT_TRUE(kira_wm_toggle_maximize(&wm, b));
    ASSERT_TRUE(wb->maximized);
    ASSERT_EQ_INT(wb->x, 0);
    ASSERT_EQ_INT(wb->y, 32);
    ASSERT_EQ_INT(wb->w, 1280);
    ASSERT_EQ_INT(wb->h, 624);

    /* Dragging a maximized window unmaximizes it cleanly */
    ASSERT_EQ_INT(kira_wm_drag_start(&wm, 640, 44), b);
    ASSERT_TRUE(!wb->maximized);
    ASSERT_TRUE(wb->dragging);
    ASSERT_EQ_INT(wb->w, 500);
    ASSERT_EQ_INT(wb->h, 350);
    kira_wm_drag_end(&wm);

    /* Maximize then restore via toggle */
    ASSERT_TRUE(kira_wm_move_window(&wm, b, 220, 140));
    ASSERT_TRUE(kira_wm_toggle_maximize(&wm, b));
    ASSERT_TRUE(wb->maximized);
    ASSERT_TRUE(kira_wm_toggle_maximize(&wm, b));
    ASSERT_TRUE(!wb->maximized);
    ASSERT_EQ_INT(wb->x, 220);
    ASSERT_EQ_INT(wb->y, 140);
    ASSERT_EQ_INT(wb->w, 500);
    ASSERT_EQ_INT(wb->h, 350);

    /* Minimize B -> focus transfers to A */
    ASSERT_TRUE(kira_wm_toggle_minimize(&wm, b));
    ASSERT_TRUE(wb->minimized);
    ASSERT_TRUE(!wb->focused);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, a);

    /* Unminimize B -> B is restored, raised, and focused */
    ASSERT_TRUE(kira_wm_toggle_minimize(&wm, b));
    ASSERT_TRUE(!wb->minimized);
    ASSERT_TRUE(wb->focused);
    ASSERT_EQ_INT(wb->z_order, 1);

    /* Close focused B -> focus transfers to A and z_order compacts to 0 */
    ASSERT_TRUE(kira_wm_close_window(&wm, b));
    ASSERT_EQ_INT(kira_wm_window_count(&wm), 1);
    ASSERT_TRUE(kira_wm_get_window_const(&wm, b) == NULL);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, a);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, a)->z_order, 0);

    /* Close last window A -> count 0, focused NULL */
    ASSERT_TRUE(kira_wm_close_window(&wm, a));
    ASSERT_EQ_INT(kira_wm_window_count(&wm), 0);
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);
    ASSERT_TRUE(!kira_wm_close_window(&wm, a));

    return 1;
}

static int test_bottom_to_top_compositor_iteration(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1280, 720);

    uint32_t w1 = kira_wm_create_window(&wm, "One", 10, 10, 200, 150);
    uint32_t w2 = kira_wm_create_window(&wm, "Two", 20, 20, 200, 150);
    uint32_t w3 = kira_wm_create_window(&wm, "Three", 30, 30, 200, 150);
    uint32_t w4 = kira_wm_create_window(&wm, "Four", 40, 40, 200, 150);

    /* Reorder: focus w2, then focus w1 -> bottom-to-top should be w3, w4, w2, w1 */
    ASSERT_TRUE(kira_wm_focus(&wm, w2));
    ASSERT_TRUE(kira_wm_focus(&wm, w1));

    iter_capture_t cap;
    memset(&cap, 0, sizeof(cap));
    size_t n = kira_wm_for_each_bottom_to_top(&wm, true, capture_cb, &cap);
    ASSERT_EQ_INT(n, 4);
    ASSERT_EQ_INT(cap.count, 4);
    ASSERT_EQ_INT(cap.ids[0], w3);
    ASSERT_EQ_INT(cap.ids[1], w4);
    ASSERT_EQ_INT(cap.ids[2], w2);
    ASSERT_EQ_INT(cap.ids[3], w1);
    ASSERT_EQ_INT(cap.z_orders[0], 0);
    ASSERT_EQ_INT(cap.z_orders[1], 1);
    ASSERT_EQ_INT(cap.z_orders[2], 2);
    ASSERT_EQ_INT(cap.z_orders[3], 3);

    /* Minimize w4 -> visible render order skips w4: w3, w2, w1 */
    ASSERT_TRUE(kira_wm_toggle_minimize(&wm, w4));
    uint32_t ids[KIRA_WM_MAX_WINDOWS];
    size_t vis_n = kira_wm_get_render_order(&wm, ids, KIRA_WM_MAX_WINDOWS, false);
    ASSERT_EQ_INT(vis_n, 3);
    ASSERT_EQ_INT(ids[0], w3);
    ASSERT_EQ_INT(ids[1], w2);
    ASSERT_EQ_INT(ids[2], w1);

    /* Including minimized still returns all 4 in strict z_order */
    size_t all_n = kira_wm_get_render_order(&wm, ids, KIRA_WM_MAX_WINDOWS, true);
    ASSERT_EQ_INT(all_n, 4);
    ASSERT_EQ_INT(ids[0], w3);
    ASSERT_EQ_INT(ids[1], w4);
    ASSERT_EQ_INT(ids[2], w2);
    ASSERT_EQ_INT(ids[3], w1);

    return 1;
}

static int test_capacity_and_slot_reuse(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1280, 720);

    uint32_t ids[KIRA_WM_MAX_WINDOWS];
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        ids[i] = kira_wm_create_window(&wm, "Win", (int32_t)(i * 10U), 10, 200, 120);
        ASSERT_TRUE(ids[i] != KIRA_WM_INVALID_ID);
    }
    ASSERT_EQ_INT(kira_wm_window_count(&wm), KIRA_WM_MAX_WINDOWS);

    /* Full -> returns invalid ID */
    ASSERT_EQ_INT(kira_wm_create_window(&wm, "Overflow", 0, 0, 200, 120), KIRA_WM_INVALID_ID);

    /* Close a middle window and create a new one -> succeeds with fresh monotonic ID */
    ASSERT_TRUE(kira_wm_close_window(&wm, ids[10]));
    ASSERT_EQ_INT(kira_wm_window_count(&wm), KIRA_WM_MAX_WINDOWS - 1U);

    uint32_t fresh = kira_wm_create_window(&wm, "Fresh", 50, 50, 220, 140);
    ASSERT_TRUE(fresh > ids[KIRA_WM_MAX_WINDOWS - 1U]);
    ASSERT_EQ_INT(kira_wm_window_count(&wm), KIRA_WM_MAX_WINDOWS);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, fresh)->z_order, KIRA_WM_MAX_WINDOWS - 1U);

    return 1;
}

static int test_session_lock_focus_barrier(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1280, 720);

    ASSERT_TRUE(!kira_wm_is_locked(&wm));

    uint32_t a = kira_wm_create_window(&wm, "Editor", 100, 100, 400, 300);
    uint32_t b = kira_wm_create_window(&wm, "Terminal", 200, 150, 400, 300);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, b);

    /* Start a drag on B, then lock the session: drag must cancel and focus must clear */
    ASSERT_EQ_INT(kira_wm_drag_start(&wm, 250, 160), b);
    ASSERT_TRUE(kira_wm_get_window_const(&wm, b)->dragging);

    kira_wm_set_locked(&wm, true);
    ASSERT_TRUE(kira_wm_is_locked(&wm));
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, a)->focused);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, b)->focused);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, b)->dragging);

    /* While locked: focus, raise, and drag attempts are denied */
    ASSERT_TRUE(!kira_wm_focus(&wm, a));
    ASSERT_TRUE(!kira_wm_focus(&wm, b));
    ASSERT_TRUE(!kira_wm_raise(&wm, a));
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, a)->z_order, 0);
    ASSERT_EQ_INT(kira_wm_get_window_const(&wm, b)->z_order, 1);
    ASSERT_EQ_INT(kira_wm_drag_start(&wm, 250, 160), KIRA_WM_INVALID_ID);
    ASSERT_TRUE(!kira_wm_drag_move(&wm, 300, 200));
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);

    /* Background window spawned while locked must NOT steal focus */
    uint32_t bg = kira_wm_create_window(&wm, "BackgroundPopup", 300, 200, 250, 180);
    ASSERT_TRUE(bg != KIRA_WM_INVALID_ID);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, bg)->focused);
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);

    /* Minimize/unminimize/maximize while locked must NOT grant focus */
    ASSERT_TRUE(kira_wm_toggle_minimize(&wm, a));
    ASSERT_TRUE(kira_wm_toggle_minimize(&wm, a));
    ASSERT_TRUE(kira_wm_toggle_maximize(&wm, a));
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);
    ASSERT_TRUE(!kira_wm_get_window_const(&wm, a)->focused);

    /* Unlock restores focus to previously focused window B */
    kira_wm_set_locked(&wm, false);
    ASSERT_TRUE(!kira_wm_is_locked(&wm));
    ASSERT_TRUE(kira_wm_get_focused(&wm) != NULL);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, b);
    ASSERT_TRUE(kira_wm_get_window_const(&wm, b)->focused);

    /* Focus works normally again after unlock */
    ASSERT_TRUE(kira_wm_focus(&wm, a));
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, a);

    /* If pre-lock focused window is closed while locked, unlock falls back to topmost visible */
    kira_wm_set_locked(&wm, true);
    ASSERT_TRUE(kira_wm_close_window(&wm, a));
    ASSERT_TRUE(kira_wm_get_focused(&wm) == NULL);
    kira_wm_set_locked(&wm, false);
    ASSERT_TRUE(kira_wm_get_focused(&wm) != NULL);
    ASSERT_EQ_INT(kira_wm_get_focused(&wm)->id, bg);

    return 1;
}

static int test_unified_pip_and_floating_matcher(void) {
    /* PiP by title with normal app_id (Wayland & XWayland) */
    ASSERT_TRUE(kira_wm_should_float_unified("org.mozilla.firefox", "Picture-in-Picture", false, false));
    ASSERT_TRUE(kira_wm_should_float_unified("org.mozilla.firefox", "Picture-in-Picture", false, true));

    /* COSMIC #1911 / #3647 regression: NULL or empty app_id and XWayland PiP still match by title */
    ASSERT_TRUE(kira_wm_should_float_unified(NULL, "Picture-in-Picture", false, false));
    ASSERT_TRUE(kira_wm_should_float_unified("", "Picture-in-Picture", false, false));
    ASSERT_TRUE(kira_wm_should_float_unified(NULL, "Picture-in-Picture", false, true));
    ASSERT_TRUE(kira_wm_should_float_unified("", "Picture in picture", false, true));
    ASSERT_TRUE(kira_wm_should_float_unified(NULL, "PICTURE-IN-PICTURE - Video", false, true));
    ASSERT_TRUE(kira_wm_should_float_unified("", "YouTube Mini Player", false, true));

    /* Transient dialogs float uniformly on both Wayland and XWayland */
    ASSERT_TRUE(kira_wm_should_float_unified(NULL, NULL, true, false));
    ASSERT_TRUE(kira_wm_should_float_unified(NULL, NULL, true, true));
    ASSERT_TRUE(kira_wm_should_float_unified("org.gnome.Files", "Properties", true, false));

    /* Known floating utility/portal app_ids float on both Wayland and XWayland */
    ASSERT_TRUE(kira_wm_should_float_unified("xdg-desktop-portal-gtk", "Open File", false, false));
    ASSERT_TRUE(kira_wm_should_float_unified("pavucontrol", "Volume Control", false, true));
    ASSERT_TRUE(kira_wm_should_float_unified("kira-auth", "Unlock Keyring", false, false));

    /* Regular tiled windows must NOT float */
    ASSERT_TRUE(!kira_wm_should_float_unified("org.mozilla.firefox", "KiraOS Documentation", false, false));
    ASSERT_TRUE(!kira_wm_should_float_unified("steam", "Steam", false, true));
    ASSERT_TRUE(!kira_wm_should_float_unified(NULL, "PipeWire Graph", false, false));
    ASSERT_TRUE(!kira_wm_should_float_unified(NULL, NULL, false, false));
    ASSERT_TRUE(!kira_wm_should_float_unified("", "", false, true));

    return 1;
}

int main(void) {
    RUN_TEST(test_init_and_create_windows);
    RUN_TEST(test_z_order_focus_and_raise);
    RUN_TEST(test_titlebar_hit_test_and_occlusion);
    RUN_TEST(test_drag_and_screen_bounds_clamping);
    RUN_TEST(test_minimize_maximize_and_close_toggles);
    RUN_TEST(test_bottom_to_top_compositor_iteration);
    RUN_TEST(test_capacity_and_slot_reuse);
    RUN_TEST(test_session_lock_focus_barrier);
    RUN_TEST(test_unified_pip_and_floating_matcher);

    printf("Window Manager tests: %d/%d passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? EXIT_SUCCESS : EXIT_FAILURE;
}
