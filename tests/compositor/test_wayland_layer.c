#include "kira_wayland_layer.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void assert_rect_eq(const kira_wlayer_rect_t *r,
                           int32_t x,
                           int32_t y,
                           int32_t w,
                           int32_t h) {
    assert(r->x == x);
    assert(r->y == y);
    assert(r->w == w);
    assert(r->h == h);
}

/* Test 1: Full desktop scene — wallpaper, top bar, bottom floating dock, left sidebar, notification, lockscreen */
static void test_full_desktop_arrangement(void) {
    kira_wlayer_surface_t surfaces[6];
    kira_wlayer_rect_t workarea;

    /* 0: Wallpaper — BACKGROUND, stretched full-screen, exclusive_zone = -1 */
    assert(kira_wlayer_surface_init(&surfaces[0], 1, "wallpaper", KIRA_WLAYER_LAYER_BACKGROUND) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&surfaces[0], KIRA_WLAYER_ANCHOR_ALL) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&surfaces[0], 0, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&surfaces[0], -1) == KIRA_WLAYER_OK);

    /* 1: Top Status Panel — TOP, stretched horizontally, height 32, exclusive 32 */
    assert(kira_wlayer_surface_init(&surfaces[1], 2, "top-panel", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&surfaces[1], KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&surfaces[1], 0, 32) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&surfaces[1], 32) == KIRA_WLAYER_OK);

    /* 2: Bottom Floating Dock — TOP, anchored BOTTOM only, centered width 600, height 56, bottom margin 8, exclusive 56 */
    assert(kira_wlayer_surface_init(&surfaces[2], 3, "dock", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&surfaces[2], KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&surfaces[2], 600, 56) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_margin(&surfaces[2], 0, 0, 8, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&surfaces[2], 56) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_keyboard_interactivity(&surfaces[2], KIRA_WLAYER_KBD_ON_DEMAND) == KIRA_WLAYER_OK);

    /* 3: Left Sidebar — BOTTOM, stretched vertically between top bar & dock, width 240, exclusive 240 */
    assert(kira_wlayer_surface_init(&surfaces[3], 4, "sidebar", KIRA_WLAYER_LAYER_BOTTOM) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&surfaces[3], KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&surfaces[3], 240, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&surfaces[3], 240) == KIRA_WLAYER_OK);

    /* 4: Notification Toast — OVERLAY, anchored TOP|RIGHT, 320x90, margin top=12 right=16, exclusive_zone=0 (respects workarea) */
    assert(kira_wlayer_surface_init(&surfaces[4], 5, "notifications", KIRA_WLAYER_LAYER_OVERLAY) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&surfaces[4], KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&surfaces[4], 320, 90) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_margin(&surfaces[4], 12, 16, 0, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&surfaces[4], 0) == KIRA_WLAYER_OK);

    /* 5: Center Launcher — OVERLAY, anchor NONE, 500x300, exclusive_zone=0, kbd EXCLUSIVE */
    assert(kira_wlayer_surface_init(&surfaces[5], 6, "launcher", KIRA_WLAYER_LAYER_OVERLAY) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&surfaces[5], KIRA_WLAYER_ANCHOR_NONE) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&surfaces[5], 500, 300) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&surfaces[5], 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_keyboard_interactivity(&surfaces[5], KIRA_WLAYER_KBD_EXCLUSIVE) == KIRA_WLAYER_OK);

    assert(kira_wlayer_arrange(1920, 1080, surfaces, 6, &workarea) == KIRA_WLAYER_OK);

    assert_rect_eq(&workarea, 240, 32, 1680, 984);
    assert_rect_eq(&surfaces[0].geometry, 0, 0, 1920, 1080);
    assert_rect_eq(&surfaces[1].geometry, 0, 0, 1920, 32);
    assert_rect_eq(&surfaces[2].geometry, 660, 1016, 600, 56);
    assert_rect_eq(&surfaces[3].geometry, 0, 32, 240, 984);
    assert_rect_eq(&surfaces[4].geometry, 1584, 44, 320, 90);
    assert_rect_eq(&surfaces[5].geometry, 830, 374, 500, 300);

    /* Configure serials incremented on first arrange, unchanged on identical re-arrange */
    for (size_t i = 0; i < 6; i++) {
        assert(surfaces[i].configure_serial == 1U);
    }
    assert(kira_wlayer_arrange(1920, 1080, surfaces, 6, &workarea) == KIRA_WLAYER_OK);
    for (size_t i = 0; i < 6; i++) {
        assert(surfaces[i].configure_serial == 1U);
    }
}

/* Test 2: Stacked exclusive panels on the same edge + right edge + margins on stretched panels */
static void test_stacked_exclusive_and_margins(void) {
    kira_wlayer_surface_t s[3];
    kira_wlayer_rect_t workarea;

    /* Primary top bar: margin top=4, left=10, right=10, height=28, exclusive=28 */
    assert(kira_wlayer_surface_init(&s[0], 10, "bar1", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[0], KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[0], 0, 28) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_margin(&s[0], 4, 10, 0, 10) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[0], 28) == KIRA_WLAYER_OK);

    /* Secondary stacked top bar: height=24, exclusive=24 */
    assert(kira_wlayer_surface_init(&s[1], 11, "bar2", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[1], KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[1], 0, 24) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[1], 24) == KIRA_WLAYER_OK);

    /* Right drawer: width=300, stretched vertically, margin right=6, top=4, bottom=4, exclusive=300 */
    assert(kira_wlayer_surface_init(&s[2], 12, "drawer", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[2], KIRA_WLAYER_ANCHOR_RIGHT | KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[2], 300, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_margin(&s[2], 4, 6, 4, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[2], 300) == KIRA_WLAYER_OK);

    assert(kira_wlayer_arrange(1280, 720, s, 3, &workarea) == KIRA_WLAYER_OK);

    assert_rect_eq(&s[0].geometry, 10, 4, 1260, 28);
    assert_rect_eq(&s[1].geometry, 0, 32, 1280, 24);
    assert_rect_eq(&s[2].geometry, 974, 60, 300, 656);
    assert_rect_eq(&workarea, 0, 56, 974, 664);
}

/* Test 3: Exclusive edge deduction & corner/all-edge non-reserving exclusive zones */
static void test_exclusive_edge_rules(void) {
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_TOP) == KIRA_WLAYER_EDGE_TOP);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_EDGE_TOP);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_EDGE_BOTTOM);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_BOTTOM | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_EDGE_BOTTOM);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_LEFT) == KIRA_WLAYER_EDGE_LEFT);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_EDGE_LEFT);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_EDGE_RIGHT);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_RIGHT | KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_EDGE_RIGHT);

    /* Corners, opposite pairs, NONE, and ALL do not reserve an exclusive edge */
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_NONE) == KIRA_WLAYER_EDGE_NONE);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT) == KIRA_WLAYER_EDGE_NONE);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_EDGE_NONE);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_BOTTOM) == KIRA_WLAYER_EDGE_NONE);
    assert(kira_wlayer_exclusive_edge(KIRA_WLAYER_ANCHOR_ALL) == KIRA_WLAYER_EDGE_NONE);

    /* Corner widget with exclusive_zone > 0 does not shrink workarea */
    kira_wlayer_surface_t corner;
    kira_wlayer_rect_t workarea;
    assert(kira_wlayer_surface_init(&corner, 20, "corner-pip", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&corner, KIRA_WLAYER_ANCHOR_BOTTOM | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&corner, 200, 120) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_margin(&corner, 0, 16, 16, 0) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&corner, 120) == KIRA_WLAYER_OK);

    assert(kira_wlayer_arrange(1000, 800, &corner, 1, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&corner.geometry, 784, 664, 200, 120);
    assert_rect_eq(&workarea, 0, 0, 1000, 800);
}

/* Test 4: Keyboard interactivity priority, Z-order stacking, hit-testing, unmapped surfaces */
static void test_kbd_stacking_and_hit_test(void) {
    kira_wlayer_surface_t s[4];
    kira_wlayer_rect_t workarea;

    /* 0: BACKGROUND wallpaper */
    assert(kira_wlayer_surface_init(&s[0], 100, "bg", KIRA_WLAYER_LAYER_BACKGROUND) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[0], KIRA_WLAYER_ANCHOR_ALL) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[0], -1) == KIRA_WLAYER_OK);
    /* Even if BACKGROUND requests EXCLUSIVE, spec forbids EXCLUSIVE on BACKGROUND/BOTTOM */
    assert(kira_wlayer_set_keyboard_interactivity(&s[0], KIRA_WLAYER_KBD_EXCLUSIVE) == KIRA_WLAYER_OK);

    /* 1: TOP launcher requesting EXCLUSIVE */
    assert(kira_wlayer_surface_init(&s[1], 101, "top-launcher", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[1], 400, 200) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_keyboard_interactivity(&s[1], KIRA_WLAYER_KBD_EXCLUSIVE) == KIRA_WLAYER_OK);

    /* 2: OVERLAY lockscreen requesting EXCLUSIVE, full screen */
    assert(kira_wlayer_surface_init(&s[2], 102, "lockscreen", KIRA_WLAYER_LAYER_OVERLAY) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[2], KIRA_WLAYER_ANCHOR_ALL) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[2], -1) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_keyboard_interactivity(&s[2], KIRA_WLAYER_KBD_EXCLUSIVE) == KIRA_WLAYER_OK);

    /* 3: BOTTOM widget (unmapped) */
    assert(kira_wlayer_surface_init(&s[3], 103, "hidden-widget", KIRA_WLAYER_LAYER_BOTTOM) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[3], 100, 100) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_mapped(&s[3], false) == KIRA_WLAYER_OK);

    assert(kira_wlayer_arrange(1920, 1080, s, 4, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&s[3].geometry, 0, 0, 0, 0);

    /* OVERLAY beats TOP for EXCLUSIVE keyboard focus */
    const kira_wlayer_surface_t *kbd = kira_wlayer_select_exclusive_kbd(s, 4);
    assert(kbd != NULL && kbd->id == 102U);

    /* Hit test at center hits lockscreen (OVERLAY) */
    const kira_wlayer_surface_t *hit = kira_wlayer_hit_test(s, 4, 960, 540);
    assert(hit != NULL && hit->id == 102U);

    /* Unmap lockscreen -> TOP launcher takes focus & center hit; edge hits wallpaper */
    assert(kira_wlayer_set_mapped(&s[2], false) == KIRA_WLAYER_OK);
    assert(kira_wlayer_arrange(1920, 1080, s, 4, &workarea) == KIRA_WLAYER_OK);

    kbd = kira_wlayer_select_exclusive_kbd(s, 4);
    assert(kbd != NULL && kbd->id == 101U);

    hit = kira_wlayer_hit_test(s, 4, 960, 540);
    assert(hit != NULL && hit->id == 101U);

    hit = kira_wlayer_hit_test(s, 4, 10, 10);
    assert(hit != NULL && hit->id == 100U);

    /* Unmap TOP launcher -> BACKGROUND cannot claim EXCLUSIVE focus */
    assert(kira_wlayer_set_mapped(&s[1], false) == KIRA_WLAYER_OK);
    assert(kira_wlayer_select_exclusive_kbd(s, 4) == NULL);

    /* Re-map all and check bottom-to-top Z-order stacking */
    assert(kira_wlayer_set_mapped(&s[1], true) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_mapped(&s[2], true) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_mapped(&s[3], true) == KIRA_WLAYER_OK);
    size_t order[4];
    size_t n = kira_wlayer_stack_order(s, 4, order, 4);
    assert(n == 4U);
    assert(order[0] == 0U); /* BACKGROUND */
    assert(order[1] == 3U); /* BOTTOM */
    assert(order[2] == 1U); /* TOP */
    assert(order[3] == 2U); /* OVERLAY */
}

/* Test 5: Validation, error handling, clamping, and empty output */
static void test_validation_and_edge_cases(void) {
    kira_wlayer_rect_t workarea;
    assert(kira_wlayer_arrange(1920, 1080, NULL, 0, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&workarea, 0, 0, 1920, 1080);

    assert(kira_wlayer_arrange(0, 1080, NULL, 0, &workarea) == KIRA_WLAYER_ERR_INVALID_SIZE);
    assert(kira_wlayer_arrange(1920, -1, NULL, 0, &workarea) == KIRA_WLAYER_ERR_INVALID_SIZE);
    assert(kira_wlayer_arrange(1920, 1080, NULL, 1, &workarea) == KIRA_WLAYER_ERR_INVALID_ARG);
    assert(kira_wlayer_arrange(1920, 1080, NULL, 0, NULL) == KIRA_WLAYER_ERR_INVALID_ARG);

    /* desired_w == 0 without LEFT|RIGHT must fail validation */
    kira_wlayer_surface_t bad;
    assert(kira_wlayer_surface_init(&bad, 1, "bad", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&bad, KIRA_WLAYER_ANCHOR_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&bad, 0, 32) == KIRA_WLAYER_OK);
    assert(kira_wlayer_arrange(1920, 1080, &bad, 1, &workarea) == KIRA_WLAYER_ERR_INVALID_SIZE);

    /* Invalid anchor bitmask / exclusive zone < -1 / invalid layer */
    assert(kira_wlayer_set_anchor(&bad, 0xFFU) == KIRA_WLAYER_ERR_INVALID_ANCHOR);
    assert(kira_wlayer_set_exclusive_zone(&bad, -2) == KIRA_WLAYER_ERR_INVALID_ARG);
    assert(kira_wlayer_set_layer(&bad, (kira_wlayer_layer_t)99) == KIRA_WLAYER_ERR_INVALID_LAYER);
    assert(kira_wlayer_set_keyboard_interactivity(&bad, (kira_wlayer_kbd_t)99) == KIRA_WLAYER_ERR_INVALID_KBD);

    /* Exclusive zone larger than output clamps cleanly to 0x0 workarea */
    kira_wlayer_surface_t huge;
    assert(kira_wlayer_surface_init(&huge, 2, "huge-panel", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&huge, KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&huge, 0, 2000) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&huge, 2000) == KIRA_WLAYER_OK);
    assert(kira_wlayer_arrange(800, 600, &huge, 1, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&workarea, 0, 600, 800, 0);

    /* Diagnostic string helpers */
    assert(strcmp(kira_wlayer_layer_name(KIRA_WLAYER_LAYER_OVERLAY), "OVERLAY") == 0);
    assert(strcmp(kira_wlayer_kbd_name(KIRA_WLAYER_KBD_ON_DEMAND), "ON_DEMAND") == 0);
    assert(strcmp(kira_wlayer_edge_name(KIRA_WLAYER_EDGE_BOTTOM), "BOTTOM") == 0);
    assert(strcmp(kira_wlayer_status_str(KIRA_WLAYER_OK), "OK") == 0);
}

/* Test 6 (RFC-W19-T2): Session-lock exclusivity and post-unlock restoration */
static void test_session_lock_exclusivity(void) {
    kira_wlayer_surface_t s[5];
    kira_wlayer_rect_t workarea;
    kira_wl_layer_session_lock_t lock_state;
    size_t order[5];

    /* Initial state must be unlocked */
    assert(kira_wl_layer_get_session_lock(&lock_state) == KIRA_WLAYER_OK);
    assert(!lock_state.session_locked);
    assert(lock_state.lock_surface_id == 0U);
    assert(kira_wl_layer_get_session_lock(NULL) == KIRA_WLAYER_ERR_INVALID_ARG);

    /* Reject locking with surface_id == 0 */
    assert(kira_wl_layer_set_session_lock(true, 0U) == KIRA_WLAYER_ERR_INVALID_ARG);
    assert(kira_wl_layer_get_session_lock(&lock_state) == KIRA_WLAYER_OK);
    assert(!lock_state.session_locked);

    /* 0: Wallpaper (BACKGROUND) */
    assert(kira_wlayer_surface_init(&s[0], 201, "wallpaper", KIRA_WLAYER_LAYER_BACKGROUND) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[0], KIRA_WLAYER_ANCHOR_ALL) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[0], -1) == KIRA_WLAYER_OK);

    /* 1: Top panel (TOP, exclusive=32) */
    assert(kira_wlayer_surface_init(&s[1], 202, "top-panel", KIRA_WLAYER_LAYER_TOP) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[1], KIRA_WLAYER_ANCHOR_TOP | KIRA_WLAYER_ANCHOR_LEFT | KIRA_WLAYER_ANCHOR_RIGHT) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[1], 0, 32) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[1], 32) == KIRA_WLAYER_OK);

    /* 2: Lockscreen surface (OVERLAY, full output) */
    assert(kira_wlayer_surface_init(&s[2], 203, "session-lock", KIRA_WLAYER_LAYER_OVERLAY) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[2], KIRA_WLAYER_ANCHOR_ALL) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_exclusive_zone(&s[2], -1) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_keyboard_interactivity(&s[2], KIRA_WLAYER_KBD_EXCLUSIVE) == KIRA_WLAYER_OK);

    /* 3: Competing OVERLAY surface placed AFTER lockscreen requesting EXCLUSIVE kbd */
    assert(kira_wlayer_surface_init(&s[3], 204, "spoof-overlay", KIRA_WLAYER_LAYER_OVERLAY) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_anchor(&s[3], KIRA_WLAYER_ANCHOR_NONE) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[3], 600, 400) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_keyboard_interactivity(&s[3], KIRA_WLAYER_KBD_EXCLUSIVE) == KIRA_WLAYER_OK);

    /* 4: Unmapped notification toast */
    assert(kira_wlayer_surface_init(&s[4], 205, "unmapped-toast", KIRA_WLAYER_LAYER_OVERLAY) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_size(&s[4], 200, 80) == KIRA_WLAYER_OK);
    assert(kira_wlayer_set_mapped(&s[4], false) == KIRA_WLAYER_OK);

    /* Baseline unlocked arrangement */
    assert(kira_wlayer_arrange(1920, 1080, s, 5, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&workarea, 0, 32, 1920, 1048);

    /* Unlocked: all mapped surfaces can receive input; unmapped/NULL cannot */
    assert(!kira_wl_layer_can_receive_input(NULL));
    assert(kira_wl_layer_can_receive_input(&s[0]));
    assert(kira_wl_layer_can_receive_input(&s[1]));
    assert(kira_wl_layer_can_receive_input(&s[2]));
    assert(kira_wl_layer_can_receive_input(&s[3]));
    assert(!kira_wl_layer_can_receive_input(&s[4]));

    /* Unlocked: spoof-overlay (later OVERLAY) wins kbd & center hit; 4 mapped surfaces stacked */
    const kira_wlayer_surface_t *kbd = kira_wlayer_select_exclusive_kbd(s, 5);
    assert(kbd != NULL && kbd->id == 204U);
    const kira_wlayer_surface_t *hit = kira_wlayer_hit_test(s, 5, 960, 540);
    assert(hit != NULL && hit->id == 204U);
    assert(kira_wlayer_stack_order(s, 5, order, 5) == 4U);

    /* Engage session lock for surface 203 */
    assert(kira_wl_layer_set_session_lock(true, 203U) == KIRA_WLAYER_OK);
    assert(kira_wl_layer_get_session_lock(&lock_state) == KIRA_WLAYER_OK);
    assert(lock_state.session_locked);
    assert(lock_state.lock_surface_id == 203U);

    /* Input exclusivity: ONLY lock_surface_id (203) can receive input */
    assert(!kira_wl_layer_can_receive_input(&s[0]));
    assert(!kira_wl_layer_can_receive_input(&s[1]));
    assert(kira_wl_layer_can_receive_input(&s[2]));
    assert(!kira_wl_layer_can_receive_input(&s[3]));
    assert(!kira_wl_layer_can_receive_input(&s[4]));

    /* Arrange while locked: only lock surface is laid out; all others + workarea suppressed */
    assert(kira_wlayer_arrange(1920, 1080, s, 5, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&workarea, 0, 0, 0, 0);
    assert_rect_eq(&s[0].geometry, 0, 0, 0, 0);
    assert_rect_eq(&s[1].geometry, 0, 0, 0, 0);
    assert_rect_eq(&s[2].geometry, 0, 0, 1920, 1080);
    assert_rect_eq(&s[3].geometry, 0, 0, 0, 0);
    assert_rect_eq(&s[4].geometry, 0, 0, 0, 0);

    /* Keyboard, pointer hit-test, and Z-order stacking emit ONLY lock_surface_id */
    kbd = kira_wlayer_select_exclusive_kbd(s, 5);
    assert(kbd != NULL && kbd->id == 203U);

    hit = kira_wlayer_hit_test(s, 5, 960, 540);
    assert(hit != NULL && hit->id == 203U);
    hit = kira_wlayer_hit_test(s, 5, 10, 10);
    assert(hit != NULL && hit->id == 203U);

    size_t n = kira_wlayer_stack_order(s, 5, order, 5);
    assert(n == 1U);
    assert(order[0] == 2U);

    /* Fail-closed when lock surface is unmapped while session_locked == true */
    assert(kira_wlayer_set_mapped(&s[2], false) == KIRA_WLAYER_OK);
    assert(!kira_wl_layer_can_receive_input(&s[2]));
    assert(kira_wlayer_select_exclusive_kbd(s, 5) == NULL);
    assert(kira_wlayer_hit_test(s, 5, 960, 540) == NULL);
    assert(kira_wlayer_stack_order(s, 5, order, 5) == 0U);

    /* Re-map lock surface and verify unlock restores full desktop behavior */
    assert(kira_wlayer_set_mapped(&s[2], true) == KIRA_WLAYER_OK);
    assert(kira_wl_layer_set_session_lock(false, 0U) == KIRA_WLAYER_OK);
    assert(kira_wl_layer_get_session_lock(&lock_state) == KIRA_WLAYER_OK);
    assert(!lock_state.session_locked);
    assert(lock_state.lock_surface_id == 0U);

    /* Post-unlock restoration */
    assert(kira_wlayer_arrange(1920, 1080, s, 5, &workarea) == KIRA_WLAYER_OK);
    assert_rect_eq(&workarea, 0, 32, 1920, 1048);
    assert_rect_eq(&s[0].geometry, 0, 0, 1920, 1080);
    assert_rect_eq(&s[1].geometry, 0, 0, 1920, 32);
    assert_rect_eq(&s[2].geometry, 0, 0, 1920, 1080);
    assert_rect_eq(&s[3].geometry, 660, 356, 600, 400);
    assert_rect_eq(&s[4].geometry, 0, 0, 0, 0);

    assert(kira_wl_layer_can_receive_input(&s[0]));
    assert(kira_wl_layer_can_receive_input(&s[1]));
    assert(kira_wl_layer_can_receive_input(&s[2]));
    assert(kira_wl_layer_can_receive_input(&s[3]));
    assert(!kira_wl_layer_can_receive_input(&s[4]));

    kbd = kira_wlayer_select_exclusive_kbd(s, 5);
    assert(kbd != NULL && kbd->id == 204U);
    hit = kira_wlayer_hit_test(s, 5, 960, 540);
    assert(hit != NULL && hit->id == 204U);

    n = kira_wlayer_stack_order(s, 5, order, 5);
    assert(n == 4U);
    assert(order[0] == 0U); /* BACKGROUND */
    assert(order[1] == 1U); /* TOP */
    assert(order[2] == 2U); /* OVERLAY lockscreen */
    assert(order[3] == 3U); /* OVERLAY spoof-overlay */
}

int main(void) {
    test_full_desktop_arrangement();
    test_stacked_exclusive_and_margins();
    test_exclusive_edge_rules();
    test_kbd_stacking_and_hit_test();
    test_validation_and_edge_cases();
    test_session_lock_exclusivity();

    printf("PASS: test_wayland_layer (6 suites: desktop workarea, stacked exclusive/margins, edge rules, kbd/stacking/hit-test, validation/clamping, session-lock exclusivity)\n");
    return 0;
}
