/*
 * KiraOS v2.6.0 - Wayland xdg_shell Unit Test Suite
 */

#include "kira_wayland_xdg.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond) do { \
    assert(cond); \
    g_checks++; \
} while (0)

static void test_toplevel_lifecycle_and_configure_ack(void) {
    kira_xdg_toplevel_t tl;
    CHECK(kira_xdg_toplevel_init(&tl, 10u, 100u, 2000u) == KIRA_XDG_OK);
    CHECK(tl.lifecycle == KIRA_XDG_LIFECYCLE_UNINITIALIZED);

    CHECK(kira_xdg_toplevel_set_title(&tl, "KiraTerminal") == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_set_app_id(&tl, "org.kiraos.terminal") == KIRA_XDG_OK);
    CHECK(strcmp(tl.title, "KiraTerminal") == 0);
    CHECK(strcmp(tl.app_id, "org.kiraos.terminal") == 0);

    /* Self-parenting must be rejected as a protocol error */
    CHECK(kira_xdg_toplevel_set_parent(&tl, 10u) == KIRA_XDG_ERR_PROTOCOL);
    CHECK(kira_xdg_toplevel_set_parent(&tl, 9u) == KIRA_XDG_OK);

    /* Committing a buffer before initial configure ack is a protocol violation */
    CHECK(kira_xdg_toplevel_commit(&tl, true, 800, 600) == KIRA_XDG_ERR_PROTOCOL);

    /* Send initial configure (0x0 -> client picks size) */
    uint32_t s1 = 0u, s2 = 0u, s3 = 0u;
    CHECK(kira_xdg_toplevel_send_configure(&tl, 0, 0, KIRA_XDG_STATE_ACTIVATED,
                                           100u, &s1) == KIRA_XDG_OK);
    CHECK(tl.lifecycle == KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT);
    CHECK(kira_xdg_toplevel_pending_count(&tl) == 1u);

    /* Queue two more rapid configures before client acks */
    CHECK(kira_xdg_toplevel_send_configure(&tl, 900, 650, KIRA_XDG_STATE_ACTIVATED,
                                           110u, &s2) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_send_configure(&tl, 1024, 768,
                                           KIRA_XDG_STATE_ACTIVATED | KIRA_XDG_STATE_RESIZING,
                                           120u, &s3) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_pending_count(&tl) == 3u);
    CHECK(s1 < s2 && s2 < s3);

    /* Unknown serial must fail */
    CHECK(kira_xdg_toplevel_ack_configure(&tl, 9999u) == KIRA_XDG_ERR_SERIAL_UNKNOWN);

    /* Acking s2 discards s1 and leaves s3 pending */
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s2) == KIRA_XDG_OK);
    CHECK(tl.lifecycle == KIRA_XDG_LIFECYCLE_CONFIGURED);
    CHECK(tl.last_acked_serial == s2);
    CHECK(kira_xdg_toplevel_pending_count(&tl) == 1u);

    /* Stale s1 can no longer be acked */
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s1) == KIRA_XDG_ERR_SERIAL_UNKNOWN);

    /* Commit maps the window with s2 geometry */
    CHECK(kira_xdg_toplevel_commit(&tl, true, 900, 650) == KIRA_XDG_OK);
    CHECK(tl.lifecycle == KIRA_XDG_LIFECYCLE_MAPPED);
    CHECK(tl.width == 900 && tl.height == 650);
    CHECK((tl.states & KIRA_XDG_STATE_ACTIVATED) != 0u);
    CHECK((tl.states & KIRA_XDG_STATE_RESIZING) == 0u);

    /* Ack and commit s3 */
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s3) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_pending_count(&tl) == 0u);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 1024, 768) == KIRA_XDG_OK);
    CHECK(tl.width == 1024 && tl.height == 768);
    CHECK((tl.states & KIRA_XDG_STATE_RESIZING) != 0u);

    /* Request close & destroy */
    CHECK(kira_xdg_toplevel_request_close(&tl) == KIRA_XDG_OK);
    CHECK(tl.lifecycle == KIRA_XDG_LIFECYCLE_CLOSING);
    CHECK(tl.close_requests == 1u);
    CHECK(kira_xdg_toplevel_destroy(&tl) == KIRA_XDG_OK);
    CHECK(tl.lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED);
    CHECK(kira_xdg_toplevel_send_configure(&tl, 640, 480, 0u, 200u, NULL) == KIRA_XDG_ERR_STATE);
}

static void test_toplevel_constraints_and_states(void) {
    kira_xdg_toplevel_t tl;
    CHECK(kira_xdg_toplevel_init(&tl, 20u, 200u, 3000u) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_set_min_size(&tl, 320, 240) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_set_max_size(&tl, 1280, 720) == KIRA_XDG_OK);

    int32_t cw = 0, ch = 0;
    CHECK(kira_xdg_toplevel_clamp_size(&tl, 100, 100, &cw, &ch) == KIRA_XDG_OK);
    CHECK(cw == 320 && ch == 240);

    CHECK(kira_xdg_toplevel_clamp_size(&tl, 2560, 1440, &cw, &ch) == KIRA_XDG_OK);
    CHECK(cw == 1280 && ch == 720);

    CHECK(kira_xdg_toplevel_clamp_size(&tl, 800, 600, &cw, &ch) == KIRA_XDG_OK);
    CHECK(cw == 800 && ch == 600);

    /* Initial map at 800x600 */
    uint32_t s = 0u;
    CHECK(kira_xdg_toplevel_send_configure(&tl, 800, 600, KIRA_XDG_STATE_ACTIVATED, 10u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 800, 600) == KIRA_XDG_OK);

    /* Resizing below min gets clamped in configure */
    CHECK(kira_xdg_toplevel_set_resizing(&tl, true, 150, 90, 20u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 320, 240) == KIRA_XDG_OK);
    CHECK(tl.width == 320 && tl.height == 240);
    CHECK((tl.states & KIRA_XDG_STATE_RESIZING) != 0u);

    /* Tiled left+top+bottom */
    uint32_t tile_edges = KIRA_XDG_STATE_TILED_LEFT |
                          KIRA_XDG_STATE_TILED_TOP |
                          KIRA_XDG_STATE_TILED_BOTTOM;
    CHECK(kira_xdg_toplevel_set_tiled(&tl, tile_edges, 960, 1040, 30u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 960, 720) == KIRA_XDG_OK);
    CHECK(tl.width == 960 && tl.height == 720); /* height clamped to max 720 */
    CHECK((tl.states & KIRA_XDG_STATE_TILED_MASK) == tile_edges);

    /* Maximize overrides max_size to fill workarea and saves restore geometry */
    CHECK(kira_xdg_toplevel_set_maximized(&tl, true, 1920, 1040, 40u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 1920, 1040) == KIRA_XDG_OK);
    CHECK(tl.width == 1920 && tl.height == 1040);
    CHECK((tl.states & KIRA_XDG_STATE_MAXIMIZED) != 0u);
    CHECK((tl.states & KIRA_XDG_STATE_RESIZING) == 0u);

    /* Fullscreen fills entire output */
    CHECK(kira_xdg_toplevel_set_fullscreen(&tl, true, 1920, 1080, 50u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 1920, 1080) == KIRA_XDG_OK);
    CHECK(tl.width == 1920 && tl.height == 1080);
    CHECK((tl.states & KIRA_XDG_STATE_FULLSCREEN) != 0u);

    /* Un-fullscreen + un-maximize restores saved 800x600 geometry */
    CHECK(kira_xdg_toplevel_set_fullscreen(&tl, false, 0, 0, 60u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 1920, 1040) == KIRA_XDG_OK);
    CHECK((tl.states & KIRA_XDG_STATE_FULLSCREEN) == 0u);

    CHECK(kira_xdg_toplevel_set_maximized(&tl, false, 0, 0, 70u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 800, 600) == KIRA_XDG_OK);
    CHECK(tl.width == 800 && tl.height == 600);
    CHECK((tl.states & KIRA_XDG_STATE_MAXIMIZED) == 0u);

    /* Deactivate */
    CHECK(kira_xdg_toplevel_set_activated(&tl, false, 80u, &s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_ack_configure(&tl, s) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_commit(&tl, true, 800, 600) == KIRA_XDG_OK);
    CHECK((tl.states & KIRA_XDG_STATE_ACTIVATED) == 0u);
}

static void test_ping_pong_timeout(void) {
    kira_xdg_toplevel_t tl;
    CHECK(kira_xdg_toplevel_init(&tl, 30u, 300u, 1500u) == KIRA_XDG_OK);

    uint32_t p1 = 0u;
    CHECK(kira_xdg_toplevel_send_ping(&tl, 1000u, &p1) == KIRA_XDG_OK);
    CHECK(tl.ping.pending);
    CHECK(!kira_xdg_toplevel_check_ping_timeout(&tl, 2000u));

    /* Wrong pong serial rejected */
    CHECK(kira_xdg_toplevel_handle_pong(&tl, p1 + 1u, 2050u) == KIRA_XDG_ERR_SERIAL_UNKNOWN);

    /* Valid pong records RTT */
    CHECK(kira_xdg_toplevel_handle_pong(&tl, p1, 2125u) == KIRA_XDG_OK);
    CHECK(!tl.ping.pending);
    CHECK(!tl.ping.unresponsive);
    CHECK(tl.ping.last_rtt_ms == 1125u);
    CHECK(tl.ping.pongs_received == 1u);

    /* Second ping times out */
    uint32_t p2 = 0u;
    CHECK(kira_xdg_toplevel_send_ping(&tl, 5000u, &p2) == KIRA_XDG_OK);
    CHECK(!kira_xdg_toplevel_check_ping_timeout(&tl, 6499u));
    CHECK(kira_xdg_toplevel_check_ping_timeout(&tl, 6500u));
    CHECK(tl.ping.unresponsive);
    CHECK(tl.ping.missed_pings == 1u);

    /* Late pong recovers responsiveness */
    CHECK(kira_xdg_toplevel_handle_pong(&tl, p2, 7000u) == KIRA_XDG_OK);
    CHECK(!tl.ping.unresponsive);
    CHECK(tl.ping.missed_pings == 0u);
    CHECK(tl.ping.last_rtt_ms == 2000u);
}

static void test_popup_constraint_solver(void) {
    kira_xdg_rect_t workarea = { 0, 32, 1920, 1048 }; /* 32px top bar */

    /* Case 1: Normal dropdown menu fits without adjustment */
    kira_xdg_rect_t parent = { 200, 100, 800, 600 };
    kira_xdg_positioner_t pos = {
        .anchor_rect = { 40, 30, 80, 24 },
        .size = { 200, 180 },
        .anchor = KIRA_XDG_ANCHOR_BOTTOM_LEFT,
        .gravity = KIRA_XDG_GRAVITY_BOTTOM_RIGHT,
        .constraint_adjustment = KIRA_XDG_CONSTRAINT_FLIP_X | KIRA_XDG_CONSTRAINT_FLIP_Y |
                                 KIRA_XDG_CONSTRAINT_SLIDE_X | KIRA_XDG_CONSTRAINT_SLIDE_Y,
        .offset_x = 0,
        .offset_y = 2,
        .reactive = true
    };
    kira_xdg_popup_placement_t res;
    CHECK(kira_xdg_position_popup(parent, &pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(res.global_rect.x == 240);
    CHECK(res.global_rect.y == 156);
    CHECK(res.global_rect.width == 200 && res.global_rect.height == 180);
    CHECK(!res.flipped_x && !res.flipped_y && !res.slid_x && !res.slid_y && !res.clipped);

    /* Case 2: Near bottom-right corner -> FLIP_X and FLIP_Y keep popup on screen */
    kira_xdg_rect_t corner_parent = { 1120, 480, 800, 600 };
    pos.anchor_rect = (kira_xdg_rect_t){ 700, 560, 80, 24 }; /* abs: (1820, 1040) */
    pos.size = (kira_xdg_size_t){ 220, 200 };
    pos.anchor = KIRA_XDG_ANCHOR_BOTTOM_RIGHT;
    pos.gravity = KIRA_XDG_GRAVITY_BOTTOM_RIGHT;
    pos.offset_x = 4;
    pos.offset_y = 4;
    CHECK(kira_xdg_position_popup(corner_parent, &pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(res.flipped_x && res.flipped_y);
    CHECK(!res.clipped);
    CHECK(res.global_rect.x >= workarea.x);
    CHECK(res.global_rect.y >= workarea.y);
    CHECK(res.global_rect.x + res.global_rect.width <= workarea.x + workarea.width);
    CHECK(res.global_rect.y + res.global_rect.height <= workarea.y + workarea.height);
    /* Flipped from BOTTOM_RIGHT -> TOP_LEFT: x = 1820 - 220 - 4 = 1596, y = 1040 - 200 - 4 = 836 */
    CHECK(res.global_rect.x == 1596);
    CHECK(res.global_rect.y == 836);

    /* Case 3: Flip alone cannot fit (wide popup near right edge), falls back to SLIDE_X */
    kira_xdg_rect_t edge_parent = { 0, 100, 1920, 400 };
    pos.anchor_rect = (kira_xdg_rect_t){ 1700, 10, 40, 20 };
    pos.size = (kira_xdg_size_t){ 1800, 120 };
    pos.anchor = KIRA_XDG_ANCHOR_BOTTOM_RIGHT;
    pos.gravity = KIRA_XDG_GRAVITY_BOTTOM_RIGHT;
    pos.constraint_adjustment = KIRA_XDG_CONSTRAINT_FLIP_X | KIRA_XDG_CONSTRAINT_SLIDE_X;
    pos.offset_x = 0;
    pos.offset_y = 0;
    CHECK(kira_xdg_position_popup(edge_parent, &pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(!res.flipped_x);
    CHECK(res.slid_x);
    CHECK(!res.clipped);
    CHECK(res.global_rect.x == 120);
    CHECK(res.global_rect.x + res.global_rect.width == 1920);

    /* Case 4: Tall popup exceeding workarea height with SLIDE_Y + RESIZE_Y */
    pos.anchor_rect = (kira_xdg_rect_t){ 100, 500, 60, 20 };
    pos.size = (kira_xdg_size_t){ 300, 1400 };
    pos.anchor = KIRA_XDG_ANCHOR_BOTTOM_LEFT;
    pos.gravity = KIRA_XDG_GRAVITY_BOTTOM_RIGHT;
    pos.constraint_adjustment = KIRA_XDG_CONSTRAINT_FLIP_Y | KIRA_XDG_CONSTRAINT_SLIDE_Y |
                                KIRA_XDG_CONSTRAINT_RESIZE_Y;
    CHECK(kira_xdg_position_popup(edge_parent, &pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(res.resized_y);
    CHECK(!res.clipped);
    CHECK(res.global_rect.y == workarea.y);
    CHECK(res.global_rect.height == workarea.height);

    /* Case 5: No constraint flags -> reports clipped = true */
    pos.anchor_rect = (kira_xdg_rect_t){ 1850, 950, 50, 20 };
    pos.size = (kira_xdg_size_t){ 200, 200 };
    pos.constraint_adjustment = KIRA_XDG_CONSTRAINT_NONE;
    CHECK(kira_xdg_position_popup(edge_parent, &pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(res.clipped);

    /* Case 6: Full xdg_popup lifecycle (init -> grab -> configure -> ack -> commit -> reposition -> dismiss) */
    pos.anchor_rect = (kira_xdg_rect_t){ 700, 560, 80, 24 };
    pos.size = (kira_xdg_size_t){ 220, 200 };
    pos.constraint_adjustment = KIRA_XDG_CONSTRAINT_FLIP_X | KIRA_XDG_CONSTRAINT_FLIP_Y |
                                KIRA_XDG_CONSTRAINT_SLIDE_X | KIRA_XDG_CONSTRAINT_SLIDE_Y;
    kira_xdg_popup_t popup;
    CHECK(kira_xdg_popup_init(&popup, 50u, 500u, 10u, false, &pos) == KIRA_XDG_OK);
    CHECK(kira_xdg_popup_grab(&popup, 77u) == KIRA_XDG_OK);
    CHECK(popup.grabbed && popup.grab_serial == 77u);

    uint32_t ps1 = 0u, ps2 = 0u;
    CHECK(kira_xdg_popup_configure(&popup, corner_parent, workarea, &ps1) == KIRA_XDG_OK);
    CHECK(kira_xdg_popup_commit(&popup, true) == KIRA_XDG_ERR_PROTOCOL);
    CHECK(kira_xdg_popup_ack_configure(&popup, ps1) == KIRA_XDG_OK);
    CHECK(kira_xdg_popup_commit(&popup, true) == KIRA_XDG_OK);
    CHECK(popup.lifecycle == KIRA_XDG_LIFECYCLE_MAPPED);
    CHECK(!popup.placement.clipped);

    /* Grab after map is a protocol error */
    CHECK(kira_xdg_popup_grab(&popup, 88u) == KIRA_XDG_ERR_PROTOCOL);

    /* Reposition with new token */
    pos.size = (kira_xdg_size_t){ 260, 180 };
    CHECK(kira_xdg_popup_reposition(&popup, &pos, corner_parent, workarea, 42u, &ps2) == KIRA_XDG_OK);
    CHECK(popup.reposition_token == 42u);
    CHECK(ps2 != ps1);
    CHECK(!popup.placement.clipped);
    CHECK(kira_xdg_popup_ack_configure(&popup, ps2) == KIRA_XDG_OK);
    CHECK(kira_xdg_popup_commit(&popup, true) == KIRA_XDG_OK);

    CHECK(kira_xdg_popup_dismiss(&popup) == KIRA_XDG_OK);
    CHECK(popup.dismissed && popup.lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED);
}

static void test_popup_overflow_and_constraint_mask(void) {
    kira_xdg_rect_t workarea = { 0, 32, 1920, 1048 };
    kira_xdg_popup_placement_t res;

    /* Invalid constraint_adjustment bits must be rejected cleanly */
    kira_xdg_positioner_t bad_pos = {
        .anchor_rect = { 10, 10, 40, 20 },
        .size = { 100, 80 },
        .anchor = KIRA_XDG_ANCHOR_BOTTOM_LEFT,
        .gravity = KIRA_XDG_GRAVITY_BOTTOM_RIGHT,
        .constraint_adjustment = (1u << 6), /* unknown bit outside KIRA_XDG_CONSTRAINT_ALL_MASK */
        .offset_x = 0,
        .offset_y = 0,
        .reactive = false
    };
    kira_xdg_rect_t normal_parent = { 100, 100, 600, 400 };
    CHECK(KIRA_XDG_CONSTRAINT_ALL_MASK == 0x3Fu);
    CHECK(kira_xdg_position_popup(normal_parent, &bad_pos, workarea, &res) == KIRA_XDG_ERR_INVALID);

    kira_xdg_popup_t popup;
    CHECK(kira_xdg_popup_init(&popup, 60u, 600u, 10u, false, &bad_pos) == KIRA_XDG_ERR_INVALID);

    bad_pos.constraint_adjustment = 0xFFFFFFFFu;
    CHECK(kira_xdg_position_popup(normal_parent, &bad_pos, workarea, &res) == KIRA_XDG_ERR_INVALID);

    /* Extreme INT32_MAX inputs without constraints: no signed overflow UB, clamped to INT32_MAX */
    kira_xdg_rect_t max_parent = { INT32_MAX, INT32_MAX, 100, 100 };
    kira_xdg_positioner_t extreme_pos = {
        .anchor_rect = { INT32_MAX, INT32_MAX, INT32_MAX, INT32_MAX },
        .size = { 200, 150 },
        .anchor = KIRA_XDG_ANCHOR_BOTTOM_RIGHT,
        .gravity = KIRA_XDG_GRAVITY_BOTTOM_RIGHT,
        .constraint_adjustment = KIRA_XDG_CONSTRAINT_NONE,
        .offset_x = INT32_MAX,
        .offset_y = INT32_MAX,
        .reactive = false
    };
    CHECK(kira_xdg_position_popup(max_parent, &extreme_pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(res.global_rect.x == INT32_MAX);
    CHECK(res.global_rect.y == INT32_MAX);
    CHECK(res.global_rect.width == 200 && res.global_rect.height == 150);
    CHECK(res.relative_rect.x == INT32_MAX);
    CHECK(res.relative_rect.y == INT32_MAX);
    CHECK(res.clipped);

    /* Extreme INT32_MAX inputs with ALL_MASK: slides cleanly into workarea without overflow */
    extreme_pos.constraint_adjustment = KIRA_XDG_CONSTRAINT_ALL_MASK;
    CHECK(kira_xdg_position_popup(max_parent, &extreme_pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(!res.clipped);
    CHECK(res.slid_x && res.slid_y);
    CHECK(res.global_rect.x == workarea.x + workarea.width - 200);
    CHECK(res.global_rect.y == workarea.y + workarea.height - 150);

    /* Extreme INT32_MIN inputs + FLIP_X/Y: negating INT32_MIN offset must not UB */
    kira_xdg_rect_t min_parent = { INT32_MIN, INT32_MIN, 100, 100 };
    kira_xdg_positioner_t min_pos = {
        .anchor_rect = { INT32_MIN, INT32_MIN, 0, 0 },
        .size = { 120, 90 },
        .anchor = KIRA_XDG_ANCHOR_TOP_LEFT,
        .gravity = KIRA_XDG_GRAVITY_TOP_LEFT,
        .constraint_adjustment = KIRA_XDG_CONSTRAINT_FLIP_X | KIRA_XDG_CONSTRAINT_FLIP_Y,
        .offset_x = INT32_MIN,
        .offset_y = INT32_MIN,
        .reactive = false
    };
    CHECK(kira_xdg_position_popup(min_parent, &min_pos, workarea, &res) == KIRA_XDG_OK);
    CHECK(res.global_rect.x == INT32_MIN);
    CHECK(res.global_rect.y == INT32_MIN);
    CHECK(res.clipped);
}

static void test_dialog_modal_subtree_and_system_trusted(void) {
    kira_xdg_toplevel_t tls[4];
    CHECK(kira_xdg_toplevel_init(&tls[0], 100u, 1000u, 2000u) == KIRA_XDG_OK); /* grandparent */
    CHECK(kira_xdg_toplevel_init(&tls[1], 101u, 1001u, 2000u) == KIRA_XDG_OK); /* child window of 100 */
    CHECK(kira_xdg_toplevel_init(&tls[2], 102u, 1002u, 2000u) == KIRA_XDG_OK); /* unrelated window */
    CHECK(kira_xdg_toplevel_init(&tls[3], 103u, 1003u, 2000u) == KIRA_XDG_OK); /* dialog */

    /* Zero-initialized modal flags */
    for (size_t i = 0u; i < 4u; i++) {
        CHECK(!tls[i].modal);
        CHECK(!tls[i].system_trusted);
    }

    CHECK(kira_xdg_toplevel_set_parent(&tls[1], 100u) == KIRA_XDG_OK);
    CHECK(kira_xdg_toplevel_set_parent(&tls[3], 101u) == KIRA_XDG_OK);

    /* Invalid / empty queries */
    bool sys_active = true;
    CHECK(kira_xdg_dialog_set_modal(NULL, true, false) == KIRA_XDG_ERR_INVALID);
    CHECK(!kira_xdg_subtree_blocked_by_modal(NULL, 4u, 100u, &sys_active));
    CHECK(!sys_active);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 0u, 100u, &sys_active));
    CHECK(!sys_active);

    /* Initially nothing is blocked */
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 100u, &sys_active));
    CHECK(!sys_active);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 101u, &sys_active));
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 102u, &sys_active));

    /* Parent-subtree modal blocking: dialog 103 -> parent 101 -> grandparent 100 */
    CHECK(kira_xdg_dialog_set_modal(&tls[3], true, false) == KIRA_XDG_OK);
    CHECK(tls[3].modal && !tls[3].system_trusted);
    CHECK(kira_xdg_subtree_blocked_by_modal(tls, 4u, 101u, &sys_active));
    CHECK(!sys_active);
    CHECK(kira_xdg_subtree_blocked_by_modal(tls, 4u, 100u, &sys_active));
    CHECK(!sys_active);
    /* Unrelated window and the modal dialog itself are not blocked */
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 102u, &sys_active));
    CHECK(!sys_active);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 103u, &sys_active));
    CHECK(!sys_active);

    /* system_trusted global modal blocking (works with NULL out param too) */
    CHECK(kira_xdg_dialog_set_modal(&tls[3], true, true) == KIRA_XDG_OK);
    CHECK(tls[3].modal && tls[3].system_trusted);
    CHECK(kira_xdg_subtree_blocked_by_modal(tls, 4u, 100u, &sys_active));
    CHECK(sys_active);
    CHECK(kira_xdg_subtree_blocked_by_modal(tls, 4u, 101u, NULL));
    CHECK(kira_xdg_subtree_blocked_by_modal(tls, 4u, 102u, &sys_active));
    CHECK(sys_active);
    /* Self is not blocked, but system_modal_active is still reported true */
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 103u, &sys_active));
    CHECK(sys_active);

    /* Unblocking on modal clear (also clears system_trusted) */
    CHECK(kira_xdg_dialog_set_modal(&tls[3], false, true) == KIRA_XDG_OK);
    CHECK(!tls[3].modal && !tls[3].system_trusted);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 100u, &sys_active));
    CHECK(!sys_active);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 101u, &sys_active));
    CHECK(!sys_active);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 102u, &sys_active));
    CHECK(!sys_active);

    /* Destroying an active modal dialog unblocks targets and rejects further modal calls */
    CHECK(kira_xdg_dialog_set_modal(&tls[3], true, true) == KIRA_XDG_OK);
    CHECK(kira_xdg_subtree_blocked_by_modal(tls, 4u, 102u, &sys_active) && sys_active);
    CHECK(kira_xdg_toplevel_destroy(&tls[3]) == KIRA_XDG_OK);
    CHECK(!tls[3].modal && !tls[3].system_trusted);
    CHECK(!kira_xdg_subtree_blocked_by_modal(tls, 4u, 102u, &sys_active));
    CHECK(!sys_active);
    CHECK(kira_xdg_dialog_set_modal(&tls[3], true, false) == KIRA_XDG_ERR_STATE);

    /* Built-in W29 selftest */
    CHECK(kira_xdg_dialog_w29_selftest() == 0);
}

int main(void) {
    test_toplevel_lifecycle_and_configure_ack();
    test_toplevel_constraints_and_states();
    test_ping_pong_timeout();
    test_popup_constraint_solver();
    test_popup_overflow_and_constraint_mask();
    test_dialog_modal_subtree_and_system_trusted();

    printf("PASS: test_wayland_xdg (%d checks)\n", g_checks);
    return 0;
}
