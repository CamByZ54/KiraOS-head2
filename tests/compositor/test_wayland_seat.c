#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <unistd.h>
#include "kira_wayland_seat.h"

#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int approx_eq(double a, double b) {
    return fabs(a - b) < 1e-6;
}

typedef struct {
    uint32_t cb_count;
    kira_seat_event_type_t last_type;
} test_cb_ctx_t;

static void test_event_cb(const kira_seat_event_t *ev, void *user_data) {
    test_cb_ctx_t *ctx = (test_cb_ctx_t *)user_data;
    ctx->cb_count++;
    ctx->last_type = ev->type;
}

static void test_capabilities_and_serials(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0",
                          KIRA_SEAT_CAP_POINTER | KIRA_SEAT_CAP_KEYBOARD) ==
           KIRA_SEAT_OK);
    assert(strcmp(seat.name, "seat0") == 0);
    assert(kira_seat_get_capabilities(&seat) ==
           (KIRA_SEAT_CAP_POINTER | KIRA_SEAT_CAP_KEYBOARD));

    /* Initial capability announcement event */
    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_CAPABILITIES);
    assert(ev.serial == 1U);
    assert(ev.data.caps.capabilities ==
           (KIRA_SEAT_CAP_POINTER | KIRA_SEAT_CAP_KEYBOARD));

    /* Touch calls must fail without TOUCH capability */
    assert(kira_seat_touch_down(&seat, 0, 10.0, 10.0, 100U) ==
           KIRA_SEAT_ERR_NO_CAP);

    /* Add TOUCH capability */
    assert(kira_seat_set_capabilities(&seat, KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_CAPABILITIES);
    assert(ev.serial == 2U);
    assert(ev.data.caps.capabilities == KIRA_SEAT_CAP_ALL);

    /* Monotonic serials & wrap-around skips 0 */
    uint32_t s1 = kira_seat_next_serial(&seat);
    uint32_t s2 = kira_seat_next_serial(&seat);
    assert(s2 > s1);
    seat.serial_counter = UINT32_MAX;
    assert(kira_seat_next_serial(&seat) == 1U);
    assert(kira_seat_last_serial(&seat) == 1U);
}

static void test_keyboard_focus_transitions(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    kira_seat_rect_t r1 = {0, 0, 800, 600};
    kira_seat_rect_t r2 = {800, 0, 800, 600};
    assert(kira_seat_register_surface(&seat, 10U, r1, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 20U, r2, 2, false) == KIRA_SEAT_OK);

    /* Focus surface 10 */
    assert(kira_seat_set_keyboard_focus(&seat, 10U) == KIRA_SEAT_OK);
    assert(kira_seat_get_keyboard_focus(&seat) == 10U);

    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_ENTER);
    assert(ev.surface_id == 10U);
    assert(ev.data.kbd_enter.key_count == 0U);
    uint32_t enter10_serial = ev.serial;

    /* Press W key (17) and Left Shift modifier */
    assert(kira_seat_keyboard_key(&seat, 17U, KIRA_SEAT_STATE_PRESSED, 100U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_keyboard_modifiers(&seat, 0x01U, 0U, 0U, 0U) ==
           KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    /* Switch keyboard focus 10 -> 20: flushes held key(17) -> LEAVE(10) -> ENTER(20) -> MODS */
    assert(kira_seat_set_keyboard_focus(&seat, 20U) == KIRA_SEAT_OK);
    assert(kira_seat_get_keyboard_focus(&seat) == 20U);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_KEY);
    assert(ev.surface_id == 10U);
    assert(ev.data.kbd_key.keycode == 17U);
    assert(ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_LEAVE);
    assert(ev.surface_id == 10U);
    uint32_t leave10_serial = ev.serial;
    assert(leave10_serial > enter10_serial);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_ENTER);
    assert(ev.surface_id == 20U);
    assert(ev.serial > leave10_serial);
    assert(ev.data.kbd_enter.key_count == 1U);
    assert(ev.data.kbd_enter.keys[0] == 17U);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_MODIFIERS);
    assert(ev.surface_id == 20U);
    assert(ev.data.kbd_mods.mods_depressed == 0x01U);

    /* Switching to same surface is a no-op */
    assert(kira_seat_set_keyboard_focus(&seat, 20U) == KIRA_SEAT_OK);
    assert(kira_seat_pending_events(&seat) == 0U);

    /* Clear focus to 0 */
    assert(kira_seat_set_keyboard_focus(&seat, 0U) == KIRA_SEAT_OK);
    assert(kira_seat_get_keyboard_focus(&seat) == 0U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_LEAVE);
    assert(ev.surface_id == 20U);
}

static void test_pointer_hit_test_and_local_transform(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    /* Background window (z=1) and overlapping foreground window (z=5) */
    kira_seat_rect_t bg = {100, 100, 600, 400};
    kira_seat_rect_t fg = {250, 200, 300, 200};
    kira_seat_rect_t hud = {250, 200, 300, 200};
    assert(kira_seat_register_surface(&seat, 1U, bg, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 2U, fg, 5, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 3U, hud, 10, false) == KIRA_SEAT_OK);
    /* HUD overlay is click-through */
    assert(kira_seat_set_surface_accepts_input(&seat, 3U, false) == KIRA_SEAT_OK);

    /* Move pointer onto background surface */
    assert(kira_seat_pointer_motion_abs(&seat, 150.5, 125.25, 10U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_focus(&seat) == 1U);

    double gx = 0.0, gy = 0.0, lx = 0.0, ly = 0.0;
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 150.5) && approx_eq(gy, 125.25));
    assert(approx_eq(lx, 50.5) && approx_eq(ly, 25.25));

    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_ENTER);
    assert(ev.surface_id == 1U);
    assert(approx_eq(ev.data.ptr_motion.surface_x, 50.5));
    assert(approx_eq(ev.data.ptr_motion.surface_y, 25.25));

    /* Move into overlapping region -> must hit surface 2 (skipping click-through 3) */
    assert(kira_seat_pointer_motion_abs(&seat, 300.0, 250.0, 20U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_focus(&seat) == 2U);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_LEAVE);
    assert(ev.surface_id == 1U);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_ENTER);
    assert(ev.surface_id == 2U);
    assert(approx_eq(ev.data.ptr_motion.surface_x, 50.0));
    assert(approx_eq(ev.data.ptr_motion.surface_y, 50.0));

    /* Further motion inside surface 2 emits PTR_MOTION with local coords */
    assert(kira_seat_pointer_motion_abs(&seat, 320.0, 260.0, 30U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_MOTION);
    assert(ev.surface_id == 2U);
    assert(approx_eq(ev.data.ptr_motion.surface_x, 70.0));
    assert(approx_eq(ev.data.ptr_motion.surface_y, 60.0));

    /* Pointer button and scroll axis */
    assert(kira_seat_pointer_button(&seat, 272U, KIRA_SEAT_STATE_PRESSED, 40U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_pointer_axis(&seat, KIRA_SEAT_AXIS_VERTICAL, -15.0, 45U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_BUTTON);
    assert(ev.data.ptr_button.button == 272U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_AXIS);
    assert(approx_eq(ev.data.ptr_axis.value, -15.0));
}

static void test_fps_pointer_lock_and_confinement(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    kira_seat_rect_t desktop = {0, 0, 1920, 1080};
    kira_seat_rect_t windowed = {100, 100, 800, 600};
    assert(kira_seat_register_surface(&seat, 100U, desktop, 10, true) ==
           KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 200U, windowed, 5, false) ==
           KIRA_SEAT_OK);

    /* Non-fullscreen surface cannot acquire FPS pointer lock */
    assert(kira_seat_set_keyboard_focus(&seat, 200U) == KIRA_SEAT_OK);
    assert(kira_seat_lock_pointer(&seat, 200U, KIRA_SEAT_CONSTRAINT_PERSISTENT) ==
           KIRA_SEAT_ERR_NOT_FULLSCREEN);

    /* Inactive fullscreen surface cannot lock until focused */
    assert(kira_seat_lock_pointer(&seat, 100U, KIRA_SEAT_CONSTRAINT_PERSISTENT) ==
           KIRA_SEAT_ERR_STATE);

    /* Focus fullscreen game surface 100 and lock pointer */
    assert(kira_seat_set_keyboard_focus(&seat, 100U) == KIRA_SEAT_OK);
    assert(kira_seat_pointer_motion_abs(&seat, 960.0, 540.0, 100U) ==
           KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    assert(kira_seat_lock_pointer(&seat, 100U, KIRA_SEAT_CONSTRAINT_PERSISTENT) ==
           KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_LOCKED);

    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_LOCKED);
    assert(ev.surface_id == 100U);

    /* Feed large raw FPS relative mouse deltas; virtual cursor must stay clamped */
    assert(kira_seat_pointer_motion_rel(&seat, 4500.5, -3200.25,
                                        4500.5, -3200.25, 123456ULL) ==
           KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_RELATIVE_MOTION);
    assert(ev.surface_id == 100U);
    assert(ev.time_usec == 123456ULL);
    assert(approx_eq(ev.data.ptr_rel.dx, 4500.5));
    assert(approx_eq(ev.data.ptr_rel.dy, -3200.25));
    assert(approx_eq(ev.data.ptr_rel.dx_unaccel, 4500.5));
    assert(approx_eq(ev.data.ptr_rel.dy_unaccel, -3200.25));

    double gx = 0.0, gy = 0.0, lx = 0.0, ly = 0.0;
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(gx >= 0.0 && gx <= 1919.0);
    assert(gy >= 0.0 && gy <= 1079.0);
    assert(kira_seat_get_pointer_focus(&seat) == 100U);

    /* Set cursor position hint before unlock */
    assert(kira_seat_set_cursor_position_hint(&seat, 100U, 500.0, 300.0) ==
           KIRA_SEAT_OK);
    assert(kira_seat_unlock_pointer(&seat) == KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_NORMAL);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_UNLOCKED);
    assert(ev.surface_id == 100U);

    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 500.0) && approx_eq(gy, 300.0));

    /* Now test pointer confinement inside a sub-rectangle of windowed surface 200 */
    kira_seat_clear_events(&seat);
    kira_seat_rect_t sub_rect = {50, 50, 200, 100}; /* Global: [150..349, 150..249] */
    assert(kira_seat_confine_pointer(&seat, 200U, &sub_rect,
                                     KIRA_SEAT_CONSTRAINT_ONESHOT) ==
           KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_CONFINED);

    /* Attempt to move far outside confinement rect */
    assert(kira_seat_pointer_motion_abs(&seat, 9999.0, -500.0, 200U) ==
           KIRA_SEAT_OK);
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 349.0));
    assert(approx_eq(gy, 150.0));
    assert(approx_eq(lx, 249.0));
    assert(approx_eq(ly, 50.0));

    /* Attempt relative move below min corner */
    assert(kira_seat_pointer_motion_rel(&seat, -999.0, 999.0,
                                        -999.0, 999.0, 250000ULL) ==
           KIRA_SEAT_OK);
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 150.0));
    assert(approx_eq(gy, 249.0));

    /* Unlock confinement */
    kira_seat_clear_events(&seat);
    assert(kira_seat_unlock_pointer(&seat) == KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_NORMAL);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_UNCONFINED);
    assert(ev.surface_id == 200U);
}

static void test_multitouch_10_fingers(void) {
    kira_seat_t seat;
    test_cb_ctx_t cb_ctx = {0U, KIRA_SEAT_EVENT_NONE};
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    kira_seat_set_event_callback(&seat, test_event_cb, &cb_ctx);
    kira_seat_clear_events(&seat);

    kira_seat_rect_t left = {0, 0, 500, 800};
    kira_seat_rect_t right = {500, 0, 500, 800};
    assert(kira_seat_register_surface(&seat, 301U, left, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 302U, right, 1, false) == KIRA_SEAT_OK);

    /* Invalid slot IDs rejected */
    assert(kira_seat_touch_down(&seat, -1, 10.0, 10.0, 1U) ==
           KIRA_SEAT_ERR_INVALID_ARG);
    assert(kira_seat_touch_down(&seat, 10, 10.0, 10.0, 1U) ==
           KIRA_SEAT_ERR_INVALID_ARG);

    /* Place all 10 fingers simultaneously (0..4 on left, 5..9 on right) */
    for (int32_t i = 0; i < (int32_t)KIRA_SEAT_MAX_TOUCH_SLOTS; ++i) {
        double gx = (i < 5) ? (50.0 + (double)i * 40.0)
                            : (550.0 + (double)(i - 5) * 40.0);
        double gy = 100.0 + (double)i * 20.0;
        assert(kira_seat_touch_down(&seat, i, gx, gy, (uint32_t)(100 + i)) ==
               KIRA_SEAT_OK);
    }
    assert(kira_seat_touch_active_count(&seat) == 10U);
    assert(kira_seat_touch_frame(&seat) == KIRA_SEAT_OK);
    assert(cb_ctx.last_type == KIRA_SEAT_EVENT_TOUCH_FRAME);

    /* Duplicate touch_down on active slot fails */
    assert(kira_seat_touch_down(&seat, 3, 100.0, 100.0, 120U) ==
           KIRA_SEAT_ERR_EXISTS);

    /* Move finger 7 (grabbed on surface 302) across to x=450 -> local_x = -50 */
    kira_seat_clear_events(&seat);
    assert(kira_seat_touch_motion(&seat, 7, 450.0, 300.0, 200U) == KIRA_SEAT_OK);
    kira_seat_touch_slot_t slot7;
    assert(kira_seat_touch_get_slot(&seat, 7, &slot7) == KIRA_SEAT_OK);
    assert(slot7.active);
    assert(slot7.surface_id == 302U);
    assert(approx_eq(slot7.surface_x, -50.0));
    assert(approx_eq(slot7.surface_y, 300.0));

    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_TOUCH_MOTION);
    assert(ev.surface_id == 302U);
    assert(ev.data.touch.slot_id == 7);
    assert(approx_eq(ev.data.touch.surface_x, -50.0));

    /* Lift fingers 0 and 9 */
    assert(kira_seat_touch_up(&seat, 0, 210U) == KIRA_SEAT_OK);
    assert(kira_seat_touch_up(&seat, 9, 211U) == KIRA_SEAT_OK);
    assert(kira_seat_touch_active_count(&seat) == 8U);

    /* Global cancel clears remaining 8 fingers and emits 1 CANCEL per surface */
    kira_seat_clear_events(&seat);
    assert(kira_seat_touch_cancel(&seat) == KIRA_SEAT_OK);
    assert(kira_seat_touch_active_count(&seat) == 0U);
    assert(kira_seat_pending_events(&seat) == 2U);

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_TOUCH_CANCEL);
    assert(ev.surface_id == 301U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_TOUCH_CANCEL);
    assert(ev.surface_id == 302U);
}

static void test_surface_teardown_cleans_focus_and_lock(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);

    kira_seat_rect_t fs = {0, 0, 1920, 1080};
    assert(kira_seat_register_surface(&seat, 500U, fs, 1, true) == KIRA_SEAT_OK);
    assert(kira_seat_set_keyboard_focus(&seat, 500U) == KIRA_SEAT_OK);
    assert(kira_seat_lock_pointer(&seat, 500U, KIRA_SEAT_CONSTRAINT_PERSISTENT) ==
           KIRA_SEAT_OK);
    assert(kira_seat_touch_down(&seat, 0, 100.0, 100.0, 50U) == KIRA_SEAT_OK);

    /* Unregistering surface must unlock pointer, clear kbd/ptr focus, cancel touch */
    assert(kira_seat_unregister_surface(&seat, 500U) == KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_NORMAL);
    assert(kira_seat_get_keyboard_focus(&seat) == 0U);
    assert(kira_seat_get_pointer_focus(&seat) == 0U);
    assert(kira_seat_touch_active_count(&seat) == 0U);
}


static void test_zeroed_modifier_kbd_enter(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    kira_seat_rect_t r1 = {0, 0, 800, 600};
    kira_seat_rect_t r2 = {800, 0, 800, 600};
    assert(kira_seat_register_surface(&seat, 10U, r1, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 20U, r2, 2, false) == KIRA_SEAT_OK);

    /* Initial focus with zero modifiers must still emit KBD_MODIFIERS */
    assert(kira_seat_set_keyboard_focus(&seat, 10U) == KIRA_SEAT_OK);
    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_ENTER && ev.surface_id == 10U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_MODIFIERS && ev.surface_id == 10U);
    assert(ev.data.kbd_mods.mods_depressed == 0U);
    assert(ev.data.kbd_mods.mods_latched == 0U);
    assert(ev.data.kbd_mods.mods_locked == 0U);
    assert(ev.data.kbd_mods.group == 0U);

    /* Hold Ctrl on surface 10, switch to 20, release Ctrl while unfocused on 10 */
    assert(kira_seat_keyboard_modifiers(&seat, 0x04U, 0U, 0U, 0U) == KIRA_SEAT_OK);
    assert(kira_seat_set_keyboard_focus(&seat, 20U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_modifiers(&seat, 0U, 0U, 0U, 0U) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    /* Regaining focus on surface 10 must emit zeroed KBD_MODIFIERS */
    assert(kira_seat_set_keyboard_focus(&seat, 10U) == KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_LEAVE && ev.surface_id == 20U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_ENTER && ev.surface_id == 10U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_MODIFIERS && ev.surface_id == 10U);
    assert(ev.data.kbd_mods.mods_depressed == 0U);
    assert(ev.data.kbd_mods.mods_latched == 0U);
    assert(ev.data.kbd_mods.mods_locked == 0U);
    assert(ev.data.kbd_mods.group == 0U);
}

static void test_accepts_input_false_revokes_all(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);

    kira_seat_rect_t fs = {0, 0, 1920, 1080};
    assert(kira_seat_register_surface(&seat, 601U, fs, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 600U, fs, 10, true) == KIRA_SEAT_OK);

    assert(kira_seat_set_keyboard_focus(&seat, 600U) == KIRA_SEAT_OK);
    assert(kira_seat_pointer_motion_abs(&seat, 500.0, 500.0, 10U) == KIRA_SEAT_OK);
    assert(kira_seat_lock_pointer(&seat, 600U, KIRA_SEAT_CONSTRAINT_PERSISTENT) ==
           KIRA_SEAT_OK);
    assert(kira_seat_touch_down(&seat, 0, 100.0, 100.0, 20U) == KIRA_SEAT_OK);
    assert(kira_seat_touch_down(&seat, 1, 200.0, 200.0, 21U) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    /* Setting accepts_input=false must revoke kbd focus, pointer lock, touch, ptr focus */
    assert(kira_seat_set_surface_accepts_input(&seat, 600U, false) == KIRA_SEAT_OK);
    assert(kira_seat_get_keyboard_focus(&seat) == 0U);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_NORMAL);
    assert(kira_seat_touch_active_count(&seat) == 0U);
    assert(kira_seat_get_pointer_focus(&seat) == 601U);

    bool saw_unlocked = false, saw_kbd_leave = false, saw_touch_cancel = false;
    bool saw_ptr_leave = false, saw_ptr_enter_bg = false;
    kira_seat_event_t ev;
    while (kira_seat_poll_event(&seat, &ev)) {
        if (ev.type == KIRA_SEAT_EVENT_PTR_UNLOCKED && ev.surface_id == 600U) {
            saw_unlocked = true;
        } else if (ev.type == KIRA_SEAT_EVENT_KBD_LEAVE && ev.surface_id == 600U) {
            saw_kbd_leave = true;
        } else if (ev.type == KIRA_SEAT_EVENT_TOUCH_CANCEL && ev.surface_id == 600U) {
            saw_touch_cancel = true;
        } else if (ev.type == KIRA_SEAT_EVENT_PTR_LEAVE && ev.surface_id == 600U) {
            saw_ptr_leave = true;
        } else if (ev.type == KIRA_SEAT_EVENT_PTR_ENTER && ev.surface_id == 601U) {
            saw_ptr_enter_bg = true;
        }
    }
    assert(saw_unlocked && saw_kbd_leave && saw_touch_cancel);
    assert(saw_ptr_leave && saw_ptr_enter_bg);

    /* Also verify CONFINED constraint is revoked on accepts_input=false */
    assert(kira_seat_confine_pointer(&seat, 601U, NULL,
                                     KIRA_SEAT_CONSTRAINT_ONESHOT) == KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_CONFINED);
    kira_seat_clear_events(&seat);

    assert(kira_seat_set_surface_accepts_input(&seat, 601U, false) == KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_NORMAL);
    assert(kira_seat_get_pointer_focus(&seat) == 0U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_UNCONFINED && ev.surface_id == 601U);
}

static void test_confined_surface_move_resize_reclamp(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);

    kira_seat_rect_t initial = {100, 100, 400, 300};
    assert(kira_seat_register_surface(&seat, 700U, initial, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_pointer_motion_abs(&seat, 450.0, 350.0, 10U) == KIRA_SEAT_OK);
    assert(kira_seat_confine_pointer(&seat, 700U, NULL,
                                     KIRA_SEAT_CONSTRAINT_PERSISTENT) == KIRA_SEAT_OK);

    /* Move and shrink full-surface confined window */
    kira_seat_rect_t moved = {600, 500, 200, 150};
    assert(kira_seat_update_surface(&seat, 700U, moved, 1, true, false) ==
           KIRA_SEAT_OK);
    assert(seat.ptr_constraint.confine_rect_global.x == 600);
    assert(seat.ptr_constraint.confine_rect_global.y == 500);
    assert(seat.ptr_constraint.confine_rect_global.width == 200);
    assert(seat.ptr_constraint.confine_rect_global.height == 150);

    double gx = 0.0, gy = 0.0, lx = 0.0, ly = 0.0;
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 600.0) && approx_eq(gy, 500.0));
    assert(approx_eq(lx, 0.0) && approx_eq(ly, 0.0));
    assert(kira_seat_unlock_pointer(&seat) == KIRA_SEAT_OK);

    /* Sub-rectangle confinement re-clamp on move + shrink */
    assert(kira_seat_register_surface(&seat, 701U, initial, 2, false) == KIRA_SEAT_OK);
    kira_seat_rect_t sub = {50, 50, 200, 100};
    assert(kira_seat_confine_pointer(&seat, 701U, &sub,
                                     KIRA_SEAT_CONSTRAINT_PERSISTENT) == KIRA_SEAT_OK);
    assert(kira_seat_pointer_motion_abs(&seat, 349.0, 249.0, 20U) == KIRA_SEAT_OK);

    kira_seat_rect_t shrunk = {300, 200, 150, 120};
    assert(kira_seat_update_surface(&seat, 701U, shrunk, 2, true, false) ==
           KIRA_SEAT_OK);
    assert(seat.ptr_constraint.confine_rect_global.x == 350);
    assert(seat.ptr_constraint.confine_rect_global.y == 250);
    assert(seat.ptr_constraint.confine_rect_global.width == 100);
    assert(seat.ptr_constraint.confine_rect_global.height == 70);

    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 350.0) && approx_eq(gy, 250.0));
    assert(approx_eq(lx, 50.0) && approx_eq(ly, 50.0));

    /* Shrinking smaller than local sub-rect offset cleanly releases confinement */
    kira_seat_rect_t tiny = {300, 200, 40, 40};
    assert(kira_seat_update_surface(&seat, 701U, tiny, 2, true, false) ==
           KIRA_SEAT_OK);
    assert(kira_seat_get_pointer_mode(&seat) == KIRA_SEAT_PTR_MODE_NORMAL);
}

static void test_repeat_info_and_button_mask(void) {
    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);

    /* Repeat info configuration & validation */
    assert(kira_seat_set_repeat_info(&seat, 30, 400) == KIRA_SEAT_OK);
    assert(seat.kbd_repeat_rate == 30 && seat.kbd_repeat_delay == 400);
    assert(kira_seat_set_repeat_info(&seat, 0, 0) == KIRA_SEAT_OK);
    assert(seat.kbd_repeat_rate == 0 && seat.kbd_repeat_delay == 0);
    assert(kira_seat_set_repeat_info(&seat, -1, 400) == KIRA_SEAT_ERR_INVALID_ARG);
    assert(kira_seat_set_repeat_info(&seat, 30, -5) == KIRA_SEAT_ERR_INVALID_ARG);
    assert(kira_seat_set_repeat_info(NULL, 30, 400) == KIRA_SEAT_ERR_INVALID_ARG);

    /* KIRA_SEAT_STATE_REPEAT preserves pressed_keys and emits REPEAT event */
    kira_seat_rect_t r = {0, 0, 800, 600};
    assert(kira_seat_register_surface(&seat, 800U, r, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_set_keyboard_focus(&seat, 800U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_key(&seat, 30U, KIRA_SEAT_STATE_PRESSED, 100U) ==
           KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    assert(kira_seat_keyboard_key(&seat, 30U, KIRA_SEAT_STATE_REPEAT, 150U) ==
           KIRA_SEAT_OK);
    assert(seat.pressed_key_count == 1U);
    assert(seat.pressed_keys[0] == 30U);
    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_KEY);
    assert(ev.data.kbd_key.keycode == 30U);
    assert(ev.data.kbd_key.state == KIRA_SEAT_STATE_REPEAT);

    /* Pointer button bitmask & popcount sync */
    assert(kira_seat_pointer_motion_abs(&seat, 100.0, 100.0, 160U) == KIRA_SEAT_OK);
    assert(kira_seat_pointer_button(&seat, 272U, KIRA_SEAT_STATE_PRESSED, 170U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_pointer_button(&seat, 272U, KIRA_SEAT_STATE_PRESSED, 171U) ==
           KIRA_SEAT_OK);
    assert(seat.ptr_button_mask == 1ULL);
    assert(seat.ptr_pressed_buttons == 1U);

    /* Releasing unpressed BTN_RIGHT must not decrement pressed count */
    assert(kira_seat_pointer_button(&seat, 273U, KIRA_SEAT_STATE_RELEASED, 172U) ==
           KIRA_SEAT_OK);
    assert(seat.ptr_button_mask == 1ULL);
    assert(seat.ptr_pressed_buttons == 1U);

    assert(kira_seat_pointer_button(&seat, 273U, KIRA_SEAT_STATE_PRESSED, 173U) ==
           KIRA_SEAT_OK);
    assert(kira_seat_pointer_button(&seat, 274U, KIRA_SEAT_STATE_PRESSED, 174U) ==
           KIRA_SEAT_OK);
    assert(seat.ptr_button_mask == 0x7ULL);
    assert(seat.ptr_pressed_buttons == 3U);

    assert(kira_seat_pointer_button(&seat, 272U, KIRA_SEAT_STATE_RELEASED, 175U) ==
           KIRA_SEAT_OK);
    assert(seat.ptr_button_mask == 0x6ULL);
    assert(seat.ptr_pressed_buttons == 2U);

    /* Removing pointer/keyboard capabilities clears mask and rejects repeat_info */
    assert(kira_seat_set_capabilities(&seat, KIRA_SEAT_CAP_TOUCH) == KIRA_SEAT_OK);
    assert(seat.ptr_button_mask == 0ULL);
    assert(seat.ptr_pressed_buttons == 0U);
    assert(kira_seat_set_repeat_info(&seat, 25, 600) == KIRA_SEAT_ERR_NO_CAP);
}

static void test_w29_pointer_warp(void) {
    assert(kira_seat_warp_w29_selftest() == 0);

    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    kira_seat_rect_t win = {50, 75, 640, 480};
    assert(kira_seat_register_surface(&seat, 901U, win, 1, false) == KIRA_SEAT_OK);

    /* Move pointer into surface 901 and verify ptr_enter_serial matches PTR_ENTER */
    assert(kira_seat_pointer_motion_abs(&seat, 100.0, 125.0, 10U) == KIRA_SEAT_OK);
    kira_seat_event_t ev;
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_ENTER);
    assert(ev.surface_id == 901U);
    assert(ev.serial != 0U);
    assert(seat.ptr_enter_serial == ev.serial);
    uint32_t enter_serial = ev.serial;

    /* System modal blocks pointer warp with -EACCES and leaves coords unchanged */
    assert(kira_seat_warp_pointer(&seat, 901U, 300 << 8, 200 << 8,
                                  enter_serial, true) == -EACCES);
    double gx = 0.0, gy = 0.0, lx = 0.0, ly = 0.0;
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 100.0) && approx_eq(gy, 125.0));
    assert(approx_eq(lx, 50.0) && approx_eq(ly, 50.0));

    /* Boundary checks: (0, 0) and (639, 479) succeed; (640, 0) and (-1, 0) fail */
    assert(kira_seat_warp_pointer(&seat, 901U, 0, 0, enter_serial, false) == 0);
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(gx, 50.0) && approx_eq(gy, 75.0));
    assert(approx_eq(lx, 0.0) && approx_eq(ly, 0.0));

    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_PTR_MOTION);
    assert(ev.surface_id == 901U);
    assert(approx_eq(ev.data.ptr_motion.surface_x, 0.0));
    assert(approx_eq(ev.data.ptr_motion.surface_y, 0.0));

    assert(kira_seat_warp_pointer(&seat, 901U, (639 << 8) + 192, (479 << 8) + 128,
                                  enter_serial, false) == 0);
    kira_seat_get_pointer_pos(&seat, &gx, &gy, &lx, &ly);
    assert(approx_eq(lx, 639.75) && approx_eq(ly, 479.5));
    assert(approx_eq(gx, 689.75) && approx_eq(gy, 554.5));

    assert(kira_seat_warp_pointer(&seat, 901U, 640 << 8, 0,
                                  enter_serial, false) == -EINVAL);
    assert(kira_seat_warp_pointer(&seat, 901U, 0, 480 << 8,
                                  enter_serial, false) == -EINVAL);
    assert(kira_seat_warp_pointer(&seat, 901U, -1, 0,
                                  enter_serial, false) == -EINVAL);

    /* Leaving surface clears ptr_enter_serial and rejects subsequent warps */
    assert(kira_seat_pointer_motion_abs(&seat, 10.0, 10.0, 20U) == KIRA_SEAT_OK);
    assert(seat.ptr_focus_surface == 0U);
    assert(seat.ptr_enter_serial == 0U);
    assert(kira_seat_warp_pointer(&seat, 901U, 10 << 8, 10 << 8,
                                  enter_serial, false) == -EINVAL);
}


static void test_w29_freeform_escape_and_flush(void) {
    assert(kira_seat_freeform_w29_selftest() == 0);

    kira_seat_t seat;
    assert(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK);
    assert(seat.host_escape_mask == KIRA_SEAT_ESC_DEFAULT);
    assert(seat.held_keys_bitmap[0] == 0ULL);
    assert(seat.held_keys_bitmap[1] == 0ULL);

    /* Host escape checks across all 4 default categories */
    assert(kira_seat_is_host_escape(&seat, 125U, 0U));
    assert(kira_seat_is_host_escape(&seat, 126U, 0U));
    assert(kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_SUPER));
    assert(kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT));
    assert(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_SHIFT));
    assert(kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT));
    assert(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_CTRL));
    assert(kira_seat_is_host_escape(&seat, 30U,
                                    KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT));
    assert(!kira_seat_is_host_escape(&seat, 30U, KIRA_SEAT_MOD_CTRL));
    assert(!kira_seat_is_host_escape(&seat, 30U, KIRA_SEAT_MOD_ALT));
    assert(!kira_seat_is_host_escape(&seat, 17U, 0U));

    /* Masking individual escape categories */
    kira_seat_set_host_escape_mask(&seat, KIRA_SEAT_ESC_SUPER | KIRA_SEAT_ESC_ALT_TAB);
    assert(kira_seat_is_host_escape(&seat, 125U, 0U));
    assert(kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT));
    assert(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT));
    assert(!kira_seat_is_host_escape(&seat, 30U,
                                     KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT));

    kira_seat_set_host_escape_mask(&seat, 0U);
    assert(!kira_seat_is_host_escape(&seat, 125U, KIRA_SEAT_MOD_SUPER));
    assert(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT));
    kira_seat_set_host_escape_mask(&seat, KIRA_SEAT_ESC_DEFAULT);

    /* Direct held-keys bitmap tracking across 0..127 and explicit flush */
    kira_seat_rect_t freeform = {100, 100, 900, 600};
    kira_seat_rect_t desktop = {0, 0, 1920, 1080};
    assert(kira_seat_register_surface(&seat, 950U, freeform, 5, false) == KIRA_SEAT_OK);
    assert(kira_seat_register_surface(&seat, 951U, desktop, 1, false) == KIRA_SEAT_OK);
    assert(kira_seat_set_keyboard_focus(&seat, 950U) == KIRA_SEAT_OK);

    assert(kira_seat_keyboard_key(&seat, 0U, KIRA_SEAT_STATE_PRESSED, 10U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_key(&seat, 63U, KIRA_SEAT_STATE_PRESSED, 11U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_key(&seat, 64U, KIRA_SEAT_STATE_PRESSED, 12U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_key(&seat, 127U, KIRA_SEAT_STATE_PRESSED, 13U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_key(&seat, 128U, KIRA_SEAT_STATE_PRESSED, 14U) == KIRA_SEAT_OK);
    /* Release key 63 before flush */
    assert(kira_seat_keyboard_key(&seat, 63U, KIRA_SEAT_STATE_RELEASED, 15U) == KIRA_SEAT_OK);
    assert((seat.held_keys_bitmap[0] & (1ULL << 63U)) == 0ULL);

    kira_seat_clear_events(&seat);
    size_t flushed = kira_seat_flush_held_keys(&seat, 950U, 555U);
    assert(flushed == 3U);
    assert(seat.held_keys_bitmap[0] == 0ULL);
    assert(seat.held_keys_bitmap[1] == 0ULL);

    kira_seat_event_t ev;
    uint32_t expected_keys[3] = {0U, 64U, 127U};
    for (size_t i = 0U; i < 3U; ++i) {
        assert(kira_seat_poll_event(&seat, &ev));
        assert(ev.type == KIRA_SEAT_EVENT_KBD_KEY);
        assert(ev.surface_id == 950U);
        assert(ev.time_ms == 555U);
        assert(ev.data.kbd_key.keycode == expected_keys[i]);
        assert(ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED);
    }
    assert(kira_seat_flush_held_keys(&seat, 950U, 556U) == 0U);
    assert(kira_seat_pending_events(&seat) == 0U);

    /* Focus switch & surface destroy flush held keys right before KBD_LEAVE */
    assert(kira_seat_keyboard_key(&seat, 17U, KIRA_SEAT_STATE_PRESSED, 600U) == KIRA_SEAT_OK);
    assert(kira_seat_keyboard_key(&seat, 31U, KIRA_SEAT_STATE_PRESSED, 601U) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);

    assert(kira_seat_set_keyboard_focus(&seat, 951U) == KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_KEY && ev.surface_id == 950U &&
           ev.data.kbd_key.keycode == 17U && ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_KEY && ev.surface_id == 950U &&
           ev.data.kbd_key.keycode == 31U && ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_LEAVE && ev.surface_id == 950U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_ENTER && ev.surface_id == 951U);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_MODIFIERS && ev.surface_id == 951U);

    /* Destroy focused surface 951 while holding key 57 (Space) */
    assert(kira_seat_keyboard_key(&seat, 57U, KIRA_SEAT_STATE_PRESSED, 700U) == KIRA_SEAT_OK);
    kira_seat_clear_events(&seat);
    assert(kira_seat_unregister_surface(&seat, 951U) == KIRA_SEAT_OK);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_KEY && ev.surface_id == 951U &&
           ev.data.kbd_key.keycode == 57U && ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED);
    assert(kira_seat_poll_event(&seat, &ev));
    assert(ev.type == KIRA_SEAT_EVENT_KBD_LEAVE && ev.surface_id == 951U);
}


static void test_winsta_isolation_and_dead_pid_reclaim(void) {
    kira_winsta_ctx_t ctx;
    kira_winsta_init(&ctx);

    /* UIPI: DEFAULT cannot inject into SECURE; NOIO blocked everywhere */
    assert(!kira_winsta_uipi_allow(KIRA_WINSTA_DEFAULT, KIRA_WINSTA_SECURE));
    assert(kira_winsta_uipi_allow(KIRA_WINSTA_SECURE, KIRA_WINSTA_SECURE));
    assert(kira_winsta_uipi_allow(KIRA_WINSTA_SECURE, KIRA_WINSTA_DEFAULT));
    assert(!kira_winsta_uipi_allow(KIRA_WINSTA_NOIO, KIRA_WINSTA_DEFAULT));

    /* Per-tier clipboard isolation */
    assert(kira_winsta_clip_update(&ctx, KIRA_WINSTA_DEFAULT) == 0);
    assert(ctx.clip_epoch[KIRA_WINSTA_DEFAULT] == 1ULL);
    assert(ctx.clip_epoch[KIRA_WINSTA_SECURE] == 0ULL);
    assert(kira_winsta_clip_allow(&ctx, KIRA_WINSTA_SECURE, KIRA_WINSTA_DEFAULT) == -EACCES);
    assert(kira_winsta_clip_allow(&ctx, KIRA_WINSTA_DEFAULT, KIRA_WINSTA_SECURE) == -EACCES);
    assert(kira_winsta_clip_allow(&ctx, KIRA_WINSTA_DEFAULT, KIRA_WINSTA_DEFAULT) == 0);

    /* Live PID holds lock cleanly; another PID gets -EBUSY */
    assert(kira_winsta_acquire_secure_input(&ctx, (int32_t)getpid(), 501U) == 0);
    assert(kira_winsta_reclaim_if_dead(&ctx) == 0);
    assert(kira_winsta_acquire_secure_input(&ctx, (int32_t)getpid() + 1, 502U) == -EBUSY);

    /* Dead PID lease auto-reclaims + fail-closed blanks */
    kira_winsta_init(&ctx);
    assert(kira_winsta_acquire_secure_input(&ctx, 999999, 601U) == 0);
    assert(kira_winsta_reclaim_if_dead(&ctx) == 1);
    assert(!ctx.secure_input_active);
    assert(ctx.blanked_fail_closed);
    assert(ctx.active_tier == KIRA_WINSTA_DEFAULT);
    assert(ctx.reclaim_count == 1U);
    assert(kira_winsta_selftest() == 0);
}

int main(void) {
    test_capabilities_and_serials();
    test_keyboard_focus_transitions();
    test_pointer_hit_test_and_local_transform();
    test_fps_pointer_lock_and_confinement();
    test_multitouch_10_fingers();
    test_surface_teardown_cleans_focus_and_lock();
    test_zeroed_modifier_kbd_enter();
    test_accepts_input_false_revokes_all();
    test_confined_surface_move_resize_reclamp();
    test_repeat_info_and_button_mask();
    test_w29_pointer_warp();
    test_w29_freeform_escape_and_flush();
    test_winsta_isolation_and_dead_pid_reclaim();

    printf("PASS: test_wayland_seat (caps, serials, kbd/ptr focus, FPS lock/confine, 10-finger touch, W15 regressions, W29 M2 pointer-warp, W29 M5 freeform-escape-flush)\n");
    return 0;
}
