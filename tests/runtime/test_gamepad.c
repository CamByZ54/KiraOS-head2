#include "kira_gamepad.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static float abs_f(float x) {
    return (x < 0.0f) ? -x : x;
}

#define EXPECT_TRUE(cond) do { \
    if (cond) { \
        ++g_pass; \
    } else { \
        ++g_fail; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

#define EXPECT_EQ_U32(a, b) do { \
    uint32_t _a = (uint32_t)(a); \
    uint32_t _b = (uint32_t)(b); \
    if (_a == _b) { \
        ++g_pass; \
    } else { \
        ++g_fail; \
        fprintf(stderr, "FAIL [%s:%d]: %s (0x%08X) != %s (0x%08X)\n", \
                __FILE__, __LINE__, #a, _a, #b, _b); \
    } \
} while (0)

#define EXPECT_NEAR(a, b, eps) do { \
    float _a = (float)(a); \
    float _b = (float)(b); \
    if (abs_f(_a - _b) <= (float)(eps)) { \
        ++g_pass; \
    } else { \
        ++g_fail; \
        fprintf(stderr, "FAIL [%s:%d]: %s (%.6f) != %s (%.6f) within %.6f\n", \
                __FILE__, __LINE__, #a, (double)_a, #b, (double)_b, (double)(eps)); \
    } \
} while (0)

static void test_radial_stick_deadzone_and_clamping(void) {
    kira_gp_stick_config_t cfg = {
        .inner_deadzone = 0.20f,
        .outer_threshold = 0.90f,
        .response_curve = KIRA_GP_CURVE_LINEAR,
        .invert_x = false,
        .invert_y = false
    };

    /* Origin -> zero */
    kira_gp_stick_t s0 = kira_gp_process_stick(0.0f, 0.0f, &cfg);
    EXPECT_NEAR(s0.x, 0.0f, 1e-6f);
    EXPECT_NEAR(s0.y, 0.0f, 1e-6f);
    EXPECT_NEAR(s0.magnitude, 0.0f, 1e-6f);

    /* Inside radial deadzone: (0.12, 0.15) has r = sqrt(0.0369) ~= 0.192 < 0.20 */
    kira_gp_stick_t s_in = kira_gp_process_stick(0.12f, 0.15f, &cfg);
    EXPECT_NEAR(s_in.x, 0.0f, 1e-6f);
    EXPECT_NEAR(s_in.y, 0.0f, 1e-6f);
    EXPECT_NEAR(s_in.magnitude, 0.0f, 1e-6f);

    /* Midpoint between inner (0.20) and outer (0.90) is r = 0.55 -> mag = 0.50 */
    kira_gp_stick_t s_mid = kira_gp_process_stick(0.55f, 0.0f, &cfg);
    EXPECT_NEAR(s_mid.x, 0.50f, 1e-4f);
    EXPECT_NEAR(s_mid.y, 0.0f, 1e-6f);
    EXPECT_NEAR(s_mid.magnitude, 0.50f, 1e-4f);

    /* Diagonal outer-ring clamp: (1.0, 1.0) has r = sqrt(2) > 0.90 -> clamped to unit circle */
    kira_gp_stick_t s_diag = kira_gp_process_stick(1.0f, 1.0f, &cfg);
    EXPECT_NEAR(s_diag.magnitude, 1.0f, 1e-5f);
    EXPECT_NEAR(s_diag.x, 0.70710678f, 1e-4f);
    EXPECT_NEAR(s_diag.y, 0.70710678f, 1e-4f);

    /* Quadratic curve + Y inversion */
    cfg.response_curve = KIRA_GP_CURVE_QUADRATIC;
    cfg.invert_y = true;
    kira_gp_stick_t s_quad = kira_gp_process_stick(0.0f, 0.55f, &cfg);
    EXPECT_NEAR(s_quad.magnitude, 0.25f, 1e-4f);
    EXPECT_NEAR(s_quad.x, 0.0f, 1e-6f);
    EXPECT_NEAR(s_quad.y, -0.25f, 1e-4f);
}

static void test_trigger_response_curves(void) {
    kira_gp_trigger_config_t cfg = {
        .inner_deadzone = 0.10f,
        .outer_threshold = 0.90f,
        .digital_threshold = 0.50f,
        .curve = KIRA_GP_CURVE_LINEAR
    };

    /* Below deadzone */
    kira_gp_trigger_t t0 = kira_gp_process_trigger(0.08f, &cfg);
    EXPECT_NEAR(t0.value, 0.0f, 1e-6f);
    EXPECT_TRUE(!t0.pressed);

    /* Midpoint: raw 0.50 -> normalized t = (0.50 - 0.10) / 0.80 = 0.50 */
    kira_gp_trigger_t t_lin = kira_gp_process_trigger(0.50f, &cfg);
    EXPECT_NEAR(t_lin.value, 0.50f, 1e-5f);
    EXPECT_TRUE(t_lin.pressed);

    /* Above outer threshold -> saturates to 1.0 */
    kira_gp_trigger_t t_sat = kira_gp_process_trigger(0.95f, &cfg);
    EXPECT_NEAR(t_sat.value, 1.0f, 1e-6f);
    EXPECT_TRUE(t_sat.pressed);

    /* Quadratic: t=0.50 -> 0.25 (not pressed at 0.50 threshold) */
    cfg.curve = KIRA_GP_CURVE_QUADRATIC;
    kira_gp_trigger_t t_quad = kira_gp_process_trigger(0.50f, &cfg);
    EXPECT_NEAR(t_quad.value, 0.25f, 1e-5f);
    EXPECT_TRUE(!t_quad.pressed);

    /* Cubic: t=0.50 -> 0.125 */
    cfg.curve = KIRA_GP_CURVE_CUBIC;
    kira_gp_trigger_t t_cub = kira_gp_process_trigger(0.50f, &cfg);
    EXPECT_NEAR(t_cub.value, 0.125f, 1e-5f);

    /* Sqrt: t=0.50 -> 0.707107 */
    cfg.curve = KIRA_GP_CURVE_SQRT;
    kira_gp_trigger_t t_sq = kira_gp_process_trigger(0.50f, &cfg);
    EXPECT_NEAR(t_sq.value, 0.70710678f, 1e-4f);
    EXPECT_TRUE(t_sq.pressed);

    /* S-curve: t=0.25 -> 3*(1/16) - 2*(1/64) = 0.15625; t=0.50 -> 0.50 */
    cfg.curve = KIRA_GP_CURVE_S_CURVE;
    kira_gp_trigger_t t_s1 = kira_gp_process_trigger(0.30f, &cfg); /* t = 0.25 */
    EXPECT_NEAR(t_s1.value, 0.15625f, 1e-5f);
    kira_gp_trigger_t t_s2 = kira_gp_process_trigger(0.50f, &cfg); /* t = 0.50 */
    EXPECT_NEAR(t_s2.value, 0.50f, 1e-5f);

    /* Hair-trigger: any input > inner_deadzone snaps to 1.0 */
    cfg.curve = KIRA_GP_CURVE_HAIR_TRIGGER;
    kira_gp_trigger_t t_hair = kira_gp_process_trigger(0.11f, &cfg);
    EXPECT_NEAR(t_hair.value, 1.0f, 1e-6f);
    EXPECT_TRUE(t_hair.pressed);
}

static void test_profile_detection_and_names(void) {
    EXPECT_TRUE(kira_gp_detect_profile(KIRA_GP_VID_MICROSOFT, 0x0B12U) == KIRA_GP_PROFILE_XBOX);
    EXPECT_TRUE(kira_gp_detect_profile(KIRA_GP_VID_SONY, KIRA_GP_PID_DUALSENSE) == KIRA_GP_PROFILE_DUALSENSE);
    EXPECT_TRUE(kira_gp_detect_profile(KIRA_GP_VID_SONY, KIRA_GP_PID_DUALSENSE_EDGE) == KIRA_GP_PROFILE_DUALSENSE);
    EXPECT_TRUE(kira_gp_detect_profile(KIRA_GP_VID_VALVE, KIRA_GP_PID_STEAM_DECK) == KIRA_GP_PROFILE_STEAM_DECK);
    EXPECT_TRUE(kira_gp_detect_profile(0x1234U, 0x5678U) == KIRA_GP_PROFILE_EVDEV_GENERIC);

    EXPECT_TRUE(strcmp(kira_gp_button_name(KIRA_GP_BTN_SOUTH, KIRA_GP_PROFILE_XBOX), "A") == 0);
    EXPECT_TRUE(strcmp(kira_gp_button_name(KIRA_GP_BTN_SOUTH, KIRA_GP_PROFILE_DUALSENSE), "Cross") == 0);
    EXPECT_TRUE(strcmp(kira_gp_button_name(KIRA_GP_BTN_NORTH, KIRA_GP_PROFILE_DUALSENSE), "Triangle") == 0);
    EXPECT_TRUE(strcmp(kira_gp_button_name(KIRA_GP_BTN_GUIDE, KIRA_GP_PROFILE_STEAM_DECK), "Steam") == 0);
    EXPECT_TRUE(strcmp(kira_gp_curve_name(KIRA_GP_CURVE_HAIR_TRIGGER), "hair-trigger") == 0);
}

static void test_xinput_ingestion_and_edges(void) {
    kira_gp_ctx_t ctx;
    EXPECT_TRUE(kira_gp_init(&ctx, KIRA_GP_PROFILE_XBOX) == 0);

    kira_gp_xinput_packet_t pkt = {
        .buttons = (uint16_t)(KIRA_GP_XINPUT_A | KIRA_GP_XINPUT_RIGHT_SHOULDER | KIRA_GP_XINPUT_DPAD_UP),
        .left_trigger = 0,
        .right_trigger = 255,
        .thumb_lx = 32767,
        .thumb_ly = 32767,
        .thumb_rx = 0,
        .thumb_ry = -32768
    };
    EXPECT_TRUE(kira_gp_feed_xinput(&ctx, &pkt, 1000U) == 0);

    kira_gp_snapshot_t snap;
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_TRUE(snap.sequence == 1U);
    EXPECT_TRUE(snap.timestamp_us == 1000U);
    EXPECT_TRUE(snap.connected);
    EXPECT_NEAR(snap.left_stick.magnitude, 1.0f, 1e-4f);
    EXPECT_NEAR(snap.left_stick.x, 0.70710678f, 1e-4f);
    EXPECT_NEAR(snap.left_stick.y, 0.70710678f, 1e-4f);
    EXPECT_NEAR(snap.right_stick.y, -1.0f, 1e-4f);
    EXPECT_NEAR(snap.right_trigger.value, 1.0f, 1e-5f);
    EXPECT_TRUE(snap.right_trigger.pressed);
    EXPECT_TRUE(snap.dpad_x == 0 && snap.dpad_y == 1);

    uint32_t expected_btns = KIRA_GP_BTN_BIT(KIRA_GP_BTN_SOUTH) |
                             KIRA_GP_BTN_BIT(KIRA_GP_BTN_RB) |
                             KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_UP) |
                             KIRA_GP_BTN_BIT(KIRA_GP_BTN_RT_DIGITAL);
    EXPECT_EQ_U32(snap.buttons, expected_btns);
    EXPECT_EQ_U32(snap.buttons_pressed, expected_btns);
    EXPECT_EQ_U32(snap.buttons_released, 0U);

    /* Release A, press B */
    pkt.buttons = (uint16_t)(KIRA_GP_XINPUT_B | KIRA_GP_XINPUT_RIGHT_SHOULDER | KIRA_GP_XINPUT_DPAD_UP);
    EXPECT_TRUE(kira_gp_feed_xinput(&ctx, &pkt, 2000U) == 0);

    /* Peek should not mutate sequence or edges */
    kira_gp_snapshot_t peek;
    EXPECT_TRUE(kira_gp_peek_snapshot(&ctx, &peek) == 0);
    EXPECT_TRUE(peek.sequence == 1U);
    EXPECT_EQ_U32(peek.buttons_pressed, KIRA_GP_BTN_BIT(KIRA_GP_BTN_EAST));
    EXPECT_EQ_U32(peek.buttons_released, KIRA_GP_BTN_BIT(KIRA_GP_BTN_SOUTH));

    /* Real snapshot advances sequence and consumes edges */
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_TRUE(snap.sequence == 2U);
    EXPECT_EQ_U32(snap.buttons_pressed, KIRA_GP_BTN_BIT(KIRA_GP_BTN_EAST));
    EXPECT_EQ_U32(snap.buttons_released, KIRA_GP_BTN_BIT(KIRA_GP_BTN_SOUTH));

    /* Next snapshot with identical state has zero edges */
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_EQ_U32(snap.buttons_pressed, 0U);
    EXPECT_EQ_U32(snap.buttons_released, 0U);
}

static void test_dualsense_packet_and_evdev_quirks(void) {
    kira_gp_ctx_t ctx;
    EXPECT_TRUE(kira_gp_init(&ctx, KIRA_GP_PROFILE_DUALSENSE) == 0);

    kira_gp_dualsense_packet_t ds = {
        .buttons = KIRA_GP_DS_TRIANGLE | KIRA_GP_DS_TOUCHPAD | KIRA_GP_DS_MUTE,
        .hat = 3, /* SE -> Down + Right */
        .lx = 128,
        .ly = 0,   /* Full UP in DualSense HID -> canonical +1.0 */
        .rx = 255, /* Full RIGHT -> canonical +1.0 */
        .ry = 128,
        .l2 = 255,
        .r2 = 0
    };
    EXPECT_TRUE(kira_gp_feed_dualsense(&ctx, &ds, 5000U) == 0);

    kira_gp_snapshot_t snap;
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_NEAR(snap.left_stick.x, 0.0f, 1e-4f);
    EXPECT_NEAR(snap.left_stick.y, 1.0f, 1e-4f);
    EXPECT_NEAR(snap.right_stick.x, 1.0f, 1e-4f);
    EXPECT_NEAR(snap.left_trigger.value, 1.0f, 1e-4f);
    EXPECT_TRUE(snap.dpad_x == 1 && snap.dpad_y == -1);
    EXPECT_TRUE((snap.buttons & KIRA_GP_BTN_BIT(KIRA_GP_BTN_NORTH)) != 0U);
    EXPECT_TRUE((snap.buttons & KIRA_GP_BTN_BIT(KIRA_GP_BTN_TOUCHPAD)) != 0U);
    EXPECT_TRUE((snap.buttons & KIRA_GP_BTN_BIT(KIRA_GP_BTN_MUTE)) != 0U);

    /* Verify evdev DualSense vs Xbox 0x133/0x134 mapping quirk */
    kira_gp_reset_state(&ctx);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_KEY, KIRA_GP_BTN_CODE_NORTH, 1, 6000U) == 0);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    /* On DualSense, 0x133 is Triangle (NORTH) */
    EXPECT_EQ_U32(snap.buttons, KIRA_GP_BTN_BIT(KIRA_GP_BTN_NORTH));

    /* Switch to Xbox profile: 0x133 is X (WEST) */
    EXPECT_TRUE(kira_gp_set_profile(&ctx, KIRA_GP_PROFILE_XBOX) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_KEY, KIRA_GP_BTN_CODE_NORTH, 1, 7000U) == 0);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_EQ_U32(snap.buttons, KIRA_GP_BTN_BIT(KIRA_GP_BTN_WEST));
}

static void test_steam_deck_evdev_and_custom_remapping(void) {
    kira_gp_ctx_t ctx;
    EXPECT_TRUE(kira_gp_init(&ctx, KIRA_GP_PROFILE_STEAM_DECK) == 0);

    /* Remap Steam Deck rear paddle L4 -> SOUTH (Jump), swap WEST/EAST, disable GUIDE */
    EXPECT_TRUE(kira_gp_remap_button(&ctx, KIRA_GP_BTN_PADDLE_L4, KIRA_GP_BTN_SOUTH) == 0);
    EXPECT_TRUE(kira_gp_swap_buttons(&ctx, KIRA_GP_BTN_WEST, KIRA_GP_BTN_EAST) == 0);
    EXPECT_TRUE(kira_gp_remap_button(&ctx, KIRA_GP_BTN_GUIDE, KIRA_GP_BTN_NONE) == 0);

    /* Feed Steam Deck evdev events */
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_KEY, KIRA_GP_BTN_CODE_GRIP_L4, 1, 8000U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_KEY, KIRA_GP_BTN_CODE_EAST, 1, 8000U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_KEY, KIRA_GP_BTN_CODE_MODE, 1, 8000U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_KEY, KIRA_GP_BTN_CODE_QUICK_ACC, 1, 8000U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_HAT0X, -1, 8000U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_RZ, 32767, 8000U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_SYN, 0, 0, 8000U) == 0);

    kira_gp_snapshot_t snap;
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);

    /* L4 -> SOUTH, EAST -> WEST, GUIDE -> disabled, QUICK_ACCESS intact, HAT0X(-1) -> DPAD_LEFT, RZ -> RT */
    uint32_t expected = KIRA_GP_BTN_BIT(KIRA_GP_BTN_SOUTH) |
                        KIRA_GP_BTN_BIT(KIRA_GP_BTN_WEST) |
                        KIRA_GP_BTN_BIT(KIRA_GP_BTN_QUICK_ACCESS) |
                        KIRA_GP_BTN_BIT(KIRA_GP_BTN_DPAD_LEFT) |
                        KIRA_GP_BTN_BIT(KIRA_GP_BTN_RT_DIGITAL);
    EXPECT_EQ_U32(snap.buttons, expected);
    EXPECT_TRUE(snap.dpad_x == -1 && snap.dpad_y == 0);
    EXPECT_NEAR(snap.right_trigger.value, 1.0f, 1e-4f);

    /* Disconnect should clear state and report released edges */
    kira_gp_set_connected(&ctx, false);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_TRUE(!snap.connected);
    EXPECT_EQ_U32(snap.buttons, 0U);
    EXPECT_EQ_U32(snap.buttons_released, expected);

    /* Format snapshot diagnostic string */
    char buf[256];
    int len = kira_gp_format_snapshot(&snap, buf, sizeof(buf));
    EXPECT_TRUE(len > 0);
    EXPECT_TRUE(strstr(buf, "Steam-Deck") != NULL);
    EXPECT_TRUE(strstr(buf, "OFF") != NULL);
}

static void test_validation_and_error_handling(void) {
    kira_gp_ctx_t ctx;
    kira_gp_config_t cfg;
    kira_gp_snapshot_t snap;

    EXPECT_TRUE(kira_gp_init(NULL, KIRA_GP_PROFILE_XBOX) == -1);
    EXPECT_TRUE(kira_gp_config_default(NULL, KIRA_GP_PROFILE_XBOX) == -1);
    EXPECT_TRUE(kira_gp_snapshot(NULL, &snap) == -1);
    EXPECT_TRUE(kira_gp_init(&ctx, KIRA_GP_PROFILE_XBOX) == 0);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, NULL) == -1);
    EXPECT_TRUE(kira_gp_feed_xinput(&ctx, NULL, 0U) == -1);
    EXPECT_TRUE(kira_gp_feed_dualsense(&ctx, NULL, 0U) == -1);
    EXPECT_TRUE(kira_gp_remap_button(&ctx, KIRA_GP_BTN_COUNT, KIRA_GP_BTN_SOUTH) == -1);

    /* Reject invalid deadzone >= outer_threshold */
    EXPECT_TRUE(kira_gp_config_default(&cfg, KIRA_GP_PROFILE_XBOX) == 0);
    cfg.left_stick.inner_deadzone = 0.80f;
    cfg.left_stick.outer_threshold = 0.70f;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);

    /* Reject inverted raw axis range */
    EXPECT_TRUE(kira_gp_config_default(&cfg, KIRA_GP_PROFILE_XBOX) == 0);
    cfg.trigger_range.raw_min = 255;
    cfg.trigger_range.raw_max = 0;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);
}

static void test_int32_extremes_normalization(void) {
    kira_gp_ctx_t ctx;
    kira_gp_config_t cfg;
    kira_gp_snapshot_t snap;

    EXPECT_TRUE(kira_gp_init(&ctx, KIRA_GP_PROFILE_EVDEV_GENERIC) == 0);
    EXPECT_TRUE(kira_gp_config_default(&cfg, KIRA_GP_PROFILE_EVDEV_GENERIC) == 0);
    cfg.left_stick.inner_deadzone = 0.0f;
    cfg.left_stick.outer_threshold = 1.0f;
    cfg.left_trigger.inner_deadzone = 0.0f;
    cfg.left_trigger.outer_threshold = 1.0f;
    cfg.stick_range.raw_min = INT32_MIN;
    cfg.stick_range.raw_center = 0;
    cfg.stick_range.raw_max = INT32_MAX;
    cfg.trigger_range.raw_min = INT32_MIN;
    cfg.trigger_range.raw_center = 0;
    cfg.trigger_range.raw_max = INT32_MAX;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == 0);

    /* Full negative/positive extremes on bipolar stick and unipolar trigger */
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_X, INT32_MIN, 100U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_Y, 0, 100U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_Z, INT32_MIN, 100U) == 0);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_NEAR(snap.left_stick.raw_x, -1.0f, 1e-5f);
    EXPECT_NEAR(snap.left_stick.x, -1.0f, 1e-5f);
    EXPECT_NEAR(snap.left_trigger.raw, 0.0f, 1e-5f);
    EXPECT_NEAR(snap.left_trigger.value, 0.0f, 1e-5f);

    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_X, INT32_MAX, 200U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_Y, 0, 200U) == 0);
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_Z, 0, 200U) == 0);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_NEAR(snap.left_stick.raw_x, 1.0f, 1e-5f);
    EXPECT_NEAR(snap.left_stick.x, 1.0f, 1e-5f);
    EXPECT_NEAR(snap.left_trigger.raw, 0.5f, 1e-5f);
    EXPECT_NEAR(snap.left_trigger.value, 0.5f, 1e-5f);

    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_ABS, KIRA_GP_ABS_Z, INT32_MAX, 300U) == 0);
    EXPECT_TRUE(kira_gp_snapshot(&ctx, &snap) == 0);
    EXPECT_NEAR(snap.left_trigger.raw, 1.0f, 1e-5f);
    EXPECT_NEAR(snap.left_trigger.value, 1.0f, 1e-5f);
}

static void test_inverted_axis_bounds_and_syn_dropped(void) {
    kira_gp_ctx_t ctx;
    kira_gp_config_t cfg;

    EXPECT_TRUE(kira_gp_init(&ctx, KIRA_GP_PROFILE_EVDEV_GENERIC) == 0);

    /* Reject inverted stick_range (min > max and min == max) */
    EXPECT_TRUE(kira_gp_config_default(&cfg, KIRA_GP_PROFILE_EVDEV_GENERIC) == 0);
    cfg.stick_range.raw_min = 100;
    cfg.stick_range.raw_center = 50;
    cfg.stick_range.raw_max = -100;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);

    cfg.stick_range.raw_min = 100;
    cfg.stick_range.raw_center = 100;
    cfg.stick_range.raw_max = 100;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);

    /* Reject stick_range.raw_center outside [raw_min, raw_max] */
    EXPECT_TRUE(kira_gp_config_default(&cfg, KIRA_GP_PROFILE_EVDEV_GENERIC) == 0);
    cfg.stick_range.raw_min = -100;
    cfg.stick_range.raw_max = 100;
    cfg.stick_range.raw_center = -101;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);

    cfg.stick_range.raw_center = 101;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);

    /* Reject trigger_range with min == max */
    EXPECT_TRUE(kira_gp_config_default(&cfg, KIRA_GP_PROFILE_EVDEV_GENERIC) == 0);
    cfg.trigger_range.raw_min = 255;
    cfg.trigger_range.raw_max = 255;
    EXPECT_TRUE(kira_gp_set_config(&ctx, &cfg) == -1);

    /* EV_SYN / SYN_DROPPED tracking */
    EXPECT_TRUE(!ctx.needs_resync);
    EXPECT_EQ_U32(ctx.syn_dropped_count, 0U);

    /* Normal SYN_REPORT (code 0) does not trigger resync */
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_SYN, KIRA_GP_SYN_REPORT, 0, 1000U) == 0);
    EXPECT_TRUE(!ctx.needs_resync);
    EXPECT_EQ_U32(ctx.syn_dropped_count, 0U);

    /* SYN_DROPPED (code 3) sets needs_resync and increments counter */
    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_SYN, KIRA_GP_SYN_DROPPED, 0, 2000U) == 0);
    EXPECT_TRUE(ctx.needs_resync);
    EXPECT_EQ_U32(ctx.syn_dropped_count, 1U);

    EXPECT_TRUE(kira_gp_feed_evdev(&ctx, KIRA_GP_EV_SYN, KIRA_GP_SYN_DROPPED, 0, 3000U) == 0);
    EXPECT_TRUE(ctx.needs_resync);
    EXPECT_EQ_U32(ctx.syn_dropped_count, 2U);

    /* Resetting state clears needs_resync while keeping syn_dropped_count */
    kira_gp_reset_state(&ctx);
    EXPECT_TRUE(!ctx.needs_resync);
    EXPECT_EQ_U32(ctx.syn_dropped_count, 2U);
}

int main(void) {
    test_radial_stick_deadzone_and_clamping();
    test_trigger_response_curves();
    test_profile_detection_and_names();
    test_xinput_ingestion_and_edges();
    test_dualsense_packet_and_evdev_quirks();
    test_steam_deck_evdev_and_custom_remapping();
    test_validation_and_error_handling();
    test_int32_extremes_normalization();
    test_inverted_axis_bounds_and_syn_dropped();

    printf("test_gamepad: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
