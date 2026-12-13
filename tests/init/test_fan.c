#include "kira_fan.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                                  \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define RUN_TEST(fn)                              \
    do {                                          \
        g_tests_run++;                            \
        if ((fn)() == 0) {                        \
            g_tests_passed++;                     \
            printf("  [PASS] %s\n", #fn);         \
        } else {                                  \
            printf("  [FAIL] %s\n", #fn);         \
        }                                         \
    } while (0)

static int test_pwm_pct_conversions(void) {
    TEST_ASSERT(kira_fan_pwm_to_pct(0U) == 0U, "0 PWM -> 0%");
    TEST_ASSERT(kira_fan_pwm_to_pct(128U) == 50U, "128 PWM -> 50%");
    TEST_ASSERT(kira_fan_pwm_to_pct(255U) == 100U, "255 PWM -> 100%");

    TEST_ASSERT(kira_fan_pct_to_pwm(0U) == 0U, "0% -> 0 PWM");
    TEST_ASSERT(kira_fan_pct_to_pwm(50U) == 128U, "50% -> 128 PWM");
    TEST_ASSERT(kira_fan_pct_to_pwm(100U) == 255U, "100% -> 255 PWM");
    TEST_ASSERT(kira_fan_pct_to_pwm(150U) == 255U, ">100% clamps to 255 PWM");

    /* Round-trip check across all 0..100 percentages */
    for (uint8_t pct = 0U; pct <= 100U; pct++) {
        uint8_t pwm  = kira_fan_pct_to_pwm(pct);
        uint8_t back = kira_fan_pwm_to_pct(pwm);
        TEST_ASSERT(back == pct, "pct -> pwm -> pct round-trip must be exact");
    }
    return 0;
}

static int test_builtin_curves_valid_and_ordered(void) {
    kira_fan_curve_t silent, balanced, game;

    TEST_ASSERT(kira_fan_get_builtin_curve(KIRA_FAN_PROFILE_SILENT, &silent) == 0,
                "get SILENT curve");
    TEST_ASSERT(kira_fan_get_builtin_curve(KIRA_FAN_PROFILE_BALANCED, &balanced) == 0,
                "get BALANCED curve");
    TEST_ASSERT(kira_fan_get_builtin_curve(KIRA_FAN_PROFILE_GAME_MODE, &game) == 0,
                "get GAME_MODE curve");
    TEST_ASSERT(kira_fan_get_builtin_curve(KIRA_FAN_PROFILE_CUSTOM, &game) != 0,
                "CUSTOM has no builtin curve");

    TEST_ASSERT(kira_fan_validate_curve(&silent), "SILENT curve valid");
    TEST_ASSERT(kira_fan_validate_curve(&balanced), "BALANCED curve valid");
    TEST_ASSERT(kira_fan_validate_curve(&game), "GAME_MODE curve valid");

    /* Across operating temperatures, GAME_MODE >= BALANCED >= SILENT */
    for (int32_t t = 25000; t <= 95000; t += 2500) {
        uint8_t ps = kira_fan_eval_curve(&silent, t);
        uint8_t pb = kira_fan_eval_curve(&balanced, t);
        uint8_t pg = kira_fan_eval_curve(&game, t);
        TEST_ASSERT(ps <= pb && pb <= pg,
                    "SILENT <= BALANCED <= GAME_MODE at all temperatures");
    }
    return 0;
}

static int test_piecewise_linear_interpolation_and_clamping(void) {
    kira_fan_curve_t balanced;
    TEST_ASSERT(kira_fan_get_builtin_curve(KIRA_FAN_PROFILE_BALANCED, &balanced) == 0,
                "load BALANCED curve");

    /* Clamping below minimum and above maximum */
    TEST_ASSERT(kira_fan_eval_curve(&balanced, -10000) == 0U, "below min clamps to 0");
    TEST_ASSERT(kira_fan_eval_curve(&balanced, 35000) == 0U, "at 35C -> 0");
    TEST_ASSERT(kira_fan_eval_curve(&balanced, 85000) == 255U, "at 85C -> 255");
    TEST_ASSERT(kira_fan_eval_curve(&balanced, 120000) == 255U, "above max clamps to 255");

    /* Exact midpoints: 35C(0) -> 45C(64) => 40C should be 32 */
    TEST_ASSERT(kira_fan_eval_curve(&balanced, 40000) == 32U, "40C midpoint -> 32 PWM");
    /* 45C(64) -> 60C(128) => 52.5C should be 96 */
    TEST_ASSERT(kira_fan_eval_curve(&balanced, 52500) == 96U, "52.5C midpoint -> 96 PWM");
    /* 75C(191) -> 85C(255) => 80C should be 223 */
    TEST_ASSERT(kira_fan_eval_curve(&balanced, 80000) == 223U, "80C midpoint -> 223 PWM");

    /* Invalid curve fails safe to 255 */
    kira_fan_curve_t invalid;
    memset(&invalid, 0, sizeof(invalid));
    invalid.count = 1U;
    TEST_ASSERT(!kira_fan_validate_curve(&invalid), "1-point curve invalid");
    TEST_ASSERT(kira_fan_eval_curve(&invalid, 40000) == 255U,
                "invalid curve fails safe to 255 PWM");

    return 0;
}

static int test_downward_hysteresis_prevents_oscillation(void) {
    kira_fan_controller_t ctrl;
    kira_fan_reading_t r;

    TEST_ASSERT(kira_fan_init(&ctrl, KIRA_FAN_PROFILE_BALANCED) == 0,
                "init BALANCED controller");

    /* Rise to 60.0 C -> 128 PWM (50%) */
    TEST_ASSERT(kira_fan_update(&ctrl, 60000, &r) == 0, "update 60C");
    TEST_ASSERT(r.duty_pwm == 128U && r.duty_pct == 50U, "60C -> 128 PWM / 50%");
    TEST_ASSERT(r.state == KIRA_FAN_STATE_ACTIVE, "state ACTIVE");
    TEST_ASSERT(!r.hysteresis_held, "not held on initial sample");

    /* Jitter downward within 3.0 C band (59C, 57.5C, 58.8C, 57.1C) -> must hold 128 PWM */
    const int32_t jitter_temps[] = { 59000, 57500, 58800, 57100 };
    for (size_t i = 0U; i < sizeof(jitter_temps) / sizeof(jitter_temps[0]); i++) {
        TEST_ASSERT(kira_fan_update(&ctrl, jitter_temps[i], &r) == 0, "jitter update");
        TEST_ASSERT(r.duty_pwm == 128U, "PWM held at 128 during downward jitter");
        TEST_ASSERT(r.effective_temp_mc == 60000, "effective temp stays latched at 60C");
        TEST_ASSERT(r.hysteresis_held, "hysteresis_held flag true");
        TEST_ASSERT(r.state == KIRA_FAN_STATE_HYSTERESIS_HOLD, "state HYSTERESIS_HOLD");
    }
    TEST_ASSERT(ctrl.hysteresis_hold_count == 4U, "4 hysteresis holds counted");

    /* Rising above latch immediately ramps up with zero lag */
    TEST_ASSERT(kira_fan_update(&ctrl, 75000, &r) == 0, "update 75C");
    TEST_ASSERT(r.duty_pwm == 191U, "75C -> 191 PWM immediately");
    TEST_ASSERT(!r.hysteresis_held, "upward move clears hold");
    TEST_ASSERT(r.state == KIRA_FAN_STATE_ACTIVE, "state ACTIVE on ramp-up");

    /* Drop exactly by hysteresis band (75C - 3C = 72C) -> releases latch and steps down */
    TEST_ASSERT(kira_fan_update(&ctrl, 72000, &r) == 0, "update 72C");
    TEST_ASSERT(!r.hysteresis_held, "drop >= 3C releases hysteresis hold");
    TEST_ASSERT(r.effective_temp_mc == 72000, "effective temp updates to 72C");
    TEST_ASSERT(r.duty_pwm < 191U, "PWM steps down once outside hysteresis band");

    return 0;
}

static int test_emergency_critical_override_and_recovery(void) {
    kira_fan_controller_t ctrl;
    kira_fan_reading_t r;

    /* Start in SILENT mode with slew limiting enabled to verify emergency bypasses slew */
    kira_fan_config_t cfg = kira_fan_default_config();
    cfg.max_step_up_pwm   = 10U;
    cfg.max_step_down_pwm = 10U;

    TEST_ASSERT(kira_fan_init_with_config(&ctrl, KIRA_FAN_PROFILE_SILENT, &cfg) == 0,
                "init SILENT with slew config");

    /* Cool idle: 40C -> 0 PWM */
    TEST_ASSERT(kira_fan_update(&ctrl, 40000, &r) == 0, "update 40C");
    TEST_ASSERT(r.duty_pwm == 0U && r.state == KIRA_FAN_STATE_OFF, "idle OFF");

    /* Sudden spike to 95.0 C -> instant 100% (255 PWM), bypassing slew limit */
    TEST_ASSERT(kira_fan_update(&ctrl, 95000, &r) == 0, "update 95C");
    TEST_ASSERT(r.emergency_active, "emergency active at 95C");
    TEST_ASSERT(r.duty_pwm == 255U && r.duty_pct == 100U, "instant 100% PWM");
    TEST_ASSERT(r.state == KIRA_FAN_STATE_EMERGENCY, "state EMERGENCY");
    TEST_ASSERT(ctrl.emergency_count == 1U, "emergency_count == 1");

    /* Cooling to 90.0 C is still above recovery threshold (88.0 C) -> stay in emergency */
    TEST_ASSERT(kira_fan_update(&ctrl, 90000, &r) == 0, "update 90C");
    TEST_ASSERT(r.emergency_active, "emergency remains active at 90C");
    TEST_ASSERT(r.duty_pwm == 255U, "PWM remains 255 during emergency hold");
    TEST_ASSERT(ctrl.emergency_count == 1U, "emergency_count does not re-increment");

    /* Cooling to 88.0 C -> exits emergency and resumes normal curve (with slew cap down) */
    TEST_ASSERT(kira_fan_update(&ctrl, 88000, &r) == 0, "update 88C");
    TEST_ASSERT(!r.emergency_active, "emergency cleared at 88C");
    TEST_ASSERT(r.state == KIRA_FAN_STATE_ACTIVE, "state ACTIVE after recovery");
    TEST_ASSERT(r.duty_pwm == 245U, "slew down capped by 10 PWM (255 -> 245)");

    return 0;
}

static int test_custom_curve_and_validation(void) {
    kira_fan_controller_t ctrl;
    kira_fan_reading_t r;

    TEST_ASSERT(kira_fan_init(&ctrl, KIRA_FAN_PROFILE_BALANCED) == 0, "init BALANCED");

    /* Cannot switch to CUSTOM before defining a custom curve */
    TEST_ASSERT(kira_fan_set_profile(&ctrl, KIRA_FAN_PROFILE_CUSTOM) != 0,
                "reject CUSTOM before curve is set");

    /* Reject invalid curves: non-increasing temps, decreasing duty, >100% */
    const kira_fan_point_t bad_temp[] = { { 50000, 50U }, { 50000, 100U } };
    TEST_ASSERT(kira_fan_set_custom_curve(&ctrl, bad_temp, 2U) != 0,
                "reject duplicate temperatures");

    const kira_fan_point_t bad_duty[] = { { 40000, 150U }, { 60000, 100U } };
    TEST_ASSERT(kira_fan_set_custom_curve(&ctrl, bad_duty, 2U) != 0,
                "reject decreasing duty");

    const int32_t bad_pct_temps[]  = { 40000, 80000 };
    const uint8_t bad_pct_duties[] = { 20U, 101U };
    TEST_ASSERT(kira_fan_set_custom_curve_pct(&ctrl, bad_pct_temps, bad_pct_duties, 2U) != 0,
                "reject duty > 100%");

    /* Valid custom curve via percentage helper */
    const int32_t temps[]  = { 40000, 60000, 80000 };
    const uint8_t duties[] = { 10U, 50U, 100U };
    TEST_ASSERT(kira_fan_set_custom_curve_pct(&ctrl, temps, duties, 3U) == 0,
                "set valid custom pct curve");
    TEST_ASSERT(kira_fan_set_profile(&ctrl, KIRA_FAN_PROFILE_CUSTOM) == 0,
                "switch to CUSTOM profile");

    TEST_ASSERT(kira_fan_update(&ctrl, 50000, &r) == 0, "update 50C on CUSTOM");
    TEST_ASSERT(r.duty_pct == 30U, "50C midpoint between 10% and 50% -> 30%");

    TEST_ASSERT(kira_fan_update(&ctrl, 70000, &r) == 0, "update 70C on CUSTOM");
    TEST_ASSERT(r.duty_pct == 75U, "70C midpoint between 50% and 100% -> 75%");

    return 0;
}

static int test_profile_switching_and_names(void) {
    kira_fan_controller_t ctrl;
    kira_fan_reading_t r;
    kira_fan_profile_t parsed = KIRA_FAN_PROFILE_SILENT;

    TEST_ASSERT(strcmp(kira_fan_profile_name(KIRA_FAN_PROFILE_SILENT), "SILENT") == 0,
                "SILENT name");
    TEST_ASSERT(strcmp(kira_fan_profile_name(KIRA_FAN_PROFILE_BALANCED), "BALANCED") == 0,
                "BALANCED name");
    TEST_ASSERT(strcmp(kira_fan_profile_name(KIRA_FAN_PROFILE_GAME_MODE), "GAME_MODE") == 0,
                "GAME_MODE name");
    TEST_ASSERT(strcmp(kira_fan_profile_name(KIRA_FAN_PROFILE_CUSTOM), "CUSTOM") == 0,
                "CUSTOM name");

    TEST_ASSERT(kira_fan_profile_from_name("game_mode", &parsed) == 0 &&
                parsed == KIRA_FAN_PROFILE_GAME_MODE, "case-insensitive parse game_mode");
    TEST_ASSERT(kira_fan_profile_from_name("silent", &parsed) == 0 &&
                parsed == KIRA_FAN_PROFILE_SILENT, "parse silent");
    TEST_ASSERT(kira_fan_profile_from_name("invalid", &parsed) != 0, "reject invalid name");

    TEST_ASSERT(strcmp(kira_fan_state_name(KIRA_FAN_STATE_EMERGENCY), "EMERGENCY") == 0,
                "EMERGENCY state name");

    /* Switching from SILENT to GAME_MODE at 40C should immediately spin up */
    TEST_ASSERT(kira_fan_init(&ctrl, KIRA_FAN_PROFILE_SILENT) == 0, "init SILENT");
    TEST_ASSERT(kira_fan_update(&ctrl, 40000, &r) == 0, "40C in SILENT");
    TEST_ASSERT(r.duty_pwm == 0U, "40C in SILENT -> 0 PWM");

    TEST_ASSERT(kira_fan_set_profile(&ctrl, KIRA_FAN_PROFILE_GAME_MODE) == 0,
                "switch to GAME_MODE");
    TEST_ASSERT(kira_fan_update(&ctrl, 40000, &r) == 0, "40C in GAME_MODE");
    TEST_ASSERT(r.duty_pwm > 100U, "40C in GAME_MODE spins aggressively");

    /* Reset state clears counters and runtime latch */
    TEST_ASSERT(kira_fan_reset_state(&ctrl) == 0, "reset state");
    TEST_ASSERT(!ctrl.has_sample && ctrl.update_count == 0U && ctrl.current_pwm == 0U,
                "state cleanly reset");

    return 0;
}

static int test_error_handling_and_edge_configs(void) {
    kira_fan_controller_t ctrl;
    kira_fan_config_t bad_cfg = kira_fan_default_config();

    TEST_ASSERT(kira_fan_init(NULL, KIRA_FAN_PROFILE_BALANCED) != 0, "NULL ctrl rejected");

    bad_cfg.hysteresis_mc = -100;
    TEST_ASSERT(kira_fan_init_with_config(&ctrl, KIRA_FAN_PROFILE_BALANCED, &bad_cfg) != 0,
                "negative hysteresis rejected");

    bad_cfg = kira_fan_default_config();
    bad_cfg.critical_recover_mc = bad_cfg.critical_temp_mc + 1000;
    TEST_ASSERT(kira_fan_init_with_config(&ctrl, KIRA_FAN_PROFILE_BALANCED, &bad_cfg) != 0,
                "recover > critical rejected");

    /* Zero hysteresis allows immediate step-down */
    kira_fan_config_t zero_hyst = kira_fan_default_config();
    zero_hyst.hysteresis_mc = 0;
    TEST_ASSERT(kira_fan_init_with_config(&ctrl, KIRA_FAN_PROFILE_BALANCED, &zero_hyst) == 0,
                "zero hysteresis accepted");

    kira_fan_reading_t r;
    TEST_ASSERT(kira_fan_update(&ctrl, 60000, &r) == 0 && r.duty_pwm == 128U, "60C -> 128");
    TEST_ASSERT(kira_fan_update(&ctrl, 59000, &r) == 0 && !r.hysteresis_held && r.duty_pwm < 128U,
                "0 mC hysteresis steps down immediately");

    return 0;
}

static int test_rfc_w19_hardening(void) {
    kira_fan_controller_t ctrl;
    kira_fan_config_t cfg;
    kira_fan_reading_t r;

    /* 1. hysteresis_mc bounded to [0, 30000] */
    cfg = kira_fan_default_config();
    cfg.hysteresis_mc = 30001;
    TEST_ASSERT(kira_fan_init_with_config(&ctrl, KIRA_FAN_PROFILE_BALANCED, &cfg) != 0,
                "hysteresis_mc > 30000 rejected");

    cfg = kira_fan_default_config();
    cfg.hysteresis_mc = 30000;
    TEST_ASSERT(kira_fan_init_with_config(&ctrl, KIRA_FAN_PROFILE_BALANCED, &cfg) == 0,
                "hysteresis_mc == 30000 accepted");

    /* 2. critical_temp_mc bounded to [40000, 125000] */
    cfg = kira_fan_default_config();
    cfg.critical_temp_mc    = 39999;
    cfg.critical_recover_mc = 35000;
    TEST_ASSERT(kira_fan_set_config(&ctrl, &cfg) != 0, "critical_temp_mc < 40000 rejected");

    cfg = kira_fan_default_config();
    cfg.critical_temp_mc    = 125001;
    cfg.critical_recover_mc = 115000;
    TEST_ASSERT(kira_fan_set_config(&ctrl, &cfg) != 0, "critical_temp_mc > 125000 rejected");

    cfg = kira_fan_default_config();
    cfg.critical_temp_mc    = 40000;
    cfg.critical_recover_mc = 35000;
    TEST_ASSERT(kira_fan_set_config(&ctrl, &cfg) == 0, "critical_temp_mc == 40000 accepted");

    cfg = kira_fan_default_config();
    cfg.critical_temp_mc    = 125000;
    cfg.critical_recover_mc = 115000;
    TEST_ASSERT(kira_fan_set_config(&ctrl, &cfg) == 0, "critical_temp_mc == 125000 accepted");

    /* 3. applied_pwm == 0U must be classified as KIRA_FAN_STATE_OFF even when hysteresis_held */
    TEST_ASSERT(kira_fan_init(&ctrl, KIRA_FAN_PROFILE_SILENT) == 0, "init SILENT");
    TEST_ASSERT(kira_fan_update(&ctrl, 40000, &r) == 0, "40C idle update");
    TEST_ASSERT(r.duty_pwm == 0U && r.state == KIRA_FAN_STATE_OFF, "40C idle -> OFF");

    TEST_ASSERT(kira_fan_update(&ctrl, 39000, &r) == 0, "39C downward jitter in zero-RPM zone");
    TEST_ASSERT(r.hysteresis_held, "hysteresis held at 39C");
    TEST_ASSERT(r.duty_pwm == 0U, "duty_pwm remains 0");
    TEST_ASSERT(r.state == KIRA_FAN_STATE_OFF, "applied_pwm == 0U classified as OFF");

    return 0;
}

int main(void) {
    printf("=== KiraOS v1.3.0 PWM Fan-Curve & Thermal Hysteresis Tests ===\n");

    RUN_TEST(test_pwm_pct_conversions);
    RUN_TEST(test_builtin_curves_valid_and_ordered);
    RUN_TEST(test_piecewise_linear_interpolation_and_clamping);
    RUN_TEST(test_downward_hysteresis_prevents_oscillation);
    RUN_TEST(test_emergency_critical_override_and_recovery);
    RUN_TEST(test_custom_curve_and_validation);
    RUN_TEST(test_profile_switching_and_names);
    RUN_TEST(test_error_handling_and_edge_configs);
    RUN_TEST(test_rfc_w19_hardening);

    printf("Result: %d/%d passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
