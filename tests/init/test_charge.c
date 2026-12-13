#include "kira_charge.h"

#include <errno.h>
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

static kira_charge_sample_t make_sample(uint64_t energy_now_uwh,
                                        uint64_t energy_full_uwh,
                                        uint64_t energy_design_uwh,
                                        uint64_t power_now_uw,
                                        int32_t temp_mc,
                                        bool ac_online) {
    kira_charge_sample_t s;
    s.energy_now_uwh         = energy_now_uwh;
    s.energy_full_uwh        = energy_full_uwh;
    s.energy_full_design_uwh = energy_design_uwh;
    s.power_now_uw           = power_now_uw;
    s.temp_mc                = temp_mc;
    s.ac_online              = ac_online;
    return s;
}

static int test_battery_health_and_wear(void) {
    kira_charge_health_t h;

    /* 45.0 Wh / 50.0 Wh = 90.0% health, 10.0% wear, EXCELLENT */
    TEST_ASSERT(kira_charge_compute_health(45000000ULL, 50000000ULL, &h) == 0,
                "90% health computation");
    TEST_ASSERT(h.health_pct == 90U && h.wear_pct == 10U, "90% health / 10% wear");
    TEST_ASSERT(h.health_permille == 900U && h.wear_permille == 100U, "900/100 permille");
    TEST_ASSERT(!h.over_design, "not over design");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_EXCELLENT, "grade EXCELLENT");

    /* 41.25 Wh / 50.0 Wh = 82.5% health, 17.5% wear, GOOD */
    TEST_ASSERT(kira_charge_compute_health(41250000ULL, 50000000ULL, &h) == 0,
                "82.5% health computation");
    TEST_ASSERT(h.health_permille == 825U && h.wear_permille == 175U, "825/175 permille");
    TEST_ASSERT(h.health_pct == 83U && h.wear_pct == 17U, "rounded 83% / 17%");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_GOOD, "grade GOOD");

    /* 35.0 Wh / 50.0 Wh = 70.0% -> FAIR */
    TEST_ASSERT(kira_charge_compute_health(35000000ULL, 50000000ULL, &h) == 0, "70% health");
    TEST_ASSERT(h.health_pct == 70U && h.wear_pct == 30U, "70% / 30%");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_FAIR, "grade FAIR");

    /* 27.5 Wh / 50.0 Wh = 55.0% -> DEGRADED */
    TEST_ASSERT(kira_charge_compute_health(27500000ULL, 50000000ULL, &h) == 0, "55% health");
    TEST_ASSERT(h.health_pct == 55U && h.wear_pct == 45U, "55% / 45%");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_DEGRADED, "grade DEGRADED");

    /* 20.0 Wh / 50.0 Wh = 40.0% -> REPLACE */
    TEST_ASSERT(kira_charge_compute_health(20000000ULL, 50000000ULL, &h) == 0, "40% health");
    TEST_ASSERT(h.health_pct == 40U && h.wear_pct == 60U, "40% / 60%");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_REPLACE, "grade REPLACE");

    /* Over-design factory battery: 52.0 Wh / 50.0 Wh -> clamps to 100%, over_design = true */
    TEST_ASSERT(kira_charge_compute_health(52000000ULL, 50000000ULL, &h) == 0, "over-design");
    TEST_ASSERT(h.health_pct == 100U && h.wear_pct == 0U, "clamped 100% / 0%");
    TEST_ASSERT(h.health_permille == 1000U && h.wear_permille == 0U, "clamped 1000 / 0");
    TEST_ASSERT(h.over_design, "over_design flagged");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_EXCELLENT, "grade EXCELLENT");

    /* Zero energy_full -> 0% health, 100% wear */
    TEST_ASSERT(kira_charge_compute_health(0ULL, 50000000ULL, &h) == 0, "0% health");
    TEST_ASSERT(h.health_pct == 0U && h.wear_pct == 100U, "0% / 100%");
    TEST_ASSERT(h.grade == KIRA_CHARGE_HEALTH_REPLACE, "grade REPLACE");

    /* Invalid inputs */
    TEST_ASSERT(kira_charge_compute_health(40000000ULL, 0ULL, &h) != 0, "zero design rejected");
    TEST_ASSERT(kira_charge_compute_health(40000000ULL, 50000000ULL, NULL) != 0, "NULL rejected");
    return 0;
}

static int test_pure_soc_and_minute_estimators(void) {
    uint8_t  soc_pct      = 0U;
    uint16_t soc_permille = 0U;
    uint32_t mins         = 0U;

    /* SoC checks */
    TEST_ASSERT(kira_charge_compute_soc(25000000ULL, 50000000ULL, &soc_pct, &soc_permille) == 0,
                "50% SoC");
    TEST_ASSERT(soc_pct == 50U && soc_permille == 500U, "50% / 500 permille");
    TEST_ASSERT(kira_charge_compute_soc(55000000ULL, 50000000ULL, &soc_pct, &soc_permille) == 0,
                ">100% clamps");
    TEST_ASSERT(soc_pct == 100U && soc_permille == 1000U, "clamped to 100%");
    TEST_ASSERT(kira_charge_compute_soc(1000ULL, 0ULL, &soc_pct, NULL) != 0, "zero full rejected");

    /* Time-to-empty: 30 Wh at 15 W draw = 2 hours = 120 min */
    TEST_ASSERT(kira_charge_estimate_time_to_empty_min(30000000ULL, 15000000ULL, &mins) == 0,
                "30Wh / 15W");
    TEST_ASSERT(mins == 120U, "30Wh / 15W == 120 min");

    /* Rounding: 10 Wh at 12 W = 50 min; 10 Wh at 9 W = 66.67 -> 67 min */
    TEST_ASSERT(kira_charge_estimate_time_to_empty_min(10000000ULL, 9000000ULL, &mins) == 0,
                "10Wh / 9W");
    TEST_ASSERT(mins == 67U, "10Wh / 9W rounds to 67 min");

    /* Zero power -> UNKNOWN, zero energy -> 0 */
    TEST_ASSERT(kira_charge_estimate_time_to_empty_min(10000000ULL, 0ULL, &mins) == 0,
                "0W draw");
    TEST_ASSERT(mins == KIRA_CHARGE_TIME_UNKNOWN, "0W -> UNKNOWN");
    TEST_ASSERT(kira_charge_estimate_time_to_empty_min(0ULL, 10000000ULL, &mins) == 0,
                "0Wh energy");
    TEST_ASSERT(mins == 0U, "0Wh -> 0 min");

    /* Time-to-full: 20 Wh -> 40 Wh (80% target of 50 Wh) at 30 W = 40 min */
    TEST_ASSERT(kira_charge_estimate_time_to_full_min(20000000ULL, 40000000ULL,
                                                      30000000ULL, &mins) == 0,
                "20Wh -> 40Wh at 30W");
    TEST_ASSERT(mins == 40U, "20Wh -> 40Wh at 30W == 40 min");

    /* Already at or above target -> 0 min */
    TEST_ASSERT(kira_charge_estimate_time_to_full_min(42000000ULL, 40000000ULL,
                                                      30000000ULL, &mins) == 0,
                "above target");
    TEST_ASSERT(mins == 0U, "above target -> 0 min");

    /* Large uint64_t overflow safety */
    TEST_ASSERT(kira_charge_estimate_time_to_empty_min(UINT64_MAX / 2ULL,
                                                       UINT64_MAX / 4ULL,
                                                       &mins) == 0,
                "huge u64 safe");
    TEST_ASSERT(mins == 120U, "huge u64 ratio 2:1 == 120 min");

    return 0;
}

static int test_conservation_80_hysteresis_state_machine(void) {
    kira_charge_controller_t ctrl;
    kira_charge_reading_t    r;
    const uint64_t           full   = 50000000ULL; /* 50 Wh */
    const uint64_t           design = 55000000ULL; /* 55 Wh */

    TEST_ASSERT(kira_charge_init(&ctrl, KIRA_CHARGE_MODE_CONSERVATION) == 0,
                "init CONSERVATION");

    /* 1. Plugged in at 50% (25 Wh), drawing 30 W charge -> CHARGING toward 80% (40 Wh = 30 min) */
    kira_charge_sample_t s = make_sample(25000000ULL, full, design, 30000000ULL, 30000, true);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update 50% AC");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING, "50% -> CHARGING");
    TEST_ASSERT(r.charge_enabled, "charge enabled");
    TEST_ASSERT(r.start_threshold_pct == 75U && r.stop_threshold_pct == 80U, "75/80 thresholds");
    TEST_ASSERT(r.power_limit_uw == KIRA_CHARGE_DEFAULT_STD_POWER_UW, "30W std limit");
    TEST_ASSERT(r.time_to_full_min == 30U, "15Wh remaining to 80% at 30W == 30 min");
    TEST_ASSERT(r.time_to_empty_min == KIRA_CHARGE_TIME_UNKNOWN, "TTE unknown while charging");

    /* 2. Rises to 79% -> still CHARGING */
    s.energy_now_uwh = 39500000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update 79%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled, "79% still charging");

    /* 3. Hits 80% (40 Wh) -> transitions to CONSERVATION_HOLD */
    s.energy_now_uwh = 40000000ULL;
    s.power_now_uw   = 0ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update 80%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CONSERVATION_HOLD, "80% -> CONSERVATION_HOLD");
    TEST_ASSERT(!r.charge_enabled && r.power_limit_uw == 0ULL, "charging disabled at 80%");
    TEST_ASSERT(r.time_to_full_min == 0U, "TTF == 0 at conservation cap");
    TEST_ASSERT(ctrl.conservation_hold_count == 1U, "hold counter incremented");

    /* 4. Self-discharge inside deadband (79%, 77%, 76%) -> must stay in CONSERVATION_HOLD */
    const uint64_t deadband_uwh[] = { 39500000ULL, 38500000ULL, 38000000ULL };
    for (size_t i = 0U; i < sizeof(deadband_uwh) / sizeof(deadband_uwh[0]); i++) {
        s.energy_now_uwh = deadband_uwh[i];
        TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "deadband update");
        TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CONSERVATION_HOLD && !r.charge_enabled,
                    "stays in CONSERVATION_HOLD inside 76..79% deadband");
    }

    /* 5. Drops to 75% (37.5 Wh) -> resumes CHARGING */
    s.energy_now_uwh = 37500000ULL;
    s.power_now_uw   = 30000000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update 75%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled,
                "75% resumes CHARGING");
    TEST_ASSERT(r.time_to_full_min == 5U, "2.5Wh remaining to 80% at 30W == 5 min");

    /* 6. Unplug AC -> DISCHARGING at 15 W */
    s.ac_online    = false;
    s.power_now_uw = 15000000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "unplug AC");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_DISCHARGING && !r.charge_enabled, "DISCHARGING");
    TEST_ASSERT(r.time_to_empty_min == 150U, "37.5Wh / 15W == 150 min");
    TEST_ASSERT(r.time_to_full_min == KIRA_CHARGE_TIME_UNKNOWN, "TTF unknown while discharging");

    /* 7. Re-plug inside deadband at 78% (39 Wh) -> enters CONSERVATION_HOLD (no micro-cycle) */
    s.ac_online      = true;
    s.energy_now_uwh = 39000000ULL;
    s.power_now_uw   = 0ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "replug at 78%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CONSERVATION_HOLD && !r.charge_enabled,
                "plugging in at 78% holds to avoid micro-cycle");

    return 0;
}

static int test_full_and_rapid_modes_and_taper(void) {
    kira_charge_controller_t ctrl;
    kira_charge_reading_t    r;
    const uint64_t           full   = 60000000ULL; /* 60 Wh */
    const uint64_t           design = 60000000ULL;

    /* RAPID mode: 65W below 80%, 30W taper at 80..89%, 15W taper at 90..99%, FULL at 100% */
    TEST_ASSERT(kira_charge_init(&ctrl, KIRA_CHARGE_MODE_RAPID) == 0, "init RAPID");

    kira_charge_sample_t s = make_sample(30000000ULL, full, design, 60000000ULL, 32000, true);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "RAPID 50%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled, "RAPID charging");
    TEST_ASSERT(r.power_limit_uw == KIRA_CHARGE_DEFAULT_RAPID_POWER_UW, "65W rapid limit");
    TEST_ASSERT(r.time_to_full_min == 30U, "30Wh remaining at 60W == 30 min");

    /* Thermal taper in RAPID at 50% when temp >= 40.0 C */
    s.temp_mc = 40500;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "RAPID thermal taper");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_TAPER && r.charge_enabled, "thermal TAPER");
    TEST_ASSERT(r.power_limit_uw == KIRA_CHARGE_DEFAULT_STD_POWER_UW, "tapered to 30W");

    /* Cool down to 35 C and hit 80% SoC -> SoC taper to 30W */
    s.temp_mc        = 35000;
    s.energy_now_uwh = 48000000ULL; /* 80% */
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "RAPID 80%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_TAPER && r.charge_enabled, "80% TAPER");
    TEST_ASSERT(r.power_limit_uw == KIRA_CHARGE_DEFAULT_STD_POWER_UW, "80% tapered to 30W");

    /* Hit 90% SoC -> deep CV taper to 15W */
    s.energy_now_uwh = 54000000ULL; /* 90% */
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "RAPID 90%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_TAPER && r.charge_enabled, "90% CV TAPER");
    TEST_ASSERT(r.power_limit_uw == KIRA_CHARGE_DEFAULT_TAPER_POWER_UW, "90% tapered to 15W");

    /* Hit 100% -> FULL */
    s.energy_now_uwh = 60000000ULL;
    s.power_now_uw   = 0ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "RAPID 100%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_FULL && !r.charge_enabled, "100% -> FULL");
    TEST_ASSERT(r.time_to_full_min == 0U, "TTF == 0 at FULL");

    /* Switch to FULL mode, drift to 97% -> stays FULL (95% resume hysteresis) */
    TEST_ASSERT(kira_charge_set_mode(&ctrl, KIRA_CHARGE_MODE_FULL) == 0, "set FULL mode");
    s.energy_now_uwh = 58200000ULL; /* 97% */
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "FULL 97%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_FULL && !r.charge_enabled, "97% holds FULL");

    /* Drop to 95% -> resumes in TAPER (since 95% >= 90%) */
    s.energy_now_uwh = 57000000ULL; /* 95% */
    s.power_now_uw   = 15000000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "FULL 95%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_TAPER && r.charge_enabled, "95% resumes TAPER");
    TEST_ASSERT(r.power_limit_uw == KIRA_CHARGE_DEFAULT_TAPER_POWER_UW, "15W taper limit");

    return 0;
}

static int test_runtime_mode_switching(void) {
    kira_charge_controller_t ctrl;
    kira_charge_reading_t    r;
    const uint64_t           full = 50000000ULL;

    TEST_ASSERT(kira_charge_init(&ctrl, KIRA_CHARGE_MODE_CONSERVATION) == 0, "init CONSERVATION");

    /* Holding at 80% in CONSERVATION */
    kira_charge_sample_t s = make_sample(40000000ULL, full, full, 0ULL, 30000, true);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "hold at 80%");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CONSERVATION_HOLD && !r.charge_enabled, "holding 80%");

    /* User switches to FULL mode -> 80% <= 95% start threshold, so charging resumes immediately */
    TEST_ASSERT(kira_charge_set_mode(&ctrl, KIRA_CHARGE_MODE_FULL) == 0, "switch to FULL");
    s.power_now_uw = 30000000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update after switch to FULL");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled, "resumed charging");
    TEST_ASSERT(r.time_to_full_min == 20U, "10Wh remaining at 30W == 20 min");

    /* Reaches 85%, user switches back to CONSERVATION -> immediately halts into hold */
    s.energy_now_uwh = 42500000ULL;
    TEST_ASSERT(kira_charge_set_mode(&ctrl, KIRA_CHARGE_MODE_CONSERVATION) == 0,
                "switch back to CONSERVATION");
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update at 85% CONSERVATION");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CONSERVATION_HOLD && !r.charge_enabled,
                "85% immediately enters CONSERVATION_HOLD");

    return 0;
}

static int test_thermal_pause_and_hysteresis(void) {
    kira_charge_controller_t ctrl;
    kira_charge_reading_t    r;
    const uint64_t           full = 50000000ULL;

    TEST_ASSERT(kira_charge_init(&ctrl, KIRA_CHARGE_MODE_FULL) == 0, "init FULL");

    /* Normal charging at 35 C */
    kira_charge_sample_t s = make_sample(25000000ULL, full, full, 30000000ULL, 35000, true);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "normal 35C");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled, "charging at 35C");

    /* Over-temperature at 46.0 C -> THERMAL_PAUSE */
    s.temp_mc = 46000;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "hot 46C");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_THERMAL_PAUSE && !r.charge_enabled, "paused at 46C");
    TEST_ASSERT(r.power_limit_uw == 0ULL, "0W limit while thermally paused");
    TEST_ASSERT(r.time_to_full_min == KIRA_CHARGE_TIME_UNKNOWN, "TTF unknown during thermal pause");
    TEST_ASSERT(ctrl.thermal_pause_count == 1U, "thermal_pause_count == 1");

    /* Cools to 44.0 C (still within 2.0 C hysteresis band) -> remains paused */
    s.temp_mc = 44000;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "44C still paused");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_THERMAL_PAUSE && !r.charge_enabled, "remains paused");

    /* Cools to 43.0 C (<= 45 - 2) -> resumes CHARGING */
    s.temp_mc = 43000;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "43C recovers");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled, "resumed at 43C");

    /* Cold cutoff at -1.0 C -> THERMAL_PAUSE */
    s.temp_mc = -1000;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "cold -1C");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_THERMAL_PAUSE && !r.charge_enabled, "cold pause");
    TEST_ASSERT(ctrl.thermal_pause_count == 2U, "thermal_pause_count == 2");

    /* Warms to 1.0 C (< 0 + 2) -> remains paused */
    s.temp_mc = 1000;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "1C still paused");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_THERMAL_PAUSE, "1C stays paused");

    /* Warms to 2.0 C -> resumes */
    s.temp_mc = 2000;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "2C recovers");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING && r.charge_enabled, "resumed at 2C");

    return 0;
}

static int test_ema_power_smoothing_and_ac_reseed(void) {
    kira_charge_controller_t ctrl;
    kira_charge_reading_t    r;
    const uint64_t           full = 40000000ULL;

    TEST_ASSERT(kira_charge_init(&ctrl, KIRA_CHARGE_MODE_CONSERVATION) == 0, "init");

    /* Discharging: first sample seeds EMA at 10 W */
    kira_charge_sample_t s = make_sample(20000000ULL, full, full, 10000000ULL, 30000, false);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "seed 10W");
    TEST_ASSERT(r.smoothed_power_uw == 10000000ULL, "seeded at 10W");
    TEST_ASSERT(r.time_to_empty_min == 120U, "20Wh / 10W == 120 min");

    /* Spike to 18 W with alpha = 1/4 -> smoothed = 10*0.75 + 18*0.25 = 12 W */
    s.power_now_uw = 18000000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "spike 18W");
    TEST_ASSERT(r.smoothed_power_uw == 12000000ULL, "EMA smoothed to 12W");
    TEST_ASSERT(r.time_to_empty_min == 100U, "20Wh / 12W == 100 min");

    /* Plug in AC at 24 W -> EMA must immediately re-seed to 24 W (no discharge lag) */
    s.ac_online    = true;
    s.power_now_uw = 24000000ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "plug in 24W");
    TEST_ASSERT(r.smoothed_power_uw == 24000000ULL, "re-seeded on AC transition to 24W");
    /* Conservation target is 80% of 40Wh = 32Wh; remaining = 12Wh at 24W = 30 min */
    TEST_ASSERT(r.time_to_full_min == 30U, "12Wh / 24W == 30 min");

    return 0;
}

static int test_config_validation_and_helpers(void) {
    kira_charge_config_t cfg = kira_charge_default_config();
    TEST_ASSERT(kira_charge_validate_config(&cfg), "default config valid");

    /* Invalid start >= stop */
    cfg.conservation_start_pct = 80U;
    TEST_ASSERT(!kira_charge_validate_config(&cfg), "start == stop rejected");

    cfg = kira_charge_default_config();
    cfg.ema_alpha_num = 5U;
    cfg.ema_alpha_den = 4U;
    TEST_ASSERT(!kira_charge_validate_config(&cfg), "alpha > 1 rejected");

    /* Mode name & parsing */
    kira_charge_mode_t mode;
    TEST_ASSERT(strcmp(kira_charge_mode_name(KIRA_CHARGE_MODE_CONSERVATION), "CONSERVATION") == 0,
                "CONSERVATION name");
    TEST_ASSERT(strcmp(kira_charge_mode_name(KIRA_CHARGE_MODE_FULL), "FULL") == 0, "FULL name");
    TEST_ASSERT(strcmp(kira_charge_mode_name(KIRA_CHARGE_MODE_RAPID), "RAPID") == 0, "RAPID name");

    TEST_ASSERT(kira_charge_mode_from_name("conservation", &mode) == 0 &&
                    mode == KIRA_CHARGE_MODE_CONSERVATION,
                "parse conservation");
    TEST_ASSERT(kira_charge_mode_from_name("FULL", &mode) == 0 &&
                    mode == KIRA_CHARGE_MODE_FULL,
                "parse FULL");
    TEST_ASSERT(kira_charge_mode_from_name("Rapid", &mode) == 0 &&
                    mode == KIRA_CHARGE_MODE_RAPID,
                "parse Rapid");
    TEST_ASSERT(kira_charge_mode_from_name("turbo", &mode) != 0, "invalid mode rejected");

    /* State & grade names */
    TEST_ASSERT(strcmp(kira_charge_state_name(KIRA_CHARGE_STATE_CONSERVATION_HOLD),
                       "CONSERVATION_HOLD") == 0,
                "CONSERVATION_HOLD name");
    TEST_ASSERT(strcmp(kira_charge_health_grade_name(KIRA_CHARGE_HEALTH_GOOD), "GOOD") == 0,
                "GOOD grade name");

    /* Duration formatting */
    char buf[32];
    TEST_ASSERT(kira_charge_format_duration(KIRA_CHARGE_TIME_UNKNOWN, buf, sizeof(buf)) == 0 &&
                    strcmp(buf, "--") == 0,
                "format UNKNOWN");
    TEST_ASSERT(kira_charge_format_duration(45U, buf, sizeof(buf)) == 0 &&
                    strcmp(buf, "45m") == 0,
                "format 45m");
    TEST_ASSERT(kira_charge_format_duration(135U, buf, sizeof(buf)) == 0 &&
                    strcmp(buf, "2h 15m") == 0,
                "format 2h 15m");
    TEST_ASSERT(kira_charge_format_duration(135U, buf, 4U) != 0, "tiny buffer rejected");

    /* Reset state and NULL/uninitialized safety */
    kira_charge_controller_t ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    kira_charge_reading_t r;
    kira_charge_sample_t  s = make_sample(1000ULL, 2000ULL, 2000ULL, 500ULL, 25000, false);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) != 0, "uninitialized ctrl rejected");

    TEST_ASSERT(kira_charge_init(&ctrl, KIRA_CHARGE_MODE_CONSERVATION) == 0, "init");
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "valid update");
    TEST_ASSERT(ctrl.update_count == 1U, "update_count == 1");
    TEST_ASSERT(kira_charge_reset_state(&ctrl) == 0, "reset state");
    TEST_ASSERT(ctrl.update_count == 0U && !ctrl.has_sample, "state cleared");

    return 0;
}

static int test_rfc_w19_hardening(void) {
    /* 1. Physical thermal bounds: min >= -40000, max <= 85000 */
    kira_charge_config_t cfg = kira_charge_default_config();
    cfg.min_charge_temp_mc = -40001;
    TEST_ASSERT(!kira_charge_validate_config(&cfg), "min_charge_temp_mc < -40000 rejected");

    cfg = kira_charge_default_config();
    cfg.min_charge_temp_mc = -40000;
    TEST_ASSERT(kira_charge_validate_config(&cfg), "min_charge_temp_mc == -40000 accepted");

    cfg = kira_charge_default_config();
    cfg.max_charge_temp_mc = 85001;
    TEST_ASSERT(!kira_charge_validate_config(&cfg), "max_charge_temp_mc > 85000 rejected");

    cfg = kira_charge_default_config();
    cfg.max_charge_temp_mc = 85000;
    TEST_ASSERT(kira_charge_validate_config(&cfg), "max_charge_temp_mc == 85000 accepted");

    /* 2. Physical power bound: rapid_power_limit_uw <= 240000000ULL (240W) */
    cfg = kira_charge_default_config();
    cfg.rapid_power_limit_uw = 240000001ULL;
    TEST_ASSERT(!kira_charge_validate_config(&cfg), "rapid_power_limit_uw > 240W rejected");

    cfg = kira_charge_default_config();
    cfg.rapid_power_limit_uw = 240000000ULL;
    TEST_ASSERT(kira_charge_validate_config(&cfg), "rapid_power_limit_uw == 240W accepted");

    /* 3. int64_t thermal recovery computation at boundary limits */
    kira_charge_controller_t ctrl;
    kira_charge_reading_t r;
    cfg = kira_charge_default_config();
    cfg.min_charge_temp_mc  = -40000;
    cfg.max_charge_temp_mc  = 85000;
    cfg.rapid_taper_temp_mc = 40000;
    cfg.temp_hysteresis_mc  = 5000;
    TEST_ASSERT(kira_charge_init_with_config(&ctrl, KIRA_CHARGE_MODE_FULL, &cfg) == 0,
                "init with wide thermal bounds");

    kira_charge_sample_t s = make_sample(25000000ULL, 50000000ULL, 50000000ULL,
                                         30000000ULL, -45000, true);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "cold pause at -45C");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_THERMAL_PAUSE, "paused below -40C");

    s.temp_mc = -36000; /* still below recover_min (-35000) */
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "still paused at -36C");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_THERMAL_PAUSE, "remains paused at -36C");

    s.temp_mc = -35000; /* recovers at -35C */
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "recovers at -35C");
    TEST_ASSERT(r.state == KIRA_CHARGE_STATE_CHARGING, "resumes charging at -35C");

    /* 4. uint64_t overflow safety in update_ema_u64() */
    cfg = kira_charge_default_config();
    cfg.ema_alpha_num = UINT32_MAX - 1U;
    cfg.ema_alpha_den = UINT32_MAX;
    TEST_ASSERT(kira_charge_init_with_config(&ctrl, KIRA_CHARGE_MODE_CONSERVATION, &cfg) == 0,
                "init with large EMA denominator");

    s = make_sample(25000000ULL, 50000000ULL, 50000000ULL, UINT64_MAX - 100ULL, 30000, false);
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "seed near UINT64_MAX");
    TEST_ASSERT(r.smoothed_power_uw == UINT64_MAX - 100ULL, "seeded near UINT64_MAX");

    s.power_now_uw = UINT64_MAX;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "update to UINT64_MAX");
    TEST_ASSERT(r.smoothed_power_uw == UINT64_MAX, "EMA near UINT64_MAX does not overflow");

    /* Also test descending from UINT64_MAX with alpha = 1/2 */
    cfg = kira_charge_default_config();
    cfg.ema_alpha_num = 1U;
    cfg.ema_alpha_den = 2U;
    TEST_ASSERT(kira_charge_init_with_config(&ctrl, KIRA_CHARGE_MODE_CONSERVATION, &cfg) == 0,
                "init with alpha 1/2");
    s.power_now_uw = UINT64_MAX;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "seed UINT64_MAX");
    s.power_now_uw = 1ULL;
    TEST_ASSERT(kira_charge_update(&ctrl, &s, &r) == 0, "drop to 1 uW");
    TEST_ASSERT(r.smoothed_power_uw >= (UINT64_MAX / 2ULL) &&
                r.smoothed_power_uw <= (UINT64_MAX / 2ULL) + 1ULL,
                "descending EMA from UINT64_MAX accurate without wraparound");

    return 0;
}


static int test_sysfs_threshold_and_path_validators(void) {
    /* 1. Threshold validation: defaults, boundaries, hysteresis gap */
    TEST_ASSERT(kira_charge_validate_thresholds(75U, 80U) == 0,
                "default longevity 75/80 accepted");
    TEST_ASSERT(kira_charge_validate_thresholds(95U, 100U) == 0,
                "max boundary 95/100 accepted");
    TEST_ASSERT(kira_charge_validate_thresholds(20U, 50U) == 0,
                "min boundary 20/50 accepted");
    TEST_ASSERT(kira_charge_validate_thresholds(45U, 50U) == 0,
                "exact 5% hysteresis at 45/50 accepted");

    /* Invalid end_pct bounds */
    TEST_ASSERT(kira_charge_validate_thresholds(20U, 49U) != 0,
                "end_pct < 50 rejected");
    TEST_ASSERT(kira_charge_validate_thresholds(75U, 101U) != 0,
                "end_pct > 100 rejected");
    TEST_ASSERT(kira_charge_validate_thresholds(20U, 0U) != 0,
                "end_pct == 0 rejected");

    /* Invalid start_pct bounds */
    TEST_ASSERT(kira_charge_validate_thresholds(19U, 80U) != 0,
                "start_pct < 20 rejected");
    TEST_ASSERT(kira_charge_validate_thresholds(96U, 100U) != 0,
                "start_pct > 95 rejected");

    /* Hysteresis gap violations (start_pct + 5 <= end_pct) */
    TEST_ASSERT(kira_charge_validate_thresholds(76U, 80U) != 0,
                "4% hysteresis gap 76/80 rejected");
    TEST_ASSERT(kira_charge_validate_thresholds(80U, 80U) != 0,
                "0% hysteresis gap 80/80 rejected");
    TEST_ASSERT(kira_charge_validate_thresholds(85U, 80U) != 0,
                "start > end rejected");
    TEST_ASSERT(kira_charge_validate_thresholds(46U, 50U) != 0,
                "4% gap at lower end 46/50 rejected");

    /* 2. Battery ID validation: strictly BAT[0-9] or CMB[0-9] */
    TEST_ASSERT(kira_charge_validate_battery_id("BAT0") == 0, "BAT0 accepted");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT9") == 0, "BAT9 accepted");
    TEST_ASSERT(kira_charge_validate_battery_id("CMB0") == 0, "CMB0 accepted");
    TEST_ASSERT(kira_charge_validate_battery_id("CMB1") == 0, "CMB1 accepted");

    TEST_ASSERT(kira_charge_validate_battery_id(NULL) != 0, "NULL rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("") != 0, "empty rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT") != 0, "short BAT rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("CMB") != 0, "short CMB rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT00") != 0, "two-digit BAT00 rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("bat0") != 0, "lowercase bat0 rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("AC0") != 0, "AC0 rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT/") != 0, "slash rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT0/..") != 0, "path traversal rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("../BAT0") != 0, "leading traversal rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT0\n") != 0, "control char newline rejected");
    TEST_ASSERT(kira_charge_validate_battery_id("BAT\x07") != 0, "control char bell rejected");

    /* 3. Sysfs path formatting */
    char path[128];
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0",
                                              "charge_control_start_threshold",
                                              path, sizeof(path)) == 0,
                "format BAT0 start threshold");
    TEST_ASSERT(strcmp(path, "/sys/class/power_supply/BAT0/charge_control_start_threshold") == 0,
                "exact BAT0 start threshold path");

    TEST_ASSERT(kira_charge_format_sysfs_path("CMB1",
                                              "charge_control_end_threshold",
                                              path, sizeof(path)) == 0,
                "format CMB1 end threshold");
    TEST_ASSERT(strcmp(path, "/sys/class/power_supply/CMB1/charge_control_end_threshold") == 0,
                "exact CMB1 end threshold path");

    /* Exact-fit buffer capacity checks */
    char exact_end[58]; /* 57 chars + NUL */
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0",
                                              "charge_control_end_threshold",
                                              exact_end, sizeof(exact_end)) == 0,
                "exact-fit end_threshold buffer accepted");
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0",
                                              "charge_control_end_threshold",
                                              exact_end, sizeof(exact_end) - 1U) != 0,
                "1-byte-short buffer rejected");
    TEST_ASSERT(exact_end[0] == '\0', "failed format clears output buffer");

    /* Reject disallowed attributes, bad battery IDs, and NULL/zero buffers */
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0", "status", path, sizeof(path)) != 0,
                "non-threshold attr status rejected");
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0", "../charge_control_end_threshold",
                                              path, sizeof(path)) != 0,
                "attr with traversal rejected");
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0", NULL, path, sizeof(path)) != 0,
                "NULL attr rejected");
    TEST_ASSERT(kira_charge_format_sysfs_path("../etc", "charge_control_end_threshold",
                                              path, sizeof(path)) != 0,
                "invalid bat_id rejected");
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0", "charge_control_end_threshold",
                                              NULL, sizeof(path)) != 0,
                "NULL out rejected");
    TEST_ASSERT(kira_charge_format_sysfs_path("BAT0", "charge_control_end_threshold",
                                              path, 0U) != 0,
                "zero out_cap rejected");

    return 0;
}


typedef struct {
    uint8_t cur_start;
    uint8_t cur_end;
    int     write_count;
    char    paths[4][128];
    uint8_t vals[4];
    int     fail_on_call;
    int     fail_errno;
} mock_sysfs_bat_t;

static int mock_sysfs_write(const char *path, uint8_t val, void *ctx) {
    mock_sysfs_bat_t *m = (mock_sysfs_bat_t *)ctx;
    int idx = m->write_count;
    if (idx < 4) {
        snprintf(m->paths[idx], sizeof(m->paths[idx]), "%s", path);
        m->vals[idx] = val;
    }
    m->write_count++;

    if (m->fail_on_call > 0 && m->write_count == m->fail_on_call) {
        return m->fail_errno;
    }

    if (strstr(path, "/charge_control_start_threshold") != NULL) {
        if (val >= m->cur_end) {
            return -EINVAL;
        }
        m->cur_start = val;
        return 0;
    }
    if (strstr(path, "/charge_control_end_threshold") != NULL) {
        if (val <= m->cur_start) {
            return -EINVAL;
        }
        m->cur_end = val;
        return 0;
    }
    return -ENOENT;
}

static int test_apply_thresholds_ordered(void) {
    mock_sysfs_bat_t m;

    /* 1. Lowering: 75/80 -> 50/60 (must write start=50 FIRST, then end=60) */
    memset(&m, 0, sizeof(m));
    m.cur_start = 75U;
    m.cur_end   = 80U;
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == 0,
                "lowering 75/80 -> 50/60 succeeds");
    TEST_ASSERT(m.write_count == 2, "lowering performs 2 writes");
    TEST_ASSERT(strcmp(m.paths[0],
                       "/sys/class/power_supply/BAT0/charge_control_start_threshold") == 0 &&
                m.vals[0] == 50U,
                "lowering writes start=50 first");
    TEST_ASSERT(strcmp(m.paths[1],
                       "/sys/class/power_supply/BAT0/charge_control_end_threshold") == 0 &&
                m.vals[1] == 60U,
                "lowering writes end=60 second");
    TEST_ASSERT(m.cur_start == 50U && m.cur_end == 60U, "final lowered state 50/60");

    /* 2. Raising: 40/50 -> 75/80 (must write end=80 FIRST, then start=75) */
    memset(&m, 0, sizeof(m));
    m.cur_start = 40U;
    m.cur_end   = 50U;
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 40U, 75U, 80U,
                                                     mock_sysfs_write, &m) == 0,
                "raising 40/50 -> 75/80 succeeds");
    TEST_ASSERT(m.write_count == 2, "raising performs 2 writes");
    TEST_ASSERT(strcmp(m.paths[0],
                       "/sys/class/power_supply/BAT0/charge_control_end_threshold") == 0 &&
                m.vals[0] == 80U,
                "raising writes end=80 first");
    TEST_ASSERT(strcmp(m.paths[1],
                       "/sys/class/power_supply/BAT0/charge_control_start_threshold") == 0 &&
                m.vals[1] == 75U,
                "raising writes start=75 second");
    TEST_ASSERT(m.cur_start == 75U && m.cur_end == 80U, "final raised state 75/80");

    /* 3. Narrowing: 40/80 -> 50/70 (must write end=70 FIRST, then start=50) */
    memset(&m, 0, sizeof(m));
    m.cur_start = 40U;
    m.cur_end   = 80U;
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT_0-main", 40U, 50U, 70U,
                                                     mock_sysfs_write, &m) == 0,
                "narrowing 40/80 -> 50/70 succeeds");
    TEST_ASSERT(m.write_count == 2, "narrowing performs 2 writes");
    TEST_ASSERT(strcmp(m.paths[0],
                       "/sys/class/power_supply/BAT_0-main/charge_control_end_threshold") == 0 &&
                m.vals[0] == 70U,
                "narrowing writes end=70 first");
    TEST_ASSERT(strcmp(m.paths[1],
                       "/sys/class/power_supply/BAT_0-main/charge_control_start_threshold") == 0 &&
                m.vals[1] == 50U,
                "narrowing writes start=50 second");
    TEST_ASSERT(m.cur_start == 50U && m.cur_end == 70U, "final narrowed state 50/70");

    /* 4. Invalid bat_id, NULL pointers, and invalid thresholds */
    memset(&m, 0, sizeof(m));
    m.cur_start = 75U;
    m.cur_end   = 80U;
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("../", 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "traversal bat_id ../ rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("../BAT0", 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "traversal bat_id ../BAT0 rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0/sub", 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "slash in bat_id rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("", 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "empty bat_id rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
                                                     75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "32-char bat_id rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered(NULL, 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "NULL bat_id rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 50U, 60U,
                                                     NULL, &m) == -EINVAL,
                "NULL write_fn rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 80U, 80U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "new_start == new_end rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 85U, 80U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "new_start > new_end rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 0U, 80U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "new_start == 0 rejected");
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 50U, 101U,
                                                     mock_sysfs_write, &m) == -EINVAL,
                "new_end > 100 rejected");
    TEST_ASSERT(m.write_count == 0, "no writes performed on invalid inputs");

    /* 5. Propagate negative errno from write_fn */
    memset(&m, 0, sizeof(m));
    m.cur_start    = 75U;
    m.cur_end      = 80U;
    m.fail_on_call = 1;
    m.fail_errno   = -EACCES;
    TEST_ASSERT(kira_charge_apply_thresholds_ordered("BAT0", 75U, 50U, 60U,
                                                     mock_sysfs_write, &m) == -EACCES,
                "first write error propagated");
    TEST_ASSERT(m.write_count == 1, "aborts before second write on error");

    return 0;
}

int main(void) {
    printf("Running KiraOS Battery Smart-Charge & Health Conservation Controller tests...\n");

    RUN_TEST(test_battery_health_and_wear);
    RUN_TEST(test_pure_soc_and_minute_estimators);
    RUN_TEST(test_conservation_80_hysteresis_state_machine);
    RUN_TEST(test_full_and_rapid_modes_and_taper);
    RUN_TEST(test_runtime_mode_switching);
    RUN_TEST(test_thermal_pause_and_hysteresis);
    RUN_TEST(test_ema_power_smoothing_and_ac_reseed);
    RUN_TEST(test_config_validation_and_helpers);
    RUN_TEST(test_rfc_w19_hardening);
    RUN_TEST(test_sysfs_threshold_and_path_validators);
    RUN_TEST(test_apply_thresholds_ordered);

    printf("\nResult: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
