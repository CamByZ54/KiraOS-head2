/*
 * KiraOS v1.9.0 System Resource Alert & Health Watchdog Policy Engine Test Suite
 */

#include "kira_guard.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static kira_guard_sample_t make_healthy_sample(uint64_t ts_ms) {
    kira_guard_sample_t s;
    memset(&s, 0, sizeof(s));
    s.timestamp_ms  = ts_ms;
    s.valid_mask    = KIRA_GUARD_MASK_ALL;
    s.cpu_temp_c    = 52.0;
    s.ram_used_pct  = 42.0;
    s.disk_free_mb  = 24000.0;
    s.swap_used_pct = 10.0;
    s.zombie_count  = 0U;
    return s;
}

typedef struct {
    size_t             count;
    kira_guard_alert_t last;
} cb_capture_t;

static void test_alert_cb(const kira_guard_alert_t *alert, void *user_data) {
    cb_capture_t *cap = (cb_capture_t *)user_data;
    if (cap && alert) {
        cap->count++;
        cap->last = *alert;
    }
}

/* 1. Healthy baseline, defaults, and health score */
static void test_baseline_and_defaults(void) {
    kira_guard_engine_t eng;
    kira_guard_eval_result_t res;
    kira_guard_summary_t sum;
    kira_guard_init(&eng);

    check_cond("Engine is initially stale before first evaluation",
               kira_guard_is_stale(&eng, 1000ULL));

    kira_guard_sample_t s = make_healthy_sample(1000ULL);
    check_cond("Evaluate healthy sample succeeds",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.overall_severity == KIRA_GUARD_SEV_OK &&
               res.health_score == 100U &&
               res.alert_count == 0U &&
               res.suppressed_in_step == 0U);

    check_cond("Engine is fresh immediately after evaluation",
               !kira_guard_is_stale(&eng, 15000ULL));
    check_cond("Engine becomes stale after stale_timeout_ms (30s)",
               kira_guard_is_stale(&eng, 31000ULL));

    check_cond("Summary reflects healthy non-stale state at t=2000",
               kira_guard_get_summary(&eng, 2000ULL, &sum) == KIRA_GUARD_OK &&
               sum.overall_severity == KIRA_GUARD_SEV_OK &&
               sum.health_score == 100U &&
               sum.active_warnings == 0U &&
               sum.active_criticals == 0U &&
               sum.eval_count == 1U &&
               !sum.watchdog_stale);
}

/* 2. Validation, NaN/Inf rejection, and monotonic timestamp protection */
static void test_validation_and_errors(void) {
    kira_guard_engine_t eng;
    kira_guard_policy_t pol;
    kira_guard_init(&eng);

    check_cond("Reject NULL engine in set_policy",
               kira_guard_set_policy(NULL, KIRA_GUARD_METRIC_CPU_TEMP_C, &pol) == KIRA_GUARD_ERR_ARGS);
    check_cond("Reject invalid metric ID",
               kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_COUNT, &pol) == KIRA_GUARD_ERR_METRIC);

    /* Invalid inverted high-is-bad thresholds */
    kira_guard_default_policy(KIRA_GUARD_METRIC_CPU_TEMP_C, &pol);
    pol.warn_threshold = 95.0;
    pol.crit_threshold = 80.0;
    check_cond("Reject high-is-bad policy with warn >= crit",
               kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &pol) == KIRA_GUARD_ERR_POLICY);

    /* Invalid inverted low-is-bad thresholds */
    kira_guard_default_policy(KIRA_GUARD_METRIC_DISK_FREE_MB, &pol);
    pol.warn_threshold = 500.0;
    pol.crit_threshold = 1000.0;
    check_cond("Reject low-is-bad policy with warn <= crit",
               kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_DISK_FREE_MB, &pol) == KIRA_GUARD_ERR_POLICY);

    /* Negative hysteresis and zero sustain */
    kira_guard_default_policy(KIRA_GUARD_METRIC_RAM_USED_PCT, &pol);
    pol.hysteresis = -1.0;
    check_cond("Reject negative hysteresis",
               kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_RAM_USED_PCT, &pol) == KIRA_GUARD_ERR_POLICY);
    pol.hysteresis = 2.0;
    pol.sustain_samples = 0U;
    check_cond("Reject zero sustain_samples",
               kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_RAM_USED_PCT, &pol) == KIRA_GUARD_ERR_POLICY);

    /* NaN rejection without mutating state */
    double nan_val = 0.0 / 0.0;
    kira_guard_sample_t s = make_healthy_sample(5000ULL);
    s.cpu_temp_c = nan_val;
    check_cond("Reject NaN metric in sample atomically",
               kira_guard_evaluate(&eng, &s, NULL) == KIRA_GUARD_ERR_ARGS &&
               eng.eval_count == 0U);

    /* Timestamp rewind protection */
    s = make_healthy_sample(5000ULL);
    check_cond("Accept valid sample at t=5000",
               kira_guard_evaluate(&eng, &s, NULL) == KIRA_GUARD_OK);
    s.timestamp_ms = 4999ULL;
    check_cond("Reject timestamp rewind (t=4999 < 5000)",
               kira_guard_evaluate(&eng, &s, NULL) == KIRA_GUARD_ERR_TIME_REWIND);

    check_cond("String helpers return expected non-empty labels",
               strcmp(kira_guard_strerror(KIRA_GUARD_OK), "ok") == 0 &&
               strcmp(kira_guard_metric_name(KIRA_GUARD_METRIC_DISK_FREE_MB), "disk_free") == 0 &&
               strcmp(kira_guard_metric_unit(KIRA_GUARD_METRIC_CPU_TEMP_C), "C") == 0 &&
               strcmp(kira_guard_severity_str(KIRA_GUARD_SEV_CRITICAL), "CRITICAL") == 0 &&
               strcmp(kira_guard_event_str(KIRA_GUARD_EVENT_RECOVERED), "RECOVERED") == 0 &&
               strcmp(kira_guard_suppress_str(KIRA_GUARD_SUPPRESS_COOLDOWN), "COOLDOWN") == 0);
}

/* 3. High-is-bad hysteresis state machine (CPU temp C) */
static void test_hysteresis_high_is_bad(void) {
    kira_guard_engine_t eng;
    kira_guard_eval_result_t res;
    kira_guard_metric_state_t st;
    kira_guard_init(&eng);

    /* Default CPU temp: warn=80, crit=92, hyst=4, cooldown=60000 */
    kira_guard_sample_t s = make_healthy_sample(1000ULL);
    s.cpu_temp_c = 80.0;
    check_cond("CPU 80.0C triggers WARNING",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_TRIGGERED &&
               res.alerts[0].new_severity == KIRA_GUARD_SEV_WARNING &&
               res.health_score == 88U);

    /* Drop to 77.0C: inside hysteresis deadband (76..80), must remain WARNING */
    s.timestamp_ms = 2000ULL;
    s.cpu_temp_c = 77.0;
    check_cond("CPU 77.0C stays WARNING inside hysteresis band (recover <= 76.0)",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.severity == KIRA_GUARD_SEV_WARNING &&
               res.alert_count == 0U);

    /* Escalate to 93.0C during cooldown: must bypass cooldown and emit CRITICAL */
    s.timestamp_ms = 3000ULL;
    s.cpu_temp_c = 93.0;
    check_cond("CPU 93.0C escalates WARNING -> CRITICAL bypassing cooldown",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_ESCALATED &&
               res.alerts[0].prev_severity == KIRA_GUARD_SEV_WARNING &&
               res.alerts[0].new_severity == KIRA_GUARD_SEV_CRITICAL &&
               res.health_score == 70U);

    /* Drop to 89.0C: inside critical hysteresis deadband (88..92), stays CRITICAL */
    s.timestamp_ms = 4000ULL;
    s.cpu_temp_c = 89.0;
    check_cond("CPU 89.0C stays CRITICAL inside critical hysteresis band (<= 88.0)",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.severity == KIRA_GUARD_SEV_CRITICAL);

    /* Drop to 88.0C: de-escalates CRITICAL -> WARNING */
    s.timestamp_ms = 5000ULL;
    s.cpu_temp_c = 88.0;
    check_cond("CPU 88.0C de-escalates CRITICAL -> WARNING",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.severity == KIRA_GUARD_SEV_WARNING);

    /* Drop to 76.0C: recovers WARNING -> OK and emits RECOVERED */
    s.timestamp_ms = 6000ULL;
    s.cpu_temp_c = 76.0;
    check_cond("CPU 76.0C recovers to OK and emits RECOVERED",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.overall_severity == KIRA_GUARD_SEV_OK &&
               res.health_score == 100U &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_RECOVERED &&
               res.alerts[0].new_severity == KIRA_GUARD_SEV_OK);

    /* Direct CRITICAL -> OK jump */
    s.timestamp_ms = 100000ULL;
    s.cpu_temp_c = 95.0;
    kira_guard_evaluate(&eng, &s, &res);
    s.timestamp_ms = 101000ULL;
    s.cpu_temp_c = 70.0;
    check_cond("Direct CRITICAL -> OK jump works cleanly",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.overall_severity == KIRA_GUARD_SEV_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_RECOVERED &&
               res.alerts[0].prev_severity == KIRA_GUARD_SEV_CRITICAL);
}

/* 4. Low-is-bad hysteresis state machine (Disk free MB) and zero-hysteresis boundary */
static void test_hysteresis_low_is_bad_and_zero(void) {
    kira_guard_engine_t eng;
    kira_guard_eval_result_t res;
    kira_guard_metric_state_t st;
    kira_guard_init(&eng);

    /* Default Disk free: warn=2048, crit=512, hyst=256 */
    kira_guard_sample_t s = make_healthy_sample(1000ULL);
    s.disk_free_mb = 2048.0;
    check_cond("Disk 2048 MB triggers WARNING",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].metric == KIRA_GUARD_METRIC_DISK_FREE_MB &&
               res.alerts[0].new_severity == KIRA_GUARD_SEV_WARNING);

    /* Rise to 2250 MB: still below 2048 + 256 = 2304 MB -> stays WARNING */
    s.timestamp_ms = 2000ULL;
    s.disk_free_mb = 2250.0;
    check_cond("Disk 2250 MB stays WARNING inside low-is-bad hysteresis band",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_DISK_FREE_MB, &st) == KIRA_GUARD_OK &&
               st.severity == KIRA_GUARD_SEV_WARNING);

    /* Drop to 500 MB -> CRITICAL */
    s.timestamp_ms = 3000ULL;
    s.disk_free_mb = 500.0;
    check_cond("Disk 500 MB escalates to CRITICAL",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_ESCALATED &&
               res.alerts[0].new_severity == KIRA_GUARD_SEV_CRITICAL);

    /* Rise to 2304 MB -> recovers straight to OK */
    s.timestamp_ms = 4000ULL;
    s.disk_free_mb = 2304.0;
    check_cond("Disk 2304 MB recovers directly to OK",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.overall_severity == KIRA_GUARD_SEV_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_RECOVERED);

    /* Zero-hysteresis boundary stability check on zombie count */
    kira_guard_policy_t zp;
    kira_guard_default_policy(KIRA_GUARD_METRIC_ZOMBIE_COUNT, &zp);
    zp.hysteresis = 0.0;
    zp.cooldown_ms = 0ULL;
    zp.repeat_while_active = false;
    check_cond("Set zero-hysteresis policy for zombies",
               kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_ZOMBIE_COUNT, &zp) == KIRA_GUARD_OK);

    bool emitted = false;
    kira_guard_alert_t alert;
    check_cond("Zombies=5 triggers WARNING with 0 hysteresis",
               kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_ZOMBIE_COUNT, 5.0, 5000ULL, &emitted, &alert) == KIRA_GUARD_OK &&
               emitted && alert.new_severity == KIRA_GUARD_SEV_WARNING);
    check_cond("Zombies=5 again does NOT flap back to OK with 0 hysteresis",
               kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_ZOMBIE_COUNT, 5.0, 6000ULL, &emitted, &alert) == KIRA_GUARD_OK &&
               !emitted &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_ZOMBIE_COUNT, &st) == KIRA_GUARD_OK &&
               st.severity == KIRA_GUARD_SEV_WARNING);
    check_cond("Zombies=4 recovers to OK with 0 hysteresis",
               kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_ZOMBIE_COUNT, 4.0, 7000ULL, &emitted, &alert) == KIRA_GUARD_OK &&
               emitted && alert.event == KIRA_GUARD_EVENT_RECOVERED);
}

/* 5. Per-alert cooldown anti-spam, flapping suppression, and per-metric isolation */
static void test_cooldown_and_antispam(void) {
    kira_guard_engine_t eng;
    kira_guard_eval_result_t res;
    kira_guard_metric_state_t st;
    kira_guard_init(&eng);

    /* RAM default: warn=85%, crit=95%, hyst=5%, cooldown=60000ms */
    kira_guard_sample_t s = make_healthy_sample(10000ULL);
    s.ram_used_pct = 88.0;
    check_cond("Initial RAM 88% fires immediately at t=10000",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_TRIGGERED);

    /* Poll 10 times within cooldown (t=15000..60000): zero alerts should fire */
    size_t spam_emitted = 0U;
    for (uint64_t t = 15000ULL; t <= 65000ULL; t += 5000ULL) {
        s.timestamp_ms = t;
        kira_guard_evaluate(&eng, &s, &res);
        spam_emitted += res.alert_count;
    }
    check_cond("No reminder spam during 60s RAM cooldown window",
               spam_emitted == 0U &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_RAM_USED_PCT, &st) == KIRA_GUARD_OK &&
               st.alerts_suppressed == 11U &&
               st.last_suppress_reason == KIRA_GUARD_SUPPRESS_COOLDOWN);

    /* Simultaneous Swap warning during RAM cooldown must NOT be blocked */
    s.timestamp_ms = 66000ULL;
    s.swap_used_pct = 75.0;
    check_cond("Per-metric isolation: Swap alert fires while RAM is in cooldown",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].metric == KIRA_GUARD_METRIC_SWAP_USED_PCT &&
               res.alerts[0].event == KIRA_GUARD_EVENT_TRIGGERED);

    /* At t=70000 (60s after t=10000), RAM reminder fires */
    s.timestamp_ms = 70000ULL;
    check_cond("RAM reminder fires once 60s cooldown elapses at t=70000",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].metric == KIRA_GUARD_METRIC_RAM_USED_PCT &&
               res.alerts[0].event == KIRA_GUARD_EVENT_REMINDER);

    /* Flapping test: RAM recovers at t=75000, spikes again at t=80000 (within 60s of t=70000) */
    s.timestamp_ms = 75000ULL;
    s.ram_used_pct = 70.0;
    check_cond("RAM recovers at t=75000",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].event == KIRA_GUARD_EVENT_RECOVERED);

    s.timestamp_ms = 80000ULL;
    s.ram_used_pct = 89.0;
    check_cond("Flapping RAM re-trigger within cooldown is suppressed",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 0U &&
               res.suppressed_in_step == 2U); /* RAM trigger + Swap reminder both in cooldown */

    /* Strict cooldown when bypass_cooldown_on_escalation == false */
    kira_guard_policy_t pol;
    kira_guard_default_policy(KIRA_GUARD_METRIC_CPU_TEMP_C, &pol);
    pol.bypass_cooldown_on_escalation = false;
    pol.cooldown_ms = 30000ULL;
    kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &pol);

    bool emitted = false;
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 82.0, 90000ULL, &emitted, NULL);
    check_cond("CPU warn emitted with strict cooldown policy", emitted);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 95.0, 95000ULL, &emitted, NULL);
    check_cond("CPU escalation suppressed when bypass_cooldown_on_escalation=false",
               !emitted &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.severity == KIRA_GUARD_SEV_CRITICAL &&
               st.last_suppress_reason == KIRA_GUARD_SUPPRESS_COOLDOWN);
}

/* 6. Sustain debouncing, acknowledge, snooze, and unsnooze */
static void test_sustain_ack_and_snooze(void) {
    kira_guard_engine_t eng;
    kira_guard_policy_t pol;
    kira_guard_metric_state_t st;
    kira_guard_alert_t alert;
    bool emitted = false;

    kira_guard_init(&eng);
    kira_guard_default_policy(KIRA_GUARD_METRIC_CPU_TEMP_C, &pol);
    pol.sustain_samples = 3U;
    pol.cooldown_ms = 10000ULL;
    kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &pol);

    /* 2 breaching samples + 1 healthy sample -> should NOT trigger */
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 85.0, 1000ULL, &emitted, &alert);
    check_cond("Sustain 1/3 does not trigger", !emitted);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 85.0, 2000ULL, &emitted, &alert);
    check_cond("Sustain 2/3 does not trigger", !emitted);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 70.0, 3000ULL, &emitted, &alert);
    check_cond("Healthy sample resets sustain counter",
               !emitted &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.pending_escalate_count == 0U &&
               st.severity == KIRA_GUARD_SEV_OK);

    /* 3 consecutive breaching samples -> triggers on 3rd */
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 85.0, 4000ULL, &emitted, &alert);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 86.0, 5000ULL, &emitted, &alert);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 87.0, 6000ULL, &emitted, &alert);
    check_cond("Sustain 3/3 triggers WARNING on 3rd consecutive breach",
               emitted && alert.event == KIRA_GUARD_EVENT_TRIGGERED &&
               alert.new_severity == KIRA_GUARD_SEV_WARNING);

    /* Acknowledge silences reminders even after cooldown expires */
    check_cond("Acknowledge CPU warning succeeds",
               kira_guard_acknowledge(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C) == KIRA_GUARD_OK);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 85.0, 20000ULL, &emitted, &alert);
    check_cond("Acknowledged metric suppresses reminder after cooldown",
               !emitted &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.last_suppress_reason == KIRA_GUARD_SUPPRESS_ACKNOWLEDGED);

    /* Escalation to CRITICAL (3 sustained samples) clears acknowledgement and notifies */
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 94.0, 21000ULL, &emitted, &alert);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 95.0, 22000ULL, &emitted, &alert);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 96.0, 23000ULL, &emitted, &alert);
    check_cond("Escalation to CRITICAL overrides acknowledgement and emits",
               emitted && alert.event == KIRA_GUARD_EVENT_ESCALATED &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               !st.acknowledged);

    /* Snooze suppresses alerts until expiry, then resumes */
    check_cond("Snooze CPU metric for 30s at t=24000",
               kira_guard_snooze(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 24000ULL, 30000ULL) == KIRA_GUARD_OK);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 96.0, 40000ULL, &emitted, &alert);
    check_cond("Snoozed metric suppresses reminder at t=40000",
               !emitted &&
               kira_guard_get_metric_state(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, &st) == KIRA_GUARD_OK &&
               st.last_suppress_reason == KIRA_GUARD_SUPPRESS_SNOOZED);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 96.0, 54000ULL, &emitted, &alert);
    check_cond("Snooze automatically expires at t=54000 and reminder emits",
               emitted && alert.event == KIRA_GUARD_EVENT_REMINDER);

    /* Unsnooze immediately restores notifications */
    kira_guard_snooze(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 55000ULL, 60000ULL);
    kira_guard_unsnooze(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C);
    kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_CPU_TEMP_C, 96.0, 65000ULL, &emitted, &alert);
    check_cond("Unsnooze restores notifications immediately",
               emitted && alert.event == KIRA_GUARD_EVENT_REMINDER);
}

/* 7. Partial masks, callbacks, history ring buffer wrap, and report/JSON formatting */
static void test_callback_history_and_formatting(void) {
    kira_guard_engine_t eng;
    kira_guard_policy_t pol;
    cb_capture_t cap;
    memset(&cap, 0, sizeof(cap));

    kira_guard_init(&eng);
    kira_guard_set_callback(&eng, test_alert_cb, &cap);

    /* Partial valid_mask updates only zombie count */
    kira_guard_sample_t s;
    memset(&s, 0, sizeof(s));
    s.timestamp_ms = 1000ULL;
    s.valid_mask   = KIRA_GUARD_MASK_ZOMBIES;
    s.zombie_count = 25U; /* Critical (>= 20) */
    s.cpu_temp_c   = 0.0 / 0.0; /* Unmasked NaN must be ignored */
    kira_guard_eval_result_t res;
    check_cond("Partial valid_mask ignores unmasked fields and evaluates zombies",
               kira_guard_evaluate(&eng, &s, &res) == KIRA_GUARD_OK &&
               res.alert_count == 1U &&
               res.alerts[0].metric == KIRA_GUARD_METRIC_ZOMBIE_COUNT &&
               res.alerts[0].new_severity == KIRA_GUARD_SEV_CRITICAL &&
               cap.count == 1U &&
               cap.last.seq_id == 1U);

    /* Ring buffer wraparound (> KIRA_GUARD_HISTORY_MAX alerts) */
    kira_guard_default_policy(KIRA_GUARD_METRIC_SWAP_USED_PCT, &pol);
    pol.cooldown_ms = 10ULL;
    kira_guard_set_policy(&eng, KIRA_GUARD_METRIC_SWAP_USED_PCT, &pol);

    for (uint64_t i = 0U; i < 80U; ++i) {
        bool emitted = false;
        kira_guard_evaluate_metric(&eng, KIRA_GUARD_METRIC_SWAP_USED_PCT, 80.0,
                                   2000ULL + i * 20ULL, &emitted, NULL);
    }

    kira_guard_alert_t hist[KIRA_GUARD_HISTORY_MAX];
    size_t got = kira_guard_get_history(&eng, hist, KIRA_GUARD_HISTORY_MAX);
    check_cond("History ring buffer retains latest 64 alerts in oldest-to-newest order",
               got == KIRA_GUARD_HISTORY_MAX &&
               hist[0].seq_id == (81ULL - KIRA_GUARD_HISTORY_MAX + 1ULL) &&
               hist[got - 1U].seq_id == 81ULL &&
               cap.count == 81U);

    /* Text report & JSON formatting */
    char small_buf[16];
    char report_buf[2048];
    char json_buf[2048];
    check_cond("Report returns BUFFER error on undersized buffer",
               kira_guard_format_report(&eng, 5000ULL, small_buf, sizeof(small_buf)) == KIRA_GUARD_ERR_BUFFER);
    check_cond("Report formats cleanly into sufficient buffer",
               kira_guard_format_report(&eng, 5000ULL, report_buf, sizeof(report_buf)) == KIRA_GUARD_OK &&
               strstr(report_buf, "KiraOS Guard v1.9.0") != NULL &&
               strstr(report_buf, "CRITICAL") != NULL &&
               strstr(report_buf, "zombies") != NULL);
    check_cond("JSON formats cleanly into sufficient buffer",
               kira_guard_format_json(&eng, 5000ULL, json_buf, sizeof(json_buf)) == KIRA_GUARD_OK &&
               strstr(json_buf, "\"version\":\"1.9.0\"") != NULL &&
               strstr(json_buf, "\"overall\":\"CRITICAL\"") != NULL &&
               strstr(json_buf, "\"name\":\"disk_free\"") != NULL);
}

int main(void) {
    printf("=== KiraOS v1.9.0 System Resource Alert & Health Watchdog Policy Engine Tests ===\n");
    test_baseline_and_defaults();
    test_validation_and_errors();
    test_hysteresis_high_is_bad();
    test_hysteresis_low_is_bad_and_zero();
    test_cooldown_and_antispam();
    test_sustain_ack_and_snooze();
    test_callback_history_and_formatting();

    printf("\nSummary: %d/%d checks passed.\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
