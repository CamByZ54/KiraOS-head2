/*
 * KiraOS v1.7.0 Civil Calendar, Hardware RTC & Wake-Alarm Scheduler Test Suite
 */

#include "kira_rtc.h"

#include <stdio.h>
#include <stdlib.h>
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

static int approx_eq(double a, double b, double tol) {
    double d = a - b;
    if (d < 0.0) {
        d = -d;
    }
    return d <= tol;
}

/* 1. Leap-year rules & days-in-month across centuries */
static void test_leap_years_and_calendar(void) {
    check_cond("1970 is not a leap year", !kira_rtc_is_leap_year(1970));
    check_cond("1900 is not a leap year (century)", !kira_rtc_is_leap_year(1900));
    check_cond("2000 is a leap year (400-year rule)", kira_rtc_is_leap_year(2000));
    check_cond("2024 is a leap year", kira_rtc_is_leap_year(2024));
    check_cond("2026 is not a leap year", !kira_rtc_is_leap_year(2026));
    check_cond("2038 is not a leap year", !kira_rtc_is_leap_year(2038));
    check_cond("2100 is not a leap year (century)", !kira_rtc_is_leap_year(2100));
    check_cond("2400 is a leap year (400-year rule)", kira_rtc_is_leap_year(2400));

    check_cond("Feb 2000 has 29 days", kira_rtc_days_in_month(2000, 2U) == 29U);
    check_cond("Feb 2024 has 29 days", kira_rtc_days_in_month(2024, 2U) == 29U);
    check_cond("Feb 2026 has 28 days", kira_rtc_days_in_month(2026, 2U) == 28U);
    check_cond("Feb 2100 has 28 days", kira_rtc_days_in_month(2100, 2U) == 28U);
    check_cond("Invalid month 0 returns 0", kira_rtc_days_in_month(2026, 0U) == 0U);
    check_cond("Invalid month 13 returns 0", kira_rtc_days_in_month(2026, 13U) == 0U);

    check_cond("2024-12-31 day_of_year == 366", kira_rtc_day_of_year(2024, 12U, 31U) == 366U);
    check_cond("2026-12-31 day_of_year == 365", kira_rtc_day_of_year(2026, 12U, 31U) == 365U);
    check_cond("2026-12-06 day_of_year == 340", kira_rtc_day_of_year(2026, 12U, 6U) == 340U);

    /* Invalid leap day in 2100 and 2026 rejected */
    kira_rtc_datetime_t bad_2100 = { 2100, 2U, 29U, 0U, 0U, 0U };
    kira_rtc_datetime_t bad_2026 = { 2026, 2U, 29U, 12U, 0U, 0U };
    kira_rtc_datetime_t bad_sec  = { 2026, 12U, 6U, 12U, 0U, 60U };
    int64_t ep = 0;
    check_cond("Reject 2100-02-29", kira_rtc_to_epoch(&bad_2100, &ep) == KIRA_RTC_ERR_INVALID_DATE);
    check_cond("Reject 2026-02-29", kira_rtc_to_epoch(&bad_2026, &ep) == KIRA_RTC_ERR_INVALID_DATE);
    check_cond("Reject second == 60", kira_rtc_to_epoch(&bad_sec, &ep) == KIRA_RTC_ERR_INVALID_DATE);
}

/* 2. Exact Civil Date <-> Unix Epoch vectors (1970, 2000, 2024, 2026, 2038, 2100, pre-1970) */
typedef struct {
    const char         *label;
    kira_rtc_datetime_t dt;
    int64_t             expected_epoch;
    kira_rtc_dow_t      expected_dow;
} epoch_vector_t;

static void test_epoch_vectors(void) {
    static const epoch_vector_t k_vectors[] = {
        { "1969-12-31T23:59:59Z (pre-epoch -1)",
          { 1969, 12U, 31U, 23U, 59U, 59U }, -1LL, KIRA_RTC_DOW_WEDNESDAY },
        { "1970-01-01T00:00:00Z (Unix epoch)",
          { 1970, 1U, 1U, 0U, 0U, 0U }, 0LL, KIRA_RTC_DOW_THURSDAY },
        { "2000-01-01T00:00:00Z (Y2K)",
          { 2000, 1U, 1U, 0U, 0U, 0U }, 946684800LL, KIRA_RTC_DOW_SATURDAY },
        { "2000-02-29T12:34:56Z (Y2K leap day)",
          { 2000, 2U, 29U, 12U, 34U, 56U }, 951827696LL, KIRA_RTC_DOW_TUESDAY },
        { "2000-03-01T00:00:00Z (day after Y2K leap)",
          { 2000, 3U, 1U, 0U, 0U, 0U }, 951868800LL, KIRA_RTC_DOW_WEDNESDAY },
        { "2024-02-29T23:59:59Z (2024 leap day)",
          { 2024, 2U, 29U, 23U, 59U, 59U }, 1709251199LL, KIRA_RTC_DOW_THURSDAY },
        { "2026-12-06T00:00:00Z (Today 2026-12-06)",
          { 2026, 12U, 6U, 0U, 0U, 0U }, 1796515200LL, KIRA_RTC_DOW_SUNDAY },
        { "2038-01-19T03:14:07Z (INT32_MAX Y2K38)",
          { 2038, 1U, 19U, 3U, 14U, 7U }, 2147483647LL, KIRA_RTC_DOW_TUESDAY },
        { "2038-01-19T03:14:08Z (INT32_MAX + 1)",
          { 2038, 1U, 19U, 3U, 14U, 8U }, 2147483648LL, KIRA_RTC_DOW_TUESDAY },
        { "2100-02-28T23:59:59Z (pre-non-leap century)",
          { 2100, 2U, 28U, 23U, 59U, 59U }, 4107542399LL, KIRA_RTC_DOW_SUNDAY },
        { "2100-03-01T00:00:00Z (2100 skips Feb 29)",
          { 2100, 3U, 1U, 0U, 0U, 0U }, 4107542400LL, KIRA_RTC_DOW_MONDAY }
    };

    for (size_t i = 0U; i < sizeof(k_vectors) / sizeof(k_vectors[0]); i++) {
        const epoch_vector_t *v = &k_vectors[i];
        int64_t ep = 0;
        kira_rtc_datetime_t rt;
        kira_rtc_dow_t dow = KIRA_RTC_DOW_SUNDAY;

        int rc1 = kira_rtc_to_epoch(&v->dt, &ep);
        int rc2 = kira_rtc_from_epoch(v->expected_epoch, &rt);
        int rc3 = kira_rtc_day_of_week(v->dt.year, v->dt.month, v->dt.day, &dow);
        kira_rtc_dow_t dow_ep = kira_rtc_dow_from_epoch(v->expected_epoch);

        int ok = (rc1 == KIRA_RTC_OK) &&
                 (ep == v->expected_epoch) &&
                 (rc2 == KIRA_RTC_OK) &&
                 (rt.year == v->dt.year && rt.month == v->dt.month && rt.day == v->dt.day &&
                  rt.hour == v->dt.hour && rt.minute == v->dt.minute && rt.second == v->dt.second) &&
                 (rc3 == KIRA_RTC_OK) &&
                 (dow == v->expected_dow) &&
                 (dow_ep == v->expected_dow);

        check_cond(v->label, ok);
    }

    /* Verify consecutive-day continuity across 400 full years (146,097 days) */
    int64_t start_days = 0;
    int rc = kira_rtc_days_from_civil(1970, 1U, 1U, &start_days);
    int continuous = (rc == KIRA_RTC_OK && start_days == 0);
    for (int64_t d = 0; d < 146097LL && continuous; d++) {
        int32_t y = 0;
        uint8_t m = 0U, day = 0U;
        int64_t back = -1;
        if (kira_rtc_civil_from_days(d, &y, &m, &day) != KIRA_RTC_OK ||
            kira_rtc_days_from_civil(y, m, day, &back) != KIRA_RTC_OK ||
            back != d) {
            continuous = 0;
        }
    }
    check_cond("400-year full Gregorian cycle (146,097 days) bijective round-trip", continuous);
    check_cond("Weekday name for Sunday", strcmp(kira_rtc_dow_name(KIRA_RTC_DOW_SUNDAY), "Sunday") == 0);
    check_cond("Weekday name for Saturday", strcmp(kira_rtc_dow_name(KIRA_RTC_DOW_SATURDAY), "Saturday") == 0);
}

/* 3. ISO-8601 UTC formatting & parsing */
static void test_iso8601(void) {
    kira_rtc_datetime_t dt = { 2026, 12U, 6U, 23U, 15U, 20U };
    char buf[32];
    check_cond("Format ISO-8601 2026-12-06T23:15:20Z",
               kira_rtc_format_iso8601(&dt, buf, sizeof(buf)) == KIRA_RTC_OK &&
               strcmp(buf, "2026-12-06T23:15:20Z") == 0);

    kira_rtc_datetime_t parsed;
    check_cond("Parse ISO-8601 round-trip",
               kira_rtc_parse_iso8601(buf, &parsed) == KIRA_RTC_OK &&
               parsed.year == 2026 && parsed.month == 12U && parsed.day == 6U &&
               parsed.hour == 23U && parsed.minute == 15U && parsed.second == 20U);

    check_cond("Reject short buffer for ISO-8601",
               kira_rtc_format_iso8601(&dt, buf, 20U) == KIRA_RTC_ERR_BUFSIZE);
    check_cond("Reject malformed ISO-8601",
               kira_rtc_parse_iso8601("2026/12/06 23:15:20Z", &parsed) == KIRA_RTC_ERR_FORMAT);
    check_cond("Reject invalid date in ISO-8601 (2100-02-29)",
               kira_rtc_parse_iso8601("2100-02-29T00:00:00Z", &parsed) == KIRA_RTC_ERR_INVALID_DATE);
}

/* 4. Hardware RTC registers (BCD), ticking, and alarm IRQ */
static void test_hardware_rtc(void) {
    check_cond("BCD encode 59 -> 0x59", kira_rtc_bin_to_bcd(59U) == 0x59);
    check_cond("BCD decode 0x59 -> 59", kira_rtc_bcd_to_bin(0x59U) == 59);
    check_cond("BCD reject invalid nibble 0x2A", kira_rtc_bcd_to_bin(0x2AU) == -1);
    check_cond("BCD reject > 99", kira_rtc_bin_to_bcd(100U) == -1);

    kira_rtc_hw_t hw;
    check_cond("HW RTC init succeeds with oscillator_fault=true",
               kira_rtc_hw_init(&hw) == KIRA_RTC_OK && hw.oscillator_fault && !hw.time_valid);

    int64_t t0 = 1796515200LL; /* 2026-12-06T00:00:00Z */
    check_cond("HW RTC set_time clears fault & validates clock",
               kira_rtc_hw_set_time(&hw, t0) == KIRA_RTC_OK && !hw.oscillator_fault && hw.time_valid);

    kira_rtc_hw_regs_t regs;
    check_cond("HW RTC read BCD regs for 2026-12-06T00:00:00Z",
               kira_rtc_hw_read_regs(&hw, &regs) == KIRA_RTC_OK &&
               regs.century_bcd == 0x20U && regs.year_bcd == 0x26U &&
               regs.month_bcd == 0x12U && regs.day_bcd == 0x06U &&
               regs.dow == (uint8_t)KIRA_RTC_DOW_SUNDAY);

    /* Write 2038-01-19T03:14:08Z via BCD regs */
    kira_rtc_hw_regs_t y2k38_regs = {
        .sec_bcd     = 0x08U,
        .min_bcd     = 0x14U,
        .hour_bcd    = 0x03U,
        .dow         = (uint8_t)KIRA_RTC_DOW_TUESDAY,
        .day_bcd     = 0x19U,
        .month_bcd   = 0x01U,
        .year_bcd    = 0x38U,
        .century_bcd = 0x20U
    };
    int64_t read_back = 0;
    check_cond("HW RTC write BCD regs for 2038-01-19T03:14:08Z",
               kira_rtc_hw_write_regs(&hw, &y2k38_regs) == KIRA_RTC_OK &&
               kira_rtc_hw_get_time(&hw, &read_back) == KIRA_RTC_OK &&
               read_back == 2147483648LL);

    /* Arm hardware wake alarm 10 seconds ahead and tick */
    check_cond("HW RTC set_alarm +10s (not yet pending)",
               kira_rtc_hw_set_alarm(&hw, read_back + 10LL) == KIRA_RTC_OK &&
               !kira_rtc_hw_check_irq(&hw, false));

    check_cond("HW RTC tick 9.5s -> IRQ still false",
               kira_rtc_hw_tick_ns(&hw, 9500000000LL) == KIRA_RTC_OK &&
               !kira_rtc_hw_check_irq(&hw, false));

    check_cond("HW RTC tick 0.5s -> IRQ fires and clears on ack",
               kira_rtc_hw_tick_ns(&hw, 500000000LL) == KIRA_RTC_OK &&
               kira_rtc_hw_check_irq(&hw, true) &&
               !kira_rtc_hw_check_irq(&hw, false));
}

/* 5. Wake-Alarm Queue (add / cancel / next_due / fire / repeating / hw sync) */
typedef struct {
    uint32_t ids[16];
    int64_t  epochs[16];
    size_t   count;
} fire_log_t;

static void record_alarm_cb(uint32_t alarm_id, int64_t fired_epoch, void *user_data) {
    fire_log_t *log = (fire_log_t *)user_data;
    if (log != NULL && log->count < 16U) {
        log->ids[log->count]    = alarm_id;
        log->epochs[log->count] = fired_epoch;
        log->count++;
    }
}

static void test_wake_alarm_queue(void) {
    kira_rtc_alarm_queue_t q;
    fire_log_t log;
    memset(&log, 0, sizeof(log));

    check_cond("Queue init succeeds and is empty",
               kira_rtc_queue_init(&q) == KIRA_RTC_OK &&
               kira_rtc_alarm_count(&q) == 0U &&
               kira_rtc_alarm_next_due(&q, NULL, NULL) == KIRA_RTC_ERR_EMPTY);

    const int64_t base = 1796515200LL; /* 2026-12-06T00:00:00Z */
    uint32_t id_late = 0U, id_early = 0U, id_tie = 0U, id_rep = 0U, id_cancel = 0U;

    check_cond("Add 5 alarms (one-shot, tie, repeating, cancelable)",
               kira_rtc_alarm_add(&q, base + 300LL, 0LL, KIRA_RTC_ALARM_FLAG_WAKE,
                                  "late", record_alarm_cb, &log, &id_late) == KIRA_RTC_OK &&
               kira_rtc_alarm_add(&q, base + 100LL, 0LL, KIRA_RTC_ALARM_FLAG_WAKE,
                                  "early", record_alarm_cb, &log, &id_early) == KIRA_RTC_OK &&
               kira_rtc_alarm_add(&q, base + 100LL, 0LL, KIRA_RTC_ALARM_FLAG_WAKE,
                                  "tie", record_alarm_cb, &log, &id_tie) == KIRA_RTC_OK &&
               kira_rtc_alarm_add(&q, base + 60LL, 60LL, KIRA_RTC_ALARM_FLAG_WAKE,
                                  "heartbeat", record_alarm_cb, &log, &id_rep) == KIRA_RTC_OK &&
               kira_rtc_alarm_add(&q, base + 50LL, 0LL, KIRA_RTC_ALARM_FLAG_WAKE,
                                  "cancel_me", record_alarm_cb, &log, &id_cancel) == KIRA_RTC_OK &&
               kira_rtc_alarm_count(&q) == 5U);

    int64_t next_due = 0;
    uint32_t next_id = 0U;
    check_cond("next_due returns earliest alarm (base + 50)",
               kira_rtc_alarm_next_due(&q, &next_due, &next_id) == KIRA_RTC_OK &&
               next_due == base + 50LL && next_id == id_cancel);

    check_cond("Cancel earliest alarm updates next_due to repeating (base + 60)",
               kira_rtc_alarm_cancel(&q, id_cancel) == KIRA_RTC_OK &&
               kira_rtc_alarm_cancel(&q, id_cancel) == KIRA_RTC_ERR_NOT_FOUND &&
               kira_rtc_alarm_count(&q) == 4U &&
               kira_rtc_alarm_next_due(&q, &next_due, &next_id) == KIRA_RTC_OK &&
               next_due == base + 60LL && next_id == id_rep);

    /* Sync with hardware RTC */
    kira_rtc_hw_t hw;
    kira_rtc_hw_init(&hw);
    kira_rtc_hw_set_time(&hw, base);
    check_cond("alarm_sync_hw programs HW RTC to base + 60",
               kira_rtc_alarm_sync_hw(&q, &hw) == KIRA_RTC_OK &&
               hw.alarm_enabled && hw.alarm_epoch_sec == base + 60LL);

    /* Fire at base + 125: should fire id_rep (60), id_early (100), id_tie (100) in order.
     * Repeating id_rep (period 60) should advance strictly past 125 -> base + 180. */
    size_t fired = 0U;
    check_cond("Fire at base + 125 invokes 3 alarms in deterministic order",
               kira_rtc_alarm_fire(&q, base + 125LL, &fired) == KIRA_RTC_OK &&
               fired == 3U &&
               log.count == 3U &&
               log.ids[0] == id_rep &&
               log.ids[1] == id_early &&
               log.ids[2] == id_tie);

    check_cond("Repeating alarm rescheduled to base + 180; 2 alarms remain",
               kira_rtc_alarm_count(&q) == 2U &&
               kira_rtc_alarm_next_due(&q, &next_due, &next_id) == KIRA_RTC_OK &&
               next_due == base + 180LL && next_id == id_rep);

    /* Fire at base + 350: fires id_rep (180 -> 360) and id_late (300 -> removed) */
    check_cond("Fire at base + 350 fires repeating and late one-shot",
               kira_rtc_alarm_fire(&q, base + 350LL, &fired) == KIRA_RTC_OK &&
               fired == 2U &&
               log.count == 5U &&
               log.ids[3] == id_rep &&
               log.ids[4] == id_late &&
               kira_rtc_alarm_count(&q) == 1U &&
               kira_rtc_alarm_next_due(&q, &next_due, &next_id) == KIRA_RTC_OK &&
               next_due == base + 360LL && next_id == id_rep);

    /* Cancel last alarm and verify sync clears HW alarm */
    check_cond("Cancel last alarm and sync clears HW RTC alarm",
               kira_rtc_alarm_cancel(&q, id_rep) == KIRA_RTC_OK &&
               kira_rtc_alarm_sync_hw(&q, &hw) == KIRA_RTC_OK &&
               !hw.alarm_enabled);
}

/* 6. RTC Drift PPM Estimator (exact, negative, noisy OLS, compensation) */
static void test_drift_estimator(void) {
    kira_rtc_drift_t est;
    double ppm = 0.0;

    check_cond("Drift init with <2 samples returns INSUFFICIENT_DATA",
               kira_rtc_drift_init(&est) == KIRA_RTC_OK &&
               kira_rtc_drift_estimate_ppm(&est, &ppm) == KIRA_RTC_ERR_INSUFFICIENT_DATA);

    /* Exact +25.0 ppm fast crystal over 1000 seconds */
    const int64_t sec_ns = 1000000000LL;
    check_cond("Add first sample", kira_rtc_drift_add_sample(&est, 0LL, 0LL) == KIRA_RTC_OK);
    check_cond("Still INSUFFICIENT_DATA after 1 sample",
               kira_rtc_drift_estimate_ppm(&est, &ppm) == KIRA_RTC_ERR_INSUFFICIENT_DATA);
    check_cond("Reject non-increasing ref_ns",
               kira_rtc_drift_add_sample(&est, 1000LL, 0LL) == KIRA_RTC_ERR_ARGS);

    /* +25 ppm => after 1000s, RTC reads 1000.025s = 1000025000000 ns */
    check_cond("Add +25 ppm sample at t=1000s",
               kira_rtc_drift_add_sample(&est, 1000LL * sec_ns + 25000000LL, 1000LL * sec_ns) == KIRA_RTC_OK);
    check_cond("Estimate exact +25.0 ppm",
               kira_rtc_drift_estimate_ppm(&est, &ppm) == KIRA_RTC_OK &&
               approx_eq(ppm, 25.0, 1e-6));

    /* Compensate 1000.025s raw RTC delta back to 1000.000s */
    int64_t corrected = 0;
    check_cond("Compensate raw RTC delta back to 1000s exactly",
               kira_rtc_drift_correct_ns(&est, 1000LL * sec_ns + 25000000LL, &corrected) == KIRA_RTC_OK &&
               corrected == 1000LL * sec_ns);

    /* Negative drift (-40.5 ppm slow crystal) with deterministic symmetric jitter across 20 samples */
    kira_rtc_drift_reset(&est);
    const double true_ppm = -40.5;
    static const int64_t k_jitter_ns[10] = {
        5000LL, -5000LL, 3000LL, -3000LL, 4000LL,
        -4000LL, 2000LL, -2000LL, 1000LL, -1000LL
    };
    for (int i = 0; i < 20; i++) {
        int64_t ref_ns = (int64_t)i * 60LL * sec_ns; /* every 60s */
        double ideal_rtc = (double)ref_ns * (1.0 + true_ppm * 1e-6);
        int64_t rtc_ns = (int64_t)ideal_rtc + k_jitter_ns[i % 10];
        kira_rtc_drift_add_sample(&est, rtc_ns, ref_ns);
    }
    check_cond("OLS estimates -40.5 ppm within 0.05 ppm despite jitter",
               kira_rtc_drift_estimate_ppm(&est, &ppm) == KIRA_RTC_OK &&
               approx_eq(ppm, true_ppm, 0.05));

    /* Integration: HW RTC ticking with +50 ppm simulated drift measured by drift estimator */
    kira_rtc_hw_t hw;
    kira_rtc_hw_init(&hw);
    kira_rtc_hw_set_time(&hw, 1796515200LL);
    hw.simulated_drift_ppm = 50.0;

    kira_rtc_drift_reset(&est);
    int64_t ref_elapsed_ns = 0;
    kira_rtc_drift_add_sample(&est, hw.epoch_sec * sec_ns + hw.subsec_ns, ref_elapsed_ns);
    for (int step = 0; step < 10; step++) {
        int64_t dt_ns = 100LL * sec_ns;
        kira_rtc_hw_tick_ns(&hw, dt_ns);
        ref_elapsed_ns += dt_ns;
        kira_rtc_drift_add_sample(&est, hw.epoch_sec * sec_ns + hw.subsec_ns, ref_elapsed_ns);
    }
    check_cond("Integrated HW RTC +50 ppm drift measured accurately",
               kira_rtc_drift_estimate_ppm(&est, &ppm) == KIRA_RTC_OK &&
               approx_eq(ppm, 50.0, 0.01));
}

/* 7. RFC-W19-T1-B Float-UB, Overflow & ID Wraparound Hardening */
static void test_float_ub_and_overflow_hardening(void) {
    volatile double zero = 0.0;
    double nan_val = zero / zero;
    double pos_inf = 1.0 / zero;
    double neg_inf = -1.0 / zero;

    kira_rtc_hw_t hw;
    kira_rtc_hw_init(&hw);
    kira_rtc_hw_set_time(&hw, 1000LL);

    /* Reject NaN, +/-Inf, and extreme simulated_drift_ppm without mutating hw */
    const double bad_ppms[5] = { nan_val, pos_inf, neg_inf, 600000.0, -600000.0 };
    int all_bad_rejected = 1;
    for (size_t i = 0U; i < 5U; i++) {
        hw.simulated_drift_ppm = bad_ppms[i];
        if (kira_rtc_hw_tick_ns(&hw, 1000000000LL) != KIRA_RTC_ERR_OVERFLOW ||
            hw.epoch_sec != 1000LL || hw.subsec_ns != 0LL) {
            all_bad_rejected = 0;
        }
    }
    check_cond("HW RTC tick rejects NaN/Inf/extreme simulated_drift_ppm", all_bad_rejected);

    /* Valid drift with INT64_MAX elapsed_real_ns overflows scaled double -> ERR_OVERFLOW */
    hw.simulated_drift_ppm = 500000.0;
    check_cond("HW RTC tick rejects INT64_MAX elapsed_real_ns with +500000 ppm",
               kira_rtc_hw_tick_ns(&hw, INT64_MAX) == KIRA_RTC_ERR_OVERFLOW &&
               hw.epoch_sec == 1000LL && hw.subsec_ns == 0LL);

    /* epoch_sec overflow guard (including subsec carry) */
    hw.simulated_drift_ppm = 0.0;
    kira_rtc_hw_set_time(&hw, INT64_MAX - 1LL);
    check_cond("HW RTC tick +0.5s near INT64_MAX succeeds",
               kira_rtc_hw_tick_ns(&hw, 500000000LL) == KIRA_RTC_OK &&
               hw.epoch_sec == INT64_MAX - 1LL && hw.subsec_ns == 500000000LL);
    check_cond("HW RTC tick +1.5s causing carry overflow returns ERR_OVERFLOW atomically",
               kira_rtc_hw_tick_ns(&hw, 1500000000LL) == KIRA_RTC_ERR_OVERFLOW &&
               hw.epoch_sec == INT64_MAX - 1LL && hw.subsec_ns == 500000000LL);
    check_cond("HW RTC tick +1.0s reaching INT64_MAX exactly succeeds",
               kira_rtc_hw_tick_ns(&hw, 1000000000LL) == KIRA_RTC_OK &&
               hw.epoch_sec == INT64_MAX && hw.subsec_ns == 500000000LL);
    check_cond("HW RTC tick +0.5s at INT64_MAX.5 overflows cleanly",
               kira_rtc_hw_tick_ns(&hw, 500000000LL) == KIRA_RTC_ERR_OVERFLOW &&
               hw.epoch_sec == INT64_MAX && hw.subsec_ns == 500000000LL);

    /* Drift estimator: guard last_ppm against NaN/Inf/extreme and int64 cast overflow */
    kira_rtc_drift_t est;
    kira_rtc_drift_init(&est);
    est.has_estimate = true;
    int64_t corrected = 42LL;
    double out_ppm = 0.0;
    int drift_guards_ok = 1;
    for (size_t i = 0U; i < 5U; i++) {
        est.last_ppm = bad_ppms[i];
        if (kira_rtc_drift_estimate_ppm(&est, &out_ppm) != KIRA_RTC_ERR_OVERFLOW ||
            kira_rtc_drift_correct_ns(&est, 1000000000LL, &corrected) != KIRA_RTC_ERR_OVERFLOW) {
            drift_guards_ok = 0;
        }
    }
    check_cond("Drift estimate/correct reject NaN/Inf/extreme last_ppm", drift_guards_ok);

    est.last_ppm = -400000.0; /* denom = 0.6; INT64_MAX / 0.6 overflows int64_t */
    check_cond("Drift correct rejects INT64_MAX / 0.6 cast overflow",
               kira_rtc_drift_correct_ns(&est, INT64_MAX, &corrected) == KIRA_RTC_ERR_OVERFLOW);
    check_cond("Drift correct rejects INT64_MIN / 0.6 cast overflow",
               kira_rtc_drift_correct_ns(&est, INT64_MIN, &corrected) == KIRA_RTC_ERR_OVERFLOW);

    /* Repeating alarm advance overflow hardening */
    kira_rtc_alarm_queue_t q;
    kira_rtc_queue_init(&q);
    uint32_t id_hi = 0U, id_lo = 0U;
    check_cond("Add repeating alarm near INT64_MAX",
               kira_rtc_alarm_add(&q, INT64_MAX - 10LL, 60LL,
                                  KIRA_RTC_ALARM_FLAG_WAKE, "hi", NULL, NULL, &id_hi) == KIRA_RTC_OK);
    size_t fired = 0U;
    check_cond("Fire repeating alarm near INT64_MAX retires cleanly without overflow",
               kira_rtc_alarm_fire(&q, INT64_MAX - 5LL, &fired) == KIRA_RTC_OK &&
               fired == 1U && kira_rtc_alarm_count(&q) == 0U);

    check_cond("Add repeating alarm at INT64_MIN",
               kira_rtc_alarm_add(&q, INT64_MIN, 100LL,
                                  KIRA_RTC_ALARM_FLAG_WAKE, "lo", NULL, NULL, &id_lo) == KIRA_RTC_OK);
    int64_t next_due = 0;
    check_cond("Fire repeating alarm from INT64_MIN to 0 advances cleanly to 92",
               kira_rtc_alarm_fire(&q, 0LL, &fired) == KIRA_RTC_OK &&
               fired == 1U && kira_rtc_alarm_count(&q) == 1U &&
               kira_rtc_alarm_next_due(&q, &next_due, NULL) == KIRA_RTC_OK &&
               next_due == 92LL);

    /* next_id wraparound collision check */
    kira_rtc_queue_init(&q);
    uint32_t a1 = 0U, a2 = 0U, a_max = 0U, a_wrap = 0U;
    check_cond("Add initial alarms 1 and 2",
               kira_rtc_alarm_add(&q, 1000LL, 0LL, 0U, "a1", NULL, NULL, &a1) == KIRA_RTC_OK &&
               kira_rtc_alarm_add(&q, 2000LL, 0LL, 0U, "a2", NULL, NULL, &a2) == KIRA_RTC_OK &&
               a1 == 1U && a2 == 2U);
    q.next_id = UINT32_MAX;
    check_cond("Wraparound skips 0 and active IDs 1, 2 to assign 3",
               kira_rtc_alarm_add(&q, 3000LL, 0LL, 0U, "amax", NULL, NULL, &a_max) == KIRA_RTC_OK &&
               a_max == UINT32_MAX &&
               kira_rtc_alarm_add(&q, 4000LL, 0LL, 0U, "awrap", NULL, NULL, &a_wrap) == KIRA_RTC_OK &&
               a_wrap == 3U && kira_rtc_alarm_count(&q) == 4U);
}

int main(void) {
    printf("=== KiraOS v1.7.0 Civil Calendar, Hardware RTC & Wake-Alarm Test Suite ===\n");
    test_leap_years_and_calendar();
    test_epoch_vectors();
    test_iso8601();
    test_hardware_rtc();
    test_wake_alarm_queue();
    test_drift_estimator();
    test_float_ub_and_overflow_hardening();

    printf("\nSummary: %d/%d tests passed", g_tests_run - g_tests_failed, g_tests_run);
    if (g_tests_failed == 0) {
        printf(" (100%% PASS)\n");
        return 0;
    }
    printf(" (%d FAILED)\n", g_tests_failed);
    return 1;
}
