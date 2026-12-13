#include "kira_cron.h"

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

static time_t make_utc(int year, int month, int day, int hour, int min, int sec) {
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = year - 1900;
    t.tm_mon = month - 1;
    t.tm_mday = day;
    t.tm_hour = hour;
    t.tm_min = min;
    t.tm_sec = sec;
    time_t out = 0;
    int rc = kira_cron_tm_utc_to_time(&t, &out);
    CHECK(rc == KIRA_CRON_OK, "make_utc conversion ok");
    return out;
}

static void test_utc_calendar_roundtrip(void) {
    /* Verify 2026-12-06 is Sunday (wday == 0) */
    time_t t = make_utc(2026, 12, 6, 16, 15, 5);
    struct tm tm_out;
    CHECK(kira_cron_time_to_tm_utc(t, &tm_out) == KIRA_CRON_OK, "2026-12-06 to tm");
    CHECK(tm_out.tm_year == 126 && tm_out.tm_mon == 11 && tm_out.tm_mday == 6,
          "2026-12-06 date fields");
    CHECK(tm_out.tm_hour == 16 && tm_out.tm_min == 15 && tm_out.tm_sec == 5,
          "2026-12-06 time fields");
    CHECK(tm_out.tm_wday == 0, "2026-12-06 is Sunday");

    /* Verify epoch 1970-01-01 is Thursday (wday == 4) */
    CHECK(kira_cron_time_to_tm_utc(0, &tm_out) == KIRA_CRON_OK, "epoch to tm");
    CHECK(tm_out.tm_year == 70 && tm_out.tm_mon == 0 && tm_out.tm_mday == 1 &&
          tm_out.tm_wday == 4, "epoch is Thu 1970-01-01");

    /* Verify leap day 2028-02-29 */
    time_t leap = make_utc(2028, 2, 29, 0, 0, 0);
    CHECK(kira_cron_time_to_tm_utc(leap, &tm_out) == KIRA_CRON_OK, "leap day to tm");
    CHECK(tm_out.tm_year == 128 && tm_out.tm_mon == 1 && tm_out.tm_mday == 29 &&
          tm_out.tm_wday == 2, "2028-02-29 is Tuesday");

    /* Reject invalid calendar date 2026-02-29 */
    struct tm bad;
    memset(&bad, 0, sizeof(bad));
    bad.tm_year = 126;
    bad.tm_mon = 1;
    bad.tm_mday = 29;
    time_t dummy = 0;
    CHECK(kira_cron_tm_utc_to_time(&bad, &dummy) == KIRA_CRON_ERR_RANGE,
          "non-leap Feb 29 rejected");
}

static void test_parse_valid_and_invalid(void) {
    kira_cron_expr_t expr;

    /* Basic wildcards, steps, ranges, lists, and Sunday alias 7 */
    CHECK(kira_cron_parse("* * * * *", &expr) == KIRA_CRON_OK, "parse all wildcards");
    CHECK(expr.dom_wildcard && expr.dow_wildcard, "both dom and dow wildcards set");

    CHECK(kira_cron_parse("*/15 9-17 1,15 1-6 1-5", &expr) == KIRA_CRON_OK,
          "parse step/range/list combo");
    CHECK(!expr.dom_wildcard && !expr.dow_wildcard, "neither dom nor dow wildcard");
    CHECK((expr.minutes & (1ULL << 0)) != 0 &&
          (expr.minutes & (1ULL << 15)) != 0 &&
          (expr.minutes & (1ULL << 30)) != 0 &&
          (expr.minutes & (1ULL << 45)) != 0 &&
          (expr.minutes & (1ULL << 10)) == 0, "*/15 minute bits exact");

    CHECK(kira_cron_parse("0 0 * * 7", &expr) == KIRA_CRON_OK, "parse Sunday as 7");
    CHECK(expr.dow == 1U, "dow 7 normalized to bit 0 (Sunday)");

    CHECK(kira_cron_parse("10-20/5 2,4,6 * * 5-7", &expr) == KIRA_CRON_OK,
          "parse range with step and 5-7 dow");
    CHECK((expr.minutes & (1ULL << 10)) != 0 &&
          (expr.minutes & (1ULL << 15)) != 0 &&
          (expr.minutes & (1ULL << 20)) != 0 &&
          (expr.minutes & (1ULL << 12)) == 0, "10-20/5 minute bits exact");
    CHECK((expr.dow & (1U << 5)) != 0 &&
          (expr.dow & (1U << 6)) != 0 &&
          (expr.dow & (1U << 0)) != 0, "5-7 dow covers Fri/Sat/Sun");

    /* Macros */
    CHECK(kira_cron_parse("@daily", &expr) == KIRA_CRON_OK, "parse @daily");
    CHECK(expr.minutes == 1ULL && expr.hours == 1U && expr.dom_wildcard, "@daily mask");
    CHECK(kira_cron_parse("  @hourly  ", &expr) == KIRA_CRON_OK, "parse @hourly with spaces");
    CHECK(kira_cron_parse("@yearly", &expr) == KIRA_CRON_OK, "parse @yearly");
    CHECK(kira_cron_parse("@weekly", &expr) == KIRA_CRON_OK, "parse @weekly");
    CHECK(kira_cron_parse("@monthly", &expr) == KIRA_CRON_OK, "parse @monthly");

    /* Invalid inputs */
    CHECK(kira_cron_parse(NULL, &expr) == KIRA_CRON_ERR_ARGS, "NULL expr rejected");
    CHECK(kira_cron_parse("* * * * *", NULL) == KIRA_CRON_ERR_ARGS, "NULL out rejected");
    CHECK(kira_cron_parse("", &expr) == KIRA_CRON_ERR_SYNTAX, "empty string rejected");
    CHECK(kira_cron_parse("* * * *", &expr) == KIRA_CRON_ERR_SYNTAX, "4 fields rejected");
    CHECK(kira_cron_parse("* * * * * *", &expr) == KIRA_CRON_ERR_SYNTAX, "6 fields rejected");
    CHECK(kira_cron_parse("60 * * * *", &expr) == KIRA_CRON_ERR_RANGE, "minute 60 rejected");
    CHECK(kira_cron_parse("* 24 * * *", &expr) == KIRA_CRON_ERR_RANGE, "hour 24 rejected");
    CHECK(kira_cron_parse("* * 0 * *", &expr) == KIRA_CRON_ERR_RANGE, "dom 0 rejected");
    CHECK(kira_cron_parse("* * 32 * *", &expr) == KIRA_CRON_ERR_RANGE, "dom 32 rejected");
    CHECK(kira_cron_parse("* * * 0 *", &expr) == KIRA_CRON_ERR_RANGE, "month 0 rejected");
    CHECK(kira_cron_parse("* * * 13 *", &expr) == KIRA_CRON_ERR_RANGE, "month 13 rejected");
    CHECK(kira_cron_parse("* * * * 8", &expr) == KIRA_CRON_ERR_RANGE, "dow 8 rejected");
    CHECK(kira_cron_parse("*/0 * * * *", &expr) == KIRA_CRON_ERR_RANGE, "step 0 rejected");
    CHECK(kira_cron_parse("10-5 * * * *", &expr) == KIRA_CRON_ERR_RANGE, "inverted range rejected");
    CHECK(kira_cron_parse("1,,2 * * * *", &expr) == KIRA_CRON_ERR_SYNTAX, "empty list item rejected");
    CHECK(kira_cron_parse("*/ * * * *", &expr) == KIRA_CRON_ERR_SYNTAX, "missing step rejected");
    CHECK(kira_cron_parse("abc * * * *", &expr) == KIRA_CRON_ERR_SYNTAX, "non-numeric rejected");
    CHECK(kira_cron_parse("@unknown", &expr) == KIRA_CRON_ERR_SYNTAX, "unknown macro rejected");
}

static void test_matches_and_vixie_semantics(void) {
    kira_cron_expr_t expr;
    struct tm tm_val;

    /* 2026-12-06 16:15 UTC (Sunday) */
    time_t t = make_utc(2026, 12, 6, 16, 15, 0);
    CHECK(kira_cron_time_to_tm_utc(t, &tm_val) == KIRA_CRON_OK, "tm for 2026-12-06 16:15");

    CHECK(kira_cron_parse("*/15 16 6 12 0", &expr) == KIRA_CRON_OK, "parse exact match");
    CHECK(kira_cron_matches(&expr, &tm_val), "matches 2026-12-06 16:15 Sun");

    /* Vixie OR semantics when BOTH dom and dow are restricted:
     * dom=15 (false on 6th) OR dow=0 (true on Sunday) -> TRUE
     */
    CHECK(kira_cron_parse("15 16 15 12 0", &expr) == KIRA_CRON_OK, "parse dom=15 dow=0");
    CHECK(kira_cron_matches(&expr, &tm_val), "Vixie OR matches via dow=0");

    /* dom=6 (true on 6th) OR dow=1 (false on Sunday) -> TRUE */
    CHECK(kira_cron_parse("15 16 6 12 1", &expr) == KIRA_CRON_OK, "parse dom=6 dow=1");
    CHECK(kira_cron_matches(&expr, &tm_val), "Vixie OR matches via dom=6");

    /* dom=15 (false) OR dow=1 (false) -> FALSE */
    CHECK(kira_cron_parse("15 16 15 12 1", &expr) == KIRA_CRON_OK, "parse dom=15 dow=1");
    CHECK(!kira_cron_matches(&expr, &tm_val), "Vixie OR fails when neither matches");

    /* Only dow restricted (dom is '*'): dow=1 (Monday) must NOT match Sunday */
    CHECK(kira_cron_parse("15 16 * 12 1", &expr) == KIRA_CRON_OK, "parse dom=* dow=1");
    CHECK(!kira_cron_matches(&expr, &tm_val), "dom=* dow=1 rejects Sunday");

    /* Null safety */
    CHECK(!kira_cron_matches(NULL, &tm_val), "matches NULL expr returns false");
    CHECK(!kira_cron_matches(&expr, NULL), "matches NULL tm returns false");
}

static void test_next_timestamp_calculations(void) {
    kira_cron_expr_t expr;
    time_t next = 0;

    /* 1. Every 15 minutes from 2026-12-06 16:15:00 -> must advance strictly to 16:30:00 */
    CHECK(kira_cron_parse("*/15 * * * *", &expr) == KIRA_CRON_OK, "parse */15");
    time_t t0 = make_utc(2026, 12, 6, 16, 15, 0);
    CHECK(kira_cron_next(&expr, t0, &next) == KIRA_CRON_OK, "next for */15");
    CHECK(next == make_utc(2026, 12, 6, 16, 30, 0), "strictly after 16:15 -> 16:30");

    /* From 16:14:59 -> 16:15:00 */
    time_t t_before = make_utc(2026, 12, 6, 16, 14, 59);
    CHECK(kira_cron_next(&expr, t_before, &next) == KIRA_CRON_OK, "next from 16:14:59");
    CHECK(next == make_utc(2026, 12, 6, 16, 15, 0), "16:14:59 -> 16:15:00");

    /* 2. Year rollover: 0 0 1 1 * from 2026-12-06 -> 2027-01-01 00:00:00 */
    CHECK(kira_cron_parse("@yearly", &expr) == KIRA_CRON_OK, "parse @yearly");
    CHECK(kira_cron_next(&expr, t0, &next) == KIRA_CRON_OK, "next @yearly");
    CHECK(next == make_utc(2027, 1, 1, 0, 0, 0), "rollover to 2027-01-01");

    /* 3. Leap day: 30 4 29 2 * from 2026-12-06 -> 2028-02-29 04:30:00 */
    CHECK(kira_cron_parse("30 4 29 2 *", &expr) == KIRA_CRON_OK, "parse Feb 29");
    CHECK(kira_cron_next(&expr, t0, &next) == KIRA_CRON_OK, "next Feb 29");
    CHECK(next == make_utc(2028, 2, 29, 4, 30, 0), "jumps directly to 2028-02-29 04:30");

    /* 4. Next tm helper */
    struct tm after_tm;
    struct tm next_tm;
    CHECK(kira_cron_time_to_tm_utc(t0, &after_tm) == KIRA_CRON_OK, "after_tm setup");
    CHECK(kira_cron_next_tm(&expr, &after_tm, &next_tm) == KIRA_CRON_OK, "kira_cron_next_tm");
    CHECK(next_tm.tm_year == 128 && next_tm.tm_mon == 1 && next_tm.tm_mday == 29 &&
          next_tm.tm_hour == 4 && next_tm.tm_min == 30 && next_tm.tm_wday == 2,
          "next_tm matches 2028-02-29 04:30 Tue");

    /* 5. Impossible date: Feb 31 -> KIRA_CRON_ERR_NO_MATCH */
    CHECK(kira_cron_parse("0 0 31 2 *", &expr) == KIRA_CRON_OK, "parse Feb 31 syntax ok");
    CHECK(kira_cron_next(&expr, t0, &next) == KIRA_CRON_ERR_NO_MATCH,
          "Feb 31 returns NO_MATCH");
}

typedef struct {
    int calls;
    time_t last_scheduled;
    char last_name[KIRA_CRON_NAME_MAX];
    int return_code;
} test_cb_ctx_t;

static int test_job_callback(const kira_cron_job_t *job,
                             time_t scheduled_utc,
                             void *user_data) {
    test_cb_ctx_t *ctx = (test_cb_ctx_t *)user_data;
    if (ctx) {
        ctx->calls++;
        ctx->last_scheduled = scheduled_utc;
        snprintf(ctx->last_name, sizeof(ctx->last_name), "%s", job->name);
        return ctx->return_code;
    }
    return 0;
}

static void test_scheduler_lifecycle_and_timers(void) {
    kira_cron_scheduler_t sched;
    CHECK(kira_cron_scheduler_init(&sched) == KIRA_CRON_OK, "scheduler init");
    CHECK(kira_cron_job_count(&sched) == 0U, "initial job count 0");

    time_t wakeup = 0;
    CHECK(kira_cron_next_wakeup(&sched, &wakeup) == KIRA_CRON_ERR_EMPTY,
          "empty scheduler wakeup returns EMPTY");

    time_t now = make_utc(2026, 12, 6, 12, 0, 0);

    test_cb_ctx_t cron_ctx = {0, 0, "", 0};
    test_cb_ctx_t interval_ctx = {0, 0, "", 42};
    test_cb_ctx_t oneshot_ctx = {0, 0, "", 0};

    uint32_t id_cron = 0;
    uint32_t id_interval = 0;
    uint32_t id_oneshot = 0;

    CHECK(kira_cron_add_job(&sched, "log-rotate", "*/5 * * * *",
                            "/usr/bin/kira-log-rotate",
                            test_job_callback, &cron_ctx, now, &id_cron) == KIRA_CRON_OK,
          "add cron job");
    CHECK(kira_cron_add_job(&sched, "log-rotate", "* * * * *",
                            "/bin/true", NULL, NULL, now, NULL) == KIRA_CRON_ERR_DUPLICATE,
          "duplicate job name rejected");

    CHECK(kira_cron_add_timer(&sched, "telemetry-ping", 30ULL, false,
                              "/usr/bin/kira-ping",
                              test_job_callback, &interval_ctx, now, &id_interval) == KIRA_CRON_OK,
          "add 30s interval timer");

    CHECK(kira_cron_add_timer(&sched, "boot-cleanup", 10ULL, true,
                              "/usr/bin/kira-cleanup",
                              test_job_callback, &oneshot_ctx, now, &id_oneshot) == KIRA_CRON_OK,
          "add 10s oneshot timer");

    CHECK(kira_cron_job_count(&sched) == 3U, "job count is 3");
    CHECK(kira_cron_find_job_by_name(&sched, "log-rotate") != NULL, "find job by name");

    /* Earliest wakeup should be 10s oneshot (12:00:10) */
    CHECK(kira_cron_next_wakeup(&sched, &wakeup) == KIRA_CRON_OK, "next wakeup ok");
    CHECK(wakeup == now + 10, "earliest wakeup is +10s");

    /* Tick at +5s: nothing fires */
    size_t dispatched = 99U;
    CHECK(kira_cron_tick(&sched, now + 5, &dispatched) == KIRA_CRON_OK, "tick at +5s");
    CHECK(dispatched == 0U, "0 jobs fired at +5s");

    /* Tick at +10s: oneshot fires and auto-disables */
    CHECK(kira_cron_tick(&sched, now + 10, &dispatched) == KIRA_CRON_OK, "tick at +10s");
    CHECK(dispatched == 1U && oneshot_ctx.calls == 1, "oneshot fired at +10s");
    const kira_cron_job_t *j_one = kira_cron_get_job(&sched, id_oneshot);
    CHECK(j_one != NULL && !j_one->enabled && j_one->run_count == 1ULL,
          "oneshot disabled after firing");

    /* Tick at +30s: interval timer fires, exit_code == 42, next_run -> +60s */
    CHECK(kira_cron_tick(&sched, now + 30, &dispatched) == KIRA_CRON_OK, "tick at +30s");
    CHECK(dispatched == 1U && interval_ctx.calls == 1, "interval timer fired at +30s");
    const kira_cron_job_t *j_int = kira_cron_get_job(&sched, id_interval);
    CHECK(j_int != NULL && j_int->last_exit_code == 42 && j_int->next_run == now + 60,
          "interval exit code recorded and rescheduled to +60s");

    /* Tick at +300s (12:05:00): both cron job and interval timer fire */
    CHECK(kira_cron_tick(&sched, now + 300, &dispatched) == KIRA_CRON_OK, "tick at +300s");
    CHECK(dispatched == 2U, "both cron and interval fired at +300s");
    CHECK(cron_ctx.calls == 1 && interval_ctx.calls == 2, "call counts updated");
    const kira_cron_job_t *j_cron = kira_cron_get_job(&sched, id_cron);
    CHECK(j_cron != NULL && j_cron->next_run == now + 600, "cron rescheduled to 12:10:00");
    CHECK(j_int->next_run == now + 330, "interval cadence preserved without burst replay");

    /* Disable and re-enable cron job */
    CHECK(kira_cron_set_enabled(&sched, id_cron, false, now + 300) == KIRA_CRON_OK,
          "disable cron job");
    CHECK(kira_cron_tick(&sched, now + 600, &dispatched) == KIRA_CRON_OK, "tick at +600s");
    CHECK(cron_ctx.calls == 1, "disabled cron job did not fire");

    CHECK(kira_cron_set_enabled(&sched, id_cron, true, now + 600) == KIRA_CRON_OK,
          "re-enable cron job");
    CHECK(j_cron->next_run == now + 900, "re-enabled cron scheduled for 12:15:00");

    /* Remove job */
    CHECK(kira_cron_remove_job(&sched, id_oneshot) == KIRA_CRON_OK, "remove oneshot job");
    CHECK(kira_cron_remove_job(&sched, id_oneshot) == KIRA_CRON_ERR_NOT_FOUND,
          "double remove returns NOT_FOUND");
    CHECK(kira_cron_job_count(&sched) == 2U, "job count is 2 after removal");
}

static void test_bounded_table_capacity(void) {
    kira_cron_scheduler_t sched;
    CHECK(kira_cron_scheduler_init(&sched) == KIRA_CRON_OK, "capacity test init");

    time_t now = make_utc(2026, 12, 6, 0, 0, 0);
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        char name[32];
        snprintf(name, sizeof(name), "job-%zu", i);
        int rc = kira_cron_add_job(&sched, name, "0 * * * *", "/bin/true",
                                   NULL, NULL, now, NULL);
        CHECK(rc == KIRA_CRON_OK, "fill table slot");
    }
    CHECK(kira_cron_job_count(&sched) == KIRA_CRON_MAX_JOBS, "table at max capacity");
    CHECK(kira_cron_add_job(&sched, "overflow-job", "0 * * * *", "/bin/true",
                            NULL, NULL, now, NULL) == KIRA_CRON_ERR_FULL,
          "table full returns ERR_FULL");
    CHECK(kira_cron_strerror(KIRA_CRON_ERR_FULL) != NULL, "strerror non-NULL");
}

int main(void) {
    test_utc_calendar_roundtrip();
    test_parse_valid_and_invalid();
    test_matches_and_vixie_semantics();
    test_next_timestamp_calculations();
    test_scheduler_lifecycle_and_timers();
    test_bounded_table_capacity();

    printf("kira_cron tests: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
