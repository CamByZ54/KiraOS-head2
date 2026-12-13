#include "kira_cron.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* ============================================================================
 * Pure C11 UTC Civil Date <-> Unix Epoch Conversions
 * ============================================================================ */

static bool is_leap_year(int year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

static int days_in_month(int year, int month) {
    static const int k_days[12] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return k_days[month - 1];
}

static int day_of_year(int year, int month, int day) {
    static const int k_cum[12] = {
        0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334
    };
    int yday = k_cum[month - 1] + (day - 1);
    if (month > 2 && is_leap_year(year)) {
        yday += 1;
    }
    return yday;
}

/* Howard Hinnant's Gregorian civil-date to days since 1970-01-01 */
static int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2U) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153U * (m + (m > 2U ? (unsigned)-3 : 9U)) + 2U) / 5U + d - 1U;
    const unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

/* Howard Hinnant's days since 1970-01-01 to Gregorian civil date */
static void civil_from_days(int64_t z, int *out_y, int *out_m, int *out_d) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = (unsigned)(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
    int64_t y = (int64_t)yoe + era * 400;
    const unsigned doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
    const unsigned mp = (5U * doy + 2U) / 153U;
    const unsigned d = doy - (153U * mp + 2U) / 5U + 1U;
    const unsigned m = mp + (mp < 10U ? 3U : (unsigned)-9);
    y += (m <= 2U) ? 1 : 0;
    *out_y = (int)y;
    *out_m = (int)m;
    *out_d = (int)d;
}

static int weekday_from_days(int64_t days_since_epoch) {
    /* 1970-01-01 was Thursday (4) */
    int64_t w = (days_since_epoch + 4) % 7;
    if (w < 0) {
        w += 7;
    }
    return (int)w;
}

int kira_cron_time_to_tm_utc(time_t utc_sec, struct tm *out_tm) {
    if (!out_tm) {
        return KIRA_CRON_ERR_ARGS;
    }

    int64_t sec = (int64_t)utc_sec;
    int64_t days = sec / 86400;
    int64_t rem = sec % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }

    int year = 0;
    int month = 0;
    int day = 0;
    civil_from_days(days, &year, &month, &day);

    memset(out_tm, 0, sizeof(*out_tm));
    out_tm->tm_year = year - 1900;
    out_tm->tm_mon = month - 1;
    out_tm->tm_mday = day;
    out_tm->tm_hour = (int)(rem / 3600);
    out_tm->tm_min = (int)((rem % 3600) / 60);
    out_tm->tm_sec = (int)(rem % 60);
    out_tm->tm_wday = weekday_from_days(days);
    out_tm->tm_yday = day_of_year(year, month, day);
    out_tm->tm_isdst = 0;
    return KIRA_CRON_OK;
}

int kira_cron_tm_utc_to_time(const struct tm *tm_val, time_t *out_utc_sec) {
    if (!tm_val || !out_utc_sec) {
        return KIRA_CRON_ERR_ARGS;
    }

    int year = tm_val->tm_year + 1900;
    int month = tm_val->tm_mon + 1;
    int day = tm_val->tm_mday;
    if (month < 1 || month > 12) {
        return KIRA_CRON_ERR_RANGE;
    }
    int dim = days_in_month(year, month);
    if (day < 1 || day > dim) {
        return KIRA_CRON_ERR_RANGE;
    }
    if (tm_val->tm_hour < 0 || tm_val->tm_hour > 23 ||
        tm_val->tm_min < 0 || tm_val->tm_min > 59 ||
        tm_val->tm_sec < 0 || tm_val->tm_sec > 60) {
        return KIRA_CRON_ERR_RANGE;
    }

    int64_t days = days_from_civil((int64_t)year, (unsigned)month, (unsigned)day);
    int64_t total = days * 86400
                  + (int64_t)tm_val->tm_hour * 3600
                  + (int64_t)tm_val->tm_min * 60
                  + (int64_t)tm_val->tm_sec;
    *out_utc_sec = (time_t)total;
    return KIRA_CRON_OK;
}

/* ============================================================================
 * Cron Expression Parser
 * ============================================================================ */

static int parse_uint_token(const char *s, size_t len, int *out_val) {
    if (!s || len == 0U || !out_val) {
        return KIRA_CRON_ERR_SYNTAX;
    }
    int val = 0;
    for (size_t i = 0; i < len; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return KIRA_CRON_ERR_SYNTAX;
        }
        if (val > 100000) {
            return KIRA_CRON_ERR_RANGE;
        }
        val = val * 10 + (s[i] - '0');
    }
    *out_val = val;
    return KIRA_CRON_OK;
}

static int parse_field_item(const char *item,
                            size_t len,
                            int min_val,
                            int max_val,
                            bool is_dow,
                            uint64_t *out_mask) {
    if (!item || len == 0U || !out_mask) {
        return KIRA_CRON_ERR_SYNTAX;
    }

    /* Split optional '/step' */
    const char *slash = NULL;
    for (size_t i = 0; i < len; i++) {
        if (item[i] == '/') {
            if (slash != NULL) {
                return KIRA_CRON_ERR_SYNTAX; /* multiple slashes */
            }
            slash = &item[i];
        }
    }

    size_t base_len = slash ? (size_t)(slash - item) : len;
    int step = 1;
    if (slash) {
        size_t step_len = len - base_len - 1U;
        if (step_len == 0U) {
            return KIRA_CRON_ERR_SYNTAX;
        }
        int rc = parse_uint_token(slash + 1, step_len, &step);
        if (rc != KIRA_CRON_OK) {
            return rc;
        }
        if (step <= 0 || step > (max_val - min_val + 1)) {
            return KIRA_CRON_ERR_RANGE;
        }
    }

    if (base_len == 0U) {
        return KIRA_CRON_ERR_SYNTAX;
    }

    int range_start = min_val;
    int range_end = max_val;

    if (base_len == 1U && item[0] == '*') {
        /* '*' or '* /n' */
        range_start = min_val;
        range_end = is_dow ? 6 : max_val;
    } else {
        /* Check for 'a-b' range */
        const char *dash = NULL;
        for (size_t i = 0; i < base_len; i++) {
            if (item[i] == '-') {
                if (dash != NULL) {
                    return KIRA_CRON_ERR_SYNTAX; /* multiple dashes */
                }
                dash = &item[i];
            }
        }

        if (dash) {
            size_t left_len = (size_t)(dash - item);
            size_t right_len = base_len - left_len - 1U;
            int rc = parse_uint_token(item, left_len, &range_start);
            if (rc != KIRA_CRON_OK) {
                return rc;
            }
            rc = parse_uint_token(dash + 1, right_len, &range_end);
            if (rc != KIRA_CRON_OK) {
                return rc;
            }
            if (range_start < min_val || range_start > max_val ||
                range_end < min_val || range_end > max_val) {
                return KIRA_CRON_ERR_RANGE;
            }
            if (range_start > range_end) {
                return KIRA_CRON_ERR_RANGE;
            }
        } else {
            int val = 0;
            int rc = parse_uint_token(item, base_len, &val);
            if (rc != KIRA_CRON_OK) {
                return rc;
            }
            if (val < min_val || val > max_val) {
                return KIRA_CRON_ERR_RANGE;
            }
            range_start = val;
            if (slash) {
                /* Standard cron: "a/n" starts at a through max_val */
                range_end = is_dow ? 6 : max_val;
                if (is_dow && range_start == 7) {
                    range_start = 0;
                }
            } else {
                range_end = val;
            }
        }
    }

    for (int v = range_start; v <= range_end; v += step) {
        int bit = (is_dow && v == 7) ? 0 : v;
        *out_mask |= (1ULL << (unsigned)bit);
    }

    return KIRA_CRON_OK;
}

static int parse_field(const char *field,
                       size_t len,
                       int min_val,
                       int max_val,
                       bool is_dow,
                       uint64_t *out_mask,
                       bool *out_is_wildcard) {
    if (!field || len == 0U || !out_mask) {
        return KIRA_CRON_ERR_SYNTAX;
    }

    if (out_is_wildcard) {
        *out_is_wildcard = (len == 1U && field[0] == '*');
    }

    uint64_t mask = 0ULL;
    size_t start = 0U;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || field[i] == ',') {
            size_t item_len = i - start;
            if (item_len == 0U) {
                return KIRA_CRON_ERR_SYNTAX;
            }
            int rc = parse_field_item(field + start, item_len,
                                      min_val, max_val, is_dow, &mask);
            if (rc != KIRA_CRON_OK) {
                return rc;
            }
            start = i + 1U;
        }
    }

    if (mask == 0ULL) {
        return KIRA_CRON_ERR_SYNTAX;
    }

    *out_mask = mask;
    return KIRA_CRON_OK;
}

static const char *expand_macro(const char *expr_str) {
    if (strcmp(expr_str, "@yearly") == 0 || strcmp(expr_str, "@annually") == 0) {
        return "0 0 1 1 *";
    }
    if (strcmp(expr_str, "@monthly") == 0) {
        return "0 0 1 * *";
    }
    if (strcmp(expr_str, "@weekly") == 0) {
        return "0 0 * * 0";
    }
    if (strcmp(expr_str, "@daily") == 0 || strcmp(expr_str, "@midnight") == 0) {
        return "0 0 * * *";
    }
    if (strcmp(expr_str, "@hourly") == 0) {
        return "0 * * * *";
    }
    return NULL;
}

int kira_cron_parse(const char *expr_str, kira_cron_expr_t *out_expr) {
    if (!expr_str || !out_expr) {
        return KIRA_CRON_ERR_ARGS;
    }

    /* Skip leading whitespace */
    while (*expr_str != '\0' && isspace((unsigned char)*expr_str)) {
        expr_str++;
    }
    if (*expr_str == '\0') {
        return KIRA_CRON_ERR_SYNTAX;
    }

    /* Check trimmed copy for @-macros */
    if (*expr_str == '@') {
        char macro_buf[32];
        size_t mlen = 0U;
        const char *p = expr_str;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            if (mlen + 1U >= sizeof(macro_buf)) {
                return KIRA_CRON_ERR_SYNTAX;
            }
            macro_buf[mlen++] = *p++;
        }
        macro_buf[mlen] = '\0';
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != '\0') {
            return KIRA_CRON_ERR_SYNTAX;
        }
        const char *expanded = expand_macro(macro_buf);
        if (!expanded) {
            return KIRA_CRON_ERR_SYNTAX;
        }
        expr_str = expanded;
    }

    /* Tokenize into exactly 5 whitespace-separated fields */
    const char *fields[5];
    size_t lens[5];
    const char *p = expr_str;

    for (int f = 0; f < 5; f++) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            return KIRA_CRON_ERR_SYNTAX;
        }
        fields[f] = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        lens[f] = (size_t)(p - fields[f]);
    }

    /* Reject extra trailing fields */
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p != '\0') {
        return KIRA_CRON_ERR_SYNTAX;
    }

    uint64_t min_mask = 0ULL;
    uint64_t hour_mask = 0ULL;
    uint64_t dom_mask = 0ULL;
    uint64_t mon_mask = 0ULL;
    uint64_t dow_mask = 0ULL;
    bool dom_wild = false;
    bool dow_wild = false;

    int rc = parse_field(fields[0], lens[0], 0, 59, false, &min_mask, NULL);
    if (rc != KIRA_CRON_OK) return rc;

    rc = parse_field(fields[1], lens[1], 0, 23, false, &hour_mask, NULL);
    if (rc != KIRA_CRON_OK) return rc;

    rc = parse_field(fields[2], lens[2], 1, 31, false, &dom_mask, &dom_wild);
    if (rc != KIRA_CRON_OK) return rc;

    rc = parse_field(fields[3], lens[3], 1, 12, false, &mon_mask, NULL);
    if (rc != KIRA_CRON_OK) return rc;

    /* Allow 0..7 for DOW where 7 aliases Sunday (0) */
    rc = parse_field(fields[4], lens[4], 0, 7, true, &dow_mask, &dow_wild);
    if (rc != KIRA_CRON_OK) return rc;

    out_expr->minutes = min_mask;
    out_expr->hours = (uint32_t)hour_mask;
    out_expr->dom = (uint32_t)dom_mask;
    out_expr->months = (uint16_t)mon_mask;
    out_expr->dow = (uint8_t)dow_mask;
    out_expr->dom_wildcard = dom_wild;
    out_expr->dow_wildcard = dow_wild;
    return KIRA_CRON_OK;
}

/* ============================================================================
 * Cron Expression Matching & Next-Fire Calculation
 * ============================================================================ */

static bool day_matches(const kira_cron_expr_t *expr, int dom, int dow) {
    bool dom_ok = (expr->dom & (1U << (unsigned)dom)) != 0U;
    bool dow_ok = (expr->dow & (1U << (unsigned)dow)) != 0U;

    /* Standard Vixie cron semantics:
     * If both DOM and DOW are restricted, match if EITHER matches.
     * Otherwise (at least one is '*'), match only if BOTH match.
     */
    if (!expr->dom_wildcard && !expr->dow_wildcard) {
        return dom_ok || dow_ok;
    }
    return dom_ok && dow_ok;
}

bool kira_cron_matches(const kira_cron_expr_t *expr, const struct tm *tm_val) {
    if (!expr || !tm_val) {
        return false;
    }
    if (tm_val->tm_min < 0 || tm_val->tm_min > 59 ||
        tm_val->tm_hour < 0 || tm_val->tm_hour > 23 ||
        tm_val->tm_mday < 1 || tm_val->tm_mday > 31 ||
        tm_val->tm_mon < 0 || tm_val->tm_mon > 11 ||
        tm_val->tm_wday < 0 || tm_val->tm_wday > 6) {
        return false;
    }

    int month = tm_val->tm_mon + 1;
    if ((expr->months & (uint16_t)(1U << (unsigned)month)) == 0U) {
        return false;
    }
    if (!day_matches(expr, tm_val->tm_mday, tm_val->tm_wday)) {
        return false;
    }
    if ((expr->hours & (1U << (unsigned)tm_val->tm_hour)) == 0U) {
        return false;
    }
    if ((expr->minutes & (1ULL << (unsigned)tm_val->tm_min)) == 0ULL) {
        return false;
    }
    return true;
}

static int find_next_bit_u64(uint64_t mask, int from, int max_bit) {
    for (int b = from; b <= max_bit; b++) {
        if ((mask & (1ULL << (unsigned)b)) != 0ULL) {
            return b;
        }
    }
    return -1;
}

int kira_cron_next(const kira_cron_expr_t *expr,
                   time_t after_utc,
                   time_t *out_next_utc) {
    if (!expr || !out_next_utc) {
        return KIRA_CRON_ERR_ARGS;
    }
    if (expr->minutes == 0ULL || expr->hours == 0U ||
        expr->dom == 0U || expr->months == 0U || expr->dow == 0U) {
        return KIRA_CRON_ERR_NO_MATCH;
    }

    /* Advance strictly past after_utc to the next whole minute */
    int64_t sec = (int64_t)after_utc;
    int64_t min_floor = sec / 60;
    if (sec < 0 && (sec % 60) != 0) {
        min_floor -= 1;
    }
    time_t start_utc = (time_t)((min_floor + 1) * 60);

    struct tm cur;
    int rc = kira_cron_time_to_tm_utc(start_utc, &cur);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }

    int start_year = cur.tm_year + 1900;
    int max_year = start_year + KIRA_CRON_MAX_SEARCH_YEARS;

    int year = start_year;
    int month = cur.tm_mon + 1;
    int day = cur.tm_mday;
    int hour = cur.tm_hour;
    int minute = cur.tm_min;

    while (year <= max_year) {
        /* 1. Match month */
        int next_mon = find_next_bit_u64((uint64_t)expr->months, month, 12);
        if (next_mon < 0) {
            year++;
            month = 1;
            day = 1;
            hour = 0;
            minute = 0;
            continue;
        }
        if (next_mon != month) {
            month = next_mon;
            day = 1;
            hour = 0;
            minute = 0;
        }

        /* 2. Match day (DOM / DOW) within current month */
        int dim = days_in_month(year, month);
        int64_t base_days = days_from_civil((int64_t)year, (unsigned)month, (unsigned)day);
        bool found_day = false;
        while (day <= dim) {
            int wday = weekday_from_days(base_days);
            if (day_matches(expr, day, wday)) {
                found_day = true;
                break;
            }
            day++;
            base_days++;
            hour = 0;
            minute = 0;
        }
        if (!found_day) {
            month++;
            if (month > 12) {
                year++;
                month = 1;
            }
            day = 1;
            hour = 0;
            minute = 0;
            continue;
        }

        /* 3. Match hour */
        int next_hour = find_next_bit_u64((uint64_t)expr->hours, hour, 23);
        if (next_hour < 0) {
            day++;
            if (day > dim) {
                month++;
                if (month > 12) {
                    year++;
                    month = 1;
                }
                day = 1;
            }
            hour = 0;
            minute = 0;
            continue;
        }
        if (next_hour != hour) {
            hour = next_hour;
            minute = 0;
        }

        /* 4. Match minute */
        int next_min = find_next_bit_u64(expr->minutes, minute, 59);
        if (next_min < 0) {
            hour++;
            minute = 0;
            if (hour > 23) {
                hour = 0;
                day++;
                if (day > dim) {
                    month++;
                    if (month > 12) {
                        year++;
                        month = 1;
                    }
                    day = 1;
                }
            }
            continue;
        }
        minute = next_min;

        /* Found exact match */
        struct tm res;
        memset(&res, 0, sizeof(res));
        res.tm_year = year - 1900;
        res.tm_mon = month - 1;
        res.tm_mday = day;
        res.tm_hour = hour;
        res.tm_min = minute;
        res.tm_sec = 0;
        return kira_cron_tm_utc_to_time(&res, out_next_utc);
    }

    return KIRA_CRON_ERR_NO_MATCH;
}

int kira_cron_next_tm(const kira_cron_expr_t *expr,
                      const struct tm *after_tm,
                      struct tm *out_next_tm) {
    if (!expr || !after_tm || !out_next_tm) {
        return KIRA_CRON_ERR_ARGS;
    }
    time_t after_utc = 0;
    int rc = kira_cron_tm_utc_to_time(after_tm, &after_utc);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }
    time_t next_utc = 0;
    rc = kira_cron_next(expr, after_utc, &next_utc);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }
    return kira_cron_time_to_tm_utc(next_utc, out_next_tm);
}

/* ============================================================================
 * Bounded Scheduled Job Table & Timer Engine
 * ============================================================================ */

static int validate_name_and_cmd(const char *name, const char *command) {
    if (!name || name[0] == '\0' || strlen(name) >= KIRA_CRON_NAME_MAX) {
        return KIRA_CRON_ERR_ARGS;
    }
    if (!command || command[0] == '\0' || strlen(command) >= KIRA_CRON_CMD_MAX) {
        return KIRA_CRON_ERR_ARGS;
    }
    return KIRA_CRON_OK;
}

static kira_cron_job_t *find_free_slot(kira_cron_scheduler_t *sched) {
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        if (!sched->jobs[i].in_use) {
            return &sched->jobs[i];
        }
    }
    return NULL;
}

static kira_cron_job_t *find_job_mut(kira_cron_scheduler_t *sched, uint32_t job_id) {
    if (!sched || job_id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        if (sched->jobs[i].in_use && sched->jobs[i].id == job_id) {
            return &sched->jobs[i];
        }
    }
    return NULL;
}

int kira_cron_scheduler_init(kira_cron_scheduler_t *sched) {
    if (!sched) {
        return KIRA_CRON_ERR_ARGS;
    }
    memset(sched, 0, sizeof(*sched));
    sched->next_id = 1U;
    return KIRA_CRON_OK;
}

int kira_cron_add_job(kira_cron_scheduler_t *sched,
                      const char *name,
                      const char *cron_expr,
                      const char *command,
                      kira_cron_callback_t callback,
                      void *user_data,
                      time_t now_utc,
                      uint32_t *out_job_id) {
    if (!sched || !cron_expr || strlen(cron_expr) >= KIRA_CRON_EXPR_MAX) {
        return KIRA_CRON_ERR_ARGS;
    }
    int rc = validate_name_and_cmd(name, command);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }
    if (kira_cron_find_job_by_name(sched, name) != NULL) {
        return KIRA_CRON_ERR_DUPLICATE;
    }

    kira_cron_expr_t parsed;
    rc = kira_cron_parse(cron_expr, &parsed);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }

    time_t next_run = 0;
    rc = kira_cron_next(&parsed, now_utc, &next_run);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }

    kira_cron_job_t *slot = find_free_slot(sched);
    if (!slot) {
        return KIRA_CRON_ERR_FULL;
    }

    memset(slot, 0, sizeof(*slot));
    slot->id = sched->next_id++;
    if (sched->next_id == 0U) {
        sched->next_id = 1U;
    }
    slot->kind = KIRA_CRON_JOB_CRON;
    slot->in_use = true;
    slot->enabled = true;
    snprintf(slot->name, sizeof(slot->name), "%s", name);
    snprintf(slot->command, sizeof(slot->command), "%s", command);
    snprintf(slot->schedule, sizeof(slot->schedule), "%s", cron_expr);
    slot->expr = parsed;
    slot->next_run = next_run;
    slot->callback = callback;
    slot->user_data = user_data;

    sched->count++;
    if (out_job_id) {
        *out_job_id = slot->id;
    }
    return KIRA_CRON_OK;
}

int kira_cron_add_timer(kira_cron_scheduler_t *sched,
                        const char *name,
                        uint64_t interval_sec,
                        bool oneshot,
                        const char *command,
                        kira_cron_callback_t callback,
                        void *user_data,
                        time_t now_utc,
                        uint32_t *out_job_id) {
    if (!sched || interval_sec == 0ULL) {
        return KIRA_CRON_ERR_ARGS;
    }
    int rc = validate_name_and_cmd(name, command);
    if (rc != KIRA_CRON_OK) {
        return rc;
    }
    if (kira_cron_find_job_by_name(sched, name) != NULL) {
        return KIRA_CRON_ERR_DUPLICATE;
    }

    kira_cron_job_t *slot = find_free_slot(sched);
    if (!slot) {
        return KIRA_CRON_ERR_FULL;
    }

    memset(slot, 0, sizeof(*slot));
    slot->id = sched->next_id++;
    if (sched->next_id == 0U) {
        sched->next_id = 1U;
    }
    slot->kind = oneshot ? KIRA_CRON_JOB_ONESHOT : KIRA_CRON_JOB_INTERVAL;
    slot->in_use = true;
    slot->enabled = true;
    snprintf(slot->name, sizeof(slot->name), "%s", name);
    snprintf(slot->command, sizeof(slot->command), "%s", command);
    snprintf(slot->schedule, sizeof(slot->schedule),
             oneshot ? "oneshot:%llus" : "every:%llus",
             (unsigned long long)interval_sec);
    slot->interval_sec = interval_sec;
    slot->next_run = now_utc + (time_t)interval_sec;
    slot->callback = callback;
    slot->user_data = user_data;

    sched->count++;
    if (out_job_id) {
        *out_job_id = slot->id;
    }
    return KIRA_CRON_OK;
}

int kira_cron_remove_job(kira_cron_scheduler_t *sched, uint32_t job_id) {
    kira_cron_job_t *job = find_job_mut(sched, job_id);
    if (!job) {
        return KIRA_CRON_ERR_NOT_FOUND;
    }
    memset(job, 0, sizeof(*job));
    if (sched->count > 0U) {
        sched->count--;
    }
    return KIRA_CRON_OK;
}

int kira_cron_set_enabled(kira_cron_scheduler_t *sched,
                          uint32_t job_id,
                          bool enabled,
                          time_t now_utc) {
    kira_cron_job_t *job = find_job_mut(sched, job_id);
    if (!job) {
        return KIRA_CRON_ERR_NOT_FOUND;
    }

    if (enabled && !job->enabled) {
        if (job->kind == KIRA_CRON_JOB_CRON) {
            time_t next_run = 0;
            int rc = kira_cron_next(&job->expr, now_utc, &next_run);
            if (rc != KIRA_CRON_OK) {
                return rc;
            }
            job->next_run = next_run;
        } else {
            job->next_run = now_utc + (time_t)job->interval_sec;
        }
    }
    job->enabled = enabled;
    return KIRA_CRON_OK;
}

const kira_cron_job_t *kira_cron_get_job(const kira_cron_scheduler_t *sched,
                                         uint32_t job_id) {
    if (!sched || job_id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        if (sched->jobs[i].in_use && sched->jobs[i].id == job_id) {
            return &sched->jobs[i];
        }
    }
    return NULL;
}

const kira_cron_job_t *kira_cron_find_job_by_name(
    const kira_cron_scheduler_t *sched,
    const char *name) {
    if (!sched || !name || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        if (sched->jobs[i].in_use && strcmp(sched->jobs[i].name, name) == 0) {
            return &sched->jobs[i];
        }
    }
    return NULL;
}

size_t kira_cron_job_count(const kira_cron_scheduler_t *sched) {
    return sched ? sched->count : 0U;
}

int kira_cron_next_wakeup(const kira_cron_scheduler_t *sched,
                          time_t *out_next_utc) {
    if (!sched || !out_next_utc) {
        return KIRA_CRON_ERR_ARGS;
    }
    bool found = false;
    time_t earliest = 0;
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        const kira_cron_job_t *j = &sched->jobs[i];
        if (j->in_use && j->enabled) {
            if (!found || j->next_run < earliest) {
                earliest = j->next_run;
                found = true;
            }
        }
    }
    if (!found) {
        return KIRA_CRON_ERR_EMPTY;
    }
    *out_next_utc = earliest;
    return KIRA_CRON_OK;
}

int kira_cron_tick(kira_cron_scheduler_t *sched,
                   time_t now_utc,
                   size_t *out_dispatched) {
    if (!sched) {
        return KIRA_CRON_ERR_ARGS;
    }

    size_t dispatched = 0U;
    for (size_t i = 0; i < KIRA_CRON_MAX_JOBS; i++) {
        kira_cron_job_t *j = &sched->jobs[i];
        if (!j->in_use || !j->enabled) {
            continue;
        }
        if (j->next_run > now_utc) {
            continue;
        }

        time_t scheduled = j->next_run;
        int exit_code = 0;
        if (j->callback) {
            exit_code = j->callback(j, scheduled, j->user_data);
        }

        j->last_run = now_utc;
        j->run_count++;
        j->last_exit_code = exit_code;
        sched->total_dispatches++;
        dispatched++;

        if (j->kind == KIRA_CRON_JOB_ONESHOT) {
            j->enabled = false;
        } else if (j->kind == KIRA_CRON_JOB_INTERVAL) {
            /* Advance strictly past now_utc preserving cadence without burst replay */
            int64_t diff = (int64_t)now_utc - (int64_t)scheduled;
            uint64_t steps = (diff >= 0) ? ((uint64_t)diff / j->interval_sec + 1ULL) : 1ULL;
            j->next_run = scheduled + (time_t)(steps * j->interval_sec);
        } else {
            time_t next_run = 0;
            if (kira_cron_next(&j->expr, now_utc, &next_run) == KIRA_CRON_OK) {
                j->next_run = next_run;
            } else {
                j->enabled = false;
            }
        }
    }

    if (out_dispatched) {
        *out_dispatched = dispatched;
    }
    return KIRA_CRON_OK;
}

const char *kira_cron_strerror(int err) {
    switch (err) {
        case KIRA_CRON_OK:            return "ok";
        case KIRA_CRON_ERR_ARGS:      return "invalid arguments";
        case KIRA_CRON_ERR_SYNTAX:    return "cron syntax error";
        case KIRA_CRON_ERR_RANGE:     return "field value out of range";
        case KIRA_CRON_ERR_NO_MATCH:  return "no matching timestamp";
        case KIRA_CRON_ERR_FULL:      return "scheduler job table full";
        case KIRA_CRON_ERR_NOT_FOUND: return "job not found";
        case KIRA_CRON_ERR_DUPLICATE: return "duplicate job name";
        case KIRA_CRON_ERR_EMPTY:     return "no active jobs";
        default:                      return "unknown error";
    }
}
