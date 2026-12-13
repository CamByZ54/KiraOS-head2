/*
 * KiraOS v1.7.0 Civil Calendar, Hardware RTC & Wake-Alarm Scheduler
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_rtc.h"

#include <stdio.h>
#include <string.h>

#define KIRA_RTC_SECONDS_PER_DAY  86400LL
#define KIRA_RTC_NS_PER_SEC       1000000000LL
#define KIRA_RTC_MAX_ABS_DRIFT_PPM 500000.0
/* Largest IEEE-754 double strictly below 2^63 that safely casts to int64_t */
#define KIRA_RTC_MAX_SAFE_I64_DBL  9223372036854774784.0

static bool is_valid_drift_ppm(double ppm) {
    /* Avoid <math.h>/-lm: NaN fails (ppm != ppm); +/-Inf fail range bounds */
    if (ppm != ppm ||
        ppm > KIRA_RTC_MAX_ABS_DRIFT_PPM ||
        ppm < -KIRA_RTC_MAX_ABS_DRIFT_PPM) {
        return false;
    }
    return true;
}

/* =========================================================================
 * 1. Civil Calendar & Unix Epoch Conversion
 * ========================================================================= */

bool kira_rtc_is_leap_year(int32_t year) {
    int64_t y = (int64_t)year;
    return ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
}

uint8_t kira_rtc_days_in_month(int32_t year, uint8_t month) {
    static const uint8_t k_days[12] = {
        31U, 28U, 31U, 30U, 31U, 30U,
        31U, 31U, 30U, 31U, 30U, 31U
    };
    if (month < 1U || month > 12U) {
        return 0U;
    }
    if (month == 2U && kira_rtc_is_leap_year(year)) {
        return 29U;
    }
    return k_days[month - 1U];
}

uint16_t kira_rtc_day_of_year(int32_t year, uint8_t month, uint8_t day) {
    static const uint16_t k_cum_days[12] = {
        0U, 31U, 59U, 90U, 120U, 151U,
        181U, 212U, 243U, 273U, 304U, 334U
    };
    uint8_t dim = kira_rtc_days_in_month(year, month);
    if (dim == 0U || day < 1U || day > dim) {
        return 0U;
    }
    uint16_t doy = (uint16_t)(k_cum_days[month - 1U] + day);
    if (month > 2U && kira_rtc_is_leap_year(year)) {
        doy = (uint16_t)(doy + 1U);
    }
    return doy;
}

bool kira_rtc_datetime_valid(const kira_rtc_datetime_t *dt) {
    if (dt == NULL) {
        return false;
    }
    uint8_t dim = kira_rtc_days_in_month(dt->year, dt->month);
    if (dim == 0U || dt->day < 1U || dt->day > dim) {
        return false;
    }
    if (dt->hour > 23U || dt->minute > 59U || dt->second > 59U) {
        return false;
    }
    return true;
}

/*
 * Howard Hinnant's exact proleptic Gregorian civil-to-days algorithm.
 * Returns signed days relative to 1970-01-01 (day 0).
 */
int kira_rtc_days_from_civil(int32_t year, uint8_t month, uint8_t day, int64_t *out_days) {
    if (out_days == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    uint8_t dim = kira_rtc_days_in_month(year, month);
    if (dim == 0U || day < 1U || day > dim) {
        return KIRA_RTC_ERR_INVALID_DATE;
    }

    int64_t y = (int64_t)year - ((month <= 2U) ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t m_adj = (uint64_t)(month + ((month > 2U) ? -3 : 9));
    uint64_t doy = (153ULL * m_adj + 2ULL) / 5ULL + (uint64_t)day - 1ULL;
    uint64_t doe = yoe * 365ULL + yoe / 4ULL - yoe / 100ULL + doy;

    *out_days = era * 146097LL + (int64_t)doe - 719468LL;
    return KIRA_RTC_OK;
}

/*
 * Howard Hinnant's exact days-to-civil algorithm.
 * Converts signed days relative to 1970-01-01 back to (year, month, day).
 */
int kira_rtc_civil_from_days(int64_t days, int32_t *out_year, uint8_t *out_month, uint8_t *out_day) {
    if (out_year == NULL || out_month == NULL || out_day == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    /* Guard against overflow when adding 719468 or converting year to int32_t */
    if (days > 784353015833LL || days < -784354454769LL) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint64_t doe = (uint64_t)(z - era * 146097LL);
    uint64_t yoe = (doe - doe / 1460ULL + doe / 36524ULL - doe / 146096ULL) / 365ULL;
    int64_t y = (int64_t)yoe + era * 400LL;
    uint64_t doy = doe - (365ULL * yoe + yoe / 4ULL - yoe / 100ULL);
    uint64_t mp = (5ULL * doy + 2ULL) / 153ULL;
    uint8_t d = (uint8_t)(doy - (153ULL * mp + 2ULL) / 5ULL + 1ULL);
    uint8_t m = (uint8_t)(mp < 10ULL ? mp + 3ULL : mp - 9ULL);
    y += (m <= 2U) ? 1 : 0;

    if (y < INT32_MIN || y > INT32_MAX) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    *out_year  = (int32_t)y;
    *out_month = m;
    *out_day   = d;
    return KIRA_RTC_OK;
}

int kira_rtc_to_epoch(const kira_rtc_datetime_t *dt, int64_t *out_epoch) {
    if (dt == NULL || out_epoch == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    if (!kira_rtc_datetime_valid(dt)) {
        return KIRA_RTC_ERR_INVALID_DATE;
    }

    int64_t days = 0;
    int rc = kira_rtc_days_from_civil(dt->year, dt->month, dt->day, &days);
    if (rc != KIRA_RTC_OK) {
        return rc;
    }

    /* Check multiplication bounds for 64-bit signed epoch */
    const int64_t max_days = INT64_MAX / KIRA_RTC_SECONDS_PER_DAY - 1;
    const int64_t min_days = INT64_MIN / KIRA_RTC_SECONDS_PER_DAY + 1;
    if (days > max_days || days < min_days) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    int64_t tod = (int64_t)dt->hour * 3600LL
                + (int64_t)dt->minute * 60LL
                + (int64_t)dt->second;

    *out_epoch = days * KIRA_RTC_SECONDS_PER_DAY + tod;
    return KIRA_RTC_OK;
}

int kira_rtc_from_epoch(int64_t epoch, kira_rtc_datetime_t *out_dt) {
    if (out_dt == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }

    /* Euclidean floor division so time-of-day is always in [0, 86399] */
    int64_t days = epoch / KIRA_RTC_SECONDS_PER_DAY;
    int64_t rem  = epoch % KIRA_RTC_SECONDS_PER_DAY;
    if (rem < 0) {
        rem += KIRA_RTC_SECONDS_PER_DAY;
        days -= 1;
    }

    int32_t year  = 0;
    uint8_t month = 0U;
    uint8_t day   = 0U;
    int rc = kira_rtc_civil_from_days(days, &year, &month, &day);
    if (rc != KIRA_RTC_OK) {
        return rc;
    }

    out_dt->year   = year;
    out_dt->month  = month;
    out_dt->day    = day;
    out_dt->hour   = (uint8_t)(rem / 3600LL);
    out_dt->minute = (uint8_t)((rem % 3600LL) / 60LL);
    out_dt->second = (uint8_t)(rem % 60LL);
    return KIRA_RTC_OK;
}

int kira_rtc_day_of_week(int32_t year, uint8_t month, uint8_t day, kira_rtc_dow_t *out_dow) {
    if (out_dow == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    int64_t days = 0;
    int rc = kira_rtc_days_from_civil(year, month, day, &days);
    if (rc != KIRA_RTC_OK) {
        return rc;
    }
    /* 1970-01-01 (day 0) was Thursday (4) */
    int64_t w = (days + 4LL) % 7LL;
    if (w < 0) {
        w += 7LL;
    }
    *out_dow = (kira_rtc_dow_t)w;
    return KIRA_RTC_OK;
}

kira_rtc_dow_t kira_rtc_dow_from_epoch(int64_t epoch) {
    int64_t days = epoch / KIRA_RTC_SECONDS_PER_DAY;
    int64_t rem  = epoch % KIRA_RTC_SECONDS_PER_DAY;
    if (rem < 0) {
        days -= 1;
    }
    int64_t w = (days + 4LL) % 7LL;
    if (w < 0) {
        w += 7LL;
    }
    return (kira_rtc_dow_t)w;
}

const char *kira_rtc_dow_name(kira_rtc_dow_t dow) {
    static const char *const k_names[7] = {
        "Sunday", "Monday", "Tuesday", "Wednesday",
        "Thursday", "Friday", "Saturday"
    };
    if ((int)dow < 0 || (int)dow > 6) {
        return "Unknown";
    }
    return k_names[(int)dow];
}

int kira_rtc_format_iso8601(const kira_rtc_datetime_t *dt, char *buf, size_t buf_len) {
    if (dt == NULL || buf == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    if (!kira_rtc_datetime_valid(dt)) {
        return KIRA_RTC_ERR_INVALID_DATE;
    }
    if (dt->year < 0 || dt->year > 9999) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    if (buf_len < 21U) {
        return KIRA_RTC_ERR_BUFSIZE;
    }

    int n = snprintf(buf, buf_len, "%04d-%02u-%02uT%02u:%02u:%02uZ",
                     (int)dt->year,
                     (unsigned)dt->month,
                     (unsigned)dt->day,
                     (unsigned)dt->hour,
                     (unsigned)dt->minute,
                     (unsigned)dt->second);
    if (n != 20) {
        return KIRA_RTC_ERR_FORMAT;
    }
    return KIRA_RTC_OK;
}

static int parse_digits(const char *s, size_t count, int *out_val) {
    int val = 0;
    for (size_t i = 0; i < count; i++) {
        char c = s[i];
        if (c < '0' || c > '9') {
            return KIRA_RTC_ERR_FORMAT;
        }
        val = val * 10 + (c - '0');
    }
    *out_val = val;
    return KIRA_RTC_OK;
}

int kira_rtc_parse_iso8601(const char *str, kira_rtc_datetime_t *out_dt) {
    if (str == NULL || out_dt == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    if (strlen(str) != 20U) {
        return KIRA_RTC_ERR_FORMAT;
    }
    if (str[4] != '-' || str[7] != '-' || str[10] != 'T' ||
        str[13] != ':' || str[16] != ':' || str[19] != 'Z') {
        return KIRA_RTC_ERR_FORMAT;
    }

    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (parse_digits(str + 0,  4U, &year)   != KIRA_RTC_OK ||
        parse_digits(str + 5,  2U, &month)  != KIRA_RTC_OK ||
        parse_digits(str + 8,  2U, &day)    != KIRA_RTC_OK ||
        parse_digits(str + 11, 2U, &hour)   != KIRA_RTC_OK ||
        parse_digits(str + 14, 2U, &minute) != KIRA_RTC_OK ||
        parse_digits(str + 17, 2U, &second) != KIRA_RTC_OK) {
        return KIRA_RTC_ERR_FORMAT;
    }

    kira_rtc_datetime_t dt;
    dt.year   = (int32_t)year;
    dt.month  = (uint8_t)month;
    dt.day    = (uint8_t)day;
    dt.hour   = (uint8_t)hour;
    dt.minute = (uint8_t)minute;
    dt.second = (uint8_t)second;

    if (!kira_rtc_datetime_valid(&dt)) {
        return KIRA_RTC_ERR_INVALID_DATE;
    }

    *out_dt = dt;
    return KIRA_RTC_OK;
}

/* =========================================================================
 * 2. Hardware RTC Abstraction & BCD Registers
 * ========================================================================= */

int kira_rtc_bcd_to_bin(uint8_t bcd) {
    uint8_t hi = (uint8_t)((bcd >> 4) & 0x0FU);
    uint8_t lo = (uint8_t)(bcd & 0x0FU);
    if (hi > 9U || lo > 9U) {
        return -1;
    }
    return (int)(hi * 10U + lo);
}

int kira_rtc_bin_to_bcd(uint8_t val) {
    if (val > 99U) {
        return -1;
    }
    return (int)(((val / 10U) << 4) | (val % 10U));
}

int kira_rtc_hw_init(kira_rtc_hw_t *hw) {
    if (hw == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    memset(hw, 0, sizeof(*hw));
    hw->epoch_sec           = 0;
    hw->subsec_ns           = 0;
    hw->alarm_epoch_sec     = 0;
    hw->alarm_enabled       = false;
    hw->alarm_irq_pending   = false;
    hw->oscillator_fault    = true;
    hw->time_valid          = false;
    hw->simulated_drift_ppm = 0.0;
    return KIRA_RTC_OK;
}

int kira_rtc_hw_set_time(kira_rtc_hw_t *hw, int64_t epoch_sec) {
    if (hw == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    hw->epoch_sec        = epoch_sec;
    hw->subsec_ns        = 0;
    hw->oscillator_fault = false;
    hw->time_valid       = true;
    if (hw->alarm_enabled && hw->epoch_sec >= hw->alarm_epoch_sec) {
        hw->alarm_irq_pending = true;
    }
    return KIRA_RTC_OK;
}

int kira_rtc_hw_get_time(const kira_rtc_hw_t *hw, int64_t *out_epoch_sec) {
    if (hw == NULL || out_epoch_sec == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    *out_epoch_sec = hw->epoch_sec;
    return KIRA_RTC_OK;
}

int kira_rtc_hw_read_regs(const kira_rtc_hw_t *hw, kira_rtc_hw_regs_t *out_regs) {
    if (hw == NULL || out_regs == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    kira_rtc_datetime_t dt;
    int rc = kira_rtc_from_epoch(hw->epoch_sec, &dt);
    if (rc != KIRA_RTC_OK) {
        return rc;
    }
    if (dt.year < 0 || dt.year > 9999) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    int sec_bcd = kira_rtc_bin_to_bcd(dt.second);
    int min_bcd = kira_rtc_bin_to_bcd(dt.minute);
    int hr_bcd  = kira_rtc_bin_to_bcd(dt.hour);
    int day_bcd = kira_rtc_bin_to_bcd(dt.day);
    int mon_bcd = kira_rtc_bin_to_bcd(dt.month);
    int yr_bcd  = kira_rtc_bin_to_bcd((uint8_t)(dt.year % 100));
    int cen_bcd = kira_rtc_bin_to_bcd((uint8_t)(dt.year / 100));

    if (sec_bcd < 0 || min_bcd < 0 || hr_bcd < 0 ||
        day_bcd < 0 || mon_bcd < 0 || yr_bcd < 0 || cen_bcd < 0) {
        return KIRA_RTC_ERR_FORMAT;
    }

    out_regs->sec_bcd     = (uint8_t)sec_bcd;
    out_regs->min_bcd     = (uint8_t)min_bcd;
    out_regs->hour_bcd    = (uint8_t)hr_bcd;
    out_regs->dow         = (uint8_t)kira_rtc_dow_from_epoch(hw->epoch_sec);
    out_regs->day_bcd     = (uint8_t)day_bcd;
    out_regs->month_bcd   = (uint8_t)mon_bcd;
    out_regs->year_bcd    = (uint8_t)yr_bcd;
    out_regs->century_bcd = (uint8_t)cen_bcd;
    return KIRA_RTC_OK;
}

int kira_rtc_hw_write_regs(kira_rtc_hw_t *hw, const kira_rtc_hw_regs_t *regs) {
    if (hw == NULL || regs == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }

    int sec = kira_rtc_bcd_to_bin(regs->sec_bcd);
    int min = kira_rtc_bcd_to_bin(regs->min_bcd);
    int hr  = kira_rtc_bcd_to_bin(regs->hour_bcd);
    int day = kira_rtc_bcd_to_bin(regs->day_bcd);
    int mon = kira_rtc_bcd_to_bin(regs->month_bcd);
    int yr  = kira_rtc_bcd_to_bin(regs->year_bcd);
    int cen = kira_rtc_bcd_to_bin(regs->century_bcd);

    if (sec < 0 || min < 0 || hr < 0 || day < 0 || mon < 0 || yr < 0 || cen < 0) {
        return KIRA_RTC_ERR_FORMAT;
    }

    kira_rtc_datetime_t dt;
    dt.year   = (int32_t)(cen * 100 + yr);
    dt.month  = (uint8_t)mon;
    dt.day    = (uint8_t)day;
    dt.hour   = (uint8_t)hr;
    dt.minute = (uint8_t)min;
    dt.second = (uint8_t)sec;

    int64_t epoch = 0;
    int rc = kira_rtc_to_epoch(&dt, &epoch);
    if (rc != KIRA_RTC_OK) {
        return rc;
    }

    return kira_rtc_hw_set_time(hw, epoch);
}

int kira_rtc_hw_tick_ns(kira_rtc_hw_t *hw, int64_t elapsed_real_ns) {
    if (hw == NULL || elapsed_real_ns < 0) {
        return KIRA_RTC_ERR_ARGS;
    }
    if (elapsed_real_ns == 0) {
        return KIRA_RTC_OK;
    }
    if (!is_valid_drift_ppm(hw->simulated_drift_ppm)) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    /* Apply simulated crystal drift: delta_rtc = delta_real * (1 + ppm * 1e-6) */
    double scaled = (double)elapsed_real_ns * (1.0 + hw->simulated_drift_ppm * 1e-6);
    if (scaled != scaled || scaled < 0.0 || scaled >= KIRA_RTC_MAX_SAFE_I64_DBL) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    double rounded = scaled + 0.5;
    if (rounded != rounded || rounded >= KIRA_RTC_MAX_SAFE_I64_DBL) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    int64_t rtc_delta_ns = (int64_t)rounded;

    int64_t whole_sec = rtc_delta_ns / KIRA_RTC_NS_PER_SEC;
    int64_t rem_ns    = rtc_delta_ns % KIRA_RTC_NS_PER_SEC;

    if (hw->subsec_ns < 0 || hw->subsec_ns >= KIRA_RTC_NS_PER_SEC) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    int64_t new_subsec_ns = hw->subsec_ns + rem_ns;
    int64_t carry_sec     = 0;
    if (new_subsec_ns >= KIRA_RTC_NS_PER_SEC) {
        carry_sec     = new_subsec_ns / KIRA_RTC_NS_PER_SEC;
        new_subsec_ns %= KIRA_RTC_NS_PER_SEC;
    }

    if (whole_sec > INT64_MAX - carry_sec) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    int64_t total_sec = whole_sec + carry_sec;
    if (hw->epoch_sec > INT64_MAX - total_sec) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    hw->epoch_sec += total_sec;
    hw->subsec_ns  = new_subsec_ns;

    if (hw->alarm_enabled && hw->epoch_sec >= hw->alarm_epoch_sec) {
        hw->alarm_irq_pending = true;
    }
    return KIRA_RTC_OK;
}

int kira_rtc_hw_set_alarm(kira_rtc_hw_t *hw, int64_t alarm_epoch_sec) {
    if (hw == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    hw->alarm_epoch_sec   = alarm_epoch_sec;
    hw->alarm_enabled     = true;
    hw->alarm_irq_pending = (hw->epoch_sec >= hw->alarm_epoch_sec);
    return KIRA_RTC_OK;
}

int kira_rtc_hw_clear_alarm(kira_rtc_hw_t *hw) {
    if (hw == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    hw->alarm_epoch_sec   = 0;
    hw->alarm_enabled     = false;
    hw->alarm_irq_pending = false;
    return KIRA_RTC_OK;
}

bool kira_rtc_hw_check_irq(kira_rtc_hw_t *hw, bool clear_if_pending) {
    if (hw == NULL) {
        return false;
    }
    bool pending = hw->alarm_irq_pending;
    if (pending && clear_if_pending) {
        hw->alarm_irq_pending = false;
    }
    return pending;
}

/* =========================================================================
 * 3. Wake-Alarm Queue (add / cancel / next_due / fire)
 * ========================================================================= */

int kira_rtc_queue_init(kira_rtc_alarm_queue_t *q) {
    if (q == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    memset(q, 0, sizeof(*q));
    q->next_id      = 1U;
    q->active_count = 0U;
    return KIRA_RTC_OK;
}

int kira_rtc_alarm_add(kira_rtc_alarm_queue_t *q,
                       int64_t                 due_epoch,
                       int64_t                 interval_sec,
                       uint32_t                flags,
                       const char             *label,
                       kira_rtc_alarm_cb_t     cb,
                       void                   *user_data,
                       uint32_t               *out_id) {
    if (q == NULL || interval_sec < 0) {
        return KIRA_RTC_ERR_ARGS;
    }

    size_t free_idx = KIRA_RTC_MAX_ALARMS;
    for (size_t i = 0U; i < KIRA_RTC_MAX_ALARMS; i++) {
        if (!q->slots[i].active) {
            free_idx = i;
            break;
        }
    }
    if (free_idx == KIRA_RTC_MAX_ALARMS) {
        return KIRA_RTC_ERR_FULL;
    }

    /* Find a non-zero ID not colliding with any currently active alarm slot */
    uint32_t id = q->next_id;
    for (size_t attempts = 0U; attempts <= KIRA_RTC_MAX_ALARMS; attempts++) {
        if (id == 0U) {
            id = 1U;
        }
        bool collision = false;
        for (size_t j = 0U; j < KIRA_RTC_MAX_ALARMS; j++) {
            if (q->slots[j].active && q->slots[j].id == id) {
                collision = true;
                break;
            }
        }
        if (!collision) {
            break;
        }
        id++;
    }
    q->next_id = (id == UINT32_MAX) ? 1U : (id + 1U);

    kira_rtc_alarm_t *slot = &q->slots[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->id           = id;
    slot->due_epoch    = due_epoch;
    slot->interval_sec = interval_sec;
    slot->flags        = flags | ((interval_sec > 0) ? KIRA_RTC_ALARM_FLAG_REPEATING : 0U);
    slot->callback     = cb;
    slot->user_data    = user_data;
    slot->active       = true;

    if (label != NULL) {
        size_t len = strlen(label);
        if (len >= KIRA_RTC_ALARM_LABEL_MAX) {
            len = KIRA_RTC_ALARM_LABEL_MAX - 1U;
        }
        memcpy(slot->label, label, len);
        slot->label[len] = '\0';
    }

    q->active_count++;
    if (out_id != NULL) {
        *out_id = id;
    }
    return KIRA_RTC_OK;
}

int kira_rtc_alarm_cancel(kira_rtc_alarm_queue_t *q, uint32_t alarm_id) {
    if (q == NULL || alarm_id == 0U) {
        return KIRA_RTC_ERR_ARGS;
    }
    for (size_t i = 0U; i < KIRA_RTC_MAX_ALARMS; i++) {
        if (q->slots[i].active && q->slots[i].id == alarm_id) {
            q->slots[i].active = false;
            if (q->active_count > 0U) {
                q->active_count--;
            }
            return KIRA_RTC_OK;
        }
    }
    return KIRA_RTC_ERR_NOT_FOUND;
}

int kira_rtc_alarm_next_due(const kira_rtc_alarm_queue_t *q,
                            int64_t                      *out_due_epoch,
                            uint32_t                     *out_alarm_id) {
    if (q == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }

    bool     found    = false;
    int64_t  best_due = 0;
    uint32_t best_id  = 0U;

    for (size_t i = 0U; i < KIRA_RTC_MAX_ALARMS; i++) {
        if (!q->slots[i].active) {
            continue;
        }
        if (!found ||
            q->slots[i].due_epoch < best_due ||
            (q->slots[i].due_epoch == best_due && q->slots[i].id < best_id)) {
            found    = true;
            best_due = q->slots[i].due_epoch;
            best_id  = q->slots[i].id;
        }
    }

    if (!found) {
        return KIRA_RTC_ERR_EMPTY;
    }

    if (out_due_epoch != NULL) {
        *out_due_epoch = best_due;
    }
    if (out_alarm_id != NULL) {
        *out_alarm_id = best_id;
    }
    return KIRA_RTC_OK;
}

int kira_rtc_alarm_fire(kira_rtc_alarm_queue_t *q,
                        int64_t                 now_epoch,
                        size_t                 *out_fired_count) {
    if (q == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }

    /* Collect indices of all due alarms */
    size_t due_indices[KIRA_RTC_MAX_ALARMS];
    size_t due_count = 0U;

    for (size_t i = 0U; i < KIRA_RTC_MAX_ALARMS; i++) {
        if (q->slots[i].active && q->slots[i].due_epoch <= now_epoch) {
            due_indices[due_count++] = i;
        }
    }

    /* Insertion sort due alarms by (due_epoch ASC, id ASC) */
    for (size_t i = 1U; i < due_count; i++) {
        size_t key_idx = due_indices[i];
        int64_t key_due = q->slots[key_idx].due_epoch;
        uint32_t key_id = q->slots[key_idx].id;
        size_t j = i;
        while (j > 0U) {
            size_t prev_idx = due_indices[j - 1U];
            int64_t prev_due = q->slots[prev_idx].due_epoch;
            uint32_t prev_id = q->slots[prev_idx].id;
            if (prev_due > key_due || (prev_due == key_due && prev_id > key_id)) {
                due_indices[j] = prev_idx;
                j--;
            } else {
                break;
            }
        }
        due_indices[j] = key_idx;
    }

    /* Update state before invoking callbacks so callbacks can safely inspect/mutate queue */
    for (size_t i = 0U; i < due_count; i++) {
        kira_rtc_alarm_t *slot = &q->slots[due_indices[i]];
        uint32_t            id       = slot->id;
        kira_rtc_alarm_cb_t cb       = slot->callback;
        void               *userdata = slot->user_data;

        if (slot->interval_sec > 0) {
            uint64_t behind   = (uint64_t)now_epoch - (uint64_t)slot->due_epoch;
            uint64_t interval = (uint64_t)slot->interval_sec;
            uint64_t aligned  = (behind / interval) * interval;
            int64_t  base_due = (int64_t)((uint64_t)slot->due_epoch + aligned);
            if (base_due > INT64_MAX - slot->interval_sec) {
                /* Cannot advance strictly past now_epoch without int64_t overflow; retire alarm */
                slot->active = false;
                if (q->active_count > 0U) {
                    q->active_count--;
                }
            } else {
                slot->due_epoch = base_due + slot->interval_sec;
            }
        } else {
            slot->active = false;
            if (q->active_count > 0U) {
                q->active_count--;
            }
        }

        if (cb != NULL) {
            cb(id, now_epoch, userdata);
        }
    }

    if (out_fired_count != NULL) {
        *out_fired_count = due_count;
    }
    return KIRA_RTC_OK;
}

size_t kira_rtc_alarm_count(const kira_rtc_alarm_queue_t *q) {
    if (q == NULL) {
        return 0U;
    }
    return q->active_count;
}

int kira_rtc_alarm_sync_hw(const kira_rtc_alarm_queue_t *q, kira_rtc_hw_t *hw) {
    if (q == NULL || hw == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    int64_t next_due = 0;
    int rc = kira_rtc_alarm_next_due(q, &next_due, NULL);
    if (rc == KIRA_RTC_ERR_EMPTY) {
        return kira_rtc_hw_clear_alarm(hw);
    }
    if (rc != KIRA_RTC_OK) {
        return rc;
    }
    return kira_rtc_hw_set_alarm(hw, next_due);
}

/* =========================================================================
 * 4. RTC Drift PPM Estimator
 * ========================================================================= */

int kira_rtc_drift_init(kira_rtc_drift_t *est) {
    if (est == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    memset(est, 0, sizeof(*est));
    return KIRA_RTC_OK;
}

int kira_rtc_drift_reset(kira_rtc_drift_t *est) {
    return kira_rtc_drift_init(est);
}

static void drift_recompute(kira_rtc_drift_t *est) {
    if (est->count < 2U) {
        est->has_estimate = false;
        est->last_ppm     = 0.0;
        return;
    }

    /* Oldest sample in ring buffer serves as origin for numerical stability */
    size_t start_idx = (est->head + KIRA_RTC_DRIFT_MAX_SAMPLES - est->count)
                       % KIRA_RTC_DRIFT_MAX_SAMPLES;
    int64_t ref0 = est->samples[start_idx].ref_ns;
    int64_t rtc0 = est->samples[start_idx].rtc_ns;

    double sum_x  = 0.0;
    double sum_y  = 0.0;
    double n_dbl  = (double)est->count;

    for (size_t k = 0U; k < est->count; k++) {
        size_t idx = (start_idx + k) % KIRA_RTC_DRIFT_MAX_SAMPLES;
        double x = (double)(est->samples[idx].ref_ns - ref0);
        double y = (double)((est->samples[idx].rtc_ns - rtc0) -
                            (est->samples[idx].ref_ns - ref0));
        sum_x += x;
        sum_y += y;
    }

    double mean_x = sum_x / n_dbl;
    double mean_y = sum_y / n_dbl;

    double sxx = 0.0;
    double sxy = 0.0;
    for (size_t k = 0U; k < est->count; k++) {
        size_t idx = (start_idx + k) % KIRA_RTC_DRIFT_MAX_SAMPLES;
        double x = (double)(est->samples[idx].ref_ns - ref0) - mean_x;
        double y = (double)((est->samples[idx].rtc_ns - rtc0) -
                            (est->samples[idx].ref_ns - ref0)) - mean_y;
        sxx += x * x;
        sxy += x * y;
    }

    if (sxx <= 0.0 || sxx != sxx || sxy != sxy) {
        est->has_estimate = false;
        est->last_ppm     = 0.0;
        return;
    }

    /* slope = d(rtc - ref) / d(ref); multiply by 1e6 for ppm */
    double ppm = (sxy / sxx) * 1e6;
    if (!is_valid_drift_ppm(ppm)) {
        est->has_estimate = false;
        est->last_ppm     = 0.0;
        return;
    }
    est->last_ppm     = ppm;
    est->has_estimate = true;
}

int kira_rtc_drift_add_sample(kira_rtc_drift_t *est, int64_t rtc_ns, int64_t ref_ns) {
    if (est == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }

    if (est->count > 0U) {
        size_t prev_idx = (est->head + KIRA_RTC_DRIFT_MAX_SAMPLES - 1U)
                          % KIRA_RTC_DRIFT_MAX_SAMPLES;
        if (ref_ns <= est->samples[prev_idx].ref_ns) {
            return KIRA_RTC_ERR_ARGS;
        }
    }

    est->samples[est->head].rtc_ns = rtc_ns;
    est->samples[est->head].ref_ns = ref_ns;
    est->head = (est->head + 1U) % KIRA_RTC_DRIFT_MAX_SAMPLES;
    if (est->count < KIRA_RTC_DRIFT_MAX_SAMPLES) {
        est->count++;
    }

    drift_recompute(est);
    return KIRA_RTC_OK;
}

int kira_rtc_drift_estimate_ppm(const kira_rtc_drift_t *est, double *out_ppm) {
    if (est == NULL || out_ppm == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    if (!est->has_estimate) {
        return KIRA_RTC_ERR_INSUFFICIENT_DATA;
    }
    if (!is_valid_drift_ppm(est->last_ppm)) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    *out_ppm = est->last_ppm;
    return KIRA_RTC_OK;
}

int kira_rtc_drift_correct_ns(const kira_rtc_drift_t *est,
                              int64_t                 raw_rtc_delta_ns,
                              int64_t                *out_corrected_ns) {
    if (est == NULL || out_corrected_ns == NULL) {
        return KIRA_RTC_ERR_ARGS;
    }
    if (!est->has_estimate) {
        *out_corrected_ns = raw_rtc_delta_ns;
        return KIRA_RTC_OK;
    }
    if (!is_valid_drift_ppm(est->last_ppm)) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    double denom = 1.0 + est->last_ppm * 1e-6;
    if (denom != denom || denom <= 0.1) {
        return KIRA_RTC_ERR_OVERFLOW;
    }

    double corrected = (double)raw_rtc_delta_ns / denom;
    if (corrected != corrected ||
        corrected >= KIRA_RTC_MAX_SAFE_I64_DBL ||
        corrected <= -KIRA_RTC_MAX_SAFE_I64_DBL) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    double rounded = (corrected >= 0.0) ? (corrected + 0.5) : (corrected - 0.5);
    if (rounded != rounded ||
        rounded >= KIRA_RTC_MAX_SAFE_I64_DBL ||
        rounded <= -KIRA_RTC_MAX_SAFE_I64_DBL) {
        return KIRA_RTC_ERR_OVERFLOW;
    }
    *out_corrected_ns = (int64_t)rounded;
    return KIRA_RTC_OK;
}
