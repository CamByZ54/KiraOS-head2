#ifndef KIRA_RTC_H
#define KIRA_RTC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 Civil Calendar, Hardware RTC & Wake-Alarm Scheduler
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Exact proleptic Gregorian civil date <-> 64-bit Unix epoch conversion
 *     (Y2K38-safe, leap-century-accurate for 1970/2000/2024/2026/2038/2100+,
 *      no mktime/timezone/DST dependencies)
 *   - Day-of-week, day-of-year, ISO-8601 UTC formatting & parsing
 *   - Hardware RTC register model (BCD encode/decode, alarm IRQ, tick/drift)
 *   - Deterministic Wake-Alarm priority queue (add / cancel / next_due / fire)
 *   - OLS-smoothed RTC oscillator drift estimator (ppm) & delta compensation
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_RTC_OK                     0
#define KIRA_RTC_ERR_ARGS              -1
#define KIRA_RTC_ERR_INVALID_DATE      -2
#define KIRA_RTC_ERR_OVERFLOW          -3
#define KIRA_RTC_ERR_FULL              -4
#define KIRA_RTC_ERR_NOT_FOUND         -5
#define KIRA_RTC_ERR_EMPTY             -6
#define KIRA_RTC_ERR_FORMAT            -7
#define KIRA_RTC_ERR_BUFSIZE           -8
#define KIRA_RTC_ERR_INSUFFICIENT_DATA -9

/* Queue and estimator capacities */
#define KIRA_RTC_MAX_ALARMS             64U
#define KIRA_RTC_ALARM_LABEL_MAX        32U
#define KIRA_RTC_DRIFT_MAX_SAMPLES      32U

/* Wake-alarm flags */
#define KIRA_RTC_ALARM_FLAG_NONE        0x00000000U
#define KIRA_RTC_ALARM_FLAG_WAKE        0x00000001U
#define KIRA_RTC_ALARM_FLAG_REPEATING   0x00000002U

/* Day of week (0 = Sunday .. 6 = Saturday) */
typedef enum {
    KIRA_RTC_DOW_SUNDAY    = 0,
    KIRA_RTC_DOW_MONDAY    = 1,
    KIRA_RTC_DOW_TUESDAY   = 2,
    KIRA_RTC_DOW_WEDNESDAY = 3,
    KIRA_RTC_DOW_THURSDAY  = 4,
    KIRA_RTC_DOW_FRIDAY    = 5,
    KIRA_RTC_DOW_SATURDAY  = 6
} kira_rtc_dow_t;

/* Civil UTC date and time */
typedef struct {
    int32_t year;    /* Full Gregorian year (e.g., 1970, 2026, 2100) */
    uint8_t month;   /* 1..12 */
    uint8_t day;     /* 1..31 */
    uint8_t hour;    /* 0..23 */
    uint8_t minute;  /* 0..59 */
    uint8_t second;  /* 0..59 */
} kira_rtc_datetime_t;

/* Hardware RTC BCD register snapshot (classic CMOS/DS3231-style layout) */
typedef struct {
    uint8_t sec_bcd;     /* 0x00..0x59 */
    uint8_t min_bcd;     /* 0x00..0x59 */
    uint8_t hour_bcd;    /* 0x00..0x23 (24-hour mode) */
    uint8_t dow;         /* 0..6 (Sunday=0) */
    uint8_t day_bcd;     /* 0x01..0x31 */
    uint8_t month_bcd;   /* 0x01..0x12 */
    uint8_t year_bcd;    /* 0x00..0x99 (year % 100) */
    uint8_t century_bcd; /* 0x00..0x99 (year / 100) */
} kira_rtc_hw_regs_t;

/* Hardware RTC device state */
typedef struct {
    int64_t  epoch_sec;          /* Current hardware RTC time (Unix UTC seconds) */
    int64_t  subsec_ns;          /* Sub-second accumulator in [0, 999999999] */
    int64_t  alarm_epoch_sec;    /* Programmed hardware wake-alarm timestamp */
    bool     alarm_enabled;      /* True if hardware wake-alarm is armed */
    bool     alarm_irq_pending;  /* Latched true when epoch_sec >= alarm_epoch_sec */
    bool     oscillator_fault;   /* True if power loss / oscillator stop detected */
    bool     time_valid;         /* True once time has been set */
    double   simulated_drift_ppm;/* Optional simulated crystal drift for testing */
} kira_rtc_hw_t;

/* Wake-alarm callback */
typedef void (*kira_rtc_alarm_cb_t)(uint32_t alarm_id,
                                    int64_t  fired_epoch,
                                    void    *user_data);

/* Single wake-alarm entry */
typedef struct {
    uint32_t            id;
    int64_t             due_epoch;
    int64_t             interval_sec;
    uint32_t            flags;
    char                label[KIRA_RTC_ALARM_LABEL_MAX];
    kira_rtc_alarm_cb_t callback;
    void               *user_data;
    bool                active;
} kira_rtc_alarm_t;

/* Wake-alarm scheduler queue */
typedef struct {
    kira_rtc_alarm_t slots[KIRA_RTC_MAX_ALARMS];
    uint32_t         next_id;
    size_t           active_count;
} kira_rtc_alarm_queue_t;

/* Single calibration sample for RTC drift estimation */
typedef struct {
    int64_t rtc_ns;
    int64_t ref_ns;
} kira_rtc_drift_sample_t;

/* Sliding-window OLS RTC drift estimator (in parts per million) */
typedef struct {
    kira_rtc_drift_sample_t samples[KIRA_RTC_DRIFT_MAX_SAMPLES];
    size_t                  count;
    size_t                  head;
    double                  last_ppm;
    bool                    has_estimate;
} kira_rtc_drift_t;

/* =========================================================================
 * 1. Civil Calendar & Unix Epoch Conversion
 * ========================================================================= */

/* Returns true if year is a Gregorian leap year. */
bool kira_rtc_is_leap_year(int32_t year);

/* Returns number of days in (year, month), or 0 if month is invalid. */
uint8_t kira_rtc_days_in_month(int32_t year, uint8_t month);

/* Returns 1..366 day-of-year, or 0 if date is invalid. */
uint16_t kira_rtc_day_of_year(int32_t year, uint8_t month, uint8_t day);

/* Validates all fields of a civil UTC datetime. */
bool kira_rtc_datetime_valid(const kira_rtc_datetime_t *dt);

/* Computes signed days since 1970-01-01 (0 for 1970-01-01). */
int kira_rtc_days_from_civil(int32_t year, uint8_t month, uint8_t day, int64_t *out_days);

/* Converts signed days since 1970-01-01 back to civil (year, month, day). */
int kira_rtc_civil_from_days(int64_t days, int32_t *out_year, uint8_t *out_month, uint8_t *out_day);

/* Exact civil UTC datetime -> 64-bit Unix epoch seconds. */
int kira_rtc_to_epoch(const kira_rtc_datetime_t *dt, int64_t *out_epoch);

/* Exact 64-bit Unix epoch seconds -> civil UTC datetime. */
int kira_rtc_from_epoch(int64_t epoch, kira_rtc_datetime_t *out_dt);

/* Day-of-week for a civil date (returns KIRA_RTC_OK and sets *out_dow). */
int kira_rtc_day_of_week(int32_t year, uint8_t month, uint8_t day, kira_rtc_dow_t *out_dow);

/* Day-of-week directly from 64-bit Unix epoch seconds. */
kira_rtc_dow_t kira_rtc_dow_from_epoch(int64_t epoch);

/* Human-readable English weekday name ("Sunday".."Saturday"), or "Unknown". */
const char *kira_rtc_dow_name(kira_rtc_dow_t dow);

/* Format civil datetime as ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ"). buf_len >= 21. */
int kira_rtc_format_iso8601(const kira_rtc_datetime_t *dt, char *buf, size_t buf_len);

/* Parse strict ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ"). */
int kira_rtc_parse_iso8601(const char *str, kira_rtc_datetime_t *out_dt);

/* =========================================================================
 * 2. Hardware RTC Abstraction & BCD Registers
 * ========================================================================= */

/* Convert packed BCD byte (0x00..0x99) to binary (0..99). Returns -1 on invalid BCD. */
int kira_rtc_bcd_to_bin(uint8_t bcd);

/* Convert binary (0..99) to packed BCD byte. Returns -1 if val > 99. */
int kira_rtc_bin_to_bcd(uint8_t val);

/* Initialize hardware RTC state (starts at 1970-01-01T00:00:00Z, time_valid=false). */
int kira_rtc_hw_init(kira_rtc_hw_t *hw);

/* Set hardware RTC time from Unix epoch seconds (clears oscillator_fault, sets time_valid). */
int kira_rtc_hw_set_time(kira_rtc_hw_t *hw, int64_t epoch_sec);

/* Get hardware RTC time as Unix epoch seconds. */
int kira_rtc_hw_get_time(const kira_rtc_hw_t *hw, int64_t *out_epoch_sec);

/* Read current hardware RTC time as packed BCD registers (valid for years 0..9999). */
int kira_rtc_hw_read_regs(const kira_rtc_hw_t *hw, kira_rtc_hw_regs_t *out_regs);

/* Write packed BCD registers into hardware RTC time. */
int kira_rtc_hw_write_regs(kira_rtc_hw_t *hw, const kira_rtc_hw_regs_t *regs);

/* Advance hardware RTC by elapsed real nanoseconds (applying simulated_drift_ppm). */
int kira_rtc_hw_tick_ns(kira_rtc_hw_t *hw, int64_t elapsed_real_ns);

/* Arm or clear the hardware RTC wake-alarm register. */
int kira_rtc_hw_set_alarm(kira_rtc_hw_t *hw, int64_t alarm_epoch_sec);
int kira_rtc_hw_clear_alarm(kira_rtc_hw_t *hw);

/* Check and optionally acknowledge/clear the latched hardware alarm IRQ. */
bool kira_rtc_hw_check_irq(kira_rtc_hw_t *hw, bool clear_if_pending);

/* =========================================================================
 * 3. Wake-Alarm Queue (add / cancel / next_due / fire)
 * ========================================================================= */

/* Initialize an empty wake-alarm queue. */
int kira_rtc_queue_init(kira_rtc_alarm_queue_t *q);

/* Add a one-shot (interval_sec == 0) or repeating (interval_sec > 0) wake alarm. */
int kira_rtc_alarm_add(kira_rtc_alarm_queue_t *q,
                       int64_t                 due_epoch,
                       int64_t                 interval_sec,
                       uint32_t                flags,
                       const char             *label,
                       kira_rtc_alarm_cb_t     cb,
                       void                   *user_data,
                       uint32_t               *out_id);

/* Cancel an active alarm by ID. Returns KIRA_RTC_ERR_NOT_FOUND if absent. */
int kira_rtc_alarm_cancel(kira_rtc_alarm_queue_t *q, uint32_t alarm_id);

/* Query the earliest due alarm (deterministic tie-break by lowest alarm ID). */
int kira_rtc_alarm_next_due(const kira_rtc_alarm_queue_t *q,
                            int64_t                      *out_due_epoch,
                            uint32_t                     *out_alarm_id);

/*
 * Fire all alarms with due_epoch <= now_epoch in chronological order
 * (tie-broken by alarm ID). One-shot alarms are deactivated; repeating alarms
 * advance strictly past now_epoch.
 */
int kira_rtc_alarm_fire(kira_rtc_alarm_queue_t *q,
                        int64_t                 now_epoch,
                        size_t                 *out_fired_count);

/* Number of currently active alarms in the queue. */
size_t kira_rtc_alarm_count(const kira_rtc_alarm_queue_t *q);

/* Program hardware RTC alarm register to the queue's earliest next_due (or clear if empty). */
int kira_rtc_alarm_sync_hw(const kira_rtc_alarm_queue_t *q, kira_rtc_hw_t *hw);

/* =========================================================================
 * 4. RTC Drift PPM Estimator
 * ========================================================================= */

/* Initialize / reset the RTC drift estimator. */
int kira_rtc_drift_init(kira_rtc_drift_t *est);
int kira_rtc_drift_reset(kira_rtc_drift_t *est);

/*
 * Record a paired (rtc_ns, ref_ns) observation.
 * ref_ns must be strictly increasing compared to the previous sample.
 */
int kira_rtc_drift_add_sample(kira_rtc_drift_t *est, int64_t rtc_ns, int64_t ref_ns);

/*
 * Estimate crystal frequency error in parts per million (ppm) via OLS:
 *   ppm = ((d_rtc - d_ref) / d_ref) * 1e6
 * Positive ppm => RTC runs fast; negative ppm => RTC runs slow.
 */
int kira_rtc_drift_estimate_ppm(const kira_rtc_drift_t *est, double *out_ppm);

/* Compensate a raw RTC delta (ns) using the current drift estimate. */
int kira_rtc_drift_correct_ns(const kira_rtc_drift_t *est,
                              int64_t                 raw_rtc_delta_ns,
                              int64_t                *out_corrected_ns);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_RTC_H */
