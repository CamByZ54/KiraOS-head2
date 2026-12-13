#ifndef KIRA_LOCALE_H
#define KIRA_LOCALE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_LOCALE_VERSION       "1.2.0"

/* Valid UTC offset bounds in minutes: -12:00 (-720) to +14:00 (+840). */
#define KIRA_TZ_OFFSET_MIN        (-720)
#define KIRA_TZ_OFFSET_MAX        (840)

/* --------------------------------------------------------------------------
 * Locales, Clock, Units & Byte Standards
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_LOCALE_EN_US = 0,
    KIRA_LOCALE_HI_IN = 1,
    KIRA_LOCALE_COUNT = 2
} kira_locale_id_t;

typedef enum {
    KIRA_CLOCK_12H = 0,
    KIRA_CLOCK_24H = 1
} kira_clock_fmt_t;

typedef enum {
    KIRA_UNIT_METRIC   = 0,
    KIRA_UNIT_IMPERIAL = 1
} kira_unit_sys_t;

typedef enum {
    KIRA_BYTES_IEC = 0, /* 1024-based: B, KiB, MiB, GiB, TiB, PiB */
    KIRA_BYTES_SI  = 1  /* 1000-based: B, KB, MB, GB, TB, PB */
} kira_byte_std_t;

typedef struct {
    kira_locale_id_t id;
    const char      *posix_code;    /* e.g. "en_US", "hi_IN" */
    const char      *bcp47_tag;     /* e.g. "en-US", "hi-IN" */
    const char      *english_name;  /* e.g. "English (United States)" */
    const char      *native_name;   /* UTF-8 native name */
    const char      *currency_sym;  /* UTF-8 currency symbol ("$", "₹") */
    char             decimal_sep;
    char             thousands_sep;
    kira_clock_fmt_t default_clock;
    kira_unit_sys_t  default_units;
    const char      *default_tz;    /* e.g. "UTC", "IST" */
    bool             is_rtl;
} kira_locale_info_t;

/* --------------------------------------------------------------------------
 * UI String Catalog Keys
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_STR_OS_NAME = 0,
    KIRA_STR_WELCOME,
    KIRA_STR_SETTINGS,
    KIRA_STR_FILES,
    KIRA_STR_TERMINAL,
    KIRA_STR_APP_STORE,
    KIRA_STR_MEDIA_PLAYER,
    KIRA_STR_AI_ASSISTANT,
    KIRA_STR_SEARCH,
    KIRA_STR_NOTIFICATIONS,
    KIRA_STR_LOCK_SCREEN,
    KIRA_STR_POWER_OFF,
    KIRA_STR_RESTART,
    KIRA_STR_SLEEP,
    KIRA_STR_SIGN_OUT,
    KIRA_STR_OK,
    KIRA_STR_CANCEL,
    KIRA_STR_APPLY,
    KIRA_STR_SAVE,
    KIRA_STR_DELETE,
    KIRA_STR_CLOSE,
    KIRA_STR_BACK,
    KIRA_STR_NEXT,
    KIRA_STR_RETRY,
    KIRA_STR_YES,
    KIRA_STR_NO,
    KIRA_STR_BATTERY,
    KIRA_STR_CHARGING,
    KIRA_STR_WIFI,
    KIRA_STR_BLUETOOTH,
    KIRA_STR_VOLUME,
    KIRA_STR_BRIGHTNESS,
    KIRA_STR_CONNECTED,
    KIRA_STR_DISCONNECTED,
    KIRA_STR_LOADING,
    KIRA_STR_NO_RESULTS,
    KIRA_STR_UPDATE_AVAILABLE,
    KIRA_STR_UP_TO_DATE,
    KIRA_STR_LANGUAGE,
    KIRA_STR_TIMEZONE,
    KIRA_STR_DATE_TIME,
    KIRA_STR_UNITS,
    KIRA_STR_AM,
    KIRA_STR_PM,
    KIRA_STR_TODAY,
    KIRA_STR_YESTERDAY,
    KIRA_STR_TOMORROW,
    KIRA_STR_COUNT
} kira_str_id_t;

/* --------------------------------------------------------------------------
 * Timezone & Civil Datetime Types
 * -------------------------------------------------------------------------- */

typedef struct {
    const char *abbr;       /* e.g. "IST", "UTC", "PST" */
    const char *iana_name;  /* e.g. "Asia/Kolkata", "Etc/UTC" */
    const char *label;      /* Human-readable display name */
    int16_t     offset_min; /* Minutes east of UTC (e.g. +330 for IST, -480 for PST) */
} kira_tz_info_t;

typedef struct {
    int32_t year;           /* Full Gregorian year, e.g. 2026 */
    uint8_t month;          /* 1..12 */
    uint8_t day;            /* 1..31 */
    uint8_t hour;           /* 0..23 */
    uint8_t minute;         /* 0..59 */
    uint8_t second;         /* 0..59 */
    uint8_t weekday;        /* 0=Sunday .. 6=Saturday */
    int16_t tz_offset_min;  /* Applied UTC offset in minutes */
} kira_datetime_t;

typedef struct {
    kira_locale_id_t locale;
    kira_clock_fmt_t clock_fmt;
    kira_unit_sys_t  unit_sys;
    kira_byte_std_t  byte_std;
    int16_t          tz_offset_min;
    char             tz_abbr[16];
} kira_locale_ctx_t;

/* --------------------------------------------------------------------------
 * Context Lifecycle & Configuration
 * -------------------------------------------------------------------------- */

/* Initialize context with the given locale and its default clock/units/tz. */
bool kira_locale_init(kira_locale_ctx_t *ctx, kira_locale_id_t locale);

/* Parse a locale code ("en_US", "en-US", "en", "hi_IN", "hi-IN", "hi"). */
bool kira_locale_parse(const char *code, kira_locale_id_t *out_locale);

/* Get static metadata for a locale (returns NULL if invalid). */
const kira_locale_info_t *kira_locale_get_info(kira_locale_id_t locale);

/* Switch active locale while preserving user clock/units/tz overrides. */
bool kira_locale_set_locale(kira_locale_ctx_t *ctx, kira_locale_id_t locale);

/* Reset clock, units, and timezone to the active locale's defaults. */
void kira_locale_apply_defaults(kira_locale_ctx_t *ctx);

void kira_locale_set_clock(kira_locale_ctx_t *ctx, kira_clock_fmt_t fmt);
void kira_locale_set_units(kira_locale_ctx_t *ctx, kira_unit_sys_t units);
void kira_locale_set_byte_std(kira_locale_ctx_t *ctx, kira_byte_std_t std);

/* Set timezone by explicit offset in minutes (and optional abbreviation). */
bool kira_locale_set_tz_offset(kira_locale_ctx_t *ctx, int16_t offset_min,
                               const char *abbr);

/* Set timezone by abbreviation ("IST"), IANA ("Asia/Kolkata"), or offset ("+05:30"). */
bool kira_locale_set_tz_by_name(kira_locale_ctx_t *ctx, const char *name_or_offset);

/* --------------------------------------------------------------------------
 * String Catalog & Calendar Name Lookups (UTF-8)
 * -------------------------------------------------------------------------- */

/* Translate a string ID using the context's active locale (fallback: en_US). */
const char *kira_locale_tr(const kira_locale_ctx_t *ctx, kira_str_id_t id);

/* Translate a string ID for an explicit locale (fallback: en_US). */
const char *kira_locale_tr_for(kira_locale_id_t locale, kira_str_id_t id);

/* Translate by symbolic key name (e.g. "settings", "power_off"); NULL if unknown. */
const char *kira_locale_tr_key(const kira_locale_ctx_t *ctx, const char *key);

/* Return symbolic key name for a string ID, or NULL if out of range. */
const char *kira_locale_str_key(kira_str_id_t id);

/* Weekday name (0=Sunday..6=Saturday) and month name (1=Jan..12=Dec). */
const char *kira_locale_weekday_name(kira_locale_id_t locale, uint8_t weekday,
                                     bool abbreviated);
const char *kira_locale_month_name(kira_locale_id_t locale, uint8_t month,
                                   bool abbreviated);

/* --------------------------------------------------------------------------
 * UTF-8 Validation & Codepoint Utilities
 * -------------------------------------------------------------------------- */

/* Strict RFC 3629 UTF-8 validation over len bytes. */
bool kira_loc_utf8_validate(const char *s, size_t len);

/* Count Unicode scalar values in a NUL-terminated UTF-8 string (0 if invalid). */
size_t kira_loc_utf8_strlen(const char *s);

/* Decode one UTF-8 codepoint; returns bytes consumed (1..4) or 0 on error. */
size_t kira_loc_utf8_decode_next(const char *s, size_t len, uint32_t *out_cp);

/* Encode a Unicode scalar value to UTF-8; returns bytes written (1..4) or 0. */
size_t kira_loc_utf8_encode(uint32_t cp, char out[4]);

/* --------------------------------------------------------------------------
 * Timezone Database & Offset Arithmetic
 * -------------------------------------------------------------------------- */

/* Number of built-in timezone entries. */
size_t kira_tz_count(void);

/* Access built-in timezone entry by index (NULL if out of bounds). */
const kira_tz_info_t *kira_tz_get(size_t index);

/* Lookup built-in timezone by abbreviation or IANA name (case-insensitive). */
const kira_tz_info_t *kira_tz_find(const char *name);

/* Parse offset strings such as "+05:30", "-08:00", "+0000", "UTC+05:30", "Z". */
bool kira_tz_parse_offset(const char *str, int16_t *out_offset_min);

/* Format offset minutes as "+HH:MM" / "-HH:MM" (e.g. "+05:30", "+00:00", "-08:00"). */
int kira_tz_format_offset(int16_t offset_min, char *buf, size_t buf_size);

/* Convert Unix timestamp (seconds since 1970-01-01T00:00:00Z) to civil datetime. */
bool kira_locale_unix_to_datetime(int64_t unix_sec, int16_t tz_offset_min,
                                  kira_datetime_t *out);

/* Convert civil datetime (with its tz_offset_min) back to Unix UTC seconds. */
bool kira_locale_datetime_to_unix(const kira_datetime_t *dt, int64_t *out_unix_sec);

/* Apply the context's active timezone offset to a Unix UTC timestamp. */
bool kira_locale_apply_tz(int64_t unix_sec, const kira_locale_ctx_t *ctx,
                          kira_datetime_t *out);

/* --------------------------------------------------------------------------
 * Clock, Date, Temperature & Byte Formatting
 * -------------------------------------------------------------------------- */

/* Format time in 12h or 24h mode according to ctx; returns chars written or -1. */
int kira_locale_format_time(const kira_locale_ctx_t *ctx,
                            const kira_datetime_t *dt,
                            bool include_seconds,
                            char *buf, size_t buf_size);

/* Format localized date ("Dec 6, 2026" / "6 दिस॰ 2026"); returns chars written or -1. */
int kira_locale_format_date(const kira_locale_ctx_t *ctx,
                            const kira_datetime_t *dt,
                            bool include_weekday,
                            char *buf, size_t buf_size);

/* Format ISO-8601 timestamp ("2026-12-06T19:20:37+05:30"); returns chars written or -1. */
int kira_locale_format_iso8601(const kira_datetime_t *dt,
                               char *buf, size_t buf_size);

/* Temperature unit conversions. */
double kira_temp_c_to_f(double celsius);
double kira_temp_f_to_c(double fahrenheit);

/* Format temperature from Celsius into metric (°C) or imperial (°F). */
int kira_locale_format_temp(const kira_locale_ctx_t *ctx,
                            double celsius,
                            int decimals,
                            char *buf, size_t buf_size);

/* Format byte count using ctx->byte_std (IEC 1024 or SI 1000). */
int kira_locale_format_bytes(const kira_locale_ctx_t *ctx,
                             uint64_t bytes,
                             int decimals,
                             char *buf, size_t buf_size);

/* Format byte count with an explicit byte standard (IEC or SI). */
int kira_locale_format_bytes_std(uint64_t bytes,
                                 kira_byte_std_t std,
                                 int decimals,
                                 char *buf, size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LOCALE_H */
