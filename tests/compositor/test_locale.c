#include "kira_locale.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static double abs_d(double x) {
    return x < 0.0 ? -x : x;
}

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_I64(actual, expected, msg) do { \
    int64_t _a = (actual); \
    int64_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %lld, expected %lld)\n", \
                __FILE__, __LINE__, (msg), (long long)_a, (long long)_e); \
    } \
} while (0)

#define EXPECT_NEAR(actual, expected, tol, msg) do { \
    double _a = (actual); \
    double _e = (expected); \
    if (abs_d(_a - _e) <= (tol)) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, expected %.6f +/- %.6f)\n", \
                __FILE__, __LINE__, (msg), _a, _e, (tol)); \
    } \
} while (0)

#define EXPECT_STR_EQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got \"%s\", expected \"%s\")\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

/* --------------------------------------------------------------------------
 * 1. Locale Parsing, Metadata & Context Lifecycle
 * -------------------------------------------------------------------------- */

static void test_locale_init_and_parse(void) {
    kira_locale_id_t parsed = KIRA_LOCALE_EN_US;

    EXPECT_TRUE(kira_locale_parse("en_US", &parsed) && parsed == KIRA_LOCALE_EN_US,
                "parse en_US");
    EXPECT_TRUE(kira_locale_parse("en-us", &parsed) && parsed == KIRA_LOCALE_EN_US,
                "parse en-us case-insensitive");
    EXPECT_TRUE(kira_locale_parse("EN", &parsed) && parsed == KIRA_LOCALE_EN_US,
                "parse EN shorthand");
    EXPECT_TRUE(kira_locale_parse("hi_IN", &parsed) && parsed == KIRA_LOCALE_HI_IN,
                "parse hi_IN");
    EXPECT_TRUE(kira_locale_parse("HI-in", &parsed) && parsed == KIRA_LOCALE_HI_IN,
                "parse HI-in case-insensitive");
    EXPECT_TRUE(kira_locale_parse("hi", &parsed) && parsed == KIRA_LOCALE_HI_IN,
                "parse hi shorthand");
    EXPECT_TRUE(!kira_locale_parse("fr_FR", &parsed), "reject unsupported fr_FR");
    EXPECT_TRUE(!kira_locale_parse(NULL, &parsed), "reject NULL code");

    kira_locale_ctx_t ctx;
    EXPECT_TRUE(kira_locale_init(&ctx, KIRA_LOCALE_EN_US), "init en_US");
    EXPECT_EQ_INT((int)ctx.clock_fmt, (int)KIRA_CLOCK_12H, "en_US default 12h");
    EXPECT_EQ_INT((int)ctx.unit_sys, (int)KIRA_UNIT_IMPERIAL, "en_US default imperial");
    EXPECT_EQ_INT((int)ctx.tz_offset_min, 0, "en_US default UTC offset 0");
    EXPECT_STR_EQ(ctx.tz_abbr, "UTC", "en_US default tz abbr UTC");

    EXPECT_TRUE(kira_locale_init(&ctx, KIRA_LOCALE_HI_IN), "init hi_IN");
    EXPECT_EQ_INT((int)ctx.clock_fmt, (int)KIRA_CLOCK_12H, "hi_IN default 12h");
    EXPECT_EQ_INT((int)ctx.unit_sys, (int)KIRA_UNIT_METRIC, "hi_IN default metric");
    EXPECT_EQ_INT((int)ctx.tz_offset_min, 330, "hi_IN default IST +330");
    EXPECT_STR_EQ(ctx.tz_abbr, "IST", "hi_IN default tz abbr IST");

    /* Switching locale preserves user overrides until apply_defaults */
    kira_locale_set_clock(&ctx, KIRA_CLOCK_24H);
    EXPECT_TRUE(kira_locale_set_locale(&ctx, KIRA_LOCALE_EN_US), "switch to en_US");
    EXPECT_EQ_INT((int)ctx.clock_fmt, (int)KIRA_CLOCK_24H, "clock override preserved");
    EXPECT_EQ_INT((int)ctx.tz_offset_min, 330, "tz override preserved");

    kira_locale_apply_defaults(&ctx);
    EXPECT_EQ_INT((int)ctx.clock_fmt, (int)KIRA_CLOCK_12H, "defaults restored clock");
    EXPECT_EQ_INT((int)ctx.tz_offset_min, 0, "defaults restored tz");

    const kira_locale_info_t *hi_info = kira_locale_get_info(KIRA_LOCALE_HI_IN);
    EXPECT_TRUE(hi_info != NULL, "hi_IN metadata exists");
    EXPECT_STR_EQ(hi_info->posix_code, "hi_IN", "hi_IN posix code");
    EXPECT_STR_EQ(hi_info->bcp47_tag, "hi-IN", "hi_IN bcp47 tag");
    EXPECT_TRUE(kira_loc_utf8_validate(hi_info->native_name, strlen(hi_info->native_name)),
                "hi_IN native name valid UTF-8");
    EXPECT_TRUE(kira_loc_utf8_validate(hi_info->currency_sym, strlen(hi_info->currency_sym)),
                "hi_IN currency symbol valid UTF-8");
}

/* --------------------------------------------------------------------------
 * 2. Bilingual String Catalog & UTF-8 Integrity
 * -------------------------------------------------------------------------- */

static void test_bilingual_catalog_and_utf8(void) {
    kira_locale_ctx_t en_ctx;
    kira_locale_ctx_t hi_ctx;
    kira_locale_init(&en_ctx, KIRA_LOCALE_EN_US);
    kira_locale_init(&hi_ctx, KIRA_LOCALE_HI_IN);

    EXPECT_STR_EQ(kira_locale_tr(&en_ctx, KIRA_STR_SETTINGS), "Settings",
                  "en_US Settings");
    EXPECT_STR_EQ(kira_locale_tr(&hi_ctx, KIRA_STR_SETTINGS), "सेटिंग्स",
                  "hi_IN Settings");
    EXPECT_STR_EQ(kira_locale_tr(&en_ctx, KIRA_STR_WELCOME), "Welcome to KiraOS",
                  "en_US Welcome");
    EXPECT_STR_EQ(kira_locale_tr(&hi_ctx, KIRA_STR_WELCOME),
                  "किराओएस में आपका स्वागत है", "hi_IN Welcome");

    /* Key-based lookup */
    EXPECT_STR_EQ(kira_locale_tr_key(&en_ctx, "power_off"), "Power Off",
                  "tr_key power_off en_US");
    EXPECT_STR_EQ(kira_locale_tr_key(&hi_ctx, "POWER_OFF"), "बंद करें",
                  "tr_key POWER_OFF hi_IN case-insensitive");
    EXPECT_TRUE(kira_locale_tr_key(&hi_ctx, "nonexistent_key") == NULL,
                "unknown key returns NULL");

    /* Verify every catalog entry across both locales is non-empty and valid UTF-8 */
    for (int loc = 0; loc < KIRA_LOCALE_COUNT; loc++) {
        for (int id = 0; id < KIRA_STR_COUNT; id++) {
            const char *s = kira_locale_tr_for((kira_locale_id_t)loc,
                                               (kira_str_id_t)id);
            EXPECT_TRUE(s != NULL && s[0] != '\0', "catalog entry non-empty");
            EXPECT_TRUE(kira_loc_utf8_validate(s, strlen(s)),
                        "catalog entry valid UTF-8");
            EXPECT_TRUE(kira_loc_utf8_strlen(s) > 0, "catalog entry has codepoints");
        }
        for (uint8_t wd = 0; wd < 7; wd++) {
            const char *f = kira_locale_weekday_name((kira_locale_id_t)loc, wd, false);
            const char *a = kira_locale_weekday_name((kira_locale_id_t)loc, wd, true);
            EXPECT_TRUE(f[0] != '\0' && kira_loc_utf8_validate(f, strlen(f)),
                        "weekday full valid UTF-8");
            EXPECT_TRUE(a[0] != '\0' && kira_loc_utf8_validate(a, strlen(a)),
                        "weekday short valid UTF-8");
        }
        for (uint8_t m = 1; m <= 12; m++) {
            const char *f = kira_locale_month_name((kira_locale_id_t)loc, m, false);
            const char *a = kira_locale_month_name((kira_locale_id_t)loc, m, true);
            EXPECT_TRUE(f[0] != '\0' && kira_loc_utf8_validate(f, strlen(f)),
                        "month full valid UTF-8");
            EXPECT_TRUE(a[0] != '\0' && kira_loc_utf8_validate(a, strlen(a)),
                        "month short valid UTF-8");
        }
    }

    /* Out-of-range fallback */
    EXPECT_STR_EQ(kira_locale_tr_for(KIRA_LOCALE_COUNT, KIRA_STR_OK), "OK",
                  "invalid locale falls back to en_US");
    EXPECT_STR_EQ(kira_locale_tr_for(KIRA_LOCALE_EN_US, KIRA_STR_COUNT), "",
                  "out-of-range string id returns empty");

    /* UTF-8 codec & strict RFC 3629 rejection tests */
    char enc[4];
    uint32_t cp = 0;
    EXPECT_EQ_INT((int)kira_loc_utf8_encode(0x0915U, enc), 3, "encode Devanagari KA");
    EXPECT_EQ_INT((int)kira_loc_utf8_decode_next(enc, 3, &cp), 3, "decode Devanagari KA");
    EXPECT_EQ_INT((int)cp, 0x0915, "roundtrip U+0915");

    EXPECT_EQ_INT((int)kira_loc_utf8_encode(0x1F680U, enc), 4, "encode 4-byte U+1F680");
    EXPECT_EQ_INT((int)kira_loc_utf8_decode_next(enc, 4, &cp), 4, "decode 4-byte U+1F680");
    EXPECT_EQ_INT((int)cp, 0x1F680, "roundtrip U+1F680");

    EXPECT_EQ_INT((int)kira_loc_utf8_encode(0xD800U, enc), 0, "reject encoding surrogate");
    EXPECT_EQ_INT((int)kira_loc_utf8_encode(0x110000U, enc), 0, "reject > U+10FFFF");

    const char overlong_2[]  = { (char)0xC0, (char)0xAF };
    const char surrogate_3[] = { (char)0xED, (char)0xA0, (char)0x80 };
    const char over_max_4[]  = { (char)0xF4, (char)0x90, (char)0x80, (char)0x80 };
    const char truncated_3[] = { (char)0xE0, (char)0xA4 };
    const char stray_cont[]  = { (char)0x80 };

    EXPECT_TRUE(!kira_loc_utf8_validate(overlong_2, sizeof(overlong_2)), "reject overlong");
    EXPECT_TRUE(!kira_loc_utf8_validate(surrogate_3, sizeof(surrogate_3)), "reject surrogate");
    EXPECT_TRUE(!kira_loc_utf8_validate(over_max_4, sizeof(over_max_4)), "reject > U+10FFFF");
    EXPECT_TRUE(!kira_loc_utf8_validate(truncated_3, sizeof(truncated_3)), "reject truncated");
    EXPECT_TRUE(!kira_loc_utf8_validate(stray_cont, sizeof(stray_cont)), "reject stray cont");
}

/* --------------------------------------------------------------------------
 * 3. Timezone Database, Offset Parsing & Civil Calendar Arithmetic
 * -------------------------------------------------------------------------- */

static void test_timezones_and_calendar(void) {
    EXPECT_TRUE(kira_tz_count() >= 10, "built-in tz db populated");

    const kira_tz_info_t *ist = kira_tz_find("IST");
    const kira_tz_info_t *utc = kira_tz_find("UTC");
    const kira_tz_info_t *pst = kira_tz_find("PST");
    const kira_tz_info_t *kol = kira_tz_find("Asia/Kolkata");
    const kira_tz_info_t *npt = kira_tz_find("NPT");

    EXPECT_TRUE(ist != NULL && ist->offset_min == 330, "IST == +330 min");
    EXPECT_TRUE(utc != NULL && utc->offset_min == 0,   "UTC == 0 min");
    EXPECT_TRUE(pst != NULL && pst->offset_min == -480, "PST == -480 min");
    EXPECT_TRUE(kol != NULL && kol->offset_min == 330, "Asia/Kolkata == +330 min");
    EXPECT_TRUE(npt != NULL && npt->offset_min == 345, "NPT == +345 min (+05:45)");

    /* Offset parsing & formatting */
    int16_t off = 0;
    char buf[32];
    EXPECT_TRUE(kira_tz_parse_offset("+05:30", &off) && off == 330, "parse +05:30");
    EXPECT_TRUE(kira_tz_parse_offset("+00:00", &off) && off == 0, "parse +00:00");
    EXPECT_TRUE(kira_tz_parse_offset("-08:00", &off) && off == -480, "parse -08:00");
    EXPECT_TRUE(kira_tz_parse_offset("UTC+05:30", &off) && off == 330, "parse UTC+05:30");
    EXPECT_TRUE(kira_tz_parse_offset("Z", &off) && off == 0, "parse Z");
    EXPECT_TRUE(kira_tz_parse_offset("-0800", &off) && off == -480, "parse -0800");
    EXPECT_TRUE(!kira_tz_parse_offset("+15:00", &off), "reject +15:00");
    EXPECT_TRUE(!kira_tz_parse_offset("+05:60", &off), "reject +05:60");
    EXPECT_TRUE(!kira_tz_parse_offset("INVALID", &off), "reject INVALID");

    EXPECT_TRUE(kira_tz_format_offset(330, buf, sizeof(buf)) == 6, "format +05:30 len");
    EXPECT_STR_EQ(buf, "+05:30", "format IST offset");
    EXPECT_TRUE(kira_tz_format_offset(0, buf, sizeof(buf)) == 6, "format +00:00 len");
    EXPECT_STR_EQ(buf, "+00:00", "format UTC offset");
    EXPECT_TRUE(kira_tz_format_offset(-480, buf, sizeof(buf)) == 6, "format -08:00 len");
    EXPECT_STR_EQ(buf, "-08:00", "format PST offset");

    /* Anchor test: 2026-12-06T19:20:37+05:30 (Sunday) */
    kira_datetime_t dt_ist = {
        .year = 2026, .month = 12, .day = 6,
        .hour = 19, .minute = 20, .second = 37,
        .weekday = 0, .tz_offset_min = 330
    };
    int64_t unix_sec = 0;
    EXPECT_TRUE(kira_locale_datetime_to_unix(&dt_ist, &unix_sec),
                "2026-12-06 IST to unix");

    kira_datetime_t dt_utc, dt_pst, dt_ist_rt;
    EXPECT_TRUE(kira_locale_unix_to_datetime(unix_sec, 0, &dt_utc), "unix to UTC");
    EXPECT_EQ_INT(dt_utc.year, 2026, "UTC year 2026");
    EXPECT_EQ_INT(dt_utc.month, 12, "UTC month 12");
    EXPECT_EQ_INT(dt_utc.day, 6, "UTC day 6");
    EXPECT_EQ_INT(dt_utc.hour, 13, "UTC hour 13");
    EXPECT_EQ_INT(dt_utc.minute, 50, "UTC minute 50");
    EXPECT_EQ_INT(dt_utc.second, 37, "UTC second 37");
    EXPECT_EQ_INT(dt_utc.weekday, 0, "2026-12-06 is Sunday (0)");

    EXPECT_TRUE(kira_locale_unix_to_datetime(unix_sec, -480, &dt_pst), "unix to PST");
    EXPECT_EQ_INT(dt_pst.year, 2026, "PST year 2026");
    EXPECT_EQ_INT(dt_pst.month, 12, "PST month 12");
    EXPECT_EQ_INT(dt_pst.day, 6, "PST day 6");
    EXPECT_EQ_INT(dt_pst.hour, 5, "PST hour 05");
    EXPECT_EQ_INT(dt_pst.minute, 50, "PST minute 50");

    EXPECT_TRUE(kira_locale_unix_to_datetime(unix_sec, 330, &dt_ist_rt), "unix to IST");
    EXPECT_EQ_INT(dt_ist_rt.hour, 19, "IST roundtrip hour 19");
    EXPECT_EQ_INT(dt_ist_rt.minute, 20, "IST roundtrip minute 20");
    EXPECT_EQ_INT(dt_ist_rt.weekday, 0, "IST roundtrip Sunday");

    char iso[40];
    EXPECT_TRUE(kira_locale_format_iso8601(&dt_ist_rt, iso, sizeof(iso)) > 0,
                "format ISO-8601 IST");
    EXPECT_STR_EQ(iso, "2026-12-06T19:20:37+05:30", "ISO-8601 IST exact");

    /* Day rollover across midnight: 2026-12-06T22:15:00Z -> 2026-12-07T03:45:00+05:30 */
    kira_datetime_t late_utc = {
        .year = 2026, .month = 12, .day = 6,
        .hour = 22, .minute = 15, .second = 0,
        .weekday = 0, .tz_offset_min = 0
    };
    int64_t late_unix = 0;
    EXPECT_TRUE(kira_locale_datetime_to_unix(&late_utc, &late_unix), "late UTC to unix");

    kira_locale_ctx_t ctx;
    kira_locale_init(&ctx, KIRA_LOCALE_HI_IN); /* IST +05:30 */
    kira_datetime_t next_day_ist;
    EXPECT_TRUE(kira_locale_apply_tz(late_unix, &ctx, &next_day_ist), "apply IST rollover");
    EXPECT_EQ_INT(next_day_ist.day, 7, "rollover to Dec 7");
    EXPECT_EQ_INT(next_day_ist.hour, 3, "rollover hour 03");
    EXPECT_EQ_INT(next_day_ist.minute, 45, "rollover minute 45");
    EXPECT_EQ_INT(next_day_ist.weekday, 1, "Dec 7 2026 is Monday (1)");

    /* Epoch & pre-epoch negative timestamp */
    kira_datetime_t epoch_dt, pre_epoch_dt;
    EXPECT_TRUE(kira_locale_unix_to_datetime(0, 0, &epoch_dt), "epoch 0");
    EXPECT_EQ_INT(epoch_dt.year, 1970, "epoch year 1970");
    EXPECT_EQ_INT(epoch_dt.month, 1, "epoch month 1");
    EXPECT_EQ_INT(epoch_dt.day, 1, "epoch day 1");
    EXPECT_EQ_INT(epoch_dt.weekday, 4, "1970-01-01 is Thursday (4)");

    EXPECT_TRUE(kira_locale_unix_to_datetime(-1, 0, &pre_epoch_dt), "pre-epoch -1");
    EXPECT_EQ_INT(pre_epoch_dt.year, 1969, "pre-epoch year 1969");
    EXPECT_EQ_INT(pre_epoch_dt.month, 12, "pre-epoch month 12");
    EXPECT_EQ_INT(pre_epoch_dt.day, 31, "pre-epoch day 31");
    EXPECT_EQ_INT(pre_epoch_dt.hour, 23, "pre-epoch hour 23");
    EXPECT_EQ_INT(pre_epoch_dt.minute, 59, "pre-epoch minute 59");
    EXPECT_EQ_INT(pre_epoch_dt.second, 59, "pre-epoch second 59");
    EXPECT_EQ_INT(pre_epoch_dt.weekday, 3, "1969-12-31 is Wednesday (3)");

    int64_t pre_rt = 0;
    EXPECT_TRUE(kira_locale_datetime_to_unix(&pre_epoch_dt, &pre_rt), "pre-epoch roundtrip");
    EXPECT_EQ_I64(pre_rt, -1, "pre-epoch == -1");

    /* Leap day validation */
    kira_datetime_t leap_ok = { 2024, 2, 29, 12, 0, 0, 4, 0 };
    kira_datetime_t leap_bad = { 2026, 2, 29, 12, 0, 0, 0, 0 };
    int64_t tmp_u = 0;
    EXPECT_TRUE(kira_locale_datetime_to_unix(&leap_ok, &tmp_u), "2024-02-29 valid");
    EXPECT_TRUE(!kira_locale_datetime_to_unix(&leap_bad, &tmp_u), "2026-02-29 invalid");
}

/* --------------------------------------------------------------------------
 * 4. 12h / 24h Clock & Localized Date Formatting
 * -------------------------------------------------------------------------- */

static void test_clock_and_date_formatting(void) {
    kira_locale_ctx_t ctx;
    char buf[96];

    kira_datetime_t evening  = { 2026, 12, 6, 19, 20, 37, 0, 330 };
    kira_datetime_t midnight = { 2026, 12, 6,  0,  5,  9, 0, 0 };
    kira_datetime_t noon     = { 2026, 12, 6, 12,  0,  0, 0, 0 };

    /* en_US 12h & 24h */
    kira_locale_init(&ctx, KIRA_LOCALE_EN_US);
    kira_locale_set_clock(&ctx, KIRA_CLOCK_12H);
    EXPECT_TRUE(kira_locale_format_time(&ctx, &evening, false, buf, sizeof(buf)) > 0, "en 12h evening");
    EXPECT_STR_EQ(buf, "7:20 PM", "en 12h evening text");
    EXPECT_TRUE(kira_locale_format_time(&ctx, &evening, true, buf, sizeof(buf)) > 0, "en 12h evening sec");
    EXPECT_STR_EQ(buf, "7:20:37 PM", "en 12h evening sec text");
    EXPECT_TRUE(kira_locale_format_time(&ctx, &midnight, false, buf, sizeof(buf)) > 0, "en 12h midnight");
    EXPECT_STR_EQ(buf, "12:05 AM", "en 12h midnight text");
    EXPECT_TRUE(kira_locale_format_time(&ctx, &noon, false, buf, sizeof(buf)) > 0, "en 12h noon");
    EXPECT_STR_EQ(buf, "12:00 PM", "en 12h noon text");

    kira_locale_set_clock(&ctx, KIRA_CLOCK_24H);
    EXPECT_TRUE(kira_locale_format_time(&ctx, &evening, false, buf, sizeof(buf)) > 0, "en 24h evening");
    EXPECT_STR_EQ(buf, "19:20", "en 24h evening text");
    EXPECT_TRUE(kira_locale_format_time(&ctx, &midnight, true, buf, sizeof(buf)) > 0, "en 24h midnight sec");
    EXPECT_STR_EQ(buf, "00:05:09", "en 24h midnight sec text");

    EXPECT_TRUE(kira_locale_format_date(&ctx, &evening, false, buf, sizeof(buf)) > 0, "en date");
    EXPECT_STR_EQ(buf, "Dec 6, 2026", "en date text");
    EXPECT_TRUE(kira_locale_format_date(&ctx, &evening, true, buf, sizeof(buf)) > 0, "en date wd");
    EXPECT_STR_EQ(buf, "Sun, Dec 6, 2026", "en date weekday text");

    /* hi_IN 12h & date */
    kira_locale_init(&ctx, KIRA_LOCALE_HI_IN);
    kira_locale_set_clock(&ctx, KIRA_CLOCK_12H);
    EXPECT_TRUE(kira_locale_format_time(&ctx, &evening, false, buf, sizeof(buf)) > 0, "hi 12h evening");
    EXPECT_STR_EQ(buf, "7:20 अपराह्न", "hi 12h evening UTF-8");
    EXPECT_TRUE(kira_loc_utf8_validate(buf, strlen(buf)), "hi 12h evening valid UTF-8");

    EXPECT_TRUE(kira_locale_format_time(&ctx, &midnight, false, buf, sizeof(buf)) > 0, "hi 12h midnight");
    EXPECT_STR_EQ(buf, "12:05 पूर्वाह्न", "hi 12h midnight UTF-8");

    EXPECT_TRUE(kira_locale_format_date(&ctx, &evening, false, buf, sizeof(buf)) > 0, "hi date");
    EXPECT_STR_EQ(buf, "6 दिस॰ 2026", "hi date UTF-8");
    EXPECT_TRUE(kira_locale_format_date(&ctx, &evening, true, buf, sizeof(buf)) > 0, "hi date wd");
    EXPECT_STR_EQ(buf, "रवि, 6 दिस॰ 2026", "hi date weekday UTF-8");
    EXPECT_TRUE(kira_loc_utf8_validate(buf, strlen(buf)), "hi date weekday valid UTF-8");
}

/* --------------------------------------------------------------------------
 * 5. Metric / Imperial Temperature & Byte Formatting
 * -------------------------------------------------------------------------- */

static void test_temperature_and_bytes(void) {
    EXPECT_NEAR(kira_temp_c_to_f(0.0), 32.0, 1e-9, "0 C == 32 F");
    EXPECT_NEAR(kira_temp_c_to_f(100.0), 212.0, 1e-9, "100 C == 212 F");
    EXPECT_NEAR(kira_temp_c_to_f(-40.0), -40.0, 1e-9, "-40 C == -40 F");
    EXPECT_NEAR(kira_temp_f_to_c(77.0), 25.0, 1e-9, "77 F == 25 C");

    kira_locale_ctx_t ctx;
    char buf[64];

    kira_locale_init(&ctx, KIRA_LOCALE_HI_IN); /* Metric default */
    EXPECT_TRUE(kira_locale_format_temp(&ctx, 25.0, 1, buf, sizeof(buf)) > 0, "metric 25.0 C");
    EXPECT_STR_EQ(buf, "25.0 \xC2\xB0" "C", "metric 25.0 °C");
    EXPECT_TRUE(kira_loc_utf8_validate(buf, strlen(buf)), "metric temp valid UTF-8");

    EXPECT_TRUE(kira_locale_format_temp(&ctx, -0.0, 1, buf, sizeof(buf)) > 0, "metric -0.0 C");
    EXPECT_STR_EQ(buf, "0.0 \xC2\xB0" "C", "negative zero normalized");

    kira_locale_set_units(&ctx, KIRA_UNIT_IMPERIAL);
    EXPECT_TRUE(kira_locale_format_temp(&ctx, 25.0, 1, buf, sizeof(buf)) > 0, "imperial 77.0 F");
    EXPECT_STR_EQ(buf, "77.0 \xC2\xB0" "F", "imperial 77.0 °F");

    EXPECT_TRUE(kira_locale_format_temp(&ctx, 0.0, 0, buf, sizeof(buf)) > 0, "imperial 32 F");
    EXPECT_STR_EQ(buf, "32 \xC2\xB0" "F", "imperial 32 °F zero decimals");

    /* IEC (1024-based) byte formatting */
    kira_locale_set_byte_std(&ctx, KIRA_BYTES_IEC);
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 0ULL, 2, buf, sizeof(buf)) > 0, "0 B");
    EXPECT_STR_EQ(buf, "0 B", "0 B exact");
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 512ULL, 2, buf, sizeof(buf)) > 0, "512 B");
    EXPECT_STR_EQ(buf, "512 B", "512 B exact");
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 1536ULL, 2, buf, sizeof(buf)) > 0, "1.50 KiB");
    EXPECT_STR_EQ(buf, "1.50 KiB", "1.50 KiB exact");
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 1024ULL * 1024ULL * 5ULL / 2ULL, 2,
                                         buf, sizeof(buf)) > 0, "2.50 MiB");
    EXPECT_STR_EQ(buf, "2.50 MiB", "2.50 MiB exact");
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 4ULL * 1024ULL * 1024ULL * 1024ULL, 1,
                                         buf, sizeof(buf)) > 0, "4.0 GiB");
    EXPECT_STR_EQ(buf, "4.0 GiB", "4.0 GiB exact");

    /* SI (1000-based) byte formatting */
    kira_locale_set_byte_std(&ctx, KIRA_BYTES_SI);
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 999ULL, 2, buf, sizeof(buf)) > 0, "999 B SI");
    EXPECT_STR_EQ(buf, "999 B", "999 B SI exact");
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 1000ULL, 2, buf, sizeof(buf)) > 0, "1.00 KB");
    EXPECT_STR_EQ(buf, "1.00 KB", "1.00 KB SI exact");
    EXPECT_TRUE(kira_locale_format_bytes(&ctx, 2500000000ULL, 2, buf, sizeof(buf)) > 0, "2.50 GB");
    EXPECT_STR_EQ(buf, "2.50 GB", "2.50 GB SI exact");

    /* Buffer truncation safety */
    char tiny[4];
    EXPECT_EQ_INT(kira_locale_format_bytes(&ctx, 2500000000ULL, 2, tiny, sizeof(tiny)), -1,
                  "reject truncated byte buffer");
    EXPECT_EQ_INT(kira_locale_format_temp(&ctx, 25.0, 1, tiny, sizeof(tiny)), -1,
                  "reject truncated temp buffer");
}

int main(void) {
    test_locale_init_and_parse();
    test_bilingual_catalog_and_utf8();
    test_timezones_and_calendar();
    test_clock_and_date_formatting();
    test_temperature_and_bytes();

    printf("test_locale: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
