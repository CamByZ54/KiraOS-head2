#include "kira_smart.h"

#include <stdio.h>
#include <stdlib.h>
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

#define EXPECT_EQ_U64(actual, expected, msg) do { \
    uint64_t _a = (actual); \
    uint64_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %llu, expected %llu)\n", \
                __FILE__, __LINE__, (msg), \
                (unsigned long long)_a, (unsigned long long)_e); \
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

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
    }
}

static void put_le128(uint8_t *p, uint64_t lo, uint64_t hi) {
    put_le64(p, lo);
    put_le64(p + 8, hi);
}

static void make_healthy_log(uint8_t raw[KIRA_SMART_LOG_SIZE]) {
    memset(raw, 0, KIRA_SMART_LOG_SIZE);
    raw[0] = 0x00U;                       /* critical_warning: none */
    put_le16(raw + 1, 313U);              /* composite_temp: 313 K = 40 C */
    raw[3] = 100U;                        /* available_spare: 100% */
    raw[4] = 10U;                         /* available_spare_threshold: 10% */
    raw[5] = 4U;                          /* percentage_used: 4% */
    raw[6] = 0x00U;                       /* endurance_group_cw_summary */

    put_le128(raw + 32, 2000000ULL, 0ULL);   /* data_units_read: 1024.0 GB */
    put_le128(raw + 48, 1953125ULL, 0ULL);   /* data_units_written: 1000.0 GB = 1.0 TBW */
    put_le128(raw + 64, 50000000ULL, 0ULL);  /* host_read_commands */
    put_le128(raw + 80, 42000000ULL, 0ULL);  /* host_write_commands */
    put_le128(raw + 96, 1234ULL, 0ULL);      /* controller_busy_time (min) */
    put_le128(raw + 112, 85ULL, 0ULL);       /* power_cycles */
    put_le128(raw + 128, 1520ULL, 0ULL);     /* power_on_hours */
    put_le128(raw + 144, 3ULL, 0ULL);        /* unsafe_shutdowns */
    put_le128(raw + 160, 0ULL, 0ULL);        /* media_errors */
    put_le128(raw + 176, 0ULL, 0ULL);        /* num_err_log_entries */

    put_le32(raw + 192, 0U);                 /* warning_temp_time */
    put_le32(raw + 196, 0U);                 /* critical_temp_time */
    put_le16(raw + 200, 311U);               /* sensor 1: 38 C */
    put_le16(raw + 202, 318U);               /* sensor 2: 45 C */
    put_le32(raw + 216, 2U);                 /* thm_temp1_trans_count */
    put_le32(raw + 220, 0U);                 /* thm_temp2_trans_count */
    put_le32(raw + 224, 15U);                /* thm_temp1_total_time */
    put_le32(raw + 228, 0U);                 /* thm_temp2_total_time */
}

static void test_healthy_decode(void) {
    uint8_t raw[KIRA_SMART_LOG_SIZE];
    make_healthy_log(raw);

    kira_smart_log_t log;
    int rc = kira_smart_decode(raw, sizeof(raw), &log);
    EXPECT_EQ_INT(rc, KIRA_SMART_OK, "decode healthy 512-byte SMART log");

    EXPECT_EQ_INT(log.critical_warning, 0, "critical_warning == 0");
    EXPECT_TRUE(log.has_composite_temp, "has_composite_temp is true");
    EXPECT_EQ_INT(log.composite_temp_kelvin, 313, "composite_temp_kelvin == 313");
    EXPECT_EQ_INT(log.composite_temp_c, 40, "composite_temp_c == 40 C");
    EXPECT_NEAR(log.composite_temp_c_exact, 39.85, 0.001, "composite_temp_c_exact == 39.85 C");
    EXPECT_EQ_INT(log.available_spare, 100, "available_spare == 100%");
    EXPECT_EQ_INT(log.available_spare_threshold, 10, "available_spare_threshold == 10%");
    EXPECT_EQ_INT(log.percentage_used, 4, "percentage_used == 4%");

    EXPECT_EQ_U64(log.data_units_read.lo, 2000000ULL, "data_units_read.lo");
    EXPECT_EQ_U64(log.data_units_written.lo, 1953125ULL, "data_units_written.lo");
    EXPECT_NEAR(log.data_read_gb, 1024.0, 1e-6, "data_read_gb == 1024.0 GB");
    EXPECT_NEAR(log.data_written_gb, 1000.0, 1e-6, "data_written_gb == 1000.0 GB");
    EXPECT_NEAR(log.data_written_tbw, 1.0, 1e-9, "data_written_tbw == 1.0 TBW");
    EXPECT_NEAR(log.data_written_gib, 1000000000000.0 / 1073741824.0, 1e-4, "data_written_gib");

    EXPECT_EQ_U64(log.host_read_commands.lo, 50000000ULL, "host_read_commands");
    EXPECT_EQ_U64(log.host_write_commands.lo, 42000000ULL, "host_write_commands");
    EXPECT_EQ_U64(log.controller_busy_time.lo, 1234ULL, "controller_busy_time");
    EXPECT_EQ_U64(log.power_cycles.lo, 85ULL, "power_cycles");
    EXPECT_EQ_U64(log.power_on_hours.lo, 1520ULL, "power_on_hours");
    EXPECT_EQ_U64(log.unsafe_shutdowns.lo, 3ULL, "unsafe_shutdowns");
    EXPECT_TRUE(kira_smart_u128_is_zero(log.media_errors), "media_errors == 0");

    EXPECT_TRUE(log.temp_sensor_present[0], "sensor 1 present");
    EXPECT_EQ_INT(log.temp_sensors_c[0], 38, "sensor 1 == 38 C");
    EXPECT_TRUE(log.temp_sensor_present[1], "sensor 2 present");
    EXPECT_EQ_INT(log.temp_sensors_c[1], 45, "sensor 2 == 45 C");
    EXPECT_TRUE(!log.temp_sensor_present[2], "sensor 3 not present");
    EXPECT_EQ_INT((int)log.thm_temp1_trans_count, 2, "thm_temp1_trans_count == 2");
    EXPECT_EQ_INT((int)log.thm_temp1_total_time, 15, "thm_temp1_total_time == 15");

    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_HEALTHY, "verdict == HEALTHY");
    EXPECT_EQ_INT((int)log.verdict_reasons, (int)KIRA_SMART_REASON_NONE, "verdict_reasons == NONE");
    EXPECT_TRUE(strcmp(kira_smart_verdict_str(log.verdict), "HEALTHY") == 0, "verdict string HEALTHY");
}

static void test_warning_conditions(void) {
    uint8_t raw[KIRA_SMART_LOG_SIZE];
    kira_smart_log_t log;

    /* High wear (85%) -> WARNING */
    make_healthy_log(raw);
    raw[5] = 85U;
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode high wear");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_WARNING, "wear 85% -> WARNING");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_WEAR_HIGH) != 0U, "WEAR_HIGH reason set");

    /* Elevated temperature (70 C = 343 K) -> WARNING */
    make_healthy_log(raw);
    put_le16(raw + 1, 343U);
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode warm temp");
    EXPECT_EQ_INT(log.composite_temp_c, 70, "343 K == 70 C");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_WARNING, "70 C -> WARNING");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_TEMP_HIGH) != 0U, "TEMP_HIGH reason set");

    /* Spare close to threshold (15% with 10% threshold) -> WARNING */
    make_healthy_log(raw);
    raw[3] = 15U;
    raw[4] = 10U;
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode low spare");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_WARNING, "spare 15% vs 10% -> WARNING");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_SPARE_LOW) != 0U, "SPARE_LOW reason set");

    /* Historical warning temp time -> WARNING */
    make_healthy_log(raw);
    put_le32(raw + 192, 5U);
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode temp history");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_WARNING, "warning_temp_time > 0 -> WARNING");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_TEMP_HISTORY) != 0U, "TEMP_HISTORY reason set");

    /* Frequent unsafe shutdowns -> WARNING */
    make_healthy_log(raw);
    put_le128(raw + 144, 60ULL, 0ULL);
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode unsafe shutdowns");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_WARNING, "unsafe_shutdowns 60 -> WARNING");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_UNSAFE_SHUTDOWN) != 0U, "UNSAFE_SHUTDOWN reason set");
}

static void test_critical_conditions(void) {
    uint8_t raw[KIRA_SMART_LOG_SIZE];
    kira_smart_log_t log;

    /* Critical warning bitmask (read-only + reliability degraded) -> CRITICAL */
    make_healthy_log(raw);
    raw[0] = (uint8_t)(KIRA_SMART_CW_RELIABILITY | KIRA_SMART_CW_READ_ONLY);
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode crit warning");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_CRITICAL, "critical_warning -> CRITICAL");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_CRIT_WARNING) != 0U, "CRIT_WARNING reason");

    char warn_buf[160];
    EXPECT_EQ_INT(kira_smart_format_warnings(log.critical_warning, warn_buf, sizeof(warn_buf)),
                  KIRA_SMART_OK, "format warnings");
    EXPECT_TRUE(strcmp(warn_buf, "RELIABILITY_DEGRADED, MEDIA_READ_ONLY") == 0,
                "formatted critical warning labels");

    /* Media errors > 0 (in high 64-bit word too) -> CRITICAL */
    make_healthy_log(raw);
    put_le128(raw + 160, 0ULL, 1ULL);
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode 128-bit media errors");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_CRITICAL, "media_errors hi=1 -> CRITICAL");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_MEDIA_ERRORS) != 0U, "MEDIA_ERRORS reason");

    /* Available spare below threshold -> CRITICAL */
    make_healthy_log(raw);
    raw[3] = 5U;
    raw[4] = 10U;
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode spare below thresh");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_CRITICAL, "spare < threshold -> CRITICAL");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_SPARE_CRITICAL) != 0U, "SPARE_CRITICAL reason");

    /* Endurance exhausted (percentage_used == 105%) -> CRITICAL */
    make_healthy_log(raw);
    raw[5] = 105U;
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode wear 105%");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_CRITICAL, "wear 105% -> CRITICAL");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_WEAR_CRITICAL) != 0U, "WEAR_CRITICAL reason");

    /* Critical over-temperature (85 C = 358 K) -> CRITICAL */
    make_healthy_log(raw);
    put_le16(raw + 1, 358U);
    EXPECT_EQ_INT(kira_smart_decode(raw, sizeof(raw), &log), KIRA_SMART_OK, "decode 85 C");
    EXPECT_EQ_INT(log.composite_temp_c, 85, "358 K == 85 C");
    EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_CRITICAL, "85 C -> CRITICAL");
    EXPECT_TRUE((log.verdict_reasons & KIRA_SMART_REASON_TEMP_CRITICAL) != 0U, "TEMP_CRITICAL reason");
}

static void test_u128_and_conversions(void) {
    char s[48];

    kira_smart_u128_t zero = { 0ULL, 0ULL };
    EXPECT_EQ_INT(kira_smart_u128_to_str(zero, s, sizeof(s)), KIRA_SMART_OK, "u128 0 to str");
    EXPECT_TRUE(strcmp(s, "0") == 0, "u128 0 string");

    /* 2^64 = 18446744073709551616 */
    kira_smart_u128_t pow64 = { 0ULL, 1ULL };
    EXPECT_EQ_INT(kira_smart_u128_to_str(pow64, s, sizeof(s)), KIRA_SMART_OK, "u128 2^64 to str");
    EXPECT_TRUE(strcmp(s, "18446744073709551616") == 0, "u128 2^64 exact decimal");

    /* 2^128 - 1 = 340282366920938463463374607431768211455 */
    kira_smart_u128_t max128 = { ~0ULL, ~0ULL };
    EXPECT_EQ_INT(kira_smart_u128_to_str(max128, s, sizeof(s)), KIRA_SMART_OK, "u128 max to str");
    EXPECT_TRUE(strcmp(s, "340282366920938463463374607431768211455") == 0, "u128 max exact decimal");

    /* Huge 128-bit data_units_written (hi=1 -> 2^64 * 512000 bytes) */
    double tbw_hi1 = kira_smart_data_units_to_tbw(pow64);
    EXPECT_NEAR(tbw_hi1, 18446744073709551616.0 * 512000.0 / 1e12, 1e6, "128-bit hi=1 TBW conversion");

    /* Sub-zero Celsius (253 K = -20 C) */
    EXPECT_EQ_INT(kira_smart_kelvin_to_celsius(253U), -20, "253 K == -20 C");
    EXPECT_NEAR(kira_smart_kelvin_to_celsius_exact(273U), -0.15, 1e-6, "273 K == -0.15 C");
}

static void test_error_handling_and_file_io(void) {
    uint8_t raw[KIRA_SMART_LOG_SIZE];
    kira_smart_log_t log;

    EXPECT_EQ_INT(kira_smart_decode(NULL, 512U, &log), KIRA_SMART_ERR_ARGS, "NULL raw rejected");
    EXPECT_EQ_INT(kira_smart_decode(raw, 512U, NULL), KIRA_SMART_ERR_ARGS, "NULL out rejected");
    EXPECT_EQ_INT(kira_smart_decode(raw, 511U, &log), KIRA_SMART_ERR_SIZE, "short buffer rejected");
    EXPECT_EQ_INT(kira_smart_decode_file("/nonexistent/nvme_smart.bin", &log),
                  KIRA_SMART_ERR_IO, "missing file returns ERR_IO");

    /* Write a 512-byte binary SMART log to a temp file and decode via file API */
    const char *tmp_path = "/tmp/kira_smart_test_log.bin";
    make_healthy_log(raw);
    FILE *fp = fopen(tmp_path, "wb");
    EXPECT_TRUE(fp != NULL, "open temp SMART file for write");
    if (fp != NULL) {
        size_t nw = fwrite(raw, 1U, sizeof(raw), fp);
        fclose(fp);
        EXPECT_EQ_INT((int)nw, (int)KIRA_SMART_LOG_SIZE, "wrote 512 bytes");
        EXPECT_EQ_INT(kira_smart_decode_file(tmp_path, &log), KIRA_SMART_OK, "decode_file OK");
        EXPECT_EQ_INT((int)log.verdict, (int)KIRA_SMART_HEALTHY, "decode_file verdict HEALTHY");
        remove(tmp_path);
    }

    /* Summary formatting */
    char summary[512];
    EXPECT_EQ_INT(kira_smart_format_summary(&log, summary, sizeof(summary)),
                  KIRA_SMART_OK, "format summary OK");
    EXPECT_TRUE(strstr(summary, "NVMe SMART Verdict: HEALTHY") != NULL, "summary contains verdict");
    EXPECT_TRUE(strstr(summary, "1.000 TBW") != NULL, "summary contains TBW");
    EXPECT_TRUE(strstr(summary, "1520 h") != NULL, "summary contains power-on hours");
}

int main(void) {
    test_healthy_decode();
    test_warning_conditions();
    test_critical_conditions();
    test_u128_and_conversions();
    test_error_handling_and_file_io();

    printf("test_smart: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
