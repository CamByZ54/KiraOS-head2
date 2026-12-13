#ifndef KIRA_SMART_H
#define KIRA_SMART_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 NVMe SMART / Health Information Log (Page 0x02) 512-Byte Decoder
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Decodes the standard NVM Express 512-byte SMART / Health Information Log Page
 * (Log Page Identifier 0x02) in little-endian byte order, including:
 *   - critical_warning bitmask (bits 0..5)
 *   - composite_temperature (Kelvin -> Celsius) and up to 8 temperature sensors
 *   - available_spare (%), available_spare_threshold (%), percentage_used (%)
 *   - 128-bit counters: data_units_read, data_units_written (converted to GB/TBW),
 *     host_read_commands, host_write_commands, controller_busy_time,
 *     power_cycles, power_on_hours, unsafe_shutdowns, media_errors,
 *     num_err_log_entries
 *   - thermal management counters and health verdict (HEALTHY / WARNING / CRITICAL)
 */

#define KIRA_SMART_LOG_PAGE_ID            0x02U
#define KIRA_SMART_LOG_SIZE               512U
#define KIRA_SMART_TEMP_SENSOR_COUNT      8U
#define KIRA_SMART_DATA_UNIT_BYTES        512000.0 /* 1000 * 512 bytes per NVMe spec */

/* Status / error codes */
#define KIRA_SMART_OK                      0
#define KIRA_SMART_ERR_ARGS               -1
#define KIRA_SMART_ERR_SIZE               -2
#define KIRA_SMART_ERR_IO                 -3
#define KIRA_SMART_ERR_BUF                -4

/* NVMe Critical Warning bitmask (byte 0) */
#define KIRA_SMART_CW_SPARE_BELOW_THRESH  (1U << 0) /* 0x01: Available spare below threshold */
#define KIRA_SMART_CW_TEMPERATURE         (1U << 1) /* 0x02: Temperature over/under threshold */
#define KIRA_SMART_CW_RELIABILITY         (1U << 2) /* 0x04: NVM subsystem reliability degraded */
#define KIRA_SMART_CW_READ_ONLY           (1U << 3) /* 0x08: Media placed in read-only mode */
#define KIRA_SMART_CW_VOLATILE_BACKUP     (1U << 4) /* 0x10: Volatile memory backup device failed */
#define KIRA_SMART_CW_PMR_DEGRADED        (1U << 5) /* 0x20: Persistent Memory Region read-only/unreliable */
#define KIRA_SMART_CW_KNOWN_MASK          0x3FU

/* Health verdict reason bitmask */
#define KIRA_SMART_REASON_NONE            0U
#define KIRA_SMART_REASON_CRIT_WARNING    (1U << 0)
#define KIRA_SMART_REASON_SPARE_CRITICAL  (1U << 1)
#define KIRA_SMART_REASON_SPARE_LOW       (1U << 2)
#define KIRA_SMART_REASON_WEAR_CRITICAL   (1U << 3)
#define KIRA_SMART_REASON_WEAR_HIGH       (1U << 4)
#define KIRA_SMART_REASON_TEMP_CRITICAL   (1U << 5)
#define KIRA_SMART_REASON_TEMP_HIGH       (1U << 6)
#define KIRA_SMART_REASON_MEDIA_ERRORS    (1U << 7)
#define KIRA_SMART_REASON_TEMP_HISTORY    (1U << 8)
#define KIRA_SMART_REASON_UNSAFE_SHUTDOWN (1U << 9)

/* Health evaluation thresholds */
#define KIRA_SMART_TEMP_WARN_C            65
#define KIRA_SMART_TEMP_CRIT_C            80
#define KIRA_SMART_TEMP_CRIT_LOW_C       -10
#define KIRA_SMART_WEAR_WARN_PCT          80U
#define KIRA_SMART_WEAR_CRIT_PCT          100U
#define KIRA_SMART_SPARE_WARN_MARGIN      10U
#define KIRA_SMART_UNSAFE_SHUTDOWN_WARN   50U

typedef enum {
    KIRA_SMART_HEALTHY  = 0,
    KIRA_SMART_WARNING  = 1,
    KIRA_SMART_CRITICAL = 2
} kira_smart_verdict_t;

/* Portable C11 128-bit unsigned integer (little-endian split) */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} kira_smart_u128_t;

typedef struct {
    /* Byte 0..6: Core status and wear metrics */
    uint8_t  critical_warning;
    uint16_t composite_temp_kelvin;
    int16_t  composite_temp_c;          /* Integer Celsius (kelvin - 273; 0 if kelvin == 0) */
    double   composite_temp_c_exact;    /* Exact Celsius (kelvin - 273.15; 0.0 if kelvin == 0) */
    bool     has_composite_temp;
    uint8_t  available_spare;           /* 0..100 % */
    uint8_t  available_spare_threshold; /* 0..100 % */
    uint8_t  percentage_used;           /* 0..255 % (can exceed 100%) */
    uint8_t  endurance_group_cw_summary;

    /* Bytes 32..191: 128-bit SMART counters */
    kira_smart_u128_t data_units_read;
    kira_smart_u128_t data_units_written;
    kira_smart_u128_t host_read_commands;
    kira_smart_u128_t host_write_commands;
    kira_smart_u128_t controller_busy_time; /* Minutes */
    kira_smart_u128_t power_cycles;
    kira_smart_u128_t power_on_hours;
    kira_smart_u128_t unsafe_shutdowns;
    kira_smart_u128_t media_errors;
    kira_smart_u128_t num_err_log_entries;

    /* Derived data volume conversions (SI decimal GB/TBW and binary GiB) */
    double data_read_gb;
    double data_read_tb;
    double data_written_gb;
    double data_written_tbw;
    double data_written_gib;

    /* Bytes 192..231: Thermal telemetry */
    uint32_t warning_temp_time;                             /* Minutes */
    uint32_t critical_temp_time;                            /* Minutes */
    uint16_t temp_sensors_kelvin[KIRA_SMART_TEMP_SENSOR_COUNT];
    int16_t  temp_sensors_c[KIRA_SMART_TEMP_SENSOR_COUNT];  /* 0 if sensor == 0 */
    bool     temp_sensor_present[KIRA_SMART_TEMP_SENSOR_COUNT];
    uint32_t thm_temp1_trans_count;
    uint32_t thm_temp2_trans_count;
    uint32_t thm_temp1_total_time;                          /* Seconds */
    uint32_t thm_temp2_total_time;                          /* Seconds */

    /* Evaluated health verdict */
    kira_smart_verdict_t verdict;
    uint32_t             verdict_reasons;
} kira_smart_log_t;

/* 128-bit helpers */
bool   kira_smart_u128_is_zero(kira_smart_u128_t v);
double kira_smart_u128_to_double(kira_smart_u128_t v);
int    kira_smart_u128_to_str(kira_smart_u128_t v, char *buf, size_t buf_size);

/* Unit conversion helpers */
int16_t kira_smart_kelvin_to_celsius(uint16_t kelvin);
double  kira_smart_kelvin_to_celsius_exact(uint16_t kelvin);
double  kira_smart_data_units_to_gb(kira_smart_u128_t units);
double  kira_smart_data_units_to_tbw(kira_smart_u128_t units);
double  kira_smart_data_units_to_gib(kira_smart_u128_t units);

/* Core decoder */
int kira_smart_decode(const uint8_t *raw, size_t len, kira_smart_log_t *out);
int kira_smart_decode_file(const char *path, kira_smart_log_t *out);

/* Health evaluation & formatting */
kira_smart_verdict_t kira_smart_evaluate_health(const kira_smart_log_t *log,
                                                uint32_t *out_reasons);
const char *kira_smart_verdict_str(kira_smart_verdict_t verdict);
int kira_smart_format_warnings(uint8_t critical_warning, char *buf, size_t buf_size);
int kira_smart_format_summary(const kira_smart_log_t *log, char *buf, size_t buf_size);

#endif /* KIRA_SMART_H */
