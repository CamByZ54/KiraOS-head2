#include "kira_smart.h"

#include <stdio.h>
#include <string.h>

/* 2^64 as an exact IEEE-754 double */
#define KIRA_SMART_POW2_64  18446744073709551616.0
#define KIRA_SMART_GB_DIV   1000000000.0
#define KIRA_SMART_TB_DIV   1000000000000.0
#define KIRA_SMART_GIB_DIV  1073741824.0

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static kira_smart_u128_t read_le128(const uint8_t *p) {
    kira_smart_u128_t v;
    v.lo = read_le64(p);
    v.hi = read_le64(p + 8);
    return v;
}

bool kira_smart_u128_is_zero(kira_smart_u128_t v) {
    return (v.lo == 0U) && (v.hi == 0U);
}

double kira_smart_u128_to_double(kira_smart_u128_t v) {
    return ((double)v.hi * KIRA_SMART_POW2_64) + (double)v.lo;
}

int kira_smart_u128_to_str(kira_smart_u128_t v, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size < 2U) {
        return KIRA_SMART_ERR_BUF;
    }

    if (kira_smart_u128_is_zero(v)) {
        buf[0] = '0';
        buf[1] = '\0';
        return KIRA_SMART_OK;
    }

    /*
     * Exact base-10 conversion for 128-bit unsigned integer (max 39 digits).
     * Repeatedly divide the 4x32-bit big-endian limb array by 10.
     */
    uint32_t limbs[4];
    limbs[0] = (uint32_t)(v.hi >> 32);
    limbs[1] = (uint32_t)(v.hi & 0xFFFFFFFFU);
    limbs[2] = (uint32_t)(v.lo >> 32);
    limbs[3] = (uint32_t)(v.lo & 0xFFFFFFFFU);

    char rev[48];
    size_t len = 0U;

    while ((limbs[0] | limbs[1] | limbs[2] | limbs[3]) != 0U) {
        uint64_t rem = 0U;
        for (size_t i = 0U; i < 4U; i++) {
            uint64_t cur = (rem << 32) | (uint64_t)limbs[i];
            limbs[i] = (uint32_t)(cur / 10U);
            rem = cur % 10U;
        }
        rev[len++] = (char)('0' + (char)rem);
    }

    if (len + 1U > buf_size) {
        return KIRA_SMART_ERR_BUF;
    }

    for (size_t i = 0U; i < len; i++) {
        buf[i] = rev[len - 1U - i];
    }
    buf[len] = '\0';
    return KIRA_SMART_OK;
}

int16_t kira_smart_kelvin_to_celsius(uint16_t kelvin) {
    return (int16_t)((int32_t)kelvin - 273);
}

double kira_smart_kelvin_to_celsius_exact(uint16_t kelvin) {
    return (double)kelvin - 273.15;
}

double kira_smart_data_units_to_gb(kira_smart_u128_t units) {
    return (kira_smart_u128_to_double(units) * KIRA_SMART_DATA_UNIT_BYTES) / KIRA_SMART_GB_DIV;
}

double kira_smart_data_units_to_tbw(kira_smart_u128_t units) {
    return (kira_smart_u128_to_double(units) * KIRA_SMART_DATA_UNIT_BYTES) / KIRA_SMART_TB_DIV;
}

double kira_smart_data_units_to_gib(kira_smart_u128_t units) {
    return (kira_smart_u128_to_double(units) * KIRA_SMART_DATA_UNIT_BYTES) / KIRA_SMART_GIB_DIV;
}

kira_smart_verdict_t kira_smart_evaluate_health(const kira_smart_log_t *log,
                                                uint32_t *out_reasons) {
    if (log == NULL) {
        if (out_reasons != NULL) {
            *out_reasons = KIRA_SMART_REASON_NONE;
        }
        return KIRA_SMART_CRITICAL;
    }

    uint32_t reasons = KIRA_SMART_REASON_NONE;
    bool is_critical = false;
    bool is_warning  = false;

    /* 1. Critical warning bitmask */
    if ((log->critical_warning & KIRA_SMART_CW_KNOWN_MASK) != 0U) {
        reasons |= KIRA_SMART_REASON_CRIT_WARNING;
        is_critical = true;
    }

    /* 2. Available spare vs threshold */
    if (log->available_spare_threshold > 0U) {
        if (log->available_spare < log->available_spare_threshold) {
            reasons |= KIRA_SMART_REASON_SPARE_CRITICAL;
            is_critical = true;
        } else if ((uint32_t)log->available_spare <=
                   (uint32_t)log->available_spare_threshold + KIRA_SMART_SPARE_WARN_MARGIN) {
            reasons |= KIRA_SMART_REASON_SPARE_LOW;
            is_warning = true;
        }
    }

    /* 3. Endurance / percentage used */
    if (log->percentage_used >= KIRA_SMART_WEAR_CRIT_PCT) {
        reasons |= KIRA_SMART_REASON_WEAR_CRITICAL;
        is_critical = true;
    } else if (log->percentage_used >= KIRA_SMART_WEAR_WARN_PCT) {
        reasons |= KIRA_SMART_REASON_WEAR_HIGH;
        is_warning = true;
    }

    /* 4. Media & data integrity errors */
    if (!kira_smart_u128_is_zero(log->media_errors)) {
        reasons |= KIRA_SMART_REASON_MEDIA_ERRORS;
        is_critical = true;
    }

    /* 5. Composite temperature */
    if (log->has_composite_temp) {
        if (log->composite_temp_c >= KIRA_SMART_TEMP_CRIT_C ||
            log->composite_temp_c <= KIRA_SMART_TEMP_CRIT_LOW_C) {
            reasons |= KIRA_SMART_REASON_TEMP_CRITICAL;
            is_critical = true;
        } else if (log->composite_temp_c >= KIRA_SMART_TEMP_WARN_C) {
            reasons |= KIRA_SMART_REASON_TEMP_HIGH;
            is_warning = true;
        }
    }

    /* 6. Historical thermal excursions */
    if (log->warning_temp_time > 0U || log->critical_temp_time > 0U) {
        reasons |= KIRA_SMART_REASON_TEMP_HISTORY;
        is_warning = true;
    }

    /* 7. Elevated unsafe shutdowns */
    if (log->unsafe_shutdowns.hi > 0U ||
        log->unsafe_shutdowns.lo >= KIRA_SMART_UNSAFE_SHUTDOWN_WARN) {
        reasons |= KIRA_SMART_REASON_UNSAFE_SHUTDOWN;
        is_warning = true;
    }

    if (out_reasons != NULL) {
        *out_reasons = reasons;
    }

    if (is_critical) {
        return KIRA_SMART_CRITICAL;
    }
    if (is_warning) {
        return KIRA_SMART_WARNING;
    }
    return KIRA_SMART_HEALTHY;
}

int kira_smart_decode(const uint8_t *raw, size_t len, kira_smart_log_t *out) {
    if (raw == NULL || out == NULL) {
        return KIRA_SMART_ERR_ARGS;
    }
    if (len < KIRA_SMART_LOG_SIZE) {
        return KIRA_SMART_ERR_SIZE;
    }

    memset(out, 0, sizeof(*out));

    /* Bytes 0..6 */
    out->critical_warning           = raw[0];
    out->composite_temp_kelvin      = read_le16(raw + 1);
    if (out->composite_temp_kelvin > 0U) {
        out->has_composite_temp     = true;
        out->composite_temp_c       = kira_smart_kelvin_to_celsius(out->composite_temp_kelvin);
        out->composite_temp_c_exact = kira_smart_kelvin_to_celsius_exact(out->composite_temp_kelvin);
    } else {
        out->has_composite_temp     = false;
        out->composite_temp_c       = 0;
        out->composite_temp_c_exact = 0.0;
    }
    out->available_spare            = raw[3];
    out->available_spare_threshold  = raw[4];
    out->percentage_used            = raw[5];
    out->endurance_group_cw_summary = raw[6];

    /* Bytes 32..191: 128-bit little-endian counters */
    out->data_units_read      = read_le128(raw + 32);
    out->data_units_written   = read_le128(raw + 48);
    out->host_read_commands   = read_le128(raw + 64);
    out->host_write_commands  = read_le128(raw + 80);
    out->controller_busy_time = read_le128(raw + 96);
    out->power_cycles         = read_le128(raw + 112);
    out->power_on_hours       = read_le128(raw + 128);
    out->unsafe_shutdowns     = read_le128(raw + 144);
    out->media_errors         = read_le128(raw + 160);
    out->num_err_log_entries  = read_le128(raw + 176);

    /* Derived data volume metrics */
    out->data_read_gb     = kira_smart_data_units_to_gb(out->data_units_read);
    out->data_read_tb     = kira_smart_data_units_to_tbw(out->data_units_read);
    out->data_written_gb  = kira_smart_data_units_to_gb(out->data_units_written);
    out->data_written_tbw = kira_smart_data_units_to_tbw(out->data_units_written);
    out->data_written_gib = kira_smart_data_units_to_gib(out->data_units_written);

    /* Bytes 192..231: Thermal telemetry */
    out->warning_temp_time  = read_le32(raw + 192);
    out->critical_temp_time = read_le32(raw + 196);

    for (size_t i = 0U; i < KIRA_SMART_TEMP_SENSOR_COUNT; i++) {
        uint16_t k = read_le16(raw + 200U + (i * 2U));
        out->temp_sensors_kelvin[i] = k;
        if (k > 0U) {
            out->temp_sensor_present[i] = true;
            out->temp_sensors_c[i]      = kira_smart_kelvin_to_celsius(k);
        } else {
            out->temp_sensor_present[i] = false;
            out->temp_sensors_c[i]      = 0;
        }
    }

    out->thm_temp1_trans_count = read_le32(raw + 216);
    out->thm_temp2_trans_count = read_le32(raw + 220);
    out->thm_temp1_total_time  = read_le32(raw + 224);
    out->thm_temp2_total_time  = read_le32(raw + 228);

    /* Health verdict */
    out->verdict = kira_smart_evaluate_health(out, &out->verdict_reasons);

    return KIRA_SMART_OK;
}

int kira_smart_decode_file(const char *path, kira_smart_log_t *out) {
    if (path == NULL || out == NULL) {
        return KIRA_SMART_ERR_ARGS;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return KIRA_SMART_ERR_IO;
    }

    uint8_t buf[KIRA_SMART_LOG_SIZE];
    size_t nread = fread(buf, 1U, sizeof(buf), fp);
    fclose(fp);

    if (nread < KIRA_SMART_LOG_SIZE) {
        return KIRA_SMART_ERR_SIZE;
    }

    return kira_smart_decode(buf, nread, out);
}

const char *kira_smart_verdict_str(kira_smart_verdict_t verdict) {
    switch (verdict) {
        case KIRA_SMART_HEALTHY:  return "HEALTHY";
        case KIRA_SMART_WARNING:  return "WARNING";
        case KIRA_SMART_CRITICAL: return "CRITICAL";
        default:                  return "UNKNOWN";
    }
}

int kira_smart_format_warnings(uint8_t critical_warning, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0U) {
        return KIRA_SMART_ERR_BUF;
    }

    static const struct {
        uint8_t     mask;
        const char *label;
    } k_flags[] = {
        { KIRA_SMART_CW_SPARE_BELOW_THRESH, "SPARE_BELOW_THRESHOLD" },
        { KIRA_SMART_CW_TEMPERATURE,        "TEMPERATURE_THRESHOLD" },
        { KIRA_SMART_CW_RELIABILITY,        "RELIABILITY_DEGRADED" },
        { KIRA_SMART_CW_READ_ONLY,          "MEDIA_READ_ONLY" },
        { KIRA_SMART_CW_VOLATILE_BACKUP,    "VOLATILE_BACKUP_FAILED" },
        { KIRA_SMART_CW_PMR_DEGRADED,       "PMR_DEGRADED" }
    };

    uint8_t active = (uint8_t)(critical_warning & KIRA_SMART_CW_KNOWN_MASK);
    if (active == 0U) {
        int n = snprintf(buf, buf_size, "NONE");
        return (n < 0 || (size_t)n >= buf_size) ? KIRA_SMART_ERR_BUF : KIRA_SMART_OK;
    }

    size_t pos = 0U;
    buf[0] = '\0';
    for (size_t i = 0U; i < sizeof(k_flags) / sizeof(k_flags[0]); i++) {
        if ((active & k_flags[i].mask) != 0U) {
            int n = snprintf(buf + pos, buf_size - pos, "%s%s",
                             (pos > 0U) ? ", " : "",
                             k_flags[i].label);
            if (n < 0 || (size_t)n >= buf_size - pos) {
                return KIRA_SMART_ERR_BUF;
            }
            pos += (size_t)n;
        }
    }

    return KIRA_SMART_OK;
}

int kira_smart_format_summary(const kira_smart_log_t *log, char *buf, size_t buf_size) {
    if (log == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_SMART_ERR_ARGS;
    }

    char warn_str[160];
    char poh_str[48];
    char err_str[48];

    if (kira_smart_format_warnings(log->critical_warning, warn_str, sizeof(warn_str)) != KIRA_SMART_OK ||
        kira_smart_u128_to_str(log->power_on_hours, poh_str, sizeof(poh_str)) != KIRA_SMART_OK ||
        kira_smart_u128_to_str(log->media_errors, err_str, sizeof(err_str)) != KIRA_SMART_OK) {
        return KIRA_SMART_ERR_BUF;
    }

    int n = snprintf(
        buf, buf_size,
        "NVMe SMART Verdict: %s\n"
        "Critical Warning  : 0x%02X (%s)\n"
        "Temperature       : %d C (%u K)\n"
        "Available Spare   : %u%% (Threshold: %u%%)\n"
        "Percentage Used   : %u%%\n"
        "Data Written      : %.2f GB (%.3f TBW)\n"
        "Power-On Hours    : %s h\n"
        "Media Errors      : %s\n",
        kira_smart_verdict_str(log->verdict),
        (unsigned)log->critical_warning,
        warn_str,
        (int)log->composite_temp_c,
        (unsigned)log->composite_temp_kelvin,
        (unsigned)log->available_spare,
        (unsigned)log->available_spare_threshold,
        (unsigned)log->percentage_used,
        log->data_written_gb,
        log->data_written_tbw,
        poh_str,
        err_str
    );

    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_SMART_ERR_BUF;
    }
    return KIRA_SMART_OK;
}
