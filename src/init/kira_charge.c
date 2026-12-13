#include "kira_charge.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static bool mode_is_valid(kira_charge_mode_t mode) {
    return mode == KIRA_CHARGE_MODE_CONSERVATION ||
           mode == KIRA_CHARGE_MODE_FULL ||
           mode == KIRA_CHARGE_MODE_RAPID;
}

/* Overflow-safe rounded computation of (num * scale) / den */
static uint64_t mul_div_round_u64(uint64_t num, uint64_t scale, uint64_t den) {
    if (den == 0ULL) {
        return 0ULL;
    }
    if (num <= (UINT64_MAX - (den / 2ULL)) / (scale > 0ULL ? scale : 1ULL)) {
        return (num * scale + (den / 2ULL)) / den;
    }

    /* Fallback for very large uint64_t inputs: split quotient and remainder */
    uint64_t q = num / den;
    uint64_t r = num % den;
    uint64_t rem_term = 0ULL;

    while (r > (UINT64_MAX - (den / 2ULL)) / (scale > 0ULL ? scale : 1ULL)) {
        r >>= 1U;
        den >>= 1U;
        if (den == 0ULL) {
            return UINT64_MAX;
        }
    }
    rem_term = (r * scale + (den / 2ULL)) / den;
    if (q > UINT64_MAX / (scale > 0ULL ? scale : 1ULL)) {
        return UINT64_MAX;
    }
    uint64_t base = q * scale;
    if (base > UINT64_MAX - rem_term) {
        return UINT64_MAX;
    }
    return base + rem_term;
}

static kira_charge_health_grade_t classify_health_grade(uint16_t health_permille) {
    if (health_permille >= 900U) {
        return KIRA_CHARGE_HEALTH_EXCELLENT;
    }
    if (health_permille >= 800U) {
        return KIRA_CHARGE_HEALTH_GOOD;
    }
    if (health_permille >= 650U) {
        return KIRA_CHARGE_HEALTH_FAIR;
    }
    if (health_permille >= 500U) {
        return KIRA_CHARGE_HEALTH_DEGRADED;
    }
    return KIRA_CHARGE_HEALTH_REPLACE;
}

static uint64_t update_ema_u64(uint64_t prev,
                               uint64_t sample,
                               uint32_t alpha_num,
                               uint32_t alpha_den) {
    if (alpha_den == 0U || alpha_num >= alpha_den) {
        return sample;
    }
    if (alpha_num == 0U || sample == prev) {
        return prev;
    }

    /* Overflow-safe delta formulation using mul_div_round_u64 */
    if (sample > prev) {
        uint64_t diff = sample - prev;
        uint64_t step = mul_div_round_u64(diff, (uint64_t)alpha_num, (uint64_t)alpha_den);
        return (step > UINT64_MAX - prev) ? UINT64_MAX : (prev + step);
    } else {
        uint64_t diff = prev - sample;
        uint64_t step = mul_div_round_u64(diff, (uint64_t)alpha_num, (uint64_t)alpha_den);
        return (step >= prev) ? 0ULL : (prev - step);
    }
}

kira_charge_config_t kira_charge_default_config(void) {
    kira_charge_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    cfg.conservation_start_pct  = KIRA_CHARGE_CONSERVATION_START_PCT;
    cfg.conservation_stop_pct   = KIRA_CHARGE_CONSERVATION_STOP_PCT;
    cfg.full_start_pct          = KIRA_CHARGE_FULL_START_PCT;
    cfg.full_stop_pct           = KIRA_CHARGE_FULL_STOP_PCT;
    cfg.rapid_taper_soc_pct     = KIRA_CHARGE_RAPID_TAPER_SOC_PCT;
    cfg.full_taper_soc_pct      = KIRA_CHARGE_FULL_TAPER_SOC_PCT;

    cfg.min_charge_temp_mc      = KIRA_CHARGE_DEFAULT_MIN_TEMP_MC;
    cfg.max_charge_temp_mc      = KIRA_CHARGE_DEFAULT_MAX_TEMP_MC;
    cfg.rapid_taper_temp_mc     = KIRA_CHARGE_DEFAULT_RAPID_TEMP_MC;
    cfg.temp_hysteresis_mc      = KIRA_CHARGE_DEFAULT_TEMP_HYST_MC;

    cfg.standard_power_limit_uw = KIRA_CHARGE_DEFAULT_STD_POWER_UW;
    cfg.rapid_power_limit_uw    = KIRA_CHARGE_DEFAULT_RAPID_POWER_UW;
    cfg.taper_power_limit_uw    = KIRA_CHARGE_DEFAULT_TAPER_POWER_UW;

    cfg.ema_alpha_num           = KIRA_CHARGE_DEFAULT_EMA_ALPHA_NUM;
    cfg.ema_alpha_den           = KIRA_CHARGE_DEFAULT_EMA_ALPHA_DEN;
    return cfg;
}

bool kira_charge_validate_config(const kira_charge_config_t *config) {
    if (config == NULL) {
        return false;
    }
    if (config->conservation_stop_pct == 0U || config->conservation_stop_pct > 100U) {
        return false;
    }
    if (config->conservation_start_pct >= config->conservation_stop_pct) {
        return false;
    }
    if (config->full_stop_pct == 0U || config->full_stop_pct > 100U) {
        return false;
    }
    if (config->full_start_pct >= config->full_stop_pct) {
        return false;
    }
    if (config->rapid_taper_soc_pct > 100U || config->full_taper_soc_pct > 100U) {
        return false;
    }
    if (config->temp_hysteresis_mc < 0) {
        return false;
    }
    if (config->min_charge_temp_mc < -40000 || config->max_charge_temp_mc > 85000) {
        return false;
    }
    if (config->min_charge_temp_mc >= config->max_charge_temp_mc) {
        return false;
    }
    if ((int64_t)config->max_charge_temp_mc - (int64_t)config->min_charge_temp_mc <=
        2LL * (int64_t)config->temp_hysteresis_mc) {
        return false;
    }
    if (config->rapid_taper_temp_mc < config->min_charge_temp_mc ||
        config->rapid_taper_temp_mc > config->max_charge_temp_mc) {
        return false;
    }
    if (config->standard_power_limit_uw == 0ULL ||
        config->rapid_power_limit_uw < config->standard_power_limit_uw ||
        config->rapid_power_limit_uw > 240000000ULL ||
        config->taper_power_limit_uw == 0ULL ||
        config->taper_power_limit_uw > config->standard_power_limit_uw) {
        return false;
    }
    if (config->ema_alpha_den == 0U ||
        config->ema_alpha_num == 0U ||
        config->ema_alpha_num > config->ema_alpha_den) {
        return false;
    }
    return true;
}

int kira_charge_init(kira_charge_controller_t *ctrl, kira_charge_mode_t mode) {
    kira_charge_config_t cfg = kira_charge_default_config();
    return kira_charge_init_with_config(ctrl, mode, &cfg);
}

int kira_charge_init_with_config(kira_charge_controller_t *ctrl,
                                 kira_charge_mode_t mode,
                                 const kira_charge_config_t *config) {
    if (ctrl == NULL || !mode_is_valid(mode) || !kira_charge_validate_config(config)) {
        return -1;
    }

    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->mode        = mode;
    ctrl->config      = *config;
    ctrl->state       = KIRA_CHARGE_STATE_DISCHARGING;
    ctrl->initialized = true;
    return 0;
}

int kira_charge_reset_state(kira_charge_controller_t *ctrl) {
    if (ctrl == NULL || !ctrl->initialized) {
        return -1;
    }
    ctrl->state                   = KIRA_CHARGE_STATE_DISCHARGING;
    ctrl->has_sample              = false;
    ctrl->last_ac_online          = false;
    ctrl->thermal_paused          = false;
    ctrl->smoothed_power_uw       = 0ULL;
    ctrl->update_count            = 0U;
    ctrl->conservation_hold_count = 0U;
    ctrl->thermal_pause_count     = 0U;
    return 0;
}

int kira_charge_set_mode(kira_charge_controller_t *ctrl, kira_charge_mode_t mode) {
    if (ctrl == NULL || !ctrl->initialized || !mode_is_valid(mode)) {
        return -1;
    }
    ctrl->mode = mode;
    return 0;
}

int kira_charge_set_config(kira_charge_controller_t *ctrl,
                           const kira_charge_config_t *config) {
    if (ctrl == NULL || !ctrl->initialized || !kira_charge_validate_config(config)) {
        return -1;
    }
    ctrl->config = *config;
    return 0;
}

int kira_charge_compute_health(uint64_t energy_full_uwh,
                               uint64_t energy_full_design_uwh,
                               kira_charge_health_t *out_health) {
    if (out_health == NULL || energy_full_design_uwh == 0ULL) {
        return -1;
    }

    memset(out_health, 0, sizeof(*out_health));
    out_health->energy_full_uwh        = energy_full_uwh;
    out_health->energy_full_design_uwh = energy_full_design_uwh;

    if (energy_full_uwh >= energy_full_design_uwh) {
        out_health->over_design     = (energy_full_uwh > energy_full_design_uwh);
        out_health->health_permille = 1000U;
        out_health->wear_permille   = 0U;
        out_health->health_pct      = 100U;
        out_health->wear_pct        = 0U;
    } else {
        uint64_t permille = mul_div_round_u64(energy_full_uwh, 1000ULL, energy_full_design_uwh);
        if (permille > 1000ULL) {
            permille = 1000ULL;
        }
        uint64_t pct = (permille + 5ULL) / 10ULL;
        if (pct > 100ULL) {
            pct = 100ULL;
        }
        out_health->over_design     = false;
        out_health->health_permille = (uint16_t)permille;
        out_health->wear_permille   = (uint16_t)(1000U - out_health->health_permille);
        out_health->health_pct      = (uint8_t)pct;
        out_health->wear_pct        = (uint8_t)(100U - out_health->health_pct);
    }

    out_health->grade = classify_health_grade(out_health->health_permille);
    return 0;
}

int kira_charge_compute_soc(uint64_t energy_now_uwh,
                            uint64_t energy_full_uwh,
                            uint8_t *out_soc_pct,
                            uint16_t *out_soc_permille) {
    if (energy_full_uwh == 0ULL || (out_soc_pct == NULL && out_soc_permille == NULL)) {
        return -1;
    }

    uint16_t permille;
    if (energy_now_uwh >= energy_full_uwh) {
        permille = 1000U;
    } else {
        uint64_t raw = mul_div_round_u64(energy_now_uwh, 1000ULL, energy_full_uwh);
        permille = (raw > 1000ULL) ? 1000U : (uint16_t)raw;
    }

    uint8_t pct = (uint8_t)((permille + 5U) / 10U);
    if (pct > 100U) {
        pct = 100U;
    }

    if (out_soc_pct != NULL) {
        *out_soc_pct = pct;
    }
    if (out_soc_permille != NULL) {
        *out_soc_permille = permille;
    }
    return 0;
}

int kira_charge_estimate_time_to_empty_min(uint64_t energy_now_uwh,
                                           uint64_t power_now_uw,
                                           uint32_t *out_minutes) {
    if (out_minutes == NULL) {
        return -1;
    }
    if (energy_now_uwh == 0ULL) {
        *out_minutes = 0U;
        return 0;
    }
    if (power_now_uw == 0ULL) {
        *out_minutes = KIRA_CHARGE_TIME_UNKNOWN;
        return 0;
    }

    uint64_t mins = mul_div_round_u64(energy_now_uwh, 60ULL, power_now_uw);
    if (mins >= (uint64_t)KIRA_CHARGE_TIME_UNKNOWN) {
        *out_minutes = KIRA_CHARGE_TIME_UNKNOWN - 1U;
    } else {
        *out_minutes = (uint32_t)mins;
    }
    return 0;
}

int kira_charge_estimate_time_to_full_min(uint64_t energy_now_uwh,
                                          uint64_t energy_target_uwh,
                                          uint64_t power_now_uw,
                                          uint32_t *out_minutes) {
    if (out_minutes == NULL) {
        return -1;
    }
    if (energy_now_uwh >= energy_target_uwh) {
        *out_minutes = 0U;
        return 0;
    }
    if (power_now_uw == 0ULL) {
        *out_minutes = KIRA_CHARGE_TIME_UNKNOWN;
        return 0;
    }

    uint64_t remaining_uwh = energy_target_uwh - energy_now_uwh;
    uint64_t mins = mul_div_round_u64(remaining_uwh, 60ULL, power_now_uw);
    if (mins >= (uint64_t)KIRA_CHARGE_TIME_UNKNOWN) {
        *out_minutes = KIRA_CHARGE_TIME_UNKNOWN - 1U;
    } else {
        *out_minutes = (uint32_t)mins;
    }
    return 0;
}

int kira_charge_update(kira_charge_controller_t *ctrl,
                       const kira_charge_sample_t *sample,
                       kira_charge_reading_t *out_reading) {
    if (ctrl == NULL || !ctrl->initialized || sample == NULL || out_reading == NULL) {
        return -1;
    }
    if (sample->energy_full_uwh == 0ULL) {
        return -1;
    }

    kira_charge_reading_t reading;
    memset(&reading, 0, sizeof(reading));
    reading.mode              = ctrl->mode;
    reading.ac_online         = sample->ac_online;
    reading.time_to_empty_min = KIRA_CHARGE_TIME_UNKNOWN;
    reading.time_to_full_min  = KIRA_CHARGE_TIME_UNKNOWN;

    /* Compute SoC */
    if (kira_charge_compute_soc(sample->energy_now_uwh,
                                sample->energy_full_uwh,
                                &reading.soc_pct,
                                &reading.soc_permille) != 0) {
        return -1;
    }

    /* Compute battery health/wear when design capacity is known */
    if (sample->energy_full_design_uwh > 0ULL) {
        if (kira_charge_compute_health(sample->energy_full_uwh,
                                       sample->energy_full_design_uwh,
                                       &reading.health) != 0) {
            return -1;
        }
    } else {
        reading.health.energy_full_uwh = sample->energy_full_uwh;
        reading.health.grade           = KIRA_CHARGE_HEALTH_UNKNOWN;
    }

    /* Select active charge thresholds */
    uint8_t start_pct;
    uint8_t stop_pct;
    if (ctrl->mode == KIRA_CHARGE_MODE_CONSERVATION) {
        start_pct = ctrl->config.conservation_start_pct;
        stop_pct  = ctrl->config.conservation_stop_pct;
    } else {
        start_pct = ctrl->config.full_start_pct;
        stop_pct  = ctrl->config.full_stop_pct;
    }
    reading.start_threshold_pct = start_pct;
    reading.stop_threshold_pct  = stop_pct;

    /* Update EMA power estimate (re-seed on first sample or AC state change) */
    if (!ctrl->has_sample || sample->ac_online != ctrl->last_ac_online) {
        ctrl->smoothed_power_uw = sample->power_now_uw;
    } else if (sample->power_now_uw == 0ULL) {
        ctrl->smoothed_power_uw = 0ULL;
    } else if (ctrl->smoothed_power_uw == 0ULL) {
        ctrl->smoothed_power_uw = sample->power_now_uw;
    } else {
        ctrl->smoothed_power_uw = update_ema_u64(ctrl->smoothed_power_uw,
                                                 sample->power_now_uw,
                                                 ctrl->config.ema_alpha_num,
                                                 ctrl->config.ema_alpha_den);
    }
    reading.smoothed_power_uw = ctrl->smoothed_power_uw;

    /* State machine evaluation */
    kira_charge_state_t prev_state = ctrl->state;
    kira_charge_state_t next_state = KIRA_CHARGE_STATE_DISCHARGING;
    bool                charge_enabled = false;
    uint64_t            power_limit_uw = 0ULL;

    if (!sample->ac_online) {
        ctrl->thermal_paused = false;
        next_state           = KIRA_CHARGE_STATE_DISCHARGING;
        charge_enabled       = false;
        power_limit_uw       = 0ULL;
    } else {
        /* Thermal safety check with hysteresis recovery */
        if (ctrl->thermal_paused) {
            int64_t recover_min = (int64_t)ctrl->config.min_charge_temp_mc +
                                  (int64_t)ctrl->config.temp_hysteresis_mc;
            int64_t recover_max = (int64_t)ctrl->config.max_charge_temp_mc -
                                  (int64_t)ctrl->config.temp_hysteresis_mc;
            if ((int64_t)sample->temp_mc >= recover_min &&
                (int64_t)sample->temp_mc <= recover_max) {
                ctrl->thermal_paused = false;
            }
        } else {
            if (sample->temp_mc < ctrl->config.min_charge_temp_mc ||
                sample->temp_mc > ctrl->config.max_charge_temp_mc) {
                ctrl->thermal_paused = true;
            }
        }

        if (ctrl->thermal_paused) {
            next_state     = KIRA_CHARGE_STATE_THERMAL_PAUSE;
            charge_enabled = false;
            power_limit_uw = 0ULL;
        } else {
            bool was_charging = (prev_state == KIRA_CHARGE_STATE_CHARGING ||
                                 prev_state == KIRA_CHARGE_STATE_TAPER);

            if (reading.soc_pct >= stop_pct) {
                charge_enabled = false;
                power_limit_uw = 0ULL;
                next_state     = (ctrl->mode == KIRA_CHARGE_MODE_CONSERVATION)
                                     ? KIRA_CHARGE_STATE_CONSERVATION_HOLD
                                     : KIRA_CHARGE_STATE_FULL;
            } else if (was_charging || reading.soc_pct <= start_pct) {
                charge_enabled = true;
                if (ctrl->mode == KIRA_CHARGE_MODE_CONSERVATION) {
                    next_state     = KIRA_CHARGE_STATE_CHARGING;
                    power_limit_uw = ctrl->config.standard_power_limit_uw;
                } else if (ctrl->mode == KIRA_CHARGE_MODE_FULL) {
                    if (reading.soc_pct >= ctrl->config.full_taper_soc_pct) {
                        next_state     = KIRA_CHARGE_STATE_TAPER;
                        power_limit_uw = ctrl->config.taper_power_limit_uw;
                    } else {
                        next_state     = KIRA_CHARGE_STATE_CHARGING;
                        power_limit_uw = ctrl->config.standard_power_limit_uw;
                    }
                } else {
                    /* KIRA_CHARGE_MODE_RAPID */
                    if (reading.soc_pct >= ctrl->config.full_taper_soc_pct) {
                        next_state     = KIRA_CHARGE_STATE_TAPER;
                        power_limit_uw = ctrl->config.taper_power_limit_uw;
                    } else if (reading.soc_pct >= ctrl->config.rapid_taper_soc_pct ||
                               sample->temp_mc >= ctrl->config.rapid_taper_temp_mc) {
                        next_state     = KIRA_CHARGE_STATE_TAPER;
                        power_limit_uw = ctrl->config.standard_power_limit_uw;
                    } else {
                        next_state     = KIRA_CHARGE_STATE_CHARGING;
                        power_limit_uw = ctrl->config.rapid_power_limit_uw;
                    }
                }
            } else {
                /* In hysteresis deadband (start_pct < soc_pct < stop_pct) while not charging */
                charge_enabled = false;
                power_limit_uw = 0ULL;
                next_state     = (ctrl->mode == KIRA_CHARGE_MODE_CONSERVATION)
                                     ? KIRA_CHARGE_STATE_CONSERVATION_HOLD
                                     : KIRA_CHARGE_STATE_FULL;
            }
        }
    }

    reading.state          = next_state;
    reading.charge_enabled = charge_enabled;
    reading.power_limit_uw = power_limit_uw;

    /* Time-to-empty / time-to-full estimation */
    if (next_state == KIRA_CHARGE_STATE_DISCHARGING) {
        (void)kira_charge_estimate_time_to_empty_min(sample->energy_now_uwh,
                                                     ctrl->smoothed_power_uw,
                                                     &reading.time_to_empty_min);
    } else if (next_state == KIRA_CHARGE_STATE_CONSERVATION_HOLD ||
               next_state == KIRA_CHARGE_STATE_FULL) {
        reading.time_to_full_min = 0U;
    } else if (charge_enabled) {
        uint64_t target_uwh = mul_div_round_u64(sample->energy_full_uwh,
                                                (uint64_t)stop_pct,
                                                100ULL);
        (void)kira_charge_estimate_time_to_full_min(sample->energy_now_uwh,
                                                    target_uwh,
                                                    ctrl->smoothed_power_uw,
                                                    &reading.time_to_full_min);
    }

    /* Update controller telemetry */
    if (next_state == KIRA_CHARGE_STATE_CONSERVATION_HOLD &&
        prev_state != KIRA_CHARGE_STATE_CONSERVATION_HOLD) {
        ctrl->conservation_hold_count++;
    }
    if (next_state == KIRA_CHARGE_STATE_THERMAL_PAUSE &&
        prev_state != KIRA_CHARGE_STATE_THERMAL_PAUSE) {
        ctrl->thermal_pause_count++;
    }

    ctrl->state          = next_state;
    ctrl->last_ac_online = sample->ac_online;
    ctrl->has_sample     = true;
    ctrl->update_count++;

    *out_reading = reading;
    return 0;
}

const char *kira_charge_mode_name(kira_charge_mode_t mode) {
    switch (mode) {
        case KIRA_CHARGE_MODE_CONSERVATION: return "CONSERVATION";
        case KIRA_CHARGE_MODE_FULL:         return "FULL";
        case KIRA_CHARGE_MODE_RAPID:        return "RAPID";
        default:                            return "UNKNOWN";
    }
}

static bool ascii_ieq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

int kira_charge_mode_from_name(const char *name, kira_charge_mode_t *out_mode) {
    if (name == NULL || out_mode == NULL) {
        return -1;
    }
    if (ascii_ieq(name, "conservation") || ascii_ieq(name, "conserve") || ascii_ieq(name, "80")) {
        *out_mode = KIRA_CHARGE_MODE_CONSERVATION;
        return 0;
    }
    if (ascii_ieq(name, "full") || ascii_ieq(name, "standard") || ascii_ieq(name, "100")) {
        *out_mode = KIRA_CHARGE_MODE_FULL;
        return 0;
    }
    if (ascii_ieq(name, "rapid") || ascii_ieq(name, "fast")) {
        *out_mode = KIRA_CHARGE_MODE_RAPID;
        return 0;
    }
    return -1;
}

const char *kira_charge_state_name(kira_charge_state_t state) {
    switch (state) {
        case KIRA_CHARGE_STATE_DISCHARGING:       return "DISCHARGING";
        case KIRA_CHARGE_STATE_CHARGING:          return "CHARGING";
        case KIRA_CHARGE_STATE_TAPER:             return "TAPER";
        case KIRA_CHARGE_STATE_CONSERVATION_HOLD: return "CONSERVATION_HOLD";
        case KIRA_CHARGE_STATE_FULL:              return "FULL";
        case KIRA_CHARGE_STATE_THERMAL_PAUSE:     return "THERMAL_PAUSE";
        default:                                  return "UNKNOWN";
    }
}

const char *kira_charge_health_grade_name(kira_charge_health_grade_t grade) {
    switch (grade) {
        case KIRA_CHARGE_HEALTH_EXCELLENT: return "EXCELLENT";
        case KIRA_CHARGE_HEALTH_GOOD:      return "GOOD";
        case KIRA_CHARGE_HEALTH_FAIR:      return "FAIR";
        case KIRA_CHARGE_HEALTH_DEGRADED:  return "DEGRADED";
        case KIRA_CHARGE_HEALTH_REPLACE:   return "REPLACE";
        case KIRA_CHARGE_HEALTH_UNKNOWN:
        default:                           return "UNKNOWN";
    }
}

int kira_charge_format_duration(uint32_t minutes, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0U) {
        return -1;
    }

    int written;
    if (minutes == KIRA_CHARGE_TIME_UNKNOWN) {
        written = snprintf(buf, buf_size, "--");
    } else if (minutes < 60U) {
        written = snprintf(buf, buf_size, "%um", (unsigned)minutes);
    } else {
        unsigned hours = (unsigned)(minutes / 60U);
        unsigned mins  = (unsigned)(minutes % 60U);
        written = snprintf(buf, buf_size, "%uh %um", hours, mins);
    }

    if (written < 0 || (size_t)written >= buf_size) {
        return -1;
    }
    return 0;
}

int kira_charge_validate_thresholds(uint8_t start_pct, uint8_t end_pct) {
    if (end_pct < KIRA_CHARGE_THRESHOLD_MIN_END_PCT ||
        end_pct > KIRA_CHARGE_THRESHOLD_MAX_END_PCT) {
        return -1;
    }
    if (start_pct < KIRA_CHARGE_THRESHOLD_MIN_START_PCT ||
        start_pct > KIRA_CHARGE_THRESHOLD_MAX_START_PCT) {
        return -1;
    }
    if ((unsigned)start_pct + KIRA_CHARGE_THRESHOLD_MIN_HYST_PCT > (unsigned)end_pct) {
        return -1;
    }
    return 0;
}

int kira_charge_validate_battery_id(const char *bat_id) {
    if (bat_id == NULL) {
        return -1;
    }
    bool is_bat = (bat_id[0] == 'B' && bat_id[1] == 'A' && bat_id[2] == 'T');
    bool is_cmb = (bat_id[0] == 'C' && bat_id[1] == 'M' && bat_id[2] == 'B');
    if (!is_bat && !is_cmb) {
        return -1;
    }
    if (bat_id[3] < '0' || bat_id[3] > '9') {
        return -1;
    }
    if (bat_id[4] != '\0') {
        return -1;
    }
    return 0;
}

int kira_charge_format_sysfs_path(const char *bat_id,
                                  const char *attr,
                                  char *out,
                                  size_t out_cap) {
    if (out == NULL || out_cap == 0U) {
        return -1;
    }
    out[0] = '\0';

    if (attr == NULL || kira_charge_validate_battery_id(bat_id) != 0) {
        return -1;
    }
    if (strcmp(attr, "charge_control_start_threshold") != 0 &&
        strcmp(attr, "charge_control_end_threshold") != 0) {
        return -1;
    }

    int written = snprintf(out, out_cap, "/sys/class/power_supply/%s/%s", bat_id, attr);
    if (written < 0 || (size_t)written >= out_cap) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

static bool bat_id_is_safe_sysfs(const char *bat_id) {
    if (bat_id == NULL || bat_id[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    for (const char *p = bat_id; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            return false;
        }
        len++;
        if (len > 31U) {
            return false;
        }
    }
    return true;
}

int kira_charge_apply_thresholds_ordered(
    const char *bat_id,
    uint8_t cur_start,
    uint8_t new_start,
    uint8_t new_end,
    int (*write_fn)(const char *path, uint8_t val, void *ctx),
    void *ctx) {
    if (bat_id == NULL || write_fn == NULL || !bat_id_is_safe_sysfs(bat_id)) {
        return -EINVAL;
    }
    if (new_start < 1U || new_end > 100U || new_start >= new_end) {
        return -EINVAL;
    }

    char start_path[128];
    char end_path[128];
    int n_start = snprintf(start_path, sizeof(start_path),
                           "/sys/class/power_supply/%s/charge_control_start_threshold",
                           bat_id);
    int n_end   = snprintf(end_path, sizeof(end_path),
                           "/sys/class/power_supply/%s/charge_control_end_threshold",
                           bat_id);
    if (n_start < 0 || (size_t)n_start >= sizeof(start_path) ||
        n_end < 0 || (size_t)n_end >= sizeof(end_path)) {
        return -EINVAL;
    }

    int rc;
    if (new_end <= cur_start) {
        /* Lowering: write start first so cur_start never exceeds new_end */
        rc = write_fn(start_path, new_start, ctx);
        if (rc != 0) {
            return rc;
        }
        rc = write_fn(end_path, new_end, ctx);
        if (rc != 0) {
            return rc;
        }
    } else {
        /* Raising / narrowing / widening: write end first so start never reaches cur_end */
        rc = write_fn(end_path, new_end, ctx);
        if (rc != 0) {
            return rc;
        }
        rc = write_fn(start_path, new_start, ctx);
        if (rc != 0) {
            return rc;
        }
    }

    return 0;
}
