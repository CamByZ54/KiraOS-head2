#include "kira_fan.h"

#include <ctype.h>
#include <string.h>

static const kira_fan_point_t k_curve_silent[] = {
    { 45000,   0U }, /* 45.0 C ->   0% (zero-RPM idle) */
    { 55000,  51U }, /* 55.0 C ->  20% */
    { 70000, 102U }, /* 70.0 C ->  40% */
    { 80000, 166U }, /* 80.0 C ->  65% */
    { 90000, 255U }  /* 90.0 C -> 100% */
};

static const kira_fan_point_t k_curve_balanced[] = {
    { 35000,   0U }, /* 35.0 C ->   0% */
    { 45000,  64U }, /* 45.0 C ->  25% */
    { 60000, 128U }, /* 60.0 C ->  50% */
    { 75000, 191U }, /* 75.0 C ->  75% */
    { 85000, 255U }  /* 85.0 C -> 100% */
};

static const kira_fan_point_t k_curve_game_mode[] = {
    { 30000,  89U }, /* 30.0 C ->  35% (active baseline) */
    { 45000, 140U }, /* 45.0 C ->  55% */
    { 60000, 204U }, /* 60.0 C ->  80% */
    { 75000, 255U }  /* 75.0 C -> 100% */
};

static bool config_is_valid(const kira_fan_config_t *cfg) {
    if (!cfg) {
        return false;
    }
    if (cfg->hysteresis_mc < 0 || cfg->hysteresis_mc > 30000) {
        return false;
    }
    if (cfg->critical_temp_mc < 40000 || cfg->critical_temp_mc > 125000) {
        return false;
    }
    if (cfg->critical_recover_mc > cfg->critical_temp_mc) {
        return false;
    }
    return true;
}

static bool ascii_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

kira_fan_config_t kira_fan_default_config(void) {
    kira_fan_config_t cfg;
    cfg.hysteresis_mc       = KIRA_FAN_DEFAULT_HYSTERESIS_MC;
    cfg.critical_temp_mc    = KIRA_FAN_DEFAULT_CRITICAL_MC;
    cfg.critical_recover_mc = KIRA_FAN_DEFAULT_CRITICAL_RECOVER_MC;
    cfg.max_step_up_pwm     = 0U;
    cfg.max_step_down_pwm   = 0U;
    return cfg;
}

int kira_fan_get_builtin_curve(kira_fan_profile_t profile,
                               kira_fan_curve_t *out_curve) {
    if (!out_curve) {
        return -1;
    }

    const kira_fan_point_t *src = NULL;
    size_t count = 0U;

    switch (profile) {
    case KIRA_FAN_PROFILE_SILENT:
        src   = k_curve_silent;
        count = sizeof(k_curve_silent) / sizeof(k_curve_silent[0]);
        break;
    case KIRA_FAN_PROFILE_BALANCED:
        src   = k_curve_balanced;
        count = sizeof(k_curve_balanced) / sizeof(k_curve_balanced[0]);
        break;
    case KIRA_FAN_PROFILE_GAME_MODE:
        src   = k_curve_game_mode;
        count = sizeof(k_curve_game_mode) / sizeof(k_curve_game_mode[0]);
        break;
    case KIRA_FAN_PROFILE_CUSTOM:
    default:
        return -1;
    }

    memset(out_curve, 0, sizeof(*out_curve));
    out_curve->count = count;
    memcpy(out_curve->points, src, count * sizeof(kira_fan_point_t));
    return 0;
}

bool kira_fan_validate_curve(const kira_fan_curve_t *curve) {
    if (!curve) {
        return false;
    }
    if (curve->count < KIRA_FAN_MIN_POINTS || curve->count > KIRA_FAN_MAX_POINTS) {
        return false;
    }

    for (size_t i = 1U; i < curve->count; i++) {
        /* Temperatures must be strictly increasing */
        if (curve->points[i].temp_mc <= curve->points[i - 1U].temp_mc) {
            return false;
        }
        /* Duty cycle must be monotonically non-decreasing */
        if (curve->points[i].duty_pwm < curve->points[i - 1U].duty_pwm) {
            return false;
        }
    }

    return true;
}

uint8_t kira_fan_eval_curve(const kira_fan_curve_t *curve, int32_t temp_mc) {
    if (!kira_fan_validate_curve(curve)) {
        /* Fail safe to full speed on invalid curve */
        return (uint8_t)KIRA_FAN_PWM_MAX;
    }

    if (temp_mc <= curve->points[0].temp_mc) {
        return curve->points[0].duty_pwm;
    }
    if (temp_mc >= curve->points[curve->count - 1U].temp_mc) {
        return curve->points[curve->count - 1U].duty_pwm;
    }

    for (size_t i = 0U; i + 1U < curve->count; i++) {
        const kira_fan_point_t p0 = curve->points[i];
        const kira_fan_point_t p1 = curve->points[i + 1U];

        if (temp_mc >= p0.temp_mc && temp_mc <= p1.temp_mc) {
            int64_t dt  = (int64_t)p1.temp_mc - (int64_t)p0.temp_mc;
            int64_t dp  = (int64_t)p1.duty_pwm - (int64_t)p0.duty_pwm;
            int64_t off = (int64_t)temp_mc - (int64_t)p0.temp_mc;

            int64_t num = off * dp;
            int64_t rounded = (dp >= 0) ? ((num + (dt / 2)) / dt)
                                        : ((num - (dt / 2)) / dt);
            int64_t pwm = (int64_t)p0.duty_pwm + rounded;

            if (pwm < (int64_t)KIRA_FAN_PWM_MIN) {
                pwm = (int64_t)KIRA_FAN_PWM_MIN;
            } else if (pwm > (int64_t)KIRA_FAN_PWM_MAX) {
                pwm = (int64_t)KIRA_FAN_PWM_MAX;
            }
            return (uint8_t)pwm;
        }
    }

    return curve->points[curve->count - 1U].duty_pwm;
}

int kira_fan_init_with_config(kira_fan_controller_t *ctrl,
                              kira_fan_profile_t profile,
                              const kira_fan_config_t *config) {
    if (!ctrl || !config_is_valid(config)) {
        return -1;
    }

    if (profile != KIRA_FAN_PROFILE_SILENT &&
        profile != KIRA_FAN_PROFILE_BALANCED &&
        profile != KIRA_FAN_PROFILE_GAME_MODE &&
        profile != KIRA_FAN_PROFILE_CUSTOM) {
        return -1;
    }

    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->config = *config;

    /* Pre-populate custom curve with BALANCED defaults so CUSTOM is always valid if selected */
    if (kira_fan_get_builtin_curve(KIRA_FAN_PROFILE_BALANCED, &ctrl->custom_curve) != 0) {
        return -1;
    }
    ctrl->has_custom_curve = (profile == KIRA_FAN_PROFILE_CUSTOM);
    ctrl->profile          = profile;
    ctrl->state            = KIRA_FAN_STATE_OFF;
    ctrl->initialized      = true;
    return 0;
}

int kira_fan_init(kira_fan_controller_t *ctrl, kira_fan_profile_t profile) {
    kira_fan_config_t cfg = kira_fan_default_config();
    return kira_fan_init_with_config(ctrl, profile, &cfg);
}

int kira_fan_reset_state(kira_fan_controller_t *ctrl) {
    if (!ctrl || !ctrl->initialized) {
        return -1;
    }

    ctrl->has_sample            = false;
    ctrl->last_temp_mc          = 0;
    ctrl->latched_temp_mc       = 0;
    ctrl->current_pwm           = 0U;
    ctrl->current_pct           = 0U;
    ctrl->state                 = KIRA_FAN_STATE_OFF;
    ctrl->emergency_active      = false;
    ctrl->update_count          = 0U;
    ctrl->emergency_count       = 0U;
    ctrl->hysteresis_hold_count = 0U;
    return 0;
}

int kira_fan_set_config(kira_fan_controller_t *ctrl,
                        const kira_fan_config_t *config) {
    if (!ctrl || !ctrl->initialized || !config_is_valid(config)) {
        return -1;
    }
    ctrl->config = *config;
    return 0;
}

int kira_fan_set_profile(kira_fan_controller_t *ctrl,
                         kira_fan_profile_t profile) {
    if (!ctrl || !ctrl->initialized) {
        return -1;
    }

    switch (profile) {
    case KIRA_FAN_PROFILE_SILENT:
    case KIRA_FAN_PROFILE_BALANCED:
    case KIRA_FAN_PROFILE_GAME_MODE:
        break;
    case KIRA_FAN_PROFILE_CUSTOM:
        if (!ctrl->has_custom_curve || !kira_fan_validate_curve(&ctrl->custom_curve)) {
            return -1;
        }
        break;
    default:
        return -1;
    }

    ctrl->profile = profile;
    /* Re-anchor hysteresis latch to the latest real temperature so new profile takes effect */
    if (ctrl->has_sample) {
        ctrl->latched_temp_mc = ctrl->last_temp_mc;
    }
    return 0;
}

int kira_fan_set_custom_curve(kira_fan_controller_t *ctrl,
                              const kira_fan_point_t *points,
                              size_t count) {
    if (!ctrl || !ctrl->initialized || !points) {
        return -1;
    }
    if (count < KIRA_FAN_MIN_POINTS || count > KIRA_FAN_MAX_POINTS) {
        return -1;
    }

    kira_fan_curve_t candidate;
    memset(&candidate, 0, sizeof(candidate));
    candidate.count = count;
    memcpy(candidate.points, points, count * sizeof(kira_fan_point_t));

    if (!kira_fan_validate_curve(&candidate)) {
        return -1;
    }

    ctrl->custom_curve     = candidate;
    ctrl->has_custom_curve = true;
    if (ctrl->profile == KIRA_FAN_PROFILE_CUSTOM && ctrl->has_sample) {
        ctrl->latched_temp_mc = ctrl->last_temp_mc;
    }
    return 0;
}

int kira_fan_set_custom_curve_pct(kira_fan_controller_t *ctrl,
                                  const int32_t *temps_mc,
                                  const uint8_t *duties_pct,
                                  size_t count) {
    if (!ctrl || !ctrl->initialized || !temps_mc || !duties_pct) {
        return -1;
    }
    if (count < KIRA_FAN_MIN_POINTS || count > KIRA_FAN_MAX_POINTS) {
        return -1;
    }

    kira_fan_point_t pts[KIRA_FAN_MAX_POINTS];
    for (size_t i = 0U; i < count; i++) {
        if (duties_pct[i] > KIRA_FAN_PCT_MAX) {
            return -1;
        }
        pts[i].temp_mc  = temps_mc[i];
        pts[i].duty_pwm = kira_fan_pct_to_pwm(duties_pct[i]);
    }

    return kira_fan_set_custom_curve(ctrl, pts, count);
}

int kira_fan_get_active_curve(const kira_fan_controller_t *ctrl,
                              kira_fan_curve_t *out_curve) {
    if (!ctrl || !ctrl->initialized || !out_curve) {
        return -1;
    }

    if (ctrl->profile == KIRA_FAN_PROFILE_CUSTOM) {
        if (!ctrl->has_custom_curve || !kira_fan_validate_curve(&ctrl->custom_curve)) {
            return -1;
        }
        *out_curve = ctrl->custom_curve;
        return 0;
    }

    return kira_fan_get_builtin_curve(ctrl->profile, out_curve);
}

int kira_fan_update(kira_fan_controller_t *ctrl,
                    int32_t temp_mc,
                    kira_fan_reading_t *out_reading) {
    if (!ctrl || !ctrl->initialized) {
        return -1;
    }

    kira_fan_curve_t active_curve;
    if (kira_fan_get_active_curve(ctrl, &active_curve) != 0) {
        return -1;
    }

    const bool first_sample = !ctrl->has_sample;
    bool hysteresis_held    = false;
    uint8_t target_pwm      = 0U;
    uint8_t applied_pwm     = 0U;
    kira_fan_state_t state  = KIRA_FAN_STATE_OFF;

    /* 1. Emergency critical-temperature override state machine */
    if (temp_mc >= ctrl->config.critical_temp_mc) {
        if (!ctrl->emergency_active) {
            ctrl->emergency_active = true;
            ctrl->emergency_count++;
        }
    } else if (ctrl->emergency_active && temp_mc <= ctrl->config.critical_recover_mc) {
        ctrl->emergency_active = false;
        ctrl->latched_temp_mc  = temp_mc;
    }

    if (ctrl->emergency_active) {
        /* Always track peak temperature while in emergency and force 100% immediately */
        if (first_sample || temp_mc > ctrl->latched_temp_mc) {
            ctrl->latched_temp_mc = temp_mc;
        }
        target_pwm  = (uint8_t)KIRA_FAN_PWM_MAX;
        applied_pwm = (uint8_t)KIRA_FAN_PWM_MAX;
        state       = KIRA_FAN_STATE_EMERGENCY;
    } else {
        /* 2. Downward thermal hysteresis band */
        if (first_sample) {
            ctrl->latched_temp_mc = temp_mc;
        } else if (temp_mc >= ctrl->latched_temp_mc) {
            /* Immediate upward tracking: never lag behind rising heat */
            ctrl->latched_temp_mc = temp_mc;
        } else {
            int64_t drop_mc = (int64_t)ctrl->latched_temp_mc - (int64_t)temp_mc;
            if (drop_mc >= (int64_t)ctrl->config.hysteresis_mc) {
                ctrl->latched_temp_mc = temp_mc;
            } else {
                hysteresis_held = true;
                ctrl->hysteresis_hold_count++;
            }
        }

        /* 3. Piecewise-linear curve evaluation at effective temperature */
        target_pwm = kira_fan_eval_curve(&active_curve, ctrl->latched_temp_mc);

        /* 4. Optional slew-rate limiting (bypassed on first sample and emergency) */
        applied_pwm = target_pwm;
        if (!first_sample) {
            if (applied_pwm > ctrl->current_pwm && ctrl->config.max_step_up_pwm > 0U) {
                uint32_t capped = (uint32_t)ctrl->current_pwm + (uint32_t)ctrl->config.max_step_up_pwm;
                if (capped < (uint32_t)applied_pwm) {
                    applied_pwm = (uint8_t)capped;
                }
            } else if (applied_pwm < ctrl->current_pwm && ctrl->config.max_step_down_pwm > 0U) {
                int32_t floored = (int32_t)ctrl->current_pwm - (int32_t)ctrl->config.max_step_down_pwm;
                if (floored > (int32_t)applied_pwm) {
                    applied_pwm = (uint8_t)floored;
                }
            }
        }

        if (applied_pwm == 0U) {
            state = KIRA_FAN_STATE_OFF;
        } else if (hysteresis_held) {
            state = KIRA_FAN_STATE_HYSTERESIS_HOLD;
        } else {
            state = KIRA_FAN_STATE_ACTIVE;
        }
    }

    ctrl->has_sample   = true;
    ctrl->last_temp_mc = temp_mc;
    ctrl->current_pwm  = applied_pwm;
    ctrl->current_pct  = kira_fan_pwm_to_pct(applied_pwm);
    ctrl->state        = state;
    ctrl->update_count++;

    if (out_reading) {
        out_reading->input_temp_mc     = temp_mc;
        out_reading->effective_temp_mc = ctrl->latched_temp_mc;
        out_reading->target_pwm        = target_pwm;
        out_reading->duty_pwm          = ctrl->current_pwm;
        out_reading->duty_pct          = ctrl->current_pct;
        out_reading->state             = ctrl->state;
        out_reading->emergency_active  = ctrl->emergency_active;
        out_reading->hysteresis_held   = hysteresis_held;
    }

    return 0;
}

uint8_t kira_fan_pwm_to_pct(uint8_t pwm) {
    return (uint8_t)(((uint32_t)pwm * 100U + 127U) / 255U);
}

uint8_t kira_fan_pct_to_pwm(uint8_t pct) {
    if (pct >= KIRA_FAN_PCT_MAX) {
        return (uint8_t)KIRA_FAN_PWM_MAX;
    }
    return (uint8_t)(((uint32_t)pct * 255U + 50U) / 100U);
}

const char *kira_fan_profile_name(kira_fan_profile_t profile) {
    switch (profile) {
    case KIRA_FAN_PROFILE_SILENT:    return "SILENT";
    case KIRA_FAN_PROFILE_BALANCED:  return "BALANCED";
    case KIRA_FAN_PROFILE_GAME_MODE: return "GAME_MODE";
    case KIRA_FAN_PROFILE_CUSTOM:    return "CUSTOM";
    default:                         return "UNKNOWN";
    }
}

int kira_fan_profile_from_name(const char *name,
                               kira_fan_profile_t *out_profile) {
    if (!name || !out_profile) {
        return -1;
    }
    if (ascii_ieq(name, "SILENT")) {
        *out_profile = KIRA_FAN_PROFILE_SILENT;
        return 0;
    }
    if (ascii_ieq(name, "BALANCED")) {
        *out_profile = KIRA_FAN_PROFILE_BALANCED;
        return 0;
    }
    if (ascii_ieq(name, "GAME_MODE") || ascii_ieq(name, "GAME")) {
        *out_profile = KIRA_FAN_PROFILE_GAME_MODE;
        return 0;
    }
    if (ascii_ieq(name, "CUSTOM")) {
        *out_profile = KIRA_FAN_PROFILE_CUSTOM;
        return 0;
    }
    return -1;
}

const char *kira_fan_state_name(kira_fan_state_t state) {
    switch (state) {
    case KIRA_FAN_STATE_OFF:             return "OFF";
    case KIRA_FAN_STATE_ACTIVE:          return "ACTIVE";
    case KIRA_FAN_STATE_HYSTERESIS_HOLD: return "HYSTERESIS_HOLD";
    case KIRA_FAN_STATE_EMERGENCY:       return "EMERGENCY";
    default:                             return "UNKNOWN";
    }
}
