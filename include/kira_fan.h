#ifndef KIRA_FAN_H
#define KIRA_FAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Curve and PWM limits */
#define KIRA_FAN_MIN_POINTS                 2U
#define KIRA_FAN_MAX_POINTS                 16U
#define KIRA_FAN_PWM_MIN                    0U
#define KIRA_FAN_PWM_MAX                    255U
#define KIRA_FAN_PCT_MIN                    0U
#define KIRA_FAN_PCT_MAX                    100U

/* Default thermal hysteresis and emergency override thresholds (millidegrees C) */
#define KIRA_FAN_DEFAULT_HYSTERESIS_MC      3000   /* 3.0 C downward band */
#define KIRA_FAN_DEFAULT_CRITICAL_MC        95000  /* 95.0 C emergency 100% override */
#define KIRA_FAN_DEFAULT_CRITICAL_RECOVER_MC 88000 /* 88.0 C emergency release */

typedef enum {
    KIRA_FAN_PROFILE_SILENT    = 0,
    KIRA_FAN_PROFILE_BALANCED  = 1,
    KIRA_FAN_PROFILE_GAME_MODE = 2,
    KIRA_FAN_PROFILE_CUSTOM    = 3
} kira_fan_profile_t;

typedef enum {
    KIRA_FAN_STATE_OFF             = 0,
    KIRA_FAN_STATE_ACTIVE          = 1,
    KIRA_FAN_STATE_HYSTERESIS_HOLD = 2,
    KIRA_FAN_STATE_EMERGENCY       = 3
} kira_fan_state_t;

typedef struct {
    int32_t temp_mc;   /* Temperature in millidegrees Celsius (e.g. 55000 = 55.0 C) */
    uint8_t duty_pwm;  /* PWM duty cycle in [0, 255] */
} kira_fan_point_t;

typedef struct {
    size_t           count;
    kira_fan_point_t points[KIRA_FAN_MAX_POINTS];
} kira_fan_curve_t;

typedef struct {
    int32_t hysteresis_mc;       /* Downward hysteresis band in mC (>= 0) */
    int32_t critical_temp_mc;    /* Emergency 100% override entry threshold in mC */
    int32_t critical_recover_mc; /* Emergency override exit threshold in mC (<= critical_temp_mc) */
    uint8_t max_step_up_pwm;     /* Optional upward slew cap per tick (0 = instant) */
    uint8_t max_step_down_pwm;   /* Optional downward slew cap per tick (0 = instant) */
} kira_fan_config_t;

typedef struct {
    int32_t          input_temp_mc;
    int32_t          effective_temp_mc;
    uint8_t          target_pwm;
    uint8_t          duty_pwm;
    uint8_t          duty_pct;
    kira_fan_state_t state;
    bool             emergency_active;
    bool             hysteresis_held;
} kira_fan_reading_t;

typedef struct {
    kira_fan_profile_t profile;
    kira_fan_curve_t   custom_curve;
    bool               has_custom_curve;
    kira_fan_config_t  config;

    bool               initialized;
    bool               has_sample;
    int32_t            last_temp_mc;
    int32_t            latched_temp_mc;
    uint8_t            current_pwm;
    uint8_t            current_pct;
    kira_fan_state_t   state;
    bool               emergency_active;

    uint32_t           update_count;
    uint32_t           emergency_count;
    uint32_t           hysteresis_hold_count;
} kira_fan_controller_t;

/* Default configuration and controller lifecycle */
kira_fan_config_t kira_fan_default_config(void);
int               kira_fan_init(kira_fan_controller_t *ctrl, kira_fan_profile_t profile);
int               kira_fan_init_with_config(kira_fan_controller_t *ctrl,
                                            kira_fan_profile_t profile,
                                            const kira_fan_config_t *config);
int               kira_fan_reset_state(kira_fan_controller_t *ctrl);

/* Configuration and profile management */
int               kira_fan_set_config(kira_fan_controller_t *ctrl,
                                      const kira_fan_config_t *config);
int               kira_fan_set_profile(kira_fan_controller_t *ctrl,
                                       kira_fan_profile_t profile);
int               kira_fan_set_custom_curve(kira_fan_controller_t *ctrl,
                                            const kira_fan_point_t *points,
                                            size_t count);
int               kira_fan_set_custom_curve_pct(kira_fan_controller_t *ctrl,
                                                const int32_t *temps_mc,
                                                const uint8_t *duties_pct,
                                                size_t count);

/* Curve inspection, validation, and pure piecewise-linear evaluation */
int               kira_fan_get_builtin_curve(kira_fan_profile_t profile,
                                             kira_fan_curve_t *out_curve);
int               kira_fan_get_active_curve(const kira_fan_controller_t *ctrl,
                                            kira_fan_curve_t *out_curve);
bool              kira_fan_validate_curve(const kira_fan_curve_t *curve);
uint8_t           kira_fan_eval_curve(const kira_fan_curve_t *curve, int32_t temp_mc);

/* Closed-loop controller update */
int               kira_fan_update(kira_fan_controller_t *ctrl,
                                  int32_t temp_mc,
                                  kira_fan_reading_t *out_reading);

/* PWM (0..255) <-> percentage (0..100) conversions */
uint8_t           kira_fan_pwm_to_pct(uint8_t pwm);
uint8_t           kira_fan_pct_to_pwm(uint8_t pct);

/* Formatting & parsing helpers */
const char       *kira_fan_profile_name(kira_fan_profile_t profile);
int               kira_fan_profile_from_name(const char *name,
                                             kira_fan_profile_t *out_profile);
const char       *kira_fan_state_name(kira_fan_state_t state);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FAN_H */
