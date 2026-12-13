#ifndef KIRA_CHARGE_H
#define KIRA_CHARGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Sentinel value when time-to-empty or time-to-full cannot be estimated */
#define KIRA_CHARGE_TIME_UNKNOWN              UINT32_MAX

/* Default charge thresholds (percentage 0..100) */
#define KIRA_CHARGE_CONSERVATION_STOP_PCT     80U
#define KIRA_CHARGE_CONSERVATION_START_PCT    75U
#define KIRA_CHARGE_FULL_STOP_PCT             100U
#define KIRA_CHARGE_FULL_START_PCT            95U
#define KIRA_CHARGE_RAPID_TAPER_SOC_PCT       80U
#define KIRA_CHARGE_FULL_TAPER_SOC_PCT        90U

/* Sysfs charge-control threshold validation bounds (percentage 0..100) */
#define KIRA_CHARGE_THRESHOLD_MIN_START_PCT   20U
#define KIRA_CHARGE_THRESHOLD_MAX_START_PCT   95U
#define KIRA_CHARGE_THRESHOLD_MIN_END_PCT     50U
#define KIRA_CHARGE_THRESHOLD_MAX_END_PCT     100U
#define KIRA_CHARGE_THRESHOLD_MIN_HYST_PCT    5U

/* Default thermal safety limits in millidegrees Celsius (mC) */
#define KIRA_CHARGE_DEFAULT_MIN_TEMP_MC       0       /* 0.0 C cold cutoff */
#define KIRA_CHARGE_DEFAULT_MAX_TEMP_MC       45000   /* 45.0 C hot cutoff */
#define KIRA_CHARGE_DEFAULT_RAPID_TEMP_MC     40000   /* 40.0 C rapid taper */
#define KIRA_CHARGE_DEFAULT_TEMP_HYST_MC      2000    /* 2.0 C recovery band */

/* Default power limits in microwatts (uW) */
#define KIRA_CHARGE_DEFAULT_STD_POWER_UW      30000000ULL  /* 30 W */
#define KIRA_CHARGE_DEFAULT_RAPID_POWER_UW    65000000ULL  /* 65 W */
#define KIRA_CHARGE_DEFAULT_TAPER_POWER_UW    15000000ULL  /* 15 W */

/* Default EMA smoothing factor (alpha = num / den, 25% weight on new sample) */
#define KIRA_CHARGE_DEFAULT_EMA_ALPHA_NUM     1U
#define KIRA_CHARGE_DEFAULT_EMA_ALPHA_DEN     4U

typedef enum {
    KIRA_CHARGE_MODE_CONSERVATION = 0, /* 80% cap (75% resume hysteresis) */
    KIRA_CHARGE_MODE_FULL         = 1, /* 100% standard charge (95% resume) */
    KIRA_CHARGE_MODE_RAPID        = 2  /* 100% fast charge with 80% / thermal taper */
} kira_charge_mode_t;

typedef enum {
    KIRA_CHARGE_STATE_DISCHARGING       = 0,
    KIRA_CHARGE_STATE_CHARGING          = 1,
    KIRA_CHARGE_STATE_TAPER             = 2,
    KIRA_CHARGE_STATE_CONSERVATION_HOLD = 3,
    KIRA_CHARGE_STATE_FULL              = 4,
    KIRA_CHARGE_STATE_THERMAL_PAUSE     = 5
} kira_charge_state_t;

typedef enum {
    KIRA_CHARGE_HEALTH_UNKNOWN   = 0,
    KIRA_CHARGE_HEALTH_EXCELLENT = 1, /* >= 90.0% */
    KIRA_CHARGE_HEALTH_GOOD      = 2, /* >= 80.0% */
    KIRA_CHARGE_HEALTH_FAIR      = 3, /* >= 65.0% */
    KIRA_CHARGE_HEALTH_DEGRADED  = 4, /* >= 50.0% */
    KIRA_CHARGE_HEALTH_REPLACE   = 5  /* <  50.0% */
} kira_charge_health_grade_t;

/* Battery health and wear metrics computed from energy_full / energy_full_design */
typedef struct {
    uint64_t                   energy_full_uwh;
    uint64_t                   energy_full_design_uwh;
    uint16_t                   health_permille; /* 0..1000 (tenths of a percent) */
    uint16_t                   wear_permille;   /* 0..1000 (1000 - health_permille) */
    uint8_t                    health_pct;      /* 0..100 rounded */
    uint8_t                    wear_pct;        /* 0..100 (100 - health_pct) */
    bool                       over_design;     /* true if energy_full > design */
    kira_charge_health_grade_t grade;
} kira_charge_health_t;

/* Controller configuration */
typedef struct {
    uint8_t  conservation_start_pct; /* Resume threshold in CONSERVATION (default 75) */
    uint8_t  conservation_stop_pct;  /* Stop threshold in CONSERVATION (default 80) */
    uint8_t  full_start_pct;         /* Resume threshold in FULL/RAPID (default 95) */
    uint8_t  full_stop_pct;          /* Stop threshold in FULL/RAPID (default 100) */
    uint8_t  rapid_taper_soc_pct;    /* SoC where RAPID tapers power (default 80) */
    uint8_t  full_taper_soc_pct;     /* SoC where FULL tapers power (default 90) */

    int32_t  min_charge_temp_mc;     /* Minimum safe charging temperature in mC */
    int32_t  max_charge_temp_mc;     /* Maximum safe charging temperature in mC */
    int32_t  rapid_taper_temp_mc;    /* Temp threshold where RAPID tapers in mC */
    int32_t  temp_hysteresis_mc;     /* Thermal pause recovery band in mC */

    uint64_t standard_power_limit_uw;
    uint64_t rapid_power_limit_uw;
    uint64_t taper_power_limit_uw;

    uint32_t ema_alpha_num;          /* EMA smoothing numerator (1..ema_alpha_den) */
    uint32_t ema_alpha_den;          /* EMA smoothing denominator (>= 1) */
} kira_charge_config_t;

/* Live battery telemetry sample (mirrors Linux power_supply sysfs units) */
typedef struct {
    uint64_t energy_now_uwh;         /* Current stored energy in microwatt-hours */
    uint64_t energy_full_uwh;        /* Last full charge capacity in uWh */
    uint64_t energy_full_design_uwh; /* Factory design capacity in uWh */
    uint64_t power_now_uw;           /* Instantaneous power draw/charge rate in uW (magnitude) */
    int32_t  temp_mc;                /* Battery temperature in millidegrees Celsius */
    bool     ac_online;              /* true if external charger/AC is connected */
} kira_charge_sample_t;

/* Evaluated output from a single controller update */
typedef struct {
    kira_charge_mode_t   mode;
    kira_charge_state_t  state;
    bool                 ac_online;
    bool                 charge_enabled;

    uint8_t              soc_pct;             /* 0..100 rounded state of charge */
    uint16_t             soc_permille;        /* 0..1000 tenths of a percent */
    uint8_t              start_threshold_pct; /* Active mode resume threshold */
    uint8_t              stop_threshold_pct;  /* Active mode stop threshold */
    uint64_t             power_limit_uw;      /* Recommended charge power limit (0 if disabled) */
    uint64_t             smoothed_power_uw;   /* EMA-smoothed live power in uW */

    uint32_t             time_to_empty_min;   /* Minutes until empty, or KIRA_CHARGE_TIME_UNKNOWN */
    uint32_t             time_to_full_min;    /* Minutes until target threshold, or UNKNOWN */
    kira_charge_health_t health;
} kira_charge_reading_t;

/* Stateful battery smart-charge controller */
typedef struct {
    kira_charge_mode_t   mode;
    kira_charge_config_t config;
    kira_charge_state_t  state;

    bool                 initialized;
    bool                 has_sample;
    bool                 last_ac_online;
    bool                 thermal_paused;
    uint64_t             smoothed_power_uw;

    uint32_t             update_count;
    uint32_t             conservation_hold_count;
    uint32_t             thermal_pause_count;
} kira_charge_controller_t;

/* Configuration and lifecycle */
kira_charge_config_t kira_charge_default_config(void);
bool                 kira_charge_validate_config(const kira_charge_config_t *config);
int                  kira_charge_init(kira_charge_controller_t *ctrl,
                                      kira_charge_mode_t mode);
int                  kira_charge_init_with_config(kira_charge_controller_t *ctrl,
                                                  kira_charge_mode_t mode,
                                                  const kira_charge_config_t *config);
int                  kira_charge_reset_state(kira_charge_controller_t *ctrl);

/* Mode and configuration updates */
int                  kira_charge_set_mode(kira_charge_controller_t *ctrl,
                                          kira_charge_mode_t mode);
int                  kira_charge_set_config(kira_charge_controller_t *ctrl,
                                            const kira_charge_config_t *config);

/* Pure battery health / wear computation (energy_full / energy_full_design) */
int                  kira_charge_compute_health(uint64_t energy_full_uwh,
                                                uint64_t energy_full_design_uwh,
                                                kira_charge_health_t *out_health);

/* Pure state-of-charge computation (energy_now / energy_full) */
int                  kira_charge_compute_soc(uint64_t energy_now_uwh,
                                             uint64_t energy_full_uwh,
                                             uint8_t *out_soc_pct,
                                             uint16_t *out_soc_permille);

/* Pure minute estimators from live microwatt draw */
int                  kira_charge_estimate_time_to_empty_min(uint64_t energy_now_uwh,
                                                            uint64_t power_now_uw,
                                                            uint32_t *out_minutes);
int                  kira_charge_estimate_time_to_full_min(uint64_t energy_now_uwh,
                                                           uint64_t energy_target_uwh,
                                                           uint64_t power_now_uw,
                                                           uint32_t *out_minutes);

/* Closed-loop controller update */
int                  kira_charge_update(kira_charge_controller_t *ctrl,
                                        const kira_charge_sample_t *sample,
                                        kira_charge_reading_t *out_reading);

/* Naming, parsing, and formatting helpers */
const char          *kira_charge_mode_name(kira_charge_mode_t mode);
int                  kira_charge_mode_from_name(const char *name,
                                                kira_charge_mode_t *out_mode);
const char          *kira_charge_state_name(kira_charge_state_t state);
const char          *kira_charge_health_grade_name(kira_charge_health_grade_t grade);
int                  kira_charge_format_duration(uint32_t minutes,
                                                 char *buf,
                                                 size_t buf_size);

/* Sysfs 80% charge-limit threshold, battery ID, and path validators */
int                  kira_charge_validate_thresholds(uint8_t start_pct,
                                                     uint8_t end_pct);
int                  kira_charge_validate_battery_id(const char *bat_id);
int                  kira_charge_format_sysfs_path(const char *bat_id,
                                                   const char *attr,
                                                   char *out,
                                                   size_t out_cap);
int                  kira_charge_apply_thresholds_ordered(
                         const char *bat_id,
                         uint8_t cur_start,
                         uint8_t new_start,
                         uint8_t new_end,
                         int (*write_fn)(const char *path, uint8_t val, void *ctx),
                         void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CHARGE_H */
