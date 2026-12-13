#ifndef KIRA_POWER_H
#define KIRA_POWER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_POWER_MAX_THERMAL_ZONES 16
#define KIRA_POWER_NAME_MAX          64
#define KIRA_POWER_PATH_MAX          256

/* Default thermal & battery policy thresholds */
#define KIRA_THERMAL_WARM_MC         70000  /* 70.0 C */
#define KIRA_THERMAL_HOT_MC          85000  /* 85.0 C */
#define KIRA_THERMAL_CRITICAL_MC     95000  /* 95.0 C */
#define KIRA_THERMAL_RECOVER_MC      75000  /* 75.0 C hysteresis */
#define KIRA_BATTERY_LOW_PCT         20
#define KIRA_BATTERY_RECOVER_PCT     25

typedef enum {
    POWER_SAVER = 0,
    BALANCED    = 1,
    GAME_MODE   = 2
} kira_power_profile_t;

typedef enum {
    KIRA_THERMAL_UNAVAILABLE = 0,
    KIRA_THERMAL_NORMAL      = 1,
    KIRA_THERMAL_WARM        = 2,
    KIRA_THERMAL_HOT         = 3,
    KIRA_THERMAL_CRITICAL    = 4
} kira_thermal_state_t;

typedef enum {
    KIRA_BATTERY_STATUS_UNKNOWN      = 0,
    KIRA_BATTERY_STATUS_CHARGING     = 1,
    KIRA_BATTERY_STATUS_DISCHARGING  = 2,
    KIRA_BATTERY_STATUS_NOT_CHARGING = 3,
    KIRA_BATTERY_STATUS_FULL         = 4,
    KIRA_BATTERY_STATUS_UNAVAILABLE  = 5
} kira_battery_status_t;

typedef struct {
    bool                  available;      /* True if /sys/class/power_supply had usable nodes */
    bool                  ac_present;     /* True if an AC/Mains supply node was detected */
    bool                  ac_online;      /* True if on AC power (defaults true in VM fallback) */
    bool                  battery_present;/* True if a Battery supply node was detected */
    int32_t               capacity_pct;   /* 0..100, or -1 if unavailable */
    int64_t               voltage_uv;     /* Microvolts, or -1 if unavailable */
    int64_t               power_uw;       /* Microwatts, or -1 if unavailable */
    kira_battery_status_t status;
    char                  supply_name[KIRA_POWER_NAME_MAX];
    char                  status_text[KIRA_POWER_NAME_MAX];
} kira_battery_info_t;

typedef struct {
    char    name[KIRA_POWER_NAME_MAX];    /* e.g. "thermal_zone0" */
    char    type[KIRA_POWER_NAME_MAX];    /* e.g. "x86_pkg_temp", "acpitz" */
    int32_t temp_mc;                      /* Millidegrees Celsius */
} kira_thermal_zone_t;

typedef struct {
    bool                 available;       /* True if >= 1 thermal_zoneN/temp was read */
    size_t               zone_count;
    kira_thermal_zone_t  zones[KIRA_POWER_MAX_THERMAL_ZONES];
    int32_t              max_temp_mc;     /* Peak temperature across zones, or 0 if unavailable */
    int32_t              avg_temp_mc;     /* Average temperature across zones, or 0 if unavailable */
    kira_thermal_state_t state;
} kira_thermal_info_t;

typedef struct {
    bool     available;                   /* True if cpu0/cpufreq sysfs was readable */
    uint32_t cur_freq_khz;                /* 0 if unavailable */
    uint32_t min_freq_khz;                /* 0 if unavailable */
    uint32_t max_freq_khz;                /* 0 if unavailable */
    char     governor[KIRA_POWER_NAME_MAX];
    char     available_governors[128];
} kira_cpufreq_info_t;

typedef struct {
    kira_power_profile_t profile;
    const char          *target_governor;
    uint8_t              brightness_cap_pct;
    int32_t              thermal_ceiling_mc;
} kira_power_profile_spec_t;

typedef struct {
    char                 sysfs_root[KIRA_POWER_PATH_MAX];
    bool                 fallback_mode;       /* True when running without hardware sysfs nodes */
    kira_battery_info_t  battery;
    kira_thermal_info_t  thermal;
    kira_cpufreq_info_t  cpufreq;

    /* Power profile state machine */
    kira_power_profile_t active_profile;
    kira_power_profile_t requested_profile;
    kira_power_profile_t previous_profile;
    uint32_t             transition_count;
    bool                 governor_applied;    /* True if last governor write to sysfs succeeded */
    bool                 thermal_throttled;   /* True if policy forced step-down due to heat */
    bool                 low_battery_forced;  /* True if policy forced POWER_SAVER due to low battery */
} kira_power_mgr_t;

/* Initialize manager with default "/sys" root (or custom root for testing). */
int  kira_power_init(kira_power_mgr_t *mgr);
int  kira_power_init_with_root(kira_power_mgr_t *mgr, const char *sysfs_root);

/* Probe all subsystems (power_supply, thermal, cpufreq). Returns 0 on success (including graceful fallback). */
int  kira_power_probe_all(kira_power_mgr_t *mgr);
int  kira_power_probe_battery(kira_power_mgr_t *mgr);
int  kira_power_probe_thermal(kira_power_mgr_t *mgr);
int  kira_power_probe_cpufreq(kira_power_mgr_t *mgr);

/* Power profile state machine */
int  kira_power_set_profile(kira_power_mgr_t *mgr, kira_power_profile_t profile);
int  kira_power_evaluate_policy(kira_power_mgr_t *mgr);
kira_power_profile_spec_t kira_power_get_profile_spec(kira_power_profile_t profile);

/* String formatting & parsing helpers */
const char *kira_power_profile_name(kira_power_profile_t profile);
bool        kira_power_profile_from_name(const char *name, kira_power_profile_t *out_profile);
const char *kira_thermal_state_name(kira_thermal_state_t state);
const char *kira_battery_status_name(kira_battery_status_t status);
int         kira_power_format_status(const kira_power_mgr_t *mgr, char *buf, size_t cap);

#endif /* KIRA_POWER_H */
