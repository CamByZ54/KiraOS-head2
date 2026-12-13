#ifndef KIRA_ACPI_H
#define KIRA_ACPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default Linux sysfs/procfs ACPI paths */
#define KIRA_ACPI_DEFAULT_LID_DIR          "/proc/acpi/button/lid"
#define KIRA_ACPI_DEFAULT_POWER_STATE_PATH "/sys/power/state"
#define KIRA_ACPI_DEFAULT_SYS_POWER_DIR    "/sys/power"
#define KIRA_ACPI_DEFAULT_WAKEUP_COUNT_PATH "/sys/power/wakeup_count"

/* Fixed buffer limits */
#define KIRA_ACPI_PATH_MAX                 256U
#define KIRA_ACPI_LID_NAME_MAX             64U
#define KIRA_ACPI_INHIBITOR_MAX            16U
#define KIRA_ACPI_INHIBITOR_NAME_MAX       32U

/* Sentinel battery percentage when unavailable */
#define KIRA_ACPI_BATTERY_UNKNOWN          0xFFU

/* Default policy parameters */
#define KIRA_ACPI_DEFAULT_CRITICAL_BAT_PCT 5U
#define KIRA_ACPI_DEFAULT_LID_DEBOUNCE_MS  250U

/* Return codes */
typedef enum {
    KIRA_ACPI_OK              =  0,
    KIRA_ACPI_ERR_INVALID_ARG = -1,
    KIRA_ACPI_ERR_IO          = -2,
    KIRA_ACPI_ERR_PARSE       = -3,
    KIRA_ACPI_ERR_NOT_FOUND   = -4,
    KIRA_ACPI_ERR_UNSUPPORTED = -5,
    KIRA_ACPI_ERR_FULL        = -6
} kira_acpi_err_t;

/* Lid switch physical state parsed from /proc/acpi/button/lid/<dev>/state */
typedef enum {
    KIRA_ACPI_LID_UNKNOWN = 0,
    KIRA_ACPI_LID_OPEN    = 1,
    KIRA_ACPI_LID_CLOSED  = 2
} kira_acpi_lid_state_t;

/* Bitmask capabilities parsed from /sys/power/state */
typedef enum {
    KIRA_ACPI_SLEEP_CAP_NONE    = 0U,
    KIRA_ACPI_SLEEP_CAP_FREEZE  = (1U << 0), /* S0ix / suspend-to-idle */
    KIRA_ACPI_SLEEP_CAP_STANDBY = (1U << 1), /* S1 / power-on suspend */
    KIRA_ACPI_SLEEP_CAP_MEM     = (1U << 2), /* S3 / suspend-to-RAM */
    KIRA_ACPI_SLEEP_CAP_DISK    = (1U << 3)  /* S4 / hibernate-to-disk */
} kira_acpi_sleep_cap_t;

/* Active /sys/power/mem_sleep mode (RFC-W13 S0ix telemetry) */
typedef enum {
    KIRA_ACPI_MEM_SLEEP_UNKNOWN = 0,
    KIRA_ACPI_MEM_SLEEP_S2IDLE  = 1,
    KIRA_ACPI_MEM_SLEEP_SHALLOW = 2,
    KIRA_ACPI_MEM_SLEEP_DEEP    = 3
} kira_acpi_mem_sleep_t;

/* Bitmask of supported /sys/power/mem_sleep modes */
typedef enum {
    KIRA_ACPI_MEM_SLEEP_MASK_NONE    = 0U,
    KIRA_ACPI_MEM_SLEEP_MASK_S2IDLE  = (1U << 0),
    KIRA_ACPI_MEM_SLEEP_MASK_SHALLOW = (1U << 1),
    KIRA_ACPI_MEM_SLEEP_MASK_DEEP    = (1U << 2)
} kira_acpi_mem_sleep_mask_t;

/* S0ix / mem_sleep and suspend_stats telemetry snapshot from /sys/power */
typedef struct {
    uint32_t              supported_mask;
    kira_acpi_mem_sleep_t active;
    uint64_t              suspend_success_count;
    uint64_t              suspend_fail_count;
} kira_acpi_s0ix_telemetry_t;

/* Concrete kernel sleep state token to write to /sys/power/state */
typedef enum {
    KIRA_ACPI_SLEEP_NONE    = 0,
    KIRA_ACPI_SLEEP_FREEZE  = 1,
    KIRA_ACPI_SLEEP_STANDBY = 2,
    KIRA_ACPI_SLEEP_MEM     = 3,
    KIRA_ACPI_SLEEP_DISK    = 4
} kira_acpi_sleep_target_t;

/* Policy action evaluated for lid switch or power/sleep buttons */
typedef enum {
    KIRA_ACPI_ACTION_IGNORE    = 0,
    KIRA_ACPI_ACTION_LOCK      = 1,
    KIRA_ACPI_ACTION_SUSPEND   = 2,
    KIRA_ACPI_ACTION_HIBERNATE = 3,
    KIRA_ACPI_ACTION_POWEROFF  = 4
} kira_acpi_action_t;

/* Input ACPI hardware event */
typedef enum {
    KIRA_ACPI_EVENT_NONE               = 0,
    KIRA_ACPI_EVENT_LID_CLOSE          = 1,
    KIRA_ACPI_EVENT_LID_OPEN           = 2,
    KIRA_ACPI_EVENT_POWER_BUTTON_SHORT = 3,
    KIRA_ACPI_EVENT_POWER_BUTTON_LONG  = 4,
    KIRA_ACPI_EVENT_SLEEP_BUTTON       = 5
} kira_acpi_event_t;

/* Active power supply source */
typedef enum {
    KIRA_ACPI_POWER_BATTERY = 0,
    KIRA_ACPI_POWER_AC      = 1
} kira_acpi_power_source_t;

/* Power profile for event-driven amd-pstate/HWP EPP & ACPI platform_profile policy */
typedef enum {
    KIRA_PWR_LOW_POWER   = 0,
    KIRA_PWR_BALANCED    = 1,
    KIRA_PWR_PERFORMANCE = 2
} kira_pwr_profile_t;

/* Structured explanation for a policy decision */
typedef enum {
    KIRA_ACPI_REASON_DEFAULT_POLICY            = 0,
    KIRA_ACPI_REASON_DOCKED_EXTERNAL_DISPLAY   = 1,
    KIRA_ACPI_REASON_INHIBITED                 = 2,
    KIRA_ACPI_REASON_SLEEP_UNSUPPORTED_FALLBACK = 3,
    KIRA_ACPI_REASON_CRITICAL_BATTERY_OVERRIDE = 4,
    KIRA_ACPI_REASON_LID_OPEN_WAKE             = 5,
    KIRA_ACPI_REASON_DEBOUNCED                 = 6
} kira_acpi_policy_reason_t;

/* Configurable filesystem paths for live procfs/sysfs or test fixtures */
typedef struct {
    char lid_dir[KIRA_ACPI_PATH_MAX];          /* Scans <lid_dir>/<dev>/state */
    char lid_state_file[KIRA_ACPI_PATH_MAX];   /* Optional direct state file override */
    char power_state_path[KIRA_ACPI_PATH_MAX]; /* Path to /sys/power/state */
} kira_acpi_paths_t;

/* Policy configuration */
typedef struct {
    kira_acpi_action_t lid_close_on_battery;
    kira_acpi_action_t lid_close_on_ac;
    kira_acpi_action_t lid_close_when_docked;
    kira_acpi_action_t power_button_short;
    kira_acpi_action_t power_button_long;
    kira_acpi_action_t sleep_button;

    bool     ignore_lid_when_external_display;     /* Apply lid_close_when_docked */
    bool     require_dock_for_external_ignore;     /* Require both docked & ext display */
    bool     lock_on_lid_open;                     /* Emit LOCK when lid opens */
    bool     lock_before_sleep;                    /* Signal lock prior to SUSPEND/HIBERNATE */
    bool     fallback_to_lock_if_sleep_unsupported;/* Fallback to LOCK if state missing */
    bool     prefer_mem_over_freeze;               /* Prefer S3 mem over S0ix freeze */
    uint8_t  critical_battery_pct;                 /* Upgrade SUSPEND->HIBERNATE at <= pct */
    uint32_t lid_debounce_ms;                      /* Suppress rapid lid bounce in ms */
} kira_acpi_policy_t;

/* Runtime system environment evaluated alongside an ACPI event */
typedef struct {
    kira_acpi_power_source_t power_source;
    bool                     docked;
    bool                     external_display_connected;
    uint8_t                  battery_pct;       /* 0..100 or KIRA_ACPI_BATTERY_UNKNOWN */
    bool                     inhibit_lid_switch;
    bool                     inhibit_sleep;
    uint64_t                 timestamp_ms;      /* Monotonic timestamp for debounce */
} kira_acpi_env_t;

/* Discovered lid switch metadata */
typedef struct {
    kira_acpi_lid_state_t state;
    char                  device_name[KIRA_ACPI_LID_NAME_MAX];
    char                  resolved_path[KIRA_ACPI_PATH_MAX];
} kira_acpi_lid_info_t;

/* Result of evaluating an ACPI event against policy and kernel capabilities */
typedef struct {
    kira_acpi_event_t         event;
    kira_acpi_action_t        requested_action;
    kira_acpi_action_t        effective_action;
    kira_acpi_sleep_target_t  sleep_target;
    bool                      should_lock_first;
    kira_acpi_policy_reason_t reason;
} kira_acpi_decision_t;

/* Stateful ACPI Lid Switch & Sleep-State Policy Manager */
typedef struct {
    kira_acpi_paths_t    paths;
    kira_acpi_policy_t   policy;
    kira_acpi_lid_info_t lid;
    uint32_t             sleep_caps;
    bool                 sleep_caps_loaded;

    uint64_t             last_lid_change_ms;
    bool                 has_last_lid_change;

    uint32_t             inhibitor_count;
    char                 inhibitors[KIRA_ACPI_INHIBITOR_MAX][KIRA_ACPI_INHIBITOR_NAME_MAX];

    uint64_t             total_lid_closes;
    uint64_t             total_lid_opens;
    uint64_t             total_suspends;
    uint64_t             total_hibernates;
    uint64_t             total_locks;
    uint64_t             total_ignores;
    uint64_t             total_poweroffs;
} kira_acpi_manager_t;

/* Default struct initializers */
void kira_acpi_paths_default(kira_acpi_paths_t *paths);
void kira_acpi_policy_default(kira_acpi_policy_t *policy);
void kira_acpi_env_default(kira_acpi_env_t *env);

/* Manager lifecycle */
int  kira_acpi_manager_init(kira_acpi_manager_t *mgr,
                            const kira_acpi_paths_t *paths,
                            const kira_acpi_policy_t *policy);
void kira_acpi_set_sleep_caps(kira_acpi_manager_t *mgr, uint32_t sleep_caps);

/* Pure string parsers */
int kira_acpi_parse_lid_state_str(const char *text, kira_acpi_lid_state_t *out_state);
int kira_acpi_parse_power_states_str(const char *text, uint32_t *out_caps);
int kira_acpi_parse_mem_sleep_str(const char *text,
                                  uint32_t *out_mask,
                                  kira_acpi_mem_sleep_t *out_active);

/* Filesystem readers & writers (respect configurable paths) */
int kira_acpi_read_lid_state_file(const char *state_file_path,
                                  kira_acpi_lid_state_t *out_state);
int kira_acpi_read_lid_dir(const char *lid_dir, kira_acpi_lid_info_t *out_info);
int kira_acpi_read_power_states(const char *power_state_path, uint32_t *out_caps);
int kira_acpi_write_power_state(const char *power_state_path,
                                kira_acpi_sleep_target_t target);
int kira_acpi_read_s0ix_telemetry(const char *sys_power_dir,
                                  kira_acpi_s0ix_telemetry_t *out_tel);
int kira_acpi_write_wakeup_count(const char *wakeup_count_path, uint64_t count);
bool kira_acpi_s4_precondition_ok(const char *sys_power_dir,
                                  bool swap_dm_crypt,
                                  bool lockdown_active);

/* Manager refresh, polling & policy evaluation */
int kira_acpi_refresh(kira_acpi_manager_t *mgr);
int kira_acpi_poll_lid(kira_acpi_manager_t *mgr,
                       const kira_acpi_env_t *env,
                       kira_acpi_decision_t *out_decision);
int kira_acpi_evaluate_event(kira_acpi_manager_t *mgr,
                             kira_acpi_event_t event,
                             const kira_acpi_env_t *env,
                             kira_acpi_decision_t *out_decision);

/* Sleep target selection */
kira_acpi_sleep_target_t kira_acpi_select_sleep_target(kira_acpi_action_t action,
                                                       uint32_t sleep_caps,
                                                       bool prefer_mem_over_freeze);

/* Sleep / lid inhibitor management */
int      kira_acpi_add_inhibitor(kira_acpi_manager_t *mgr, const char *name);
int      kira_acpi_remove_inhibitor(kira_acpi_manager_t *mgr, const char *name);
uint32_t kira_acpi_inhibitor_count(const kira_acpi_manager_t *mgr);

/* Human-readable string helpers */
const char *kira_acpi_lid_state_str(kira_acpi_lid_state_t state);
const char *kira_acpi_sleep_target_str(kira_acpi_sleep_target_t target);
const char *kira_acpi_mem_sleep_str(kira_acpi_mem_sleep_t mode);
const char *kira_acpi_action_str(kira_acpi_action_t action);
const char *kira_acpi_event_str(kira_acpi_event_t event);
const char *kira_acpi_reason_str(kira_acpi_policy_reason_t reason);

/* Event-driven amd-pstate/HWP EPP & ACPI platform_profile policy (no raw PWM writes) */
const char *kira_acpi_epp_for_profile(kira_pwr_profile_t profile, int on_ac_power);
const char *kira_acpi_platform_profile_str(kira_pwr_profile_t profile);
int         kira_acpi_validate_epp_str(const char *epp);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ACPI_H */
