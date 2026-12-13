/*
 * KiraOS v1.9.0 — System Resource Alert & Health Watchdog Policy Engine
 *
 * Pure C11, 100% self-contained health monitoring policy engine evaluating live
 * system metrics (CPU temperature, RAM usage, free disk space, swap usage, and
 * zombie process count) against warning/critical thresholds with hysteresis,
 * optional sustain debouncing, per-alert cooldown windows, snooze/acknowledge
 * controls, alert history ring buffer, and watchdog staleness detection.
 */

#ifndef KIRA_GUARD_H
#define KIRA_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_GUARD_VERSION          "1.9.0"

/* Return codes */
#define KIRA_GUARD_OK                0
#define KIRA_GUARD_ERR_ARGS         -1
#define KIRA_GUARD_ERR_METRIC       -2
#define KIRA_GUARD_ERR_POLICY       -3
#define KIRA_GUARD_ERR_TIME_REWIND  -4
#define KIRA_GUARD_ERR_BUFFER       -5

/* Limits */
#define KIRA_GUARD_HISTORY_MAX      64U
#define KIRA_GUARD_MSG_MAX          192U

/* Bitmasks for selective metric evaluation in kira_guard_sample_t.valid_mask */
#define KIRA_GUARD_MASK_CPU_TEMP    (1U << 0)
#define KIRA_GUARD_MASK_RAM_USED    (1U << 1)
#define KIRA_GUARD_MASK_DISK_FREE   (1U << 2)
#define KIRA_GUARD_MASK_SWAP_USED   (1U << 3)
#define KIRA_GUARD_MASK_ZOMBIES     (1U << 4)
#define KIRA_GUARD_MASK_ALL         (KIRA_GUARD_MASK_CPU_TEMP  | \
                                     KIRA_GUARD_MASK_RAM_USED  | \
                                     KIRA_GUARD_MASK_DISK_FREE | \
                                     KIRA_GUARD_MASK_SWAP_USED | \
                                     KIRA_GUARD_MASK_ZOMBIES)

/* Built-in default thresholds, hysteresis bands, and cooldown windows */
#define KIRA_GUARD_DEF_CPU_WARN_C         80.0
#define KIRA_GUARD_DEF_CPU_CRIT_C         92.0
#define KIRA_GUARD_DEF_CPU_HYST_C          4.0
#define KIRA_GUARD_DEF_CPU_COOLDOWN_MS    60000ULL

#define KIRA_GUARD_DEF_RAM_WARN_PCT       85.0
#define KIRA_GUARD_DEF_RAM_CRIT_PCT       95.0
#define KIRA_GUARD_DEF_RAM_HYST_PCT        5.0
#define KIRA_GUARD_DEF_RAM_COOLDOWN_MS    60000ULL

#define KIRA_GUARD_DEF_DISK_WARN_MB       2048.0
#define KIRA_GUARD_DEF_DISK_CRIT_MB        512.0
#define KIRA_GUARD_DEF_DISK_HYST_MB        256.0
#define KIRA_GUARD_DEF_DISK_COOLDOWN_MS   120000ULL

#define KIRA_GUARD_DEF_SWAP_WARN_PCT      70.0
#define KIRA_GUARD_DEF_SWAP_CRIT_PCT      90.0
#define KIRA_GUARD_DEF_SWAP_HYST_PCT       5.0
#define KIRA_GUARD_DEF_SWAP_COOLDOWN_MS   90000ULL

#define KIRA_GUARD_DEF_ZOMBIE_WARN_CNT     5.0
#define KIRA_GUARD_DEF_ZOMBIE_CRIT_CNT    20.0
#define KIRA_GUARD_DEF_ZOMBIE_HYST_CNT     2.0
#define KIRA_GUARD_DEF_ZOMBIE_COOLDOWN_MS 60000ULL

#define KIRA_GUARD_DEF_STALE_MS           30000ULL

typedef enum {
    KIRA_GUARD_METRIC_CPU_TEMP_C    = 0,
    KIRA_GUARD_METRIC_RAM_USED_PCT  = 1,
    KIRA_GUARD_METRIC_DISK_FREE_MB  = 2,
    KIRA_GUARD_METRIC_SWAP_USED_PCT = 3,
    KIRA_GUARD_METRIC_ZOMBIE_COUNT  = 4,
    KIRA_GUARD_METRIC_COUNT         = 5
} kira_guard_metric_t;

typedef enum {
    KIRA_GUARD_DIR_HIGH_IS_BAD = 0, /* Trigger when value >= threshold */
    KIRA_GUARD_DIR_LOW_IS_BAD  = 1  /* Trigger when value <= threshold */
} kira_guard_direction_t;

typedef enum {
    KIRA_GUARD_SEV_OK       = 0,
    KIRA_GUARD_SEV_WARNING  = 1,
    KIRA_GUARD_SEV_CRITICAL = 2
} kira_guard_severity_t;

typedef enum {
    KIRA_GUARD_EVENT_NONE        = 0,
    KIRA_GUARD_EVENT_TRIGGERED   = 1, /* OK -> WARNING or OK -> CRITICAL */
    KIRA_GUARD_EVENT_ESCALATED   = 2, /* WARNING -> CRITICAL */
    KIRA_GUARD_EVENT_DEESCALATED = 3, /* CRITICAL -> WARNING */
    KIRA_GUARD_EVENT_REMINDER    = 4, /* Still unhealthy after cooldown elapsed */
    KIRA_GUARD_EVENT_RECOVERED   = 5  /* WARNING/CRITICAL -> OK */
} kira_guard_event_t;

typedef enum {
    KIRA_GUARD_SUPPRESS_NONE         = 0,
    KIRA_GUARD_SUPPRESS_COOLDOWN     = 1,
    KIRA_GUARD_SUPPRESS_SNOOZED      = 2,
    KIRA_GUARD_SUPPRESS_ACKNOWLEDGED = 3,
    KIRA_GUARD_SUPPRESS_DISABLED     = 4
} kira_guard_suppress_reason_t;

/* Per-metric watchdog policy configuration */
typedef struct {
    bool                   enabled;
    kira_guard_direction_t direction;
    double                 warn_threshold;
    double                 crit_threshold;
    double                 hysteresis;
    uint64_t               cooldown_ms;
    uint32_t               sustain_samples; /* Consecutive samples needed to escalate (>= 1) */
    bool                   notify_on_recovery;
    bool                   notify_on_deescalation;
    bool                   repeat_while_active;
    bool                   bypass_cooldown_on_escalation;
} kira_guard_policy_t;

/* Live telemetry sample snapshot */
typedef struct {
    uint64_t timestamp_ms;
    uint32_t valid_mask; /* 0 defaults to KIRA_GUARD_MASK_ALL */
    double   cpu_temp_c;
    double   ram_used_pct;
    double   disk_free_mb;
    double   swap_used_pct;
    uint32_t zombie_count;
} kira_guard_sample_t;

/* Emitted alert record */
typedef struct {
    uint64_t              seq_id;
    uint64_t              timestamp_ms;
    kira_guard_metric_t   metric;
    kira_guard_event_t    event;
    kira_guard_severity_t prev_severity;
    kira_guard_severity_t new_severity;
    double                value;
    double                threshold;
    char                  message[KIRA_GUARD_MSG_MAX];
} kira_guard_alert_t;

/* Per-metric live runtime state */
typedef struct {
    kira_guard_metric_t          metric;
    kira_guard_severity_t        severity;
    bool                         has_sample;
    double                       last_value;
    double                       peak_value; /* Worst observed value (max for high-bad, min for low-bad) */
    uint64_t                     last_sample_ms;
    uint64_t                     state_since_ms;
    uint32_t                     pending_escalate_count;
    kira_guard_severity_t        pending_target_severity;
    bool                         has_notified_alert;
    uint64_t                     last_alert_notify_ms;
    uint64_t                     last_recovery_notify_ms;
    bool                         acknowledged;
    uint64_t                     snooze_until_ms;
    uint64_t                     alerts_emitted;
    uint64_t                     alerts_suppressed;
    kira_guard_suppress_reason_t last_suppress_reason;
} kira_guard_metric_state_t;

/* Output of evaluating a full sample snapshot */
typedef struct {
    uint64_t              timestamp_ms;
    kira_guard_severity_t overall_severity;
    uint32_t              health_score; /* 0..100 */
    size_t                alert_count;
    size_t                suppressed_in_step;
    kira_guard_alert_t    alerts[KIRA_GUARD_METRIC_COUNT];
} kira_guard_eval_result_t;

/* Overall watchdog summary */
typedef struct {
    kira_guard_severity_t overall_severity;
    uint32_t              health_score;
    uint32_t              active_warnings;
    uint32_t              active_criticals;
    uint64_t              eval_count;
    uint64_t              last_eval_ms;
    uint64_t              total_alerts_emitted;
    uint64_t              total_alerts_suppressed;
    bool                  watchdog_stale;
} kira_guard_summary_t;

/* Optional alert notification callback */
typedef void (*kira_guard_alert_cb_t)(const kira_guard_alert_t *alert, void *user_data);

/* Main watchdog policy engine instance */
typedef struct {
    kira_guard_policy_t       policies[KIRA_GUARD_METRIC_COUNT];
    kira_guard_metric_state_t states[KIRA_GUARD_METRIC_COUNT];
    uint64_t                  stale_timeout_ms;
    bool                      has_eval;
    uint64_t                  last_eval_ms;
    uint64_t                  eval_count;
    uint64_t                  next_seq_id;
    uint64_t                  total_alerts_emitted;
    uint64_t                  total_alerts_suppressed;
    kira_guard_alert_cb_t     callback;
    void                     *callback_user_data;
    kira_guard_alert_t        history[KIRA_GUARD_HISTORY_MAX];
    size_t                    history_head;
    size_t                    history_count;
} kira_guard_engine_t;

/* Lifecycle & configuration */
void kira_guard_init(kira_guard_engine_t *engine);
void kira_guard_reset_state(kira_guard_engine_t *engine);
void kira_guard_default_policy(kira_guard_metric_t metric, kira_guard_policy_t *out);
int  kira_guard_set_policy(kira_guard_engine_t *engine,
                           kira_guard_metric_t metric,
                           const kira_guard_policy_t *policy);
int  kira_guard_get_policy(const kira_guard_engine_t *engine,
                           kira_guard_metric_t metric,
                           kira_guard_policy_t *out);
int  kira_guard_set_stale_timeout(kira_guard_engine_t *engine, uint64_t stale_timeout_ms);
int  kira_guard_set_callback(kira_guard_engine_t *engine,
                             kira_guard_alert_cb_t cb,
                             void *user_data);

/* Evaluation APIs */
int kira_guard_evaluate(kira_guard_engine_t *engine,
                        const kira_guard_sample_t *sample,
                        kira_guard_eval_result_t *result);
int kira_guard_evaluate_metric(kira_guard_engine_t *engine,
                               kira_guard_metric_t metric,
                               double value,
                               uint64_t now_ms,
                               bool *out_emitted,
                               kira_guard_alert_t *out_alert);

/* Operator controls (acknowledge / snooze) */
int kira_guard_acknowledge(kira_guard_engine_t *engine, kira_guard_metric_t metric);
int kira_guard_snooze(kira_guard_engine_t *engine,
                      kira_guard_metric_t metric,
                      uint64_t now_ms,
                      uint64_t duration_ms);
int kira_guard_unsnooze(kira_guard_engine_t *engine, kira_guard_metric_t metric);

/* Inspection, watchdog staleness & alert history */
int  kira_guard_get_metric_state(const kira_guard_engine_t *engine,
                                 kira_guard_metric_t metric,
                                 kira_guard_metric_state_t *out);
bool kira_guard_is_stale(const kira_guard_engine_t *engine, uint64_t now_ms);
int  kira_guard_get_summary(const kira_guard_engine_t *engine,
                            uint64_t now_ms,
                            kira_guard_summary_t *out);
size_t kira_guard_get_history(const kira_guard_engine_t *engine,
                              kira_guard_alert_t *out_alerts,
                              size_t max_alerts);

/* Formatting & string helpers */
int kira_guard_format_report(const kira_guard_engine_t *engine,
                             uint64_t now_ms,
                             char *buf,
                             size_t buf_size);
int kira_guard_format_json(const kira_guard_engine_t *engine,
                           uint64_t now_ms,
                           char *buf,
                           size_t buf_size);

const char *kira_guard_metric_name(kira_guard_metric_t metric);
const char *kira_guard_metric_unit(kira_guard_metric_t metric);
const char *kira_guard_severity_str(kira_guard_severity_t sev);
const char *kira_guard_event_str(kira_guard_event_t ev);
const char *kira_guard_suppress_str(kira_guard_suppress_reason_t reason);
const char *kira_guard_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GUARD_H */
