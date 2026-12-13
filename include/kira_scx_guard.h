#ifndef KIRA_SCX_GUARD_H
#define KIRA_SCX_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N127 Kira-ScxGuard: Linux 6.12+/7.0 sched_ext (scx_lavd) RSS-leak &
 * spinloop watchdog state machine with hysteresis recovery, deterministic
 * automatic fallback to kernel EEVDF (KIRA_SCX_FALLBACK_EEVDF), and safe
 * bounded /sys/kernel/sched_ext/state parsing.
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_SCX_DEFAULT_MAX_RSS_BYTES       (64u * 1024u * 1024u) /* 64 MiB ceiling */
#define KIRA_SCX_DEFAULT_MAX_RSS_DELTA_BYTES (8u * 1024u * 1024u)  /* 8 MiB/window */
#define KIRA_SCX_DEFAULT_MAX_RSS_GROWTH_TICKS 3u
#define KIRA_SCX_DEFAULT_SPIN_CPU_PERMILLE   950u                  /* 95.0% single-core */
#define KIRA_SCX_DEFAULT_MAX_SPIN_TICKS      5u
#define KIRA_SCX_DEFAULT_RECOVERY_TICKS      6u
#define KIRA_SCX_DEFAULT_MAX_COOLDOWN_TICKS  48u
#define KIRA_SCX_DEFAULT_MAX_FLAPS           5u
#define KIRA_SCX_SYSFS_MAX_LEN               64u

typedef enum {
    KIRA_SCX_OK = 0,
    KIRA_SCX_ERR_ARG = -1,
    KIRA_SCX_ERR_MALFORMED = -2,
    KIRA_SCX_ERR_IO = -3,
    KIRA_SCX_ERR_BUF_SMALL = -4
} kira_scx_rc_t;

typedef enum {
    KIRA_SCX_SYSFS_INVALID = 0,
    KIRA_SCX_SYSFS_DISABLED,
    KIRA_SCX_SYSFS_ENABLING,
    KIRA_SCX_SYSFS_ENABLED,
    KIRA_SCX_SYSFS_DISABLING
} kira_scx_sysfs_state_t;

typedef enum {
    KIRA_SCX_STATE_IDLE = 0,
    KIRA_SCX_STATE_HEALTHY,
    KIRA_SCX_STATE_WARN,
    KIRA_SCX_STATE_FALLBACK_EEVDF
} kira_scx_guard_state_t;

typedef enum {
    KIRA_SCX_ACTION_NONE = 0,
    KIRA_SCX_ACTION_KEEP_SCX,
    KIRA_SCX_ACTION_WARN,
    KIRA_SCX_FALLBACK_EEVDF,
    KIRA_SCX_ACTION_ALLOW_REENABLE
} kira_scx_action_t;

typedef enum {
    KIRA_SCX_REASON_NONE = 0,
    KIRA_SCX_REASON_RSS_CEILING,
    KIRA_SCX_REASON_RSS_LEAK_DELTA,
    KIRA_SCX_REASON_SPINLOOP_STALL,
    KIRA_SCX_REASON_FLAP_LOCKOUT
} kira_scx_reason_t;

typedef struct {
    uint64_t max_rss_bytes;
    uint64_t max_rss_delta_bytes;
    uint32_t max_rss_growth_ticks;
    uint32_t spin_cpu_permille;
    uint32_t max_spin_ticks;
    uint32_t recovery_ticks;
    uint32_t max_cooldown_ticks;
    uint32_t max_flaps_before_lockout; /* 0 = no permanent latch */
} kira_scx_guard_cfg_t;

typedef struct {
    uint64_t               timestamp_ms;
    uint64_t               rss_bytes;
    uint32_t               cpu_permille;     /* 0..1000 */
    uint32_t               dispatch_delta;   /* 0 indicates stall when CPU is pegged */
    kira_scx_sysfs_state_t sysfs_state;
} kira_scx_sample_t;

typedef struct {
    kira_scx_guard_cfg_t   cfg;
    kira_scx_guard_state_t state;
    kira_scx_reason_t      last_reason;
    uint64_t               last_timestamp_ms;
    uint64_t               prev_rss_bytes;
    uint64_t               last_rss_delta;
    uint32_t               rss_growth_streak;
    uint32_t               spin_streak;
    uint32_t               healthy_streak;
    uint32_t               cooldown_target;
    uint32_t               trip_count;
    bool                   has_prev_sample;
    bool                   latched_eevdf;
} kira_scx_guard_t;

/* Populate default production configuration (64 MiB RSS cap, 95% spinloop guard). */
void kira_scx_guard_default_cfg(kira_scx_guard_cfg_t *cfg);

/* Initialize watchdog state machine with optional custom config (NULL -> defaults). */
int kira_scx_guard_init(kira_scx_guard_t *g, const kira_scx_guard_cfg_t *cfg);

/* Reset runtime counters and clear any flap-storm EEVDF latch while preserving config. */
void kira_scx_guard_reset(kira_scx_guard_t *g);

/* Step the watchdog state machine with a new telemetry sample. */
int kira_scx_guard_step(kira_scx_guard_t *g,
                        const kira_scx_sample_t *sample,
                        kira_scx_action_t *out_action);

/* Safe bounded in-memory parser for /sys/kernel/sched_ext/state contents. */
int kira_scx_parse_sysfs_state(const char *buf,
                               size_t len,
                               kira_scx_sysfs_state_t *out_state);

/* Read and parse <sys_root>/kernel/sched_ext/state safely (O_NOFOLLOW|O_CLOEXEC). */
int kira_scx_guard_read_sysfs(const char *sys_root,
                              kira_scx_sysfs_state_t *out_state);

/* Format deterministic fallback command/status JSON for kira-ctl. */
int kira_scx_guard_format_fallback(const kira_scx_guard_t *g,
                                   char *buf,
                                   size_t buf_sz);

/* Built-in selftest (returns 0 on pass). */
int kira_scx_guard_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SCX_GUARD_H */
