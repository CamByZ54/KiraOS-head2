/*
 * kira_svc.h — KiraOS v0.6.0 Native Service Supervisor & Watchdog Engine
 *
 * Pure C11 + POSIX process supervisor for kira-init (PID 1).
 * Manages a static service registry, spawns real child processes via
 * fork()/execv(), reaps exited children non-blockingly via waitpid(WNOHANG),
 * computes exponential restart backoff, and cleanly stops services via SIGTERM.
 */
#ifndef KIRA_SVC_H
#define KIRA_SVC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define KIRA_SVC_MAX_SERVICES          32
#define KIRA_SVC_NAME_MAX              64
#define KIRA_SVC_PATH_MAX              256
#define KIRA_SVC_MAX_ARGS              16
#define KIRA_SVC_ARG_MAX               128

#define KIRA_SVC_DEFAULT_BACKOFF_BASE_MS  100u
#define KIRA_SVC_DEFAULT_BACKOFF_MAX_MS   30000u
#define KIRA_SVC_DEFAULT_MAX_RESTARTS     5u
#define KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS  2000u
#define KIRA_SVC_MAX_BACKOFF_SHIFT        31u
#define KIRA_SVC_BURST_MAX                5u
#define KIRA_SVC_BURST_WINDOW_MS          10000u

typedef enum {
    KIRA_SVC_STOPPED = 0,
    KIRA_SVC_RUNNING = 1,
    KIRA_SVC_BACKOFF = 2,
    KIRA_SVC_FAILED  = 3
} kira_svc_state_t;

typedef enum {
    KIRA_SVC_RESTART_NEVER      = 0,
    KIRA_SVC_RESTART_ON_FAILURE = 1,
    KIRA_SVC_RESTART_ALWAYS     = 2
} kira_svc_restart_policy_t;

/*
 * Configuration used to register a service in the supervisor registry.
 * - argv may be NULL; if NULL, defaults to { binary, NULL }.
 * - If argv is non-NULL, it must be NULL-terminated (argv[0] is typically binary).
 * - backoff_base_ms / backoff_max_ms default to KIRA_SVC_DEFAULT_* when 0.
 * - max_restarts == 0 means unlimited restarts.
 */
typedef struct {
    const char                *name;
    const char                *binary;
    const char *const         *argv;
    kira_svc_restart_policy_t  restart_policy;
    uint32_t                   max_restarts;
    uint32_t                   backoff_base_ms;
    uint32_t                   backoff_max_ms;
    bool                       critical;
} kira_svc_config_t;

typedef struct {
    char                       name[KIRA_SVC_NAME_MAX];
    char                       binary[KIRA_SVC_PATH_MAX];
    char                       argv[KIRA_SVC_MAX_ARGS][KIRA_SVC_ARG_MAX];
    size_t                     argc;

    kira_svc_restart_policy_t  restart_policy;
    bool                       critical;

    pid_t                      pid;
    kira_svc_state_t           state;
    bool                       stop_requested;

    uint32_t                   restart_count;
    uint32_t                   max_restarts;
    uint32_t                   backoff_base_ms;
    uint32_t                   backoff_max_ms;
    uint32_t                   backoff_delay_ms;

    uint64_t                   last_start_ms;
    uint64_t                   last_exit_ms;
    uint64_t                   next_restart_ms;

    int                        last_exit_code;
    int                        last_term_signal;
    uint32_t                   dep_mask, watchdog_ms;
    uint64_t                   burst_ts[KIRA_SVC_BURST_MAX], last_ping_ms;
    int                        listen_fd, pidfd;
    uint8_t                    burst_len;
    bool                       approved;
} kira_svc_t;

typedef struct {
    kira_svc_t  services[KIRA_SVC_MAX_SERVICES];
    size_t      count;

    uint64_t    total_spawns;
    uint64_t    total_reaps;
    uint64_t    total_restarts;
    uint64_t    total_stops;
    uint32_t    lkg_generation;
    bool        lkg_reached;
} kira_svc_supervisor_t;

/* Initializes a supervisor instance to a clean empty state. */
void kira_svc_init(kira_svc_supervisor_t *sup);

/*
 * Validates a service name.
 * Rejects NULL/empty names, '/', '\\', '.', '..', control chars (< 0x20 or 0x7F),
 * and names of length >= KIRA_SVC_NAME_MAX.
 * Returns 0 if valid, -EINVAL for invalid syntax/characters, or -ENAMETOOLONG.
 */
int kira_svc_validate_name(const char *name);

/*
 * Registers a service in the supervisor.
 * Returns service index (>= 0) on success, or a negative errno-style error code
 * (-EINVAL, -EEXIST, -ENOSPC, -ENAMETOOLONG, -E2BIG).
 */
int kira_svc_register(kira_svc_supervisor_t *sup, const kira_svc_config_t *cfg);

/* Finds a registered service by name. Returns index (>= 0) or -1 if not found. */
int kira_svc_find(const kira_svc_supervisor_t *sup, const char *name);

/* Returns a read-only pointer to service `idx`, or NULL if out of range. */
const kira_svc_t *kira_svc_get(const kira_svc_supervisor_t *sup, int idx);

/*
 * Returns current monotonic clock timestamp in milliseconds.
 */
uint64_t kira_svc_now_ms(void);

/*
 * Computes exponential backoff delay in milliseconds:
 *   restart_count == 0 -> 0
 *   restart_count >= 1 -> min(base_ms * 2^(restart_count - 1), max_ms)
 * Overflow-safe for arbitrary restart_count values.
 */
uint32_t kira_svc_calc_backoff_ms(uint32_t base_ms, uint32_t max_ms, uint32_t restart_count);

/*
 * Spawns the registered service at `idx` using fork() + execv().
 * Returns 0 on success, or a negative errno-style error code on failure.
 */
int kira_svc_start(kira_svc_supervisor_t *sup, int idx);

/*
 * Starts all services currently in KIRA_SVC_STOPPED state.
 * Returns number of services started (>= 0), or negative error if sup == NULL.
 */
int kira_svc_start_all(kira_svc_supervisor_t *sup);

/*
 * Reaps all exited child processes non-blockingly using waitpid(-1, &status, WNOHANG).
 * Updates service state (STOPPED / BACKOFF / FAILED), exit status, and backoff schedule.
 * Returns number of child processes reaped (>= 0), or -EINVAL if sup == NULL.
 */
int kira_svc_reap(kira_svc_supervisor_t *sup, uint64_t now_ms);

/*
 * Watchdog tick:
 *   1. Reaps exited children via kira_svc_reap().
 *   2. Respawns any service in KIRA_SVC_BACKOFF whose next_restart_ms <= now_ms.
 * Returns total number of reaped + restarted events (>= 0), or -EINVAL if sup == NULL.
 */
int kira_svc_tick(kira_svc_supervisor_t *sup, uint64_t now_ms);

/*
 * Cleanly stops service `idx`:
 *   - Sends SIGTERM to a running child and polls waitpid(WNOHANG) up to timeout_ms.
 *   - Escalates to SIGKILL if the child does not exit within timeout_ms.
 *   - Cancels pending restarts for services in BACKOFF state.
 * Returns 0 on success, or negative errno-style error code.
 */
int kira_svc_stop(kira_svc_supervisor_t *sup, int idx, uint32_t timeout_ms);

/*
 * Cleanly stops all running or backing-off services.
 * Returns 0 on success, or negative errno-style error code if any stop failed.
 */
int kira_svc_stop_all(kira_svc_supervisor_t *sup, uint32_t timeout_ms);

/* Returns human-readable string names for states and restart policies. */
const char *kira_svc_state_str(kira_svc_state_t state);
const char *kira_svc_policy_str(kira_svc_restart_policy_t policy);

int kira_svc_topo_validate(const kira_svc_supervisor_t *sup);
int kira_svc_burst_record(kira_svc_t *svc, uint64_t now_ms);
int kira_svc_watchdog_ping(kira_svc_supervisor_t *sup, int idx, uint64_t now_ms, const char *lkg_path);
int kira_svc_sock_bind(kira_svc_supervisor_t *sup, int idx, const char *sock_path);
int kira_svc_sock_activate(kira_svc_supervisor_t *sup, int idx, int timeout_ms, char *env_out, size_t env_cap);
int kira_svc_sock_rearm(kira_svc_supervisor_t *sup, int idx, const char *notify_msg);
int kira_svc_w48_selftest(void);
#endif /* KIRA_SVC_H */
