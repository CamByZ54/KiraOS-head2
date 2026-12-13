#ifndef KIRA_SECCOMP_AUDIT_H
#define KIRA_SECCOMP_AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Q6 Kira-SeccompAudit (trimmed Wave 31):
 * Pure C11, zero heap, 32 service slots, <= 3,136 B BSS footprint.
 * Always emits raw numeric syscall=%d in structured log records (no name tables).
 */

#define KIRA_SA_MAGIC                0x4B534136u /* "KSA6" */
#define KIRA_SA_MAX_SLOTS            32u
#define KIRA_SA_SVC_NAME_LEN         32u
#define KIRA_SA_COMM_LEN             20u
#define KIRA_SA_LOG_LINE_LEN         160u
#define KIRA_SA_MAX_KMSG_LINE        512u

#define KIRA_SA_DEFAULT_WINDOW_MS    60000u
#define KIRA_SA_DEFAULT_WARN_THRESH  2u
#define KIRA_SA_DEFAULT_QUAR_THRESH  5u
#define KIRA_SA_DEFAULT_RATELIMIT_MS 1000u
#define KIRA_SA_DEFAULT_POLL_BUDGET  16u

typedef enum {
    KIRA_SA_STATE_OK = 0,
    KIRA_SA_STATE_WARN = 1,
    KIRA_SA_STATE_QUARANTINED = 2
} kira_sa_state_t;

typedef struct {
    int32_t  pid;
    uint32_t uid;
    int32_t  syscall_nr;
    int32_t  sig;
    uint32_t arch;
    uint32_t code;
    bool     from_sigsys;
    bool     force_logged;
    char     comm[KIRA_SA_COMM_LEN];
} kira_sa_event_t;

typedef void (*kira_sa_log_fn)(const char *line,
                               const kira_sa_event_t *ev,
                               kira_sa_state_t state,
                               bool force_logged,
                               void *ctx);

typedef const char *(*kira_sa_pid_resolver_fn)(pid_t pid, void *ctx);

typedef struct {
    char     svc_name[KIRA_SA_SVC_NAME_LEN]; /* 0..31  */
    uint64_t window_start_ms;                /* 32..39 */
    uint64_t last_viol_ms;                   /* 40..47 */
    uint64_t last_log_ms;                    /* 48..55 */
    uint32_t window_count;                   /* 56..59 */
    uint32_t total_count;                    /* 60..63 */
    int32_t  last_syscall;                   /* 64..67 */
    int32_t  last_pid;                       /* 68..71 */
    uint16_t last_sig;                       /* 72..73 */
    uint8_t  state;                          /* 74     */
    uint8_t  in_use;                         /* 75     */
    uint8_t  last_force_logged;              /* 76     */
    uint8_t  reserved[3];                    /* 77..79 */
} kira_sa_slot_t;

typedef struct {
    uint32_t        magic;
    uint32_t        window_ms;
    uint32_t        warn_threshold;
    uint32_t        quarantine_threshold;
    uint32_t        rate_limit_ms;
    uint32_t        active_slots;
    uint64_t        total_events;
    uint64_t        total_kmsg_events;
    uint64_t        total_sigsys_events;
    uint64_t        total_quarantines;
    uint64_t        total_epipe_recoveries;
    uint64_t        total_parse_errors;
    uint64_t        total_logs_emitted;
    uint64_t        total_logs_suppressed;
    uint64_t        total_force_logs;
    kira_sa_log_fn  log_cb;
    void           *log_ctx;
    char            last_log_line[KIRA_SA_LOG_LINE_LEN];
    kira_sa_slot_t  slots[KIRA_SA_MAX_SLOTS];
} kira_sa_t;

_Static_assert(sizeof(kira_sa_slot_t) == 80u,
               "kira_sa_slot_t must remain 80 B");
_Static_assert(sizeof(kira_sa_t) <= 3136,
               "Kira-SeccompAudit BSS cap");

/* Initialize audit state (0 for any threshold/window uses defaults). */
void kira_sa_init(kira_sa_t *sa,
                  uint32_t window_ms,
                  uint32_t warn_threshold,
                  uint32_t quarantine_threshold,
                  uint32_t rate_limit_ms);

/* Attach an optional structured log callback (NULL disables callback). */
void kira_sa_set_log_cb(kira_sa_t *sa, kira_sa_log_fn cb, void *ctx);

/*
 * Parse a /dev/kmsg AUDIT_SECCOMP (type=1326) line into *out using bounded
 * manual integer parsing (zero UB).
 * Returns 0 on success, -ENOENT for non-seccomp lines, -EINVAL on malformed input.
 */
int kira_sa_parse_kmsg_line(const char *line, size_t len, kira_sa_event_t *out);

/*
 * Record a seccomp violation for svc_name, updating sliding window and breaker.
 * Forces log emission (ev->force_logged = true, raw syscall=%d) on breaker trip
 * even when the per-service rate limiter is active.
 * Returns 1 if quarantine breaker tripped on this event, 0 otherwise, <0 on error.
 */
int kira_sa_record_event(kira_sa_t *sa,
                         const char *svc_name,
                         kira_sa_event_t *ev,
                         uint64_t now_ms);

/*
 * Non-blocking /dev/kmsg drainer. Explicitly recovers from -EPIPE (ring wrap)
 * without stalling or closing kmsg_fd. Returns number of seccomp events ingested
 * (>= 0) or negative errno on fatal fd/argument error.
 */
int kira_sa_poll_kmsg_fd(kira_sa_t *sa,
                         int kmsg_fd,
                         uint64_t now_ms,
                         kira_sa_pid_resolver_fn resolver,
                         void *resolver_ctx,
                         uint32_t max_records);

/*
 * Child-reaper waitpid hook: checks WIFSIGNALED(wait_status) && WTERMSIG == SIGSYS.
 * Returns 1 if quarantine breaker tripped, 0 if ignored or non-tripping, <0 on error.
 */
int kira_sa_on_waitpid_status(kira_sa_t *sa,
                              const char *svc_name,
                              pid_t pid,
                              int wait_status,
                              uint64_t now_ms);

kira_sa_state_t kira_sa_get_state(const kira_sa_t *sa, const char *svc_name);
bool kira_sa_is_quarantined(const kira_sa_t *sa, const char *svc_name);
int kira_sa_clear_quarantine(kira_sa_t *sa, const char *svc_name);

/* Self-contained unit test suite; returns 0 on PASS, <0 on failure. */
int kira_sa_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SECCOMP_AUDIT_H */
