#ifndef KIRA_CRON_H
#define KIRA_CRON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/*
 * KiraOS v0.8.0 Zero-Systemd Cron & Timer Scheduler Engine
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Provides:
 *   - Standard 5-field cron expression parser (minute, hour, dom, month, dow)
 *     supporting '*', '* /n', 'a-b', 'a-b/n', 'a,b,c', single values,
 *     Sunday alias (0 or 7), and common @-macros (@hourly, @daily, etc.)
 *   - Strict Vixie-cron matching semantics via kira_cron_matches()
 *   - Fast field-jumping next-fire UTC timestamp & struct tm calculation
 *   - Bounded static scheduled job table supporting cron jobs, periodic
 *     interval timers, and one-shot timers with tick-based dispatch
 */

#define KIRA_CRON_MAX_JOBS          64U
#define KIRA_CRON_NAME_MAX          64U
#define KIRA_CRON_CMD_MAX           256U
#define KIRA_CRON_EXPR_MAX          128U
#define KIRA_CRON_MAX_SEARCH_YEARS  100

/* Status / error codes */
#define KIRA_CRON_OK                0
#define KIRA_CRON_ERR_ARGS         -1
#define KIRA_CRON_ERR_SYNTAX       -2
#define KIRA_CRON_ERR_RANGE        -3
#define KIRA_CRON_ERR_NO_MATCH     -4
#define KIRA_CRON_ERR_FULL         -5
#define KIRA_CRON_ERR_NOT_FOUND    -6
#define KIRA_CRON_ERR_DUPLICATE    -7
#define KIRA_CRON_ERR_EMPTY        -8

/* Parsed 5-field cron expression (bitmask representation) */
typedef struct {
    uint64_t minutes;       /* bits 0..59 */
    uint32_t hours;         /* bits 0..23 */
    uint32_t dom;           /* bits 1..31 */
    uint16_t months;        /* bits 1..12 */
    uint8_t  dow;           /* bits 0..6 (0 = Sunday .. 6 = Saturday) */
    bool     dom_wildcard;  /* true if DOM field was unrestricted '*' */
    bool     dow_wildcard;  /* true if DOW field was unrestricted '*' */
} kira_cron_expr_t;

typedef enum {
    KIRA_CRON_JOB_CRON     = 0,
    KIRA_CRON_JOB_INTERVAL = 1,
    KIRA_CRON_JOB_ONESHOT  = 2
} kira_cron_job_kind_t;

typedef struct kira_cron_job kira_cron_job_t;

typedef int (*kira_cron_callback_t)(const kira_cron_job_t *job,
                                    time_t scheduled_utc,
                                    void *user_data);

struct kira_cron_job {
    uint32_t             id;
    kira_cron_job_kind_t kind;
    bool                 in_use;
    bool                 enabled;
    char                 name[KIRA_CRON_NAME_MAX];
    char                 command[KIRA_CRON_CMD_MAX];
    char                 schedule[KIRA_CRON_EXPR_MAX];
    kira_cron_expr_t     expr;
    uint64_t             interval_sec;
    time_t               next_run;
    time_t               last_run;
    uint64_t             run_count;
    int                  last_exit_code;
    kira_cron_callback_t callback;
    void                *user_data;
};

typedef struct {
    kira_cron_job_t jobs[KIRA_CRON_MAX_JOBS];
    size_t          count;
    uint32_t        next_id;
    uint64_t        total_dispatches;
} kira_cron_scheduler_t;

/* Cron expression parsing, matching, and next-fire computation */
int kira_cron_parse(const char *expr_str, kira_cron_expr_t *out_expr);

bool kira_cron_matches(const kira_cron_expr_t *expr, const struct tm *tm_val);

int kira_cron_next(const kira_cron_expr_t *expr,
                   time_t after_utc,
                   time_t *out_next_utc);

int kira_cron_next_tm(const kira_cron_expr_t *expr,
                      const struct tm *after_tm,
                      struct tm *out_next_tm);

/* Pure C11 UTC time conversion helpers (no TZ/POSIX dependencies) */
int kira_cron_time_to_tm_utc(time_t utc_sec, struct tm *out_tm);
int kira_cron_tm_utc_to_time(const struct tm *tm_val, time_t *out_utc_sec);

/* Bounded scheduled job table & timer engine */
int kira_cron_scheduler_init(kira_cron_scheduler_t *sched);

int kira_cron_add_job(kira_cron_scheduler_t *sched,
                      const char *name,
                      const char *cron_expr,
                      const char *command,
                      kira_cron_callback_t callback,
                      void *user_data,
                      time_t now_utc,
                      uint32_t *out_job_id);

int kira_cron_add_timer(kira_cron_scheduler_t *sched,
                        const char *name,
                        uint64_t interval_sec,
                        bool oneshot,
                        const char *command,
                        kira_cron_callback_t callback,
                        void *user_data,
                        time_t now_utc,
                        uint32_t *out_job_id);

int kira_cron_remove_job(kira_cron_scheduler_t *sched, uint32_t job_id);

int kira_cron_set_enabled(kira_cron_scheduler_t *sched,
                          uint32_t job_id,
                          bool enabled,
                          time_t now_utc);

const kira_cron_job_t *kira_cron_get_job(const kira_cron_scheduler_t *sched,
                                         uint32_t job_id);

const kira_cron_job_t *kira_cron_find_job_by_name(
    const kira_cron_scheduler_t *sched,
    const char *name);

size_t kira_cron_job_count(const kira_cron_scheduler_t *sched);

int kira_cron_next_wakeup(const kira_cron_scheduler_t *sched,
                          time_t *out_next_utc);

int kira_cron_tick(kira_cron_scheduler_t *sched,
                   time_t now_utc,
                   size_t *out_dispatched);

const char *kira_cron_strerror(int err);

#endif /* KIRA_CRON_H */
