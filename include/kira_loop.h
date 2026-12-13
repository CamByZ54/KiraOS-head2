#ifndef KIRA_LOOP_H
#define KIRA_LOOP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_LOOP_OK            0
#define KIRA_LOOP_ERR_INVALID  -1
#define KIRA_LOOP_ERR_FULL     -2
#define KIRA_LOOP_ERR_NOT_FOUND -3
#define KIRA_LOOP_ERR_SYS      -4
#define KIRA_LOOP_ERR_EXISTS   -5

/* FD event flags */
#define KIRA_LOOP_READ         (1u << 0)
#define KIRA_LOOP_WRITE        (1u << 1)
#define KIRA_LOOP_ERROR        (1u << 2)
#define KIRA_LOOP_HUP          (1u << 3)

/* Fixed capacity limits (100% static/stack-friendly, zero heap allocation) */
#define KIRA_LOOP_MAX_WATCHERS 128
#define KIRA_LOOP_MAX_TIMERS   128

#define KIRA_TIMER_INVALID     ((kira_timer_id_t)0)

typedef uint64_t kira_timer_id_t;
typedef struct kira_loop kira_loop_t;

/* Callback prototypes */
typedef void (*kira_fd_cb_t)(kira_loop_t *loop,
                             int fd,
                             uint32_t revents,
                             void *userdata);

typedef void (*kira_timer_cb_t)(kira_loop_t *loop,
                                kira_timer_id_t timer_id,
                                void *userdata);

typedef struct {
    int          fd;
    uint32_t     events;
    kira_fd_cb_t cb;
    void        *userdata;
    uint32_t     generation;
    bool         active;
} kira_fd_watcher_t;

typedef struct {
    kira_timer_id_t id;
    uint64_t        deadline_ms;
    uint64_t        interval_ms;
    kira_timer_cb_t cb;
    void           *userdata;
    bool            repeating;
    bool            active;
} kira_timer_t;

typedef struct {
    uint64_t steps;
    uint64_t fd_dispatches;
    uint64_t timer_fires;
    uint64_t wakeups;
    size_t   active_watchers;
    size_t   active_timers;
} kira_loop_stats_t;

struct kira_loop {
    kira_fd_watcher_t watchers[KIRA_LOOP_MAX_WATCHERS];
    size_t            watcher_count;
    kira_timer_t      timers[KIRA_LOOP_MAX_TIMERS];
    size_t            timer_count;
    kira_timer_id_t   next_timer_id;
    uint32_t          next_generation;
    int               wake_pipe[2];
    bool              has_wake_pipe;
    bool              running;
    bool              stop_requested;
    bool              initialized;
    kira_loop_stats_t stats;
};

/* Lifecycle */
int  kira_loop_init(kira_loop_t *loop);
void kira_loop_destroy(kira_loop_t *loop);

/* Monotonic millisecond clock (CLOCK_MONOTONIC) */
uint64_t kira_loop_now_ms(void);

/* FD watcher management */
int  kira_loop_add_fd(kira_loop_t *loop,
                      int fd,
                      uint32_t events,
                      kira_fd_cb_t cb,
                      void *userdata);
int  kira_loop_mod_fd(kira_loop_t *loop,
                      int fd,
                      uint32_t events,
                      kira_fd_cb_t cb,
                      void *userdata);
int  kira_loop_remove_fd(kira_loop_t *loop, int fd);
bool kira_loop_has_fd(const kira_loop_t *loop, int fd);

/* Millisecond timer management (one-shot & repeating) */
kira_timer_id_t kira_loop_add_timer(kira_loop_t *loop,
                                    uint64_t delay_ms,
                                    bool repeating,
                                    kira_timer_cb_t cb,
                                    void *userdata);
kira_timer_id_t kira_loop_add_timer_ex(kira_loop_t *loop,
                                       uint64_t initial_delay_ms,
                                       uint64_t interval_ms,
                                       kira_timer_cb_t cb,
                                       void *userdata);
int  kira_loop_cancel_timer(kira_loop_t *loop, kira_timer_id_t timer_id);
bool kira_loop_has_timer(const kira_loop_t *loop, kira_timer_id_t timer_id);
int  kira_loop_next_timeout_ms(const kira_loop_t *loop, uint64_t now_ms);

/* Reactor execution & control */
int  kira_loop_step(kira_loop_t *loop, int timeout_ms);
int  kira_loop_run(kira_loop_t *loop);
void kira_loop_stop(kira_loop_t *loop);
void kira_loop_reset_stop(kira_loop_t *loop);
int  kira_loop_wakeup(kira_loop_t *loop);

/* Introspection */
bool kira_loop_is_running(const kira_loop_t *loop);
bool kira_loop_is_stopped(const kira_loop_t *loop);
void kira_loop_get_stats(const kira_loop_t *loop, kira_loop_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LOOP_H */
