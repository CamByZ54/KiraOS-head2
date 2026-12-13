/*
 * KiraOS v2.1.0 - Linux epoll-backed Event Loop & Monotonic Timer Engine
 *
 * Production-grade C11 reactor supporting:
 *   - epoll_create1(EPOLL_CLOEXEC) / epoll_ctl / epoll_wait FD dispatch
 *   - Edge-safe generation-tagged FD tracking (reentrant add/mod/del in callbacks)
 *   - Binary min-heap monotonic timers (CLOCK_MONOTONIC), one-shot and periodic
 *   - Safe self-cancellation and cross-cancellation during timer dispatch
 */

#ifndef KIRA_EVLOOP_H
#define KIRA_EVLOOP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Event bitmask flags */
#define KIRA_EV_READ  (1u << 0)
#define KIRA_EV_WRITE (1u << 1)
#define KIRA_EV_ERR   (1u << 2)

/* Invalid timer identifier */
#define KIRA_EVLOOP_TIMER_INVALID ((kira_evloop_timer_id_t)0)

typedef struct kira_evloop kira_evloop_t;
typedef uint64_t kira_evloop_timer_id_t;

/* Callback invoked when a monitored file descriptor becomes ready */
typedef void (*kira_evloop_fd_cb)(kira_evloop_t *loop,
                                  int fd,
                                  uint32_t events,
                                  void *userdata);

/* Callback invoked when a monotonic timer expires */
typedef void (*kira_evloop_timer_cb)(kira_evloop_t *loop,
                                     kira_evloop_timer_id_t timer_id,
                                     void *userdata);

/* Lifecycle */
kira_evloop_t *kira_evloop_create(void);
void kira_evloop_destroy(kira_evloop_t *loop);

/* Monotonic clock helper (milliseconds since unspecified epoch) */
uint64_t kira_evloop_now_ms(void);

/* File descriptor registration and control (return 0 on success, -1 on error) */
int kira_evloop_fd_add(kira_evloop_t *loop,
                       int fd,
                       uint32_t events,
                       kira_evloop_fd_cb cb,
                       void *userdata);

int kira_evloop_fd_mod(kira_evloop_t *loop,
                       int fd,
                       uint32_t events,
                       kira_evloop_fd_cb cb,
                       void *userdata);

int kira_evloop_fd_del(kira_evloop_t *loop, int fd);
size_t kira_evloop_fd_count(const kira_evloop_t *loop);

/* Monotonic timer management */
kira_evloop_timer_id_t kira_evloop_timer_add(kira_evloop_t *loop,
                                             uint64_t delay_ms,
                                             uint64_t interval_ms,
                                             kira_evloop_timer_cb cb,
                                             void *userdata);

kira_evloop_timer_id_t kira_evloop_timer_add_oneshot(kira_evloop_t *loop,
                                                     uint64_t delay_ms,
                                                     kira_evloop_timer_cb cb,
                                                     void *userdata);

kira_evloop_timer_id_t kira_evloop_timer_add_periodic(kira_evloop_t *loop,
                                                      uint64_t interval_ms,
                                                      kira_evloop_timer_cb cb,
                                                      void *userdata);

int kira_evloop_timer_cancel(kira_evloop_t *loop, kira_evloop_timer_id_t timer_id);
size_t kira_evloop_timer_count(const kira_evloop_t *loop);

/* Event loop execution */
int kira_evloop_run_once(kira_evloop_t *loop, int timeout_ms);
int kira_evloop_run(kira_evloop_t *loop);
void kira_evloop_stop(kira_evloop_t *loop);
bool kira_evloop_is_running(const kira_evloop_t *loop);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EVLOOP_H */
