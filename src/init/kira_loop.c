#define _POSIX_C_SOURCE 200809L

#include "kira_loop.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    size_t   slot;
    uint32_t generation;
    int      fd;
    uint32_t revents;
} kira_ready_fd_t;

typedef struct {
    size_t          slot;
    kira_timer_id_t id;
} kira_due_timer_t;

static int set_fd_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    }
    return 0;
}

static void drain_wake_pipe(int fd) {
    uint8_t buf[64];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
}

static short events_to_poll(uint32_t events) {
    short pe = 0;
    if ((events & KIRA_LOOP_READ) != 0u) {
        pe |= POLLIN;
    }
    if ((events & KIRA_LOOP_WRITE) != 0u) {
        pe |= POLLOUT;
    }
    return pe;
}

static uint32_t poll_to_events(short revents) {
    uint32_t ev = 0u;
    if ((revents & POLLIN) != 0) {
        ev |= KIRA_LOOP_READ;
    }
    if ((revents & POLLOUT) != 0) {
        ev |= KIRA_LOOP_WRITE;
    }
    if ((revents & (POLLERR | POLLNVAL)) != 0) {
        ev |= KIRA_LOOP_ERROR;
    }
    if ((revents & POLLHUP) != 0) {
        ev |= KIRA_LOOP_HUP;
    }
    return ev;
}

uint64_t kira_loop_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

int kira_loop_init(kira_loop_t *loop) {
    if (loop == NULL) {
        return KIRA_LOOP_ERR_INVALID;
    }

    memset(loop, 0, sizeof(*loop));
    loop->wake_pipe[0] = -1;
    loop->wake_pipe[1] = -1;
    loop->next_timer_id = 1u;
    loop->next_generation = 1u;

    for (size_t i = 0; i < KIRA_LOOP_MAX_WATCHERS; i++) {
        loop->watchers[i].fd = -1;
    }

    if (pipe(loop->wake_pipe) != 0) {
        return KIRA_LOOP_ERR_SYS;
    }

    if (set_fd_nonblock_cloexec(loop->wake_pipe[0]) != 0 ||
        set_fd_nonblock_cloexec(loop->wake_pipe[1]) != 0) {
        close(loop->wake_pipe[0]);
        close(loop->wake_pipe[1]);
        loop->wake_pipe[0] = -1;
        loop->wake_pipe[1] = -1;
        return KIRA_LOOP_ERR_SYS;
    }

    loop->has_wake_pipe = true;
    loop->initialized = true;
    return KIRA_LOOP_OK;
}

void kira_loop_destroy(kira_loop_t *loop) {
    if (loop == NULL) {
        return;
    }

    if (loop->has_wake_pipe) {
        if (loop->wake_pipe[0] >= 0) {
            close(loop->wake_pipe[0]);
        }
        if (loop->wake_pipe[1] >= 0) {
            close(loop->wake_pipe[1]);
        }
    }

    memset(loop, 0, sizeof(*loop));
    loop->wake_pipe[0] = -1;
    loop->wake_pipe[1] = -1;
}

static int find_watcher_slot(const kira_loop_t *loop, int fd) {
    for (size_t i = 0; i < KIRA_LOOP_MAX_WATCHERS; i++) {
        if (loop->watchers[i].active && loop->watchers[i].fd == fd) {
            return (int)i;
        }
    }
    return -1;
}

int kira_loop_add_fd(kira_loop_t *loop,
                     int fd,
                     uint32_t events,
                     kira_fd_cb_t cb,
                     void *userdata) {
    if (loop == NULL || !loop->initialized || fd < 0 || cb == NULL) {
        return KIRA_LOOP_ERR_INVALID;
    }
    if ((events & (KIRA_LOOP_READ | KIRA_LOOP_WRITE)) == 0u) {
        return KIRA_LOOP_ERR_INVALID;
    }
    if (find_watcher_slot(loop, fd) >= 0) {
        return KIRA_LOOP_ERR_EXISTS;
    }

    for (size_t i = 0; i < KIRA_LOOP_MAX_WATCHERS; i++) {
        if (!loop->watchers[i].active) {
            kira_fd_watcher_t *w = &loop->watchers[i];
            w->fd = fd;
            w->events = events & (KIRA_LOOP_READ | KIRA_LOOP_WRITE);
            w->cb = cb;
            w->userdata = userdata;
            w->generation = loop->next_generation++;
            if (loop->next_generation == 0u) {
                loop->next_generation = 1u;
            }
            w->active = true;
            loop->watcher_count++;
            return KIRA_LOOP_OK;
        }
    }

    return KIRA_LOOP_ERR_FULL;
}

int kira_loop_mod_fd(kira_loop_t *loop,
                     int fd,
                     uint32_t events,
                     kira_fd_cb_t cb,
                     void *userdata) {
    if (loop == NULL || !loop->initialized || fd < 0) {
        return KIRA_LOOP_ERR_INVALID;
    }
    if ((events & (KIRA_LOOP_READ | KIRA_LOOP_WRITE)) == 0u) {
        return KIRA_LOOP_ERR_INVALID;
    }

    int slot = find_watcher_slot(loop, fd);
    if (slot < 0) {
        return KIRA_LOOP_ERR_NOT_FOUND;
    }

    kira_fd_watcher_t *w = &loop->watchers[slot];
    w->events = events & (KIRA_LOOP_READ | KIRA_LOOP_WRITE);
    if (cb != NULL) {
        w->cb = cb;
        w->userdata = userdata;
    }
    return KIRA_LOOP_OK;
}

int kira_loop_remove_fd(kira_loop_t *loop, int fd) {
    if (loop == NULL || !loop->initialized || fd < 0) {
        return KIRA_LOOP_ERR_INVALID;
    }

    int slot = find_watcher_slot(loop, fd);
    if (slot < 0) {
        return KIRA_LOOP_ERR_NOT_FOUND;
    }

    kira_fd_watcher_t *w = &loop->watchers[slot];
    w->active = false;
    w->fd = -1;
    w->events = 0u;
    w->cb = NULL;
    w->userdata = NULL;
    if (loop->watcher_count > 0u) {
        loop->watcher_count--;
    }
    return KIRA_LOOP_OK;
}

bool kira_loop_has_fd(const kira_loop_t *loop, int fd) {
    if (loop == NULL || !loop->initialized || fd < 0) {
        return false;
    }
    return find_watcher_slot(loop, fd) >= 0;
}

kira_timer_id_t kira_loop_add_timer_ex(kira_loop_t *loop,
                                       uint64_t initial_delay_ms,
                                       uint64_t interval_ms,
                                       kira_timer_cb_t cb,
                                       void *userdata) {
    if (loop == NULL || !loop->initialized || cb == NULL) {
        return KIRA_TIMER_INVALID;
    }

    for (size_t i = 0; i < KIRA_LOOP_MAX_TIMERS; i++) {
        if (!loop->timers[i].active) {
            kira_timer_t *t = &loop->timers[i];
            uint64_t now = kira_loop_now_ms();
            kira_timer_id_t id = loop->next_timer_id++;
            if (loop->next_timer_id == KIRA_TIMER_INVALID) {
                loop->next_timer_id = 1u;
            }
            t->id = id;
            t->deadline_ms = now + initial_delay_ms;
            t->interval_ms = interval_ms;
            t->repeating = (interval_ms > 0u);
            t->cb = cb;
            t->userdata = userdata;
            t->active = true;
            loop->timer_count++;
            return id;
        }
    }

    return KIRA_TIMER_INVALID;
}

kira_timer_id_t kira_loop_add_timer(kira_loop_t *loop,
                                    uint64_t delay_ms,
                                    bool repeating,
                                    kira_timer_cb_t cb,
                                    void *userdata) {
    if (repeating && delay_ms == 0u) {
        return KIRA_TIMER_INVALID;
    }
    return kira_loop_add_timer_ex(loop,
                                  delay_ms,
                                  repeating ? delay_ms : 0u,
                                  cb,
                                  userdata);
}

int kira_loop_cancel_timer(kira_loop_t *loop, kira_timer_id_t timer_id) {
    if (loop == NULL || !loop->initialized || timer_id == KIRA_TIMER_INVALID) {
        return KIRA_LOOP_ERR_INVALID;
    }

    for (size_t i = 0; i < KIRA_LOOP_MAX_TIMERS; i++) {
        if (loop->timers[i].active && loop->timers[i].id == timer_id) {
            loop->timers[i].active = false;
            loop->timers[i].id = KIRA_TIMER_INVALID;
            loop->timers[i].cb = NULL;
            loop->timers[i].userdata = NULL;
            if (loop->timer_count > 0u) {
                loop->timer_count--;
            }
            return KIRA_LOOP_OK;
        }
    }

    return KIRA_LOOP_ERR_NOT_FOUND;
}

bool kira_loop_has_timer(const kira_loop_t *loop, kira_timer_id_t timer_id) {
    if (loop == NULL || !loop->initialized || timer_id == KIRA_TIMER_INVALID) {
        return false;
    }

    for (size_t i = 0; i < KIRA_LOOP_MAX_TIMERS; i++) {
        if (loop->timers[i].active && loop->timers[i].id == timer_id) {
            return true;
        }
    }
    return false;
}

int kira_loop_next_timeout_ms(const kira_loop_t *loop, uint64_t now_ms) {
    if (loop == NULL || !loop->initialized || loop->timer_count == 0u) {
        return -1;
    }

    bool found = false;
    uint64_t min_delta = 0u;

    for (size_t i = 0; i < KIRA_LOOP_MAX_TIMERS; i++) {
        const kira_timer_t *t = &loop->timers[i];
        if (!t->active) {
            continue;
        }
        uint64_t delta = (t->deadline_ms <= now_ms) ? 0u : (t->deadline_ms - now_ms);
        if (!found || delta < min_delta) {
            min_delta = delta;
            found = true;
            if (min_delta == 0u) {
                break;
            }
        }
    }

    if (!found) {
        return -1;
    }
    if (min_delta > (uint64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)min_delta;
}

int kira_loop_wakeup(kira_loop_t *loop) {
    if (loop == NULL || !loop->initialized || !loop->has_wake_pipe) {
        return KIRA_LOOP_ERR_INVALID;
    }

    uint8_t byte = 1u;
    ssize_t n = write(loop->wake_pipe[1], &byte, 1u);
    if (n == 1) {
        return KIRA_LOOP_OK;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        /* Pipe already has pending wakeup bytes */
        return KIRA_LOOP_OK;
    }
    return KIRA_LOOP_ERR_SYS;
}

void kira_loop_stop(kira_loop_t *loop) {
    if (loop == NULL || !loop->initialized) {
        return;
    }
    loop->stop_requested = true;
    (void)kira_loop_wakeup(loop);
}

void kira_loop_reset_stop(kira_loop_t *loop) {
    if (loop == NULL || !loop->initialized) {
        return;
    }
    loop->stop_requested = false;
    if (loop->has_wake_pipe) {
        drain_wake_pipe(loop->wake_pipe[0]);
    }
}

static int dispatch_due_timers(kira_loop_t *loop) {
    uint64_t now = kira_loop_now_ms();
    kira_due_timer_t due[KIRA_LOOP_MAX_TIMERS];
    size_t due_count = 0u;

    for (size_t i = 0; i < KIRA_LOOP_MAX_TIMERS; i++) {
        const kira_timer_t *t = &loop->timers[i];
        if (t->active && t->deadline_ms <= now) {
            due[due_count].slot = i;
            due[due_count].id = t->id;
            due_count++;
        }
    }

    int fired = 0;
    for (size_t i = 0; i < due_count; i++) {
        if (loop->stop_requested) {
            break;
        }
        kira_timer_t *t = &loop->timers[due[i].slot];
        if (!t->active || t->id != due[i].id || t->cb == NULL) {
            continue;
        }

        kira_timer_cb_t cb = t->cb;
        void *ud = t->userdata;
        kira_timer_id_t id = t->id;

        if (t->repeating) {
            uint64_t next = t->deadline_ms + t->interval_ms;
            if (next <= now) {
                next = now + t->interval_ms;
            }
            t->deadline_ms = next;
        } else {
            t->active = false;
            t->id = KIRA_TIMER_INVALID;
            t->cb = NULL;
            t->userdata = NULL;
            if (loop->timer_count > 0u) {
                loop->timer_count--;
            }
        }

        loop->stats.timer_fires++;
        fired++;
        cb(loop, id, ud);
    }

    return fired;
}

int kira_loop_step(kira_loop_t *loop, int timeout_ms) {
    if (loop == NULL || !loop->initialized) {
        return KIRA_LOOP_ERR_INVALID;
    }
    if (loop->stop_requested) {
        return 0;
    }

    loop->stats.steps++;

    uint64_t now = kira_loop_now_ms();
    int timer_timeout = kira_loop_next_timeout_ms(loop, now);
    int effective_timeout = timeout_ms;

    if (timer_timeout >= 0) {
        if (effective_timeout < 0 || timer_timeout < effective_timeout) {
            effective_timeout = timer_timeout;
        }
    }

    struct pollfd pfds[KIRA_LOOP_MAX_WATCHERS + 1];
    size_t slot_map[KIRA_LOOP_MAX_WATCHERS + 1];
    uint32_t gen_map[KIRA_LOOP_MAX_WATCHERS + 1];
    nfds_t nfds = 0u;

    if (loop->has_wake_pipe) {
        pfds[nfds].fd = loop->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds] = SIZE_MAX;
        gen_map[nfds] = 0u;
        nfds++;
    }

    for (size_t i = 0; i < KIRA_LOOP_MAX_WATCHERS; i++) {
        const kira_fd_watcher_t *w = &loop->watchers[i];
        if (!w->active) {
            continue;
        }
        pfds[nfds].fd = w->fd;
        pfds[nfds].events = events_to_poll(w->events);
        pfds[nfds].revents = 0;
        slot_map[nfds] = i;
        gen_map[nfds] = w->generation;
        nfds++;
    }

    int ready = poll(pfds, nfds, effective_timeout);
    if (ready < 0) {
        if (errno == EINTR) {
            ready = 0;
        } else {
            return KIRA_LOOP_ERR_SYS;
        }
    }

    int dispatched = 0;

    if (ready > 0) {
        kira_ready_fd_t ready_list[KIRA_LOOP_MAX_WATCHERS];
        size_t ready_count = 0u;

        for (nfds_t i = 0; i < nfds; i++) {
            if (pfds[i].revents == 0) {
                continue;
            }
            if (slot_map[i] == SIZE_MAX) {
                drain_wake_pipe(loop->wake_pipe[0]);
                loop->stats.wakeups++;
                continue;
            }
            uint32_t ev = poll_to_events(pfds[i].revents);
            if (ev != 0u) {
                ready_list[ready_count].slot = slot_map[i];
                ready_list[ready_count].generation = gen_map[i];
                ready_list[ready_count].fd = pfds[i].fd;
                ready_list[ready_count].revents = ev;
                ready_count++;
            }
        }

        for (size_t i = 0; i < ready_count; i++) {
            if (loop->stop_requested) {
                break;
            }
            kira_fd_watcher_t *w = &loop->watchers[ready_list[i].slot];
            if (!w->active ||
                w->generation != ready_list[i].generation ||
                w->fd != ready_list[i].fd ||
                w->cb == NULL) {
                continue;
            }
            loop->stats.fd_dispatches++;
            dispatched++;
            w->cb(loop, ready_list[i].fd, ready_list[i].revents, w->userdata);
        }
    }

    if (!loop->stop_requested) {
        dispatched += dispatch_due_timers(loop);
    }

    return dispatched;
}

int kira_loop_run(kira_loop_t *loop) {
    if (loop == NULL || !loop->initialized) {
        return KIRA_LOOP_ERR_INVALID;
    }

    loop->running = true;
    int rc = KIRA_LOOP_OK;

    while (!loop->stop_requested) {
        if (loop->watcher_count == 0u && loop->timer_count == 0u) {
            break;
        }
        int step_rc = kira_loop_step(loop, -1);
        if (step_rc < 0) {
            rc = step_rc;
            break;
        }
    }

    loop->running = false;
    return rc;
}

bool kira_loop_is_running(const kira_loop_t *loop) {
    return (loop != NULL && loop->initialized && loop->running);
}

bool kira_loop_is_stopped(const kira_loop_t *loop) {
    return (loop != NULL && loop->initialized && loop->stop_requested);
}

void kira_loop_get_stats(const kira_loop_t *loop, kira_loop_stats_t *out) {
    if (loop == NULL || out == NULL) {
        return;
    }
    *out = loop->stats;
    out->active_watchers = loop->watcher_count;
    out->active_timers = loop->timer_count;
}
