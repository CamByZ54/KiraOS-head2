/*
 * KiraOS v2.1.0 - Linux epoll-backed Event Loop & Monotonic Timer Engine
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_evloop.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <time.h>
#include <unistd.h>

#define KIRA_EVLOOP_MAX_EVENTS       64
#define KIRA_EVLOOP_FD_INIT_CAP      32u
#define KIRA_EVLOOP_TIMER_INIT_CAP   16u
#define KIRA_EVLOOP_VALID_EVENTS     (KIRA_EV_READ | KIRA_EV_WRITE | KIRA_EV_ERR)

enum {
    FD_SLOT_EMPTY     = 0,
    FD_SLOT_OCCUPIED  = 1,
    FD_SLOT_TOMBSTONE = 2
};

typedef struct {
    int fd;
    uint32_t gen;
    uint32_t events;
    kira_evloop_fd_cb cb;
    void *userdata;
    uint8_t state;
} fd_slot_t;

typedef struct {
    kira_evloop_timer_id_t id;
    uint64_t deadline_ms;
    uint64_t interval_ms;
    kira_evloop_timer_cb cb;
    void *userdata;
} timer_node_t;

struct kira_evloop {
    int epfd;
    bool running;
    bool stop_requested;

    /* Open-addressing hash table for active file descriptors */
    fd_slot_t *fd_table;
    size_t fd_cap;
    size_t fd_count;
    size_t fd_used; /* occupied + tombstones */
    uint32_t next_fd_gen;

    /* Binary min-heap for monotonic timers */
    timer_node_t *timers;
    size_t timer_count;
    size_t timer_cap;
    kira_evloop_timer_id_t next_timer_id;

    /* Reentrancy state for active timer callback self-cancellation */
    kira_evloop_timer_id_t active_timer_id;
    bool active_timer_cancelled;
};

/* ---------- Internal Helpers ---------- */

static uint32_t to_epoll_events(uint32_t events) {
    uint32_t ep = 0;
    if (events & KIRA_EV_READ) {
        ep |= EPOLLIN;
    }
    if (events & KIRA_EV_WRITE) {
        ep |= EPOLLOUT;
    }
    if (events & KIRA_EV_ERR) {
        ep |= EPOLLERR | EPOLLHUP;
#ifdef EPOLLRDHUP
        ep |= EPOLLRDHUP;
#endif
    }
    return ep;
}

static uint32_t from_epoll_events(uint32_t ep) {
    uint32_t ev = 0;
    if (ep & EPOLLIN) {
        ev |= KIRA_EV_READ;
    }
    if (ep & EPOLLOUT) {
        ev |= KIRA_EV_WRITE;
    }
    uint32_t err_mask = EPOLLERR | EPOLLHUP;
#ifdef EPOLLRDHUP
    err_mask |= EPOLLRDHUP;
#endif
    if (ep & err_mask) {
        ev |= KIRA_EV_ERR;
    }
    return ev;
}

static uint64_t pack_fd_token(int fd, uint32_t gen) {
    return ((uint64_t)gen << 32) | (uint32_t)fd;
}

static size_t hash_fd(int fd) {
    uint32_t x = (uint32_t)fd;
    x = ((x >> 16) ^ x) * 0x45d9f3bu;
    x = ((x >> 16) ^ x) * 0x45d9f3bu;
    x = (x >> 16) ^ x;
    return (size_t)x;
}

static int fd_table_rehash(kira_evloop_t *loop, size_t new_cap) {
    fd_slot_t *new_table = (fd_slot_t *)calloc(new_cap, sizeof(fd_slot_t));
    if (!new_table) {
        errno = ENOMEM;
        return -1;
    }

    size_t mask = new_cap - 1u;
    for (size_t i = 0; i < loop->fd_cap; ++i) {
        if (loop->fd_table[i].state == FD_SLOT_OCCUPIED) {
            size_t idx = hash_fd(loop->fd_table[i].fd) & mask;
            while (new_table[idx].state == FD_SLOT_OCCUPIED) {
                idx = (idx + 1u) & mask;
            }
            new_table[idx] = loop->fd_table[i];
        }
    }

    free(loop->fd_table);
    loop->fd_table = new_table;
    loop->fd_cap = new_cap;
    loop->fd_used = loop->fd_count;
    return 0;
}

static fd_slot_t *fd_table_find(kira_evloop_t *loop, int fd) {
    if (!loop->fd_table || loop->fd_cap == 0) {
        return NULL;
    }
    size_t mask = loop->fd_cap - 1u;
    size_t idx = hash_fd(fd) & mask;
    for (size_t probes = 0; probes < loop->fd_cap; ++probes) {
        fd_slot_t *slot = &loop->fd_table[idx];
        if (slot->state == FD_SLOT_EMPTY) {
            return NULL;
        }
        if (slot->state == FD_SLOT_OCCUPIED && slot->fd == fd) {
            return slot;
        }
        idx = (idx + 1u) & mask;
    }
    return NULL;
}

static fd_slot_t *fd_table_insert(kira_evloop_t *loop, int fd) {
    if ((loop->fd_used + 1u) * 10u >= loop->fd_cap * 7u) {
        size_t new_cap = (loop->fd_count * 2u >= loop->fd_cap)
                             ? (loop->fd_cap * 2u)
                             : loop->fd_cap;
        if (new_cap < KIRA_EVLOOP_FD_INIT_CAP) {
            new_cap = KIRA_EVLOOP_FD_INIT_CAP;
        }
        if (fd_table_rehash(loop, new_cap) != 0) {
            return NULL;
        }
    }

    size_t mask = loop->fd_cap - 1u;
    size_t idx = hash_fd(fd) & mask;
    fd_slot_t *first_tombstone = NULL;

    for (size_t probes = 0; probes < loop->fd_cap; ++probes) {
        fd_slot_t *slot = &loop->fd_table[idx];
        if (slot->state == FD_SLOT_EMPTY) {
            fd_slot_t *target = first_tombstone ? first_tombstone : slot;
            if (target->state == FD_SLOT_EMPTY) {
                loop->fd_used++;
            }
            target->state = FD_SLOT_OCCUPIED;
            target->fd = fd;
            loop->fd_count++;
            return target;
        }
        if (slot->state == FD_SLOT_TOMBSTONE && !first_tombstone) {
            first_tombstone = slot;
        } else if (slot->state == FD_SLOT_OCCUPIED && slot->fd == fd) {
            errno = EEXIST;
            return NULL;
        }
        idx = (idx + 1u) & mask;
    }

    errno = ENOMEM;
    return NULL;
}

/* ---------- Binary Min-Heap for Timers ---------- */

static bool timer_less(const timer_node_t *a, const timer_node_t *b) {
    if (a->deadline_ms != b->deadline_ms) {
        return a->deadline_ms < b->deadline_ms;
    }
    return a->id < b->id;
}

static void timer_heap_sift_up(timer_node_t *heap, size_t idx) {
    while (idx > 0) {
        size_t parent = (idx - 1u) / 2u;
        if (!timer_less(&heap[idx], &heap[parent])) {
            break;
        }
        timer_node_t tmp = heap[idx];
        heap[idx] = heap[parent];
        heap[parent] = tmp;
        idx = parent;
    }
}

static void timer_heap_sift_down(timer_node_t *heap, size_t count, size_t idx) {
    for (;;) {
        size_t left = 2u * idx + 1u;
        size_t right = left + 1u;
        size_t smallest = idx;

        if (left < count && timer_less(&heap[left], &heap[smallest])) {
            smallest = left;
        }
        if (right < count && timer_less(&heap[right], &heap[smallest])) {
            smallest = right;
        }
        if (smallest == idx) {
            break;
        }
        timer_node_t tmp = heap[idx];
        heap[idx] = heap[smallest];
        heap[smallest] = tmp;
        idx = smallest;
    }
}

static int timer_heap_push(kira_evloop_t *loop, const timer_node_t *node) {
    if (loop->timer_count == loop->timer_cap) {
        size_t new_cap = (loop->timer_cap == 0) ? KIRA_EVLOOP_TIMER_INIT_CAP
                                                : (loop->timer_cap * 2u);
        timer_node_t *grown = (timer_node_t *)realloc(loop->timers,
                                                      new_cap * sizeof(timer_node_t));
        if (!grown) {
            errno = ENOMEM;
            return -1;
        }
        loop->timers = grown;
        loop->timer_cap = new_cap;
    }

    size_t idx = loop->timer_count++;
    loop->timers[idx] = *node;
    timer_heap_sift_up(loop->timers, idx);
    return 0;
}

static timer_node_t timer_heap_pop(kira_evloop_t *loop) {
    timer_node_t top = loop->timers[0];
    loop->timer_count--;
    if (loop->timer_count > 0) {
        loop->timers[0] = loop->timers[loop->timer_count];
        timer_heap_sift_down(loop->timers, loop->timer_count, 0);
    }
    return top;
}

static void timer_heap_remove_at(kira_evloop_t *loop, size_t idx) {
    loop->timer_count--;
    if (idx == loop->timer_count) {
        return;
    }
    loop->timers[idx] = loop->timers[loop->timer_count];
    if (idx > 0 && timer_less(&loop->timers[idx], &loop->timers[(idx - 1u) / 2u])) {
        timer_heap_sift_up(loop->timers, idx);
    } else {
        timer_heap_sift_down(loop->timers, loop->timer_count, idx);
    }
}

/* ---------- Public API ---------- */

uint64_t kira_evloop_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

kira_evloop_t *kira_evloop_create(void) {
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        return NULL;
    }

    kira_evloop_t *loop = (kira_evloop_t *)calloc(1, sizeof(kira_evloop_t));
    if (!loop) {
        close(epfd);
        errno = ENOMEM;
        return NULL;
    }

    loop->fd_table = (fd_slot_t *)calloc(KIRA_EVLOOP_FD_INIT_CAP, sizeof(fd_slot_t));
    if (!loop->fd_table) {
        close(epfd);
        free(loop);
        errno = ENOMEM;
        return NULL;
    }

    loop->epfd = epfd;
    loop->fd_cap = KIRA_EVLOOP_FD_INIT_CAP;
    loop->next_fd_gen = 1u;
    loop->next_timer_id = 1u;
    return loop;
}

void kira_evloop_destroy(kira_evloop_t *loop) {
    if (!loop) {
        return;
    }
    if (loop->epfd >= 0) {
        close(loop->epfd);
    }
    free(loop->fd_table);
    free(loop->timers);
    free(loop);
}

int kira_evloop_fd_add(kira_evloop_t *loop,
                       int fd,
                       uint32_t events,
                       kira_evloop_fd_cb cb,
                       void *userdata) {
    if (!loop || fd < 0 || !cb || (events & ~KIRA_EVLOOP_VALID_EVENTS) != 0) {
        errno = EINVAL;
        return -1;
    }
    if (fd_table_find(loop, fd) != NULL) {
        errno = EEXIST;
        return -1;
    }

    uint32_t gen = loop->next_fd_gen++;
    if (gen == 0) {
        gen = loop->next_fd_gen++;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = to_epoll_events(events);
    ev.data.u64 = pack_fd_token(fd, gen);

    if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        return -1;
    }

    fd_slot_t *slot = fd_table_insert(loop, fd);
    if (!slot) {
        int saved_errno = errno;
        (void)epoll_ctl(loop->epfd, EPOLL_CTL_DEL, fd, NULL);
        errno = saved_errno;
        return -1;
    }

    slot->gen = gen;
    slot->events = events;
    slot->cb = cb;
    slot->userdata = userdata;
    return 0;
}

int kira_evloop_fd_mod(kira_evloop_t *loop,
                       int fd,
                       uint32_t events,
                       kira_evloop_fd_cb cb,
                       void *userdata) {
    if (!loop || fd < 0 || !cb || (events & ~KIRA_EVLOOP_VALID_EVENTS) != 0) {
        errno = EINVAL;
        return -1;
    }

    fd_slot_t *slot = fd_table_find(loop, fd);
    if (!slot) {
        errno = ENOENT;
        return -1;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = to_epoll_events(events);
    ev.data.u64 = pack_fd_token(fd, slot->gen);

    if (epoll_ctl(loop->epfd, EPOLL_CTL_MOD, fd, &ev) != 0) {
        return -1;
    }

    slot->events = events;
    slot->cb = cb;
    slot->userdata = userdata;
    return 0;
}

int kira_evloop_fd_del(kira_evloop_t *loop, int fd) {
    if (!loop || fd < 0) {
        errno = EINVAL;
        return -1;
    }

    fd_slot_t *slot = fd_table_find(loop, fd);
    if (!slot) {
        errno = ENOENT;
        return -1;
    }

    /* Remove from epoll; tolerate EBADF/ENOENT if caller already closed fd */
    if (epoll_ctl(loop->epfd, EPOLL_CTL_DEL, fd, NULL) != 0) {
        if (errno != EBADF && errno != ENOENT) {
            return -1;
        }
    }

    slot->state = FD_SLOT_TOMBSTONE;
    slot->fd = -1;
    slot->gen = 0;
    slot->events = 0;
    slot->cb = NULL;
    slot->userdata = NULL;
    loop->fd_count--;
    return 0;
}

size_t kira_evloop_fd_count(const kira_evloop_t *loop) {
    return loop ? loop->fd_count : 0;
}

kira_evloop_timer_id_t kira_evloop_timer_add(kira_evloop_t *loop,
                                             uint64_t delay_ms,
                                             uint64_t interval_ms,
                                             kira_evloop_timer_cb cb,
                                             void *userdata) {
    if (!loop || !cb) {
        errno = EINVAL;
        return KIRA_EVLOOP_TIMER_INVALID;
    }

    uint64_t now = kira_evloop_now_ms();
    uint64_t deadline = (UINT64_MAX - now < delay_ms) ? UINT64_MAX : (now + delay_ms);

    kira_evloop_timer_id_t id = loop->next_timer_id++;
    if (id == KIRA_EVLOOP_TIMER_INVALID) {
        id = loop->next_timer_id++;
    }

    timer_node_t node;
    node.id = id;
    node.deadline_ms = deadline;
    node.interval_ms = interval_ms;
    node.cb = cb;
    node.userdata = userdata;

    if (timer_heap_push(loop, &node) != 0) {
        return KIRA_EVLOOP_TIMER_INVALID;
    }
    return id;
}

kira_evloop_timer_id_t kira_evloop_timer_add_oneshot(kira_evloop_t *loop,
                                                     uint64_t delay_ms,
                                                     kira_evloop_timer_cb cb,
                                                     void *userdata) {
    return kira_evloop_timer_add(loop, delay_ms, 0, cb, userdata);
}

kira_evloop_timer_id_t kira_evloop_timer_add_periodic(kira_evloop_t *loop,
                                                      uint64_t interval_ms,
                                                      kira_evloop_timer_cb cb,
                                                      void *userdata) {
    if (interval_ms == 0) {
        errno = EINVAL;
        return KIRA_EVLOOP_TIMER_INVALID;
    }
    return kira_evloop_timer_add(loop, interval_ms, interval_ms, cb, userdata);
}

int kira_evloop_timer_cancel(kira_evloop_t *loop, kira_evloop_timer_id_t timer_id) {
    if (!loop || timer_id == KIRA_EVLOOP_TIMER_INVALID) {
        errno = EINVAL;
        return -1;
    }

    /* Handle self-cancellation from within the active timer's callback */
    if (loop->active_timer_id == timer_id) {
        loop->active_timer_cancelled = true;
        return 0;
    }

    for (size_t i = 0; i < loop->timer_count; ++i) {
        if (loop->timers[i].id == timer_id) {
            timer_heap_remove_at(loop, i);
            return 0;
        }
    }

    errno = ENOENT;
    return -1;
}

size_t kira_evloop_timer_count(const kira_evloop_t *loop) {
    if (!loop) {
        return 0;
    }
    return loop->timer_count;
}

static int compute_wait_timeout(const kira_evloop_t *loop, int requested_ms) {
    if (loop->timer_count == 0) {
        return requested_ms;
    }

    uint64_t now = kira_evloop_now_ms();
    uint64_t next_deadline = loop->timers[0].deadline_ms;
    uint64_t wait_ms = (next_deadline > now) ? (next_deadline - now) : 0;

    int clamped_timer_ms = (wait_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)wait_ms;

    if (requested_ms < 0) {
        return clamped_timer_ms;
    }
    return (clamped_timer_ms < requested_ms) ? clamped_timer_ms : requested_ms;
}

int kira_evloop_run_once(kira_evloop_t *loop, int timeout_ms) {
    if (!loop) {
        errno = EINVAL;
        return -1;
    }

    int effective_timeout = compute_wait_timeout(loop, timeout_ms);
    struct epoll_event events[KIRA_EVLOOP_MAX_EVENTS];

    int nfds = epoll_wait(loop->epfd, events, KIRA_EVLOOP_MAX_EVENTS, effective_timeout);
    if (nfds < 0) {
        if (errno == EINTR) {
            nfds = 0;
        } else {
            return -1;
        }
    }

    int dispatched = 0;

    /* Dispatch ready file descriptors */
    for (int i = 0; i < nfds; ++i) {
        if (loop->stop_requested) {
            break;
        }
        uint64_t token = events[i].data.u64;
        int fd = (int)(uint32_t)(token & 0xFFFFFFFFu);
        uint32_t gen = (uint32_t)(token >> 32);

        fd_slot_t *slot = fd_table_find(loop, fd);
        if (!slot || slot->gen != gen || !slot->cb) {
            continue;
        }

        uint32_t revents = from_epoll_events(events[i].events);
        kira_evloop_fd_cb cb = slot->cb;
        void *userdata = slot->userdata;

        cb(loop, fd, revents, userdata);
        dispatched++;
    }

    /* Dispatch expired monotonic timers */
    if (!loop->stop_requested && loop->timer_count > 0) {
        uint64_t now = kira_evloop_now_ms();

        while (!loop->stop_requested &&
               loop->timer_count > 0 &&
               loop->timers[0].deadline_ms <= now) {
            timer_node_t cur = timer_heap_pop(loop);

            loop->active_timer_id = cur.id;
            loop->active_timer_cancelled = false;

            cur.cb(loop, cur.id, cur.userdata);
            dispatched++;

            bool cancelled = loop->active_timer_cancelled;
            loop->active_timer_id = KIRA_EVLOOP_TIMER_INVALID;
            loop->active_timer_cancelled = false;

            if (!cancelled && cur.interval_ms > 0) {
                uint64_t after = kira_evloop_now_ms();
                uint64_t next = cur.deadline_ms + cur.interval_ms;
                if (next <= after) {
                    next = after + cur.interval_ms;
                }
                cur.deadline_ms = next;
                if (timer_heap_push(loop, &cur) != 0) {
                    return -1;
                }
            }
        }
    }

    return dispatched;
}

int kira_evloop_run(kira_evloop_t *loop) {
    if (!loop) {
        errno = EINVAL;
        return -1;
    }

    loop->running = true;
    loop->stop_requested = false;

    int status = 0;
    while (!loop->stop_requested) {
        if (loop->fd_count == 0 && loop->timer_count == 0) {
            break;
        }
        if (kira_evloop_run_once(loop, -1) < 0) {
            status = -1;
            break;
        }
    }

    loop->running = false;
    return status;
}

void kira_evloop_stop(kira_evloop_t *loop) {
    if (!loop) {
        return;
    }
    loop->stop_requested = true;
}

bool kira_evloop_is_running(const kira_evloop_t *loop) {
    return loop ? loop->running : false;
}
