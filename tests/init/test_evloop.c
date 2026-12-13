/*
 * KiraOS v2.1.0 - Unit & Integration Tests for kira_evloop
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_evloop.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* ---------- Test 1: pipe() read/write event dispatch & fd_mod/fd_del ---------- */

typedef struct {
    int read_fd;
    int write_fd;
    const char *msg;
    size_t msg_len;
    size_t written;
    char recv_buf[128];
    size_t received;
    int write_events;
    int read_events;
    bool err_seen;
} pipe_ctx_t;

static void on_pipe_write(kira_evloop_t *loop, int fd, uint32_t events, void *ud) {
    pipe_ctx_t *ctx = (pipe_ctx_t *)ud;
    assert(fd == ctx->write_fd);
    assert((events & KIRA_EV_WRITE) != 0);
    ctx->write_events++;

    ssize_t n = write(fd, ctx->msg + ctx->written, ctx->msg_len - ctx->written);
    assert(n > 0);
    ctx->written += (size_t)n;

    if (ctx->written == ctx->msg_len) {
        /* Remove write fd once full payload is written */
        assert(kira_evloop_fd_del(loop, fd) == 0);
    }
}

static void on_pipe_read(kira_evloop_t *loop, int fd, uint32_t events, void *ud) {
    pipe_ctx_t *ctx = (pipe_ctx_t *)ud;
    assert(fd == ctx->read_fd);

    if (events & KIRA_EV_READ) {
        ctx->read_events++;
        ssize_t n = read(fd,
                         ctx->recv_buf + ctx->received,
                         sizeof(ctx->recv_buf) - 1u - ctx->received);
        if (n > 0) {
            ctx->received += (size_t)n;
            ctx->recv_buf[ctx->received] = '\0';
        }
    }

    if (ctx->received == ctx->msg_len) {
        assert(kira_evloop_fd_del(loop, fd) == 0);
    }
}

static void on_pipe_hup(kira_evloop_t *loop, int fd, uint32_t events, void *ud) {
    (void)loop;
    pipe_ctx_t *ctx = (pipe_ctx_t *)ud;
    assert(fd == ctx->read_fd);
    if (events & KIRA_EV_ERR) {
        ctx->err_seen = true;
    }
}

static void test_pipe_read_write_and_fd_removal(void) {
    kira_evloop_t *loop = kira_evloop_create();
    assert(loop != NULL);

    int fds[2];
    assert(pipe(fds) == 0);
    assert(set_nonblocking(fds[0]) == 0);
    assert(set_nonblocking(fds[1]) == 0);

    pipe_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.read_fd = fds[0];
    ctx.write_fd = fds[1];
    ctx.msg = "KiraOS-v2.1.0-epoll-payload";
    ctx.msg_len = strlen(ctx.msg);

    /* Add read fd initially with KIRA_EV_ERR only, then modify to READ|ERR */
    assert(kira_evloop_fd_add(loop, fds[0], KIRA_EV_ERR, on_pipe_read, &ctx) == 0);
    assert(kira_evloop_fd_mod(loop, fds[0], KIRA_EV_READ | KIRA_EV_ERR, on_pipe_read, &ctx) == 0);
    assert(kira_evloop_fd_add(loop, fds[1], KIRA_EV_WRITE, on_pipe_write, &ctx) == 0);
    assert(kira_evloop_fd_count(loop) == 2);

    /* Duplicate add must fail with EEXIST */
    assert(kira_evloop_fd_add(loop, fds[0], KIRA_EV_READ, on_pipe_read, &ctx) == -1);
    assert(errno == EEXIST);

    assert(kira_evloop_run(loop) == 0);
    assert(ctx.write_events >= 1);
    assert(ctx.read_events >= 1);
    assert(ctx.written == ctx.msg_len);
    assert(ctx.received == ctx.msg_len);
    assert(strcmp(ctx.recv_buf, ctx.msg) == 0);
    assert(kira_evloop_fd_count(loop) == 0);

    /* Removing already-removed fd must fail with ENOENT */
    assert(kira_evloop_fd_del(loop, fds[0]) == -1);
    assert(errno == ENOENT);

    /* Verify KIRA_EV_ERR (EPOLLHUP) fires when write end is closed */
    ctx.err_seen = false;
    assert(kira_evloop_fd_add(loop, fds[0], KIRA_EV_READ | KIRA_EV_ERR, on_pipe_hup, &ctx) == 0);
    close(fds[1]);
    int dispatched = kira_evloop_run_once(loop, 100);
    assert(dispatched >= 1);
    assert(ctx.err_seen == true);

    assert(kira_evloop_fd_del(loop, fds[0]) == 0);
    assert(kira_evloop_fd_count(loop) == 0);
    close(fds[0]);
    kira_evloop_destroy(loop);
}

/* ---------- Test 2: One-shot timer firing & ordering ---------- */

typedef struct {
    int order[3];
    int count;
    uint64_t start_ms;
    uint64_t fired_ms[3];
} oneshot_ctx_t;

static void on_oneshot_a(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    (void)loop;
    (void)id;
    oneshot_ctx_t *ctx = (oneshot_ctx_t *)ud;
    ctx->fired_ms[ctx->count] = kira_evloop_now_ms();
    ctx->order[ctx->count++] = 1;
}

static void on_oneshot_b(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    (void)loop;
    (void)id;
    oneshot_ctx_t *ctx = (oneshot_ctx_t *)ud;
    ctx->fired_ms[ctx->count] = kira_evloop_now_ms();
    ctx->order[ctx->count++] = 2;
}

static void on_oneshot_c(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    (void)loop;
    (void)id;
    oneshot_ctx_t *ctx = (oneshot_ctx_t *)ud;
    ctx->fired_ms[ctx->count] = kira_evloop_now_ms();
    ctx->order[ctx->count++] = 3;
}

static void test_oneshot_timers(void) {
    kira_evloop_t *loop = kira_evloop_create();
    assert(loop != NULL);

    oneshot_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.start_ms = kira_evloop_now_ms();

    /* Schedule out of order: 40ms, 10ms, 25ms */
    kira_evloop_timer_id_t t3 = kira_evloop_timer_add_oneshot(loop, 40, on_oneshot_c, &ctx);
    kira_evloop_timer_id_t t1 = kira_evloop_timer_add_oneshot(loop, 10, on_oneshot_a, &ctx);
    kira_evloop_timer_id_t t2 = kira_evloop_timer_add_oneshot(loop, 25, on_oneshot_b, &ctx);

    assert(t1 != KIRA_EVLOOP_TIMER_INVALID);
    assert(t2 != KIRA_EVLOOP_TIMER_INVALID);
    assert(t3 != KIRA_EVLOOP_TIMER_INVALID);
    assert(kira_evloop_timer_count(loop) == 3);

    assert(kira_evloop_run(loop) == 0);
    assert(ctx.count == 3);
    assert(ctx.order[0] == 1);
    assert(ctx.order[1] == 2);
    assert(ctx.order[2] == 3);
    assert(ctx.fired_ms[2] >= ctx.start_ms + 35);
    assert(kira_evloop_timer_count(loop) == 0);

    kira_evloop_destroy(loop);
}

/* ---------- Test 3: Periodic timer firing + self-cancellation & external cancellation ---------- */

typedef struct {
    int ticks;
    int target_ticks;
    kira_evloop_timer_id_t victim_id;
    int victim_fired;
} periodic_ctx_t;

static void on_victim_timer(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    (void)loop;
    (void)id;
    periodic_ctx_t *ctx = (periodic_ctx_t *)ud;
    ctx->victim_fired++;
}

static void on_periodic_tick(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    periodic_ctx_t *ctx = (periodic_ctx_t *)ud;
    ctx->ticks++;

    if (ctx->ticks == 2 && ctx->victim_id != KIRA_EVLOOP_TIMER_INVALID) {
        /* Cancel another pending timer from inside a callback */
        assert(kira_evloop_timer_cancel(loop, ctx->victim_id) == 0);
        ctx->victim_id = KIRA_EVLOOP_TIMER_INVALID;
    }

    if (ctx->ticks >= ctx->target_ticks) {
        /* Self-cancel periodic timer */
        assert(kira_evloop_timer_cancel(loop, id) == 0);
    }
}

static void test_periodic_timer_and_cancel(void) {
    kira_evloop_t *loop = kira_evloop_create();
    assert(loop != NULL);

    periodic_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.target_ticks = 4;

    /* 0ms periodic interval must be rejected */
    assert(kira_evloop_timer_add_periodic(loop, 0, on_periodic_tick, &ctx) == KIRA_EVLOOP_TIMER_INVALID);

    ctx.victim_id = kira_evloop_timer_add_oneshot(loop, 500, on_victim_timer, &ctx);
    assert(ctx.victim_id != KIRA_EVLOOP_TIMER_INVALID);

    kira_evloop_timer_id_t pid = kira_evloop_timer_add_periodic(loop, 10, on_periodic_tick, &ctx);
    assert(pid != KIRA_EVLOOP_TIMER_INVALID);
    assert(kira_evloop_timer_count(loop) == 2);

    assert(kira_evloop_run(loop) == 0);
    assert(ctx.ticks == 4);
    assert(ctx.victim_fired == 0);
    assert(kira_evloop_timer_count(loop) == 0);

    /* Cancelling already-cancelled timer fails with ENOENT */
    assert(kira_evloop_timer_cancel(loop, pid) == -1);
    assert(errno == ENOENT);

    kira_evloop_destroy(loop);
}

/* ---------- Test 4: kira_evloop_stop() halts loop with active fds & timers ---------- */

typedef struct {
    int stop_called;
    int late_fired;
    bool was_running;
} stop_ctx_t;

static void on_stop_trigger(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    (void)id;
    stop_ctx_t *ctx = (stop_ctx_t *)ud;
    ctx->was_running = kira_evloop_is_running(loop);
    ctx->stop_called++;
    kira_evloop_stop(loop);
}

static void on_late_timer(kira_evloop_t *loop, kira_evloop_timer_id_t id, void *ud) {
    (void)loop;
    (void)id;
    stop_ctx_t *ctx = (stop_ctx_t *)ud;
    ctx->late_fired++;
}

static void on_dummy_fd(kira_evloop_t *loop, int fd, uint32_t events, void *ud) {
    (void)loop;
    (void)fd;
    (void)events;
    (void)ud;
}

static void test_evloop_stop(void) {
    kira_evloop_t *loop = kira_evloop_create();
    assert(loop != NULL);

    int fds[2];
    assert(pipe(fds) == 0);

    stop_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    /* Register an idle read fd and a far-future timer, plus a 15ms stop timer */
    assert(kira_evloop_fd_add(loop, fds[0], KIRA_EV_READ, on_dummy_fd, NULL) == 0);
    assert(kira_evloop_timer_add_oneshot(loop, 5000, on_late_timer, &ctx) != KIRA_EVLOOP_TIMER_INVALID);
    assert(kira_evloop_timer_add_oneshot(loop, 15, on_stop_trigger, &ctx) != KIRA_EVLOOP_TIMER_INVALID);

    uint64_t t0 = kira_evloop_now_ms();
    assert(kira_evloop_run(loop) == 0);
    uint64_t elapsed = kira_evloop_now_ms() - t0;

    assert(ctx.stop_called == 1);
    assert(ctx.was_running == true);
    assert(ctx.late_fired == 0);
    assert(!kira_evloop_is_running(loop));
    assert(elapsed < 1000);
    assert(kira_evloop_fd_count(loop) == 1);
    assert(kira_evloop_timer_count(loop) == 1);

    assert(kira_evloop_fd_del(loop, fds[0]) == 0);
    close(fds[0]);
    close(fds[1]);
    kira_evloop_destroy(loop);
}

int main(void) {
    test_pipe_read_write_and_fd_removal();
    test_oneshot_timers();
    test_periodic_timer_and_cancel();
    test_evloop_stop();

    printf("PASS: test_evloop (pipe read/write/err, fd mod/del, one-shot timers, periodic timer + cancel, evloop_stop)\n");
    return 0;
}
