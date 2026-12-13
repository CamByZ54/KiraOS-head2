#define _POSIX_C_SOURCE 200809L

#include "kira_loop.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_FALSE(cond) ASSERT_TRUE(!(cond))

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a); \
    long long _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_failed; \
    fn(); \
    if (g_failed == _before) { \
        g_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

/* ---------- Test 1: Lifecycle & Validation ---------- */

static void dummy_fd_cb(kira_loop_t *loop, int fd, uint32_t revents, void *ud) {
    (void)loop;
    (void)fd;
    (void)revents;
    (void)ud;
}

static void dummy_timer_cb(kira_loop_t *loop, kira_timer_id_t id, void *ud) {
    (void)loop;
    (void)id;
    (void)ud;
}

static void test_lifecycle_and_validation(void) {
    kira_loop_t loop;
    ASSERT_EQ_INT(kira_loop_init(NULL), KIRA_LOOP_ERR_INVALID);
    ASSERT_EQ_INT(kira_loop_init(&loop), KIRA_LOOP_OK);

    ASSERT_FALSE(kira_loop_is_running(&loop));
    ASSERT_FALSE(kira_loop_is_stopped(&loop));
    ASSERT_EQ_INT(kira_loop_next_timeout_ms(&loop, kira_loop_now_ms()), -1);

    /* Invalid FD operations */
    ASSERT_EQ_INT(kira_loop_add_fd(&loop, -1, KIRA_LOOP_READ, dummy_fd_cb, NULL),
                  KIRA_LOOP_ERR_INVALID);
    ASSERT_EQ_INT(kira_loop_add_fd(&loop, 0, 0u, dummy_fd_cb, NULL),
                  KIRA_LOOP_ERR_INVALID);
    ASSERT_EQ_INT(kira_loop_add_fd(&loop, 0, KIRA_LOOP_READ, NULL, NULL),
                  KIRA_LOOP_ERR_INVALID);
    ASSERT_EQ_INT(kira_loop_remove_fd(&loop, 999), KIRA_LOOP_ERR_NOT_FOUND);

    /* Invalid timer operations */
    ASSERT_EQ_INT(kira_loop_add_timer(&loop, 10u, false, NULL, NULL), KIRA_TIMER_INVALID);
    ASSERT_EQ_INT(kira_loop_add_timer(&loop, 0u, true, dummy_timer_cb, NULL), KIRA_TIMER_INVALID);
    ASSERT_EQ_INT(kira_loop_cancel_timer(&loop, KIRA_TIMER_INVALID), KIRA_LOOP_ERR_INVALID);
    ASSERT_EQ_INT(kira_loop_cancel_timer(&loop, 42u), KIRA_LOOP_ERR_NOT_FOUND);

    /* Duplicate FD detection & removal */
    int pfd[2];
    ASSERT_EQ_INT(pipe(pfd), 0);
    ASSERT_EQ_INT(kira_loop_add_fd(&loop, pfd[0], KIRA_LOOP_READ, dummy_fd_cb, NULL),
                  KIRA_LOOP_OK);
    ASSERT_TRUE(kira_loop_has_fd(&loop, pfd[0]));
    ASSERT_EQ_INT(kira_loop_add_fd(&loop, pfd[0], KIRA_LOOP_READ, dummy_fd_cb, NULL),
                  KIRA_LOOP_ERR_EXISTS);
    ASSERT_EQ_INT(kira_loop_mod_fd(&loop, pfd[0], KIRA_LOOP_READ | KIRA_LOOP_WRITE, NULL, NULL),
                  KIRA_LOOP_OK);
    ASSERT_EQ_INT(kira_loop_remove_fd(&loop, pfd[0]), KIRA_LOOP_OK);
    ASSERT_FALSE(kira_loop_has_fd(&loop, pfd[0]));

    close(pfd[0]);
    close(pfd[1]);
    kira_loop_destroy(&loop);
}

/* ---------- Test 2: Real pipe() READ & WRITE Watchers ---------- */

typedef struct {
    char     received[64];
    size_t   received_len;
    int      read_calls;
    int      write_calls;
    uint32_t last_revents;
    bool     wrote_payload;
    int      write_fd;
} pipe_ctx_t;

static void on_pipe_writable(kira_loop_t *loop, int fd, uint32_t revents, void *ud) {
    pipe_ctx_t *ctx = (pipe_ctx_t *)ud;
    ctx->write_calls++;
    if ((revents & KIRA_LOOP_WRITE) != 0u && !ctx->wrote_payload) {
        const char *msg = "KIRA_LOOP_PING";
        ssize_t n = write(fd, msg, strlen(msg));
        if (n == (ssize_t)strlen(msg)) {
            ctx->wrote_payload = true;
            /* Unregister write watcher once sent */
            (void)kira_loop_remove_fd(loop, fd);
        }
    }
}

static void on_pipe_readable(kira_loop_t *loop, int fd, uint32_t revents, void *ud) {
    pipe_ctx_t *ctx = (pipe_ctx_t *)ud;
    ctx->read_calls++;
    ctx->last_revents = revents;
    if ((revents & KIRA_LOOP_READ) != 0u) {
        ssize_t n = read(fd,
                         ctx->received + ctx->received_len,
                         sizeof(ctx->received) - 1u - ctx->received_len);
        if (n > 0) {
            ctx->received_len += (size_t)n;
            ctx->received[ctx->received_len] = '\0';
        }
        if (strcmp(ctx->received, "KIRA_LOOP_PING") == 0) {
            kira_loop_stop(loop);
        }
    }
}

static void test_pipe_read_and_write_wakeups(void) {
    kira_loop_t loop;
    ASSERT_EQ_INT(kira_loop_init(&loop), KIRA_LOOP_OK);

    int pfd[2];
    ASSERT_EQ_INT(pipe(pfd), 0);
    ASSERT_TRUE(fcntl(pfd[0], F_SETFL, O_NONBLOCK) == 0);
    ASSERT_TRUE(fcntl(pfd[1], F_SETFL, O_NONBLOCK) == 0);

    pipe_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.write_fd = pfd[1];

    ASSERT_EQ_INT(kira_loop_add_fd(&loop, pfd[0], KIRA_LOOP_READ, on_pipe_readable, &ctx),
                  KIRA_LOOP_OK);
    ASSERT_EQ_INT(kira_loop_add_fd(&loop, pfd[1], KIRA_LOOP_WRITE, on_pipe_writable, &ctx),
                  KIRA_LOOP_OK);

    /* Step 1: write end becomes ready and writes "KIRA_LOOP_PING" */
    int rc = kira_loop_step(&loop, 100);
    ASSERT_TRUE(rc >= 1);
    ASSERT_TRUE(ctx.wrote_payload);
    ASSERT_EQ_INT(ctx.write_calls, 1);
    ASSERT_FALSE(kira_loop_has_fd(&loop, pfd[1]));

    /* Step 2 (if read wasn't already dispatched in step 1): read end wakes up and stops loop */
    if (!kira_loop_is_stopped(&loop)) {
        rc = kira_loop_step(&loop, 100);
        ASSERT_TRUE(rc >= 1);
    }

    ASSERT_TRUE(kira_loop_is_stopped(&loop));
    ASSERT_EQ_INT(ctx.read_calls, 1);
    ASSERT_TRUE((ctx.last_revents & KIRA_LOOP_READ) != 0u);
    ASSERT_TRUE(strcmp(ctx.received, "KIRA_LOOP_PING") == 0);

    close(pfd[0]);
    close(pfd[1]);
    kira_loop_destroy(&loop);
}

/* ---------- Test 3: One-Shot & Repeating Millisecond Timers ---------- */

typedef struct {
    int             oneshot_count;
    int             repeat_count;
    uint64_t        repeat_times[8];
    kira_timer_id_t oneshot_id;
    kira_timer_id_t repeat_id;
    kira_timer_id_t cancelled_id;
    int             cancelled_fired;
} timer_ctx_t;

static void on_oneshot_timer(kira_loop_t *loop, kira_timer_id_t id, void *ud) {
    timer_ctx_t *ctx = (timer_ctx_t *)ud;
    (void)loop;
    if (id == ctx->oneshot_id) {
        ctx->oneshot_count++;
    }
}

static void on_cancelled_timer(kira_loop_t *loop, kira_timer_id_t id, void *ud) {
    timer_ctx_t *ctx = (timer_ctx_t *)ud;
    (void)loop;
    (void)id;
    ctx->cancelled_fired++;
}

static void on_repeat_timer(kira_loop_t *loop, kira_timer_id_t id, void *ud) {
    timer_ctx_t *ctx = (timer_ctx_t *)ud;
    if (id == ctx->repeat_id) {
        if (ctx->repeat_count < 8) {
            ctx->repeat_times[ctx->repeat_count] = kira_loop_now_ms();
        }
        ctx->repeat_count++;
        if (ctx->repeat_count == 2) {
            /* Cancel the 3rd timer before it can fire */
            (void)kira_loop_cancel_timer(loop, ctx->cancelled_id);
        }
        if (ctx->repeat_count >= 4) {
            kira_loop_stop(loop);
        }
    }
}

static void test_oneshot_and_repeating_timers(void) {
    kira_loop_t loop;
    ASSERT_EQ_INT(kira_loop_init(&loop), KIRA_LOOP_OK);

    timer_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    uint64_t t_start = kira_loop_now_ms();

    ctx.oneshot_id = kira_loop_add_timer(&loop, 15u, false, on_oneshot_timer, &ctx);
    ctx.repeat_id = kira_loop_add_timer(&loop, 20u, true, on_repeat_timer, &ctx);
    ctx.cancelled_id = kira_loop_add_timer(&loop, 500u, false, on_cancelled_timer, &ctx);

    ASSERT_TRUE(ctx.oneshot_id != KIRA_TIMER_INVALID);
    ASSERT_TRUE(ctx.repeat_id != KIRA_TIMER_INVALID);
    ASSERT_TRUE(ctx.cancelled_id != KIRA_TIMER_INVALID);
    ASSERT_TRUE(kira_loop_has_timer(&loop, ctx.oneshot_id));
    ASSERT_TRUE(kira_loop_has_timer(&loop, ctx.repeat_id));
    ASSERT_TRUE(kira_loop_has_timer(&loop, ctx.cancelled_id));

    ASSERT_EQ_INT(kira_loop_run(&loop), KIRA_LOOP_OK);

    uint64_t elapsed = kira_loop_now_ms() - t_start;

    ASSERT_TRUE(kira_loop_is_stopped(&loop));
    ASSERT_FALSE(kira_loop_is_running(&loop));
    ASSERT_EQ_INT(ctx.oneshot_count, 1);
    ASSERT_EQ_INT(ctx.repeat_count, 4);
    ASSERT_EQ_INT(ctx.cancelled_fired, 0);
    ASSERT_FALSE(kira_loop_has_timer(&loop, ctx.oneshot_id));
    ASSERT_FALSE(kira_loop_has_timer(&loop, ctx.cancelled_id));
    ASSERT_TRUE(kira_loop_has_timer(&loop, ctx.repeat_id));

    /* 4 repeating ticks at 20ms interval should take at least ~60ms total */
    ASSERT_TRUE(elapsed >= 60u);
    ASSERT_TRUE(elapsed < 1000u);

    /* Timestamps should be monotonically non-decreasing */
    for (int i = 1; i < 4; i++) {
        ASSERT_TRUE(ctx.repeat_times[i] >= ctx.repeat_times[i - 1]);
    }

    kira_loop_stats_t st;
    kira_loop_get_stats(&loop, &st);
    ASSERT_EQ_INT(st.timer_fires, 5);
    ASSERT_EQ_INT(st.active_timers, 1);

    kira_loop_destroy(&loop);
}

/* ---------- Test 4: Combined Pipe FD + Repeating Timer + Stop/Reset ---------- */

typedef struct {
    int  write_fd;
    int  ticks;
    int  msgs_received;
    char last_byte;
} combo_ctx_t;

static void on_combo_timer(kira_loop_t *loop, kira_timer_id_t id, void *ud) {
    combo_ctx_t *ctx = (combo_ctx_t *)ud;
    (void)loop;
    (void)id;
    ctx->ticks++;
    char ch = (char)('A' + (ctx->ticks - 1));
    ssize_t wr = write(ctx->write_fd, &ch, 1u);
    (void)wr;
}

static void on_combo_pipe_read(kira_loop_t *loop, int fd, uint32_t revents, void *ud) {
    combo_ctx_t *ctx = (combo_ctx_t *)ud;
    if ((revents & KIRA_LOOP_READ) != 0u) {
        char ch = 0;
        while (read(fd, &ch, 1u) == 1) {
            ctx->msgs_received++;
            ctx->last_byte = ch;
        }
        if (ctx->msgs_received >= 3) {
            kira_loop_stop(loop);
        }
    }
}

static void test_combined_pipe_and_repeating_timer(void) {
    kira_loop_t loop;
    ASSERT_EQ_INT(kira_loop_init(&loop), KIRA_LOOP_OK);

    int pfd[2];
    ASSERT_EQ_INT(pipe(pfd), 0);
    ASSERT_TRUE(fcntl(pfd[0], F_SETFL, O_NONBLOCK) == 0);
    ASSERT_TRUE(fcntl(pfd[1], F_SETFL, O_NONBLOCK) == 0);

    combo_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.write_fd = pfd[1];

    ASSERT_EQ_INT(kira_loop_add_fd(&loop, pfd[0], KIRA_LOOP_READ, on_combo_pipe_read, &ctx),
                  KIRA_LOOP_OK);
    kira_timer_id_t tid = kira_loop_add_timer(&loop, 15u, true, on_combo_timer, &ctx);
    ASSERT_TRUE(tid != KIRA_TIMER_INVALID);

    /* Drive via kira_loop_step() until stopped */
    int guard = 0;
    while (!kira_loop_is_stopped(&loop) && guard < 100) {
        int rc = kira_loop_step(&loop, 50);
        ASSERT_TRUE(rc >= 0);
        guard++;
    }

    ASSERT_TRUE(kira_loop_is_stopped(&loop));
    ASSERT_EQ_INT(ctx.msgs_received, 3);
    ASSERT_EQ_INT(ctx.last_byte, 'C');
    ASSERT_TRUE(ctx.ticks >= 3);

    /* Verify stopped loop returns 0 immediately without blocking */
    uint64_t t0 = kira_loop_now_ms();
    ASSERT_EQ_INT(kira_loop_step(&loop, 500), 0);
    ASSERT_TRUE((kira_loop_now_ms() - t0) < 50u);

    /* Verify reset_stop allows resuming and wakeup interrupts poll */
    kira_loop_reset_stop(&loop);
    ASSERT_FALSE(kira_loop_is_stopped(&loop));
    ASSERT_EQ_INT(kira_loop_wakeup(&loop), KIRA_LOOP_OK);
    ASSERT_TRUE(kira_loop_step(&loop, 50) >= 0);

    kira_loop_stats_t st;
    kira_loop_get_stats(&loop, &st);
    ASSERT_TRUE(st.fd_dispatches >= 3u);
    ASSERT_TRUE(st.timer_fires >= 3u);
    ASSERT_TRUE(st.wakeups >= 1u);

    close(pfd[0]);
    close(pfd[1]);
    kira_loop_destroy(&loop);
}

/* ---------- Test 5: Pipe HUP Detection ---------- */

typedef struct {
    bool     got_hup;
    uint32_t revents;
} hup_ctx_t;

static void on_pipe_hup(kira_loop_t *loop, int fd, uint32_t revents, void *ud) {
    hup_ctx_t *ctx = (hup_ctx_t *)ud;
    (void)fd;
    ctx->revents = revents;
    if ((revents & KIRA_LOOP_HUP) != 0u) {
        ctx->got_hup = true;
        kira_loop_stop(loop);
    }
}

static void test_pipe_hup_event(void) {
    kira_loop_t loop;
    ASSERT_EQ_INT(kira_loop_init(&loop), KIRA_LOOP_OK);

    int pfd[2];
    ASSERT_EQ_INT(pipe(pfd), 0);

    hup_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    ASSERT_EQ_INT(kira_loop_add_fd(&loop, pfd[0], KIRA_LOOP_READ, on_pipe_hup, &ctx),
                  KIRA_LOOP_OK);

    /* Close write end to trigger POLLHUP on read end */
    close(pfd[1]);

    int rc = kira_loop_step(&loop, 100);
    ASSERT_TRUE(rc >= 1);
    ASSERT_TRUE(ctx.got_hup);
    ASSERT_TRUE(kira_loop_is_stopped(&loop));

    close(pfd[0]);
    kira_loop_destroy(&loop);
}

int main(void) {
    printf("=== KiraOS v1.8.0 Poll-Backed Reactor Event Loop & Timer Engine Tests ===\n");
    RUN_TEST(test_lifecycle_and_validation);
    RUN_TEST(test_pipe_read_and_write_wakeups);
    RUN_TEST(test_oneshot_and_repeating_timers);
    RUN_TEST(test_combined_pipe_and_repeating_timer);
    RUN_TEST(test_pipe_hup_event);

    printf("Summary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
