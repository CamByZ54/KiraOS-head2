/*
 * test_svc.c — Unit & integration tests for KiraOS v0.6.0 Native Service Supervisor
 *
 * Spawns real POSIX child processes (/bin/true and /bin/sleep 5), verifies
 * non-blocking reaping via waitpid(WNOHANG), clean SIGTERM termination,
 * exponential backoff calculation, restart policy state transitions,
 * child FD hygiene / setsid / SIGPIPE reset, PGID teardown, ECHILD reap accounting,
 * strict name/config validation, overflow-safe backoff clamping, and state transition guards.
 */
#define _POSIX_C_SOURCE 200809L

#include "kira_svc.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec  = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

static bool pid_is_dead_or_zombie(pid_t pid) {
    if (kill(pid, 0) == -1 && errno == ESRCH) {
        return true;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) {
        return true;
    }
    char line[128];
    bool is_zombie = false;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "State:", 6) == 0) {
            if (strstr(line, "Z") != NULL || strstr(line, "X") != NULL) {
                is_zombie = true;
            }
            break;
        }
    }
    fclose(f);
    return is_zombie;
}

static void test_backoff_calculation(void) {
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 0u) == 0u);
    assert(kira_svc_calc_backoff_ms(0u,   30000u, 3u) == 0u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 1u) == 100u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 2u) == 200u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 3u) == 400u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 4u) == 800u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 5u) == 1600u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 9u) == 25600u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 10u) == 30000u);
    /* Overflow safety for huge restart counts */
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 64u) == 30000u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 1000u) == 30000u);
    /* max_ms < base_ms clamps cleanly to base_ms */
    assert(kira_svc_calc_backoff_ms(500u, 100u, 1u) == 500u);

    printf("[PASS] test_backoff_calculation\n");
}

static void test_registry_management(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);
    assert(sup.count == 0);

    const char *argv_true[] = {"/bin/true", NULL};
    kira_svc_config_t cfg = {
        .name            = "oneshot-true",
        .binary          = "/bin/true",
        .argv            = argv_true,
        .restart_policy  = KIRA_SVC_RESTART_NEVER,
        .max_restarts    = 3u,
        .backoff_base_ms = 50u,
        .backoff_max_ms  = 1000u,
        .critical        = false
    };

    int idx = kira_svc_register(&sup, &cfg);
    assert(idx == 0);
    assert(sup.count == 1);
    assert(kira_svc_find(&sup, "oneshot-true") == 0);
    assert(kira_svc_find(&sup, "nonexistent") == -1);

    /* Duplicate registration must fail with -EEXIST */
    assert(kira_svc_register(&sup, &cfg) == -EEXIST);

    const kira_svc_t *svc = kira_svc_get(&sup, idx);
    assert(svc != NULL);
    assert(strcmp(svc->name, "oneshot-true") == 0);
    assert(strcmp(svc->binary, "/bin/true") == 0);
    assert(svc->argc == 1);
    assert(svc->pid == -1);
    assert(svc->state == KIRA_SVC_STOPPED);
    assert(strcmp(kira_svc_state_str(svc->state), "STOPPED") == 0);
    assert(strcmp(kira_svc_policy_str(svc->restart_policy), "NEVER") == 0);

    /* Invalid arguments */
    assert(kira_svc_register(NULL, &cfg) == -EINVAL);
    assert(kira_svc_register(&sup, NULL) == -EINVAL);
    assert(kira_svc_get(&sup, -1) == NULL);
    assert(kira_svc_get(&sup, 99) == NULL);

    printf("[PASS] test_registry_management\n");
}

static void test_spawn_and_reap_bin_true(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_true[] = {"/bin/true", NULL};
    kira_svc_config_t cfg = {
        .name            = "svc-true",
        .binary          = "/bin/true",
        .argv            = argv_true,
        .restart_policy  = KIRA_SVC_RESTART_ON_FAILURE,
        .max_restarts    = 3u,
        .backoff_base_ms = 50u,
        .backoff_max_ms  = 500u,
        .critical        = false
    };

    int idx = kira_svc_register(&sup, &cfg);
    assert(idx == 0);
    assert(kira_svc_start(&sup, idx) == 0);

    const kira_svc_t *svc = kira_svc_get(&sup, idx);
    assert(svc != NULL);
    assert(svc->state == KIRA_SVC_RUNNING);
    assert(svc->pid > 0);
    assert(sup.total_spawns == 1);

    /* Poll non-blocking reap until /bin/true exits and is reaped */
    int total_reaped = 0;
    for (int i = 0; i < 200; i++) {
        int r = kira_svc_reap(&sup, kira_svc_now_ms());
        assert(r >= 0);
        total_reaped += r;
        if (svc->state != KIRA_SVC_RUNNING) {
            break;
        }
        sleep_ms(5u);
    }

    assert(total_reaped == 1);
    assert(svc->state == KIRA_SVC_STOPPED);
    assert(svc->pid == -1);
    assert(svc->last_exit_code == 0);
    assert(svc->last_term_signal == 0);
    assert(svc->restart_count == 0);

    printf("[PASS] test_spawn_and_reap_bin_true (exit_code=%d, state=%s)\n",
           svc->last_exit_code, kira_svc_state_str(svc->state));
}

static void test_backoff_and_failed_transition(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_true[] = {"/bin/true", NULL};
    kira_svc_config_t cfg = {
        .name            = "svc-true-always",
        .binary          = "/bin/true",
        .argv            = argv_true,
        .restart_policy  = KIRA_SVC_RESTART_ALWAYS,
        .max_restarts    = 2u,
        .backoff_base_ms = 25u,
        .backoff_max_ms  = 200u,
        .critical        = true
    };

    int idx = kira_svc_register(&sup, &cfg);
    assert(idx == 0);
    assert(kira_svc_start(&sup, idx) == 0);

    const kira_svc_t *svc = kira_svc_get(&sup, idx);
    assert(svc != NULL);

    /* Wait for first exit -> BACKOFF (restart_count=1, delay=25ms) */
    for (int i = 0; i < 200 && svc->state == KIRA_SVC_RUNNING; i++) {
        (void)kira_svc_reap(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(svc->state == KIRA_SVC_BACKOFF);
    assert(svc->restart_count == 1u);
    assert(svc->backoff_delay_ms == 25u);

    /* Wait for backoff to expire and tick -> respawn -> second exit -> BACKOFF (restart_count=2, delay=50ms) */
    for (int i = 0; i < 200 && svc->restart_count < 2u; i++) {
        (void)kira_svc_tick(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(svc->state == KIRA_SVC_BACKOFF);
    assert(svc->restart_count == 2u);
    assert(svc->backoff_delay_ms == 50u);

    /* Wait for second backoff to expire, respawn, and exit -> FAILED (max_restarts=2 reached) */
    for (int i = 0; i < 200 && svc->state != KIRA_SVC_FAILED; i++) {
        (void)kira_svc_tick(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(svc->state == KIRA_SVC_FAILED);
    assert(svc->pid == -1);
    assert(svc->restart_count == 2u);
    assert(sup.total_spawns == 3u);
    assert(sup.total_restarts == 2u);

    printf("[PASS] test_backoff_and_failed_transition (spawns=%llu, restarts=%llu, final=%s)\n",
           (unsigned long long)sup.total_spawns,
           (unsigned long long)sup.total_restarts,
           kira_svc_state_str(svc->state));
}

static void test_spawn_and_sigterm_bin_sleep(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_sleep[] = {"/bin/sleep", "5", NULL};
    kira_svc_config_t cfg = {
        .name            = "svc-sleep",
        .binary          = "/bin/sleep",
        .argv            = argv_sleep,
        .restart_policy  = KIRA_SVC_RESTART_ALWAYS,
        .max_restarts    = 5u,
        .backoff_base_ms = 100u,
        .backoff_max_ms  = 5000u,
        .critical        = true
    };

    int idx = kira_svc_register(&sup, &cfg);
    assert(idx == 0);
    assert(kira_svc_start(&sup, idx) == 0);

    const kira_svc_t *svc = kira_svc_get(&sup, idx);
    assert(svc != NULL);
    assert(svc->state == KIRA_SVC_RUNNING);
    pid_t child_pid = svc->pid;
    assert(child_pid > 0);

    /* Confirm process stays alive across a non-blocking reap */
    sleep_ms(30u);
    assert(kira_svc_reap(&sup, kira_svc_now_ms()) == 0);
    assert(svc->state == KIRA_SVC_RUNNING);
    assert(svc->pid == child_pid);

    /* Cleanly stop via SIGTERM */
    assert(kira_svc_stop(&sup, idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(svc->state == KIRA_SVC_STOPPED);
    assert(svc->pid == -1);
    assert(svc->last_term_signal == SIGTERM);
    assert(sup.total_reaps == 1u);
    assert(sup.total_stops == 1u);

    /* Verify child is completely reaped (no zombie, ESRCH on kill(0)) */
    assert(kill(child_pid, 0) == -1 && errno == ESRCH);

    printf("[PASS] test_spawn_and_sigterm_bin_sleep (pid=%d terminated by sig=%d)\n",
           (int)child_pid, svc->last_term_signal);
}

static void test_start_all_and_stop_all(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_sleep[] = {"/bin/sleep", "5", NULL};
    kira_svc_config_t c1 = {
        .name = "daemon-a", .binary = "/bin/sleep", .argv = argv_sleep,
        .restart_policy = KIRA_SVC_RESTART_ALWAYS, .max_restarts = 3u,
        .backoff_base_ms = 100u, .backoff_max_ms = 1000u, .critical = true
    };
    kira_svc_config_t c2 = {
        .name = "daemon-b", .binary = "/bin/sleep", .argv = argv_sleep,
        .restart_policy = KIRA_SVC_RESTART_ON_FAILURE, .max_restarts = 3u,
        .backoff_base_ms = 100u, .backoff_max_ms = 1000u, .critical = false
    };

    int i1 = kira_svc_register(&sup, &c1);
    int i2 = kira_svc_register(&sup, &c2);
    assert(i1 == 0 && i2 == 1);

    assert(kira_svc_start_all(&sup) == 2);
    pid_t p1 = kira_svc_get(&sup, i1)->pid;
    pid_t p2 = kira_svc_get(&sup, i2)->pid;
    assert(p1 > 0 && p2 > 0 && p1 != p2);

    sleep_ms(20u);
    assert(kira_svc_stop_all(&sup, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(kira_svc_get(&sup, i1)->state == KIRA_SVC_STOPPED);
    assert(kira_svc_get(&sup, i2)->state == KIRA_SVC_STOPPED);
    assert(sup.total_reaps == 2u);
    assert(sup.total_stops == 2u);
    assert(kill(p1, 0) == -1 && errno == ESRCH);
    assert(kill(p2, 0) == -1 && errno == ESRCH);

    printf("[PASS] test_start_all_and_stop_all (stopped pids %d, %d)\n",
           (int)p1, (int)p2);
}

static void test_child_fd_hygiene_setsid_and_sigpipe(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    /* Open an inheritable pipe (no O_CLOEXEC, FDs >= 3) before spawning child */
    int pfd[2];
    assert(pipe(pfd) == 0);
    assert(pfd[0] >= 3 && pfd[1] >= 3);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    assert(fl >= 0);
    assert(fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK) == 0);

    const char *argv_sleep[] = {"/bin/sleep", "5", NULL};
    kira_svc_config_t cfg_sleep = {
        .name = "svc-fd-hygiene", .binary = "/bin/sleep", .argv = argv_sleep,
        .restart_policy = KIRA_SVC_RESTART_NEVER, .max_restarts = 1u,
        .backoff_base_ms = 50u, .backoff_max_ms = 500u, .critical = false
    };
    int idx = kira_svc_register(&sup, &cfg_sleep);
    assert(idx == 0);
    assert(kira_svc_start(&sup, idx) == 0);

    pid_t child_pid = kira_svc_get(&sup, idx)->pid;
    assert(child_pid > 0);

    /* Close parent write end; child must not keep pfd[1] open after execv() */
    assert(close(pfd[1]) == 0);
    bool got_eof = false;
    for (int i = 0; i < 200; i++) {
        char buf = 0;
        ssize_t n = read(pfd[0], &buf, 1);
        if (n == 0) {
            got_eof = true;
            break;
        }
        assert(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
        sleep_ms(5u);
    }
    assert(close(pfd[0]) == 0);
    assert(got_eof);

    /* Child must have its own session/PGID via setsid() */
    pid_t pgid = -1;
    for (int i = 0; i < 100; i++) {
        pgid = getpgid(child_pid);
        if (pgid == child_pid) {
            break;
        }
        sleep_ms(5u);
    }
    assert(pgid == child_pid);

    assert(kira_svc_stop(&sup, idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(sup.total_reaps == 1u);
    assert(sup.total_stops == 1u);

    /* Verify SIGPIPE is reset to SIG_DFL in child even when parent ignores SIGPIPE */
    void (*prev_sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
    const char *argv_pipe[] = {"/bin/sh", "-c", "kill -PIPE $$", NULL};
    kira_svc_config_t cfg_pipe = {
        .name = "svc-sigpipe", .binary = "/bin/sh", .argv = argv_pipe,
        .restart_policy = KIRA_SVC_RESTART_NEVER, .max_restarts = 1u,
        .backoff_base_ms = 50u, .backoff_max_ms = 500u, .critical = false
    };
    int idx2 = kira_svc_register(&sup, &cfg_pipe);
    assert(idx2 == 1);
    assert(kira_svc_start(&sup, idx2) == 0);
    (void)signal(SIGPIPE, prev_sigpipe);

    const kira_svc_t *svc2 = kira_svc_get(&sup, idx2);
    for (int i = 0; i < 200 && svc2->state == KIRA_SVC_RUNNING; i++) {
        (void)kira_svc_reap(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(svc2->state == KIRA_SVC_FAILED);
    assert(svc2->last_term_signal == SIGPIPE);

    printf("[PASS] test_child_fd_hygiene_setsid_and_sigpipe (pgid=%d, sigpipe=%d)\n",
           (int)pgid, svc2->last_term_signal);
}

static void test_stop_kills_process_group(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *gpid_file = "./build/.t_svc_gpid";
    (void)unlink(gpid_file);

    const char *argv_pg[] = {
        "/bin/sh", "-c",
        "/bin/sleep 30 & echo $! > ./build/.t_svc_gpid; wait",
        NULL
    };
    kira_svc_config_t cfg = {
        .name = "svc-pgid", .binary = "/bin/sh", .argv = argv_pg,
        .restart_policy = KIRA_SVC_RESTART_NEVER, .max_restarts = 1u,
        .backoff_base_ms = 50u, .backoff_max_ms = 500u, .critical = false
    };
    int idx = kira_svc_register(&sup, &cfg);
    assert(idx == 0);
    assert(kira_svc_start(&sup, idx) == 0);

    pid_t child_pid = kira_svc_get(&sup, idx)->pid;
    assert(child_pid > 0);

    pid_t grandchild_pid = -1;
    for (int i = 0; i < 200; i++) {
        FILE *f = fopen(gpid_file, "r");
        if (f) {
            long val = 0;
            if (fscanf(f, "%ld", &val) == 1 && val > 0) {
                grandchild_pid = (pid_t)val;
            }
            fclose(f);
            if (grandchild_pid > 0) {
                break;
            }
        }
        sleep_ms(5u);
    }
    (void)unlink(gpid_file);
    assert(grandchild_pid > 0);
    assert(!pid_is_dead_or_zombie(grandchild_pid));
    assert(getpgid(grandchild_pid) == child_pid);

    assert(kira_svc_stop(&sup, idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(kira_svc_get(&sup, idx)->state == KIRA_SVC_STOPPED);
    assert(kira_svc_get(&sup, idx)->pid == -1);
    assert(sup.total_reaps == 1u);
    assert(sup.total_stops == 1u);

    /* Grandchild in the same PGID must also be terminated */
    bool grandchild_gone = false;
    for (int i = 0; i < 200; i++) {
        if (pid_is_dead_or_zombie(grandchild_pid)) {
            grandchild_gone = true;
            break;
        }
        sleep_ms(5u);
    }
    assert(grandchild_gone);

    printf("[PASS] test_stop_kills_process_group (leader=%d, grandchild=%d)\n",
           (int)child_pid, (int)grandchild_pid);
}

static void test_stop_echild_reap_accounting(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_false[] = {"/bin/false", NULL};
    kira_svc_config_t cfg = {
        .name = "svc-echild", .binary = "/bin/false", .argv = argv_false,
        .restart_policy = KIRA_SVC_RESTART_NEVER, .max_restarts = 1u,
        .backoff_base_ms = 50u, .backoff_max_ms = 500u, .critical = false
    };
    int idx = kira_svc_register(&sup, &cfg);
    assert(idx == 0);

    /* Run 1: reap normally so last_exit_code == 1 and total_reaps == 1 */
    assert(kira_svc_start(&sup, idx) == 0);
    const kira_svc_t *svc = kira_svc_get(&sup, idx);
    for (int i = 0; i < 200 && svc->state == KIRA_SVC_RUNNING; i++) {
        (void)kira_svc_reap(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(svc->state == KIRA_SVC_FAILED);
    assert(svc->last_exit_code == 1);
    assert(sup.total_reaps == 1u);

    /* Run 2: start again, then reap externally before kira_svc_stop() triggers ECHILD */
    assert(kira_svc_start(&sup, idx) == 0);
    pid_t pid2 = svc->pid;
    assert(pid2 > 0);

    int ext_status = 0;
    pid_t w = -1;
    do {
        w = waitpid(pid2, &ext_status, 0);
    } while (w < 0 && errno == EINTR);
    assert(w == pid2);

    /* kira_svc_stop() hits ECHILD: must NOT overwrite last_exit_code=0 or double-increment total_reaps */
    assert(kira_svc_stop(&sup, idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(svc->state == KIRA_SVC_STOPPED);
    assert(svc->pid == -1);
    assert(svc->last_exit_code == 1);
    assert(sup.total_reaps == 1u);
    assert(sup.total_stops == 1u);

    printf("[PASS] test_stop_echild_reap_accounting (last_exit_code=%d, total_reaps=%llu, total_stops=%llu)\n",
           svc->last_exit_code,
           (unsigned long long)sup.total_reaps,
           (unsigned long long)sup.total_stops);
}

static void test_strict_name_and_config_validation(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_true[] = {"/bin/true", NULL};
    kira_svc_config_t cfg = {
        .name            = NULL,
        .binary          = "/bin/true",
        .argv            = argv_true,
        .restart_policy  = KIRA_SVC_RESTART_NEVER,
        .max_restarts    = 1u,
        .backoff_base_ms = 50u,
        .backoff_max_ms  = 500u,
        .critical        = false
    };

    /* Reject NULL, empty, '.', '..', '/', '\\', and control chars (< 0x20 or 0x7F) */
    const char *bad_names[] = {
        "",
        ".",
        "..",
        "../escape",
        "svc..name",
        "a..",
        "foo/bar",
        "/abs-svc",
        "foo\\bar",
        "\x01svc",
        "svc\nname",
        "svc\rname",
        "svc\tname",
        "svc\x1f",
        "svc\x7f"
    };

    assert(kira_svc_validate_name(NULL) == -EINVAL);
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        assert(kira_svc_validate_name(bad_names[i]) == -EINVAL);
        cfg.name = bad_names[i];
        assert(kira_svc_register(&sup, &cfg) == -EINVAL);
    }

    /* Overlong name (length == KIRA_SVC_NAME_MAX) must fail with -ENAMETOOLONG */
    char overlong[KIRA_SVC_NAME_MAX + 2];
    memset(overlong, 'a', KIRA_SVC_NAME_MAX);
    overlong[KIRA_SVC_NAME_MAX] = '\0';
    assert(kira_svc_validate_name(overlong) == -ENAMETOOLONG);
    cfg.name = overlong;
    assert(kira_svc_register(&sup, &cfg) == -ENAMETOOLONG);

    /* Exact boundary name (length == KIRA_SVC_NAME_MAX - 1) must succeed */
    char max_valid[KIRA_SVC_NAME_MAX];
    memset(max_valid, 'b', KIRA_SVC_NAME_MAX - 1);
    max_valid[KIRA_SVC_NAME_MAX - 1] = '\0';
    assert(kira_svc_validate_name(max_valid) == 0);
    cfg.name = max_valid;
    assert(kira_svc_register(&sup, &cfg) == 0);

    /* Normal names with hyphens, underscores, and single dots must succeed */
    cfg.name = "kira-init.1_svc";
    assert(kira_svc_register(&sup, &cfg) == 1);

    /* Binary path with control chars must fail with -EINVAL */
    cfg.name   = "bad-bin-ctrl";
    cfg.binary = "/bin/true\n";
    assert(kira_svc_register(&sup, &cfg) == -EINVAL);

    /* Invalid restart policy must fail with -EINVAL */
    cfg.name           = "bad-policy";
    cfg.binary         = "/bin/true";
    cfg.restart_policy = (kira_svc_restart_policy_t)99;
    assert(kira_svc_register(&sup, &cfg) == -EINVAL);

    assert(sup.count == 2u);
    printf("[PASS] test_strict_name_and_config_validation\n");
}

static void test_backoff_overflow_clamping(void) {
    /* Shift boundary: shifts = 31 (restart_count = 32) and shifts >= 32 (restart_count >= 33) */
    assert(kira_svc_calc_backoff_ms(1u, UINT32_MAX, 32u) == 0x80000000u);
    assert(kira_svc_calc_backoff_ms(1u, UINT32_MAX, 33u) == UINT32_MAX);
    assert(kira_svc_calc_backoff_ms(1u, UINT32_MAX, UINT32_MAX) == UINT32_MAX);

    /* Max base_ms and max_ms with extreme restart counts must not overflow or invoke UB */
    assert(kira_svc_calc_backoff_ms(UINT32_MAX, UINT32_MAX, 1u) == UINT32_MAX);
    assert(kira_svc_calc_backoff_ms(UINT32_MAX, UINT32_MAX, 2u) == UINT32_MAX);
    assert(kira_svc_calc_backoff_ms(UINT32_MAX, UINT32_MAX, 32u) == UINT32_MAX);
    assert(kira_svc_calc_backoff_ms(UINT32_MAX, UINT32_MAX, UINT32_MAX) == UINT32_MAX);

    /* Zero max_ms defaults cap to base_ms */
    assert(kira_svc_calc_backoff_ms(250u, 0u, 10u) == 250u);
    assert(kira_svc_calc_backoff_ms(250u, 0u, UINT32_MAX) == 250u);

    /* Extreme restart_count with realistic cap */
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 32u) == 30000u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, 33u) == 30000u);
    assert(kira_svc_calc_backoff_ms(100u, 30000u, UINT32_MAX) == 30000u);

    printf("[PASS] test_backoff_overflow_clamping\n");
}

static void test_duplicate_and_invalid_state_transitions(void) {
    kira_svc_supervisor_t sup;
    kira_svc_init(&sup);

    const char *argv_sleep[] = {"/bin/sleep", "5", NULL};
    const char *argv_false[] = {"/bin/false", NULL};

    /* Fill registry to KIRA_SVC_MAX_SERVICES and verify duplicate vs full handling */
    char name_buf[32];
    for (int i = 0; i < KIRA_SVC_MAX_SERVICES; i++) {
        snprintf(name_buf, sizeof(name_buf), "svc-%02d", i);
        kira_svc_config_t cfg = {
            .name            = name_buf,
            .binary          = "/bin/true",
            .argv            = NULL,
            .restart_policy  = KIRA_SVC_RESTART_NEVER,
            .max_restarts    = 1u,
            .backoff_base_ms = 50u,
            .backoff_max_ms  = 500u,
            .critical        = false
        };
        assert(kira_svc_register(&sup, &cfg) == i);
    }
    kira_svc_config_t dup_cfg = {
        .name = "svc-00", .binary = "/bin/true", .argv = NULL,
        .restart_policy = KIRA_SVC_RESTART_NEVER
    };
    assert(kira_svc_register(&sup, &dup_cfg) == -EEXIST);
    kira_svc_config_t extra_cfg = {
        .name = "svc-overflow", .binary = "/bin/true", .argv = NULL,
        .restart_policy = KIRA_SVC_RESTART_NEVER
    };
    assert(kira_svc_register(&sup, &extra_cfg) == -ENOSPC);

    /* Fresh supervisor for state transition checks */
    kira_svc_init(&sup);

    kira_svc_config_t sleep_cfg = {
        .name            = "state-sleep",
        .binary          = "/bin/sleep",
        .argv            = argv_sleep,
        .restart_policy  = KIRA_SVC_RESTART_NEVER,
        .max_restarts    = 1u,
        .backoff_base_ms = 50u,
        .backoff_max_ms  = 500u,
        .critical        = false
    };
    int s_idx = kira_svc_register(&sup, &sleep_cfg);
    assert(s_idx == 0);

    /* Stopping an already-STOPPED service must fail with -EALREADY */
    assert(kira_svc_stop(&sup, s_idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == -EALREADY);

    /* Starting a RUNNING service must fail with -EALREADY */
    assert(kira_svc_start(&sup, s_idx) == 0);
    assert(kira_svc_start(&sup, s_idx) == -EALREADY);
    assert(kira_svc_stop(&sup, s_idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(kira_svc_stop(&sup, s_idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == -EALREADY);

    /* BACKOFF state: direct start must fail with -EBUSY; stop must cancel backoff cleanly */
    kira_svc_config_t backoff_cfg = {
        .name            = "state-backoff",
        .binary          = "/bin/false",
        .argv            = argv_false,
        .restart_policy  = KIRA_SVC_RESTART_ON_FAILURE,
        .max_restarts    = 3u,
        .backoff_base_ms = 5000u,
        .backoff_max_ms  = 10000u,
        .critical        = false
    };
    int b_idx = kira_svc_register(&sup, &backoff_cfg);
    assert(b_idx == 1);
    assert(kira_svc_start(&sup, b_idx) == 0);

    const kira_svc_t *b_svc = kira_svc_get(&sup, b_idx);
    for (int i = 0; i < 200 && b_svc->state == KIRA_SVC_RUNNING; i++) {
        (void)kira_svc_reap(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(b_svc->state == KIRA_SVC_BACKOFF);
    assert(kira_svc_start(&sup, b_idx) == -EBUSY);
    assert(kira_svc_stop(&sup, b_idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == 0);
    assert(b_svc->state == KIRA_SVC_STOPPED);
    assert(b_svc->backoff_delay_ms == 0u);
    assert(b_svc->next_restart_ms == 0u);

    /* FAILED state: stop must fail with -EINVAL and preserve FAILED state */
    kira_svc_config_t fail_cfg = {
        .name            = "state-fail",
        .binary          = "/bin/false",
        .argv            = argv_false,
        .restart_policy  = KIRA_SVC_RESTART_NEVER,
        .max_restarts    = 1u,
        .backoff_base_ms = 50u,
        .backoff_max_ms  = 500u,
        .critical        = false
    };
    int f_idx = kira_svc_register(&sup, &fail_cfg);
    assert(f_idx == 2);
    assert(kira_svc_start(&sup, f_idx) == 0);

    const kira_svc_t *f_svc = kira_svc_get(&sup, f_idx);
    for (int i = 0; i < 200 && f_svc->state == KIRA_SVC_RUNNING; i++) {
        (void)kira_svc_reap(&sup, kira_svc_now_ms());
        sleep_ms(5u);
    }
    assert(f_svc->state == KIRA_SVC_FAILED);
    assert(kira_svc_stop(&sup, f_idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == -EINVAL);
    assert(f_svc->state == KIRA_SVC_FAILED);

    /* Corrupted state must be rejected cleanly with -EINVAL */
    sup.services[f_idx].state = (kira_svc_state_t)99;
    assert(kira_svc_start(&sup, f_idx) == -EINVAL);
    assert(kira_svc_stop(&sup, f_idx, KIRA_SVC_DEFAULT_STOP_TIMEOUT_MS) == -EINVAL);

    printf("[PASS] test_duplicate_and_invalid_state_transitions\n");
}

int main(void) {
    test_backoff_calculation();
    test_registry_management();
    test_spawn_and_reap_bin_true();
    test_backoff_and_failed_transition();
    test_spawn_and_sigterm_bin_sleep();
    test_start_all_and_stop_all();
    test_child_fd_hygiene_setsid_and_sigpipe();
    test_stop_kills_process_group();
    test_stop_echild_reap_accounting();
    test_strict_name_and_config_validation();
    test_backoff_overflow_clamping();
    test_duplicate_and_invalid_state_transitions();
    printf("ALL KIRA_SVC TESTS PASSED (12/12)\n");
    return 0;
}
