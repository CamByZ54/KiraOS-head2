/*
 * kira_svc.c — KiraOS v0.6.0 Native Service Supervisor & Watchdog Engine
 *
 * Pure C11 + POSIX implementation using fork(), execv(), waitpid(WNOHANG),
 * kill(), and CLOCK_MONOTONIC. Zero external libraries.
 */
#define _GNU_SOURCE

#include "kira_svc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static bool has_control_char(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true;
        }
    }
    return false;
}

static bool policy_is_valid(kira_svc_restart_policy_t policy) {
    return policy == KIRA_SVC_RESTART_NEVER ||
           policy == KIRA_SVC_RESTART_ON_FAILURE ||
           policy == KIRA_SVC_RESTART_ALWAYS;
}

int kira_svc_validate_name(const char *name) {
    if (!name || name[0] == '\0') {
        return -EINVAL;
    }
    size_t len = 0;
    while (name[len] != '\0') {
        if (len >= KIRA_SVC_NAME_MAX - 1u) {
            return -ENAMETOOLONG;
        }
        unsigned char c = (unsigned char)name[len];
        if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\') {
            return -EINVAL;
        }
        if (c == '.' && name[len + 1u] == '.') {
            return -EINVAL;
        }
        len++;
    }
    if (len == 1u && name[0] == '.') {
        return -EINVAL;
    }
    return 0;
}

static int copy_str_checked(char *dst, size_t dst_cap, const char *src, bool reject_ctrl) {
    if (!dst || !src || dst_cap == 0) {
        return -EINVAL;
    }
    size_t len = strnlen(src, dst_cap);
    if (len == 0) {
        return -EINVAL;
    }
    if (len >= dst_cap) {
        return -ENAMETOOLONG;
    }
    if (reject_ctrl && has_control_char(src, len)) {
        return -EINVAL;
    }
    memcpy(dst, src, len + 1);
    return 0;
}

static uint64_t saturating_add_u64(uint64_t a, uint64_t b) {
    if (UINT64_MAX - a < b) {
        return UINT64_MAX;
    }
    return a + b;
}

static void sleep_ms_short(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec  = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* Retry remaining sleep duration on signal interruption. */
    }
}

static void kira_svc_close_inherited_fds_from(unsigned int first_fd) {
#ifdef CLOSE_RANGE_CLOEXEC
    if (close_range(first_fd, ~0U, CLOSE_RANGE_CLOEXEC) == 0) {
        return;
    }
#endif
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096L) {
        max_fd = 4096L;
    }
    for (long fd = (long)first_fd; fd < max_fd; fd++) {
        (void)close((int)fd);
    }
}

static int signal_service_group(pid_t target, int sig) {
    if (target <= 0) {
        errno = ESRCH;
        return -1;
    }
    if (kill(-target, sig) == 0) {
        return 0;
    }
    if (errno == ESRCH) {
        return kill(target, sig);
    }
    return -1;
}

static void record_exit_status(kira_svc_t *svc, int status, uint64_t now_ms) {
    svc->pid          = -1;
    svc->last_exit_ms = now_ms;
    if (WIFEXITED(status)) {
        svc->last_exit_code   = WEXITSTATUS(status);
        svc->last_term_signal = 0;
    } else if (WIFSIGNALED(status)) {
        svc->last_exit_code   = -1;
        svc->last_term_signal = WTERMSIG(status);
    } else {
        svc->last_exit_code   = -1;
        svc->last_term_signal = 0;
    }
}

static void transition_after_exit(kira_svc_t *svc, int status, uint64_t now_ms) {
    record_exit_status(svc, status, now_ms);

    if (svc->stop_requested) {
        svc->state            = KIRA_SVC_STOPPED;
        svc->backoff_delay_ms = 0;
        svc->next_restart_ms  = 0;
        return;
    }

    bool clean_exit = (WIFEXITED(status) && WEXITSTATUS(status) == 0);
    bool should_restart = false;

    switch (svc->restart_policy) {
        case KIRA_SVC_RESTART_NEVER:
            should_restart = false;
            break;
        case KIRA_SVC_RESTART_ON_FAILURE:
            should_restart = !clean_exit;
            break;
        case KIRA_SVC_RESTART_ALWAYS:
            should_restart = true;
            break;
        default:
            should_restart = false;
            break;
    }

    if (!should_restart) {
        svc->state            = clean_exit ? KIRA_SVC_STOPPED : KIRA_SVC_FAILED;
        svc->backoff_delay_ms = 0;
        svc->next_restart_ms  = 0;
        return;
    }

    if (svc->max_restarts > 0 && svc->restart_count >= svc->max_restarts) {
        svc->state            = KIRA_SVC_FAILED;
        svc->backoff_delay_ms = 0;
        svc->next_restart_ms  = 0;
        return;
    }

    (void)kira_svc_burst_record(svc, now_ms);
}

void kira_svc_init(kira_svc_supervisor_t *sup) {
    if (!sup) {
        return;
    }
    memset(sup, 0, sizeof(*sup));
    for (size_t i = 0; i < KIRA_SVC_MAX_SERVICES; i++) {
        sup->services[i].pid            = -1;
        sup->services[i].last_exit_code = -1;
        sup->services[i].listen_fd = sup->services[i].pidfd = -1;
    }
}

int kira_svc_find(const kira_svc_supervisor_t *sup, const char *name) {
    if (!sup || !name || name[0] == '\0' || sup->count > KIRA_SVC_MAX_SERVICES) {
        return -1;
    }
    for (size_t i = 0; i < sup->count; i++) {
        if (strcmp(sup->services[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

const kira_svc_t *kira_svc_get(const kira_svc_supervisor_t *sup, int idx) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES || idx < 0 || (size_t)idx >= sup->count) {
        return NULL;
    }
    return &sup->services[idx];
}

uint64_t kira_svc_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint32_t kira_svc_calc_backoff_ms(uint32_t base_ms, uint32_t max_ms, uint32_t restart_count) {
    if (restart_count == 0u || base_ms == 0u) {
        return 0u;
    }
    uint32_t cap = (max_ms > 0u) ? max_ms : base_ms;
    if (cap < base_ms) {
        cap = base_ms;
    }

    uint32_t shifts = restart_count - 1u;
    if (shifts > KIRA_SVC_MAX_BACKOFF_SHIFT) {
        return cap;
    }

    uint64_t delay = ((uint64_t)base_ms) << shifts;
    if (delay > (uint64_t)cap) {
        return cap;
    }
    return (uint32_t)delay;
}

int kira_svc_register(kira_svc_supervisor_t *sup, const kira_svc_config_t *cfg) {
    if (!sup || !cfg || !cfg->name || !cfg->binary) {
        return -EINVAL;
    }
    if (sup->count > KIRA_SVC_MAX_SERVICES) {
        return -EINVAL;
    }

    int rc = kira_svc_validate_name(cfg->name);
    if (rc != 0) {
        return rc;
    }
    if (!policy_is_valid(cfg->restart_policy)) {
        return -EINVAL;
    }
    if (kira_svc_find(sup, cfg->name) >= 0) {
        return -EEXIST;
    }
    if (sup->count >= KIRA_SVC_MAX_SERVICES) {
        return -ENOSPC;
    }

    kira_svc_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.pid            = -1;
    tmp.state          = KIRA_SVC_STOPPED;
    tmp.last_exit_code = -1;
    tmp.listen_fd = tmp.pidfd = -1;

    rc = copy_str_checked(tmp.name, sizeof(tmp.name), cfg->name, true);
    if (rc != 0) {
        return rc;
    }
    rc = copy_str_checked(tmp.binary, sizeof(tmp.binary), cfg->binary, true);
    if (rc != 0) {
        return rc;
    }

    if (cfg->argv != NULL && cfg->argv[0] != NULL) {
        size_t n = 0;
        while (cfg->argv[n] != NULL) {
            if (n >= KIRA_SVC_MAX_ARGS) {
                return -E2BIG;
            }
            size_t arg_len = strnlen(cfg->argv[n], KIRA_SVC_ARG_MAX);
            if (arg_len >= KIRA_SVC_ARG_MAX) {
                return -ENAMETOOLONG;
            }
            memcpy(tmp.argv[n], cfg->argv[n], arg_len + 1);
            n++;
        }
        tmp.argc = n;
    } else {
        size_t bin_len = strlen(tmp.binary);
        if (bin_len >= KIRA_SVC_ARG_MAX) {
            return -ENAMETOOLONG;
        }
        memcpy(tmp.argv[0], tmp.binary, bin_len + 1);
        tmp.argc = 1;
    }

    tmp.restart_policy  = cfg->restart_policy;
    tmp.max_restarts    = cfg->max_restarts;
    tmp.backoff_base_ms = (cfg->backoff_base_ms > 0)
                              ? cfg->backoff_base_ms
                              : KIRA_SVC_DEFAULT_BACKOFF_BASE_MS;
    tmp.backoff_max_ms  = (cfg->backoff_max_ms > 0)
                              ? cfg->backoff_max_ms
                              : KIRA_SVC_DEFAULT_BACKOFF_MAX_MS;
    if (tmp.backoff_max_ms < tmp.backoff_base_ms) {
        tmp.backoff_max_ms = tmp.backoff_base_ms;
    }
    tmp.critical = cfg->critical;

    int idx = (int)sup->count;
    sup->services[idx] = tmp;
    sup->count++;
    return idx;
}

static int start_service_internal(kira_svc_supervisor_t *sup, int idx, bool from_backoff) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES || idx < 0 || (size_t)idx >= sup->count) {
        return -EINVAL;
    }

    kira_svc_t *svc = &sup->services[idx];
    switch (svc->state) {
        case KIRA_SVC_RUNNING:
            return -EALREADY;
        case KIRA_SVC_BACKOFF:
            if (!from_backoff) {
                return -EBUSY;
            }
            break;
        case KIRA_SVC_STOPPED:
        case KIRA_SVC_FAILED:
            if (from_backoff) {
                return -EINVAL;
            }
            break;
        default:
            return -EINVAL;
    }

    if (svc->argc == 0 || svc->argc > KIRA_SVC_MAX_ARGS) {
        return -EINVAL;
    }
    if (access(svc->binary, X_OK) != 0) {
        int err = errno ? -errno : -ENOENT;
        svc->state            = KIRA_SVC_FAILED;
        svc->backoff_delay_ms = 0;
        svc->next_restart_ms  = 0;
        return err;
    }

    char *exec_argv[KIRA_SVC_MAX_ARGS + 1];
    for (size_t i = 0; i < svc->argc; i++) {
        exec_argv[i] = svc->argv[i];
    }
    exec_argv[svc->argc] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        return -errno;
    }

    if (pid == 0) {
        /* Child process: isolate session/PGID, restore SIGPIPE, close FDs >= 3. */
        (void)setsid();
        (void)signal(SIGPIPE, SIG_DFL);
        if (svc->listen_fd >= 0) {
            if (svc->listen_fd != 3) { (void)dup2(svc->listen_fd, 3); }
            (void)fcntl(3, F_SETFD, 0);
            (void)setenv("LISTEN_FDS", "1", 1);
            kira_svc_close_inherited_fds_from(4U);
        } else { kira_svc_close_inherited_fds_from(3U); }
        execv(svc->binary, exec_argv);
        _exit(127);
    }

    /* Parent supervisor process. */
    if (!from_backoff) {
        svc->restart_count = 0;
    }
    svc->pid              = pid;
    svc->state            = KIRA_SVC_RUNNING;
    svc->stop_requested   = false;
    svc->last_start_ms    = kira_svc_now_ms();
    svc->backoff_delay_ms = 0;
    svc->next_restart_ms  = 0;
    sup->total_spawns++;
    return 0;
}

int kira_svc_start(kira_svc_supervisor_t *sup, int idx) {
    return start_service_internal(sup, idx, false);
}

int kira_svc_start_all(kira_svc_supervisor_t *sup) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES) {
        return -EINVAL;
    }
    int started = 0;
    for (size_t i = 0; i < sup->count; i++) {
        if (sup->services[i].state == KIRA_SVC_STOPPED) {
            if (kira_svc_start(sup, (int)i) == 0) {
                started++;
            }
        }
    }
    return started;
}

int kira_svc_reap(kira_svc_supervisor_t *sup, uint64_t now_ms) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES) {
        return -EINVAL;
    }

    int reaped = 0;
    for (;;) {
        int status = 0;
        pid_t dead = waitpid(-1, &status, WNOHANG);
        if (dead > 0) {
            reaped++;
            sup->total_reaps++;
            for (size_t i = 0; i < sup->count; i++) {
                if (sup->services[i].pid == dead) {
                    transition_after_exit(&sup->services[i], status, now_ms);
                    break;
                }
            }
        } else if (dead == 0) {
            break;
        } else {
            if (errno == EINTR) {
                continue;
            }
            /* ECHILD (no children) or other non-fatal condition: done reaping. */
            break;
        }
    }
    return reaped;
}

int kira_svc_tick(kira_svc_supervisor_t *sup, uint64_t now_ms) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES) {
        return -EINVAL;
    }

    int events = kira_svc_reap(sup, now_ms);
    if (events < 0) {
        return events;
    }

    for (size_t i = 0; i < sup->count; i++) {
        kira_svc_t *svc = &sup->services[i];
        if (svc->state == KIRA_SVC_BACKOFF && now_ms >= svc->next_restart_ms) {
            int rc = start_service_internal(sup, (int)i, true);
            if (rc == 0) {
                sup->total_restarts++;
                events++;
            } else {
                svc->state            = KIRA_SVC_FAILED;
                svc->backoff_delay_ms = 0;
                svc->next_restart_ms  = 0;
            }
        }
    }
    return events;
}

int kira_svc_stop(kira_svc_supervisor_t *sup, int idx, uint32_t timeout_ms) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES || idx < 0 || (size_t)idx >= sup->count) {
        return -EINVAL;
    }

    kira_svc_t *svc = &sup->services[idx];
    switch (svc->state) {
        case KIRA_SVC_STOPPED:
            return -EALREADY;
        case KIRA_SVC_FAILED:
            return -EINVAL;
        case KIRA_SVC_BACKOFF:
            svc->stop_requested   = true;
            svc->backoff_delay_ms = 0;
            svc->next_restart_ms  = 0;
            svc->pid              = -1;
            svc->state            = KIRA_SVC_STOPPED;
            return 0;
        case KIRA_SVC_RUNNING:
            if (svc->pid <= 0) {
                return -EINVAL;
            }
            break;
        default:
            return -EINVAL;
    }

    svc->stop_requested   = true;
    svc->backoff_delay_ms = 0;
    svc->next_restart_ms  = 0;

    pid_t target = svc->pid;
    if (signal_service_group(target, SIGTERM) != 0 && errno != ESRCH) {
        return -errno;
    }

    uint64_t deadline = saturating_add_u64(kira_svc_now_ms(), (uint64_t)timeout_ms);
    int status = 0;
    bool wait_done = false;
    bool reaped_now = false;

    for (;;) {
        pid_t w = waitpid(target, &status, WNOHANG);
        if (w == target) {
            wait_done = true;
            reaped_now = true;
            break;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ECHILD) {
                wait_done = true;
                break;
            }
            break;
        }
        if (kira_svc_now_ms() >= deadline) {
            break;
        }
        sleep_ms_short(5u);
    }

    if (!wait_done) {
        (void)signal_service_group(target, SIGKILL);
        for (;;) {
            pid_t w = waitpid(target, &status, 0);
            if (w == target) {
                reaped_now = true;
                break;
            }
            if (w < 0 && errno != EINTR) {
                break;
            }
        }
    }

    if (reaped_now) {
        record_exit_status(svc, status, kira_svc_now_ms());
        sup->total_reaps++;
    } else {
        svc->pid = -1;
    }
    svc->state = KIRA_SVC_STOPPED;
    sup->total_stops++;
    return 0;
}

int kira_svc_stop_all(kira_svc_supervisor_t *sup, uint32_t timeout_ms) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES) {
        return -EINVAL;
    }
    int first_err = 0;
    for (size_t i = 0; i < sup->count; i++) {
        kira_svc_t *svc = &sup->services[i];
        if (svc->state == KIRA_SVC_RUNNING || svc->state == KIRA_SVC_BACKOFF) {
            int rc = kira_svc_stop(sup, (int)i, timeout_ms);
            if (rc != 0 && first_err == 0) {
                first_err = rc;
            }
        }
    }
    return first_err;
}

const char *kira_svc_state_str(kira_svc_state_t state) {
    switch (state) {
        case KIRA_SVC_STOPPED: return "STOPPED";
        case KIRA_SVC_RUNNING: return "RUNNING";
        case KIRA_SVC_BACKOFF: return "BACKOFF";
        case KIRA_SVC_FAILED:  return "FAILED";
    }
    return "UNKNOWN";
}

const char *kira_svc_policy_str(kira_svc_restart_policy_t policy) {
    switch (policy) {
        case KIRA_SVC_RESTART_NEVER:      return "NEVER";
        case KIRA_SVC_RESTART_ON_FAILURE: return "ON_FAILURE";
        case KIRA_SVC_RESTART_ALWAYS:     return "ALWAYS";
    }
    return "UNKNOWN";
}

static kira_svc_t *svc_at(kira_svc_supervisor_t *sup, int idx) { return (sup && sup->count <= KIRA_SVC_MAX_SERVICES && idx >= 0 && (size_t)idx < sup->count) ? &sup->services[idx] : NULL; }
static int topo_dfs(const kira_svc_supervisor_t *sup, uint32_t u, uint32_t *g, uint32_t *b) {
    uint32_t bit = 1u << u;
    if (*g & bit) return -ELOOP;
    if (*b & bit) return 0;
    *g |= bit;
    for (uint32_t d = sup->services[u].dep_mask, v = 0; d; d >>= 1, v++) if (d & 1u) { int rc = (v >= sup->count) ? -EINVAL : topo_dfs(sup, v, g, b); if (rc) return rc; }
    *g &= ~bit; *b |= bit; return 0;
}
int kira_svc_topo_validate(const kira_svc_supervisor_t *sup) {
    if (!sup || sup->count > KIRA_SVC_MAX_SERVICES) return -EINVAL;
    uint32_t g = 0, b = 0;
    for (uint32_t u = 0; u < (uint32_t)sup->count; u++) if (!(b & (1u << u))) { int rc = topo_dfs(sup, u, &g, &b); if (rc) return rc; }
    return 0;
}
int kira_svc_burst_record(kira_svc_t *svc, uint64_t now_ms) {
    if (!svc) return -EINVAL;
    uint8_t k = 0;
    for (uint8_t i = 0; i < svc->burst_len && i < KIRA_SVC_BURST_MAX; i++) if (now_ms >= svc->burst_ts[i] && (now_ms - svc->burst_ts[i]) < KIRA_SVC_BURST_WINDOW_MS) svc->burst_ts[k++] = svc->burst_ts[i];
    if ((svc->burst_len = k) >= KIRA_SVC_BURST_MAX) { svc->state = KIRA_SVC_FAILED; svc->backoff_delay_ms = 0; svc->next_restart_ms = 0; return -EAGAIN; }
    svc->burst_ts[svc->burst_len++] = now_ms;
    if (svc->restart_count < UINT32_MAX) svc->restart_count++;
    svc->backoff_delay_ms = kira_svc_calc_backoff_ms(svc->backoff_base_ms, svc->backoff_max_ms, svc->restart_count);
    svc->next_restart_ms = saturating_add_u64(now_ms, (uint64_t)svc->backoff_delay_ms); svc->state = KIRA_SVC_BACKOFF; return 0;
}
int kira_svc_watchdog_ping(kira_svc_supervisor_t *sup, int idx, uint64_t now_ms, const char *lkg_path) {
    kira_svc_t *svc = svc_at(sup, idx);
    if (!svc || svc->state != KIRA_SVC_RUNNING) return -EINVAL;
    if (svc->watchdog_ms && svc->last_ping_ms && now_ms > svc->last_ping_ms && (now_ms - svc->last_ping_ms) > svc->watchdog_ms) { svc->state = KIRA_SVC_FAILED; return -ETIMEDOUT; }
    svc->last_ping_ms = now_ms; bool ok = false;
    for (size_t i = 0; i < sup->count; i++) if (sup->services[i].critical) { if (sup->services[i].state != KIRA_SVC_RUNNING || !sup->services[i].last_ping_ms) return 0; ok = true; }
    if (ok && lkg_path && lkg_path[0]) {
        char tmp[KIRA_SVC_PATH_MAX + 8]; int n = snprintf(tmp, sizeof(tmp), "%s.tmp", lkg_path), fd;
        if (n < 0 || (size_t)n >= sizeof(tmp)) return -ENAMETOOLONG;
        if ((fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0) return -errno;
        ssize_t w = write(fd, "KIRA_PING LKG\n", 14); (void)close(fd);
        if (w != 14 || rename(tmp, lkg_path) != 0) { (void)unlink(tmp); return -EIO; }
    }
    if (ok) { sup->lkg_reached = true; sup->lkg_generation++; }
    return 0;
}
int kira_svc_sock_bind(kira_svc_supervisor_t *sup, int idx, const char *sock_path) {
    kira_svc_t *svc = svc_at(sup, idx);
    if (!svc || !sock_path || !sock_path[0]) return -EINVAL;
    struct sockaddr_un a = { .sun_family = AF_UNIX }; size_t len = strlen(sock_path);
    if (len >= sizeof(a.sun_path)) return -ENAMETOOLONG;
    memcpy(a.sun_path, sock_path, len + 1);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    (void)unlink(sock_path);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0) { int e = -errno; (void)close(fd); return e; }
    if (svc->listen_fd >= 0) { (void)close(svc->listen_fd); }
    svc->listen_fd = fd; return 0;
}
int kira_svc_sock_activate(kira_svc_supervisor_t *sup, int idx, int timeout_ms, char *env_out, size_t env_cap) {
    kira_svc_t *svc = svc_at(sup, idx);
    if (!svc || !svc->approved || svc->listen_fd < 0) return !svc ? -EINVAL : (!svc->approved ? -EACCES : -EBADF);
    struct pollfd p = { .fd = svc->listen_fd, .events = POLLIN }; int pr = poll(&p, 1, timeout_ms);
    if (pr <= 0 || !(p.revents & POLLIN)) return (pr < 0) ? -errno : 0;
    if (env_out && env_cap) (void)snprintf(env_out, env_cap, "LISTEN_FDS=1\nLISTEN_PIDFDID=%u\n", (unsigned)(idx + 1));
    return 1;
}
int kira_svc_sock_rearm(kira_svc_supervisor_t *sup, int idx, const char *notify_msg) {
    kira_svc_t *svc = svc_at(sup, idx);
    if (!svc || !notify_msg || strcmp(notify_msg, "STOPPING=1") != 0) return -EINVAL;
    if (svc->pidfd >= 0) { struct pollfd p = { .fd = svc->pidfd, .events = POLLIN }; (void)poll(&p, 1, 0); (void)close(svc->pidfd); svc->pidfd = -1; }
    svc->pid = -1; svc->state = KIRA_SVC_STOPPED; return (svc->listen_fd >= 0) ? 0 : -EBADF;
}
int kira_svc_w48_selftest(void) {
    kira_svc_supervisor_t *s = calloc(1, sizeof(*s)); if (!s) return -ENOMEM;
    kira_svc_init(s); int rc = 0, cfd = -1; char lkg[64], sp[64], env[64] = {0};
    (void)snprintf(lkg, sizeof(lkg), "/tmp/kira_lkg_%ld", (long)getpid()); (void)snprintf(sp, sizeof(sp), "/tmp/kira_seq_%ld.sock", (long)getpid());
    const char *nm[3] = { "A", "B", "C" };
    for (int i = 0; i < 3; i++) { kira_svc_config_t cfg = { .name = nm[i], .binary = "/bin/true", .restart_policy = KIRA_SVC_RESTART_ON_FAILURE, .backoff_base_ms = 100u, .backoff_max_ms = 30000u }; if (kira_svc_register(s, &cfg) != i) { rc = -1; goto done; } }
    s->services[0].dep_mask = 2u; s->services[1].dep_mask = 4u;
    if (kira_svc_topo_validate(s) != 0 || ((s->services[2].dep_mask = 1u), kira_svc_topo_validate(s) != -ELOOP)) { rc = -2; goto done; }
    s->services[2].dep_mask = 0u;
    for (uint32_t k = 0; k < KIRA_SVC_BURST_MAX; k++) if (kira_svc_burst_record(&s->services[0], 1000u + k * 500u) != 0 || s->services[0].backoff_delay_ms != kira_svc_calc_backoff_ms(100u, 30000u, k + 1u)) { rc = -3; goto done; }
    if (kira_svc_burst_record(&s->services[0], 4000u) != -EAGAIN || s->services[0].state != KIRA_SVC_FAILED || kira_svc_burst_record(&s->services[0], 12000u) != 0) { rc = -4; goto done; }
    s->services[0].critical = true; s->services[0].state = KIRA_SVC_RUNNING; s->services[0].watchdog_ms = 5000u;
    if (kira_svc_watchdog_ping(s, 0, 1000u, lkg) != 0 || !s->lkg_reached || access(lkg, F_OK) != 0 || kira_svc_watchdog_ping(s, 0, 7000u, lkg) != -ETIMEDOUT) { rc = -5; goto done; }
    if (kira_svc_sock_bind(s, 1, sp) != 0 || kira_svc_sock_activate(s, 1, 0, env, sizeof(env)) != -EACCES) { rc = -6; goto done; }
    s->services[1].approved = true; struct sockaddr_un a = { .sun_family = AF_UNIX }; memcpy(a.sun_path, sp, strlen(sp) + 1);
    cfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (kira_svc_sock_activate(s, 1, 0, env, sizeof(env)) != 0 || cfd < 0 || connect(cfd, (struct sockaddr *)&a, sizeof(a)) != 0 || kira_svc_sock_activate(s, 1, 50, env, sizeof(env)) != 1 || !strstr(env, "LISTEN_FDS=1") || !strstr(env, "LISTEN_PIDFDID=")) { rc = -7; goto done; }
#ifdef SYS_pidfd_open
    s->services[1].pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
#endif
    s->services[1].state = KIRA_SVC_RUNNING;
    if (kira_svc_sock_rearm(s, 1, "STOPPING=1") != 0 || s->services[1].pidfd != -1 || s->services[1].state != KIRA_SVC_STOPPED || s->services[1].listen_fd < 0) rc = -8;
done:
    int fds[3] = { cfd, s->services[1].listen_fd, s->services[1].pidfd };
    for (int i = 0; i < 3; i++) if (fds[i] >= 0) (void)close(fds[i]);
    (void)unlink(lkg); (void)unlink(sp); free(s); return rc;
}
