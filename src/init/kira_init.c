/*
 * kira-init — KiraOS Native PID 1 Init & Service Supervisor
 * Replaces systemd completely. Mounts kernel pseudo-filesystems, enforces
 * immutable rootfs security posture, and supervises persistent KiraOS daemons
 * (kira-ai-daemon and kira-compositor) with EINTR-safe reaping and capped
 * exponential backoff.
 *
 * Also supports non-PID-1 userland live service supervision via:
 *   kira-init --supervise <sock_path> [--spawn-ai <ai_sock>] [--spawn-http <port>] [--auth-token-file <path>] [--ota-state <path>]
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "kira_initramfs.h"
#include "kira_dag.h"
#include "kira_ota.h"
#include "kira_zram.h"
#include "kira_cgroupv2.h"
#include "kira_rescue16k.h"
#include "kira_kabi612.h"
#include "kira_net_iso.h"
#include "kira_quorum_probe.h"
#include "kira_lease_seal.h"
#include "kira_mglru_psi.h"
#include "kira_visitrim.h"
#include "kira_worm_ratchet.h"
#include "kira_crashpoint.h"
#include "kira_tpm2.h"
#include "kira_depfence.h"
#include "kira_pnparb.h"
#include "kira_seccomp_audit.h"
#include "kira_t1_daemon_wiring.h"

extern int kira_ota_commit_if_stable(const char *state_path,
                                     uint64_t uptime_sec,
                                     uint64_t min_stable_sec);

#define KIRA_VERSION          "0.1.0-alpha"
#define KIRA_ARGV_MAX         8U
#define KIRA_MAX_RESTARTS     10
#define KIRA_BACKOFF_INIT_SEC 1U
#define KIRA_BACKOFF_MAX_SEC  30U
#define KIRA_SUP_MAX_SERVICES 8U
#define KIRA_POLL_TICK_MS     100
#define KIRA_SOCK_TIMEOUT_SEC 2
#define KIRA_SOCK_RCVTIMEO_USEC 500000
#define KIRA_RESTART_WAIT_MS      500
#define KIRA_SHUTDOWN_WAIT_MS     250
#define KIRA_SHUTDOWN_STEP_MS     25
#define KIRA_RESTART_COOLDOWN_MS  1000LL
#define KIRA_STABILITY_RESET_SEC  300
#define KIRA_DEFAULT_OTA_STATE_PATH "/var/lib/kira/ota_state.txt"
#define KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB 8192ULL
#define KIRA_BOOT_BUDGET_COMP_MIN_MIB     128ULL
#define KIRA_BOOT_BUDGET_COMP_MAX_MIB     1024ULL
#define KIRA_BOOT_BUDGET_AI_HIGH_MIN_MIB  256ULL
#define KIRA_BOOT_BUDGET_AI_HIGH_MAX_MIB  16384ULL

typedef struct {
    uint64_t        total_ram_mib;
    uint64_t        zram0_zstd_mib;
    uint32_t        mglru_min_ttl_ms;
    uint64_t        compositor_min_mib;
    uint64_t        ai_high_mib;
    kira_psi_tier_t psi_tier;
} KiraMemBudget;

typedef struct {
    const char *name;
    const char *binary;
    const char *argv[KIRA_ARGV_MAX];
    pid_t       pid;
    int         restarts;
    uint32_t    backoff_sec;
    bool        critical;
} kira_service_t;

typedef struct {
    kira_service_t svc;
    bool           managed;
    time_t         next_spawn;
    time_t         started_mono;
    int64_t        last_restart_ts;
    bool           has_restarted;
    int            last_status;
    bool           halted;
    bool           stopped_by_user;
    uint64_t       lease_epoch;
    uint64_t       lease_deadline_ns;
    uint64_t       last_beat_ns;
    int            cgroup_dirfd;
    int            df_node_id;
} kira_sup_service_t;

typedef struct {
    const kira_sup_service_t *table;
    size_t                    count;
} kira_sup_state_t;

#define KIRA_BG_GATE_MAX_TEMP_MC   65000u
#define KIRA_BG_GATE_MAX_LOAD_X100 150u
#define KIRA_IOPRIO_WHO_PROCESS    1
#define KIRA_IOPRIO_CLASS_IDLE     (3 << 13)

typedef struct {
    bool     on_ac;
    uint32_t temp_mc;
    uint32_t load_x100;
    bool     granted;
} kira_bg_gate_t;

#define KIRA_TRAINGUARD_PHASE_PENDING_HEALTH 1U
#define KIRA_TRAINGUARD_PHASE_COMMITTED      2U
#define KIRA_TRAINGUARD_HEALTH_WINDOW_NS     60000000000ULL
#define KIRA_TRAINGUARD_CRASH_RING_CAP       8U
#define KIRA_TRAINGUARD_MAX_FAILURES         3U
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE                      (1U << 1)
#endif

typedef struct {
    uint64_t active_gen;
    uint64_t prev_gen;
    uint32_t phase;
    uint32_t boot_attempts;
    uint64_t deadline_ns;
    uint32_t crash_ring[8];
    uint32_t crash_idx;
    uint32_t ready_mask;
    uint32_t required_mask;
} kira_trainguard_t;

_Static_assert(sizeof(kira_trainguard_t) <= 512U,
               "kira_trainguard_t must be <= 512 bytes");

static volatile sig_atomic_t g_shutdown = 0;
static time_t g_sup_start_mono = 0;
static bool   g_sup_start_set  = false;
static unsigned long long g_audit_events_logged = 0ULL;
static kira_depfence_t    g_depfence;
static kira_sa_t          g_seccomp_audit;

static kira_service_t g_services[] = {
    {
        "kira-ai-daemon",
        "/system/bin/kira-ai",
        { "/system/bin/kira-ai", "--daemon", "/run/kira-ipc.sock", NULL },
        -1,
        0,
        0U,
        true
    },
    {
        "kira-compositor",
        "/system/bin/kira-compositor",
        { "/system/bin/kira-compositor", NULL },
        -1,
        0,
        0U,
        true
    },
};

#define KIRA_NUM_SERVICES (sizeof(g_services) / sizeof(g_services[0]))

static void kira_handle_shutdown_signal(int sig) {
    (void)sig;
    g_shutdown = 1;
}

static void kira_install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = kira_handle_shutdown_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT,  &sa, NULL);
    (void)sigaction(SIGUSR1, &sa, NULL);

    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    sa_ign.sa_flags = 0;
    (void)sigaction(SIGPIPE, &sa_ign, NULL);
}

static pid_t kira_waitpid_eintr(pid_t pid, int *status, int options) {
    pid_t r;
    do {
        r = waitpid(pid, status, options);
    } while (r < 0 && errno == EINTR);
    return r;
}

/* Opportunistic background task admission gate */
bool kira_bg_gate_eval(kira_bg_gate_t *g) {
    if (!g) {
        return false;
    }
    g->granted = (g->on_ac &&
                  g->temp_mc < KIRA_BG_GATE_MAX_TEMP_MC &&
                  g->load_x100 < KIRA_BG_GATE_MAX_LOAD_X100);
    return g->granted;
}

int kira_bg_apply_idle_prio(pid_t pid) {
    if (pid < 0) {
        errno = EINVAL;
        return -1;
    }
    int rc = 0;
#ifdef SCHED_IDLE
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    if (sched_setscheduler(pid, SCHED_IDLE, &sp) != 0 &&
        errno != EPERM && errno != EACCES) {
        rc = -1;
    }
#endif
#ifdef SYS_ioprio_set
    if (syscall(SYS_ioprio_set, KIRA_IOPRIO_WHO_PROCESS, (int)pid,
                KIRA_IOPRIO_CLASS_IDLE) != 0 &&
        errno != EPERM && errno != EACCES && errno != ENOSYS) {
        rc = -1;
    }
#endif
    return rc;
}

/* Epoch lease fencing for supervised daemons */
bool kira_eflsq_looks_alive(const kira_sup_service_t *svc, uint64_t now_ns) {
    if (!svc) {
        return false;
    }
    return (svc->last_beat_ns > 0ULL && now_ns <= svc->lease_deadline_ns);
}

int kira_eflsq_fence_and_advance(kira_sup_service_t *svc,
                                 uint64_t now_ns,
                                 uint64_t lease_ns) {
    if (!svc) {
        errno = EINVAL;
        return -1;
    }
    int rc = 0;
    if (svc->cgroup_dirfd >= 0) {
        int kfd = openat(svc->cgroup_dirfd, "cgroup.kill", O_WRONLY | O_CLOEXEC);
        if (kfd >= 0) {
            ssize_t wr;
            do {
                wr = write(kfd, "1", 1);
            } while (wr < 0 && errno == EINTR);
            if (wr != 1) {
                rc = -1;
            }
            (void)close(kfd);
        } else if (errno != ENOENT && errno != EPERM &&
                   errno != EACCES && errno != EROFS) {
            rc = -1;
        }
    }
    if (svc->svc.pid > 0) {
        if (kill(svc->svc.pid, SIGKILL) != 0 && errno != ESRCH) {
            rc = -1;
        }
        int st = 0;
        pid_t reaped = kira_waitpid_eintr(svc->svc.pid, &st, WNOHANG);
        if (reaped == svc->svc.pid || (reaped < 0 && errno == ECHILD)) {
            svc->svc.pid = -1;
        }
    }
    svc->lease_epoch++;
    svc->lease_deadline_ns = (now_ns <= UINT64_MAX - lease_ns)
                                 ? (now_ns + lease_ns)
                                 : UINT64_MAX;
    return rc;
}

/* PID-1 TrainGuard watchdog and SO_PEERCRED READY=1 verification */
void kira_trainguard_init(kira_trainguard_t *tg,
                          uint64_t active_gen,
                          uint64_t prev_gen,
                          uint64_t now_ns,
                          uint32_t required_mask) {
    if (!tg) {
        return;
    }
    memset(tg, 0, sizeof(*tg));
    tg->active_gen = active_gen;
    tg->prev_gen = prev_gen;
    tg->phase = KIRA_TRAINGUARD_PHASE_PENDING_HEALTH;
    tg->boot_attempts = 0U;
    tg->deadline_ns = (now_ns <= UINT64_MAX - KIRA_TRAINGUARD_HEALTH_WINDOW_NS)
                          ? (now_ns + KIRA_TRAINGUARD_HEALTH_WINDOW_NS)
                          : UINT64_MAX;
    tg->crash_idx = 0U;
    tg->ready_mask = 0U;
    tg->required_mask = required_mask;
}

int kira_trainguard_verify_ready_cred(pid_t peer_pid,
                                      uid_t peer_uid,
                                      pid_t expected_pid,
                                      uid_t expected_uid) {
    if (peer_pid > 0 && peer_pid == expected_pid && peer_uid == expected_uid) {
        return 0;
    }
    return -EACCES;
}

int kira_trainguard_on_ready(kira_trainguard_t *tg,
                             uint32_t svc_bit,
                             pid_t peer_pid,
                             uid_t peer_uid,
                             pid_t expected_pid,
                             uid_t expected_uid) {
    if (!tg) {
        return -EINVAL;
    }
    int cred_rc = kira_trainguard_verify_ready_cred(peer_pid, peer_uid,
                                                    expected_pid, expected_uid);
    if (cred_rc != 0) {
        return cred_rc;
    }
    tg->ready_mask |= svc_bit;
    if ((tg->ready_mask & tg->required_mask) == tg->required_mask) {
        tg->phase = KIRA_TRAINGUARD_PHASE_COMMITTED;
    }
    return 0;
}

bool kira_trainguard_should_rollback(kira_trainguard_t *tg,
                                     uint64_t now_ns,
                                     uint32_t crash_code) {
    if (!tg) {
        return false;
    }
    if (crash_code != 0U) {
        tg->crash_ring[tg->crash_idx % KIRA_TRAINGUARD_CRASH_RING_CAP] = crash_code;
        if (tg->crash_idx < UINT32_MAX) {
            tg->crash_idx++;
        }
    }
    if (tg->boot_attempts >= KIRA_TRAINGUARD_MAX_FAILURES ||
        tg->crash_idx >= KIRA_TRAINGUARD_MAX_FAILURES ||
        (tg->phase == KIRA_TRAINGUARD_PHASE_PENDING_HEALTH &&
         now_ns > tg->deadline_ns)) {
        return true;
    }
    return false;
}

static bool kira_trainguard_valid_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    if (strchr(name, '/') != NULL) {
        return false;
    }
    return true;
}

int kira_init_emergency_exchange_train(int dirfd,
                                       const char *active_name,
                                       const char *prev_name) {
    if (!kira_trainguard_valid_name(active_name) ||
        !kira_trainguard_valid_name(prev_name)) {
        return -EINVAL;
    }
    if (dirfd < 0 && dirfd != AT_FDCWD) {
        return -EBADF;
    }
#ifdef SYS_renameat2
    if (syscall(SYS_renameat2, dirfd, active_name, dirfd, prev_name,
                (unsigned int)RENAME_EXCHANGE) != 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    return 0;
#else
    (void)dirfd;
    return -ENOSYS;
#endif
}

static uint32_t kira_next_backoff(uint32_t current_sec) {
    if (current_sec == 0U) {
        return KIRA_BACKOFF_INIT_SEC;
    }
    if (current_sec >= KIRA_BACKOFF_MAX_SEC / 2U) {
        return KIRA_BACKOFF_MAX_SEC;
    }
    return current_sec * 2U;
}

static void ensure_mount(const char *src, const char *target, const char *fstype,
                         unsigned long flags, const char *opts) {
    (void)mkdir(target, 0755);
    if (mount(src, target, fstype, flags, opts) != 0 && errno != EBUSY) {
        fprintf(stderr, "[kira-init] mount %s -> %s skipped (%s)\n", src, target, strerror(errno));
    }
}

static void kira_init_early_mounts(void) {
    if (getpid() != 1) {
        return;
    }
    ensure_mount("proc",     "/proc",                     "proc",     MS_NOSUID | MS_NOEXEC | MS_NODEV,             NULL);
    ensure_mount("sysfs",    "/sys",                      "sysfs",    MS_NOSUID | MS_NOEXEC | MS_NODEV,             NULL);
    ensure_mount("cgroup2",  "/sys/fs/cgroup",            "cgroup2",  MS_NOSUID | MS_NODEV | MS_NOEXEC,             NULL);
    ensure_mount("efivarfs", "/sys/firmware/efi/efivars", "efivarfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    ensure_mount("devtmpfs", "/dev",                      "devtmpfs", MS_NOSUID,                                    NULL);
    ensure_mount("devpts",   "/dev/pts",                  "devpts",   MS_NOSUID | MS_NOEXEC,                        "gid=5,mode=620");
    ensure_mount("tmpfs",    "/dev/shm",                  "tmpfs",    MS_NOSUID | MS_NODEV | MS_NOEXEC,             "mode=1777,size=25%");
    ensure_mount("tmpfs",    "/tmp",                      "tmpfs",    MS_NOSUID | MS_NODEV,                         "mode=1777,size=25%");
    ensure_mount("tmpfs",    "/run",                      "tmpfs",    MS_NOSUID | MS_NODEV,                         "mode=0755,size=10%");
}

typedef struct {
    bool     verity_active;
    bool     root_rdonly;
    uint32_t csr_locked_mask;
} kira_sealed_root_state_t;

static int kira_init_verify_sealed_root(const char *cmdline_override,
                                        const char *root_path,
                                        kira_sealed_root_state_t *out_state) {
    if (!out_state) {
        errno = EINVAL;
        return -1;
    }
    memset(out_state, 0, sizeof(*out_state));

    char cmdline_buf[1024];
    const char *cmdline = cmdline_override;
    if (!cmdline) {
        int fd = open("/proc/cmdline", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            /* Non-Linux or early procfs unavailable: leave verity_active=false */
            return 0;
        }
        size_t total = 0U;
        while (total < sizeof(cmdline_buf) - 1U) {
            ssize_t nr = read(fd, cmdline_buf + total, sizeof(cmdline_buf) - 1U - total);
            if (nr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                int saved_errno = errno;
                (void)close(fd);
                errno = saved_errno;
                return -1;
            }
            if (nr == 0) {
                break;
            }
            total += (size_t)nr;
        }
        (void)close(fd);
        while (total > 0U &&
               (cmdline_buf[total - 1U] == '\n' || cmdline_buf[total - 1U] == '\r')) {
            total--;
        }
        cmdline_buf[total] = '\0';
        cmdline = cmdline_buf;
    }

    kira_initrd_switch_root_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    int prc = kira_initrd_parse_cmdline(cmdline, &plan);

    const char *eff_root = (root_path && root_path[0] != '\0') ? root_path : "/";
    struct statvfs sv;
    memset(&sv, 0, sizeof(sv));
    if (statvfs(eff_root, &sv) == 0) {
        out_state->root_rdonly = ((sv.f_flag & ST_RDONLY) != 0UL);
    }

    if (plan.cmdline.kira_verity) {
        if (prc != KIRA_INITRD_OK ||
            !plan.cmdline.has_roothash ||
            plan.cmdline.roothash[0] == '\0' ||
            !out_state->root_rdonly) {
            errno = EPERM;
            return -1;
        }
        out_state->verity_active = true;
        out_state->csr_locked_mask = 0x0U;
    }
    return 0;
}

static int kira_init_open_verified_binary(const char *binary_path,
                                          const kira_sealed_root_state_t *seal) {
    if (!binary_path || binary_path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    int fd = open(binary_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved_errno = errno;
        (void)close(fd);
        errno = saved_errno;
        return -1;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
        (void)close(fd);
        errno = EACCES;
        return -1;
    }
    if ((st.st_mode & 0022) != 0) {
        (void)close(fd);
        errno = EPERM;
        return -1;
    }
    if (seal && seal->verity_active) {
        if (st.st_uid != (uid_t)0) {
            (void)close(fd);
            errno = EPERM;
            return -1;
        }
        struct statvfs sv;
        memset(&sv, 0, sizeof(sv));
        if (fstatvfs(fd, &sv) != 0 || (sv.f_flag & ST_RDONLY) == 0UL) {
            (void)close(fd);
            errno = EPERM;
            return -1;
        }
    }
    return fd;
}

static void kira_close_inherited_fds_from(unsigned int first_fd) {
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

static void kira_close_inherited_fds_except(unsigned int first_fd, int keep_fd) {
    if (keep_fd < 0) {
        kira_close_inherited_fds_from(first_fd);
        return;
    }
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
        if (fd == (long)keep_fd) {
            continue;
        }
        (void)close((int)fd);
    }
}

static int kira_spawn_service_sealed(kira_service_t *svc,
                                     const kira_sealed_root_state_t *seal) {
    if (!svc || !svc->binary || !svc->argv[0]) {
        return -1;
    }
    const char *svc_name = svc->name ? svc->name : "(unnamed)";
    int bin_fd = -1;
    if (seal && seal->verity_active) {
        bin_fd = kira_init_open_verified_binary(svc->binary, seal);
        if (bin_fd < 0) {
            fprintf(stderr, "[kira-init] service '%s' binary '%s' failed seal verification (%s)\n",
                    svc_name, svc->binary, strerror(errno));
            return -1;
        }
    } else if (access(svc->binary, X_OK) != 0) {
        fprintf(stderr, "[kira-init] service '%s' binary '%s' not executable (%s)\n",
                svc_name, svc->binary, strerror(errno));
        return -1;
    }
    pid_t p = fork();
    if (p == 0) {
        (void)setsid();
        struct sigaction sa_dfl;
        memset(&sa_dfl, 0, sizeof(sa_dfl));
        sa_dfl.sa_handler = SIG_DFL;
        sigemptyset(&sa_dfl.sa_mask);
        sa_dfl.sa_flags = 0;
        (void)sigaction(SIGPIPE, &sa_dfl, NULL);
        char *exec_argv[KIRA_ARGV_MAX];
        size_t k = 0;
        for (; k < KIRA_ARGV_MAX - 1U && svc->argv[k] != NULL; k++) {
            exec_argv[k] = (char *)svc->argv[k];
        }
        exec_argv[k] = NULL;
        kira_close_inherited_fds_except(3U, bin_fd);
        if (bin_fd >= 0) {
            fexecve(bin_fd, exec_argv, environ);
            if (errno == ENOSYS) {
                (void)close(bin_fd);
                bin_fd = -1;
                execv(svc->binary, exec_argv);
            }
            if (bin_fd >= 0) {
                (void)close(bin_fd);
            }
        } else {
            execv(svc->binary, exec_argv);
        }
        fprintf(stderr, "[kira-init] exec('%s') failed for '%s': %s\n",
                svc->binary, svc_name, strerror(errno));
        fflush(stderr);
        _exit(127);
    } else if (p > 0) {
        if (bin_fd >= 0) {
            (void)close(bin_fd);
        }
        svc->pid = p;
        return 0;
    } else {
        int saved_errno = errno;
        if (bin_fd >= 0) {
            (void)close(bin_fd);
        }
        fprintf(stderr, "[kira-init] fork() failed for '%s': %s\n",
                svc_name, strerror(saved_errno));
        errno = saved_errno;
        return -1;
    }
}

static int kira_spawn_service(kira_service_t *svc) {
    return kira_spawn_service_sealed(svc, NULL);
}

static int kira_kill_service_group(pid_t pid, int sig) {
    if (pid <= 0) {
        errno = ESRCH;
        return -1;
    }
    if (kill(-pid, sig) == 0) {
        return 0;
    }
    if (errno == ESRCH) {
        return kill(pid, sig);
    }
    return -1;
}

static void kira_shutdown_services(void) {
    fprintf(stderr, "[kira-init] shutdown requested; terminating live services\n");
    pid_t orig_pids[KIRA_NUM_SERVICES];
    for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
        orig_pids[i] = g_services[i].pid;
        if (g_services[i].pid > 0) {
            if (kira_kill_service_group(g_services[i].pid, SIGTERM) != 0 && errno != ESRCH) {
                fprintf(stderr, "[kira-init] kill(-%d, SIGTERM) failed for '%s': %s\n",
                        (int)g_services[i].pid, g_services[i].name, strerror(errno));
            }
        }
    }

    int waited_ms = 0;
    while (waited_ms < KIRA_SHUTDOWN_WAIT_MS) {
        int st = 0;
        pid_t dead;
        while ((dead = kira_waitpid_eintr(-1, &st, WNOHANG)) > 0) {
            for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
                if (g_services[i].pid == dead) {
                    g_services[i].pid = -1;
                    break;
                }
            }
        }
        if (dead < 0 && errno == ECHILD) {
            for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
                g_services[i].pid = -1;
            }
            break;
        }
        bool any_alive = false;
        for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
            if (g_services[i].pid > 0) {
                any_alive = true;
                break;
            }
        }
        if (!any_alive) {
            break;
        }
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = (long)KIRA_SHUTDOWN_STEP_MS * 1000000L;
        (void)nanosleep(&ts, NULL);
        waited_ms += KIRA_SHUTDOWN_STEP_MS;
    }

    /* Final non-blocking reap pass before SIGKILL escalation */
    {
        int st = 0;
        pid_t dead;
        while ((dead = kira_waitpid_eintr(-1, &st, WNOHANG)) > 0) {
            for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
                if (g_services[i].pid == dead) {
                    g_services[i].pid = -1;
                    break;
                }
            }
        }
    }

    /* Escalate to SIGKILL for any wedged process groups that did not exit within 250ms */
    for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
        if (g_services[i].pid > 0) {
            if (kira_kill_service_group(g_services[i].pid, SIGKILL) != 0 && errno != ESRCH) {
                fprintf(stderr, "[kira-init] kill(-%d, SIGKILL) failed for '%s': %s\n",
                        (int)g_services[i].pid, g_services[i].name, strerror(errno));
            }
        } else if (orig_pids[i] > 0) {
            /* Terminate any surviving subprocesses in the exited leader's process group */
            (void)kill(-orig_pids[i], SIGKILL);
        }
    }
    for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
        if (g_services[i].pid > 0) {
            int status = 0;
            pid_t r = kira_waitpid_eintr(g_services[i].pid, &status, 0);
            if (r < 0 && errno != ECHILD) {
                fprintf(stderr, "[kira-init] waitpid(%d) after SIGKILL failed for '%s': %s\n",
                        (int)g_services[i].pid, g_services[i].name, strerror(errno));
            }
            g_services[i].pid = -1;
        }
    }

    for (int drain_ms = 0; drain_ms < 50; drain_ms += 5) {
        int orphan_status = 0;
        while (kira_waitpid_eintr(-1, &orphan_status, WNOHANG) > 0) {
            /* Drain any remaining reaped children */
        }
        bool any_pg_alive = false;
        for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
            if (orig_pids[i] > 0 && (kill(-orig_pids[i], 0) == 0 || errno != ESRCH)) {
                any_pg_alive = true;
                break;
            }
        }
        if (!any_pg_alive) {
            break;
        }
        struct timespec ts = { 0, 5L * 1000000L };
        (void)nanosleep(&ts, NULL);
    }
}

static time_t kira_monotonic_sec(void) {
    struct timespec ts;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return ts.tv_sec;
    }
    if (errno != EINVAL && errno != ENOSYS) {
        return time(NULL);
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return time(NULL);
    }
    return ts.tv_sec;
}

static int64_t kira_monotonic_ms(void) {
    struct timespec ts;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
    }
    if (errno != EINVAL && errno != ENOSYS) {
        return (int64_t)time(NULL) * 1000LL;
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return (int64_t)time(NULL) * 1000LL;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int kira_init_unix_addr(struct sockaddr_un *addr, const char *sock_path) {
    if (!addr || !sock_path || sock_path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    int n = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s", sock_path);
    if (n < 0 || (size_t)n >= sizeof(addr->sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int kira_sup_listen(const char *sock_path) {
    struct sockaddr_un addr;
    if (kira_init_unix_addr(&addr, sock_path) != 0) {
        return -1;
    }

    struct stat st;
    if (lstat(addr.sun_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            errno = EEXIST;
            return -1;
        }
        if (unlink(addr.sun_path) != 0 && errno != ENOENT) {
            return -1;
        }
    } else if (errno != ENOENT) {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    mode_t old_umask = umask(0177);
    int bind_rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int bind_errno = errno;
    (void)umask(old_umask);
    if (bind_rc != 0) {
        close(fd);
        errno = bind_errno;
        return -1;
    }
    if (listen(fd, 16) != 0) {
        int saved_errno = errno;
        close(fd);
        (void)unlink(addr.sun_path);
        errno = saved_errno;
        return -1;
    }
    return fd;
}

static int kira_resolve_sibling_binary(const char *name, char *out_path, size_t out_cap) {
    if (!name || name[0] == '\0' || !out_path || out_cap == 0U) {
        errno = EINVAL;
        return -1;
    }
    char exe_buf[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1U);
    if (len <= 0) {
        return -1;
    }
    if ((size_t)len >= sizeof(exe_buf) - 1U) {
        errno = ENAMETOOLONG;
        return -1;
    }
    exe_buf[len] = '\0';

    char *slash = strrchr(exe_buf, '/');
    if (!slash) {
        errno = ENOENT;
        return -1;
    }
    *slash = '\0';
    const char *dir = (exe_buf[0] == '\0') ? "/" : exe_buf;

    int n = snprintf(out_path, out_cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int kira_send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EPIPE;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static size_t kira_buf_appendf(char *dst, size_t cap, size_t pos, const char *fmt, ...) {
    if (!dst || cap == 0U || pos >= cap - 1U) {
        return pos;
    }
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(dst + pos, cap - pos, fmt, ap);
    va_end(ap);
    if (w < 0) {
        return pos;
    }
    if ((size_t)w >= cap - pos) {
        return cap - 1U;
    }
    return pos + (size_t)w;
}

static size_t kira_json_append_escaped(char *dst, size_t cap, size_t pos, const char *src) {
    if (!dst || cap == 0U || !src) {
        return pos;
    }
    for (const unsigned char *p = (const unsigned char *)src; *p != '\0'; p++) {
        if (pos + 2U >= cap) {
            break;
        }
        if (*p == '"' || *p == '\\') {
            dst[pos++] = '\\';
            dst[pos++] = (char)*p;
        } else if (*p == '\n') {
            dst[pos++] = '\\';
            dst[pos++] = 'n';
        } else if (*p == '\r') {
            dst[pos++] = '\\';
            dst[pos++] = 'r';
        } else if (*p == '\t') {
            dst[pos++] = '\\';
            dst[pos++] = 't';
        } else if (*p >= 0x20U) {
            dst[pos++] = (char)*p;
        }
    }
    if (pos < cap) {
        dst[pos] = '\0';
    }
    return pos;
}

static const char *kira_sup_service_state(const kira_sup_service_t *entry) {
    if (!entry) {
        return "unknown";
    }
    if (!entry->managed) {
        return "standby";
    }
    if (entry->svc.pid > 0) {
        return "running";
    }
    if (entry->stopped_by_user) {
        return "stopped";
    }
    if (entry->halted) {
        return "halted";
    }
    if (entry->next_spawn > 0) {
        return "backoff";
    }
    return "stopped";
}

static void kira_sup_format_status_json(char *out, size_t cap,
                                        const kira_sup_service_t *table, size_t count) {
    if (!out || cap == 0U) {
        return;
    }
    if (!table) {
        count = 0U;
    }
    size_t pos = 0;
    out[0] = '\0';
    pos = kira_buf_appendf(out, cap, pos,
                           "{\"version\":\"%s\",\"mode\":\"supervisor\",\"pid\":%d,\"services\":[",
                           KIRA_VERSION, (int)getpid());
    for (size_t i = 0; i < count; i++) {
        const kira_sup_service_t *e = &table[i];
        if (i > 0U) {
            pos = kira_buf_appendf(out, cap, pos, ",");
        }
        pos = kira_buf_appendf(out, cap, pos, "{\"name\":\"");
        pos = kira_json_append_escaped(out, cap, pos, e->svc.name);
        pos = kira_buf_appendf(out, cap, pos, "\",\"binary\":\"");
        pos = kira_json_append_escaped(out, cap, pos, e->svc.binary);
        pos = kira_buf_appendf(out, cap, pos,
                               "\",\"status\":\"%s\",\"pid\":%d,\"restarts\":%d,\"backoff_sec\":%u,"
                               "\"critical\":%s,\"managed\":%s}",
                               kira_sup_service_state(e),
                               (int)e->svc.pid,
                               e->svc.restarts,
                               e->svc.backoff_sec,
                               e->svc.critical ? "true" : "false",
                               e->managed ? "true" : "false");
    }
    (void)kira_buf_appendf(out, cap, pos, "]}");
}

static void kira_sup_format_metrics_json(char *out, size_t cap,
                                         const kira_sup_service_t *table, size_t count) {
    if (!out || cap == 0U) {
        return;
    }
    if (!table) {
        count = 0U;
    }
    size_t managed_count = 0U;
    size_t running_count = 0U;
    size_t halted_count = 0U;
    unsigned long long total_restarts = 0ULL;
    for (size_t i = 0; i < count; i++) {
        if (table[i].managed) {
            managed_count++;
            if (table[i].svc.pid > 0) {
                running_count++;
            }
            if (table[i].halted) {
                halted_count++;
            }
        }
        if (table[i].svc.restarts > 0) {
            total_restarts += (unsigned long long)table[i].svc.restarts;
        }
    }
    time_t now = kira_monotonic_sec();
    long long uptime_sec = 0LL;
    if (g_sup_start_set && now >= g_sup_start_mono) {
        uptime_sec = (long long)(now - g_sup_start_mono);
    }
    int n = snprintf(out, cap,
                     "{\"ok\":true,\"version\":\"%s\",\"pid\":%d,\"supervisor_pid\":%d,"
                     "\"uptime_sec\":%lld,\"service_count\":%zu,\"managed_count\":%zu,"
                     "\"running_count\":%zu,\"halted_count\":%zu,"
                     "\"total_restarts\":%llu,\"audit_events_logged\":%llu}\n",
                     KIRA_VERSION, (int)getpid(), (int)getpid(), uptime_sec,
                     count, managed_count, running_count, halted_count,
                     total_restarts, g_audit_events_logged);
    if (n < 0 || (size_t)n >= cap) {
        static const char trunc_err[] = "{\"ok\":false,\"error\":\"buffer_truncated\"}\n";
        if (cap >= sizeof(trunc_err)) {
            memcpy(out, trunc_err, sizeof(trunc_err));
        } else {
            out[0] = '\0';
        }
    }
}


static uint32_t kira_sup_dag_default_startup_ms(const char *name) {
    if (!name) {
        return 50U;
    }
    if (strcmp(name, "kira-ai-daemon") == 0) {
        return 120U;
    }
    if (strcmp(name, "kira-compositor") == 0) {
        return 80U;
    }
    if (strcmp(name, "kira-ctl-http") == 0) {
        return 60U;
    }
    return 50U;
}

static int kira_sup_build_dag_plan(const kira_sup_state_t *st,
                                   kira_dag_t *dag,
                                   kira_dag_plan_t *plan) {
    if (!st || !dag || !plan || (st->count > 0U && !st->table)) {
        return KIRA_DAG_ERR_ARGS;
    }

    kira_dag_init(dag);
    for (size_t i = 0; i < st->count; i++) {
        const kira_service_t *svc = &st->table[i].svc;
        if (!svc->name || svc->name[0] == '\0') {
            continue;
        }
        uint32_t flags = KIRA_DAG_FLAG_DAEMON |
                         (svc->critical ? KIRA_DAG_FLAG_CRITICAL : KIRA_DAG_FLAG_NONE);
        uint32_t startup_ms = kira_sup_dag_default_startup_ms(svc->name);
        int rc = kira_dag_add_service(dag, svc->name, startup_ms, flags, NULL);
        if (rc != KIRA_DAG_OK && rc != KIRA_DAG_ERR_DUP_SERVICE) {
            return rc;
        }
    }

    if (kira_dag_find_service(dag, "kira-ai-daemon", NULL) == KIRA_DAG_OK) {
        if (kira_dag_find_service(dag, "kira-compositor", NULL) == KIRA_DAG_OK) {
            int rc = kira_dag_add_dependency(dag, "kira-compositor", "kira-ai-daemon");
            if (rc != KIRA_DAG_OK && rc != KIRA_DAG_ERR_DUP_EDGE) {
                return rc;
            }
        }
        if (kira_dag_find_service(dag, "kira-ctl-http", NULL) == KIRA_DAG_OK) {
            int rc = kira_dag_add_dependency(dag, "kira-ctl-http", "kira-ai-daemon");
            if (rc != KIRA_DAG_OK && rc != KIRA_DAG_ERR_DUP_EDGE) {
                return rc;
            }
        }
    }

    return kira_dag_plan(dag, plan);
}

static void kira_sup_format_boot_plan_json(char *out, size_t cap,
                                           const kira_sup_state_t *st) {
    if (!out || cap == 0U) {
        return;
    }
    kira_dag_t dag;
    kira_dag_plan_t plan;
    int rc = kira_sup_build_dag_plan(st, &dag, &plan);
    if (rc != KIRA_DAG_OK) {
        size_t pos = 0U;
        out[0] = '\0';
        pos = kira_buf_appendf(out, cap, pos, "{\"ok\":false,\"error\":\"");
        pos = kira_json_append_escaped(out, cap, pos, kira_dag_strerror(rc));
        (void)kira_buf_appendf(out, cap, pos, "\"}\n");
        return;
    }

    size_t pos = 0U;
    out[0] = '\0';
    pos = kira_buf_appendf(out, cap, pos,
                           "{\"ok\":true,\"version\":\"v%s\",\"waves\":%u,"
                           "\"critical_path_ms\":%u,\"max_parallelism\":%u,\"services\":[",
                           KIRA_VERSION,
                           (unsigned int)plan.wave_count,
                           (unsigned int)plan.critical_path_ms,
                           (unsigned int)plan.max_parallelism);

    for (uint16_t i = 0U; i < plan.topo_count; i++) {
        uint16_t idx = plan.topo_order[i];
        const kira_dag_service_t *dsvc = &dag.services[idx];
        const kira_dag_node_timing_t *tm = &plan.timings[idx];
        if (i > 0U) {
            pos = kira_buf_appendf(out, cap, pos, ",");
        }
        pos = kira_buf_appendf(out, cap, pos, "{\"name\":\"");
        pos = kira_json_append_escaped(out, cap, pos, dsvc->name);
        pos = kira_buf_appendf(out, cap, pos,
                               "\",\"wave\":%u,\"startup_ms\":%u,"
                               "\"earliest_start_ms\":%u,\"earliest_finish_ms\":%u,"
                               "\"critical\":%s,\"deps\":[",
                               (unsigned int)tm->wave_index,
                               (unsigned int)dsvc->startup_ms,
                               (unsigned int)tm->earliest_start_ms,
                               (unsigned int)tm->earliest_finish_ms,
                               tm->is_critical ? "true" : "false");
        for (uint16_t d = 0U; d < dsvc->dep_count; d++) {
            uint16_t dep_idx = dsvc->dep_indices[d];
            if (dep_idx < dag.service_count) {
                if (d > 0U) {
                    pos = kira_buf_appendf(out, cap, pos, ",");
                }
                pos = kira_buf_appendf(out, cap, pos, "\"");
                pos = kira_json_append_escaped(out, cap, pos, dag.services[dep_idx].name);
                pos = kira_buf_appendf(out, cap, pos, "\"");
            }
        }
        pos = kira_buf_appendf(out, cap, pos, "]}");
    }
    (void)kira_buf_appendf(out, cap, pos, "]}\n");
}

static void kira_sup_check_stability_reset(kira_sup_service_t *table,
                                           size_t count,
                                           time_t now_mono) {
    if (!table) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        if (table[i].managed &&
            table[i].svc.pid > 0 &&
            table[i].svc.restarts > 0 &&
            table[i].started_mono > 0 &&
            now_mono >= table[i].started_mono &&
            (now_mono - table[i].started_mono) >= (time_t)KIRA_STABILITY_RESET_SEC) {
            fprintf(stderr,
                    "[kira-init] supervised '%s' stable for %lds (>= %ds); resetting restarts (%d -> 0) and backoff (%us -> 0s)\n",
                    table[i].svc.name ? table[i].svc.name : "unknown",
                    (long)(now_mono - table[i].started_mono),
                    KIRA_STABILITY_RESET_SEC,
                    table[i].svc.restarts,
                    table[i].svc.backoff_sec);
            table[i].svc.restarts = 0;
            table[i].svc.backoff_sec = 0U;
        }
    }
}

static void kira_sup_stop_and_reap(kira_sup_service_t *entry, int timeout_ms) {
    if (!entry || entry->svc.pid <= 0) {
        return;
    }
    pid_t pid = entry->svc.pid;
    if (kira_kill_service_group(pid, SIGTERM) != 0 && errno != ESRCH) {
        fprintf(stderr, "[kira-init] supervisor kill(-%d, SIGTERM) failed for '%s': %s\n",
                (int)pid, entry->svc.name, strerror(errno));
    }

    int status = 0;
    int waited_ms = 0;
    const int step_ms = KIRA_SHUTDOWN_STEP_MS;
    bool reaped = false;
    while (waited_ms < timeout_ms) {
        pid_t r = kira_waitpid_eintr(pid, &status, WNOHANG);
        if (r == pid) {
            entry->last_status = status;
            reaped = true;
            break;
        }
        if (r < 0 && errno == ECHILD) {
            reaped = true;
            break;
        }
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = (long)step_ms * 1000000L;
        (void)nanosleep(&ts, NULL);
        waited_ms += step_ms;
    }

    if (!reaped) {
        if (kira_kill_service_group(pid, SIGKILL) != 0 && errno != ESRCH) {
            fprintf(stderr, "[kira-init] supervisor kill(-%d, SIGKILL) failed for '%s': %s\n",
                    (int)pid, entry->svc.name, strerror(errno));
        }
        pid_t r = kira_waitpid_eintr(pid, &status, 0);
        if (r == pid) {
            entry->last_status = status;
        }
    } else {
        /* Ensure no stubborn subprocesses remain in the service's process group */
        (void)kill(-pid, SIGKILL);
    }
    entry->svc.pid = -1;
    entry->started_mono = 0;
}

static bool kira_is_valid_service_name(const char *name) {
    if (!name || name[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    for (const unsigned char *p = (const unsigned char *)name; *p != '\0'; p++) {
        unsigned char c = *p;
        len++;
        if (len > 63U) {
            return false;
        }
        bool is_alnum = (c >= 'a' && c <= 'z') ||
                        (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9');
        if (!is_alnum && c != '-' && c != '_') {
            return false;
        }
    }
    return len >= 1U && len <= 63U;
}

static bool kira_is_valid_port(const char *port_str) {
    if (!port_str || port_str[0] == '\0') {
        return false;
    }
    unsigned long val = 0UL;
    for (const unsigned char *p = (const unsigned char *)port_str; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        val = val * 10UL + (unsigned long)(*p - '0');
        if (val > 65535UL) {
            return false;
        }
    }
    return val >= 1UL && val <= 65535UL;
}

static bool kira_sup_uid_allowed(uid_t peer_uid, uid_t self_euid) {
    if (peer_uid == (uid_t)-1) {
        return false;
    }
    return (peer_uid == self_euid || peer_uid == (uid_t)0);
}

static bool kira_sup_peer_auth_cred(int cfd, struct ucred *out_cred) {
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    cred.pid = -1;
    cred.uid = (uid_t)-1;
    cred.gid = (gid_t)-1;
    socklen_t cred_len = (socklen_t)sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0 ||
        cred_len != (socklen_t)sizeof(cred)) {
        if (out_cred) {
            *out_cred = cred;
        }
        return false;
    }
    if (out_cred) {
        *out_cred = cred;
    }
    return kira_sup_uid_allowed(cred.uid, geteuid());
}

static void kira_audit_log(const char *cmd, const char *svc,
                           const struct ucred *peer, const char *result) {
    if (g_audit_events_logged < ULLONG_MAX) {
        g_audit_events_logged++;
    }
    unsigned int uid = peer ? (unsigned int)peer->uid : (unsigned int)-1;
    int pid = peer ? (int)peer->pid : -1;
    fprintf(stderr, "[kira-init] AUDIT cmd=%s svc=%s uid=%u pid=%d result=%s\n",
            cmd ? cmd : "-",
            (svc && svc[0] != '\0') ? svc : "-",
            uid, pid,
            result ? result : "unknown");
}

static void kira_sup_handle_client(int cfd, kira_sup_service_t *table, size_t count) {
    if (!table) {
        count = 0U;
    }
    struct timeval tv_rcv;
    tv_rcv.tv_sec = 0;
    tv_rcv.tv_usec = KIRA_SOCK_RCVTIMEO_USEC;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv_rcv, sizeof(tv_rcv));

    struct timeval tv_snd;
    tv_snd.tv_sec = KIRA_SOCK_TIMEOUT_SEC;
    tv_snd.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv_snd, sizeof(tv_snd));

    struct ucred peer_cred;
    if (!kira_sup_peer_auth_cred(cfd, &peer_cred)) {
        kira_audit_log("auth", "-", &peer_cred, "deny");
        const char *reply = "{\"ok\":false,\"error\":\"unauthorized_peer\"}";
        (void)kira_send_all(cfd, reply, strlen(reply));
        return;
    }

    char buf[256];
    ssize_t n;
    do {
        n = recv(cfd, buf, sizeof(buf) - 1U, 0);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
        return;
    }
    if (memchr(buf, '\0', (size_t)n) != NULL) {
        const char *reply = "{\"ok\":false,\"error\":\"invalid_payload\"}";
        (void)kira_send_all(cfd, reply, strlen(reply));
        return;
    }
    buf[n] = '\0';

    char *cmd = buf;
    while (*cmd != '\0' && isspace((unsigned char)*cmd)) {
        cmd++;
    }
    size_t len = strlen(cmd);
    while (len > 0U && isspace((unsigned char)cmd[len - 1U])) {
        cmd[--len] = '\0';
    }

    if (strcmp(cmd, "list") == 0 || strcmp(cmd, "status") == 0 || strcmp(cmd, "services") == 0) {
        char resp[4096];
        kira_sup_format_status_json(resp, sizeof(resp), table, count);
        (void)kira_send_all(cfd, resp, strlen(resp));
    } else if (strcmp(cmd, "health") == 0) {
        size_t running = 0U;
        size_t stopped_services = 0U;
        for (size_t i = 0; i < count; i++) {
            if (table[i].managed && table[i].svc.pid > 0) {
                running++;
            }
            if (table[i].managed && table[i].stopped_by_user) {
                stopped_services++;
            }
        }
        time_t now = kira_monotonic_sec();
        long long uptime_sec = 0LL;
        if (g_sup_start_set && now >= g_sup_start_mono) {
            uptime_sec = (long long)(now - g_sup_start_mono);
        }
        char resp[512];
        int wn = snprintf(resp, sizeof(resp),
                          "{\"ok\":true,\"version\":\"%s\",\"supervisor_pid\":%d,"
                          "\"services_total\":%zu,\"services_running\":%zu,"
                          "\"uptime_sec\":%lld,\"stopped_services\":%zu}",
                          KIRA_VERSION, (int)getpid(), count, running,
                          uptime_sec, stopped_services);
        if (wn < 0 || (size_t)wn >= sizeof(resp)) {
            const char *err = "{\"ok\":false,\"error\":\"response_truncated\"}";
            (void)kira_send_all(cfd, err, strlen(err));
        } else {
            (void)kira_send_all(cfd, resp, (size_t)wn);
        }
    } else if (strcmp(cmd, "version") == 0) {
        char resp[256];
        int wn = snprintf(resp, sizeof(resp),
                          "{\"ok\":true,\"version\":\"%s\",\"component\":\"kira-init\","
                          "\"pid\":%d,\"services_total\":%zu}",
                          KIRA_VERSION, (int)getpid(), count);
        if (wn < 0 || (size_t)wn >= sizeof(resp)) {
            const char *err = "{\"ok\":false,\"error\":\"response_truncated\"}";
            (void)kira_send_all(cfd, err, strlen(err));
        } else {
            (void)kira_send_all(cfd, resp, (size_t)wn);
        }
    } else if (strcmp(cmd, "uptime") == 0) {
        size_t managed_count = 0U;
        size_t running_count = 0U;
        unsigned long long total_restarts = 0ULL;
        for (size_t i = 0; i < count; i++) {
            if (table[i].managed) {
                managed_count++;
                if (table[i].svc.pid > 0) {
                    running_count++;
                }
            }
            if (table[i].svc.restarts > 0) {
                total_restarts += (unsigned long long)table[i].svc.restarts;
            }
        }
        time_t now = kira_monotonic_sec();
        long long uptime_sec = 0LL;
        if (g_sup_start_set && now >= g_sup_start_mono) {
            uptime_sec = (long long)(now - g_sup_start_mono);
        }
        char resp[512];
        int wn = snprintf(resp, sizeof(resp),
                          "{\"ok\":true,\"version\":\"%s\",\"pid\":%d,"
                          "\"uptime_sec\":%lld,\"managed_count\":%zu,"
                          "\"running_count\":%zu,\"total_restarts\":%llu}\n",
                          KIRA_VERSION, (int)getpid(), uptime_sec,
                          managed_count, running_count, total_restarts);
        if (wn < 0 || (size_t)wn >= sizeof(resp)) {
            const char *err = "{\"ok\":false,\"error\":\"response_truncated\"}\n";
            (void)kira_send_all(cfd, err, strlen(err));
        } else {
            (void)kira_send_all(cfd, resp, (size_t)wn);
        }
    } else if (strcmp(cmd, "metrics") == 0) {
        char resp[512];
        kira_sup_format_metrics_json(resp, sizeof(resp), table, count);
        (void)kira_send_all(cfd, resp, strlen(resp));
    } else if (strcmp(cmd, "boot-plan") == 0) {
        kira_sup_state_t sup_st;
        sup_st.table = table;
        sup_st.count = count;
        char resp[4096];
        kira_sup_format_boot_plan_json(resp, sizeof(resp), &sup_st);
        (void)kira_send_all(cfd, resp, strlen(resp));
    } else if (strcmp(cmd, "restart") == 0 ||
               (strncmp(cmd, "restart", 7) == 0 && isspace((unsigned char)cmd[7]))) {
        const char *svc_name = cmd + 7;
        while (*svc_name != '\0' && isspace((unsigned char)*svc_name)) {
            svc_name++;
        }
        if (!kira_is_valid_service_name(svc_name)) {
            kira_audit_log("restart", "-", &peer_cred, "invalid_service_name");
            const char *reply = "{\"ok\":false,\"error\":\"invalid_service_name\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
            return;
        }
        kira_sup_service_t *target = NULL;
        for (size_t i = 0; i < count; i++) {
            if (table[i].managed && table[i].svc.name &&
                strcmp(table[i].svc.name, svc_name) == 0) {
                target = &table[i];
                break;
            }
        }
        if (!target) {
            kira_audit_log("restart", svc_name, &peer_cred, "service_not_found");
            const char *reply = "{\"ok\":false,\"error\":\"service_not_found\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
        } else {
            int64_t now_ms = kira_monotonic_ms();
            if (target->has_restarted &&
                (now_ms - target->last_restart_ts) < KIRA_RESTART_COOLDOWN_MS) {
                kira_audit_log("restart", target->svc.name, &peer_cred, "restart_cooldown");
                const char *reply = "{\"ok\":false,\"error\":\"restart_cooldown\"}";
                (void)kira_send_all(cfd, reply, strlen(reply));
                return;
            }
            target->last_restart_ts = now_ms;
            target->has_restarted = true;
            kira_sup_stop_and_reap(target, KIRA_RESTART_WAIT_MS);
            if (target->svc.restarts < INT_MAX) {
                target->svc.restarts++;
            }
            target->svc.backoff_sec = 0U;
            target->halted = false;
            target->stopped_by_user = false;
            target->next_spawn = 0;
            if (kira_spawn_service(&target->svc) != 0) {
                if (target->svc.restarts >= KIRA_MAX_RESTARTS) {
                    target->halted = true;
                    target->next_spawn = 0;
                    fprintf(stderr,
                            "[kira-init] supervised '%s' reached max restarts (%d); halting respawn\n",
                            target->svc.name, KIRA_MAX_RESTARTS);
                    kira_audit_log("restart", target->svc.name, &peer_cred, "spawn_failed_halted");
                } else {
                    target->svc.backoff_sec = kira_next_backoff(target->svc.backoff_sec);
                    target->next_spawn = kira_monotonic_sec() + (time_t)target->svc.backoff_sec;
                    kira_audit_log("restart", target->svc.name, &peer_cred, "spawn_failed");
                }
                char resp[512];
                size_t pos = 0;
                resp[0] = '\0';
                pos = kira_buf_appendf(resp, sizeof(resp), pos,
                                       "{\"ok\":false,\"error\":\"spawn_failed\",\"service\":\"");
                pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
                (void)kira_buf_appendf(resp, sizeof(resp), pos,
                                       "\",\"restarts\":%d}", target->svc.restarts);
                (void)kira_send_all(cfd, resp, strlen(resp));
            } else {
                target->started_mono = kira_monotonic_sec();
                kira_audit_log("restart", target->svc.name, &peer_cred, "ok");
                char resp[512];
                size_t pos = 0;
                resp[0] = '\0';
                pos = kira_buf_appendf(resp, sizeof(resp), pos,
                                       "{\"ok\":true,\"action\":\"restarted\",\"service\":\"");
                pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
                (void)kira_buf_appendf(resp, sizeof(resp), pos,
                                       "\",\"pid\":%d,\"restarts\":%d}",
                                       (int)target->svc.pid, target->svc.restarts);
                (void)kira_send_all(cfd, resp, strlen(resp));
            }
        }
    } else if (strcmp(cmd, "stop-service") == 0 ||
               (strncmp(cmd, "stop-service", 12) == 0 && isspace((unsigned char)cmd[12]))) {
        const char *svc_name = cmd + 12;
        while (*svc_name != '\0' && isspace((unsigned char)*svc_name)) {
            svc_name++;
        }
        if (!kira_is_valid_service_name(svc_name)) {
            kira_audit_log("stop-service", "-", &peer_cred, "invalid_service_name");
            const char *reply = "{\"ok\":false,\"error\":\"invalid_service_name\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
            return;
        }
        kira_sup_service_t *target = NULL;
        for (size_t i = 0; i < count; i++) {
            if (table[i].managed && table[i].svc.name &&
                strcmp(table[i].svc.name, svc_name) == 0) {
                target = &table[i];
                break;
            }
        }
        if (!target) {
            kira_audit_log("stop-service", svc_name, &peer_cred, "service_not_found");
            const char *reply = "{\"ok\":false,\"error\":\"service_not_found\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
        } else {
            target->stopped_by_user = true;
            target->halted = false;
            target->next_spawn = 0;
            target->svc.backoff_sec = 0U;
            kira_sup_stop_and_reap(target, KIRA_RESTART_WAIT_MS);
            target->svc.pid = -1;
            kira_audit_log("stop-service", target->svc.name, &peer_cred, "ok");
            char resp[512];
            size_t pos = 0;
            resp[0] = '\0';
            pos = kira_buf_appendf(resp, sizeof(resp), pos,
                                   "{\"ok\":true,\"action\":\"stopped\",\"service\":\"");
            pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
            (void)kira_buf_appendf(resp, sizeof(resp), pos, "\"}");
            (void)kira_send_all(cfd, resp, strlen(resp));
        }
    } else if (strcmp(cmd, "start-service") == 0 ||
               (strncmp(cmd, "start-service", 13) == 0 && isspace((unsigned char)cmd[13]))) {
        const char *svc_name = cmd + 13;
        while (*svc_name != '\0' && isspace((unsigned char)*svc_name)) {
            svc_name++;
        }
        if (!kira_is_valid_service_name(svc_name)) {
            kira_audit_log("start-service", "-", &peer_cred, "invalid_service_name");
            const char *reply = "{\"ok\":false,\"error\":\"invalid_service_name\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
            return;
        }
        kira_sup_service_t *target = NULL;
        for (size_t i = 0; i < count; i++) {
            if (table[i].managed && table[i].svc.name &&
                strcmp(table[i].svc.name, svc_name) == 0) {
                target = &table[i];
                break;
            }
        }
        if (!target) {
            kira_audit_log("start-service", svc_name, &peer_cred, "service_not_found");
            const char *reply = "{\"ok\":false,\"error\":\"service_not_found\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
        } else {
            target->stopped_by_user = false;
            target->halted = false;
            target->next_spawn = 0;
            if (target->svc.pid <= 0) {
                target->svc.restarts = 0;
                target->svc.backoff_sec = 0U;
                if (kira_spawn_service(&target->svc) != 0) {
                    if (target->svc.restarts < INT_MAX) {
                        target->svc.restarts++;
                    }
                    target->svc.backoff_sec = kira_next_backoff(target->svc.backoff_sec);
                    target->next_spawn = kira_monotonic_sec() + (time_t)target->svc.backoff_sec;
                    kira_audit_log("start-service", target->svc.name, &peer_cred, "spawn_failed");
                    char resp[512];
                    size_t pos = 0;
                    resp[0] = '\0';
                    pos = kira_buf_appendf(resp, sizeof(resp), pos,
                                           "{\"ok\":false,\"error\":\"spawn_failed\",\"service\":\"");
                    pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
                    (void)kira_buf_appendf(resp, sizeof(resp), pos, "\"}");
                    (void)kira_send_all(cfd, resp, strlen(resp));
                    return;
                }
                target->started_mono = kira_monotonic_sec();
            }
            kira_audit_log("start-service", target->svc.name, &peer_cred, "ok");
            char resp[512];
            size_t pos = 0;
            resp[0] = '\0';
            pos = kira_buf_appendf(resp, sizeof(resp), pos,
                                   "{\"ok\":true,\"action\":\"started\",\"service\":\"");
            pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
            (void)kira_buf_appendf(resp, sizeof(resp), pos,
                                   "\",\"pid\":%d}", (int)target->svc.pid);
            (void)kira_send_all(cfd, resp, strlen(resp));
        }
    } else if (strcmp(cmd, "service-info") == 0 ||
               (strncmp(cmd, "service-info", 12) == 0 && isspace((unsigned char)cmd[12]))) {
        const char *svc_name = cmd + 12;
        while (*svc_name != '\0' && isspace((unsigned char)*svc_name)) {
            svc_name++;
        }
        if (!kira_is_valid_service_name(svc_name)) {
            const char *reply = "{\"ok\":false,\"error\":\"invalid_service_name\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
            return;
        }
        const kira_sup_service_t *target = NULL;
        for (size_t i = 0; i < count; i++) {
            if (table[i].svc.name && strcmp(table[i].svc.name, svc_name) == 0) {
                target = &table[i];
                break;
            }
        }
        if (!target) {
            const char *reply = "{\"ok\":false,\"error\":\"service_not_found\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
        } else {
            bool alive = (target->svc.pid > 0);
            int last_exit = 0;
            if (WIFEXITED(target->last_status)) {
                last_exit = WEXITSTATUS(target->last_status);
            } else if (WIFSIGNALED(target->last_status)) {
                last_exit = 128 + WTERMSIG(target->last_status);
            }
            char resp[512];
            size_t pos = 0;
            resp[0] = '\0';
            pos = kira_buf_appendf(resp, sizeof(resp), pos, "{\"ok\":true,\"name\":\"");
            pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
            (void)kira_buf_appendf(resp, sizeof(resp), pos,
                                   "\",\"pid\":%d,\"managed\":%s,\"alive\":%s,"
                                   "\"stopped_by_user\":%s,\"restarts\":%d,\"last_exit\":%d}",
                                   (int)target->svc.pid,
                                   target->managed ? "true" : "false",
                                   alive ? "true" : "false",
                                   target->stopped_by_user ? "true" : "false",
                                   target->svc.restarts,
                                   last_exit);
            (void)kira_send_all(cfd, resp, strlen(resp));
        }
    } else if (strcmp(cmd, "reset-restarts") == 0 ||
               (strncmp(cmd, "reset-restarts", 14) == 0 && isspace((unsigned char)cmd[14]))) {
        const char *svc_name = cmd + 14;
        while (*svc_name != '\0' && isspace((unsigned char)*svc_name)) {
            svc_name++;
        }
        if (!kira_is_valid_service_name(svc_name)) {
            kira_audit_log("reset-restarts", "-", &peer_cred, "invalid_service_name");
            const char *reply = "{\"ok\":false,\"error\":\"invalid_service_name\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
            return;
        }
        kira_sup_service_t *target = NULL;
        for (size_t i = 0; i < count; i++) {
            if (table[i].svc.name && strcmp(table[i].svc.name, svc_name) == 0) {
                target = &table[i];
                break;
            }
        }
        if (!target) {
            kira_audit_log("reset-restarts", svc_name, &peer_cred, "service_not_found");
            const char *reply = "{\"ok\":false,\"error\":\"service_not_found\"}";
            (void)kira_send_all(cfd, reply, strlen(reply));
        } else {
            int prev = target->svc.restarts;
            target->svc.restarts = 0;
            target->svc.backoff_sec = 0U;
            target->halted = false;
            target->next_spawn = 0;
            kira_audit_log("reset-restarts", target->svc.name, &peer_cred, "ok");
            char resp[512];
            size_t pos = 0;
            resp[0] = '\0';
            pos = kira_buf_appendf(resp, sizeof(resp), pos,
                                   "{\"ok\":true,\"action\":\"reset-restarts\",\"name\":\"");
            pos = kira_json_append_escaped(resp, sizeof(resp), pos, target->svc.name);
            (void)kira_buf_appendf(resp, sizeof(resp), pos,
                                   "\",\"previous_restarts\":%d,\"restarts\":0}", prev);
            (void)kira_send_all(cfd, resp, strlen(resp));
        }
    } else if (strcmp(cmd, "stop") == 0 || strcmp(cmd, "shutdown") == 0) {
        g_shutdown = 1;
        kira_audit_log(cmd, "-", &peer_cred, "ok");
        const char *reply = "{\"ok\":true,\"action\":\"stopping\"}";
        (void)kira_send_all(cfd, reply, strlen(reply));
    } else {
        const char *reply = "{\"ok\":false,\"error\":\"unknown command\"}";
        (void)kira_send_all(cfd, reply, strlen(reply));
    }
}

static void kira_sup_shutdown_children(kira_sup_service_t *table, size_t count) {
    if (!table || count == 0U) {
        return;
    }
    pid_t orig_pids[KIRA_SUP_MAX_SERVICES];
    size_t tracked = (count < KIRA_SUP_MAX_SERVICES) ? count : KIRA_SUP_MAX_SERVICES;
    for (size_t i = 0; i < tracked; i++) {
        orig_pids[i] = -1;
    }

    bool any_sent = false;
    for (size_t i = 0; i < count; i++) {
        if (table[i].managed && table[i].svc.pid > 0) {
            pid_t pid = table[i].svc.pid;
            if (i < tracked) {
                orig_pids[i] = pid;
            }
            any_sent = true;
            if (kira_kill_service_group(pid, SIGTERM) != 0 && errno != ESRCH) {
                fprintf(stderr, "[kira-init] supervisor kill(-%d, SIGTERM) failed for '%s': %s\n",
                        (int)pid, table[i].svc.name, strerror(errno));
            }
        }
    }

    if (any_sent) {
        int waited_ms = 0;
        while (waited_ms < KIRA_SHUTDOWN_WAIT_MS) {
            int st = 0;
            pid_t dead;
            while ((dead = kira_waitpid_eintr(-1, &st, WNOHANG)) > 0) {
                for (size_t i = 0; i < count; i++) {
                    if (table[i].managed && table[i].svc.pid == dead) {
                        table[i].last_status = st;
                        table[i].svc.pid = -1;
                        break;
                    }
                }
            }
            if (dead < 0 && errno == ECHILD) {
                for (size_t i = 0; i < count; i++) {
                    if (table[i].managed) {
                        table[i].svc.pid = -1;
                    }
                }
                break;
            }
            bool any_alive = false;
            for (size_t i = 0; i < count; i++) {
                if (table[i].managed && table[i].svc.pid > 0) {
                    any_alive = true;
                    break;
                }
            }
            if (!any_alive) {
                break;
            }
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = (long)KIRA_SHUTDOWN_STEP_MS * 1000000L;
            (void)nanosleep(&ts, NULL);
            waited_ms += KIRA_SHUTDOWN_STEP_MS;
        }

        /* Final non-blocking reap pass before SIGKILL escalation */
        int st = 0;
        pid_t dead;
        while ((dead = kira_waitpid_eintr(-1, &st, WNOHANG)) > 0) {
            for (size_t i = 0; i < count; i++) {
                if (table[i].managed && table[i].svc.pid == dead) {
                    table[i].last_status = st;
                    table[i].svc.pid = -1;
                    break;
                }
            }
        }

        /* Escalate to SIGKILL for any remaining stubborn process groups */
        for (size_t i = 0; i < count; i++) {
            if (!table[i].managed) {
                continue;
            }
            if (table[i].svc.pid > 0) {
                if (kira_kill_service_group(table[i].svc.pid, SIGKILL) != 0 && errno != ESRCH) {
                    fprintf(stderr, "[kira-init] supervisor kill(-%d, SIGKILL) failed for '%s': %s\n",
                            (int)table[i].svc.pid, table[i].svc.name, strerror(errno));
                }
            } else if (i < tracked && orig_pids[i] > 0) {
                /* Ensure no stubborn subprocesses remain in the service's process group */
                (void)kill(-orig_pids[i], SIGKILL);
            }
        }

        /* Reap all killed children so zero zombies or orphans survive */
        for (size_t i = 0; i < count; i++) {
            if (table[i].managed && table[i].svc.pid > 0) {
                int kst = 0;
                pid_t r = kira_waitpid_eintr(table[i].svc.pid, &kst, 0);
                if (r == table[i].svc.pid) {
                    table[i].last_status = kst;
                } else if (r < 0 && errno != ECHILD) {
                    fprintf(stderr, "[kira-init] supervisor waitpid(%d) after SIGKILL failed for '%s': %s\n",
                            (int)table[i].svc.pid, table[i].svc.name, strerror(errno));
                }
                table[i].svc.pid = -1;
            }
        }
    }

    for (int drain_ms = 0; drain_ms < 50; drain_ms += 5) {
        int orphan_status = 0;
        while (kira_waitpid_eintr(-1, &orphan_status, WNOHANG) > 0) {
            /* Drain any remaining reaped children */
        }
        bool any_pg_alive = false;
        for (size_t i = 0; i < tracked; i++) {
            if (orig_pids[i] > 0 && (kill(-orig_pids[i], 0) == 0 || errno != ESRCH)) {
                any_pg_alive = true;
                break;
            }
        }
        if (!any_pg_alive) {
            break;
        }
        struct timespec ts = { 0, 5L * 1000000L };
        (void)nanosleep(&ts, NULL);
    }
}

static void kira_build_http_service_argv(kira_service_t *svc,
                                         const char *ctl_bin_path,
                                         const char *http_port,
                                         const char *sock_path,
                                         const char *auth_token_file) {
    memset(svc->argv, 0, sizeof(svc->argv));
    size_t idx = 0;
    svc->argv[idx++] = ctl_bin_path;
    svc->argv[idx++] = "serve-http";
    svc->argv[idx++] = http_port;
    svc->argv[idx++] = "--init-sock";
    svc->argv[idx++] = sock_path;
    if (auth_token_file != NULL && auth_token_file[0] != '\0') {
        svc->argv[idx++] = "--auth-token-file";
        svc->argv[idx++] = auth_token_file;
    }
    svc->argv[idx] = NULL;
}

static int kira_run_supervisor(const char *sock_path,
                               const char *ai_sock,
                               const char *http_port,
                               const char *auth_token_file,
                               const char *ota_state_path) {
    const char *effective_ota_state =
        (ota_state_path != NULL && ota_state_path[0] != '\0')
            ? ota_state_path
            : KIRA_DEFAULT_OTA_STATE_PATH;
    bool ota_commit_checked = false;
    g_shutdown = 0;
    g_sup_start_mono = kira_monotonic_sec();
    g_sup_start_set = true;
    g_audit_events_logged = 0ULL;
    kira_depfence_init(&g_depfence, kira_monotonic_ms(), (uint64_t)KIRA_STABILITY_RESET_SEC);
    kira_sa_init(&g_seccomp_audit, KIRA_SA_DEFAULT_WINDOW_MS, KIRA_SA_DEFAULT_WARN_THRESH, KIRA_SA_DEFAULT_QUAR_THRESH, KIRA_SA_DEFAULT_RATELIMIT_MS);
    kira_install_signal_handlers();

    int listen_fd = kira_sup_listen(sock_path);
    if (listen_fd < 0) {
        fprintf(stderr, "[kira-init] failed to bind supervisor socket '%s': %s\n",
                sock_path, strerror(errno));
        return 1;
    }

    char ai_bin_path[PATH_MAX];
    ai_bin_path[0] = '\0';
    if (ai_sock != NULL) {
        if (kira_resolve_sibling_binary("kira-ai", ai_bin_path, sizeof(ai_bin_path)) != 0) {
            fprintf(stderr, "[kira-init] failed to resolve sibling kira-ai binary: %s\n",
                    strerror(errno));
            close(listen_fd);
            (void)unlink(sock_path);
            return 1;
        }
    }

    char ctl_bin_path[PATH_MAX];
    ctl_bin_path[0] = '\0';
    if (http_port != NULL) {
        if (kira_resolve_sibling_binary("kira-ctl", ctl_bin_path, sizeof(ctl_bin_path)) != 0) {
            fprintf(stderr, "[kira-init] failed to resolve sibling kira-ctl binary: %s\n",
                    strerror(errno));
            close(listen_fd);
            (void)unlink(sock_path);
            return 1;
        }
    }

    kira_sup_service_t sup_table[KIRA_SUP_MAX_SERVICES];
    memset(sup_table, 0, sizeof(sup_table));
    for (size_t i = 0; i < KIRA_SUP_MAX_SERVICES; i++) {
        sup_table[i].cgroup_dirfd = -1;
        sup_table[i].df_node_id = -1;
    }
    size_t num_sup = 0;

    for (size_t i = 0; i < KIRA_NUM_SERVICES && num_sup < KIRA_SUP_MAX_SERVICES; i++) {
        sup_table[num_sup].svc = g_services[i];
        sup_table[num_sup].svc.pid = -1;
        sup_table[num_sup].svc.restarts = 0;
        sup_table[num_sup].svc.backoff_sec = 0U;
        sup_table[num_sup].managed = false;
        sup_table[num_sup].next_spawn = 0;
        sup_table[num_sup].last_status = 0;
        sup_table[num_sup].halted = false;
        sup_table[num_sup].stopped_by_user = false;
        num_sup++;
    }

    if (ai_sock != NULL) {
        size_t ai_idx = 0;
        bool found_slot = false;
        for (size_t i = 0; i < num_sup; i++) {
            if (strcmp(sup_table[i].svc.name, "kira-ai-daemon") == 0) {
                ai_idx = i;
                found_slot = true;
                break;
            }
        }
        if (!found_slot && num_sup < KIRA_SUP_MAX_SERVICES) {
            ai_idx = num_sup++;
            sup_table[ai_idx].svc.name = "kira-ai-daemon";
            sup_table[ai_idx].svc.critical = true;
            found_slot = true;
        }
        if (found_slot) {
            sup_table[ai_idx].svc.binary = ai_bin_path;
            memset(sup_table[ai_idx].svc.argv, 0, sizeof(sup_table[ai_idx].svc.argv));
            sup_table[ai_idx].svc.argv[0] = ai_bin_path;
            sup_table[ai_idx].svc.argv[1] = "--daemon";
            sup_table[ai_idx].svc.argv[2] = ai_sock;
            sup_table[ai_idx].svc.argv[3] = NULL;
            sup_table[ai_idx].svc.pid = -1;
            sup_table[ai_idx].svc.restarts = 0;
            sup_table[ai_idx].svc.backoff_sec = 0U;
            sup_table[ai_idx].managed = true;
            sup_table[ai_idx].halted = false;
            sup_table[ai_idx].stopped_by_user = false;
            sup_table[ai_idx].next_spawn = 0;

            if (kira_spawn_service(&sup_table[ai_idx].svc) != 0) {
                if (sup_table[ai_idx].svc.restarts < INT_MAX) {
                    sup_table[ai_idx].svc.restarts++;
                }
                sup_table[ai_idx].svc.backoff_sec = kira_next_backoff(sup_table[ai_idx].svc.backoff_sec);
                sup_table[ai_idx].next_spawn =
                    kira_monotonic_sec() + (time_t)sup_table[ai_idx].svc.backoff_sec;
            } else {
                sup_table[ai_idx].started_mono = kira_monotonic_sec();
                uint8_t df_f = KIRA_DF_FLAG_LEGACY_SPAWN | (sup_table[ai_idx].svc.critical ? KIRA_DF_FLAG_CRITICAL : 0U);
                sup_table[ai_idx].df_node_id = kira_depfence_register(&g_depfence, df_f, 0U, (uint16_t)KIRA_MAX_RESTARTS);
                if (sup_table[ai_idx].df_node_id >= 0) {
                    (void)kira_depfence_on_spawn(&g_depfence, (uint8_t)sup_table[ai_idx].df_node_id, kira_monotonic_ms());
                }
            }
        }
    }

    if (http_port != NULL) {
        size_t ctl_idx = 0;
        bool found_slot = false;
        for (size_t i = 0; i < num_sup; i++) {
            if (strcmp(sup_table[i].svc.name, "kira-ctl-http") == 0) {
                ctl_idx = i;
                found_slot = true;
                break;
            }
        }
        if (!found_slot && num_sup < KIRA_SUP_MAX_SERVICES) {
            ctl_idx = num_sup++;
            found_slot = true;
        }
        if (found_slot) {
            sup_table[ctl_idx].svc.name = "kira-ctl-http";
            sup_table[ctl_idx].svc.critical = true;
            sup_table[ctl_idx].svc.binary = ctl_bin_path;
            kira_build_http_service_argv(&sup_table[ctl_idx].svc,
                                         ctl_bin_path,
                                         http_port,
                                         sock_path,
                                         auth_token_file);
            sup_table[ctl_idx].svc.pid = -1;
            sup_table[ctl_idx].svc.restarts = 0;
            sup_table[ctl_idx].svc.backoff_sec = 0U;
            sup_table[ctl_idx].managed = true;
            sup_table[ctl_idx].halted = false;
            sup_table[ctl_idx].stopped_by_user = false;
            sup_table[ctl_idx].next_spawn = 0;

            if (kira_spawn_service(&sup_table[ctl_idx].svc) != 0) {
                if (sup_table[ctl_idx].svc.restarts < INT_MAX) {
                    sup_table[ctl_idx].svc.restarts++;
                }
                sup_table[ctl_idx].svc.backoff_sec =
                    kira_next_backoff(sup_table[ctl_idx].svc.backoff_sec);
                sup_table[ctl_idx].next_spawn =
                    kira_monotonic_sec() + (time_t)sup_table[ctl_idx].svc.backoff_sec;
            } else {
                sup_table[ctl_idx].started_mono = kira_monotonic_sec();
                uint8_t df_f = KIRA_DF_FLAG_LEGACY_SPAWN | (sup_table[ctl_idx].svc.critical ? KIRA_DF_FLAG_CRITICAL : 0U);
                sup_table[ctl_idx].df_node_id = kira_depfence_register(&g_depfence, df_f, 0U, (uint16_t)KIRA_MAX_RESTARTS);
                if (sup_table[ctl_idx].df_node_id >= 0) {
                    (void)kira_depfence_on_spawn(&g_depfence, (uint8_t)sup_table[ctl_idx].df_node_id, kira_monotonic_ms());
                }
            }
        }
    }

    while (!g_shutdown) {
        /* 1. Reap exited supervised children without blocking */
        int status = 0;
        pid_t dead;
        while ((dead = kira_waitpid_eintr(-1, &status, WNOHANG)) > 0) {
            for (size_t i = 0; i < num_sup; i++) {
                if (!sup_table[i].managed || sup_table[i].svc.pid != dead) {
                    continue;
                }
                sup_table[i].svc.pid = -1;
                sup_table[i].started_mono = 0;
                sup_table[i].last_status = status;
                uint64_t reap_ms = kira_monotonic_ms();
                if (sup_table[i].df_node_id >= 0) {
                    (void)kira_depfence_on_fault(&g_depfence, (uint8_t)sup_table[i].df_node_id, reap_ms);
                }
                if (kira_sa_on_waitpid_status(&g_seccomp_audit, sup_table[i].svc.name, dead, status, reap_ms) == 1 &&
                    kira_sa_is_quarantined(&g_seccomp_audit, sup_table[i].svc.name)) {
                    sup_table[i].halted = true;
                    sup_table[i].next_spawn = 0;
                    fprintf(stderr, "[kira-init] Q6 seccomp-audit quarantined '%s' after SIGSYS; halting respawn\n",
                            sup_table[i].svc.name);
                    break;
                }
                if (sup_table[i].stopped_by_user) {
                    sup_table[i].next_spawn = 0;
                    break;
                }
                if (sup_table[i].svc.critical && sup_table[i].svc.restarts < KIRA_MAX_RESTARTS) {
                    sup_table[i].svc.restarts++;
                    sup_table[i].svc.backoff_sec = kira_next_backoff(sup_table[i].svc.backoff_sec);
                    sup_table[i].next_spawn =
                        kira_monotonic_sec() + (time_t)sup_table[i].svc.backoff_sec;
                    fprintf(stderr,
                            "[kira-init] supervised '%s' exited (status=%d); restart %d/%d in %us\n",
                            sup_table[i].svc.name, status,
                            sup_table[i].svc.restarts, KIRA_MAX_RESTARTS,
                            sup_table[i].svc.backoff_sec);
                } else if (sup_table[i].svc.critical) {
                    sup_table[i].halted = true;
                    sup_table[i].next_spawn = 0;
                    fprintf(stderr,
                            "[kira-init] supervised '%s' reached max restarts (%d); halting respawn\n",
                            sup_table[i].svc.name, KIRA_MAX_RESTARTS);
                }
                break;
            }
        }

        /* 2. Respawn any managed service whose exponential backoff timer elapsed */
        time_t now = kira_monotonic_sec();
        for (size_t i = 0; i < num_sup && !g_shutdown; i++) {
            if (sup_table[i].managed &&
                !sup_table[i].halted &&
                !sup_table[i].stopped_by_user &&
                sup_table[i].svc.pid <= 0 &&
                sup_table[i].next_spawn > 0 &&
                now >= sup_table[i].next_spawn) {
                sup_table[i].next_spawn = 0;
                if (kira_spawn_service(&sup_table[i].svc) != 0) {
                    if (sup_table[i].svc.restarts < KIRA_MAX_RESTARTS) {
                        sup_table[i].svc.restarts++;
                        sup_table[i].svc.backoff_sec =
                            kira_next_backoff(sup_table[i].svc.backoff_sec);
                        sup_table[i].next_spawn =
                            now + (time_t)sup_table[i].svc.backoff_sec;
                    } else {
                        sup_table[i].halted = true;
                    }
                } else {
                    sup_table[i].started_mono = now;
                    if (sup_table[i].df_node_id >= 0) {
                        (void)kira_depfence_on_spawn(&g_depfence, (uint8_t)sup_table[i].df_node_id, kira_monotonic_ms());
                    }
                }
            }
        }

        /* 2b. Stability reset window: clear restarts/backoff after 300s continuous uptime */
        kira_sup_check_stability_reset(sup_table, num_sup, now);

        /* 2c. Live OTA stability auto-commit gated by N81 Kira-DepFence critical-DAG quorum */
        if (!ota_commit_checked && g_sup_start_set && now >= g_sup_start_mono) {
            uint64_t sup_uptime_sec = (uint64_t)(now - g_sup_start_mono);
            bool df_ok = (g_depfence.critical_mask == 0U) ||
                         kira_depfence_can_commit_ota(&g_depfence, kira_monotonic_ms(), (uint64_t)KIRA_STABILITY_RESET_SEC);
            if (sup_uptime_sec >= (uint64_t)KIRA_STABILITY_RESET_SEC && df_ok) {
                int ota_rc = kira_ota_commit_if_stable(effective_ota_state,
                                                       sup_uptime_sec,
                                                       (uint64_t)KIRA_STABILITY_RESET_SEC);
                if (ota_rc >= 0) {
                    ota_commit_checked = true;
                }
                if (ota_rc == 1) {
                    fprintf(stderr,
                            "[kira-init] OTA boot committed after %llus stable uptime (state=%s)\n",
                            (unsigned long long)sup_uptime_sec,
                            effective_ota_state);
                } else if (ota_rc < 0) {
                    fprintf(stderr,
                            "[kira-init] OTA stability auto-commit skipped/error (rc=%d, state=%s)\n",
                            ota_rc,
                            effective_ota_state);
                }
            }
        }

        /* 3. Poll AF_UNIX control socket (100 ms tick) without busy-spinning */
        struct pollfd pfd;
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, KIRA_POLL_TICK_MS);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "[kira-init] supervisor poll() failed: %s\n", strerror(errno));
            break;
        }
        if (prc > 0 && (pfd.revents & POLLIN)) {
            int cfd;
            do {
                cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
            } while (cfd < 0 && errno == EINTR && !g_shutdown);
            if (cfd >= 0) {
                kira_sup_handle_client(cfd, sup_table, num_sup);
                close(cfd);
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ECONNABORTED && !g_shutdown) {
                fprintf(stderr, "[kira-init] accept4 failed: %s\n", strerror(errno));
            }
        }
    }

    close(listen_fd);
    kira_sup_shutdown_children(sup_table, num_sup);
    (void)unlink(sock_path);
    return 0;
}

static void kira_init_print_status(bool dry_run) {
    printf("[kira-init v%s] KiraOS Native PID-1 Supervisor (%s)\n",
           KIRA_VERSION, dry_run ? "selftest/dry-run" : "live PID-1");
    printf("[kira-init] Architecture: Hardened Linux Kernel + 100%% Custom KiraOS Userland (Zero GNOME/systemd)\n");
    printf("[kira-init] Registered core services (%zu):\n", KIRA_NUM_SERVICES);
    for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
        printf("  - %-16s  bin=%-28s  critical=%-3s  argv=[",
               g_services[i].name, g_services[i].binary,
               g_services[i].critical ? "yes" : "no");
        for (size_t k = 0; k < KIRA_ARGV_MAX && g_services[i].argv[k] != NULL; k++) {
            printf("%s%s", (k > 0) ? " " : "", g_services[i].argv[k]);
        }
        printf("]\n");
    }
}

static uint64_t kira_parse_meminfo_total_mib(const char *meminfo_buf) {
    if (!meminfo_buf) {
        return 0ULL;
    }
    const char *p = meminfo_buf;
    while (*p != '\0') {
        if (strncmp(p, "MemTotal:", 9) == 0) {
            const char *val = p + 9;
            while (*val == ' ' || *val == '\t') {
                val++;
            }
            if (*val < '0' || *val > '9') {
                return 0ULL;
            }
            errno = 0;
            char *endptr = NULL;
            unsigned long long kb = strtoull(val, &endptr, 10);
            if (errno == ERANGE || endptr == val || kb < 1024ULL) {
                return 0ULL;
            }
            return (uint64_t)(kb / 1024ULL);
        }
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        if (*p == '\n') {
            p++;
        }
    }
    return 0ULL;
}

static uint64_t kira_read_total_ram_mib(const char *proc_meminfo_path) {
    if (!proc_meminfo_path || proc_meminfo_path[0] == '\0') {
        return KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB;
    }
    int fd = open(proc_meminfo_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB;
    }
    char buf[4096];
    size_t total = 0U;
    while (total < sizeof(buf) - 1U) {
        ssize_t r = read(fd, buf + total, sizeof(buf) - 1U - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    close(fd);
    buf[total] = '\0';

    uint64_t parsed = kira_parse_meminfo_total_mib(buf);
    return (parsed > 0ULL) ? parsed : KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB;
}

static const char *kira_psi_tier_str(kira_psi_tier_t tier) {
    switch (tier) {
        case KIRA_PSI_OK:
            return "OK";
        case KIRA_PSI_THROTTLE:
            return "THROTTLE";
        case KIRA_PSI_CRITICAL:
            return "CRITICAL";
        default:
            return "CRITICAL";
    }
}

static kira_psi_tier_t kira_read_live_psi_tier(const char *psi_path) {
    double some_avg10 = 0.0;
    double full_avg10 = 0.0;
    kira_cg2_psi_t psi;
    memset(&psi, 0, sizeof(psi));
    if (kira_cg2_probe_live_psi(psi_path, &psi) == KIRA_CG2_OK) {
        if (psi.some.present) {
            some_avg10 = psi.some.avg10;
        }
        if (psi.full.present) {
            full_avg10 = psi.full.avg10;
        }
    }
    return kira_cg2_classify_psi_avg10(some_avg10, full_avg10);
}

static void kira_compute_boot_budget(uint64_t total_ram_mib, KiraMemBudget *out) {
    if (!out) {
        return;
    }
    if (total_ram_mib == 0ULL) {
        total_ram_mib = KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB;
    }
    out->total_ram_mib = total_ram_mib;

    uint64_t ram_bytes = (total_ram_mib > UINT64_MAX / (1024ULL * 1024ULL))
                             ? UINT64_MAX
                             : (total_ram_mib * 1024ULL * 1024ULL);
    if (ram_bytes < KIRA_ZRAM_BUDGET_MIN_RAM_BYTES) {
        ram_bytes = KIRA_ZRAM_BUDGET_MIN_RAM_BYTES;
    }
    kira_zram_budget_t zram_budget;
    if (kira_zram_compute_mem_budget(ram_bytes, &zram_budget) == 0) {
        out->zram0_zstd_mib = zram_budget.zram_disksize_bytes / (1024ULL * 1024ULL);
        out->mglru_min_ttl_ms = zram_budget.mglru_min_ttl_ms;
    } else {
        out->zram0_zstd_mib = KIRA_ZRAM_BUDGET_MIN_DISK_BYTES / (1024ULL * 1024ULL);
        out->mglru_min_ttl_ms = KIRA_ZRAM_BUDGET_MGLRU_MIN_TTL;
    }

    uint64_t comp = total_ram_mib / 8ULL;
    if (comp < KIRA_BOOT_BUDGET_COMP_MIN_MIB) {
        comp = KIRA_BOOT_BUDGET_COMP_MIN_MIB;
    } else if (comp > KIRA_BOOT_BUDGET_COMP_MAX_MIB) {
        comp = KIRA_BOOT_BUDGET_COMP_MAX_MIB;
    }
    if (total_ram_mib < 512ULL && comp > total_ram_mib / 4ULL) {
        comp = total_ram_mib / 4ULL;
    }
    out->compositor_min_mib = comp;

    uint64_t ai_high = total_ram_mib / 2ULL;
    if (ai_high < KIRA_BOOT_BUDGET_AI_HIGH_MIN_MIB) {
        ai_high = KIRA_BOOT_BUDGET_AI_HIGH_MIN_MIB;
    } else if (ai_high > KIRA_BOOT_BUDGET_AI_HIGH_MAX_MIB) {
        ai_high = KIRA_BOOT_BUDGET_AI_HIGH_MAX_MIB;
    }
    if (ai_high > total_ram_mib) {
        ai_high = total_ram_mib / 2ULL;
    }
    out->ai_high_mib = ai_high;
    out->psi_tier = KIRA_PSI_OK;
}

static int kira_format_boot_budget_json(const KiraMemBudget *budget, char *out, size_t cap) {
    if (!budget || !out || cap == 0U) {
        return -1;
    }
    int n = snprintf(out, cap,
                     "{\"total_ram_mib\":%llu,\"zram0_zstd_mib\":%llu,"
                     "\"mglru_min_ttl_ms\":%u,\"compositor_min_mib\":%llu,"
                     "\"ai_high_mib\":%llu,\"psi_tier\":\"%s\",\"version\":\"v%s\"}\n",
                     (unsigned long long)budget->total_ram_mib,
                     (unsigned long long)budget->zram0_zstd_mib,
                     (unsigned int)budget->mglru_min_ttl_ms,
                     (unsigned long long)budget->compositor_min_mib,
                     (unsigned long long)budget->ai_high_mib,
                     kira_psi_tier_str(budget->psi_tier),
                     KIRA_VERSION);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

static int kira_init_boot_budget(void) {
    KiraMemBudget budget;
    uint64_t total_ram_mib = kira_read_total_ram_mib("/proc/meminfo");
    kira_compute_boot_budget(total_ram_mib, &budget);
    budget.psi_tier = kira_read_live_psi_tier(KIRA_CG2_PROC_PSI_MEMORY);
    char json_buf[512];
    if (kira_format_boot_budget_json(&budget, json_buf, sizeof(json_buf)) != 0) {
        fprintf(stderr, "[kira-init] failed to format boot-budget JSON\n");
        return 1;
    }
    if (fputs(json_buf, stdout) == EOF) {
        return 1;
    }
    return 0;
}

static int kira_init_selftest(void) {
    bool found_ai = false;
    bool found_comp = false;

    if (KIRA_NUM_SERVICES == 0U) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: service table is empty\n");
        return 1;
    }

    for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
        const kira_service_t *s = &g_services[i];

        if (!s->name || s->name[0] == '\0' || !s->binary || s->binary[0] == '\0') {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service[%zu] has empty name/binary\n", i);
            return 1;
        }
        if (!s->argv[0] || strcmp(s->argv[0], s->binary) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service '%s' has invalid argv[0]\n", s->name);
            return 1;
        }

        bool null_terminated = false;
        for (size_t k = 0; k < KIRA_ARGV_MAX; k++) {
            if (s->argv[k] == NULL) {
                null_terminated = true;
                break;
            }
        }
        if (!null_terminated) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service '%s' argv not NULL-terminated\n", s->name);
            return 1;
        }

        /* Ensure one-shot kira-run launcher is not in the persistent PID-1 table */
        if (strstr(s->name, "kira-run") != NULL || strstr(s->binary, "kira-run") != NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: one-shot crash-looping binary '%s' in PID-1 table\n", s->name);
            return 1;
        }

        if (s->backoff_sec != 0U || s->pid != -1) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service '%s' has invalid initial state\n", s->name);
            return 1;
        }

        if (strcmp(s->name, "kira-ai-daemon") == 0) {
            found_ai = true;
            if (!s->critical ||
                !s->argv[1] || strcmp(s->argv[1], "--daemon") != 0 ||
                !s->argv[2] || strcmp(s->argv[2], "/run/kira-ipc.sock") != 0 ||
                s->argv[3] != NULL) {
                fprintf(stderr, "[kira-init] SELFTEST FAIL: kira-ai-daemon launch contract mismatch\n");
                return 1;
            }
        } else if (strcmp(s->name, "kira-compositor") == 0) {
            found_comp = true;
            if (!s->critical || s->argv[1] != NULL) {
                fprintf(stderr, "[kira-init] SELFTEST FAIL: kira-compositor launch contract mismatch\n");
                return 1;
            }
        }
    }

    if (!found_ai || !found_comp) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: required core services missing (ai=%d, compositor=%d)\n",
                found_ai ? 1 : 0, found_comp ? 1 : 0);
        return 1;
    }

    /* Validate exponential backoff progression: 1, 2, 4, 8, 16, 30 (capped at 30) */
    const uint32_t expected_backoff[] = { 1U, 2U, 4U, 8U, 16U, 30U, 30U };
    uint32_t cur = 0U;
    for (size_t i = 0; i < sizeof(expected_backoff) / sizeof(expected_backoff[0]); i++) {
        cur = kira_next_backoff(cur);
        if (cur != expected_backoff[i]) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: backoff step %zu got %u, expected %u\n",
                    i, cur, expected_backoff[i]);
            return 1;
        }
    }

    /* Validate AF_UNIX sun_path truncation rejection */
    struct sockaddr_un test_addr;
    char long_path[sizeof(test_addr.sun_path) + 16U];
    memset(long_path, 'a', sizeof(long_path) - 1U);
    long_path[sizeof(long_path) - 1U] = '\0';
    if (kira_init_unix_addr(&test_addr, long_path) == 0 || errno != ENAMETOOLONG) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: sun_path truncation check failed\n");
        return 1;
    }

    /* Live child supervision test: fork /bin/sh -c "exit 1" and reap via EINTR-safe waitpid */
    kira_service_t live_test = {
        "selftest-child",
        "/bin/sh",
        { "/bin/sh", "-c", "exit 1", NULL },
        -1,
        0,
        0U,
        true
    };
    if (kira_spawn_service(&live_test) != 0 || live_test.pid <= 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: could not spawn live supervision test child\n");
        return 1;
    }
    int child_status = 0;
    pid_t reaped = kira_waitpid_eintr(live_test.pid, &child_status, 0);
    if (reaped != live_test.pid) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: waitpid returned %d (expected %d, err=%s)\n",
                (int)reaped, (int)live_test.pid, strerror(errno));
        return 1;
    }
    live_test.pid = -1;
    if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 1) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: live test child unexpected status=%d\n", child_status);
        return 1;
    }
    live_test.restarts++;
    live_test.backoff_sec = kira_next_backoff(live_test.backoff_sec);
    if (live_test.pid != -1 || live_test.restarts != 1 || live_test.backoff_sec != 1U) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: live supervision state transition mismatch\n");
        return 1;
    }

    /* Validate live stop-and-reap + immediate respawn path used by restart command */
    kira_sup_service_t restart_test;
    memset(&restart_test, 0, sizeof(restart_test));
    restart_test.svc.name = "selftest-restart";
    restart_test.svc.binary = "/bin/sh";
    restart_test.svc.argv[0] = "/bin/sh";
    restart_test.svc.argv[1] = "-c";
    restart_test.svc.argv[2] = "exec sleep 30";
    restart_test.svc.argv[3] = NULL;
    restart_test.svc.pid = -1;
    restart_test.svc.critical = true;
    restart_test.managed = true;

    if (kira_spawn_service(&restart_test.svc) != 0 || restart_test.svc.pid <= 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: could not spawn restart test child\n");
        return 1;
    }
    pid_t first_pid = restart_test.svc.pid;
    kira_sup_stop_and_reap(&restart_test, KIRA_RESTART_WAIT_MS);
    if (restart_test.svc.pid != -1) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: stop_and_reap did not reset pid\n");
        return 1;
    }
    restart_test.svc.restarts++;
    if (kira_spawn_service(&restart_test.svc) != 0 ||
        restart_test.svc.pid <= 0 ||
        restart_test.svc.pid == first_pid) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: restart respawn failed\n");
        kira_sup_stop_and_reap(&restart_test, KIRA_RESTART_WAIT_MS);
        return 1;
    }
    kira_sup_stop_and_reap(&restart_test, KIRA_RESTART_WAIT_MS);

    /* Validate strict service name rules (length 1..63, [A-Za-z0-9_-] only) */
    char max_valid_name[64];
    memset(max_valid_name, 'a', 63U);
    max_valid_name[63] = '\0';
    char too_long_name[65];
    memset(too_long_name, 'a', 64U);
    too_long_name[64] = '\0';
    if (!kira_is_valid_service_name("kira-ai-daemon") ||
        !kira_is_valid_service_name("svc_01-OK") ||
        !kira_is_valid_service_name(max_valid_name) ||
        kira_is_valid_service_name(NULL) ||
        kira_is_valid_service_name("") ||
        kira_is_valid_service_name("..") ||
        kira_is_valid_service_name("../kira-ai") ||
        kira_is_valid_service_name("a/b") ||
        kira_is_valid_service_name("bad\x01name") ||
        kira_is_valid_service_name("bad name") ||
        kira_is_valid_service_name(too_long_name)) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: service name validation check failed\n");
        return 1;
    }

    /* Validate --spawn-http port parser (1..65535 decimal only) */
    if (!kira_is_valid_port("1") ||
        !kira_is_valid_port("8080") ||
        !kira_is_valid_port("65535") ||
        kira_is_valid_port(NULL) ||
        kira_is_valid_port("") ||
        kira_is_valid_port("0") ||
        kira_is_valid_port("65536") ||
        kira_is_valid_port("-1") ||
        kira_is_valid_port("80abc")) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: port validation check failed\n");
        return 1;
    }

    /* Validate INIT-W4-1 & INIT-W4-2: uniform SO_PEERCRED auth + immediate halt at KIRA_MAX_RESTARTS */
    {
        kira_sup_service_t halt_tbl[1];
        memset(halt_tbl, 0, sizeof(halt_tbl));
        halt_tbl[0].svc.name = "selftest-halt";
        halt_tbl[0].svc.binary = "/nonexistent/kira-selftest-missing-bin";
        halt_tbl[0].svc.argv[0] = halt_tbl[0].svc.binary;
        halt_tbl[0].svc.argv[1] = NULL;
        halt_tbl[0].svc.pid = -1;
        halt_tbl[0].svc.restarts = KIRA_MAX_RESTARTS - 1;
        halt_tbl[0].svc.critical = true;
        halt_tbl[0].managed = true;

        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed (%s)\n", strerror(errno));
            return 1;
        }
        const char *req = "restart selftest-halt\n";
        if (kira_send_all(sv[0], req, strlen(req)) != 0) {
            close(sv[0]);
            close(sv[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: failed sending restart request\n");
            return 1;
        }
        kira_sup_handle_client(sv[1], halt_tbl, 1U);
        char reply_buf[256];
        ssize_t rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for restart halt test\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"error\":\"spawn_failed\"") == NULL ||
            !halt_tbl[0].halted ||
            halt_tbl[0].next_spawn != 0 ||
            halt_tbl[0].svc.restarts != KIRA_MAX_RESTARTS) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: restart max-restarts halt check failed (reply=%s halted=%d next_spawn=%ld restarts=%d)\n",
                    reply_buf, halt_tbl[0].halted ? 1 : 0, (long)halt_tbl[0].next_spawn, halt_tbl[0].svc.restarts);
            return 1;
        }
    }

    /* Validate live supervisor IPC 'health' and 'version' commands JSON contract */
    {
        kira_sup_service_t health_tbl[3];
        memset(health_tbl, 0, sizeof(health_tbl));
        health_tbl[0].svc.name = "selftest-running";
        health_tbl[0].svc.binary = "/bin/true";
        health_tbl[0].svc.argv[0] = "/bin/true";
        health_tbl[0].svc.argv[1] = NULL;
        health_tbl[0].svc.pid = getpid();
        health_tbl[0].svc.critical = true;
        health_tbl[0].managed = true;

        health_tbl[1].svc.name = "selftest-standby";
        health_tbl[1].svc.binary = "/bin/true";
        health_tbl[1].svc.argv[0] = "/bin/true";
        health_tbl[1].svc.argv[1] = NULL;
        health_tbl[1].svc.pid = -1;
        health_tbl[1].svc.critical = false;
        health_tbl[1].managed = false;

        health_tbl[2].svc.name = "selftest-stopped";
        health_tbl[2].svc.binary = "/bin/true";
        health_tbl[2].svc.argv[0] = "/bin/true";
        health_tbl[2].svc.argv[1] = NULL;
        health_tbl[2].svc.pid = -1;
        health_tbl[2].svc.critical = true;
        health_tbl[2].managed = true;
        health_tbl[2].stopped_by_user = true;

        g_sup_start_mono = kira_monotonic_sec();
        g_sup_start_set = true;

        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for health test (%s)\n", strerror(errno));
            return 1;
        }
        const char *req = "health\n";
        if (kira_send_all(sv[0], req, strlen(req)) != 0) {
            close(sv[0]);
            close(sv[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: failed sending health request\n");
            return 1;
        }
        kira_sup_handle_client(sv[1], health_tbl, 3U);
        char reply_buf[512];
        ssize_t rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for health test\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        char expected_pid[64];
        int ep_n = snprintf(expected_pid, sizeof(expected_pid), "\"supervisor_pid\":%d", (int)getpid());
        if (ep_n < 0 || (size_t)ep_n >= sizeof(expected_pid)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: expected_pid snprintf truncated\n");
            return 1;
        }
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"version\":\"" KIRA_VERSION "\"") == NULL ||
            strstr(reply_buf, expected_pid) == NULL ||
            strstr(reply_buf, "\"services_total\":3") == NULL ||
            strstr(reply_buf, "\"services_running\":1") == NULL ||
            strstr(reply_buf, "\"stopped_services\":1") == NULL ||
            strstr(reply_buf, "\"uptime_sec\":") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: health JSON contract mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* Validate live supervisor IPC 'version' command JSON contract */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for version test (%s)\n", strerror(errno));
            return 1;
        }
        const char *ver_req = "version\n";
        if (kira_send_all(sv[0], ver_req, strlen(ver_req)) != 0) {
            close(sv[0]);
            close(sv[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: failed sending version request\n");
            return 1;
        }
        kira_sup_handle_client(sv[1], health_tbl, 3U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for version test\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        char expected_ver_pid[64];
        int evp_n = snprintf(expected_ver_pid, sizeof(expected_ver_pid), "\"pid\":%d", (int)getpid());
        if (evp_n < 0 || (size_t)evp_n >= sizeof(expected_ver_pid)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: expected_ver_pid snprintf truncated\n");
            return 1;
        }
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"version\":\"" KIRA_VERSION "\"") == NULL ||
            strstr(reply_buf, "\"component\":\"kira-init\"") == NULL ||
            strstr(reply_buf, expected_ver_pid) == NULL ||
            strstr(reply_buf, "\"services_total\":3") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: version JSON contract mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* Validate live supervisor IPC 'uptime' command JSON contract */
        health_tbl[0].svc.restarts = 2;
        health_tbl[1].svc.restarts = 1;
        health_tbl[2].svc.restarts = 3;
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for uptime test (%s)\n", strerror(errno));
            return 1;
        }
        const char *uptime_req = "uptime\n";
        if (kira_send_all(sv[0], uptime_req, strlen(uptime_req)) != 0) {
            close(sv[0]);
            close(sv[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: failed sending uptime request\n");
            return 1;
        }
        kira_sup_handle_client(sv[1], health_tbl, 3U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for uptime test\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (reply_buf[rn - 1] != '\n' ||
            strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"version\":\"" KIRA_VERSION "\"") == NULL ||
            strstr(reply_buf, expected_ver_pid) == NULL ||
            strstr(reply_buf, "\"uptime_sec\":") == NULL ||
            strstr(reply_buf, "\"managed_count\":2") == NULL ||
            strstr(reply_buf, "\"running_count\":1") == NULL ||
            strstr(reply_buf, "\"total_restarts\":6") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: uptime JSON contract mismatch (reply=%s)\n", reply_buf);
            return 1;
        }
    }

    /* Validate per-service stop-service / start-service IPC lifecycle + stopped_by_user suppression */
    {
        kira_sup_service_t lc_tbl[2];
        memset(lc_tbl, 0, sizeof(lc_tbl));
        lc_tbl[0].svc.name = "selftest-lifecycle";
        lc_tbl[0].svc.binary = "/bin/sh";
        lc_tbl[0].svc.argv[0] = "/bin/sh";
        lc_tbl[0].svc.argv[1] = "-c";
        lc_tbl[0].svc.argv[2] = "exec sleep 30";
        lc_tbl[0].svc.argv[3] = NULL;
        lc_tbl[0].svc.pid = -1;
        lc_tbl[0].svc.critical = true;
        lc_tbl[0].managed = true;

        lc_tbl[1].svc.name = "selftest-unmanaged";
        lc_tbl[1].svc.binary = "/bin/true";
        lc_tbl[1].svc.argv[0] = "/bin/true";
        lc_tbl[1].svc.argv[1] = NULL;
        lc_tbl[1].svc.pid = -1;
        lc_tbl[1].svc.critical = false;
        lc_tbl[1].managed = false;

        if (kira_spawn_service(&lc_tbl[0].svc) != 0 || lc_tbl[0].svc.pid <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: could not spawn lifecycle test child\n");
            return 1;
        }

        /* stop-service on managed service */
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            kira_sup_stop_and_reap(&lc_tbl[0], KIRA_RESTART_WAIT_MS);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for stop-service (%s)\n", strerror(errno));
            return 1;
        }
        const char *stop_req = "stop-service selftest-lifecycle\n";
        (void)kira_send_all(sv[0], stop_req, strlen(stop_req));
        kira_sup_handle_client(sv[1], lc_tbl, 2U);
        char reply_buf[512];
        ssize_t rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            kira_sup_stop_and_reap(&lc_tbl[0], KIRA_RESTART_WAIT_MS);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for stop-service\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"action\":\"stopped\"") == NULL ||
            strstr(reply_buf, "\"service\":\"selftest-lifecycle\"") == NULL ||
            !lc_tbl[0].stopped_by_user ||
            lc_tbl[0].svc.pid != -1 ||
            strcmp(kira_sup_service_state(&lc_tbl[0]), "stopped") != 0) {
            kira_sup_stop_and_reap(&lc_tbl[0], KIRA_RESTART_WAIT_MS);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: stop-service check failed (reply=%s)\n", reply_buf);
            return 1;
        }

        /* stop-service on unmanaged service must fail */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for unmanaged stop-service\n");
            return 1;
        }
        const char *unmanaged_req = "stop-service selftest-unmanaged\n";
        (void)kira_send_all(sv[0], unmanaged_req, strlen(unmanaged_req));
        kira_sup_handle_client(sv[1], lc_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for unmanaged stop-service\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":false") == NULL ||
            strstr(reply_buf, "\"error\":\"service_not_found\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: unmanaged stop-service check failed (reply=%s)\n", reply_buf);
            return 1;
        }

        /* start-service must clear stopped_by_user, reset restarts/backoff, and spawn */
        lc_tbl[0].svc.restarts = 3;
        lc_tbl[0].svc.backoff_sec = 4U;
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for start-service\n");
            return 1;
        }
        const char *start_req = "start-service selftest-lifecycle\n";
        (void)kira_send_all(sv[0], start_req, strlen(start_req));
        kira_sup_handle_client(sv[1], lc_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            kira_sup_stop_and_reap(&lc_tbl[0], KIRA_RESTART_WAIT_MS);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for start-service\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"action\":\"started\"") == NULL ||
            strstr(reply_buf, "\"service\":\"selftest-lifecycle\"") == NULL ||
            strstr(reply_buf, "\"pid\":") == NULL ||
            lc_tbl[0].stopped_by_user ||
            lc_tbl[0].svc.restarts != 0 ||
            lc_tbl[0].svc.backoff_sec != 0U ||
            lc_tbl[0].svc.pid <= 0 ||
            strcmp(kira_sup_service_state(&lc_tbl[0]), "running") != 0) {
            kira_sup_stop_and_reap(&lc_tbl[0], KIRA_RESTART_WAIT_MS);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: start-service check failed (reply=%s)\n", reply_buf);
            return 1;
        }
        kira_sup_stop_and_reap(&lc_tbl[0], KIRA_RESTART_WAIT_MS);
    }

    /* Validate live supervisor IPC 'service-info' and 'reset-restarts' commands */
    {
        kira_sup_service_t info_tbl[2];
        memset(info_tbl, 0, sizeof(info_tbl));
        info_tbl[0].svc.name = "selftest-info";
        info_tbl[0].svc.binary = "/bin/true";
        info_tbl[0].svc.argv[0] = "/bin/true";
        info_tbl[0].svc.argv[1] = NULL;
        info_tbl[0].svc.pid = getpid();
        info_tbl[0].svc.restarts = 5;
        info_tbl[0].svc.critical = true;
        info_tbl[0].managed = true;
        info_tbl[0].stopped_by_user = false;
        info_tbl[0].last_status = 0;

        info_tbl[1].svc.name = "selftest-idle";
        info_tbl[1].svc.binary = "/bin/true";
        info_tbl[1].svc.argv[0] = "/bin/true";
        info_tbl[1].svc.argv[1] = NULL;
        info_tbl[1].svc.pid = -1;
        info_tbl[1].svc.restarts = 2;
        info_tbl[1].svc.critical = false;
        info_tbl[1].managed = false;
        info_tbl[1].stopped_by_user = true;
        info_tbl[1].last_status = 0;

        int sv[2];
        char reply_buf[512];
        ssize_t rn;

        /* service-info: valid */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for service-info valid\n");
            return 1;
        }
        const char *info_valid = "service-info selftest-info\n";
        (void)kira_send_all(sv[0], info_valid, strlen(info_valid));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for service-info valid\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        char expected_info_pid[64];
        int eip_n = snprintf(expected_info_pid, sizeof(expected_info_pid), "\"pid\":%d", (int)getpid());
        if (eip_n < 0 || (size_t)eip_n >= sizeof(expected_info_pid)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: expected_info_pid snprintf truncated\n");
            return 1;
        }
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"name\":\"selftest-info\"") == NULL ||
            strstr(reply_buf, expected_info_pid) == NULL ||
            strstr(reply_buf, "\"managed\":true") == NULL ||
            strstr(reply_buf, "\"alive\":true") == NULL ||
            strstr(reply_buf, "\"stopped_by_user\":false") == NULL ||
            strstr(reply_buf, "\"restarts\":5") == NULL ||
            strstr(reply_buf, "\"last_exit\":0") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service-info valid mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* service-info: unknown */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for service-info unknown\n");
            return 1;
        }
        const char *info_unknown = "service-info no-such-svc\n";
        (void)kira_send_all(sv[0], info_unknown, strlen(info_unknown));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for service-info unknown\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":false") == NULL ||
            strstr(reply_buf, "\"error\":\"service_not_found\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service-info unknown mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* service-info: invalid name */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for service-info invalid\n");
            return 1;
        }
        const char *info_invalid = "service-info ../bad\n";
        (void)kira_send_all(sv[0], info_invalid, strlen(info_invalid));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for service-info invalid\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":false") == NULL ||
            strstr(reply_buf, "\"error\":\"invalid_service_name\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: service-info invalid mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* reset-restarts: valid */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for reset-restarts valid\n");
            return 1;
        }
        const char *reset_valid = "reset-restarts selftest-info\n";
        (void)kira_send_all(sv[0], reset_valid, strlen(reset_valid));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for reset-restarts valid\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"action\":\"reset-restarts\"") == NULL ||
            strstr(reply_buf, "\"name\":\"selftest-info\"") == NULL ||
            strstr(reply_buf, "\"previous_restarts\":5") == NULL ||
            strstr(reply_buf, "\"restarts\":0") == NULL ||
            info_tbl[0].svc.restarts != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: reset-restarts valid mismatch (reply=%s restarts=%d)\n",
                    reply_buf, info_tbl[0].svc.restarts);
            return 1;
        }

        /* reset-restarts: unknown */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for reset-restarts unknown\n");
            return 1;
        }
        const char *reset_unknown = "reset-restarts no-such-svc\n";
        (void)kira_send_all(sv[0], reset_unknown, strlen(reset_unknown));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for reset-restarts unknown\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":false") == NULL ||
            strstr(reply_buf, "\"error\":\"service_not_found\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: reset-restarts unknown mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* reset-restarts: invalid name */
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for reset-restarts invalid\n");
            return 1;
        }
        const char *reset_invalid = "reset-restarts bad/name\n";
        (void)kira_send_all(sv[0], reset_invalid, strlen(reset_invalid));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for reset-restarts invalid\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":false") == NULL ||
            strstr(reply_buf, "\"error\":\"invalid_service_name\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: reset-restarts invalid mismatch (reply=%s)\n", reply_buf);
            return 1;
        }

        /* Validate INIT-W11-1: reset-restarts un-halts a halted service and clears backoff/next_spawn */
        info_tbl[0].svc.restarts = KIRA_MAX_RESTARTS;
        info_tbl[0].svc.backoff_sec = KIRA_BACKOFF_MAX_SEC;
        info_tbl[0].halted = true;
        info_tbl[0].next_spawn = kira_monotonic_sec() + 30;
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for reset-restarts unhalt\n");
            return 1;
        }
        const char *reset_halted = "reset-restarts selftest-info\n";
        (void)kira_send_all(sv[0], reset_halted, strlen(reset_halted));
        kira_sup_handle_client(sv[1], info_tbl, 2U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for reset-restarts unhalt\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"action\":\"reset-restarts\"") == NULL ||
            strstr(reply_buf, "\"restarts\":0") == NULL ||
            info_tbl[0].halted ||
            info_tbl[0].svc.backoff_sec != 0U ||
            info_tbl[0].svc.restarts != 0 ||
            info_tbl[0].next_spawn != 0) {
            fprintf(stderr,
                    "[kira-init] SELFTEST FAIL: reset-restarts unhalt check failed (reply=%s halted=%d backoff=%u restarts=%d next_spawn=%ld)\n",
                    reply_buf, info_tbl[0].halted ? 1 : 0, info_tbl[0].svc.backoff_sec,
                    info_tbl[0].svc.restarts, (long)info_tbl[0].next_spawn);
            return 1;
        }
    }

    /* Validate Wave 12 pre-execv FD-leak defense: kira_close_inherited_fds_from(3U) */
    {
        int test_pipe[2] = { -1, -1 };
        if (pipe2(test_pipe, O_CLOEXEC) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: pipe() failed for close_inherited_fds check\n");
            return 1;
        }
        (void)fcntl(test_pipe[0], F_SETFD, 0);
        (void)fcntl(test_pipe[1], F_SETFD, 0);
        int std_flags_before[3];
        for (int sfd = 0; sfd < 3; sfd++) {
            std_flags_before[sfd] = fcntl(sfd, F_GETFD);
        }

        kira_close_inherited_fds_from(3U);

        for (int k = 0; k < 2; k++) {
            int fl = fcntl(test_pipe[k], F_GETFD);
            if (fl >= 0) {
                if ((fl & FD_CLOEXEC) == 0) {
                    close(test_pipe[0]);
                    close(test_pipe[1]);
                    fprintf(stderr,
                            "[kira-init] SELFTEST FAIL: fd %d missing FD_CLOEXEC after kira_close_inherited_fds_from(3)\n",
                            test_pipe[k]);
                    return 1;
                }
                close(test_pipe[k]);
            } else if (errno != EBADF) {
                close(test_pipe[0]);
                close(test_pipe[1]);
                fprintf(stderr,
                        "[kira-init] SELFTEST FAIL: unexpected fcntl error on fd %d (%s)\n",
                        test_pipe[k], strerror(errno));
                return 1;
            }
        }
        for (int sfd = 0; sfd < 3; sfd++) {
            int fl_after = fcntl(sfd, F_GETFD);
            if (std_flags_before[sfd] >= 0 && fl_after != std_flags_before[sfd]) {
                fprintf(stderr,
                        "[kira-init] SELFTEST FAIL: std fd %d modified by kira_close_inherited_fds_from(3)\n",
                        sfd);
                return 1;
            }
        }
    }

    /* Validate Wave 12 metrics JSON serializer, live metrics IPC, and peer-UID audit gate */
    {
        kira_sup_service_t metrics_tbl[4];
        memset(metrics_tbl, 0, sizeof(metrics_tbl));

        metrics_tbl[0].svc.name = "selftest-m-running";
        metrics_tbl[0].svc.binary = "/bin/true";
        metrics_tbl[0].svc.argv[0] = "/bin/true";
        metrics_tbl[0].svc.argv[1] = NULL;
        metrics_tbl[0].svc.pid = getpid();
        metrics_tbl[0].svc.restarts = 2;
        metrics_tbl[0].svc.critical = true;
        metrics_tbl[0].managed = true;

        metrics_tbl[1].svc.name = "selftest-m-halted";
        metrics_tbl[1].svc.binary = "/bin/true";
        metrics_tbl[1].svc.argv[0] = "/bin/true";
        metrics_tbl[1].svc.argv[1] = NULL;
        metrics_tbl[1].svc.pid = -1;
        metrics_tbl[1].svc.restarts = KIRA_MAX_RESTARTS;
        metrics_tbl[1].svc.critical = true;
        metrics_tbl[1].managed = true;
        metrics_tbl[1].halted = true;

        metrics_tbl[2].svc.name = "selftest-m-stopped";
        metrics_tbl[2].svc.binary = "/bin/true";
        metrics_tbl[2].svc.argv[0] = "/bin/true";
        metrics_tbl[2].svc.argv[1] = NULL;
        metrics_tbl[2].svc.pid = -1;
        metrics_tbl[2].svc.restarts = 1;
        metrics_tbl[2].svc.critical = true;
        metrics_tbl[2].managed = true;
        metrics_tbl[2].stopped_by_user = true;

        metrics_tbl[3].svc.name = "selftest-m-standby";
        metrics_tbl[3].svc.binary = "/bin/true";
        metrics_tbl[3].svc.argv[0] = "/bin/true";
        metrics_tbl[3].svc.argv[1] = NULL;
        metrics_tbl[3].svc.pid = -1;
        metrics_tbl[3].svc.restarts = 4;
        metrics_tbl[3].svc.critical = false;
        metrics_tbl[3].managed = false;

        g_sup_start_mono = kira_monotonic_sec();
        g_sup_start_set = true;

        unsigned long long audit_before = g_audit_events_logged;
        char expected_pid[64];
        char expected_short_pid[64];
        char expected_audit[64];
        int m1 = snprintf(expected_pid, sizeof(expected_pid), "\"supervisor_pid\":%d", (int)getpid());
        int m2 = snprintf(expected_short_pid, sizeof(expected_short_pid), "\"pid\":%d", (int)getpid());
        int m3 = snprintf(expected_audit, sizeof(expected_audit), "\"audit_events_logged\":%llu", audit_before);
        if (m1 < 0 || (size_t)m1 >= sizeof(expected_pid) ||
            m2 < 0 || (size_t)m2 >= sizeof(expected_short_pid) ||
            m3 < 0 || (size_t)m3 >= sizeof(expected_audit)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: metrics expected snprintf truncated\n");
            return 1;
        }

        char metrics_buf[512];
        kira_sup_format_metrics_json(metrics_buf, sizeof(metrics_buf), metrics_tbl, 4U);
        if (strstr(metrics_buf, "\"ok\":true") == NULL ||
            strstr(metrics_buf, "\"version\":\"" KIRA_VERSION "\"") == NULL ||
            strstr(metrics_buf, expected_short_pid) == NULL ||
            strstr(metrics_buf, expected_pid) == NULL ||
            strstr(metrics_buf, "\"uptime_sec\":") == NULL ||
            strstr(metrics_buf, "\"service_count\":4") == NULL ||
            strstr(metrics_buf, "\"managed_count\":3") == NULL ||
            strstr(metrics_buf, "\"running_count\":1") == NULL ||
            strstr(metrics_buf, "\"halted_count\":1") == NULL ||
            strstr(metrics_buf, "\"total_restarts\":17") == NULL ||
            strstr(metrics_buf, expected_audit) == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: metrics serializer mismatch (json=%s)\n",
                    metrics_buf);
            return 1;
        }

        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for metrics IPC (%s)\n",
                    strerror(errno));
            return 1;
        }
        const char *metrics_req = "metrics\n";
        if (kira_send_all(sv[0], metrics_req, strlen(metrics_req)) != 0) {
            close(sv[0]);
            close(sv[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: failed sending metrics request\n");
            return 1;
        }
        kira_sup_handle_client(sv[1], metrics_tbl, 4U);
        char reply_buf[512];
        ssize_t rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for metrics IPC\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (reply_buf[rn - 1] != '\n' ||
            strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, expected_short_pid) == NULL ||
            strstr(reply_buf, expected_pid) == NULL ||
            strstr(reply_buf, "\"uptime_sec\":") == NULL ||
            strstr(reply_buf, "\"service_count\":4") == NULL ||
            strstr(reply_buf, "\"managed_count\":3") == NULL ||
            strstr(reply_buf, "\"running_count\":1") == NULL ||
            strstr(reply_buf, "\"halted_count\":1") == NULL ||
            strstr(reply_buf, "\"total_restarts\":17") == NULL ||
            strstr(reply_buf, expected_audit) == NULL ||
            g_audit_events_logged != audit_before) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: metrics IPC contract mismatch (reply=%s)\n",
                    reply_buf);
            return 1;
        }

        /* Peer-UID audit gate checks */
        if (!kira_sup_uid_allowed(geteuid(), geteuid()) ||
            !kira_sup_uid_allowed((uid_t)0, (uid_t)1000) ||
            !kira_sup_uid_allowed((uid_t)1000, (uid_t)1000) ||
            kira_sup_uid_allowed((uid_t)1001, (uid_t)1000) ||
            kira_sup_uid_allowed((uid_t)-1, (uid_t)1000)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: peer-UID authorization predicate mismatch\n");
            return 1;
        }

        int deny_pipe[2] = { -1, -1 };
        if (pipe2(deny_pipe, O_CLOEXEC) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: pipe() failed for peer-UID deny gate check\n");
            return 1;
        }
        struct ucred bad_cred;
        if (kira_sup_peer_auth_cred(deny_pipe[0], &bad_cred) ||
            bad_cred.uid != (uid_t)-1 ||
            bad_cred.pid != -1) {
            close(deny_pipe[0]);
            close(deny_pipe[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: SO_PEERCRED gate accepted non-socket fd\n");
            return 1;
        }
        kira_sup_handle_client(deny_pipe[0], metrics_tbl, 4U);
        close(deny_pipe[0]);
        close(deny_pipe[1]);
        if (g_audit_events_logged != audit_before + 1ULL) {
            fprintf(stderr,
                    "[kira-init] SELFTEST FAIL: peer-UID deny audit counter did not increment (%llu vs %llu)\n",
                    g_audit_events_logged, audit_before + 1ULL);
            return 1;
        }

        /* Verify mutating 'stop' IPC command emits AUDIT log and sets g_shutdown */
        unsigned long long audit_pre_stop = g_audit_events_logged;
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for stop audit check\n");
            return 1;
        }
        const char *stop_ipc = "stop\n";
        (void)kira_send_all(sv[0], stop_ipc, strlen(stop_ipc));
        kira_sup_handle_client(sv[1], metrics_tbl, 4U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        bool shutdown_was_set = (g_shutdown == 1);
        g_shutdown = 0;
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for stop audit check\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (!shutdown_was_set ||
            strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"action\":\"stopping\"") == NULL ||
            g_audit_events_logged != audit_pre_stop + 1ULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: stop audit check failed (reply=%s)\n", reply_buf);
            return 1;
        }

        /* Verify 'shutdown' IPC command also sets g_shutdown and emits AUDIT */
        unsigned long long audit_pre_sd = g_audit_events_logged;
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for shutdown audit check\n");
            return 1;
        }
        const char *sd_ipc = "shutdown\n";
        (void)kira_send_all(sv[0], sd_ipc, strlen(sd_ipc));
        kira_sup_handle_client(sv[1], metrics_tbl, 4U);
        rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        bool sd_was_set = (g_shutdown == 1);
        g_shutdown = 0;
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for shutdown audit check\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (!sd_was_set ||
            strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"action\":\"stopping\"") == NULL ||
            g_audit_events_logged != audit_pre_sd + 1ULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: shutdown audit check failed (reply=%s)\n", reply_buf);
            return 1;
        }
    }

    /* Validate Wave 13 bounded process-group shutdown (250ms/25ms SIGTERM->SIGKILL + reaping) */
    {
        kira_sup_service_t sd_tbl[2];
        memset(sd_tbl, 0, sizeof(sd_tbl));

        sd_tbl[0].svc.name = "selftest-stubborn";
        sd_tbl[0].svc.binary = "/bin/sh";
        sd_tbl[0].svc.argv[0] = "/bin/sh";
        sd_tbl[0].svc.argv[1] = "-c";
        sd_tbl[0].svc.argv[2] = "trap '' TERM; exec sleep 30";
        sd_tbl[0].svc.argv[3] = NULL;
        sd_tbl[0].svc.pid = -1;
        sd_tbl[0].svc.critical = true;
        sd_tbl[0].managed = true;

        sd_tbl[1].svc.name = "selftest-coop";
        sd_tbl[1].svc.binary = "/bin/sh";
        sd_tbl[1].svc.argv[0] = "/bin/sh";
        sd_tbl[1].svc.argv[1] = "-c";
        sd_tbl[1].svc.argv[2] = "exec sleep 30";
        sd_tbl[1].svc.argv[3] = NULL;
        sd_tbl[1].svc.pid = -1;
        sd_tbl[1].svc.critical = true;
        sd_tbl[1].managed = true;

        if (kira_spawn_service(&sd_tbl[0].svc) != 0 || sd_tbl[0].svc.pid <= 0 ||
            kira_spawn_service(&sd_tbl[1].svc) != 0 || sd_tbl[1].svc.pid <= 0) {
            kira_sup_shutdown_children(sd_tbl, 2U);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: could not spawn shutdown test children\n");
            return 1;
        }
        pid_t stubborn_pid = sd_tbl[0].svc.pid;
        pid_t coop_pid = sd_tbl[1].svc.pid;

        /* Allow shell to install SIGTERM trap before triggering shutdown */
        struct timespec settle = { 0, 50L * 1000000L };
        (void)nanosleep(&settle, NULL);

        int64_t t0_ms = kira_monotonic_ms();
        kira_sup_shutdown_children(sd_tbl, 2U);
        int64_t elapsed_ms = kira_monotonic_ms() - t0_ms;

        if (sd_tbl[0].svc.pid != -1 || sd_tbl[1].svc.pid != -1) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: shutdown did not clear child pids\n");
            return 1;
        }
        errno = 0;
        int rc0 = kill(-stubborn_pid, 0);
        int err0 = errno;
        errno = 0;
        int rc1 = kill(-coop_pid, 0);
        int err1 = errno;
        if ((rc0 == 0 || err0 != ESRCH) || (rc1 == 0 || err1 != ESRCH)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: orphan process group survived shutdown (stubborn=%d rc0=%d err0=%d coop=%d rc1=%d err1=%d elapsed=%lldms)\n",
                    (int)stubborn_pid, rc0, err0, (int)coop_pid, rc1, err1, (long long)elapsed_ms);
            return 1;
        }
        if (elapsed_ms < 200LL || elapsed_ms > 2000LL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: shutdown elapsed=%lldms outside bounded [200,2000]ms\n",
                    (long long)elapsed_ms);
            return 1;
        }
    }

    /* Validate Wave 14 supervisor --auth-token-file forwarding into kira-ctl serve-http argv */
    {
        kira_service_t http_svc;
        memset(&http_svc, 0, sizeof(http_svc));

        kira_build_http_service_argv(&http_svc, "/system/bin/kira-ctl", "8080",
                                     "/run/kira-init.sock", NULL);
        if (http_svc.argv[0] == NULL || strcmp(http_svc.argv[0], "/system/bin/kira-ctl") != 0 ||
            http_svc.argv[1] == NULL || strcmp(http_svc.argv[1], "serve-http") != 0 ||
            http_svc.argv[2] == NULL || strcmp(http_svc.argv[2], "8080") != 0 ||
            http_svc.argv[3] == NULL || strcmp(http_svc.argv[3], "--init-sock") != 0 ||
            http_svc.argv[4] == NULL || strcmp(http_svc.argv[4], "/run/kira-init.sock") != 0 ||
            http_svc.argv[5] != NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: serve-http argv without auth-token-file mismatch\n");
            return 1;
        }

        kira_build_http_service_argv(&http_svc, "/system/bin/kira-ctl", "8080",
                                     "/run/kira-init.sock", "/run/kira-http.token");
        if (KIRA_ARGV_MAX < 8U ||
            http_svc.argv[0] == NULL || strcmp(http_svc.argv[0], "/system/bin/kira-ctl") != 0 ||
            http_svc.argv[1] == NULL || strcmp(http_svc.argv[1], "serve-http") != 0 ||
            http_svc.argv[2] == NULL || strcmp(http_svc.argv[2], "8080") != 0 ||
            http_svc.argv[3] == NULL || strcmp(http_svc.argv[3], "--init-sock") != 0 ||
            http_svc.argv[4] == NULL || strcmp(http_svc.argv[4], "/run/kira-init.sock") != 0 ||
            http_svc.argv[5] == NULL || strcmp(http_svc.argv[5], "--auth-token-file") != 0 ||
            http_svc.argv[6] == NULL || strcmp(http_svc.argv[6], "/run/kira-http.token") != 0 ||
            http_svc.argv[7] != NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: serve-http argv with auth-token-file mismatch\n");
            return 1;
        }

        kira_build_http_service_argv(&http_svc, "/system/bin/kira-ctl", "8080",
                                     "/run/kira-init.sock", "");
        if (http_svc.argv[5] != NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty auth-token-file should not be forwarded\n");
            return 1;
        }
    }

    /* Validate Wave 16 (RFC-W15-T1-A): kira_dag boot-plan IPC, cycle rejection, and 300s stability reset */
    {
        kira_sup_service_t dag_tbl[3];
        memset(dag_tbl, 0, sizeof(dag_tbl));

        dag_tbl[0].svc.name = "kira-ai-daemon";
        dag_tbl[0].svc.binary = "/system/bin/kira-ai";
        dag_tbl[0].svc.argv[0] = "/system/bin/kira-ai";
        dag_tbl[0].svc.argv[1] = NULL;
        dag_tbl[0].svc.pid = getpid();
        dag_tbl[0].svc.restarts = 4;
        dag_tbl[0].svc.backoff_sec = 8U;
        dag_tbl[0].svc.critical = true;
        dag_tbl[0].managed = true;
        dag_tbl[0].started_mono = 1000;

        dag_tbl[1].svc.name = "kira-compositor";
        dag_tbl[1].svc.binary = "/system/bin/kira-compositor";
        dag_tbl[1].svc.argv[0] = "/system/bin/kira-compositor";
        dag_tbl[1].svc.argv[1] = NULL;
        dag_tbl[1].svc.pid = -1;
        dag_tbl[1].svc.critical = true;
        dag_tbl[1].managed = false;

        dag_tbl[2].svc.name = "kira-ctl-http";
        dag_tbl[2].svc.binary = "/system/bin/kira-ctl";
        dag_tbl[2].svc.argv[0] = "/system/bin/kira-ctl";
        dag_tbl[2].svc.argv[1] = NULL;
        dag_tbl[2].svc.pid = -1;
        dag_tbl[2].svc.critical = true;
        dag_tbl[2].managed = true;

        kira_sup_state_t sup_st;
        sup_st.table = dag_tbl;
        sup_st.count = 3U;

        kira_dag_t dag;
        kira_dag_plan_t plan;
        int drc = kira_sup_build_dag_plan(&sup_st, &dag, &plan);
        if (drc != KIRA_DAG_OK ||
            plan.wave_count != 2U ||
            plan.max_parallelism != 2U ||
            plan.critical_path_ms == 0U ||
            plan.waves[0].count != 1U ||
            plan.waves[1].count != 2U ||
            strcmp(dag.services[plan.waves[0].service_indices[0]].name, "kira-ai-daemon") != 0) {
            fprintf(stderr,
                    "[kira-init] SELFTEST FAIL: kira_sup_build_dag_plan mismatch (rc=%d waves=%u max_par=%u cp=%u)\n",
                    drc, (unsigned int)plan.wave_count, (unsigned int)plan.max_parallelism,
                    (unsigned int)plan.critical_path_ms);
            return 1;
        }

        /* Verify live read-only IPC 'boot-plan' command */
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: socketpair failed for boot-plan IPC (%s)\n",
                    strerror(errno));
            return 1;
        }
        const char *bp_req = "boot-plan\n";
        if (kira_send_all(sv[0], bp_req, strlen(bp_req)) != 0) {
            close(sv[0]);
            close(sv[1]);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: failed sending boot-plan request\n");
            return 1;
        }
        kira_sup_handle_client(sv[1], dag_tbl, 3U);
        char reply_buf[2048];
        ssize_t rn = recv(sv[0], reply_buf, sizeof(reply_buf) - 1U, 0);
        close(sv[0]);
        close(sv[1]);
        if (rn <= 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: empty reply for boot-plan IPC\n");
            return 1;
        }
        reply_buf[rn] = '\0';
        if (reply_buf[rn - 1] != '\n' ||
            strstr(reply_buf, "\"ok\":true") == NULL ||
            strstr(reply_buf, "\"version\":\"v" KIRA_VERSION "\"") == NULL ||
            strstr(reply_buf, "\"waves\":2") == NULL ||
            strstr(reply_buf, "\"critical_path_ms\":200") == NULL ||
            strstr(reply_buf, "\"max_parallelism\":2") == NULL ||
            strstr(reply_buf, "\"services\":[") == NULL ||
            strstr(reply_buf, "\"kira-ai-daemon\"") == NULL ||
            strstr(reply_buf, "\"kira-compositor\"") == NULL ||
            strstr(reply_buf, "\"kira-ctl-http\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-plan IPC JSON mismatch (reply=%s)\n",
                    reply_buf);
            return 1;
        }

        /* Verify kira_dag_plan() rejects a dependency cycle cleanly */
        kira_dag_t cyc_dag;
        kira_dag_plan_t cyc_plan;
        kira_dag_init(&cyc_dag);
        if (kira_dag_add_service(&cyc_dag, "svc-a", 40U, KIRA_DAG_FLAG_DAEMON, NULL) != KIRA_DAG_OK ||
            kira_dag_add_service(&cyc_dag, "svc-b", 40U, KIRA_DAG_FLAG_DAEMON, NULL) != KIRA_DAG_OK ||
            kira_dag_add_dependency(&cyc_dag, "svc-a", "svc-b") != KIRA_DAG_OK ||
            kira_dag_add_dependency(&cyc_dag, "svc-b", "svc-a") != KIRA_DAG_OK) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: could not construct cyclic test DAG\n");
            return 1;
        }
        int cyc_rc = kira_dag_plan(&cyc_dag, &cyc_plan);
        if (cyc_rc != KIRA_DAG_ERR_CYCLE || !cyc_plan.cycle.has_cycle || cyc_plan.cycle.length != 2U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_dag_plan did not reject cycle cleanly (rc=%d has_cycle=%d len=%u)\n",
                    cyc_rc, cyc_plan.cycle.has_cycle ? 1 : 0, (unsigned int)cyc_plan.cycle.length);
            return 1;
        }

        /* Verify 300s stability reset window */
        kira_sup_check_stability_reset(dag_tbl, 3U, (time_t)(1000 + KIRA_STABILITY_RESET_SEC - 1));
        if (dag_tbl[0].svc.restarts != 4 || dag_tbl[0].svc.backoff_sec != 8U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: stability reset fired prematurely at 299s\n");
            return 1;
        }
        kira_sup_check_stability_reset(dag_tbl, 3U, (time_t)(1000 + KIRA_STABILITY_RESET_SEC));
        if (dag_tbl[0].svc.restarts != 0 || dag_tbl[0].svc.backoff_sec != 0U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: stability reset did not clear restarts/backoff at 300s (restarts=%d backoff=%u)\n",
                    dag_tbl[0].svc.restarts, dag_tbl[0].svc.backoff_sec);
            return 1;
        }
    }

    /* Validate Wave 20 (N16) boot-budget parser, clamping, fallback, and JSON truncation guard */
    {
        if (kira_parse_meminfo_total_mib("MemTotal:       16777216 kB\nMemFree: 1024 kB\n") != 16384ULL ||
            kira_parse_meminfo_total_mib("MemFree: 1024 kB\n") != 0ULL ||
            kira_parse_meminfo_total_mib("MemTotal: bad\n") != 0ULL ||
            kira_read_total_ram_mib("/nonexistent/kira/meminfo") != KIRA_BOOT_BUDGET_FALLBACK_RAM_MIB) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget meminfo parsing/fallback mismatch\n");
            return 1;
        }

        KiraMemBudget b_default;
        kira_compute_boot_budget(8192ULL, &b_default);
        if (b_default.total_ram_mib != 8192ULL ||
            b_default.zram0_zstd_mib != 4096ULL ||
            b_default.mglru_min_ttl_ms != 1000U ||
            b_default.compositor_min_mib != 1024ULL ||
            b_default.ai_high_mib != 4096ULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget 8192 MiB calculation mismatch\n");
            return 1;
        }

        KiraMemBudget b_low;
        kira_compute_boot_budget(256ULL, &b_low);
        if (b_low.zram0_zstd_mib != 256ULL || b_low.mglru_min_ttl_ms != 1000U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget low-RAM zram clamp failed\n");
            return 1;
        }

        KiraMemBudget b_high;
        kira_compute_boot_budget(32768ULL, &b_high);
        if (b_high.zram0_zstd_mib != 8192ULL || b_high.mglru_min_ttl_ms != 1000U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget high-RAM zram clamp failed\n");
            return 1;
        }

        char bb_json[512];
        if (kira_format_boot_budget_json(&b_default, bb_json, sizeof(bb_json)) != 0 ||
            strstr(bb_json, "\"total_ram_mib\":8192") == NULL ||
            strstr(bb_json, "\"zram0_zstd_mib\":4096") == NULL ||
            strstr(bb_json, "\"mglru_min_ttl_ms\":1000") == NULL ||
            strstr(bb_json, "\"compositor_min_mib\":1024") == NULL ||
            strstr(bb_json, "\"ai_high_mib\":4096") == NULL ||
            strstr(bb_json, "\"psi_tier\":\"OK\"") == NULL ||
            strstr(bb_json, "\"version\":\"v" KIRA_VERSION "\"") == NULL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget JSON mismatch (json=%s)\n", bb_json);
            return 1;
        }

        if (kira_read_live_psi_tier("/nonexistent/kira/psi") != KIRA_PSI_OK ||
            strcmp(kira_psi_tier_str(kira_cg2_classify_psi_avg10(20.0, 0.0)), "THROTTLE") != 0 ||
            strcmp(kira_psi_tier_str(kira_cg2_classify_psi_avg10(5.0, 12.0)), "CRITICAL") != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget psi_tier fallback/classification mismatch\n");
            return 1;
        }

        char tiny_buf[16];
        if (kira_format_boot_budget_json(&b_default, tiny_buf, sizeof(tiny_buf)) == 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot-budget JSON truncation guard failed\n");
            return 1;
        }
    }

    /* Validate Wave 24 Track 1 hardening modules (N32 + Z1 + Z7) */
    if (kira_rescue16k_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_rescue16k_selftest failed\n");
        return 1;
    }
    if (kira_kabi_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_kabi_selftest failed\n");
        return 1;
    }
    if (kira_net_iso_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_net_iso_selftest failed\n");
        return 1;
    }
    printf("[kira-init] W24-T1 HARDENING PASS (N32+Z1+Z7)\n");
    if (kira_qprobe_selftest() != 0 || kira_ls_selftest() != 0 ||
        kira_mglru_psi_selftest() != 0 || kira_wr_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: RFC-W28-T1 selftest failed\n");
        return 1;
    }
    printf("[kira-init] RFC-W28-T1 PASS (N56+N57+L1+N54)\n");
    if (kira_kabi_w29_selftest() != 0 || kira_visitrim_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: RFC-W29-T1 selftest failed\n");
        return 1;
    }
    printf("[kira-init] RFC-W29-T1 PASS (P1_x32_cap=ok N68_visitrim=ok M1_scopeseal=ok)\n");
    if (kira_depfence_selftest() != 0 || kira_pnparb_selftest() != 0 || kira_sa_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: RFC-W31-T1 selftest failed\n");
        return 1;
    }
    printf("[kira-init] RFC-W31-T1 selftest PASS (N81_depfence=ok N80_pnparb=ok Q6_seccomp_audit=ok)\n");
    extern int kira_w47_eventlog_selftest(void);
    if (kira_w47_bg_task_selftest() != 0 || kira_w47_eventlog_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: RFC-W47-T1 selftest failed\n");
        return 1;
    }
    printf("[kira-init] RFC-W47-T1 PASS (N206_bgtask=ok N199_eventlog=ok)\n");
    extern int kira_svc_w48_selftest(void);
    extern int kira_config_w48_selftest(void);
    extern int kira_visitrim_w48_selftest(void);
    extern int kira_tcc_audit_w48_selftest(void);
    extern int kira_fs_inotify_w48_selftest(void);
    extern int kira_seclave_sip_w48_selftest(void);
    if (kira_svc_w48_selftest() != 0 || kira_config_w48_selftest() != 0 ||
        kira_visitrim_w48_selftest() != 0 || kira_tcc_audit_w48_selftest() != 0 ||
        kira_fs_inotify_w48_selftest() != 0 || kira_seclave_sip_w48_selftest() != 0) {
        fprintf(stderr, "[kira-init] SELFTEST FAIL: RFC-W48-T1 selftest failed\n");
        return 1;
    }
    printf("[kira-init] RFC-W48-T1 PASS (N226_N213_svc=ok N227_cfg=ok N228_visitrim=ok N230_tcc=ok N214_inotify=ok M7_M8_M12_sip=ok)\n");

    /* Validate Wave 26 Track 1: Q3 BG Gate + N41 EF-LSQ Epoch Lease Fencing */
    {
        kira_bg_gate_t g_batt = { .on_ac = false, .temp_mc = 40000u, .load_x100 = 40u, .granted = true };
        kira_bg_gate_t g_hot  = { .on_ac = true,  .temp_mc = 65000u, .load_x100 = 40u, .granted = true };
        kira_bg_gate_t g_load = { .on_ac = true,  .temp_mc = 45000u, .load_x100 = 150u, .granted = true };
        kira_bg_gate_t g_ok   = { .on_ac = true,  .temp_mc = 64999u, .load_x100 = 149u, .granted = false };

        if (kira_bg_gate_eval(NULL) ||
            kira_bg_gate_eval(&g_batt) || g_batt.granted ||
            kira_bg_gate_eval(&g_hot)  || g_hot.granted  ||
            kira_bg_gate_eval(&g_load) || g_load.granted ||
            !kira_bg_gate_eval(&g_ok)  || !g_ok.granted) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_bg_gate_eval policy mismatch\n");
            return 1;
        }
        if (kira_bg_apply_idle_prio(-1) != -1) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_bg_apply_idle_prio(-1) should fail\n");
            return 1;
        }

        kira_sup_service_t ef_svc;
        memset(&ef_svc, 0, sizeof(ef_svc));
        ef_svc.svc.name = "selftest-eflsq";
        ef_svc.svc.pid = -1;
        ef_svc.cgroup_dirfd = -1;
        ef_svc.lease_epoch = 1ULL;
        ef_svc.lease_deadline_ns = 5000ULL;
        ef_svc.last_beat_ns = 0ULL;

        if (kira_eflsq_looks_alive(NULL, 1000ULL) ||
            kira_eflsq_looks_alive(&ef_svc, 1000ULL)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: ef-lsq unbeated service reported alive\n");
            return 1;
        }
        ef_svc.last_beat_ns = 1000ULL;
        if (!kira_eflsq_looks_alive(&ef_svc, 5000ULL) ||
            kira_eflsq_looks_alive(&ef_svc, 5001ULL)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: ef-lsq lease deadline check mismatch\n");
            return 1;
        }

        char cg_dir[] = "/tmp/kira_eflsq_selftest_XXXXXX";
        if (!mkdtemp(cg_dir)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: mkdtemp for ef-lsq failed: %s\n",
                    strerror(errno));
            return 1;
        }
        char kill_path[PATH_MAX];
        int kn = snprintf(kill_path, sizeof(kill_path), "%s/cgroup.kill", cg_dir);
        if (kn < 0 || (size_t)kn >= sizeof(kill_path)) {
            (void)rmdir(cg_dir);
            return 1;
        }
        int kcreate = open(kill_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (kcreate < 0) {
            (void)rmdir(cg_dir);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: create cgroup.kill failed: %s\n",
                    strerror(errno));
            return 1;
        }
        (void)close(kcreate);

        int dirfd = open(cg_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0) {
            (void)unlink(kill_path);
            (void)rmdir(cg_dir);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: open ef-lsq dirfd failed: %s\n",
                    strerror(errno));
            return 1;
        }

        pid_t child = fork();
        if (child == 0) {
            (void)pause();
            _exit(0);
        }
        if (child < 0) {
            (void)close(dirfd);
            (void)unlink(kill_path);
            (void)rmdir(cg_dir);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: fork for ef-lsq failed: %s\n",
                    strerror(errno));
            return 1;
        }

        ef_svc.svc.pid = child;
        ef_svc.cgroup_dirfd = dirfd;
        int fence_rc = kira_eflsq_fence_and_advance(&ef_svc, 6000ULL, 4000ULL);
        if (ef_svc.svc.pid > 0) {
            int wst = 0;
            (void)kira_waitpid_eintr(child, &wst, 0);
            ef_svc.svc.pid = -1;
        }

        char kill_val = '\0';
        int kread = open(kill_path, O_RDONLY | O_CLOEXEC);
        if (kread >= 0) {
            ssize_t krd = read(kread, &kill_val, 1); (void)krd;
            (void)close(kread);
        }
        (void)close(dirfd);
        (void)unlink(kill_path);
        (void)rmdir(cg_dir);

        if (fence_rc != 0 ||
            ef_svc.lease_epoch != 2ULL ||
            ef_svc.lease_deadline_ns != 10000ULL ||
            kill_val != '1' ||
            !kira_eflsq_looks_alive(&ef_svc, 9000ULL)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: ef-lsq fence_and_advance mismatch "
                    "(rc=%d, epoch=%llu, deadline=%llu, kill=%c)\n",
                    fence_rc,
                    (unsigned long long)ef_svc.lease_epoch,
                    (unsigned long long)ef_svc.lease_deadline_ns,
                    kill_val ? kill_val : '?');
            return 1;
        }
    }
    printf("[kira-init] W26-T1 BG-GATE+EF-LSQ PASS (Q3+N41)\n");

    /* Validate Wave 26 Track 1: Q3 SHSTK lock + N39 KiraCrashPoint + Q5 TPM2 NV */
    {
        bool shstk_locked = false;
        if (kira_kabi_lock_shstk(&shstk_locked) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_kabi_lock_shstk\n");
            return 1;
        }
        kira_kcp_ring_t kcp_st;
        kira_kcp_init(&kcp_st);
        const uintptr_t ips[2] = { 0x1000u, 0x2000u };
        uint64_t iph = kira_kcp_hash_ips(ips, 2u);
        for (uint64_t i = 0; i < 3u; i++) {
            if (kira_kcp_record(&kcp_st, 0x42u, -1, 1u, iph, 1000000000ULL + i * 1000ULL, 11u) != 0) {
                fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_kcp_record\n");
                return 1;
            }
        }
        if (!kira_kcp_should_rollback(&kcp_st, 0x42u, 1u, 1000005000ULL) ||
            kira_kcp_should_rollback(&kcp_st, 0x42u, 1u, 1000006000ULL)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_kcp_should_rollback\n");
            return 1;
        }
        uint32_t nv_floor = 0u;
        bool tpm_present = false;
        if (kira_tpm2_nv_read_floor("mock://nv", &nv_floor, &tpm_present) != 0 || !tpm_present) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_tpm2_nv_read_floor\n");
            return 1;
        }
        if (kira_tpm2_nv_promote_and_lock("mock://nv", KIRA_RB_PACK(1u, 2u), &tpm_present) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_tpm2_nv_promote_and_lock\n");
            return 1;
        }
        printf("[kira-init] W26-T1 SHSTK+CRASHPOINT+TPM2-NV PASS (Q3+N39+Q5)\n");
    }

    /* Validate Wave 27 Track 1: K5b KiraTrainGuard PID-1 Watchdog & SO_PEERCRED READY=1 */
    {
        kira_trainguard_t tg;
        kira_trainguard_init(&tg, 42ULL, 41ULL, 1000000ULL, 0x3U);
        if (tg.active_gen != 42ULL || tg.prev_gen != 41ULL ||
            tg.phase != KIRA_TRAINGUARD_PHASE_PENDING_HEALTH ||
            tg.boot_attempts != 0U ||
            tg.deadline_ns != 60001000000ULL ||
            tg.ready_mask != 0U || tg.required_mask != 0x3U ||
            tg.crash_idx != 0U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: kira_trainguard_init state mismatch\n");
            return 1;
        }

        /* Spoofed READY=1 (wrong PID, wrong UID, non-positive PID) must be rejected */
        if (kira_trainguard_on_ready(&tg, 0x1U, 2001, 1000, 2000, 1000) != -EACCES ||
            kira_trainguard_on_ready(&tg, 0x1U, 2000, 1001, 2000, 1000) != -EACCES ||
            kira_trainguard_on_ready(&tg, 0x1U, 0, 1000, 0, 1000) != -EACCES ||
            kira_trainguard_verify_ready_cred(-1, 0, -1, 0) != -EACCES ||
            tg.ready_mask != 0U ||
            tg.phase != KIRA_TRAINGUARD_PHASE_PENDING_HEALTH) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: spoofed READY=1 was not rejected\n");
            return 1;
        }

        /* Valid READY=1 transitions to COMMITTED once required_mask is satisfied */
        if (kira_trainguard_on_ready(&tg, 0x1U, 2000, 1000, 2000, 1000) != 0 ||
            tg.ready_mask != 0x1U ||
            tg.phase != KIRA_TRAINGUARD_PHASE_PENDING_HEALTH) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: partial READY=1 state mismatch\n");
            return 1;
        }
        if (kira_trainguard_on_ready(&tg, 0x2U, 2005, 1000, 2005, 1000) != 0 ||
            tg.ready_mask != 0x3U ||
            tg.phase != KIRA_TRAINGUARD_PHASE_COMMITTED) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: valid READY=1 did not commit\n");
            return 1;
        }
        if (kira_trainguard_should_rollback(&tg, tg.deadline_ns + 1ULL, 0U)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: committed train rolled back on deadline\n");
            return 1;
        }

        /* Crash-loop, deadline expiry, and boot_attempts trigger rollback */
        kira_trainguard_t tg_rb;
        kira_trainguard_init(&tg_rb, 43ULL, 42ULL, 1000ULL, 0x1U);
        if (kira_trainguard_should_rollback(&tg_rb, tg_rb.deadline_ns, 0U) ||
            !kira_trainguard_should_rollback(&tg_rb, tg_rb.deadline_ns + 1ULL, 0U)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: deadline rollback check mismatch\n");
            return 1;
        }
        if (kira_trainguard_should_rollback(&tg_rb, 2000ULL, 11U) ||
            kira_trainguard_should_rollback(&tg_rb, 3000ULL, 6U) ||
            !kira_trainguard_should_rollback(&tg_rb, 4000ULL, 9U) ||
            tg_rb.crash_idx != 3U ||
            tg_rb.crash_ring[0] != 11U ||
            tg_rb.crash_ring[1] != 6U ||
            tg_rb.crash_ring[2] != 9U) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: crash-loop rollback check mismatch\n");
            return 1;
        }
        kira_trainguard_t tg_ba;
        kira_trainguard_init(&tg_ba, 44ULL, 43ULL, 1000ULL, 0x1U);
        tg_ba.boot_attempts = 3U;
        if (!kira_trainguard_should_rollback(&tg_ba, 1000ULL, 0U)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: boot_attempts rollback check failed\n");
            return 1;
        }

        /* Emergency RENAME_EXCHANGE validation and real temp-dir swap */
        if (kira_init_emergency_exchange_train(AT_FDCWD, NULL, "prev") != -EINVAL ||
            kira_init_emergency_exchange_train(AT_FDCWD, "active", NULL) != -EINVAL ||
            kira_init_emergency_exchange_train(AT_FDCWD, "", "prev") != -EINVAL ||
            kira_init_emergency_exchange_train(AT_FDCWD, "active", "..") != -EINVAL ||
            kira_init_emergency_exchange_train(AT_FDCWD, "a/b", "prev") != -EINVAL ||
            kira_init_emergency_exchange_train(AT_FDCWD, "active", "/") != -EINVAL) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: invalid train name not rejected\n");
            return 1;
        }

        char tg_dir[] = "/tmp/kira_trainguard_selftest_XXXXXX";
        if (!mkdtemp(tg_dir)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: mkdtemp for trainguard failed: %s\n",
                    strerror(errno));
            return 1;
        }
        int tg_dirfd = open(tg_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (tg_dirfd < 0) {
            (void)rmdir(tg_dir);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: open trainguard dirfd failed: %s\n",
                    strerror(errno));
            return 1;
        }
        int fd_a = openat(tg_dirfd, "active", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        int fd_p = openat(tg_dirfd, "prev", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        bool prep_ok = (fd_a >= 0 && fd_p >= 0 &&
                        write(fd_a, "gen42", 5) == 5 &&
                        write(fd_p, "gen41", 5) == 5);
        if (fd_a >= 0) {
            (void)close(fd_a);
        }
        if (fd_p >= 0) {
            (void)close(fd_p);
        }
        if (!prep_ok) {
            (void)unlinkat(tg_dirfd, "active", 0);
            (void)unlinkat(tg_dirfd, "prev", 0);
            (void)close(tg_dirfd);
            (void)rmdir(tg_dir);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: prepare trainguard temp files failed\n");
            return 1;
        }

        int ex_rc = kira_init_emergency_exchange_train(tg_dirfd, "active", "prev");
        char buf_a[16];
        char buf_p[16];
        memset(buf_a, 0, sizeof(buf_a));
        memset(buf_p, 0, sizeof(buf_p));
        ssize_t ra = -1;
        ssize_t rp = -1;
        int rfd_a = openat(tg_dirfd, "active", O_RDONLY | O_CLOEXEC);
        if (rfd_a >= 0) {
            ra = read(rfd_a, buf_a, sizeof(buf_a) - 1U);
            (void)close(rfd_a);
        }
        int rfd_p = openat(tg_dirfd, "prev", O_RDONLY | O_CLOEXEC);
        if (rfd_p >= 0) {
            rp = read(rfd_p, buf_p, sizeof(buf_p) - 1U);
            (void)close(rfd_p);
        }
        (void)unlinkat(tg_dirfd, "active", 0);
        (void)unlinkat(tg_dirfd, "prev", 0);
        (void)close(tg_dirfd);
        (void)rmdir(tg_dir);

        if (ex_rc != 0 || ra != 5 || rp != 5 ||
            memcmp(buf_a, "gen41", 5) != 0 ||
            memcmp(buf_p, "gen42", 5) != 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: emergency_exchange_train swap mismatch (rc=%d, active=%s, prev=%s)\n",
                    ex_rc, buf_a, buf_p);
            return 1;
        }
        printf("[kira-init] W27-T1 TRAINGUARD PASS (K5b)\n");
    }

    if (kira_init_w39_selftest() != 0) { return 1; }
    {
        /* Sealed root & FD-pinned binary verification selftest */
        kira_sealed_root_state_t st;
        if (kira_init_verify_sealed_root("root=/dev/vda1 kira.verity=1", "/tmp", &st) == 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: verity without roothash was not rejected\n");
            return 1;
        }
        if (kira_init_verify_sealed_root(
                "root=/dev/vda1 kira.verity=1 "
                "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "/tmp", &st) == 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: verity on writable root was not rejected\n");
            return 1;
        }
        if (kira_init_verify_sealed_root("root=/dev/vda1", "/tmp", &st) != 0 || st.verity_active) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: non-verity cmdline rejected\n");
            return 1;
        }

        char seal_dir[] = "/tmp/kira_seal_selftest_XXXXXX";
        if (!mkdtemp(seal_dir)) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: mkdtemp for seal check failed: %s\n",
                    strerror(errno));
            return 1;
        }
        char good_bin[PATH_MAX];
        char ww_bin[PATH_MAX];
        char sym_bin[PATH_MAX];
        int gn = snprintf(good_bin, sizeof(good_bin), "%s/good_bin", seal_dir);
        int wn = snprintf(ww_bin, sizeof(ww_bin), "%s/ww_bin", seal_dir);
        int sn = snprintf(sym_bin, sizeof(sym_bin), "%s/sym_bin", seal_dir);
        if (gn < 0 || (size_t)gn >= sizeof(good_bin) ||
            wn < 0 || (size_t)wn >= sizeof(ww_bin) ||
            sn < 0 || (size_t)sn >= sizeof(sym_bin)) {
            (void)rmdir(seal_dir);
            return 1;
        }

        int gfd = open(good_bin, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0755);
        int wfd = open(ww_bin, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0777);
        bool prep_seal = (gfd >= 0 && wfd >= 0);
        if (gfd >= 0) {
            (void)fchmod(gfd, 0755);
            (void)close(gfd);
        }
        if (wfd >= 0) {
            (void)fchmod(wfd, 0777);
            (void)close(wfd);
        }
        if (!prep_seal || symlink(good_bin, sym_bin) != 0) {
            (void)unlink(sym_bin);
            (void)unlink(ww_bin);
            (void)unlink(good_bin);
            (void)rmdir(seal_dir);
            fprintf(stderr, "[kira-init] SELFTEST FAIL: seal fixture setup failed\n");
            return 1;
        }

        int s_fd = kira_init_open_verified_binary(sym_bin, NULL);
        int s_err = errno;
        if (s_fd >= 0) {
            (void)close(s_fd);
        }
        int w_fd = kira_init_open_verified_binary(ww_bin, NULL);
        int w_err = errno;
        if (w_fd >= 0) {
            (void)close(w_fd);
        }
        int ok_fd = kira_init_open_verified_binary(good_bin, NULL);
        if (ok_fd >= 0) {
            (void)close(ok_fd);
        }

        (void)unlink(sym_bin);
        (void)unlink(ww_bin);
        (void)unlink(good_bin);
        (void)rmdir(seal_dir);

        if (s_fd >= 0 || s_err != ELOOP || w_fd >= 0 || w_err != EPERM || ok_fd < 0) {
            fprintf(stderr, "[kira-init] SELFTEST FAIL: binary verification policy mismatch "
                    "(sym=%d/%d ww=%d/%d ok=%d)\n", s_fd, s_err, w_fd, w_err, ok_fd);
            return 1;
        }
    }
    return 0;
}

static void kira_init_print_help(FILE *out) {
    fprintf(out,
            "kira-init %s — KiraOS Native PID 1 Init & Service Supervisor\n"
            "Usage:\n"
            "  kira-init --supervise <sock_path> [--spawn-ai <ai_sock>] [--spawn-http <port>] [--auth-token-file <path>] [--ota-state <path>]\n"
            "  kira-init --audit-cmdline <cmdline> [--json]\n"
            "  kira-init --boot-budget\n"
            "  kira-init --rescue-selftest\n"
            "  kira-init --kabi-audit\n"
            "  kira-init --selftest\n"
            "  kira-init --help\n",
            KIRA_VERSION);
}

static int kira_init_audit_cmdline(const char *cmdline, bool json_out) {
    kira_initrd_switch_root_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    int rc = kira_initrd_parse_cmdline(cmdline, &plan);
    bool ok = (rc == KIRA_INITRD_OK && plan.valid);

    if (json_out) {
        printf("{\"version\":\"%s\",\"ok\":%s,\"valid\":%s,\"verity\":%s,\"roothash_present\":%s,\"step_count\":%zu}\n",
               KIRA_VERSION,
               ok ? "true" : "false",
               plan.valid ? "true" : "false",
               plan.cmdline.kira_verity ? "true" : "false",
               plan.cmdline.has_roothash ? "true" : "false",
               plan.step_count);
    } else {
        printf("[kira-init] cmdline audit: %s (valid=%s, verity=%s, roothash_present=%s, step_count=%zu%s%s)\n",
               ok ? "PASS" : "FAIL",
               plan.valid ? "true" : "false",
               plan.cmdline.kira_verity ? "true" : "false",
               plan.cmdline.has_roothash ? "true" : "false",
               plan.step_count,
               (!ok && plan.error_msg[0] != '\0') ? ", error=" : "",
               (!ok && plan.error_msg[0] != '\0') ? plan.error_msg : "");
    }

    return ok ? 0 : 1;
}

static int kira_init_kabi_audit(void) {
    kira_kabi_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    if (kira_kabi_probe_caps(&caps) != 0) {
        fprintf(stderr, "[kira-init] --kabi-audit FAIL: probe failed\n");
        return 1;
    }
    char json_buf[2048];
    json_buf[0] = '\0';
    int n = kira_kabi_format_json(&caps, json_buf, sizeof(json_buf));
    if (n < 0 || json_buf[0] == '\0') {
        fprintf(stderr, "[kira-init] --kabi-audit FAIL: JSON format failed\n");
        return 1;
    }
    size_t len = strlen(json_buf);
    if (fputs(json_buf, stdout) == EOF) {
        return 1;
    }
    if (len == 0U || json_buf[len - 1U] != '\n') {
        if (fputc('\n', stdout) == EOF) {
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 0 || (argc > 0 && !argv)) {
        return 1;
    }
    for (int i = 0; i < argc; i++) {
        if (!argv[i]) {
            return 1;
        }
    }
    if (argc > 1 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        kira_init_print_help(stdout);
        return 0;
    }

    /* P1 Supervisor MDWE self-hardening (no_inherit=true: safe for self, never bricks children) */
    (void)kira_kabi_mdwe_harden_self(true, NULL);

    if (argc > 1 && strcmp(argv[1], "--boot-budget") == 0) {
        if (argc > 2) {
            fprintf(stderr, "Usage: kira-init --boot-budget\n");
            return 1;
        }
        return kira_init_boot_budget();
    }

    if (argc > 1 && strcmp(argv[1], "--rescue-selftest") == 0) {
        if (argc > 2) {
            fprintf(stderr, "Usage: kira-init --rescue-selftest\n");
            return 1;
        }
        if (kira_rescue16k_selftest() != 0) {
            fprintf(stderr, "[kira-init] --rescue-selftest FAIL\n");
            return 1;
        }
        printf("[kira-init] --rescue-selftest PASS\n");
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "--kabi-audit") == 0) {
        if (argc > 2) {
            fprintf(stderr, "Usage: kira-init --kabi-audit\n");
            return 1;
        }
        return kira_init_kabi_audit();
    }

    if (argc > 1 && strcmp(argv[1], "--audit-cmdline") == 0) {
        const char *cmdline = NULL;
        bool json_out = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = true;
            } else if (cmdline == NULL) {
                cmdline = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-init --audit-cmdline <cmdline> [--json]\n");
                return 1;
            }
        }
        if (cmdline == NULL) {
            fprintf(stderr, "Usage: kira-init --audit-cmdline <cmdline> [--json]\n");
            return 1;
        }
        return kira_init_audit_cmdline(cmdline, json_out);
    }
    if (argc > 1 && strcmp(argv[1], "--supervise") == 0) {
        if (argc < 3 || argv[2][0] == '\0') {
            fprintf(stderr, "Usage: kira-init --supervise <sock_path> [--spawn-ai <ai_sock>] [--spawn-http <port>] [--auth-token-file <path>] [--ota-state <path>]\n");
            return 1;
        }
        const char *sock_path = argv[2];
        const char *ai_sock = NULL;
        const char *http_port = NULL;
        const char *auth_token_file = NULL;
        const char *ota_state_path = KIRA_DEFAULT_OTA_STATE_PATH;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--spawn-ai") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-init] --spawn-ai requires <ai_sock>\n");
                    return 1;
                }
                ai_sock = argv[++i];
            } else if (strcmp(argv[i], "--spawn-http") == 0) {
                if (i + 1 >= argc || !kira_is_valid_port(argv[i + 1])) {
                    fprintf(stderr, "[kira-init] --spawn-http requires a valid port (1..65535)\n");
                    return 1;
                }
                http_port = argv[++i];
            } else if (strcmp(argv[i], "--auth-token-file") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-init] --auth-token-file requires <path>\n");
                    return 1;
                }
                auth_token_file = argv[++i];
            } else if (strcmp(argv[i], "--ota-state") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-init] --ota-state requires <path>\n");
                    return 1;
                }
                ota_state_path = argv[++i];
            } else {
                fprintf(stderr, "[kira-init] unknown option '%s'\n", argv[i]);
                return 1;
            }
        }
        return kira_run_supervisor(sock_path, ai_sock, http_port, auth_token_file, ota_state_path);
    }

    bool selftest = (argc > 1 && strcmp(argv[1], "--selftest") == 0);
    if (selftest || getpid() != 1) {
        kira_init_print_status(true);
        if (kira_init_selftest() != 0) {
            return 1;
        }
        printf("[kira-init] SELFTEST PASS (PID=%d, services=%zu, live-reap=ok, backoff=1,2,4,8,16,30, zero-systemd supervisor ready)\n",
               (int)getpid(), KIRA_NUM_SERVICES);
        return 0;
    }

    /* Live PID-1 boot sequence */
    kira_install_signal_handlers();
    kira_init_early_mounts();
    kira_sealed_root_state_t seal;
    memset(&seal, 0, sizeof(seal));
    if (kira_init_verify_sealed_root(NULL, "/", &seal) != 0) {
        fprintf(stderr,
                "[kira-init] CRITICAL: sealed root verification failed (%s); refusing service launch\n",
                strerror(errno));
        return 1;
    }
    kira_init_print_status(false);

    time_t pid1_next_spawn[KIRA_NUM_SERVICES];
    memset(pid1_next_spawn, 0, sizeof(pid1_next_spawn));

    for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
        if (kira_spawn_service_sealed(&g_services[i], &seal) != 0 &&
            g_services[i].critical && g_services[i].restarts < KIRA_MAX_RESTARTS) {
            g_services[i].restarts++;
            g_services[i].backoff_sec = kira_next_backoff(g_services[i].backoff_sec);
            pid1_next_spawn[i] = kira_monotonic_sec() + (time_t)g_services[i].backoff_sec;
        }
    }

    while (!g_shutdown) {
        while (!g_shutdown) {
            int status = 0;
            pid_t dead;
            do {
                dead = waitpid(-1, &status, WNOHANG);
            } while (dead < 0 && errno == EINTR && !g_shutdown);

            if (dead <= 0) {
                break;
            }

            for (size_t i = 0; i < KIRA_NUM_SERVICES; i++) {
                if (g_services[i].pid != dead) {
                    continue;
                }
                g_services[i].pid = -1;
                if (g_services[i].critical && g_services[i].restarts < KIRA_MAX_RESTARTS) {
                    g_services[i].restarts++;
                    g_services[i].backoff_sec = kira_next_backoff(g_services[i].backoff_sec);
                    pid1_next_spawn[i] = kira_monotonic_sec() + (time_t)g_services[i].backoff_sec;
                    fprintf(stderr,
                            "[kira-init] service '%s' exited (status=%d); restart %d/%d in %us\n",
                            g_services[i].name, status, g_services[i].restarts,
                            KIRA_MAX_RESTARTS, g_services[i].backoff_sec);
                } else if (g_services[i].critical) {
                    pid1_next_spawn[i] = 0;
                    fprintf(stderr,
                            "[kira-init] service '%s' reached max restarts (%d); halting respawn\n",
                            g_services[i].name, KIRA_MAX_RESTARTS);
                }
                break;
            }
        }

        if (g_shutdown) {
            break;
        }

        time_t now = kira_monotonic_sec();
        for (size_t i = 0; i < KIRA_NUM_SERVICES && !g_shutdown; i++) {
            if (g_services[i].pid <= 0 &&
                pid1_next_spawn[i] > 0 &&
                now >= pid1_next_spawn[i]) {
                pid1_next_spawn[i] = 0;
                if (kira_spawn_service_sealed(&g_services[i], &seal) != 0) {
                    if (g_services[i].critical && g_services[i].restarts < KIRA_MAX_RESTARTS) {
                        g_services[i].restarts++;
                        g_services[i].backoff_sec = kira_next_backoff(g_services[i].backoff_sec);
                        pid1_next_spawn[i] = kira_monotonic_sec() + (time_t)g_services[i].backoff_sec;
                    } else if (g_services[i].critical) {
                        fprintf(stderr,
                                "[kira-init] service '%s' reached max restarts (%d); halting respawn\n",
                                g_services[i].name, KIRA_MAX_RESTARTS);
                    }
                }
            }
        }

        if (!g_shutdown) {
            struct timespec tick = { 0, (long)KIRA_POLL_TICK_MS * 1000000L };
            (void)nanosleep(&tick, NULL);
        }
    }

    kira_shutdown_services();
    return 0;
}
