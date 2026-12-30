/*
 * kira-run — KiraOS Universal Multi-OS App Dispatcher + Real Sandboxed Exec Engine
 * Inspects binary magic bytes on disk and routes execution seamlessly:
 *   - Windows PE32/PE32+ (.exe/.msi) -> Proton / DXVK / VKD3D-Proton Vulkan pipeline
 *   - Android APK/AAB (ZIP with AndroidManifest.xml) -> Waydroid / ART container
 *   - Chromium PWA (https://) -> Isolated Chromium Ozone --app=<url> sandbox
 *   - Native .kira bundle -> Verified + seccomp-BPF sandbox
 *   - Native Linux ELF64 -> Landlock policy validation + fork() + setrlimit(RLIMIT_AS/RLIMIT_CPU) + PR_SET_NO_NEW_PRIVS + seccomp-BPF + execv()
 *   - Selectable security profiles (--profile strict|gaming|network|pwa) and POSIX resource caps (--mem-mb, --cpu-sec) for --exec, --exec-pkg, and --plan
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#if defined(__linux__)
#include <linux/landlock.h>
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "kira_android_art.h"
#include "kira_apk.h"
#include "kira_dxvk.h"
#include "kira_elf_dyn.h"
#include "kira_gamemode.h"
#include "kira_gaming.h"
#include "kira_landlock.h"
#include "kira_hugepage.h"
#include "kira_uring_netpipe.h"
#include "kira_portal_fd.h"
#include "kira_macho.h"
#include "kira_oci_image.h"
#include "kira_pe.h"
#include "kira_pwa.h"
#include "kira_seccomp.h"
#include "kira_waydroid.h"
#include "kira_wine.h"
#include "kira_kabi612.h"
#include "kira_compat_capsule.h"
#include "kira_horizon_dns.h"
#include "kira_fhr_ring.h"
#include "kira_net_iso.h"
#include "kira_lockdown_web.h"
#include "kira_shader.h"
#include "kira_uad.h"
#include "kira_shot.h"
#include "kira_plist.h"
#include "kira_mac_bundle.h"
#include "kira_darwin_abi.h"
#include "kira_metal_vk.h"
#include "kira_ipa.h"
#include "kira_ios_sandbox.h"
#include "kira_mach_bridge.h"
#include "kira_vpn.h"
#include "kira_cros_mvm.h"
#include "kira_ios_uikit_bridge.h"
#include "kira_t3_run_wiring.h"
#include "kira_t3_w42_wiring.h"
#include "kira_dyld_cache.h"
#include "kira_shimdb.h"
#include "kira_binderbox.h"
#include "kira_abi_contract.h"

#ifndef SECCOMP_SET_MODE_FILTER
#  define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#  define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif
#ifndef SECCOMP_FILTER_FLAG_LOG
#  define SECCOMP_FILTER_FLAG_LOG (1UL << 1)
#endif

#define KIRA_RUN_VERSION "0.1.0-alpha"
#define KIRA_RLIMIT_MEM_MB_MIN  16ULL
#define KIRA_RLIMIT_MEM_MB_MAX  65536ULL
#define KIRA_RLIMIT_CPU_SEC_MIN 1ULL
#define KIRA_RLIMIT_CPU_SEC_MAX 86400ULL
#define KIRA_RLIMIT_NOFILE_STRICT  1024U
#define KIRA_RLIMIT_NOFILE_NETWORK 4096U
#define KIRA_RLIMIT_NOFILE_PWA     8192U
#define KIRA_RLIMIT_NOFILE_GAMING  524288U
#define KIRA_RLIMIT_NOFILE_WORKER  64U
#define KIRA_RLIMIT_NOFILE_MAX     KIRA_RLIMIT_NOFILE_STRICT
#define KIRA_WORKER_BACKOFF_MIN_MS 10000U
#define KIRA_WORKER_BACKOFF_MAX_MS 1200000U
#define KIRA_WORKER_DEFAULT_MEMFD_MAX (16U * 1024U * 1024U)

#ifndef PR_SET_MDWE
#  define PR_SET_MDWE 65
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#  define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif
#ifndef F_ADD_SEALS
#  define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#  define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#  define F_SEAL_SEAL   0x0001
#endif
#ifndef F_SEAL_SHRINK
#  define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#  define F_SEAL_GROW   0x0004
#endif
#ifndef F_SEAL_WRITE
#  define F_SEAL_WRITE  0x0008
#endif
#define KIRA_WORKER_REQUIRED_SEALS     (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)

#ifndef SYS_pidfd_open
#  ifdef __NR_pidfd_open
#    define SYS_pidfd_open __NR_pidfd_open
#  else
#    define SYS_pidfd_open 434
#  endif
#endif
#ifndef SYS_pidfd_send_signal
#  ifdef __NR_pidfd_send_signal
#    define SYS_pidfd_send_signal __NR_pidfd_send_signal
#  else
#    define SYS_pidfd_send_signal 424
#  endif
#endif
#ifndef SYS_clone3
#  ifdef __NR_clone3
#    define SYS_clone3 __NR_clone3
#  else
#    define SYS_clone3 435
#  endif
#endif
#define KIRA_CLONE_PIDFD       0x00001000ULL
#define KIRA_CLONE_INTO_CGROUP 0x200000000ULL
#define KIRA_JOBRING_SLOTS     64U
#ifndef PIDFS_IOCTL_MAGIC
#  define PIDFS_IOCTL_MAGIC 0xFF
#endif
#ifndef PIDFD_GET_MNT_NAMESPACE
#  define PIDFD_GET_MNT_NAMESPACE _IO(PIDFS_IOCTL_MAGIC, 3)
#endif
#ifndef SYS_listmount
#  ifdef __NR_listmount
#    define SYS_listmount __NR_listmount
#  else
#    define SYS_listmount 458
#  endif
#endif
#ifndef LSMT_ROOT
#  define LSMT_ROOT (~0ULL)
#endif
#define KIRA_GAMING_MAP_COUNT_MIN  1048576L

typedef enum {
    KIRA_NET_PROFILE_UNSET = 0,
    KIRA_NET_PROFILE_OFFLINE,
    KIRA_NET_PROFILE_LAN_ONLY,
    KIRA_NET_PROFILE_ALLOWLIST
} kira_net_profile_t;

typedef struct {
    uint32_t                magic;
    bool                    require_landlock;
    const char             *game_renderer_mode;
    const char             *suspend_pids_csv;
    kira_net_profile_t      net_profile;
    const kira_lw_policy_t *pwa_lw_pol;
    const char             *pwa_lw_url;
} kira_run_global_state_t;

/* Non-zero initialized so kira_run.o contributes 0 B to .bss. */
static kira_run_global_state_t g_run_state = {
    .magic              = 0x4B52554EU,
    .require_landlock   = false,
    .game_renderer_mode = "auto",
    .suspend_pids_csv   = NULL,
    .net_profile        = KIRA_NET_PROFILE_UNSET,
    .pwa_lw_pol         = NULL,
    .pwa_lw_url         = NULL
};

#define g_require_landlock   (g_run_state.require_landlock)
#define g_game_renderer_mode (g_run_state.game_renderer_mode)
#define g_suspend_pids_csv   (g_run_state.suspend_pids_csv)
#define g_net_profile        (g_run_state.net_profile)
#define g_pwa_lw_pol         (g_run_state.pwa_lw_pol)
#define g_pwa_lw_url         (g_run_state.pwa_lw_url)
#define KIRA_GAMEMODE_MAX_SUSPEND_PIDS 32U

#if defined(__x86_64__)
#  define KIRA_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#  define KIRA_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#  define KIRA_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__arm__)
#  define KIRA_AUDIT_ARCH AUDIT_ARCH_ARM
#elif defined(__riscv) && (__riscv_xlen == 64)
#  define KIRA_AUDIT_ARCH AUDIT_ARCH_RISCV64
#else
#  error "Unsupported architecture for kira-run seccomp-BPF filter"
#endif

typedef enum {
    KIRA_RUN_FMT_UNKNOWN = 0,
    KIRA_RUN_FMT_WIN_PE64,
    KIRA_RUN_FMT_LINUX_ELF64,
    KIRA_RUN_FMT_ANDROID_APK,
    KIRA_RUN_FMT_KIRA_BUNDLE,
    KIRA_RUN_FMT_CHROMIUM_PWA
} kira_app_fmt_t;

typedef enum {
    KIRA_PROFILE_STRICT = 0,
    KIRA_PROFILE_GAMING,
    KIRA_PROFILE_NETWORK,
    KIRA_PROFILE_PWA,
    KIRA_PROFILE_WORKER
} kira_sec_profile_t;

typedef struct {
    bool     untrusted_exec;
    uint32_t backoff_ms;
    size_t   max_memfd_bytes;
} kira_worker_cfg_t;

typedef struct {
    uint32_t size;
    uint32_t spare;
    uint64_t mnt_id;
    uint64_t param;
    uint64_t mnt_ns_id;
} kira_mnt_id_req_t;

/*
 * Return the RLIMIT_NOFILE soft/hard target cap for a security profile.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t enum value.
 *   ensures:    Returns the profile-specific file-descriptor limit (gaming/pwa/network/worker/strict).
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static unsigned int sec_profile_nofile_cap(kira_sec_profile_t profile) {
    switch (profile) {
        case KIRA_PROFILE_GAMING:  return KIRA_RLIMIT_NOFILE_GAMING;
        case KIRA_PROFILE_PWA:     return KIRA_RLIMIT_NOFILE_PWA;
        case KIRA_PROFILE_NETWORK: return KIRA_RLIMIT_NOFILE_NETWORK;
        case KIRA_PROFILE_WORKER:  return KIRA_RLIMIT_NOFILE_WORKER;
        case KIRA_PROFILE_STRICT:
        default:                   return KIRA_RLIMIT_NOFILE_STRICT;
    }
}

typedef struct {
    uint32_t    nr;
    const char *name;
} kira_run_syscall_rule_t;

typedef struct {
    const char *path;
    const char *access;
    uint64_t    rights;
} kira_ll_plan_rule_t;

typedef struct {
    uint64_t mem_mb;   /* 0 = uncapped, otherwise 16..65536 (RLIMIT_AS) */
    uint64_t cpu_sec;  /* 0 = uncapped, otherwise 1..86400  (RLIMIT_CPU) */
} kira_rlimits_t;

static const kira_run_syscall_rule_t k_kernel_escape_syscalls[] = {
#ifdef __NR_ptrace
    { __NR_ptrace, "ptrace" },
#endif
#ifdef __NR_mount
    { __NR_mount, "mount" },
#endif
#ifdef __NR_umount2
    { __NR_umount2, "umount2" },
#endif
#ifdef __NR_reboot
    { __NR_reboot, "reboot" },
#endif
#ifdef __NR_kexec_load
    { __NR_kexec_load, "kexec_load" },
#endif
#ifdef __NR_init_module
    { __NR_init_module, "init_module" },
#endif
#ifdef __NR_finit_module
    { __NR_finit_module, "finit_module" },
#endif
#ifdef __NR_unshare
    { __NR_unshare, "unshare" },
#endif
#ifdef __NR_setns
    { __NR_setns, "setns" },
#endif
#ifdef __NR_bpf
    { __NR_bpf, "bpf" },
#endif
#ifdef __NR_chroot
    { __NR_chroot, "chroot" },
#endif
#ifdef __NR_process_vm_writev
    { __NR_process_vm_writev, "process_vm_writev" },
#endif
};

/* Per-profile additional seccomp-BPF deny rules */
static const kira_run_syscall_rule_t k_strict_extra_syscalls[] = {
#ifdef __NR_socket
    { __NR_socket, "socket" },
#endif
#ifdef __NR_connect
    { __NR_connect, "connect" },
#endif
#ifdef __NR_bind
    { __NR_bind, "bind" },
#endif
#ifdef __NR_listen
    { __NR_listen, "listen" },
#endif
#ifdef __NR_accept
    { __NR_accept, "accept" },
#endif
#ifdef __NR_accept4
    { __NR_accept4, "accept4" },
#endif
#ifdef __NR_perf_event_open
    { __NR_perf_event_open, "perf_event_open" },
#endif
#ifdef __NR_io_uring_setup
    { __NR_io_uring_setup, "io_uring_setup" },
#endif
#ifdef __NR_userfaultfd
    { __NR_userfaultfd, "userfaultfd" },
#endif
#ifdef __NR_keyctl
    { __NR_keyctl, "keyctl" },
#endif
#ifdef __NR_add_key
    { __NR_add_key, "add_key" },
#endif
#ifdef __NR_request_key
    { __NR_request_key, "request_key" },
#endif
#ifdef __NR_kcmp
    { __NR_kcmp, "kcmp" },
#endif
#ifdef __NR_process_vm_readv
    { __NR_process_vm_readv, "process_vm_readv" },
#endif
};

static const kira_run_syscall_rule_t k_gaming_extra_syscalls[] = {
#ifdef __NR_bind
    { __NR_bind, "bind" },
#endif
#ifdef __NR_listen
    { __NR_listen, "listen" },
#endif
#ifdef __NR_accept
    { __NR_accept, "accept" },
#endif
#ifdef __NR_accept4
    { __NR_accept4, "accept4" },
#endif
#ifdef __NR_keyctl
    { __NR_keyctl, "keyctl" },
#endif
#ifdef __NR_add_key
    { __NR_add_key, "add_key" },
#endif
#ifdef __NR_request_key
    { __NR_request_key, "request_key" },
#endif
#ifdef __NR_kcmp
    { __NR_kcmp, "kcmp" },
#endif
};

static const kira_run_syscall_rule_t k_network_extra_syscalls[] = {
#ifdef __NR_perf_event_open
    { __NR_perf_event_open, "perf_event_open" },
#endif
#ifdef __NR_userfaultfd
    { __NR_userfaultfd, "userfaultfd" },
#endif
#ifdef __NR_keyctl
    { __NR_keyctl, "keyctl" },
#endif
#ifdef __NR_add_key
    { __NR_add_key, "add_key" },
#endif
#ifdef __NR_request_key
    { __NR_request_key, "request_key" },
#endif
#ifdef __NR_kcmp
    { __NR_kcmp, "kcmp" },
#endif
#ifdef __NR_process_vm_readv
    { __NR_process_vm_readv, "process_vm_readv" },
#endif
};

static const kira_run_syscall_rule_t k_pwa_extra_syscalls[] = {
#ifdef __NR_listen
    { __NR_listen, "listen" },
#endif
#ifdef __NR_accept
    { __NR_accept, "accept" },
#endif
#ifdef __NR_accept4
    { __NR_accept4, "accept4" },
#endif
#ifdef __NR_perf_event_open
    { __NR_perf_event_open, "perf_event_open" },
#endif
#ifdef __NR_io_uring_setup
    { __NR_io_uring_setup, "io_uring_setup" },
#endif
#ifdef __NR_userfaultfd
    { __NR_userfaultfd, "userfaultfd" },
#endif
#ifdef __NR_keyctl
    { __NR_keyctl, "keyctl" },
#endif
#ifdef __NR_add_key
    { __NR_add_key, "add_key" },
#endif
#ifdef __NR_request_key
    { __NR_request_key, "request_key" },
#endif
#ifdef __NR_kcmp
    { __NR_kcmp, "kcmp" },
#endif
#ifdef __NR_process_vm_readv
    { __NR_process_vm_readv, "process_vm_readv" },
#endif
};

/*
 * Retrieve extra seccomp-BPF syscall rules for a given security profile.
 *
 * Contract:
 *   requires:   out_rules != NULL.
 *   ensures:    Sets *out_rules to the static rule table for profile and returns its element count.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_rules; no I/O or allocation.
 */
static size_t get_profile_extra_seccomp_rules(kira_sec_profile_t profile,
                                              const kira_run_syscall_rule_t **out_rules) {
    switch (profile) {
        case KIRA_PROFILE_GAMING:
            if (out_rules) *out_rules = k_gaming_extra_syscalls;
            return sizeof(k_gaming_extra_syscalls) / sizeof(k_gaming_extra_syscalls[0]);
        case KIRA_PROFILE_NETWORK:
            if (out_rules) *out_rules = k_network_extra_syscalls;
            return sizeof(k_network_extra_syscalls) / sizeof(k_network_extra_syscalls[0]);
        case KIRA_PROFILE_PWA:
            if (out_rules) *out_rules = k_pwa_extra_syscalls;
            return sizeof(k_pwa_extra_syscalls) / sizeof(k_pwa_extra_syscalls[0]);
        case KIRA_PROFILE_STRICT:
        default:
            if (out_rules) *out_rules = k_strict_extra_syscalls;
            return sizeof(k_strict_extra_syscalls) / sizeof(k_strict_extra_syscalls[0]);
    }
}

static const kira_ll_plan_rule_t k_base_ll_rules[] = {
    { "/usr",                 "ro", KIRA_LL_FS_RO },
    { "/lib",                 "ro", KIRA_LL_FS_RO },
    { "/lib64",               "ro", KIRA_LL_FS_RO },
    { "/system/bin",          "ro", KIRA_LL_FS_RO },
    { "/var/lib/kira/sandbox","ro", KIRA_LL_FS_RO },
};

static const kira_ll_plan_rule_t k_gaming_ll_rules[] = {
    { "/dev/dri",               "rw", KIRA_LL_FS_RW },
    { "/var/cache/kira/shaders","rw", KIRA_LL_FS_RW },
};

static const kira_ll_plan_rule_t k_pwa_ll_rules[] = {
    { "/var/lib/kira/pwa", "rw", KIRA_LL_FS_RW },
    { "/etc/ssl",          "ro", KIRA_LL_FS_RO },
    { "/usr/share",        "ro", KIRA_LL_FS_RO },
};

/*
 * Parse a security profile CLI string into a kira_sec_profile_t enum.
 *
 * Contract:
 *   requires:   name == NULL || NUL-terminated; out == NULL || writable.
 *   ensures:    Returns 0 and sets *out on recognized profile name; returns -1 otherwise.
 *   terminates: Always terminates in O(1) bounded string comparisons.
 *   effects:    Mutates *out on success; no I/O.
 */
static int parse_sec_profile(const char *name, kira_sec_profile_t *out) {
    if (!name || !out) return -1;
    if (strcmp(name, "strict") == 0) {
        *out = KIRA_PROFILE_STRICT;
        return 0;
    }
    if (strcmp(name, "gaming") == 0) {
        *out = KIRA_PROFILE_GAMING;
        return 0;
    }
    if (strcmp(name, "network") == 0) {
        *out = KIRA_PROFILE_NETWORK;
        return 0;
    }
    if (strcmp(name, "pwa") == 0) {
        *out = KIRA_PROFILE_PWA;
        return 0;
    }
    if (strcmp(name, "worker") == 0) {
        *out = KIRA_PROFILE_WORKER;
        return 0;
    }
    return -1;
}

/*
 * Parse an unsigned base-10 integer string within [min_val, max_val].
 *
 * Contract:
 *   requires:   s == NULL || NUL-terminated; min_val <= max_val; out == NULL || writable.
 *   ensures:    Returns 0 and writes *out iff s is a valid base-10 integer in [min_val, max_val]; else -1.
 *   terminates: Always terminates in O(strlen(s)) time.
 *   effects:    Reads errno; mutates *out on success.
 */
static int parse_u64_range(const char *s, uint64_t min_val, uint64_t max_val, uint64_t *out) {
    if (!s || !out || s[0] == '\0') return -1;
    if (!isdigit((unsigned char)s[0])) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return -1;
    if ((uint64_t)val < min_val || (uint64_t)val > max_val) return -1;
    *out = (uint64_t)val;
    return 0;
}

static const kira_ll_tcp_rule_t k_net_profile_lan_only_rules[] = {
    { 53U,   1U, 0U },
    { 80U,   1U, 0U },
    { 443U,  1U, 0U },
    { 5353U, 1U, 0U },
    { 8080U, 1U, 0U },
};

static const kira_ll_tcp_rule_t k_net_profile_allowlist_rules[] = {
    { 53U,  1U, 0U },
    { 80U,  1U, 0U },
    { 443U, 1U, 0U },
};

/*
 * Parse a network profile CLI string into a kira_net_profile_t enum.
 *
 * Contract:
 *   requires:   name == NULL || NUL-terminated; out == NULL || writable.
 *   ensures:    Returns 0 and sets *out on recognized network profile name; returns -1 otherwise.
 *   terminates: Always terminates in O(1) bounded string comparisons.
 *   effects:    Mutates *out on success; no I/O.
 */
static int parse_net_profile(const char *name, kira_net_profile_t *out) {
    if (!name || !out) return -1;
    if (strcmp(name, "offline") == 0) {
        *out = KIRA_NET_PROFILE_OFFLINE;
        return 0;
    }
    if (strcmp(name, "lan-only") == 0) {
        *out = KIRA_NET_PROFILE_LAN_ONLY;
        return 0;
    }
    if (strcmp(name, "allowlist") == 0) {
        *out = KIRA_NET_PROFILE_ALLOWLIST;
        return 0;
    }
    return -1;
}

/*
 * Map a kira_net_profile_t enum to its canonical string name.
 *
 * Contract:
 *   requires:   np is a valid kira_net_profile_t value.
 *   ensures:    Returns a static NUL-terminated string literal naming the network profile.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *net_profile_name(kira_net_profile_t np) {
    switch (np) {
        case KIRA_NET_PROFILE_OFFLINE:   return "offline";
        case KIRA_NET_PROFILE_LAN_ONLY:  return "lan-only";
        case KIRA_NET_PROFILE_ALLOWLIST: return "allowlist";
        case KIRA_NET_PROFILE_UNSET:
        default:                         return "default";
    }
}

/*
 * Resolve the effective network profile after applying security-profile defaults.
 *
 * Contract:
 *   requires:   profile and np are valid enum values.
 *   ensures:    Returns np if explicitly set, ALLOWLIST for network/pwa, or OFFLINE otherwise.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static kira_net_profile_t resolve_effective_net_profile(kira_sec_profile_t profile,
                                                        kira_net_profile_t np) {
    if (np != KIRA_NET_PROFILE_UNSET) {
        return np;
    }
    if (profile == KIRA_PROFILE_NETWORK || profile == KIRA_PROFILE_PWA) {
        return KIRA_NET_PROFILE_ALLOWLIST;
    }
    return KIRA_NET_PROFILE_OFFLINE;
}

/*
 * Retrieve Landlock TCP port rules for an effective network profile.
 *
 * Contract:
 *   requires:   out_rules != NULL.
 *   ensures:    Sets *out_rules to the static TCP rule array (or NULL) and returns rule count.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_rules; no I/O or allocation.
 */
static size_t get_net_profile_tcp_rules(kira_net_profile_t np,
                                        const kira_ll_tcp_rule_t **out_rules) {
    switch (np) {
        case KIRA_NET_PROFILE_LAN_ONLY:
            if (out_rules) *out_rules = k_net_profile_lan_only_rules;
            return sizeof(k_net_profile_lan_only_rules) / sizeof(k_net_profile_lan_only_rules[0]);
        case KIRA_NET_PROFILE_ALLOWLIST:
            if (out_rules) *out_rules = k_net_profile_allowlist_rules;
            return sizeof(k_net_profile_allowlist_rules) / sizeof(k_net_profile_allowlist_rules[0]);
        case KIRA_NET_PROFILE_OFFLINE:
        case KIRA_NET_PROFILE_UNSET:
        default:
            if (out_rules) *out_rules = NULL;
            return 0U;
    }
}

/*
 * Map a kira_sec_profile_t enum to its canonical CLI name.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns a static NUL-terminated string literal naming the security profile.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *sec_profile_name(kira_sec_profile_t profile) {
    switch (profile) {
        case KIRA_PROFILE_GAMING:  return "gaming";
        case KIRA_PROFILE_NETWORK: return "network";
        case KIRA_PROFILE_PWA:     return "pwa";
        case KIRA_PROFILE_WORKER:  return "worker";
        case KIRA_PROFILE_STRICT:
        default:                   return "strict";
    }
}

/*
 * Return a human-readable Landlock policy summary for a security profile.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns a static NUL-terminated description string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *sec_profile_landlock_desc(kira_sec_profile_t profile) {
    switch (profile) {
        case KIRA_PROFILE_GAMING:
            return "RO /usr,/lib + RW /dev/dri & shader-cache";
        case KIRA_PROFILE_NETWORK:
            return "RO /usr,/lib + Landlock-V4 TCP network-socket capability";
        case KIRA_PROFILE_PWA:
            return "RO /usr,/lib,/etc/ssl,/usr/share + RW /var/lib/kira/pwa + Landlock-V4 TCP ports 80,443,53";
        case KIRA_PROFILE_WORKER:
            return "Empty Landlock-V6 ruleset (zero FS/net access, IPC scoped)";
        case KIRA_PROFILE_STRICT:
        default:
            return "RO /usr,/lib confinement (no DRI, no network)";
    }
}

/*
 * Return a human-readable network capability summary for a security profile.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns a static NUL-terminated network capability string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *sec_profile_network_cap(kira_sec_profile_t profile) {
    switch (profile) {
        case KIRA_PROFILE_NETWORK:
            return "AF_INET/AF_INET6+TCP/UDP (Landlock-V4 ports 80,443,53)";
        case KIRA_PROFILE_PWA:
            return "AF_INET/AF_INET6+TCP/UDP outbound (Landlock-V4 ports 80,443,53, no inbound listen)";
        case KIRA_PROFILE_GAMING:
            return "outbound-only (inbound bind/listen/accept denied)";
        case KIRA_PROFILE_WORKER:
            return "disabled (BlastDoor SECCOMP_RET_KILL_PROCESS allowlist)";
        case KIRA_PROFILE_STRICT:
        default:
            return "disabled";
    }
}

/*
 * Return the target Landlock ABI version required by a security profile.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns KIRA_LL_ABI_V6, KIRA_LL_ABI_V4, or KIRA_LL_ABI_V3.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint32_t sec_profile_landlock_abi(kira_sec_profile_t profile) {
    if (profile == KIRA_PROFILE_WORKER) {
        return KIRA_LL_ABI_V6;
    }
    return (profile == KIRA_PROFILE_NETWORK || profile == KIRA_PROFILE_PWA)
               ? KIRA_LL_ABI_V4
               : KIRA_LL_ABI_V3;
}

/*
 * Return a human-readable workload description for a security profile.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns a static NUL-terminated workload description string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *sec_profile_workload_desc(kira_sec_profile_t profile) {
    switch (profile) {
        case KIRA_PROFILE_GAMING:
            return "Hardware-accelerated Vulkan/DRI and Proton/DXVK/VKD3D gaming workloads with shader-cache RW access and blocked inbound server sockets";
        case KIRA_PROFILE_NETWORK:
            return "Networked Linux apps and API clients with Landlock-V4 TCP connect policy (ports 80, 443, 53) and blocked kernel-escape/keyring syscalls";
        case KIRA_PROFILE_PWA:
            return "Isolated Chromium Ozone PWAs with RW /var/lib/kira/pwa, RO /etc/ssl & /usr/share, Landlock-V4 TCP connect (ports 80, 443, 53), and blocked server-socket/keyring/io_uring syscalls";
        case KIRA_PROFILE_WORKER:
            return "BlastDoor untrusted worker isolation (PR_SET_DUMPABLE=0, PR_SET_MDWE, empty Landlock-V6 ruleset, strict SECCOMP_RET_KILL_PROCESS allowlist)";
        case KIRA_PROFILE_STRICT:
        default:
            return "Default air-gapped confinement for untrusted CLI tools, native ELF64 utilities, and .kira bundles (no DRI, no network)";
    }
}

/*
 * Detect executable/package container format from the first 64 bytes of a regular file.
 *
 * Contract:
 *   requires:   path == NULL || path is NUL-terminated; read_out == NULL || writable.
 *   ensures:    Opens path with O_RDONLY | O_NOFOLLOW | O_CLOEXEC, verifies S_ISREG,
 *               reads up to 64 bytes, sets *read_out when non-NULL, and returns
 *               the detected kira_app_fmt_t (or KIRA_RUN_FMT_UNKNOWN on error/symlink).
 *   terminates: Always terminates in O(1) I/O (bounded 64-byte header read).
 *   effects:    Read-only file open/fstat/read on path; mutates *read_out if non-NULL.
 */
static kira_app_fmt_t detect_format(const char *path, size_t *read_out) {
    if (!path || path[0] == '\0') {
        if (read_out) *read_out = 0U;
        return KIRA_RUN_FMT_UNKNOWN;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (read_out) *read_out = 0U;
        return KIRA_RUN_FMT_UNKNOWN;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        if (read_out) *read_out = 0U;
        return KIRA_RUN_FMT_UNKNOWN;
    }
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    size_t n = 0U;
    while (n < sizeof(buf)) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (read_out) *read_out = n;

    if (n >= 4 && buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') return KIRA_RUN_FMT_LINUX_ELF64;
    if (n >= 2 && buf[0] == 'M'  && buf[1] == 'Z') return KIRA_RUN_FMT_WIN_PE64;
    if (n >= 4 && buf[0] == 'P'  && buf[1] == 'K' && buf[2] == 0x03 && buf[3] == 0x04) {
        kira_apk_info_t apk_info;
        if (kira_apk_inspect(path, &apk_info) == KIRA_APK_OK &&
            apk_info.valid_zip && apk_info.has_manifest) {
            return KIRA_RUN_FMT_ANDROID_APK;
        }
        return KIRA_RUN_FMT_UNKNOWN;
    }
    if (n >= 4 && buf[0] == 'K'  && buf[1] == 'I' && buf[2] == 'R'  && buf[3] == 'A') return KIRA_RUN_FMT_KIRA_BUNDLE;
    return KIRA_RUN_FMT_UNKNOWN;
}

/*
 * Map a kira_app_fmt_t enum to a human-readable execution pipeline label.
 *
 * Contract:
 *   requires:   fmt is a valid kira_app_fmt_t value.
 *   ensures:    Returns a static NUL-terminated label string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *fmt_name(kira_app_fmt_t fmt) {
    switch (fmt) {
        case KIRA_RUN_FMT_WIN_PE64:     return "Windows PE32+ (.exe) -> Proton/DXVK Vulkan Pipeline";
        case KIRA_RUN_FMT_LINUX_ELF64:  return "Linux ELF64 -> KiraOS Live Landlock + seccomp-BPF Sandbox";
        case KIRA_RUN_FMT_ANDROID_APK:  return "Android APK -> Waydroid/ART Binder Bridge";
        case KIRA_RUN_FMT_KIRA_BUNDLE:  return "Native .kira App -> Immutable Seccomp Sandbox";
        case KIRA_RUN_FMT_CHROMIUM_PWA: return "Chromium PWA -> Isolated Chromium Ozone Sandbox";
        default:                    return "Unknown Format";
    }
}

/*
 * Print a NUL-terminated string as an RFC 8259 JSON-escaped string literal to stdout.
 *
 * Contract:
 *   requires:   s == NULL || NUL-terminated.
 *   ensures:    Writes quoted and escaped JSON string (or "") to stdout.
 *   terminates: Always terminates in O(strlen(s)) time.
 *   effects:    Writes to stdout.
 */
static void print_json_string(const char *s) {
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            switch (*p) {
                case '"':  fputs("\\\"", stdout); break;
                case '\\': fputs("\\\\", stdout); break;
                case '\b': fputs("\\b", stdout);  break;
                case '\f': fputs("\\f", stdout);  break;
                case '\n': fputs("\\n", stdout);  break;
                case '\r': fputs("\\r", stdout);  break;
                case '\t': fputs("\\t", stdout);  break;
                default:
                    if (*p < 0x20) {
                        printf("\\u%04x", (unsigned int)*p);
                    } else {
                        putchar((int)*p);
                    }
                    break;
            }
        }
    }
    putchar('"');
}

/*
 * Check case-insensitively whether path ends with suffix ext.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated; ext == NULL || NUL-terminated.
 *   ensures:    Returns true iff both are non-NULL and path ends with ext (ASCII case-insensitive).
 *   terminates: Always terminates in O(strlen(path) + strlen(ext)) time.
 *   effects:    Pure; no side effects.
 */
static bool has_ext_ci(const char *path, const char *ext) {
    if (!path || !ext) return false;
    size_t plen = strlen(path);
    size_t elen = strlen(ext);
    if (plen < elen) return false;
    const char *tail = path + (plen - elen);
    for (size_t i = 0; i < elen; ++i) {
        if (tolower((unsigned char)tail[i]) != tolower((unsigned char)ext[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Check whether DXVK libraries or configuration are detected in the gaming environment.
 *
 * Contract:
 *   requires:   genv == NULL || points to a valid kira_gaming_env_t.
 *   ensures:    Returns true if genv != NULL and DXVK is detected via probe or filesystem; else false.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read of genv and static filesystem/env state.
 */
static bool detect_dxvk_available(const kira_gaming_env_t *genv) {
    if (genv && genv->tools.has_proton) return true;
    static const char *const paths[] = {
        "/usr/share/dxvk",
        "/usr/lib/dxvk",
        "/usr/lib64/dxvk",
        "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/dxgi.dll",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        if (access(paths[i], F_OK) == 0) return true;
    }
    return false;
}

/*
 * Check whether VKD3D-Proton is detected in the gaming environment.
 *
 * Contract:
 *   requires:   genv == NULL || points to a valid kira_gaming_env_t.
 *   ensures:    Returns true if genv != NULL and VKD3D is detected; else false.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read of genv.
 */
static bool detect_vkd3d_available(const kira_gaming_env_t *genv) {
    if (genv && genv->tools.has_proton) return true;
    static const char *const paths[] = {
        "/usr/share/vkd3d-proton",
        "/usr/lib/vkd3d-proton",
        "/usr/lib64/vkd3d-proton",
        "/usr/lib/x86_64-linux-gnu/libvkd3d.so.1",
        "/usr/lib/libvkd3d.so.1",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        if (access(paths[i], F_OK) == 0) return true;
    }
    return false;
}

/*
 * Read /proc/sys/vm/max_map_count as a base-10 long integer.
 *
 * Contract:
 *   requires:   out != NULL.
 *   ensures:    Returns 0 and sets *out on valid parse; returns -1 on open/read/parse failure.
 *   terminates: Always terminates in O(1) bounded 64-byte read.
 *   effects:    Read-only open/read/close of /proc/sys/vm/max_map_count; mutates *out.
 */
static int read_vm_max_map_count(long *out) {
    if (!out) return -1;
    int fd = open("/proc/sys/vm/max_map_count", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[64];
    ssize_t n = 0;
    do {
        n = read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    errno = 0;
    char *end = NULL;
    long val = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || val < 0) return -1;
    *out = val;
    return 0;
}

/*
 * Parse a gaming renderer mode string (auto, dxvk, wined3d).
 *
 * Contract:
 *   requires:   mode == NULL || NUL-terminated; out_mode == NULL || writable.
 *   ensures:    Returns 0 and sets *out_mode to canonical literal on valid mode; else -1.
 *   terminates: Always terminates in O(1) bounded string comparisons.
 *   effects:    Mutates *out_mode on success; no I/O.
 */
static int parse_game_renderer_mode(const char *mode, const char **out_mode) {
    if (!mode || !out_mode) return -1;
    if (strcmp(mode, "auto") == 0) {
        *out_mode = "auto";
        return 0;
    }
    if (strcmp(mode, "dxvk") == 0) {
        *out_mode = "dxvk";
        return 0;
    }
    if (strcmp(mode, "wined3d") == 0) {
        *out_mode = "wined3d";
        return 0;
    }
    return -1;
}

/*
 * Select effective Windows Direct3D translation renderer (DXVK vs WineD3D).
 *
 * Contract:
 *   requires:   mode == NULL || NUL-terminated; out_use_wined3d/out_dxvk_async == NULL || writable.
 *   ensures:    Resolves renderer string and sets *out_use_wined3d and *out_dxvk_async if non-NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_use_wined3d and *out_dxvk_async when non-NULL.
 */
static const char *kira_run_select_game_renderer(const char *mode,
                                                 bool has_hw_vulkan,
                                                 bool *out_use_wined3d,
                                                 bool *out_dxvk_async) {
    bool use_wined3d = false;
    bool dxvk_async = false;
    const char *resolved = "dxvk";

    if (mode && strcmp(mode, "dxvk") == 0) {
        use_wined3d = false;
        dxvk_async = true;
        resolved = "dxvk";
    } else if (mode && strcmp(mode, "wined3d") == 0) {
        use_wined3d = true;
        dxvk_async = false;
        resolved = "wined3d";
    } else {
        /* auto (default): DXVK only when real hardware Vulkan is present; OpenGL WineD3D fallback otherwise */
        if (has_hw_vulkan) {
            use_wined3d = false;
            dxvk_async = true;
            resolved = "dxvk";
        } else {
            use_wined3d = true;
            dxvk_async = false;
            resolved = "wined3d";
        }
    }

    if (out_use_wined3d) *out_use_wined3d = use_wined3d;
    if (out_dxvk_async) *out_dxvk_async = dxvk_async;
    return resolved;
}

/*
 * Return a human-readable label for the selected gaming renderer.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns static WineD3D fallback label if use_wined3d is true, else DXVK label.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *kira_run_game_renderer_label(bool use_wined3d) {
    return use_wined3d
        ? "PROTON_USE_WINED3D=1 (OpenGL fallback)"
        : "DXVK + DXVK_ASYNC=1";
}

/*
 * Parse a comma-separated list of positive PIDs into out_pids.
 *
 * Contract:
 *   requires:   csv == NULL || NUL-terminated; out_pids == NULL || capacity >= max_pids.
 *   ensures:    Parses valid positive PIDs up to max_pids, skipping invalid/duplicate entries; returns count.
 *   terminates: Always terminates in O(strlen(csv)) time.
 *   effects:    Mutates out_pids[0..count-1].
 */
static size_t kira_gamemode_parse_pid_csv(const char *csv,
                                          pid_t *out_pids,
                                          size_t max_pids) {
    if (!csv || csv[0] == '\0' || !out_pids || max_pids == 0U) return 0U;

    pid_t self_pid = getpid();
    pid_t parent_pid = getppid();
    size_t count = 0U;
    const char *p = csv;

    while (*p != '\0' && count < max_pids) {
        while (*p == ' ' || *p == '\t' || *p == ',') ++p;
        if (*p == '\0') break;

        const char *tok_start = p;
        while (*p != '\0' && *p != ',') ++p;
        const char *tok_end = p;
        while (tok_end > tok_start && (tok_end[-1] == ' ' || tok_end[-1] == '\t')) {
            --tok_end;
        }
        size_t tok_len = (size_t)(tok_end - tok_start);
        if (tok_len == 0U || tok_len >= 20U) continue;

        bool digits_only = true;
        for (size_t i = 0U; i < tok_len; ++i) {
            if (!isdigit((unsigned char)tok_start[i])) {
                digits_only = false;
                break;
            }
        }
        if (!digits_only) continue;

        char num_buf[24];
        memcpy(num_buf, tok_start, tok_len);
        num_buf[tok_len] = '\0';

        errno = 0;
        char *endp = NULL;
        long long val = strtoll(num_buf, &endp, 10);
        if (errno != 0 || !endp || *endp != '\0') continue;
        if (val <= 1LL || val > (long long)INT32_MAX) continue;

        pid_t candidate = (pid_t)val;
        if (candidate <= 1 || candidate == self_pid || candidate == parent_pid) continue;

        bool duplicate = false;
        for (size_t i = 0U; i < count; ++i) {
            if (out_pids[i] == candidate) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;

        out_pids[count++] = candidate;
    }

    return count;
}

/*
 * Send SIGSTOP to valid background PIDs parsed from csv and record suspended PIDs.
 *
 * Contract:
 *   requires:   csv == NULL || NUL-terminated; out_suspended == NULL || capacity >= max_suspended.
 *   ensures:    Sends SIGSTOP to each valid PID != getpid()/getppid() and returns count recorded.
 *   terminates: Always terminates in O(min(strlen(csv), max_suspended)) time.
 *   effects:    Sends SIGSTOP signals via kill(); mutates out_suspended.
 */
static size_t kira_gamemode_suspend_pids(const char *csv,
                                         pid_t *out_suspended,
                                         size_t max_suspended) {
    if (!out_suspended || max_suspended == 0U) return 0U;
    const char *src_csv = (csv && csv[0] != '\0') ? csv : getenv("KIRA_GAMEMODE_SUSPEND_PIDS");
    if (!src_csv || src_csv[0] == '\0') return 0U;

    size_t limit = max_suspended < KIRA_GAMEMODE_MAX_SUSPEND_PIDS
                       ? max_suspended
                       : KIRA_GAMEMODE_MAX_SUSPEND_PIDS;
    pid_t candidates[KIRA_GAMEMODE_MAX_SUSPEND_PIDS];
    size_t candidate_count = kira_gamemode_parse_pid_csv(src_csv, candidates, limit);
    if (candidate_count == 0U) return 0U;

    pid_t self_pid = getpid();
    pid_t parent_pid = getppid();
    size_t suspended = 0U;

    for (size_t i = 0U; i < candidate_count; ++i) {
        pid_t target_pid = candidates[i];
        if (target_pid <= 1 || target_pid == self_pid || target_pid == parent_pid) continue;
        if (kill(target_pid, SIGSTOP) == 0) {
            out_suspended[suspended++] = target_pid;
        }
    }
    return suspended;
}

/*
 * Send SIGCONT to each positive PID in suspended[0..count-1].
 *
 * Contract:
 *   requires:   suspended == NULL || array of count pid_t elements.
 *   ensures:    Sends SIGCONT to each valid PID > 1 and returns number of successful signals.
 *   terminates: Always terminates in O(count) time.
 *   effects:    Sends SIGCONT signals via kill().
 */
static size_t kira_gamemode_resume_pids(const pid_t *suspended, size_t count) {
    if (!suspended || count == 0U) return 0U;

    pid_t self_pid = getpid();
    pid_t parent_pid = getppid();
    size_t resumed = 0U;

    for (size_t i = 0U; i < count; ++i) {
        pid_t target_pid = suspended[i];
        if (target_pid <= 1 || target_pid == self_pid || target_pid == parent_pid) continue;
        if (kill(target_pid, SIGCONT) == 0) {
            ++resumed;
        }
    }
    return resumed;
}

/*
 * Probe and print the Proton/Wine/Vulkan/DXVK/gamemode gaming environment.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Allocates workspace, probes gaming environment, prints text or JSON, and returns 0 or 1.
 *   terminates: Always terminates in bounded time.
 *   effects:    Heap allocation, environment/sysfs probing, and stdout output.
 */
__attribute__((noinline)) static int cmd_gaming_env(bool as_json) {
    kira_gaming_env_t *genv_ptr = (kira_gaming_env_t *)calloc(1U, sizeof(*genv_ptr));
    if (!genv_ptr) return 1;
    #define genv (*genv_ptr)
    kira_gaming_detect(NULL, &genv);
    bool has_dxvk = detect_dxvk_available(&genv);
    bool has_vkd3d = detect_vkd3d_available(&genv);
    long vm_max_map_count = -1;
    bool gaming_map_count_ok = (read_vm_max_map_count(&vm_max_map_count) == 0 &&
                                vm_max_map_count >= KIRA_GAMING_MAP_COUNT_MIN);
    int has_futex_waitv = kira_gaming_probe_futex_waitv();
    int has_dev_ntsync = (access("/dev/ntsync", F_OK) == 0) ? 1 : 0;
    const char *sync_backend =
        kira_gaming_sync_backend_name(kira_gaming_select_sync_backend(has_dev_ntsync, has_futex_waitv));
    bool use_wined3d = false;
    bool dxvk_async = false;
    const char *resolved_renderer =
        kira_run_select_game_renderer(g_game_renderer_mode, genv.has_hw_vulkan, &use_wined3d, &dxvk_async);
    const char *renderer_label = kira_run_game_renderer_label(use_wined3d);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"gpu_count\": %zu,\n", genv.gpu_count);
        printf("  \"vulkan_icds\": %zu,\n", genv.icd_count);
        printf("  \"has_vulkan\": %s,\n", genv.has_vulkan ? "true" : "false");
        printf("  \"has_hw_vulkan\": %s,\n", genv.has_hw_vulkan ? "true" : "false");
        printf("  \"has_proton\": %s,\n", genv.tools.has_proton ? "true" : "false");
        printf("  \"has_wine\": %s,\n", genv.tools.has_wine ? "true" : "false");
        printf("  \"has_dxvk\": %s,\n", has_dxvk ? "true" : "false");
        printf("  \"has_vkd3d\": %s,\n", has_vkd3d ? "true" : "false");
        printf("  \"has_gamemode\": %s,\n", genv.tools.has_gamemode ? "true" : "false");
        printf("  \"vm_max_map_count\": %ld,\n", vm_max_map_count);
        printf("  \"gaming_map_count_ok\": %s,\n", gaming_map_count_ok ? "true" : "false");
        printf("  \"has_futex_waitv\": %s,\n", has_futex_waitv ? "true" : "false");
        printf("  \"sync_backend\": ");
        print_json_string(sync_backend);
        printf(",\n");
        printf("  \"renderer_mode\": ");
        print_json_string(g_game_renderer_mode);
        printf(",\n");
        printf("  \"resolved_renderer\": ");
        print_json_string(resolved_renderer);
        printf(",\n");
        printf("  \"renderer_label\": ");
        print_json_string(renderer_label);
        printf(",\n");
        printf("  \"proton_use_wined3d\": %s,\n", use_wined3d ? "true" : "false");
        printf("  \"dxvk_async\": %s\n", dxvk_async ? "true" : "false");
        printf("}\n");
        free(genv_ptr);
        return 0;
    }

    printf("[kira-run] KiraOS Gaming Environment (v%s)\n", KIRA_RUN_VERSION);
    printf("  GPU Count   : %zu\n", genv.gpu_count);
    printf("  Vulkan ICDs : %zu (vulkan=%s, hw_vulkan=%s)\n",
           genv.icd_count,
           genv.has_vulkan ? "yes" : "no",
           genv.has_hw_vulkan ? "yes" : "no");
    if (genv.tools.has_proton && genv.tools.proton_path[0]) {
        printf("  Proton      : available (%s)\n", genv.tools.proton_path);
    } else {
        printf("  Proton      : %s\n", genv.tools.has_proton ? "available" : "unavailable");
    }
    printf("  Wine        : %s\n", genv.tools.has_wine ? "available" : "unavailable");
    printf("  DXVK        : %s\n", has_dxvk ? "available" : "unavailable");
    printf("  VKD3D       : %s\n", has_vkd3d ? "available" : "unavailable");
    printf("  GameMode    : %s\n", genv.tools.has_gamemode ? "available" : "unavailable");
    printf("  Map Count   : %ld (gaming_ok=%s, recommended>=%ld)\n",
           vm_max_map_count, gaming_map_count_ok ? "yes" : "no", KIRA_GAMING_MAP_COUNT_MIN);
    printf("  Futex Waitv : %s (sync_backend=%s)\n",
           has_futex_waitv ? "available" : "unavailable",
           sync_backend);
    printf("  Renderer    : %s (mode=%s, resolved=%s, PROTON_USE_WINED3D=%d, DXVK_ASYNC=%d)\n",
           renderer_label,
           g_game_renderer_mode,
           resolved_renderer,
           use_wined3d ? 1 : 0,
           dxvk_async ? 1 : 0);
    #undef genv
    free(genv_ptr);
    return 0;
}

/*
 * Infer execution container format from URI scheme, extension, or file magic.
 *
 * Contract:
 *   requires:   target == NULL || NUL-terminated; method_out == NULL || writable.
 *   ensures:    Returns detected kira_app_fmt_t and optionally sets *method_out.
 *   terminates: Always terminates in O(1) bounded inspection.
 *   effects:    Read-only file open/read on target when magic inspection is needed; mutates *method_out.
 */
static kira_app_fmt_t detect_plan_format(const char *target, const char **method_out) {
    if (!target || target[0] == '\0') {
        if (method_out) *method_out = "default";
        return KIRA_RUN_FMT_LINUX_ELF64;
    }
    if (strncmp(target, "https://", 8) == 0) {
        if (method_out) *method_out = "url-scheme";
        return KIRA_RUN_FMT_CHROMIUM_PWA;
    }
    if (access(target, R_OK) == 0) {
        kira_app_fmt_t magic_fmt = detect_format(target, NULL);
        if (magic_fmt != KIRA_RUN_FMT_UNKNOWN) {
            if (method_out) *method_out = "magic-bytes";
            return magic_fmt;
        }
    }
    if (has_ext_ci(target, ".exe") || has_ext_ci(target, ".msi")) {
        if (method_out) *method_out = "extension";
        return KIRA_RUN_FMT_WIN_PE64;
    }
    if (has_ext_ci(target, ".apk") || has_ext_ci(target, ".aab")) {
        if (method_out) *method_out = "extension";
        return KIRA_RUN_FMT_ANDROID_APK;
    }
    if (has_ext_ci(target, ".kira")) {
        if (method_out) *method_out = "extension";
        return KIRA_RUN_FMT_KIRA_BUNDLE;
    }
    if (method_out) *method_out = "default";
    return KIRA_RUN_FMT_LINUX_ELF64;
}

/*
 * Build and print a dry-run execution plan for target under the given profile and limits.
 *
 * Contract:
 *   requires:   target == NULL || NUL-terminated; limits == NULL || points to valid kira_rlimits_t.
 *   ensures:    Validates target, constructs format-specific sandbox plan, prints text or JSON, returns 0 or 1.
 *   terminates: Always terminates in bounded time.
 *   effects:    Heap allocation, read-only filesystem/env probing, and stdout/stderr output.
 */
__attribute__((noinline)) static int cmd_plan(const char *target, kira_sec_profile_t profile,
                    const kira_rlimits_t *limits, bool as_json) {
    const char *method = "default";
    kira_app_fmt_t fmt = detect_plan_format(target, &method);

    const char *format_str = "Linux ELF64";
    const char *runtime_str = "Native Landlock+Seccomp";
    const char *sandbox_str = "Landlock-V3+Seccomp-BPF";
    static const char *const win_env[] = {
        "WINEESYNC=1",
        "WINEFSYNC=1",
        "VKD3D_CONFIG=dxr",
        "PROTON_ENABLE_NVAPI=1"
    };
    static const char *const apk_env[] = {
        "WAYDROID_SESSION=1",
        "ANDROID_ART_APEX=1",
        "XDG_SESSION_TYPE=wayland"
    };
    static const char *const pwa_env[] = {
        "OZONE_PLATFORM=wayland",
        "CHROME_USER_DATA_DIR=/var/lib/kira/pwa"
    };
    static const char *const elf_env[] = {
        "KIRA_SANDBOX=1",
        "KIRA_LANDLOCK_ABI=3"
    };

    kira_gaming_env_t *plan_genv_ptr = (kira_gaming_env_t *)calloc(1U, sizeof(*plan_genv_ptr));
    if (!plan_genv_ptr) return 1;
    #define plan_genv (*plan_genv_ptr)
    kira_gaming_detect(NULL, &plan_genv);
    bool plan_use_wined3d = false;
    bool plan_dxvk_async = false;
    const char *plan_resolved_renderer =
        kira_run_select_game_renderer(g_game_renderer_mode, plan_genv.has_hw_vulkan,
                                      &plan_use_wined3d, &plan_dxvk_async);
    const char *plan_renderer_label = kira_run_game_renderer_label(plan_use_wined3d);

    char (*win_env_storage)[KIRA_WINE_PATH_MAX + 32U] =
        (char (*)[KIRA_WINE_PATH_MAX + 32U])calloc(8U, KIRA_WINE_PATH_MAX + 32U);
    if (!win_env_storage) { free(plan_genv_ptr); return 1; }
    const char *win_env_resolved[8];
    size_t win_env_count = 0U;

    const char *const *env_list = elf_env;
    size_t env_count = sizeof(elf_env) / sizeof(elf_env[0]);

    switch (fmt) {
        case KIRA_RUN_FMT_WIN_PE64: {
            format_str = "Windows PE64";
            runtime_str = plan_use_wined3d
                              ? "Proton+WineD3D (OpenGL fallback)"
                              : "Proton+DXVK+VKD3D-Proton";
            sandbox_str = "Landlock-V3+Seccomp-BPF+WinePrefix";

            const char *vkd3d_override = getenv("VKD3D_CONFIG");
            if (vkd3d_override && vkd3d_override[0] != '\0' &&
                !kira_wine_validate_env_token(vkd3d_override)) {
                fprintf(stderr, "[kira-run] Rejected unsafe VKD3D_CONFIG environment token\n");
                free(win_env_storage);
                free(plan_genv_ptr);
                return 1;
            }
            const char *dxvk_hud = getenv("DXVK_HUD");
            if (dxvk_hud && dxvk_hud[0] != '\0' &&
                !kira_wine_validate_env_token(dxvk_hud)) {
                fprintf(stderr, "[kira-run] Rejected unsafe DXVK_HUD environment token\n");
                free(win_env_storage);
                free(plan_genv_ptr);
                return 1;
            }
            const char *wineprefix = getenv("WINEPREFIX");
            if (wineprefix && wineprefix[0] != '\0' &&
                !kira_wine_validate_env_token(wineprefix)) {
                fprintf(stderr, "[kira-run] Rejected unsafe WINEPREFIX environment token\n");
                free(win_env_storage);
                free(plan_genv_ptr);
                return 1;
            }

            for (size_t i = 0; i < sizeof(win_env) / sizeof(win_env[0]); ++i) {
                const char *entry = win_env[i];
                if (strncmp(entry, "VKD3D_CONFIG=", 13) == 0 &&
                    vkd3d_override && vkd3d_override[0] != '\0') {
                    int wn = snprintf(win_env_storage[win_env_count],
                                      sizeof(win_env_storage[win_env_count]),
                                      "VKD3D_CONFIG=%s", vkd3d_override);
                    if (wn < 0 || (size_t)wn >= sizeof(win_env_storage[win_env_count])) {
                        fprintf(stderr, "[kira-run] VKD3D_CONFIG token too long\n");
                        free(win_env_storage);
                        free(plan_genv_ptr);
                        return 1;
                    }
                    entry = win_env_storage[win_env_count];
                }
                const char *eq = strchr(entry, '=');
                if (!eq || !kira_wine_validate_env_token(eq + 1)) {
                    fprintf(stderr, "[kira-run] Rejected unsafe Wine/Proton environment token\n");
                    free(win_env_storage);
                    free(plan_genv_ptr);
                    return 1;
                }
                win_env_resolved[win_env_count++] = entry;
            }

            if (dxvk_hud && dxvk_hud[0] != '\0') {
                int wn = snprintf(win_env_storage[win_env_count],
                                  sizeof(win_env_storage[win_env_count]),
                                  "DXVK_HUD=%s", dxvk_hud);
                if (wn < 0 || (size_t)wn >= sizeof(win_env_storage[win_env_count])) {
                    fprintf(stderr, "[kira-run] DXVK_HUD token too long\n");
                    free(win_env_storage);
                    free(plan_genv_ptr);
                    return 1;
                }
                win_env_resolved[win_env_count] = win_env_storage[win_env_count];
                win_env_count++;
            }
            if (wineprefix && wineprefix[0] != '\0') {
                int wn = snprintf(win_env_storage[win_env_count],
                                  sizeof(win_env_storage[win_env_count]),
                                  "WINEPREFIX=%s", wineprefix);
                if (wn < 0 || (size_t)wn >= sizeof(win_env_storage[win_env_count])) {
                    fprintf(stderr, "[kira-run] WINEPREFIX token too long\n");
                    free(win_env_storage);
                    free(plan_genv_ptr);
                    return 1;
                }
                win_env_resolved[win_env_count] = win_env_storage[win_env_count];
                win_env_count++;
            }

            win_env_resolved[win_env_count++] =
                plan_use_wined3d ? "PROTON_USE_WINED3D=1" : "PROTON_USE_WINED3D=0";
            win_env_resolved[win_env_count++] =
                plan_dxvk_async ? "DXVK_ASYNC=1" : "DXVK_ASYNC=0";

            env_list = win_env_resolved;
            env_count = win_env_count;
            break;
        }
        case KIRA_RUN_FMT_ANDROID_APK:
            format_str = "Android APK";
            runtime_str = "Waydroid+ART";
            sandbox_str = "LXC+Binder+SELinux";
            env_list = apk_env;
            env_count = sizeof(apk_env) / sizeof(apk_env[0]);
            break;
        case KIRA_RUN_FMT_CHROMIUM_PWA:
            format_str = "Chromium PWA";
            runtime_str = "Chromium Ozone";
            sandbox_str = "Chromium-SiteIsolation+Seccomp-BPF";
            env_list = pwa_env;
            env_count = sizeof(pwa_env) / sizeof(pwa_env[0]);
            break;
        case KIRA_RUN_FMT_KIRA_BUNDLE:
            format_str = "KiraOS Bundle";
            runtime_str = "Native Landlock+Seccomp";
            sandbox_str = "Immutable-Landlock-V3+Seccomp-BPF";
            env_list = elf_env;
            env_count = sizeof(elf_env) / sizeof(elf_env[0]);
            break;
        case KIRA_RUN_FMT_LINUX_ELF64:
        default:
            format_str = "Linux ELF64";
            runtime_str = "Native Landlock+Seccomp";
            sandbox_str = "Landlock-V3+Seccomp-BPF";
            env_list = elf_env;
            env_count = sizeof(elf_env) / sizeof(elf_env[0]);
            break;
    }

    const char *profile_str = sec_profile_name(profile);
    uint32_t ll_abi = sec_profile_landlock_abi(profile);
    bool allow_dri = (profile == KIRA_PROFILE_GAMING);
    bool allow_shader_cache = (profile == KIRA_PROFILE_GAMING);
    bool allow_network = (profile == KIRA_PROFILE_NETWORK || profile == KIRA_PROFILE_PWA);
    bool is_pwa_profile = (profile == KIRA_PROFILE_PWA);
    bool is_worker_profile = (profile == KIRA_PROFILE_WORKER);
    const size_t base_rule_count = is_worker_profile ? 0U : (sizeof(k_base_ll_rules) / sizeof(k_base_ll_rules[0]));
    const size_t gaming_rule_count = sizeof(k_gaming_ll_rules) / sizeof(k_gaming_ll_rules[0]);
    const size_t pwa_rule_count = sizeof(k_pwa_ll_rules) / sizeof(k_pwa_ll_rules[0]);
    const size_t base_blocked_count = sizeof(k_kernel_escape_syscalls) / sizeof(k_kernel_escape_syscalls[0]);
    const kira_run_syscall_rule_t *extra_seccomp_rules = NULL;
    const size_t extra_blocked_count = get_profile_extra_seccomp_rules(profile, &extra_seccomp_rules);
    const size_t blocked_count = base_blocked_count + extra_blocked_count;

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"target\": ");
        print_json_string(target);
        printf(",\n");
        printf("  \"profile\": ");
        print_json_string(profile_str);
        printf(",\n");
        printf("  \"format\": ");
        print_json_string(format_str);
        printf(",\n");
        printf("  \"runtime\": ");
        print_json_string(runtime_str);
        printf(",\n");
        printf("  \"sandbox\": ");
        print_json_string(sandbox_str);
        printf(",\n");
        printf("  \"detection\": ");
        print_json_string(method);
        printf(",\n");
        printf("  \"renderer_mode\": ");
        print_json_string(g_game_renderer_mode);
        printf(",\n");
        printf("  \"resolved_renderer\": ");
        print_json_string(plan_resolved_renderer);
        printf(",\n");
        printf("  \"renderer_label\": ");
        print_json_string(plan_renderer_label);
        printf(",\n");
        printf("  \"proton_use_wined3d\": %s,\n", plan_use_wined3d ? "true" : "false");
        printf("  \"dxvk_async\": %s,\n", plan_dxvk_async ? "true" : "false");
        printf("  \"landlock\": {\n");
        printf("    \"abi\": %u,\n", ll_abi);
        printf("    \"confinement\": ");
        print_json_string(sec_profile_landlock_desc(profile));
        printf(",\n");
        printf("    \"dri_access\": %s,\n", allow_dri ? "true" : "false");
        printf("    \"shader_cache_access\": %s,\n", allow_shader_cache ? "true" : "false");
        printf("    \"network_sockets\": %s,\n", allow_network ? "true" : "false");
        printf("    \"network_capability\": ");
        print_json_string(sec_profile_network_cap(profile));
        printf(",\n");
        printf("    \"allowed_paths\": [\n");
        size_t total_paths = base_rule_count +
                             (allow_dri ? gaming_rule_count : 0) +
                             (is_pwa_profile ? pwa_rule_count : 0);
        size_t emitted = 0;
        for (size_t i = 0; i < base_rule_count; ++i) {
            printf("      {\"path\": ");
            print_json_string(k_base_ll_rules[i].path);
            printf(", \"access\": ");
            print_json_string(k_base_ll_rules[i].access);
            printf("}%s\n", (++emitted < total_paths) ? "," : "");
        }
        if (allow_dri) {
            for (size_t i = 0; i < gaming_rule_count; ++i) {
                printf("      {\"path\": ");
                print_json_string(k_gaming_ll_rules[i].path);
                printf(", \"access\": ");
                print_json_string(k_gaming_ll_rules[i].access);
                printf("}%s\n", (++emitted < total_paths) ? "," : "");
            }
        }
        if (is_pwa_profile) {
            for (size_t i = 0; i < pwa_rule_count; ++i) {
                printf("      {\"path\": ");
                print_json_string(k_pwa_ll_rules[i].path);
                printf(", \"access\": ");
                print_json_string(k_pwa_ll_rules[i].access);
                printf("}%s\n", (++emitted < total_paths) ? "," : "");
            }
        }
        printf("    ]\n");
        printf("  },\n");
        printf("  \"seccomp\": {\n");
        printf("    \"profile\": ");
        print_json_string(profile_str);
        printf(",\n");
        printf("    \"mode\": \"SECCOMP_MODE_FILTER\",\n");
        printf("    \"arch_enforcement\": \"SECCOMP_RET_KILL_PROCESS\",\n");
        printf("    \"default_action\": \"%s\",\n", is_worker_profile ? "SECCOMP_RET_KILL_PROCESS" : "SECCOMP_RET_ALLOW");
        printf("    \"blocked_action\": \"%s\",\n", is_worker_profile ? "SECCOMP_RET_KILL_PROCESS" : "SECCOMP_RET_ERRNO(EPERM)");
        printf("    \"blocked_syscall_count\": %zu,\n", blocked_count);
        printf("    \"blocked_syscalls\": [");
        for (size_t i = 0; i < base_blocked_count; ++i) {
            if (i > 0) printf(", ");
            print_json_string(k_kernel_escape_syscalls[i].name);
        }
        for (size_t i = 0; i < extra_blocked_count; ++i) {
            if (base_blocked_count + i > 0) printf(", ");
            print_json_string(extra_seccomp_rules[i].name);
        }
        printf("]\n");
        printf("  },\n");
        printf("  \"rlimits\": {\n");
        if (limits && limits->mem_mb > 0) {
            unsigned long long mem_bytes = (unsigned long long)limits->mem_mb * 1024ULL * 1024ULL;
            printf("    \"mem_mb\": %llu,\n", (unsigned long long)limits->mem_mb);
            printf("    \"rlimit_as_bytes\": %llu,\n", mem_bytes);
        } else {
            printf("    \"mem_mb\": null,\n");
            printf("    \"rlimit_as_bytes\": null,\n");
        }
        if (limits && limits->cpu_sec > 0) {
            printf("    \"cpu_sec\": %llu\n", (unsigned long long)limits->cpu_sec);
        } else {
            printf("    \"cpu_sec\": null\n");
        }
        printf("  },\n");
        printf("  \"env\": [");
        for (size_t i = 0; i < env_count; ++i) {
            if (i > 0) printf(", ");
            print_json_string(env_list[i]);
        }
        printf("]\n");
        printf("}\n");
        free(win_env_storage);
        free(plan_genv_ptr);
        return 0;
    }

    printf("[kira-run] Execution Plan (v%s)\n", KIRA_RUN_VERSION);
    printf("  Target    : %s\n", target);
    printf("  Profile   : %s\n", profile_str);
    printf("  Format    : %s (detected via %s)\n", format_str, method);
    printf("  Runtime   : %s\n", runtime_str);
    printf("  Renderer  : %s (mode=%s, resolved=%s)\n",
           plan_renderer_label, g_game_renderer_mode, plan_resolved_renderer);
    printf("  Sandbox   : %s (profile=%s)\n", sandbox_str, profile_str);
    printf("  Landlock  : ABI v%u — %s\n", ll_abi, sec_profile_landlock_desc(profile));
    printf("  LL Paths  :");
    for (size_t i = 0; i < base_rule_count; ++i) {
        printf(" %s(%s)", k_base_ll_rules[i].path, k_base_ll_rules[i].access);
    }
    if (allow_dri) {
        for (size_t i = 0; i < gaming_rule_count; ++i) {
            printf(" %s(%s)", k_gaming_ll_rules[i].path, k_gaming_ll_rules[i].access);
        }
    }
    if (is_pwa_profile) {
        for (size_t i = 0; i < pwa_rule_count; ++i) {
            printf(" %s(%s)", k_pwa_ll_rules[i].path, k_pwa_ll_rules[i].access);
        }
    }
    printf("\n");
    printf("  Network   : %s\n", sec_profile_network_cap(profile));
    printf("  Seccomp   : SECCOMP_MODE_FILTER (profile=%s, EPERM on %zu syscalls:", profile_str, blocked_count);
    for (size_t i = 0; i < base_blocked_count; ++i) {
        printf("%s%s", (i == 0) ? " " : ", ", k_kernel_escape_syscalls[i].name);
    }
    for (size_t i = 0; i < extra_blocked_count; ++i) {
        printf("%s%s", (base_blocked_count + i == 0) ? " " : ", ", extra_seccomp_rules[i].name);
    }
    printf(")\n");
    if (limits && (limits->mem_mb > 0 || limits->cpu_sec > 0)) {
        printf("  Limits    :");
        if (limits->mem_mb > 0) {
            printf(" mem_mb=%llu (RLIMIT_AS=%lluB)",
                   (unsigned long long)limits->mem_mb,
                   (unsigned long long)limits->mem_mb * 1024ULL * 1024ULL);
        }
        if (limits->cpu_sec > 0) {
            printf(" cpu_sec=%llu (RLIMIT_CPU=%llus)",
                   (unsigned long long)limits->cpu_sec,
                   (unsigned long long)limits->cpu_sec);
        }
        printf("\n");
    } else {
        printf("  Limits    : uncapped (no RLIMIT_AS / RLIMIT_CPU override)\n");
    }
    printf("  Env Vars  :");
    for (size_t i = 0; i < env_count; ++i) {
        printf(" %s", env_list[i]);
    }
    printf("\n");
    free(win_env_storage);
    #undef plan_genv
    free(plan_genv_ptr);
    return 0;
}

/*
 * Validate that a PWA launch URL uses http:// or https:// with a safe host and no control chars.
 *
 * Contract:
 *   requires:   url == NULL || NUL-terminated.
 *   ensures:    Returns 0 iff url is a well-formed http/https URL within length bounds; else -1.
 *   terminates: Always terminates in O(strlen(url)) time.
 *   effects:    Pure; no side effects.
 */
static int validate_pwa_url(const char *url) {
    if (!url) return -1;
    if (kira_pwa_validate_url(url) != KIRA_PWA_OK) return -1;
    size_t len = strlen(url);
    if (len == 0 || len >= KIRA_PWA_URL_MAX) return -1;

    /* Preserve defense-in-depth rejection of shell metacharacters (allow '['/']' for IPv6 loopback) */
    static const char *const forbidden = ";|&$`()<>\\\"'*!{}^~";
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c >= 0x7F) return -1;
        if (strchr(forbidden, (int)c) != NULL) return -1;
    }
    return 0;
}

/*
 * Derive a filesystem-safe lowercase alphanumeric/hyphen slug from a PWA URL.
 *
 * Contract:
 *   requires:   url == NULL || NUL-terminated; out != NULL with cap > 0.
 *   ensures:    Writes a NUL-terminated slug of at most cap-1 bytes into out.
 *   terminates: Always terminates in O(min(strlen(url), cap)) time.
 *   effects:    Mutates out[0..cap-1].
 */
static void make_pwa_slug(const char *url, char *out, size_t cap) {
    if (!out || cap < 2) return;
    size_t w = 0;
    const char *scheme = url ? strstr(url, "://") : NULL;
    const char *p = scheme ? (scheme + 3) : (url ? url : "");
    if (strncmp(p, "[::1]", 5) == 0) {
        snprintf(out, cap, "loopback");
        return;
    }
    while (*p != '\0' && *p != '/' && *p != ':' && *p != '?' && *p != '#' && w + 1 < cap) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c)) {
            out[w++] = (char)tolower(c);
        } else if (c == '.' || c == '-') {
            if (w > 0 && out[w - 1] != '-') {
                out[w++] = '-';
            }
        }
        ++p;
    }
    while (w > 0 && out[w - 1] == '-') --w;
    if (w == 0) {
        snprintf(out, cap, "app");
    } else {
        out[w] = '\0';
    }
}

/*
 * Locate an installed Chromium or Google Chrome executable on standard system paths.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns the first executable path passing access(X_OK), or NULL if none found.
 *   terminates: Always terminates in O(1) fixed candidate checks.
 *   effects:    Read-only access(X_OK) syscalls.
 */
static const char *find_chromium_bin(void) {
    static const char *const candidates[] = {
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (access(candidates[i], X_OK) == 0) {
            return candidates[i];
        }
    }
    return NULL;
}

/*
 * Resolve the directory containing the running executable via /proc/self/exe.
 *
 * Contract:
 *   requires:   out != NULL and out_cap > 0.
 *   ensures:    Writes NUL-terminated parent directory into out and returns 0, or -1 on error.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Readlink on /proc/self/exe; mutates out[0..out_cap-1].
 */
static int resolve_self_dir(char *out, size_t out_cap) {
    if (!out || out_cap < 2) return -1;
    ssize_t len = readlink("/proc/self/exe", out, out_cap - 1);
    if (len <= 0 || (size_t)len >= out_cap - 1) return -1;
    out[len] = '\0';
    char *slash = strrchr(out, '/');
    if (!slash) return -1;
    if (slash == out) {
        out[1] = '\0';
    } else {
        *slash = '\0';
    }
    return 0;
}

/*
 * Locate the kira-ai helper binary next to self or in ./build/kira-ai.
 *
 * Contract:
 *   requires:   out != NULL and out_cap > 0.
 *   ensures:    Writes executable path into out and returns 0 if found, else -1.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Readlink/access checks; mutates out[0..out_cap-1].
 */
static int resolve_kira_ai_path(char *out, size_t out_cap) {
    if (!out || out_cap == 0) return -1;
    char self_dir[KIRA_LL_MAX_PATH_LEN];
    if (resolve_self_dir(self_dir, sizeof(self_dir)) == 0) {
        int n = snprintf(out, out_cap, "%s/kira-ai", self_dir);
        if (n > 0 && (size_t)n < out_cap && access(out, X_OK) == 0) {
            return 0;
        }
    }
    static const char *const fallbacks[] = {
        "./build/kira-ai",
        "/system/bin/kira-ai",
    };
    for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); ++i) {
        if (access(fallbacks[i], X_OK) == 0) {
            int n = snprintf(out, out_cap, "%s", fallbacks[i]);
            if (n > 0 && (size_t)n < out_cap) {
                return 0;
            }
        }
    }
    return -1;
}

/*
 * Create a temporary file from a mkstemp template and write data[0..len-1] to it.
 *
 * Contract:
 *   requires:   tmpl != NULL; data == NULL || readable for len bytes; path_out != NULL and path_cap > 0.
 *   ensures:    Creates, writes, and closes temp file, copying its path to path_out; returns 0 or -1.
 *   terminates: Always terminates in O(len) I/O.
 *   effects:    Creates temporary file on filesystem; mutates path_out.
 */
static int write_temp_fixture(const char *tmpl, const uint8_t *data, size_t len,
                              char *path_out, size_t path_cap) {
    if (!tmpl || !data || !path_out || path_cap == 0) return -1;
    int n = snprintf(path_out, path_cap, "%s", tmpl);
    if (n < 0 || (size_t)n >= path_cap) return -1;

    int fd = mkstemp(path_out);
    if (fd < 0) return -1;

    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(path_out);
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        unlink(path_out);
        return -1;
    }
    return 0;
}

/*
 * Populate a Landlock ruleset for the given kira_sec_profile_t.
 *
 * Contract:
 *   requires:   rs != NULL.
 *   ensures:    Initializes rs and populates FS/network rules for profile; returns 0 or -1.
 *   terminates: Always terminates in O(1) bounded rule insertions.
 *   effects:    Mutates *rs; reads HOME/XDG_CACHE_HOME environment variables.
 */
__attribute__((noinline)) static int build_profile_app_ruleset(kira_sec_profile_t profile, kira_ll_ruleset_t *rs) {
    if (!rs) return -1;
    uint32_t target_abi = sec_profile_landlock_abi(profile);
    if (g_net_profile != KIRA_NET_PROFILE_UNSET &&
        profile != KIRA_PROFILE_WORKER &&
        target_abi < KIRA_LL_ABI_V4) {
        target_abi = KIRA_LL_ABI_V4;
    }
    if (kira_ll_ruleset_init_at(rs, target_abi) != KIRA_LL_OK || !rs->valid) return -1;

    if (profile == KIRA_PROFILE_WORKER) {
        if (kira_ll_ruleset_set_scope(rs, KIRA_LL_ABI_V6_SCOPE_MASK) != KIRA_LL_OK) {
            return -1;
        }
        return 0;
    }

    for (size_t i = 0; i < sizeof(k_base_ll_rules) / sizeof(k_base_ll_rules[0]); ++i) {
        if (kira_ll_add_path_rule(rs, k_base_ll_rules[i].path, k_base_ll_rules[i].rights) != KIRA_LL_OK) {
            return -1;
        }
    }

    if (profile == KIRA_PROFILE_GAMING) {
        for (size_t i = 0; i < sizeof(k_gaming_ll_rules) / sizeof(k_gaming_ll_rules[0]); ++i) {
            if (kira_ll_add_path_rule(rs, k_gaming_ll_rules[i].path, k_gaming_ll_rules[i].rights) != KIRA_LL_OK) {
                return -1;
            }
        }
    } else if (profile == KIRA_PROFILE_NETWORK) {
        if (kira_ll_add_net_rule(rs, 443, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) return -1;
        if (kira_ll_add_net_rule(rs, 80,  KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) return -1;
        if (kira_ll_add_net_rule(rs, 53,  KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) return -1;
    } else if (profile == KIRA_PROFILE_PWA) {
        for (size_t i = 0; i < sizeof(k_pwa_ll_rules) / sizeof(k_pwa_ll_rules[0]); ++i) {
            if (kira_ll_add_path_rule(rs, k_pwa_ll_rules[i].path, k_pwa_ll_rules[i].rights) != KIRA_LL_OK) {
                return -1;
            }
        }
        if (kira_ll_add_net_rule(rs, 443, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) return -1;
        if (kira_ll_add_net_rule(rs, 80,  KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) return -1;
        if (kira_ll_add_net_rule(rs, 53,  KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_OK) return -1;
    }

    if (g_net_profile != KIRA_NET_PROFILE_UNSET) {
        const kira_ll_tcp_rule_t *tcp_rules = NULL;
        size_t tcp_count = get_net_profile_tcp_rules(g_net_profile, &tcp_rules);
        uint64_t capsule_net_mask = 0ULL;
        if (kira_ll_build_capsule_tcp_policy(tcp_rules, tcp_count,
                                             (int)rs->abi_version,
                                             &capsule_net_mask) != KIRA_LL_OK) {
            return -1;
        }
        rs->net_rule_count = 0U;
        if (g_net_profile == KIRA_NET_PROFILE_OFFLINE) {
            rs->handled_net = KIRA_LL_ABI_V4_NET_MASK;
        } else {
            rs->handled_net = capsule_net_mask;
            for (size_t i = 0; i < tcp_count; ++i) {
                uint64_t rights = 0ULL;
                if (tcp_rules[i].allow_connect) rights |= KIRA_LL_NET_CONNECT_TCP;
                if (tcp_rules[i].allow_bind)    rights |= KIRA_LL_NET_BIND_TCP;
                if (kira_ll_add_net_rule(rs, tcp_rules[i].port, rights) != KIRA_LL_OK) {
                    return -1;
                }
            }
        }
    }

    const char *env_sandbox = getenv("KIRA_APP_SANDBOX");
    if (env_sandbox && env_sandbox[0] == '/') {
        if (strstr(env_sandbox, "..") != NULL) return -1;
        char norm_sb[KIRA_LL_MAX_PATH_LEN];
        size_t ni = 0U;
        const char *sp = env_sandbox;
        while (*sp) {
            while (*sp == '/') sp++;
            if (!*sp) break;
            const char *seg = sp;
            while (*sp && *sp != '/') sp++;
            size_t slen = (size_t)(sp - seg);
            if (slen == 1U && seg[0] == '.') continue;
            if (slen == 2U && seg[0] == '.' && seg[1] == '.') return -1;
            if (slen >= sizeof(norm_sb) || ni >= sizeof(norm_sb) - 1U - slen) return -1;
            norm_sb[ni++] = '/';
            memcpy(norm_sb + ni, seg, slen);
            ni += slen;
        }
        if (ni == 0U) return -1; /* "/" or "//" or "/." */
        norm_sb[ni] = '\0';
        static const char *const k_deny_prefixes[] = {
            "/etc", "/proc", "/sys", "/dev", "/root", "/home"
        };
        for (size_t di = 0U; di < sizeof(k_deny_prefixes) / sizeof(k_deny_prefixes[0]); ++di) {
            size_t dlen = strlen(k_deny_prefixes[di]);
            if (strncmp(norm_sb, k_deny_prefixes[di], dlen) == 0 &&
                (norm_sb[dlen] == '\0' || norm_sb[dlen] == '/')) {
                return -1;
            }
        }
        if (kira_ll_add_path_rule(rs, norm_sb, KIRA_LL_FS_RO) != KIRA_LL_OK) return -1;
    } else {
        char self_dir[KIRA_LL_MAX_PATH_LEN];
        if (resolve_self_dir(self_dir, sizeof(self_dir)) == 0 && self_dir[0] == '/') {
            (void)kira_ll_add_path_rule(rs, self_dir, KIRA_LL_FS_RO);
        }
        char cwd[KIRA_LL_MAX_PATH_LEN];
        char build_dir[KIRA_LL_MAX_PATH_LEN];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            int n = snprintf(build_dir, sizeof(build_dir), "%s/build", cwd);
            if (n > 0 && (size_t)n < sizeof(build_dir)) {
                (void)kira_ll_add_path_rule(rs, build_dir, KIRA_LL_FS_RO);
            }
        }
    }
    return 0;
}

/*
 * Populate a Landlock ruleset with the default strict profile.
 *
 * Contract:
 *   requires:   rs != NULL.
 *   ensures:    Delegates to build_profile_app_ruleset(KIRA_PROFILE_STRICT, rs) and returns its status.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *rs.
 */
static int build_default_app_ruleset(kira_ll_ruleset_t *rs) {
    return build_profile_app_ruleset(KIRA_PROFILE_STRICT, rs);
}

/*
 * Check whether an executable path is permitted by Landlock ruleset rs.
 *
 * Contract:
 *   requires:   rs != NULL; path == NULL || NUL-terminated.
 *   ensures:    Normalizes relative ./ paths and returns KIRA_LL_ALLOW or a KIRA_LL_DENY_* code.
 *   terminates: Always terminates in O(1) bounded path length.
 *   effects:    Calls getcwd() for relative paths; no filesystem mutation.
 */
static kira_ll_decision_t validate_app_exec_path(const kira_ll_ruleset_t *rs, const char *path) {
    if (!rs || !path || path[0] == '\0') {
        return KIRA_LL_DENY_INVALID;
    }
    const char *check_path = path;
    char abs_buf[KIRA_LL_MAX_PATH_LEN];
    if (path[0] != '/') {
        char cwd[KIRA_LL_MAX_PATH_LEN];
        if (!getcwd(cwd, sizeof(cwd))) {
            return KIRA_LL_DENY_INVALID;
        }
        int n = snprintf(abs_buf, sizeof(abs_buf), "%s/%s", cwd, path);
        if (n < 0 || (size_t)n >= sizeof(abs_buf)) {
            return KIRA_LL_DENY_INVALID;
        }
        check_path = abs_buf;
    }
    return kira_ll_check_path(rs, check_path, KIRA_LL_FS_EXECUTE | KIRA_LL_FS_READ_FILE);
}

/* Bounded exponential crash-loop backoff (10s .. 1200s, overflow-safe). */
/*
 * Compute bounded exponential crash-loop backoff in milliseconds for strike count.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns backoff clamped to [KIRA_WORKER_BACKOFF_BASE_MS, KIRA_WORKER_BACKOFF_MAX_MS].
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint32_t kira_worker_next_backoff_ms(uint32_t strikes) {
    uint32_t backoff = KIRA_WORKER_BACKOFF_MIN_MS;
    if (strikes == 0U) {
        return backoff;
    }
    if (strikes >= 7U) {
        return KIRA_WORKER_BACKOFF_MAX_MS;
    }
    uint64_t scaled = (uint64_t)backoff << strikes;
    if (scaled >= (uint64_t)KIRA_WORKER_BACKOFF_MAX_MS) {
        return KIRA_WORKER_BACKOFF_MAX_MS;
    }
    return (uint32_t)scaled;
}

/* Verify sealed memfd has WRITE|SHRINK|GROW|SEAL seals and size <= max_bytes. */
/*
 * Verify that fd is a regular memfd sealed with WRITE|SHRINK|GROW|SEAL and size <= max_bytes.
 *
 * Contract:
 *   requires:   max_bytes > 0.
 *   ensures:    Returns 0 iff fd passes fstat and F_GET_SEALS checks; else negative error code.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Read-only fstat() and fcntl(F_GET_SEALS) on fd.
 */
static int kira_worker_verify_sealed_memfd(int fd, size_t max_bytes) {
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    int seals = fcntl(fd, F_GET_SEALS);
    if (seals < 0) {
        return -1;
    }
    if ((seals & KIRA_WORKER_REQUIRED_SEALS) != KIRA_WORKER_REQUIRED_SEALS) {
        errno = EPERM;
        return -2;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return -3;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        errno = EINVAL;
        return -4;
    }
    if ((uint64_t)st.st_size > (uint64_t)max_bytes) {
        errno = EFBIG;
        return -5;
    }
    return 0;
}

/* Spawn-time pidfd + mount namespace / listmount audit with graceful ENOSYS/EPERM fallback. */
/*
 * Perform spawn-time pidfd and mount-namespace/listmount audit on child pid.
 *
 * Contract:
 *   requires:   pid > 0.
 *   ensures:    Audits pidfd/mntns/listmount with graceful ENOSYS/EPERM fallback; returns 0 or -errno.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Opens/closes pidfd and /proc/<pid>/ns/mnt; invokes listmount syscall if available.
 */
static int kira_audit_spawn_mntns(pid_t pid) {
    if (pid <= 0) {
        return -EINVAL;
    }
#if defined(__linux__)
    errno = 0;
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0U);
    if (pidfd < 0) {
        int err = errno;
        if (err == ENOSYS || err == EPERM || err == EACCES) {
            return -err;
        }
        return (err > 0) ? -err : -EINVAL;
    }

    int mntns_rc = 0;
    errno = 0;
    int mntns_fd = ioctl(pidfd, PIDFD_GET_MNT_NAMESPACE, 0);
    if (mntns_fd >= 0) {
        struct stat ns_st;
        if (fstat(mntns_fd, &ns_st) != 0) {
            mntns_rc = -errno;
        }
        close(mntns_fd);
    } else {
        int err = errno;
        if (err == ENOSYS || err == ENOTTY || err == EINVAL || err == EOPNOTSUPP) {
            mntns_rc = -ENOSYS;
        } else if (err == EPERM || err == EACCES) {
            mntns_rc = -EPERM;
        } else {
            mntns_rc = (err > 0) ? -err : -EINVAL;
        }
    }

    kira_mnt_id_req_t req;
    memset(&req, 0, sizeof(req));
    req.size = 24U; /* MNT_ID_REQ_SIZE_VER0 (Linux 6.8+) */
    req.mnt_id = LSMT_ROOT;
    uint64_t mnt_ids[64];
    errno = 0;
    long list_rc = syscall(SYS_listmount, &req, mnt_ids,
                           (size_t)(sizeof(mnt_ids) / sizeof(mnt_ids[0])), 0UL);
    int list_err = (list_rc < 0) ? errno : 0;
    close(pidfd);

    if (list_rc >= 0) {
        if (mntns_rc == 0 || mntns_rc == -ENOSYS || mntns_rc == -EPERM) {
            return 0;
        }
        return mntns_rc;
    }
    if (list_err == ENOSYS || list_err == EOPNOTSUPP) {
        return (mntns_rc == 0) ? 0 : -ENOSYS;
    }
    if (list_err == EPERM || list_err == EACCES) {
        return (mntns_rc == 0) ? 0 : -EPERM;
    }
    return (mntns_rc == 0) ? 0 : ((list_err > 0) ? -list_err : -ENOSYS);
#else
    return -ENOSYS;
#endif
}

/* Strict SECCOMP_RET_KILL_PROCESS allowlist + PROT_EXEC arg-filter for BlastDoor workers. */
/*
 * Construct the strict SECCOMP_RET_KILL_PROCESS BPF allowlist for BlastDoor workers.
 *
 * Contract:
 *   requires:   insns != NULL; insn_cap > 0; prog != NULL.
 *   ensures:    Populates insns and prog (with optional execveat and PROT_EXEC arg-filters); returns 0 or -4.
 *   terminates: Always terminates in O(1) bounded instruction emissions.
 *   effects:    Allocates/frees temporary policy arena via kira_huge_alloc; mutates insns and prog.
 */
__attribute__((noinline)) static int build_worker_seccomp_bpf(bool allow_exec,
                                    struct sock_filter *insns,
                                    size_t insn_cap,
                                    struct sock_fprog *prog) {
    if (!insns || !prog || insn_cap == 0U) {
        return -4;
    }
    static const int32_t k_worker_allow_syscalls[] = {
#ifdef __NR_read
        __NR_read,
#endif
#ifdef __NR_write
        __NR_write,
#endif
#ifdef __NR_close
        __NR_close,
#endif
#ifdef __NR_fstat
        __NR_fstat,
#endif
#ifdef __NR_newfstatat
        __NR_newfstatat,
#endif
#ifdef __NR_lseek
        __NR_lseek,
#endif
#ifdef __NR_pread64
        __NR_pread64,
#endif
#ifdef __NR_pwrite64
        __NR_pwrite64,
#endif
#ifdef __NR_readv
        __NR_readv,
#endif
#ifdef __NR_writev
        __NR_writev,
#endif
#ifdef __NR_brk
        __NR_brk,
#endif
#ifdef __NR_munmap
        __NR_munmap,
#endif
#ifdef __NR_rt_sigreturn
        __NR_rt_sigreturn,
#endif
#ifdef __NR_rt_sigaction
        __NR_rt_sigaction,
#endif
#ifdef __NR_rt_sigprocmask
        __NR_rt_sigprocmask,
#endif
#ifdef __NR_sigaltstack
        __NR_sigaltstack,
#endif
#ifdef __NR_futex
        __NR_futex,
#endif
#ifdef __NR_clock_gettime
        __NR_clock_gettime,
#endif
#ifdef __NR_clock_nanosleep
        __NR_clock_nanosleep,
#endif
#ifdef __NR_nanosleep
        __NR_nanosleep,
#endif
#ifdef __NR_gettimeofday
        __NR_gettimeofday,
#endif
#ifdef __NR_getpid
        __NR_getpid,
#endif
#ifdef __NR_gettid
        __NR_gettid,
#endif
#ifdef __NR_getrandom
        __NR_getrandom,
#endif
#ifdef __NR_sched_yield
        __NR_sched_yield,
#endif
#ifdef __NR_poll
        __NR_poll,
#endif
#ifdef __NR_ppoll
        __NR_ppoll,
#endif
#ifdef __NR_epoll_wait
        __NR_epoll_wait,
#endif
#ifdef __NR_epoll_pwait
        __NR_epoll_pwait,
#endif
#ifdef __NR_prctl
        __NR_prctl,
#endif
#ifdef __NR_exit
        __NR_exit,
#endif
#ifdef __NR_exit_group
        __NR_exit_group,
#endif
    };

    kira_huge_buf_t pol_arena;
    if (!kira_huge_alloc(sizeof(kira_seccomp_policy_t), true, &pol_arena)) {
        return -4;
    }
    kira_seccomp_policy_t *pol_ptr = (kira_seccomp_policy_t *)pol_arena.ptr;
    #define pol (*pol_ptr)
    if (kira_seccomp_policy_init(&pol, KIRA_AUDIT_ARCH, KIRA_SECCOMP_KILL()) != KIRA_SECCOMP_OK) {
        kira_huge_free(&pol_arena);
        return -4;
    }
    for (size_t i = 0; i < sizeof(k_worker_allow_syscalls) / sizeof(k_worker_allow_syscalls[0]); ++i) {
        int rc = kira_seccomp_policy_add_rule(&pol, k_worker_allow_syscalls[i], KIRA_SECCOMP_ALLOW());
        if (rc != KIRA_SECCOMP_OK && rc != KIRA_SECCOMP_ERR_DUPLICATE) {
            { kira_huge_free(&pol_arena); return -4; }
        }
    }
#ifdef __NR_madvise
    /* Strict __NR_madvise args[2] (advice) seccomp-BPF arg-filter.
     * Allow ONLY {0 MADV_NORMAL, 4 MADV_DONTNEED, 8 MADV_FREE, 10 MADV_DONTFORK,
     * 102 MADV_GUARD_INSTALL, 103 MADV_GUARD_REMOVE}; kill process (SECCOMP_RET_KILL_PROCESS)
     * on MADV_HWPOISON (100) or any other disallowed advice value. */
    _Static_assert(offsetof(struct seccomp_data, args[2]) ==
                   offsetof(struct seccomp_data, args) + 2U * sizeof(uint64_t),
                   "seccomp_data args[2] offset mismatch");
    static const uint64_t k_worker_allow_madvise_advice[] = {
        0ULL,   /* MADV_NORMAL */
        4ULL,   /* MADV_DONTNEED */
        8ULL,   /* MADV_FREE */
        10ULL,  /* MADV_DONTFORK */
        102ULL, /* MADV_GUARD_INSTALL */
        103ULL, /* MADV_GUARD_REMOVE */
    };
    for (size_t i = 0; i < sizeof(k_worker_allow_madvise_advice) / sizeof(k_worker_allow_madvise_advice[0]); ++i) {
        kira_seccomp_arg_cmp_t cmp = {
            .arg_index = 2U,
            .op        = KIRA_SECCOMP_CMP_EQ,
            .mask      = 0ULL,
            .value     = k_worker_allow_madvise_advice[i],
        };
        int rc = kira_seccomp_policy_add_rule_args(&pol, __NR_madvise,
                                                   KIRA_SECCOMP_ALLOW(), &cmp, 1U);
        if (rc != KIRA_SECCOMP_OK) {
            { kira_huge_free(&pol_arena); return -4; }
        }
    }
    if (kira_seccomp_policy_add_rule(&pol, __NR_madvise, KIRA_SECCOMP_KILL()) != KIRA_SECCOMP_OK) {
        { kira_huge_free(&pol_arena); return -4; }
    }
#endif
    /* BlastDoor PROT_EXEC BPF arg-filter for __NR_mmap and __NR_mprotect.
     * Inspect arg2 (prot, offsetof(struct seccomp_data, args[2])) with
     * BPF_ALU | BPF_AND | BPF_K, PROT_EXEC (0x4U) via KIRA_SECCOMP_CMP_MASKED_EQ:
     * allow ONLY when (prot & PROT_EXEC) == 0; otherwise SECCOMP_RET_KILL_PROCESS. */
    _Static_assert(PROT_EXEC == 0x4U, "PROT_EXEC must equal 0x4U");
    _Static_assert(offsetof(struct seccomp_data, args[2]) ==
                   offsetof(struct seccomp_data, args) + 2U * sizeof(uint64_t),
                   "seccomp_data args[2] offset mismatch");
    if (allow_exec) {
#ifdef __NR_mmap
        (void)kira_seccomp_policy_add_rule(&pol, __NR_mmap, KIRA_SECCOMP_ALLOW());
#endif
#ifdef __NR_mprotect
        (void)kira_seccomp_policy_add_rule(&pol, __NR_mprotect, KIRA_SECCOMP_ALLOW());
#endif
#ifdef __NR_execve
        (void)kira_seccomp_policy_add_rule(&pol, __NR_execve, KIRA_SECCOMP_ALLOW());
#endif
#ifdef __NR_execveat
        (void)kira_seccomp_policy_add_rule(&pol, __NR_execveat, KIRA_SECCOMP_ALLOW());
#endif
    } else {
        const kira_seccomp_arg_cmp_t prot_noexec_cmp = {
            .arg_index = 2U,
            .op        = KIRA_SECCOMP_CMP_MASKED_EQ,
            .mask      = (uint64_t)PROT_EXEC, /* 0x4U: BPF_ALU | BPF_AND | BPF_K, PROT_EXEC */
            .value     = 0ULL,
        };
#ifdef __NR_mmap
        if (kira_seccomp_policy_add_rule_args(&pol, __NR_mmap, KIRA_SECCOMP_ALLOW(),
                                              &prot_noexec_cmp, 1U) != KIRA_SECCOMP_OK) {
            { kira_huge_free(&pol_arena); return -4; }
        }
        if (kira_seccomp_policy_add_rule(&pol, __NR_mmap, KIRA_SECCOMP_KILL()) != KIRA_SECCOMP_OK) {
            { kira_huge_free(&pol_arena); return -4; }
        }
#endif
#ifdef __NR_mprotect
        if (kira_seccomp_policy_add_rule_args(&pol, __NR_mprotect, KIRA_SECCOMP_ALLOW(),
                                              &prot_noexec_cmp, 1U) != KIRA_SECCOMP_OK) {
            { kira_huge_free(&pol_arena); return -4; }
        }
        if (kira_seccomp_policy_add_rule(&pol, __NR_mprotect, KIRA_SECCOMP_KILL()) != KIRA_SECCOMP_OK) {
            { kira_huge_free(&pol_arena); return -4; }
        }
#endif
    }

    if (kira_seccomp_compile_fprog(&pol, insns, insn_cap, prog) != KIRA_SECCOMP_OK) {
        { kira_huge_free(&pol_arena); return -4; }
    }
    #undef pol
    kira_huge_free(&pol_arena);
    return 0;
}

/*
 * Install PR_SET_NO_NEW_PRIVS and the BlastDoor worker seccomp-BPF filter.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 on success (or -1 if kernel lacks seccomp), or -4 on filter/prctl error.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Modifies calling thread PR_SET_NO_NEW_PRIVS and seccomp filter.
 */
static int apply_worker_seccomp(bool allow_exec) {
    struct sock_filter insns[256];
    struct sock_fprog prog;
    if (build_worker_seccomp_bpf(allow_exec, insns, 256U, &prog) != 0) {
        return -4;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
#ifdef __NR_seccomp
    if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG, &prog) == 0) {
        return 0;
    }
    if (errno == EINVAL || errno == ENOSYS) {
        if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0) {
            return 0;
        }
        if (errno == EINVAL || errno == ENOSYS) {
            if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &prog) == 0) {
                return 0;
            }
            if (errno != EINVAL && errno != ENOSYS) {
                return -2;
            }
        } else {
            return -2;
        }
    } else {
        return -2;
    }
#endif
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -2;
    return 0;
}

/*
 * Install PR_SET_NO_NEW_PRIVS and profile-specific seccomp-BPF filter.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns 0 on success (or when seccomp unavailable), or negative error code on failure.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Allocates/frees policy arena via kira_huge_alloc; mutates process seccomp state.
 */
__attribute__((noinline)) static int apply_app_seccomp(kira_sec_profile_t profile) {
    if (profile == KIRA_PROFILE_WORKER) {
        return apply_worker_seccomp(false);
    }
    if (profile != KIRA_PROFILE_STRICT &&
        profile != KIRA_PROFILE_GAMING &&
        profile != KIRA_PROFILE_NETWORK &&
        profile != KIRA_PROFILE_PWA) {
        return -3;
    }
    const size_t base_count = sizeof(k_kernel_escape_syscalls) / sizeof(k_kernel_escape_syscalls[0]);
    const kira_run_syscall_rule_t *extra_rules = NULL;
    const size_t extra_count = get_profile_extra_seccomp_rules(profile, &extra_rules);

    if (kira_mvm_syscall_anomaly_score_i8(0u, 0u, 0u, true) != 0) {
        return -4;
    }
    kira_huge_buf_t pol_arena;
    if (!kira_huge_alloc(sizeof(kira_seccomp_policy_t), true, &pol_arena)) {
        return -4;
    }
    kira_seccomp_policy_t *pol_ptr = (kira_seccomp_policy_t *)pol_arena.ptr;
    #define pol (*pol_ptr)
    if (kira_seccomp_policy_init(&pol, KIRA_AUDIT_ARCH, KIRA_SECCOMP_ALLOW()) != KIRA_SECCOMP_OK) {
        kira_huge_free(&pol_arena);
        return -4;
    }
    for (size_t i = 0; i < base_count; ++i) {
        int rc = kira_seccomp_policy_add_rule(&pol, (int32_t)k_kernel_escape_syscalls[i].nr,
                                              KIRA_SECCOMP_ERRNO(EPERM));
        if (rc != KIRA_SECCOMP_OK && rc != KIRA_SECCOMP_ERR_DUPLICATE) {
            { kira_huge_free(&pol_arena); return -4; }
        }
    }
    for (size_t i = 0; i < extra_count; ++i) {
        int rc = kira_seccomp_policy_add_rule(&pol, (int32_t)extra_rules[i].nr,
                                              KIRA_SECCOMP_ERRNO(EPERM));
        if (rc != KIRA_SECCOMP_OK && rc != KIRA_SECCOMP_ERR_DUPLICATE) {
            { kira_huge_free(&pol_arena); return -4; }
        }
    }

    struct sock_filter insns[256];
    struct sock_fprog prog;
    if (kira_seccomp_compile_fprog(&pol, insns, 256, &prog) != KIRA_SECCOMP_OK) {
        { kira_huge_free(&pol_arena); return -4; }
    }

    #undef pol
    kira_huge_free(&pol_arena);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
#ifdef __NR_seccomp
    if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG, &prog) == 0) {
        return 0;
    }
    if (errno == EINVAL || errno == ENOSYS) {
        if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0) {
            return 0;
        }
        if (errno == EINVAL || errno == ENOSYS) {
            if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &prog) == 0) {
                return 0;
            }
            if (errno != EINVAL && errno != ENOSYS) {
                return -2;
            }
        } else {
            return -2;
        }
    } else {
        return -2;
    }
#endif
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -2;
    return 0;
}

/*
 * Drop ambient capabilities and clear bounding set capabilities for the current thread.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Clears PR_CAP_AMBIENT and drops bounding caps 0..63 on Linux.
 *   terminates: Always terminates in O(1) bounded 64-iteration loop.
 *   effects:    Invokes prctl(PR_CAP_AMBIENT / PR_CAPBSET_DROP).
 */
static void kira_drop_all_caps(void) {
#ifdef PR_CAP_AMBIENT
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
    (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
#endif
#endif
#ifdef PR_CAPBSET_DROP
    for (int cap = 0; cap < 64; ++cap) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
            if (errno == EINVAL || errno == EPERM) {
                continue;
            }
        }
    }
#endif
}

/*
 * Apply profile-aware RLIMIT_NOFILE, RLIMIT_AS, and RLIMIT_CPU resource limits.
 *
 * Contract:
 *   requires:   limits == NULL || points to valid kira_rlimits_t.
 *   ensures:    Sets rlimits clamped to current hard limits; returns 0 or negative error code.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Invokes getrlimit/setrlimit for the current process.
 */
static int apply_app_rlimits(kira_sec_profile_t profile, const kira_rlimits_t *limits) {
    /* RUN-W3-2: always disable core dumps for sandboxed child processes */
    struct rlimit core_rl = { .rlim_cur = 0, .rlim_max = 0 };
    if (setrlimit(RLIMIT_CORE, &core_rl) != 0) return -3;

    /* Profile-aware RLIMIT_NOFILE (strict=1024, network=4096, gaming=524288, clamped to cur.rlim_max). */
    {
        rlim_t nofile_cap = (rlim_t)sec_profile_nofile_cap(profile);
        struct rlimit cur_nofile;
        if (getrlimit(RLIMIT_NOFILE, &cur_nofile) == 0 &&
            cur_nofile.rlim_max != RLIM_INFINITY &&
            nofile_cap > cur_nofile.rlim_max) {
            nofile_cap = cur_nofile.rlim_max;
        }
        struct rlimit nofile_rl = { .rlim_cur = nofile_cap, .rlim_max = nofile_cap };
        if (setrlimit(RLIMIT_NOFILE, &nofile_rl) != 0) return -4;
    }

    if (!limits) return 0;
    /* Never apply RLIMIT_AS for gaming profile (breaks Proton sparse VirtualAlloc(MEM_RESERVE)). */
    if (limits->mem_mb > 0 && profile != KIRA_PROFILE_GAMING) {
        /* RUN-W3-3: guard MiB -> bytes multiplication against integer overflow */
        const uint64_t mib = 1024ULL * 1024ULL;
        if (limits->mem_mb > (uint64_t)(RLIM_INFINITY / mib)) {
            errno = EOVERFLOW;
            return -1;
        }
        rlim_t bytes = (rlim_t)limits->mem_mb * (rlim_t)mib;
        if ((uint64_t)(bytes / (rlim_t)mib) != limits->mem_mb) {
            errno = EOVERFLOW;
            return -1;
        }
        struct rlimit cur;
        if (getrlimit(RLIMIT_AS, &cur) == 0 &&
            cur.rlim_max != RLIM_INFINITY &&
            bytes > cur.rlim_max) {
            bytes = cur.rlim_max;
        }
        struct rlimit rl = { .rlim_cur = bytes, .rlim_max = bytes };
        if (setrlimit(RLIMIT_AS, &rl) != 0) return -1;
    }
    if (limits->cpu_sec > 0) {
        rlim_t secs = (rlim_t)limits->cpu_sec;
        struct rlimit cur;
        if (getrlimit(RLIMIT_CPU, &cur) == 0 &&
            cur.rlim_max != RLIM_INFINITY &&
            secs > cur.rlim_max) {
            secs = cur.rlim_max;
        }
        struct rlimit rl = { .rlim_cur = secs, .rlim_max = secs };
        if (setrlimit(RLIMIT_CPU, &rl) != 0) return -2;
    }
    return 0;
}

/* Linux kernel Landlock LSM enforcement
 * (ABI v1-v5 FS + ABI v4+ TCP net ports; fail-open only on ENOSYS/EOPNOTSUPP) */
#if defined(__linux__)
typedef struct {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
} kira_ll_kernel_ruleset_attr_t;

typedef struct {
    uint64_t allowed_access;
    uint64_t port;
} kira_ll_kernel_net_port_attr_t;

#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#  define LANDLOCK_RULE_NET_PORT 2
#endif
#endif

static long probe_landlock_abi(void);

/* Evaluate whether kernel Landlock ABI satisfies strict policy.
 * Returns:
 *   0 -> policy satisfied (or degraded mode allowed when !require_landlock)
 *  -2 -> fail-closed: Landlock unavailable (kernel_abi <= 0) under require_landlock
 *  -3 -> fail-closed: kernel_abi < 4 while require_landlock is set and handled_net != 0
 */
/*
 * Evaluate whether kernel Landlock ABI satisfies strict/network fail-closed policy.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 if allowed, -2 if ABI unavailable when required, -3 if V4 net required on ABI < 4.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static int kira_landlock_check_abi_policy(long kernel_abi,
                                          uint64_t handled_net,
                                          bool require_landlock) {
    if (!require_landlock) {
        return 0;
    }
    if (kernel_abi <= 0) {
        return -2;
    }
    if (handled_net != 0ULL && kernel_abi < (long)KIRA_LL_ABI_V4) {
        return -3;
    }
    return 0;
}

/*
 * Create, populate, and restrict self with a Landlock ruleset (with optional strict fail-closed).
 *
 * Contract:
 *   requires:   rs != NULL.
 *   ensures:    Enforces FS and V4 TCP rules on the current thread; returns 0 or negative error code.
 *   terminates: Always terminates in O(rs->fs_count + rs->tcp_count) syscalls.
 *   effects:    Opens rule paths O_PATH, invokes Landlock syscalls and PR_SET_NO_NEW_PRIVS, writes stderr.
 */
static int kira_landlock_enforce_ex(const kira_ll_ruleset_t *rs, bool require_landlock) {
    if (!rs || !rs->valid) return -1;
#if defined(__linux__) && defined(__NR_landlock_create_ruleset) && \
    defined(__NR_landlock_add_rule) && defined(__NR_landlock_restrict_self)
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            if (require_landlock) {
                if (rs->handled_net != 0ULL) {
                    fprintf(stderr,
                            "[kira-run] Landlock ABI unavailable (abi=%ld < v%u required for network rules) under --require-landlock; failing closed\n",
                            abi, (unsigned)KIRA_LL_ABI_V4);
                }
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }

    int abi_policy_rc = kira_landlock_check_abi_policy(abi, rs->handled_net, require_landlock);
    if (abi_policy_rc != 0) {
        if (abi_policy_rc == -3) {
            fprintf(stderr,
                    "[kira-run] Landlock ABI v%ld < v%u required for network rules under --require-landlock; failing closed\n",
                    abi, (unsigned)KIRA_LL_ABI_V4);
            errno = EOPNOTSUPP;
            return -3;
        }
        fprintf(stderr,
                "[kira-run] Landlock ABI unavailable (abi=%ld) under --require-landlock; failing closed\n",
                abi);
        errno = ENOSYS;
        return -2;
    }

    uint32_t clamped_abi = (abi > (long)KIRA_LL_ABI_MAX)
                               ? (uint32_t)KIRA_LL_ABI_MAX
                               : (uint32_t)abi;
    uint64_t kernel_fs_mask = kira_ll_abi_fs_mask(clamped_abi);
    uint64_t kernel_net_mask = kira_ll_abi_net_mask(clamped_abi);
    uint64_t kernel_scope_mask = kira_ll_abi_scope_mask(clamped_abi);
    kira_ll_kernel_ruleset_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = rs->handled_fs & kernel_fs_mask;
    if (abi >= 4 && rs->handled_net != 0ULL) {
        attr.handled_access_net = rs->handled_net & kernel_net_mask;
    }
    if (abi >= 6 && rs->scoped != 0ULL) {
        attr.scoped = rs->scoped & kernel_scope_mask;
    }
    if (attr.handled_access_fs == 0ULL && attr.handled_access_net == 0ULL && attr.scoped == 0ULL) {
        return 0;
    }

    size_t attr_size = sizeof(attr.handled_access_fs);
    if (abi >= 6 && attr.scoped != 0ULL) {
        attr_size = sizeof(attr);
    } else if (abi >= 4 && attr.handled_access_net != 0ULL) {
        attr_size = sizeof(attr.handled_access_fs) + sizeof(attr.handled_access_net);
    }
    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, attr_size, 0);
    if (ruleset_fd < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            if (require_landlock) {
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }

    if (attr.handled_access_fs != 0ULL) {
        for (size_t i = 0; i < rs->path_rule_count; ++i) {
            bool is_rw_rule = (rs->path_rules[i].allowed_access & KIRA_LL_FS_WRITE_FILE) != 0ULL;
            int open_flags = O_PATH | O_CLOEXEC | O_NOFOLLOW;
            int parent_fd = open(rs->path_rules[i].path, open_flags);
            if (parent_fd < 0) {
                if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP) {
                    continue;
                }
                int saved_errno = errno;
                close(ruleset_fd);
                errno = saved_errno;
                return -1;
            }
            uint64_t allowed = rs->path_rules[i].allowed_access & attr.handled_access_fs;
            struct stat st;
            if (fstat(parent_fd, &st) != 0) {
                close(parent_fd);
                continue;
            }
            if (S_ISLNK(st.st_mode)) {
                close(parent_fd);
                continue;
            }
            if (is_rw_rule && S_ISDIR(st.st_mode)) {
                uid_t euid = geteuid();
                if ((st.st_uid != euid && st.st_uid != 0U) || (st.st_mode & 0002) != 0) {
                    close(parent_fd);
                    continue;
                }
            }
            if (!S_ISDIR(st.st_mode)) {
                allowed &= (KIRA_LL_FS_EXECUTE | KIRA_LL_FS_WRITE_FILE |
                            KIRA_LL_FS_READ_FILE | KIRA_LL_FS_TRUNCATE);
            }
            if (allowed != 0ULL) {
                struct landlock_path_beneath_attr pb;
                memset(&pb, 0, sizeof(pb));
                pb.allowed_access = allowed;
                pb.parent_fd = parent_fd;
                if (syscall(__NR_landlock_add_rule, ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH, &pb, 0) != 0) {
                    int saved_errno = errno;
                    close(parent_fd);
                    close(ruleset_fd);
                    errno = saved_errno;
                    if (saved_errno == ENOSYS || saved_errno == EOPNOTSUPP) {
                        if (require_landlock) {
                            errno = ENOSYS;
                            return -2;
                        }
                        return 0;
                    }
                    return -1;
                }
            }
            close(parent_fd);
        }
    }

    if (abi >= 4 && attr.handled_access_net != 0ULL) {
        for (size_t i = 0; i < rs->net_rule_count; ++i) {
            uint64_t allowed_net = rs->net_rules[i].allowed_access & attr.handled_access_net;
            if (allowed_net == 0ULL) {
                continue;
            }
            kira_ll_kernel_net_port_attr_t np;
            memset(&np, 0, sizeof(np));
            np.allowed_access = allowed_net;
            np.port = (uint64_t)rs->net_rules[i].port;
            if (syscall(__NR_landlock_add_rule, ruleset_fd,
                        LANDLOCK_RULE_NET_PORT, &np, 0) != 0) {
                int saved_errno = errno;
                close(ruleset_fd);
                errno = saved_errno;
                if (saved_errno == ENOSYS || saved_errno == EOPNOTSUPP) {
                    if (require_landlock) {
                        errno = ENOSYS;
                        return -2;
                    }
                    return 0;
                }
                return -1;
            }
        }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        int saved_errno = errno;
        close(ruleset_fd);
        errno = saved_errno;
        if (saved_errno == ENOSYS || saved_errno == EOPNOTSUPP) {
            if (require_landlock) {
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }

    uint32_t restrict_flags = (abi >= (long)KIRA_LL_ABI_V8) ? LANDLOCK_RESTRICT_SELF_TSYNC : 0U;
    long restrict_rc = syscall(__NR_landlock_restrict_self, ruleset_fd, restrict_flags);
    if (restrict_rc != 0 && restrict_flags != 0U && (errno == EINVAL || errno == ENOSYS)) {
        restrict_rc = syscall(__NR_landlock_restrict_self, ruleset_fd, 0);
    }
    if (restrict_rc != 0) {
        int saved_errno = errno;
        close(ruleset_fd);
        errno = saved_errno;
        if (saved_errno == ENOSYS || saved_errno == EOPNOTSUPP) {
            if (require_landlock) {
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }

    close(ruleset_fd);
    return 0;
#else
    if (require_landlock) {
        errno = ENOSYS;
        return -2;
    }
    return 0;
#endif
}

/*
 * Enforce Landlock ruleset rs using the global g_require_landlock policy flag.
 *
 * Contract:
 *   requires:   rs != NULL.
 *   ensures:    Delegates to kira_landlock_enforce_ex(rs, g_require_landlock) and returns its status.
 *   terminates: Always terminates in bounded syscalls.
 *   effects:    Enforces Landlock on the current thread.
 */
static int kira_landlock_enforce(const kira_ll_ruleset_t *rs) {
    return kira_landlock_enforce_ex(rs, g_require_landlock);
}

#ifndef IORING_REGISTER_RING_FDS
#define IORING_REGISTER_RING_FDS KIRA_UNP_IORING_REGISTER_RING_FDS
#endif

/*
 * Register an io_uring ring FD if both runtime caps and unp_ctx allow registration.
 *
 * Contract:
 *   requires:   unp_ctx != NULL; caps != NULL.
 *   ensures:    Returns 0 (no-op when disabled or skipped) or io_uring_register result; KIRA_UNP_ERR_INVAL on NULL.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Invokes __NR_io_uring_register when enabled.
 */
static int kira_run_uring_register_ring_fd(int ring_fd, kira_unp_ctx_t *unp_ctx, const kira_unp_caps_t *caps) {
    if (unp_ctx == NULL || caps == NULL) {
        return KIRA_UNP_ERR_INVAL;
    }
    int rc = kira_unp_select_backend(unp_ctx, caps);
    if (rc != KIRA_UNP_OK) {
        return rc;
    }
    if (unp_ctx->backend < KIRA_UNP_BACKEND_URING_REG || ring_fd < 0) {
        return 0;
    }
#if defined(__linux__) && defined(__NR_io_uring_register)
    struct {
        uint32_t offset;
        uint32_t resv;
        uint64_t data;
        uint64_t tags;
    } ring_up;
    memset(&ring_up, 0, sizeof(ring_up));
    ring_up.offset = 0U;
    ring_up.data = (uint64_t)(uintptr_t)&ring_fd;
    return (int)syscall(__NR_io_uring_register, ring_fd, IORING_REGISTER_RING_FDS, &ring_up, 1U);
#else
    (void)ring_fd;
    return 0;
#endif
}

/* Empty Landlock v6 ruleset (zero path/net rules, IPC scoped). */
/*
 * Enforce an empty Landlock ruleset (zero FS/net access) for isolated workers.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Creates and restricts self with an empty ruleset; returns 0 or negative error on failure.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Invokes Landlock syscalls and prctl(PR_SET_NO_NEW_PRIVS).
 */
static int kira_landlock_enforce_empty_v6(bool require_landlock) {
#if defined(__linux__) && defined(__NR_landlock_create_ruleset) &&     defined(__NR_landlock_restrict_self)
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            if (require_landlock) {
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }
    uint32_t clamped_abi = (abi > (long)KIRA_LL_ABI_V6)
                               ? (uint32_t)KIRA_LL_ABI_V6
                               : (uint32_t)abi;
    struct {
        uint64_t handled_access_fs;
        uint64_t handled_access_net;
        uint64_t scoped;
    } attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = kira_ll_abi_fs_mask(clamped_abi);
    if (clamped_abi >= KIRA_LL_ABI_V4) {
        attr.handled_access_net = kira_ll_abi_net_mask(clamped_abi);
    }
    if (clamped_abi >= KIRA_LL_ABI_V6) {
        attr.scoped = kira_ll_abi_scope_mask(clamped_abi);
    }
    size_t attr_size = sizeof(attr.handled_access_fs);
    if (clamped_abi >= KIRA_LL_ABI_V6) {
        attr_size = sizeof(attr);
    } else if (clamped_abi >= KIRA_LL_ABI_V4) {
        attr_size = sizeof(attr.handled_access_fs) + sizeof(attr.handled_access_net);
    }
    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, attr_size, 0);
    if (ruleset_fd < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            if (require_landlock) {
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        int saved_errno = errno;
        close(ruleset_fd);
        errno = saved_errno;
        return -1;
    }
    if (syscall(__NR_landlock_restrict_self, ruleset_fd, 0) != 0) {
        int saved_errno = errno;
        close(ruleset_fd);
        errno = saved_errno;
        if (saved_errno == ENOSYS || saved_errno == EOPNOTSUPP) {
            if (require_landlock) {
                errno = ENOSYS;
                return -2;
            }
            return 0;
        }
        return -1;
    }
    close(ruleset_fd);
    return 0;
#else
    if (require_landlock) {
        errno = ENOSYS;
        return -2;
    }
    return 0;
#endif
}

/* BlastDoor worker confinement (PR_SET_DUMPABLE=0, PR_SET_MDWE,
 * empty Landlock v6 ruleset, strict SECCOMP_RET_KILL_PROCESS allowlist) */
/*
 * Apply full BlastDoor worker confinement (dumpable=0, MDWE, empty Landlock, seccomp).
 *
 * Contract:
 *   requires:   cfg != NULL.
 *   ensures:    Applies confinement steps in order and returns 0 on success or -1..-4 on failure.
 *   terminates: Always terminates in O(1) syscalls.
 *   effects:    Modifies process dumpable, MDWE, Landlock, and seccomp state.
 */
static int kira_worker_confine(const kira_worker_cfg_t *cfg) {
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return -1;
    }
    if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) != 0) {
        if (errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP) {
            return -2;
        }
    }
    if (kira_landlock_enforce_empty_v6(g_require_landlock) != 0) {
        return -3;
    }
    bool allow_exec = (cfg != NULL && cfg->untrusted_exec);
    if (apply_worker_seccomp(allow_exec) != 0) {
        return -4;
    }
    return 0;
}

/* g_pwa_lw_pol and g_pwa_lw_url are stored in g_run_state (.data, 0 B .bss). */

/*
 * Execute an ELF64 binary inside a Landlock + seccomp-BPF + rlimit sandbox.
 *
 * Contract:
 *   requires:   argv_exec != NULL; path == NULL || NUL-terminated.
 *   ensures:    Validates Landlock exec path and ABI policy before forking;
 *               executes via fexecve(exec_fd) when exec_fd >= 0, else execv(path).
 *               Returns child exit status (>= 0) or negative error code.
 *   terminates: Terminates once the forked child exits and is reaped via waitpid().
 *   effects:    Enforces Landlock/seccomp/rlimits in child, spawns process, writes stderr.
 */
__attribute__((noinline)) static int exec_sandboxed_elf_profile_ex(const char *path, int exec_fd,
                                         char *const argv_exec[],
                                         kira_sec_profile_t profile,
                                         const kira_rlimits_t *limits,
                                         const char *extra_ro_path) {
    kira_ll_ruleset_t *ll_rs_ptr = (kira_ll_ruleset_t *)calloc(1U, sizeof(*ll_rs_ptr));
    if (!ll_rs_ptr) {
        return -4;
    }
    #define ll_rs (*ll_rs_ptr)
    if (build_profile_app_ruleset(profile, &ll_rs) != 0) {
        fprintf(stderr, "[kira-run] Landlock ruleset initialization failed (profile=%s)\n",
                sec_profile_name(profile));
        free(ll_rs_ptr);
        return -4;
    }
    if (extra_ro_path && extra_ro_path[0] != '\0') {
        const char *ll_extra = extra_ro_path;
        char abs_extra[KIRA_LL_MAX_PATH_LEN];
        if (extra_ro_path[0] != '/') {
            char cwd[KIRA_LL_MAX_PATH_LEN];
            if (!getcwd(cwd, sizeof(cwd))) {
                fprintf(stderr, "[kira-run] Landlock failed to resolve cwd for '%s'\n", extra_ro_path);
                free(ll_rs_ptr);
                return -4;
            }
            int en = snprintf(abs_extra, sizeof(abs_extra), "%s/%s", cwd, extra_ro_path);
            if (en < 0 || (size_t)en >= sizeof(abs_extra)) {
                fprintf(stderr, "[kira-run] Landlock extra path too long: '%s'\n", extra_ro_path);
                free(ll_rs_ptr);
                return -4;
            }
            ll_extra = abs_extra;
        }
        if (kira_ll_add_path_rule(&ll_rs, ll_extra, KIRA_LL_FS_RO) != KIRA_LL_OK) {
            fprintf(stderr, "[kira-run] Landlock rejected package path rule '%s'\n", ll_extra);
            free(ll_rs_ptr);
            return -5;
        }
    }
    kira_ll_decision_t dec = validate_app_exec_path(&ll_rs, path);
    if (dec != KIRA_LL_ALLOW) {
        fprintf(stderr, "[kira-run] Landlock policy DENIED exec of '%s' (profile=%s, decision=%d)\n",
                path ? path : "(null)", sec_profile_name(profile), (int)dec);
        free(ll_rs_ptr);
        return -5;
    }

    if (g_require_landlock) {
        long host_ll_abi = probe_landlock_abi();
        int abi_rc = kira_landlock_check_abi_policy(host_ll_abi, ll_rs.handled_net, g_require_landlock);
        if (abi_rc != 0) {
            if (ll_rs.handled_net != 0ULL) {
                fprintf(stderr,
                        "[kira-run] Landlock ABI v%ld < v%u required for profile '%s' network rules under --require-landlock; failing closed\n",
                        host_ll_abi, (unsigned)KIRA_LL_ABI_V4, sec_profile_name(profile));
            } else {
                fprintf(stderr,
                        "[kira-run] Landlock ABI unavailable (abi=%ld) for profile '%s' under --require-landlock; failing closed\n",
                        host_ll_abi, sec_profile_name(profile));
            }
            free(ll_rs_ptr);
            return -7;
        }
    }

    pid_t suspended_pids[KIRA_GAMEMODE_MAX_SUSPEND_PIDS];
    size_t suspended_count = 0U;
    if (profile == KIRA_PROFILE_GAMING || (g_suspend_pids_csv && g_suspend_pids_csv[0] != '\0')) {
        suspended_count = kira_gamemode_suspend_pids(g_suspend_pids_csv,
                                                     suspended_pids,
                                                     KIRA_GAMEMODE_MAX_SUSPEND_PIDS);
    }

    pid_t pid = fork();
    if (pid < 0) {
        (void)kira_gamemode_resume_pids(suspended_pids, suspended_count);
        free(ll_rs_ptr);
        return -1;
    }
    if (pid == 0) {
        if (apply_app_rlimits(profile, limits) != 0) {
            fprintf(stderr, "[kira-run] setrlimit failed: %s\n", strerror(errno));
            _exit(125);
        }
        if (profile == KIRA_PROFILE_GAMING) {
            kira_gm_cpu_topo_t topo;
            kira_gm_plan_t gm_plan;
            kira_gm_apply_report_t gm_rep;
            memset(&gm_rep, 0, sizeof(gm_rep));
            if (kira_gm_detect_topo(&topo) == KIRA_GM_OK &&
                kira_gm_compute_plan(&topo, true, &gm_plan) == KIRA_GM_OK) {
                (void)kira_gm_apply_plan_self(&gm_plan, &gm_rep);
            }
#ifdef PR_SET_TIMERSLACK
            if (!gm_rep.timerslack_applied) {
                (void)prctl(PR_SET_TIMERSLACK, 1UL, 0, 0, 0);
            }
#endif
        }
        kira_drop_all_caps();
        (void)kira_kabi_close_inherited_fds(3U);
        if (profile == KIRA_PROFILE_PWA && g_pwa_lw_pol && g_pwa_lw_pol->disable_gpu) {
            if (kira_lw_apply_mdwe_if_gated(g_pwa_lw_pol, g_pwa_lw_url) != 0) {
                fprintf(stderr, "[kira-run] KiraLockdownWeb MDWE failed: %s\n", strerror(errno));
                _exit(126);
            }
        }
        if (profile == KIRA_PROFILE_WORKER) {
            kira_worker_cfg_t wcfg = {
                .untrusted_exec = true,
                .backoff_ms = kira_worker_next_backoff_ms(0U),
                .max_memfd_bytes = KIRA_WORKER_DEFAULT_MEMFD_MAX,
            };
            if (kira_worker_confine(&wcfg) != 0) {
                fprintf(stderr, "[kira-run] Worker confinement failed: %s\n", strerror(errno));
                _exit(126);
            }
        } else {
            if (kira_landlock_enforce(&ll_rs) != 0) {
                fprintf(stderr, "[kira-run] Landlock enforce failed: %s\n", strerror(errno));
                _exit(126);
            }
            if (apply_app_seccomp(profile) != 0) _exit(126);
        }
        if (exec_fd >= 0) {
            /* RUN-W5-2: clear FD_CLOEXEC right before fexecve() to eliminate path TOCTOU */
            int fd_flags = fcntl(exec_fd, F_GETFD);
            if (fd_flags >= 0 && (fd_flags & FD_CLOEXEC) != 0) {
                (void)fcntl(exec_fd, F_SETFD, fd_flags & ~FD_CLOEXEC);
            }
            fexecve(exec_fd, argv_exec, environ);
            _exit(127);
        }
        execv(path, argv_exec);
        _exit(127);
    }
    if (profile == KIRA_PROFILE_WORKER) {
        (void)kira_audit_spawn_mntns(pid);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    (void)kira_gamemode_resume_pids(suspended_pids, suspended_count);
    free(ll_rs_ptr);
    #undef ll_rs
    if (wr < 0) return -2;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -3;
}

/*
 * Open an ELF64 target with O_NOFOLLOW, verify its 64-byte header, and run it sandboxed.
 *
 * Contract:
 *   requires:   argv_exec != NULL; path == NULL || NUL-terminated.
 *   ensures:    Rejects empty/disallowed paths (-5), symlinks/non-regular/truncated
 *               ELF64 headers (-6), and delegates to exec_sandboxed_elf_profile_ex().
 *   terminates: Terminates after child completion or on preflight error.
 *   effects:    Opens path with O_NOFOLLOW, reads 64-byte header, spawns sandboxed child.
 */
__attribute__((noinline)) static int exec_sandboxed_elf_profile(const char *path, char *const argv_exec[],
                                      kira_sec_profile_t profile,
                                      const kira_rlimits_t *limits) {
    if (!path || path[0] == '\0') {
        return -5;
    }
    /* Validate Landlock policy before opening path so disallowed paths return -5 */
    kira_huge_buf_t ll_arena;
    if (!kira_huge_alloc(sizeof(kira_ll_ruleset_t), true, &ll_arena)) {
        return -4;
    }
    kira_ll_ruleset_t *ll_rs_ptr = (kira_ll_ruleset_t *)ll_arena.ptr;
    kira_ll_decision_t dec = KIRA_LL_DENY;
    if (build_profile_app_ruleset(profile, ll_rs_ptr) != 0) {
        fprintf(stderr, "[kira-run] Landlock ruleset initialization failed (profile=%s)\n",
                sec_profile_name(profile));
        kira_huge_free(&ll_arena);
        return -4;
    }
    dec = validate_app_exec_path(ll_rs_ptr, path);
    kira_huge_free(&ll_arena);
    if (dec != KIRA_LL_ALLOW) {
        fprintf(stderr, "[kira-run] Landlock policy DENIED exec of '%s' (profile=%s, decision=%d)\n",
                path, sec_profile_name(profile), (int)dec);
        return -5;
    }

    /* Universal fexecve() with O_NOFOLLOW to eliminate path TOCTOU and reject symlinks. */
    int exec_fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (exec_fd < 0) {
        fprintf(stderr, "[kira-run] Cannot open '%s' (O_NOFOLLOW): %s\n", path, strerror(errno));
        return -6;
    }
    struct stat st;
    if (fstat(exec_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "[kira-run] Target '%s' is not a regular file\n", path);
        close(exec_fd);
        return -6;
    }
    uint8_t hdr[64];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t r = pread(exec_fd, hdr + got, sizeof(hdr) - got, (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[kira-run] Read error on '%s': %s\n", path, strerror(errno));
            close(exec_fd);
            return -6;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got < sizeof(hdr) || hdr[0] != 0x7Fu || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' ||
        hdr[4] != 2u) {
        fprintf(stderr, "[kira-run] Target '%s' is not a valid ELF64 binary\n", path);
        close(exec_fd);
        return -6;
    }
    int rc = exec_sandboxed_elf_profile_ex(path, exec_fd, argv_exec, profile, limits, NULL);
    close(exec_fd);
    return rc;
}

/*
 * Execute an ELF64 binary under the default KIRA_PROFILE_STRICT sandbox.
 *
 * Contract:
 *   requires:   argv_exec != NULL; path == NULL || NUL-terminated.
 *   ensures:    Delegates to exec_sandboxed_elf_profile(path, argv_exec, KIRA_PROFILE_STRICT, NULL).
 *   terminates: Terminates after sandboxed child completion or preflight error.
 *   effects:    Spawns and waits for sandboxed child process.
 */
__attribute__((noinline)) static int exec_sandboxed_elf(const char *path, char *const argv_exec[]) {
    return exec_sandboxed_elf_profile(path, argv_exec, KIRA_PROFILE_STRICT, NULL);
}

/*
 * Validate a package app_id against traversal, slashes, and control characters.
 *
 * Contract:
 *   requires:   app_id == NULL || app_id is NUL-terminated.
 *   ensures:    Returns 0 iff app_id is 1..47 chars of [A-Za-z0-9._-], not "."/"..",
 *               does not start with '.', and contains no ".." substring; else -1.
 *   terminates: Always terminates in O(min(strlen(app_id), 48)) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static int validate_pkg_app_id(const char *app_id) {
    if (!app_id || app_id[0] == '\0' ||
        strcmp(app_id, ".") == 0 || strcmp(app_id, "..") == 0 ||
        app_id[0] == '.') {
        return -1;
    }
    size_t len = strnlen(app_id, 48);
    if (len == 0 || len > 47) {
        return -1;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)app_id[i];
        if (c < 0x20U || c == 0x7FU || c == '/' || c == '\\') {
            return -1;
        }
        bool ok = ((c >= 'a' && c <= 'z') ||
                   (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') ||
                   c == '.' || c == '-' || c == '_');
        if (!ok) {
            return -1;
        }
        if (c == '.' && i + 1 < len && app_id[i + 1] == '.') {
            return -1;
        }
    }
    return 0;
}

/*
 * Check whether canonical path child_canon is strictly nested inside parent_canon.
 *
 * Contract:
 *   requires:   parent_canon == NULL || NUL-terminated; child_canon == NULL || NUL-terminated.
 *   ensures:    Returns true iff child_canon has parent_canon as a strict directory prefix.
 *   terminates: Always terminates in O(strlen(parent_canon)) time.
 *   effects:    Pure; no side effects.
 */
static bool is_path_strictly_inside(const char *parent_canon, const char *child_canon) {
    if (!parent_canon || !child_canon || parent_canon[0] != '/' || child_canon[0] != '/') {
        return false;
    }
    size_t plen = strlen(parent_canon);
    if (plen == 1 && parent_canon[0] == '/') {
        return child_canon[1] != '\0';
    }
    while (plen > 1 && parent_canon[plen - 1] == '/') {
        --plen;
    }
    if (strncmp(child_canon, parent_canon, plen) != 0) {
        return false;
    }
    return child_canon[plen] == '/' && child_canon[plen + 1] != '\0';
}

/*
 * Execute a packaged ELF64 payload from <store_root>/active/<app_id>/payload.bin.
 *
 * Contract:
 *   requires:   store_root == NULL || NUL-terminated; app_id == NULL || NUL-terminated.
 *   ensures:    Validates app_id, canonicalizes store_root/payload via realpath(),
 *               opens payload with O_NOFOLLOW, verifies containment and ELF64 magic,
 *               and executes via fexecve() inside the requested sandbox profile.
 *   terminates: Terminates after sandboxed child completion or on validation/I/O error.
 *   effects:    Filesystem stat/open/read/fchmod and sandboxed process execution.
 */
__attribute__((noinline)) static int cmd_exec_pkg(const char *store_root, const char *app_id,
                        int extra_argc, char **extra_argv,
                        kira_sec_profile_t profile,
                        const kira_rlimits_t *limits) {
    if (!store_root || store_root[0] == '\0') {
        fprintf(stderr, "[kira-run] Invalid empty <store_root> for --exec-pkg\n");
        return 1;
    }
    if (validate_pkg_app_id(app_id) != 0) {
        fprintf(stderr, "[kira-run] Rejected invalid package <app_id> '%s' (must be 1..47 chars of [A-Za-z0-9._-], no traversal or control chars)\n",
                app_id ? app_id : "(null)");
        return 1;
    }

    /* RUN-W4-3: canonicalize store_root and verify payload stays strictly inside it */
    char *canon_store = realpath(store_root, NULL);
    if (!canon_store) {
        fprintf(stderr, "[kira-run] Failed to canonicalize <store_root> '%s': %s\n",
                store_root, strerror(errno));
        return 1;
    }

    char pkg_dir[KIRA_LL_MAX_PATH_LEN];
    int dn = snprintf(pkg_dir, sizeof(pkg_dir), "%s/active/%s", canon_store, app_id);
    if (dn < 0 || (size_t)dn >= sizeof(pkg_dir)) {
        fprintf(stderr, "[kira-run] Package active directory path truncated for '%s'\n", app_id);
        free(canon_store);
        return 1;
    }

    char payload_path[KIRA_LL_MAX_PATH_LEN];
    int pn = snprintf(payload_path, sizeof(payload_path), "%s/payload.bin", pkg_dir);
    if (pn < 0 || (size_t)pn >= sizeof(payload_path)) {
        fprintf(stderr, "[kira-run] Package payload path truncated for '%s'\n", app_id);
        free(canon_store);
        return 1;
    }

    /* RUN-W4-3: open with O_NOFOLLOW so symlinked payload.bin is always rejected */
    int fd = open(payload_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[kira-run] Package payload '%s' open failed: %s\n",
                payload_path, strerror(errno));
        free(canon_store);
        return 1;
    }

    char *canon_payload = realpath(payload_path, NULL);
    if (!canon_payload) {
        fprintf(stderr, "[kira-run] Failed to canonicalize package payload '%s': %s\n",
                payload_path, strerror(errno));
        close(fd);
        free(canon_store);
        return 1;
    }
    if (!is_path_strictly_inside(canon_store, canon_payload)) {
        fprintf(stderr, "[kira-run] Package payload '%s' escapes canonical store root '%s'\n",
                canon_payload, canon_store);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }

    char *canon_pkg_dir = realpath(pkg_dir, NULL);
    if (!canon_pkg_dir || !is_path_strictly_inside(canon_store, canon_pkg_dir)) {
        fprintf(stderr, "[kira-run] Package directory '%s' escapes canonical store root '%s'\n",
                pkg_dir, canon_store);
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }

    /* RUN-W5-2: if <canon_store>/slots/ exists, enforce canonical containment under <canon_store>/slots/<app_id>/ */
    char slots_root[KIRA_LL_MAX_PATH_LEN];
    int srn = snprintf(slots_root, sizeof(slots_root), "%s/slots", canon_store);
    if (srn < 0 || (size_t)srn >= sizeof(slots_root)) {
        fprintf(stderr, "[kira-run] Package slots root path truncated for '%s'\n", app_id);
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }
    struct stat slots_st;
    if (lstat(slots_root, &slots_st) == 0 && S_ISDIR(slots_st.st_mode)) {
        char slots_app_dir[KIRA_LL_MAX_PATH_LEN];
        int san = snprintf(slots_app_dir, sizeof(slots_app_dir), "%s/slots/%s", canon_store, app_id);
        if (san < 0 || (size_t)san >= sizeof(slots_app_dir)) {
            fprintf(stderr, "[kira-run] Package slots app path truncated for '%s'\n", app_id);
            free(canon_pkg_dir);
            free(canon_payload);
            close(fd);
            free(canon_store);
            return 1;
        }
        char *canon_slots_app = realpath(slots_app_dir, NULL);
        if (!canon_slots_app ||
            !is_path_strictly_inside(canon_store, canon_slots_app) ||
            !is_path_strictly_inside(canon_slots_app, canon_pkg_dir) ||
            !is_path_strictly_inside(canon_slots_app, canon_payload)) {
            fprintf(stderr, "[kira-run] Package payload '%s' escapes expected slot root '%s'\n",
                    canon_payload, slots_app_dir);
            free(canon_slots_app);
            free(canon_pkg_dir);
            free(canon_payload);
            close(fd);
            free(canon_store);
            return 1;
        }
        free(canon_slots_app);
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "[kira-run] fstat failed on package payload '%s': %s\n",
                canon_payload, strerror(errno));
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "[kira-run] Package payload '%s' is not a regular file\n", canon_payload);
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }

    struct stat st_canon;
    if (lstat(canon_payload, &st_canon) != 0 ||
        st.st_dev != st_canon.st_dev || st.st_ino != st_canon.st_ino) {
        fprintf(stderr, "[kira-run] Package payload '%s' changed during canonical verification\n",
                canon_payload);
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }

    /* RUN-W4-3 / RUN-W5-2: read first 6 bytes from fd via pread() and verify exact ELF64 magic (\x7FELF + ELFCLASS64) */
    uint8_t hdr[6];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t r = pread(fd, hdr + got, sizeof(hdr) - got, (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[kira-run] Read error on package payload '%s': %s\n",
                    canon_payload, strerror(errno));
            free(canon_pkg_dir);
            free(canon_payload);
            close(fd);
            free(canon_store);
            return 1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got < sizeof(hdr) ||
        hdr[0] != 0x7Fu || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' ||
        hdr[4] != 2u) {
        fprintf(stderr, "[kira-run] Package payload '%s' is not a valid ELF64 binary\n",
                canon_payload);
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }

    /* RUN-W4-3: ensure execute permission on opened fd via fchmod() (never path-based chmod()) */
    if ((st.st_mode & S_IXUSR) == 0) {
        if (fchmod(fd, 0755) != 0) {
            fprintf(stderr, "[kira-run] Failed to ensure execute permission on '%s': %s\n",
                    canon_payload, strerror(errno));
            free(canon_pkg_dir);
            free(canon_payload);
            close(fd);
            free(canon_store);
            return 1;
        }
    }

    size_t n_extra = (extra_argc > 0 && extra_argv != NULL) ? (size_t)extra_argc : 0;
    char **child_argv = (char **)calloc(n_extra + 2, sizeof(char *));
    if (!child_argv) {
        fprintf(stderr, "[kira-run] Out of memory allocating argv for --exec-pkg\n");
        free(canon_pkg_dir);
        free(canon_payload);
        close(fd);
        free(canon_store);
        return 1;
    }
    child_argv[0] = canon_payload;
    for (size_t i = 0; i < n_extra; ++i) {
        child_argv[i + 1] = extra_argv[i];
    }
    child_argv[n_extra + 1] = NULL;

    /* RUN-W5-2: keep validated O_NOFOLLOW fd open and execute via fexecve() */
    int rc = exec_sandboxed_elf_profile_ex(canon_payload, fd, child_argv, profile, limits, canon_pkg_dir);
    close(fd);
    free(child_argv);
    free(canon_pkg_dir);
    free(canon_payload);
    free(canon_store);
    return (rc < 0) ? 1 : rc;
}

/*
 * Validate a PWA URL, resolve Chromium Ozone/lockdown options, and launch or dry-run.
 *
 * Contract:
 *   requires:   url == NULL || NUL-terminated.
 *   ensures:    Validates URL, checks manifest/lockdown policy, prints or executes sandboxed PWA; returns 0 or 1.
 *   terminates: Terminates on dry-run completion or after child exit.
 *   effects:    Heap allocation, filesystem checks, stdout/stderr output, and optional child execution.
 */
__attribute__((noinline)) static int cmd_pwa(const char *url, bool dry_run, bool as_json, bool lockdown, bool disable_gpu) {
    if (validate_pwa_url(url) != 0) {
        fprintf(stderr,
                "[kira-run] Rejected unsafe PWA URL: must use \"https://\" or loopback \"http://localhost\"/\"http://127.0.0.1\"/\"http://[::1]\" without userinfo or unsafe characters\n");
        return 1;
    }

    char slug[KIRA_PWA_PROFILE_ID_MAX];
    make_pwa_slug(url, slug, sizeof(slug));

    const char *detected_bin = find_chromium_bin();
    const char *browser_bin = detected_bin ? detected_bin : "/usr/bin/chromium";

    kira_pwa_manifest_t *manifest_ptr = (kira_pwa_manifest_t *)calloc(1U, sizeof(*manifest_ptr));
    kira_pwa_launch_opts_t *opts_ptr = (kira_pwa_launch_opts_t *)calloc(1U, sizeof(*opts_ptr));
    if (!manifest_ptr || !opts_ptr) {
        free(manifest_ptr);
        free(opts_ptr);
        return 1;
    }
    #define manifest (*manifest_ptr)
    #define opts (*opts_ptr)
    kira_pwa_manifest_init(&manifest);
    snprintf(manifest.name, sizeof(manifest.name), "%s", slug);
    manifest.has_name = true;
    snprintf(manifest.short_name, sizeof(manifest.short_name), "%s", slug);
    manifest.has_short_name = true;
    snprintf(manifest.start_url, sizeof(manifest.start_url), "%s", url);
    manifest.has_start_url = true;
    snprintf(manifest.scope, sizeof(manifest.scope), "%s", url);
    manifest.has_scope = true;
    manifest.display = KIRA_PWA_DISPLAY_STANDALONE;
    manifest.has_display = true;

    memset(&opts, 0, sizeof(opts));
    opts.browser_bin   = browser_bin;
    opts.profile_root  = KIRA_PWA_DEFAULT_PROFILES;
    opts.profile_id    = slug;
    opts.no_first_run  = true;
    opts.isolate_class = true;
    const char *env_lw = getenv("KIRA_PWA_LOCKDOWN");
    if (env_lw && strcmp(env_lw, "1") == 0) lockdown = true;
    const char *env_ng = getenv("KIRA_PWA_DISABLE_GPU");
    if (env_ng && strcmp(env_ng, "1") == 0) disable_gpu = true;
    kira_lw_policy_t *lw_pol_ptr = (kira_lw_policy_t *)calloc(1U, sizeof(*lw_pol_ptr));
    if (!lw_pol_ptr) { free(manifest_ptr); free(opts_ptr); return 1; }
    #define lw_pol (*lw_pol_ptr)
    kira_lw_policy_init(&lw_pol, lockdown, disable_gpu);
    if (lockdown) {
        (void)kira_lw_load_root_config(&lw_pol, NULL);
    }
    opts.lockdown_jitless = lockdown;
    opts.disable_gpu      = disable_gpu;

    kira_pwa_argv_t *pwa_argv_ptr = (kira_pwa_argv_t *)calloc(1U, sizeof(*pwa_argv_ptr));
    if (!pwa_argv_ptr) { free(lw_pol_ptr); free(manifest_ptr); free(opts_ptr); return 1; }
    #define pwa_argv (*pwa_argv_ptr)
    int argv_rc = kira_pwa_build_argv(&manifest, &opts, &pwa_argv);
    if (argv_rc != KIRA_PWA_OK || pwa_argv.argc == 0U) {
        fprintf(stderr, "[kira-run] Rejected PWA launch configuration: %s\n",
                kira_pwa_strerror(argv_rc));
        { free(lw_pol_ptr); free(pwa_argv_ptr); free(manifest_ptr); free(opts_ptr); return 1; }
    }

    char *argv_exec[KIRA_PWA_ARGV_MAX + 3U];
    size_t exec_argc = 0U;
    argv_exec[exec_argc++] = pwa_argv.argv[0];
    argv_exec[exec_argc++] = "--ozone-platform=wayland";
    argv_exec[exec_argc++] = "--enable-features=UseOzonePlatform";
    for (size_t i = 1U; i < pwa_argv.argc; ++i) {
        argv_exec[exec_argc++] = pwa_argv.argv[i];
    }
    argv_exec[exec_argc] = NULL;

    if (dry_run) {
        char *cmdline = (char *)calloc(1U, KIRA_PWA_ARG_BUF_MAX);
        if (!cmdline) { free(lw_pol_ptr); free(pwa_argv_ptr); free(manifest_ptr); free(opts_ptr); return 1; }
        size_t pos = 0U;
        cmdline[0] = '\0';
        for (size_t i = 0U; i < exec_argc; ++i) {
            int wn = snprintf(cmdline + pos, KIRA_PWA_ARG_BUF_MAX - pos,
                              "%s%s", (i > 0U) ? " " : "", argv_exec[i]);
            if (wn < 0 || (size_t)wn >= KIRA_PWA_ARG_BUF_MAX - pos) {
                fprintf(stderr, "[kira-run] PWA command line exceeds buffer limit\n");
                { free(cmdline); free(lw_pol_ptr); free(pwa_argv_ptr); free(manifest_ptr); free(opts_ptr); return 1; }
            }
            pos += (size_t)wn;
        }
        if (as_json) {
            printf("{\n");
            printf("  \"version\": ");
            print_json_string(KIRA_RUN_VERSION);
            printf(",\n");
            printf("  \"mode\": \"dry-run\",\n");
            printf("  \"url\": ");
            print_json_string(url);
            printf(",\n");
            printf("  \"profile\": \"pwa\",\n");
            printf("  \"runtime\": \"Chromium Ozone\",\n");
            printf("  \"sandbox\": \"Chromium-SiteIsolation+Seccomp-BPF\",\n");
            printf("  \"command\": ");
            print_json_string(cmdline);
            printf("\n}\n");
            { free(cmdline); free(lw_pol_ptr); free(pwa_argv_ptr); free(manifest_ptr); free(opts_ptr); return 0; }
        }
        printf("[kira-run] PWA Launch Plan (v%s, dry-run)\n", KIRA_RUN_VERSION);
        printf("  URL       : %s\n", url);
        printf("  Profile   : pwa\n");
        printf("  Runtime   : Chromium Ozone\n");
        printf("  Sandbox   : Chromium-SiteIsolation+Seccomp-BPF\n");
        printf("  Command   : %s\n", cmdline);
        { free(cmdline); free(lw_pol_ptr); free(pwa_argv_ptr); free(manifest_ptr); free(opts_ptr); return 0; }
    }

    if (!detected_bin) {
        fprintf(stderr, "[kira-run] Chromium binary not found (tried /usr/bin/chromium, /usr/bin/chromium-browser, /usr/bin/google-chrome)\n");
        { free(lw_pol_ptr); free(pwa_argv_ptr); free(manifest_ptr); free(opts_ptr); return 1; }
    }

    g_pwa_lw_pol = (lockdown && disable_gpu) ? &lw_pol : NULL;
    g_pwa_lw_url = url;
    int exec_rc = exec_sandboxed_elf_profile(detected_bin, argv_exec, KIRA_PROFILE_PWA, NULL);
    g_pwa_lw_pol = NULL;
    g_pwa_lw_url = NULL;
    #undef manifest
    #undef opts
    #undef lw_pol
    #undef pwa_argv
    free(lw_pol_ptr); free(pwa_argv_ptr);
    free(manifest_ptr);
    free(opts_ptr);
    return (exec_rc < 0) ? 1 : exec_rc;
}

/*
 * Run unit self-tests for Landlock strict, gaming, network, and PWA profile rulesets.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Allocates 4x kira_ll_ruleset_t via 64 KiB mTHP arena, validates path/net decisions, returns 0 or <0.
 *   terminates: Always terminates in bounded time.
 *   effects:    Allocates/frees 64 KiB mTHP arena; exercises path/net checks.
 */
__attribute__((noinline)) static int selftest_landlock_policy(void) {
    typedef struct {
        kira_ll_ruleset_t rs;
        kira_ll_ruleset_t gaming_rs;
        kira_ll_ruleset_t net_rs;
        kira_ll_ruleset_t pwa_rs;
    } ll_st_ws_t;
    kira_huge_buf_t ll_ws_buf = {0};
    if (!kira_huge_alloc_tier(sizeof(ll_st_ws_t), KIRA_HUGE_TIER_64K, true, &ll_ws_buf)) {
        return -1;
    }
    ll_st_ws_t *ll_ws = (ll_st_ws_t *)ll_ws_buf.ptr;
    #define rs (ll_ws->rs)
    #define gaming_rs (ll_ws->gaming_rs)
    #define net_rs (ll_ws->net_rs)
    #define pwa_rs (ll_ws->pwa_rs)
    int ll_rc = 0;
    /* rs in ll_ws */
    if (build_default_app_ruleset(&rs) != 0) { ll_rc = -1; goto ll_out; }

    if (kira_ll_check_path(&rs, "/usr/bin/env", KIRA_LL_FS_EXECUTE | KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -2; goto ll_out; }
    if (kira_ll_check_path(&rs, "/lib/libc.so.6", KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -3; goto ll_out; }
    if (kira_ll_check_path(&rs, "/usr/bin/env", KIRA_LL_FS_WRITE_FILE) != KIRA_LL_DENY)
        { ll_rc = -4; goto ll_out; }
    if (kira_ll_check_path(&rs, "/etc/shadow", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY)
        { ll_rc = -5; goto ll_out; }
    if (kira_ll_check_path(&rs, "/usr/../etc/shadow", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY_TRAVERSAL)
        { ll_rc = -6; goto ll_out; }
    if (validate_app_exec_path(&rs, "./build/kira-ai") != KIRA_LL_ALLOW)
        { ll_rc = -7; goto ll_out; }
    if (validate_app_exec_path(&rs, "../etc/shadow") != KIRA_LL_DENY_TRAVERSAL)
        { ll_rc = -8; goto ll_out; }
    if (kira_ll_check_path(&rs, "/dev/dri/renderD128", KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_DENY)
        { ll_rc = -11; goto ll_out; }

    char *bad_argv1[] = { "/etc/shadow", NULL };
    if (exec_sandboxed_elf("/etc/shadow", bad_argv1) != -5)
        { ll_rc = -9; goto ll_out; }
    char *bad_argv2[] = { "/usr/../etc/shadow", NULL };
    if (exec_sandboxed_elf("/usr/../etc/shadow", bad_argv2) != -5)
        { ll_rc = -10; goto ll_out; }

    /* Verify gaming profile allows /dev/dri and shader cache while keeping /etc/shadow denied */
    /* gaming_rs in ll_ws */
    if (build_profile_app_ruleset(KIRA_PROFILE_GAMING, &gaming_rs) != 0) { ll_rc = -12; goto ll_out; }
    if (kira_ll_check_path(&gaming_rs, "/dev/dri/renderD128",
                           KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -13; goto ll_out; }
    if (kira_ll_check_path(&gaming_rs, "/var/cache/kira/shaders/dxvk.bin",
                           KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -14; goto ll_out; }
    if (kira_ll_check_path(&gaming_rs, "/etc/shadow", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY)
        { ll_rc = -15; goto ll_out; }

    /* Verify network profile enables Landlock-V4 TCP connect while keeping /dev/dri and /etc/shadow denied */
    /* net_rs in ll_ws */
    if (build_profile_app_ruleset(KIRA_PROFILE_NETWORK, &net_rs) != 0) { ll_rc = -16; goto ll_out; }
    if (kira_ll_check_net(&net_rs, 443, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_ALLOW)
        { ll_rc = -17; goto ll_out; }
    if (kira_ll_check_path(&net_rs, "/dev/dri/renderD128",
                           KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_DENY)
        { ll_rc = -18; goto ll_out; }
    if (kira_ll_check_path(&net_rs, "/etc/shadow", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY)
        { ll_rc = -19; goto ll_out; }

    /* Verify PWA profile allows RW /var/lib/kira/pwa, RO /etc/ssl & /usr/share, and TCP 80/443/53 while denying /dev/dri & /etc/shadow */
    /* pwa_rs in ll_ws */
    if (build_profile_app_ruleset(KIRA_PROFILE_PWA, &pwa_rs) != 0) { ll_rc = -24; goto ll_out; }
    if (kira_ll_check_path(&pwa_rs, "/var/lib/kira/pwa/profiles/app",
                           KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -25; goto ll_out; }
    if (kira_ll_check_path(&pwa_rs, "/etc/ssl/certs/ca-certificates.crt",
                           KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -26; goto ll_out; }
    if (kira_ll_check_path(&pwa_rs, "/etc/ssl/certs/ca-certificates.crt",
                           KIRA_LL_FS_WRITE_FILE) != KIRA_LL_DENY)
        { ll_rc = -27; goto ll_out; }
    if (kira_ll_check_path(&pwa_rs, "/usr/share/icons/default.png",
                           KIRA_LL_FS_READ_FILE) != KIRA_LL_ALLOW)
        { ll_rc = -28; goto ll_out; }
    if (kira_ll_check_net(&pwa_rs, 443, KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_ALLOW) { ll_rc = -29; goto ll_out; }
    if (kira_ll_check_net(&pwa_rs, 80,  KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_ALLOW) { ll_rc = -30; goto ll_out; }
    if (kira_ll_check_net(&pwa_rs, 53,  KIRA_LL_NET_CONNECT_TCP) != KIRA_LL_ALLOW) { ll_rc = -31; goto ll_out; }
    if (kira_ll_check_path(&pwa_rs, "/dev/dri/renderD128",
                           KIRA_LL_FS_READ_FILE | KIRA_LL_FS_WRITE_FILE) != KIRA_LL_DENY)
        { ll_rc = -32; goto ll_out; }
    if (kira_ll_check_path(&pwa_rs, "/etc/shadow", KIRA_LL_FS_READ_FILE) != KIRA_LL_DENY)
        { ll_rc = -33; goto ll_out; }
    if (sec_profile_nofile_cap(KIRA_PROFILE_PWA) != KIRA_RLIMIT_NOFILE_PWA)
        { ll_rc = -34; goto ll_out; }

    /* Verify profile parser accepts all 4 profiles and rejects unknown profiles */
    kira_sec_profile_t parsed = KIRA_PROFILE_STRICT;
    if (parse_sec_profile("strict", &parsed) != 0 || parsed != KIRA_PROFILE_STRICT) { ll_rc = -20; goto ll_out; }
    if (parse_sec_profile("gaming", &parsed) != 0 || parsed != KIRA_PROFILE_GAMING) { ll_rc = -21; goto ll_out; }
    if (parse_sec_profile("network", &parsed) != 0 || parsed != KIRA_PROFILE_NETWORK) { ll_rc = -22; goto ll_out; }
    if (parse_sec_profile("pwa", &parsed) != 0 || parsed != KIRA_PROFILE_PWA) { ll_rc = -35; goto ll_out; }
    if (parse_sec_profile("root", &parsed) == 0) { ll_rc = -23; goto ll_out; }

    { ll_rc = 0; goto ll_out; }
ll_out:
    #undef rs
    #undef gaming_rs
    #undef net_rs
    #undef pwa_rs
    kira_huge_free(&ll_ws_buf);
    return ll_rc;
}

/*
 * Fork a child to verify seccomp-BPF enforcement for the given security profile.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Returns 0 iff forked child applies seccomp and observes expected EPERM blocks; else <0.
 *   terminates: Terminates once forked child exits and is reaped via waitpid().
 *   effects:    Forks child process, applies seccomp in child, reads/writes pipe or exit status.
 */
static int selftest_seccomp_profile(kira_sec_profile_t profile) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (apply_app_seccomp(profile) != 0) _exit(10);
#ifdef __NR_ptrace
        errno = 0;
        if (syscall(__NR_ptrace, 0, 0, 0, 0) != -1 || errno != EPERM) _exit(11);
#endif
#ifdef __NR_unshare
        errno = 0;
        if (syscall(__NR_unshare, 0) != -1 || errno != EPERM) _exit(12);
#endif
#ifdef __NR_bpf
        errno = 0;
        if (syscall(__NR_bpf, 0, NULL, 0) != -1 || errno != EPERM) _exit(13);
#endif
        if (profile == KIRA_PROFILE_STRICT) {
#ifdef __NR_socket
            errno = 0;
            if (syscall(__NR_socket, 2, 1, 0) != -1 || errno != EPERM) _exit(14);
#endif
#ifdef __NR_keyctl
            errno = 0;
            if (syscall(__NR_keyctl, 0, 0, 0, 0, 0) != -1 || errno != EPERM) _exit(15);
#endif
        } else if (profile == KIRA_PROFILE_GAMING) {
#ifdef __NR_listen
            errno = 0;
            if (syscall(__NR_listen, -1, 1) != -1 || errno != EPERM) _exit(16);
#endif
#ifdef __NR_socket
            errno = 0;
            long sfd = syscall(__NR_socket, 1, 1, 0);
            if (sfd < 0 && errno == EPERM) _exit(17);
            if (sfd >= 0) close((int)sfd);
#endif
        } else if (profile == KIRA_PROFILE_NETWORK) {
#ifdef __NR_keyctl
            errno = 0;
            if (syscall(__NR_keyctl, 0, 0, 0, 0, 0) != -1 || errno != EPERM) _exit(18);
#endif
#ifdef __NR_listen
            errno = 0;
            if (syscall(__NR_listen, -1, 1) == -1 && errno == EPERM) _exit(19);
#endif
        } else if (profile == KIRA_PROFILE_PWA) {
#ifdef __NR_keyctl
            errno = 0;
            if (syscall(__NR_keyctl, 0, 0, 0, 0, 0) != -1 || errno != EPERM) _exit(20);
#endif
#ifdef __NR_listen
            errno = 0;
            if (syscall(__NR_listen, -1, 1) != -1 || errno != EPERM) _exit(21);
#endif
#ifdef __NR_socket
            errno = 0;
            long sfd = syscall(__NR_socket, 1, 1, 0);
            if (sfd < 0 && errno == EPERM) _exit(22);
            if (sfd >= 0) close((int)sfd);
#endif
        }
        _exit(0);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0) return -2;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -3;
}

/*
 * Run seccomp-BPF enforcement self-tests across strict, gaming, network, and PWA profiles.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all four profiles pass selftest_seccomp_profile(); else -1..-4.
 *   terminates: Terminates after all four child probes exit.
 *   effects:    Forks four child processes.
 */
__attribute__((noinline)) static int selftest_seccomp_enforcement(void) {
    if (selftest_seccomp_profile(KIRA_PROFILE_STRICT) != 0) return -1;
    if (selftest_seccomp_profile(KIRA_PROFILE_GAMING) != 0) return -2;
    if (selftest_seccomp_profile(KIRA_PROFILE_NETWORK) != 0) return -3;
    if (selftest_seccomp_profile(KIRA_PROFILE_PWA) != 0) return -4;
    return 0;
}

/*
 * Fork a child to verify profile-aware RLIMIT_NOFILE, RLIMIT_AS, and RLIMIT_CPU caps.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff rlimits match expected caps for strict and gaming profiles; else <0.
 *   terminates: Terminates once forked child exits and is reaped.
 *   effects:    Forks child process and queries/sets rlimits in child.
 */
__attribute__((noinline)) static int selftest_rlimit_enforcement(void) {
    uint64_t val = 0;
    if (parse_u64_range("16", KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &val) != 0 || val != 16ULL) return -1;
    if (parse_u64_range("65536", KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &val) != 0 || val != 65536ULL) return -2;
    if (parse_u64_range("15", KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &val) == 0) return -3;
    if (parse_u64_range("65537", KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &val) == 0) return -4;
    if (parse_u64_range("-64", KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &val) == 0) return -5;
    if (parse_u64_range("1", KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &val) != 0 || val != 1ULL) return -6;
    if (parse_u64_range("86400", KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &val) != 0 || val != 86400ULL) return -7;
    if (parse_u64_range("0", KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &val) == 0) return -8;
    if (parse_u64_range("86401", KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &val) == 0) return -9;
    if (parse_u64_range("-5", KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &val) == 0) return -10;
    if (parse_u64_range("abc", KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &val) == 0) return -11;

    pid_t pid = fork();
    if (pid < 0) return -12;
    if (pid == 0) {
        kira_rlimits_t overflow_caps = { .mem_mb = UINT64_MAX, .cpu_sec = 0ULL };
        errno = 0;
        if (apply_app_rlimits(KIRA_PROFILE_STRICT, &overflow_caps) == 0 || errno != EOVERFLOW) _exit(19);
        kira_rlimits_t caps = { .mem_mb = 256ULL, .cpu_sec = 5ULL };
        if (apply_app_rlimits(KIRA_PROFILE_STRICT, &caps) != 0) _exit(20);
        struct rlimit rl_as, rl_cpu, rl_core, rl_nofile;
        if (getrlimit(RLIMIT_AS, &rl_as) != 0) _exit(21);
        if (getrlimit(RLIMIT_CPU, &rl_cpu) != 0) _exit(22);
        if (getrlimit(RLIMIT_CORE, &rl_core) != 0) _exit(25);
        if (getrlimit(RLIMIT_NOFILE, &rl_nofile) != 0) _exit(27);
        rlim_t expected_as = (rlim_t)(256ULL * 1024ULL * 1024ULL);
        if (rl_as.rlim_cur == RLIM_INFINITY || rl_as.rlim_cur > expected_as) _exit(23);
        if (rl_cpu.rlim_cur == RLIM_INFINITY || rl_cpu.rlim_cur > (rlim_t)5ULL) _exit(24);
        if (rl_core.rlim_cur != 0 || rl_core.rlim_max != 0) _exit(26);
        if (rl_nofile.rlim_cur == RLIM_INFINITY || rl_nofile.rlim_cur > (rlim_t)KIRA_RLIMIT_NOFILE_STRICT ||
            rl_nofile.rlim_max == RLIM_INFINITY || rl_nofile.rlim_max > (rlim_t)KIRA_RLIMIT_NOFILE_STRICT) _exit(28);
        _exit(0);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0) return -13;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return -14;

    /* Verify gaming profile skips RLIMIT_AS and raises/clamps RLIMIT_NOFILE to min(524288, rlim_max) */
    pid_t gpid = fork();
    if (gpid < 0) return -15;
    if (gpid == 0) {
        struct rlimit before_as, before_nofile, after_as, after_nofile;
        if (getrlimit(RLIMIT_AS, &before_as) != 0) _exit(30);
        if (getrlimit(RLIMIT_NOFILE, &before_nofile) != 0) _exit(31);
        kira_rlimits_t gcaps = { .mem_mb = 256ULL, .cpu_sec = 5ULL };
        if (apply_app_rlimits(KIRA_PROFILE_GAMING, &gcaps) != 0) _exit(32);
        if (getrlimit(RLIMIT_AS, &after_as) != 0) _exit(33);
        if (getrlimit(RLIMIT_NOFILE, &after_nofile) != 0) _exit(34);
        if (after_as.rlim_cur != before_as.rlim_cur || after_as.rlim_max != before_as.rlim_max) _exit(35);
        rlim_t expected_nofile = (rlim_t)KIRA_RLIMIT_NOFILE_GAMING;
        if (before_nofile.rlim_max != RLIM_INFINITY && expected_nofile > before_nofile.rlim_max) {
            expected_nofile = before_nofile.rlim_max;
        }
        if (after_nofile.rlim_cur != expected_nofile || after_nofile.rlim_max != expected_nofile) _exit(36);
        _exit(0);
    }
    int gst = 0;
    do {
        wr = waitpid(gpid, &gst, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0) return -16;
    return (WIFEXITED(gst) && WEXITSTATUS(gst) == 0) ? 0 : -17;
}

/*
 * Run end-to-end self-test for --exec-pkg app_id validation and sandboxed store execution.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Tests valid/invalid app_ids and store payload execution in temp dir; returns 0 or <0.
 *   terminates: Terminates after temp fixture cleanup.
 *   effects:    Creates/removes temp directories and fixtures; spawns sandboxed child.
 */
__attribute__((noinline)) static int selftest_exec_pkg(void) {
    /* Strict <app_id> validation checks */
    if (validate_pkg_app_id("a") != 0) return -1;
    if (validate_pkg_app_id("com.kira.hello_world-1") != 0) return -2;
    if (validate_pkg_app_id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") != 0) return -3; /* 47 chars */
    if (validate_pkg_app_id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0) return -4; /* 48 chars */
    if (validate_pkg_app_id(NULL) == 0) return -5;
    if (validate_pkg_app_id("") == 0) return -6;
    if (validate_pkg_app_id(".") == 0) return -7;
    if (validate_pkg_app_id("..") == 0) return -8;
    if (validate_pkg_app_id("../evil") == 0) return -9;
    if (validate_pkg_app_id("foo/bar") == 0) return -10;
    if (validate_pkg_app_id("foo\\bar") == 0) return -11;
    if (validate_pkg_app_id("bad\x01id") == 0) return -12;
    if (validate_pkg_app_id("bad id") == 0) return -13;
    if (validate_pkg_app_id("a..b") == 0) return -14;

    /* Live --exec-pkg sandboxed execution test via temporary atomic store */
    char ai_rel[KIRA_LL_MAX_PATH_LEN];
    if (resolve_kira_ai_path(ai_rel, sizeof(ai_rel)) != 0) return -15;
    char *ai_abs = realpath(ai_rel, NULL);
    if (ai_abs == NULL) return -16;

    char store_tmpl[KIRA_LL_MAX_PATH_LEN];
    char self_dir[KIRA_LL_MAX_PATH_LEN];
    char *store_root = NULL;
    if (resolve_self_dir(self_dir, sizeof(self_dir)) == 0) {
        int sn = snprintf(store_tmpl, sizeof(store_tmpl), "%s/.kira_run_pkg_XXXXXX", self_dir);
        if (sn > 0 && (size_t)sn < sizeof(store_tmpl)) {
            store_root = mkdtemp(store_tmpl);
        }
    }
    if (!store_root) {
        snprintf(store_tmpl, sizeof(store_tmpl), "/tmp/kira_run_pkg_XXXXXX");
        store_root = mkdtemp(store_tmpl);
    }
    if (!store_root) return -17;

    char active_dir[KIRA_LL_MAX_PATH_LEN];
    char app_dir[KIRA_LL_MAX_PATH_LEN];
    char payload_file[KIRA_LL_MAX_PATH_LEN];
    char sym_app_dir[KIRA_LL_MAX_PATH_LEN];
    char sym_payload_link[KIRA_LL_MAX_PATH_LEN];
    int n1 = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int n2 = snprintf(app_dir, sizeof(app_dir), "%s/active/com.kira.selftest", store_root);
    int n3 = snprintf(payload_file, sizeof(payload_file), "%s/active/com.kira.selftest/payload.bin", store_root);
    int n4 = snprintf(sym_app_dir, sizeof(sym_app_dir), "%s/active/com.kira.symlinktest", store_root);
    int n5 = snprintf(sym_payload_link, sizeof(sym_payload_link), "%s/active/com.kira.symlinktest/payload.bin", store_root);
    if (n1 < 0 || (size_t)n1 >= sizeof(active_dir) ||
        n2 < 0 || (size_t)n2 >= sizeof(app_dir) ||
        n3 < 0 || (size_t)n3 >= sizeof(payload_file) ||
        n4 < 0 || (size_t)n4 >= sizeof(sym_app_dir) ||
        n5 < 0 || (size_t)n5 >= sizeof(sym_payload_link)) {
        free(ai_abs);
        (void)rmdir(store_root);
        return -18;
    }

    int rc = 0;
    if (mkdir(active_dir, 0755) != 0) {
        rc = -19;
    } else if (mkdir(app_dir, 0755) != 0) {
        rc = -20;
    } else {
        /* Copy ai_abs into a regular non-executable file (0644) to test regular-file copy + fchmod(0755) */
        int src_fd = open(ai_abs, O_RDONLY | O_CLOEXEC);
        int dst_fd = (src_fd >= 0) ? open(payload_file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644) : -1;
        if (src_fd < 0 || dst_fd < 0) {
            if (src_fd >= 0) close(src_fd);
            if (dst_fd >= 0) close(dst_fd);
            rc = -21;
        } else {
            uint8_t *copy_buf = (uint8_t *)malloc(8192U);
            if (!copy_buf) { rc = -21; }
            for (; copy_buf != NULL;) {
                ssize_t r = read(src_fd, copy_buf, 8192U);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    rc = -21;
                    break;
                }
                if (r == 0) break;
                size_t off = 0;
                while (off < (size_t)r) {
                    ssize_t w = write(dst_fd, copy_buf + off, (size_t)r - off);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        rc = -21;
                        break;
                    }
                    off += (size_t)w;
                }
                if (rc != 0) break;
            }
            free(copy_buf);
            close(src_fd);
            if (close(dst_fd) != 0 && rc == 0) rc = -21;
        }

        if (rc == 0) {
            char *pkg_args[] = { "--query", "system status" };
            if (cmd_exec_pkg(store_root, "com.kira.selftest", 2, pkg_args, KIRA_PROFILE_STRICT, NULL) != 0) {
                rc = -22;
            } else if (cmd_exec_pkg(store_root, "../etc", 0, NULL, KIRA_PROFILE_STRICT, NULL) == 0) {
                rc = -23;
            } else if (cmd_exec_pkg(store_root, "missing.pkg", 0, NULL, KIRA_PROFILE_STRICT, NULL) == 0) {
                rc = -24;
            } else if (mkdir(sym_app_dir, 0755) != 0) {
                rc = -25;
            } else if (symlink(ai_abs, sym_payload_link) != 0) {
                rc = -26;
            } else if (cmd_exec_pkg(store_root, "com.kira.symlinktest", 2, pkg_args, KIRA_PROFILE_STRICT, NULL) == 0) {
                /* RUN-W4-3: symlinked payload.bin MUST be rejected */
                rc = -27;
            }
        }
    }

    (void)unlink(sym_payload_link);
    (void)rmdir(sym_app_dir);
    (void)unlink(payload_file);
    (void)rmdir(app_dir);
    (void)rmdir(active_dir);
    free(ai_abs);
    (void)rmdir(store_root);
    return rc;
}

/*
 * Decode an unaligned 16-bit little-endian unsigned integer from p[0..1].
 *
 * Contract:
 *   requires:   p != NULL and points to at least 2 readable bytes.
 *   ensures:    Returns the decoded uint16_t value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Decode an unaligned 32-bit little-endian unsigned integer from p[0..3].
 *
 * Contract:
 *   requires:   p != NULL and points to at least 4 readable bytes.
 *   ensures:    Returns the decoded uint32_t value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Decode an unaligned 32-bit big-endian unsigned integer from p[0..3].
 *
 * Contract:
 *   requires:   p != NULL and points to at least 4 readable bytes.
 *   ensures:    Returns the decoded uint32_t value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

/*
 * Decode an unaligned 64-bit little-endian unsigned integer from p[0..7].
 *
 * Contract:
 *   requires:   p != NULL and points to at least 8 readable bytes.
 *   ensures:    Returns the decoded uint64_t value.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

/*
 * Map an ELF e_machine identifier to its canonical architecture string.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns a static NUL-terminated EM_* string or "UNKNOWN".
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *elf_machine_name(uint16_t e_machine) {
    switch (e_machine) {
        case 0x03u: return "EM_386";
        case 0x28u: return "EM_ARM";
        case 0x3Eu: return "EM_X86_64";
        case 0xB7u: return "EM_AARCH64";
        case 0xF3u: return "EM_RISCV";
        default:    return "UNKNOWN";
    }
}

/*
 * Map a kira_waydroid_err_t code to a static snake_case error string.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns "" for KIRA_WAYDROID_OK or a static error string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *waydroid_err_str(kira_waydroid_err_t err) {
    switch (err) {
        case KIRA_WAYDROID_OK:                   return "";
        case KIRA_WAYDROID_ERR_INVALID_ARG:      return "invalid_arg";
        case KIRA_WAYDROID_ERR_PARSE:            return "parse_error";
        case KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL: return "buffer_too_small";
        case KIRA_WAYDROID_ERR_INVALID_STATE:    return "invalid_state";
        case KIRA_WAYDROID_ERR_UNSAFE_INPUT:     return "unsafe_input";
        case KIRA_WAYDROID_ERR_NOT_FOUND:        return "not_found";
        case KIRA_WAYDROID_ERR_LIMIT_REACHED:    return "limit_reached";
        case KIRA_WAYDROID_ERR_MISSING_FIELD:    return "missing_field";
        case KIRA_WAYDROID_ERR_IO:               return "io_error";
        case KIRA_WAYDROID_ERR_BAD_APK:          return "bad_apk";
        case KIRA_WAYDROID_ERR_ZIP_SLIP:         return "zip_slip";
        default:                                 return "unknown_error";
    }
}

/*
 * Validate an Android APK file via Waydroid/ZIP preflight checks and emit text or JSON.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated.
 *   ensures:    Validates APK structure/manifest/Zip-Slip and returns 0 if valid, else 1.
 *   terminates: Always terminates in bounded time for bounded APK files.
 *   effects:    Read-only file inspection; writes stdout/stderr.
 */
__attribute__((noinline)) static int cmd_preflight_apk(const char *path, bool as_json) {
    if (!path || path[0] == '\0') {
        fprintf(stderr, "[kira-run] Missing APK file path for --preflight-apk\n");
        return 1;
    }

    kira_waydroid_apk_check_t check;
    memset(&check, 0, sizeof(check));
    kira_waydroid_err_t err = kira_waydroid_validate_apk_file(path, &check);
    bool ok = (err == KIRA_WAYDROID_OK);
    const char *err_str = waydroid_err_str(err);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"path\": ");
        print_json_string(path);
        printf(",\n");
        printf("  \"ok\": %s,\n", ok ? "true" : "false");
        printf("  \"has_manifest\": %s,\n", check.has_manifest ? "true" : "false");
        printf("  \"dex_count\": %u,\n", (unsigned)check.dex_count);
        printf("  \"native_lib_count\": %u,\n", (unsigned)check.native_lib_count);
        printf("  \"has_zip_slip\": %s,\n", check.has_zip_slip ? "true" : "false");
        printf("  \"error\": ");
        print_json_string(err_str);
        printf("\n}\n");
        return ok ? 0 : 1;
    }

    printf("[kira-run] APK Pre-Flight Validation (v%s)\n", KIRA_RUN_VERSION);
    printf("  Path        : %s\n", path);
    printf("  Status      : %s\n", ok ? "PASS" : "FAIL");
    printf("  Manifest    : %s\n", check.has_manifest ? "present" : "missing");
    printf("  DEX Files   : %u\n", (unsigned)check.dex_count);
    printf("  Native Libs : %u\n", (unsigned)check.native_lib_count);
    if (!ok) {
        if (check.offending_entry[0] != '\0') {
            printf("  Error       : %s (%s)\n", err_str, check.offending_entry);
        } else {
            printf("  Error       : %s\n", err_str);
        }
    }
    return ok ? 0 : 1;
}

/*
 * Validate a DXVK state cache file and optionally quarantine corrupt caches.
 *
 * Contract:
 *   requires:   cache_path == NULL || NUL-terminated.
 *   ensures:    Probes DXVK cache validity, optionally quarantines invalid cache, prints result, returns 0 or 1.
 *   terminates: Always terminates in bounded time.
 *   effects:    Read-only or quarantine-rename I/O on cache_path; writes stdout/stderr.
 */
__attribute__((noinline)) static int cmd_preflight_dxvk(const char *cache_path, bool quarantine, bool as_json) {
    if (!cache_path || cache_path[0] == '\0') {
        fprintf(stderr, "[kira-run] Missing cache file path for --preflight-dxvk\n");
        return 1;
    }

    kira_dxvk_preflight_t pf;
    memset(&pf, 0, sizeof(pf));
    kira_dxvk_status_t st = kira_dxvk_cache_preflight_file(cache_path, true, quarantine, &pf);
    bool ok = (st == KIRA_DXVK_OK && pf.valid);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"path\": ");
        print_json_string(cache_path);
        printf(",\n");
        printf("  \"ok\": %s,\n", ok ? "true" : "false");
        printf("  \"valid\": %s,\n", pf.valid ? "true" : "false");
        printf("  \"quarantined\": %s,\n", pf.quarantined ? "true" : "false");
        printf("  \"entries_checked\": %u,\n", (unsigned)pf.entries_checked);
        printf("  \"corrupt_offset\": %zu,\n", pf.corrupt_offset);
        printf("  \"quarantine_path\": ");
        print_json_string(pf.quarantine_path);
        printf(",\n");
        printf("  \"status\": ");
        print_json_string(kira_dxvk_status_str(pf.status));
        printf("\n}\n");
        return ok ? 0 : 1;
    }

    printf("[kira-run] DXVK State-Cache Pre-Flight (v%s)\n", KIRA_RUN_VERSION);
    printf("  Path            : %s\n", cache_path);
    printf("  Status          : %s (%s)\n", ok ? "PASS" : "FAIL", kira_dxvk_status_str(pf.status));
    printf("  Valid           : %s\n", pf.valid ? "yes" : "no");
    printf("  Entries Checked : %u\n", (unsigned)pf.entries_checked);
    if (!ok) {
        printf("  Corrupt Offset  : %zu\n", pf.corrupt_offset);
    }
    if (pf.quarantined) {
        printf("  Quarantined To  : %s\n", pf.quarantine_path);
    }
    return ok ? 0 : 1;
}

/*
 * Emit an OCI manifest inspection error in text or JSON format.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated; err_msg != NULL.
 *   ensures:    Prints formatted error to stdout (JSON) or stderr (text).
 *   terminates: Always terminates in O(strlen(path) + strlen(err_msg)) time.
 *   effects:    Writes to stdout or stderr.
 */
static void inspect_oci_emit_error(const char *path, const char *err_msg, bool as_json) {
    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"path\": ");
        print_json_string(path ? path : "");
        printf(",\n");
        printf("  \"ok\": false,\n");
        printf("  \"error\": ");
        print_json_string(err_msg ? err_msg : "unknown error");
        printf("\n}\n");
        return;
    }
    printf("[kira-run] OCI Manifest Inspection (v%s)\n", KIRA_RUN_VERSION);
    printf("  Path   : %s\n", path ? path : "");
    printf("  Status : FAIL\n");
    printf("  Error  : %s\n", err_msg ? err_msg : "unknown error");
}

/*
 * Inspect and validate an OCI image manifest JSON file safely.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated.
 *   ensures:    Opens path with O_NOFOLLOW, verifies S_ISREG and <= 1 MiB,
 *               rejects embedded NULs, parses via kira_oci_parse_manifest(), and
 *               emits human or JSON summary; returns 0 on success, 1 on error.
 *   terminates: Always terminates in O(file_size) time.
 *   effects:    Read-only file I/O, heap allocation, and stdout/stderr output.
 */
__attribute__((noinline)) static int cmd_inspect_oci(const char *path, bool as_json) {
    static const uint64_t k_max_manifest_bytes = 1024ULL * 1024ULL;
    if (!path || path[0] == '\0') {
        inspect_oci_emit_error("", "missing manifest path", as_json);
        return 1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        char errbuf[160];
        snprintf(errbuf, sizeof(errbuf), "open failed: %s", strerror(errno));
        inspect_oci_emit_error(path, errbuf, as_json);
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        char errbuf[160];
        snprintf(errbuf, sizeof(errbuf), "fstat failed: %s", strerror(errno));
        close(fd);
        inspect_oci_emit_error(path, errbuf, as_json);
        return 1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        inspect_oci_emit_error(path, "not a regular file", as_json);
        return 1;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > k_max_manifest_bytes) {
        close(fd);
        inspect_oci_emit_error(path, "manifest exceeds 1 MiB limit", as_json);
        return 1;
    }

    size_t expected = (size_t)st.st_size;
    char *buf = (char *)malloc(expected + 1U);
    if (!buf) {
        close(fd);
        inspect_oci_emit_error(path, "out of memory", as_json);
        return 1;
    }

    size_t total = 0;
    while (total < expected) {
        ssize_t n = read(fd, buf + total, expected - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            char errbuf[160];
            snprintf(errbuf, sizeof(errbuf), "read failed: %s", strerror(errno));
            free(buf);
            close(fd);
            inspect_oci_emit_error(path, errbuf, as_json);
            return 1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';

    if (total > 0 && memchr(buf, '\0', total) != NULL) {
        free(buf);
        inspect_oci_emit_error(path, "embedded NUL byte in manifest", as_json);
        return 1;
    }

    kira_oci_manifest_t *manifest = (kira_oci_manifest_t *)calloc(1U, sizeof(*manifest));
    if (!manifest) {
        free(buf);
        inspect_oci_emit_error(path, "out of memory", as_json);
        return 1;
    }
    int rc = kira_oci_parse_manifest(buf, manifest);
    free(buf);

    if (rc != KIRA_OCI_OK) {
        free(manifest);
        inspect_oci_emit_error(path, kira_oci_strerror(rc), as_json);
        return 1;
    }

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"path\": ");
        print_json_string(path);
        printf(",\n");
        printf("  \"ok\": true,\n");
        printf("  \"schema_version\": %d,\n", manifest->schema_version);
        printf("  \"layer_count\": %zu,\n", manifest->layer_count);
        printf("  \"total_layer_bytes\": %llu,\n",
               (unsigned long long)manifest->total_layer_bytes);
        printf("  \"config_digest\": ");
        print_json_string(manifest->config.digest);
        printf("\n}\n");
        free(manifest);
        return 0;
    }

    printf("[kira-run] OCI Manifest Inspection (v%s)\n", KIRA_RUN_VERSION);
    printf("  Path              : %s\n", path);
    printf("  Status            : PASS\n");
    printf("  Schema Version    : %d\n", manifest->schema_version);
    printf("  Config Digest     : %s\n", manifest->config.digest);
    printf("  Layers            : %zu\n", manifest->layer_count);
    printf("  Total Layer Bytes : %llu\n",
           (unsigned long long)manifest->total_layer_bytes);
    free(manifest);
    return 0;
}

/*
 * Map a kira_elfdyn_relro_t enum to "full", "partial", or "none".
 *
 * Contract:
 *   requires:   level is a valid kira_elfdyn_relro_t value.
 *   ensures:    Returns static NUL-terminated RELRO level string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *elfdyn_relro_str(kira_elfdyn_relro_t level) {
    switch (level) {
        case KIRA_ELFDYN_RELRO_FULL:    return "full";
        case KIRA_ELFDYN_RELRO_PARTIAL: return "partial";
        case KIRA_ELFDYN_RELRO_NONE:
        default:                        return "none";
    }
}

/*
 * Check whether a single RUNPATH/RPATH directory segment is world-writable or sticky-less.
 *
 * Contract:
 *   requires:   seg != NULL for len bytes.
 *   ensures:    Returns true if stat succeeds and S_IWOTH is set; false otherwise.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Read-only stat() on the directory segment.
 */
static bool elfdyn_runpath_dir_is_world_writable(const char *seg, size_t len) {
    static const char *const k_unsafe_prefixes[] = {
        "/tmp", "/var/tmp", "/dev/shm"
    };
    for (size_t i = 0; i < sizeof(k_unsafe_prefixes) / sizeof(k_unsafe_prefixes[0]); i++) {
        size_t plen = strlen(k_unsafe_prefixes[i]);
        if (len >= plen && memcmp(seg, k_unsafe_prefixes[i], plen) == 0 &&
            (len == plen || seg[plen] == '/')) {
            return true;
        }
    }
    return false;
}

/*
 * Verify that all DT_RUNPATH/DT_RPATH entries in dyn are absolute, non-empty, and non-world-writable.
 *
 * Contract:
 *   requires:   dyn != NULL.
 *   ensures:    Returns true iff no $ORIGIN/relative/world-writable segments are present.
 *   terminates: Always terminates in O(strlen(runpath)) time.
 *   effects:    Read-only stat() calls on RUNPATH segments.
 */
static bool elfdyn_runpath_is_safe(const kira_elfdyn_info_t *dyn) {
    if (!dyn) {
        return false;
    }
    /* Deprecated DT_RPATH overrides LD_LIBRARY_PATH and is considered unsafe */
    if (dyn->has_rpath) {
        return false;
    }
    if (!dyn->has_runpath) {
        return true;
    }
    const char *rp = dyn->runpath;
    if (rp[0] == '\0') {
        return false;
    }
    const char *p = rp;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t seg_len = colon ? (size_t)(colon - p) : strlen(p);
        /* Empty segment (leading ':', trailing ':', or '::') resolves to CWD */
        if (seg_len == 0u) {
            return false;
        }
        /* Untrusted $ORIGIN / ${ORIGIN} or relative path (must start with '/') */
        if (p[0] != '/') {
            return false;
        }
        /* Reject embedded $ORIGIN expansion or parent traversal segments */
        for (size_t i = 0; i < seg_len; i++) {
            if (p[i] == '$') {
                return false;
            }
            if (p[i] == '.' && (i + 1u) < seg_len && p[i + 1u] == '.') {
                bool left_sep  = (i == 0u || p[i - 1u] == '/');
                bool right_sep = ((i + 2u) == seg_len || p[i + 2u] == '/');
                if (left_sep && right_sep) {
                    return false;
                }
            }
        }
        if (elfdyn_runpath_dir_is_world_writable(p, seg_len)) {
            return false;
        }
        if (!colon) {
            break;
        }
        p = colon + 1;
    }
    return true;
}

/*
 * Check whether any PE section in pe has both WRITE and EXECUTE characteristics.
 *
 * Contract:
 *   requires:   pe != NULL.
 *   ensures:    Returns true iff at least one section has both MEM_WRITE and MEM_EXECUTE.
 *   terminates: Always terminates in O(pe->section_count) time.
 *   effects:    Pure; no side effects.
 */
static bool pe_has_wx_section(const kira_pe_info_t *pe) {
    if (!pe) {
        return false;
    }
    for (size_t i = 0; i < pe->section_count; i++) {
        uint32_t c = pe->sections[i].characteristics;
        if ((c & KIRA_PE_SCN_MEM_WRITE) != 0u &&
            (c & KIRA_PE_SCN_MEM_EXECUTE) != 0u) {
            return true;
        }
    }
    return false;
}

/*
 * Inspect a binary/package file (ELF64, Mach-O, PE64, APK) without executing it.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated.
 *   ensures:    Opens path with O_NOFOLLOW, verifies S_ISREG, reads 4096-byte header,
 *               validates format-specific headers, and prints summary; returns 0 or 1.
 *   terminates: Always terminates in bounded time for valid bounded files.
 *   effects:    Read-only file I/O, heap allocation, and stdout/stderr output.
 */
__attribute__((noinline)) static int cmd_inspect(const char *path, bool as_json) {
    typedef struct {
        union {
            struct {
                kira_macho_fat_index_t idx;
                kira_macho_slice_t     primary;
            } macho;
            kira_elfdyn_info_t dyn;
            kira_pe_info_t pe;
            kira_art_file_info_t art;
        } u;
        uint8_t buf[4096];
    } inspect_ws_t;
    inspect_ws_t *iws = (inspect_ws_t *)calloc(1U, sizeof(*iws));
    if (!iws) {
        return 1;
    }
    #define dyn (iws->u.dyn)
    #define pe (iws->u.pe)
    #define art (iws->u.art)
    #define macho_ws (iws->u.macho)
    int ci_rc = 0;
    uint8_t *buf = iws->buf;
    if (!path || path[0] == '\0') {
        fprintf(stderr, "[kira-run] Missing file path for --inspect\n");
        { ci_rc = 1; goto ci_out; }
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[kira-run] Failed to open '%s': %s\n", path, strerror(errno));
        { ci_rc = 1; goto ci_out; }
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "[kira-run] fstat failed on '%s': %s\n", path, strerror(errno));
        close(fd);
        { ci_rc = 1; goto ci_out; }
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "[kira-run] '%s' is not a regular file\n", path);
        close(fd);
        { ci_rc = 1; goto ci_out; }
    }
    uint64_t size_bytes = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;

    const size_t buf_cap = sizeof(iws->buf);
    size_t n = 0;
    while (n < buf_cap) {
        ssize_t r = read(fd, buf + n, buf_cap - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "[kira-run] Read error on '%s': %s\n", path, strerror(errno));
            close(fd);
            { ci_rc = 1; goto ci_out; }
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);

    /* 1. ELF64: \x7fELF, class == 2 (ELFCLASS64) */
    if (n >= 4 && buf[0] == 0x7Fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
        if (n < 64 || buf[4] != 2u) {
            fprintf(stderr, "[kira-run] Truncated or non-ELF64 header in '%s'\n", path);
            { ci_rc = 1; goto ci_out; }
        }
        uint16_t e_machine = rd_le16(buf + 18);
        uint64_t e_entry   = rd_le64(buf + 24);
        uint16_t e_phnum   = rd_le16(buf + 56);
        uint16_t e_shnum   = rd_le16(buf + 60);

        /* dyn in iws */
        memset(&dyn, 0, sizeof(dyn));
        int dyn_rc = kira_elfdyn_parse_file(path, &dyn);
        if (dyn_rc != KIRA_ELFDYN_OK) {
            fprintf(stderr, "[kira-run] ELF64 hardening inspect failed on '%s': %s\n",
                    path, kira_elfdyn_strerror(dyn_rc));
            { ci_rc = 1; goto ci_out; }
        }

        bool is_pie          = dyn.security.is_pie;
        const char *relro    = elfdyn_relro_str(kira_elfdyn_relro_level(&dyn));
        bool bind_now        = dyn.security.has_bind_now;
        bool nx_stack        = dyn.security.has_nx_stack;
        bool runpath_safe    = elfdyn_runpath_is_safe(&dyn);

        if (as_json) {
            printf("{\n");
            printf("  \"version\": ");
            print_json_string(KIRA_RUN_VERSION);
            printf(",\n");
            printf("  \"path\": ");
            print_json_string(path);
            printf(",\n");
            printf("  \"format\": \"ELF64\",\n");
            printf("  \"e_machine\": %u,\n", (unsigned)e_machine);
            printf("  \"e_entry\": %llu,\n", (unsigned long long)e_entry);
            printf("  \"e_phnum\": %u,\n", (unsigned)e_phnum);
            printf("  \"e_shnum\": %u,\n", (unsigned)e_shnum);
            printf("  \"size_bytes\": %llu,\n", (unsigned long long)size_bytes);
            printf("  \"pie\": %s,\n", is_pie ? "true" : "false");
            printf("  \"relro\": \"%s\",\n", relro);
            printf("  \"bind_now\": %s,\n", bind_now ? "true" : "false");
            printf("  \"nx_stack\": %s,\n", nx_stack ? "true" : "false");
            printf("  \"runpath_safe\": %s\n", runpath_safe ? "true" : "false");
            printf("}\n");
            { ci_rc = 0; goto ci_out; }
        }

        printf("[kira-run] Binary Inspection (v%s)\n", KIRA_RUN_VERSION);
        printf("  Path         : %s\n", path);
        printf("  Format       : ELF64\n");
        printf("  Machine      : 0x%04x (%s)\n", (unsigned)e_machine, elf_machine_name(e_machine));
        printf("  Entry        : 0x%llx\n", (unsigned long long)e_entry);
        printf("  Phnum        : %u\n", (unsigned)e_phnum);
        printf("  Shnum        : %u\n", (unsigned)e_shnum);
        printf("  Size         : %llu bytes\n", (unsigned long long)size_bytes);
        printf("  PIE          : %s\n", is_pie ? "yes" : "no");
        printf("  RELRO        : %s\n", relro);
        printf("  BIND_NOW     : %s\n", bind_now ? "yes" : "no");
        printf("  NX Stack     : %s\n", nx_stack ? "yes" : "no");
        printf("  Runpath Safe : %s\n", runpath_safe ? "yes" : "no");
        { ci_rc = 0; goto ci_out; }
    }

    /* 2. Windows PE32 / PE32+: MZ -> full kira_pe_parse_file() (no 4096-byte e_lfanew cap) */
    if (n >= 2 && buf[0] == 'M' && buf[1] == 'Z') {
        /* pe in iws */
        memset(&pe, 0, sizeof(pe));
        int pe_rc = kira_pe_parse_file(path, &pe);
        if (pe_rc != KIRA_PE_OK) {
            fprintf(stderr, "[kira-run] PE inspection failed on '%s': %s\n",
                    path, kira_pe_strerror(pe_rc));
            { ci_rc = 1; goto ci_out; }
        }

        uint16_t machine      = pe.machine;
        uint16_t num_sections = pe.section_count_raw;
        uint16_t opt_magic    = pe.opt_magic;

        const char *pe_fmt = NULL;
        if (machine == KIRA_PE_MACHINE_AMD64) {
            pe_fmt = "PE64";
        } else if (machine == KIRA_PE_MACHINE_I386) {
            pe_fmt = "PE32";
        } else if (opt_magic == KIRA_PE_MAGIC_PE32_PLUS) {
            pe_fmt = "PE64";
        } else if (opt_magic == KIRA_PE_MAGIC_PE32) {
            pe_fmt = "PE32";
        } else {
            fprintf(stderr, "[kira-run] Unsupported PE architecture (machine=0x%04x, opt_magic=0x%04x) in '%s'\n",
                    (unsigned)machine, (unsigned)opt_magic, path);
            { ci_rc = 1; goto ci_out; }
        }

        bool nx_compat        = (pe.dll_characteristics & KIRA_PE_DLLCHAR_NX_COMPAT) != 0u;
        bool dynamic_base     = (pe.dll_characteristics & KIRA_PE_DLLCHAR_DYNAMIC_BASE) != 0u;
        bool high_entropy     = (pe.dll_characteristics & KIRA_PE_DLLCHAR_HIGH_ENTROPY) != 0u;
        bool guard_cf         = (pe.dll_characteristics & KIRA_PE_DLLCHAR_GUARD_CF) != 0u;
        bool has_wx_section   = pe_has_wx_section(&pe);
        const char *pe_route  = kira_pe_route_str(pe.route);

        if (as_json) {
            printf("{\n");
            printf("  \"version\": ");
            print_json_string(KIRA_RUN_VERSION);
            printf(",\n");
            printf("  \"path\": ");
            print_json_string(path);
            printf(",\n");
            printf("  \"format\": ");
            print_json_string(pe_fmt);
            printf(",\n");
            printf("  \"machine\": %u,\n", (unsigned)machine);
            printf("  \"number_of_sections\": %u,\n", (unsigned)num_sections);
            printf("  \"optional_header_magic\": %u,\n", (unsigned)opt_magic);
            printf("  \"size_bytes\": %llu,\n", (unsigned long long)size_bytes);
            printf("  \"nx_compat\": %s,\n", nx_compat ? "true" : "false");
            printf("  \"dynamic_base\": %s,\n", dynamic_base ? "true" : "false");
            printf("  \"high_entropy\": %s,\n", high_entropy ? "true" : "false");
            printf("  \"guard_cf\": %s,\n", guard_cf ? "true" : "false");
            printf("  \"has_wx_section\": %s,\n", has_wx_section ? "true" : "false");
            printf("  \"proton_route\": ");
            print_json_string(pe_route);
            printf("\n");
            printf("}\n");
            { ci_rc = 0; goto ci_out; }
        }

        printf("[kira-run] Binary Inspection (v%s)\n", KIRA_RUN_VERSION);
        printf("  Path         : %s\n", path);
        printf("  Format       : %s\n", pe_fmt);
        printf("  Machine      : 0x%04x (%s)\n", (unsigned)machine, kira_pe_machine_str(machine));
        printf("  Sections     : %u\n", (unsigned)num_sections);
        printf("  OptMagic     : 0x%04x\n", (unsigned)opt_magic);
        printf("  Size         : %llu bytes\n", (unsigned long long)size_bytes);
        printf("  NX Compat    : %s\n", nx_compat ? "yes" : "no");
        printf("  Dynamic Base : %s\n", dynamic_base ? "yes" : "no");
        printf("  High Entropy : %s\n", high_entropy ? "yes" : "no");
        printf("  Guard CF     : %s\n", guard_cf ? "yes" : "no");
        printf("  W+X Section  : %s\n", has_wx_section ? "yes" : "no");
        printf("  Proton Route : %s\n", pe_route);
        { ci_rc = 0; goto ci_out; }
    }

    /* 3. Android APK: PK\x03\x04 + hardened Waydroid ZIP/APK validation (rejects Zip-Slip) */
    if (n >= 4 && buf[0] == 'P' && buf[1] == 'K' && buf[2] == 0x03u && buf[3] == 0x04u) {
        kira_waydroid_apk_check_t apk_check;
        memset(&apk_check, 0, sizeof(apk_check));
        kira_waydroid_err_t apk_err = kira_waydroid_validate_apk_file(path, &apk_check);
        if (apk_err != KIRA_WAYDROID_OK) {
            if (apk_err == KIRA_WAYDROID_ERR_ZIP_SLIP) {
                fprintf(stderr, "[kira-run] Rejected Zip-Slip APK '%s' (offending entry: %s)\n",
                        path, apk_check.offending_entry);
            } else if (!apk_check.has_manifest && apk_err == KIRA_WAYDROID_ERR_BAD_APK) {
                fprintf(stderr, "[kira-run] Invalid APK or missing AndroidManifest.xml in '%s'\n", path);
            } else {
                fprintf(stderr, "[kira-run] APK validation failed on '%s': %s\n",
                        path, waydroid_err_str(apk_err));
            }
            { ci_rc = 1; goto ci_out; }
        }

        if (as_json) {
            printf("{\n");
            printf("  \"version\": ");
            print_json_string(KIRA_RUN_VERSION);
            printf(",\n");
            printf("  \"path\": ");
            print_json_string(path);
            printf(",\n");
            printf("  \"format\": \"ANDROID_APK\",\n");
            printf("  \"size_bytes\": %llu\n", (unsigned long long)size_bytes);
            printf("}\n");
            { ci_rc = 0; goto ci_out; }
        }

        printf("[kira-run] Binary Inspection (v%s)\n", KIRA_RUN_VERSION);
        printf("  Path      : %s\n", path);
        printf("  Format    : ANDROID_APK\n");
        printf("  Size      : %llu bytes\n", (unsigned long long)size_bytes);
        { ci_rc = 0; goto ci_out; }
    }

    /* 4. Mach-O / Universal Fat Mach-O: 0xFEEDFACF/0xCFFAEDFE, 0xFEEDFACE/0xCEFAEDFE, 0xCAFEBABE/0xBEBAFECA */
    if (n >= 4) {
        uint32_t magic_le = rd_le32(buf);
        bool is_macho_32 = (magic_le == 0xFEEDFACEu || magic_le == 0xCEFAEDFEu);
        bool is_macho_64_or_fat =
            (magic_le == KIRA_MACHO_MAGIC_64 || magic_le == KIRA_MACHO_CIGAM_64 ||
             magic_le == KIRA_MACHO_FAT_MAGIC || magic_le == KIRA_MACHO_FAT_CIGAM ||
             magic_le == KIRA_MACHO_FAT_MAGIC_64 || magic_le == KIRA_MACHO_FAT_CIGAM_64);

        if (is_macho_64_or_fat || is_macho_32) {
            static const char *const k_macho_route = "Darling / Darwin-MachO translation (planned)";
            char arch_buf[128];
            arch_buf[0] = '\0';
            bool is_64bit = false;
            bool is_fat = false;
            uint32_t slice_count = 0;
            const char *filetype_str = "MH_UNKNOWN";
            uint32_t ncmds = 0;
            uint32_t dylib_count = 0;
            uint32_t segment_count = 0;
            bool is_pie = false;
            bool has_wx_segment = false;
            bool has_code_signature = false;

            if (is_macho_64_or_fat) {
                memset(&macho_ws, 0, sizeof(macho_ws));
                int m_rc = kira_macho_parse_file(path, &macho_ws.idx, &macho_ws.primary);
                if (m_rc != KIRA_MACHO_OK) {
                    fprintf(stderr, "[kira-run] Mach-O inspection failed on '%s': %s\n",
                            path, kira_macho_strerror(m_rc));
                    { ci_rc = 1; goto ci_out; }
                }
                if (macho_ws.idx.slice_count == 0) {
                    fprintf(stderr, "[kira-run] Mach-O image '%s' contains no valid slices\n", path);
                    { ci_rc = 1; goto ci_out; }
                }

                is_fat = macho_ws.idx.is_fat;
                slice_count = macho_ws.idx.slice_count;
                size_t used = 0;
                for (uint32_t i = 0; i < macho_ws.idx.slice_count && i < KIRA_MACHO_MAX_FAT_ARCHS; ++i) {
                    const char *cname = kira_macho_cputype_str(macho_ws.idx.slices[i].cputype);
                    int w = snprintf(arch_buf + used, sizeof(arch_buf) - used, "%s%s",
                                     (i > 0) ? "+" : "", cname);
                    if (w > 0 && (size_t)w < sizeof(arch_buf) - used) {
                        used += (size_t)w;
                    }
                }
                if (arch_buf[0] == '\0') {
                    snprintf(arch_buf, sizeof(arch_buf), "unknown");
                }

                const kira_macho_slice_t *primary = &macho_ws.primary;
                is_64bit = (primary->magic == KIRA_MACHO_MAGIC_64) ||
                           ((primary->cputype & KIRA_MACHO_CPU_ARCH_ABI64) != 0u);
                filetype_str = kira_macho_filetype_str(primary->filetype);
                ncmds = primary->ncmds;
                dylib_count = primary->total_dylib_count;
                segment_count = primary->total_segment_count;
                is_pie = primary->is_pie;
                has_wx_segment = primary->has_wx_segment;
                has_code_signature = primary->has_code_signature;
            } else {
                /* 32-bit thin Mach-O header (28 bytes) */
                if (n < 28u) {
                    fprintf(stderr, "[kira-run] Truncated 32-bit Mach-O header in '%s'\n", path);
                    { ci_rc = 1; goto ci_out; }
                }
                bool be = (magic_le == 0xCEFAEDFEu);
                uint32_t cputype    = be ? rd_be32(buf + 4)  : rd_le32(buf + 4);
                uint32_t filetype   = be ? rd_be32(buf + 12) : rd_le32(buf + 12);
                uint32_t h_ncmds    = be ? rd_be32(buf + 16) : rd_le32(buf + 16);
                uint32_t sizeofcmds = be ? rd_be32(buf + 20) : rd_le32(buf + 20);
                uint32_t flags      = be ? rd_be32(buf + 24) : rd_le32(buf + 24);

                if (filetype == 0u || filetype > KIRA_MACHO_MH_KEXT_BUNDLE) {
                    fprintf(stderr, "[kira-run] Invalid 32-bit Mach-O filetype (%u) in '%s'\n",
                            (unsigned)filetype, path);
                    { ci_rc = 1; goto ci_out; }
                }
                if (h_ncmds > KIRA_MACHO_MAX_LOAD_CMDS ||
                    (uint64_t)sizeofcmds > size_bytes - 28ULL) {
                    fprintf(stderr, "[kira-run] Invalid 32-bit Mach-O load commands in '%s'\n", path);
                    { ci_rc = 1; goto ci_out; }
                }

                snprintf(arch_buf, sizeof(arch_buf), "%s", kira_macho_cputype_str(cputype));
                is_64bit = false;
                is_fat = false;
                slice_count = 1u;
                filetype_str = kira_macho_filetype_str(filetype);
                ncmds = h_ncmds;
                is_pie = (flags & KIRA_MACHO_MH_PIE) != 0u;
            }

            if (as_json) {
                printf("{\n");
                printf("  \"version\": ");
                print_json_string(KIRA_RUN_VERSION);
                printf(",\n");
                printf("  \"path\": ");
                print_json_string(path);
                printf(",\n");
                printf("  \"format\": \"Mach-O\",\n");
                printf("  \"architecture\": ");
                print_json_string(arch_buf);
                printf(",\n");
                printf("  \"is_64bit\": %s,\n", is_64bit ? "true" : "false");
                printf("  \"is_fat\": %s,\n", is_fat ? "true" : "false");
                printf("  \"slice_count\": %u,\n", (unsigned)slice_count);
                printf("  \"filetype\": ");
                print_json_string(filetype_str);
                printf(",\n");
                printf("  \"ncmds\": %u,\n", (unsigned)ncmds);
                printf("  \"dylib_count\": %u,\n", (unsigned)dylib_count);
                printf("  \"segment_count\": %u,\n", (unsigned)segment_count);
                printf("  \"pie\": %s,\n", is_pie ? "true" : "false");
                printf("  \"has_wx_segment\": %s,\n", has_wx_segment ? "true" : "false");
                printf("  \"has_code_signature\": %s,\n", has_code_signature ? "true" : "false");
                printf("  \"size_bytes\": %llu,\n", (unsigned long long)size_bytes);
                printf("  \"route\": ");
                print_json_string(k_macho_route);
                printf(",\n");
                printf("  \"ok\": true\n");
                printf("}\n");
                { ci_rc = 0; goto ci_out; }
            }

            printf("[kira-run] Binary Inspection (v%s)\n", KIRA_RUN_VERSION);
            printf("  Path           : %s\n", path);
            printf("  Format         : Mach-O\n");
            printf("  Architecture   : %s\n", arch_buf);
            printf("  64-bit         : %s\n", is_64bit ? "yes" : "no");
            printf("  Universal Fat  : %s (%u slice%s)\n",
                   is_fat ? "yes" : "no", (unsigned)slice_count,
                   slice_count == 1u ? "" : "s");
            printf("  Filetype       : %s\n", filetype_str);
            printf("  Load Commands  : %u\n", (unsigned)ncmds);
            printf("  Dylibs         : %u\n", (unsigned)dylib_count);
            printf("  Segments       : %u\n", (unsigned)segment_count);
            printf("  PIE            : %s\n", is_pie ? "yes" : "no");
            printf("  W+X Segment    : %s\n", has_wx_segment ? "yes" : "no");
            printf("  Code Signature : %s\n", has_code_signature ? "yes" : "no");
            printf("  Size           : %llu bytes\n", (unsigned long long)size_bytes);
            printf("  Route          : %s\n", k_macho_route);
            printf("  OK             : true\n");
            { ci_rc = 0; goto ci_out; }
        }
    }

    /* 5. Android ART VDEX ("vdex") / OAT ("oat\n") via kira_art_parse_file() */
    if ((n >= 4 && ((buf[0] == 'v' && buf[1] == 'd' && buf[2] == 'e' && buf[3] == 'x') ||
                    (buf[0] == 'o' && buf[1] == 'a' && buf[2] == 't' && buf[3] == '\n'))) ||
        has_ext_ci(path, ".vdex") || has_ext_ci(path, ".oat")) {
        /* art in iws */
        memset(&art, 0, sizeof(art));
        int art_rc = kira_art_parse_file(path, &art);
        if (art_rc != KIRA_ART_OK) {
            fprintf(stderr, "[kira-run] ART inspection failed on '%s': %s\n",
                    path, kira_art_strerror(art_rc));
            { ci_rc = 1; goto ci_out; }
        }

        if (art.format == KIRA_ART_FORMAT_VDEX) {
            if (as_json) {
                printf("{\n");
                printf("  \"version\": ");
                print_json_string(KIRA_RUN_VERSION);
                printf(",\n");
                printf("  \"path\": ");
                print_json_string(path);
                printf(",\n");
                printf("  \"format\": \"ANDROID_VDEX\",\n");
                printf("  \"verifier_version\": ");
                print_json_string(art.vdex.verifier_version);
                printf(",\n");
                printf("  \"verifier_version_num\": %u,\n", (unsigned)art.vdex.verifier_version_num);
                printf("  \"number_of_sections\": %u,\n", (unsigned)art.vdex.number_of_sections);
                printf("  \"sections\": [");
                for (uint32_t i = 0; i < art.vdex.number_of_sections && i < KIRA_ART_VDEX_MAX_SECTIONS; ++i) {
                    if (i > 0) printf(", ");
                    printf("{\"kind\": ");
                    print_json_string(kira_art_vdex_section_name(art.vdex.sections[i].section_kind));
                    printf(", \"offset\": %u, \"size\": %u}",
                           (unsigned)art.vdex.sections[i].offset,
                           (unsigned)art.vdex.sections[i].size);
                }
                printf("],\n");
                printf("  \"size_bytes\": %llu,\n", (unsigned long long)size_bytes);
                printf("  \"ok\": true\n");
                printf("}\n");
                { ci_rc = 0; goto ci_out; }
            }

            printf("[kira-run] Binary Inspection (v%s)\n", KIRA_RUN_VERSION);
            printf("  Path         : %s\n", path);
            printf("  Format       : ANDROID_VDEX\n");
            printf("  Verifier Ver : %s (%u)\n", art.vdex.verifier_version,
                   (unsigned)art.vdex.verifier_version_num);
            printf("  Sections     : %u\n", (unsigned)art.vdex.number_of_sections);
            printf("  Size         : %llu bytes\n", (unsigned long long)size_bytes);
            printf("  OK           : true\n");
            { ci_rc = 0; goto ci_out; }
        }

        if (art.format == KIRA_ART_FORMAT_OAT) {
            const char *isa_str = kira_art_isa_name(art.oat.instruction_set);
            const char *filter_raw = kira_art_oat_get_kv(&art.oat, "compiler-filter");
            kira_art_compiler_filter_t filter_enum = kira_art_parse_compiler_filter(filter_raw);
            const char *filter_str = filter_raw ? filter_raw : kira_art_compiler_filter_name(filter_enum);
            bool has_aot = kira_art_filter_has_aot_code(filter_enum);
            bool is_pic = kira_art_oat_is_pic(&art.oat);
            bool is_debuggable = kira_art_oat_is_debuggable(&art.oat);

            if (as_json) {
                printf("{\n");
                printf("  \"version\": ");
                print_json_string(KIRA_RUN_VERSION);
                printf(",\n");
                printf("  \"path\": ");
                print_json_string(path);
                printf(",\n");
                printf("  \"format\": \"ANDROID_OAT\",\n");
                printf("  \"oat_version\": ");
                print_json_string(art.oat.version);
                printf(",\n");
                printf("  \"oat_version_num\": %u,\n", (unsigned)art.oat.version_num);
                printf("  \"isa\": ");
                print_json_string(isa_str);
                printf(",\n");
                printf("  \"dex_file_count\": %u,\n", (unsigned)art.oat.dex_file_count);
                printf("  \"oat_checksum\": %u,\n", (unsigned)art.oat.oat_checksum);
                printf("  \"checksum_valid\": %s,\n", art.oat_checksum_valid ? "true" : "false");
                printf("  \"compiler_filter\": ");
                print_json_string(filter_str);
                printf(",\n");
                printf("  \"has_aot_code\": %s,\n", has_aot ? "true" : "false");
                printf("  \"pic\": %s,\n", is_pic ? "true" : "false");
                printf("  \"debuggable\": %s,\n", is_debuggable ? "true" : "false");
                printf("  \"kv_count\": %zu,\n", art.oat.kv_count);
                printf("  \"size_bytes\": %llu,\n", (unsigned long long)size_bytes);
                printf("  \"ok\": true\n");
                printf("}\n");
                { ci_rc = 0; goto ci_out; }
            }

            printf("[kira-run] Binary Inspection (v%s)\n", KIRA_RUN_VERSION);
            printf("  Path            : %s\n", path);
            printf("  Format          : ANDROID_OAT\n");
            printf("  OAT Version     : %s (%u)\n", art.oat.version, (unsigned)art.oat.version_num);
            printf("  ISA             : %s\n", isa_str);
            printf("  DEX Files       : %u\n", (unsigned)art.oat.dex_file_count);
            printf("  Checksum        : 0x%08x (valid=%s)\n",
                   (unsigned)art.oat.oat_checksum,
                   art.oat_checksum_valid ? "yes" : "no");
            printf("  Compiler Filter : %s (aot=%s)\n", filter_str, has_aot ? "yes" : "no");
            printf("  PIC             : %s\n", is_pic ? "yes" : "no");
            printf("  Debuggable      : %s\n", is_debuggable ? "yes" : "no");
            printf("  KV Pairs        : %zu\n", art.oat.kv_count);
            printf("  Size            : %llu bytes\n", (unsigned long long)size_bytes);
            printf("  OK              : true\n");
            { ci_rc = 0; goto ci_out; }
        }
    }

    fprintf(stderr, "[kira-run] Unknown or truncated binary format in '%s' (%zu bytes read)\n", path, n);
    { ci_rc = 1; goto ci_out; }
ci_out:
    #undef macho_ws
    #undef dyn
    #undef pe
    #undef art
    free(iws);
    return ci_rc;
}

/*
 * Query the running Linux kernel's Landlock ABI version.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns Landlock ABI >= 1 if supported, or -1 if unavailable/unsupported.
 *   terminates: Always terminates in O(1) syscall.
 *   effects:    Read-only landlock_create_ruleset(GET_ABI_VERSION) syscall.
 */
static long probe_landlock_abi(void) {
#if defined(__linux__) && defined(__NR_landlock_create_ruleset)
    errno = 0;
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi >= 0) {
        return abi;
    }
    if (errno == ENOSYS || errno == EOPNOTSUPP) {
        return -1;
    }
    return -1;
#else
    return -1;
#endif
}

/*
 * Probe whether PR_GET_SECCOMP is supported by the running kernel.
 *
 * Contract:
 *   requires:   mode_out == NULL || writable.
 *   ensures:    Returns true and sets *mode_out if PR_GET_SECCOMP succeeds; else false.
 *   terminates: Always terminates in O(1) syscall.
 *   effects:    Read-only prctl(PR_GET_SECCOMP); mutates *mode_out if non-NULL.
 */
static bool probe_seccomp_available(int *mode_out) {
    errno = 0;
    int rc = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    if (rc >= 0) {
        if (mode_out) *mode_out = rc;
        return true;
    }
    if (mode_out) *mode_out = -1;
    return false;
}

/*
 * Fork a child probe to verify PR_SET_NO_NEW_PRIVS support.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns true iff forked child sets PR_SET_NO_NEW_PRIVS=1 and exits 0.
 *   terminates: Terminates once forked probe child exits and is reaped.
 *   effects:    Forks short-lived child process.
 */
static bool probe_no_new_privs_available(void) {
#ifdef PR_GET_NO_NEW_PRIVS
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1) {
        return true;
    }
#endif
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        int rc = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        _exit(rc == 0 ? 0 : 1);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    return (wr >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

typedef struct {
    kira_sec_profile_t profile;
    long     landlock_abi;
    bool     landlock_enforced;
    bool     degraded;
    int      seccomp_mode;
    bool     seccomp_available;
    bool     no_new_privs_available;
    bool     has_nofile;
    rlim_t   rlimit_nofile;
    bool     has_core;
    rlim_t   rlimit_core;
    bool     ruleset_valid;
    bool     ready;
} kira_sandbox_check_t;

/*
 * Populate a kira_sandbox_check_t readiness report for the given security profile.
 *
 * Contract:
 *   requires:   out != NULL.
 *   ensures:    Populates ABI, seccomp, NNP, and Landlock ruleset readiness fields in *out.
 *   terminates: Always terminates in bounded time.
 *   effects:    Allocates/frees temporary ruleset arena via kira_huge_alloc; probes kernel capabilities; mutates *out.
 */
__attribute__((noinline)) static void probe_sandbox_readiness(kira_sec_profile_t profile, kira_sandbox_check_t *out) {
    memset(out, 0, sizeof(*out));
    out->profile = profile;
    out->landlock_abi = probe_landlock_abi();
    out->landlock_enforced = (out->landlock_abi >= 0);
    out->degraded = (out->landlock_abi < 0);
    out->seccomp_mode = -1;
    bool sc_get = probe_seccomp_available(&out->seccomp_mode);
    out->no_new_privs_available = probe_no_new_privs_available();
    out->seccomp_available = sc_get && out->no_new_privs_available;

    struct rlimit rl_nofile;
    if (getrlimit(RLIMIT_NOFILE, &rl_nofile) == 0) {
        out->has_nofile = true;
        out->rlimit_nofile = rl_nofile.rlim_cur;
    }

    struct rlimit rl_core;
    if (getrlimit(RLIMIT_CORE, &rl_core) == 0) {
        out->has_core = true;
        out->rlimit_core = rl_core.rlim_cur;
    }

    kira_huge_buf_t ll_arena;
    uint64_t rs_handled_net = 0ULL;
    out->ruleset_valid = false;
    if (kira_huge_alloc(sizeof(kira_ll_ruleset_t), true, &ll_arena)) {
        kira_ll_ruleset_t *rs_ptr = (kira_ll_ruleset_t *)ll_arena.ptr;
        out->ruleset_valid = (build_profile_app_ruleset(profile, rs_ptr) == 0);
        if (out->ruleset_valid) {
            rs_handled_net = rs_ptr->handled_net;
        }
        kira_huge_free(&ll_arena);
    }
    bool abi_policy_ok = out->ruleset_valid &&
                         (kira_landlock_check_abi_policy(out->landlock_abi,
                                                         rs_handled_net,
                                                         g_require_landlock) == 0);
    out->degraded = (out->landlock_abi < 0) ||
                    (out->ruleset_valid && rs_handled_net != 0ULL &&
                     out->landlock_abi < (long)KIRA_LL_ABI_V4);

    out->ready = out->seccomp_available && out->has_nofile && out->has_core && out->ruleset_valid &&
                 (!g_require_landlock || (out->landlock_enforced && abi_policy_ok));
}

/*
 * Run live sandbox readiness probe for profile and print text or JSON.
 *
 * Contract:
 *   requires:   profile is a valid kira_sec_profile_t value.
 *   ensures:    Prints readiness report and returns 0 if ready, else 1.
 *   terminates: Always terminates in bounded time.
 *   effects:    Probes kernel sandbox features; writes stdout.
 */
__attribute__((noinline)) static int cmd_check_sandbox(kira_sec_profile_t profile, bool as_json) {
    kira_sandbox_check_t chk;
    probe_sandbox_readiness(profile, &chk);

    const char *profile_str = sec_profile_name(profile);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"profile\": ");
        print_json_string(profile_str);
        printf(",\n");
        printf("  \"landlock_abi\": %ld,\n", chk.landlock_abi);
        printf("  \"landlock_enforced\": %s,\n", chk.landlock_enforced ? "true" : "false");
        printf("  \"degraded\": %s,\n", chk.degraded ? "true" : "false");
        printf("  \"require_landlock\": %s,\n", g_require_landlock ? "true" : "false");
        printf("  \"seccomp_available\": %s,\n", chk.seccomp_available ? "true" : "false");
        if (chk.has_nofile && chk.rlimit_nofile != RLIM_INFINITY) {
            printf("  \"rlimit_nofile\": %llu,\n", (unsigned long long)chk.rlimit_nofile);
        } else {
            printf("  \"rlimit_nofile\": -1,\n");
        }
        if (chk.has_core && chk.rlimit_core != RLIM_INFINITY) {
            printf("  \"rlimit_core\": %llu,\n", (unsigned long long)chk.rlimit_core);
        } else {
            printf("  \"rlimit_core\": -1,\n");
        }
        printf("  \"ready\": %s\n", chk.ready ? "true" : "false");
        printf("}\n");
        return chk.ready ? 0 : 1;
    }

    printf("[kira-run] Live Sandbox Readiness Check (v%s)\n", KIRA_RUN_VERSION);
    printf("  Profile       : %s\n", profile_str);
    if (chk.landlock_abi >= 0) {
        printf("  Landlock ABI  : v%ld (supported)\n", chk.landlock_abi);
    } else {
        printf("  Landlock ABI  : %ld (unavailable; fail-open on ENOSYS/EOPNOTSUPP)\n", chk.landlock_abi);
    }
    printf("  Seccomp-BPF   : %s (mode=%d, no_new_privs=%s)\n",
           chk.seccomp_available ? "available" : "unavailable",
           chk.seccomp_mode,
           chk.no_new_privs_available ? "yes" : "no");
    if (chk.has_nofile && chk.rlimit_nofile != RLIM_INFINITY) {
        printf("  RLIMIT_NOFILE : %llu (sandbox_cap=%u)\n",
               (unsigned long long)chk.rlimit_nofile, sec_profile_nofile_cap(profile));
    } else {
        printf("  RLIMIT_NOFILE : unlimited (sandbox_cap=%u)\n", sec_profile_nofile_cap(profile));
    }
    if (chk.has_core && chk.rlimit_core != RLIM_INFINITY) {
        printf("  RLIMIT_CORE   : %llu (sandbox_enforced=0)\n",
               (unsigned long long)chk.rlimit_core);
    } else {
        printf("  RLIMIT_CORE   : unlimited (sandbox_enforced=0)\n");
    }
    printf("  Ready         : %s (landlock_enforced=%s, degraded=%s)\n",
           chk.ready ? "yes" : "no",
           chk.landlock_enforced ? "yes" : "no",
           chk.degraded ? "yes" : "no");
    return chk.ready ? 0 : 1;
}

/*
 * Run hardening self-test covering capability drop, vm.max_map_count, and symlink rejection.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all hardening checks pass; else negative error code.
 *   terminates: Terminates after child probe exits and temp symlink cleanup.
 *   effects:    Forks child, reads /proc/sys/vm/max_map_count, creates/unlinks temp symlink.
 */
__attribute__((noinline)) static int selftest_w11_hardening(void) {
    /* 1. Verify kira_drop_all_caps() executes cleanly in child */
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        kira_drop_all_caps();
#if defined(PR_CAP_AMBIENT) && defined(PR_CAP_AMBIENT_IS_SET)
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 0, 0, 0) == 1) _exit(11);
#endif
        _exit(0);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return -2;

    /* 2. Verify read_vm_max_map_count() reads a positive integer from /proc/sys/vm/max_map_count */
    long map_cnt = -1;
    if (read_vm_max_map_count(&map_cnt) != 0 || map_cnt <= 0) return -3;

    /* 3. Verify --exec rejects symlinks via O_NOFOLLOW + fexecve() */
    char ai_rel[KIRA_LL_MAX_PATH_LEN];
    if (resolve_kira_ai_path(ai_rel, sizeof(ai_rel)) != 0) return -4;
    char *ai_abs = realpath(ai_rel, NULL);
    if (ai_abs == NULL) return -5;
    char self_dir[KIRA_LL_MAX_PATH_LEN];
    if (resolve_self_dir(self_dir, sizeof(self_dir)) != 0) { free(ai_abs); return -6; }
    char sym_path[KIRA_LL_MAX_PATH_LEN];
    int sn = snprintf(sym_path, sizeof(sym_path), "%s/.kira_run_w11_sym_%ld",
                      self_dir, (long)getpid());
    if (sn <= 0 || (size_t)sn >= sizeof(sym_path)) { free(ai_abs); return -7; }
    (void)unlink(sym_path);
    int sym_rc_ln = symlink(ai_abs, sym_path);
    free(ai_abs);
    if (sym_rc_ln != 0) return -8;
    char *sym_argv[] = { sym_path, "--query", "system status", NULL };
    int sym_rc = exec_sandboxed_elf_profile(sym_path, sym_argv, KIRA_PROFILE_STRICT, NULL);
    (void)unlink(sym_path);
    if (sym_rc != -6) return -9;
    return 0;
}

/*
 * Run integration self-test for gamemode PID parse, Landlock fail-closed policy, and PWA validation.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all integration checks pass; else negative error code.
 *   terminates: Always terminates in bounded time.
 *   effects:    Heap allocation and forked child probe.
 */
__attribute__((noinline)) static int selftest_w12_integration(void) {
    /* 1. Verify kira_gm_detect_topo() -> kira_gm_compute_plan() -> kira_gm_apply_plan_self() */
    kira_gm_cpu_topo_t topo;
    if (kira_gm_detect_topo(&topo) != KIRA_GM_OK || topo.total_cores < 1u) return -1;
    kira_gm_plan_t gm_plan;
    if (kira_gm_compute_plan(&topo, true, &gm_plan) != KIRA_GM_OK || !gm_plan.active) return -2;

    pid_t pid = fork();
    if (pid < 0) return -3;
    if (pid == 0) {
        kira_gm_apply_report_t rep;
        memset(&rep, 0, sizeof(rep));
        if (kira_gm_apply_plan_self(&gm_plan, &rep) != KIRA_GM_OK) _exit(11);
        _exit(0);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return -4;

    /* 2. Verify --require-landlock fail-closed behavior when landlock_abi < 0 */
    kira_ll_ruleset_t *rs_ptr = (kira_ll_ruleset_t *)calloc(1U, sizeof(*rs_ptr));
    if (!rs_ptr) return -5;
    #define rs (*rs_ptr)
    if (build_profile_app_ruleset(KIRA_PROFILE_PWA, &rs) != 0) { free(rs_ptr); return -5; }
    long ll_abi = probe_landlock_abi();
    if (ll_abi < 0) {
        if (kira_landlock_enforce_ex(&rs, false) != 0) { free(rs_ptr); return -6; }
        errno = 0;
        int fail_rc = kira_landlock_enforce_ex(&rs, true);
        if (fail_rc != -2 || errno != ENOSYS) { free(rs_ptr); return -7; }
    } else if (ll_abi < (long)KIRA_LL_ABI_V4) {
        errno = 0;
        int fail_rc = kira_landlock_enforce_ex(&rs, true);
        if (fail_rc != -3 || errno != EOPNOTSUPP) { free(rs_ptr); return -7; }
    } else {
        pid_t ll_pid = fork();
        if (ll_pid < 0) { free(rs_ptr); return -8; }
        if (ll_pid == 0) {
            if (kira_landlock_enforce_ex(&rs, true) != 0) _exit(12);
            _exit(0);
        }
        int ll_st = 0;
        do {
            wr = waitpid(ll_pid, &ll_st, 0);
        } while (wr < 0 && errno == EINTR);
        if (wr < 0 || !WIFEXITED(ll_st) || WEXITSTATUS(ll_st) != 0) { free(rs_ptr); return -9; }
    }
    free(rs_ptr);
    return 0;
#undef rs
}

/*
 * Verify profile network capability metadata and Landlock ABI < 4 fail-closed enforcement.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Allocates 4x kira_ll_ruleset_t via 64 KiB mTHP arena, validates policy matrix, returns 0 or <0.
 *   terminates: Always terminates in bounded time.
 *   effects:    Allocates/frees 64 KiB mTHP arena.
 */
__attribute__((noinline)) static int selftest_w13_policy_honesty(void) {
    /* 1. Verify Gaming profile network capability metadata honestly reflects seccomp policy */
    const char *gaming_net = sec_profile_network_cap(KIRA_PROFILE_GAMING);
    if (!gaming_net || strstr(gaming_net, "disabled") != NULL) return -1;
    if (strstr(gaming_net, "outbound") == NULL || strstr(gaming_net, "bind") == NULL) return -2;

    const char *strict_net = sec_profile_network_cap(KIRA_PROFILE_STRICT);
    if (!strict_net || strcmp(strict_net, "disabled") != 0) return -3;

    /* 2. Verify kira_landlock_check_abi_policy() fail-closed matrix for ABI < 4 */
    if (kira_landlock_check_abi_policy(-1, KIRA_LL_ABI_V4_NET_MASK, false) != 0) return -4;
    if (kira_landlock_check_abi_policy(3,  KIRA_LL_ABI_V4_NET_MASK, false) != 0) return -5;

    if (kira_landlock_check_abi_policy(-1, 0ULL, true) != -2) return -6;
    if (kira_landlock_check_abi_policy(0,  0ULL, true) != -2) return -7;
    if (kira_landlock_check_abi_policy(1,  0ULL, true) != 0)  return -8;
    if (kira_landlock_check_abi_policy(3,  0ULL, true) != 0)  return -9;

    if (kira_landlock_check_abi_policy(-1, KIRA_LL_ABI_V4_NET_MASK, true) != -2) return -10;
    if (kira_landlock_check_abi_policy(0,  KIRA_LL_ABI_V4_NET_MASK, true) != -2) return -11;
    if (kira_landlock_check_abi_policy(1,  KIRA_LL_ABI_V4_NET_MASK, true) != -3) return -12;
    if (kira_landlock_check_abi_policy(2,  KIRA_LL_ABI_V4_NET_MASK, true) != -3) return -13;
    if (kira_landlock_check_abi_policy(3,  KIRA_LL_ABI_V4_NET_MASK, true) != -3) return -14;
    if (kira_landlock_check_abi_policy(4,  KIRA_LL_ABI_V4_NET_MASK, true) != 0)  return -15;
    if (kira_landlock_check_abi_policy(5,  KIRA_LL_ABI_V4_NET_MASK, true) != 0)  return -16;

    /* 3. Verify profile rulesets align with ABI < 4 fail-closed policy (64 KiB mTHP arena) */
    kira_huge_buf_t rs_buf = {0};
    if (!kira_huge_alloc_tier(4U * sizeof(kira_ll_ruleset_t), KIRA_HUGE_TIER_64K, true, &rs_buf)) {
        return -17;
    }
    kira_ll_ruleset_t *rs = (kira_ll_ruleset_t *)rs_buf.ptr;
    int rc = 0;
    if (build_profile_app_ruleset(KIRA_PROFILE_STRICT,  &rs[0]) != 0) { rc = -17; goto out; }
    if (build_profile_app_ruleset(KIRA_PROFILE_GAMING,  &rs[1]) != 0) { rc = -18; goto out; }
    if (build_profile_app_ruleset(KIRA_PROFILE_NETWORK, &rs[2]) != 0) { rc = -19; goto out; }
    if (build_profile_app_ruleset(KIRA_PROFILE_PWA,     &rs[3]) != 0) { rc = -20; goto out; }

    if (rs[0].handled_net != 0ULL || rs[1].handled_net != 0ULL) { rc = -21; goto out; }
    if (rs[2].handled_net == 0ULL || rs[3].handled_net == 0ULL) { rc = -22; goto out; }

    if (kira_landlock_check_abi_policy(3, rs[0].handled_net, true) != 0)  { rc = -23; goto out; }
    if (kira_landlock_check_abi_policy(3, rs[1].handled_net, true) != 0)  { rc = -24; goto out; }
    if (kira_landlock_check_abi_policy(3, rs[2].handled_net, true) != -3) { rc = -25; goto out; }
    if (kira_landlock_check_abi_policy(3, rs[3].handled_net, true) != -3) { rc = -26; goto out; }
    if (kira_landlock_check_abi_policy(4, rs[2].handled_net, true) != 0)  { rc = -27; goto out; }
    if (kira_landlock_check_abi_policy(4, rs[3].handled_net, true) != 0)  { rc = -28; goto out; }
out:
    kira_huge_free(&rs_buf);
    return rc;
}

/*
 * Run BlastDoor worker confinement self-test (backoff, sealed memfd, mntns audit, confinement).
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all worker confinement checks pass; else negative error code.
 *   terminates: Terminates after forked worker child exits and is reaped.
 *   effects:    Creates memfd, forks confined worker child, writes/waits.
 */
__attribute__((noinline)) static int selftest_w21_worker_blastdoor(void) {
    /* 1. Verify kira_worker_next_backoff_ms() bounded exponential backoff (10s..1200s, overflow-safe) */
    if (kira_worker_next_backoff_ms(0U) != 10000U) return -1;
    if (kira_worker_next_backoff_ms(1U) != 20000U) return -2;
    if (kira_worker_next_backoff_ms(2U) != 40000U) return -3;
    if (kira_worker_next_backoff_ms(3U) != 80000U) return -4;
    if (kira_worker_next_backoff_ms(6U) != 640000U) return -5;
    if (kira_worker_next_backoff_ms(7U) != 1200000U) return -6;
    if (kira_worker_next_backoff_ms(32U) != 1200000U) return -7;
    if (kira_worker_next_backoff_ms(UINT32_MAX) != 1200000U) return -8;

    /* 2. Verify kira_worker_verify_sealed_memfd() passes sealed memfd and rejects unsealed/oversized */
    if (kira_worker_verify_sealed_memfd(-1, 4096U) == 0) return -9;
#if defined(__linux__)
    int mfd = memfd_create("kira_worker_selftest", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) return -10;
    const char payload[17] = "KIRA_WORKER_OK!!";
    const size_t payload_len = 16U;
    ssize_t wn = write(mfd, payload, payload_len);
    if (wn != (ssize_t)payload_len) {
        close(mfd);
        return -11;
    }
    /* Unsealed memfd must be rejected */
    if (kira_worker_verify_sealed_memfd(mfd, 4096U) == 0) {
        close(mfd);
        return -12;
    }
    /* Partially sealed memfd must be rejected */
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) != 0) {
        close(mfd);
        return -13;
    }
    if (kira_worker_verify_sealed_memfd(mfd, 4096U) == 0) {
        close(mfd);
        return -14;
    }
    /* Fully sealed memfd (WRITE|SHRINK|GROW|SEAL) must pass within max_bytes and reject when oversized */
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) != 0) {
        close(mfd);
        return -15;
    }
    if (kira_worker_verify_sealed_memfd(mfd, 4096U) != 0) {
        close(mfd);
        return -16;
    }
    if (kira_worker_verify_sealed_memfd(mfd, 8U) == 0) {
        close(mfd);
        return -17;
    }
    close(mfd);
#endif

    /* 3. Verify kira_audit_spawn_mntns(getpid()) with graceful ENOSYS/EPERM fallback */
    if (kira_audit_spawn_mntns(0) != -EINVAL) return -18;
    int mnt_rc = kira_audit_spawn_mntns(getpid());
    if (mnt_rc != 0 && mnt_rc != -ENOSYS && mnt_rc != -EPERM) return -19;

    /* 4. Verify KIRA_PROFILE_WORKER parsing and BlastDoor confinement in forked child */
    kira_sec_profile_t parsed = KIRA_PROFILE_STRICT;
    if (parse_sec_profile("worker", &parsed) != 0 || parsed != KIRA_PROFILE_WORKER) return -20;

    kira_worker_cfg_t cfg = {
        .untrusted_exec = false,
        .backoff_ms = kira_worker_next_backoff_ms(0U),
        .max_memfd_bytes = 4096U,
    };
    pid_t pid = fork();
    if (pid < 0) return -21;
    if (pid == 0) {
        if (kira_worker_confine(&cfg) != 0) _exit(21);
        if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(22);
        _exit(0);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return -22;

    /* 5. Verify disallowed syscall under worker confinement triggers SECCOMP_RET_KILL_PROCESS (SIGSYS) */
    pid_t kpid = fork();
    if (kpid < 0) return -23;
    if (kpid == 0) {
        if (kira_worker_confine(&cfg) != 0) _exit(23);
#ifdef __NR_socket
        (void)syscall(__NR_socket, 2, 1, 0);
#endif
        _exit(24);
    }
    int kst = 0;
    do {
        wr = waitpid(kpid, &kst, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0 || !WIFSIGNALED(kst) || WTERMSIG(kst) != SIGSYS) return -24;

    return 0;
}

/* BlastDoor PROT_EXEC BPF Filter Selftest + RunningBoard 15-min Jet-Fuel Bucket. */
#define KIRA_JETFUEL_SLOTS             16U
#define KIRA_JETFUEL_WINDOW_MS         900000ULL /* 15 minutes */
#define KIRA_JETFUEL_DEFAULT_BUDGET_MS 60000ULL  /* 60s CPU burst per 15-min window */

typedef struct {
    pid_t    pid;
    uint64_t starttime_ticks;
    uint64_t budget_ms;
    uint64_t used_ms;
    uint64_t window_start_ms;
    bool     active;
} kira_jetfuel_slot_t;

typedef struct {
    kira_jetfuel_slot_t slots[KIRA_JETFUEL_SLOTS];
    size_t              active_count;
    uint64_t            window_ms;
    uint64_t            default_budget_ms;
} kira_jetfuel_bucket_t;

_Static_assert(sizeof(kira_jetfuel_bucket_t) <= 2048U,
               "kira_jetfuel_bucket_t static footprint must stay <= 2 KiB");

/*
 * Zero-initialize a RunningBoard 15-minute jet-fuel accounting bucket.
 *
 * Contract:
 *   requires:   bucket != NULL.
 *   ensures:    Zeroes *bucket and returns 0, or -EINVAL if bucket == NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *bucket.
 */
static int kira_jetfuel_bucket_init(kira_jetfuel_bucket_t *bucket) {
    if (!bucket) {
        return -EINVAL;
    }
    memset(bucket, 0, sizeof(*bucket));
    for (size_t i = 0; i < KIRA_JETFUEL_SLOTS; ++i) {
        bucket->slots[i].pid = -1;
        bucket->slots[i].active = false;
    }
    bucket->window_ms = KIRA_JETFUEL_WINDOW_MS;
    bucket->default_budget_ms = KIRA_JETFUEL_DEFAULT_BUDGET_MS;
    return 0;
}

/*
 * Read process start time (field 22 in clock ticks) from /proc/<pid>/stat.
 *
 * Contract:
 *   requires:   pid > 0; out_ticks != NULL.
 *   ensures:    Parses /proc/<pid>/stat and writes *out_ticks; returns 0 or negative errno.
 *   terminates: Always terminates in O(1) bounded /proc read.
 *   effects:    Read-only open/read/close of /proc/<pid>/stat; mutates *out_ticks.
 */
static int kira_jetfuel_read_starttime(pid_t pid, uint64_t *out_ticks) {
    if (pid <= 0 || !out_ticks) {
        return -EINVAL;
    }
    char path[64];
    int pn = snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    char buf[1024];
    ssize_t n = 0;
    do {
        n = read(fd, buf, sizeof(buf) - 1U);
    } while (n < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);
    if (n <= 0) {
        return (n < 0) ? -saved_err : -EIO;
    }
    buf[(size_t)n] = '\0';

    /* Safely locate the last ')' to skip comm (field 2), which may contain spaces or parens. */
    const char *rparen = strrchr(buf, ')');
    if (!rparen) {
        return -EPROTO;
    }
    const char *p = rparen + 1;
    int field = 3; /* Next token after ')' is field 3 (state); field 22 is starttime. */
    while (*p != '\0' && field < 22) {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (*p == '\0' || *p == '\n') {
            return -EPROTO;
        }
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') {
            ++p;
        }
        ++field;
    }
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p == '\0' || !isdigit((unsigned char)*p)) {
        return -EPROTO;
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long ticks = strtoull(p, &endp, 10);
    if (errno != 0 || endp == p ||
        (*endp != ' ' && *endp != '\t' && *endp != '\n' && *endp != '\0')) {
        return -EPROTO;
    }
    *out_ticks = (uint64_t)ticks;
    return 0;
}

/*
 * Register or update a PID's jet-fuel CPU/wall budget in bucket.
 *
 * Contract:
 *   requires:   bucket != NULL; pid > 0; budget_ms > 0.
 *   ensures:    Inserts or updates entry keyed by (pid, starttime_ticks); returns 0, -EINVAL, or -ENOSPC.
 *   terminates: Always terminates in O(KIRA_JETFUEL_MAX_SLOTS) time.
 *   effects:    Mutates *bucket.
 */
static int kira_jetfuel_register(kira_jetfuel_bucket_t *bucket,
                                 pid_t pid,
                                 uint64_t starttime_ticks,
                                 uint64_t budget_ms,
                                 uint64_t now_ms) {
    if (!bucket || pid <= 0 || starttime_ticks == 0ULL) {
        return -EINVAL;
    }
    uint64_t eff_budget = (budget_ms > 0ULL)
        ? budget_ms
        : ((bucket->default_budget_ms > 0ULL) ? bucket->default_budget_ms : KIRA_JETFUEL_DEFAULT_BUDGET_MS);

    size_t free_idx = KIRA_JETFUEL_SLOTS;
    for (size_t i = 0; i < KIRA_JETFUEL_SLOTS; ++i) {
        if (bucket->slots[i].active) {
            if (bucket->slots[i].pid == pid) {
                bucket->slots[i].starttime_ticks = starttime_ticks;
                bucket->slots[i].budget_ms = eff_budget;
                bucket->slots[i].used_ms = 0ULL;
                bucket->slots[i].window_start_ms = now_ms;
                return 0;
            }
        } else if (free_idx == KIRA_JETFUEL_SLOTS) {
            free_idx = i;
        }
    }
    if (free_idx == KIRA_JETFUEL_SLOTS) {
        return -ENOSPC;
    }
    bucket->slots[free_idx].pid = pid;
    bucket->slots[free_idx].starttime_ticks = starttime_ticks;
    bucket->slots[free_idx].budget_ms = eff_budget;
    bucket->slots[free_idx].used_ms = 0ULL;
    bucket->slots[free_idx].window_start_ms = now_ms;
    bucket->slots[free_idx].active = true;
    bucket->active_count++;
    return 0;
}

/*
 * Charge delta_ms against a registered PID's jet-fuel budget with PID-reuse protection.
 *
 * Contract:
 *   requires:   bucket != NULL; pid > 0.
 *   ensures:    Verifies starttime match, charges delta_ms, returns 0, -ESRCH, -EDQUOT, or -EINVAL.
 *   terminates: Always terminates in O(KIRA_JETFUEL_MAX_SLOTS) time.
 *   effects:    Mutates matching slot in *bucket.
 */
static int kira_jetfuel_charge(kira_jetfuel_bucket_t *bucket,
                               pid_t pid,
                               uint64_t pid_starttime,
                               uint64_t delta_ms,
                               uint64_t now_ms) {
    if (!bucket || pid <= 0) {
        return -EINVAL;
    }
    kira_jetfuel_slot_t *slot = NULL;
    for (size_t i = 0; i < KIRA_JETFUEL_SLOTS; ++i) {
        if (bucket->slots[i].active && bucket->slots[i].pid == pid) {
            slot = &bucket->slots[i];
            break;
        }
    }
    if (!slot) {
        return -ESRCH;
    }
    /* Guard against PID reuse via /proc/<pid>/stat starttime_ticks comparison */
    if (slot->starttime_ticks != pid_starttime) {
        return -ESRCH;
    }
    uint64_t win_ms = (bucket->window_ms > 0ULL) ? bucket->window_ms : KIRA_JETFUEL_WINDOW_MS;
    if (now_ms >= slot->window_start_ms && (now_ms - slot->window_start_ms) >= win_ms) {
        slot->used_ms = 0ULL;
        slot->window_start_ms = now_ms;
    }
    if (delta_ms > slot->budget_ms || slot->used_ms > slot->budget_ms - delta_ms) {
        slot->used_ms = slot->budget_ms;
        return -EDQUOT;
    }
    slot->used_ms += delta_ms;
    return 0;
}

/*
 * Run unit self-test for jet-fuel bucket registration, PID-reuse rejection, and quota enforcement.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all jet-fuel assertions pass; else negative error code.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Reads /proc/<self>/stat.
 */
__attribute__((noinline)) static int kira_jetfuel_w29_selftest(void) {
    kira_jetfuel_bucket_t bucket;
    if (kira_jetfuel_bucket_init(&bucket) != 0) return -1;

    /* 1. Verify real /proc/self/stat field 22 (starttime_ticks > 0) */
    uint64_t self_ticks = 0ULL;
    pid_t self_pid = getpid();
    if (kira_jetfuel_read_starttime(self_pid, &self_ticks) != 0 || self_ticks == 0ULL) {
        return -2;
    }

    /* 2. Register with default 60000 ms burst budget over 900000 ms (15-min) window */
    const uint64_t t0 = 1000ULL;
    if (kira_jetfuel_register(&bucket, self_pid, self_ticks, 0ULL, t0) != 0) return -3;
    if (bucket.active_count != 1U) return -4;

    /* 3. Valid charges within budget */
    if (kira_jetfuel_charge(&bucket, self_pid, self_ticks, 25000ULL, t0 + 1000ULL) != 0) return -5;
    if (kira_jetfuel_charge(&bucket, self_pid, self_ticks, 35000ULL, t0 + 2000ULL) != 0) return -6;

    /* 4. Budget exhaustion returns -EDQUOT */
    if (kira_jetfuel_charge(&bucket, self_pid, self_ticks, 1ULL, t0 + 3000ULL) != -EDQUOT) return -7;

    /* 5. PID-reuse starttime_ticks mismatch returns -ESRCH */
    if (kira_jetfuel_charge(&bucket, self_pid, self_ticks + 1ULL, 100ULL, t0 + 4000ULL) != -ESRCH) {
        return -8;
    }

    /* 6. Clean 15-min (900000 ms) window refill */
    if (kira_jetfuel_charge(&bucket, self_pid, self_ticks, 10000ULL, t0 + KIRA_JETFUEL_WINDOW_MS) != 0) {
        return -9;
    }
    if (bucket.slots[0].used_ms != 10000ULL) return -10;

    /* 7. Unregistered PID returns -ESRCH */
    if (kira_jetfuel_charge(&bucket, self_pid + 99999, self_ticks, 10ULL, t0 + KIRA_JETFUEL_WINDOW_MS) != -ESRCH) {
        return -11;
    }
    return 0;
}

/*
 * Fork a child to verify BlastDoor seccomp-BPF blocks PROT_EXEC mmap/mprotect.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff child worker seccomp allows RW mmap and kills/blocks PROT_EXEC; else <0.
 *   terminates: Terminates once forked child processes exit and are reaped.
 *   effects:    Forks child processes and maps/unmaps anonymous memory in child.
 */
__attribute__((noinline)) static int kira_blastdoor_prot_exec_w29_selftest(void) {
    struct sock_filter insns[256];
    struct sock_fprog prog;
    if (build_worker_seccomp_bpf(false, insns, 256U, &prog) != 0 || prog.len == 0U) {
        return -1;
    }
    if (kira_seccomp_verify(insns, prog.len, NULL) != KIRA_SECCOMP_OK) {
        return -2;
    }

    /* Verify emitted BPF bytecode contains BPF_ALU | BPF_AND | BPF_K with PROT_EXEC (0x4U) */
    size_t and_prot_exec_count = 0U;
    for (size_t i = 0; i < (size_t)prog.len; ++i) {
        if (insns[i].code == (uint16_t)(BPF_ALU | BPF_AND | BPF_K) &&
            insns[i].k == (uint32_t)PROT_EXEC) {
            and_prot_exec_count++;
        }
    }
    if (and_prot_exec_count < 2U) {
        return -3;
    }

    /* Verify software cBPF evaluator allows non-exec mmap/mprotect and kills PROT_EXEC */
    struct seccomp_data sd;
    uint32_t ret = 0U;

#ifdef __NR_mmap
    memset(&sd, 0, sizeof(sd));
    sd.arch = KIRA_AUDIT_ARCH;
    sd.nr = __NR_mmap;
    sd.args[2] = (uint64_t)(PROT_READ | PROT_WRITE);
    if (kira_seccomp_eval(insns, prog.len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_ALLOW) {
        return -4;
    }
    sd.args[2] = (uint64_t)(PROT_READ | PROT_EXEC);
    if (kira_seccomp_eval(insns, prog.len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        return -5;
    }
    sd.args[2] = (uint64_t)PROT_EXEC;
    if (kira_seccomp_eval(insns, prog.len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        return -6;
    }
#endif

#ifdef __NR_mprotect
    memset(&sd, 0, sizeof(sd));
    sd.arch = KIRA_AUDIT_ARCH;
    sd.nr = __NR_mprotect;
    sd.args[2] = (uint64_t)(PROT_READ | PROT_WRITE);
    if (kira_seccomp_eval(insns, prog.len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_ALLOW) {
        return -7;
    }
    sd.args[2] = (uint64_t)(PROT_READ | PROT_EXEC);
    if (kira_seccomp_eval(insns, prog.len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        return -8;
    }
    sd.args[2] = (uint64_t)(PROT_READ | PROT_WRITE | PROT_EXEC);
    if (kira_seccomp_eval(insns, prog.len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        return -9;
    }
#endif

    /* Live kernel seccomp enforcement: non-exec mmap succeeds, PROT_EXEC mmap kills with SIGSYS */
    pid_t pid = fork();
    if (pid < 0) return -10;
    if (pid == 0) {
        if (apply_worker_seccomp(false) != 0) _exit(11);
        void *rw = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rw == MAP_FAILED) _exit(12);
        (void)munmap(rw, 4096U);
        (void)mmap(NULL, 4096U, PROT_READ | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        _exit(13);
    }
    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (wr < 0 || !WIFSIGNALED(st) || WTERMSIG(st) != SIGSYS) {
        return -11;
    }

    return 0;
}

/* KiraJobRing — fixed 64-slot pidfd/clone3 + epoll + pipe-lease lossless job reaper. */
typedef int (*kira_job_fn_t)(void *arg);

typedef struct {
    uint64_t flags;
    uint64_t pidfd;
    uint64_t child_tid;
    uint64_t parent_tid;
    uint64_t exit_signal;
    uint64_t stack;
    uint64_t stack_size;
    uint64_t tls;
    uint64_t set_tid;
    uint64_t set_tid_size;
    uint64_t cgroup;
} kira_clone_args_t;

typedef struct {
    pid_t pid;
    int   pidfd;
    int   lease_rfd;
    int   cg_fd;
    int   wstatus;
    bool  active;
    bool  exited;
} kira_job_slot_t;

typedef struct {
    kira_job_slot_t slots[64];
    size_t          active_count;
    size_t          reaped_total;
    int             epoll_fd;
} kira_job_ring_t;

/*
 * Initialize a 64-slot KiraJobRing with epoll and slot reset.
 *
 * Contract:
 *   requires:   ring != NULL.
 *   ensures:    Initializes ring->epfd and all 64 slots; returns 0 or negative errno.
 *   terminates: Always terminates in O(KIRA_JOBRING_MAX_SLOTS) time.
 *   effects:    Creates epoll fd; mutates *ring.
 */
static int kira_jobring_init(kira_job_ring_t *ring) {
    if (!ring) {
        return -EINVAL;
    }
    memset(ring, 0, sizeof(*ring));
    for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
        ring->slots[i].pid = -1;
        ring->slots[i].pidfd = -1;
        ring->slots[i].lease_rfd = -1;
        ring->slots[i].cg_fd = -1;
        ring->slots[i].wstatus = 0;
        ring->slots[i].active = false;
        ring->slots[i].exited = false;
    }
    ring->active_count = 0;
    ring->reaped_total = 0;
    ring->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (ring->epoll_fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    return 0;
}

/*
 * Close pidfd and notification pipe FDs for a single job ring slot.
 *
 * Contract:
 *   requires:   ring != NULL; slot != NULL.
 *   ensures:    Removes pidfd from epoll if open and closes pidfd and pipe FDs.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Closes file descriptors and mutates *slot.
 */
static void kira_jobring_close_slot_fds(kira_job_ring_t *ring, kira_job_slot_t *slot) {
    if (!slot) {
        return;
    }
    if (slot->pidfd >= 0) {
        if (ring && ring->epoll_fd >= 0) {
            (void)epoll_ctl(ring->epoll_fd, EPOLL_CTL_DEL, slot->pidfd, NULL);
        }
        close(slot->pidfd);
        slot->pidfd = -1;
    }
    if (slot->lease_rfd >= 0) {
        if (ring && ring->epoll_fd >= 0) {
            (void)epoll_ctl(ring->epoll_fd, EPOLL_CTL_DEL, slot->lease_rfd, NULL);
        }
        close(slot->lease_rfd);
        slot->lease_rfd = -1;
    }
}

/*
 * Convert a waitid siginfo_t exit/signal status into a POSIX waitpid wstatus integer.
 *
 * Contract:
 *   requires:   si != NULL.
 *   ensures:    Returns encoded waitpid status matching WIFEXITED/WIFSIGNALED.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static int kira_jobring_siginfo_to_wstatus(const siginfo_t *si) {
    if (!si) {
        return 0;
    }
    if (si->si_code == CLD_EXITED) {
        return (si->si_status & 0xFF) << 8;
    }
    if (si->si_code == CLD_KILLED) {
        return (si->si_status & 0x7F);
    }
    if (si->si_code == CLD_DUMPED) {
        return (si->si_status & 0x7F) | 0x80;
    }
    return si->si_status;
}

/*
 * Reap an exited job slot via waitid(P_PIDFD) and invoke cleanup if reaped.
 *
 * Contract:
 *   requires:   ring != NULL; idx < KIRA_JOBRING_MAX_SLOTS.
 *   ensures:    Returns 1 if reaped, 0 if still running, or negative errno on error.
 *   terminates: Terminates immediately when blocking==false, or on child exit when blocking==true.
 *   effects:    Invokes waitid/waitpid, closes slot FDs, mutates ring->slots[idx].
 */
static int kira_jobring_try_reap_slot(kira_job_ring_t *ring, size_t idx, bool blocking) {
    if (!ring || idx >= KIRA_JOBRING_SLOTS) {
        return -EINVAL;
    }
    kira_job_slot_t *slot = &ring->slots[idx];
    if (!slot->active) {
        return 0;
    }

    int wstatus = 0;
    bool reaped = false;
    int flags = WEXITED | (blocking ? 0 : WNOHANG);

    if (slot->pidfd >= 0) {
        siginfo_t si;
        memset(&si, 0, sizeof(si));
        int rc;
        do {
            rc = waitid(P_PIDFD, (id_t)slot->pidfd, &si, flags);
        } while (rc < 0 && errno == EINTR);
        if (rc == 0) {
            if (si.si_pid > 0) {
                wstatus = kira_jobring_siginfo_to_wstatus(&si);
                reaped = true;
            }
        } else if (errno == EINVAL || errno == ENOSYS) {
            pid_t wr;
            do {
                wr = waitpid(slot->pid, &wstatus, blocking ? 0 : WNOHANG);
            } while (wr < 0 && errno == EINTR);
            if (wr == slot->pid) {
                reaped = true;
            }
        } else if (errno == ECHILD) {
            reaped = true;
        }
    } else if (slot->pid > 0) {
        pid_t wr;
        do {
            wr = waitpid(slot->pid, &wstatus, blocking ? 0 : WNOHANG);
        } while (wr < 0 && errno == EINTR);
        if (wr == slot->pid || (wr < 0 && errno == ECHILD)) {
            reaped = true;
        }
    }

    if (!reaped) {
        return 0;
    }

    slot->wstatus = wstatus;
    kira_jobring_close_slot_fds(ring, slot);
    slot->active = false;
    slot->exited = true;
    if (ring->active_count > 0) {
        ring->active_count--;
    }
    ring->reaped_total++;
    return 1;
}

/*
 * Close inherited job-ring epoll and slot FDs inside a newly forked child.
 *
 * Contract:
 *   requires:   ring != NULL.
 *   ensures:    Closes ring->epfd and any inherited slot pidfds/pipe ends.
 *   terminates: Always terminates in O(KIRA_JOBRING_MAX_SLOTS) time.
 *   effects:    Closes file descriptors in the child process.
 */
static void kira_jobring_child_cleanup_fds(const kira_job_ring_t *ring) {
    if (!ring) {
        return;
    }
    if (ring->epoll_fd >= 0) {
        close(ring->epoll_fd);
    }
    for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
        if (ring->slots[i].pidfd >= 0) {
            close(ring->slots[i].pidfd);
        }
        if (ring->slots[i].lease_rfd >= 0) {
            close(ring->slots[i].lease_rfd);
        }
    }
}

/*
 * Spawn a job function in a new child (optionally inside cgroup cg_fd) and track via pidfd.
 *
 * Contract:
 *   requires:   ring != NULL; fn != NULL.
 *   ensures:    Allocates a free slot, spawns child, registers pidfd in epoll, returns slot index or <0.
 *   terminates: Always terminates in O(KIRA_JOBRING_MAX_SLOTS) time.
 *   effects:    Forks/clones child process, creates pipe, registers epoll fd, mutates *ring.
 */
static int kira_jobring_spawn_cg(kira_job_ring_t *ring, int cg_fd, kira_job_fn_t fn, void *arg) {
    if (!ring || !fn || ring->epoll_fd < 0) {
        return -EINVAL;
    }
    size_t idx = KIRA_JOBRING_SLOTS;
    for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
        if (!ring->slots[i].active) {
            idx = i;
            break;
        }
    }
    if (idx >= KIRA_JOBRING_SLOTS) {
        return -ENOSPC;
    }

    int lease_pipe[2] = { -1, -1 };
    if (pipe2(lease_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }

    pid_t parent_pid = getpid();
    pid_t child_pid = -1;
    int pidfd = -1;
    bool used_clone3 = false;

    /* Primary path: atomic clone3(CLONE_PIDFD [| CLONE_INTO_CGROUP]) */
    kira_clone_args_t cl;
    memset(&cl, 0, sizeof(cl));
    cl.flags = KIRA_CLONE_PIDFD;
    cl.pidfd = (uint64_t)(uintptr_t)&pidfd;
    cl.exit_signal = (uint64_t)SIGCHLD;
    if (cg_fd >= 0) {
        cl.flags |= KIRA_CLONE_INTO_CGROUP;
        cl.cgroup = (uint64_t)(unsigned int)cg_fd;
    }

    errno = 0;
    long cl_rc = syscall(SYS_clone3, &cl, sizeof(cl));
    if (cl_rc < 0 && cg_fd >= 0 && (errno == EINVAL || errno == EBADF || errno == EPERM || errno == ENOSYS)) {
        /* Retry clone3 without CLONE_INTO_CGROUP if cgroup fd unsupported in current environment */
        memset(&cl, 0, sizeof(cl));
        cl.flags = KIRA_CLONE_PIDFD;
        cl.pidfd = (uint64_t)(uintptr_t)&pidfd;
        cl.exit_signal = (uint64_t)SIGCHLD;
        errno = 0;
        cl_rc = syscall(SYS_clone3, &cl, sizeof(cl));
    }

    if (cl_rc == 0) {
        /* Child process (clone3) */
        close(lease_pipe[0]);
        kira_jobring_child_cleanup_fds(ring);
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent_pid) {
            close(lease_pipe[1]);
            _exit(127);
        }
        int jrc = fn(arg);
        close(lease_pipe[1]);
        _exit(jrc & 0xFF);
    } else if (cl_rc > 0) {
        child_pid = (pid_t)cl_rc;
        used_clone3 = true;
    } else if (errno == ENOSYS || errno == EPERM) {
        /* Fallback path: fork() + race-free sync pipe + SYS_pidfd_open */
        int sync_pipe[2] = { -1, -1 };
        if (pipe2(sync_pipe, O_CLOEXEC) != 0) {
            int err = errno;
            close(lease_pipe[0]);
            close(lease_pipe[1]);
            return (err > 0) ? -err : -EIO;
        }
        pid_t fpid = fork();
        if (fpid < 0) {
            int err = errno;
            close(sync_pipe[0]);
            close(sync_pipe[1]);
            close(lease_pipe[0]);
            close(lease_pipe[1]);
            return (err > 0) ? -err : -EAGAIN;
        }
        if (fpid == 0) {
            close(sync_pipe[1]);
            close(lease_pipe[0]);
            kira_jobring_child_cleanup_fds(ring);
            (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (getppid() != parent_pid) {
                close(sync_pipe[0]);
                close(lease_pipe[1]);
                _exit(127);
            }
            char gate = 0;
            ssize_t r;
            do {
                r = read(sync_pipe[0], &gate, 1);
            } while (r < 0 && errno == EINTR);
            close(sync_pipe[0]);
            int jrc = fn(arg);
            close(lease_pipe[1]);
            _exit(jrc & 0xFF);
        }
        close(sync_pipe[0]);
        child_pid = fpid;
        pidfd = (int)syscall(SYS_pidfd_open, child_pid, 0U);
        close(sync_pipe[1]); /* Release child after pidfd_open */
    } else {
        int err = errno;
        close(lease_pipe[0]);
        close(lease_pipe[1]);
        return (err > 0) ? -err : -EAGAIN;
    }

    /* Parent holds only lease_rfd (read end); child holds write end until exit */
    close(lease_pipe[1]);

    if (!used_clone3 && pidfd < 0) {
        /* Attempt one final SYS_pidfd_open if not already opened */
        pidfd = (int)syscall(SYS_pidfd_open, child_pid, 0U);
    }
    if (pidfd >= 0) {
        (void)fcntl(pidfd, F_SETFD, FD_CLOEXEC);
    }

    if (pidfd >= 0) {
        struct epoll_event pev;
        memset(&pev, 0, sizeof(pev));
        pev.events = EPOLLIN;
        pev.data.u64 = ((uint64_t)idx << 1) | 0ULL;
        if (epoll_ctl(ring->epoll_fd, EPOLL_CTL_ADD, pidfd, &pev) != 0) {
            int err = errno;
            (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
            (void)kill(child_pid, SIGKILL);
            int st = 0;
            (void)waitpid(child_pid, &st, 0);
            close(pidfd);
            close(lease_pipe[0]);
            return (err > 0) ? -err : -EIO;
        }
    }

    struct epoll_event lev;
    memset(&lev, 0, sizeof(lev));
    lev.events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLONESHOT;
    lev.data.u64 = ((uint64_t)idx << 1) | 1ULL;
    if (epoll_ctl(ring->epoll_fd, EPOLL_CTL_ADD, lease_pipe[0], &lev) != 0) {
        int err = errno;
        if (pidfd >= 0) {
            (void)epoll_ctl(ring->epoll_fd, EPOLL_CTL_DEL, pidfd, NULL);
            (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
            close(pidfd);
        }
        (void)kill(child_pid, SIGKILL);
        int st = 0;
        (void)waitpid(child_pid, &st, 0);
        close(lease_pipe[0]);
        return (err > 0) ? -err : -EIO;
    }

    kira_job_slot_t *slot = &ring->slots[idx];
    slot->pid = child_pid;
    slot->pidfd = pidfd;
    slot->lease_rfd = lease_pipe[0];
    slot->cg_fd = cg_fd;
    slot->wstatus = 0;
    slot->active = true;
    slot->exited = false;
    ring->active_count++;
    return (int)idx;
}

/*
 * Poll epoll for exited job-ring slots and reap all ready children.
 *
 * Contract:
 *   requires:   ring != NULL.
 *   ensures:    Reaps exited slots up to timeout_ms and returns reaped count (>= 0) or negative errno.
 *   terminates: Terminates within timeout_ms (or immediately on ready events).
 *   effects:    Invokes epoll_wait and waitid/waitpid; mutates *ring.
 */
static int kira_jobring_poll_reap(kira_job_ring_t *ring, int timeout_ms) {
    if (!ring || ring->epoll_fd < 0) {
        return -EINVAL;
    }
    if (ring->active_count == 0) {
        return 0;
    }

    struct epoll_event events[KIRA_JOBRING_SLOTS * 2];
    int nfds;
    do {
        nfds = epoll_wait(ring->epoll_fd, events, (int)(KIRA_JOBRING_SLOTS * 2), timeout_ms);
    } while (nfds < 0 && errno == EINTR);
    if (nfds < 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }

    int reaped = 0;
    for (int i = 0; i < nfds; ++i) {
        size_t idx = (size_t)(events[i].data.u64 >> 1);
        if (idx < KIRA_JOBRING_SLOTS && ring->slots[idx].active) {
            int r = kira_jobring_try_reap_slot(ring, idx, false);
            if (r > 0) {
                reaped += r;
            }
        }
    }

    /* Lossless sweep: catch any exited active slot whose event coalesced or raced lease HUP */
    if (ring->active_count > 0) {
        for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
            if (ring->slots[i].active) {
                int r = kira_jobring_try_reap_slot(ring, i, false);
                if (r > 0) {
                    reaped += r;
                }
            }
        }
    }

    return reaped;
}

/*
 * Send SIGKILL to all active slots in ring and reap them.
 *
 * Contract:
 *   requires:   ring != NULL.
 *   ensures:    Kills and reaps all active slots; returns 0 or -EINVAL.
 *   terminates: Terminates once all active children are reaped.
 *   effects:    Sends SIGKILL, reaps children, closes slot FDs, mutates *ring.
 */
static int kira_jobring_kill_all(kira_job_ring_t *ring) {
    if (!ring) {
        return -EINVAL;
    }
    for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
        kira_job_slot_t *slot = &ring->slots[i];
        if (!slot->active) {
            continue;
        }
        bool signaled = false;
        if (slot->pidfd >= 0) {
            if (syscall(SYS_pidfd_send_signal, slot->pidfd, SIGKILL, NULL, 0U) == 0) {
                signaled = true;
            }
        }
        if (!signaled && slot->pid > 0) {
            (void)kill(slot->pid, SIGKILL);
        }
        /* Revoke kill-on-close pipe lease immediately */
        if (slot->lease_rfd >= 0) {
            if (ring->epoll_fd >= 0) {
                (void)epoll_ctl(ring->epoll_fd, EPOLL_CTL_DEL, slot->lease_rfd, NULL);
            }
            close(slot->lease_rfd);
            slot->lease_rfd = -1;
        }
    }

    /* Lossless blocking reap of all killed active jobs so zero zombies remain */
    for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
        if (ring->slots[i].active) {
            (void)kira_jobring_try_reap_slot(ring, i, true);
        }
    }
    return 0;
}

/*
 * Kill/reap any remaining jobs and close the job-ring epoll FD.
 *
 * Contract:
 *   requires:   ring == NULL || valid kira_job_ring_t.
 *   ensures:    Releases all slots and closes ring->epfd.
 *   terminates: Terminates once all active children are reaped.
 *   effects:    Closes FDs, kills/reaps remaining jobs, mutates *ring.
 */
static void kira_jobring_destroy(kira_job_ring_t *ring) {
    if (!ring) {
        return;
    }
    if (ring->active_count > 0) {
        (void)kira_jobring_kill_all(ring);
    }
    for (size_t i = 0; i < KIRA_JOBRING_SLOTS; ++i) {
        kira_jobring_close_slot_fds(ring, &ring->slots[i]);
        ring->slots[i].cg_fd = -1;
        ring->slots[i].active = false;
    }
    if (ring->epoll_fd >= 0) {
        close(ring->epoll_fd);
        ring->epoll_fd = -1;
    }
}

/*
 * Helper job callback for KiraJobRing self-test that returns its integer exit code.
 *
 * Contract:
 *   requires:   arg == NULL || points to int.
 *   ensures:    Returns *(const int *)arg if arg != NULL, else 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static int kira_jobring_selftest_exit_job(void *arg) {
    int code = (int)(intptr_t)arg;
    unsigned int delay_us = (unsigned int)((code % 3) * 100);
    if (delay_us > 0) {
        (void)usleep(delay_us);
    }
    return code;
}

/*
 * Helper job callback for KiraJobRing self-test that sleeps briefly until killed.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Sleeps up to 5 seconds and returns 0.
 *   terminates: Terminates within 5 seconds or upon SIGKILL.
 *   effects:    Sleeps via usleep().
 */
static int kira_jobring_selftest_sleep_job(void *arg) {
    (void)arg;
    for (;;) {
        (void)pause();
    }
    return 0;
}

/*
 * Run self-test for KiraJobRing 64-slot spawn, epoll reap, pipe-lease, and kill_all.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all job-ring lifecycle checks pass; else negative error code.
 *   terminates: Terminates in bounded time.
 *   effects:    Spawns and reaps child processes.
 */
__attribute__((noinline)) static int kira_jobring_selftest(void) {
    kira_job_ring_t ring;
    if (kira_jobring_init(&ring) != 0 || ring.epoll_fd < 0) {
        return -1;
    }

    /* 1. Spawn 8 short-lived child jobs and prove lossless epoll + waitid(P_PIDFD) reap */
    enum { K_SHORT_JOBS = 8, K_KILL_JOBS = 3 };
    int slot_ids[K_SHORT_JOBS];
    int saved_leases[K_SHORT_JOBS];
    for (int i = 0; i < K_SHORT_JOBS; ++i) {
        slot_ids[i] = kira_jobring_spawn_cg(&ring, -1, kira_jobring_selftest_exit_job,
                                            (void *)(intptr_t)(10 + i));
        if (slot_ids[i] < 0 || slot_ids[i] >= (int)KIRA_JOBRING_SLOTS) {
            kira_jobring_destroy(&ring);
            return -2;
        }
        saved_leases[i] = ring.slots[slot_ids[i]].lease_rfd;
        if (saved_leases[i] < 0 || ring.slots[slot_ids[i]].pidfd < 0) {
            kira_jobring_destroy(&ring);
            return -3;
        }
    }
    if (ring.active_count != K_SHORT_JOBS) {
        kira_jobring_destroy(&ring);
        return -4;
    }

    int loops = 0;
    while (ring.active_count > 0 && loops < 400) {
        int r = kira_jobring_poll_reap(&ring, 50);
        if (r < 0) {
            kira_jobring_destroy(&ring);
            return -5;
        }
        loops++;
    }
    if (ring.active_count != 0 || ring.reaped_total != K_SHORT_JOBS) {
        kira_jobring_destroy(&ring);
        return -6;
    }
    for (int i = 0; i < K_SHORT_JOBS; ++i) {
        const kira_job_slot_t *s = &ring.slots[slot_ids[i]];
        if (s->active || !s->exited || s->pidfd != -1 || s->lease_rfd != -1) {
            kira_jobring_destroy(&ring);
            return -7;
        }
        if (!WIFEXITED(s->wstatus) || WEXITSTATUS(s->wstatus) != (10 + i)) {
            kira_jobring_destroy(&ring);
            return -8;
        }
        if (fcntl(saved_leases[i], F_GETFD) != -1 || errno != EBADF) {
            kira_jobring_destroy(&ring);
            return -9;
        }
    }

    /* 2. Spawn 3 long-running jobs and prove kill_all + pipe-lease cleanup */
    int kill_slots[K_KILL_JOBS];
    int kill_leases[K_KILL_JOBS];
    for (int i = 0; i < K_KILL_JOBS; ++i) {
        kill_slots[i] = kira_jobring_spawn_cg(&ring, -1, kira_jobring_selftest_sleep_job, NULL);
        if (kill_slots[i] < 0 || kill_slots[i] >= (int)KIRA_JOBRING_SLOTS) {
            kira_jobring_destroy(&ring);
            return -10;
        }
        kill_leases[i] = ring.slots[kill_slots[i]].lease_rfd;
        if (kill_leases[i] < 0 || ring.slots[kill_slots[i]].pidfd < 0) {
            kira_jobring_destroy(&ring);
            return -11;
        }
    }
    if (ring.active_count != K_KILL_JOBS) {
        kira_jobring_destroy(&ring);
        return -12;
    }
    if (kira_jobring_kill_all(&ring) != 0) {
        kira_jobring_destroy(&ring);
        return -13;
    }
    if (ring.active_count != 0 || ring.reaped_total != (size_t)(K_SHORT_JOBS + K_KILL_JOBS)) {
        kira_jobring_destroy(&ring);
        return -14;
    }
    for (int i = 0; i < K_KILL_JOBS; ++i) {
        const kira_job_slot_t *s = &ring.slots[kill_slots[i]];
        if (s->active || !s->exited || s->pidfd != -1 || s->lease_rfd != -1) {
            kira_jobring_destroy(&ring);
            return -15;
        }
        if (!WIFSIGNALED(s->wstatus) || WTERMSIG(s->wstatus) != SIGKILL) {
            kira_jobring_destroy(&ring);
            return -16;
        }
        if (fcntl(kill_leases[i], F_GETFD) != -1 || errno != EBADF) {
            kira_jobring_destroy(&ring);
            return -17;
        }
    }

    int saved_epfd = ring.epoll_fd;
    kira_jobring_destroy(&ring);
    if (ring.epoll_fd != -1 || (fcntl(saved_epfd, F_GETFD) != -1 || errno != EBADF)) {
        return -18;
    }
    return 0;
}

/*
 * Verify probe_sandbox_readiness() invariants across all security profiles.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all profiles report consistent ABI, seccomp, and profile names; else <0.
 *   terminates: Always terminates in bounded time.
 *   effects:    Probes kernel sandbox capabilities.
 */
__attribute__((noinline)) static int selftest_check_sandbox(void) {
    static const kira_sec_profile_t k_profiles[] = {
        KIRA_PROFILE_STRICT,
        KIRA_PROFILE_GAMING,
        KIRA_PROFILE_NETWORK,
        KIRA_PROFILE_PWA,
    };
    for (size_t i = 0; i < sizeof(k_profiles) / sizeof(k_profiles[0]); ++i) {
        kira_sandbox_check_t chk;
        probe_sandbox_readiness(k_profiles[i], &chk);
        if (!chk.seccomp_available) return -(int)(i * 10 + 1);
        if (!chk.has_nofile)        return -(int)(i * 10 + 2);
        if (!chk.has_core)          return -(int)(i * 10 + 3);
        if (!chk.ruleset_valid)     return -(int)(i * 10 + 4);
        if (!chk.ready)             return -(int)(i * 10 + 5);
    }
    kira_sec_profile_t p = KIRA_PROFILE_STRICT;
    if (parse_sec_profile("unknown_profile", &p) == 0) return -99;
    return 0;
}

/*
 * Read a signed base-10 long integer from a /proc/sys sysctl file.
 *
 * Contract:
 *   requires:   path != NULL; out != NULL.
 *   ensures:    Returns 0 and sets *out on valid parse; returns -1 on open/read/parse failure.
 *   terminates: Always terminates in O(1) bounded read.
 *   effects:    Read-only file open/read/close on path; mutates *out.
 */
static int read_sysctl_long(const char *path, long *out) {
    if (!path || !out) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }
    char buf[64];
    if (!fgets(buf, sizeof(buf), f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    errno = 0;
    char *end = NULL;
    long val = strtol(buf, &end, 10);
    if (errno != 0 || end == buf) return -1;
    *out = val;
    return 0;
}

/*
 * Probe whether unprivileged user namespaces are enabled on the running kernel.
 *
 * Contract:
 *   requires:   source_out == NULL || writable; raw_val_out == NULL || writable.
 *   ensures:    Checks userns sysctls and returns true if enabled, false otherwise.
 *   terminates: Always terminates in O(1) sysctl reads.
 *   effects:    Read-only sysctl reads; mutates *source_out and *raw_val_out when non-NULL.
 */
static bool probe_userns_available(const char **source_out, long *raw_val_out) {
    long val = 0;
    if (read_sysctl_long("/proc/sys/kernel/unprivileged_userns_clone", &val) == 0) {
        if (source_out) *source_out = "/proc/sys/kernel/unprivileged_userns_clone";
        if (raw_val_out) *raw_val_out = val;
        return val > 0;
    }
    if (read_sysctl_long("/proc/sys/user/max_user_namespaces", &val) == 0) {
        if (source_out) *source_out = "/proc/sys/user/max_user_namespaces";
        if (raw_val_out) *raw_val_out = val;
        return val > 0;
    }
    /* RUN-W5-3: fail conservative when neither userns sysctl can be read */
    if (source_out) *source_out = "default";
    if (raw_val_out) *raw_val_out = -1;
    return false;
}

/*
 * Audit host kernel sandbox primitives (Landlock, seccomp, NNP, userns) and print report.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Prints sandbox audit report in text or JSON and returns 0.
 *   terminates: Always terminates in bounded time.
 *   effects:    Probes kernel sysctls/capabilities; writes stdout.
 */
__attribute__((noinline)) static int cmd_audit_sandbox(bool as_json) {
    long landlock_abi = probe_landlock_abi();
    bool landlock_supported = (landlock_abi >= 0);

    int seccomp_mode = -1;
    bool seccomp_available = probe_seccomp_available(&seccomp_mode);

    struct rlimit rl_nofile;
    bool has_nofile = (getrlimit(RLIMIT_NOFILE, &rl_nofile) == 0);
    uint64_t nofile_cur = has_nofile ? (uint64_t)rl_nofile.rlim_cur : 0ULL;
    uint64_t nofile_cap = (uint64_t)KIRA_RLIMIT_NOFILE_MAX;
    if (has_nofile && rl_nofile.rlim_max != RLIM_INFINITY &&
        nofile_cap > (uint64_t)rl_nofile.rlim_max) {
        nofile_cap = (uint64_t)rl_nofile.rlim_max;
    }

    struct rlimit rl_core;
    bool has_core = (getrlimit(RLIMIT_CORE, &rl_core) == 0);
    bool host_core_zero = (has_core && rl_core.rlim_cur == 0 && rl_core.rlim_max == 0);
    /* kira-run always enforces RLIMIT_CORE=0 in apply_app_rlimits() */
    bool rlimit_core_zero = true;

    const char *userns_source = "default";
    long userns_raw = -1;
    bool userns_available = probe_userns_available(&userns_source, &userns_raw);
    long vm_max_map_count = -1;
    bool gaming_map_count_ok = (read_vm_max_map_count(&vm_max_map_count) == 0 &&
                                vm_max_map_count >= KIRA_GAMING_MAP_COUNT_MIN);

    const size_t base_sc = sizeof(k_kernel_escape_syscalls) / sizeof(k_kernel_escape_syscalls[0]);
    const size_t strict_sc = base_sc + get_profile_extra_seccomp_rules(KIRA_PROFILE_STRICT, NULL);
    const size_t gaming_sc = base_sc + get_profile_extra_seccomp_rules(KIRA_PROFILE_GAMING, NULL);
    const size_t network_sc = base_sc + get_profile_extra_seccomp_rules(KIRA_PROFILE_NETWORK, NULL);
    const size_t pwa_sc = base_sc + get_profile_extra_seccomp_rules(KIRA_PROFILE_PWA, NULL);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"landlock_abi\": %ld,\n", landlock_abi);
        printf("  \"landlock_supported\": %s,\n", landlock_supported ? "true" : "false");
        printf("  \"seccomp_available\": %s,\n", seccomp_available ? "true" : "false");
        printf("  \"seccomp_mode\": %d,\n", seccomp_mode);
        printf("  \"rlimit_nofile_cap\": %llu,\n", (unsigned long long)nofile_cap);
        printf("  \"rlimit_nofile_current\": %llu,\n", (unsigned long long)nofile_cur);
        printf("  \"rlimit_core_zero\": %s,\n", rlimit_core_zero ? "true" : "false");
        printf("  \"host_rlimit_core_zero\": %s,\n", host_core_zero ? "true" : "false");
        printf("  \"unprivileged_userns\": %s,\n", userns_available ? "true" : "false");
        printf("  \"userns_source\": ");
        print_json_string(userns_source);
        printf(",\n");
        printf("  \"vm_max_map_count\": %ld,\n", vm_max_map_count);
        printf("  \"gaming_map_count_ok\": %s,\n", gaming_map_count_ok ? "true" : "false");
        printf("  \"profiles\": [\"strict\", \"gaming\", \"network\", \"pwa\"],\n");
        printf("  \"profile_seccomp_blocked_counts\": {\n");
        printf("    \"strict\": %zu,\n", strict_sc);
        printf("    \"gaming\": %zu,\n", gaming_sc);
        printf("    \"network\": %zu,\n", network_sc);
        printf("    \"pwa\": %zu\n", pwa_sc);
        printf("  }\n");
        printf("}\n");
        return 0;
    }

    printf("[kira-run] Host Kernel Sandbox Audit (v%s)\n", KIRA_RUN_VERSION);
    if (landlock_supported) {
        printf("  Landlock ABI      : v%ld (supported)\n", landlock_abi);
    } else {
        printf("  Landlock ABI      : -1 (unsupported / ENOSYS)\n");
    }
    printf("  Seccomp-BPF       : %s (current mode=%d)\n",
           seccomp_available ? "available" : "unavailable", seccomp_mode);
    printf("  RLIMIT_NOFILE     : current=%llu, sandbox_cap=%llu\n",
           (unsigned long long)nofile_cur, (unsigned long long)nofile_cap);
    printf("  RLIMIT_CORE       : sandbox_zero=%s (host_zero=%s)\n",
           rlimit_core_zero ? "yes" : "no", host_core_zero ? "yes" : "no");
    printf("  Unpriv UserNS     : %s (source=%s, value=%ld)\n",
           userns_available ? "enabled" : "disabled", userns_source, userns_raw);
    printf("  vm.max_map_count  : %ld (gaming_ok=%s, recommended>=%ld)\n",
           vm_max_map_count, gaming_map_count_ok ? "yes" : "no", KIRA_GAMING_MAP_COUNT_MIN);
    printf("  Profiles          : strict (%zu syscalls blocked), gaming (%zu blocked), network (%zu blocked), pwa (%zu blocked)\n",
           strict_sc, gaming_sc, network_sc, pwa_sc);
    return 0;
}

/*
 * List all supported security profiles with their Landlock, seccomp, and rlimit metadata.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Prints profile table in text or JSON and returns 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes to stdout.
 */
__attribute__((noinline)) static int cmd_list_profiles(bool as_json) {
    static const kira_sec_profile_t k_profiles[] = {
        KIRA_PROFILE_STRICT,
        KIRA_PROFILE_GAMING,
        KIRA_PROFILE_NETWORK,
        KIRA_PROFILE_PWA,
    };
    const size_t profile_count = sizeof(k_profiles) / sizeof(k_profiles[0]);
    const size_t base_sc = sizeof(k_kernel_escape_syscalls) / sizeof(k_kernel_escape_syscalls[0]);
    const size_t base_ll_count = sizeof(k_base_ll_rules) / sizeof(k_base_ll_rules[0]);
    const size_t gaming_ll_count = sizeof(k_gaming_ll_rules) / sizeof(k_gaming_ll_rules[0]);
    const size_t pwa_ll_count = sizeof(k_pwa_ll_rules) / sizeof(k_pwa_ll_rules[0]);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"count\": %zu,\n", profile_count);
        printf("  \"profiles\": [\n");
        for (size_t idx = 0; idx < profile_count; ++idx) {
            kira_sec_profile_t p = k_profiles[idx];
            const kira_run_syscall_rule_t *extra_rules = NULL;
            const size_t extra_sc = get_profile_extra_seccomp_rules(p, &extra_rules);
            const size_t total_sc = base_sc + extra_sc;
            const uint32_t ll_abi = sec_profile_landlock_abi(p);
            const bool allow_dri = (p == KIRA_PROFILE_GAMING);
            const bool allow_shader = (p == KIRA_PROFILE_GAMING);
            const bool allow_net = (p == KIRA_PROFILE_NETWORK || p == KIRA_PROFILE_PWA);
            const bool is_pwa = (p == KIRA_PROFILE_PWA);
            const size_t total_paths = base_ll_count +
                                       (allow_dri ? gaming_ll_count : 0) +
                                       (is_pwa ? pwa_ll_count : 0);

            printf("    {\n");
            printf("      \"name\": ");
            print_json_string(sec_profile_name(p));
            printf(",\n");
            printf("      \"description\": ");
            print_json_string(sec_profile_workload_desc(p));
            printf(",\n");
            printf("      \"seccomp_blocked_count\": %zu,\n", total_sc);
            printf("      \"seccomp_base_count\": %zu,\n", base_sc);
            printf("      \"seccomp_extra_count\": %zu,\n", extra_sc);
            printf("      \"seccomp_blocked_syscalls\": [");
            for (size_t i = 0; i < base_sc; ++i) {
                if (i > 0) printf(", ");
                print_json_string(k_kernel_escape_syscalls[i].name);
            }
            for (size_t i = 0; i < extra_sc; ++i) {
                if (base_sc + i > 0) printf(", ");
                print_json_string(extra_rules[i].name);
            }
            printf("],\n");
            printf("      \"landlock_abi\": %u,\n", ll_abi);
            printf("      \"landlock_fs_policy\": ");
            print_json_string(sec_profile_landlock_desc(p));
            printf(",\n");
            printf("      \"landlock_net_policy\": ");
            print_json_string(sec_profile_network_cap(p));
            printf(",\n");
            printf("      \"dri_access\": %s,\n", allow_dri ? "true" : "false");
            printf("      \"shader_cache_access\": %s,\n", allow_shader ? "true" : "false");
            printf("      \"network_sockets\": %s,\n", allow_net ? "true" : "false");
            printf("      \"allowed_tcp_ports\": %s,\n", allow_net ? "[80, 443, 53]" : "[]");
            printf("      \"allowed_paths\": [");
            size_t emitted = 0;
            for (size_t i = 0; i < base_ll_count; ++i) {
                printf("{\"path\": ");
                print_json_string(k_base_ll_rules[i].path);
                printf(", \"access\": ");
                print_json_string(k_base_ll_rules[i].access);
                printf("}%s", (++emitted < total_paths) ? ", " : "");
            }
            if (allow_dri) {
                for (size_t i = 0; i < gaming_ll_count; ++i) {
                    printf("{\"path\": ");
                    print_json_string(k_gaming_ll_rules[i].path);
                    printf(", \"access\": ");
                    print_json_string(k_gaming_ll_rules[i].access);
                    printf("}%s", (++emitted < total_paths) ? ", " : "");
                }
            }
            if (is_pwa) {
                for (size_t i = 0; i < pwa_ll_count; ++i) {
                    printf("{\"path\": ");
                    print_json_string(k_pwa_ll_rules[i].path);
                    printf(", \"access\": ");
                    print_json_string(k_pwa_ll_rules[i].access);
                    printf("}%s", (++emitted < total_paths) ? ", " : "");
                }
            }
            printf("],\n");
            printf("      \"rlimit_nofile_cap\": %u,\n", sec_profile_nofile_cap(p));
            printf("      \"rlimit_core_zero\": true,\n");
            printf("      \"rlimit_mem_mb_range\": [%llu, %llu],\n",
                   (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                   (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
            printf("      \"rlimit_cpu_sec_range\": [%llu, %llu]\n",
                   (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                   (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
            printf("    }%s\n", (idx + 1 < profile_count) ? "," : "");
        }
        printf("  ]\n");
        printf("}\n");
        return 0;
    }

    printf("[kira-run] Sandbox Security Profiles (v%s, count=%zu)\n",
           KIRA_RUN_VERSION, profile_count);
    for (size_t idx = 0; idx < profile_count; ++idx) {
        kira_sec_profile_t p = k_profiles[idx];
        const size_t extra_sc = get_profile_extra_seccomp_rules(p, NULL);
        const size_t total_sc = base_sc + extra_sc;
        const uint32_t ll_abi = sec_profile_landlock_abi(p);
        printf("  %zu. %s\n", idx + 1, sec_profile_name(p));
        printf("     Workload : %s\n", sec_profile_workload_desc(p));
        printf("     Seccomp  : %zu syscalls blocked (%zu base + %zu profile-extra, EPERM)\n",
               total_sc, base_sc, extra_sc);
        printf("     Landlock : ABI v%u — %s\n", ll_abi, sec_profile_landlock_desc(p));
        printf("     Network  : %s\n", sec_profile_network_cap(p));
        printf("     RLIMITs  : NOFILE<=%u, CORE=0, AS/CPU configurable (--mem-mb %llu..%llu, --cpu-sec %llu..%llu)\n",
               sec_profile_nofile_cap(p),
               (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
               (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX,
               (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
               (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
    }
    return 0;
}

/*
 * Resolve and print the full effective sandbox configuration without executing target.
 *
 * Contract:
 *   requires:   target == NULL || NUL-terminated; limits == NULL || points to valid kira_rlimits_t.
 *   ensures:    Validates target/profiles, prints text or JSON dry-run summary, and returns 0 or 1.
 *   terminates: Always terminates in bounded time.
 *   effects:    Read-only target inspection; writes stdout/stderr.
 */
__attribute__((noinline)) static int cmd_dry_run(const char *target, kira_sec_profile_t profile,
                       kira_net_profile_t net_profile,
                       const kira_rlimits_t *limits, bool as_json) {
    const char *method = "default";
    kira_app_fmt_t fmt = detect_plan_format(target, &method);
    const char *format_str = fmt_name(fmt);
    kira_net_profile_t eff_np = resolve_effective_net_profile(profile, net_profile);
    const char *np_name = net_profile_name(eff_np);

    const kira_ll_tcp_rule_t *tcp_rules = NULL;
    size_t tcp_count = get_net_profile_tcp_rules(eff_np, &tcp_rules);

    long host_abi = probe_landlock_abi();
    int policy_abi = (host_abi >= (long)KIRA_LL_ABI_V4)
                         ? (int)host_abi
                         : (int)KIRA_LL_ABI_V4;
    uint64_t policy_net_mask = 0ULL;
    if (kira_ll_build_capsule_tcp_policy(tcp_rules, tcp_count, policy_abi,
                                         &policy_net_mask) != KIRA_LL_OK) {
        fprintf(stderr, "[kira-run] Failed to build Landlock TCP policy for net-profile '%s'\n",
                np_name);
        return 1;
    }

    uint64_t host_net_mask = 0ULL;
    (void)kira_ll_build_capsule_tcp_policy(tcp_rules, tcp_count, (int)host_abi,
                                           &host_net_mask);
    bool host_tcp_supported = (kira_ll_supports_tcp_scoping((int)host_abi) != 0);

    char rights_buf[64];
    if (kira_ll_format_net_rights(policy_net_mask, rights_buf, sizeof(rights_buf)) != KIRA_LL_OK) {
        snprintf(rights_buf, sizeof(rights_buf), "NONE");
    }

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"mode\": \"dry-run\",\n");
        printf("  \"target\": ");
        print_json_string(target);
        printf(",\n");
        printf("  \"detection\": ");
        print_json_string(method);
        printf(",\n");
        printf("  \"format\": ");
        print_json_string(format_str);
        printf(",\n");
        printf("  \"profile\": ");
        print_json_string(sec_profile_name(profile));
        printf(",\n");
        printf("  \"net_profile\": ");
        print_json_string(np_name);
        printf(",\n");
        printf("  \"landlock_tcp_policy\": {\n");
        printf("    \"net_profile\": ");
        print_json_string(np_name);
        printf(",\n");
        printf("    \"policy_abi\": %d,\n", policy_abi);
        printf("    \"handled_access_net_mask\": %llu,\n",
               (unsigned long long)policy_net_mask);
        printf("    \"handled_access_net_hex\": \"0x%llx\",\n",
               (unsigned long long)policy_net_mask);
        printf("    \"handled_access_net_rights\": ");
        print_json_string(rights_buf);
        printf(",\n");
        printf("    \"host_landlock_abi\": %ld,\n", host_abi);
        printf("    \"host_tcp_scoping_supported\": %s,\n",
               host_tcp_supported ? "true" : "false");
        printf("    \"host_handled_access_net_mask\": %llu,\n",
               (unsigned long long)host_net_mask);
        printf("    \"rule_count\": %zu,\n", tcp_count);
        printf("    \"tcp_rules\": [");
        for (size_t i = 0; i < tcp_count; ++i) {
            if (i > 0) printf(", ");
            printf("{\"port\": %u, \"allow_connect\": %s, \"allow_bind\": %s}",
                   (unsigned)tcp_rules[i].port,
                   tcp_rules[i].allow_connect ? "true" : "false",
                   tcp_rules[i].allow_bind ? "true" : "false");
        }
        printf("]\n");
        printf("  },\n");
        printf("  \"rlimits\": {\n");
        if (limits && limits->mem_mb > 0) {
            printf("    \"mem_mb\": %llu,\n", (unsigned long long)limits->mem_mb);
        } else {
            printf("    \"mem_mb\": null,\n");
        }
        if (limits && limits->cpu_sec > 0) {
            printf("    \"cpu_sec\": %llu\n", (unsigned long long)limits->cpu_sec);
        } else {
            printf("    \"cpu_sec\": null\n");
        }
        printf("  }\n");
        printf("}\n");
        return 0;
    }

    printf("[kira-run] Dry-Run Launch Plan (v%s)\n", KIRA_RUN_VERSION);
    printf("  Target        : %s (%s)\n", target, method);
    printf("  Profile       : %s\n", sec_profile_name(profile));
    printf("  Net Profile   : %s\n", np_name);
    printf("  Landlock TCP  : abi=v%d mask=0x%llx (%s) rules=%zu host_abi=%ld host_tcp_scoping=%s\n",
           policy_abi, (unsigned long long)policy_net_mask, rights_buf, tcp_count,
           host_abi, host_tcp_supported ? "yes" : "no");
    return 0;
}

#ifdef KIRA_ENABLE_VERIFIER
typedef enum {
    KIRA_VERIFY_FAULT_ENOMEM = 0,
    KIRA_VERIFY_FAULT_ENOSPC,
    KIRA_VERIFY_FAULT_EINTR,
    KIRA_VERIFY_FAULT_SHORT_READ
} kira_verify_fault_t;

/*
 * Parse a fault-injection mode CLI string into a kira_verify_fault_t enum.
 *
 * Contract:
 *   requires:   s == NULL || NUL-terminated; out == NULL || writable.
 *   ensures:    Returns 0 and sets *out on recognized fault name; else -1.
 *   terminates: Always terminates in O(1) string comparisons.
 *   effects:    Mutates *out on success.
 */
static int parse_verify_fault(const char *s, kira_verify_fault_t *out) {
    if (!s || !out) return -1;
    if (strcmp(s, "enomem") == 0) {
        *out = KIRA_VERIFY_FAULT_ENOMEM;
        return 0;
    }
    if (strcmp(s, "enospc") == 0) {
        *out = KIRA_VERIFY_FAULT_ENOSPC;
        return 0;
    }
    if (strcmp(s, "eintr") == 0) {
        *out = KIRA_VERIFY_FAULT_EINTR;
        return 0;
    }
    if (strcmp(s, "short-read") == 0) {
        *out = KIRA_VERIFY_FAULT_SHORT_READ;
        return 0;
    }
    return -1;
}

/*
 * Map a kira_verify_fault_t enum to its lowercase CLI flag string.
 *
 * Contract:
 *   requires:   fault is a valid kira_verify_fault_t value.
 *   ensures:    Returns static NUL-terminated CLI fault name.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *verify_fault_cli_name(kira_verify_fault_t fault) {
    switch (fault) {
        case KIRA_VERIFY_FAULT_ENOMEM:     return "enomem";
        case KIRA_VERIFY_FAULT_ENOSPC:     return "enospc";
        case KIRA_VERIFY_FAULT_EINTR:      return "eintr";
        case KIRA_VERIFY_FAULT_SHORT_READ: return "short-read";
        default:                           return "unknown";
    }
}

/*
 * Map a kira_verify_fault_t enum to its uppercase enum name string.
 *
 * Contract:
 *   requires:   fault is a valid kira_verify_fault_t value.
 *   ensures:    Returns static NUL-terminated uppercase enum name.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static const char *verify_fault_enum_name(kira_verify_fault_t fault) {
    switch (fault) {
        case KIRA_VERIFY_FAULT_ENOMEM:     return "ENOMEM";
        case KIRA_VERIFY_FAULT_ENOSPC:     return "ENOSPC";
        case KIRA_VERIFY_FAULT_EINTR:      return "EINTR";
        case KIRA_VERIFY_FAULT_SHORT_READ: return "SHORT_READ";
        default:                           return "UNKNOWN";
    }
}

/*
 * Map a kira_verify_fault_t enum to its corresponding POSIX errno value (or 0).
 *
 * Contract:
 *   requires:   fault is a valid kira_verify_fault_t value.
 *   ensures:    Returns ENOMEM, ENOSPC, EINTR, or 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static int verify_fault_errno_val(kira_verify_fault_t fault) {
    switch (fault) {
        case KIRA_VERIFY_FAULT_ENOMEM:     return ENOMEM;
        case KIRA_VERIFY_FAULT_ENOSPC:     return ENOSPC;
        case KIRA_VERIFY_FAULT_EINTR:      return EINTR;
        case KIRA_VERIFY_FAULT_SHORT_READ: return 0;
        default:                           return 0;
    }
}

/*
 * Compute a deterministic 64-bit FNV-1a/SplitMix verification hash for (seed, fault, nth).
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns deterministic 64-bit hash.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint64_t kira_verify_plan_hash(uint64_t seed,
                                      kira_verify_fault_t fault,
                                      uint32_t nth) {
    uint64_t h = 14695981039346656037ULL;
    uint8_t buf[13];
    for (int i = 0; i < 8; ++i) {
        buf[i] = (uint8_t)((seed >> (i * 8)) & 0xFFU);
    }
    buf[8] = (uint8_t)fault;
    for (int i = 0; i < 4; ++i) {
        buf[9 + i] = (uint8_t)((nth >> (i * 8)) & 0xFFU);
    }
    for (size_t i = 0; i < sizeof(buf); ++i) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Emit a deterministic fault-injection verification plan in text or JSON format.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Computes deterministic plan hash, prints report, and returns 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes to stdout.
 */
__attribute__((noinline)) static int cmd_verify(uint64_t seed, kira_verify_fault_t fault,
                      uint32_t nth, bool as_json) {
    const char *fault_cli = verify_fault_cli_name(fault);
    const char *fault_enum = verify_fault_enum_name(fault);
    int fault_errno = verify_fault_errno_val(fault);
    uint64_t plan_hash = kira_verify_plan_hash(seed, fault, nth);

    char env_seed[64];
    char env_fault[64];
    char env_nth[64];
    snprintf(env_seed, sizeof(env_seed), "KIRA_VERIFY_SEED=%llu", (unsigned long long)seed);
    snprintf(env_fault, sizeof(env_fault), "KIRA_VERIFY_FAULT=%s", fault_cli);
    snprintf(env_nth, sizeof(env_nth), "KIRA_VERIFY_NTH=%u", (unsigned)nth);

    if (as_json) {
        printf("{\n");
        printf("  \"version\": ");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\n");
        printf("  \"mode\": \"verifier-plan\",\n");
        printf("  \"deterministic\": true,\n");
        printf("  \"seed\": %llu,\n", (unsigned long long)seed);
        printf("  \"fault\": ");
        print_json_string(fault_cli);
        printf(",\n");
        printf("  \"fault_kind\": ");
        print_json_string(fault_enum);
        printf(",\n");
        printf("  \"fault_errno\": %d,\n", fault_errno);
        printf("  \"nth\": %u,\n", (unsigned)nth);
        printf("  \"plan_hash\": \"0x%016llx\",\n", (unsigned long long)plan_hash);
        printf("  \"env\": [");
        print_json_string(env_seed);
        printf(", ");
        print_json_string(env_fault);
        printf(", ");
        print_json_string(env_nth);
        printf("]\n");
        printf("}\n");
        return 0;
    }

    printf("[kira-run] Verifier Plan (v%s, deterministic)\n", KIRA_RUN_VERSION);
    printf("  Seed      : %llu\n", (unsigned long long)seed);
    printf("  Fault     : %s (%s, errno=%d)\n", fault_cli, fault_enum, fault_errno);
    printf("  Nth Call  : %u\n", (unsigned)nth);
    printf("  Plan Hash : 0x%016llx\n", (unsigned long long)plan_hash);
    printf("  Env Vars  : %s %s %s\n", env_seed, env_fault, env_nth);
    return 0;
}
#endif

/*
 * Inspect a .kira bundle file or directory and emit metadata in text or JSON.
 *
 * Contract:
 *   requires:   path == NULL || NUL-terminated.
 *   ensures:    Validates bundle header/metadata, prints summary, and returns 0 on success or 1 on error.
 *   terminates: Always terminates in bounded time.
 *   effects:    Read-only file/stat I/O; writes stdout/stderr.
 */
__attribute__((noinline)) static int cmd_inspect_bundle(const char *path, bool as_json) {
    if (!path || path[0] == '\0') {
        fprintf(stderr, "[kira-run] Missing file path for inspect-bundle\n");
        return 1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[kira-run] Failed to open '%s': %s\n", path, strerror(errno));
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "[kira-run] fstat failed on '%s': %s\n", path, strerror(errno));
        close(fd);
        return 1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "[kira-run] '%s' is not a regular file\n", path);
        close(fd);
        return 1;
    }

    kira_shot_card_t card;
    memset(&card, 0, sizeof(card));
    int shot_rc = kira_shot_inspect_fd(fd, path, &card);
    kira_uad_format_t uad_fmt = kira_uad_classify_fd(fd, path);
    close(fd);

    if (shot_rc != 0) {
        fprintf(stderr, "[kira-run] inspect-bundle failed on '%s' (rc=%d)\n", path, shot_rc);
        return 1;
    }

    kira_exec_envelope_t env;
    memset(&env, 0, sizeof(env));
    uint64_t base_caps = KIRA_UAD_CAP_COMPUTE | KIRA_UAD_CAP_DISPLAY;
    int env_rc = kira_uad_build_envelope(uad_fmt, false, card.recommended_microvm,
                                         base_caps, base_caps, base_caps, &env);

    const char *uad_fmt_str = kira_uad_format_name(uad_fmt);
    const char *uad_rt_str  = kira_uad_runtime_name(uad_fmt);
    const char *fmt_out = (uad_fmt != KIRA_FMT_UNKNOWN && uad_fmt_str && uad_fmt_str[0] != '\0')
                              ? uad_fmt_str
                              : (card.format_label[0] ? card.format_label : "unknown");
    const char *rt_out  = (uad_fmt != KIRA_FMT_UNKNOWN && uad_rt_str && uad_rt_str[0] != '\0')
                              ? uad_rt_str
                              : (card.runtime_label[0] ? card.runtime_label : "unknown");
    const char *abi_out = card.abi_label[0] ? card.abi_label : "unknown";

    bool use_microvm = card.recommended_microvm ||
                       card.polyglot_detected ||
                       card.path_traversal_detected ||
                       (env_rc != 0) ||
                       (env.tier == KIRA_TIER_MICROVM_DISPOSABLE);
    const char *tier_str = use_microvm ? "DISPOSABLE_MICROVM" : "DISPOSABLE_CAPSULE";

    if (as_json) {
        printf("{\"version\":");
        print_json_string(KIRA_RUN_VERSION);
        printf(",\"path\":");
        print_json_string(path);
        printf(",\"format\":");
        print_json_string(fmt_out);
        printf(",\"shot_format\":");
        print_json_string(card.format_label);
        printf(",\"runtime\":");
        print_json_string(rt_out);
        printf(",\"abi\":");
        print_json_string(abi_out);
        printf(",\"file_size\":%llu,\"polyglot_detected\":%s,\"path_traversal_detected\":%s,"
               "\"block_foreign_postinst\":%s,\"risk_score\":%u,\"isolation_tier\":",
               (unsigned long long)card.file_size,
               card.polyglot_detected ? "true" : "false",
               card.path_traversal_detected ? "true" : "false",
               (env_rc == 0 && env.block_foreign_postinst) ? "true" : "false",
               card.risk_score);
        print_json_string(tier_str);
        printf("}\n");
    } else {
        printf("[kira-run] Bundle Inspection: %s\n", path);
        printf("  Format:          %s (shot=%s)\n", fmt_out, card.format_label);
        printf("  Runtime:         %s\n", rt_out);
        printf("  ABI:             %s\n", abi_out);
        printf("  Size:            %llu bytes\n", (unsigned long long)card.file_size);
        printf("  Polyglot:        %s\n", card.polyglot_detected ? "YES" : "no");
        printf("  Path Traversal:  %s\n", card.path_traversal_detected ? "YES" : "no");
        printf("  Risk Score:      %u\n", card.risk_score);
        printf("  Isolation Tier:  %s\n", tier_str);
    }
    return 0;
}



extern int kira_dxvk_layer3_selftest(void);
extern int kira_vksync_selftest_layer3(void);
extern int kira_vkpipe_selftest_layer3(void);
extern int kira_hive_v2_selftest(void);
extern int kira_shader_spirv_layer3_selftest(void);
extern int kira_vkmem_selftest(void);
extern int kira_dyld4_layer3_selftest(void);

/*
 * Compute a deterministic 0-float INT8 RSS/HugePage allocation cost-tier score.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns a clamped INT8 score in [-128, 127]:
 *                 - negative (-16 or -8) when req_bytes == 0 or 0 < mapped_len < req_bytes;
 *                 - 0 for heap-backed allocations below KIRA_MTHP_64K_SIZE (optimal small path);
 *                 - 8..48 for aligned mTHP/2 MiB THP mmap regions (lower when MADV_HUGEPAGE succeeded);
 *                 - 32 or 96 for >= 64 KiB / >= 2 MiB heap fallbacks incurring 4 KiB TLB pressure.
 *   terminates: Always terminates in O(1) integer arithmetic (0 floating-point ops).
 *   effects:    Pure; no I/O, no allocation, no global mutation.
 */
static int8_t kira_run_hugepage_cost_i8(size_t req_bytes,
                                        size_t mapped_len,
                                        bool hugepage_hint) {
    if (req_bytes == 0U) {
        return (int8_t)-16;
    }
    if (mapped_len > 0U && mapped_len < req_bytes) {
        return (int8_t)-8;
    }
    if (mapped_len == 0U) {
        if (req_bytes < KIRA_MTHP_64K_SIZE) {
            return (int8_t)0;
        }
        if (req_bytes >= KIRA_HUGEPAGE_SIZE) {
            return (int8_t)96;
        }
        return (int8_t)32;
    }
    kira_huge_tier_t tier = kira_huge_select_tier(mapped_len);
    int32_t score = 24;
    if (tier == KIRA_HUGE_TIER_2M) {
        score = hugepage_hint ? 8 : 48;
    } else if (tier == KIRA_HUGE_TIER_512K) {
        score = hugepage_hint ? 12 : 36;
    } else if (tier == KIRA_HUGE_TIER_64K) {
        score = hugepage_hint ? 16 : 28;
    }
    if (score < -128) score = -128;
    if (score > 127) score = 127;
    return (int8_t)score;
}

/*
 * Compute a deterministic zero-FP INT8 runtime memory/HugePage readiness penalty.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 127 (fail-closed) if peak_rss_bytes == 0, bss_bytes > 0,
 *               or max_stack_bytes >= 65536U; otherwise returns a clamped INT8
 *               pressure score in [0, 126] where lower is better and active
 *               2 MiB MADV_HUGEPAGE lowers the score relative to non-THP backing.
 *               Applies no artificial 4 MiB ceiling on RSS or HugePage sizing.
 *   terminates: Always terminates in O(1) integer arithmetic (zero FP ops).
 *   effects:    Pure; no I/O, no allocation, no global mutation.
 */
static int8_t kira_run_mem_readiness_i8(size_t peak_rss_bytes,
                                        size_t bss_bytes,
                                        size_t max_stack_bytes,
                                        bool hugepage_2m_active) {
    if (peak_rss_bytes == 0U || bss_bytes > 0U || max_stack_bytes >= 65536U) {
        return (int8_t)127;
    }

    int32_t penalty = 0;

    /* Stack-frame pressure component (0..40). */
    if (max_stack_bytes >= 32768U) {
        penalty += 40;
    } else if (max_stack_bytes >= 16384U) {
        penalty += 24;
    } else if (max_stack_bytes >= 8192U) {
        penalty += 12;
    } else if (max_stack_bytes >= 4096U) {
        penalty += 4;
    }

    /* Peak RSS pressure component (0..62), scaled without any 4 MiB cap. */
    size_t rss_mib = peak_rss_bytes / (1024U * 1024U);
    if (rss_mib >= 512U) {
        penalty += 62;
    } else if (rss_mib >= 128U) {
        penalty += 44;
    } else if (rss_mib >= 32U) {
        penalty += 26;
    } else if (rss_mib >= 8U) {
        penalty += 12;
    } else if (rss_mib >= 2U) {
        penalty += 4;
    }

    /* 2 MiB THP advisory bonus/penalty component (0 or +24). */
    if (peak_rss_bytes >= KIRA_HUGEPAGE_SIZE && !hugepage_2m_active) {
        penalty += 24;
    }

    if (penalty < 0) penalty = 0;
    if (penalty > 126) penalty = 126;
    return (int8_t)penalty;
}

/*
 * Select the mTHP or 2 MiB THP tier for a runtime allocation with no 4 MiB cap.
 *
 * Contract:
 *   requires:   out_tier == NULL || writable.
 *   ensures:    Returns -1 (fail-closed) if req_bytes == 0 or out_tier == NULL;
 *               otherwise writes the selected kira_huge_tier_t (promoting every
 *               request >= KIRA_HUGEPAGE_SIZE to KIRA_HUGE_TIER_2M) and returns 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out_tier on success; no I/O or allocation.
 */
static int kira_run_hugepage_tier_guard(size_t req_bytes, kira_huge_tier_t *out_tier) {
    if (req_bytes == 0U || out_tier == NULL) {
        return -1;
    }
    *out_tier = kira_huge_select_tier(req_bytes);
    return 0;
}

/*
 * Compute a wrap-safe monotonic elapsed duration in nanoseconds.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns (end_ns - start_ns) when end_ns >= start_ns; returns 0
 *               on clock rollback to prevent unsigned underflow.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no side effects.
 */
static uint64_t kira_run_dispatch_latency_ns_u64(uint64_t start_ns, uint64_t end_ns) {
    return (end_ns >= start_ns) ? (end_ns - start_ns) : 0U;
}

/*
 * Self-check for INT8 memory readiness scoring, HugePage tier guard, and latency helper.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all fail-closed, monotonicity, uncapped 2 MiB tier,
 *               and latency delta invariants hold; returns -1..-3 otherwise.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure; no I/O, no allocation, no global mutation.
 */
static int kira_run_perf_guard_selftest(void) {
    if (kira_run_mem_readiness_i8(0U, 0U, 4096U, true) != (int8_t)127 ||
        kira_run_mem_readiness_i8(KIRA_HUGEPAGE_SIZE, 8U, 4096U, true) != (int8_t)127 ||
        kira_run_mem_readiness_i8(KIRA_HUGEPAGE_SIZE, 0U, 65536U, true) != (int8_t)127) {
        return -1;
    }

    int8_t s_thp = kira_run_mem_readiness_i8(8U * KIRA_HUGEPAGE_SIZE, 0U, 4896U, true);
    int8_t s_no_thp = kira_run_mem_readiness_i8(8U * KIRA_HUGEPAGE_SIZE, 0U, 4896U, false);
    int8_t s_large = kira_run_mem_readiness_i8(256U * KIRA_HUGEPAGE_SIZE, 0U, 4896U, true);
    if (s_thp < 0 || s_thp > 126 || s_no_thp <= s_thp || s_large <= s_thp) {
        return -1;
    }

    kira_huge_tier_t tier = KIRA_HUGE_TIER_NONE;
    if (kira_run_hugepage_tier_guard(0U, &tier) == 0 ||
        kira_run_hugepage_tier_guard(KIRA_HUGEPAGE_SIZE, NULL) == 0 ||
        kira_run_hugepage_tier_guard(KIRA_HUGEPAGE_SIZE, &tier) != 0 ||
        tier != KIRA_HUGE_TIER_2M ||
        kira_run_hugepage_tier_guard(64U * 1024U * 1024U, &tier) != 0 ||
        tier != KIRA_HUGE_TIER_2M) {
        return -2;
    }

    if (kira_run_dispatch_latency_ns_u64(1000U, 1250U) != 250U ||
        kira_run_dispatch_latency_ns_u64(2000U, 1000U) != 0U) {
        return -3;
    }
    return 0;
}

/*
 * Run Layer-3 runtime self-tests (obj_table, proto_vm, abins, fault_bridge).
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all Layer-3 runtime self-tests and HugePage cost checks pass; else < 0.
 *   terminates: Always terminates in bounded time.
 *   effects:    Executes subsystem self-tests.
 */
__attribute__((noinline)) static int selftest_layer3_runtime_all(void) {
    if (kira_pe_selftest_layer3() != 0) return -1;
    if (kira_hive_v2_selftest() != 0) return -2;
    if (kira_dxvk_layer3_selftest() != 0) return -3;
    if (kira_shader_spirv_layer3_selftest() != 0) return -4;
    if (kira_vksync_selftest_layer3() != 0) return -5;
    if (kira_vkpipe_selftest_layer3() != 0) return -6;
    if (!kira_huge_selftest()) return -7;
    if (kira_run_hugepage_cost_i8(0U, 0U, false) >= 0 ||
        kira_run_hugepage_cost_i8(KIRA_HUGEPAGE_SIZE, KIRA_MTHP_64K_SIZE, true) >= 0 ||
        kira_run_hugepage_cost_i8(4096U, 0U, false) != 0 ||
        kira_run_hugepage_cost_i8(KIRA_HUGEPAGE_SIZE, KIRA_HUGEPAGE_SIZE, true) >=
            kira_run_hugepage_cost_i8(KIRA_HUGEPAGE_SIZE, KIRA_HUGEPAGE_SIZE, false) ||
        kira_run_hugepage_cost_i8(KIRA_HUGEPAGE_SIZE, KIRA_HUGEPAGE_SIZE, false) >=
            kira_run_hugepage_cost_i8(KIRA_HUGEPAGE_SIZE, 0U, false)) {
        return -7;
    }
    if (kira_vkmem_selftest() != 0) return -8;
    if (kira_dyld4_layer3_selftest() != 0) return -9;
    if (kira_metal_vk_bda_selftest() != 0) return -10;
    if (kira_run_perf_guard_selftest() != 0) return -11;
    return 0;
}

/*
 * Run Layer-3 sandbox, io_uring netpipe, Waydroid ART, and CrOS MVM self-tests.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all four subsystem self-tests pass; else -1..-4.
 *   terminates: Always terminates in bounded time.
 *   effects:    Executes subsystem self-tests.
 */
__attribute__((noinline)) static int selftest_layer3_sandbox_uring_mvm(void) {
    if (kira_ll_hugepage_init_selftest() != KIRA_LL_OK) return -1;
    if (kira_unp_selftest() != KIRA_UNP_OK) return -2;
    if (kira_seccomp_anomaly_selftest() != 0) return -3;

    kira_unp_ctx_t unp_ctx;
    if (kira_unp_init(&unp_ctx) != KIRA_UNP_OK) return -4;
    kira_unp_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    caps.has_uring = true;
    caps.has_single_issuer = true;
    caps.has_defer_taskrun = true;
    caps.has_registered_ring = true;
    caps.landlock_abi = KIRA_UNP_LL_ABI_MAX;
    if (kira_run_uring_register_ring_fd(-1, &unp_ctx, &caps) != 0 ||
        unp_ctx.backend != KIRA_UNP_BACKEND_URING_REG) {
        return -5;
    }
    return 0;
}

/*
 * Run self-tests for gaming renderer selection and gamemode PID CSV suspend/resume.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff renderer selection and PID suspend/resume checks pass; else <0.
 *   terminates: Terminates after forked sleep child is reaped.
 *   effects:    Forks, suspends, resumes, and kills a short-lived test child.
 */
__attribute__((noinline)) static int selftest_gamemode_renderer_and_suspend(void) {
    bool use_wined3d = false;
    bool dxvk_async = false;
    const char *r = NULL;

    /* 1. Renderer selection matrix */
    r = kira_run_select_game_renderer("auto", true, &use_wined3d, &dxvk_async);
    if (strcmp(r, "dxvk") != 0 || use_wined3d || !dxvk_async) return -1;

    r = kira_run_select_game_renderer("auto", false, &use_wined3d, &dxvk_async);
    if (strcmp(r, "wined3d") != 0 || !use_wined3d || dxvk_async) return -2;

    r = kira_run_select_game_renderer("dxvk", false, &use_wined3d, &dxvk_async);
    if (strcmp(r, "dxvk") != 0 || use_wined3d || !dxvk_async) return -3;

    r = kira_run_select_game_renderer("wined3d", true, &use_wined3d, &dxvk_async);
    if (strcmp(r, "wined3d") != 0 || !use_wined3d || dxvk_async) return -4;

    if (strcmp(kira_run_game_renderer_label(false), "DXVK + DXVK_ASYNC=1") != 0) return -5;
    if (strcmp(kira_run_game_renderer_label(true), "PROTON_USE_WINED3D=1 (OpenGL fallback)") != 0) return -6;

    /* 2. Strict PID validation: reject <= 1, self, parent, and non-numeric tokens */
    char bad_csv[128];
    int bn = snprintf(bad_csv, sizeof(bad_csv), "0,1,-5,abc,%ld,%ld,12;rm",
                      (long)getpid(), (long)getppid());
    if (bn < 0 || (size_t)bn >= sizeof(bad_csv)) return -7;
    pid_t parsed[8];
    if (kira_gamemode_parse_pid_csv(bad_csv, parsed, 8U) != 0U) return -8;

    /* 3. Live SIGSTOP/SIGCONT round-trip on an ephemeral self-owned child (never touches host PIDs) */
    pid_t child = fork();
    if (child < 0) return -9;
    if (child == 0) {
        for (;;) {
            pause();
        }
        _exit(0);
    }

    char test_csv[128];
    int tn = snprintf(test_csv, sizeof(test_csv), "1,%ld,%ld,%ld,%ld",
                      (long)getpid(), (long)getppid(), (long)child, (long)child);
    if (tn < 0 || (size_t)tn >= sizeof(test_csv)) {
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        return -10;
    }

    pid_t suspended[8];
    size_t scount = kira_gamemode_suspend_pids(test_csv, suspended, 8U);
    if (scount != 1U || suspended[0] != child) {
        (void)kill(child, SIGCONT);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        return -11;
    }

    int st = 0;
    pid_t wr;
    do {
        wr = waitpid(child, &st, WUNTRACED);
    } while (wr < 0 && errno == EINTR);
    if (wr != child || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP) {
        (void)kill(child, SIGCONT);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, NULL, 0);
        return -12;
    }

    size_t rcount = kira_gamemode_resume_pids(suspended, scount);
    (void)kill(child, SIGTERM);
    do {
        wr = waitpid(child, &st, 0);
    } while (wr < 0 && errno == EINTR);
    if (rcount != 1U || wr != child) return -13;

    return 0;
}

/*
 * Run UAD, screenshot, shader ICD, and ABI contract self-tests.
 *
 * Contract:
 *   requires:   none.
 *   ensures:    Returns 0 iff all four self-tests pass; else -1..-4.
 *   terminates: Always terminates in bounded time.
 *   effects:    Executes subsystem self-tests; writes stdout/stderr.
 */
__attribute__((noinline)) static int run_w32_selftest(void) {
    int uad_rc = kira_uad_w32_selftest();
    if (uad_rc != 0) {
        fprintf(stderr, "[kira-run] --w32-selftest FAIL (N94_cst_uad=%d)\n", uad_rc);
        return -1;
    }
    int shot_rc = kira_shot_w32_selftest();
    if (shot_rc != 0) {
        fprintf(stderr, "[kira-run] --w32-selftest FAIL (N98_kira_shot=%d)\n", shot_rc);
        return -2;
    }
    int shader_rc = kira_shader_w32_selftest();
    if (shader_rc != 0) {
        fprintf(stderr, "[kira-run] --w32-selftest FAIL (N100_cap_icd=%d)\n", shader_rc);
        return -3;
    }
    int abi_rc = kira_abi_contract_w32_selftest();
    if (abi_rc != 0) {
        fprintf(stderr, "[kira-run] --w32-selftest FAIL (N102_abi_contract=%d)\n", abi_rc);
        return -4;
    }
    printf("[kira-run] UAD/shot/shader/ABI selftest PASS (uad=ok, shot=ok, shader_icd=ok, abi_contract=ok)\n");
    return 0;
}

/*
 * Print kira-run CLI usage and subcommand summary to stream.
 *
 * Contract:
 *   requires:   stream != NULL.
 *   ensures:    Writes CLI help text to stream.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes to stream.
 */
static void print_usage(FILE *stream) {
    fprintf(stream,
            "Usage: kira-run <binary_path> | "
            "[--worker] [--profile <strict|gaming|network|pwa|worker>] [--net-profile <offline|lan-only|allowlist>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] [--require-landlock|--allow-degraded-landlock] --exec <elf> [args...] | "
            "[--profile <strict|gaming|network|pwa>] [--net-profile <offline|lan-only|allowlist>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] [--require-landlock|--allow-degraded-landlock] --exec-pkg <store_root> <app_id> [args...] | "
            "[--profile <strict|gaming|network|pwa>] [--net-profile <offline|lan-only|allowlist>] [--renderer <auto|dxvk|wined3d>] [--suspend-pids <csv>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] --plan <target> [--json] | "
            "--dry-run [--profile <strict|gaming|network|pwa>] [--net-profile <offline|lan-only|allowlist>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] <target> [--json] | "
            "--check-sandbox [--profile <strict|gaming|network|pwa>] [--require-landlock|--allow-degraded-landlock] [--json] | "
            "--gaming-env [--renderer <auto|dxvk|wined3d>] [--json] | --audit-sandbox [--json] | --list-profiles [--json] | "
            "[--require-landlock|--allow-degraded-landlock] --pwa <url> [--lockdown] [--disable-gpu] [--dry-run] [--require-landlock|--allow-degraded-landlock] [--json] | "
#ifdef KIRA_ENABLE_VERIFIER
            "--verify --seed <u64> --fault <enomem|enospc|eintr|short-read> --nth <u32> [--json] | "
#endif
            "--inspect <file> [--json] | inspect-bundle <path> [--json] | --inspect-oci <manifest.json> [--json] | --preflight-apk <file> [--json] | --preflight-dxvk <cache_file> [--quarantine] [--json] | --jobring-selftest | --compat-selftest | --horizon-selftest | --fhr-selftest | --w28-selftest | --w29-selftest | --w30-selftest | --w31-selftest | --w32-selftest | --selftest | --help\n");
}

/*
 * KiraOS universal sandboxed runtime CLI entrypoint.
 *
 * Contract:
 *   requires:   argc >= 0; argv == NULL || argv[0..argc-1] are valid NUL-terminated strings.
 *   ensures:    Dispatches CLI subcommands (--exec, --exec-pkg, --plan, --inspect,
 *               --inspect-oci, --pwa, selftests) with validated arguments and returns
 *               0 on success or non-zero on error.
 *   terminates: Terminates upon subcommand completion.
 *   effects:    Parses CLI args, runs requested subcommand, writes stdout/stderr.
 */
int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(stdout);
        return 1;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout);
        return 0;
    }

    int argi = 1;
    kira_sec_profile_t profile = KIRA_PROFILE_STRICT;
    kira_rlimits_t rlimits = { 0, 0 };
    bool pre_opts_specified = false;
    bool profile_or_rlimit_specified = false;

    while (argi < argc) {
        if (strcmp(argv[argi], "--profile") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "[kira-run] Missing profile name after --profile (expected: strict, gaming, network, or pwa)\n");
                return 1;
            }
            if (parse_sec_profile(argv[argi + 1], &profile) != 0) {
                fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                        argv[argi + 1]);
                return 1;
            }
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 2;
        } else if (strncmp(argv[argi], "--profile=", 10) == 0) {
            const char *pname = argv[argi] + 10;
            if (parse_sec_profile(pname, &profile) != 0) {
                fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                        pname);
                return 1;
            }
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--mem-mb") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "[kira-run] Missing value after --mem-mb (expected integer in %llu..%llu)\n",
                        (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                        (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                return 1;
            }
            if (parse_u64_range(argv[argi + 1], KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &rlimits.mem_mb) != 0) {
                fprintf(stderr, "[kira-run] Invalid --mem-mb value '%s' (expected integer in %llu..%llu)\n",
                        argv[argi + 1],
                        (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                        (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                return 1;
            }
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 2;
        } else if (strncmp(argv[argi], "--mem-mb=", 9) == 0) {
            const char *val = argv[argi] + 9;
            if (parse_u64_range(val, KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &rlimits.mem_mb) != 0) {
                fprintf(stderr, "[kira-run] Invalid --mem-mb value '%s' (expected integer in %llu..%llu)\n",
                        val,
                        (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                        (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                return 1;
            }
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--cpu-sec") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "[kira-run] Missing value after --cpu-sec (expected integer in %llu..%llu)\n",
                        (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                        (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                return 1;
            }
            if (parse_u64_range(argv[argi + 1], KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &rlimits.cpu_sec) != 0) {
                fprintf(stderr, "[kira-run] Invalid --cpu-sec value '%s' (expected integer in %llu..%llu)\n",
                        argv[argi + 1],
                        (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                        (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                return 1;
            }
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 2;
        } else if (strncmp(argv[argi], "--cpu-sec=", 10) == 0) {
            const char *val = argv[argi] + 10;
            if (parse_u64_range(val, KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &rlimits.cpu_sec) != 0) {
                fprintf(stderr, "[kira-run] Invalid --cpu-sec value '%s' (expected integer in %llu..%llu)\n",
                        val,
                        (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                        (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                return 1;
            }
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--require-landlock") == 0) {
            g_require_landlock = true;
            pre_opts_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--allow-degraded-landlock") == 0) {
            g_require_landlock = false;
            pre_opts_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--net-profile") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "[kira-run] Missing profile name after --net-profile (expected: offline, lan-only, or allowlist)\n");
                return 1;
            }
            if (parse_net_profile(argv[argi + 1], &g_net_profile) != 0) {
                fprintf(stderr, "[kira-run] Unknown network profile '%s' (expected: offline, lan-only, or allowlist)\n",
                        argv[argi + 1]);
                return 1;
            }
            pre_opts_specified = true;
            argi += 2;
        } else if (strncmp(argv[argi], "--net-profile=", 14) == 0) {
            const char *npname = argv[argi] + 14;
            if (parse_net_profile(npname, &g_net_profile) != 0) {
                fprintf(stderr, "[kira-run] Unknown network profile '%s' (expected: offline, lan-only, or allowlist)\n",
                        npname);
                return 1;
            }
            pre_opts_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--renderer") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "[kira-run] Missing renderer mode after --renderer (expected: auto, dxvk, or wined3d)\n");
                return 1;
            }
            if (parse_game_renderer_mode(argv[argi + 1], &g_game_renderer_mode) != 0) {
                fprintf(stderr, "[kira-run] Unknown renderer mode '%s' (expected: auto, dxvk, or wined3d)\n",
                        argv[argi + 1]);
                return 1;
            }
            pre_opts_specified = true;
            argi += 2;
        } else if (strncmp(argv[argi], "--renderer=", 11) == 0) {
            const char *rmode = argv[argi] + 11;
            if (parse_game_renderer_mode(rmode, &g_game_renderer_mode) != 0) {
                fprintf(stderr, "[kira-run] Unknown renderer mode '%s' (expected: auto, dxvk, or wined3d)\n",
                        rmode);
                return 1;
            }
            pre_opts_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--suspend-pids") == 0) {
            if (argi + 1 >= argc) {
                fprintf(stderr, "[kira-run] Missing PID CSV list after --suspend-pids\n");
                return 1;
            }
            g_suspend_pids_csv = argv[argi + 1];
            pre_opts_specified = true;
            argi += 2;
        } else if (strncmp(argv[argi], "--suspend-pids=", 15) == 0) {
            g_suspend_pids_csv = argv[argi] + 15;
            pre_opts_specified = true;
            argi += 1;
        } else if (strcmp(argv[argi], "--worker") == 0) {
            profile = KIRA_PROFILE_WORKER;
            pre_opts_specified = true;
            profile_or_rlimit_specified = true;
            argi += 1;
        } else {
            break;
        }
    }

    if (argi >= argc) {
        fprintf(stderr, "[kira-run] Expected --exec, --exec-pkg, --plan, --check-sandbox, or --pwa after sandbox options\n");
        print_usage(stderr);
        return 1;
    }

    if (strcmp(argv[argi], "--exec") == 0) {
        if (argi + 1 >= argc) {
            fprintf(stderr, "Usage: kira-run [--profile <strict|gaming|network|pwa>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] --exec <elf> [args...]\n");
            return 1;
        }
        int exec_rc = exec_sandboxed_elf_profile(argv[argi + 1], &argv[argi + 1], profile, &rlimits);
        return (exec_rc < 0) ? 1 : exec_rc;
    }

    if (strcmp(argv[argi], "--exec-pkg") == 0) {
        if (argi + 2 >= argc) {
            fprintf(stderr, "Usage: kira-run [--profile <strict|gaming|network|pwa>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] --exec-pkg <store_root> <app_id> [args...]\n");
            return 1;
        }
        return cmd_exec_pkg(argv[argi + 1], argv[argi + 2],
                            argc - (argi + 3),
                            (argi + 3 < argc) ? &argv[argi + 3] : NULL,
                            profile, &rlimits);
    }

    if (strcmp(argv[argi], "--plan") == 0) {
        const char *target = NULL;
        bool as_json = false;
        for (int i = argi + 1; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (strcmp(argv[i], "--worker") == 0) {
                profile = KIRA_PROFILE_WORKER;
            } else if (strcmp(argv[i], "--profile") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing profile name after --profile (expected: strict, gaming, network, or pwa)\n");
                    return 1;
                }
                if (parse_sec_profile(argv[i + 1], &profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                            argv[i + 1]);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--profile=", 10) == 0) {
                const char *pname = argv[i] + 10;
                if (parse_sec_profile(pname, &profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                            pname);
                    return 1;
                }
            } else if (strcmp(argv[i], "--mem-mb") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing value after --mem-mb (expected integer in %llu..%llu)\n",
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                    return 1;
                }
                if (parse_u64_range(argv[i + 1], KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &rlimits.mem_mb) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --mem-mb value '%s' (expected integer in %llu..%llu)\n",
                            argv[i + 1],
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--mem-mb=", 9) == 0) {
                const char *val = argv[i] + 9;
                if (parse_u64_range(val, KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &rlimits.mem_mb) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --mem-mb value '%s' (expected integer in %llu..%llu)\n",
                            val,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                    return 1;
                }
            } else if (strcmp(argv[i], "--cpu-sec") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing value after --cpu-sec (expected integer in %llu..%llu)\n",
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                    return 1;
                }
                if (parse_u64_range(argv[i + 1], KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &rlimits.cpu_sec) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --cpu-sec value '%s' (expected integer in %llu..%llu)\n",
                            argv[i + 1],
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--cpu-sec=", 10) == 0) {
                const char *val = argv[i] + 10;
                if (parse_u64_range(val, KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &rlimits.cpu_sec) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --cpu-sec value '%s' (expected integer in %llu..%llu)\n",
                            val,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                    return 1;
                }
            } else if (strcmp(argv[i], "--renderer") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing renderer mode after --renderer (expected: auto, dxvk, or wined3d)\n");
                    return 1;
                }
                if (parse_game_renderer_mode(argv[i + 1], &g_game_renderer_mode) != 0) {
                    fprintf(stderr, "[kira-run] Unknown renderer mode '%s' (expected: auto, dxvk, or wined3d)\n",
                            argv[i + 1]);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--renderer=", 11) == 0) {
                const char *rmode = argv[i] + 11;
                if (parse_game_renderer_mode(rmode, &g_game_renderer_mode) != 0) {
                    fprintf(stderr, "[kira-run] Unknown renderer mode '%s' (expected: auto, dxvk, or wined3d)\n",
                            rmode);
                    return 1;
                }
            } else if (strcmp(argv[i], "--suspend-pids") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing PID CSV list after --suspend-pids\n");
                    return 1;
                }
                g_suspend_pids_csv = argv[i + 1];
                ++i;
            } else if (strncmp(argv[i], "--suspend-pids=", 15) == 0) {
                g_suspend_pids_csv = argv[i] + 15;
            } else if (!target) {
                target = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run [--profile <strict|gaming|network|pwa>] [--renderer <auto|dxvk|wined3d>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] --plan <target> [--json]\n");
                return 1;
            }
        }
        if (!target) {
            fprintf(stderr, "Usage: kira-run [--profile <strict|gaming|network|pwa>] [--mem-mb <16..65536>] [--cpu-sec <1..86400>] --plan <target> [--json]\n");
            return 1;
        }
        return cmd_plan(target, profile, &rlimits, as_json);
    }

    if (strcmp(argv[argi], "--dry-run") == 0) {
        const char *target = NULL;
        bool as_json = false;
        for (int i = argi + 1; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (strcmp(argv[i], "--worker") == 0) {
                profile = KIRA_PROFILE_WORKER;
            } else if (strcmp(argv[i], "--profile") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing profile name after --profile (expected: strict, gaming, network, or pwa)\n");
                    return 1;
                }
                if (parse_sec_profile(argv[i + 1], &profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                            argv[i + 1]);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--profile=", 10) == 0) {
                const char *pname = argv[i] + 10;
                if (parse_sec_profile(pname, &profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                            pname);
                    return 1;
                }
            } else if (strcmp(argv[i], "--net-profile") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing profile name after --net-profile (expected: offline, lan-only, or allowlist)\n");
                    return 1;
                }
                if (parse_net_profile(argv[i + 1], &g_net_profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown network profile '%s' (expected: offline, lan-only, or allowlist)\n",
                            argv[i + 1]);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--net-profile=", 14) == 0) {
                const char *npname = argv[i] + 14;
                if (parse_net_profile(npname, &g_net_profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown network profile '%s' (expected: offline, lan-only, or allowlist)\n",
                            npname);
                    return 1;
                }
            } else if (strcmp(argv[i], "--mem-mb") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing value after --mem-mb (expected integer in %llu..%llu)\n",
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                    return 1;
                }
                if (parse_u64_range(argv[i + 1], KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &rlimits.mem_mb) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --mem-mb value '%s' (expected integer in %llu..%llu)\n",
                            argv[i + 1],
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--mem-mb=", 9) == 0) {
                const char *val = argv[i] + 9;
                if (parse_u64_range(val, KIRA_RLIMIT_MEM_MB_MIN, KIRA_RLIMIT_MEM_MB_MAX, &rlimits.mem_mb) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --mem-mb value '%s' (expected integer in %llu..%llu)\n",
                            val,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MIN,
                            (unsigned long long)KIRA_RLIMIT_MEM_MB_MAX);
                    return 1;
                }
            } else if (strcmp(argv[i], "--cpu-sec") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing value after --cpu-sec (expected integer in %llu..%llu)\n",
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                    return 1;
                }
                if (parse_u64_range(argv[i + 1], KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &rlimits.cpu_sec) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --cpu-sec value '%s' (expected integer in %llu..%llu)\n",
                            argv[i + 1],
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--cpu-sec=", 10) == 0) {
                const char *val = argv[i] + 10;
                if (parse_u64_range(val, KIRA_RLIMIT_CPU_SEC_MIN, KIRA_RLIMIT_CPU_SEC_MAX, &rlimits.cpu_sec) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --cpu-sec value '%s' (expected integer in %llu..%llu)\n",
                            val,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MIN,
                            (unsigned long long)KIRA_RLIMIT_CPU_SEC_MAX);
                    return 1;
                }
            } else if (strcmp(argv[i], "--require-landlock") == 0) {
                g_require_landlock = true;
            } else if (strcmp(argv[i], "--allow-degraded-landlock") == 0) {
                g_require_landlock = false;
            } else if (!target) {
                target = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run --dry-run [--profile <strict|gaming|network|pwa>] [--net-profile <offline|lan-only|allowlist>] <target> [--json]\n");
                return 1;
            }
        }
        if (!target) {
            fprintf(stderr, "Usage: kira-run --dry-run [--profile <strict|gaming|network|pwa>] [--net-profile <offline|lan-only|allowlist>] <target> [--json]\n");
            return 1;
        }
        return cmd_dry_run(target, profile, g_net_profile, &rlimits, as_json);
    }

    if (strcmp(argv[argi], "--check-sandbox") == 0) {
        if (rlimits.mem_mb != 0 || rlimits.cpu_sec != 0) {
            fprintf(stderr, "[kira-run] --mem-mb and --cpu-sec are not supported with --check-sandbox\n");
            print_usage(stderr);
            return 1;
        }
        bool as_json = false;
        for (int i = argi + 1; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (strcmp(argv[i], "--worker") == 0) {
                profile = KIRA_PROFILE_WORKER;
            } else if (strcmp(argv[i], "--profile") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing profile name after --profile (expected: strict, gaming, network, or pwa)\n");
                    return 1;
                }
                if (parse_sec_profile(argv[i + 1], &profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                            argv[i + 1]);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--profile=", 10) == 0) {
                const char *pname = argv[i] + 10;
                if (parse_sec_profile(pname, &profile) != 0) {
                    fprintf(stderr, "[kira-run] Unknown security profile '%s' (expected: strict, gaming, network, or pwa)\n",
                            pname);
                    return 1;
                }
            } else if (strcmp(argv[i], "--require-landlock") == 0) {
                g_require_landlock = true;
            } else if (strcmp(argv[i], "--allow-degraded-landlock") == 0) {
                g_require_landlock = false;
            } else {
                fprintf(stderr, "Usage: kira-run --check-sandbox [--profile <strict|gaming|network|pwa>] [--require-landlock|--allow-degraded-landlock] [--json]\n");
                return 1;
            }
        }
        return cmd_check_sandbox(profile, as_json);
    }

    if (strcmp(argv[argi], "--pwa") == 0 || strcmp(argv[argi], "--pwa-launch") == 0) {
        if (profile_or_rlimit_specified) {
            fprintf(stderr, "[kira-run] --profile, --mem-mb, and --cpu-sec are not supported with --pwa\n");
            print_usage(stderr);
            return 1;
        }
        const char *url = NULL;
        bool dry_run = false;
        bool as_json = false;
        bool lockdown = false;
        bool disable_gpu = false;
        for (int i = argi + 1; i < argc; ++i) {
            if (strcmp(argv[i], "--dry-run") == 0) {
                dry_run = true;
            } else if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (strcmp(argv[i], "--lockdown") == 0) {
                lockdown = true;
            } else if (strcmp(argv[i], "--disable-gpu") == 0) {
                disable_gpu = true;
            } else if (strcmp(argv[i], "--require-landlock") == 0) {
                g_require_landlock = true;
            } else if (strcmp(argv[i], "--allow-degraded-landlock") == 0) {
                g_require_landlock = false;
            } else if (!url) {
                url = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run [--require-landlock|--allow-degraded-landlock] --pwa <url> [--dry-run] [--require-landlock|--allow-degraded-landlock] [--json]\n");
                return 1;
            }
        }
        if (!url) {
            fprintf(stderr, "Usage: kira-run [--require-landlock|--allow-degraded-landlock] --pwa <url> [--dry-run] [--require-landlock|--allow-degraded-landlock] [--json]\n");
            return 1;
        }
        return cmd_pwa(url, dry_run, as_json, lockdown, disable_gpu);
    }

    if (strcmp(argv[argi], "--gaming-env") == 0) {
        if (profile_or_rlimit_specified) {
            fprintf(stderr, "[kira-run] --profile, --mem-mb, and --cpu-sec are not supported with --gaming-env\n");
            print_usage(stderr);
            return 1;
        }
        bool as_json = false;
        for (int i = argi + 1; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (strcmp(argv[i], "--renderer") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-run] Missing renderer mode after --renderer (expected: auto, dxvk, or wined3d)\n");
                    return 1;
                }
                if (parse_game_renderer_mode(argv[i + 1], &g_game_renderer_mode) != 0) {
                    fprintf(stderr, "[kira-run] Unknown renderer mode '%s' (expected: auto, dxvk, or wined3d)\n",
                            argv[i + 1]);
                    return 1;
                }
                ++i;
            } else if (strncmp(argv[i], "--renderer=", 11) == 0) {
                const char *rmode = argv[i] + 11;
                if (parse_game_renderer_mode(rmode, &g_game_renderer_mode) != 0) {
                    fprintf(stderr, "[kira-run] Unknown renderer mode '%s' (expected: auto, dxvk, or wined3d)\n",
                            rmode);
                    return 1;
                }
            } else {
                fprintf(stderr, "Usage: kira-run --gaming-env [--renderer <auto|dxvk|wined3d>] [--json]\n");
                return 1;
            }
        }
        return cmd_gaming_env(as_json);
    }

    if (pre_opts_specified) {
        fprintf(stderr, "[kira-run] --profile, --net-profile, --renderer, --suspend-pids, --mem-mb, --cpu-sec, and --require-landlock are only supported with --exec, --exec-pkg, --plan, --dry-run, --check-sandbox, --gaming-env, or --pwa\n");
        print_usage(stderr);
        return 1;
    }

#ifdef KIRA_ENABLE_VERIFIER
    if (strcmp(argv[1], "--verify") == 0) {
        bool has_seed = false;
        bool has_fault = false;
        bool has_nth = false;
        bool as_json = false;
        uint64_t seed = 0ULL;
        kira_verify_fault_t fault = KIRA_VERIFY_FAULT_ENOMEM;
        uint64_t nth_u64 = 0ULL;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (strcmp(argv[i], "--seed") == 0) {
                if (i + 1 >= argc || parse_u64_range(argv[i + 1], 0ULL, UINT64_MAX, &seed) != 0) {
                    fprintf(stderr, "[kira-run] Invalid or missing --seed value (expected u64)\n");
                    return 1;
                }
                has_seed = true;
                ++i;
            } else if (strncmp(argv[i], "--seed=", 7) == 0) {
                if (parse_u64_range(argv[i] + 7, 0ULL, UINT64_MAX, &seed) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --seed value (expected u64)\n");
                    return 1;
                }
                has_seed = true;
            } else if (strcmp(argv[i], "--fault") == 0) {
                if (i + 1 >= argc || parse_verify_fault(argv[i + 1], &fault) != 0) {
                    fprintf(stderr, "[kira-run] Invalid or missing --fault value (expected: enomem, enospc, eintr, or short-read)\n");
                    return 1;
                }
                has_fault = true;
                ++i;
            } else if (strncmp(argv[i], "--fault=", 8) == 0) {
                if (parse_verify_fault(argv[i] + 8, &fault) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --fault value (expected: enomem, enospc, eintr, or short-read)\n");
                    return 1;
                }
                has_fault = true;
            } else if (strcmp(argv[i], "--nth") == 0) {
                if (i + 1 >= argc || parse_u64_range(argv[i + 1], 1ULL, (uint64_t)UINT32_MAX, &nth_u64) != 0) {
                    fprintf(stderr, "[kira-run] Invalid or missing --nth value (expected u32 >= 1)\n");
                    return 1;
                }
                has_nth = true;
                ++i;
            } else if (strncmp(argv[i], "--nth=", 6) == 0) {
                if (parse_u64_range(argv[i] + 6, 1ULL, (uint64_t)UINT32_MAX, &nth_u64) != 0) {
                    fprintf(stderr, "[kira-run] Invalid --nth value (expected u32 >= 1)\n");
                    return 1;
                }
                has_nth = true;
            } else {
                fprintf(stderr, "Usage: kira-run --verify --seed <u64> --fault <enomem|enospc|eintr|short-read> --nth <u32> [--json]\n");
                return 1;
            }
        }
        if (!has_seed || !has_fault || !has_nth) {
            fprintf(stderr, "Usage: kira-run --verify --seed <u64> --fault <enomem|enospc|eintr|short-read> --nth <u32> [--json]\n");
            return 1;
        }
        return cmd_verify(seed, fault, (uint32_t)nth_u64, as_json);
    }
#endif

    if (strcmp(argv[1], "--audit-sandbox") == 0) {
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else {
                fprintf(stderr, "Usage: kira-run --audit-sandbox [--json]\n");
                return 1;
            }
        }
        return cmd_audit_sandbox(as_json);
    }

    if (strcmp(argv[1], "--list-profiles") == 0) {
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else {
                fprintf(stderr, "Usage: kira-run --list-profiles [--json]\n");
                return 1;
            }
        }
        return cmd_list_profiles(as_json);
    }

    if (strcmp(argv[1], "--inspect") == 0) {
        const char *file_path = NULL;
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (!file_path) {
                file_path = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run --inspect <file> [--json]\n");
                return 1;
            }
        }
        if (!file_path) {
            fprintf(stderr, "Usage: kira-run --inspect <file> [--json]\n");
            return 1;
        }
        return cmd_inspect(file_path, as_json);
    }

    if (strcmp(argv[1], "inspect-bundle") == 0 || strcmp(argv[1], "--inspect-bundle") == 0) {
        const char *bundle_path = NULL;
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (!bundle_path) {
                bundle_path = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run inspect-bundle <path> [--json]\n");
                return 1;
            }
        }
        if (!bundle_path) {
            fprintf(stderr, "Usage: kira-run inspect-bundle <path> [--json]\n");
            return 1;
        }
        return cmd_inspect_bundle(bundle_path, as_json);
    }

    if (strcmp(argv[1], "--preflight-apk") == 0) {
        const char *file_path = NULL;
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (!file_path) {
                file_path = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run --preflight-apk <file> [--json]\n");
                return 1;
            }
        }
        if (!file_path) {
            fprintf(stderr, "Usage: kira-run --preflight-apk <file> [--json]\n");
            return 1;
        }
        return cmd_preflight_apk(file_path, as_json);
    }

    if (strcmp(argv[1], "--preflight-dxvk") == 0) {
        const char *cache_path = NULL;
        bool quarantine = false;
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--quarantine") == 0) {
                quarantine = true;
            } else if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (!cache_path) {
                cache_path = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run --preflight-dxvk <cache_file> [--quarantine] [--json]\n");
                return 1;
            }
        }
        if (!cache_path) {
            fprintf(stderr, "Usage: kira-run --preflight-dxvk <cache_file> [--quarantine] [--json]\n");
            return 1;
        }
        return cmd_preflight_dxvk(cache_path, quarantine, as_json);
    }

    if (strcmp(argv[1], "--inspect-oci") == 0) {
        const char *manifest_path = NULL;
        bool as_json = false;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = true;
            } else if (!manifest_path) {
                manifest_path = argv[i];
            } else {
                fprintf(stderr, "Usage: kira-run --inspect-oci <manifest.json> [--json]\n");
                return 1;
            }
        }
        if (!manifest_path) {
            fprintf(stderr, "Usage: kira-run --inspect-oci <manifest.json> [--json]\n");
            return 1;
        }
        return cmd_inspect_oci(manifest_path, as_json);
    }

    if (strcmp(argv[1], "--portal-selftest") == 0) {
        int prc = kira_portal_run_selftest();
        if (prc == 0) {
            printf("[kira-run] KiraPortalFD --portal-selftest PASS (Zero-FUSE RESOLVE_BENEATH + SCM_RIGHTS + O_TMPFILE commit)\n");
            return 0;
        }
        fprintf(stderr, "[kira-run] KiraPortalFD --portal-selftest FAIL (rc=%d)\n", prc);
        return 1;
    }

    if (strcmp(argv[1], "--compat-selftest") == 0) {
        int crc = kira_compat_selftest();
        if (crc != 0) {
            fprintf(stderr, "[kira-run] --compat-selftest FAIL (compat=%d)\n", crc);
            return 1;
        }
        /* Exercise Q1 MADV_GUARD + Q7 ADPF uclamp + Q1 madvise arg eval */
        kira_gm_adpf_t adpf;
        kira_gm_adpf_init(&adpf, 16666667ULL);
        kira_gm_adpf_report_frame(&adpf, 15000000ULL, false); /* >85% -> +64 */
        if (adpf.uclamp_min != 64u) {
            fprintf(stderr, "[kira-run] --compat-selftest FAIL (adpf ramp=%u)\n", adpf.uclamp_min);
            return 1;
        }
        kira_gm_adpf_report_frame(&adpf, 15000000ULL, true); /* thermal clamp */
        if (adpf.uclamp_min != 0u || adpf.uclamp_max != 512u) {
            fprintf(stderr, "[kira-run] --compat-selftest FAIL (adpf thermal)\n");
            return 1;
        }
        if (kira_seccomp_eval_madvise_arg(102ULL) != SECCOMP_RET_ALLOW ||
            kira_seccomp_eval_madvise_arg(100ULL) != SECCOMP_RET_KILL_PROCESS) {
            fprintf(stderr, "[kira-run] --compat-selftest FAIL (madvise eval)\n");
            return 1;
        }
        int arc = kira_actmap_selftest();
        if (arc != 0) {
            fprintf(stderr, "[kira-run] --compat-selftest FAIL (actmap=%d)\n", arc);
            return 1;
        }
        printf("[kira-run] --compat-selftest PASS (capsule=ok madvise=ok adpf=ok actmap=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--horizon-selftest") == 0) {
        int hrc = kira_horizon_selftest();
        if (hrc != 0) {
            fprintf(stderr, "[kira-run] --horizon-selftest FAIL (horizon=%d)\n", hrc);
            return 1;
        }
        kira_net_iso_horizon_policy_t *hpol_p = (kira_net_iso_horizon_policy_t *)calloc(1, sizeof(*hpol_p)); if (!hpol_p) return 1;
        memset(hpol_p, 0, sizeof(*hpol_p));
        hpol_p->default_deny_raw_ip = true;
        hpol_p->block_rfc1918_rebind = true;
        hpol_p->max_ttl_sec = 300U;
        hpol_p->raw_ip_cidr_count = 0U;
        int prc = kira_net_iso_validate_horizon_policy(hpol_p);
        if (prc != 0) {
            fprintf(stderr, "[kira-run] --horizon-selftest FAIL (net_iso_policy=%d)\n", prc);
            free(hpol_p); return 1;
        }
        kira_net_iso_horizon_policy_t *bad_pol_p = (kira_net_iso_horizon_policy_t *)calloc(1, sizeof(*bad_pol_p)); if (!bad_pol_p) { free(hpol_p); return 1; }
        memset(bad_pol_p, 0, sizeof(*bad_pol_p));
        if (kira_net_iso_validate_horizon_policy(bad_pol_p) == 0 ||
            kira_net_iso_validate_horizon_policy(NULL) == 0) {
            fprintf(stderr, "[kira-run] --horizon-selftest FAIL (net_iso_policy_reject)\n");
            free(bad_pol_p); free(hpol_p); return 1;
        }
        free(bad_pol_p); free(hpol_p);
        printf("[kira-run] --horizon-selftest PASS (horizon_dns=ok rebind_block=ok net_iso_policy=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--fhr-selftest") == 0) {
        int frc = kira_fhr_selftest();
        if (frc != 0) {
            fprintf(stderr, "[kira-run] --fhr-selftest FAIL (fhr=%d)\n", frc);
            return 1;
        }
        printf("[kira-run] --fhr-selftest PASS (fhr_ring=ok focus_neutral=ok haptic_250hz=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--w28-selftest") == 0) {
        int wd_rc = kira_wd_w28_selftest();
        if (wd_rc != 0) {
            fprintf(stderr, "[kira-run] --w28-selftest FAIL (L5_waydroid=%d)\n", wd_rc);
            return 1;
        }
        int art_rc = kira_art_w28_selftest();
        if (art_rc != 0) {
            fprintf(stderr, "[kira-run] --w28-selftest FAIL (L5_art_dm=%d)\n", art_rc);
            return 1;
        }
        int pwa_rc = kira_pwa_w28_selftest();
        if (pwa_rc != 0) {
            fprintf(stderr, "[kira-run] --w28-selftest FAIL (L6_pwa_fscrypt=%d)\n", pwa_rc);
            return 1;
        }
        int mte_rc = kira_kabi_mte_selftest();
        if (mte_rc != 0) {
            fprintf(stderr, "[kira-run] --w28-selftest FAIL (L4_mte=%d)\n", mte_rc);
            return 1;
        }
        printf("[kira-run] --w28-selftest PASS (waydroid=ok, art_dm=ok, pwa_fscrypt=ok, mte=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--w29-selftest") == 0) {
        int bd_rc = kira_blastdoor_prot_exec_w29_selftest();
        if (bd_rc != 0) {
            fprintf(stderr, "[kira-run] --w29-selftest FAIL (M4_blastdoor_prot_exec=%d)\n", bd_rc);
            return 1;
        }
        int jf_rc = kira_jetfuel_w29_selftest();
        if (jf_rc != 0) {
            fprintf(stderr, "[kira-run] --w29-selftest FAIL (M4_jetfuel_15m=%d)\n", jf_rc);
            return 1;
        }
        int wd29_rc = kira_wd_w29_selftest();
        if (wd29_rc != 0) {
            fprintf(stderr, "[kira-run] --w29-selftest FAIL (M5_binder_ctl_add=%d)\n", wd29_rc);
            return 1;
        }
        int gm29_rc = kira_gaming_w29_selftest();
        if (gm29_rc != 0) {
            fprintf(stderr, "[kira-run] --w29-selftest FAIL (gaming_cache=%d)\n", gm29_rc);
            return 1;
        }
        printf("[kira-run] --w29-selftest PASS (blastdoor_prot_exec=ok, jetfuel_15m=ok, binder_ctl_add=ok, gaming_cache=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--w30-selftest") == 0) {
        int pk30_rc = kira_picker_w30_selftest();
        if (pk30_rc != 0) {
            fprintf(stderr, "[kira-run] --w30-selftest FAIL (P5_media_picker=%d)\n", pk30_rc);
            return 1;
        }
        int wd30_rc = kira_wd_w30_selftest();
        if (wd30_rc != 0) {
            fprintf(stderr, "[kira-run] --w30-selftest FAIL (P5_psi_readahead=%d)\n", wd30_rc);
            return 1;
        }
        int gm30_rc = kira_gaming_w30_selftest();
        if (gm30_rc != 0) {
            fprintf(stderr, "[kira-run] --w30-selftest FAIL (P1_futex_waitv=%d)\n", gm30_rc);
            return 1;
        }
        printf("[kira-run] --w30-selftest PASS (media_picker=ok, psi_readahead=ok, futex_waitv=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--w31-selftest") == 0) {
        _Static_assert(KIRA_PWA_ARGV_MAX == 24U, "KIRA_PWA_ARGV_MAX must be 24");
        kira_lw_policy_t lw_gpu, lw_nogpu;
        kira_lw_policy_init(&lw_gpu, true, false);
        kira_lw_policy_init(&lw_nogpu, true, true);
        const char *lw_flags[4];
        size_t lw_n = kira_lw_extra_flags(&lw_nogpu, "https://example.com", lw_flags, 4U);
        bool has_jitless = false, has_nogpu = false, has_bad_fonts = false;
        for (size_t i = 0U; i < lw_n; ++i) {
            if (strcmp(lw_flags[i], "--js-flags=--jitless") == 0) has_jitless = true;
            if (strcmp(lw_flags[i], "--disable-gpu") == 0) has_nogpu = true;
            if (strcmp(lw_flags[i], "--disable-remote-fonts") == 0) has_bad_fonts = true;
        }
        if (!has_jitless || !has_nogpu || has_bad_fonts ||
            kira_lw_should_apply_mdwe(&lw_gpu, "https://example.com") ||
            !kira_lw_should_apply_mdwe(&lw_nogpu, "https://example.com")) {
            fprintf(stderr, "[kira-run] --w31-selftest FAIL (Q4_lockdown_web)\n");
            return 1;
        }
        int wd31_rc = kira_wd_w31_selftest();
        if (wd31_rc != 0) {
            fprintf(stderr, "[kira-run] --w31-selftest FAIL (Q5_binder_freeze=%d)\n", wd31_rc);
            return 1;
        }
        int ll31_rc = kira_landlock_w31_selftest();
        if (ll31_rc != 0) {
            fprintf(stderr, "[kira-run] --w31-selftest FAIL (N84_langate=%d)\n", ll31_rc);
            return 1;
        }
        printf("[kira-run] --w31-selftest PASS (lockdown_web=ok, binder_freeze=ok, langate=ok)\n");
        return 0;
    }

    if (strcmp(argv[1], "--w32-selftest") == 0) {
        return run_w32_selftest() == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--w42-selftest") == 0) {
        return kira_run_w42_selftest() == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--w42-status") == 0) {
        char jbuf[512];
        int rc = kira_run_w42_status_json(jbuf, sizeof(jbuf));
        if (rc != 0) {
            fprintf(stderr, "[kira-run] --w42-status FAIL (rc=%d)\n", rc);
            return 1;
        }
        printf("%s\n", jbuf);
        return 0;
    }

    if (strcmp(argv[1], "--jobring-selftest") == 0) {
        int jrc = kira_jobring_selftest();
        if (jrc == 0) {
            printf("[kira-run] KiraJobRing --jobring-selftest PASS (64-slot pidfd/clone3 + epoll + pipe-lease lossless reap)\n");
            return 0;
        }
        fprintf(stderr, "[kira-run] KiraJobRing --jobring-selftest FAIL (rc=%d)\n", jrc);
        return 1;
    }

    if (strcmp(argv[1], "--selftest") == 0) {
        /* Minimal valid ELF64 header (64 bytes) */
        uint8_t elf_stub[64];
        memset(elf_stub, 0, sizeof(elf_stub));
        elf_stub[0] = 0x7F; elf_stub[1] = 'E'; elf_stub[2] = 'L'; elf_stub[3] = 'F';
        elf_stub[4] = 2;    /* ELFCLASS64 */
        elf_stub[5] = 1;    /* ELFDATA2LSB */
        elf_stub[6] = 1;    /* EV_CURRENT */
        elf_stub[16] = 2;   /* ET_EXEC */
        elf_stub[18] = 0x3E;/* EM_X86_64 */
        elf_stub[20] = 1;   /* EV_CURRENT */
        elf_stub[52] = 64;  /* e_ehsize */

        /* Minimal valid PE DOS+NT header stub (68 bytes) */
        uint8_t pe_stub[68];
        memset(pe_stub, 0, sizeof(pe_stub));
        pe_stub[0] = 'M'; pe_stub[1] = 'Z';
        pe_stub[0x3C] = 0x40; /* e_lfanew -> 0x40 */
        pe_stub[0x40] = 'P'; pe_stub[0x41] = 'E';

        /* Plain ZIP (no AndroidManifest.xml) vs minimal APK (with AndroidManifest.xml) */
        static const uint8_t plain_zip_stub[] = {
            0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
            'h', 'e', 'l', 'l', 'o', '.', 't', 'x', 't'
        };
        static const uint8_t apk_zip_stub[] = {
            0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
            'A', 'n', 'd', 'r', 'o', 'i', 'd', 'M', 'a', 'n',
            'i', 'f', 'e', 's', 't', '.', 'x', 'm', 'l'
        };

        char elf_path[64];
        char pe_path[64];
        char zip_path[64];
        char apk_path[64];
        kira_app_fmt_t f1 = KIRA_RUN_FMT_UNKNOWN;
        kira_app_fmt_t f2 = KIRA_RUN_FMT_UNKNOWN;
        kira_app_fmt_t f3 = KIRA_RUN_FMT_ANDROID_APK;
        kira_app_fmt_t f4 = KIRA_RUN_FMT_UNKNOWN;

        if (write_temp_fixture("/tmp/kira_run_elf_XXXXXX", elf_stub, sizeof(elf_stub),
                               elf_path, sizeof(elf_path)) == 0) {
            f1 = detect_format(elf_path, NULL);
            printf("[kira-run] %s => %s\n", elf_path, fmt_name(f1));
            unlink(elf_path);
        }
        if (write_temp_fixture("/tmp/kira_run_pe_XXXXXX", pe_stub, sizeof(pe_stub),
                               pe_path, sizeof(pe_path)) == 0) {
            f2 = detect_format(pe_path, NULL);
            printf("[kira-run] %s => %s\n", pe_path, fmt_name(f2));
            unlink(pe_path);
        }
        if (write_temp_fixture("/tmp/kira_run_zip_XXXXXX", plain_zip_stub, sizeof(plain_zip_stub),
                               zip_path, sizeof(zip_path)) == 0) {
            f3 = detect_format(zip_path, NULL);
            printf("[kira-run] %s (plain ZIP) => %s\n", zip_path, fmt_name(f3));
            unlink(zip_path);
        }
        if (write_temp_fixture("/tmp/kira_run_apk_XXXXXX", apk_zip_stub, sizeof(apk_zip_stub),
                               apk_path, sizeof(apk_path)) == 0) {
            f4 = detect_format(apk_path, NULL);
            printf("[kira-run] %s (APK w/ manifest) => %s\n", apk_path, fmt_name(f4));
            unlink(apk_path);
        }

        int ll_rc = selftest_landlock_policy();
        printf("[kira-run] Landlock policy selftest (strict/gaming/network/pwa profiles, blocks /etc/shadow & '..'): %s (rc=%d)\n",
               ll_rc == 0 ? "PASS" : "FAIL", ll_rc);

        int sc_rc = selftest_seccomp_enforcement();
        printf("[kira-run] Hardened seccomp-BPF syscall block selftest (EPERM across 4 profiles): %s (rc=%d)\n",
               sc_rc == 0 ? "PASS" : "FAIL", sc_rc);

        int rl_rc = selftest_rlimit_enforcement();
        printf("[kira-run] POSIX setrlimit resource cap selftest (RLIMIT_AS + RLIMIT_CPU): %s (rc=%d)\n",
               rl_rc == 0 ? "PASS" : "FAIL", rl_rc);

        int pkg_rc = selftest_exec_pkg();
        printf("[kira-run] Package --exec-pkg store dispatch selftest (app_id validation + sandboxed exec): %s (rc=%d)\n",
               pkg_rc == 0 ? "PASS" : "FAIL", pkg_rc);

        int chk_rc = selftest_check_sandbox();
        printf("[kira-run] Live --check-sandbox readiness probe selftest (strict/gaming/network/pwa): %s (rc=%d)\n",
               chk_rc == 0 ? "PASS" : "FAIL", chk_rc);

        int w11_rc = selftest_w11_hardening();
        printf("[kira-run] Hardening selftest (cap-drop + vm.max_map_count + symlink rejection): %s (rc=%d)\n",
               w11_rc == 0 ? "PASS" : "FAIL", w11_rc);

        int w12_rc = selftest_w12_integration();
        printf("[kira-run] Integration selftest (gamemode topo/apply + --require-landlock fail-closed + PWA): %s (rc=%d)\n",
               w12_rc == 0 ? "PASS" : "FAIL", w12_rc);

        int w13_rc = selftest_w13_policy_honesty();
        printf("[kira-run] Policy honesty selftest (gaming network_cap + Landlock ABI < 4 fail-closed): %s (rc=%d)\n",
               w13_rc == 0 ? "PASS" : "FAIL", w13_rc);

        int w21_rc = selftest_w21_worker_blastdoor();
        printf("[kira-run] BlastDoor --worker selftest (backoff + sealed memfd + pidfd/listmount audit + MDWE/Landlock-v6/seccomp KILL): %s (rc=%d)\n",
               w21_rc == 0 ? "PASS" : "FAIL", w21_rc);

        int jr_rc = kira_jobring_selftest();
        printf("[kira-run] KiraJobRing selftest (64-slot pidfd/clone3 + epoll + pipe-lease lossless reap): %s (rc=%d)\n",
               jr_rc == 0 ? "PASS" : "FAIL", jr_rc);

        struct sock_filter uring_bpf[32];
        size_t uring_bpf_len = kira_kabi_build_uring_enosys_filter(uring_bpf, 32U);
        int w27_uring_rc = (kira_seccomp_uring_policy_for_profile("strict") == KIRA_URING_POLICY_ENOSYS &&
                            kira_seccomp_uring_policy_for_profile("gaming") == KIRA_URING_POLICY_CVE_FILTER &&
                            uring_bpf_len > 0U) ? 0 : -1;
        printf("[kira-run] io_uring policy & ENOSYS filter selftest (strict=ENOSYS gaming=CVE_FILTER bpf_insns=%zu): %s (rc=%d)\n",
               uring_bpf_len, w27_uring_rc == 0 ? "PASS" : "FAIL", w27_uring_rc);

        int w28_wd_rc = kira_wd_w28_selftest();
        int w28_art_rc = kira_art_w28_selftest();
        int w28_pwa_rc = kira_pwa_w28_selftest();
        int w28_mte_rc = kira_kabi_mte_selftest();
        int w28_rc = (w28_wd_rc == 0 && w28_art_rc == 0 && w28_pwa_rc == 0 && w28_mte_rc == 0) ? 0 : -1;
        printf("[kira-run] Android/PWA/MTE selftest (waydroid=%d art_dm=%d pwa_fscrypt=%d mte=%d): %s (rc=%d)\n",
               w28_wd_rc, w28_art_rc, w28_pwa_rc, w28_mte_rc,
               w28_rc == 0 ? "PASS" : "FAIL", w28_rc);

        int w29_bd_rc = kira_blastdoor_prot_exec_w29_selftest();
        int w29_jf_rc = kira_jetfuel_w29_selftest();
        int w29_rc = (w29_bd_rc == 0 && w29_jf_rc == 0) ? 0 : -1;
        printf("[kira-run] BlastDoor PROT_EXEC & jet-fuel selftest (blastdoor_prot_exec=%d jetfuel_15m=%d): %s (rc=%d)\n",
               w29_bd_rc, w29_jf_rc, w29_rc == 0 ? "PASS" : "FAIL", w29_rc);

        int w32_rc = run_w32_selftest();

        int w33_plist_rc = kira_plist_selftest();
        int w33_bundle_rc = kira_mac_bundle_selftest();
        int w33_darwin_rc = kira_darwin_abi_selftest();
        int w33_metal_rc = kira_metal_vk_selftest();
        int w33_ipa_rc = kira_ipa_selftest();
        int w33_ios_sb_rc = kira_ios_sandbox_selftest();
        int w33_uikit_rc = kira_ios_uikit_bridge_selftest();
        int w33_rc = (w33_plist_rc == 0 && w33_bundle_rc == 0 && w33_darwin_rc == 0 &&
                      w33_metal_rc == 0 && w33_ipa_rc == 0 && w33_ios_sb_rc == 0 && w33_uikit_rc == 0) ? 0 : -1;
        printf("[kira-run] Apple/Darwin/Metal-VK/iOS selftest (plist=%d bundle=%d darwin=%d metal_vk=%d ipa=%d ios_sb=%d uikit=%d): %s (rc=%d)\n",
               w33_plist_rc, w33_bundle_rc, w33_darwin_rc, w33_metal_rc, w33_ipa_rc, w33_ios_sb_rc, w33_uikit_rc,
               w33_rc == 0 ? "PASS" : "FAIL", w33_rc);
        if (w33_rc != 0) return 1;

        int w39_t3_rc = kira_run_w39_selftest();
        printf("[kira-run] Universal/Apple/Android16K selftest: %s (rc=%d)\n",
               w39_t3_rc == 0 ? "PASS" : "FAIL", w39_t3_rc);
        if (w39_t3_rc != 0) return 1;
        int w42_t3_rc = kira_run_w42_selftest();
        printf("[kira-run] Universal/Apple-Dyld4/Android16K/MicroVM selftest: %s (rc=%d)\n",
               w42_t3_rc == 0 ? "PASS" : "FAIL", w42_t3_rc);
        if (w42_t3_rc != 0) return 1;
        int dyld_rc = kira_dyld_cache_selftest();
        int shim_rc = kira_shimdb_selftest();
        int bbox_rc = kira_binderbox_selftest();
        int rt34_rc = (dyld_rc == 0 && shim_rc == 0 && bbox_rc == 0) ? 0 : -1;
        printf("[kira-run] Universal Runtime selftest (dyld_cache=%d shimdb=%d binderbox=%d): %s (rc=%d)\n",
               dyld_rc, shim_rc, bbox_rc, rt34_rc == 0 ? "PASS" : "FAIL", rt34_rc);
        if (rt34_rc != 0) return 1;

        int w47_xpc_rc = kira_w47_mach_xpc_selftest();
        int w47_m4_rc = kira_metal4_cache_selftest();
        int w47_ios_rc = kira_w47_ios_container_selftest();
        int w47_vpn_rc = kira_w47_netext_vpn_selftest();
        int w47_vfs_rc = kira_w47_virtiofs_sandbox_selftest();
        int w47_gpu_rc = kira_w47_waydroid_gpufence_selftest();
        int w47_t3_rc = (w47_xpc_rc == 0 && w47_m4_rc == 0 && w47_ios_rc == 0 &&
                         w47_vpn_rc == 0 && w47_vfs_rc == 0 && w47_gpu_rc == 0) ? 0 : -1;
        printf("[kira-run] Universal/Apple/Android/CrOS/VPN selftest (xpc=%d m4=%d ios=%d vpn=%d vfs=%d gpufence=%d): %s (rc=%d)\n",
               w47_xpc_rc, w47_m4_rc, w47_ios_rc, w47_vpn_rc, w47_vfs_rc, w47_gpu_rc,
               w47_t3_rc == 0 ? "PASS" : "FAIL", w47_t3_rc);
        if (w47_t3_rc != 0) return 1;

        int l3_rc = selftest_layer3_sandbox_uring_mvm();
        printf("[kira-run] Layer-3 Sandbox/HugePage/Uring/MVM selftest: %s (rc=%d)\n",
               l3_rc == 0 ? "PASS" : "FAIL", l3_rc);
        if (l3_rc != 0) return 1;

        int l3_all_rc = selftest_layer3_runtime_all();
        printf("[kira-run] Layer-3 PE/Hive/DXVK/SPIRV/Sync2/Pipe/Huge/VkMem/Dyld4/MetalBDA selftest: %s (rc=%d)\n",
               l3_all_rc == 0 ? "PASS" : "FAIL", l3_all_rc);
        if (l3_all_rc != 0) return 1;

        int gm_dc_rc = selftest_gamemode_renderer_and_suspend();
        printf("[kira-run] Low-RAM Dual-Core GameMode selftest (renderer auto/dxvk/wined3d + SIGSTOP/SIGCONT PID guard): %s (rc=%d)\n",
               gm_dc_rc == 0 ? "PASS" : "FAIL", gm_dc_rc);

        /* Live sandboxed execv() test: resolve kira-ai via /proc/self/exe (with fallbacks) */
        char ai_path[KIRA_LL_MAX_PATH_LEN];
        int rc = -1;
        if (resolve_kira_ai_path(ai_path, sizeof(ai_path)) == 0) {
            char *child_argv[] = { ai_path, "--query", "system status", NULL };
            rc = exec_sandboxed_elf(ai_path, child_argv);
        } else {
            fprintf(stderr, "[kira-run] Could not locate kira-ai binary\n");
        }

        kira_gaming_env_t *genv = (kira_gaming_env_t *)calloc(1U, sizeof(*genv));
        if (!genv) {
            fprintf(stderr, "[kira-run] Out of memory allocating gaming probe state\n");
            return 1;
        }
        kira_gaming_detect(NULL, genv);
        printf("[kira-run] Gaming probe: %zu PCI GPU(s), %zu Vulkan ICD(s), proton=%s, wine=%s\n",
               genv->gpu_count, genv->icd_count,
               genv->tools.has_proton ? "yes" : "no",
               genv->tools.has_wine ? "yes" : "no");
        free(genv);
        if (f1 == KIRA_RUN_FMT_LINUX_ELF64 && f2 == KIRA_RUN_FMT_WIN_PE64 &&
            f3 == KIRA_RUN_FMT_UNKNOWN && f4 == KIRA_RUN_FMT_ANDROID_APK &&
            ll_rc == 0 && sc_rc == 0 && rl_rc == 0 && pkg_rc == 0 && chk_rc == 0 && w11_rc == 0 && w12_rc == 0 && w13_rc == 0 && w21_rc == 0 && jr_rc == 0 && w27_uring_rc == 0 && w28_rc == 0 && w29_rc == 0 && w32_rc == 0 && gm_dc_rc == 0 && rc == 0) {
            printf("[kira-run] LIVE sandboxed fexecve() of %s inside Landlock + seccomp-BPF returned rc=0!\n",
                   ai_path);
            printf("[kira-run] SELFTEST PASS (Universal Multi-OS Dispatcher + Landlock + Hardened Seccomp + Rlimit Sandbox)\n");
            return 0;
        }
        fprintf(stderr, "[kira-run] FAIL (f1=%d f2=%d f3=%d f4=%d ll_rc=%d sc_rc=%d rl_rc=%d pkg_rc=%d chk_rc=%d w11_rc=%d w12_rc=%d w13_rc=%d w21_rc=%d jr_rc=%d w27_uring_rc=%d w28_rc=%d w29_rc=%d w32_rc=%d gm_dc_rc=%d exec_rc=%d)\n",
                f1, f2, f3, f4, ll_rc, sc_rc, rl_rc, pkg_rc, chk_rc, w11_rc, w12_rc, w13_rc, w21_rc, jr_rc, w27_uring_rc, w28_rc, w29_rc, w32_rc, gm_dc_rc, rc);
        return 1;
    }

    size_t n = 0;
    kira_app_fmt_t fmt = detect_format(argv[1], &n);
    printf("[kira-run] Inspecting %s (%zuB header) -> %s\n", argv[1], n, fmt_name(fmt));
    return (fmt == KIRA_RUN_FMT_UNKNOWN) ? 1 : 0;
}
