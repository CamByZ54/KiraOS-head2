#define _GNU_SOURCE

#include "kira_kabi612.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/pidfd.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/*
 * Avoid glibc <fcntl.h> vs <linux/pidfd.h> (<linux/fcntl.h>) struct flock
 * redefinition conflicts while still using libc fcntl(2) for FD_CLOEXEC.
 */
#ifndef F_GETFD
#define F_GETFD 1
#endif
#ifndef F_SETFD
#define F_SETFD 2
#endif
#ifndef FD_CLOEXEC
#define FD_CLOEXEC 1
#endif
extern int fcntl(int fd, int cmd, ...);

/*
 * Linux 6.10-6.16+ UAPI fallback definitions for builds against older
 * distro userspace headers running on Linux 6.12+ kernels.
 */
#ifndef SYS_mseal
#if defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_mseal 462
#endif
#endif

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif

#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif

#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

#ifndef SYS_pidfd_open
#if defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_pidfd_open 434
#endif
#endif

#ifndef SYS_memfd_secret
#if defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SYS_memfd_secret 447
#endif
#endif

#ifndef SO_PEERPIDFD
#if defined(__x86_64__) || defined(__aarch64__) || defined(__riscv)
#define SO_PEERPIDFD 77
#endif
#endif

#if defined(__x86_64__)
#ifndef SYS_arch_prctl
#define SYS_arch_prctl 158
#endif
#ifndef KIRA_ARCH_SHSTK_ENABLE
#define KIRA_ARCH_SHSTK_ENABLE 0x5001UL
#endif
#ifndef KIRA_ARCH_SHSTK_LOCK
#define KIRA_ARCH_SHSTK_LOCK   0x5003UL
#endif
#ifndef KIRA_ARCH_SHSTK_STATUS
#define KIRA_ARCH_SHSTK_STATUS 0x5005U
#endif
#ifndef KIRA_ARCH_SHSTK_SHSTK
#define KIRA_ARCH_SHSTK_SHSTK  1UL
#endif
#ifdef __X32_SYSCALL_BIT
#define KIRA_X32_SYSCALL_BIT ((uint32_t)__X32_SYSCALL_BIT)
#else
#define KIRA_X32_SYSCALL_BIT 0x40000000U
#endif
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef PR_SET_TAGGED_ADDR_CTRL
#define PR_SET_TAGGED_ADDR_CTRL 55
#endif

#ifndef PR_TAGGED_ADDR_ENABLE
#define PR_TAGGED_ADDR_ENABLE (1UL << 0)
#endif

#ifndef PR_MTE_TCF_SYNC
#define PR_MTE_TCF_SYNC (1UL << 1)
#endif

#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif
#ifndef PR_MDWE_NO_INHERIT
#define PR_MDWE_NO_INHERIT (1UL << 1)
#endif


#if defined(__x86_64__)
#define KIRA_SECCOMP_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define KIRA_SECCOMP_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__riscv) && (__riscv_xlen == 64)
#define KIRA_SECCOMP_AUDIT_ARCH AUDIT_ARCH_RISCV64
#else
#error "Unsupported architecture for seccomp AUDIT_ARCH validation"
#endif

#ifdef PIDFD_GET_INFO
typedef struct pidfd_info kira_pidfd_info_t;
#define KIRA_PIDFD_GET_INFO   PIDFD_GET_INFO
#define KIRA_PIDFD_INFO_PID   PIDFD_INFO_PID
#define KIRA_PIDFD_INFO_CREDS PIDFD_INFO_CREDS
#else
#define KIRA_PIDFS_IOCTL_MAGIC 0xFFU
#define KIRA_PIDFD_INFO_PID    (1ULL << 0)
#define KIRA_PIDFD_INFO_CREDS  (1ULL << 1)

typedef struct {
    uint64_t mask;
    uint64_t cgroupid;
    uint32_t pid;
    uint32_t tgid;
    uint32_t ppid;
    uint32_t ruid;
    uint32_t rgid;
    uint32_t euid;
    uint32_t egid;
    uint32_t suid;
    uint32_t sgid;
    uint32_t fsuid;
    uint32_t fsgid;
    int32_t  exit_code;
    uint32_t coredump_mask;
    uint32_t __spare1;
} kira_pidfd_info_t;

#define KIRA_PIDFD_GET_INFO _IOWR(KIRA_PIDFS_IOCTL_MAGIC, 11, kira_pidfd_info_t)
#endif

#ifndef KIRA_PIDFD_INFO_CGROUPID
#ifdef PIDFD_INFO_CGROUPID
#define KIRA_PIDFD_INFO_CGROUPID PIDFD_INFO_CGROUPID
#else
#define KIRA_PIDFD_INFO_CGROUPID (1ULL << 2)
#endif
#endif

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define KIRA_SECCOMP_ARG0_LO ((uint32_t)(offsetof(struct seccomp_data, args[0]) + 4U))
#else
#define KIRA_SECCOMP_ARG0_LO ((uint32_t)offsetof(struct seccomp_data, args[0]))
#endif

#if defined(__x86_64__)
#define KIRA_URING_BPF_INSNS 11U
#else
#define KIRA_URING_BPF_INSNS 9U
#endif

int kira_kabi_build_uring_cve_filter(void *out_insns, size_t max_insns, size_t *out_count) {
    /*
     * Classic BPF seccomp filter mitigating CVE-2026-99802:
     * Validate seccomp_data.arch against native AUDIT_ARCH first (killing
     * the process on arch confusion), reject x32 ABI syscalls on x86_64
     * (nr >= KIRA_X32_SYSCALL_BIT), then reject io_uring_register(fd=-1, ...)
     * with EPERM; allow all other syscalls and valid io_uring_register calls.
     */
    const struct sock_filter prog[KIRA_URING_BPF_INSNS] = {
        /* [0] A = seccomp_data.arch */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, arch)),
        /* [1] if (A == KIRA_SECCOMP_AUDIT_ARCH) goto [3]; else goto [2] */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (uint32_t)KIRA_SECCOMP_AUDIT_ARCH, 1, 0),
        /* [2] return SECCOMP_RET_KILL_PROCESS */
        BPF_STMT(BPF_RET | BPF_K, (uint32_t)SECCOMP_RET_KILL_PROCESS),
        /* [3] A = seccomp_data.nr */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
        /* [4] if (A >= KIRA_X32_SYSCALL_BIT) goto [5]; else goto [6] */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, KIRA_X32_SYSCALL_BIT, 0, 1),
        /* [5] return SECCOMP_RET_KILL_PROCESS */
        BPF_STMT(BPF_RET | BPF_K, (uint32_t)SECCOMP_RET_KILL_PROCESS),
#endif
        /* [6/4] if (A == __NR_io_uring_register) goto [7/5]; else goto [10/8] */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (uint32_t)__NR_io_uring_register, 0, 3),
        /* [7/5] A = (uint32_t)seccomp_data.args[0] */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, KIRA_SECCOMP_ARG0_LO),
        /* [8/6] if (A == (uint32_t)-1) goto [9/7]; else goto [10/8] */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)-1, 0, 1),
        /* [9/7] return SECCOMP_RET_ERRNO | EPERM */
        BPF_STMT(BPF_RET | BPF_K,
                 (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))),
        /* [10/8] return SECCOMP_RET_ALLOW */
        BPF_STMT(BPF_RET | BPF_K, (uint32_t)SECCOMP_RET_ALLOW),
    };

    if (out_count != NULL) {
        *out_count = KIRA_URING_BPF_INSNS;
    }

    if (out_insns == NULL) {
        return (out_count != NULL) ? 0 : -EINVAL;
    }

    if (max_insns < KIRA_URING_BPF_INSNS) {
        return -ENOBUFS;
    }

    memcpy(out_insns, prog, sizeof(prog));
    return 0;
}

int kira_kabi_attach_uring_cve_filter(void) {
    struct sock_filter insns[KIRA_URING_BPF_INSNS];
    size_t count = 0;
    int rc = kira_kabi_build_uring_cve_filter(insns, KIRA_URING_BPF_INSNS, &count);
    if (rc != 0) {
        return rc;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -errno;
    }

    struct sock_fprog fprog = {
        .len = (unsigned short)count,
        .filter = insns,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) != 0) {
        return -errno;
    }

    return 0;
}

size_t kira_kabi_build_uring_enosys_filter(struct sock_filter *out, size_t max_insns) {
    /*
     * Strict seccomp-BPF program for Linux 6.12 LTS io_uring hardening:
     * 1. Verify native AUDIT_ARCH and kill on compat/foreign arch mismatch.
     * 2. On x86_64, reject x32 ABI syscalls (nr >= __X32_SYSCALL_BIT).
     * 3. Return SECCOMP_RET_ERRNO | ENOSYS for io_uring_setup, io_uring_enter,
     *    and io_uring_register so glibc/libuv/tokio gracefully fall back.
     * 4. Allow all other syscalls.
     */
    const struct sock_filter prog[] = {
        /* [0] A = seccomp_data.arch */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, arch)),
        /* [1] if (A == KIRA_SECCOMP_AUDIT_ARCH) goto [3]; else goto [2] */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (uint32_t)KIRA_SECCOMP_AUDIT_ARCH, 1, 0),
        /* [2] return SECCOMP_RET_KILL_PROCESS */
        BPF_STMT(BPF_RET | BPF_K, (uint32_t)SECCOMP_RET_KILL_PROCESS),
        /* [3] A = seccomp_data.nr */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
        /* [4] if (A >= __X32_SYSCALL_BIT) goto [5]; else goto [6] */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, KIRA_X32_SYSCALL_BIT, 0, 1),
        /* [5] return SECCOMP_RET_KILL_PROCESS */
        BPF_STMT(BPF_RET | BPF_K, (uint32_t)SECCOMP_RET_KILL_PROCESS),
#endif
        /* [6/4] if (A == __NR_io_uring_setup) goto ENOSYS; else next */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (uint32_t)__NR_io_uring_setup, 2, 0),
        /* [7/5] if (A == __NR_io_uring_enter) goto ENOSYS; else next */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (uint32_t)__NR_io_uring_enter, 1, 0),
        /* [8/6] if (A == __NR_io_uring_register) goto ENOSYS; else ALLOW */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                 (uint32_t)__NR_io_uring_register, 0, 1),
        /* [9/7] return SECCOMP_RET_ERRNO | ENOSYS */
        BPF_STMT(BPF_RET | BPF_K,
                 (uint32_t)(SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA))),
        /* [10/8] return SECCOMP_RET_ALLOW */
        BPF_STMT(BPF_RET | BPF_K, (uint32_t)SECCOMP_RET_ALLOW),
    };

    const size_t n = sizeof(prog) / sizeof(prog[0]);
    if (out == NULL || max_insns < n) {
        return 0;
    }

    memcpy(out, prog, sizeof(prog));
    return n;
}

int kira_kabi_validate_uring_restrictions(const kira_uring_restrict_policy_t *pol) {
    if (pol == NULL) {
        return -EINVAL;
    }
    if (!pol->setup_r_disabled ||
        pol->allowed_ops_mask == 0U ||
        pol->max_entries < 16U ||
        pol->max_entries > 1024U) {
        return -EPERM;
    }
    return 0;
}

int kira_kabi_close_inherited_fds(unsigned int first_fd) {
    if (first_fd < 3U) {
        return -EINVAL;
    }

#ifdef SYS_close_range
    errno = 0;
    if (syscall(SYS_close_range, first_fd, ~0U, (unsigned int)CLOSE_RANGE_CLOEXEC) == 0) {
        return 0;
    }
    if (errno != ENOSYS && errno != EINVAL && errno != EPERM) {
        return -errno;
    }
#endif

    for (unsigned int fd = first_fd; fd <= 1024U; fd++) {
        int flags = fcntl((int)fd, F_GETFD);
        if (flags >= 0 && (flags & FD_CLOEXEC) == 0) {
            (void)fcntl((int)fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }

    return 0;
}

static bool probe_mseal_support(void) {
#ifdef SYS_mseal
    errno = 0;
    long rc = syscall(SYS_mseal, (void *)0, 0UL, 0UL);
    if (rc == 0 || errno != ENOSYS) {
        return true;
    }
#endif
    return false;
}

static bool probe_pidfd_get_info_support(void) {
#ifdef SYS_pidfd_open
    int pfd = (int)syscall(SYS_pidfd_open, getpid(), 0U);
    if (pfd < 0) {
        return false;
    }

    kira_pidfd_info_t info;
    memset(&info, 0, sizeof(info));
    info.mask = KIRA_PIDFD_INFO_PID | KIRA_PIDFD_INFO_CREDS;

    bool supported = (ioctl(pfd, KIRA_PIDFD_GET_INFO, &info) == 0);
    close(pfd);
    return supported;
#else
    return false;
#endif
}

static bool probe_memfd_secret_support(void) {
#ifdef SYS_memfd_secret
    int fd = (int)syscall(SYS_memfd_secret, 0U);
    if (fd >= 0) {
        close(fd);
        return true;
    }
#endif
    return false;
}

static bool probe_cet_shstk_support(void) {
#if defined(__x86_64__)
    unsigned long features = 0UL;
    errno = 0;
    long rc = syscall(SYS_arch_prctl, KIRA_ARCH_SHSTK_STATUS, &features);
    if (rc == 0) {
        return (features & KIRA_ARCH_SHSTK_SHSTK) != 0UL;
    }
#endif
    return false;
}

static size_t kira_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    return (ps > 0) ? (size_t)ps : 4096U;
}

static bool probe_madv_guard_support(void) {
    size_t page_sz = kira_page_size();
    void *p = mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return false;
    }

    bool supported = false;
    errno = 0;
    if (madvise(p, page_sz, KIRA_MADV_GUARD_INSTALL) == 0) {
        supported = true;
        (void)madvise(p, page_sz, KIRA_MADV_GUARD_REMOVE);
    }

    munmap(p, page_sz);
    return supported;
}

int kira_kabi_probe_caps(kira_kabi_caps_t *out) {
    if (out == NULL) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));
    out->has_mseal = probe_mseal_support();
    out->has_pidfd_get_info = probe_pidfd_get_info_support();
    out->has_memfd_secret = probe_memfd_secret_support();
    out->has_cet_shstk = probe_cet_shstk_support();
    out->has_madv_guard = probe_madv_guard_support();

    size_t insn_count = 0;
    if (kira_kabi_build_uring_cve_filter(NULL, 0, &insn_count) == 0 && insn_count > 0) {
        out->blocks_uring_blind_reg = true;
        out->bpf_insn_count = (uint32_t)insn_count;
    }

    return 0;
}

int kira_kabi_lock_shstk(bool *out_locked) {
    if (out_locked != NULL) {
        *out_locked = false;
    }

#if defined(__x86_64__)
    /*
     * Never call ARCH_SHSTK_ENABLE from inside a returning C stack frame:
     * enabling a fresh shadow stack mid-call causes the next RET to mismatch
     * the empty shadow stack and raise hardware #CP -> SIGSEGV (SEGV_CPERR).
     * Rely on ELF .note.gnu.property (-Wl,-z,shstk) for _start-time enablement,
     * and only lock the shadow stack if ARCH_SHSTK_STATUS reports it active.
     */
    unsigned long features = 0UL;
    errno = 0;
    if (syscall(SYS_arch_prctl, (unsigned long)KIRA_ARCH_SHSTK_STATUS, &features) != 0) {
        int err = errno;
        if (err == EINVAL || err == ENOSYS || err == EPERM || err == EOPNOTSUPP) {
            return 0;
        }
        return -err;
    }

    if ((features & KIRA_ARCH_SHSTK_SHSTK) == 0UL) {
        return 0;
    }

    errno = 0;
    if (syscall(SYS_arch_prctl, (unsigned long)KIRA_ARCH_SHSTK_LOCK, KIRA_ARCH_SHSTK_SHSTK) != 0) {
        int err = errno;
        if (err == EINVAL || err == ENOSYS || err == EPERM || err == EOPNOTSUPP) {
            return 0;
        }
        return -err;
    }

    if (out_locked != NULL) {
        *out_locked = true;
    }
#endif

    return 0;
}

int kira_kabi_seal_ro_page(void *page_aligned_addr, size_t len, bool *out_msealed) {
    if (out_msealed != NULL) {
        *out_msealed = false;
    }

    if (page_aligned_addr == NULL || len == 0) {
        return -EINVAL;
    }

    size_t page_size = kira_page_size();
    if (((uintptr_t)page_aligned_addr % (uintptr_t)page_size) != 0U ||
        (len % page_size) != 0U) {
        return -EINVAL;
    }

    if (mprotect(page_aligned_addr, len, PROT_READ) != 0) {
        return -errno;
    }

#ifdef SYS_mseal
    errno = 0;
    long rc = syscall(SYS_mseal, page_aligned_addr, len, 0UL);
    if (rc == 0) {
        if (out_msealed != NULL) {
            *out_msealed = true;
        }
        return 0;
    }
    if (errno == ENOSYS) {
        /* Graceful fallback on kernels without mseal(2). */
        return 0;
    }
    return -errno;
#else
    return 0;
#endif
}

int kira_kabi_guard_install(void *page_aligned_addr, size_t len, bool *used_madv_guard) {
    if (used_madv_guard != NULL) {
        *used_madv_guard = false;
    }

    if (page_aligned_addr == NULL || len == 0) {
        return -EINVAL;
    }

    size_t page_size = kira_page_size();
    if (((uintptr_t)page_aligned_addr % (uintptr_t)page_size) != 0U ||
        (len % page_size) != 0U) {
        return -EINVAL;
    }

    errno = 0;
    if (madvise(page_aligned_addr, len, KIRA_MADV_GUARD_INSTALL) == 0) {
        if (used_madv_guard != NULL) {
            *used_madv_guard = true;
        }
        return 0;
    }

    int err = errno;
    if (err == EINVAL || err == ENOSYS) {
        if (mprotect(page_aligned_addr, len, PROT_NONE) != 0) {
            return -errno;
        }
        if (used_madv_guard != NULL) {
            *used_madv_guard = false;
        }
        return 0;
    }

    return -err;
}

int kira_kabi_guard_remove(void *page_aligned_addr, size_t len, bool used_madv_guard) {
    if (page_aligned_addr == NULL || len == 0) {
        return -EINVAL;
    }

    size_t page_size = kira_page_size();
    if (((uintptr_t)page_aligned_addr % (uintptr_t)page_size) != 0U ||
        (len % page_size) != 0U) {
        return -EINVAL;
    }

    if (used_madv_guard) {
        if (madvise(page_aligned_addr, len, KIRA_MADV_GUARD_REMOVE) != 0) {
            return -errno;
        }
    } else {
        if (mprotect(page_aligned_addr, len, PROT_READ | PROT_WRITE) != 0) {
            return -errno;
        }
    }

    return 0;
}

int kira_kabi_peer_pid_from_sock(int sockfd, pid_t *out_pid, uid_t *out_uid) {
    if (sockfd < 0 || (out_pid == NULL && out_uid == NULL)) {
        return -EINVAL;
    }

    struct ucred cred;
    socklen_t cred_len = (socklen_t)sizeof(cred);
    memset(&cred, 0, sizeof(cred));

    if (getsockopt(sockfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
        return -errno;
    }

#ifdef SO_PEERPIDFD
    int pfd = -1;
    socklen_t pfd_len = (socklen_t)sizeof(pfd);
    if (getsockopt(sockfd, SOL_SOCKET, SO_PEERPIDFD, &pfd, &pfd_len) == 0 && pfd >= 0) {
        kira_pidfd_info_t info;
        memset(&info, 0, sizeof(info));
        info.mask = KIRA_PIDFD_INFO_PID | KIRA_PIDFD_INFO_CREDS;
        if (ioctl(pfd, KIRA_PIDFD_GET_INFO, &info) == 0) {
            if ((info.mask & KIRA_PIDFD_INFO_PID) != 0ULL && info.pid > 0U) {
                cred.pid = (pid_t)info.pid;
            }
            if ((info.mask & KIRA_PIDFD_INFO_CREDS) != 0ULL) {
                cred.uid = (uid_t)info.euid;
            }
        }
        close(pfd);
    }
#endif

    if (out_pid != NULL) {
        *out_pid = cred.pid;
    }
    if (out_uid != NULL) {
        *out_uid = cred.uid;
    }

    return 0;
}

int kira_kabi_format_json(const kira_kabi_caps_t *c, char *buf, size_t cap) {
    if (c == NULL || buf == NULL || cap == 0) {
        return -EINVAL;
    }

    int n = snprintf(
        buf,
        cap,
        "{\"has_mseal\":%s,\"has_pidfd_get_info\":%s,\"has_memfd_secret\":%s,"
        "\"has_cet_shstk\":%s,\"has_madv_guard\":%s,\"blocks_uring_blind_reg\":%s,"
        "\"bpf_insn_count\":%u}",
        c->has_mseal ? "true" : "false",
        c->has_pidfd_get_info ? "true" : "false",
        c->has_memfd_secret ? "true" : "false",
        c->has_cet_shstk ? "true" : "false",
        c->has_madv_guard ? "true" : "false",
        c->blocks_uring_blind_reg ? "true" : "false",
        c->bpf_insn_count
    );

    if (n < 0 || (size_t)n >= cap) {
        return -ENOBUFS;
    }

    return n;
}

int kira_kabi_pidfd_record_exit(kira_kabi_crash_ring_t *ring, int pidfd,
                                const char *comm, uint64_t mono_ns) {
    if (ring == NULL || pidfd < 0) {
        return -EINVAL;
    }

    kira_kabi_crash_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.mono_ns = mono_ns;

    if (comm != NULL && comm[0] != '\0') {
        size_t len = strnlen(comm, sizeof(rec.comm) - 1U);
        memcpy(rec.comm, comm, len);
        rec.comm[len] = '\0';
    }

    kira_pidfd_info_t info;
    memset(&info, 0, sizeof(info));
    info.mask = KIRA_PIDFD_INFO_PID | KIRA_PIDFD_INFO_CREDS |
                KIRA_PIDFD_INFO_CGROUPID | KIRA_PIDFD_INFO_EXIT |
                KIRA_PIDFD_INFO_COREDUMP;

    errno = 0;
    int irc = ioctl(pidfd, KIRA_PIDFD_GET_INFO, &info);
    if (irc != 0 && (errno == EINVAL || errno == ESRCH || errno == ENOENT)) {
        memset(&info, 0, sizeof(info));
        info.mask = KIRA_PIDFD_INFO_PID | KIRA_PIDFD_INFO_CREDS;
        errno = 0;
        irc = ioctl(pidfd, KIRA_PIDFD_GET_INFO, &info);
    }

    if (irc == 0) {
        if ((info.mask & KIRA_PIDFD_INFO_PID) != 0ULL) {
            rec.pid = info.pid;
        }
        if ((info.mask & KIRA_PIDFD_INFO_CREDS) != 0ULL) {
            rec.uid = info.euid;
        }
#if !defined(PIDFD_GET_INFO) || defined(PIDFD_INFO_CGROUPID)
        if ((info.mask & KIRA_PIDFD_INFO_CGROUPID) != 0ULL) {
            rec.cgroupid = info.cgroupid;
        }
#endif
#if !defined(PIDFD_GET_INFO) || defined(PIDFD_INFO_EXIT)
        if ((info.mask & KIRA_PIDFD_INFO_EXIT) != 0ULL) {
            rec.exit_code = info.exit_code;
        }
#endif
#if !defined(PIDFD_GET_INFO) || defined(PIDFD_INFO_COREDUMP)
        if ((info.mask & KIRA_PIDFD_INFO_COREDUMP) != 0ULL) {
            rec.coredump_mask = info.coredump_mask;
        }
#endif
    } else {
        int err = errno;
        if (err != ENOTTY && err != ENOSYS && err != EINVAL && err != EOPNOTSUPP &&
            err != ESRCH && err != EPERM && err != ENOENT) {
            return -err;
        }
        /*
         * Graceful fallback on kernels without PIDFD_GET_INFO or EXIT/COREDUMP
         * support, or restricted container/chroot environments (EPERM/ENOENT/ESRCH):
         * preserve synthetic/zeroed exit fields cleanly in the ring.
         */
    }

    uint32_t slot = ring->head % KIRA_KABI_CRASH_RING_SLOTS;
    ring->slots[slot] = rec;
    ring->head = (slot + 1U) % KIRA_KABI_CRASH_RING_SLOTS;
    if (ring->count < KIRA_KABI_CRASH_RING_SLOTS) {
        ring->count++;
    }

    return 0;
}

int kira_kabi_w29_selftest(void) {
    if (sizeof(kira_kabi_crash_rec_t) != 64U) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -1 failed: sizeof(kira_kabi_crash_rec_t)=%zu expected=64\n",
                sizeof(kira_kabi_crash_rec_t));
        return -1;
    }
    if (KIRA_PIDFD_INFO_EXIT != (1ULL << 3) ||
        KIRA_PIDFD_INFO_COREDUMP != (1ULL << 4) ||
        KIRA_KABI_CRASH_RING_SLOTS != 64U) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -2 failed: constant mismatch\n");
        return -2;
    }

    /* Verify P1-A x32 seccomp BPF instruction placement & jump offsets */
    struct sock_filter insns[16];
    size_t count = 0;
    int bpf_rc = kira_kabi_build_uring_cve_filter(insns, 16, &count);
    if (bpf_rc != 0 || count != KIRA_URING_BPF_INSNS) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -3 failed: build_uring_cve_filter rc=%d count=%zu expected=%u\n",
                bpf_rc, count, (unsigned)KIRA_URING_BPF_INSNS);
        return -3;
    }
#if defined(__x86_64__)
    if (count != 11U ||
        insns[4].code != (BPF_JMP | BPF_JGE | BPF_K) ||
        insns[4].k != KIRA_X32_SYSCALL_BIT ||
        insns[4].jt != 0 || insns[4].jf != 1 ||
        insns[5].code != (BPF_RET | BPF_K) ||
        insns[5].k != (uint32_t)SECCOMP_RET_KILL_PROCESS) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -4 failed: x32 BPF guard mismatch (count=%zu)\n",
                count);
        return -4;
    }
    const size_t nr_base = 6U;
#else
    if (count != 9U) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -4 failed: non-x86_64 BPF count=%zu expected=9\n",
                count);
        return -4;
    }
    const size_t nr_base = 4U;
#endif
    if (insns[nr_base + 0U].k != (uint32_t)__NR_io_uring_register ||
        insns[nr_base + 0U].jt != 0 || insns[nr_base + 0U].jf != 3 ||
        insns[nr_base + 2U].k != (uint32_t)-1 ||
        insns[nr_base + 2U].jt != 0 || insns[nr_base + 2U].jf != 1 ||
        insns[nr_base + 3U].k != (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)) ||
        insns[nr_base + 4U].k != (uint32_t)SECCOMP_RET_ALLOW) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -5 failed: io_uring_register BPF tail mismatch\n");
        return -5;
    }

    /* Verify crash ring arg validation & 64-slot wraparound */
    kira_kabi_crash_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    int rc_null = kira_kabi_pidfd_record_exit(NULL, 0, "init", 1ULL);
    int rc_badfd = kira_kabi_pidfd_record_exit(&ring, -1, "init", 1ULL);
    if (rc_null != -EINVAL || rc_badfd != -EINVAL) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -6 failed: arg validation rc_null=%d rc_badfd=%d expected=-%d\n",
                rc_null, rc_badfd, EINVAL);
        return -6;
    }

    int fd = -1;
    int pipe_fds[2] = {-1, -1};
#ifdef SYS_pidfd_open
    errno = 0;
    fd = (int)syscall(SYS_pidfd_open, getpid(), 0U);
#endif
    if (fd < 0) {
        int pfd_err = errno;
        fprintf(stderr, "[kira-kabi-w29] selftest: pidfd_open unavailable (errno=%d: %s); falling back to pipe fd\n",
                pfd_err, strerror(pfd_err));
        errno = 0;
        if (pipe(pipe_fds) != 0) {
            fprintf(stderr, "[kira-kabi-w29] selftest subcheck -7 failed: pipe() errno=%d (%s)\n",
                    errno, strerror(errno));
            return -7;
        }
        fd = pipe_fds[0];
    }

    const char *long_comm = "kira_super_long_daemon_name_exceeding_31_bytes";
    for (uint32_t i = 0; i < 70U; i++) {
        const char *name = (i == 69U) ? long_comm : "kira-worker";
        int rrc = kira_kabi_pidfd_record_exit(&ring, fd, name, 1000ULL + (uint64_t)i);
        if (rrc != 0) {
            int err = (rrc < 0) ? -rrc : 0;
            fprintf(stderr,
                    "[kira-kabi-w29] selftest subcheck -8 failed: kira_kabi_pidfd_record_exit iter=%u rc=%d (errno=%d: %s)\n",
                    i, rrc, err, strerror(err));
            if (pipe_fds[0] >= 0) {
                close(pipe_fds[0]);
                close(pipe_fds[1]);
            } else {
                close(fd);
            }
            return -8;
        }
    }

    if (pipe_fds[0] >= 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
    } else {
        close(fd);
    }

    if (ring.count != KIRA_KABI_CRASH_RING_SLOTS || ring.head != 6U) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -9 failed: count=%u head=%u expected=64/6\n",
                ring.count, ring.head);
        return -9;
    }
    if (ring.slots[0].mono_ns != 1064ULL ||
        ring.slots[5].mono_ns != 1069ULL ||
        ring.slots[6].mono_ns != 1006ULL) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -10 failed: ring wraparound mono_ns=[0:%llu 5:%llu 6:%llu]\n",
                (unsigned long long)ring.slots[0].mono_ns,
                (unsigned long long)ring.slots[5].mono_ns,
                (unsigned long long)ring.slots[6].mono_ns);
        return -10;
    }
    if (ring.slots[5].comm[sizeof(ring.slots[5].comm) - 1U] != '\0' ||
        strlen(ring.slots[5].comm) != 31U ||
        memcmp(ring.slots[5].comm, long_comm, 31U) != 0) {
        fprintf(stderr, "[kira-kabi-w29] selftest subcheck -11 failed: comm truncation len=%zu\n",
                strlen(ring.slots[5].comm));
        return -11;
    }

    return 0;
}

int kira_kabi_enable_mte_sync(kira_mte_status_t *out) {
    if (out == NULL) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));

#if defined(__aarch64__)
    out->arch_aarch64 = true;
    errno = 0;
    if (prctl(PR_SET_TAGGED_ADDR_CTRL,
              (unsigned long)(PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC),
              0UL, 0UL, 0UL) == 0) {
        out->mte_supported = true;
        out->mte_sync_enabled = true;
        out->prctl_errno = 0;
        (void)snprintf(out->policy, sizeof(out->policy), "%s", "aarch64-mte-tcf-sync");
        return 0;
    }

    int err = errno;
    out->mte_supported = false;
    out->mte_sync_enabled = false;
    out->prctl_errno = err;
    if (err == EINVAL || err == ENOSYS || err == EOPNOTSUPP || err == EPERM) {
        (void)snprintf(out->policy, sizeof(out->policy), "%s",
                       (err == EPERM) ? "aarch64-mte-denied" : "aarch64-mte-unsupported");
        return 0;
    }
    (void)snprintf(out->policy, sizeof(out->policy), "%s", "aarch64-mte-error");
    return -err;
#else
    out->arch_aarch64 = false;
    out->mte_supported = false;
    out->mte_sync_enabled = false;
    out->prctl_errno = 0;
    (void)snprintf(out->policy, sizeof(out->policy), "%s", "x86_64-cet-ibt-shstk");
    return 0;
#endif
}

int kira_kabi_mte_selftest(void) {
    if (kira_kabi_enable_mte_sync(NULL) != -EINVAL) {
        return -1;
    }

    kira_mte_status_t st;
    memset(&st, 0xA5, sizeof(st));
    if (kira_kabi_enable_mte_sync(&st) != 0) {
        return -2;
    }
    if (st.policy[0] == '\0') {
        return -3;
    }

#if defined(__aarch64__)
    if (!st.arch_aarch64) {
        return -4;
    }
    if (st.mte_sync_enabled) {
        if (!st.mte_supported || st.prctl_errno != 0 ||
            strcmp(st.policy, "aarch64-mte-tcf-sync") != 0) {
            return -5;
        }
    } else if (st.prctl_errno == 0) {
        return -6;
    }
#else
    if (st.arch_aarch64 || st.mte_supported || st.mte_sync_enabled ||
        st.prctl_errno != 0 || strcmp(st.policy, "x86_64-cet-ibt-shstk") != 0) {
        return -4;
    }
#endif

    return 0;
}

static uint64_t kira_kabi_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int kira_kabi_mdwe_harden_self(bool no_inherit, kira_mdwe_mode_t *out_mode) {
    unsigned long flags = PR_MDWE_REFUSE_EXEC_GAIN |
                          (no_inherit ? PR_MDWE_NO_INHERIT : 0UL);
    errno = 0;
    if (prctl(PR_SET_MDWE, flags, 0UL, 0UL, 0UL) == 0) {
        if (out_mode != NULL) {
            *out_mode = no_inherit ? KIRA_MDWE_SELF_ONLY : KIRA_MDWE_INHERIT;
        }
        return 0;
    }
    int err = errno;
    if (out_mode != NULL) {
        *out_mode = KIRA_MDWE_NONE;
    }
    if (err == EINVAL || err == ENOSYS || err == EPERM) {
        return 0;
    }
    return -err;
}

int kira_kabi_pidfd_reap_safe(int pidfd, kira_kabi_crash_ring_t *ring,
                              const char *comm, int32_t *out_status) {
    if (pidfd < 0) {
        return -EINVAL;
    }
    if (out_status != NULL) {
        *out_status = 0;
    }

    uint64_t now_ns = kira_kabi_mono_ns();
    kira_pidfd_info_t info;
    memset(&info, 0, sizeof(info));
    info.mask = KIRA_PIDFD_INFO_PID | KIRA_PIDFD_INFO_CREDS |
                KIRA_PIDFD_INFO_CGROUPID | KIRA_PIDFD_INFO_EXIT |
                KIRA_PIDFD_INFO_COREDUMP;

    errno = 0;
    int irc = ioctl(pidfd, KIRA_PIDFD_GET_INFO, &info);
    int ierr = (irc == 0) ? 0 : errno;

    if (irc == 0 && (info.mask & KIRA_PIDFD_INFO_EXIT) != 0ULL) {
        if (ring != NULL) {
            int rrc = kira_kabi_pidfd_record_exit(ring, pidfd, comm, now_ns);
            if (rrc != 0) {
                return rrc;
            }
        }
#if !defined(PIDFD_GET_INFO) || defined(PIDFD_INFO_EXIT)
        if (out_status != NULL) {
            *out_status = info.exit_code;
        }
#endif
        return 0;
    }

    if (irc != 0 && ierr != ESRCH && ierr != EINVAL && ierr != ENOTTY &&
        ierr != ENOSYS && ierr != EOPNOTSUPP) {
        return -ierr;
    }

    siginfo_t si;
    memset(&si, 0, sizeof(si));
    errno = 0;
    if (waitid(P_PIDFD, (id_t)pidfd, &si, WEXITED | WNOHANG) != 0) {
        return -errno;
    }
    if (si.si_pid == 0) {
        return -EAGAIN;
    }

    int32_t status = (si.si_code == CLD_EXITED)
                         ? (int32_t)((si.si_status & 0xFF) << 8)
                         : (int32_t)((si.si_status & 0x7F) |
                                     (si.si_code == CLD_DUMPED ? 0x80 : 0));
    if (ring != NULL) {
        kira_kabi_crash_rec_t rec;
        memset(&rec, 0, sizeof(rec));
        rec.mono_ns = now_ns;
        rec.pid = (uint32_t)si.si_pid;
        rec.uid = (uint32_t)si.si_uid;
        rec.exit_code = status;
        if (comm != NULL && comm[0] != '\0') {
            size_t len = strnlen(comm, sizeof(rec.comm) - 1U);
            memcpy(rec.comm, comm, len);
            rec.comm[len] = '\0';
        }
        uint32_t slot = ring->head % KIRA_KABI_CRASH_RING_SLOTS;
        ring->slots[slot] = rec;
        ring->head = (slot + 1U) % KIRA_KABI_CRASH_RING_SLOTS;
        if (ring->count < KIRA_KABI_CRASH_RING_SLOTS) {
            ring->count++;
        }
    }
    if (out_status != NULL) {
        *out_status = status;
    }
    return 0;
}

int kira_kabi612_w30_selftest(void) {
    if (kira_kabi_pidfd_reap_safe(-1, NULL, "bad", NULL) != -EINVAL) {
        return -1;
    }
    pid_t child = fork();
    if (child < 0) {
        return -2;
    }
    if (child == 0) {
        kira_mdwe_mode_t mode = KIRA_MDWE_INHERIT;
        if (kira_kabi_mdwe_harden_self(true, &mode) != 0) {
            _exit(10);
        }
        if (mode != KIRA_MDWE_SELF_ONLY && mode != KIRA_MDWE_NONE) {
            _exit(11);
        }
        if (kira_kabi_mdwe_harden_self(true, NULL) != 0) {
            _exit(12);
        }
        _exit(42);
    }

    int pfd = (int)syscall(SYS_pidfd_open, child, 0U);
    if (pfd < 0) {
        int ws = 0;
        if (waitpid(child, &ws, 0) != child || !WIFEXITED(ws) || WEXITSTATUS(ws) != 42) {
            return -3;
        }
        return 0;
    }

    siginfo_t peek;
    memset(&peek, 0, sizeof(peek));
    (void)waitid(P_PIDFD, (id_t)pfd, &peek, WEXITED | WNOWAIT);

    kira_kabi_crash_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    int32_t st = 0;
    int rc = kira_kabi_pidfd_reap_safe(pfd, &ring, "w30_child", &st);
    (void)waitpid(child, NULL, WNOHANG);
    close(pfd);

    if (rc != 0 || ring.count != 1U || ((st >> 8) & 0xFF) != 42) {
        return -4;
    }
    return 0;
}

int kira_kabi_selftest(void) {
    kira_kabi_caps_t caps;
    if (kira_kabi_probe_caps(&caps) != 0) {
        return -1;
    }
    if (!caps.blocks_uring_blind_reg || caps.bpf_insn_count != KIRA_URING_BPF_INSNS) {
        return -2;
    }

    struct sock_filter insns[KIRA_URING_BPF_INSNS];
    size_t count = 0;
    if (kira_kabi_build_uring_cve_filter(insns, KIRA_URING_BPF_INSNS, &count) != 0) {
        return -3;
    }
    if (count != KIRA_URING_BPF_INSNS) {
        return -4;
    }
#if defined(__x86_64__)
    const size_t nr_base = 6U;
    if (insns[4].code != (BPF_JMP | BPF_JGE | BPF_K) ||
        insns[4].k != KIRA_X32_SYSCALL_BIT ||
        insns[4].jt != 0 || insns[4].jf != 1 ||
        insns[5].code != (BPF_RET | BPF_K) ||
        insns[5].k != (uint32_t)SECCOMP_RET_KILL_PROCESS) {
        return -5;
    }
#else
    const size_t nr_base = 4U;
#endif
    if (insns[0].code != (BPF_LD | BPF_W | BPF_ABS) ||
        insns[0].k != (uint32_t)offsetof(struct seccomp_data, arch) ||
        insns[1].k != (uint32_t)KIRA_SECCOMP_AUDIT_ARCH ||
        insns[2].k != (uint32_t)SECCOMP_RET_KILL_PROCESS ||
        insns[nr_base + 0U].k != (uint32_t)__NR_io_uring_register ||
        insns[nr_base + 2U].k != (uint32_t)-1 ||
        insns[nr_base + 3U].k != (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)) ||
        insns[nr_base + 4U].k != (uint32_t)SECCOMP_RET_ALLOW) {
        return -5;
    }

    struct sock_filter enosys_insns[16];
    size_t enosys_n = kira_kabi_build_uring_enosys_filter(enosys_insns, 16);
    if (enosys_n < 9U ||
        enosys_insns[1].k != (uint32_t)KIRA_SECCOMP_AUDIT_ARCH ||
        enosys_insns[enosys_n - 2U].k !=
            (uint32_t)(SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)) ||
        enosys_insns[enosys_n - 1U].k != (uint32_t)SECCOMP_RET_ALLOW) {
        return -17;
    }

    const kira_uring_restrict_policy_t good_pol = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0x3U,
        .max_entries = 64U,
    };
    const kira_uring_restrict_policy_t bad_pol = {
        .setup_r_disabled = false,
        .allowed_ops_mask = 0x3U,
        .max_entries = 64U,
    };
    if (kira_kabi_validate_uring_restrictions(&good_pol) != 0 ||
        kira_kabi_validate_uring_restrictions(&bad_pol) != -EPERM ||
        kira_kabi_close_inherited_fds(2U) != -EINVAL) {
        return -18;
    }

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return -6;
    }
    pid_t pid = -1;
    uid_t uid = (uid_t)-1;
    int prc = kira_kabi_peer_pid_from_sock(sv[0], &pid, &uid);
    close(sv[0]);
    close(sv[1]);
    if (prc != 0 || pid != getpid() || uid != geteuid()) {
        return -7;
    }

    size_t page_len = kira_page_size();
    void *page = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        return -8;
    }
    static const uint32_t k_magic = 0x4B414249U;
    memcpy(page, &k_magic, sizeof(k_magic));

    bool msealed = false;
    if (kira_kabi_seal_ro_page(page, page_len, &msealed) != 0) {
        munmap(page, page_len);
        return -9;
    }

    uint32_t readback = 0;
    memcpy(&readback, page, sizeof(readback));
    if (readback != k_magic) {
        if (!msealed) {
            munmap(page, page_len);
        }
        return -10;
    }
    if (msealed) {
        /* A genuinely msealed page must reject munmap with EPERM. */
        if (munmap(page, page_len) == 0) {
            return -11;
        }
    } else {
        munmap(page, page_len);
    }

    char json[256];
    int jn = kira_kabi_format_json(&caps, json, sizeof(json));
#if defined(__x86_64__)
    const char *expected_bpf_json = "\"bpf_insn_count\":11";
#else
    const char *expected_bpf_json = "\"bpf_insn_count\":9";
#endif
    if (jn <= 0 ||
        strstr(json, "\"has_mseal\":") == NULL ||
        strstr(json, "\"has_cet_shstk\":") == NULL ||
        strstr(json, "\"has_madv_guard\":") == NULL ||
        strstr(json, "\"blocks_uring_blind_reg\":true") == NULL ||
        strstr(json, expected_bpf_json) == NULL) {
        return -12;
    }

    bool shstk_locked = false;
    if (kira_kabi_lock_shstk(&shstk_locked) != 0) {
        return -13;
    }

    void *guard_page = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard_page == MAP_FAILED) {
        return -14;
    }
    bool used_madv_guard = false;
    if (kira_kabi_guard_install(guard_page, page_len, &used_madv_guard) != 0 ||
        kira_kabi_guard_remove(guard_page, page_len, used_madv_guard) != 0) {
        munmap(guard_page, page_len);
        return -15;
    }
    memcpy(guard_page, &k_magic, sizeof(k_magic));
    uint32_t guard_readback = 0;
    memcpy(&guard_readback, guard_page, sizeof(guard_readback));
    munmap(guard_page, page_len);
    if (guard_readback != k_magic) {
        return -16;
    }

    if (kira_kabi_mte_selftest() != 0) {
        return -19;
    }

    if (kira_kabi_w29_selftest() != 0) {
        return -20;
    }

    if (kira_kabi612_w30_selftest() != 0) {
        return -21;
    }

    return 0;
}
