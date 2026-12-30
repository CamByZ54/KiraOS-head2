/*
 * KiraOS v2.0.0 Declarative Seccomp-BPF Policy Bytecode Compiler
 * Pure C11, 100% self-contained, zero external libraries, zero .bss.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_seccomp.h"

_Static_assert(sizeof(kira_seccomp_policy_t) < 65536U,
               "kira_seccomp_policy_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_seccomp_arena_t) < 65536U,
               "kira_seccomp_arena_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_seccomp_audit_arena_t) < 65536U,
               "kira_seccomp_audit_arena_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_seccomp_anomaly_guard_t) < 65536U,
               "kira_seccomp_anomaly_guard_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_seccomp_rule_t) < 65536U,
               "kira_seccomp_rule_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_seccomp_audit_record_t) < 65536U,
               "kira_seccomp_audit_record_t must remain below 64 KiB stack limit");

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Fallback definitions for older kernel UAPI headers if ever encountered */
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_KILL_THREAD
#define SECCOMP_RET_KILL_THREAD  0x00000000U
#endif
#ifndef SECCOMP_RET_LOG
#define SECCOMP_RET_LOG          0x7ffc0000U
#endif
#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT        0x40000000U
#endif
#ifndef __NR_madvise
#define __NR_madvise             28
#endif
#ifndef __NR_seccomp
#define __NR_seccomp             317
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS      38
#endif
#ifndef PR_SET_SECCOMP
#define PR_SET_SECCOMP           22
#endif
#ifndef SECCOMP_MODE_FILTER
#define SECCOMP_MODE_FILTER      2
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER  1
#endif
#ifndef KIRA_CLONE_NEWUSER
#define KIRA_CLONE_NEWUSER       0x10000000ULL
#endif
#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64       0xC00000B7U
#endif
#ifndef AUDIT_ARCH_I386
#define AUDIT_ARCH_I386          0x40000003U
#endif
#ifndef AUDIT_ARCH_ARM
#define AUDIT_ARCH_ARM           0x40000028U
#endif
#ifndef AUDIT_ARCH_RISCV64
#define AUDIT_ARCH_RISCV64       0xC00000F3U
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF   0x7fc00000U
#endif
#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE        0x7ff00000U
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC              (1U << 0)
#endif
#ifndef SECCOMP_FILTER_FLAG_LOG
#define SECCOMP_FILTER_FLAG_LOG                (1U << 1)
#endif
#ifndef SECCOMP_FILTER_FLAG_SPEC_ALLOW
#define SECCOMP_FILTER_FLAG_SPEC_ALLOW         (1U << 2)
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER       (1U << 3)
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC_ESRCH
#define SECCOMP_FILTER_FLAG_TSYNC_ESRCH        (1U << 4)
#endif
#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1U << 5)
#endif

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns true iff host byte order is little-endian
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static bool host_is_little_endian(void) {
    const uint16_t probe = 1U;
    uint8_t bytes[2];
    memcpy(bytes, &probe, sizeof(bytes));
    return bytes[0] == 1U;
}

/*
 * Contract:
 *   requires:   arg_index < KIRA_SECCOMP_MAX_ARGS_COUNT
 *   ensures:    returns byte offset of low 32 bits of seccomp_data.args[arg_index]
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static uint32_t arg_lo_offset(uint8_t arg_index) {
    if (arg_index >= KIRA_SECCOMP_MAX_ARGS_COUNT) {
        return (uint32_t)offsetof(struct seccomp_data, args);
    }
    uint32_t base = (uint32_t)offsetof(struct seccomp_data, args)
                    + (uint32_t)arg_index * 8U;
    return host_is_little_endian() ? base : (base + 4U);
}

/*
 * Contract:
 *   requires:   arg_index < KIRA_SECCOMP_MAX_ARGS_COUNT
 *   ensures:    returns byte offset of high 32 bits of seccomp_data.args[arg_index]
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static uint32_t arg_hi_offset(uint8_t arg_index) {
    if (arg_index >= KIRA_SECCOMP_MAX_ARGS_COUNT) {
        return (uint32_t)offsetof(struct seccomp_data, args);
    }
    uint32_t base = (uint32_t)offsetof(struct seccomp_data, args)
                    + (uint32_t)arg_index * 8U;
    return host_is_little_endian() ? (base + 4U) : base;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns true iff action.kind is known and action.data == 0 for non-ERRNO kinds
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static bool action_is_valid(kira_seccomp_action_t action) {
    switch (action.kind) {
        case KIRA_SECCOMP_ACT_KILL:
        case KIRA_SECCOMP_ACT_KILL_THREAD:
        case KIRA_SECCOMP_ACT_TRAP:
        case KIRA_SECCOMP_ACT_LOG:
        case KIRA_SECCOMP_ACT_ALLOW:
            return action.data == 0U;
        case KIRA_SECCOMP_ACT_ERRNO:
            return true; /* uint16_t always fits SECCOMP_RET_DATA (0xFFFF) */
        default:
            return false;
    }
}

/*
 * Contract:
 *   requires:   cmp == NULL or points to readable kira_seccomp_arg_cmp_t
 *   ensures:    returns true iff cmp != NULL, arg_index < 6, and op is a valid comparison kind
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static bool cmp_is_valid(const kira_seccomp_arg_cmp_t *cmp) {
    if (cmp == NULL) {
        return false;
    }
    if (cmp->arg_index >= KIRA_SECCOMP_MAX_ARGS_COUNT) {
        return false;
    }
    switch (cmp->op) {
        case KIRA_SECCOMP_CMP_EQ:
        case KIRA_SECCOMP_CMP_NE:
        case KIRA_SECCOMP_CMP_MASKED_EQ:
            return true;
        default:
            return false;
    }
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns lowercase ASCII byte for 'A'..'Z', otherwise returns c unchanged
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static inline unsigned char ascii_tolower(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
               ? (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'))
               : c;
}

/*
 * Contract:
 *   requires:   a and b are NULL or NUL-terminated strings
 *   ensures:    returns true iff a != NULL, b != NULL, and a equals b ASCII case-insensitively
 *   terminates: always (O(min(strlen(a), strlen(b))))
 *   effects:    none (pure)
 */
static bool ascii_ieq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/*
 * Contract:
 *   requires:   a == NULL or readable for a_len bytes; b == NULL or NUL-terminated
 *   ensures:    returns true iff a != NULL, b != NULL, strlen(b) == a_len, and ASCII case-insensitive match
 *   terminates: always (O(a_len))
 *   effects:    none (pure)
 */
static bool ascii_ieq_n(const char *a, size_t a_len, const char *b) {
    size_t i = 0U;
    if (a == NULL || b == NULL) {
        return false;
    }
    while (i < a_len && b[i] != '\0') {
        if (ascii_tolower((unsigned char)a[i]) != ascii_tolower((unsigned char)b[i])) {
            return false;
        }
        i++;
    }
    return i == a_len && b[i] == '\0';
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns val rounded up to align (power of 2), or 0 on invalid align/overflow
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static size_t align_up_pow2(size_t val, size_t align) {
    if (align == 0U || (align & (align - 1U)) != 0U) {
        return 0U;
    }
    if (val > SIZE_MAX - (align - 1U)) {
        return 0U;
    }
    return (val + (align - 1U)) & ~(align - 1U);
}

/* -------------------------------------------------------------------------
 * x86_64 Linux syscall table (common syscalls for declarative text policies)
 * ------------------------------------------------------------------------- */

typedef struct {
    char    name[16];
    int32_t nr;
} syscall_entry_t;

static const syscall_entry_t k_x86_64_syscalls[] = {
    { "read",            0 },
    { "write",           1 },
    { "open",            2 },
    { "close",           3 },
    { "stat",            4 },
    { "fstat",           5 },
    { "lstat",           6 },
    { "poll",            7 },
    { "lseek",           8 },
    { "mmap",            9 },
    { "mprotect",       10 },
    { "munmap",         11 },
    { "brk",            12 },
    { "rt_sigaction",   13 },
    { "rt_sigprocmask", 14 },
    { "rt_sigreturn",   15 },
    { "ioctl",          16 },
    { "pread64",        17 },
    { "pwrite64",       18 },
    { "readv",          19 },
    { "writev",         20 },
    { "access",         21 },
    { "pipe",           22 },
    { "select",         23 },
    { "sched_yield",    24 },
    { "mremap",         25 },
    { "msync",          26 },
    { "madvise",        28 },
    { "dup",            32 },
    { "dup2",           33 },
    { "nanosleep",      35 },
    { "getpid",         39 },
    { "socket",         41 },
    { "connect",        42 },
    { "accept",         43 },
    { "sendto",         44 },
    { "recvfrom",       45 },
    { "sendmsg",        46 },
    { "recvmsg",        47 },
    { "shutdown",       48 },
    { "bind",           49 },
    { "listen",         50 },
    { "getsockname",    51 },
    { "getpeername",    52 },
    { "socketpair",     53 },
    { "setsockopt",     54 },
    { "getsockopt",     55 },
    { "clone",          56 },
    { "fork",           57 },
    { "vfork",          58 },
    { "execve",         59 },
    { "exit",           60 },
    { "wait4",          61 },
    { "kill",           62 },
    { "uname",          63 },
    { "fcntl",          72 },
    { "fsync",          74 },
    { "fdatasync",      75 },
    { "getdents",       78 },
    { "getcwd",         79 },
    { "chdir",          80 },
    { "rename",         82 },
    { "mkdir",          83 },
    { "rmdir",          84 },
    { "unlink",         87 },
    { "readlink",       89 },
    { "chmod",          90 },
    { "ptrace",        101 },
    { "getuid",        102 },
    { "getgid",        104 },
    { "geteuid",       107 },
    { "getegid",       108 },
    { "prctl",         157 },
    { "arch_prctl",    158 },
    { "mount",         165 },
    { "umount2",       166 },
    { "reboot",        169 },
    { "gettid",        186 },
    { "futex",         202 },
    { "getdents64",    217 },
    { "set_tid_address", 218 },
    { "clock_gettime", 228 },
    { "exit_group",    231 },
    { "epoll_wait",    232 },
    { "epoll_ctl",     233 },
    { "tgkill",        234 },
    { "openat",        257 },
    { "newfstatat",    262 },
    { "unlinkat",      263 },
    { "readlinkat",    267 },
    { "faccessat",     269 },
    { "set_robust_list", 273 },
    { "accept4",       288 },
    { "epoll_create1", 291 },
    { "dup3",          292 },
    { "pipe2",         293 },
    { "prlimit64",     302 },
    { "seccomp",       317 },
    { "getrandom",     318 },
    { "memfd_create",  319 },
    { "bpf",           321 },
    { "execveat",      322 },
    { "statx",         332 },
    { "rseq",          334 },
    { "clone3",        435 }
};

/*
 * Contract:
 *   requires:   name == NULL or NUL-terminated string
 *   ensures:    returns non-negative x86_64 syscall number on exact match, or -1 if unknown/NULL
 *   terminates: always (bounded by k_x86_64_syscalls table size)
 *   effects:    none (pure)
 */
int32_t kira_seccomp_syscall_nr_x86_64(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    const size_t count = sizeof(k_x86_64_syscalls) / sizeof(k_x86_64_syscalls[0]);
    for (size_t i = 0U; i < count; ++i) {
        if (strcmp(name, k_x86_64_syscalls[i].name) == 0) {
            return k_x86_64_syscalls[i].nr;
        }
    }
    return -1;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns static NUL-terminated syscall name for nr, or NULL if not in table
 *   terminates: always (bounded by k_x86_64_syscalls table size)
 *   effects:    none (pure)
 */
const char *kira_seccomp_syscall_name_x86_64(int32_t nr) {
    if (nr < 0) {
        return NULL;
    }
    size_t lo = 0U;
    size_t hi = sizeof(k_x86_64_syscalls) / sizeof(k_x86_64_syscalls[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        int32_t mid_nr = k_x86_64_syscalls[mid].nr;
        if (mid_nr == nr) {
            return k_x86_64_syscalls[mid].name;
        }
        if (mid_nr < nr) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Action conversion & Policy construction
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns true iff arch is a supported Linux AUDIT_ARCH_* identifier
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
bool kira_seccomp_arch_is_valid(uint32_t arch) {
    switch (arch) {
        case (uint32_t)AUDIT_ARCH_X86_64:
        case (uint32_t)AUDIT_ARCH_AARCH64:
        case (uint32_t)AUDIT_ARCH_I386:
        case (uint32_t)AUDIT_ARCH_ARM:
#ifdef AUDIT_ARCH_RISCV64
        case (uint32_t)AUDIT_ARCH_RISCV64:
#endif
            return true;
        default:
            return false;
    }
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns valid SECCOMP_RET_* encoding; defaults to SECCOMP_RET_KILL_PROCESS on invalid kind
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
uint32_t kira_seccomp_action_to_ret(kira_seccomp_action_t action) {
    switch (action.kind) {
        case KIRA_SECCOMP_ACT_KILL:
            return SECCOMP_RET_KILL_PROCESS;
        case KIRA_SECCOMP_ACT_KILL_THREAD:
            return SECCOMP_RET_KILL_THREAD;
        case KIRA_SECCOMP_ACT_TRAP:
            return SECCOMP_RET_TRAP;
        case KIRA_SECCOMP_ACT_ERRNO:
            return SECCOMP_RET_ERRNO | ((uint32_t)action.data & SECCOMP_RET_DATA);
        case KIRA_SECCOMP_ACT_LOG:
            return SECCOMP_RET_LOG;
        case KIRA_SECCOMP_ACT_ALLOW:
            return SECCOMP_RET_ALLOW;
        default:
            return SECCOMP_RET_KILL_PROCESS;
    }
}

/*
 * Contract:
 *   requires:   policy == NULL or points to writable kira_seccomp_policy_t
 *   ensures:    on KIRA_SECCOMP_OK, policy is zeroed, arch defaults to AUDIT_ARCH_X86_64 if 0, rule_count == 0
 *   terminates: always (O(1))
 *   effects:    writes *policy on success
 */
int kira_seccomp_policy_init(kira_seccomp_policy_t *policy,
                             uint32_t arch,
                             kira_seccomp_action_t default_action) {
    if (policy == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (!action_is_valid(default_action)) {
        return KIRA_SECCOMP_ERR_INVALID_ACTION;
    }
    uint32_t resolved_arch = (arch == 0U) ? (uint32_t)AUDIT_ARCH_X86_64 : arch;
    if (!kira_seccomp_arch_is_valid(resolved_arch)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    memset(policy, 0, sizeof(*policy));
    policy->arch = resolved_arch;
    policy->arch_mismatch_action = KIRA_SECCOMP_KILL();
    policy->default_action = default_action;
    policy->rule_count = 0U;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   policy == NULL or points to initialized kira_seccomp_policy_t
 *   ensures:    on KIRA_SECCOMP_OK, policy->arch_mismatch_action == action (never ALLOW)
 *   terminates: always (O(1))
 *   effects:    writes policy->arch_mismatch_action on success
 */
int kira_seccomp_policy_set_arch_action(kira_seccomp_policy_t *policy,
                                        kira_seccomp_action_t action) {
    if (policy == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (!action_is_valid(action) || action.kind == KIRA_SECCOMP_ACT_ALLOW) {
        return KIRA_SECCOMP_ERR_INVALID_ACTION;
    }
    policy->arch_mismatch_action = action;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   policy == NULL or valid policy; cmp_count == 0 or cmps[0..cmp_count-1] readable
 *   ensures:    validates inputs and appends rule if capacity and uniqueness constraints hold
 *   terminates: always (bounded by KIRA_SECCOMP_MAX_RULES + KIRA_SECCOMP_MAX_ARG_CMPS)
 *   effects:    appends to policy->rules and increments policy->rule_count on KIRA_SECCOMP_OK
 */
int kira_seccomp_policy_add_rule_args(kira_seccomp_policy_t *policy,
                                      int32_t syscall_nr,
                                      kira_seccomp_action_t action,
                                      const kira_seccomp_arg_cmp_t *cmps,
                                      size_t cmp_count) {
    if (policy == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (syscall_nr < 0) {
        return KIRA_SECCOMP_ERR_INVALID_SYSCALL;
    }
    if (!action_is_valid(action)) {
        return KIRA_SECCOMP_ERR_INVALID_ACTION;
    }
    if (cmp_count > KIRA_SECCOMP_MAX_ARG_CMPS) {
        return KIRA_SECCOMP_ERR_FULL;
    }
    if (cmp_count > 0U && cmps == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    for (size_t i = 0U; i < cmp_count; ++i) {
        if (!cmp_is_valid(&cmps[i])) {
            return KIRA_SECCOMP_ERR_ARGS;
        }
    }
    if (policy->rule_count >= KIRA_SECCOMP_MAX_RULES) {
        return KIRA_SECCOMP_ERR_FULL;
    }

    /* Reject duplicate unconditional rules for the same syscall */
    if (cmp_count == 0U) {
        for (size_t i = 0U; i < policy->rule_count; ++i) {
            if (policy->rules[i].syscall_nr == syscall_nr &&
                policy->rules[i].cmp_count == 0U) {
                return KIRA_SECCOMP_ERR_DUPLICATE;
            }
        }
    }

    kira_seccomp_rule_t *r = &policy->rules[policy->rule_count];
    r->syscall_nr = syscall_nr;
    r->action = action;
    r->cmp_count = cmp_count;
    for (size_t i = 0U; i < cmp_count; ++i) {
        r->cmps[i] = cmps[i];
    }
    policy->rule_count++;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   policy == NULL or valid policy
 *   ensures:    equivalent to kira_seccomp_policy_add_rule_args(policy, syscall_nr, action, NULL, 0U)
 *   terminates: always (bounded by KIRA_SECCOMP_MAX_RULES)
 *   effects:    appends unconditional rule to *policy on KIRA_SECCOMP_OK
 */
int kira_seccomp_policy_add_rule(kira_seccomp_policy_t *policy,
                                 int32_t syscall_nr,
                                 kira_seccomp_action_t action) {
    return kira_seccomp_policy_add_rule_args(policy, syscall_nr, action, NULL, 0U);
}

/* -------------------------------------------------------------------------
 * Declarative text policy parser
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   tok == NULL or NUL-terminated; out == NULL or writable uint32_t
 *   ensures:    on true, *out holds parsed unsigned 32-bit integer (no sign/whitespace/overflow)
 *   terminates: always (O(strlen(tok)))
 *   effects:    reads/clears errno; writes *out on true
 */
static bool parse_u32_token(const char *tok, uint32_t *out) {
    if (tok == NULL || out == NULL || tok[0] == '\0' ||
        isspace((unsigned char)tok[0]) || tok[0] == '-' || tok[0] == '+') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(tok, &end, 0);
    if (errno == ERANGE || end == tok || end == NULL || *end != '\0' ||
        val > 0xFFFFFFFFUL) {
        return false;
    }
    *out = (uint32_t)val;
    return true;
}

/*
 * Contract:
 *   requires:   tok == NULL or NUL-terminated; out == NULL or writable kira_seccomp_action_t
 *   ensures:    on true, *out holds valid parsed seccomp action
 *   terminates: always (O(strlen(tok)))
 *   effects:    writes *out on true (may set errno via parse_u32_token)
 */
static bool parse_action_token(const char *tok, kira_seccomp_action_t *out) {
    if (tok == NULL || out == NULL) {
        return false;
    }
    if (ascii_ieq(tok, "ALLOW")) {
        *out = KIRA_SECCOMP_ALLOW();
        return true;
    }
    if (ascii_ieq(tok, "KILL")) {
        *out = KIRA_SECCOMP_KILL();
        return true;
    }
    if (ascii_ieq(tok, "KILL_THREAD")) {
        *out = KIRA_SECCOMP_KILL_THREAD();
        return true;
    }
    if (ascii_ieq(tok, "TRAP")) {
        *out = KIRA_SECCOMP_TRAP();
        return true;
    }
    if (ascii_ieq(tok, "LOG")) {
        *out = KIRA_SECCOMP_LOG();
        return true;
    }
    /* ERRNO(code) */
    size_t len = strlen(tok);
    if (len >= 8U && ascii_ieq_n(tok, 6U, "errno(") && tok[len - 1U] == ')') {
        char numbuf[32];
        size_t inner_len = len - 7U;
        if (inner_len == 0U || inner_len >= sizeof(numbuf)) {
            return false;
        }
        memcpy(numbuf, tok + 6U, inner_len);
        numbuf[inner_len] = '\0';
        uint32_t code = 0U;
        if (!parse_u32_token(numbuf, &code) || code > SECCOMP_RET_DATA) {
            return false;
        }
        *out = KIRA_SECCOMP_ERRNO(code);
        return true;
    }
    return false;
}

/*
 * Contract:
 *   requires:   tok == NULL or NUL-terminated; nr_out == NULL or writable int32_t
 *   ensures:    on true, *nr_out >= 0 holds parsed numeric syscall (any valid arch) or
 *               x86_64 named syscall iff arch == AUDIT_ARCH_X86_64; fails closed (false)
 *               for symbolic names on non-x86_64 or invalid architectures
 *   terminates: always (O(strlen(tok)) + table lookup)
 *   effects:    writes *nr_out on true
 */
static bool parse_syscall_token(uint32_t arch, const char *tok, int32_t *nr_out) {
    if (tok == NULL || tok[0] == '\0' || nr_out == NULL ||
        !kira_seccomp_arch_is_valid(arch)) {
        return false;
    }
    if (isdigit((unsigned char)tok[0])) {
        uint32_t val = 0U;
        if (!parse_u32_token(tok, &val) || val > (uint32_t)INT32_MAX) {
            return false;
        }
        *nr_out = (int32_t)val;
        return true;
    }
    if (arch != (uint32_t)AUDIT_ARCH_X86_64) {
        return false;
    }
    int32_t nr = kira_seccomp_syscall_nr_x86_64(tok);
    if (nr < 0) {
        return false;
    }
    *nr_out = nr;
    return true;
}

/*
 * Contract:
 *   requires:   line_start readable for line_len bytes; all output pointers non-NULL
 *   ensures:    parses one policy line into directive/rule outputs or returns KIRA_SECCOMP_ERR_PARSE;
 *               sets *is_arch_out iff line is an 'arch' directive
 *   terminates: always (O(line_len))
 *   effects:    writes *has_tokens, *is_arch_out, *is_rule_out, and corresponding directive/rule outputs
 */
static int parse_policy_line(const char *line_start,
                             size_t line_len,
                             bool *has_tokens,
                             bool *is_arch_out,
                             uint32_t *arch_io,
                             kira_seccomp_action_t *default_io,
                             kira_seccomp_action_t *arch_act_io,
                             bool *is_rule_out,
                             int32_t *nr_out,
                             kira_seccomp_action_t *rule_act_out) {
    if (has_tokens == NULL || is_arch_out == NULL || arch_io == NULL ||
        default_io == NULL || arch_act_io == NULL || is_rule_out == NULL ||
        nr_out == NULL || rule_act_out == NULL ||
        (line_len > 0U && line_start == NULL)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    char buf[256];
    *has_tokens = false;
    *is_arch_out = false;
    *is_rule_out = false;
    if (line_len >= sizeof(buf)) {
        return KIRA_SECCOMP_ERR_PARSE;
    }
    memcpy(buf, line_start, line_len);
    buf[line_len] = '\0';

    char *hash = strchr(buf, '#');
    if (hash != NULL) {
        *hash = '\0';
    }

    char *toks[3] = { NULL, NULL, NULL };
    size_t ntok = 0U;
    char *cur = buf;
    while (*cur != '\0') {
        while (*cur != '\0' && isspace((unsigned char)*cur)) {
            cur++;
        }
        if (*cur == '\0') {
            break;
        }
        if (ntok >= 3U) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
        toks[ntok++] = cur;
        while (*cur != '\0' && !isspace((unsigned char)*cur)) {
            cur++;
        }
        if (*cur != '\0') {
            *cur++ = '\0';
        }
    }

    if (ntok == 0U) {
        return KIRA_SECCOMP_OK;
    }
    if (ntok != 2U) {
        return KIRA_SECCOMP_ERR_PARSE;
    }
    *has_tokens = true;

    if (ascii_ieq(toks[0], "arch")) {
        *is_arch_out = true;
        if (ascii_ieq(toks[1], "x86_64") || ascii_ieq(toks[1], "AUDIT_ARCH_X86_64")) {
            *arch_io = (uint32_t)AUDIT_ARCH_X86_64;
        } else if (ascii_ieq(toks[1], "aarch64") || ascii_ieq(toks[1], "arm64") ||
                   ascii_ieq(toks[1], "AUDIT_ARCH_AARCH64")) {
            *arch_io = (uint32_t)AUDIT_ARCH_AARCH64;
        } else if (ascii_ieq(toks[1], "i386") || ascii_ieq(toks[1], "AUDIT_ARCH_I386")) {
            *arch_io = (uint32_t)AUDIT_ARCH_I386;
        } else if (ascii_ieq(toks[1], "arm") || ascii_ieq(toks[1], "AUDIT_ARCH_ARM")) {
            *arch_io = (uint32_t)AUDIT_ARCH_ARM;
#ifdef AUDIT_ARCH_RISCV64
        } else if (ascii_ieq(toks[1], "riscv64") || ascii_ieq(toks[1], "AUDIT_ARCH_RISCV64")) {
            *arch_io = (uint32_t)AUDIT_ARCH_RISCV64;
#endif
        } else {
            uint32_t custom_arch = 0U;
            if (!parse_u32_token(toks[1], &custom_arch) ||
                !kira_seccomp_arch_is_valid(custom_arch)) {
                return KIRA_SECCOMP_ERR_PARSE;
            }
            *arch_io = custom_arch;
        }
    } else if (ascii_ieq(toks[0], "default")) {
        if (!parse_action_token(toks[1], default_io)) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
    } else if (ascii_ieq(toks[0], "arch_action")) {
        if (!parse_action_token(toks[1], arch_act_io) ||
            arch_act_io->kind == KIRA_SECCOMP_ACT_ALLOW) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
    } else {
        if (!parse_action_token(toks[0], rule_act_out) ||
            !parse_syscall_token(*arch_io, toks[1], nr_out)) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
        *is_rule_out = true;
    }
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   policy and text are NULL or valid pointers; err_line_out == NULL or writable size_t
 *   ensures:    *policy is updated atomically only on KIRA_SECCOMP_OK; on error *err_line_out is 1-based line
 *   terminates: always (O(strlen(text)))
 *   effects:    writes *policy on success or *err_line_out on parse/rule error
 */
int kira_seccomp_policy_parse(kira_seccomp_policy_t *policy,
                              const char *text,
                              size_t *err_line_out) {
    if (policy == NULL || text == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    uint32_t parsed_arch = (uint32_t)AUDIT_ARCH_X86_64;
    kira_seccomp_action_t parsed_default = KIRA_SECCOMP_KILL();
    kira_seccomp_action_t parsed_arch_act = KIRA_SECCOMP_KILL();
    int32_t seen_nrs[KIRA_SECCOMP_MAX_RULES];
    size_t rule_count = 0U;

    /* Pass 1: validate syntax, capacity, and uniqueness on minimal stack */
    const char *p = text;
    size_t line_no = 0U;
    while (*p != '\0') {
        line_no++;
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n') {
            p++;
        }

        bool has_tokens = false;
        bool is_arch = false;
        bool is_rule = false;
        int32_t nr = -1;
        kira_seccomp_action_t rule_act = KIRA_SECCOMP_KILL();
        int rc = parse_policy_line(line_start, line_len, &has_tokens, &is_arch,
                                   &parsed_arch, &parsed_default, &parsed_arch_act,
                                   &is_rule, &nr, &rule_act);
        if (rc != KIRA_SECCOMP_OK) {
            if (err_line_out != NULL) {
                *err_line_out = line_no;
            }
            return rc;
        }
        if (is_arch && rule_count > 0U) {
            if (err_line_out != NULL) {
                *err_line_out = line_no;
            }
            return KIRA_SECCOMP_ERR_PARSE;
        }
        if (has_tokens && is_rule) {
            if (nr < 0) {
                if (err_line_out != NULL) {
                    *err_line_out = line_no;
                }
                return KIRA_SECCOMP_ERR_INVALID_SYSCALL;
            }
            if (rule_count >= KIRA_SECCOMP_MAX_RULES) {
                if (err_line_out != NULL) {
                    *err_line_out = line_no;
                }
                return KIRA_SECCOMP_ERR_FULL;
            }
            for (size_t i = 0U; i < rule_count; ++i) {
                if (seen_nrs[i] == nr) {
                    if (err_line_out != NULL) {
                        *err_line_out = line_no;
                    }
                    return KIRA_SECCOMP_ERR_DUPLICATE;
                }
            }
            seen_nrs[rule_count++] = nr;
        }
    }

    /* Pass 2: initialize and populate caller-owned policy atomically */
    int irc = kira_seccomp_policy_init(policy, parsed_arch, parsed_default);
    if (irc != KIRA_SECCOMP_OK) {
        return irc;
    }
    policy->arch_mismatch_action = parsed_arch_act;

    p = text;
    line_no = 0U;
    while (*p != '\0') {
        line_no++;
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n') {
            p++;
        }

        bool has_tokens = false;
        bool is_arch = false;
        bool is_rule = false;
        int32_t nr = -1;
        kira_seccomp_action_t rule_act = KIRA_SECCOMP_KILL();
        uint32_t dummy_arch = parsed_arch;
        kira_seccomp_action_t dummy_def = parsed_default;
        kira_seccomp_action_t dummy_aa = parsed_arch_act;
        int rc = parse_policy_line(line_start, line_len, &has_tokens, &is_arch,
                                   &dummy_arch, &dummy_def, &dummy_aa,
                                   &is_rule, &nr, &rule_act);
        if (rc != KIRA_SECCOMP_OK) {
            if (err_line_out != NULL) {
                *err_line_out = line_no;
            }
            return rc;
        }
        if (has_tokens && is_rule) {
            kira_seccomp_rule_t *r = &policy->rules[policy->rule_count++];
            r->syscall_nr = nr;
            r->action = rule_act;
            r->cmp_count = 0U;
        }
    }

    return KIRA_SECCOMP_OK;
}

/* -------------------------------------------------------------------------
 * Bytecode emitter & compiler
 * ------------------------------------------------------------------------- */

typedef struct {
    struct sock_filter *buf;
    size_t              cap;
    size_t              len;
    int                 err;
} bpf_emitter_t;

/*
 * Contract:
 *   requires:   em != NULL; em->buf valid for em->cap elements if em->err == KIRA_SECCOMP_OK
 *   ensures:    appends 1 sock_filter if within cap and BPF_MAXINSNS, else records error in em->err
 *   terminates: always (O(1))
 *   effects:    writes em->buf[em->len], increments em->len, or sets em->err
 */
static void emit_insn(bpf_emitter_t *em, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    if (em == NULL || em->buf == NULL || em->err != KIRA_SECCOMP_OK) {
        return;
    }
    if (em->len >= BPF_MAXINSNS) {
        em->err = KIRA_SECCOMP_ERR_TOO_LARGE;
        return;
    }
    if (em->len >= em->cap) {
        em->err = KIRA_SECCOMP_ERR_BUFSIZE;
        return;
    }
    em->buf[em->len].code = code;
    em->buf[em->len].jt = jt;
    em->buf[em->len].jf = jf;
    em->buf[em->len].k = k;
    em->len++;
}

/*
 * Contract:
 *   requires:   em != NULL
 *   ensures:    emits non-branching instruction with jt=0, jf=0
 *   terminates: always (O(1))
 *   effects:    delegates to emit_insn
 */
static void emit_stmt(bpf_emitter_t *em, uint16_t code, uint32_t k) {
    emit_insn(em, code, 0U, 0U, k);
}

/*
 * Contract:
 *   requires:   em != NULL
 *   ensures:    emits jump instruction with offsets jt and jf
 *   terminates: always (O(1))
 *   effects:    delegates to emit_insn
 */
static void emit_jump(bpf_emitter_t *em, uint16_t code, uint32_t k, uint8_t jt, uint8_t jf) {
    emit_insn(em, code, jt, jf, k);
}

/*
 * Contract:
 *   requires:   cmp != NULL
 *   ensures:    returns exact cBPF instruction count emitted for cmp->op (4, 6, or 0)
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static size_t cmp_insn_count(const kira_seccomp_arg_cmp_t *cmp) {
    if (cmp == NULL) {
        return 0U;
    }
    switch (cmp->op) {
        case KIRA_SECCOMP_CMP_EQ:
        case KIRA_SECCOMP_CMP_NE:
            return 4U;
        case KIRA_SECCOMP_CMP_MASKED_EQ:
            return 6U;
        default:
            return 0U;
    }
}

/*
 * Contract:
 *   requires:   policy, out_insns[0..out_cap-1], and out_len are valid or NULL-checked
 *   ensures:    on KIRA_SECCOMP_OK, *out_len <= out_cap and out_insns[0..*out_len-1] passes kira_seccomp_verify
 *   terminates: always (bounded by policy->rule_count <= KIRA_SECCOMP_MAX_RULES)
 *   effects:    writes out_insns[0..*out_len-1] and *out_len on success
 */
int kira_seccomp_compile(const kira_seccomp_policy_t *policy,
                         struct sock_filter *out_insns,
                         size_t out_cap,
                         size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (policy == NULL || out_insns == NULL || out_len == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (!kira_seccomp_arch_is_valid(policy->arch) ||
        policy->rule_count > KIRA_SECCOMP_MAX_RULES ||
        !action_is_valid(policy->arch_mismatch_action) ||
        !action_is_valid(policy->default_action)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (policy->arch_mismatch_action.kind == KIRA_SECCOMP_ACT_ALLOW) {
        return KIRA_SECCOMP_ERR_INVALID_ACTION;
    }

    bpf_emitter_t em;
    em.buf = out_insns;
    em.cap = out_cap;
    em.len = 0U;
    em.err = KIRA_SECCOMP_OK;

    const uint32_t arch_off = (uint32_t)offsetof(struct seccomp_data, arch);
    const uint32_t nr_off   = (uint32_t)offsetof(struct seccomp_data, nr);

    /* 1. Validate architecture (e.g., AUDIT_ARCH_X86_64) */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), arch_off);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), policy->arch, 1U, 0U);
    emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K),
              kira_seccomp_action_to_ret(policy->arch_mismatch_action));

    /* 2. Load syscall number into accumulator A */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), nr_off);

    /* 2b. On x86_64, reject syscalls with __X32_SYSCALL_BIT (0x40000000U) set
     *     to close the x32 ABI denylist bypass, then reload nr into A. */
    if (policy->arch == (uint32_t)AUDIT_ARCH_X86_64) {
        emit_stmt(&em, (uint16_t)(BPF_ALU | BPF_AND | BPF_K),
                  (uint32_t)__X32_SYSCALL_BIT);
        emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 0U, 1U, 0U);
        emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K),
                  kira_seccomp_action_to_ret(policy->arch_mismatch_action));
        emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), nr_off);
    }

    /* 3. Emit each declarative rule in order (first-match-wins) */
    for (size_t i = 0U; i < policy->rule_count && em.err == KIRA_SECCOMP_OK; ++i) {
        const kira_seccomp_rule_t *r = &policy->rules[i];
        if (r->syscall_nr < 0) {
            return KIRA_SECCOMP_ERR_INVALID_SYSCALL;
        }
        if (!action_is_valid(r->action)) {
            return KIRA_SECCOMP_ERR_INVALID_ACTION;
        }
        if (r->cmp_count > KIRA_SECCOMP_MAX_ARG_CMPS) {
            return KIRA_SECCOMP_ERR_FULL;
        }

        const uint32_t rule_ret = kira_seccomp_action_to_ret(r->action);

        if (r->cmp_count == 0U) {
            /* Simple syscall rule: 2 instructions, A remains nr on mismatch */
            emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                      (uint32_t)r->syscall_nr, 0U, 1U);
            emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K), rule_ret);
        } else {
            size_t pred_total = 0U;
            for (size_t c = 0U; c < r->cmp_count; ++c) {
                if (!cmp_is_valid(&r->cmps[c])) {
                    return KIRA_SECCOMP_ERR_ARGS;
                }
                const size_t cmp_n = cmp_insn_count(&r->cmps[c]);
                if (cmp_n == 0U || cmp_n > SIZE_MAX - pred_total) {
                    return KIRA_SECCOMP_ERR_TOO_LARGE;
                }
                pred_total += cmp_n;
            }

            /* jf skips: predicates + RET + reload_nr */
            if (pred_total > (size_t)UINT8_MAX - 2U ||
                em.len > SIZE_MAX - (pred_total + 2U)) {
                return KIRA_SECCOMP_ERR_TOO_LARGE;
            }

            const size_t rule_start = em.len;
            const size_t reload_pc  = rule_start + pred_total + 2U;

            emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                      (uint32_t)r->syscall_nr, 0U, (uint8_t)(pred_total + 2U));

            for (size_t c = 0U; c < r->cmp_count && em.err == KIRA_SECCOMP_OK; ++c) {
                const kira_seccomp_arg_cmp_t *cmp = &r->cmps[c];
                const uint32_t lo_off = arg_lo_offset(cmp->arg_index);
                const uint32_t hi_off = arg_hi_offset(cmp->arg_index);
                const uint32_t val_lo = (uint32_t)(cmp->value & 0xFFFFFFFFULL);
                const uint32_t val_hi = (uint32_t)(cmp->value >> 32U);

                if (cmp->op == KIRA_SECCOMP_CMP_EQ) {
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
                    if (em.err != KIRA_SECCOMP_OK || em.len >= reload_pc ||
                        (reload_pc - em.len - 1U) > (size_t)UINT8_MAX) {
                        em.err = (em.err != KIRA_SECCOMP_OK) ? em.err : KIRA_SECCOMP_ERR_TOO_LARGE;
                        break;
                    }
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_lo, 0U, (uint8_t)(reload_pc - em.len - 1U));
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
                    if (em.err != KIRA_SECCOMP_OK || em.len >= reload_pc ||
                        (reload_pc - em.len - 1U) > (size_t)UINT8_MAX) {
                        em.err = (em.err != KIRA_SECCOMP_OK) ? em.err : KIRA_SECCOMP_ERR_TOO_LARGE;
                        break;
                    }
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_hi, 0U, (uint8_t)(reload_pc - em.len - 1U));
                } else if (cmp->op == KIRA_SECCOMP_CMP_NE) {
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
                    /* If lo differs, NE holds -> skip hi check (2 insns) */
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_lo, 0U, 2U);
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
                    /* If hi also equals, arg == val so NE fails -> reload_nr */
                    if (em.err != KIRA_SECCOMP_OK || em.len >= reload_pc ||
                        (reload_pc - em.len - 1U) > (size_t)UINT8_MAX) {
                        em.err = (em.err != KIRA_SECCOMP_OK) ? em.err : KIRA_SECCOMP_ERR_TOO_LARGE;
                        break;
                    }
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_hi, (uint8_t)(reload_pc - em.len - 1U), 0U);
                } else { /* KIRA_SECCOMP_CMP_MASKED_EQ */
                    const uint32_t mask_lo = (uint32_t)(cmp->mask & 0xFFFFFFFFULL);
                    const uint32_t mask_hi = (uint32_t)(cmp->mask >> 32U);
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
                    emit_stmt(&em, (uint16_t)(BPF_ALU | BPF_AND | BPF_K), mask_lo);
                    if (em.err != KIRA_SECCOMP_OK || em.len >= reload_pc ||
                        (reload_pc - em.len - 1U) > (size_t)UINT8_MAX) {
                        em.err = (em.err != KIRA_SECCOMP_OK) ? em.err : KIRA_SECCOMP_ERR_TOO_LARGE;
                        break;
                    }
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_lo & mask_lo, 0U, (uint8_t)(reload_pc - em.len - 1U));
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
                    emit_stmt(&em, (uint16_t)(BPF_ALU | BPF_AND | BPF_K), mask_hi);
                    if (em.err != KIRA_SECCOMP_OK || em.len >= reload_pc ||
                        (reload_pc - em.len - 1U) > (size_t)UINT8_MAX) {
                        em.err = (em.err != KIRA_SECCOMP_OK) ? em.err : KIRA_SECCOMP_ERR_TOO_LARGE;
                        break;
                    }
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_hi & mask_hi, 0U, (uint8_t)(reload_pc - em.len - 1U));
                }
            }

            /* All predicates matched */
            emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K), rule_ret);

            /* Predicate mismatch target: restore A = seccomp_data.nr */
            emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), nr_off);
        }
    }

    /* 4. Default fallback action */
    emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K),
              kira_seccomp_action_to_ret(policy->default_action));

    if (em.err != KIRA_SECCOMP_OK) {
        return em.err;
    }

    /* 5. Strictly self-verify generated bytecode (arch + x32 + bounds) before returning */
    int vrc = kira_seccomp_verify_filter(out_insns, em.len, policy->arch, NULL);
    if (vrc != KIRA_SECCOMP_OK) {
        return vrc;
    }

    *out_len = em.len;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   policy, insn_buf[0..insn_cap-1], and prog_out are valid or NULL-checked
 *   ensures:    on KIRA_SECCOMP_OK, prog_out->len <= USHRT_MAX and prog_out->filter == insn_buf
 *   terminates: always (bounded by kira_seccomp_compile)
 *   effects:    writes insn_buf and *prog_out on success
 */
int kira_seccomp_compile_fprog(const kira_seccomp_policy_t *policy,
                               struct sock_filter *insn_buf,
                               size_t insn_cap,
                               struct sock_fprog *prog_out) {
    if (prog_out == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    prog_out->len = 0U;
    prog_out->filter = NULL;
    size_t len = 0U;
    int rc = kira_seccomp_compile(policy, insn_buf, insn_cap, &len);
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    if (len > (size_t)USHRT_MAX) {
        return KIRA_SECCOMP_ERR_TOO_LARGE;
    }
    prog_out->len = (unsigned short)len;
    prog_out->filter = insn_buf;
    return KIRA_SECCOMP_OK;
}

/* -------------------------------------------------------------------------
 * 2 MiB MADV_HUGEPAGE policy & BPF-arena compile helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   arena == NULL or points to writable kira_seccomp_arena_t
 *   ensures:    on KIRA_SECCOMP_OK, arena->buf is backed by >= KIRA_HUGEPAGE_SIZE (2 MiB+) via kira_huge_alloc_tier,
 *               arena->policy is initialized, and arena->insns has >= 1 sock_filter capacity
 *   terminates: always (O(1))
 *   effects:    allocates hugepage/heap memory in arena->buf and initializes *arena
 */
int kira_seccomp_arena_init(kira_seccomp_arena_t *arena,
                            size_t arena_bytes,
                            uint32_t arch,
                            kira_seccomp_action_t default_action) {
    if (arena == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (!action_is_valid(default_action)) {
        return KIRA_SECCOMP_ERR_INVALID_ACTION;
    }
    const uint32_t resolved_arch = (arch == 0U) ? (uint32_t)AUDIT_ARCH_X86_64 : arch;
    if (!kira_seccomp_arch_is_valid(resolved_arch)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    memset(arena, 0, sizeof(*arena));

    size_t alloc_bytes = (arena_bytes < KIRA_HUGEPAGE_SIZE)
                             ? KIRA_HUGEPAGE_SIZE
                             : arena_bytes;
    const size_t policy_aligned = align_up_pow2(sizeof(kira_seccomp_policy_t), 64U);
    if (policy_aligned == 0U || alloc_bytes <= policy_aligned + sizeof(struct sock_filter)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf)) {
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, alloc_bytes)) {
        kira_huge_free(&arena->buf);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    uint8_t *base = (uint8_t *)arena->buf.ptr;
    size_t total_len = (arena->buf.mapped_len > 0U) ? arena->buf.mapped_len : alloc_bytes;
    if (total_len <= policy_aligned + sizeof(struct sock_filter)) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    arena->policy = (kira_seccomp_policy_t *)(void *)base;
    arena->insns = (struct sock_filter *)(void *)(base + policy_aligned);
    arena->insn_cap = (total_len - policy_aligned) / sizeof(struct sock_filter);
    arena->insn_len = 0U;

    /* arena->buf.ptr is already zero-initialized by kira_huge_alloc_tier(..., true, ...),
     * and resolved_arch / default_action are already validated above. */
    arena->policy->arch = resolved_arch;
    arena->policy->arch_mismatch_action = KIRA_SECCOMP_KILL();
    arena->policy->default_action = default_action;
    arena->policy->rule_count = 0U;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   arena == NULL or initialized via kira_seccomp_arena_init
 *   ensures:    on KIRA_SECCOMP_OK, arena->insns[0..arena->insn_len-1] is compiled, verified,
 *               and arena->fprog points to arena->insns; fails closed if arena->buf backing
 *               or insn_cap is inconsistent
 *   terminates: always (bounded by kira_seccomp_compile_fprog)
 *   effects:    writes arena->insns, arena->insn_len, and arena->fprog
 */
int kira_seccomp_arena_compile(kira_seccomp_arena_t *arena) {
    if (arena == NULL || arena->policy == NULL || arena->insns == NULL || arena->insn_cap == 0U) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (arena->buf.mapped_len > 0U) {
        const size_t policy_aligned = align_up_pow2(sizeof(kira_seccomp_policy_t), 64U);
        if (arena->buf.ptr == NULL ||
            !kira_huge_truss_range_valid(arena->buf.ptr, arena->buf.mapped_len) ||
            policy_aligned == 0U ||
            arena->buf.mapped_len <= policy_aligned + sizeof(struct sock_filter) ||
            arena->policy != (const kira_seccomp_policy_t *)arena->buf.ptr ||
            arena->insns != (const struct sock_filter *)((const uint8_t *)arena->buf.ptr + policy_aligned) ||
            arena->insn_cap > (arena->buf.mapped_len - policy_aligned) / sizeof(struct sock_filter)) {
            arena->insn_len = 0U;
            return KIRA_SECCOMP_ERR_ARGS;
        }
    }
    int rc = kira_seccomp_compile_fprog(arena->policy,
                                        arena->insns,
                                        arena->insn_cap,
                                        &arena->fprog);
    if (rc != KIRA_SECCOMP_OK) {
        arena->insn_len = 0U;
        return rc;
    }
    arena->insn_len = (size_t)arena->fprog.len;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   arena initialized; policy_text != NULL; err_line_out == NULL or writable
 *   ensures:    on KIRA_SECCOMP_OK, policy_text is parsed into arena->policy and compiled into arena->insns
 *   terminates: always (bounded by policy_text length + rule count)
 *   effects:    writes *arena->policy, arena->insns, arena->insn_len, arena->fprog, or *err_line_out
 */
int kira_seccomp_arena_parse_and_compile(kira_seccomp_arena_t *arena,
                                         const char *policy_text,
                                         size_t *err_line_out) {
    if (arena == NULL || arena->policy == NULL || policy_text == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (arena->buf.mapped_len > 0U &&
        (arena->buf.ptr == NULL ||
         arena->buf.mapped_len < sizeof(kira_seccomp_policy_t) ||
         arena->policy != (const kira_seccomp_policy_t *)arena->buf.ptr)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    int rc = kira_seccomp_policy_parse(arena->policy, policy_text, err_line_out);
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    return kira_seccomp_arena_compile(arena);
}

/*
 * Contract:
 *   requires:   arena == NULL or points to kira_seccomp_arena_t
 *   ensures:    releases arena->buf via kira_huge_free and zeroes *arena
 *   terminates: always (O(1))
 *   effects:    unmaps/frees arena->buf and zeroes *arena if non-NULL
 */
void kira_seccomp_arena_free(kira_seccomp_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/* -------------------------------------------------------------------------
 * Static Linux seccomp-BPF verifier
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   insns == NULL or readable for len struct sock_filter entries; err_pc_out == NULL or writable
 *   ensures:    returns KIRA_SECCOMP_OK iff 1 <= len <= BPF_MAXINSNS, all opcodes/offsets/jumps valid, terminal RET
 *   terminates: always (single pass of len iterations)
 *   effects:    writes *err_pc_out on verification failure if non-NULL
 */
int kira_seccomp_verify(const struct sock_filter *insns,
                        size_t len,
                        size_t *err_pc_out) {
    if (insns == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (len == 0U || len > BPF_MAXINSNS) {
        if (err_pc_out != NULL) {
            *err_pc_out = 0U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    uint16_t mem_written = 0U;

    for (size_t pc = 0U; pc < len; ++pc) {
        const struct sock_filter *f = &insns[pc];
        const uint16_t code = f->code;
        const uint32_t k = f->k;

        switch (code) {
            case BPF_LD | BPF_W | BPF_ABS:
                /* Linux seccomp requires 4-byte aligned offset within struct seccomp_data */
                if ((k & 3U) != 0U || k > (uint32_t)(sizeof(struct seccomp_data) - 4U)) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
                break;

            case BPF_LD | BPF_W | BPF_LEN:
            case BPF_LD | BPF_IMM:
            case BPF_LDX | BPF_W | BPF_IMM:
            case BPF_LDX | BPF_W | BPF_LEN:
            case BPF_MISC | BPF_TAX:
            case BPF_MISC | BPF_TXA:
            case BPF_RET | BPF_K:
            case BPF_RET | BPF_A:
                break;

            case BPF_LD | BPF_MEM:
            case BPF_LDX | BPF_MEM:
                if (k >= BPF_MEMWORDS || (mem_written & (uint16_t)(1U << k)) == 0U) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
                break;

            case BPF_ST:
            case BPF_STX:
                if (k >= BPF_MEMWORDS) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
                mem_written |= (uint16_t)(1U << k);
                break;

            case BPF_ALU | BPF_ADD | BPF_K:
            case BPF_ALU | BPF_ADD | BPF_X:
            case BPF_ALU | BPF_SUB | BPF_K:
            case BPF_ALU | BPF_SUB | BPF_X:
            case BPF_ALU | BPF_MUL | BPF_K:
            case BPF_ALU | BPF_MUL | BPF_X:
            case BPF_ALU | BPF_DIV | BPF_X:
            case BPF_ALU | BPF_MOD | BPF_X:
            case BPF_ALU | BPF_OR  | BPF_K:
            case BPF_ALU | BPF_OR  | BPF_X:
            case BPF_ALU | BPF_AND | BPF_K:
            case BPF_ALU | BPF_AND | BPF_X:
            case BPF_ALU | BPF_XOR | BPF_K:
            case BPF_ALU | BPF_XOR | BPF_X:
            case BPF_ALU | BPF_LSH | BPF_K:
            case BPF_ALU | BPF_LSH | BPF_X:
            case BPF_ALU | BPF_RSH | BPF_K:
            case BPF_ALU | BPF_RSH | BPF_X:
            case BPF_ALU | BPF_NEG:
                break;

            case BPF_ALU | BPF_DIV | BPF_K:
            case BPF_ALU | BPF_MOD | BPF_K:
                if (k == 0U) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
                break;

            case BPF_JMP | BPF_JA:
                if (k >= len - pc - 1U) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
                break;

            case BPF_JMP | BPF_JEQ  | BPF_K:
            case BPF_JMP | BPF_JEQ  | BPF_X:
            case BPF_JMP | BPF_JGT  | BPF_K:
            case BPF_JMP | BPF_JGT  | BPF_X:
            case BPF_JMP | BPF_JGE  | BPF_K:
            case BPF_JMP | BPF_JGE  | BPF_X:
            case BPF_JMP | BPF_JSET | BPF_K:
            case BPF_JMP | BPF_JSET | BPF_X:
                if ((size_t)f->jt >= len - pc - 1U || (size_t)f->jf >= len - pc - 1U) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
                break;

            default:
                if (err_pc_out != NULL) {
                    *err_pc_out = pc;
                }
                return KIRA_SECCOMP_ERR_VERIFY;
        }
    }

    /* Final instruction must be a BPF_RET */
    const uint16_t last_code = insns[len - 1U].code;
    if (last_code != (BPF_RET | BPF_K) && last_code != (BPF_RET | BPF_A)) {
        if (err_pc_out != NULL) {
            *err_pc_out = len - 1U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns true iff (ret & SECCOMP_RET_ACTION_FULL) is a known Linux SECCOMP_RET_* action
 *               and (ret & SECCOMP_RET_DATA) == 0 for non-parameterized actions (KILL*, TRAP, LOG, ALLOW)
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static bool seccomp_ret_action_is_valid(uint32_t ret) {
    const uint32_t data = ret & SECCOMP_RET_DATA;
    switch (ret & SECCOMP_RET_ACTION_FULL) {
        case SECCOMP_RET_KILL_PROCESS:
        case SECCOMP_RET_KILL_THREAD:
        case SECCOMP_RET_TRAP:
        case SECCOMP_RET_LOG:
        case SECCOMP_RET_ALLOW:
            return data == 0U;
        case SECCOMP_RET_ERRNO:
        case SECCOMP_RET_USER_NOTIF:
        case SECCOMP_RET_TRACE:
            return true;
        default:
            return false;
    }
}

/*
 * Contract:
 *   requires:   insns == NULL or readable for len entries; err_pc_out == NULL or writable
 *   ensures:    returns KIRA_SECCOMP_OK iff kira_seccomp_verify passes, insns[0..1] validate
 *               expected_arch (or valid AUDIT_ARCH_*), mismatch never returns ALLOW, every
 *               BPF_RET|BPF_K uses a known SECCOMP_RET_* action, and x86_64 filters reject
 *               __X32_SYSCALL_BIT (0x40000000U) prior to ALLOW
 *   terminates: always (bounded by len <= BPF_MAXINSNS)
 *   effects:    writes *err_pc_out on verification failure if non-NULL
 */
int kira_seccomp_verify_filter(const struct sock_filter *insns,
                               size_t len,
                               uint32_t expected_arch,
                               size_t *err_pc_out) {
    int vrc = kira_seccomp_verify(insns, len, err_pc_out);
    if (vrc != KIRA_SECCOMP_OK) {
        return vrc;
    }
    if (len < 4U) {
        if (err_pc_out != NULL) {
            *err_pc_out = 0U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    const uint32_t arch_off = (uint32_t)offsetof(struct seccomp_data, arch);
    if (insns[0].code != (BPF_LD | BPF_W | BPF_ABS) || insns[0].k != arch_off) {
        if (err_pc_out != NULL) {
            *err_pc_out = 0U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }
    if (insns[1].code != (BPF_JMP | BPF_JEQ | BPF_K) ||
        !kira_seccomp_arch_is_valid(insns[1].k) ||
        (expected_arch != 0U && insns[1].k != expected_arch)) {
        if (err_pc_out != NULL) {
            *err_pc_out = 1U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    const size_t mismatch_pc = 2U + (size_t)insns[1].jf;
    if (mismatch_pc >= len ||
        insns[mismatch_pc].code != (BPF_RET | BPF_K) ||
        !seccomp_ret_action_is_valid(insns[mismatch_pc].k) ||
        (insns[mismatch_pc].k & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ALLOW) {
        if (err_pc_out != NULL) {
            *err_pc_out = (mismatch_pc < len) ? mismatch_pc : 1U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    const size_t arch_ok_pc = 2U + (size_t)insns[1].jt;
    if (arch_ok_pc >= len) {
        if (err_pc_out != NULL) {
            *err_pc_out = 1U;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    const bool is_x86_64 = (insns[1].k == (uint32_t)AUDIT_ARCH_X86_64);
    const uint32_t nr_off = (uint32_t)offsetof(struct seccomp_data, nr);
    bool nr_in_acc = false;
    bool seen_x32_check = false;

    for (size_t pc = 0U; pc < len; ++pc) {
        const struct sock_filter *f = &insns[pc];
        if (f->code == (BPF_RET | BPF_K) && !seccomp_ret_action_is_valid(f->k)) {
            if (err_pc_out != NULL) {
                *err_pc_out = pc;
            }
            return KIRA_SECCOMP_ERR_VERIFY;
        }
        if (is_x86_64 && pc >= arch_ok_pc) {
            if (f->code == (BPF_LD | BPF_W | BPF_ABS) && f->k == nr_off) {
                nr_in_acc = true;
            } else if (nr_in_acc && !seen_x32_check &&
                       f->k == (uint32_t)__X32_SYSCALL_BIT) {
                if (f->code == (BPF_JMP | BPF_JGE | BPF_K) ||
                    f->code == (BPF_JMP | BPF_JSET | BPF_K)) {
                    const size_t x32_tgt = pc + 1U + (size_t)f->jt;
                    if (x32_tgt < len &&
                        insns[x32_tgt].code == (BPF_RET | BPF_K) &&
                        seccomp_ret_action_is_valid(insns[x32_tgt].k) &&
                        (insns[x32_tgt].k & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_ALLOW) {
                        seen_x32_check = true;
                    }
                } else if (f->code == (BPF_ALU | BPF_AND | BPF_K) &&
                           pc + 1U < len) {
                    const struct sock_filter *j = &insns[pc + 1U];
                    if (j->code == (BPF_JMP | BPF_JEQ | BPF_K) && j->k == 0U) {
                        const size_t x32_tgt = (pc + 1U) + 1U + (size_t)j->jf;
                        if (x32_tgt < len &&
                            insns[x32_tgt].code == (BPF_RET | BPF_K) &&
                            seccomp_ret_action_is_valid(insns[x32_tgt].k) &&
                            (insns[x32_tgt].k & SECCOMP_RET_ACTION_FULL) != SECCOMP_RET_ALLOW) {
                            seen_x32_check = true;
                        }
                    }
                }
            }
            if (!(f->code == (BPF_LD | BPF_W | BPF_ABS) && f->k == nr_off) &&
                (BPF_CLASS(f->code) == BPF_LD ||
                 BPF_CLASS(f->code) == BPF_ALU ||
                 f->code == (BPF_MISC | BPF_TXA))) {
                nr_in_acc = false;
            }
            if (!seen_x32_check &&
                (f->code == (BPF_RET | BPF_A) ||
                 (f->code == (BPF_RET | BPF_K) &&
                  (f->k & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ALLOW))) {
                if (err_pc_out != NULL) {
                    *err_pc_out = pc;
                }
                return KIRA_SECCOMP_ERR_VERIFY;
            }
        }
    }
    if (is_x86_64 && !seen_x32_check) {
        if (err_pc_out != NULL) {
            *err_pc_out = arch_ok_pc;
        }
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   insns == NULL or readable for len struct sock_filter entries
 *   ensures:    returns bounded 0-float INT8 filter cost/risk score in [0, 127];
 *               returns 127 (fail-closed) if insns == NULL, len == 0, or len > BPF_MAXINSNS;
 *               penalizes large instruction counts, unconditional RET|A, and unmasked ALLOW density.
 *   terminates: always (single pass bounded by len <= BPF_MAXINSNS)
 *   effects:    none (pure, 0-float, 0 static .bss)
 */
static int8_t filter_cost_risk_i8(const struct sock_filter *insns, size_t len) {
    if (insns == NULL || len == 0U || len > BPF_MAXINSNS) {
        return 127;
    }

    int32_t score = (int32_t)(len / 64U);
    size_t allow_rets = 0U;
    size_t ret_a_count = 0U;

    for (size_t pc = 0U; pc < len; ++pc) {
        const uint16_t code = insns[pc].code;
        if (code == (BPF_RET | BPF_K)) {
            if ((insns[pc].k & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ALLOW) {
                allow_rets++;
            }
        } else if (code == (BPF_RET | BPF_A)) {
            ret_a_count++;
        }
    }

    score += (int32_t)(ret_a_count * 40U);
    if (allow_rets > 0U && len <= 8U) {
        score += 12;
    } else if (allow_rets > 16U) {
        score += 16;
    }
    if (score < 0) {
        return 0;
    }
    if (score > 127) {
        return 127;
    }
    return (int8_t)score;
}

/* -------------------------------------------------------------------------
 * Built-in software classic BPF interpreter
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   insns[0..len-1], data, and ret_out valid or NULL-checked; steps_out == NULL or writable
 *   ensures:    on KIRA_SECCOMP_OK, *ret_out holds BPF return value and *steps_out (if non-NULL) holds step count
 *   terminates: always (pc strictly advances >= 1 per step, bounded by len <= BPF_MAXINSNS)
 *   effects:    writes *ret_out and optionally *steps_out on success
 */
int kira_seccomp_eval(const struct sock_filter *insns,
                      size_t len,
                      const struct seccomp_data *data,
                      uint32_t *ret_out,
                      size_t *steps_out) {
    if (ret_out != NULL) {
        *ret_out = 0U; /* SECCOMP_RET_KILL_THREAD (fail-closed) */
    }
    if (steps_out != NULL) {
        *steps_out = 0U;
    }
    if (insns == NULL || data == NULL || ret_out == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (len == 0U || len > BPF_MAXINSNS) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    uint32_t A = 0U;
    uint32_t X = 0U;
    uint32_t M[BPF_MEMWORDS];
    bool mem_inited = false;

    const uint8_t *raw = (const uint8_t *)data;
    size_t pc = 0U;
    size_t steps = 0U;

    while (pc < len) {
        const struct sock_filter *f = &insns[pc];
        const uint32_t k = f->k;
        steps++;

        switch (f->code) {
            /* Loads */
            case BPF_LD | BPF_W | BPF_ABS: {
                if ((k & 3U) != 0U || k > (uint32_t)(sizeof(struct seccomp_data) - 4U)) {
                    return KIRA_SECCOMP_ERR_EVAL;
                }
                uint32_t word = 0U;
                memcpy(&word, raw + k, sizeof(word));
                A = word;
                pc++;
                break;
            }
            case BPF_LD | BPF_W | BPF_LEN:
                A = (uint32_t)sizeof(struct seccomp_data);
                pc++;
                break;
            case BPF_LD | BPF_IMM:
                A = k;
                pc++;
                break;
            case BPF_LD | BPF_MEM:
                if (k >= BPF_MEMWORDS) {
                    return KIRA_SECCOMP_ERR_EVAL;
                }
                if (!mem_inited) {
                    memset(M, 0, sizeof(M));
                    mem_inited = true;
                }
                A = M[k];
                pc++;
                break;
            case BPF_LDX | BPF_W | BPF_IMM:
                X = k;
                pc++;
                break;
            case BPF_LDX | BPF_W | BPF_LEN:
                X = (uint32_t)sizeof(struct seccomp_data);
                pc++;
                break;
            case BPF_LDX | BPF_MEM:
                if (k >= BPF_MEMWORDS) {
                    return KIRA_SECCOMP_ERR_EVAL;
                }
                if (!mem_inited) {
                    memset(M, 0, sizeof(M));
                    mem_inited = true;
                }
                X = M[k];
                pc++;
                break;

            /* Stores */
            case BPF_ST:
                if (k >= BPF_MEMWORDS) {
                    return KIRA_SECCOMP_ERR_EVAL;
                }
                if (!mem_inited) {
                    memset(M, 0, sizeof(M));
                    mem_inited = true;
                }
                M[k] = A;
                pc++;
                break;
            case BPF_STX:
                if (k >= BPF_MEMWORDS) {
                    return KIRA_SECCOMP_ERR_EVAL;
                }
                if (!mem_inited) {
                    memset(M, 0, sizeof(M));
                    mem_inited = true;
                }
                M[k] = X;
                pc++;
                break;

            /* ALU */
            case BPF_ALU | BPF_ADD | BPF_K: A += k; pc++; break;
            case BPF_ALU | BPF_ADD | BPF_X: A += X; pc++; break;
            case BPF_ALU | BPF_SUB | BPF_K: A -= k; pc++; break;
            case BPF_ALU | BPF_SUB | BPF_X: A -= X; pc++; break;
            case BPF_ALU | BPF_MUL | BPF_K: A *= k; pc++; break;
            case BPF_ALU | BPF_MUL | BPF_X: A *= X; pc++; break;
            case BPF_ALU | BPF_DIV | BPF_K:
                if (k == 0U) { return KIRA_SECCOMP_ERR_EVAL; }
                A /= k; pc++; break;
            case BPF_ALU | BPF_DIV | BPF_X:
                if (X == 0U) { return KIRA_SECCOMP_ERR_EVAL; }
                A /= X; pc++; break;
            case BPF_ALU | BPF_MOD | BPF_K:
                if (k == 0U) { return KIRA_SECCOMP_ERR_EVAL; }
                A %= k; pc++; break;
            case BPF_ALU | BPF_MOD | BPF_X:
                if (X == 0U) { return KIRA_SECCOMP_ERR_EVAL; }
                A %= X; pc++; break;
            case BPF_ALU | BPF_OR  | BPF_K: A |= k; pc++; break;
            case BPF_ALU | BPF_OR  | BPF_X: A |= X; pc++; break;
            case BPF_ALU | BPF_AND | BPF_K: A &= k; pc++; break;
            case BPF_ALU | BPF_AND | BPF_X: A &= X; pc++; break;
            case BPF_ALU | BPF_XOR | BPF_K: A ^= k; pc++; break;
            case BPF_ALU | BPF_XOR | BPF_X: A ^= X; pc++; break;
            case BPF_ALU | BPF_LSH | BPF_K: A = (k >= 32U) ? 0U : (A << k); pc++; break;
            case BPF_ALU | BPF_LSH | BPF_X: A = (X >= 32U) ? 0U : (A << X); pc++; break;
            case BPF_ALU | BPF_RSH | BPF_K: A = (k >= 32U) ? 0U : (A >> k); pc++; break;
            case BPF_ALU | BPF_RSH | BPF_X: A = (X >= 32U) ? 0U : (A >> X); pc++; break;
            case BPF_ALU | BPF_NEG:         A = (uint32_t)(0U - A); pc++; break;

            /* Jumps */
            case BPF_JMP | BPF_JA:
                if (k >= len - pc - 1U) {
                    return KIRA_SECCOMP_ERR_EVAL;
                }
                pc += (size_t)k + 1U;
                break;
            case BPF_JMP | BPF_JEQ | BPF_K: {
                const size_t off = (size_t)((A == k) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JEQ | BPF_X: {
                const size_t off = (size_t)((A == X) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JGT | BPF_K: {
                const size_t off = (size_t)((A > k) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JGT | BPF_X: {
                const size_t off = (size_t)((A > X) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JGE | BPF_K: {
                const size_t off = (size_t)((A >= k) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JGE | BPF_X: {
                const size_t off = (size_t)((A >= X) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JSET | BPF_K: {
                const size_t off = (size_t)(((A & k) != 0U) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }
            case BPF_JMP | BPF_JSET | BPF_X: {
                const size_t off = (size_t)(((A & X) != 0U) ? f->jt : f->jf);
                if (off >= len - pc - 1U) { return KIRA_SECCOMP_ERR_EVAL; }
                pc += 1U + off;
                break;
            }

            /* Misc */
            case BPF_MISC | BPF_TAX: X = A; pc++; break;
            case BPF_MISC | BPF_TXA: A = X; pc++; break;

            /* Returns */
            case BPF_RET | BPF_K:
                *ret_out = k;
                if (steps_out != NULL) {
                    *steps_out = steps;
                }
                return KIRA_SECCOMP_OK;
            case BPF_RET | BPF_A:
                *ret_out = A;
                if (steps_out != NULL) {
                    *steps_out = steps;
                }
                return KIRA_SECCOMP_OK;

            default:
                return KIRA_SECCOMP_ERR_EVAL;
        }
    }

    return KIRA_SECCOMP_ERR_EVAL;
}

/* -------------------------------------------------------------------------
 * Disassembler & error strings
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   buf != NULL and cap > 0
 *   ensures:    buf holds NUL-terminated human-readable representation of SECCOMP_RET_* ret
 *   terminates: always (O(1))
 *   effects:    writes buf[0..cap-1]
 */
static void format_seccomp_ret(uint32_t ret, char *buf, size_t cap) {
    if (buf == NULL || cap == 0U) {
        return;
    }
    const uint32_t act = ret & SECCOMP_RET_ACTION_FULL;
    const uint32_t data = ret & SECCOMP_RET_DATA;
    if (act == SECCOMP_RET_ALLOW) {
        (void)snprintf(buf, cap, "ALLOW");
    } else if (act == SECCOMP_RET_KILL_PROCESS) {
        (void)snprintf(buf, cap, "KILL_PROCESS");
    } else if (act == SECCOMP_RET_KILL_THREAD) {
        (void)snprintf(buf, cap, "KILL_THREAD");
    } else if (act == SECCOMP_RET_TRAP) {
        (void)snprintf(buf, cap, "TRAP");
    } else if (act == SECCOMP_RET_LOG) {
        (void)snprintf(buf, cap, "LOG");
    } else if (act == SECCOMP_RET_TRACE) {
        (void)snprintf(buf, cap, "TRACE(%u)", data);
    } else if (act == KIRA_SECCOMP_ACT_USER_NOTIF) {
        (void)snprintf(buf, cap, "USER_NOTIF");
    } else if (act == SECCOMP_RET_ERRNO) {
        (void)snprintf(buf, cap, "ERRNO(%u)", data);
    } else {
        (void)snprintf(buf, cap, "0x%08x", ret);
    }
}

/*
 * Contract:
 *   requires:   insns[0..len-1] readable and out_buf[0..out_cap-1] writable (or NULL-checked)
 *   ensures:    on KIRA_SECCOMP_OK, out_buf holds NUL-terminated disassembly of all len instructions
 *   terminates: always (bounded by len)
 *   effects:    writes out_buf[0..out_cap-1]
 */
int kira_seccomp_disasm(const struct sock_filter *insns,
                        size_t len,
                        char *out_buf,
                        size_t out_cap) {
    if (insns == NULL || out_buf == NULL || out_cap == 0U) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    size_t pos = 0U;
    out_buf[0] = '\0';

    for (size_t pc = 0U; pc < len; ++pc) {
        const struct sock_filter *f = &insns[pc];
        char line[128];
        int n = 0;

        if (f->code == (BPF_LD | BPF_W | BPF_ABS)) {
            if (f->k == (uint32_t)offsetof(struct seccomp_data, nr)) {
                n = snprintf(line, sizeof(line), "%04zu: LD  A = data.nr\n", pc);
            } else if (f->k == (uint32_t)offsetof(struct seccomp_data, arch)) {
                n = snprintf(line, sizeof(line), "%04zu: LD  A = data.arch\n", pc);
            } else {
                n = snprintf(line, sizeof(line), "%04zu: LD  A = data[%u]\n", pc, f->k);
            }
        } else if (f->code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            n = snprintf(line, sizeof(line),
                         "%04zu: JEQ A == 0x%x ? +%u : +%u\n",
                         pc, f->k, (unsigned)f->jt, (unsigned)f->jf);
        } else if (f->code == (BPF_JMP | BPF_JGE | BPF_K)) {
            n = snprintf(line, sizeof(line),
                         "%04zu: JGE A >= 0x%x ? +%u : +%u\n",
                         pc, f->k, (unsigned)f->jt, (unsigned)f->jf);
        } else if (f->code == (BPF_JMP | BPF_JSET | BPF_K)) {
            n = snprintf(line, sizeof(line),
                         "%04zu: JSET (A & 0x%x) != 0 ? +%u : +%u\n",
                         pc, f->k, (unsigned)f->jt, (unsigned)f->jf);
        } else if (f->code == (BPF_JMP | BPF_JA)) {
            n = snprintf(line, sizeof(line), "%04zu: JA  +%u\n", pc, f->k);
        } else if (f->code == (BPF_ALU | BPF_AND | BPF_K)) {
            n = snprintf(line, sizeof(line), "%04zu: AND A &= 0x%08x\n", pc, f->k);
        } else if (f->code == (BPF_RET | BPF_K)) {
            char ret_name[32];
            format_seccomp_ret(f->k, ret_name, sizeof(ret_name));
            n = snprintf(line, sizeof(line), "%04zu: RET %s\n", pc, ret_name);
        } else if (f->code == (BPF_RET | BPF_A)) {
            n = snprintf(line, sizeof(line), "%04zu: RET A\n", pc);
        } else {
            n = snprintf(line, sizeof(line),
                         "%04zu: OP  code=0x%04x jt=%u jf=%u k=0x%08x\n",
                         pc, (unsigned)f->code, (unsigned)f->jt, (unsigned)f->jf, f->k);
        }

        if (n < 0 || (size_t)n >= sizeof(line)) {
            return KIRA_SECCOMP_ERR_BUFSIZE;
        }
        if ((size_t)n >= out_cap - pos) {
            return KIRA_SECCOMP_ERR_BUFSIZE;
        }
        memcpy(out_buf + pos, line, (size_t)n);
        pos += (size_t)n;
        out_buf[pos] = '\0';
    }

    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns non-NULL static NUL-terminated description for err
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
const char *kira_seccomp_strerror(int err) {
    switch (err) {
        case KIRA_SECCOMP_OK:                  return "OK";
        case KIRA_SECCOMP_ERR_ARGS:            return "Invalid arguments";
        case KIRA_SECCOMP_ERR_FULL:            return "Policy rule or predicate limit reached";
        case KIRA_SECCOMP_ERR_DUPLICATE:       return "Duplicate unconditional syscall rule";
        case KIRA_SECCOMP_ERR_INVALID_ACTION:  return "Invalid seccomp action";
        case KIRA_SECCOMP_ERR_INVALID_SYSCALL: return "Invalid syscall number";
        case KIRA_SECCOMP_ERR_BUFSIZE:         return "Output buffer too small";
        case KIRA_SECCOMP_ERR_TOO_LARGE:       return "BPF program exceeds limits";
        case KIRA_SECCOMP_ERR_VERIFY:          return "BPF static verification failed";
        case KIRA_SECCOMP_ERR_PARSE:           return "Declarative policy parse error";
        case KIRA_SECCOMP_ERR_EVAL:            return "Software BPF interpreter fault";
        case KIRA_SECCOMP_ERR_NOMEM:           return "HugePage arena allocation failed";
        case KIRA_SECCOMP_ERR_INSTALL:         return "Kernel seccomp filter installation failed";
        default:                               return "Unknown seccomp error";
    }
}

/* -------------------------------------------------------------------------
 * madvise(2) args[2] policy evaluator & BPF filter builder
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns SECCOMP_RET_ALLOW for {0, 4, 8, 10, 102, 103}, else SECCOMP_RET_KILL_PROCESS
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
uint32_t kira_seccomp_eval_madvise_arg(uint64_t advice) {
    switch (advice) {
        case 0ULL:   /* MADV_NORMAL */
        case 4ULL:   /* MADV_DONTNEED */
        case 8ULL:   /* MADV_FREE */
        case 10ULL:  /* MADV_DONTFORK */
        case 102ULL: /* MADV_GUARD_INSTALL */
        case 103ULL: /* MADV_GUARD_REMOVE */
            return SECCOMP_RET_ALLOW;
        default:
            return SECCOMP_RET_KILL_PROCESS;
    }
}

/*
 * Contract:
 *   requires:   out_insns holds at least max_insns struct sock_filter entries; out_count != NULL
 *   ensures:    on KIRA_SECCOMP_OK, emits 16 verified cBPF instructions and writes *out_count == 16
 *   terminates: always (O(1))
 *   effects:    writes out_insns and *out_count on success
 */
int kira_seccomp_build_madvise_bpf(void *out_insns,
                                   size_t max_insns,
                                   size_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (out_insns == NULL || out_count == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    struct sock_filter *insns = (struct sock_filter *)out_insns;
    bpf_emitter_t em;
    em.buf = insns;
    em.cap = max_insns;
    em.len = 0U;
    em.err = KIRA_SECCOMP_OK;

    const uint32_t arch_off = (uint32_t)offsetof(struct seccomp_data, arch);
    const uint32_t nr_off = (uint32_t)offsetof(struct seccomp_data, nr);
    const uint32_t hi_off = arg_hi_offset(2U);
    const uint32_t lo_off = arg_lo_offset(2U);

    /* [0]  Load seccomp_data.arch */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), arch_off);
    /* [1]  If arch != AUDIT_ARCH_X86_64, jump to [15] RET KILL_PROCESS */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), (uint32_t)AUDIT_ARCH_X86_64, 0U, 13U);
    /* [2]  Load syscall number */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), nr_off);
    /* [3]  Reject x32 ABI syscalls (__X32_SYSCALL_BIT = 0x40000000) -> [15] RET KILL_PROCESS */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JGE | BPF_K), 0x40000000U, 11U, 0U);
    /* [4]  If nr != __NR_madvise, jump to [14] RET ALLOW */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), (uint32_t)__NR_madvise, 0U, 9U);

    /* [5]  Load args[2] upper 32 bits */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
    /* [6]  If hi32 != 0, jump to [15] RET KILL_PROCESS */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 0U, 0U, 8U);

    /* [7]  Load args[2] lower 32 bits */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
    /* [8..13] Allowlist: {0, 4, 8, 10, 102, 103} -> [14] RET ALLOW; else [15] RET KILL_PROCESS */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 0U,   5U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 4U,   4U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 8U,   3U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 10U,  2U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 102U, 1U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 103U, 0U, 1U);

    /* [14] Allow */
    emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K), SECCOMP_RET_ALLOW);
    /* [15] Kill process */
    emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K), SECCOMP_RET_KILL_PROCESS);

    if (em.err != KIRA_SECCOMP_OK) {
        return em.err;
    }

    int vrc = kira_seccomp_verify_filter(insns, em.len, (uint32_t)AUDIT_ARCH_X86_64, NULL);
    if (vrc != KIRA_SECCOMP_OK) {
        return vrc;
    }

    *out_count = em.len;
    return KIRA_SECCOMP_OK;
}

/* -------------------------------------------------------------------------
 * io_uring -ENOSYS vs CVE Filter profile reconciliation
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   profile == NULL or NUL-terminated string
 *   ensures:    returns KIRA_URING_POLICY_CVE_FILTER iff profile is "gaming" (case-insensitive), else ENOSYS
 *   terminates: always (O(strlen(profile)))
 *   effects:    none (pure)
 */
kira_uring_policy_t kira_seccomp_uring_policy_for_profile(const char *profile) {
    if (profile != NULL && ascii_ieq(profile, "gaming")) {
        return KIRA_URING_POLICY_CVE_FILTER;
    }
    return KIRA_URING_POLICY_ENOSYS;
}

/*
 * Contract:
 *   requires:   profile == NULL or NUL-terminated string
 *   ensures:    returns matching kira_seccomp_profile_t, failing closed to KIRA_SECCOMP_PROFILE_STRICT
 *   terminates: always (O(strlen(profile)))
 *   effects:    none (pure)
 */
kira_seccomp_profile_t kira_seccomp_profile_from_name(const char *profile) {
    if (profile == NULL) {
        return KIRA_SECCOMP_PROFILE_STRICT;
    }
    if (ascii_ieq(profile, "pwa")) {
        return KIRA_SECCOMP_PROFILE_PWA;
    }
    if (ascii_ieq(profile, "network")) {
        return KIRA_SECCOMP_PROFILE_NETWORK;
    }
    if (ascii_ieq(profile, "gaming")) {
        return KIRA_SECCOMP_PROFILE_GAMING;
    }
    if (ascii_ieq(profile, "dev")) {
        return KIRA_SECCOMP_PROFILE_DEV;
    }
    return KIRA_SECCOMP_PROFILE_STRICT;
}

/*
 * Contract:
 *   requires:   policy == NULL or valid policy
 *   ensures:    adds unconditional rule for syscall_nr only if no unconditional rule exists for it
 *   terminates: always (bounded by KIRA_SECCOMP_MAX_RULES)
 *   effects:    appends to policy->rules on KIRA_SECCOMP_OK if not already present
 */
static int add_rule_if_absent(kira_seccomp_policy_t *policy,
                              int32_t syscall_nr,
                              kira_seccomp_action_t action) {
    if (policy == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    for (size_t i = 0U; i < policy->rule_count; ++i) {
        if (policy->rules[i].syscall_nr == syscall_nr &&
            policy->rules[i].cmp_count == 0U) {
            return KIRA_SECCOMP_OK;
        }
    }
    return kira_seccomp_policy_add_rule(policy, syscall_nr, action);
}

/*
 * Contract:
 *   requires:   policy == NULL or valid initialized policy
 *   ensures:    gates io_uring, ptrace, bpf, mount, and userns syscalls according to profile
 *   terminates: always (bounded by fixed subsystem syscall tables)
 *   effects:    appends gating rules to *policy
 */
int kira_seccomp_policy_apply_profile_gates(kira_seccomp_policy_t *policy,
                                            kira_seccomp_profile_t profile) {
    if (policy == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (profile < KIRA_SECCOMP_PROFILE_STRICT || profile > KIRA_SECCOMP_PROFILE_DEV) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (policy->arch != (uint32_t)AUDIT_ARCH_X86_64 &&
        policy->arch != (uint32_t)AUDIT_ARCH_AARCH64) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    const bool is_aarch64 = (policy->arch == (uint32_t)AUDIT_ARCH_AARCH64);

    const kira_seccomp_action_t enosys_act = KIRA_SECCOMP_ERRNO(ENOSYS);
    const kira_seccomp_action_t eperm_act  = KIRA_SECCOMP_ERRNO(EPERM);
    const kira_seccomp_action_t kill_act   = KIRA_SECCOMP_KILL();
    const kira_seccomp_action_t log_act    = KIRA_SECCOMP_LOG();

    const kira_seccomp_action_t uring_setup_act =
        (profile == KIRA_SECCOMP_PROFILE_GAMING || profile == KIRA_SECCOMP_PROFILE_DEV)
            ? log_act : enosys_act;
    const kira_seccomp_action_t uring_reg_act =
        (profile == KIRA_SECCOMP_PROFILE_GAMING) ? eperm_act :
        (profile == KIRA_SECCOMP_PROFILE_DEV)    ? log_act : enosys_act;
    const kira_seccomp_action_t ptrace_act =
        (profile == KIRA_SECCOMP_PROFILE_STRICT || profile == KIRA_SECCOMP_PROFILE_PWA) ? kill_act :
        (profile == KIRA_SECCOMP_PROFILE_DEV) ? log_act : eperm_act;
    const kira_seccomp_action_t bpf_act =
        (profile == KIRA_SECCOMP_PROFILE_STRICT || profile == KIRA_SECCOMP_PROFILE_PWA) ? kill_act :
        (profile == KIRA_SECCOMP_PROFILE_DEV) ? log_act : eperm_act;
    const kira_seccomp_action_t mount_act =
        (profile == KIRA_SECCOMP_PROFILE_DEV) ? eperm_act : kill_act;
    const kira_seccomp_action_t userns_act =
        (profile == KIRA_SECCOMP_PROFILE_DEV) ? log_act :
        (profile == KIRA_SECCOMP_PROFILE_STRICT || profile == KIRA_SECCOMP_PROFILE_PWA) ? kill_act : eperm_act;

    /* 1. io_uring gating (setup=425, enter=426, register=427 on x86_64 & aarch64) */
    int rc = add_rule_if_absent(policy, 425, uring_setup_act);
    if (rc != KIRA_SECCOMP_OK) { return rc; }
    rc = add_rule_if_absent(policy, 426, uring_setup_act);
    if (rc != KIRA_SECCOMP_OK) { return rc; }
    rc = add_rule_if_absent(policy, 427, uring_reg_act);
    if (rc != KIRA_SECCOMP_OK) { return rc; }

    /* 2. ptrace gating (ptrace, process_vm_readv, process_vm_writev) */
    static const int32_t k_ptrace_x86_64[]  = { 101, 310, 311 };
    static const int32_t k_ptrace_aarch64[] = { 117, 270, 271 };
    const int32_t *ptrace_nrs = is_aarch64 ? k_ptrace_aarch64 : k_ptrace_x86_64;
    for (size_t i = 0U; i < 3U; ++i) {
        rc = add_rule_if_absent(policy, ptrace_nrs[i], ptrace_act);
        if (rc != KIRA_SECCOMP_OK) { return rc; }
    }

    /* 3. bpf / seccomp gating (seccomp, bpf) */
    static const int32_t k_bpf_x86_64[]  = { 317, 321 };
    static const int32_t k_bpf_aarch64[] = { 277, 280 };
    const int32_t *bpf_nrs = is_aarch64 ? k_bpf_aarch64 : k_bpf_x86_64;
    for (size_t i = 0U; i < 2U; ++i) {
        rc = add_rule_if_absent(policy, bpf_nrs[i], bpf_act);
        if (rc != KIRA_SECCOMP_OK) { return rc; }
    }

    /* 4. mount / pivot_root gating */
    static const int32_t k_mount_x86_64[]  = { 155, 165, 166, 428, 429, 430, 431, 432, 442 };
    static const int32_t k_mount_aarch64[] = {  41,  40,  39, 428, 429, 430, 431, 432, 442 };
    const int32_t *mount_nrs = is_aarch64 ? k_mount_aarch64 : k_mount_x86_64;
    for (size_t i = 0U; i < 9U; ++i) {
        rc = add_rule_if_absent(policy, mount_nrs[i], mount_act);
        if (rc != KIRA_SECCOMP_OK) { return rc; }
    }

    /* 5. userns gating (unshare, setns, clone(CLONE_NEWUSER), clone3) */
    const int32_t nr_unshare = is_aarch64 ? 97  : 272;
    const int32_t nr_setns   = is_aarch64 ? 268 : 308;
    const int32_t nr_clone   = is_aarch64 ? 220 : 56;
    rc = add_rule_if_absent(policy, nr_unshare, userns_act);
    if (rc != KIRA_SECCOMP_OK) { return rc; }
    rc = add_rule_if_absent(policy, nr_setns, userns_act);
    if (rc != KIRA_SECCOMP_OK) { return rc; }
    kira_seccomp_arg_cmp_t clone_userns_cmp;
    clone_userns_cmp.arg_index = 0U;
    clone_userns_cmp.op = KIRA_SECCOMP_CMP_MASKED_EQ;
    clone_userns_cmp.mask = KIRA_CLONE_NEWUSER;
    clone_userns_cmp.value = KIRA_CLONE_NEWUSER;
    rc = kira_seccomp_policy_add_rule_args(policy, nr_clone, userns_act, &clone_userns_cmp, 1U);
    if (rc != KIRA_SECCOMP_OK) { return rc; }
    rc = add_rule_if_absent(policy, 435, userns_act);
    if (rc != KIRA_SECCOMP_OK) { return rc; }

    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   profile == NULL or NUL-terminated; arena == NULL or writable kira_seccomp_arena_t
 *   ensures:    on KIRA_SECCOMP_OK, arena holds a 2 MiB+ MADV_HUGEPAGE-backed compiled & verified filter
 *   terminates: always (bounded by profile rules)
 *   effects:    allocates arena->buf and writes compiled policy/bytecode into *arena
 */
int kira_seccomp_build_profile_bpf(const char *profile,
                                   kira_seccomp_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    const kira_seccomp_profile_t prof = kira_seccomp_profile_from_name(profile);
    int rc = kira_seccomp_arena_init(arena, KIRA_HUGEPAGE_SIZE,
                                     (uint32_t)AUDIT_ARCH_X86_64, KIRA_SECCOMP_ALLOW());
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    rc = kira_seccomp_policy_apply_profile_gates(arena->policy, prof);
    if (rc != KIRA_SECCOMP_OK) {
        kira_seccomp_arena_free(arena);
        return rc;
    }
    rc = kira_seccomp_arena_compile(arena);
    if (rc != KIRA_SECCOMP_OK) {
        kira_seccomp_arena_free(arena);
        return rc;
    }
    return KIRA_SECCOMP_OK;
}

/*
 * Contract: kira_seccomp_filter_flags_valid
 *   requires:   Any 32-bit seccomp(2) filter flags bitmask.
 *   ensures:    returns true iff only known SECCOMP_FILTER_FLAG_* bits are set
 *               and Linux seccomp(2) mutual-exclusion/dependency invariants hold
 *               (TSYNC excludes NEW_LISTENER; TSYNC_ESRCH requires TSYNC;
 *               WAIT_KILLABLE_RECV requires NEW_LISTENER).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
bool kira_seccomp_filter_flags_valid(uint32_t flags) {
    const uint32_t known_mask = SECCOMP_FILTER_FLAG_TSYNC |
                                SECCOMP_FILTER_FLAG_LOG |
                                SECCOMP_FILTER_FLAG_SPEC_ALLOW |
                                SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                SECCOMP_FILTER_FLAG_TSYNC_ESRCH |
                                SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
    if ((flags & ~known_mask) != 0U) {
        return false;
    }
    if ((flags & SECCOMP_FILTER_FLAG_TSYNC) != 0U &&
        (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0U) {
        return false;
    }
    if ((flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0U &&
        (flags & SECCOMP_FILTER_FLAG_TSYNC) == 0U) {
        return false;
    }
    if ((flags & SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) != 0U &&
        (flags & SECCOMP_FILTER_FLAG_NEW_LISTENER) == 0U) {
        return false;
    }
    return true;
}

/*
 * Contract:
 *   requires:   prog == NULL or points to valid struct sock_fprog with verified cBPF filter;
 *               flags contains only known SECCOMP_FILTER_FLAG_* bits.
 *   ensures:    validates flags, verifies prog->filter against host AUDIT_ARCH_*, sets
 *               PR_SET_NO_NEW_PRIVS, and installs filter via seccomp(2)/prctl(2).
 *               Returns KIRA_SECCOMP_OK (0) on standard install, or non-negative listener FD
 *               when SECCOMP_FILTER_FLAG_NEW_LISTENER is set; KIRA_SECCOMP_ERR_* on failure.
 *   terminates: always (O(prog->len) verification + 2 syscalls)
 *   effects:    modifies calling thread/process seccomp filter state on success
 */
int kira_seccomp_install_filter(const struct sock_fprog *prog, uint32_t flags) {
    if (prog == NULL || prog->filter == NULL || prog->len == 0U ||
        prog->len > BPF_MAXINSNS || !kira_seccomp_filter_flags_valid(flags)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
#if defined(__x86_64__)
    const uint32_t host_arch = (uint32_t)AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const uint32_t host_arch = (uint32_t)AUDIT_ARCH_AARCH64;
#elif defined(__riscv) && (__riscv_xlen == 64)
    const uint32_t host_arch = (uint32_t)AUDIT_ARCH_RISCV64;
#elif defined(__i386__)
    const uint32_t host_arch = (uint32_t)AUDIT_ARCH_I386;
#elif defined(__arm__)
    const uint32_t host_arch = (uint32_t)AUDIT_ARCH_ARM;
#else
    const uint32_t host_arch = 0U;
#endif
    int vrc = kira_seccomp_verify_filter(prog->filter, (size_t)prog->len, host_arch, NULL);
    if (vrc != KIRA_SECCOMP_OK) {
        return vrc;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        return KIRA_SECCOMP_ERR_INSTALL;
    }
    long rc = syscall((long)__NR_seccomp,
                      (unsigned long)SECCOMP_SET_MODE_FILTER,
                      (unsigned long)flags,
                      prog);
    if (rc < 0L && errno == ENOSYS && flags == 0U) {
        rc = (long)prctl(PR_SET_SECCOMP, (unsigned long)SECCOMP_MODE_FILTER, prog, 0L, 0L);
    }
    if (rc < 0L) {
        return KIRA_SECCOMP_ERR_INSTALL;
    }
    if ((flags & SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0U) {
        if (rc > (long)INT_MAX) {
            return KIRA_SECCOMP_ERR_INSTALL;
        }
        return (int)rc;
    }
    return KIRA_SECCOMP_OK;
}

/* -------------------------------------------------------------------------
 * 0-float INT8 LSM/syscall anomaly risk scorer & sequence guard
 * ------------------------------------------------------------------------- */

enum {
    KIRA_PHASE_PTRACE   = 1U << 0,
    KIRA_PHASE_BPF      = 1U << 1,
    KIRA_PHASE_KEXEC    = 1U << 2,
    KIRA_PHASE_UFFD     = 1U << 3,
    KIRA_PHASE_IOURING  = 1U << 4,
    KIRA_PHASE_MOUNT    = 1U << 5,
    KIRA_PHASE_MEM_EXEC = 1U << 6,
    KIRA_PHASE_USERNS   = 1U << 7
};

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns clamped INT8 score in [0, 127]
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static int8_t clamp_score_i8(int32_t score) {
    if (score < 0) {
        return 0;
    }
    if (score > 127) {
        return 127;
    }
    return (int8_t)score;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns value clamped to signed INT8 range [-128, 127]
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static int8_t clamp_i8_signed(int32_t v) {
    if (v < -128) {
        return -128;
    }
    if (v > 127) {
        return 127;
    }
    return (int8_t)v;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns number of set bits in v in [0, 16]
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static uint32_t popcount_u16(uint16_t v) {
    uint32_t x = (uint32_t)v;
    x = x - ((x >> 1U) & 0x5555U);
    x = (x & 0x3333U) + ((x >> 2U) & 0x3333U);
    x = (x + (x >> 4U)) & 0x0F0FU;
    return (x + (x >> 8U)) & 0x1FU;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns bitmask of KIRA_PHASE_* flags corresponding to normalized syscall nr & args
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static uint16_t classify_syscall_phase(int32_t nr, const struct seccomp_data *data) {
    uint16_t ph = 0U;
    switch (nr) {
        case 101: /* ptrace */
        case 311: /* process_vm_writev */
            ph |= (uint16_t)KIRA_PHASE_PTRACE;
            break;
        case 317: /* seccomp */
        case 321: /* bpf */
            ph |= (uint16_t)KIRA_PHASE_BPF;
            break;
        case 169: /* reboot */
        case 246: /* kexec_load */
        case 320: /* kexec_file_load */
            ph |= (uint16_t)KIRA_PHASE_KEXEC;
            break;
        case 323: /* userfaultfd */
            ph |= (uint16_t)KIRA_PHASE_UFFD;
            break;
        case 425: /* io_uring_setup */
        case 426: /* io_uring_enter */
        case 427: /* io_uring_register */
            ph |= (uint16_t)KIRA_PHASE_IOURING;
            break;
        case 155: /* pivot_root */
        case 165: /* mount */
        case 166: /* umount2 */
        case 428: /* open_tree */
        case 429: /* move_mount */
        case 430: /* fsopen */
        case 431: /* fsconfig */
        case 432: /* fsmount */
        case 442: /* mount_setattr */
            ph |= (uint16_t)KIRA_PHASE_MOUNT;
            break;
        case 59:  /* execve */
        case 319: /* memfd_create */
        case 322: /* execveat */
            ph |= (uint16_t)KIRA_PHASE_MEM_EXEC;
            break;
        case 272: /* unshare */
        case 308: /* setns */
            ph |= (uint16_t)KIRA_PHASE_USERNS;
            break;
        case 56:  /* clone */
        case 435: /* clone3 */
            if (data != NULL && (data->args[0] & KIRA_CLONE_NEWUSER) != 0ULL) {
                ph |= (uint16_t)KIRA_PHASE_USERNS;
            }
            break;
        case 9:   /* mmap */
        case 10:  /* mprotect */
            if (data != NULL && (data->args[2] & 0x6ULL) == 0x6ULL) {
                ph |= (uint16_t)KIRA_PHASE_MEM_EXEC;
            }
            break;
        default:
            break;
    }
    return ph;
}

/*
 * Contract:
 *   requires:   data == NULL or points to readable struct seccomp_data
 *   ensures:    returns bounded INT8 risk score in [0, 127] (127 on NULL/fail-closed)
 *   terminates: always (O(1) + table lookup)
 *   effects:    none (pure, 0-float, 0 static .bss)
 */
int8_t kira_seccomp_syscall_anomaly_score_i8(const struct seccomp_data *data) {
    if (data == NULL) {
        return 127;
    }

    int32_t score = 0;

    if (data->arch != (uint32_t)AUDIT_ARCH_X86_64) {
        score += 60;
    }

    if (data->nr < 0 || ((uint32_t)data->nr & (uint32_t)__X32_SYSCALL_BIT) != 0U) {
        score += 50;
    }

    const int32_t nr = (data->nr >= 0)
                           ? (int32_t)((uint32_t)data->nr & ~(uint32_t)__X32_SYSCALL_BIT)
                           : data->nr;
    switch (nr) {
        case 246: /* kexec_load */
        case 320: /* kexec_file_load */
            score += 55;
            break;
        case 101: /* ptrace */
        case 155: /* pivot_root */
        case 165: /* mount */
        case 166: /* umount2 */
        case 169: /* reboot */
        case 175: /* init_module */
        case 176: /* delete_module */
        case 313: /* finit_module */
        case 317: /* seccomp */
        case 321: /* bpf */
        case 323: /* userfaultfd */
        case 425: /* io_uring_setup */
        case 426: /* io_uring_enter */
        case 427: /* io_uring_register */
        case 428: /* open_tree */
        case 429: /* move_mount */
        case 432: /* fsmount */
        case 442: /* mount_setattr */
            score += 45;
            break;
        case 59:  /* execve */
        case 298: /* perf_event_open */
        case 311: /* process_vm_writev */
        case 319: /* memfd_create */
        case 322: /* execveat */
        case 430: /* fsopen */
        case 431: /* fsconfig */
            score += 35;
            break;
        case 9:   /* mmap */
        case 10:  /* mprotect */
            score += ((data->args[2] & 0x6ULL) == 0x6ULL) ? 40 : 15;
            break;
        case 272: /* unshare */
        case 308: /* setns */
            score += 45;
            break;
        case 56:  /* clone */
        case 435: /* clone3 */
            score += ((data->args[0] & KIRA_CLONE_NEWUSER) != 0ULL) ? 45 : 20;
            break;
        case 57:  /* fork */
        case 58:  /* vfork */
        case 157: /* prctl */
        case 158: /* arch_prctl */
        case 250: /* keyctl */
        case 310: /* process_vm_readv */
            score += 20;
            break;
        case 28:  /* madvise */
            if (kira_seccomp_eval_madvise_arg(data->args[2]) != SECCOMP_RET_ALLOW) {
                score += 40;
            }
            break;
        case 41:  /* socket */
        case 42:  /* connect */
        case 43:  /* accept */
        case 49:  /* bind */
        case 288: /* accept4 */
            score += 10;
            break;
        default:
            if (data->arch == (uint32_t)AUDIT_ARCH_X86_64 &&
                kira_seccomp_syscall_name_x86_64(nr) == NULL) {
                score += 25;
            }
            break;
    }

    return clamp_score_i8(score);
}

/*
 * Contract:
 *   requires:   h != NULL (16-element int8_t array); data != NULL
 *   ensures:    updates h[0..15] in place via 0-float INT8 leaky recurrence and returns bounded readout in [0, 32]
 *   terminates: always (16-element fixed loop)
 *   effects:    writes h[0..15]; 0-float, 0 static .bss
 */
static int32_t anomaly_guard_recurrent_step(int8_t h[16],
                                            const struct seccomp_data *data,
                                            int32_t nr,
                                            uint16_t cur_phase,
                                            uint16_t prev_phases,
                                            int32_t base_score,
                                            size_t window_count) {
    static const int8_t k_rec_w[16] = {
        12, 16, 14, 14, 16, 14, 14, 16,
        12, 14, 16, 14, 12,  4, 16,  4
    };
    static const int8_t k_out_w[16] = {
        16, 16, 12, 12, 12, 12, 12, 12,
        10, 12, 12, 12, 10,  0,  8,  0
    };

    int8_t x[16];
    x[0]  = clamp_score_i8(base_score);
    x[1]  = (data->arch != (uint32_t)AUDIT_ARCH_X86_64 ||
             data->nr < 0 ||
             ((uint32_t)data->nr & (uint32_t)__X32_SYSCALL_BIT) != 0U) ? 64 : 0;
    x[2]  = ((cur_phase & KIRA_PHASE_PTRACE) != 0U)   ? 64 : 0;
    x[3]  = ((cur_phase & KIRA_PHASE_BPF) != 0U)      ? 64 : 0;
    x[4]  = ((cur_phase & KIRA_PHASE_KEXEC) != 0U)    ? 64 : 0;
    x[5]  = ((cur_phase & KIRA_PHASE_UFFD) != 0U)     ? 64 : 0;
    x[6]  = ((cur_phase & KIRA_PHASE_IOURING) != 0U)  ? 64 : 0;
    x[7]  = ((cur_phase & KIRA_PHASE_MOUNT) != 0U)    ? 64 : 0;
    x[8]  = ((cur_phase & KIRA_PHASE_MEM_EXEC) != 0U) ? 64 : 0;
    x[9]  = ((cur_phase & KIRA_PHASE_USERNS) != 0U)   ? 64 : 0;
    x[10] = ((nr == 9 || nr == 10) && (data->args[2] & 0x6ULL) == 0x6ULL) ? 64 : 0;
    x[11] = ((nr == 56 || nr == 435) && (data->args[0] & KIRA_CLONE_NEWUSER) != 0ULL) ? 64 : 0;
    x[12] = (nr == 28 && kira_seccomp_eval_madvise_arg(data->args[2]) != SECCOMP_RET_ALLOW) ? 64 : 0;
    x[13] = (int8_t)((nr >= 0) ? ((nr & 0x3F) * 2) : 64);
    x[14] = clamp_score_i8((int32_t)popcount_u16(prev_phases) * 16);
    x[15] = clamp_score_i8((int32_t)window_count * 12);

    int8_t h_next[16];
    for (size_t j = 0U; j < 16U; ++j) {
        int32_t prev_h = (int32_t)h[j];
        int32_t neighbor_h = (int32_t)h[(j + 15U) & 15U];
        int32_t acc = (3 * prev_h) / 4 + (int32_t)x[j] / 2 +
                      (neighbor_h * (int32_t)k_rec_w[j]) / 64;
        h_next[j] = clamp_i8_signed(acc);
    }

    int32_t sum = 0;
    for (size_t j = 0U; j < 16U; ++j) {
        h[j] = h_next[j];
        sum += (int32_t)h_next[j] * (int32_t)k_out_w[j];
    }

    int32_t boost = sum / 256;
    if (boost < 0) {
        return 0;
    }
    if (boost > 32) {
        return 32;
    }
    return boost;
}

/*
 * Contract:
 *   requires:   guard == NULL or points to writable kira_seccomp_anomaly_guard_t
 *   ensures:    zeroes all fields of *guard (including recent_nrs, h[16], phases, peak_score) when non-NULL
 *   terminates: always (O(1))
 *   effects:    writes *guard if non-NULL
 */
void kira_seccomp_anomaly_guard_init(kira_seccomp_anomaly_guard_t *guard) {
    if (guard == NULL) {
        return;
    }
    memset(guard, 0, sizeof(*guard));
}

/*
 * Contract:
 *   requires:   guard and data are NULL or valid pointers
 *   ensures:    returns bounded INT8 risk score in [0, 127] (127 on NULL/fail-closed);
 *               updates 16-unit INT8 recurrent state h[16] and escalates score on ptrace,
 *               bpf, kexec, userfaultfd, io_uring, mount/pivot_root, and userns sequences
 *   terminates: always (bounded by KIRA_SECCOMP_SEQ_WINDOW + 16 recurrent units)
 *   effects:    updates *guard ring buffer, h[16], phase flags, and peak_score (0-float, 0 static .bss)
 */
int8_t kira_seccomp_anomaly_guard_step(kira_seccomp_anomaly_guard_t *guard,
                                       const struct seccomp_data *data) {
    if (guard == NULL || data == NULL) {
        return 127;
    }

    const int32_t base_score = (int32_t)kira_seccomp_syscall_anomaly_score_i8(data);
    int32_t score = base_score;
    const int32_t nr = (data->nr >= 0)
                           ? (int32_t)((uint32_t)data->nr & ~(uint32_t)__X32_SYSCALL_BIT)
                           : data->nr;
    const uint16_t cur_phase = classify_syscall_phase(nr, data);
    const uint16_t prev_phases = guard->phases;

    /* Check recent window for direct high-risk sequence transitions */
    bool had_mount = false;
    bool had_uffd = false;
    bool had_uring_setup = false;
    bool had_ptrace = false;
    bool had_bpf = false;
    bool had_memfd = false;

    const size_t n = (guard->count < KIRA_SECCOMP_SEQ_WINDOW)
                         ? (size_t)guard->count
                         : (size_t)KIRA_SECCOMP_SEQ_WINDOW;
    for (size_t i = 0U; i < n; ++i) {
        int32_t prev_nr = guard->recent_nrs[i];
        if (prev_nr == 165 || prev_nr == 428 || prev_nr == 429 || prev_nr == 432) {
            had_mount = true;
        } else if (prev_nr == 323) {
            had_uffd = true;
        } else if (prev_nr == 425) {
            had_uring_setup = true;
        } else if (prev_nr == 101 || prev_nr == 311) {
            had_ptrace = true;
        } else if (prev_nr == 321 || prev_nr == 317) {
            had_bpf = true;
        } else if (prev_nr == 319) {
            had_memfd = true;
        }
    }

    /* Escalate on mount -> pivot_root / umount2 container-escape sequence */
    if ((had_mount || (prev_phases & KIRA_PHASE_MOUNT) != 0U) &&
        (nr == 155 || nr == 166 || nr == 429)) {
        score += 45;
    }
    /* Escalate on userfaultfd -> mmap/mprotect/ioctl/ptrace race sequence */
    if ((had_uffd || (prev_phases & KIRA_PHASE_UFFD) != 0U) &&
        (nr == 9 || nr == 10 || nr == 16 || nr == 101)) {
        score += 40;
    }
    /* Escalate on io_uring_setup -> io_uring_enter/io_uring_register sequence */
    if ((had_uring_setup || (prev_phases & KIRA_PHASE_IOURING) != 0U) &&
        (nr == 426 || nr == 427)) {
        score += 40;
    }
    /* Escalate on ptrace -> memfd_create/execve/execveat/mprotect injection sequence */
    if ((had_ptrace || (prev_phases & KIRA_PHASE_PTRACE) != 0U) &&
        ((cur_phase & KIRA_PHASE_MEM_EXEC) != 0U || nr == 10)) {
        score += 45;
    }
    /* Escalate on bpf/seccomp -> ptrace/kexec/mount kernel-bypass sequence */
    if ((had_bpf || (prev_phases & KIRA_PHASE_BPF) != 0U) &&
        ((cur_phase & (KIRA_PHASE_PTRACE | KIRA_PHASE_KEXEC | KIRA_PHASE_MOUNT)) != 0U)) {
        score += 45;
    }
    /* Escalate on memfd_create -> execveat fileless execution sequence */
    if (had_memfd && nr == 322) {
        score += 45;
    }
    /* Escalate on userns -> mount/bpf/ptrace privilege-escalation sequence */
    if ((prev_phases & KIRA_PHASE_USERNS) != 0U &&
        ((cur_phase & (KIRA_PHASE_MOUNT | KIRA_PHASE_BPF | KIRA_PHASE_PTRACE)) != 0U)) {
        score += 45;
    }

    /* Advance 0-float INT8 recurrent state h[16] and add bounded readout */
    score += anomaly_guard_recurrent_step(guard->h, data, nr, cur_phase,
                                          prev_phases, base_score, n);

    guard->recent_nrs[guard->head % KIRA_SECCOMP_SEQ_WINDOW] = nr;
    guard->head = (uint8_t)((guard->head + 1U) % KIRA_SECCOMP_SEQ_WINDOW);
    if (guard->count < KIRA_SECCOMP_SEQ_WINDOW) {
        guard->count++;
    }
    guard->phases |= cur_phase;

    int8_t clamped = clamp_score_i8(score);
    if (clamped > guard->peak_score) {
        guard->peak_score = clamped;
    }
    return clamped;
}

/* -------------------------------------------------------------------------
 * 2 MiB+ MADV_HUGEPAGE audit ring buffer
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   audit == NULL or points to writable kira_seccomp_audit_arena_t
 *   ensures:    on KIRA_SECCOMP_OK, audit->buf is backed by >= KIRA_HUGEPAGE_SIZE (2 MiB+) via kira_huge_alloc_tier
 *   terminates: always (O(1))
 *   effects:    allocates hugepage/heap memory in audit->buf and initializes *audit
 */
int kira_seccomp_audit_arena_init(kira_seccomp_audit_arena_t *audit,
                                  size_t arena_bytes) {
    if (audit == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    memset(audit, 0, sizeof(*audit));

    size_t alloc_bytes = (arena_bytes < KIRA_HUGEPAGE_SIZE)
                             ? KIRA_HUGEPAGE_SIZE
                             : arena_bytes;
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &audit->buf)) {
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&audit->buf, alloc_bytes)) {
        kira_huge_free(&audit->buf);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    size_t total_len = (audit->buf.mapped_len > 0U) ? audit->buf.mapped_len : alloc_bytes;
    audit->records = (kira_seccomp_audit_record_t *)audit->buf.ptr;
    audit->cap = total_len / sizeof(kira_seccomp_audit_record_t);
    if (audit->cap == 0U) {
        kira_seccomp_audit_arena_free(audit);
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   audit initialized; data == NULL or readable struct seccomp_data
 *   ensures:    appends audit record into ring buffer and increments total_recorded;
 *               fails closed with KIRA_SECCOMP_ERR_ARGS if backing pointer/capacity is inconsistent
 *   terminates: always (O(1))
 *   effects:    writes audit->records[slot] and updates head/count/total_recorded
 */
int kira_seccomp_audit_arena_record(kira_seccomp_audit_arena_t *audit,
                                    const struct seccomp_data *data,
                                    uint32_t verdict,
                                    int8_t anomaly_score,
                                    kira_seccomp_profile_t profile,
                                    uint16_t phases) {
    if (audit == NULL || audit->records == NULL || audit->cap == 0U) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (audit->buf.mapped_len > 0U &&
        (audit->buf.ptr == NULL ||
         audit->records != (const kira_seccomp_audit_record_t *)audit->buf.ptr ||
         audit->cap > (audit->buf.mapped_len / sizeof(kira_seccomp_audit_record_t)))) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    const size_t slot = audit->head % audit->cap;
    kira_seccomp_audit_record_t *rec = &audit->records[slot];
    rec->seq = audit->total_recorded;
    rec->arch = (data != NULL) ? data->arch : 0U;
    rec->nr = (data != NULL) ? data->nr : -1;
    rec->verdict = verdict;
    rec->anomaly_score = anomaly_score;
    rec->profile = (uint8_t)profile;
    rec->phases = phases;

    audit->head = (slot + 1U) % audit->cap;
    if (audit->count < audit->cap) {
        audit->count++;
    }
    audit->total_recorded++;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   audit initialized; out_rec != NULL; index < audit->count
 *   ensures:    on KIRA_SECCOMP_OK, *out_rec holds the index-th oldest retained audit record;
 *               fails closed with KIRA_SECCOMP_ERR_ARGS if backing pointer/capacity is inconsistent
 *   terminates: always (O(1))
 *   effects:    writes *out_rec on success
 */
int kira_seccomp_audit_arena_get(const kira_seccomp_audit_arena_t *audit,
                                 size_t index,
                                 kira_seccomp_audit_record_t *out_rec) {
    if (out_rec != NULL) {
        memset(out_rec, 0, sizeof(*out_rec));
    }
    if (audit == NULL || audit->records == NULL || audit->cap == 0U || out_rec == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (audit->buf.mapped_len > 0U &&
        (audit->buf.ptr == NULL ||
         audit->records != (const kira_seccomp_audit_record_t *)audit->buf.ptr ||
         audit->cap > (audit->buf.mapped_len / sizeof(kira_seccomp_audit_record_t)))) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (audit->count > audit->cap || index >= audit->count) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    const size_t start = (audit->count < audit->cap) ? 0U : (audit->head % audit->cap);
    const size_t slot = (index < audit->cap - start)
                            ? (start + index)
                            : (index - (audit->cap - start));
    *out_rec = audit->records[slot];
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   audit == NULL or points to kira_seccomp_audit_arena_t
 *   ensures:    releases audit->buf via kira_huge_free and zeroes *audit
 *   terminates: always (O(1))
 *   effects:    unmaps/frees audit->buf and zeroes *audit if non-NULL
 */
void kira_seccomp_audit_arena_free(kira_seccomp_audit_arena_t *audit) {
    if (audit == NULL) {
        return;
    }
    kira_huge_free(&audit->buf);
    memset(audit, 0, sizeof(*audit));
}

/* -------------------------------------------------------------------------
 * 2 MiB+ HugePage RestrictedSids Arena, Monotonic TSYNC Seal & Rule Digests
 * ------------------------------------------------------------------------- */

#ifndef LANDLOCK_RESTRICT_SELF_TSYNC
#define LANDLOCK_RESTRICT_SELF_TSYNC (1U << 0)
#endif

#define KIRA_SECCOMP_L3_ARENA_MAGIC   0x534543434C335331ULL
#define KIRA_SECCOMP_L3_MAX_SIDS      16U

#define KIRA_SECCOMP_L3_PERM_SYSCALL  (1U << 0)
#define KIRA_SECCOMP_L3_PERM_IO       (1U << 1)
#define KIRA_SECCOMP_L3_PERM_MEM      (1U << 2)
#define KIRA_SECCOMP_L3_PERM_NET      (1U << 3)
#define KIRA_SECCOMP_L3_PERM_EXEC     (1U << 4)
#define KIRA_SECCOMP_L3_PERM_ADMIN    (1U << 5)

#define KIRA_SECCOMP_L3_SEAL_MONO     (1U << 0)
#define KIRA_SECCOMP_L3_SEAL_TSYNC_HW (1U << 1)
#define KIRA_SECCOMP_L3_SEAL_TSYNC_SW (1U << 2)

typedef struct {
    uint64_t sid_hash;
    uint32_t access_mask;
    uint32_t flags;
} kira_seccomp_sid_entry_t;

typedef struct {
    uint64_t magic;
    uint32_t primary_count;
    uint32_t restricted_count;
    uint32_t effective_mask;
    uint32_t token_is_restricted;
    uint32_t seal_flags;
    uint32_t sealed;
    uint32_t digest_count;
    int8_t   guard_score_i8;
    uint8_t  reserved[3];
    uint64_t chain_digest;
} kira_seccomp_contract_hdr_t;

typedef struct {
    int32_t  syscall_nr;
    uint32_t verdict;
    uint32_t required_mask;
    uint32_t effective_mask;
    int8_t   anomaly_score;
    uint8_t  reserved[3];
    uint32_t seal_flags;
    uint64_t digest;
} kira_seccomp_rule_digest_t;

typedef struct {
    kira_huge_buf_t              buf;
    kira_seccomp_contract_hdr_t *hdr;
    kira_seccomp_sid_entry_t    *primary;
    kira_seccomp_sid_entry_t    *restricted;
    kira_seccomp_rule_digest_t  *digests;
    size_t                       digest_cap;
} kira_seccomp_l3_arena_t;

_Static_assert(sizeof(kira_seccomp_contract_hdr_t) < 65536U,
               "kira_seccomp_contract_hdr_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_seccomp_l3_arena_t) < 65536U,
               "kira_seccomp_l3_arena_t must remain below 64 KiB stack limit");

/*
 * Contract: kira_seccomp_l3_fnv1a64_u64
 *   requires:   none
 *   ensures:    returns FNV-1a-64 hash updated with 8 little-endian bytes of v.
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static uint64_t kira_seccomp_l3_fnv1a64_u64(uint64_t h, uint64_t v) {
    size_t i;
    for (i = 0U; i < 8U; ++i) {
        h ^= (v >> (i * 8U)) & 0xFFULL;
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_seccomp_l3_dual_pass_intersect
 *   requires:   out_mask != NULL; primary[0..p_cnt) readable when p_cnt > 0;
 *               restricted[0..r_cnt) readable when r_cnt > 0.
 *   ensures:    computes monotonic dual-pass RestrictedSids intersection:
 *               Pass 1 unions primary access_mask; Pass 2 (when token_is_restricted)
 *               intersects matching SID hashes from restricted. Fails closed (0)
 *               on empty or disjoint sets.
 *   terminates: always (O(p_cnt * r_cnt), bounded by KIRA_SECCOMP_L3_MAX_SIDS^2)
 *   effects:    writes *out_mask.
 */
static int kira_seccomp_l3_dual_pass_intersect(const kira_seccomp_sid_entry_t *primary,
                                               uint32_t p_cnt,
                                               const kira_seccomp_sid_entry_t *restricted,
                                               uint32_t r_cnt,
                                               bool token_is_restricted,
                                               uint32_t *out_mask) {
    uint32_t pass1 = 0U;
    uint32_t pass2 = 0U;
    uint32_t i;
    uint32_t j;

    if (out_mask == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    *out_mask = 0U;

    if (p_cnt > KIRA_SECCOMP_L3_MAX_SIDS || r_cnt > KIRA_SECCOMP_L3_MAX_SIDS) {
        return KIRA_SECCOMP_ERR_FULL;
    }
    if (p_cnt > 0U && primary == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (p_cnt == 0U) {
        return KIRA_SECCOMP_OK;
    }

    for (i = 0U; i < p_cnt; ++i) {
        if (primary[i].sid_hash != 0ULL) {
            pass1 |= primary[i].access_mask;
        }
    }
    if (!token_is_restricted) {
        *out_mask = pass1;
        return KIRA_SECCOMP_OK;
    }
    if (r_cnt > 0U && restricted == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (r_cnt == 0U) {
        *out_mask = 0U;
        return KIRA_SECCOMP_OK;
    }

    for (i = 0U; i < r_cnt; ++i) {
        if (restricted[i].sid_hash == 0ULL) {
            continue;
        }
        for (j = 0U; j < p_cnt; ++j) {
            if (primary[j].sid_hash == restricted[i].sid_hash) {
                pass2 |= (primary[j].access_mask & restricted[i].access_mask);
                break;
            }
        }
    }
    *out_mask = pass1 & pass2;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract: kira_seccomp_l3_arena_free
 *   requires:   arena == NULL or points to kira_seccomp_l3_arena_t
 *   ensures:    releases arena->buf via kira_huge_free and zeroes *arena
 *   terminates: always (O(1))
 *   effects:    unmaps/frees arena->buf and zeroes *arena if non-NULL
 */
static void kira_seccomp_l3_arena_free(kira_seccomp_l3_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_seccomp_l3_arena_init
 *   requires:   arena != NULL; primary/restricted readable per counts
 *   ensures:    on KIRA_SECCOMP_OK, arena->buf is >= 2 MiB (no 4 MiB cap), carries
 *               validated dual-pass RestrictedSids intersection, and seeds digest chain
 *   terminates: always (O(p_cnt * r_cnt))
 *   effects:    allocates hugepage/heap memory in arena->buf and initializes *arena
 */
static int kira_seccomp_l3_arena_init(kira_seccomp_l3_arena_t *arena,
                                      size_t arena_bytes,
                                      const kira_seccomp_sid_entry_t *primary,
                                      uint32_t p_cnt,
                                      const kira_seccomp_sid_entry_t *restricted,
                                      uint32_t r_cnt,
                                      bool token_is_restricted) {
    uint32_t eff_mask = 0U;
    size_t alloc_bytes;
    size_t total_len;
    size_t hdr_bytes;
    size_t sids_bytes;
    size_t digests_off;
    uint8_t *base;
    int rc;

    if (arena == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));

    rc = kira_seccomp_l3_dual_pass_intersect(primary, p_cnt, restricted, r_cnt,
                                             token_is_restricted, &eff_mask);
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }

    alloc_bytes = (arena_bytes < KIRA_HUGEPAGE_SIZE)
                      ? KIRA_HUGEPAGE_SIZE
                      : arena_bytes;
    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf)) {
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, alloc_bytes)) {
        kira_seccomp_l3_arena_free(arena);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    total_len = (arena->buf.mapped_len > 0U) ? arena->buf.mapped_len : alloc_bytes;
    hdr_bytes = align_up_pow2(sizeof(kira_seccomp_contract_hdr_t), 16U);
    sids_bytes = (size_t)KIRA_SECCOMP_L3_MAX_SIDS * sizeof(kira_seccomp_sid_entry_t);
    if (hdr_bytes == 0U || total_len < hdr_bytes + 2U * sids_bytes) {
        kira_seccomp_l3_arena_free(arena);
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    digests_off = align_up_pow2(hdr_bytes + 2U * sids_bytes, 16U);
    if (digests_off == 0U || digests_off >= total_len) {
        kira_seccomp_l3_arena_free(arena);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    base = (uint8_t *)arena->buf.ptr;
    arena->hdr        = (kira_seccomp_contract_hdr_t *)base;
    arena->primary    = (kira_seccomp_sid_entry_t *)(base + hdr_bytes);
    arena->restricted = (kira_seccomp_sid_entry_t *)(base + hdr_bytes + sids_bytes);
    arena->digests    = (kira_seccomp_rule_digest_t *)(base + digests_off);
    arena->digest_cap = (total_len - digests_off) / sizeof(kira_seccomp_rule_digest_t);
    if (arena->digest_cap == 0U) {
        kira_seccomp_l3_arena_free(arena);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    if (p_cnt > 0U && primary != NULL) {
        memcpy(arena->primary, primary, (size_t)p_cnt * sizeof(kira_seccomp_sid_entry_t));
    }
    if (r_cnt > 0U && restricted != NULL) {
        memcpy(arena->restricted, restricted, (size_t)r_cnt * sizeof(kira_seccomp_sid_entry_t));
    }

    arena->hdr->magic               = KIRA_SECCOMP_L3_ARENA_MAGIC;
    arena->hdr->primary_count       = p_cnt;
    arena->hdr->restricted_count    = r_cnt;
    arena->hdr->effective_mask      = eff_mask;
    arena->hdr->token_is_restricted = token_is_restricted ? 1U : 0U;
    arena->hdr->seal_flags          = 0U;
    arena->hdr->sealed              = 0U;
    arena->hdr->digest_count        = 0U;
    arena->hdr->guard_score_i8      = 0;
    arena->hdr->chain_digest        = kira_seccomp_l3_fnv1a64_u64(
                                          14695981039346656037ULL, (uint64_t)eff_mask);
    return KIRA_SECCOMP_OK;
}

/*
 * Contract: kira_seccomp_l3_seal_tsync
 *   requires:   arena != NULL and initialized with valid arena magic
 *   ensures:    applies a monotonic thread-synced seal using LANDLOCK_RESTRICT_SELF_TSYNC
 *               when available on Linux; fails closed (KIRA_SECCOMP_ERR_INSTALL) if
 *               require_hw_tsync is true and kernel support/FD is unavailable, else
 *               engages software monotonic seal (KIRA_SECCOMP_L3_SEAL_TSYNC_SW).
 *   terminates: always (O(1) + optional syscall)
 *   effects:    may invoke landlock_restrict_self(2); updates arena->hdr seal state.
 */
static int kira_seccomp_l3_seal_tsync(kira_seccomp_l3_arena_t *arena,
                                      int ruleset_fd,
                                      bool require_hw_tsync) {
    uint32_t new_flags = KIRA_SECCOMP_L3_SEAL_MONO;

    if (arena == NULL || arena->buf.ptr == NULL || arena->hdr == NULL ||
        arena->hdr->magic != KIRA_SECCOMP_L3_ARENA_MAGIC) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    if (arena->hdr->sealed != 0U) {
        if ((arena->hdr->seal_flags & KIRA_SECCOMP_L3_SEAL_TSYNC_HW) != 0U &&
            !require_hw_tsync) {
            return KIRA_SECCOMP_ERR_INSTALL;
        }
        return KIRA_SECCOMP_OK;
    }

#if defined(__linux__) && defined(SYS_landlock_restrict_self)
    if (ruleset_fd >= 0) {
        long rc = syscall((long)SYS_landlock_restrict_self,
                          (long)ruleset_fd,
                          (unsigned long)LANDLOCK_RESTRICT_SELF_TSYNC);
        if (rc == 0L) {
            new_flags |= KIRA_SECCOMP_L3_SEAL_TSYNC_HW;
        } else if (require_hw_tsync) {
            return KIRA_SECCOMP_ERR_INSTALL;
        } else {
            new_flags |= KIRA_SECCOMP_L3_SEAL_TSYNC_SW;
        }
    } else if (require_hw_tsync) {
        return KIRA_SECCOMP_ERR_INSTALL;
    } else {
        new_flags |= KIRA_SECCOMP_L3_SEAL_TSYNC_SW;
    }
#else
    (void)ruleset_fd;
    if (require_hw_tsync) {
        return KIRA_SECCOMP_ERR_INSTALL;
    }
    new_flags |= KIRA_SECCOMP_L3_SEAL_TSYNC_SW;
#endif

    arena->hdr->seal_flags |= new_flags;
    arena->hdr->sealed      = 1U;
    arena->hdr->chain_digest = kira_seccomp_l3_fnv1a64_u64(
        arena->hdr->chain_digest, (uint64_t)arena->hdr->seal_flags);
    return KIRA_SECCOMP_OK;
}

/*
 * Contract: kira_seccomp_l3_record_rule_digest
 *   requires:   arena != NULL and initialized; out_digest may be NULL
 *   ensures:    fails closed (KIRA_SECCOMP_ERR_VERIFY) if verdict == SECCOMP_RET_ALLOW
 *               and required_mask is not a subset of effective_mask; otherwise appends
 *               a deterministic chained FNV-1a-64 digest record into the 2 MiB arena.
 *   terminates: always (O(1))
 *   effects:    appends to arena->digests and updates header chain_digest/guard_score_i8.
 */
static int kira_seccomp_l3_record_rule_digest(kira_seccomp_l3_arena_t *arena,
                                              int32_t syscall_nr,
                                              uint32_t verdict,
                                              uint32_t required_mask,
                                              int8_t anomaly_score,
                                              uint64_t *out_digest) {
    uint64_t h;
    int8_t clamped_score;
    kira_seccomp_rule_digest_t *rec;

    if (out_digest != NULL) {
        *out_digest = 0ULL;
    }
    if (arena == NULL || arena->buf.ptr == NULL || arena->hdr == NULL ||
        arena->digests == NULL ||
        arena->hdr->magic != KIRA_SECCOMP_L3_ARENA_MAGIC) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (arena->buf.mapped_len > 0U) {
        const size_t hdr_bytes = align_up_pow2(sizeof(kira_seccomp_contract_hdr_t), 16U);
        const size_t sids_bytes = (size_t)KIRA_SECCOMP_L3_MAX_SIDS * sizeof(kira_seccomp_sid_entry_t);
        const size_t digests_off = align_up_pow2(hdr_bytes + 2U * sids_bytes, 16U);
        if (!kira_huge_truss_range_valid(arena->buf.ptr, arena->buf.mapped_len) ||
            hdr_bytes == 0U || digests_off == 0U || digests_off >= arena->buf.mapped_len ||
            arena->hdr != (const kira_seccomp_contract_hdr_t *)arena->buf.ptr ||
            arena->digests != (const kira_seccomp_rule_digest_t *)((const uint8_t *)arena->buf.ptr + digests_off) ||
            arena->digest_cap > (arena->buf.mapped_len - digests_off) / sizeof(kira_seccomp_rule_digest_t)) {
            return KIRA_SECCOMP_ERR_ARGS;
        }
    }
    if (!seccomp_ret_action_is_valid(verdict)) {
        return KIRA_SECCOMP_ERR_VERIFY;
    }
    if ((verdict & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ALLOW &&
        (arena->hdr->effective_mask & required_mask) != required_mask) {
        return KIRA_SECCOMP_ERR_VERIFY;
    }
    if (arena->hdr->digest_count == UINT32_MAX ||
        (size_t)arena->hdr->digest_count >= arena->digest_cap) {
        return KIRA_SECCOMP_ERR_FULL;
    }

    clamped_score = clamp_score_i8((int32_t)anomaly_score);

    h = arena->hdr->chain_digest;
    h = kira_seccomp_l3_fnv1a64_u64(h, (uint64_t)(uint32_t)syscall_nr);
    h = kira_seccomp_l3_fnv1a64_u64(h, (uint64_t)verdict);
    h = kira_seccomp_l3_fnv1a64_u64(h, (uint64_t)required_mask);
    h = kira_seccomp_l3_fnv1a64_u64(h, (uint64_t)arena->hdr->effective_mask);
    h = kira_seccomp_l3_fnv1a64_u64(h, (uint64_t)arena->hdr->seal_flags);
    h = kira_seccomp_l3_fnv1a64_u64(h, (uint64_t)(uint8_t)clamped_score);

    rec = &arena->digests[arena->hdr->digest_count];
    rec->syscall_nr     = syscall_nr;
    rec->verdict        = verdict;
    rec->required_mask  = required_mask;
    rec->effective_mask = arena->hdr->effective_mask;
    rec->anomaly_score  = clamped_score;
    rec->reserved[0]    = 0U;
    rec->reserved[1]    = 0U;
    rec->reserved[2]    = 0U;
    rec->seal_flags     = arena->hdr->seal_flags;
    rec->digest         = h;

    arena->hdr->digest_count++;
    arena->hdr->chain_digest = h;
    if (clamped_score > arena->hdr->guard_score_i8) {
        arena->hdr->guard_score_i8 = clamped_score;
    }
    if (out_digest != NULL) {
        *out_digest = h;
    }
    return KIRA_SECCOMP_OK;
}

/* -------------------------------------------------------------------------
 * 2 MiB MADV_HUGEPAGE BPF filter staging & zero-float INT8 LSM anomaly guard
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   insns readable for insn_count elements; out_buf != NULL; out_fprog != NULL
 *   ensures:    on KIRA_SECCOMP_OK, *out_buf holds a >= 2 MiB (no 4 MiB cap) MADV_HUGEPAGE-backed
 *               copy of insns (1 <= insn_count <= BPF_MAXINSNS) via kira_huge_alloc_tier and
 *               *out_fprog points into out_buf->ptr; fails closed and zeroes outputs on invalid
 *               args, overflow, or allocation failure
 *   terminates: always (O(insn_count))
 *   effects:    allocates backing storage in *out_buf and writes *out_fprog
 */
static int kira_seccomp_stage_fprog_2m(const struct sock_filter *insns,
                                       size_t insn_count,
                                       size_t min_stage_bytes,
                                       kira_huge_buf_t *out_buf,
                                       struct sock_fprog *out_fprog) {
    if (out_buf != NULL) {
        out_buf->ptr = NULL;
        out_buf->mapped_len = 0U;
        out_buf->hugepage_hint = false;
    }
    if (out_fprog != NULL) {
        out_fprog->len = 0U;
        out_fprog->filter = NULL;
    }
    if (insns == NULL || out_buf == NULL || out_fprog == NULL ||
        insn_count == 0U || insn_count > (size_t)BPF_MAXINSNS ||
        insn_count > (size_t)UINT16_MAX) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (insn_count > SIZE_MAX / sizeof(struct sock_filter)) {
        return KIRA_SECCOMP_ERR_ARGS;
    }

    const size_t payload_bytes = insn_count * sizeof(struct sock_filter);
    size_t stage_bytes = (min_stage_bytes > payload_bytes)
                             ? min_stage_bytes
                             : payload_bytes;
    if (stage_bytes < KIRA_HUGEPAGE_SIZE) {
        stage_bytes = KIRA_HUGEPAGE_SIZE;
    }

    if (!kira_huge_alloc_tier(stage_bytes, KIRA_HUGE_TIER_2M, true, out_buf)) {
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(out_buf, stage_bytes)) {
        kira_huge_free(out_buf);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    memcpy(out_buf->ptr, insns, payload_bytes);
    out_fprog->len = (unsigned short)insn_count;
    out_fprog->filter = (struct sock_filter *)out_buf->ptr;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns 127 (fail-closed) if filter_len is 0 or exceeds BPF_MAXINSNS,
 *               or if blocked_syscalls > total_syscalls; otherwise returns a zero-float
 *               risk score in [0..126] reflecting blocked-syscall spikes and
 *               execve/ptrace/io_uring anomaly counts
 *   terminates: always (O(1))
 *   effects:    none (pure)
 */
static int8_t kira_seccomp_lsm_guard_score_i8(size_t filter_len,
                                              uint32_t total_syscalls,
                                              uint32_t blocked_syscalls,
                                              uint32_t execve_anomalies,
                                              uint32_t ptrace_anomalies,
                                              uint32_t io_uring_anomalies) {
    if (filter_len == 0U || filter_len > (size_t)BPF_MAXINSNS) {
        return 127;
    }
    if (blocked_syscalls > total_syscalls) {
        return 127;
    }

    int32_t score = 0;

    if (total_syscalls > 0U && blocked_syscalls > 0U) {
        const uint64_t b100 = (uint64_t)blocked_syscalls * 100ULL;
        const uint64_t tot = (uint64_t)total_syscalls;
        if (b100 >= tot * 50ULL) {
            score += 45;
        } else if (b100 >= tot * 25ULL) {
            score += 25;
        } else if (b100 >= tot * 10ULL) {
            score += 10;
        }
    }

    uint32_t active_classes = 0U;
    if (execve_anomalies > 0U) {
        score += (execve_anomalies >= 2U) ? 45 : 25;
        active_classes++;
    }
    if (ptrace_anomalies > 0U) {
        score += (ptrace_anomalies >= 2U) ? 50 : 30;
        active_classes++;
    }
    if (io_uring_anomalies > 0U) {
        score += (io_uring_anomalies >= 2U) ? 45 : 25;
        active_classes++;
    }
    if (active_classes >= 3U) {
        score += 25;
    } else if (active_classes == 2U) {
        score += 15;
    }

    if (score < 0) {
        return 0;
    }
    if (score > 126) {
        return 126;
    }
    return (int8_t)score;
}

/* -------------------------------------------------------------------------
 * Built-in self-test (arena-backed, zero >=64 KiB stack frames)
 * ------------------------------------------------------------------------- */

/*
 * Contract:
 *   requires:   true
 *   ensures:    returns KIRA_SECCOMP_OK iff all arena, compiler, verifier, eval, madvise, uring,
 *               INT8 anomaly guard, and RestrictedSids/TSYNC/digest arena self-tests pass
 *   terminates: always
 *   effects:    temporarily allocates/frees 2 MiB+ MADV_HUGEPAGE arenas via kira_seccomp_*
 */
int kira_seccomp_selftest(void) {
    kira_seccomp_arena_t arena;
    int rc = kira_seccomp_arena_init(&arena, 0U, (uint32_t)AUDIT_ARCH_X86_64, KIRA_SECCOMP_KILL());
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    if (arena.buf.mapped_len != 0U && arena.buf.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_NOMEM;
    }

    const char *policy_txt =
        "arch x86_64\n"
        "default KILL\n"
        "allow read\n"
        "allow write\n"
        "errno(1) openat\n";
    rc = kira_seccomp_arena_parse_and_compile(&arena, policy_txt, NULL);
    if (rc != KIRA_SECCOMP_OK || arena.insn_len == 0U || arena.fprog.filter != arena.insns) {
        kira_seccomp_arena_free(&arena);
        return (rc != KIRA_SECCOMP_OK) ? rc : KIRA_SECCOMP_ERR_VERIFY;
    }

    struct seccomp_data sd;
    uint32_t ret = 0U;
    memset(&sd, 0, sizeof(sd));
    sd.arch = (uint32_t)AUDIT_ARCH_X86_64;
    sd.nr = 0; /* read */
    rc = kira_seccomp_eval(arena.insns, arena.insn_len, &sd, &ret, NULL);
    if (rc != KIRA_SECCOMP_OK || ret != SECCOMP_RET_ALLOW) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }

    sd.nr = 257; /* openat */
    rc = kira_seccomp_eval(arena.insns, arena.insn_len, &sd, &ret, NULL);
    if (rc != KIRA_SECCOMP_OK || ret != (SECCOMP_RET_ERRNO | 1U)) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    /* Verify non-x86_64 policy fails closed on symbolic x86_64 syscall names,
     * succeeds on numeric syscalls, and rejects arch directive after rules */
    size_t err_line = 0U;
    if (kira_seccomp_arena_parse_and_compile(&arena,
                                             "arch aarch64\nallow read\n",
                                             &err_line) != KIRA_SECCOMP_ERR_PARSE ||
        err_line != 2U) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_PARSE;
    }
    if (kira_seccomp_arena_parse_and_compile(&arena,
                                             "allow read\narch aarch64\n",
                                             &err_line) != KIRA_SECCOMP_ERR_PARSE ||
        err_line != 2U) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_PARSE;
    }
    if (kira_seccomp_arena_parse_and_compile(&arena,
                                             "arch aarch64\ndefault KILL\nallow 63\n",
                                             &err_line) != KIRA_SECCOMP_OK ||
        arena.policy->arch != (uint32_t)AUDIT_ARCH_AARCH64) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_PARSE;
    }
    kira_seccomp_arena_free(&arena);

    /* Verify multi-hugepage arena (6 MiB) allocation and full-capacity compilation */
    rc = kira_seccomp_arena_init(&arena, (size_t)6U * 1024U * 1024U,
                                     (uint32_t)AUDIT_ARCH_X86_64, KIRA_SECCOMP_ALLOW());
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    if (arena.buf.mapped_len != 0U && arena.buf.mapped_len < (size_t)6U * 1024U * 1024U) {
        kira_seccomp_arena_free(&arena);
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    for (int32_t i = 0; i < (int32_t)KIRA_SECCOMP_MAX_RULES; ++i) {
        rc = kira_seccomp_policy_add_rule(arena.policy, i, KIRA_SECCOMP_ERRNO((uint16_t)(i + 1)));
        if (rc != KIRA_SECCOMP_OK) {
            kira_seccomp_arena_free(&arena);
            return rc;
        }
    }
    rc = kira_seccomp_arena_compile(&arena);
    if (rc != KIRA_SECCOMP_OK || arena.insn_len < 512U) {
        kira_seccomp_arena_free(&arena);
        return (rc != KIRA_SECCOMP_OK) ? rc : KIRA_SECCOMP_ERR_VERIFY;
    }
    kira_seccomp_arena_free(&arena);

    /* Verify 0-float INT8 LSM/syscall anomaly guard & sequence escalations */
    if (kira_seccomp_syscall_anomaly_score_i8(NULL) != 127) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    memset(&sd, 0, sizeof(sd));
    sd.arch = (uint32_t)AUDIT_ARCH_X86_64;
    sd.nr = 0; /* read */
    if (kira_seccomp_syscall_anomaly_score_i8(&sd) != 0) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 246; /* kexec_load */
    if (kira_seccomp_syscall_anomaly_score_i8(&sd) < 50) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 323; /* userfaultfd */
    if (kira_seccomp_syscall_anomaly_score_i8(&sd) < 40) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 425; /* io_uring_setup */
    if (kira_seccomp_syscall_anomaly_score_i8(&sd) < 40) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Verify benign read keeps recurrent state clean and scores 0 */
    kira_seccomp_anomaly_guard_t guard;
    kira_seccomp_anomaly_guard_init(&guard);
    sd.nr = 0; /* read */
    if (kira_seccomp_anomaly_guard_step(&guard, &sd) != 0) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Sequence 1: mount -> pivot_root (also verifies non-zero h[16] recurrent state) */
    kira_seccomp_anomaly_guard_init(&guard);
    sd.nr = 165; /* mount */
    int8_t s_mount = kira_seccomp_anomaly_guard_step(&guard, &sd);
    sd.nr = 155; /* pivot_root */
    int8_t s_pivot = kira_seccomp_anomaly_guard_step(&guard, &sd);
    if (s_mount < 40 || s_pivot < 80 || guard.h[0] <= 0 || guard.h[7] <= 0) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Sequence 2: bpf -> ptrace -> execve */
    kira_seccomp_anomaly_guard_init(&guard);
    sd.nr = 321; /* bpf */
    (void)kira_seccomp_anomaly_guard_step(&guard, &sd);
    sd.nr = 101; /* ptrace */
    int8_t s_ptrace = kira_seccomp_anomaly_guard_step(&guard, &sd);
    sd.nr = 59; /* execve */
    int8_t s_exec = kira_seccomp_anomaly_guard_step(&guard, &sd);
    if (s_ptrace < 80 || s_exec < 75 || guard.peak_score < 80) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Sequence 3: io_uring_setup -> io_uring_enter */
    kira_seccomp_anomaly_guard_init(&guard);
    sd.nr = 425; /* io_uring_setup */
    (void)kira_seccomp_anomaly_guard_step(&guard, &sd);
    sd.nr = 426; /* io_uring_enter */
    if (kira_seccomp_anomaly_guard_step(&guard, &sd) < 80) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Sequence 4: userfaultfd -> mprotect(RWX) */
    kira_seccomp_anomaly_guard_init(&guard);
    sd.nr = 323; /* userfaultfd */
    (void)kira_seccomp_anomaly_guard_step(&guard, &sd);
    sd.nr = 10; /* mprotect */
    sd.args[2] = 0x6ULL; /* PROT_WRITE | PROT_EXEC */
    if (kira_seccomp_anomaly_guard_step(&guard, &sd) < 75) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Profile gating for io_uring/ptrace/bpf/mount/userns */
    kira_seccomp_arena_t prof_arena;
    rc = kira_seccomp_build_profile_bpf("strict", &prof_arena);
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    /* Strict profile: io_uring_setup -> ENOSYS, ptrace/bpf/mount/unshare -> KILL */
    sd = (struct seccomp_data){ .arch = (uint32_t)AUDIT_ARCH_X86_64, .nr = 425 };
    if (kira_seccomp_eval(prof_arena.insns, prof_arena.insn_len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != (SECCOMP_RET_ERRNO | (uint32_t)ENOSYS)) {
        kira_seccomp_arena_free(&prof_arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 101; /* ptrace */
    if (kira_seccomp_eval(prof_arena.insns, prof_arena.insn_len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        kira_seccomp_arena_free(&prof_arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 321; /* bpf */
    if (kira_seccomp_eval(prof_arena.insns, prof_arena.insn_len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        kira_seccomp_arena_free(&prof_arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 165; /* mount */
    if (kira_seccomp_eval(prof_arena.insns, prof_arena.insn_len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        kira_seccomp_arena_free(&prof_arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.nr = 56; /* clone(CLONE_NEWUSER) */
    sd.args[0] = KIRA_CLONE_NEWUSER;
    if (kira_seccomp_eval(prof_arena.insns, prof_arena.insn_len, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        kira_seccomp_arena_free(&prof_arena);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    kira_seccomp_arena_free(&prof_arena);

    /* 2 MiB+ MADV_HUGEPAGE multi-hugepage audit arena (6 MiB) */
    kira_seccomp_audit_arena_t audit;
    rc = kira_seccomp_audit_arena_init(&audit, (size_t)6U * 1024U * 1024U);
    if (rc != KIRA_SECCOMP_OK) {
        return rc;
    }
    if (audit.buf.mapped_len != 0U && audit.buf.mapped_len < (size_t)6U * 1024U * 1024U) {
        kira_seccomp_audit_arena_free(&audit);
        return KIRA_SECCOMP_ERR_NOMEM;
    }
    kira_seccomp_anomaly_guard_init(&guard);
    sd = (struct seccomp_data){ .arch = (uint32_t)AUDIT_ARCH_X86_64, .nr = 272 }; /* unshare */
    int8_t s_userns = kira_seccomp_anomaly_guard_step(&guard, &sd);
    rc = kira_seccomp_audit_arena_record(&audit, &sd, SECCOMP_RET_KILL_PROCESS,
                                         s_userns, KIRA_SECCOMP_PROFILE_STRICT, guard.phases);
    kira_seccomp_audit_record_t rec;
    if (rc != KIRA_SECCOMP_OK ||
        kira_seccomp_audit_arena_get(&audit, 0U, &rec) != KIRA_SECCOMP_OK ||
        rec.nr != 272 || rec.anomaly_score < 40 ||
        kira_seccomp_audit_arena_get(&audit, 1U, &rec) != KIRA_SECCOMP_ERR_ARGS) {
        kira_seccomp_audit_arena_free(&audit);
        return KIRA_SECCOMP_ERR_EVAL;
    }
    kira_seccomp_audit_arena_free(&audit);

    /* Negative & regression checks: NULL/invalid args, fail-closed verifier, madvise BPF, disasm */
    if (kira_seccomp_policy_init(NULL, 0U, KIRA_SECCOMP_KILL()) != KIRA_SECCOMP_ERR_ARGS) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (kira_seccomp_eval(NULL, 1U, &sd, &ret, NULL) != KIRA_SECCOMP_ERR_ARGS ||
        kira_seccomp_anomaly_guard_step(NULL, &sd) != 127 ||
        kira_seccomp_anomaly_guard_step(&guard, NULL) != 127) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd = (struct seccomp_data){ .arch = (uint32_t)AUDIT_ARCH_X86_64, .nr = -1 };
    if (kira_seccomp_syscall_anomaly_score_i8(&sd) < 50) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    struct sock_filter madv_insns[16];
    size_t madv_count = 0U;
    if (kira_seccomp_build_madvise_bpf(madv_insns, 16U, &madv_count) != KIRA_SECCOMP_OK ||
        madv_count != 16U) {
        return KIRA_SECCOMP_ERR_VERIFY;
    }
    sd = (struct seccomp_data){ .arch = (uint32_t)AUDIT_ARCH_X86_64, .nr = __NR_madvise };
    sd.args[2] = 100ULL; /* MADV_HWPOISON -> must fail closed */
    if (kira_seccomp_eval(madv_insns, madv_count, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_KILL_PROCESS) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    sd.args[2] = 102ULL; /* MADV_GUARD_INSTALL -> allowed */
    if (kira_seccomp_eval(madv_insns, madv_count, &sd, &ret, NULL) != KIRA_SECCOMP_OK ||
        ret != SECCOMP_RET_ALLOW) {
        return KIRA_SECCOMP_ERR_EVAL;
    }
    if (filter_cost_risk_i8(NULL, 16U) != 127 ||
        filter_cost_risk_i8(madv_insns, 0U) != 127 ||
        filter_cost_risk_i8(madv_insns, madv_count) != 0) {
        return KIRA_SECCOMP_ERR_EVAL;
    }

    /* Verifier must reject x86_64 filter lacking x32 ABI check before ALLOW */
    static const struct sock_filter bad_no_x32[4] = {
        { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0U, 0U, (uint32_t)offsetof(struct seccomp_data, arch) },
        { (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 1U, 0U, (uint32_t)AUDIT_ARCH_X86_64 },
        { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_KILL_PROCESS },
        { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_ALLOW }
    };
    if (kira_seccomp_verify_filter(bad_no_x32, 4U, (uint32_t)AUDIT_ARCH_X86_64, NULL) != KIRA_SECCOMP_ERR_VERIFY) {
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    /* Verifier must reject x86_64 filter that masks __X32_SYSCALL_BIT without branching to reject */
    static const struct sock_filter bad_unbranched_x32[6] = {
        { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0U, 0U, (uint32_t)offsetof(struct seccomp_data, arch) },
        { (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 1U, 0U, (uint32_t)AUDIT_ARCH_X86_64 },
        { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_KILL_PROCESS },
        { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0U, 0U, (uint32_t)offsetof(struct seccomp_data, nr) },
        { (uint16_t)(BPF_ALU | BPF_AND | BPF_K), 0U, 0U, (uint32_t)__X32_SYSCALL_BIT },
        { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_ALLOW }
    };
    if (kira_seccomp_verify_filter(bad_unbranched_x32, 6U, (uint32_t)AUDIT_ARCH_X86_64, NULL) != KIRA_SECCOMP_ERR_VERIFY) {
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    /* Verifier must reject unknown/reserved SECCOMP_RET_* action bits */
    static const struct sock_filter bad_ret_action[5] = {
        { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0U, 0U, (uint32_t)offsetof(struct seccomp_data, arch) },
        { (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 1U, 0U, (uint32_t)AUDIT_ARCH_X86_64 },
        { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_KILL_PROCESS },
        { (uint16_t)(BPF_ALU | BPF_AND | BPF_K), 0U, 0U, (uint32_t)__X32_SYSCALL_BIT },
        { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, 0xDEAD0000U }
    };
    size_t bad_pc = 0U;
    if (kira_seccomp_verify_filter(bad_ret_action, 5U, (uint32_t)AUDIT_ARCH_X86_64, &bad_pc) != KIRA_SECCOMP_ERR_VERIFY ||
        bad_pc != 4U) {
        return KIRA_SECCOMP_ERR_VERIFY;
    }

    char tiny_disasm[4];
    if (kira_seccomp_disasm(madv_insns, madv_count, tiny_disasm, sizeof(tiny_disasm)) != KIRA_SECCOMP_ERR_BUFSIZE) {
        return KIRA_SECCOMP_ERR_BUFSIZE;
    }

    /* 2 MiB+ HugePage RestrictedSids intersection, monotonic TSYNC seal,
     * and replayable syscall rule contract digests (no 4 MiB cap). */
    {
        static const kira_seccomp_sid_entry_t k_primary[] = {
            { 0x1111ULL, KIRA_SECCOMP_L3_PERM_SYSCALL | KIRA_SECCOMP_L3_PERM_IO |
                         KIRA_SECCOMP_L3_PERM_MEM | KIRA_SECCOMP_L3_PERM_ADMIN, 0U },
            { 0x2222ULL, KIRA_SECCOMP_L3_PERM_NET, 0U }
        };
        static const kira_seccomp_sid_entry_t k_restricted[] = {
            { 0x1111ULL, KIRA_SECCOMP_L3_PERM_SYSCALL | KIRA_SECCOMP_L3_PERM_IO, 0U }
        };
        static const kira_seccomp_sid_entry_t k_disjoint[] = {
            { 0x9999ULL, KIRA_SECCOMP_L3_PERM_IO, 0U }
        };
        kira_seccomp_l3_arena_t l3_arena;
        uint32_t eff = 0U;
        uint64_t d1 = 0ULL;
        uint64_t d2 = 0ULL;

        if (kira_seccomp_l3_dual_pass_intersect(k_primary, 2U, k_restricted, 1U,
                                                true, &eff) != KIRA_SECCOMP_OK ||
            eff != (KIRA_SECCOMP_L3_PERM_SYSCALL | KIRA_SECCOMP_L3_PERM_IO)) {
            return KIRA_SECCOMP_ERR_VERIFY;
        }
        if (kira_seccomp_l3_dual_pass_intersect(k_primary, 2U, k_disjoint, 1U,
                                                true, &eff) != KIRA_SECCOMP_OK ||
            eff != 0U) {
            return KIRA_SECCOMP_ERR_VERIFY;
        }
        if (kira_seccomp_l3_dual_pass_intersect(k_primary, 2U, NULL, 0U,
                                                true, &eff) != KIRA_SECCOMP_OK ||
            eff != 0U) {
            return KIRA_SECCOMP_ERR_VERIFY;
        }

        rc = kira_seccomp_l3_arena_init(&l3_arena, (size_t)6U * 1024U * 1024U,
                                        k_primary, 2U, k_restricted, 1U, true);
        if (rc != KIRA_SECCOMP_OK) {
            return rc;
        }
        if (l3_arena.buf.mapped_len != 0U &&
            l3_arena.buf.mapped_len < (size_t)6U * 1024U * 1024U) {
            kira_seccomp_l3_arena_free(&l3_arena);
            return KIRA_SECCOMP_ERR_NOMEM;
        }

        /* Require hardware TSYNC with invalid FD must fail closed */
        if (kira_seccomp_l3_seal_tsync(&l3_arena, -1, true) != KIRA_SECCOMP_ERR_INSTALL ||
            l3_arena.hdr->sealed != 0U) {
            kira_seccomp_l3_arena_free(&l3_arena);
            return KIRA_SECCOMP_ERR_INSTALL;
        }

        /* Fallback monotonic software seal succeeds and is idempotent */
        if (kira_seccomp_l3_seal_tsync(&l3_arena, -1, false) != KIRA_SECCOMP_OK ||
            l3_arena.hdr->sealed != 1U ||
            (l3_arena.hdr->seal_flags & (KIRA_SECCOMP_L3_SEAL_MONO | KIRA_SECCOMP_L3_SEAL_TSYNC_SW)) !=
                (KIRA_SECCOMP_L3_SEAL_MONO | KIRA_SECCOMP_L3_SEAL_TSYNC_SW) ||
            kira_seccomp_l3_seal_tsync(&l3_arena, -1, false) != KIRA_SECCOMP_OK) {
            kira_seccomp_l3_arena_free(&l3_arena);
            return KIRA_SECCOMP_ERR_INSTALL;
        }

        /* Unauthorized ALLOW (ADMIN/NET dropped by RestrictedSids) must fail closed */
        if (kira_seccomp_l3_record_rule_digest(&l3_arena, 165, SECCOMP_RET_ALLOW,
                                               KIRA_SECCOMP_L3_PERM_ADMIN, 40, &d1) !=
            KIRA_SECCOMP_ERR_VERIFY) {
            kira_seccomp_l3_arena_free(&l3_arena);
            return KIRA_SECCOMP_ERR_VERIFY;
        }

        /* Authorized ALLOW + denied KILL record chained contract digests */
        if (kira_seccomp_l3_record_rule_digest(&l3_arena, 0, SECCOMP_RET_ALLOW,
                                               KIRA_SECCOMP_L3_PERM_SYSCALL |
                                               KIRA_SECCOMP_L3_PERM_IO,
                                               0, &d1) != KIRA_SECCOMP_OK ||
            kira_seccomp_l3_record_rule_digest(&l3_arena, 165, SECCOMP_RET_KILL_PROCESS,
                                               KIRA_SECCOMP_L3_PERM_ADMIN,
                                               85, &d2) != KIRA_SECCOMP_OK ||
            l3_arena.hdr->digest_count != 2U || d1 == 0ULL || d2 == d1 ||
            l3_arena.digests[1].digest != d2 ||
            l3_arena.hdr->chain_digest != d2 ||
            l3_arena.hdr->guard_score_i8 != 85) {
            kira_seccomp_l3_arena_free(&l3_arena);
            return KIRA_SECCOMP_ERR_EVAL;
        }

        kira_seccomp_l3_arena_free(&l3_arena);
        if (l3_arena.buf.ptr != NULL) {
            return KIRA_SECCOMP_ERR_EVAL;
        }
        /* NULL backing pointer must fail closed on seal & rule digest */
        if (kira_seccomp_l3_seal_tsync(&l3_arena, -1, false) != KIRA_SECCOMP_ERR_ARGS ||
            kira_seccomp_l3_record_rule_digest(&l3_arena, 0, SECCOMP_RET_KILL_PROCESS,
                                               0U, 0, &d1) != KIRA_SECCOMP_ERR_ARGS) {
            return KIRA_SECCOMP_ERR_ARGS;
        }
    }

    /* Verify extended disassembler coverage (JGE, JSET, JA, TRACE, RET A) */
    {
        static const struct sock_filter ext_insns[5] = {
            { (uint16_t)(BPF_JMP | BPF_JGE | BPF_K), 1U, 0U, (uint32_t)__X32_SYSCALL_BIT },
            { (uint16_t)(BPF_JMP | BPF_JSET | BPF_K), 0U, 1U, 0x10U },
            { (uint16_t)(BPF_JMP | BPF_JA), 0U, 0U, 0U },
            { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_TRACE | 42U },
            { (uint16_t)(BPF_RET | BPF_A), 0U, 0U, 0U }
        };
        char dis_buf[512];
        if (kira_seccomp_disasm(ext_insns, 5U, dis_buf, sizeof(dis_buf)) != KIRA_SECCOMP_OK ||
            strstr(dis_buf, "JGE") == NULL ||
            strstr(dis_buf, "JSET") == NULL ||
            strstr(dis_buf, "JA ") == NULL ||
            strstr(dis_buf, "TRACE(42)") == NULL ||
            strstr(dis_buf, "RET A") == NULL) {
            return KIRA_SECCOMP_ERR_EVAL;
        }
    }

    /* Verify tampered arena insn_cap exceeding mapped_len fails closed */
    {
        kira_seccomp_arena_t bad_arena;
        if (kira_seccomp_arena_init(&bad_arena, 0U, (uint32_t)AUDIT_ARCH_X86_64,
                                    KIRA_SECCOMP_KILL()) != KIRA_SECCOMP_OK) {
            return KIRA_SECCOMP_ERR_NOMEM;
        }
        if (bad_arena.buf.mapped_len > 0U) {
            struct sock_filter *orig_insns = bad_arena.insns;
            bad_arena.insn_cap += 1U;
            if (kira_seccomp_arena_compile(&bad_arena) != KIRA_SECCOMP_ERR_ARGS) {
                kira_seccomp_arena_free(&bad_arena);
                return KIRA_SECCOMP_ERR_VERIFY;
            }
            bad_arena.insn_cap -= 1U;
            bad_arena.insns = orig_insns + 1;
            if (kira_seccomp_arena_compile(&bad_arena) != KIRA_SECCOMP_ERR_ARGS) {
                bad_arena.insns = orig_insns;
                kira_seccomp_arena_free(&bad_arena);
                return KIRA_SECCOMP_ERR_VERIFY;
            }
            bad_arena.insns = orig_insns;
        }
        kira_seccomp_arena_free(&bad_arena);
    }

    /* Verifier must reject non-zero SECCOMP_RET_DATA bits on non-parameterized actions */
    {
        static const struct sock_filter bad_ret_data[7] = {
            { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0U, 0U, (uint32_t)offsetof(struct seccomp_data, arch) },
            { (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 1U, 0U, (uint32_t)AUDIT_ARCH_X86_64 },
            { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_KILL_PROCESS },
            { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0U, 0U, (uint32_t)offsetof(struct seccomp_data, nr) },
            { (uint16_t)(BPF_JMP | BPF_JGE | BPF_K), 1U, 0U, (uint32_t)__X32_SYSCALL_BIT },
            { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_ALLOW | 0x0001U },
            { (uint16_t)(BPF_RET | BPF_K), 0U, 0U, SECCOMP_RET_KILL_PROCESS }
        };
        size_t err_pc = 0U;
        if (kira_seccomp_verify_filter(bad_ret_data, 7U, (uint32_t)AUDIT_ARCH_X86_64, &err_pc) !=
                KIRA_SECCOMP_ERR_VERIFY ||
            err_pc != 5U) {
            return KIRA_SECCOMP_ERR_VERIFY;
        }
    }

    /* Verify tampered audit arena records pointer fails closed on record and get */
    {
        kira_seccomp_audit_arena_t bad_audit;
        kira_seccomp_audit_record_t tmp_rec;
        if (kira_seccomp_audit_arena_init(&bad_audit, 0U) != KIRA_SECCOMP_OK) {
            return KIRA_SECCOMP_ERR_NOMEM;
        }
        if (bad_audit.buf.mapped_len > 0U) {
            kira_seccomp_audit_record_t *orig_records = bad_audit.records;
            bad_audit.records = orig_records + 1;
            if (kira_seccomp_audit_arena_record(&bad_audit, &sd, SECCOMP_RET_KILL_PROCESS,
                                                0, KIRA_SECCOMP_PROFILE_STRICT, 0U) !=
                    KIRA_SECCOMP_ERR_ARGS ||
                kira_seccomp_audit_arena_get(&bad_audit, 0U, &tmp_rec) !=
                    KIRA_SECCOMP_ERR_ARGS) {
                bad_audit.records = orig_records;
                kira_seccomp_audit_arena_free(&bad_audit);
                return KIRA_SECCOMP_ERR_VERIFY;
            }
            bad_audit.records = orig_records;
        }
        kira_seccomp_audit_arena_free(&bad_audit);
    }

    /* Verify 2 MiB+ MADV_HUGEPAGE BPF filter staging (no 4 MiB cap) and INT8 LSM guard */
    {
        kira_huge_buf_t staged_buf;
        struct sock_fprog staged_fprog;
        const size_t six_mib = (size_t)6U * 1024U * 1024U;
        if (kira_seccomp_stage_fprog_2m(NULL, madv_count, 0U, &staged_buf, &staged_fprog) !=
                KIRA_SECCOMP_ERR_ARGS ||
            kira_seccomp_stage_fprog_2m(madv_insns, 0U, 0U, &staged_buf, &staged_fprog) !=
                KIRA_SECCOMP_ERR_ARGS ||
            kira_seccomp_stage_fprog_2m(madv_insns, (size_t)UINT16_MAX + 1U, 0U,
                                        &staged_buf, &staged_fprog) !=
                KIRA_SECCOMP_ERR_ARGS) {
            return KIRA_SECCOMP_ERR_ARGS;
        }
        if (kira_seccomp_stage_fprog_2m(madv_insns, madv_count, six_mib,
                                        &staged_buf, &staged_fprog) != KIRA_SECCOMP_OK) {
            return KIRA_SECCOMP_ERR_NOMEM;
        }
        if (staged_fprog.len != (unsigned short)madv_count ||
            staged_fprog.filter != (struct sock_filter *)staged_buf.ptr ||
            (staged_buf.mapped_len != 0U && staged_buf.mapped_len < six_mib) ||
            memcmp(staged_fprog.filter, madv_insns,
                   madv_count * sizeof(struct sock_filter)) != 0) {
            kira_huge_free(&staged_buf);
            return KIRA_SECCOMP_ERR_VERIFY;
        }
        kira_huge_free(&staged_buf);

        if (kira_seccomp_lsm_guard_score_i8(0U, 10U, 0U, 0U, 0U, 0U) != 127 ||
            kira_seccomp_lsm_guard_score_i8((size_t)BPF_MAXINSNS + 1U, 10U, 0U, 0U, 0U, 0U) != 127 ||
            kira_seccomp_lsm_guard_score_i8(16U, 5U, 6U, 0U, 0U, 0U) != 127 ||
            kira_seccomp_lsm_guard_score_i8(16U, 100U, 0U, 0U, 0U, 0U) != 0) {
            return KIRA_SECCOMP_ERR_EVAL;
        }
        int8_t spike_score = kira_seccomp_lsm_guard_score_i8(16U, 100U, 60U, 0U, 0U, 0U);
        int8_t multi_score = kira_seccomp_lsm_guard_score_i8(16U, 100U, 30U, 1U, 1U, 1U);
        if (spike_score < 40 || spike_score > 126 ||
            multi_score < 100 || multi_score > 126) {
            return KIRA_SECCOMP_ERR_EVAL;
        }
    }

    return KIRA_SECCOMP_OK;
}
