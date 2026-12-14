/*
 * KiraOS v2.0.0 Declarative Seccomp-BPF Policy Bytecode Compiler
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 */

#include "kira_seccomp.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>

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
 *   requires:   a and b are NULL or NUL-terminated strings
 *   ensures:    returns true iff a != NULL, b != NULL, and a equals b ASCII case-insensitively
 *   terminates: always (O(min(strlen(a), strlen(b))))
 *   effects:    none (pure)
 */
static inline unsigned char ascii_tolower(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
               ? (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'))
               : c;
}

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
    memset(policy, 0, sizeof(*policy));
    policy->arch = (arch == 0U) ? (uint32_t)AUDIT_ARCH_X86_64 : arch;
    policy->arch_mismatch_action = KIRA_SECCOMP_KILL();
    policy->default_action = default_action;
    policy->rule_count = 0U;
    return KIRA_SECCOMP_OK;
}

/*
 * Contract:
 *   requires:   policy == NULL or points to initialized kira_seccomp_policy_t
 *   ensures:    on KIRA_SECCOMP_OK, policy->arch_mismatch_action == action
 *   terminates: always (O(1))
 *   effects:    writes policy->arch_mismatch_action on success
 */
int kira_seccomp_policy_set_arch_action(kira_seccomp_policy_t *policy,
                                        kira_seccomp_action_t action) {
    if (policy == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (!action_is_valid(action)) {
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
 *   ensures:    on true, *nr_out >= 0 holds parsed numeric or x86_64 named syscall number
 *   terminates: always (O(strlen(tok)) + table lookup)
 *   effects:    writes *nr_out on true
 */
static bool parse_syscall_token(const char *tok, int32_t *nr_out) {
    if (tok == NULL || tok[0] == '\0' || nr_out == NULL) {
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
    int32_t nr = kira_seccomp_syscall_nr_x86_64(tok);
    if (nr < 0) {
        return false;
    }
    *nr_out = nr;
    return true;
}

/*
 * Contract:
 *   requires:   policy and text are NULL or valid pointers; err_line_out == NULL or writable size_t
 *   ensures:    *policy is updated atomically only on KIRA_SECCOMP_OK; on error *err_line_out is 1-based line
 *   terminates: always (O(strlen(text)))
 *   effects:    writes *policy on success or *err_line_out on parse/rule error
 */
static int parse_policy_line(const char *line_start,
                             size_t line_len,
                             bool *has_tokens,
                             uint32_t *arch_io,
                             kira_seccomp_action_t *default_io,
                             kira_seccomp_action_t *arch_act_io,
                             bool *is_rule_out,
                             int32_t *nr_out,
                             kira_seccomp_action_t *rule_act_out) {
    char buf[256];
    *has_tokens = false;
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
        if (ascii_ieq(toks[1], "x86_64") || ascii_ieq(toks[1], "AUDIT_ARCH_X86_64")) {
            *arch_io = (uint32_t)AUDIT_ARCH_X86_64;
        } else {
            uint32_t custom_arch = 0U;
            if (!parse_u32_token(toks[1], &custom_arch) || custom_arch == 0U) {
                return KIRA_SECCOMP_ERR_PARSE;
            }
            *arch_io = custom_arch;
        }
    } else if (ascii_ieq(toks[0], "default")) {
        if (!parse_action_token(toks[1], default_io)) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
    } else if (ascii_ieq(toks[0], "arch_action")) {
        if (!parse_action_token(toks[1], arch_act_io)) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
    } else {
        if (!parse_action_token(toks[0], rule_act_out) ||
            !parse_syscall_token(toks[1], nr_out)) {
            return KIRA_SECCOMP_ERR_PARSE;
        }
        *is_rule_out = true;
    }
    return KIRA_SECCOMP_OK;
}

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
        bool is_rule = false;
        int32_t nr = -1;
        kira_seccomp_action_t rule_act = KIRA_SECCOMP_KILL();
        int rc = parse_policy_line(line_start, line_len, &has_tokens,
                                   &parsed_arch, &parsed_default, &parsed_arch_act,
                                   &is_rule, &nr, &rule_act);
        if (rc != KIRA_SECCOMP_OK) {
            if (err_line_out != NULL) {
                *err_line_out = line_no;
            }
            return rc;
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
    while (*p != '\0') {
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        if (*p == '\n') {
            p++;
        }

        bool has_tokens = false;
        bool is_rule = false;
        int32_t nr = -1;
        kira_seccomp_action_t rule_act = KIRA_SECCOMP_KILL();
        uint32_t dummy_arch = parsed_arch;
        kira_seccomp_action_t dummy_def = parsed_default;
        kira_seccomp_action_t dummy_aa = parsed_arch_act;
        (void)parse_policy_line(line_start, line_len, &has_tokens,
                                &dummy_arch, &dummy_def, &dummy_aa,
                                &is_rule, &nr, &rule_act);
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
    if (em->err != KIRA_SECCOMP_OK) {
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
    if (policy == NULL || out_insns == NULL || out_len == NULL) {
        return KIRA_SECCOMP_ERR_ARGS;
    }
    if (policy->arch == 0U ||
        policy->rule_count > KIRA_SECCOMP_MAX_RULES ||
        !action_is_valid(policy->arch_mismatch_action) ||
        !action_is_valid(policy->default_action)) {
        return KIRA_SECCOMP_ERR_ARGS;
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
                pred_total += cmp_insn_count(&r->cmps[c]);
            }

            /* jf skips: predicates + RET + reload_nr */
            if (pred_total + 2U > UINT8_MAX) {
                return KIRA_SECCOMP_ERR_TOO_LARGE;
            }

            const size_t rule_start = em.len;
            const size_t reload_pc  = rule_start + pred_total + 2U;

            emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                      (uint32_t)r->syscall_nr, 0U, (uint8_t)(pred_total + 2U));

            for (size_t c = 0U; c < r->cmp_count; ++c) {
                const kira_seccomp_arg_cmp_t *cmp = &r->cmps[c];
                const uint32_t lo_off = arg_lo_offset(cmp->arg_index);
                const uint32_t hi_off = arg_hi_offset(cmp->arg_index);
                const uint32_t val_lo = (uint32_t)(cmp->value & 0xFFFFFFFFULL);
                const uint32_t val_hi = (uint32_t)(cmp->value >> 32U);

                if (cmp->op == KIRA_SECCOMP_CMP_EQ) {
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_lo, 0U, (uint8_t)(reload_pc - em.len - 1U));
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_hi, 0U, (uint8_t)(reload_pc - em.len - 1U));
                } else if (cmp->op == KIRA_SECCOMP_CMP_NE) {
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
                    /* If lo differs, NE holds -> skip hi check (2 insns) */
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_lo, 0U, 2U);
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
                    /* If hi also equals, arg == val so NE fails -> reload_nr */
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_hi, (uint8_t)(reload_pc - em.len - 1U), 0U);
                } else { /* KIRA_SECCOMP_CMP_MASKED_EQ */
                    const uint32_t mask_lo = (uint32_t)(cmp->mask & 0xFFFFFFFFULL);
                    const uint32_t mask_hi = (uint32_t)(cmp->mask >> 32U);
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
                    emit_stmt(&em, (uint16_t)(BPF_ALU | BPF_AND | BPF_K), mask_lo);
                    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K),
                              val_lo & mask_lo, 0U, (uint8_t)(reload_pc - em.len - 1U));
                    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
                    emit_stmt(&em, (uint16_t)(BPF_ALU | BPF_AND | BPF_K), mask_hi);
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

    /* 5. Self-verify generated bytecode before returning */
    int vrc = kira_seccomp_verify(out_insns, em.len, NULL);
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
            case BPF_ST:
            case BPF_STX:
                if (k >= BPF_MEMWORDS) {
                    if (err_pc_out != NULL) {
                        *err_pc_out = pc;
                    }
                    return KIRA_SECCOMP_ERR_VERIFY;
                }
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
            case BPF_JMP | BPF_JEQ | BPF_K:
                pc += 1U + (size_t)((A == k) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JEQ | BPF_X:
                pc += 1U + (size_t)((A == X) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JGT | BPF_K:
                pc += 1U + (size_t)((A > k) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JGT | BPF_X:
                pc += 1U + (size_t)((A > X) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JGE | BPF_K:
                pc += 1U + (size_t)((A >= k) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JGE | BPF_X:
                pc += 1U + (size_t)((A >= X) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JSET | BPF_K:
                pc += 1U + (size_t)(((A & k) != 0U) ? f->jt : f->jf);
                break;
            case BPF_JMP | BPF_JSET | BPF_X:
                pc += 1U + (size_t)(((A & X) != 0U) ? f->jt : f->jf);
                break;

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
        } else if (f->code == (BPF_ALU | BPF_AND | BPF_K)) {
            n = snprintf(line, sizeof(line), "%04zu: AND A &= 0x%08x\n", pc, f->k);
        } else if (f->code == (BPF_RET | BPF_K)) {
            char ret_name[32];
            format_seccomp_ret(f->k, ret_name, sizeof(ret_name));
            n = snprintf(line, sizeof(line), "%04zu: RET %s\n", pc, ret_name);
        } else {
            n = snprintf(line, sizeof(line),
                         "%04zu: OP  code=0x%04x jt=%u jf=%u k=0x%08x\n",
                         pc, (unsigned)f->code, (unsigned)f->jt, (unsigned)f->jf, f->k);
        }

        if (n < 0 || (size_t)n >= sizeof(line)) {
            return KIRA_SECCOMP_ERR_BUFSIZE;
        }
        if (pos + (size_t)n >= out_cap) {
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
        default:                               return "Unknown seccomp error";
    }
}

/* -------------------------------------------------------------------------
 * RFC-W26-T3 Q1: madvise(2) args[2] policy evaluator & BPF filter builder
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

    /* [2]  Load args[2] upper 32 bits */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), hi_off);
    /* [3]  If hi32 != 0, jump to [12] RET KILL_PROCESS */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 0U, 0U, 8U);

    /* [4]  Load args[2] lower 32 bits */
    emit_stmt(&em, (uint16_t)(BPF_LD | BPF_W | BPF_ABS), lo_off);
    /* [5..10] Allowlist: {0, 4, 8, 10, 102, 103} -> [11] RET ALLOW; else [12] RET KILL_PROCESS */
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 0U,   5U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 4U,   4U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 8U,   3U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 10U,  2U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 102U, 1U, 0U);
    emit_jump(&em, (uint16_t)(BPF_JMP | BPF_JEQ | BPF_K), 103U, 0U, 1U);

    /* [11] Allow */
    emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K), SECCOMP_RET_ALLOW);
    /* [12] Kill process */
    emit_stmt(&em, (uint16_t)(BPF_RET | BPF_K), SECCOMP_RET_KILL_PROCESS);

    if (em.err != KIRA_SECCOMP_OK) {
        return em.err;
    }

    int vrc = kira_seccomp_verify(insns, em.len, NULL);
    if (vrc != KIRA_SECCOMP_OK) {
        return vrc;
    }

    *out_count = em.len;
    return KIRA_SECCOMP_OK;
}

/* -------------------------------------------------------------------------
 * RFC-W27-T3 K1: io_uring -ENOSYS vs CVE Filter profile reconciliation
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

/* -------------------------------------------------------------------------
 * 0-float INT8 syscall-anomaly risk scorer
 * ------------------------------------------------------------------------- */

int8_t kira_seccomp_syscall_anomaly_score_i8(const struct seccomp_data *data);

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

    const int32_t nr = (int32_t)((uint32_t)data->nr & ~(uint32_t)__X32_SYSCALL_BIT);
    switch (nr) {
        case 101: /* ptrace */
        case 165: /* mount */
        case 166: /* umount2 */
        case 169: /* reboot */
        case 317: /* seccomp */
        case 321: /* bpf */
            score += 45;
            break;
        case 59:  /* execve */
        case 319: /* memfd_create */
        case 322: /* execveat */
            score += 35;
            break;
        case 10:  /* mprotect */
        case 56:  /* clone */
        case 57:  /* fork */
        case 58:  /* vfork */
        case 157: /* prctl */
        case 158: /* arch_prctl */
        case 435: /* clone3 */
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

    if (score < 0) {
        score = 0;
    } else if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}
