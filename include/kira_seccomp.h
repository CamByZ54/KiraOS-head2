#ifndef KIRA_SECCOMP_H
#define KIRA_SECCOMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#include "kira_hugepage.h"

/*
 * KiraOS v2.0.0 Declarative Seccomp-BPF Policy Bytecode Compiler
 * Pure C11, 100% self-contained, zero external libraries, zero .bss.
 *
 * Implements:
 *   - Declarative syscall policy builder & text policy DSL parser
 *     (ALLOW, ERRNO(code), KILL, KILL_THREAD, TRAP, LOG)
 *   - Mandatory architecture verification (AUDIT_ARCH_*) & x32 ABI rejection
 *   - Profile-based gating for io_uring, ptrace, bpf, mount, and userns
 *   - Optional 64-bit syscall argument predicates (EQ, NE, MASKED_EQ)
 *   - Linux <linux/filter.h> struct sock_filter cBPF bytecode compiler
 *   - 2 MiB+ MADV_HUGEPAGE (kira_huge_alloc_tier) policy, BPF, & audit arenas
 *   - Static seccomp-BPF verifier (bounds, alignment, opcodes, init-mem, arch/x32)
 *   - Built-in software cBPF interpreter evaluating bytecode against
 *     struct seccomp_data inputs
 *   - 0-float INT8 LSM/syscall anomaly guard with sequence tracking
 *   - Human-readable BPF bytecode disassembler & x86_64 syscall name table
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_SECCOMP_OK                   0
#define KIRA_SECCOMP_ERR_ARGS            -1  /* Invalid NULL pointer or parameter */
#define KIRA_SECCOMP_ERR_FULL            -2  /* Rule or predicate capacity exceeded */
#define KIRA_SECCOMP_ERR_DUPLICATE       -3  /* Duplicate unconditional syscall rule */
#define KIRA_SECCOMP_ERR_INVALID_ACTION  -4  /* Unknown action or errno > 0xFFFF */
#define KIRA_SECCOMP_ERR_INVALID_SYSCALL -5  /* Negative syscall number */
#define KIRA_SECCOMP_ERR_BUFSIZE         -6  /* Output buffer too small */
#define KIRA_SECCOMP_ERR_TOO_LARGE       -7  /* Exceeds BPF_MAXINSNS or jump range */
#define KIRA_SECCOMP_ERR_VERIFY          -8  /* Static BPF verification failure */
#define KIRA_SECCOMP_ERR_PARSE           -9  /* Declarative policy syntax error */
#define KIRA_SECCOMP_ERR_EVAL            -10 /* Software BPF VM execution fault */
#define KIRA_SECCOMP_ERR_NOMEM           -11 /* HugePage / arena allocation failure */
#define KIRA_SECCOMP_ERR_INSTALL         -12 /* Kernel seccomp/prctl install failure */

/* Static capacity limits */
#define KIRA_SECCOMP_MAX_RULES          256U
#define KIRA_SECCOMP_MAX_ARG_CMPS       4U
#define KIRA_SECCOMP_MAX_ARGS_COUNT     6U
#define KIRA_SECCOMP_SEQ_WINDOW         8U

/* Declarative action kinds */
typedef enum {
    KIRA_SECCOMP_ACT_KILL = 0,     /* SECCOMP_RET_KILL_PROCESS */
    KIRA_SECCOMP_ACT_KILL_THREAD,  /* SECCOMP_RET_KILL_THREAD  */
    KIRA_SECCOMP_ACT_TRAP,         /* SECCOMP_RET_TRAP         */
    KIRA_SECCOMP_ACT_ERRNO,        /* SECCOMP_RET_ERRNO | code */
    KIRA_SECCOMP_ACT_LOG,          /* SECCOMP_RET_LOG          */
    KIRA_SECCOMP_ACT_ALLOW         /* SECCOMP_RET_ALLOW        */
} kira_seccomp_action_kind_t;

typedef struct {
    kira_seccomp_action_kind_t kind;
    uint16_t                   data; /* errno code for ERRNO, else 0 */
} kira_seccomp_action_t;

/* Convenience constructors for declarative rules */
#define KIRA_SECCOMP_ALLOW()         ((kira_seccomp_action_t){ KIRA_SECCOMP_ACT_ALLOW, 0U })
#define KIRA_SECCOMP_KILL()          ((kira_seccomp_action_t){ KIRA_SECCOMP_ACT_KILL, 0U })
#define KIRA_SECCOMP_KILL_THREAD()   ((kira_seccomp_action_t){ KIRA_SECCOMP_ACT_KILL_THREAD, 0U })
#define KIRA_SECCOMP_TRAP()          ((kira_seccomp_action_t){ KIRA_SECCOMP_ACT_TRAP, 0U })
#define KIRA_SECCOMP_LOG()           ((kira_seccomp_action_t){ KIRA_SECCOMP_ACT_LOG, 0U })
#define KIRA_SECCOMP_ERRNO(code)     ((kira_seccomp_action_t){ KIRA_SECCOMP_ACT_ERRNO, (uint16_t)(code) })

/* Userspace notification return action (SECCOMP_RET_USER_NOTIF) */
#define KIRA_SECCOMP_ACT_USER_NOTIF  0x7fc00000U

/* 64-bit syscall argument comparison operators */
typedef enum {
    KIRA_SECCOMP_CMP_EQ = 0,        /* args[arg_index] == value */
    KIRA_SECCOMP_CMP_NE,            /* args[arg_index] != value */
    KIRA_SECCOMP_CMP_MASKED_EQ      /* (args[arg_index] & mask) == (value & mask) */
} kira_seccomp_cmp_op_t;

typedef struct {
    uint8_t               arg_index; /* 0..5 corresponding to seccomp_data.args[i] */
    kira_seccomp_cmp_op_t op;
    uint64_t              mask;      /* Used by KIRA_SECCOMP_CMP_MASKED_EQ */
    uint64_t              value;
} kira_seccomp_arg_cmp_t;

/* Single declarative syscall rule */
typedef struct {
    int32_t                syscall_nr;
    kira_seccomp_action_t  action;
    size_t                 cmp_count;
    kira_seccomp_arg_cmp_t cmps[KIRA_SECCOMP_MAX_ARG_CMPS];
} kira_seccomp_rule_t;

/* Complete declarative seccomp policy */
typedef struct {
    uint32_t              arch;                 /* Expected AUDIT_ARCH_* */
    kira_seccomp_action_t arch_mismatch_action; /* Default: KILL */
    kira_seccomp_action_t default_action;       /* Fallback if no rule matches */
    size_t                rule_count;
    kira_seccomp_rule_t   rules[KIRA_SECCOMP_MAX_RULES];
} kira_seccomp_policy_t;

/*
 * 2 MiB+ MADV_HUGEPAGE-backed policy & cBPF instruction arena.
 * Eliminates >=64 KiB stack frames when building and compiling large policies.
 */
typedef struct {
    kira_huge_buf_t        buf;
    kira_seccomp_policy_t *policy;
    struct sock_filter    *insns;
    size_t                 insn_cap;
    size_t                 insn_len;
    struct sock_fprog      fprog;
} kira_seccomp_arena_t;

/*
 * 0-float INT8 LSM/syscall anomaly guard state for sequence detection
 * with 16-unit INT8 recurrent hidden state h[16].
 */
typedef struct {
    int32_t  recent_nrs[KIRA_SECCOMP_SEQ_WINDOW];
    int8_t   h[16];
    uint8_t  head;
    uint8_t  count;
    uint16_t phases;
    int8_t   peak_score;
} kira_seccomp_anomaly_guard_t;

/*
 * Sandbox security profiles for subsystem gating (io_uring, ptrace, bpf, mount, userns).
 */
typedef enum {
    KIRA_SECCOMP_PROFILE_STRICT  = 0,
    KIRA_SECCOMP_PROFILE_PWA     = 1,
    KIRA_SECCOMP_PROFILE_NETWORK = 2,
    KIRA_SECCOMP_PROFILE_GAMING  = 3,
    KIRA_SECCOMP_PROFILE_DEV     = 4
} kira_seccomp_profile_t;

/*
 * 2 MiB+ MADV_HUGEPAGE-backed seccomp/LSM anomaly audit ring buffer.
 * No 4 MiB upper cap is enforced.
 */
typedef struct {
    uint64_t seq;
    uint32_t arch;
    int32_t  nr;
    uint32_t verdict;
    int8_t   anomaly_score;
    uint8_t  profile;
    uint16_t phases;
} kira_seccomp_audit_record_t;

typedef struct {
    kira_huge_buf_t              buf;
    kira_seccomp_audit_record_t *records;
    size_t                       cap;
    size_t                       count;
    size_t                       head;
    uint64_t                     total_recorded;
} kira_seccomp_audit_arena_t;

/*
 * Validate whether arch is a supported Linux AUDIT_ARCH_* identifier.
 * requires:   true
 * ensures:    returns true iff arch is a supported Linux AUDIT_ARCH_* identifier
 * terminates: always (O(1))
 * effects:    none (pure)
 */
bool kira_seccomp_arch_is_valid(uint32_t arch);

/*
 * Convert a kira_seccomp_action_t to its Linux 32-bit SECCOMP_RET_* value.
 * Returns SECCOMP_RET_KILL_PROCESS on invalid action kind.
 * requires:   true
 * ensures:    returns valid SECCOMP_RET_* encoding (fails closed to SECCOMP_RET_KILL_PROCESS)
 * terminates: always (O(1))
 * effects:    none (pure)
 */
uint32_t kira_seccomp_action_to_ret(kira_seccomp_action_t action);

/*
 * Initialize a declarative seccomp policy.
 * If arch == 0, defaults to AUDIT_ARCH_X86_64.
 * Sets arch_mismatch_action to KIRA_SECCOMP_KILL().
 * requires:   policy == NULL or points to writable kira_seccomp_policy_t
 * ensures:    on KIRA_SECCOMP_OK, *policy is zeroed, arch is valid, rule_count == 0
 * terminates: always (O(1))
 * effects:    writes *policy on success
 */
int kira_seccomp_policy_init(kira_seccomp_policy_t *policy,
                             uint32_t arch,
                             kira_seccomp_action_t default_action);

/*
 * Override the action returned when seccomp_data.arch != policy->arch.
 * requires:   policy == NULL or points to initialized kira_seccomp_policy_t
 * ensures:    on KIRA_SECCOMP_OK, policy->arch_mismatch_action == action (never ALLOW)
 * terminates: always (O(1))
 * effects:    writes policy->arch_mismatch_action on success
 */
int kira_seccomp_policy_set_arch_action(kira_seccomp_policy_t *policy,
                                        kira_seccomp_action_t action);

/*
 * Add an unconditional rule matching syscall_nr.
 * Rejects negative syscall numbers and duplicate unconditional rules for the
 * same syscall_nr.
 * requires:   policy == NULL or valid policy
 * ensures:    appends unconditional rule iff inputs valid, unique, and within capacity
 * terminates: always (bounded by KIRA_SECCOMP_MAX_RULES)
 * effects:    appends to policy->rules and increments rule_count on KIRA_SECCOMP_OK
 */
int kira_seccomp_policy_add_rule(kira_seccomp_policy_t *policy,
                                 int32_t syscall_nr,
                                 kira_seccomp_action_t action);

/*
 * Add a rule matching syscall_nr with 0..KIRA_SECCOMP_MAX_ARG_CMPS argument
 * predicates (logical AND across all predicates).
 * requires:   policy == NULL or valid policy; cmp_count == 0 or cmps[0..cmp_count-1] readable
 * ensures:    validates inputs and appends rule if capacity and uniqueness constraints hold
 * terminates: always (bounded by KIRA_SECCOMP_MAX_RULES + KIRA_SECCOMP_MAX_ARG_CMPS)
 * effects:    appends to policy->rules and increments rule_count on KIRA_SECCOMP_OK
 */
int kira_seccomp_policy_add_rule_args(kira_seccomp_policy_t *policy,
                                      int32_t syscall_nr,
                                      kira_seccomp_action_t action,
                                      const kira_seccomp_arg_cmp_t *cmps,
                                      size_t cmp_count);

/*
 * Parse a declarative text policy into policy.
 * Syntax (one directive per line, '#' starts a comment, blank lines ignored):
 *   arch x86_64 | aarch64 | 0xC000003E
 *   arch_action KILL | KILL_THREAD | TRAP | LOG | ERRNO(n)
 *   default KILL | KILL_THREAD | TRAP | LOG | ALLOW | ERRNO(n)
 *   allow <syscall_name_or_nr>
 *   kill <syscall_name_or_nr>
 *   kill_thread <syscall_name_or_nr>
 *   trap <syscall_name_or_nr>
 *   log <syscall_name_or_nr>
 *   errno(<code_u16>) <syscall_name_or_nr>
 *
 * On parse error, writes the 1-based failing line number to *err_line_out if
 * non-NULL and returns KIRA_SECCOMP_ERR_PARSE.
 * requires:   policy and text are NULL or valid pointers; err_line_out == NULL or writable
 * ensures:    *policy updated atomically only on KIRA_SECCOMP_OK; *err_line_out set on error
 * terminates: always (O(strlen(text)))
 * effects:    writes *policy on success or *err_line_out on error
 */
int kira_seccomp_policy_parse(kira_seccomp_policy_t *policy,
                              const char *text,
                              size_t *err_line_out);

/*
 * Compile a declarative policy into Linux struct sock_filter cBPF bytecode.
 * Writes instruction count to *out_len (and fills out_insns[0..*out_len-1]).
 * The generated program is verified before returning KIRA_SECCOMP_OK.
 * requires:   policy, out_insns[0..out_cap-1], and out_len valid or NULL-checked
 * ensures:    on KIRA_SECCOMP_OK, *out_len <= out_cap and bytecode passes kira_seccomp_verify_filter
 * terminates: always (bounded by policy->rule_count <= KIRA_SECCOMP_MAX_RULES)
 * effects:    writes out_insns[0..*out_len-1] and *out_len on success
 */
int kira_seccomp_compile(const kira_seccomp_policy_t *policy,
                         struct sock_filter *out_insns,
                         size_t out_cap,
                         size_t *out_len);

/*
 * Convenience wrapper that compiles policy into insn_buf and populates
 * prog_out->len and prog_out->filter for direct prctl/seccomp(2) handoff.
 * requires:   policy, insn_buf[0..insn_cap-1], and prog_out valid or NULL-checked
 * ensures:    on KIRA_SECCOMP_OK, prog_out->len <= USHRT_MAX and prog_out->filter == insn_buf
 * terminates: always (bounded by kira_seccomp_compile)
 * effects:    writes insn_buf and *prog_out on success
 */
int kira_seccomp_compile_fprog(const kira_seccomp_policy_t *policy,
                               struct sock_filter *insn_buf,
                               size_t insn_cap,
                               struct sock_fprog *prog_out);

/*
 * Initialize a 2 MiB+ MADV_HUGEPAGE policy and cBPF arena via kira_huge_alloc_tier.
 * If arena_bytes < KIRA_HUGEPAGE_SIZE (including 0), allocates KIRA_HUGEPAGE_SIZE.
 * No upper 4 MiB cap is enforced.
 * requires:   arena == NULL or points to writable kira_seccomp_arena_t
 * ensures:    on KIRA_SECCOMP_OK, arena->buf is backed by >= 2 MiB (no 4 MiB cap) and policy initialized
 * terminates: always (O(1))
 * effects:    allocates hugepage/heap memory in arena->buf and initializes *arena
 */
int kira_seccomp_arena_init(kira_seccomp_arena_t *arena,
                            size_t arena_bytes,
                            uint32_t arch,
                            kira_seccomp_action_t default_action);

/*
 * Compile arena->policy into arena->insns, verify, and populate arena->fprog.
 * requires:   arena == NULL or initialized via kira_seccomp_arena_init
 * ensures:    on KIRA_SECCOMP_OK, arena->insns is compiled, verified, and arena->fprog populated
 * terminates: always (bounded by kira_seccomp_compile_fprog)
 * effects:    writes arena->insns, arena->insn_len, and arena->fprog
 */
int kira_seccomp_arena_compile(kira_seccomp_arena_t *arena);

/*
 * Parse policy_text into arena->policy and compile into arena->insns.
 * requires:   arena initialized; policy_text != NULL; err_line_out == NULL or writable
 * ensures:    on KIRA_SECCOMP_OK, policy_text is parsed and compiled into arena->insns
 * terminates: always (bounded by policy_text length + rule count)
 * effects:    writes *arena->policy, arena->insns, arena->insn_len, arena->fprog, or *err_line_out
 */
int kira_seccomp_arena_parse_and_compile(kira_seccomp_arena_t *arena,
                                         const char *policy_text,
                                         size_t *err_line_out);

/*
 * Release the MADV_HUGEPAGE arena backing memory and reset *arena.
 * requires:   arena == NULL or points to kira_seccomp_arena_t
 * ensures:    releases arena->buf via kira_huge_free and zeroes *arena
 * terminates: always (O(1))
 * effects:    unmaps/frees arena->buf and zeroes *arena if non-NULL
 */
void kira_seccomp_arena_free(kira_seccomp_arena_t *arena);

/*
 * Statically verify a cBPF program against Linux seccomp-BPF safety rules:
 *   - 1 <= len <= BPF_MAXINSNS (4096)
 *   - Only seccomp-permitted classic BPF opcodes
 *   - 4-byte aligned, in-bounds struct seccomp_data loads
 *   - Valid scratch memory indices (< BPF_MEMWORDS) with write-before-read check
 *   - Non-zero constant divisors for DIV/MOD
 *   - Strictly forward, in-bounds jump targets
 *   - Terminal instruction is BPF_RET
 *
 * If err_pc_out is non-NULL and verification fails, stores the failing PC.
 * requires:   insns == NULL or readable for len entries; err_pc_out == NULL or writable
 * ensures:    returns KIRA_SECCOMP_OK iff all opcodes, bounds, scratch writes, and jumps are valid
 * terminates: always (single pass of len iterations)
 * effects:    writes *err_pc_out on verification failure if non-NULL
 */
int kira_seccomp_verify(const struct sock_filter *insns,
                        size_t len,
                        size_t *err_pc_out);

/*
 * Strict Linux seccomp-BPF filter verifier:
 *   - Runs kira_seccomp_verify(insns, len, err_pc_out)
 *   - Verifies insns[0] loads seccomp_data.arch and insns[1] validates expected_arch
 *     (or any valid AUDIT_ARCH_* when expected_arch == 0U) without ALLOW on mismatch
 *   - For AUDIT_ARCH_X86_64, verifies x32 ABI bit (0x40000000U) rejection
 *     precedes any SECCOMP_RET_ALLOW or RET_A return on the arch-match path
 * requires:   insns == NULL or readable for len entries; err_pc_out == NULL or writable
 * ensures:    returns KIRA_SECCOMP_OK iff filter validates arch (and x32 on x86_64) before ALLOW
 * terminates: always (bounded by len <= BPF_MAXINSNS)
 * effects:    writes *err_pc_out on verification failure if non-NULL
 */
int kira_seccomp_verify_filter(const struct sock_filter *insns,
                               size_t len,
                               uint32_t expected_arch,
                               size_t *err_pc_out);

/*
 * Built-in software classic BPF interpreter for seccomp-BPF programs.
 * Evaluates insns[0..len-1] against *data and writes the resulting 32-bit
 * SECCOMP_RET_* verdict to *ret_out.
 * If steps_out is non-NULL, stores the number of executed instructions.
 * requires:   insns[0..len-1], data, and ret_out valid or NULL-checked; steps_out == NULL or writable
 * ensures:    on KIRA_SECCOMP_OK, *ret_out holds BPF return value and *steps_out holds step count
 * terminates: always (pc strictly advances >= 1 per step, bounded by len <= BPF_MAXINSNS)
 * effects:    writes *ret_out and optionally *steps_out on success
 */
int kira_seccomp_eval(const struct sock_filter *insns,
                      size_t len,
                      const struct seccomp_data *data,
                      uint32_t *ret_out,
                      size_t *steps_out);

/*
 * Disassemble a cBPF program into human-readable text in out_buf.
 * Returns KIRA_SECCOMP_OK on success, or KIRA_SECCOMP_ERR_BUFSIZE if truncated.
 * requires:   insns[0..len-1] readable and out_buf[0..out_cap-1] writable (or NULL-checked)
 * ensures:    on KIRA_SECCOMP_OK, out_buf holds NUL-terminated disassembly of all len instructions
 * terminates: always (bounded by len)
 * effects:    writes out_buf[0..out_cap-1]
 */
int kira_seccomp_disasm(const struct sock_filter *insns,
                        size_t len,
                        char *out_buf,
                        size_t out_cap);

/*
 * Built-in x86_64 Linux syscall name <-> number lookup helpers.
 * kira_seccomp_syscall_nr_x86_64 returns -1 if unknown.
 * kira_seccomp_syscall_name_x86_64 returns NULL if unknown.
 * requires:   name == NULL or NUL-terminated string
 * ensures:    returns non-negative x86_64 nr / static name on match, or -1 / NULL if unknown
 * terminates: always (bounded by static syscall table)
 * effects:    none (pure)
 */
int32_t kira_seccomp_syscall_nr_x86_64(const char *name);
const char *kira_seccomp_syscall_name_x86_64(int32_t nr);

/*
 * Return a human-readable string for a KIRA_SECCOMP_* status code.
 * requires:   true
 * ensures:    returns non-NULL static NUL-terminated description for err
 * terminates: always (O(1))
 * effects:    none (pure)
 */
const char *kira_seccomp_strerror(int err);

/*
 * Evaluate madvise(2) advice argument (args[2]).
 * Allows {0 (MADV_NORMAL), 4 (MADV_DONTNEED), 8 (MADV_FREE),
 * 10 (MADV_DONTFORK), 102 (MADV_GUARD_INSTALL), 103 (MADV_GUARD_REMOVE)}
 * returning SECCOMP_RET_ALLOW (0x7fff0000U).
 * Strictly rejects 100 (MADV_HWPOISON) and all other values returning
 * SECCOMP_RET_KILL_PROCESS (0x80000000U).
 * requires:   true
 * ensures:    returns SECCOMP_RET_ALLOW for {0, 4, 8, 10, 102, 103}, else SECCOMP_RET_KILL_PROCESS
 * terminates: always (O(1))
 * effects:    none (pure)
 */
uint32_t kira_seccomp_eval_madvise_arg(uint64_t advice);

/*
 * Build a statically verified struct sock_filter cBPF program
 * that inspects seccomp_data.nr == __NR_madvise and args[2] against
 * {0, 4, 8, 10, 102, 103}, returning SECCOMP_RET_KILL_PROCESS on disallowed
 * advice values and SECCOMP_RET_ALLOW otherwise.
 * requires:   out_insns holds at least max_insns struct sock_filter entries; out_count != NULL
 * ensures:    on KIRA_SECCOMP_OK, emits 16 strictly verified cBPF instructions and sets *out_count == 16
 * terminates: always (O(1))
 * effects:    writes out_insns and *out_count on success
 */
int kira_seccomp_build_madvise_bpf(void *out_insns,
                                   size_t max_insns,
                                   size_t *out_count);

/*
 * io_uring policy selection per sandbox profile.
 * Returns KIRA_URING_POLICY_CVE_FILTER for "gaming" (case-insensitive) and
 * fail-safe KIRA_URING_POLICY_ENOSYS for "strict", "pwa", "network", NULL,
 * or any other profile.
 * requires:   profile == NULL or NUL-terminated string
 * ensures:    returns KIRA_URING_POLICY_CVE_FILTER iff "gaming" (ASCII ci), else KIRA_URING_POLICY_ENOSYS
 * terminates: always (O(strlen(profile)))
 * effects:    none (pure)
 */
typedef enum {
    KIRA_URING_POLICY_ENOSYS     = 1,
    KIRA_URING_POLICY_CVE_FILTER = 2
} kira_uring_policy_t;

kira_uring_policy_t kira_seccomp_uring_policy_for_profile(const char *profile);

/*
 * Parse profile name ("strict", "pwa", "network", "gaming", "dev") into
 * kira_seccomp_profile_t, failing closed to KIRA_SECCOMP_PROFILE_STRICT.
 * requires:   profile == NULL or NUL-terminated string
 * ensures:    returns matching profile enum, failing closed to KIRA_SECCOMP_PROFILE_STRICT
 * terminates: always (O(strlen(profile)))
 * effects:    none (pure)
 */
kira_seccomp_profile_t kira_seccomp_profile_from_name(const char *profile);

/*
 * Apply io_uring, ptrace, bpf, mount, and userns gating rules to policy
 * according to the selected sandbox profile (supports x86_64 and aarch64;
 * fails closed with KIRA_SECCOMP_ERR_ARGS on other architectures).
 * requires:   policy == NULL or valid initialized policy
 * ensures:    gates io_uring, ptrace, bpf, mount, and userns syscalls according to profile
 * terminates: always (bounded by fixed subsystem syscall tables)
 * effects:    appends gating rules to *policy
 */
int kira_seccomp_policy_apply_profile_gates(kira_seccomp_policy_t *policy,
                                            kira_seccomp_profile_t profile);

/*
 * Initialize a 2 MiB+ MADV_HUGEPAGE arena, populate profile gating rules for
 * io_uring/ptrace/bpf/mount/userns, and compile + strictly verify the cBPF filter.
 * requires:   profile == NULL or NUL-terminated; arena == NULL or writable kira_seccomp_arena_t
 * ensures:    on KIRA_SECCOMP_OK, arena holds a 2 MiB+ MADV_HUGEPAGE-backed compiled & verified filter
 * terminates: always (bounded by profile rules)
 * effects:    allocates arena->buf and writes compiled policy/bytecode into *arena
 */
int kira_seccomp_build_profile_bpf(const char *profile,
                                   kira_seccomp_arena_t *arena);

/*
 * Validate a seccomp(2) filter flags bitmask against known SECCOMP_FILTER_FLAG_* bits.
 * requires:   true
 * ensures:    returns true iff only known SECCOMP_FILTER_FLAG_* bits are set
 * terminates: always (O(1))
 * effects:    none (pure)
 */
bool kira_seccomp_filter_flags_valid(uint32_t flags);

/*
 * Verify and install a compiled seccomp-BPF program into the current Linux
 * process using PR_SET_NO_NEW_PRIVS + seccomp(SECCOMP_SET_MODE_FILTER, flags)
 * (with prctl(PR_SET_SECCOMP) fallback when flags == 0).
 * requires:   prog == NULL or points to valid struct sock_fprog with verified cBPF filter
 * ensures:    verifies prog->filter against host AUDIT_ARCH_*, sets PR_SET_NO_NEW_PRIVS, and installs
 * terminates: always (O(prog->len) verification + 2 syscalls)
 * effects:    modifies calling thread/process seccomp filter state on KIRA_SECCOMP_OK
 */
int kira_seccomp_install_filter(const struct sock_fprog *prog, uint32_t flags);

/*
 * 0-float INT8 LSM/syscall anomaly risk scorer.
 * Returns a bounded risk score in [0, 127] (127 on NULL / fail-closed).
 * requires:   data == NULL or points to readable struct seccomp_data
 * ensures:    returns bounded INT8 risk score in [0, 127] (127 on NULL/fail-closed)
 * terminates: always (O(1))
 * effects:    none (pure, 0-float, 0 static .bss)
 */
int8_t kira_seccomp_syscall_anomaly_score_i8(const struct seccomp_data *data);

/*
 * Initialize a 0-float INT8 LSM/syscall anomaly sequence guard.
 * requires:   guard == NULL or points to writable kira_seccomp_anomaly_guard_t
 * ensures:    zeroes all fields of *guard (including h[16], recent_nrs, phases, peak_score)
 * terminates: always (O(1))
 * effects:    writes *guard if non-NULL
 */
void kira_seccomp_anomaly_guard_init(kira_seccomp_anomaly_guard_t *guard);

/*
 * Evaluate a syscall event against the sequence guard, detecting high-risk
 * ptrace, bpf, kexec, userfaultfd, io_uring, mount/pivot_root, and userns sequences.
 * Returns a bounded INT8 risk score in [0, 127] (127 on NULL / fail-closed).
 * requires:   guard and data are NULL or valid pointers
 * ensures:    returns bounded INT8 risk score in [0, 127] (127 on NULL/fail-closed) and updates h[16]
 * terminates: always (bounded by KIRA_SECCOMP_SEQ_WINDOW + 16 recurrent units)
 * effects:    updates *guard ring buffer, h[16], phase flags, and peak_score (0-float, 0 static .bss)
 */
int8_t kira_seccomp_anomaly_guard_step(kira_seccomp_anomaly_guard_t *guard,
                                       const struct seccomp_data *data);

/*
 * Initialize a 2 MiB+ MADV_HUGEPAGE audit ring buffer (no 4 MiB cap).
 * requires:   audit == NULL or points to writable kira_seccomp_audit_arena_t
 * ensures:    on KIRA_SECCOMP_OK, audit->buf is backed by >= 2 MiB (no 4 MiB cap) via kira_huge_alloc_tier
 * terminates: always (O(1))
 * effects:    allocates hugepage/heap memory in audit->buf and initializes *audit
 */
int kira_seccomp_audit_arena_init(kira_seccomp_audit_arena_t *audit,
                                  size_t arena_bytes);

/*
 * Append a seccomp/anomaly audit event into the MADV_HUGEPAGE audit ring buffer.
 * requires:   audit initialized; data == NULL or readable struct seccomp_data
 * ensures:    appends audit record into ring buffer and increments total_recorded
 * terminates: always (O(1))
 * effects:    writes audit->records[slot] and updates head/count/total_recorded
 */
int kira_seccomp_audit_arena_record(kira_seccomp_audit_arena_t *audit,
                                    const struct seccomp_data *data,
                                    uint32_t verdict,
                                    int8_t anomaly_score,
                                    kira_seccomp_profile_t profile,
                                    uint16_t phases);

/*
 * Retrieve an audit record by chronological index (0 = oldest retained).
 * requires:   audit initialized; out_rec != NULL; index < audit->count
 * ensures:    on KIRA_SECCOMP_OK, *out_rec holds the index-th oldest retained audit record
 * terminates: always (O(1))
 * effects:    writes *out_rec on success
 */
int kira_seccomp_audit_arena_get(const kira_seccomp_audit_arena_t *audit,
                                 size_t index,
                                 kira_seccomp_audit_record_t *out_rec);

/*
 * Release the MADV_HUGEPAGE audit arena backing memory and reset *audit.
 * requires:   audit == NULL or points to kira_seccomp_audit_arena_t
 * ensures:    releases audit->buf via kira_huge_free and zeroes *audit
 * terminates: always (O(1))
 * effects:    unmaps/frees audit->buf and zeroes *audit if non-NULL
 */
void kira_seccomp_audit_arena_free(kira_seccomp_audit_arena_t *audit);

/*
 * Run built-in self-tests covering policy compilation, verification, evaluation,
 * 2 MiB+ MADV_HUGEPAGE policy & audit arenas, profile gating, and 0-float INT8
 * anomaly guards. Returns KIRA_SECCOMP_OK on success or a negative error code.
 * requires:   true
 * ensures:    returns KIRA_SECCOMP_OK iff all built-in seccomp self-tests pass
 * terminates: always
 * effects:    temporarily allocates/frees 2 MiB+ MADV_HUGEPAGE arenas
 */
int kira_seccomp_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SECCOMP_H */
