/*
 * KiraOS v2.0.0 Declarative Seccomp-BPF Policy Bytecode Compiler Test Suite
 * Pure C11, 100% self-contained.
 */

#include "kira_seccomp.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static struct seccomp_data make_sc_data(uint32_t arch, int32_t nr,
                                        uint64_t a0, uint64_t a1, uint64_t a2) {
    struct seccomp_data d;
    memset(&d, 0, sizeof(d));
    d.arch = arch;
    d.nr = nr;
    d.instruction_pointer = 0x00007fff12345678ULL;
    d.args[0] = a0;
    d.args[1] = a1;
    d.args[2] = a2;
    return d;
}

/* 1. Architecture check (AUDIT_ARCH_X86_64) & raw bytecode structure */
static void test_arch_check_and_bytecode_layout(void) {
    kira_seccomp_policy_t pol;
    struct sock_filter insns[64];
    struct sock_fprog prog;
    size_t len = 0U;

    check_cond("Init default x86_64 policy succeeds",
               kira_seccomp_policy_init(&pol, 0U, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_OK);
    check_cond("Default arch resolves to AUDIT_ARCH_X86_64",
               pol.arch == (uint32_t)AUDIT_ARCH_X86_64);

    check_cond("Add ALLOW read (0)",
               kira_seccomp_policy_add_rule(&pol, 0, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_OK);
    check_cond("Add ERRNO(EPERM) openat (257)",
               kira_seccomp_policy_add_rule(&pol, 257, KIRA_SECCOMP_ERRNO(EPERM)) == KIRA_SECCOMP_OK);
    check_cond("Add KILL execve (59)",
               kira_seccomp_policy_add_rule(&pol, 59, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_OK);

    check_cond("Compile policy to sock_filter array succeeds",
               kira_seccomp_compile(&pol, insns, 64U, &len) == KIRA_SECCOMP_OK);
    /* 3 (arch check) + 1 (load nr) + 4 (x32 bit check + reload) + 3*2 (rules) + 1 (default) = 15 insns */
    check_cond("Compiled instruction count is exact (15 instructions)", len == 15U);

    /* Inspect generated Linux <linux/filter.h> instructions directly */
    check_cond("Insn[0] loads seccomp_data.arch",
               insns[0].code == (BPF_LD | BPF_W | BPF_ABS) &&
               insns[0].k == (uint32_t)offsetof(struct seccomp_data, arch));
    check_cond("Insn[1] compares arch == AUDIT_ARCH_X86_64",
               insns[1].code == (BPF_JMP | BPF_JEQ | BPF_K) &&
               insns[1].k == (uint32_t)AUDIT_ARCH_X86_64 &&
               insns[1].jt == 1U && insns[1].jf == 0U);
    check_cond("Insn[2] returns SECCOMP_RET_KILL_PROCESS on arch mismatch",
               insns[2].code == (BPF_RET | BPF_K) &&
               insns[2].k == SECCOMP_RET_KILL_PROCESS);
    check_cond("Insn[3] loads seccomp_data.nr",
               insns[3].code == (BPF_LD | BPF_W | BPF_ABS) &&
               insns[3].k == (uint32_t)offsetof(struct seccomp_data, nr));
    check_cond("Terminal instruction is BPF_RET | BPF_K default KILL",
               insns[len - 1U].code == (BPF_RET | BPF_K) &&
               insns[len - 1U].k == SECCOMP_RET_KILL_PROCESS);

    check_cond("Compile sock_fprog wrapper succeeds",
               kira_seccomp_compile_fprog(&pol, insns, 64U, &prog) == KIRA_SECCOMP_OK &&
               prog.len == 15U && prog.filter == insns);

    /* Evaluate against valid and invalid architectures */
    uint32_t ret = 0U;
    size_t steps = 0U;

    struct seccomp_data d_i386 = make_sc_data(AUDIT_ARCH_I386, 0, 0, 0, 0);
    check_cond("Eval rejects AUDIT_ARCH_I386 with KILL_PROCESS in 3 steps",
               kira_seccomp_eval(insns, len, &d_i386, &ret, &steps) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS && steps == 3U);

    struct seccomp_data d_bogus = make_sc_data(0xDEADBEEFU, 0, 0, 0, 0);
    check_cond("Eval rejects bogus arch 0xDEADBEEF with KILL_PROCESS",
               kira_seccomp_eval(insns, len, &d_bogus, &ret, &steps) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    struct seccomp_data d_read = make_sc_data(AUDIT_ARCH_X86_64, 0, 0, 0, 0);
    check_cond("Eval allows x86_64 read (nr=0)",
               kira_seccomp_eval(insns, len, &d_read, &ret, &steps) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_ALLOW);

    struct seccomp_data d_openat = make_sc_data(AUDIT_ARCH_X86_64, 257, 0, 0, 0);
    check_cond("Eval returns ERRNO(EPERM) for x86_64 openat (nr=257)",
               kira_seccomp_eval(insns, len, &d_openat, &ret, &steps) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | (uint32_t)EPERM));

    struct seccomp_data d_execve = make_sc_data(AUDIT_ARCH_X86_64, 59, 0, 0, 0);
    check_cond("Eval returns KILL_PROCESS for x86_64 execve (nr=59)",
               kira_seccomp_eval(insns, len, &d_execve, &ret, &steps) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    struct seccomp_data d_unlisted = make_sc_data(AUDIT_ARCH_X86_64, 318, 0, 0, 0);
    check_cond("Eval returns default KILL_PROCESS for unlisted syscall (nr=318)",
               kira_seccomp_eval(insns, len, &d_unlisted, &ret, &steps) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);
}

/* 2. All action types & custom arch_mismatch / default actions */
static void test_all_actions_and_defaults(void) {
    kira_seccomp_policy_t pol;
    struct sock_filter insns[64];
    size_t len = 0U;

    check_cond("Init default ERRNO(ENOSYS) policy",
               kira_seccomp_policy_init(&pol, AUDIT_ARCH_X86_64, KIRA_SECCOMP_ERRNO(ENOSYS)) == KIRA_SECCOMP_OK);
    check_cond("Set custom arch mismatch action TRAP",
               kira_seccomp_policy_set_arch_action(&pol, KIRA_SECCOMP_TRAP()) == KIRA_SECCOMP_OK);

    check_cond("Add ALLOW",       kira_seccomp_policy_add_rule(&pol, 1, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_OK);
    check_cond("Add KILL",        kira_seccomp_policy_add_rule(&pol, 2, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_OK);
    check_cond("Add KILL_THREAD", kira_seccomp_policy_add_rule(&pol, 3, KIRA_SECCOMP_KILL_THREAD()) == KIRA_SECCOMP_OK);
    check_cond("Add TRAP",        kira_seccomp_policy_add_rule(&pol, 4, KIRA_SECCOMP_TRAP()) == KIRA_SECCOMP_OK);
    check_cond("Add LOG",         kira_seccomp_policy_add_rule(&pol, 5, KIRA_SECCOMP_LOG()) == KIRA_SECCOMP_OK);
    check_cond("Add ERRNO(0)",    kira_seccomp_policy_add_rule(&pol, 6, KIRA_SECCOMP_ERRNO(0)) == KIRA_SECCOMP_OK);
    check_cond("Add ERRNO(65535)", kira_seccomp_policy_add_rule(&pol, 7, KIRA_SECCOMP_ERRNO(65535)) == KIRA_SECCOMP_OK);

    check_cond("Compile all-actions policy",
               kira_seccomp_compile(&pol, insns, 64U, &len) == KIRA_SECCOMP_OK);

    uint32_t ret = 0U;
    struct seccomp_data d;

    d = make_sc_data(AUDIT_ARCH_I386, 1, 0, 0, 0);
    check_cond("Custom arch mismatch returns TRAP",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_TRAP);

    d = make_sc_data(AUDIT_ARCH_X86_64, 1, 0, 0, 0);
    check_cond("Rule 1 returns ALLOW",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, 2, 0, 0, 0);
    check_cond("Rule 2 returns KILL_PROCESS",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_KILL_PROCESS);

    d = make_sc_data(AUDIT_ARCH_X86_64, 3, 0, 0, 0);
    check_cond("Rule 3 returns KILL_THREAD",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_KILL_THREAD);

    d = make_sc_data(AUDIT_ARCH_X86_64, 4, 0, 0, 0);
    check_cond("Rule 4 returns TRAP",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_TRAP);

    d = make_sc_data(AUDIT_ARCH_X86_64, 5, 0, 0, 0);
    check_cond("Rule 5 returns LOG",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_LOG);

    d = make_sc_data(AUDIT_ARCH_X86_64, 6, 0, 0, 0);
    check_cond("Rule 6 returns ERRNO(0)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ERRNO);

    d = make_sc_data(AUDIT_ARCH_X86_64, 7, 0, 0, 0);
    check_cond("Rule 7 returns ERRNO(65535)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | 0xFFFFU));

    d = make_sc_data(AUDIT_ARCH_X86_64, 999, 0, 0, 0);
    check_cond("Fallback returns ERRNO(ENOSYS)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | (uint32_t)ENOSYS));
}

/* 3. 64-bit argument predicates (EQ, NE, MASKED_EQ) & nr reload after mismatch */
static void test_argument_predicates(void) {
    kira_seccomp_policy_t pol;
    struct sock_filter insns[256];
    size_t len = 0U;

    check_cond("Init arg-filtered policy",
               kira_seccomp_policy_init(&pol, AUDIT_ARCH_X86_64, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_OK);

    /* Rule A: ioctl(16) ALLOW when arg1 == 0x0000000100005401ULL (tests hi+lo 64-bit) */
    kira_seccomp_arg_cmp_t cmp_eq = {
        .arg_index = 1U,
        .op = KIRA_SECCOMP_CMP_EQ,
        .mask = 0ULL,
        .value = 0x0000000100005401ULL
    };
    check_cond("Add ioctl EQ 64-bit rule",
               kira_seccomp_policy_add_rule_args(&pol, 16, KIRA_SECCOMP_ALLOW(), &cmp_eq, 1U) == KIRA_SECCOMP_OK);

    /* Rule B: ioctl(16) fallback -> ERRNO(EACCES) if Rule A fails (verifies nr reload!) */
    check_cond("Add ioctl fallback ERRNO(EACCES) rule",
               kira_seccomp_policy_add_rule(&pol, 16, KIRA_SECCOMP_ERRNO(EACCES)) == KIRA_SECCOMP_OK);

    /* Rule C: mmap(9) ALLOW when (arg2 & PROT_EXEC_BIT_HI_LO) == 0 using MASKED_EQ */
    kira_seccomp_arg_cmp_t cmp_masked = {
        .arg_index = 2U,
        .op = KIRA_SECCOMP_CMP_MASKED_EQ,
        .mask = 0x8000000000000004ULL, /* bit 2 (PROT_EXEC) + bit 63 */
        .value = 0ULL
    };
    check_cond("Add mmap MASKED_EQ rule",
               kira_seccomp_policy_add_rule_args(&pol, 9, KIRA_SECCOMP_ALLOW(), &cmp_masked, 1U) == KIRA_SECCOMP_OK);

    /* Rule D: write(1) ALLOW when arg0 != 0x0000000200000000ULL AND arg1 == 0x1000ULL */
    kira_seccomp_arg_cmp_t cmp_multi[2] = {
        { .arg_index = 0U, .op = KIRA_SECCOMP_CMP_NE, .mask = 0ULL, .value = 0x0000000200000000ULL },
        { .arg_index = 1U, .op = KIRA_SECCOMP_CMP_EQ, .mask = 0ULL, .value = 0x1000ULL }
    };
    check_cond("Add write multi-predicate (NE + EQ) rule",
               kira_seccomp_policy_add_rule_args(&pol, 1, KIRA_SECCOMP_ALLOW(), cmp_multi, 2U) == KIRA_SECCOMP_OK);

    /* Rule E: exit_group(231) ALLOW after arg-filtered rules */
    check_cond("Add exit_group ALLOW after arg-filtered rules",
               kira_seccomp_policy_add_rule(&pol, 231, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_OK);

    check_cond("Compile arg-filtered policy",
               kira_seccomp_compile(&pol, insns, 256U, &len) == KIRA_SECCOMP_OK);

    uint32_t ret = 0U;
    struct seccomp_data d;

    /* ioctl exact 64-bit match */
    d = make_sc_data(AUDIT_ARCH_X86_64, 16, 3, 0x0000000100005401ULL, 0);
    check_cond("EQ: exact 64-bit match -> ALLOW",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    /* ioctl lo matches, hi differs -> must fail Rule A and hit Rule B (ERRNO EACCES) */
    d = make_sc_data(AUDIT_ARCH_X86_64, 16, 3, 0x0000000200005401ULL, 0);
    check_cond("EQ: high-32 mismatch falls through to ioctl ERRNO(EACCES)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | (uint32_t)EACCES));

    /* ioctl lo differs -> must fail Rule A and hit Rule B (ERRNO EACCES) */
    d = make_sc_data(AUDIT_ARCH_X86_64, 16, 3, 0x0000000100005402ULL, 0);
    check_cond("EQ: low-32 mismatch falls through to ioctl ERRNO(EACCES)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | (uint32_t)EACCES));

    /* mmap MASKED_EQ */
    d = make_sc_data(AUDIT_ARCH_X86_64, 9, 0, 4096, 0x0000000000000003ULL); /* PROT_READ|PROT_WRITE */
    check_cond("MASKED_EQ: RW without EXEC -> ALLOW",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, 9, 0, 4096, 0x0000000000000005ULL); /* PROT_READ|PROT_EXEC */
    check_cond("MASKED_EQ: low masked bit set -> default KILL",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_KILL_PROCESS);

    d = make_sc_data(AUDIT_ARCH_X86_64, 9, 0, 4096, 0x8000000000000003ULL); /* bit 63 set */
    check_cond("MASKED_EQ: high masked bit set -> default KILL",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_KILL_PROCESS);

    /* write multi-predicate NE + EQ */
    d = make_sc_data(AUDIT_ARCH_X86_64, 1, 1ULL, 0x1000ULL, 0); /* lo differs -> NE true, arg1 EQ true */
    check_cond("NE+EQ: lo differs and arg1 matches -> ALLOW",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, 1, 0x0000000300000000ULL, 0x1000ULL, 0); /* lo equal, hi differs -> NE true */
    check_cond("NE+EQ: hi differs and arg1 matches -> ALLOW",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, 1, 0x0000000200000000ULL, 0x1000ULL, 0); /* exact forbidden value -> NE false */
    check_cond("NE+EQ: forbidden 64-bit value -> default KILL",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_KILL_PROCESS);

    d = make_sc_data(AUDIT_ARCH_X86_64, 1, 1ULL, 0x2000ULL, 0); /* NE true, arg1 EQ false */
    check_cond("NE+EQ: second predicate fails -> default KILL",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_KILL_PROCESS);

    /* exit_group still matches after skipping all arg-filtered rules */
    d = make_sc_data(AUDIT_ARCH_X86_64, 231, 0, 0, 0);
    check_cond("Later simple rule exit_group still matches -> ALLOW",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);
}

/* 4. Declarative text policy parser */
static void test_declarative_policy_parser(void) {
    const char *policy_text =
        "# KiraOS v2.0.0 Sandbox Profile\n"
        "arch x86_64\n"
        "default KILL\n"
        "\n"
        "allow read\n"
        "allow write\n"
        "allow 60          # exit by numeric ID\n"
        "errno(1) openat   # EPERM\n"
        "errno(13) unlink  # EACCES\n"
        "kill execve\n"
        "trap ptrace\n"
        "log socket\n";

    kira_seccomp_policy_t pol;
    size_t err_line = 0U;
    check_cond("Parse valid declarative policy text",
               kira_seccomp_policy_parse(&pol, policy_text, &err_line) == KIRA_SECCOMP_OK);
    check_cond("Parsed rule count is 8", pol.rule_count == 8U);

    struct sock_filter insns[64];
    size_t len = 0U;
    check_cond("Compile parsed policy",
               kira_seccomp_compile(&pol, insns, 64U, &len) == KIRA_SECCOMP_OK);

    uint32_t ret = 0U;
    struct seccomp_data d;

    d = make_sc_data(AUDIT_ARCH_X86_64, 0, 0, 0, 0);
    check_cond("Parsed policy allows read",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, 60, 0, 0, 0);
    check_cond("Parsed policy allows numeric exit (60)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, 257, 0, 0, 0);
    check_cond("Parsed policy returns ERRNO(1) for openat",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | 1U));

    d = make_sc_data(AUDIT_ARCH_X86_64, 101, 0, 0, 0);
    check_cond("Parsed policy returns TRAP for ptrace",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_TRAP);

    d = make_sc_data(AUDIT_ARCH_X86_64, 41, 0, 0, 0);
    check_cond("Parsed policy returns LOG for socket",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_LOG);

    /* Parse error reporting */
    const char *bad_policy =
        "arch x86_64\n"
        "allow read\n"
        "errno(99999) openat\n";
    err_line = 0U;
    check_cond("Parser rejects errno > 65535 and reports line 3",
               kira_seccomp_policy_parse(&pol, bad_policy, &err_line) == KIRA_SECCOMP_ERR_PARSE &&
               err_line == 3U);

    const char *bad_syscall =
        "arch x86_64\n"
        "allow nonexistent_syscall_xyz\n";
    err_line = 0U;
    check_cond("Parser rejects unknown syscall name at line 2",
               kira_seccomp_policy_parse(&pol, bad_syscall, &err_line) == KIRA_SECCOMP_ERR_PARSE &&
               err_line == 2U);
}

/* 5. Static verifier negative tests */
static void test_static_verifier_rejections(void) {
    size_t err_pc = 999U;

    /* Empty program */
    struct sock_filter empty_dummy = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    check_cond("Verifier rejects len == 0",
               kira_seccomp_verify(&empty_dummy, 0U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY);

    /* Unaligned seccomp_data load */
    struct sock_filter unaligned[2] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 2U),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    check_cond("Verifier rejects unaligned load at pc=0",
               kira_seccomp_verify(unaligned, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 0U);

    /* Out-of-bounds seccomp_data load */
    struct sock_filter oob_load[2] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)sizeof(struct seccomp_data)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    check_cond("Verifier rejects out-of-bounds seccomp_data load at pc=0",
               kira_seccomp_verify(oob_load, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 0U);

    /* Out-of-bounds jump */
    struct sock_filter oob_jmp[2] = {
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 5U, 0U),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    check_cond("Verifier rejects out-of-bounds jump at pc=0",
               kira_seccomp_verify(oob_jmp, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 0U);

    /* Missing terminal RET */
    struct sock_filter no_ret[2] = {
        BPF_STMT(BPF_LD | BPF_IMM, 1U),
        BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1U)
    };
    check_cond("Verifier rejects missing terminal RET at pc=1",
               kira_seccomp_verify(no_ret, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 1U);

    /* Constant division by zero */
    struct sock_filter div_zero[2] = {
        BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0U),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    check_cond("Verifier rejects constant DIV by 0 at pc=0",
               kira_seccomp_verify(div_zero, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 0U);

    /* Scratch memory out-of-bounds */
    struct sock_filter bad_mem[2] = {
        BPF_STMT(BPF_ST, BPF_MEMWORDS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    check_cond("Verifier rejects ST M[16] out-of-bounds at pc=0",
               kira_seccomp_verify(bad_mem, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 0U);

    /* Unknown opcode */
    struct sock_filter bad_op[2] = {
        BPF_STMT(0xFFFFU, 0U),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    check_cond("Verifier rejects unknown opcode 0xFFFF at pc=0",
               kira_seccomp_verify(bad_op, 2U, &err_pc) == KIRA_SECCOMP_ERR_VERIFY && err_pc == 0U);
}

/* 6. Software cBPF VM full ISA coverage (ALU, MEM, X, JGT/JGE/JSET/JA, RET_A) */
static void test_software_bpf_vm_isa(void) {
    /*
     * Hand-crafted cBPF program computing:
     *   M[0] = 10; X = 3; A = (M[0] * X + 5) / 5 = 7;
     *   if (A >= 7 && (A & 1)) return SECCOMP_RET_ERRNO | A;
     */
    struct sock_filter prog[] = {
        BPF_STMT(BPF_LD | BPF_IMM, 10U),
        BPF_STMT(BPF_ST, 0U),
        BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, 3U),
        BPF_STMT(BPF_LD | BPF_MEM, 0U),
        BPF_STMT(BPF_ALU | BPF_MUL | BPF_X, 0U),   /* A = 30 */
        BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 5U),   /* A = 35 */
        BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 5U),   /* A = 7  */
        BPF_STMT(BPF_MISC | BPF_TAX, 0U),          /* X = 7  */
        BPF_STMT(BPF_ALU | BPF_XOR | BPF_X, 0U),   /* A = 0  */
        BPF_STMT(BPF_MISC | BPF_TXA, 0U),          /* A = 7  */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 7U, 0U, 3U),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 1U, 0U, 2U),
        BPF_STMT(BPF_ALU | BPF_OR | BPF_K, SECCOMP_RET_ERRNO),
        BPF_STMT(BPF_RET | BPF_A, 0U),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
    };
    const size_t n = sizeof(prog) / sizeof(prog[0]);
    check_cond("Hand-crafted full-ISA cBPF program passes verifier",
               kira_seccomp_verify(prog, n, NULL) == KIRA_SECCOMP_OK);

    struct seccomp_data d = make_sc_data(AUDIT_ARCH_X86_64, 0, 0, 0, 0);
    uint32_t ret = 0U;
    check_cond("Full-ISA cBPF program evaluates to SECCOMP_RET_ERRNO | 7",
               kira_seccomp_eval(prog, n, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | 7U));

    /* Runtime DIV by X == 0 fault */
    struct sock_filter div_x_zero[] = {
        BPF_STMT(BPF_LD | BPF_IMM, 42U),
        BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, 0U),
        BPF_STMT(BPF_ALU | BPF_DIV | BPF_X, 0U),
        BPF_STMT(BPF_RET | BPF_A, 0U)
    };
    check_cond("Software BPF VM catches runtime DIV by X==0 fault",
               kira_seccomp_eval(div_x_zero, 4U, &d, &ret, NULL) == KIRA_SECCOMP_ERR_EVAL);
}

/* 7. Scale test (256 rules), error handling, disassembler, syscall lookup */
static void test_scale_errors_and_disasm(void) {
    kira_seccomp_policy_t *pol = calloc(1, sizeof(*pol));
    kira_seccomp_policy_t *dup_pol = calloc(1, sizeof(*dup_pol));
    struct sock_filter *insns = calloc(1024U, sizeof(*insns));
    check_cond("Allocate seccomp scale test buffers", pol != NULL && dup_pol != NULL && insns != NULL);
    if (!pol || !dup_pol || !insns) {
        free(pol);
        free(dup_pol);
        free(insns);
        return;
    }
    size_t len = 0U;

    check_cond("Init scale policy",
               kira_seccomp_policy_init(pol, AUDIT_ARCH_X86_64, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_OK);

    for (int32_t i = 0; i < (int32_t)KIRA_SECCOMP_MAX_RULES; ++i) {
        kira_seccomp_action_t act = (i % 2 == 0)
            ? KIRA_SECCOMP_ALLOW()
            : KIRA_SECCOMP_ERRNO((uint16_t)(i + 1));
        if (kira_seccomp_policy_add_rule(pol, i, act) != KIRA_SECCOMP_OK) {
            check_cond("Populate 256 rules", 0);
            free(pol);
            free(dup_pol);
            free(insns);
            return;
        }
    }
    check_cond("Populated maximum 256 rules", pol->rule_count == KIRA_SECCOMP_MAX_RULES);
    check_cond("257th rule rejected with KIRA_SECCOMP_ERR_FULL",
               kira_seccomp_policy_add_rule(pol, 300, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_ERR_FULL);

    check_cond("Compile 256-rule policy succeeds (521 instructions)",
               kira_seccomp_compile(pol, insns, 1024U, &len) == KIRA_SECCOMP_OK && len == 521U);

    uint32_t ret = 0U;
    struct seccomp_data d0 = make_sc_data(AUDIT_ARCH_X86_64, 0, 0, 0, 0);
    struct seccomp_data d127 = make_sc_data(AUDIT_ARCH_X86_64, 127, 0, 0, 0);
    struct seccomp_data d255 = make_sc_data(AUDIT_ARCH_X86_64, 255, 0, 0, 0);
    struct seccomp_data d256 = make_sc_data(AUDIT_ARCH_X86_64, 256, 0, 0, 0);

    check_cond("256-rule eval: nr=0 -> ALLOW",
               kira_seccomp_eval(insns, len, &d0, &ret, NULL) == KIRA_SECCOMP_OK && ret == SECCOMP_RET_ALLOW);
    check_cond("256-rule eval: nr=127 -> ERRNO(128)",
               kira_seccomp_eval(insns, len, &d127, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | 128U));
    check_cond("256-rule eval: nr=255 -> ERRNO(256)",
               kira_seccomp_eval(insns, len, &d255, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == (SECCOMP_RET_ERRNO | 256U));
    check_cond("256-rule eval: nr=256 -> default KILL",
               kira_seccomp_eval(insns, len, &d256, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    /* Error handling checks */
    check_cond("Compile fails cleanly with BUFSIZE when cap too small",
               kira_seccomp_compile(pol, insns, 10U, &len) == KIRA_SECCOMP_ERR_BUFSIZE);

    (void)kira_seccomp_policy_init(dup_pol, AUDIT_ARCH_X86_64, KIRA_SECCOMP_KILL());
    check_cond("Add first rule for nr=5",
               kira_seccomp_policy_add_rule(dup_pol, 5, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_OK);
    check_cond("Duplicate unconditional rule for nr=5 rejected",
               kira_seccomp_policy_add_rule(dup_pol, 5, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_ERR_DUPLICATE);
    check_cond("Negative syscall number rejected",
               kira_seccomp_policy_add_rule(dup_pol, -1, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_ERR_INVALID_SYSCALL);

    /* Disassembler & syscall lookup */
    size_t dlen = 0U;
    check_cond("Compile small policy for disassembler",
               kira_seccomp_compile(dup_pol, insns, 64U, &dlen) == KIRA_SECCOMP_OK);
    char disasm[1024];
    check_cond("Disassemble compiled bytecode succeeds",
               kira_seccomp_disasm(insns, dlen, disasm, sizeof(disasm)) == KIRA_SECCOMP_OK &&
               strstr(disasm, "data.arch") != NULL &&
               strstr(disasm, "data.nr") != NULL &&
               strstr(disasm, "ALLOW") != NULL &&
               strstr(disasm, "KILL_PROCESS") != NULL);
    check_cond("Disassembler reports BUFSIZE on tiny buffer",
               kira_seccomp_disasm(insns, dlen, disasm, 8U) == KIRA_SECCOMP_ERR_BUFSIZE);

    check_cond("Syscall lookup x86_64 read == 0 and name(59) == execve",
               kira_seccomp_syscall_nr_x86_64("read") == 0 &&
               strcmp(kira_seccomp_syscall_name_x86_64(59), "execve") == 0 &&
               kira_seccomp_syscall_nr_x86_64("does_not_exist") == -1);
    check_cond("strerror returns non-empty string",
               strcmp(kira_seccomp_strerror(KIRA_SECCOMP_OK), "OK") == 0);

    free(pol);
    free(dup_pol);
    free(insns);
}

/* 8. RFC-W18-T3-A: x32 ABI bypass closure & parse_u32_token overflow checks */
static void test_x32_bypass_closure_and_u32_overflow(void) {
    kira_seccomp_policy_t pol;
    struct sock_filter insns[64];
    size_t len = 0U;

    /* Denylist policy: default ALLOW, deny execve (59) */
    check_cond("Init x86_64 denylist policy (default ALLOW)",
               kira_seccomp_policy_init(&pol, AUDIT_ARCH_X86_64, KIRA_SECCOMP_ALLOW()) == KIRA_SECCOMP_OK);
    check_cond("Add KILL rule for execve (59)",
               kira_seccomp_policy_add_rule(&pol, 59, KIRA_SECCOMP_KILL()) == KIRA_SECCOMP_OK);
    check_cond("Compile x86_64 denylist policy",
               kira_seccomp_compile(&pol, insns, 64U, &len) == KIRA_SECCOMP_OK);

    /* Verify BPF_ALU | BPF_AND | BPF_K with 0x40000000U is emitted */
    int found_x32_and = 0;
    for (size_t i = 0U; i < len; ++i) {
        if (insns[i].code == (BPF_ALU | BPF_AND | BPF_K) && insns[i].k == 0x40000000U) {
            found_x32_and = 1;
            break;
        }
    }
    check_cond("x86_64 BPF contains __X32_SYSCALL_BIT (0x40000000U) AND check", found_x32_and);

    uint32_t ret = 0U;
    struct seccomp_data d;

    /* Normal read(0) -> ALLOW */
    d = make_sc_data(AUDIT_ARCH_X86_64, 0, 0, 0, 0);
    check_cond("Denylist allows native x86_64 read (0)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_ALLOW);

    /* Normal execve(59) -> KILL_PROCESS */
    d = make_sc_data(AUDIT_ARCH_X86_64, 59, 0, 0, 0);
    check_cond("Denylist kills native x86_64 execve (59)",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    /* x32 execve (0x40000000 | 59) -> MUST be killed, not allowed! */
    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)(0x40000000U | 59U), 0, 0, 0);
    check_cond("x32 ABI execve (0x4000003b) rejected with KILL_PROCESS",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    /* x32 read (0x40000000 | 0) -> MUST be rejected even on default-ALLOW policy */
    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)0x40000000U, 0, 0, 0);
    check_cond("x32 ABI bit alone (0x40000000) rejected with KILL_PROCESS",
               kira_seccomp_eval(insns, len, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    /* parse_u32_token ERANGE overflow & trailing garbage rejections */
    size_t err_line = 0U;
    check_cond("Parser rejects ERANGE u32 overflow in arch directive",
               kira_seccomp_policy_parse(&pol, "arch 99999999999999999999999999999999\n", &err_line)
               == KIRA_SECCOMP_ERR_PARSE && err_line == 1U);
    check_cond("Parser rejects 2^32 overflow in arch directive",
               kira_seccomp_policy_parse(&pol, "arch 4294967296\n", &err_line)
               == KIRA_SECCOMP_ERR_PARSE && err_line == 1U);
    check_cond("Parser rejects hex > u32 max in arch directive",
               kira_seccomp_policy_parse(&pol, "arch 0x100000000\n", &err_line)
               == KIRA_SECCOMP_ERR_PARSE && err_line == 1U);
    check_cond("Parser rejects trailing garbage in numeric syscall",
               kira_seccomp_policy_parse(&pol, "allow 123abc\n", &err_line)
               == KIRA_SECCOMP_ERR_PARSE && err_line == 1U);
}

/* 9. RFC-W26-T3: N33a KIRA_SECCOMP_ACT_USER_NOTIF & Q1 madvise args[2] BPF filter */
static void test_user_notif_and_madvise_bpf(void) {
    /* N33a: KIRA_SECCOMP_ACT_USER_NOTIF == 0x7fc00000U */
    check_cond("KIRA_SECCOMP_ACT_USER_NOTIF == 0x7fc00000U",
               KIRA_SECCOMP_ACT_USER_NOTIF == 0x7fc00000U);
#ifdef SECCOMP_RET_USER_NOTIF
    check_cond("KIRA_SECCOMP_ACT_USER_NOTIF matches kernel SECCOMP_RET_USER_NOTIF",
               KIRA_SECCOMP_ACT_USER_NOTIF == SECCOMP_RET_USER_NOTIF);
#endif

    /* Q1: kira_seccomp_eval_madvise_arg() allowlist vs MADV_HWPOISON & unknown */
    const uint64_t allowed_advice[] = { 0ULL, 4ULL, 8ULL, 10ULL, 102ULL, 103ULL };
    int all_allowed_ok = 1;
    for (size_t i = 0U; i < sizeof(allowed_advice) / sizeof(allowed_advice[0]); ++i) {
        if (kira_seccomp_eval_madvise_arg(allowed_advice[i]) != SECCOMP_RET_ALLOW) {
            all_allowed_ok = 0;
        }
    }
    check_cond("eval_madvise_arg allows {0, 4, 8, 10, 102, 103} -> SECCOMP_RET_ALLOW",
               all_allowed_ok);
    check_cond("eval_madvise_arg allows MADV_GUARD_INSTALL (102) -> SECCOMP_RET_ALLOW",
               kira_seccomp_eval_madvise_arg(102ULL) == SECCOMP_RET_ALLOW);
    check_cond("eval_madvise_arg allows MADV_GUARD_REMOVE (103) -> SECCOMP_RET_ALLOW",
               kira_seccomp_eval_madvise_arg(103ULL) == SECCOMP_RET_ALLOW);
    check_cond("eval_madvise_arg rejects MADV_HWPOISON (100) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval_madvise_arg(100ULL) == SECCOMP_RET_KILL_PROCESS);
    check_cond("eval_madvise_arg rejects MADV_SOFT_OFFLINE (101) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval_madvise_arg(101ULL) == SECCOMP_RET_KILL_PROCESS);
    check_cond("eval_madvise_arg rejects MADV_RANDOM (1) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval_madvise_arg(1ULL) == SECCOMP_RET_KILL_PROCESS);
    check_cond("eval_madvise_arg rejects high-32 spoof ((1ULL<<32)|102) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval_madvise_arg((1ULL << 32) | 102ULL) == SECCOMP_RET_KILL_PROCESS);

    /* Q1: kira_seccomp_build_madvise_bpf() validation & bytecode generation */
    struct sock_filter insns[32];
    size_t count = 0U;
    check_cond("build_madvise_bpf rejects NULL out_insns",
               kira_seccomp_build_madvise_bpf(NULL, 32U, &count) == KIRA_SECCOMP_ERR_ARGS);
    check_cond("build_madvise_bpf rejects NULL out_count",
               kira_seccomp_build_madvise_bpf(insns, 32U, NULL) == KIRA_SECCOMP_ERR_ARGS);
    check_cond("build_madvise_bpf rejects too-small buffer with BUFSIZE",
               kira_seccomp_build_madvise_bpf(insns, 4U, &count) == KIRA_SECCOMP_ERR_BUFSIZE);

    check_cond("build_madvise_bpf succeeds and produces 16 verified instructions",
               kira_seccomp_build_madvise_bpf(insns, 32U, &count) == KIRA_SECCOMP_OK &&
               count == 16U);
    check_cond("madvise BPF passes static verifier",
               kira_seccomp_verify(insns, count, NULL) == KIRA_SECCOMP_OK);

    /* Evaluate generated madvise BPF program via software cBPF VM */
    uint32_t ret = 0U;
    struct seccomp_data d;

    d = make_sc_data(AUDIT_ARCH_X86_64, 0, 0, 0, 100ULL);
    check_cond("madvise BPF allows non-madvise syscall (read, nr=0)",
               kira_seccomp_eval(insns, count, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_ALLOW);

    int bpf_allowed_ok = 1;
    for (size_t i = 0U; i < sizeof(allowed_advice) / sizeof(allowed_advice[0]); ++i) {
        d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)__NR_madvise, 0x1000ULL, 4096ULL, allowed_advice[i]);
        if (kira_seccomp_eval(insns, count, &d, &ret, NULL) != KIRA_SECCOMP_OK ||
            ret != SECCOMP_RET_ALLOW) {
            bpf_allowed_ok = 0;
        }
    }
    check_cond("madvise BPF allows all allowlisted args[2] {0,4,8,10,102,103}",
               bpf_allowed_ok);

    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)__NR_madvise, 0x1000ULL, 4096ULL, 102ULL);
    check_cond("madvise BPF allows MADV_GUARD_INSTALL (102)",
               kira_seccomp_eval(insns, count, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)__NR_madvise, 0x1000ULL, 4096ULL, 103ULL);
    check_cond("madvise BPF allows MADV_GUARD_REMOVE (103)",
               kira_seccomp_eval(insns, count, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_ALLOW);

    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)__NR_madvise, 0x1000ULL, 4096ULL, 100ULL);
    check_cond("madvise BPF kills MADV_HWPOISON (100) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval(insns, count, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)__NR_madvise, 0x1000ULL, 4096ULL, 101ULL);
    check_cond("madvise BPF kills MADV_SOFT_OFFLINE (101) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval(insns, count, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);

    d = make_sc_data(AUDIT_ARCH_X86_64, (int32_t)__NR_madvise, 0x1000ULL, 4096ULL, (1ULL << 32) | 102ULL);
    check_cond("madvise BPF kills high-32 spoof ((1ULL<<32)|102) -> SECCOMP_RET_KILL_PROCESS",
               kira_seccomp_eval(insns, count, &d, &ret, NULL) == KIRA_SECCOMP_OK &&
               ret == SECCOMP_RET_KILL_PROCESS);
}

/* 10. RFC-W27-T3 K1: io_uring -ENOSYS vs CVE Filter reconciliation */
static void test_uring_policy_reconciliation(void) {
    check_cond("io_uring_setup removed from declarative syscall table (never EPERM)",
               kira_seccomp_syscall_nr_x86_64("io_uring_setup") == -1 &&
               kira_seccomp_syscall_name_x86_64(425) == NULL);

    check_cond("uring policy: strict -> KIRA_URING_POLICY_ENOSYS",
               kira_seccomp_uring_policy_for_profile("strict") == KIRA_URING_POLICY_ENOSYS);
    check_cond("uring policy: pwa -> KIRA_URING_POLICY_ENOSYS",
               kira_seccomp_uring_policy_for_profile("pwa") == KIRA_URING_POLICY_ENOSYS);
    check_cond("uring policy: network -> KIRA_URING_POLICY_ENOSYS",
               kira_seccomp_uring_policy_for_profile("network") == KIRA_URING_POLICY_ENOSYS);
    check_cond("uring policy: NULL -> KIRA_URING_POLICY_ENOSYS (fail-safe)",
               kira_seccomp_uring_policy_for_profile(NULL) == KIRA_URING_POLICY_ENOSYS);
    check_cond("uring policy: unknown profile -> KIRA_URING_POLICY_ENOSYS (fail-safe)",
               kira_seccomp_uring_policy_for_profile("custom_unknown") == KIRA_URING_POLICY_ENOSYS);
    check_cond("uring policy: empty string -> KIRA_URING_POLICY_ENOSYS (fail-safe)",
               kira_seccomp_uring_policy_for_profile("") == KIRA_URING_POLICY_ENOSYS);

    check_cond("uring policy: gaming -> KIRA_URING_POLICY_CVE_FILTER",
               kira_seccomp_uring_policy_for_profile("gaming") == KIRA_URING_POLICY_CVE_FILTER);
    check_cond("uring policy: GAMING -> KIRA_URING_POLICY_CVE_FILTER",
               kira_seccomp_uring_policy_for_profile("GAMING") == KIRA_URING_POLICY_CVE_FILTER);
    check_cond("uring policy: Gaming (mixed case) -> KIRA_URING_POLICY_CVE_FILTER",
               kira_seccomp_uring_policy_for_profile("Gaming") == KIRA_URING_POLICY_CVE_FILTER);
}

static uint64_t seccomp_xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void test_adversarial_replay(void) {
    uint64_t rng = 0x5EC0C0FFEE123456ULL;
    struct sock_filter insns[32];
    struct seccomp_data data;
    memset(&data, 0, sizeof(data));
    data.arch = AUDIT_ARCH_X86_64;

    int verified_count = 0;
    for (int iter = 0; iter < 256; iter++) {
        size_t len = 1u + (size_t)(seccomp_xorshift64(&rng) % 32u);
        for (size_t i = 0; i < len; i++) {
            uint64_t r = seccomp_xorshift64(&rng);
            insns[i].code = (uint16_t)(r & 0xFFFFu);
            insns[i].jt   = (uint8_t)((r >> 16) & 0xFFu);
            insns[i].jf   = (uint8_t)((r >> 24) & 0xFFu);
            insns[i].k    = (uint32_t)(r >> 32);
        }
        size_t err_pc = 0;
        int vrc = kira_seccomp_verify(insns, len, &err_pc);
        if (vrc == KIRA_SECCOMP_OK) {
            verified_count++;
            uint32_t ret = 0;
            size_t steps = 0;
            int erc = kira_seccomp_eval(insns, len, &data, &ret, &steps);
            check_cond("replayable verified cBPF evaluates cleanly",
                       erc == KIRA_SECCOMP_OK || erc == KIRA_SECCOMP_ERR_EVAL);
        } else {
            check_cond("replayable invalid cBPF err_pc < len", err_pc < len);
        }

        /* Also ensure verify_filter rejects random programs without crashing */
        int f_rc = kira_seccomp_verify_filter(insns, len, AUDIT_ARCH_X86_64, &err_pc);
        check_cond("replayable verify_filter returns bounded status",
                   f_rc == KIRA_SECCOMP_OK || f_rc == KIRA_SECCOMP_ERR_VERIFY);
    }
    check_cond("replayable cBPF fuzz loop completed", verified_count >= 0);

    /* Malformed policy text fuzzing */
    const char *bad_policies[] = {
        "arch 99999999999999\n",
        "default bogus\n",
        "allow nonexistent_syscall_xyz\n",
        "errno 70000 read\n",
        "allow read extra_garbage\n",
        "\x01\x02\x03\n"
    };
    kira_seccomp_policy_t pol;
    for (size_t i = 0; i < sizeof(bad_policies) / sizeof(bad_policies[0]); i++) {
        size_t err_line = 0;
        int prc = kira_seccomp_policy_parse(&pol, bad_policies[i], &err_line);
        check_cond("malformed seccomp policy text rejected", prc != KIRA_SECCOMP_OK);
    }
}

int main(void) {
    printf("=== KiraOS v2.0.0 Seccomp-BPF Policy Compiler Test Suite ===\n");
    test_arch_check_and_bytecode_layout();
    test_all_actions_and_defaults();
    test_argument_predicates();
    test_declarative_policy_parser();
    test_static_verifier_rejections();
    test_software_bpf_vm_isa();
    test_scale_errors_and_disasm();
    test_x32_bypass_closure_and_u32_overflow();
    test_user_notif_and_madvise_bpf();
    test_uring_policy_reconciliation();
    test_adversarial_replay();

    printf("\nSummary: %d/%d checks passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
