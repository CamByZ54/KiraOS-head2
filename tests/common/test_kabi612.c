#define _GNU_SOURCE

#include "kira_kabi612.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif

#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif

#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup __NR_io_uring_setup
#endif

#ifndef SYS_io_uring_enter
#define SYS_io_uring_enter __NR_io_uring_enter
#endif

#ifndef SYS_io_uring_register
#define SYS_io_uring_register __NR_io_uring_register
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#if defined(__x86_64__)
#define KIRA_TEST_AUDIT_ARCH AUDIT_ARCH_X86_64
#define KIRA_TEST_CVE_INSNS 11U
#define KIRA_TEST_CVE_BPF_JSON "\"bpf_insn_count\":11"
#ifdef __X32_SYSCALL_BIT
#define KIRA_TEST_X32_BIT ((uint32_t)__X32_SYSCALL_BIT)
#else
#define KIRA_TEST_X32_BIT 0x40000000U
#endif
#elif defined(__aarch64__)
#define KIRA_TEST_AUDIT_ARCH AUDIT_ARCH_AARCH64
#define KIRA_TEST_CVE_INSNS 9U
#define KIRA_TEST_CVE_BPF_JSON "\"bpf_insn_count\":9"
#elif defined(__riscv) && (__riscv_xlen == 64)
#define KIRA_TEST_AUDIT_ARCH AUDIT_ARCH_RISCV64
#define KIRA_TEST_CVE_INSNS 9U
#define KIRA_TEST_CVE_BPF_JSON "\"bpf_insn_count\":9"
#else
#error "Unsupported architecture for seccomp AUDIT_ARCH test"
#endif

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

static void test_probe_and_json(void) {
    kira_kabi_caps_t caps;
    kira_kabi_caps_t caps2;
    EXPECT_EQ_INT(kira_kabi_probe_caps(NULL), -EINVAL, "probe_caps rejects NULL");
    EXPECT_EQ_INT(kira_kabi_probe_caps(&caps), 0, "probe_caps succeeds");
    EXPECT_EQ_INT(kira_kabi_probe_caps(&caps2), 0, "second probe_caps succeeds");
    EXPECT_TRUE(caps.has_cet_shstk == caps2.has_cet_shstk, "has_cet_shstk is populated deterministically");
    EXPECT_TRUE(caps.has_madv_guard == caps2.has_madv_guard, "has_madv_guard is populated deterministically");
    EXPECT_TRUE(caps.blocks_uring_blind_reg, "uring blind-register filter ready");
    EXPECT_TRUE(caps.bpf_insn_count == KIRA_TEST_CVE_INSNS, "bpf_insn_count matches arch expected count");

    char json[256];
    int n = kira_kabi_format_json(&caps, json, sizeof(json));
    EXPECT_TRUE(n > 0 && (size_t)n < sizeof(json), "format_json succeeds");
    EXPECT_TRUE(strstr(json, "\"has_mseal\":") != NULL, "json has has_mseal");
    EXPECT_TRUE(strstr(json, "\"has_pidfd_get_info\":") != NULL, "json has has_pidfd_get_info");
    EXPECT_TRUE(strstr(json, "\"has_memfd_secret\":") != NULL, "json has has_memfd_secret");
    EXPECT_TRUE(strstr(json, "\"has_cet_shstk\":") != NULL, "json has has_cet_shstk");
    EXPECT_TRUE(strstr(json, caps.has_madv_guard ? "\"has_madv_guard\":true" : "\"has_madv_guard\":false") != NULL,
                "json has has_madv_guard matching probed cap");
    EXPECT_TRUE(strstr(json, "\"blocks_uring_blind_reg\":true") != NULL, "json has blocks_uring_blind_reg:true");
    EXPECT_TRUE(strstr(json, KIRA_TEST_CVE_BPF_JSON) != NULL, "json has expected bpf_insn_count");

    char tiny[8];
    EXPECT_EQ_INT(kira_kabi_format_json(&caps, tiny, sizeof(tiny)), -ENOBUFS, "format_json rejects small buffer");
    EXPECT_EQ_INT(kira_kabi_format_json(NULL, json, sizeof(json)), -EINVAL, "format_json rejects NULL caps");
    EXPECT_EQ_INT(kira_kabi_format_json(&caps, NULL, sizeof(json)), -EINVAL, "format_json rejects NULL buf");
    EXPECT_EQ_INT(kira_kabi_format_json(&caps, json, 0), -EINVAL, "format_json rejects zero cap");
}

static void test_lock_shstk(void) {
    EXPECT_EQ_INT(kira_kabi_lock_shstk(NULL), 0, "lock_shstk accepts NULL out_locked");

    bool locked = true;
    EXPECT_EQ_INT(kira_kabi_lock_shstk(&locked), 0, "lock_shstk returns 0 cleanly");

    kira_kabi_caps_t c1;
    kira_kabi_caps_t c2;
    EXPECT_EQ_INT(kira_kabi_probe_caps(&c1), 0, "probe_caps after lock_shstk succeeds (1)");
    EXPECT_EQ_INT(kira_kabi_probe_caps(&c2), 0, "probe_caps after lock_shstk succeeds (2)");
    EXPECT_TRUE(c1.has_cet_shstk == c2.has_cet_shstk, "has_cet_shstk remains deterministic after lock_shstk");
    if (locked) {
        EXPECT_TRUE(c1.has_cet_shstk, "has_cet_shstk is true when lock_shstk succeeded");
    }
}

static void test_bpf_filter_and_seccomp(void) {
    size_t count = 0;
    EXPECT_EQ_INT(kira_kabi_build_uring_cve_filter(NULL, 0, &count), 0, "filter size query succeeds");
    EXPECT_TRUE(count == KIRA_TEST_CVE_INSNS, "filter size query returns expected arch count");
    EXPECT_EQ_INT(kira_kabi_build_uring_cve_filter(NULL, 0, NULL), -EINVAL, "filter rejects NULL/NULL");

    struct sock_filter small[KIRA_TEST_CVE_INSNS - 1U];
    EXPECT_EQ_INT(kira_kabi_build_uring_cve_filter(small, KIRA_TEST_CVE_INSNS - 1U, &count), -ENOBUFS,
                  "filter rejects undersized buffer");

    struct sock_filter insns[16];
    count = 0;
    EXPECT_EQ_INT(kira_kabi_build_uring_cve_filter(insns, 16, &count), 0, "filter build succeeds");
    EXPECT_TRUE(count == KIRA_TEST_CVE_INSNS, "filter outputs expected arch instruction count");

    /* Arch validation instructions [0..2] */
    EXPECT_TRUE(insns[0].code == (BPF_LD | BPF_W | BPF_ABS), "insn[0] loads arch");
    EXPECT_TRUE(insns[0].k == (uint32_t)offsetof(struct seccomp_data, arch), "insn[0] offset is arch");
    EXPECT_TRUE(insns[1].code == (BPF_JMP | BPF_JEQ | BPF_K), "insn[1] compares arch");
    EXPECT_TRUE(insns[1].k == (uint32_t)KIRA_TEST_AUDIT_ARCH, "insn[1] matches native AUDIT_ARCH");
    EXPECT_TRUE(insns[1].jt == 1 && insns[1].jf == 0, "insn[1] skips KILL on match or falls through to KILL");
    EXPECT_TRUE(insns[2].code == (BPF_RET | BPF_K), "insn[2] returns on arch mismatch");
    EXPECT_TRUE(insns[2].k == (uint32_t)SECCOMP_RET_KILL_PROCESS, "insn[2] returns SECCOMP_RET_KILL_PROCESS");

    /* Syscall nr load [3] */
    EXPECT_TRUE(insns[3].code == (BPF_LD | BPF_W | BPF_ABS), "insn[3] loads nr");
    EXPECT_TRUE(insns[3].k == (uint32_t)offsetof(struct seccomp_data, nr), "insn[3] offset is nr");

#if defined(__x86_64__)
    /* P1-A x32 ABI guard instructions [4..5] */
    EXPECT_TRUE(insns[4].code == (BPF_JMP | BPF_JGE | BPF_K), "insn[4] checks x32 syscall bit");
    EXPECT_TRUE(insns[4].k == KIRA_TEST_X32_BIT, "insn[4] compares against __X32_SYSCALL_BIT");
    EXPECT_TRUE(insns[4].jt == 0 && insns[4].jf == 1, "insn[4] kills x32 or continues to io_uring check");
    EXPECT_TRUE(insns[5].code == (BPF_RET | BPF_K), "insn[5] returns on x32");
    EXPECT_TRUE(insns[5].k == (uint32_t)SECCOMP_RET_KILL_PROCESS, "insn[5] returns SECCOMP_RET_KILL_PROCESS");
    const size_t nr_base = 6U;
#else
    const size_t nr_base = 4U;
#endif

    /* Syscall nr and arg0 validation instructions [nr_base .. nr_base+4] */
    EXPECT_TRUE(insns[nr_base + 0U].code == (BPF_JMP | BPF_JEQ | BPF_K), "nr_base+0 compares nr");
    EXPECT_TRUE(insns[nr_base + 0U].k == (uint32_t)__NR_io_uring_register, "nr_base+0 matches __NR_io_uring_register");
    EXPECT_TRUE(insns[nr_base + 0U].jt == 0 && insns[nr_base + 0U].jf == 3, "nr_base+0 jumps to arg0 check or ALLOW");
    EXPECT_TRUE(insns[nr_base + 1U].code == (BPF_LD | BPF_W | BPF_ABS), "nr_base+1 loads arg0");
    EXPECT_TRUE(insns[nr_base + 2U].code == (BPF_JMP | BPF_JEQ | BPF_K), "nr_base+2 compares arg0");
    EXPECT_TRUE(insns[nr_base + 2U].k == (uint32_t)-1, "nr_base+2 matches (uint32_t)-1");
    EXPECT_TRUE(insns[nr_base + 2U].jt == 0 && insns[nr_base + 2U].jf == 1, "nr_base+2 jumps to EPERM or ALLOW");
    EXPECT_TRUE(insns[nr_base + 3U].code == (BPF_RET | BPF_K), "nr_base+3 returns");
    EXPECT_TRUE(insns[nr_base + 3U].k == (uint32_t)(SECCOMP_RET_ERRNO | EPERM), "nr_base+3 returns EPERM");
    EXPECT_TRUE(insns[nr_base + 4U].code == (BPF_RET | BPF_K), "nr_base+4 returns");
    EXPECT_TRUE(insns[nr_base + 4U].k == (uint32_t)SECCOMP_RET_ALLOW, "nr_base+4 returns ALLOW");

    /* Verify live kernel enforcement in an isolated forked child using kira_kabi_attach_uring_cve_filter() */
    pid_t child = fork();
    EXPECT_TRUE(child >= 0, "fork for live seccomp attach regression test succeeds");
    if (child == 0) {
        if (kira_kabi_attach_uring_cve_filter() != 0) {
            _exit(10);
        }

        /* Blocked: CVE-2026-99802 blind io_uring_register(fd=-1, ...) */
        errno = 0;
        long r1 = syscall(SYS_io_uring_register, -1, 0, NULL, 0);
        if (r1 != -1 || (errno != EPERM && errno != ENOSYS)) {
            _exit(12);
        }

        /* Allowed through filter (kernel returns EBADF/ENOSYS, not filter EPERM) */
        errno = 0;
        long r2 = syscall(SYS_io_uring_register, 99999U, 0U, NULL, 0U);
        if (r2 == 0 || errno == EPERM) {
            _exit(13);
        }

        /* Unrelated syscall still works */
        if (getpid() <= 0) {
            _exit(14);
        }
        _exit(0);
    } else if (child > 0) {
        int status = 0;
        EXPECT_TRUE(waitpid(child, &status, 0) == child, "waitpid on seccomp child succeeds");
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "attached seccomp filter blocked io_uring_register(-1) with EPERM/ENOSYS and passed valid calls");
    }
}

static void test_uring_enosys_filter(void) {
    struct sock_filter insns[16];
    EXPECT_TRUE(kira_kabi_build_uring_enosys_filter(NULL, 16) == 0U,
                "enosys filter rejects NULL out buffer");
    EXPECT_TRUE(kira_kabi_build_uring_enosys_filter(insns, 4) == 0U,
                "enosys filter rejects undersized out buffer");

    size_t n = kira_kabi_build_uring_enosys_filter(insns, 16);
#if defined(__x86_64__)
    const size_t expected_n = 11U;
    const size_t nr_base = 6U;
#else
    const size_t expected_n = 9U;
    const size_t nr_base = 4U;
#endif
    EXPECT_TRUE(n == expected_n, "enosys filter outputs expected BPF instruction count");

    /* Arch validation instructions [0..2] */
    EXPECT_TRUE(insns[0].code == (BPF_LD | BPF_W | BPF_ABS), "enosys[0] loads arch");
    EXPECT_TRUE(insns[0].k == (uint32_t)offsetof(struct seccomp_data, arch), "enosys[0] offset is arch");
    EXPECT_TRUE(insns[1].code == (BPF_JMP | BPF_JEQ | BPF_K), "enosys[1] compares arch");
    EXPECT_TRUE(insns[1].k == (uint32_t)KIRA_TEST_AUDIT_ARCH, "enosys[1] matches native AUDIT_ARCH");
    EXPECT_TRUE(insns[1].jt == 1 && insns[1].jf == 0, "enosys[1] skips KILL on arch match");
    EXPECT_TRUE(insns[2].code == (BPF_RET | BPF_K), "enosys[2] returns on arch mismatch");
    EXPECT_TRUE(insns[2].k == (uint32_t)SECCOMP_RET_KILL_PROCESS, "enosys[2] kills on arch mismatch");

    /* Syscall nr load [3] */
    EXPECT_TRUE(insns[3].code == (BPF_LD | BPF_W | BPF_ABS), "enosys[3] loads nr");
    EXPECT_TRUE(insns[3].k == (uint32_t)offsetof(struct seccomp_data, nr), "enosys[3] offset is nr");

#if defined(__x86_64__)
    /* x32 ABI guard [4..5] */
    EXPECT_TRUE(insns[4].code == (BPF_JMP | BPF_JGE | BPF_K), "enosys[4] checks x32 syscall bit");
    EXPECT_TRUE(insns[4].k == KIRA_TEST_X32_BIT, "enosys[4] compares against __X32_SYSCALL_BIT");
    EXPECT_TRUE(insns[4].jt == 0 && insns[4].jf == 1, "enosys[4] kills x32 or continues");
    EXPECT_TRUE(insns[5].code == (BPF_RET | BPF_K), "enosys[5] returns on x32");
    EXPECT_TRUE(insns[5].k == (uint32_t)SECCOMP_RET_KILL_PROCESS, "enosys[5] kills x32 process");
#endif

    /* io_uring syscall comparisons + ENOSYS + ALLOW */
    EXPECT_TRUE(insns[nr_base + 0U].code == (BPF_JMP | BPF_JEQ | BPF_K) &&
                insns[nr_base + 0U].k == (uint32_t)__NR_io_uring_setup &&
                insns[nr_base + 0U].jt == 2 && insns[nr_base + 0U].jf == 0,
                "enosys filter matches __NR_io_uring_setup");
    EXPECT_TRUE(insns[nr_base + 1U].code == (BPF_JMP | BPF_JEQ | BPF_K) &&
                insns[nr_base + 1U].k == (uint32_t)__NR_io_uring_enter &&
                insns[nr_base + 1U].jt == 1 && insns[nr_base + 1U].jf == 0,
                "enosys filter matches __NR_io_uring_enter");
    EXPECT_TRUE(insns[nr_base + 2U].code == (BPF_JMP | BPF_JEQ | BPF_K) &&
                insns[nr_base + 2U].k == (uint32_t)__NR_io_uring_register &&
                insns[nr_base + 2U].jt == 0 && insns[nr_base + 2U].jf == 1,
                "enosys filter matches __NR_io_uring_register");
    EXPECT_TRUE(insns[nr_base + 3U].code == (BPF_RET | BPF_K) &&
                insns[nr_base + 3U].k == (uint32_t)(SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
                "enosys filter returns SECCOMP_RET_ERRNO | ENOSYS");
    EXPECT_TRUE(insns[nr_base + 4U].code == (BPF_RET | BPF_K) &&
                insns[nr_base + 4U].k == (uint32_t)SECCOMP_RET_ALLOW,
                "enosys filter defaults to SECCOMP_RET_ALLOW");

    /* Live kernel enforcement of ENOSYS filter in an isolated forked child */
    pid_t child = fork();
    EXPECT_TRUE(child >= 0, "fork for live ENOSYS seccomp test succeeds");
    if (child == 0) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(20);
        }
        struct sock_fprog fprog = {
            .len = (unsigned short)n,
            .filter = insns,
        };
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) != 0) {
            _exit(21);
        }

        errno = 0;
        if (syscall(SYS_io_uring_setup, 16U, NULL) != -1 || errno != ENOSYS) {
            _exit(22);
        }
        errno = 0;
        if (syscall(SYS_io_uring_enter, -1, 0U, 0U, 0U, NULL, 0U) != -1 || errno != ENOSYS) {
            _exit(23);
        }
        errno = 0;
        if (syscall(SYS_io_uring_register, -1, 0U, NULL, 0U) != -1 || errno != ENOSYS) {
            _exit(24);
        }
        if (getpid() <= 0) {
            _exit(25);
        }
        _exit(0);
    } else if (child > 0) {
        int status = 0;
        EXPECT_TRUE(waitpid(child, &status, 0) == child, "waitpid on ENOSYS seccomp child succeeds");
        EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "ENOSYS seccomp filter returned ENOSYS for all 3 io_uring syscalls and allowed getpid");
    }
}

static void test_uring_restrict_policy(void) {
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(NULL), -EINVAL,
                  "validate_uring_restrictions rejects NULL policy");

    const kira_uring_restrict_policy_t valid_min = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0x1U,
        .max_entries = 16U,
    };
    const kira_uring_restrict_policy_t valid_mid = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0x1FU,
        .max_entries = 256U,
    };
    const kira_uring_restrict_policy_t valid_max = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0xFFFFFFFFU,
        .max_entries = 1024U,
    };
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&valid_min), 0,
                  "validate_uring_restrictions accepts min valid policy");
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&valid_mid), 0,
                  "validate_uring_restrictions accepts mid valid policy");
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&valid_max), 0,
                  "validate_uring_restrictions accepts max valid policy");

    const kira_uring_restrict_policy_t no_r_disabled = {
        .setup_r_disabled = false,
        .allowed_ops_mask = 0x1U,
        .max_entries = 64U,
    };
    const kira_uring_restrict_policy_t empty_ops = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0U,
        .max_entries = 64U,
    };
    const kira_uring_restrict_policy_t entries_too_low = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0x1U,
        .max_entries = 15U,
    };
    const kira_uring_restrict_policy_t entries_too_high = {
        .setup_r_disabled = true,
        .allowed_ops_mask = 0x1U,
        .max_entries = 1025U,
    };
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&no_r_disabled), -EPERM,
                  "validate_uring_restrictions rejects setup_r_disabled=false with -EPERM");
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&empty_ops), -EPERM,
                  "validate_uring_restrictions rejects empty allowed_ops_mask with -EPERM");
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&entries_too_low), -EPERM,
                  "validate_uring_restrictions rejects max_entries < 16 with -EPERM");
    EXPECT_EQ_INT(kira_kabi_validate_uring_restrictions(&entries_too_high), -EPERM,
                  "validate_uring_restrictions rejects max_entries > 1024 with -EPERM");
}

static void test_close_inherited_fds(void) {
    EXPECT_EQ_INT(kira_kabi_close_inherited_fds(0U), -EINVAL, "close_inherited_fds rejects fd 0");
    EXPECT_EQ_INT(kira_kabi_close_inherited_fds(1U), -EINVAL, "close_inherited_fds rejects fd 1");
    EXPECT_EQ_INT(kira_kabi_close_inherited_fds(2U), -EINVAL, "close_inherited_fds rejects fd 2");

    int pfd[2] = {-1, -1};
    EXPECT_EQ_INT(pipe(pfd), 0, "pipe() creates FDs >= 3 without O_CLOEXEC");
    if (pfd[0] < 0 || pfd[1] < 0) {
        return;
    }

    EXPECT_TRUE(pfd[0] >= 3 && pfd[1] >= 3, "pipe FDs are >= 3");

    int f0_before = fcntl(pfd[0], F_GETFD);
    int f1_before = fcntl(pfd[1], F_GETFD);
    EXPECT_TRUE(f0_before >= 0 && (f0_before & FD_CLOEXEC) == 0,
                "pipe read FD initially lacks FD_CLOEXEC");
    EXPECT_TRUE(f1_before >= 0 && (f1_before & FD_CLOEXEC) == 0,
                "pipe write FD initially lacks FD_CLOEXEC");

    EXPECT_EQ_INT(kira_kabi_close_inherited_fds(3U), 0,
                  "close_inherited_fds(3) succeeds");

    int f0_after = fcntl(pfd[0], F_GETFD);
    int f1_after = fcntl(pfd[1], F_GETFD);
    EXPECT_TRUE(f0_after >= 0 && (f0_after & FD_CLOEXEC) != 0,
                "pipe read FD has FD_CLOEXEC set after close_inherited_fds");
    EXPECT_TRUE(f1_after >= 0 && (f1_after & FD_CLOEXEC) != 0,
                "pipe write FD has FD_CLOEXEC set after close_inherited_fds");

    close(pfd[0]);
    close(pfd[1]);
}

static void test_seal_ro_page(void) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_len = (ps > 0) ? (size_t)ps : 4096U;
    bool msealed = false;

    EXPECT_EQ_INT(kira_kabi_seal_ro_page(NULL, page_len, &msealed), -EINVAL, "seal rejects NULL addr");
    EXPECT_EQ_INT(kira_kabi_seal_ro_page((void *)(uintptr_t)page_len, 0, &msealed), -EINVAL, "seal rejects zero len");

    void *page = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(page != MAP_FAILED, "mmap anonymous page succeeds");
    if (page == MAP_FAILED) {
        return;
    }

    /* Unaligned address and unaligned length must fail with -EINVAL */
    EXPECT_EQ_INT(kira_kabi_seal_ro_page((char *)page + 1, page_len, &msealed), -EINVAL,
                  "seal rejects unaligned addr");
    EXPECT_EQ_INT(kira_kabi_seal_ro_page(page, page_len - 1, &msealed), -EINVAL,
                  "seal rejects unaligned len");

    const char *tag = "KIRA_KABI612_RO";
    memcpy(page, tag, strlen(tag) + 1U);

    EXPECT_EQ_INT(kira_kabi_seal_ro_page(page, page_len, &msealed), 0, "seal_ro_page succeeds");
    EXPECT_TRUE(memcmp(page, tag, strlen(tag) + 1U) == 0, "sealed page retains readable contents");

    if (msealed) {
        /* mseal(2) prevents re-enabling write permissions or unmapping */
        errno = 0;
        EXPECT_TRUE(mprotect(page, page_len, PROT_READ | PROT_WRITE) != 0 && errno == EPERM,
                    "msealed page blocks mprotect(PROT_READ|PROT_WRITE) with EPERM");
        errno = 0;
        EXPECT_TRUE(munmap(page, page_len) != 0 && errno == EPERM,
                    "msealed page blocks munmap with EPERM");
    } else {
        EXPECT_EQ_INT(munmap(page, page_len), 0, "fallback RO page unmaps cleanly");
    }
}

static void test_guard_install_remove(void) {
    EXPECT_EQ_INT(KIRA_MADV_GUARD_INSTALL, 102, "KIRA_MADV_GUARD_INSTALL is 102");
    EXPECT_EQ_INT(KIRA_MADV_GUARD_REMOVE, 103, "KIRA_MADV_GUARD_REMOVE is 103");

    long ps = sysconf(_SC_PAGESIZE);
    size_t page_len = (ps > 0) ? (size_t)ps : 4096U;
    bool used_madv_guard = true;

    EXPECT_EQ_INT(kira_kabi_guard_install(NULL, page_len, &used_madv_guard), -EINVAL,
                  "guard_install rejects NULL addr");
    EXPECT_TRUE(!used_madv_guard, "guard_install resets used_madv_guard on error");
    EXPECT_EQ_INT(kira_kabi_guard_install((void *)(uintptr_t)page_len, 0, &used_madv_guard), -EINVAL,
                  "guard_install rejects zero len");
    EXPECT_EQ_INT(kira_kabi_guard_remove(NULL, page_len, false), -EINVAL,
                  "guard_remove rejects NULL addr");
    EXPECT_EQ_INT(kira_kabi_guard_remove((void *)(uintptr_t)page_len, 0, true), -EINVAL,
                  "guard_remove rejects zero len");

    void *page = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(page != MAP_FAILED, "mmap anonymous page for guard test succeeds");
    if (page == MAP_FAILED) {
        return;
    }

    /* Unaligned address and unaligned length must fail with -EINVAL */
    EXPECT_EQ_INT(kira_kabi_guard_install((char *)page + 1, page_len, &used_madv_guard), -EINVAL,
                  "guard_install rejects unaligned addr");
    EXPECT_EQ_INT(kira_kabi_guard_install(page, page_len - 1, &used_madv_guard), -EINVAL,
                  "guard_install rejects unaligned len");
    EXPECT_EQ_INT(kira_kabi_guard_remove((char *)page + 1, page_len, false), -EINVAL,
                  "guard_remove rejects unaligned addr");
    EXPECT_EQ_INT(kira_kabi_guard_remove(page, page_len - 1, true), -EINVAL,
                  "guard_remove rejects unaligned len");

    kira_kabi_caps_t caps;
    EXPECT_EQ_INT(kira_kabi_probe_caps(&caps), 0, "probe_caps succeeds before guard round-trip");

    const char *before_tag = "KIRA_GUARD_BEFORE";
    memcpy(page, before_tag, strlen(before_tag) + 1U);

    used_madv_guard = !caps.has_madv_guard;
    EXPECT_EQ_INT(kira_kabi_guard_install(page, page_len, &used_madv_guard), 0,
                  "guard_install succeeds");
    EXPECT_TRUE(used_madv_guard == caps.has_madv_guard,
                "guard_install used_madv_guard matches probed capability");

    /* Round-trip removal restores read/write usability */
    EXPECT_EQ_INT(kira_kabi_guard_remove(page, page_len, used_madv_guard), 0,
                  "guard_remove succeeds");

    const char *after_tag = "KIRA_GUARD_RESTORED";
    memcpy(page, after_tag, strlen(after_tag) + 1U);
    EXPECT_TRUE(memcmp(page, after_tag, strlen(after_tag) + 1U) == 0,
                "page is writable and readable after guard_remove");

    /* Verify NULL used_madv_guard output pointer is accepted cleanly */
    EXPECT_EQ_INT(kira_kabi_guard_install(page, page_len, NULL), 0,
                  "guard_install accepts NULL used_madv_guard");
    EXPECT_EQ_INT(kira_kabi_guard_remove(page, page_len, caps.has_madv_guard), 0,
                  "guard_remove after NULL out-param succeeds");

    EXPECT_EQ_INT(munmap(page, page_len), 0, "guard test page unmaps cleanly");
}

static void test_peer_pid_from_sock(void) {
    pid_t pid = -1;
    uid_t uid = (uid_t)-1;
    EXPECT_EQ_INT(kira_kabi_peer_pid_from_sock(-1, &pid, &uid), -EINVAL, "peer_pid rejects invalid fd");

    int sv[2] = {-1, -1};
    EXPECT_EQ_INT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0, "AF_UNIX socketpair succeeds");
    if (sv[0] < 0) {
        return;
    }

    EXPECT_EQ_INT(kira_kabi_peer_pid_from_sock(sv[0], NULL, NULL), -EINVAL, "peer_pid rejects NULL outputs");
    EXPECT_EQ_INT(kira_kabi_peer_pid_from_sock(sv[0], &pid, &uid), 0, "peer_pid succeeds on AF_UNIX");
    EXPECT_TRUE(pid == getpid(), "peer_pid matches getpid()");
    EXPECT_TRUE(uid == geteuid(), "peer_uid matches geteuid()");

    /* Repeated calls must not leak pidfd descriptors */
    for (int i = 0; i < 64; i++) {
        pid_t p2 = -1;
        EXPECT_EQ_INT(kira_kabi_peer_pid_from_sock(sv[1], &p2, NULL), 0, "repeated peer_pid succeeds");
    }

    close(sv[0]);
    close(sv[1]);
}

static void test_mte_sync(void) {
    EXPECT_EQ_INT(kira_kabi_enable_mte_sync(NULL), -EINVAL,
                  "enable_mte_sync rejects NULL status pointer");

    kira_mte_status_t st;
    memset(&st, 0x5A, sizeof(st));
    EXPECT_EQ_INT(kira_kabi_enable_mte_sync(&st), 0,
                  "enable_mte_sync returns 0 cleanly");
    EXPECT_TRUE(st.policy[0] != '\0', "enable_mte_sync populates non-empty policy");

#if defined(__aarch64__)
    EXPECT_TRUE(st.arch_aarch64, "aarch64 sets arch_aarch64=true");
    if (st.mte_sync_enabled) {
        EXPECT_TRUE(st.mte_supported, "mte_sync_enabled implies mte_supported");
        EXPECT_EQ_INT(st.prctl_errno, 0, "mte_sync_enabled records prctl_errno=0");
        EXPECT_TRUE(strcmp(st.policy, "aarch64-mte-tcf-sync") == 0,
                    "aarch64 MTE sync policy matches aarch64-mte-tcf-sync");
    } else {
        EXPECT_TRUE(!st.mte_supported, "disabled MTE reports mte_supported=false");
        EXPECT_TRUE(st.prctl_errno != 0, "disabled MTE records non-zero prctl_errno");
    }
#else
    EXPECT_TRUE(!st.arch_aarch64, "non-aarch64 sets arch_aarch64=false");
    EXPECT_TRUE(!st.mte_supported, "non-aarch64 sets mte_supported=false");
    EXPECT_TRUE(!st.mte_sync_enabled, "non-aarch64 sets mte_sync_enabled=false");
    EXPECT_EQ_INT(st.prctl_errno, 0, "non-aarch64 sets prctl_errno=0");
    EXPECT_TRUE(strcmp(st.policy, "x86_64-cet-ibt-shstk") == 0,
                "non-aarch64 sets policy to x86_64-cet-ibt-shstk");
#endif

    kira_mte_status_t st2;
    EXPECT_EQ_INT(kira_kabi_enable_mte_sync(&st2), 0,
                  "second enable_mte_sync call returns 0 cleanly");
    EXPECT_TRUE(st.arch_aarch64 == st2.arch_aarch64 &&
                st.mte_supported == st2.mte_supported &&
                st.mte_sync_enabled == st2.mte_sync_enabled &&
                st.prctl_errno == st2.prctl_errno &&
                strcmp(st.policy, st2.policy) == 0,
                "enable_mte_sync is deterministic across repeated calls");

    EXPECT_EQ_INT(kira_kabi_mte_selftest(), 0, "kira_kabi_mte_selftest passes");
}

static void test_w29_pidfd_crash_ring(void) {
    EXPECT_TRUE(sizeof(kira_kabi_crash_rec_t) == 64U,
                "sizeof(kira_kabi_crash_rec_t) is exactly 64 bytes");
    EXPECT_TRUE(KIRA_PIDFD_INFO_EXIT == (1ULL << 3),
                "KIRA_PIDFD_INFO_EXIT is 1ULL << 3");
    EXPECT_TRUE(KIRA_PIDFD_INFO_COREDUMP == (1ULL << 4),
                "KIRA_PIDFD_INFO_COREDUMP is 1ULL << 4");
    EXPECT_TRUE(KIRA_KABI_CRASH_RING_SLOTS == 64U,
                "KIRA_KABI_CRASH_RING_SLOTS is 64");

    kira_kabi_crash_ring_t ring;
    memset(&ring, 0, sizeof(ring));

    EXPECT_EQ_INT(kira_kabi_pidfd_record_exit(NULL, 0, "kira-init", 100ULL), -EINVAL,
                  "pidfd_record_exit rejects NULL ring");
    EXPECT_EQ_INT(kira_kabi_pidfd_record_exit(&ring, -1, "kira-init", 100ULL), -EINVAL,
                  "pidfd_record_exit rejects negative pidfd");

    int pfd[2] = {-1, -1};
    EXPECT_EQ_INT(pipe(pfd), 0, "pipe() succeeds for crash ring fallback test");
    if (pfd[0] < 0) {
        return;
    }

    /* Record 75 entries to verify 64-slot wraparound, NULL comm, and long comm truncation */
    const char *long_comm = "kira_daemon_extremely_long_process_name_over_32_bytes";
    for (uint32_t i = 0; i < 75U; i++) {
        const char *name = (i == 0U) ? NULL : ((i == 74U) ? long_comm : "kira-svc");
        EXPECT_EQ_INT(kira_kabi_pidfd_record_exit(&ring, pfd[0], name, 5000ULL + (uint64_t)i), 0,
                      "pidfd_record_exit records entry cleanly");
    }

    close(pfd[0]);
    close(pfd[1]);

    EXPECT_TRUE(ring.count == 64U, "crash ring count saturates at 64");
    EXPECT_TRUE(ring.head == (75U % 64U), "crash ring head wraps modulo 64");
    EXPECT_TRUE(ring.slots[0].mono_ns == 5064ULL, "slot 0 overwritten by entry 64");
    EXPECT_TRUE(ring.slots[10].mono_ns == 5074ULL, "slot 10 holds latest entry 74");
    EXPECT_TRUE(ring.slots[11].mono_ns == 5011ULL, "slot 11 retains oldest un-overwritten entry 11");
    EXPECT_TRUE(ring.slots[10].comm[31] == '\0', "long comm is NUL-terminated at index 31");
    EXPECT_TRUE(strlen(ring.slots[10].comm) == 31U &&
                memcmp(ring.slots[10].comm, long_comm, 31U) == 0,
                "long comm is truncated cleanly to 31 chars");

    EXPECT_EQ_INT(kira_kabi_w29_selftest(), 0, "kira_kabi_w29_selftest passes");
}

int main(void) {
    test_probe_and_json();
    test_lock_shstk();
    test_bpf_filter_and_seccomp();
    test_uring_enosys_filter();
    test_uring_restrict_policy();
    test_close_inherited_fds();
    test_seal_ro_page();
    test_guard_install_remove();
    test_peer_pid_from_sock();
    test_mte_sync();
    test_w29_pidfd_crash_ring();
    EXPECT_EQ_INT(kira_kabi_selftest(), 0, "kira_kabi_selftest passes");

    printf("test_kabi612: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
