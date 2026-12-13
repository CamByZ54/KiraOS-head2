#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_exec_sandbox.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define RUN_TEST(fn)                                                     \
    do {                                                                 \
        g_tests_run++;                                                   \
        fn();                                                            \
        g_tests_passed++;                                                \
        printf("[PASS] %s\n", #fn);                                      \
    } while (0)

static void test_init_and_invalid_args(void)
{
    kira_sbx_policy_t pol;
    kira_sandbox_policy_default(&pol);
    assert(pol.enforce_no_new_privs == true);
    assert(pol.disable_dumpable == true);
    assert(pol.rlimit_core == 0U);
    assert(pol.max_wx_bytes == KIRA_SBX_DEFAULT_MAX_BYTES);

    assert(kira_sandbox_init(NULL, &pol) == KIRA_SBX_ERR_INVAL);
    assert(kira_sandbox_destroy(NULL) == KIRA_SBX_ERR_INVAL);
    assert(kira_sandbox_apply(NULL) == KIRA_SBX_ERR_STATE);
    assert(kira_sandbox_verify_state(NULL, NULL) == KIRA_SBX_ERR_STATE);

    kira_sbx_ctx_t ctx;
    assert(kira_sandbox_init(&ctx, NULL) == KIRA_SBX_OK);
    assert(ctx.initialized == true);
    assert(ctx.applied == false);
    assert(ctx.page_size >= 4096U);

    void *ptr = NULL;
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size, PROT_READ, NULL) == KIRA_SBX_ERR_INVAL);
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size, 0x7FFFFFFF, &ptr) == KIRA_SBX_ERR_INVAL);
    assert(ptr == NULL);

    assert(kira_sandbox_strerror(KIRA_SBX_OK) != NULL);
    assert(kira_sandbox_strerror(KIRA_SBX_ERR_WX_VIOLATION) != NULL);
    assert(kira_sandbox_destroy(&ctx) == KIRA_SBX_OK);
}

static void test_wx_refusal_and_alignment(void)
{
    kira_sbx_ctx_t ctx;
    assert(kira_sandbox_init(&ctx, NULL) == KIRA_SBX_OK);

    void *ptr = NULL;

    /* Hard-reject PROT_WRITE | PROT_EXEC */
    errno = 0;
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size,
                                PROT_WRITE | PROT_EXEC, &ptr) == KIRA_SBX_ERR_WX_VIOLATION);
    assert(errno == EPERM);
    assert(ptr == NULL);
    assert(ctx.wx_rejections == 1U);

    /* Hard-reject PROT_READ | PROT_WRITE | PROT_EXEC */
    errno = 0;
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size,
                                PROT_READ | PROT_WRITE | PROT_EXEC, &ptr) == KIRA_SBX_ERR_WX_VIOLATION);
    assert(errno == EPERM);
    assert(ptr == NULL);
    assert(ctx.wx_rejections == 2U);

    /* Reject zero and unaligned lengths */
    assert(kira_sandbox_mmap_wx(&ctx, 0U, PROT_READ | PROT_WRITE, &ptr) == KIRA_SBX_ERR_UNALIGNED);
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size + 13U,
                                PROT_READ | PROT_WRITE, &ptr) == KIRA_SBX_ERR_UNALIGNED);
    assert(ctx.live_bytes == 0U);
    assert(ctx.live_pages == 0U);
    assert(ctx.live_regions == 0U);

    assert(kira_sandbox_destroy(&ctx) == KIRA_SBX_OK);
}

static void test_rw_to_rx_transition_and_mprotect_refusal(void)
{
    kira_sbx_ctx_t ctx;
    assert(kira_sandbox_init(&ctx, NULL) == KIRA_SBX_OK);

    void *page = NULL;
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size,
                                PROT_READ | PROT_WRITE, &page) == KIRA_SBX_OK);
    assert(page != NULL);
    assert((((uintptr_t)page) & (ctx.page_size - 1U)) == 0U);
    assert(ctx.live_bytes == ctx.page_size);
    assert(ctx.live_pages == 1U);
    assert(ctx.live_regions == 1U);

    /* Write deterministic pattern while RW */
    uint8_t *buf = (uint8_t *)page;
    const uint8_t pattern[8] = { 0x4B, 0x49, 0x52, 0x41, 0x57, 0x58, 0x01, 0x02 };
    memcpy(buf, pattern, sizeof(pattern));

    /* Hard-reject mprotect to W+X */
    errno = 0;
    assert(kira_sandbox_mprotect_wx(&ctx, page, ctx.page_size,
                                    PROT_READ | PROT_WRITE | PROT_EXEC) == KIRA_SBX_ERR_WX_VIOLATION);
    assert(errno == EPERM);
    assert(ctx.wx_rejections == 1U);

    /* Unaligned / untracked mprotect rejections */
    assert(kira_sandbox_mprotect_wx(&ctx, (uint8_t *)page + 1, ctx.page_size,
                                    PROT_READ) == KIRA_SBX_ERR_UNALIGNED);
    assert(kira_sandbox_mprotect_wx(&ctx, page, ctx.page_size * 2U,
                                    PROT_READ) == KIRA_SBX_ERR_NOT_FOUND);

    /* Valid W^X transition: RW -> RX */
    assert(kira_sandbox_mprotect_wx(&ctx, page, ctx.page_size,
                                    PROT_READ | PROT_EXEC) == KIRA_SBX_OK);
    assert(memcmp(buf, pattern, sizeof(pattern)) == 0);

    /* Verify live state and /proc/self/maps confirm zero W+X mappings */
    kira_sbx_state_report_t rep;
    assert(kira_sandbox_verify_state(&ctx, &rep) == KIRA_SBX_OK);
    assert(rep.wx_clean == true);
    assert(rep.wx_violations_found == 0U);
    assert(rep.tracked_bytes == ctx.page_size);
    assert(rep.tracked_pages == 1U);
    assert(rep.tracked_regions == 1U);

    /* Transition RX -> PROT_READ -> PROT_NONE and unmap */
    assert(kira_sandbox_mprotect_wx(&ctx, page, ctx.page_size, PROT_READ) == KIRA_SBX_OK);
    assert(kira_sandbox_mprotect_wx(&ctx, page, ctx.page_size, PROT_NONE) == KIRA_SBX_OK);
    assert(kira_sandbox_munmap_wx(&ctx, page, ctx.page_size) == KIRA_SBX_OK);
    assert(ctx.live_bytes == 0U);
    assert(ctx.live_pages == 0U);
    assert(ctx.live_regions == 0U);

    /* Double unmap must fail with NOT_FOUND */
    assert(kira_sandbox_munmap_wx(&ctx, page, ctx.page_size) == KIRA_SBX_ERR_NOT_FOUND);

    assert(kira_sandbox_destroy(&ctx) == KIRA_SBX_OK);
}

static void test_quota_enforcement(void)
{
    long ps = sysconf(_SC_PAGESIZE);
    assert(ps > 0);
    size_t page_sz = (size_t)ps;

    kira_sbx_policy_t pol;
    kira_sandbox_policy_default(&pol);
    pol.max_wx_bytes   = page_sz * 3U;
    pol.max_wx_regions = 2U;

    kira_sbx_ctx_t ctx;
    assert(kira_sandbox_init(&ctx, &pol) == KIRA_SBX_OK);

    void *r1 = NULL;
    void *r2 = NULL;
    void *r3 = NULL;

    /* 2 pages fits within 3-page byte quota */
    assert(kira_sandbox_mmap_wx(&ctx, page_sz * 2U, PROT_READ | PROT_WRITE, &r1) == KIRA_SBX_OK);
    assert(ctx.live_pages == 2U);

    /* 2 more pages exceeds 3-page byte quota */
    errno = 0;
    assert(kira_sandbox_mmap_wx(&ctx, page_sz * 2U, PROT_READ | PROT_WRITE, &r2) == KIRA_SBX_ERR_QUOTA);
    assert(errno == ENOMEM);
    assert(r2 == NULL);
    assert(ctx.quota_rejections == 1U);

    /* 1 page fits exactly at 3-page quota and 2-region cap */
    assert(kira_sandbox_mmap_wx(&ctx, page_sz, PROT_READ | PROT_WRITE, &r2) == KIRA_SBX_OK);
    assert(ctx.live_pages == 3U);
    assert(ctx.live_regions == 2U);

    /* Free r1 (2 pages), leaving 1 page in 1 region */
    assert(kira_sandbox_munmap_wx(&ctx, r1, page_sz * 2U) == KIRA_SBX_OK);
    assert(ctx.live_pages == 1U);
    assert(ctx.live_regions == 1U);

    /* Allocate 1 page (now 2 regions, 2 pages — below byte quota, at region cap) */
    assert(kira_sandbox_mmap_wx(&ctx, page_sz, PROT_READ, &r1) == KIRA_SBX_OK);
    assert(ctx.live_regions == 2U);

    /* 3rd region must be rejected by max_wx_regions=2 even though byte quota has 1 page left */
    assert(kira_sandbox_mmap_wx(&ctx, page_sz, PROT_READ, &r3) == KIRA_SBX_ERR_QUOTA);
    assert(r3 == NULL);
    assert(ctx.quota_rejections == 2U);

    /* Destroy automatically unmaps remaining tracked regions */
    assert(kira_sandbox_destroy(&ctx) == KIRA_SBX_OK);
    assert(ctx.live_bytes == 0U);
    assert(ctx.live_pages == 0U);
    assert(ctx.live_regions == 0U);
}

static void test_live_proc_maps_wx_audit_detects_tamper(void)
{
    kira_sbx_ctx_t ctx;
    assert(kira_sandbox_init(&ctx, NULL) == KIRA_SBX_OK);

    void *page = NULL;
    assert(kira_sandbox_mmap_wx(&ctx, ctx.page_size,
                                PROT_READ | PROT_WRITE, &page) == KIRA_SBX_OK);

    /* Simulate rogue direct mprotect bypassing sandbox wrapper */
    if (mprotect(page, ctx.page_size, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        kira_sbx_state_report_t rep;
        kira_sbx_err_t verr = kira_sandbox_verify_state(&ctx, &rep);
        /* Restore safe protection before asserting */
        (void)mprotect(page, ctx.page_size, PROT_READ);
        assert(verr == KIRA_SBX_ERR_VERIFY);
        assert(rep.wx_clean == false);
        assert(rep.wx_violations_found >= 1U);
    }

    assert(kira_sandbox_munmap_wx(&ctx, page, ctx.page_size) == KIRA_SBX_OK);
    assert(kira_sandbox_destroy(&ctx) == KIRA_SBX_OK);
}

static void test_fork_isolated_live_sandbox_apply(void)
{
    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        kira_sbx_policy_t pol;
        kira_sandbox_policy_default(&pol);
        pol.enforce_no_new_privs = true;
        pol.disable_dumpable     = true;
        pol.rlimit_core          = 0U;
        pol.rlimit_nofile        = 64U;
        pol.rlimit_cpu_sec       = 30U;
#if !defined(__SANITIZE_ADDRESS__)
        pol.rlimit_as_bytes      = (uint64_t)1024U * 1024U * 1024U;
#else
        pol.rlimit_as_bytes      = KIRA_SBX_RLIMIT_UNSET;
#endif

        kira_sbx_ctx_t ctx;
        if (kira_sandbox_init(&ctx, &pol) != KIRA_SBX_OK) {
            _exit(10);
        }
        if (kira_sandbox_apply(&ctx) != KIRA_SBX_OK) {
            _exit(11);
        }

        /* Live Linux kernel verification of PR_GET_NO_NEW_PRIVS == 1 */
        int nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
        if (nnp != 1) {
            _exit(12);
        }

        /* Live Linux kernel verification of PR_GET_DUMPABLE == 0 */
        int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
        if (dumpable != 0) {
            _exit(13);
        }

        /* Live Linux kernel verification of RLIMIT_CORE == 0 */
        struct rlimit rl;
        if (getrlimit(RLIMIT_CORE, &rl) != 0 || rl.rlim_cur != 0 || rl.rlim_max != 0) {
            _exit(14);
        }

        /* Live Linux kernel verification of RLIMIT_NOFILE <= 64 */
        if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur > 64 || rl.rlim_max > 64) {
            _exit(15);
        }

        /* Live Linux kernel verification of RLIMIT_CPU <= 30 */
        if (getrlimit(RLIMIT_CPU, &rl) != 0 || rl.rlim_cur > 30 || rl.rlim_max > 30) {
            _exit(16);
        }

#if !defined(__SANITIZE_ADDRESS__)
        if (getrlimit(RLIMIT_AS, &rl) != 0 || rl.rlim_cur > pol.rlimit_as_bytes) {
            _exit(17);
        }
#endif

        /* Exercise W^X allocator inside hardened child process */
        void *page = NULL;
        if (kira_sandbox_mmap_wx(&ctx, ctx.page_size,
                                 PROT_WRITE | PROT_EXEC, &page) != KIRA_SBX_ERR_WX_VIOLATION) {
            _exit(18);
        }
        if (kira_sandbox_mmap_wx(&ctx, ctx.page_size,
                                 PROT_READ | PROT_WRITE, &page) != KIRA_SBX_OK) {
            _exit(19);
        }
        if (kira_sandbox_mprotect_wx(&ctx, page, ctx.page_size,
                                     PROT_READ | PROT_EXEC) != KIRA_SBX_OK) {
            _exit(20);
        }

        kira_sbx_state_report_t rep;
        if (kira_sandbox_verify_state(&ctx, &rep) != KIRA_SBX_OK) {
            _exit(21);
        }
        if (!rep.no_new_privs_active || !rep.core_dumps_disabled ||
            !rep.dumpable_disabled || !rep.wx_clean || rep.wx_violations_found != 0U) {
            _exit(22);
        }

        if (kira_sandbox_munmap_wx(&ctx, page, ctx.page_size) != KIRA_SBX_OK) {
            _exit(23);
        }
        if (kira_sandbox_destroy(&ctx) != KIRA_SBX_OK) {
            _exit(24);
        }

        _exit(0);
    }

    int status = 0;
    pid_t waited = waitpid(pid, &status, 0);
    assert(waited == pid);
    assert(WIFEXITED(status));
    if (WEXITSTATUS(status) != 0) {
        fprintf(stderr, "Hardened child failed with exit code %d\n", WEXITSTATUS(status));
    }
    assert(WEXITSTATUS(status) == 0);
}

int main(void)
{
    RUN_TEST(test_init_and_invalid_args);
    RUN_TEST(test_wx_refusal_and_alignment);
    RUN_TEST(test_rw_to_rx_transition_and_mprotect_refusal);
    RUN_TEST(test_quota_enforcement);
    RUN_TEST(test_live_proc_maps_wx_audit_detects_tamper);
    RUN_TEST(test_fork_isolated_live_sandbox_apply);

    printf("test_exec_sandbox: %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return 0;
}
