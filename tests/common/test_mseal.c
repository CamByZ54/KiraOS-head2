#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "kira_mseal.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        if (cond) {                                                       \
            g_pass++;                                                     \
        } else {                                                          \
            g_fail++;                                                     \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__,     \
                    (msg));                                               \
        }                                                                 \
    } while (0)

static void test_bounds_rejection(void) {
    kira_mseal_arena_t a;

    CHECK(kira_mseal_arena_alloc(NULL, 4096) < 0,
          "alloc(NULL, 4096) must fail");

    CHECK(kira_mseal_arena_alloc(&a, 0) < 0,
          "alloc(0) must fail");
    CHECK(a.base == NULL && a.len == 0 && !a.locked_ro && !a.msealed,
          "failed alloc(0) leaves zeroed arena");

    CHECK(kira_mseal_arena_alloc(&a, KIRA_MSEAL_MAX_BYTES + 1U) < 0,
          "alloc(>64 MiB) must fail");
    CHECK(a.base == NULL && a.len == 0,
          "failed alloc(>64 MiB) leaves NULL base");

    CHECK(kira_mseal_arena_lock(NULL) < 0,
          "lock(NULL) must fail");
    CHECK(kira_mseal_arena_lock(&a) < 0,
          "lock(unallocated) must fail");

    /* Safe no-op free on NULL and empty arena */
    kira_mseal_arena_free(NULL);
    kira_mseal_arena_free(&a);
}

static void test_alloc_alignment_and_free(void) {
    long ps_raw = sysconf(_SC_PAGESIZE);
    size_t ps = (ps_raw > 0) ? (size_t)ps_raw : 4096U;

    kira_mseal_arena_t a;
    int rc = kira_mseal_arena_alloc(&a, 1U);
    CHECK(rc == 0, "alloc(1) succeeds");
    CHECK(a.base != NULL, "alloc(1) returns non-NULL base");
    CHECK(a.len == ps, "alloc(1) rounds up to 1 page");
    CHECK(((uintptr_t)a.base % ps) == 0U, "base is page-aligned");
    CHECK(!a.locked_ro && !a.msealed, "fresh arena is unlocked and unsealed");

    /* Writable before lock */
    memset(a.base, 0xA5, a.len);
    CHECK(((unsigned char *)a.base)[0] == 0xA5 &&
          ((unsigned char *)a.base)[a.len - 1U] == 0xA5,
          "fresh arena is read/write");

    kira_mseal_arena_free(&a);
    CHECK(a.base == NULL && a.len == 0, "free clears arena handle");

    /* Multi-page rounding */
    rc = kira_mseal_arena_alloc(&a, ps + 17U);
    CHECK(rc == 0, "alloc(ps + 17) succeeds");
    CHECK(a.len == 2U * ps, "alloc(ps + 17) rounds up to 2 pages");
    kira_mseal_arena_free(&a);

    /* Exact 64 MiB boundary is accepted */
    rc = kira_mseal_arena_alloc(&a, KIRA_MSEAL_MAX_BYTES);
    CHECK(rc == 0, "alloc(64 MiB) succeeds");
    CHECK(a.len == KIRA_MSEAL_MAX_BYTES, "alloc(64 MiB) exact length");
    kira_mseal_arena_free(&a);
}

static void test_lock_and_mseal_probe(void) {
    bool kernel_mseal = kira_mseal_kernel_supported();
    printf("info: kira_mseal_kernel_supported() = %s\n",
           kernel_mseal ? "true" : "false");

    kira_mseal_arena_t a;
    int rc = kira_mseal_arena_alloc(&a, 4096U);
    CHECK(rc == 0, "alloc(4096) for lock test succeeds");
    if (rc != 0) {
        return;
    }

    const char *secret = "KIRAOS_SEALED_CONFIG_TOKEN_V010";
    memcpy(a.base, secret, strlen(secret) + 1U);

    rc = kira_mseal_arena_lock(&a);
    CHECK(rc == 0, "kira_mseal_arena_lock succeeds");
    CHECK(a.locked_ro == true, "arena marked locked_ro");
    CHECK(strcmp((const char *)a.base, secret) == 0,
          "sealed arena remains readable with intact data");

    int dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    CHECK(dumpable == 0, "PR_SET_DUMPABLE set to 0");

    CHECK(a.msealed == kernel_mseal,
          "a.msealed matches kira_mseal_kernel_supported()");

    if (a.msealed) {
        /* Idempotent lock on already-sealed arena */
        CHECK(kira_mseal_arena_lock(&a) == 0,
              "second lock() on msealed arena is idempotent");

        /* Re-enabling write permission MUST fail with EPERM */
        errno = 0;
        int mp_rc = mprotect(a.base, a.len, PROT_READ | PROT_WRITE);
        CHECK(mp_rc == -1 && errno == EPERM,
              "mprotect(PROT_READ|PROT_WRITE) fails with -1/EPERM on msealed VMA");

        /* Unmapping MUST also fail with EPERM */
        errno = 0;
        int um_rc = munmap(a.base, a.len);
        CHECK(um_rc == -1 && errno == EPERM,
              "munmap() fails with -1/EPERM on msealed VMA");

        /* Arena free must skip munmap cleanly and clear handle */
        void *saved_base = a.base;
        kira_mseal_arena_free(&a);
        CHECK(a.base == NULL && a.len == 0 && !a.msealed,
              "free() clears handle without crashing on msealed arena");
        /* Sealed VMA remains mapped and readable until process exit */
        CHECK(strcmp((const char *)saved_base, secret) == 0,
              "msealed VMA remains intact after arena_free");
    } else {
        /* Clean ENOSYS fallback path: RO lock succeeded, arena can be freed */
        CHECK(a.locked_ro && !a.msealed,
              "ENOSYS fallback keeps locked_ro=true and msealed=false");
        kira_mseal_arena_free(&a);
        CHECK(a.base == NULL && a.len == 0,
              "free() unmaps non-msealed arena cleanly");
    }
}

int main(void) {
    test_bounds_rejection();
    test_alloc_alignment_and_free();
    test_lock_and_mseal_probe();

    printf("test_kira_mseal: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
