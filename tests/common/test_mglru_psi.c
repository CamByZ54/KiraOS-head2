#define _POSIX_C_SOURCE 200809L
#include "kira_mglru_psi.h"

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, msg)                                                    \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
            ++g_failures;                                                   \
        }                                                                   \
    } while (0)

static void child_unmapped_handler(int sig) {
    (void)sig;
    _exit(42);
}

static void test_default_cfg(void) {
    CHECK(KIRA_MGLRU_ENABLE_MASK == 0x0007U, "KIRA_MGLRU_ENABLE_MASK == 0x0007U");
    CHECK(KIRA_MGLRU_MIN_TTL_MS == 1000U, "KIRA_MGLRU_MIN_TTL_MS == 1000U");

    kira_mglru_psi_cfg_t cfg;
    memset(&cfg, 0xCC, sizeof(cfg));
    kira_mglru_psi_default_cfg(&cfg);

    CHECK(cfg.lru_gen_mask == 0x0007U, "default lru_gen_mask == 0x0007U");
    CHECK(cfg.min_ttl_ms == 1000U, "default min_ttl_ms == 1000U");
    CHECK(cfg.some_stall_us > 0U && cfg.some_stall_us <= cfg.some_window_us,
          "default some stall/window valid");
    CHECK(cfg.some_window_us >= 500000U, "default some_window_us >= 500000");
    CHECK(cfg.full_stall_us > 0U && cfg.full_stall_us <= cfg.full_window_us,
          "default full stall/window valid");
    CHECK(cfg.full_window_us >= 500000U, "default full_window_us >= 500000");

    /* NULL cfg must be a safe no-op */
    kira_mglru_psi_default_cfg(NULL);
}

static void test_psi_format_trigger(void) {
    char buf[64];

    /* Valid 'some' trigger */
    int rc = kira_psi_format_trigger(false, 50000U, 1000000U, buf, sizeof(buf));
    CHECK(rc == 0, "format valid some trigger returns 0");
    CHECK(strcmp(buf, "some 50000 1000000") == 0,
          "format some 50000 1000000 exact string");

    /* Valid 'full' trigger */
    rc = kira_psi_format_trigger(true, 100000U, 1000000U, buf, sizeof(buf));
    CHECK(rc == 0, "format valid full trigger returns 0");
    CHECK(strcmp(buf, "full 100000 1000000") == 0,
          "format full 100000 1000000 exact string");

    /* Boundary valid triggers: min window, max window, stall == 1, stall == window */
    rc = kira_psi_format_trigger(false, 1U, 500000U, buf, sizeof(buf));
    CHECK(rc == 0 && strcmp(buf, "some 1 500000") == 0,
          "format min window and stall=1 succeeds");

    rc = kira_psi_format_trigger(true, 10000000U, 10000000U, buf, sizeof(buf));
    CHECK(rc == 0 && strcmp(buf, "full 10000000 10000000") == 0,
          "format max window and stall==window succeeds");

    /* Reject window_us < 500000 */
    strcpy(buf, "sentinel");
    rc = kira_psi_format_trigger(false, 50000U, 499999U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject window_us < 500000");
    CHECK(buf[0] == '\0', "rejected trigger clears output buffer");

    rc = kira_psi_format_trigger(true, 100U, 0U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject window_us == 0");

    /* Reject window_us > 10000000 */
    rc = kira_psi_format_trigger(false, 50000U, 10000001U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject window_us > 10000000");

    /* Reject stall_us > window_us */
    rc = kira_psi_format_trigger(false, 1000001U, 1000000U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject stall_us > window_us (some)");

    rc = kira_psi_format_trigger(true, 500001U, 500000U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject stall_us > window_us (full)");

    /* Reject stall_us == 0 */
    rc = kira_psi_format_trigger(false, 0U, 1000000U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject stall_us == 0 (some)");

    rc = kira_psi_format_trigger(true, 0U, 1000000U, buf, sizeof(buf));
    CHECK(rc == -EINVAL, "reject stall_us == 0 (full)");

    /* Reject invalid buffer or insufficient capacity */
    CHECK(kira_psi_format_trigger(false, 50000U, 1000000U, NULL, sizeof(buf)) == -EINVAL,
          "reject NULL out_buf");
    CHECK(kira_psi_format_trigger(false, 50000U, 1000000U, buf, 0U) == -EINVAL,
          "reject out_cap == 0");
    CHECK(kira_psi_format_trigger(false, 50000U, 1000000U, buf, 8U) == -ENOSPC,
          "reject too-small out_cap");
    CHECK(buf[0] == '\0', "truncated trigger clears output buffer");
}

static void test_psi_classify(void) {
    /* NONE tier */
    CHECK(kira_psi_classify(0.0, 0.0) == KIRA_MGLRU_PSI_NONE,
          "classify(0.0, 0.0) == NONE");
    CHECK(kira_psi_classify(5.0, 0.5) == KIRA_MGLRU_PSI_NONE,
          "classify(5.0, 0.5) == NONE");
    CHECK(kira_psi_classify(14.99, 1.99) == KIRA_MGLRU_PSI_NONE,
          "classify(14.99, 1.99) == NONE");

    /* ELEVATED tier */
    CHECK(kira_psi_classify(15.0, 0.0) == KIRA_MGLRU_PSI_ELEVATED,
          "classify(15.0, 0.0) == ELEVATED");
    CHECK(kira_psi_classify(49.99, 0.0) == KIRA_MGLRU_PSI_ELEVATED,
          "classify(49.99, 0.0) == ELEVATED");
    CHECK(kira_psi_classify(0.0, 2.0) == KIRA_MGLRU_PSI_ELEVATED,
          "classify(0.0, 2.0) == ELEVATED");
    CHECK(kira_psi_classify(14.99, 9.99) == KIRA_MGLRU_PSI_ELEVATED,
          "classify(14.99, 9.99) == ELEVATED");
    CHECK(kira_psi_classify(25.0, 5.0) == KIRA_MGLRU_PSI_ELEVATED,
          "classify(25.0, 5.0) == ELEVATED");

    /* CRITICAL tier (takes precedence over ELEVATED) */
    CHECK(kira_psi_classify(50.0, 0.0) == KIRA_MGLRU_PSI_CRITICAL,
          "classify(50.0, 0.0) == CRITICAL");
    CHECK(kira_psi_classify(100.0, 0.0) == KIRA_MGLRU_PSI_CRITICAL,
          "classify(100.0, 0.0) == CRITICAL");
    CHECK(kira_psi_classify(0.0, 10.0) == KIRA_MGLRU_PSI_CRITICAL,
          "classify(0.0, 10.0) == CRITICAL");
    CHECK(kira_psi_classify(5.0, 10.0) == KIRA_MGLRU_PSI_CRITICAL,
          "classify(5.0, 10.0) == CRITICAL");
    CHECK(kira_psi_classify(75.0, 25.0) == KIRA_MGLRU_PSI_CRITICAL,
          "classify(75.0, 25.0) == CRITICAL");
}

static void test_mglru_apply_live(void) {
    kira_mglru_psi_cfg_t cfg;
    kira_mglru_psi_default_cfg(&cfg);

    bool applied = true;
    int rc = kira_mglru_apply_live(&cfg, &applied);
    CHECK(rc == 0, "kira_mglru_apply_live returns 0 even when unprivileged");

    /* out_applied == NULL is allowed */
    rc = kira_mglru_apply_live(&cfg, NULL);
    CHECK(rc == 0, "kira_mglru_apply_live with NULL out_applied returns 0");

    /* NULL cfg rejected and resets out_applied */
    applied = true;
    rc = kira_mglru_apply_live(NULL, &applied);
    CHECK(rc == -EINVAL, "kira_mglru_apply_live(NULL) returns -EINVAL");
    CHECK(!applied, "kira_mglru_apply_live(NULL) clears out_applied");
}

static void test_process_mrelease_pidfd(void) {
    int rc = kira_process_mrelease_pidfd(-1);
    CHECK(rc < 0, "kira_process_mrelease_pidfd(-1) returns negative error");
    CHECK(rc == -EINVAL, "kira_process_mrelease_pidfd(-1) returns -EINVAL");

    rc = kira_process_mrelease_pidfd(-42);
    CHECK(rc == -EINVAL, "kira_process_mrelease_pidfd(-42) returns -EINVAL");

    /* Non-existent positive fd must also return a negative error cleanly */
    rc = kira_process_mrelease_pidfd(999999);
    CHECK(rc < 0, "kira_process_mrelease_pidfd(999999) returns negative error");
}

static void test_secret_alloc_and_burn(void) {
    kira_secret_buf_t buf;
    memset(&buf, 0, sizeof(buf));

    /* Reject len == 0, len > 1048576, and NULL out */
    CHECK(kira_secret_alloc(0U, &buf) == -EINVAL,
          "kira_secret_alloc rejects len == 0");
    CHECK(kira_secret_alloc(1048577U, &buf) == -EINVAL,
          "kira_secret_alloc rejects len > 1048576");
    CHECK(kira_secret_alloc(SIZE_MAX, &buf) == -EINVAL,
          "kira_secret_alloc rejects SIZE_MAX");
    CHECK(kira_secret_alloc(4096U, NULL) == -EINVAL,
          "kira_secret_alloc rejects NULL out");

    /* Allocate 4096 bytes, write secret bytes, verify, and burn */
    int rc = kira_secret_alloc(4096U, &buf);
    CHECK(rc == 0, "kira_secret_alloc(4096) succeeds");
    CHECK(buf.ptr != NULL, "secret buf.ptr != NULL");
    CHECK(buf.len == 4096U, "secret buf.len == 4096");

    if (rc == 0 && buf.ptr != NULL) {
        uint8_t *bytes = (uint8_t *)buf.ptr;
        for (size_t i = 0U; i < buf.len; ++i) {
            bytes[i] = (uint8_t)(0x5AU ^ (i & 0xFFU));
        }
        bool match = true;
        for (size_t i = 0U; i < buf.len; ++i) {
            if (bytes[i] != (uint8_t)(0x5AU ^ (i & 0xFFU))) {
                match = false;
                break;
            }
        }
        CHECK(match, "secret buffer preserves written bytes before burn");
    }

    kira_secret_burn(&buf);
    CHECK(buf.ptr == NULL && buf.len == 0U,
          "kira_secret_burn clears buf.ptr == NULL && buf.len == 0");
    CHECK(buf.fd == -1 && !buf.used_memfd_secret,
          "kira_secret_burn resets fd == -1 and used_memfd_secret == false");

    /* Idempotent double-burn and NULL burn */
    kira_secret_burn(&buf);
    CHECK(buf.ptr == NULL && buf.len == 0U && buf.fd == -1,
          "double kira_secret_burn is safe");
    kira_secret_burn(NULL);

    /* Boundary sizes: 1 byte and 1 MiB (1048576 bytes) */
    rc = kira_secret_alloc(1U, &buf);
    CHECK(rc == 0 && buf.ptr != NULL && buf.len == 1U,
          "kira_secret_alloc(1) succeeds");
    if (rc == 0 && buf.ptr != NULL) {
        ((uint8_t *)buf.ptr)[0] = 0xEEU;
        CHECK(((const uint8_t *)buf.ptr)[0] == 0xEEU, "1-byte secret writable");
    }
    kira_secret_burn(&buf);
    CHECK(buf.ptr == NULL && buf.len == 0U, "1-byte secret burned cleanly");

    rc = kira_secret_alloc(1048576U, &buf);
    CHECK(rc == 0 && buf.ptr != NULL && buf.len == 1048576U,
          "kira_secret_alloc(1048576) succeeds");
    if (rc == 0 && buf.ptr != NULL) {
        uint8_t *bytes = (uint8_t *)buf.ptr;
        bytes[0] = 0x11U;
        bytes[1048575] = 0x22U;
        CHECK(bytes[0] == 0x11U && bytes[1048575] == 0x22U,
              "1 MiB secret writable at boundaries");
    }
    kira_secret_burn(&buf);
    CHECK(buf.ptr == NULL && buf.len == 0U, "1 MiB secret burned cleanly");
}

static void test_secret_fork_isolation(void) {
    kira_secret_buf_t buf;
    int rc = kira_secret_alloc(4096U, &buf);
    CHECK(rc == 0 && buf.ptr != NULL && buf.len == 4096U,
          "fork test: kira_secret_alloc(4096) succeeds");
    if (rc != 0 || buf.ptr == NULL) {
        return;
    }

    uint8_t *bytes = (uint8_t *)buf.ptr;
    for (size_t i = 0U; i < buf.len; ++i) {
        bytes[i] = (uint8_t)(0xA5U ^ (uint8_t)(i & 0x7FU));
    }

    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    CHECK(pid >= 0, "fork test: fork() succeeds");
    if (pid < 0) {
        kira_secret_burn(&buf);
        return;
    }

    if (pid == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = child_unmapped_handler;
        (void)sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGSEGV, &sa, NULL);
        (void)sigaction(SIGBUS, &sa, NULL);

        const volatile uint8_t *child_bytes = (const volatile uint8_t *)buf.ptr;
        for (size_t i = 0U; i < buf.len; ++i) {
            if (child_bytes[i] != 0U) {
                _exit(1);
            }
        }
        _exit(0);
    }

    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);

    CHECK(waited == pid, "fork test: waitpid() collected child");
    bool child_isolated = WIFEXITED(status) &&
                          (WEXITSTATUS(status) == 0 || WEXITSTATUS(status) == 42);
    CHECK(child_isolated,
          "fork test: child sees zeroed (MADV_WIPEONFORK) or unmapped (MADV_DONTFORK) secret");

    bool parent_intact = true;
    for (size_t i = 0U; i < buf.len; ++i) {
        if (bytes[i] != (uint8_t)(0xA5U ^ (uint8_t)(i & 0x7FU))) {
            parent_intact = false;
            break;
        }
    }
    CHECK(parent_intact, "fork test: parent secret remains intact after fork()");

    kira_secret_burn(&buf);
}

static void test_selftest(void) {
    CHECK(kira_mglru_psi_selftest() == 0, "kira_mglru_psi_selftest() == 0");
}

int main(void) {
    test_default_cfg();
    test_psi_format_trigger();
    test_psi_classify();
    test_mglru_apply_live();
    test_process_mrelease_pidfd();
    test_secret_alloc_and_burn();
    test_secret_fork_isolation();
    test_selftest();

    if (g_failures != 0) {
        fprintf(stderr, "test_mglru_psi: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    printf("test_mglru_psi: ALL PASS\n");
    return 0;
}
