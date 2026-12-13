#include "kira_drm.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_pass++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

static void test_drm_open_close_invalid_args(void) {
    assert(kira_drm_open(NULL, NULL) == -1);
    kira_drm_display_t disp;
    memset(&disp, 0, sizeof(disp));
    assert(kira_drm_open(&disp, "/nonexistent/dri/card99") == -1);
    assert(disp.active == false);
    assert(disp.fd == -1);
    /* Safe no-op close on inactive and NULL display */
    kira_drm_close(&disp);
    kira_drm_close(NULL);
}

static void test_recovery_splash_basic_quarantine(void) {
    kira_drm_recovery_t rec;
    memset(&rec, 0, sizeof(rec));

    int rc = kira_drm_present_recovery_splash(4242, "GPU_HANG_RING0", 1920, 1080, &rec);
    assert(rc == 0);
    assert(rec.guilty_pid == 4242);
    assert(rec.quarantined == 1u);
    assert(rec.recovery_count == 1u);
    assert(strcmp(rec.reason, "GPU_HANG_RING0") == 0);

    /* Second recovery increments recovery_count and updates guilty_pid/reason */
    rc = kira_drm_present_recovery_splash(0, "COMPOSITOR_WATCHDOG", 320, 240, &rec);
    assert(rc == 0);
    assert(rec.guilty_pid == 0);
    assert(rec.quarantined == 0u);
    assert(rec.recovery_count == 2u);
    assert(strcmp(rec.reason, "COMPOSITOR_WATCHDOG") == 0);

    /* Max supported 8K UHD boundary (7680x4320) */
    rc = kira_drm_present_recovery_splash(-5, "NEGATIVE_PID_NO_QUARANTINE", 7680, 4320, &rec);
    assert(rc == 0);
    assert(rec.guilty_pid == -5);
    assert(rec.quarantined == 0u);
    assert(rec.recovery_count == 3u);
    assert(strcmp(rec.reason, "NEGATIVE_PID_NO_QUARANTINE") == 0);
}

static void test_recovery_splash_invalid_args(void) {
    kira_drm_recovery_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.recovery_count = 7u;
    rec.guilty_pid = 100;
    rec.quarantined = 1u;
    memcpy(rec.reason, "PRIOR", 6);

    /* NULL out */
    assert(kira_drm_present_recovery_splash(123, "test", 1280, 720, NULL) == -1);

    /* Below minimum dimensions */
    assert(kira_drm_present_recovery_splash(123, "small_w", 319, 240, &rec) == -1);
    assert(kira_drm_present_recovery_splash(123, "small_h", 320, 239, &rec) == -1);
    assert(kira_drm_present_recovery_splash(123, "zero", 0, 0, &rec) == -1);

    /* Above maximum dimensions */
    assert(kira_drm_present_recovery_splash(123, "big_w", 7681, 4320, &rec) == -1);
    assert(kira_drm_present_recovery_splash(123, "big_h", 7680, 4321, &rec) == -1);
    assert(kira_drm_present_recovery_splash(123, "huge", UINT32_MAX, UINT32_MAX, &rec) == -1);

    /* Failed calls must not mutate existing recovery state */
    assert(rec.recovery_count == 7u);
    assert(rec.guilty_pid == 100);
    assert(rec.quarantined == 1u);
    assert(strcmp(rec.reason, "PRIOR") == 0);
}

static void test_recovery_splash_reason_sanitization(void) {
    kira_drm_recovery_t rec;
    memset(&rec, 0, sizeof(rec));

    /* Strip control characters including ESC, CR, LF, TAB, BEL, DEL */
    const char *dirty = "\x1b" "[31mGPU\tHANG\r\n\x07" "CLIENT\x7f" "OK";
    int rc = kira_drm_present_recovery_splash(999, dirty, 1280, 720, &rec);
    assert(rc == 0);
    assert(strcmp(rec.reason, "[31mGPUHANGCLIENTOK") == 0);

    /* NULL reason produces empty NUL-terminated string without crashing */
    rc = kira_drm_present_recovery_splash(1000, NULL, 1280, 720, &rec);
    assert(rc == 0);
    assert(rec.reason[0] == '\0');
    assert(rec.recovery_count == 2u);

    /* Only control chars produces empty string */
    rc = kira_drm_present_recovery_splash(1001, "\x01\x02\x1b\r\n\x7f", 1280, 720, &rec);
    assert(rc == 0);
    assert(rec.reason[0] == '\0');
    assert(rec.recovery_count == 3u);
}

static void test_recovery_splash_reason_truncation(void) {
    kira_drm_recovery_t rec;
    memset(&rec, 0, sizeof(rec));

    char long_reason[128];
    memset(long_reason, 'A', 127);
    long_reason[127] = '\0';

    int rc = kira_drm_present_recovery_splash(77, long_reason, 1920, 1080, &rec);
    assert(rc == 0);
    assert(strlen(rec.reason) == 63u);
    assert(rec.reason[63] == '\0');
    for (size_t i = 0; i < 63u; i++) {
        assert(rec.reason[i] == 'A');
    }

    /* Shorter follow-up clears trailing bytes from previous longer reason */
    rc = kira_drm_present_recovery_splash(78, "SHORT", 1920, 1080, &rec);
    assert(rc == 0);
    assert(strcmp(rec.reason, "SHORT") == 0);
    for (size_t i = 5u; i < sizeof(rec.reason); i++) {
        assert(rec.reason[i] == '\0');
    }
}

static void test_recovery_splash_counter_saturation(void) {
    kira_drm_recovery_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.recovery_count = UINT32_MAX;

    int rc = kira_drm_present_recovery_splash(1, "SATURATE", 640, 480, &rec);
    assert(rc == 0);
    assert(rec.recovery_count == UINT32_MAX);
}

int main(void) {
    printf("Running kira_drm tests (RFC-W22-T2 N9)...\n");
    RUN_TEST(test_drm_open_close_invalid_args);
    RUN_TEST(test_recovery_splash_basic_quarantine);
    RUN_TEST(test_recovery_splash_invalid_args);
    RUN_TEST(test_recovery_splash_reason_sanitization);
    RUN_TEST(test_recovery_splash_reason_truncation);
    RUN_TEST(test_recovery_splash_counter_saturation);
    printf("All %d kira_drm tests passed.\n", g_pass);
    return 0;
}
