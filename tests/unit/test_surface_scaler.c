#include "kira_clip_damage.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/compositor/kira_clip_damage.c"
#endif

#include <limits.h>
#include <stdio.h>

static int g_failures = 0;

#define EXPECT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);          \
            g_failures += 1;                                                   \
        }                                                                      \
    } while (0)

static void test_existing_clip_damage_selftest(void) {
    EXPECT_TRUE(kira_clip_damage_selftest() == 0,
                "existing kira_clip_damage_selftest must continue to pass");
}

static void test_scale_policy_classification(void) {
    /* Fractional 150/120 (1.25x) */
    EXPECT_TRUE(kira_surface_classify_scale(150u, true, false) ==
                    KIRA_SCALE_NATIVE_FRAC_120,
                "150/120 frac-aware modern GPU -> NATIVE_FRAC_120");
    EXPECT_TRUE(kira_surface_classify_scale(150u, false, false) ==
                    KIRA_SCALE_LEGACY_SHARP_UP,
                "150/120 legacy client -> LEGACY_SHARP_UP");
    EXPECT_TRUE(kira_surface_classify_scale(150u, true, true) ==
                    KIRA_SCALE_LEGACY_SHARP_UP,
                "150/120 legacy GPU -> LEGACY_SHARP_UP");

    /* Fractional 180/120 (1.5x) */
    EXPECT_TRUE(kira_surface_classify_scale(180u, true, false) ==
                    KIRA_SCALE_NATIVE_FRAC_120,
                "180/120 frac-aware modern GPU -> NATIVE_FRAC_120");

    /* Integer 240/120 (2.0x) and 120/120 (1.0x) */
    EXPECT_TRUE(kira_surface_classify_scale(240u, true, false) ==
                    KIRA_SCALE_INTEGER_2X_FAST,
                "240/120 frac-aware modern GPU -> INTEGER_2X_FAST");
    EXPECT_TRUE(kira_surface_classify_scale(240u, false, true) ==
                    KIRA_SCALE_INTEGER_2X_FAST,
                "240/120 legacy client/GPU -> INTEGER_2X_FAST");
    EXPECT_TRUE(kira_surface_classify_scale(120u, true, false) ==
                    KIRA_SCALE_INTEGER_2X_FAST,
                "120/120 1x integer -> INTEGER_2X_FAST");
    EXPECT_TRUE(kira_surface_classify_scale(0u, true, false) ==
                    KIRA_SCALE_INTEGER_2X_FAST,
                "0 scale defaults to 120/120 -> INTEGER_2X_FAST");

    /* Rational 1/120 dimension scaling without float drift */
    EXPECT_TRUE(kira_surface_scale_dim_120(1920u, 150u) == 2400u,
                "1920 * 150/120 == 2400 exact");
    EXPECT_TRUE(kira_surface_scale_dim_120(1080u, 150u) == 1350u,
                "1080 * 150/120 == 1350 exact");
    EXPECT_TRUE(kira_surface_scale_dim_120(1920u, 240u) == 3840u,
                "1920 * 240/120 == 3840 exact");
    EXPECT_TRUE(kira_surface_scale_dim_120(0u, 150u) == 0u,
                "0 logical px stays 0");
}

static void test_blit_bounds_normal_and_adversarial(void) {
    /* Valid 1920x1080 RGBA8888 surface */
    const size_t stride_1080p = 1920u * 4u;
    const size_t buf_1080p = stride_1080p * 1080u;
    EXPECT_TRUE(kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p, 0, 0, 1920, 1080),
                "valid full-frame 1080p blit");
    EXPECT_TRUE(kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p + 256u,
                    (stride_1080p + 256u) * 1080u, 100, 200, 300, 400),
                "valid padded-stride sub-rect blit");

    /* Stride smaller than width * bpp */
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p - 4u, buf_1080p, 0, 0, 10, 10),
                "reject stride < width * bpp");

    /* Buffer smaller than stride * height */
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p - 1u, 0, 0, 10, 10),
                "reject stride * height > buf_size");

    /* 32-bit stride wraparound: width=0x40000001 * bpp=4 wraps 32-bit to 4 */
    uint32_t wrapped_w = 0x40000001u;
    size_t wrapped_stride = (size_t)((uint32_t)(wrapped_w * 4u));
    EXPECT_TRUE(wrapped_stride == 4u, "32-bit wraparound setup");
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    wrapped_w, 1u, 4u, wrapped_stride, 4096u, 0, 0, 1, 1),
                "reject 32-bit stride wraparound");

    /* Negative stride cast to size_t */
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    64u, 64u, 4u, (size_t)-256, 65536u, 0, 0, 16, 16),
                "reject negative stride cast to size_t");

    /* SIZE_MAX overflow on stride * height and buf_size */
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    64u, 64u, 4u, SIZE_MAX, SIZE_MAX, 0, 0, 16, 16),
                "reject SIZE_MAX stride and buf_size");
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    64u, UINT32_MAX, 4u, (size_t)PTRDIFF_MAX / 2u,
                    (size_t)PTRDIFF_MAX, 0, 0, 16, 16),
                "reject stride * height SIZE_MAX overflow");

    /* Out-of-bounds and signed-overflow dirty rectangles */
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p, -1, 0, 10, 10),
                "reject negative rx");
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p, 0, -1, 10, 10),
                "reject negative ry");
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p, 0, 0, 0, 10),
                "reject zero rw");
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p, 1900, 0, 21, 10),
                "reject rx + rw > width");
    EXPECT_TRUE(!kira_surface_validate_blit_bounds(
                    1920u, 1080u, 4u, stride_1080p, buf_1080p, INT32_MAX, 0, 10, 10),
                "reject INT32_MAX + rw signed overflow");
}

static void test_gpu_budget_governor(void) {
    kira_gpu_budget_t b;
    kira_surface_gpu_budget_init(&b);
    EXPECT_TRUE(b.blur_enabled, "initial state enables blur");

    /* Haswell crocus immediately disables blur even on fast frames */
    EXPECT_TRUE(!kira_surface_gpu_budget_step(&b, 2000u, true, false),
                "Haswell crocus disables blur immediately");
    EXPECT_TRUE(!b.blur_enabled, "blur_enabled field reflects Haswell disable");

    /* Fast Graphics forced mode immediately disables blur */
    kira_surface_gpu_budget_init(&b);
    EXPECT_TRUE(!kira_surface_gpu_budget_step(&b, 1500u, false, true),
                "Fast Graphics forced disables blur immediately");

    /* Rolling > 8000 us disables blur, deadband (6001..8000) holds disabled,
     * and sustained <= 6000 us re-enables after hysteresis window */
    kira_surface_gpu_budget_init(&b);
    for (uint32_t i = 0u; i < 4u; ++i) {
        EXPECT_TRUE(kira_surface_gpu_budget_step(&b, 5000u, false, false),
                    "5000 us frames keep blur enabled");
    }

    /* Spike frames push rolling average above 8000 us */
    bool state = true;
    for (uint32_t i = 0u; i < 4u; ++i) {
        state = kira_surface_gpu_budget_step(&b, 15000u, false, false);
    }
    EXPECT_TRUE(!state && !b.blur_enabled && b.rolling_avg_us > 8000u,
                "rolling avg > 8000 us disables blur");

    /* Deadband 7000 us must NOT re-enable blur */
    for (uint32_t i = 0u; i < 10u; ++i) {
        EXPECT_TRUE(!kira_surface_gpu_budget_step(&b, 7000u, false, false),
                    "7000 us deadband keeps blur disabled");
    }

    /* Cool down to 4000 us: must wait for rolling avg <= 6000 us and
     * KIRA_GPU_BLUR_HYSTERESIS_FRAMES consecutive frames before re-enabling */
    uint32_t reenabled_step = 0u;
    for (uint32_t step = 1u; step <= 16u; ++step) {
        if (kira_surface_gpu_budget_step(&b, 4000u, false, false)) {
            reenabled_step = step;
            break;
        }
    }
    EXPECT_TRUE(reenabled_step >= KIRA_GPU_BLUR_HYSTERESIS_FRAMES,
                "blur re-enables only after hysteresis frames");
    EXPECT_TRUE(b.blur_enabled, "blur_enabled restored after sustained cool frames");

    /* NULL safety */
    EXPECT_TRUE(!kira_surface_gpu_budget_step(NULL, 1000u, false, false),
                "NULL budget returns false safely");
}

int main(void) {
    test_existing_clip_damage_selftest();
    test_scale_policy_classification();
    test_blit_bounds_normal_and_adversarial();
    test_gpu_budget_governor();

    if (g_failures != 0) {
        fprintf(stderr, "test_surface_scaler: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_surface_scaler: ALL PASS\n");
    return 0;
}
