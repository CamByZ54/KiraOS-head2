/*
 * KiraOS v0.9.0 — Spring Physics & Easing Animation Engine Verification Suite
 *
 * Pure C11, 100% self-contained (zero -lm dependency).
 */

#include "kira_anim.h"

#include <stdio.h>

static int g_pass = 0;
static int g_fail = 0;

static float test_absf(float x)
{
    return x < 0.0f ? -x : x;
}

#define EXPECT_TRUE(cond, msg) do {                                         \
    if (cond) {                                                             \
        g_pass++;                                                           \
    } else {                                                                \
        g_fail++;                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));   \
    }                                                                       \
} while (0)

#define EXPECT_NEAR(actual, expected, tol, msg) do {                        \
    float _a = (actual);                                                    \
    float _e = (expected);                                                  \
    float _t = (tol);                                                       \
    if (!(_a != _a) && test_absf(_a - _e) <= _t) {                          \
        g_pass++;                                                           \
    } else {                                                                \
        g_fail++;                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, expected %.6f +/- %.6f)\n", \
                __FILE__, __LINE__, (msg), (double)_a, (double)_e, (double)_t); \
    }                                                                       \
} while (0)

#define EXPECT_EQ_U32(actual, expected, msg) do {                           \
    uint32_t _a = (actual);                                                 \
    uint32_t _e = (expected);                                               \
    if (_a == _e) {                                                         \
        g_pass++;                                                           \
    } else {                                                                \
        g_fail++;                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s (got 0x%08X, expected 0x%08X)\n", \
                __FILE__, __LINE__, (msg), _a, _e);                         \
    }                                                                       \
} while (0)

static void test_spring_damping_and_settle(void)
{
    /* Critically damped spring: k=100, m=1 => c_crit = 2*sqrt(100) = 20 */
    kira_spring_t crit;
    kira_spring_init(&crit, 100.0f, 20.0f, 0.0f);
    EXPECT_TRUE(kira_spring_is_settled(&crit), "new spring starts settled");
    EXPECT_NEAR(kira_spring_damping_ratio(&crit), 1.0f, 1e-4f, "critical damping ratio == 1.0");

    kira_spring_set_target(&crit, 100.0f);
    EXPECT_TRUE(!kira_spring_is_settled(&crit), "setting new target wakes spring");

    float prev = crit.value;
    float max_val = prev;
    for (int i = 0; i < 300; ++i) {
        float v = kira_spring_step(&crit, 1.0f / 60.0f);
        EXPECT_TRUE(v >= prev - 1e-4f, "critically damped spring approaches monotonically");
        if (v > max_val) {
            max_val = v;
        }
        prev = v;
    }
    EXPECT_TRUE(max_val <= 100.01f, "critically damped spring does not overshoot");
    EXPECT_TRUE(kira_spring_is_settled(&crit), "critically damped spring settles cleanly");
    EXPECT_NEAR(crit.value, 100.0f, 1e-6f, "settled spring snaps exactly to target");
    EXPECT_NEAR(crit.velocity, 0.0f, 1e-6f, "settled spring zeroes velocity");
}

static void test_spring_underdamped_overshoot(void)
{
    kira_spring_t bouncy;
    kira_spring_init_preset(&bouncy, KIRA_SPRING_BOUNCY, 0.0f);
    EXPECT_TRUE(kira_spring_damping_ratio(&bouncy) < 1.0f, "bouncy preset is underdamped");

    kira_spring_set_target(&bouncy, 100.0f);
    float peak = 0.0f;
    for (int i = 0; i < 360; ++i) {
        float v = kira_spring_step(&bouncy, 1.0f / 60.0f);
        if (v > peak) {
            peak = v;
        }
    }
    EXPECT_TRUE(peak > 105.0f, "underdamped spring overshoots target");
    EXPECT_TRUE(kira_spring_is_settled(&bouncy), "underdamped spring eventually settles");
    EXPECT_NEAR(bouncy.value, 100.0f, 1e-6f, "underdamped spring finishes at exact target");
}

static void test_spring_retarget_and_stability(void)
{
    kira_spring_t sp;
    kira_spring_init_preset(&sp, KIRA_SPRING_AURORA, 0.0f);
    kira_spring_set_target(&sp, 200.0f);

    /* Advance briefly then inject gesture velocity & retarget */
    for (int i = 0; i < 10; ++i) {
        kira_spring_step(&sp, 1.0f / 60.0f);
    }
    EXPECT_TRUE(sp.velocity > 0.0f, "spring builds positive velocity toward target");

    kira_spring_set_value(&sp, 80.0f, -150.0f);
    kira_spring_set_target(&sp, 0.0f);
    EXPECT_TRUE(!kira_spring_is_settled(&sp), "gesture handoff keeps spring active");

    /* Large dt spike must remain numerically stable and not NaN */
    float after_spike = kira_spring_step(&sp, 5.0f);
    EXPECT_TRUE(!(after_spike != after_spike), "large dt spike produces finite value");

    for (int i = 0; i < 240; ++i) {
        kira_spring_step(&sp, 1.0f / 60.0f);
    }
    EXPECT_TRUE(kira_spring_is_settled(&sp), "retargeted spring settles after spike");
    EXPECT_NEAR(sp.value, 0.0f, 1e-6f, "retargeted spring reaches 0");

    /* Snap immediately */
    kira_spring_snap(&sp, 42.5f);
    EXPECT_TRUE(kira_spring_is_settled(&sp), "snap marks spring settled");
    EXPECT_NEAR(sp.value, 42.5f, 1e-6f, "snap sets value");
    EXPECT_NEAR(sp.target, 42.5f, 1e-6f, "snap sets target");
    EXPECT_NEAR(sp.velocity, 0.0f, 1e-6f, "snap zeroes velocity");

    /* NULL safety */
    EXPECT_TRUE(kira_spring_is_settled(NULL), "NULL spring reported settled");
    EXPECT_NEAR(kira_spring_step(NULL, 0.016f), 0.0f, 1e-6f, "NULL step returns 0");
    EXPECT_NEAR(kira_spring_damping_ratio(NULL), 0.0f, 1e-6f, "NULL damping ratio returns 0");
}

static void test_cubic_bezier_curves(void)
{
    /* Linear identity */
    kira_cubic_bezier_t lin = kira_bezier_linear();
    EXPECT_NEAR(kira_cubic_bezier_sample(&lin, 0.0f), 0.0f, 1e-6f, "linear bezier t=0");
    EXPECT_NEAR(kira_cubic_bezier_sample(&lin, 0.25f), 0.25f, 1e-5f, "linear bezier t=0.25");
    EXPECT_NEAR(kira_cubic_bezier_sample(&lin, 0.75f), 0.75f, 1e-5f, "linear bezier t=0.75");
    EXPECT_NEAR(kira_cubic_bezier_sample(&lin, 1.0f), 1.0f, 1e-6f, "linear bezier t=1");

    /* Symmetric CSS ease-in-out (0.42, 0, 0.58, 1) */
    kira_cubic_bezier_t eio = kira_bezier_ease_in_out();
    float q1 = kira_cubic_bezier_sample(&eio, 0.25f);
    float mid = kira_cubic_bezier_sample(&eio, 0.5f);
    float q3 = kira_cubic_bezier_sample(&eio, 0.75f);
    EXPECT_NEAR(mid, 0.5f, 1e-4f, "bezier ease-in-out midpoint == 0.5");
    EXPECT_NEAR(q1 + q3, 1.0f, 1e-4f, "bezier ease-in-out symmetry q1+q3 == 1.0");
    EXPECT_TRUE(q1 < 0.25f && q3 > 0.75f, "bezier ease-in-out S-curve shape");

    /* Silk-Aurora glass curve (0.22, 1.0, 0.36, 1.0) */
    kira_cubic_bezier_t aurora = kira_bezier_silk_aurora();
    float a_early = kira_cubic_bezier_sample(&aurora, 0.2f);
    float a_mid   = kira_cubic_bezier_sample(&aurora, 0.5f);
    EXPECT_TRUE(a_early > 0.45f, "Silk-Aurora bezier accelerates briskly");
    EXPECT_TRUE(a_mid > 0.85f && a_mid < 1.0f, "Silk-Aurora bezier glides into target");

    /* Overshoot cubic-bezier (y1 > 1.0) */
    float over = kira_cubic_bezier_eval(0.34f, 1.56f, 0.64f, 1.0f, 0.6f);
    EXPECT_TRUE(over > 1.0f, "cubic-bezier preserves y overshoot > 1.0");

    /* Extreme flat-slope control points trigger bisection fallback cleanly */
    float flat = kira_cubic_bezier_eval(0.0f, 0.0f, 0.0f, 1.0f, 0.5f);
    EXPECT_TRUE(flat > 0.0f && flat < 1.0f, "flat-derivative bezier converges via bisection");

    /* Out-of-bounds t clamping */
    EXPECT_NEAR(kira_cubic_bezier_eval(0.42f, 0.0f, 0.58f, 1.0f, -0.5f), 0.0f, 1e-6f, "bezier t<0 clamps to 0");
    EXPECT_NEAR(kira_cubic_bezier_eval(0.42f, 0.0f, 0.58f, 1.0f, 1.5f), 1.0f, 1e-6f, "bezier t>1 clamps to 1");
}

static void test_named_easing_curves(void)
{
    /* Ease-in-out (cubic) */
    EXPECT_NEAR(kira_ease_in_out(0.0f), 0.0f, 1e-6f, "ease_in_out(0) == 0");
    EXPECT_NEAR(kira_ease_in_out(0.25f), 0.0625f, 1e-5f, "ease_in_out(0.25) == 0.0625");
    EXPECT_NEAR(kira_ease_in_out(0.5f), 0.5f, 1e-6f, "ease_in_out(0.5) == 0.5");
    EXPECT_NEAR(kira_ease_in_out(0.75f), 0.9375f, 1e-5f, "ease_in_out(0.75) == 0.9375");
    EXPECT_NEAR(kira_ease_in_out(1.0f), 1.0f, 1e-6f, "ease_in_out(1) == 1");

    /* Ease-out-back */
    EXPECT_NEAR(kira_ease_out_back(0.0f), 0.0f, 1e-5f, "ease_out_back(0) == 0");
    EXPECT_TRUE(kira_ease_out_back(0.7f) > 1.05f, "ease_out_back overshoots > 1.05 around t=0.7");
    EXPECT_NEAR(kira_ease_out_back(1.0f), 1.0f, 1e-5f, "ease_out_back(1) == 1");

    /* Ease-in-back & ease-in-out-back */
    EXPECT_TRUE(kira_ease_in_back(0.25f) < 0.0f, "ease_in_back pulls negative early");
    EXPECT_NEAR(kira_ease_in_back(1.0f), 1.0f, 1e-5f, "ease_in_back(1) == 1");
    EXPECT_TRUE(kira_ease_in_out_back(0.15f) < 0.0f, "ease_in_out_back pulls negative early");
    EXPECT_NEAR(kira_ease_in_out_back(0.5f), 0.5f, 1e-5f, "ease_in_out_back(0.5) == 0.5");
    EXPECT_TRUE(kira_ease_in_out_back(0.85f) > 1.0f, "ease_in_out_back overshoots late");

    /* Dispatch table check */
    EXPECT_NEAR(kira_ease_eval(KIRA_EASE_IN_OUT, 0.5f), 0.5f, 1e-5f, "ease_eval IN_OUT");
    EXPECT_TRUE(kira_ease_eval(KIRA_EASE_OUT_BACK, 0.7f) > 1.05f, "ease_eval OUT_BACK");
    EXPECT_TRUE(kira_ease_eval(KIRA_EASE_SILK_AURORA, 0.5f) > 0.85f, "ease_eval SILK_AURORA");
}

static void test_tween_helper(void)
{
    kira_tween_t tw;
    kira_tween_init(&tw, 10.0f, 110.0f, 0.5f, KIRA_EASE_IN_OUT);
    EXPECT_TRUE(!kira_tween_is_finished(&tw), "tween starts active");
    EXPECT_NEAR(kira_tween_value(&tw), 10.0f, 1e-5f, "tween starts at start_val");

    float mid = kira_tween_step(&tw, 0.25f);
    EXPECT_NEAR(mid, 60.0f, 1e-4f, "tween midpoint matches ease_in_out");
    EXPECT_TRUE(!kira_tween_is_finished(&tw), "tween still active at midpoint");

    float end = kira_tween_step(&tw, 0.30f);
    EXPECT_TRUE(kira_tween_is_finished(&tw), "tween finishes at/after duration");
    EXPECT_NEAR(end, 110.0f, 1e-5f, "tween finishes at end_val");

    /* Custom bezier tween */
    kira_tween_t btw;
    kira_tween_init_bezier(&btw, 0.0f, 100.0f, 1.0f, 0.22f, 1.0f, 0.36f, 1.0f);
    float bmid = kira_tween_step(&btw, 0.5f);
    EXPECT_TRUE(bmid > 85.0f && bmid < 100.0f, "bezier tween uses custom Silk-Aurora curve");
}

static void test_argb32_color_lerp(void)
{
    const uint32_t glass_dark   = 0xCC111622U; /* Silk-Aurora Dark glass surface */
    const uint32_t aurora_accent = 0xFF7B61FFU; /* Silk-Aurora violet accent */

    /* Endpoints & clamping for overshoot curves */
    EXPECT_EQ_U32(kira_anim_lerp_argb32(glass_dark, aurora_accent, 0.0f), glass_dark, "argb lerp t=0");
    EXPECT_EQ_U32(kira_anim_lerp_argb32(glass_dark, aurora_accent, 1.0f), aurora_accent, "argb lerp t=1");
    EXPECT_EQ_U32(kira_anim_lerp_argb32(glass_dark, aurora_accent, -0.3f), glass_dark, "argb lerp t<0 clamped");
    EXPECT_EQ_U32(kira_anim_lerp_argb32(glass_dark, aurora_accent, 1.4f), aurora_accent, "argb lerp t>1 clamped");

    /* Exact midpoint check: 0x00000000 -> 0xFF80C040 => 0x80406020 */
    uint32_t mid = kira_anim_lerp_argb32(0x00000000U, 0xFF80C040U, 0.5f);
    EXPECT_EQ_U32(mid, 0x80406020U, "straight argb32 midpoint");

    /* Premultiplied-alpha glass fade: transparent black -> 0xFF80C0FF at t=0.5
     * Must produce half alpha (0x80) with pure un-darkened RGB (0x80, 0xC0, 0xFF)! */
    uint32_t premul_mid = kira_anim_lerp_argb32_premul(0x00000000U, 0xFF80C0FFU, 0.5f);
    EXPECT_EQ_U32(premul_mid, 0x8080C0FFU, "premultiplied argb32 avoids dark glass halo");

    /* Premultiplied transparent-to-transparent stays 0x00000000 */
    EXPECT_EQ_U32(kira_anim_lerp_argb32_premul(0x00112233U, 0x00445566U, 0.5f),
                  0x00000000U, "premultiplied zero-alpha returns 0");

    /* Eased & spring-driven ARGB32 transitions */
    uint32_t eased_mid = kira_anim_lerp_argb32_eased(0x00000000U, 0xFFFFFFFFU, 0.5f, KIRA_EASE_IN_OUT);
    EXPECT_EQ_U32(eased_mid, 0x80808080U, "eased argb32 IN_OUT at midpoint");

    kira_spring_t color_spring;
    kira_spring_init_preset(&color_spring, KIRA_SPRING_AURORA, 0.0f);
    kira_spring_set_target(&color_spring, 1.0f);
    EXPECT_EQ_U32(kira_anim_lerp_argb32_spring(glass_dark, aurora_accent, &color_spring),
                  glass_dark, "spring color starts at from_argb");

    for (int i = 0; i < 240; ++i) {
        kira_spring_step(&color_spring, 1.0f / 60.0f);
    }
    EXPECT_TRUE(kira_spring_is_settled(&color_spring), "color spring settles");
    EXPECT_EQ_U32(kira_anim_lerp_argb32_spring(glass_dark, aurora_accent, &color_spring),
                  aurora_accent, "spring color finishes at to_argb");
}

static void test_scene_vsync_convergence_parity(void)
{
    const uint64_t t0_ns = 1000000000ULL;
    const uint64_t rates[4] = { 60ULL, 120ULL, 144ULL, 240ULL };

    kira_anim_scene_t scenes[4];
    kira_spring_t aurora[4];
    kira_spring_t bouncy[4];

    for (size_t r = 0U; r < 4U; ++r) {
        kira_anim_scene_init(&scenes[r], t0_ns);
        EXPECT_TRUE(scenes[r].max_dt_ns == KIRA_ANIM_SCENE_DEFAULT_MAX_DT_NS,
                    "scene initializes max_dt_ns to 50 ms");
        kira_spring_init_preset(&aurora[r], KIRA_SPRING_AURORA, 0.0f);
        kira_spring_init_preset(&bouncy[r], KIRA_SPRING_BOUNCY, 0.0f);
        kira_spring_set_target(&aurora[r], 100.0f);
        kira_spring_set_target(&bouncy[r], 100.0f);
        EXPECT_TRUE(kira_anim_scene_add_spring(&scenes[r], &aurora[r]) == 0,
                    "add aurora spring to scene");
        EXPECT_TRUE(kira_anim_scene_add_spring(&scenes[r], &bouncy[r]) == 1,
                    "add bouncy spring to scene");
    }

    /* Advance all 4 refresh rates to exactly t = 250 ms (mid-flight) */
    const uint64_t mid_ns = 250000000ULL;
    for (size_t r = 0U; r < 4U; ++r) {
        uint64_t steps = (rates[r] * mid_ns) / 1000000000ULL;
        for (uint64_t i = 1ULL; i <= steps; ++i) {
            uint64_t now_ns = t0_ns + (i * 1000000000ULL) / rates[r];
            (void)kira_anim_scene_tick(&scenes[r], now_ns);
        }
    }

    /* 60 Hz vs 120 Hz, 144 Hz, 240 Hz mid-flight parity */
    for (size_t r = 1U; r < 4U; ++r) {
        EXPECT_NEAR(aurora[r].value, aurora[0].value, 0.02f,
                    "aurora spring mid-flight parity vs 60 Hz");
        EXPECT_NEAR(aurora[r].velocity, aurora[0].velocity, 0.05f,
                    "aurora velocity mid-flight parity vs 60 Hz");
        EXPECT_NEAR(bouncy[r].value, bouncy[0].value, 0.02f,
                    "bouncy spring mid-flight parity vs 60 Hz");
        EXPECT_NEAR(bouncy[r].velocity, bouncy[0].velocity, 0.05f,
                    "bouncy velocity mid-flight parity vs 60 Hz");
    }

    /* Advance all 4 refresh rates to t = 2.0 s and verify identical settle */
    for (size_t r = 0U; r < 4U; ++r) {
        uint64_t start_step = (rates[r] * mid_ns) / 1000000000ULL;
        uint64_t end_step   = rates[r] * 2ULL;
        size_t active = 2U;
        for (uint64_t i = start_step + 1ULL; i <= end_step; ++i) {
            uint64_t now_ns = t0_ns + (i * 1000000000ULL) / rates[r];
            active = kira_anim_scene_tick(&scenes[r], now_ns);
        }
        EXPECT_TRUE(active == 0U, "all scene tracks settle by 2.0 s");
        EXPECT_NEAR(aurora[r].value, 100.0f, 1e-6f, "aurora settled at 100");
        EXPECT_NEAR(bouncy[r].value, 100.0f, 1e-6f, "bouncy settled at 100");
        EXPECT_TRUE(scenes[r].total_clamped_stalls == 0ULL,
                    "steady VSync ticks record zero clamped stalls");
    }
}

static void test_scene_stall_clamp_and_bounds(void)
{
    const uint64_t t0_ns = 5000000000ULL;

    /* Compare a 500 ms stall against an exact 50 ms tick */
    kira_anim_scene_t stalled_scene;
    kira_anim_scene_t ref_scene;
    kira_spring_t stalled_sp;
    kira_spring_t ref_sp;

    kira_anim_scene_init(&stalled_scene, t0_ns);
    kira_anim_scene_init(&ref_scene, t0_ns);
    kira_spring_init_preset(&stalled_sp, KIRA_SPRING_STIFF, 0.0f);
    kira_spring_init_preset(&ref_sp, KIRA_SPRING_STIFF, 0.0f);
    kira_spring_set_target(&stalled_sp, 100.0f);
    kira_spring_set_target(&ref_sp, 100.0f);

    (void)kira_anim_scene_add_spring(&stalled_scene, &stalled_sp);
    (void)kira_anim_scene_add_spring(&ref_scene, &ref_sp);

    /* 500 ms stall (> 50 ms clamp) must step identically to 50 ms */
    size_t stalled_active = kira_anim_scene_tick(&stalled_scene, t0_ns + 500000000ULL);
    size_t ref_active     = kira_anim_scene_tick(&ref_scene, t0_ns + 50000000ULL);

    EXPECT_TRUE(stalled_active == 1U && ref_active == 1U,
                "stalled spring remains active after clamped 50 ms step");
    EXPECT_TRUE(stalled_scene.total_clamped_stalls == 1ULL,
                "stall clamp counter increments on dt_ns > 50 ms");
    EXPECT_TRUE(stalled_scene.last_vsync_ns == t0_ns + 500000000ULL,
                "last_vsync_ns advances to stalled now_ns");
    EXPECT_TRUE(!(stalled_sp.value != stalled_sp.value),
                "stalled spring value is finite");
    EXPECT_NEAR(stalled_sp.value, ref_sp.value, 1e-5f,
                "500 ms stall clamps exactly to 50 ms spring displacement");
    EXPECT_NEAR(stalled_sp.velocity, ref_sp.velocity, 1e-4f,
                "500 ms stall clamps exactly to 50 ms spring velocity");

    /* Non-monotonic (backwards) timestamp must not regress or step */
    float saved_val = stalled_sp.value;
    uint64_t saved_ts = stalled_scene.last_vsync_ns;
    size_t back_active = kira_anim_scene_tick(&stalled_scene, saved_ts - 16666667ULL);
    EXPECT_TRUE(back_active == 1U, "backwards timestamp reports active tracks");
    EXPECT_TRUE(stalled_scene.last_vsync_ns == saved_ts,
                "backwards timestamp does not regress last_vsync_ns");
    EXPECT_NEAR(stalled_sp.value, saved_val, 1e-6f,
                "backwards timestamp does not step spring");

    /* Bounded 64-track capacity, deduplication, removal, and NULL safety */
    kira_anim_scene_t cap_scene;
    kira_spring_t pool[KIRA_ANIM_SCENE_MAX_TRACKS + 1U];
    kira_anim_scene_init(&cap_scene, 0ULL);

    for (size_t i = 0U; i < KIRA_ANIM_SCENE_MAX_TRACKS; ++i) {
        kira_spring_init_preset(&pool[i], KIRA_SPRING_SNAPPY, 0.0f);
        EXPECT_TRUE(kira_anim_scene_add_spring(&cap_scene, &pool[i]) == (int)i,
                    "scene accepts up to 64 tracks");
    }
    /* Duplicate add returns existing slot */
    EXPECT_TRUE(kira_anim_scene_add_spring(&cap_scene, &pool[5]) == 5,
                "duplicate spring returns existing track index");
    /* 65th distinct track rejected */
    kira_spring_init_preset(&pool[KIRA_ANIM_SCENE_MAX_TRACKS], KIRA_SPRING_SNAPPY, 0.0f);
    EXPECT_TRUE(kira_anim_scene_add_spring(&cap_scene, &pool[KIRA_ANIM_SCENE_MAX_TRACKS]) == -1,
                "scene rejects 65th distinct track");

    /* Remove one track and verify new track fits */
    EXPECT_TRUE(kira_anim_scene_remove_spring(&cap_scene, &pool[10]),
                "remove existing spring succeeds");
    EXPECT_TRUE(!kira_anim_scene_remove_spring(&cap_scene, &pool[10]),
                "removing already-removed spring returns false");
    EXPECT_TRUE(kira_anim_scene_add_spring(&cap_scene, &pool[KIRA_ANIM_SCENE_MAX_TRACKS]) == 63,
                "freed slot accepts new spring");

    /* NULL safety */
    EXPECT_TRUE(kira_anim_scene_add_spring(NULL, &pool[0]) == -1, "NULL scene add returns -1");
    EXPECT_TRUE(kira_anim_scene_add_spring(&cap_scene, NULL) == -1, "NULL spring add returns -1");
    EXPECT_TRUE(kira_anim_scene_tick(NULL, 16666667ULL) == 0U, "NULL scene tick returns 0");
}

static void test_q16_mul_safe_and_saturation(void)
{
    /* Exact positive & negative products with symmetric round-to-nearest */
    EXPECT_TRUE(kira_q16_mul_safe(65536, 65536) == 65536, "q16_mul 1.0 * 1.0 == 1.0");
    EXPECT_TRUE(kira_q16_mul_safe(-65536, 32768) == -32768, "q16_mul -1.0 * 0.5 == -0.5");
    EXPECT_TRUE(kira_q16_mul_safe(-98304, -32768) == 49152, "q16_mul -1.5 * -0.5 == 0.75");
    EXPECT_TRUE(kira_q16_mul_safe(-1, 32768) == -1, "q16_mul negative half-LSB rounds away from zero");
    EXPECT_TRUE(kira_q16_mul_safe(1, 32768) == 1, "q16_mul positive half-LSB rounds away from zero");
    EXPECT_TRUE(kira_q16_mul_safe(0, INT32_MIN) == 0, "q16_mul 0 * INT32_MIN == 0");

    /* Extreme values saturate safely to INT32_MIN / INT32_MAX without UB */
    EXPECT_TRUE(kira_q16_mul_safe(INT32_MAX, INT32_MAX) == INT32_MAX,
                "q16_mul INT32_MAX * INT32_MAX saturates to INT32_MAX");
    EXPECT_TRUE(kira_q16_mul_safe(INT32_MIN, INT32_MIN) == INT32_MAX,
                "q16_mul INT32_MIN * INT32_MIN saturates to INT32_MAX");
    EXPECT_TRUE(kira_q16_mul_safe(INT32_MIN, INT32_MAX) == INT32_MIN,
                "q16_mul INT32_MIN * INT32_MAX saturates to INT32_MIN");
    EXPECT_TRUE(kira_q16_mul_safe(INT32_MAX, INT32_MIN) == INT32_MIN,
                "q16_mul INT32_MAX * INT32_MIN saturates to INT32_MIN");
    EXPECT_TRUE(kira_q16_mul_safe(INT32_MIN, -65536) == INT32_MAX,
                "q16_mul INT32_MIN * -1.0 saturates to INT32_MAX");
    EXPECT_TRUE(kira_q16_mul_safe(INT32_MIN, 65536) == INT32_MIN,
                "q16_mul INT32_MIN * 1.0 == INT32_MIN");
}

static void test_spring_q16_negative_and_reduced_motion(void)
{
    /* 1. Reduced-motion snaps in 1 tick */
    kira_spring_q16_t rm;
    kira_spring_q16_init(&rm, 120 * KIRA_Q16_ONE, -340 * KIRA_Q16_ONE, true);
    EXPECT_TRUE(rm.active, "reduced_motion spring starts active before first tick");
    bool still_active = kira_spring_q16_step(&rm, 16667U);
    EXPECT_TRUE(!still_active, "reduced_motion step returns false in 1 tick");
    EXPECT_TRUE(!rm.active, "reduced_motion clears active in 1 tick");
    EXPECT_TRUE(rm.pos_q16 == -340 * KIRA_Q16_ONE, "reduced_motion snaps pos_q16 to target_q16");
    EXPECT_TRUE(rm.vel_q16 == 0, "reduced_motion zeroes vel_q16");

    /* 2. Negative displacement (positive -> negative) settles cleanly without UB or overshoot */
    kira_spring_q16_t neg;
    const int32_t start_neg  = 100 * KIRA_Q16_ONE;
    const int32_t target_neg = -200 * KIRA_Q16_ONE;
    kira_spring_q16_init(&neg, start_neg, target_neg, false);
    EXPECT_TRUE(neg.active, "negative-displacement q16 spring starts active");

    int32_t prev_pos = neg.pos_q16;
    bool running = true;
    int ticks = 0;
    for (int i = 0; i < 180 && running; ++i) {
        running = kira_spring_q16_step(&neg, 16667U);
        EXPECT_TRUE(neg.pos_q16 <= prev_pos, "critically damped q16 spring moves monotonically downward");
        EXPECT_TRUE(neg.pos_q16 >= target_neg, "critically damped q16 spring does not overshoot negative target");
        prev_pos = neg.pos_q16;
        ticks++;
    }
    EXPECT_TRUE(!running && !neg.active, "negative-displacement q16 spring settles cleanly");
    EXPECT_TRUE(neg.pos_q16 == target_neg, "settled negative-displacement q16 spring matches target");
    EXPECT_TRUE(neg.vel_q16 == 0, "settled negative-displacement q16 spring zeroes velocity");
    EXPECT_TRUE(ticks > 1 && ticks < 180, "negative-displacement q16 spring settles in bounded ticks");

    /* 3. Negative-to-positive displacement settles cleanly */
    kira_spring_q16_t pos;
    kira_spring_q16_init(&pos, -150 * KIRA_Q16_ONE, 50 * KIRA_Q16_ONE, false);
    running = true;
    for (int i = 0; i < 180 && running; ++i) {
        running = kira_spring_q16_step(&pos, 16667U);
    }
    EXPECT_TRUE(!running && !pos.active, "negative-to-positive q16 spring settles");
    EXPECT_TRUE(pos.pos_q16 == 50 * KIRA_Q16_ONE, "negative-to-positive q16 spring reaches target");

    /* 4. Frame-drop dt_us clamping (> 33333 us) and tiny dt_us clamping (< 1000 us) */
    kira_spring_q16_t drop_a, drop_b;
    kira_spring_q16_init(&drop_a, 0, -100 * KIRA_Q16_ONE, false);
    kira_spring_q16_init(&drop_b, 0, -100 * KIRA_Q16_ONE, false);
    (void)kira_spring_q16_step(&drop_a, 500000U); /* 500 ms frame drop */
    (void)kira_spring_q16_step(&drop_b, 33333U);  /* exact 33.333 ms clamp */
    EXPECT_TRUE(drop_a.pos_q16 == drop_b.pos_q16, "frame-drop dt_us clamps identically to 33333 us (pos)");
    EXPECT_TRUE(drop_a.vel_q16 == drop_b.vel_q16, "frame-drop dt_us clamps identically to 33333 us (vel)");

    kira_spring_q16_t tiny_a, tiny_b;
    kira_spring_q16_init(&tiny_a, 0, 100 * KIRA_Q16_ONE, false);
    kira_spring_q16_init(&tiny_b, 0, 100 * KIRA_Q16_ONE, false);
    (void)kira_spring_q16_step(&tiny_a, 0U);
    (void)kira_spring_q16_step(&tiny_b, 1000U);
    EXPECT_TRUE(tiny_a.pos_q16 == tiny_b.pos_q16, "zero dt_us clamps identically to 1000 us (pos)");
    EXPECT_TRUE(tiny_a.vel_q16 == tiny_b.vel_q16, "zero dt_us clamps identically to 1000 us (vel)");

    /* 5. Extreme start/target values saturate safely without overflow UB */
    kira_spring_q16_t ext;
    kira_spring_q16_init(&ext, INT32_MIN, INT32_MAX, false);
    bool ext_active = kira_spring_q16_step(&ext, 1000000U);
    EXPECT_TRUE(ext_active, "extreme q16 spring remains active after 1 clamped step");
    EXPECT_TRUE(ext.pos_q16 > INT32_MIN, "extreme q16 spring advances safely toward INT32_MAX");

    /* 6. NULL safety */
    kira_spring_q16_init(NULL, 0, 100, false);
    EXPECT_TRUE(!kira_spring_q16_step(NULL, 16667U), "NULL q16 spring step returns false");
}

int main(void)
{
    test_spring_damping_and_settle();
    test_spring_underdamped_overshoot();
    test_spring_retarget_and_stability();
    test_cubic_bezier_curves();
    test_named_easing_curves();
    test_tween_helper();
    test_argb32_color_lerp();
    test_scene_vsync_convergence_parity();
    test_scene_stall_clamp_and_bounds();
    test_q16_mul_safe_and_saturation();
    test_spring_q16_negative_and_reduced_motion();

    printf("[kira_anim v%s] %d passed, %d failed\n", KIRA_ANIM_VERSION, g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
