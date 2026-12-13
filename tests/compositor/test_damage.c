/*
 * KiraOS v1.2.0 — Compositor Damage / Dirty-Rect Tracker Verification Suite
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 */

#include "kira_damage.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static double test_absd(double x)
{
    return x < 0.0 ? -x : x;
}

#define EXPECT_TRUE(cond, msg) do {                                           \
    if (cond) {                                                               \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));     \
    }                                                                         \
} while (0)

#define EXPECT_EQ_U64(actual, expected, msg) do {                             \
    uint64_t _a = (uint64_t)(actual);                                         \
    uint64_t _e = (uint64_t)(expected);                                       \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %llu, expected %llu)\n",       \
                __FILE__, __LINE__, (msg),                                    \
                (unsigned long long)_a, (unsigned long long)_e);              \
    }                                                                         \
} while (0)

#define EXPECT_EQ_I32(actual, expected, msg) do {                             \
    int32_t _a = (actual);                                                    \
    int32_t _e = (expected);                                                  \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_NEAR_D(actual, expected, tol, msg) do {                        \
    double _a = (actual);                                                     \
    double _e = (expected);                                                   \
    double _t = (tol);                                                        \
    if (!(_a != _a) && test_absd(_a - _e) <= _t) {                            \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, expected %.6f +/- %.6f)\n", \
                __FILE__, __LINE__, (msg), _a, _e, _t);                       \
    }                                                                         \
} while (0)

/* Verifies that all rects in tracker are valid, clamped, and pairwise disjoint. */
static void assert_tracker_invariants(const kira_damage_tracker_t *t, const char *ctx)
{
    size_t count = 0;
    const kira_damage_rect_t *rects = kira_damage_get_rects(t, &count);
    EXPECT_TRUE(count <= KIRA_DAMAGE_MAX_RECTS, ctx);

    for (size_t i = 0; i < count; ++i) {
        kira_damage_rect_t r = rects[i];
        EXPECT_TRUE(!kira_damage_rect_is_empty(r), "tracked rect is non-empty");
        EXPECT_TRUE(r.x >= 0 && r.y >= 0, "tracked rect origin within viewport");
        EXPECT_TRUE((int64_t)r.x + (int64_t)r.w <= (int64_t)t->viewport_w,
                    "tracked rect right edge within viewport");
        EXPECT_TRUE((int64_t)r.y + (int64_t)r.h <= (int64_t)t->viewport_h,
                    "tracked rect bottom edge within viewport");
        for (size_t j = i + 1; j < count; ++j) {
            EXPECT_TRUE(!kira_damage_rect_touches_or_overlaps(rects[i], rects[j]),
                        "tracked rects are pairwise disjoint and non-adjacent");
        }
    }

    uint64_t exact = kira_damage_exact_union_area(rects, count);
    EXPECT_EQ_U64(kira_damage_dirty_area(t), exact,
                  "dirty area equals exact union area of tracked rects");
}

static void test_init_and_guards(void)
{
    kira_damage_tracker_t t;
    EXPECT_TRUE(!kira_damage_init(NULL, 1920, 1080, 65.0f), "NULL tracker rejected");
    EXPECT_TRUE(!kira_damage_init(&t, -1, 1080, 65.0f), "negative width rejected");
    EXPECT_TRUE(!kira_damage_init(&t, 1920, -10, 65.0f), "negative height rejected");

    EXPECT_TRUE(kira_damage_init(&t, 1920, 1080, -1.0f), "negative threshold uses default");
    EXPECT_NEAR_D((double)t.threshold_pct, 65.0, 1e-6, "default threshold is 65%");
    EXPECT_TRUE(kira_damage_is_empty(&t), "new tracker starts empty");
    EXPECT_TRUE(!kira_damage_is_full_frame(&t), "new tracker is not full-frame");
    EXPECT_EQ_U64(kira_damage_viewport_area(&t), 1920ULL * 1080ULL, "1080p viewport area");
    EXPECT_EQ_U64(kira_damage_dirty_area(&t), 0ULL, "clean frame has 0 dirty pixels");
    EXPECT_EQ_U64(kira_damage_saved_area(&t), 1920ULL * 1080ULL, "clean frame saves 100% pixels");
    EXPECT_NEAR_D(kira_damage_savings_pct(&t), 100.0, 1e-9, "clean frame savings is 100%");

    /* Clamping threshold > 100 */
    EXPECT_TRUE(kira_damage_init(&t, 800, 600, 150.0f), "threshold > 100 accepted and clamped");
    EXPECT_NEAR_D((double)t.threshold_pct, 100.0, 1e-6, "threshold clamped to 100%");

    /* Zero-area viewport */
    EXPECT_TRUE(kira_damage_init(&t, 0, 0, 65.0f), "0x0 viewport allowed");
    EXPECT_TRUE(!kira_damage_add_xywh(&t, 0, 0, 10, 10), "add on 0x0 viewport ignored");
    EXPECT_EQ_U64(kira_damage_viewport_area(&t), 0ULL, "0x0 viewport area is 0");
    EXPECT_NEAR_D(kira_damage_savings_pct(&t), 0.0, 1e-9, "0x0 viewport savings is 0%");
}

static void test_clamping_and_overflow(void)
{
    kira_damage_tracker_t t;
    kira_damage_init(&t, 1920, 1080, 65.0f);

    /* Completely off-screen rects */
    EXPECT_TRUE(!kira_damage_add_xywh(&t, -100, -100, 100, 100), "top-left offscreen ignored");
    EXPECT_TRUE(!kira_damage_add_xywh(&t, 1920, 0, 50, 50), "right offscreen ignored");
    EXPECT_TRUE(!kira_damage_add_xywh(&t, 0, 1080, 50, 50), "bottom offscreen ignored");
    EXPECT_TRUE(!kira_damage_add_xywh(&t, 100, 100, 0, 50), "zero width ignored");
    EXPECT_TRUE(!kira_damage_add_xywh(&t, 100, 100, 50, -10), "negative height ignored");
    EXPECT_TRUE(kira_damage_is_empty(&t), "tracker still empty after ignored rects");

    /* Partially off-screen top-left */
    EXPECT_TRUE(kira_damage_add_xywh(&t, -50, -30, 100, 80), "partial top-left clamped");
    size_t n = 0;
    const kira_damage_rect_t *rects = kira_damage_get_rects(&t, &n);
    EXPECT_EQ_U64(n, 1U, "one clamped rect");
    EXPECT_TRUE(kira_damage_rect_equals(rects[0], kira_damage_rect_make(0, 0, 50, 50)),
                "clamped to (0,0,50,50)");

    /* Partially off-screen bottom-right */
    EXPECT_TRUE(kira_damage_add_xywh(&t, 1850, 1050, 200, 200), "partial bottom-right clamped");
    rects = kira_damage_get_rects(&t, &n);
    EXPECT_EQ_U64(n, 2U, "two disjoint clamped rects");
    EXPECT_TRUE(kira_damage_rect_equals(rects[1], kira_damage_rect_make(1850, 1050, 70, 30)),
                "clamped to (1850,1050,70,30)");
    EXPECT_EQ_U64(kira_damage_dirty_area(&t), 50ULL * 50ULL + 70ULL * 30ULL,
                  "exact area of two clamped rects");
    assert_tracker_invariants(&t, "clamping invariants");

    /* INT32_MAX overflow safety */
    kira_damage_rect_t huge = kira_damage_rect_clamp(
        kira_damage_rect_make(100, 200, INT32_MAX, INT32_MAX), 1920, 1080);
    EXPECT_TRUE(kira_damage_rect_equals(huge, kira_damage_rect_make(100, 200, 1820, 880)),
                "INT32_MAX width/height clamped without signed overflow");
}

static void test_merge_overlap_adjacent_and_fixpoint(void)
{
    kira_damage_tracker_t t;
    kira_damage_init(&t, 1000, 1000, 65.0f);

    /* Overlapping rects */
    kira_damage_add_xywh(&t, 10, 10, 50, 50);
    kira_damage_add_xywh(&t, 40, 30, 50, 50);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "overlapping rects merged into 1");
    size_t n = 0;
    const kira_damage_rect_t *r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(10, 10, 80, 70)),
                "merged bounding box is (10,10,80,70)");

    /* Horizontally adjacent */
    kira_damage_reset(&t);
    kira_damage_add_xywh(&t, 0, 0, 100, 50);
    kira_damage_add_xywh(&t, 100, 0, 100, 50);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "horizontally adjacent rects merged");
    r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(0, 0, 200, 50)),
                "horizontal adjacent union is (0,0,200,50)");

    /* Vertically adjacent */
    kira_damage_add_xywh(&t, 0, 50, 200, 50);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "vertically adjacent rect merged");
    r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(0, 0, 200, 100)),
                "vertical adjacent union is (0,0,200,100)");

    /* Corner-only contact must NOT merge */
    kira_damage_reset(&t);
    kira_damage_add_xywh(&t, 0, 0, 10, 10);
    kira_damage_add_xywh(&t, 10, 10, 10, 10);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 2U, "corner-only rects stay separate");
    EXPECT_EQ_U64(kira_damage_dirty_area(&t), 200ULL, "corner-only dirty area is 200, not 400");

    /* Fixpoint bridge merge: two disjoint rects bridged by a 3rd adjacent rect */
    kira_damage_reset(&t);
    kira_damage_add_xywh(&t, 0, 0, 10, 10);
    kira_damage_add_xywh(&t, 20, 0, 10, 10);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 2U, "two disjoint rects before bridge");
    kira_damage_add_xywh(&t, 10, 0, 10, 10);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "bridge merges all 3 into 1");
    r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(0, 0, 30, 10)),
                "bridged rect is (0,0,30,10)");

    /* 4-island cascade merge via central bridge */
    kira_damage_reset(&t);
    kira_damage_add_xywh(&t, 100, 100, 20, 20);
    kira_damage_add_xywh(&t, 140, 100, 20, 20);
    kira_damage_add_xywh(&t, 100, 140, 20, 20);
    kira_damage_add_xywh(&t, 140, 140, 20, 20);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 4U, "4 islands separate");
    kira_damage_add_xywh(&t, 115, 115, 30, 30);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "central bridge collapses all 4 islands into 1");
    r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(100, 100, 60, 60)),
                "4-island collapsed box is (100,100,60,60)");
    assert_tracker_invariants(&t, "merge invariants");
}

static void test_full_frame_threshold_fallback(void)
{
    kira_damage_tracker_t t;
    kira_damage_init(&t, 1000, 1000, 65.0f);

    /* Exactly 65.00% (650,000 px) must NOT trigger fallback */
    kira_damage_add_xywh(&t, 0, 0, 1000, 650);
    kira_damage_stats_t st;
    kira_damage_get_stats(&t, &st);
    EXPECT_TRUE(!st.full_frame, "exactly 65% does not trigger full-frame fallback");
    EXPECT_TRUE(!st.fallback_triggered, "fallback_triggered is false at exact threshold");
    EXPECT_EQ_U64(st.dirty_pixels, 650000ULL, "dirty_pixels == 650000");
    EXPECT_EQ_U64(st.saved_pixels, 350000ULL, "saved_pixels == 350000");
    EXPECT_NEAR_D(st.dirty_pct, 65.0, 1e-9, "dirty_pct == 65.0");
    EXPECT_NEAR_D(st.savings_pct, 35.0, 1e-9, "savings_pct == 35.0");

    /* Add 1 single pixel outside -> 650,001 px (> 65%) -> triggers fallback! */
    kira_damage_add_xywh(&t, 500, 800, 1, 1);
    kira_damage_get_stats(&t, &st);
    EXPECT_TRUE(st.full_frame, "65.0001% triggers full-frame damage");
    EXPECT_TRUE(st.fallback_triggered, "fallback_triggered is true");
    EXPECT_EQ_U64(st.rect_count, 1U, "collapsed to single full-frame rect");
    EXPECT_EQ_U64(st.dirty_pixels, 1000000ULL, "full-frame dirty_pixels == 1,000,000");
    EXPECT_EQ_U64(st.saved_pixels, 0ULL, "full-frame saved_pixels == 0");
    EXPECT_NEAR_D(st.savings_pct, 0.0, 1e-9, "full-frame savings_pct == 0%");

    size_t n = 0;
    const kira_damage_rect_t *r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(0, 0, 1000, 1000)),
                "fallback rect covers exact viewport");

    /* Further adds while full-frame stay full-frame with count == 1 */
    EXPECT_TRUE(kira_damage_add_xywh(&t, 10, 10, 20, 20), "add during full-frame returns true");
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "rect count remains 1 in full-frame");

    /* Dynamic threshold update */
    kira_damage_reset(&t);
    kira_damage_add_xywh(&t, 0, 0, 500, 500); /* 25% */
    EXPECT_TRUE(!kira_damage_is_full_frame(&t), "25% below 65% threshold");
    kira_damage_set_threshold(&t, 20.0f);
    EXPECT_TRUE(kira_damage_is_full_frame(&t), "lowering threshold to 20% triggers fallback");
    EXPECT_TRUE(t.fallback_triggered, "dynamic threshold sets fallback_triggered");

    /* 0% threshold: any non-empty damage collapses immediately */
    kira_damage_init(&t, 1000, 1000, 0.0f);
    kira_damage_add_xywh(&t, 42, 42, 1, 1);
    EXPECT_TRUE(kira_damage_is_full_frame(&t), "0% threshold triggers on 1x1 damage");

    /* 100% threshold: 99% does not trigger fallback; exact 100% sets full_frame without fallback */
    kira_damage_init(&t, 1000, 1000, 100.0f);
    kira_damage_add_xywh(&t, 0, 0, 1000, 990);
    EXPECT_TRUE(!kira_damage_is_full_frame(&t), "99% below 100% threshold");
    kira_damage_add_xywh(&t, 0, 990, 1000, 10);
    EXPECT_TRUE(kira_damage_is_full_frame(&t), "100% coverage sets full_frame");
    EXPECT_TRUE(!t.fallback_triggered, "exact 100% coverage is not a threshold fallback");
}

static void test_exact_union_area_and_8k_savings(void)
{
    /* L-shape overlap: 100x20 + 20x100 - 20x20 = 3600 */
    kira_damage_rect_t lshape[2] = {
        {0, 0, 100, 20},
        {0, 0, 20, 100}
    };
    EXPECT_EQ_U64(kira_damage_exact_union_area(lshape, 2), 3600ULL,
                  "L-shape exact union area == 3600");

    /* Concentric nested rects */
    kira_damage_rect_t nested[3] = {
        {0, 0, 100, 100},
        {10, 10, 80, 80},
        {25, 25, 50, 50}
    };
    EXPECT_EQ_U64(kira_damage_exact_union_area(nested, 3), 10000ULL,
                  "nested rects exact union area == 10000");

    /* Cross-check sweep-line against brute-force pixel grid on complex overlaps */
    kira_damage_rect_t complex_rects[6] = {
        {5, 5, 30, 20},
        {20, 10, 25, 30},
        {0, 0, 12, 50},
        {15, 25, 40, 10},
        {35, 0, 10, 45},
        {10, 10, 0, 10} /* empty rect ignored */
    };
    uint8_t grid[64][64];
    memset(grid, 0, sizeof(grid));
    for (size_t i = 0; i < 6; ++i) {
        if (kira_damage_rect_is_empty(complex_rects[i])) {
            continue;
        }
        for (int32_t y = complex_rects[i].y; y < complex_rects[i].y + complex_rects[i].h; ++y) {
            for (int32_t x = complex_rects[i].x; x < complex_rects[i].x + complex_rects[i].w; ++x) {
                grid[y][x] = 1;
            }
        }
    }
    uint64_t brute = 0;
    for (int y = 0; y < 64; ++y) {
        for (int x = 0; x < 64; ++x) {
            brute += grid[y][x];
        }
    }
    EXPECT_EQ_U64(kira_damage_exact_union_area(complex_rects, 6), brute,
                  "sweep-line exact union area matches brute-force rasterizer");

    /* Large array (> 256) exercising heap fallback path in exact_union_area */
    kira_damage_rect_t many[300];
    for (int i = 0; i < 300; ++i) {
        /* 10x10 squares shifted by 5 in X => overlap by 5x10 each => total W = 299*5 + 10 = 1505 */
        many[i] = kira_damage_rect_make(i * 5, 0, 10, 10);
    }
    EXPECT_EQ_U64(kira_damage_exact_union_area(many, 300), 1505ULL * 10ULL,
                  "300 overlapping rects exact union area == 15050");

    /* 8K UHD viewport (7680x4320 = 33,177,600 px) with tiny cursor damage (32x32 = 1024 px) */
    kira_damage_tracker_t t8k;
    kira_damage_init(&t8k, 7680, 4320, 65.0f);
    kira_damage_add_xywh(&t8k, 3840, 2160, 32, 32);
    uint64_t vp8k = 7680ULL * 4320ULL;
    EXPECT_EQ_U64(kira_damage_viewport_area(&t8k), vp8k, "8K viewport area");
    EXPECT_EQ_U64(kira_damage_dirty_area(&t8k), 1024ULL, "8K cursor dirty area");
    EXPECT_EQ_U64(kira_damage_saved_area(&t8k), vp8k - 1024ULL, "8K exact saved pixels");
    EXPECT_NEAR_D(kira_damage_savings_pct(&t8k),
                  ((double)(vp8k - 1024ULL) * 100.0) / (double)vp8k,
                  1e-9,
                  "8K cursor savings percentage > 99.99%");
}

static void test_capacity_overflow_coalescing(void)
{
    kira_damage_tracker_t t;
    kira_damage_init(&t, 2000, 2000, 65.0f);

    /* Submit 100 disjoint 10x10 rects in a 10x10 grid with 30px stride (well above 64 capacity) */
    kira_damage_rect_t submitted[100];
    size_t idx = 0;
    for (int row = 0; row < 10; ++row) {
        for (int col = 0; col < 10; ++col) {
            submitted[idx] = kira_damage_rect_make(col * 30, row * 30, 10, 10);
            EXPECT_TRUE(kira_damage_add_rect(&t, submitted[idx]), "grid rect added");
            idx++;
        }
    }

    EXPECT_TRUE(kira_damage_rect_count(&t) <= KIRA_DAMAGE_MAX_RECTS,
                "rect count stays within KIRA_DAMAGE_MAX_RECTS");
    EXPECT_TRUE(!kira_damage_is_full_frame(&t),
                "sparse 100 rects stay well below 65% full-frame threshold");
    EXPECT_TRUE(t.merge_count >= (100U - KIRA_DAMAGE_MAX_RECTS),
                "capacity coalescing performed merges");
    assert_tracker_invariants(&t, "capacity overflow invariants");

    /* Every originally submitted rect must be fully covered by tracked damage */
    size_t n = 0;
    const kira_damage_rect_t *tracked = kira_damage_get_rects(&t, &n);
    for (size_t s = 0; s < 100; ++s) {
        bool covered = false;
        for (size_t k = 0; k < n; ++k) {
            kira_damage_rect_t inter = kira_damage_rect_intersection(submitted[s], tracked[k]);
            if (kira_damage_rect_equals(inter, submitted[s])) {
                covered = true;
                break;
            }
        }
        EXPECT_TRUE(covered, "every submitted rect remains 100% covered after coalescing");
    }
}

static void test_compositor_helpers(void)
{
    kira_damage_tracker_t t;
    kira_damage_init(&t, 1920, 1080, 65.0f);

    /* Moved rect: small step merges into 1, large jump keeps 2 */
    kira_damage_add_moved_rect(&t,
                               kira_damage_rect_make(100, 100, 32, 32),
                               kira_damage_rect_make(110, 100, 32, 32));
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "small cursor move merged into 1 rect");
    EXPECT_TRUE(kira_damage_rect_equals(kira_damage_bounds(&t),
                                        kira_damage_rect_make(100, 100, 42, 32)),
                "small cursor move bounds == (100,100,42,32)");

    kira_damage_reset(&t);
    kira_damage_add_moved_rect(&t,
                               kira_damage_rect_make(100, 100, 32, 32),
                               kira_damage_rect_make(500, 500, 32, 32));
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 2U, "large jump stays 2 disjoint rects");
    EXPECT_TRUE(kira_damage_intersects(&t, kira_damage_rect_make(110, 110, 10, 10)),
                "intersects old position");
    EXPECT_TRUE(kira_damage_intersects(&t, kira_damage_rect_make(510, 510, 10, 10)),
                "intersects new position");
    EXPECT_TRUE(!kira_damage_intersects(&t, kira_damage_rect_make(300, 300, 50, 50)),
                "does not intersect clean region between jumps");

    /* Damage expansion (glassmorphic blur halo) merges nearby rects and clamps to viewport */
    kira_damage_reset(&t);
    kira_damage_add_xywh(&t, 2, 2, 20, 20);
    kira_damage_add_xywh(&t, 30, 2, 20, 20); /* 8px gap between x=22 and x=30 */
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 2U, "two rects separated by 8px gap");
    kira_damage_expand(&t, 4); /* +4px on each side closes the 8px gap and clamps top-left to 0,0 */
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 1U, "expand by 4px bridges 8px gap into 1 rect");
    size_t n = 0;
    const kira_damage_rect_t *r = kira_damage_get_rects(&t, &n);
    EXPECT_TRUE(kira_damage_rect_equals(r[0], kira_damage_rect_make(0, 0, 54, 26)),
                "expanded and clamped rect is (0,0,54,26)");

    /* Swapchain buffer-age union between two frames */
    kira_damage_tracker_t prev_frame;
    kira_damage_init(&prev_frame, 1920, 1080, 65.0f);
    kira_damage_add_xywh(&prev_frame, 800, 400, 100, 100);
    kira_damage_union_tracker(&t, &prev_frame);
    EXPECT_EQ_U64(kira_damage_rect_count(&t), 2U, "union_tracker combines previous frame damage");
    EXPECT_EQ_U64(kira_damage_dirty_area(&t), 54ULL * 26ULL + 100ULL * 100ULL,
                  "combined buffer-age dirty area is exact");

    /* Resize invalidates entire new viewport */
    EXPECT_TRUE(kira_damage_resize(&t, 2560, 1440), "resize to 1440p succeeds");
    EXPECT_TRUE(kira_damage_is_full_frame(&t), "resize marks full-frame damage");
    EXPECT_EQ_U64(kira_damage_dirty_area(&t), 2560ULL * 1440ULL, "resized dirty area == 1440p");
    assert_tracker_invariants(&t, "resize invariants");
}

static void test_exact_union_area_huge_rect_saturation(void)
{
    /*
     * 3x3 grid of disjoint (INT32_MAX x INT32_MAX) synthetic rectangles:
     * Each rect has area (2^31 - 1)^2 = 4,611,686,014,132,420,609.
     * - 4 rects => 18,446,744,056,529,682,436 < UINT64_MAX (exact, no premature saturation)
     * - 5 rects => 23,058,430,070,662,103,045 > UINT64_MAX (must saturate to UINT64_MAX)
     * - 9 rects => 41,505,174,127,191,785,481 > UINT64_MAX (must saturate to UINT64_MAX)
     */
    const int32_t xs[3] = { INT32_MIN, 0, INT32_MAX };
    const int32_t ys[3] = { INT32_MIN, 0, INT32_MAX };
    kira_damage_rect_t huge_grid[9];
    size_t idx = 0;
    for (int row = 0; row < 3; ++row) {
        for (int col = 0; col < 3; ++col) {
            huge_grid[idx++] = kira_damage_rect_make(xs[col], ys[row], INT32_MAX, INT32_MAX);
        }
    }

    const uint64_t one_area = (uint64_t)INT32_MAX * (uint64_t)INT32_MAX;
    EXPECT_EQ_U64(kira_damage_exact_union_area(huge_grid, 4),
                  4ULL * one_area,
                  "4 disjoint INT32_MAX^2 rects compute exact non-overflowing area");
    EXPECT_EQ_U64(kira_damage_exact_union_area(huge_grid, 5),
                  UINT64_MAX,
                  "5 disjoint INT32_MAX^2 rects saturate to UINT64_MAX without wrap");
    EXPECT_EQ_U64(kira_damage_exact_union_area(huge_grid, 9),
                  UINT64_MAX,
                  "9 disjoint INT32_MAX^2 rects saturate to UINT64_MAX without wrap");
}

static void test_drm_clips_and_gpu_sleep_gate(void)
{
    kira_damage_tracker_t t;
    kira_damage_init(&t, 1920, 1080, 65.0f);

    /* Layout matches Linux struct drm_mode_rect (4 x int32_t = 16 bytes) */
    EXPECT_EQ_U64(sizeof(kira_damage_drm_clip_t), 16U,
                  "kira_damage_drm_clip_t matches 16-byte drm_mode_rect layout");

    /* Empty damage + 0 springs -> can sleep */
    EXPECT_TRUE(kira_damage_can_gpu_sleep(&t, 0U),
                "empty damage + 0 springs allows GPU sleep");
    /* Active spring blocks GPU sleep even when damage is empty */
    EXPECT_TRUE(!kira_damage_can_gpu_sleep(&t, 1U),
                "active spring (1) blocks GPU sleep");
    EXPECT_TRUE(!kira_damage_can_gpu_sleep(&t, 4U),
                "active springs (4) blocks GPU sleep");
    /* NULL tracker fails safe to false */
    EXPECT_TRUE(!kira_damage_can_gpu_sleep(NULL, 0U),
                "NULL tracker does not allow GPU sleep");

    /* Guard checks on kira_damage_build_drm_clips */
    kira_damage_drm_clip_t clips[8];
    EXPECT_EQ_U64(kira_damage_build_drm_clips(&t, 1920, 1080, clips, 8U), 0U,
                  "empty tracker emits 0 DRM clips");
    EXPECT_EQ_U64(kira_damage_build_drm_clips(NULL, 1920, 1080, clips, 8U), 0U,
                  "NULL tracker emits 0 DRM clips");
    EXPECT_EQ_U64(kira_damage_build_drm_clips(&t, 1920, 1080, NULL, 8U), 0U,
                  "NULL output buffer emits 0 DRM clips");
    EXPECT_EQ_U64(kira_damage_build_drm_clips(&t, 1920, 1080, clips, 0U), 0U,
                  "zero capacity emits 0 DRM clips");
    EXPECT_EQ_U64(kira_damage_build_drm_clips(&t, 0, 1080, clips, 8U), 0U,
                  "non-positive fb_w emits 0 DRM clips");
    EXPECT_EQ_U64(kira_damage_build_drm_clips(&t, 1920, -10, clips, 8U), 0U,
                  "negative fb_h emits 0 DRM clips");

    /* Dirty rects block GPU sleep and emit accurate clamped DRM clips */
    kira_damage_add_xywh(&t, 100, 200, 300, 150);
    kira_damage_add_xywh(&t, 1500, 900, 350, 180);
    EXPECT_TRUE(!kira_damage_can_gpu_sleep(&t, 0U),
                "pending dirty rects block GPU sleep even with 0 springs");

    size_t n = kira_damage_build_drm_clips(&t, 1920, 1080, clips, 8U);
    EXPECT_EQ_U64(n, 2U, "2 disjoint dirty rects emit 2 DRM clips");
    EXPECT_EQ_I32(clips[0].x1, 100, "clip[0].x1 == 100");
    EXPECT_EQ_I32(clips[0].y1, 200, "clip[0].y1 == 200");
    EXPECT_EQ_I32(clips[0].x2, 400, "clip[0].x2 == 400");
    EXPECT_EQ_I32(clips[0].y2, 350, "clip[0].y2 == 350");
    EXPECT_EQ_I32(clips[1].x1, 1500, "clip[1].x1 == 1500");
    EXPECT_EQ_I32(clips[1].y1, 900, "clip[1].y1 == 900");
    EXPECT_EQ_I32(clips[1].x2, 1850, "clip[1].x2 == 1850");
    EXPECT_EQ_I32(clips[1].y2, 1080, "clip[1].y2 == 1080");

    /* Clamping against smaller framebuffer (1600x950) clips partially overlapping rect */
    n = kira_damage_build_drm_clips(&t, 1600, 950, clips, 8U);
    EXPECT_EQ_U64(n, 2U, "both rects intersect 1600x950 framebuffer");
    EXPECT_EQ_I32(clips[1].x1, 1500, "clamped clip[1].x1 == 1500");
    EXPECT_EQ_I32(clips[1].y1, 900, "clamped clip[1].y1 == 900");
    EXPECT_EQ_I32(clips[1].x2, 1600, "clamped clip[1].x2 == 1600");
    EXPECT_EQ_I32(clips[1].y2, 950, "clamped clip[1].y2 == 950");

    /* Clamping against 1000x800 framebuffer drops out-of-bounds second rect */
    n = kira_damage_build_drm_clips(&t, 1000, 800, clips, 8U);
    EXPECT_EQ_U64(n, 1U, "out-of-bounds rect dropped when clamped to 1000x800");
    EXPECT_EQ_I32(clips[0].x1, 100, "surviving clip[0].x1 == 100");
    EXPECT_EQ_I32(clips[0].y1, 200, "surviving clip[0].y1 == 200");
    EXPECT_EQ_I32(clips[0].x2, 400, "surviving clip[0].x2 == 400");
    EXPECT_EQ_I32(clips[0].y2, 350, "surviving clip[0].y2 == 350");

    /* Capacity limit respected */
    n = kira_damage_build_drm_clips(&t, 1920, 1080, clips, 1U);
    EXPECT_EQ_U64(n, 1U, "capacity cap=1 limits emitted clips to 1");

    /* Full-frame damage emits single {0, 0, fb_w, fb_h} clip and blocks GPU sleep */
    kira_damage_mark_full(&t);
    EXPECT_TRUE(!kira_damage_can_gpu_sleep(&t, 0U),
                "full-frame damage blocks GPU sleep");
    n = kira_damage_build_drm_clips(&t, 1280, 720, clips, 8U);
    EXPECT_EQ_U64(n, 1U, "full-frame damage emits exactly 1 DRM clip");
    EXPECT_EQ_I32(clips[0].x1, 0, "full-frame clip x1 == 0");
    EXPECT_EQ_I32(clips[0].y1, 0, "full-frame clip y1 == 0");
    EXPECT_EQ_I32(clips[0].x2, 1280, "full-frame clip x2 == fb_w");
    EXPECT_EQ_I32(clips[0].y2, 720, "full-frame clip y2 == fb_h");

    /* Reset restores 0%-idle GPU sleep eligibility */
    kira_damage_reset(&t);
    EXPECT_TRUE(kira_damage_can_gpu_sleep(&t, 0U),
                "reset tracker + 0 springs re-enables GPU sleep");
}

int main(void)
{
    test_init_and_guards();
    test_clamping_and_overflow();
    test_merge_overlap_adjacent_and_fixpoint();
    test_full_frame_threshold_fallback();
    test_exact_union_area_and_8k_savings();
    test_capacity_overflow_coalescing();
    test_compositor_helpers();
    test_exact_union_area_huge_rect_saturation();
    test_drm_clips_and_gpu_sleep_gate();

    printf("test_damage (KiraOS v%s): %d passed, %d failed\n",
           KIRA_DAMAGE_VERSION, g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
