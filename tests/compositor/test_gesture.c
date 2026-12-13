#include "kira_gesture.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static bool near_f(float a, float b, float eps) {
    float d = a - b;
    if (d < 0.0f) {
        d = -d;
    }
    return d <= eps;
}

/* -------------------------------------------------------------------------
 * Test 1: Self-contained integer & Newton-Raphson sqrt (zero -lm)
 * ------------------------------------------------------------------------- */
static void test_sqrt_math(void) {
    CHECK(kira_gesture_isqrt64(0ULL) == 0U, "isqrt64(0) == 0");
    CHECK(kira_gesture_isqrt64(1ULL) == 1U, "isqrt64(1) == 1");
    CHECK(kira_gesture_isqrt64(15ULL) == 3U, "isqrt64(15) == 3");
    CHECK(kira_gesture_isqrt64(16ULL) == 4U, "isqrt64(16) == 4");
    CHECK(kira_gesture_isqrt64(1000000ULL) == 1000U, "isqrt64(1e6) == 1000");
    CHECK(kira_gesture_isqrt64(0xFFFFFFFFFFFFFFFFULL) == 0xFFFFFFFFU,
          "isqrt64(UINT64_MAX) == UINT32_MAX");

    CHECK(kira_gesture_sqrtf(0.0f) == 0.0f, "sqrtf(0) == 0");
    CHECK(kira_gesture_sqrtf(-25.0f) == 0.0f, "sqrtf(-25) == 0");
    CHECK(near_f(kira_gesture_sqrtf(1.0f), 1.0f, 1e-6f), "sqrtf(1) == 1");
    CHECK(near_f(kira_gesture_sqrtf(2.0f), 1.41421356f, 1e-5f), "sqrtf(2)");
    CHECK(near_f(kira_gesture_sqrtf(100.0f), 10.0f, 1e-5f), "sqrtf(100) == 10");
    CHECK(near_f(kira_gesture_sqrtf(0.0001f), 0.01f, 1e-6f), "sqrtf(1e-4)");
    CHECK(near_f(kira_gesture_sqrtf(1000000.0f), 1000.0f, 1e-3f), "sqrtf(1e6)");
}

/* -------------------------------------------------------------------------
 * Test 2: 5-slot simultaneous touch tracking (down / move / up)
 * ------------------------------------------------------------------------- */
static void test_five_slot_tracking(void) {
    kira_gesture_ctx_t ctx;
    kira_gesture_event_t ev;

    CHECK(kira_gesture_init(&ctx, NULL) == 0, "init with default config");
    CHECK(kira_gesture_active_count(&ctx) == 0U, "initial active_count == 0");

    for (uint32_t s = 0; s < KIRA_GESTURE_MAX_SLOTS; ++s) {
        CHECK(kira_gesture_touch_down(&ctx, s, (float)(s * 100U), 50.0f, 10U + s, &ev) == 0,
              "touch_down on slot 0..4 succeeds");
        CHECK(kira_gesture_active_count(&ctx) == s + 1U, "active_count increments");
        const kira_touch_slot_t *sl = kira_gesture_get_slot(&ctx, s);
        CHECK(sl != NULL && sl->active && near_f(sl->x, (float)(s * 100U), 1e-4f),
              "slot state matches down coordinates");
    }

    /* Slot 5 is out of bounds; duplicate down on slot 2 must fail. */
    CHECK(kira_gesture_touch_down(&ctx, 5U, 10.0f, 10.0f, 20U, &ev) == -1,
          "slot 5 out-of-range rejected");
    CHECK(kira_gesture_touch_down(&ctx, 2U, 10.0f, 10.0f, 21U, &ev) == -1,
          "duplicate down on active slot rejected");

    float cx = 0.0f;
    float cy = 0.0f;
    CHECK(kira_gesture_centroid(&ctx, &cx, &cy), "centroid valid for 5 fingers");
    CHECK(near_f(cx, 200.0f, 1e-4f) && near_f(cy, 50.0f, 1e-4f),
          "5-finger centroid is (200, 50)");

    /* Move all 5 fingers; should not falsely trigger 2-finger or 3-finger gestures. */
    for (uint32_t s = 0; s < KIRA_GESTURE_MAX_SLOTS; ++s) {
        CHECK(kira_gesture_touch_move(&ctx, s, (float)(s * 100U) + 60.0f, 120.0f, 30U + s, &ev) == 0,
              "5-finger move succeeds");
        CHECK(ev.type == KIRA_GESTURE_NONE, "5-finger move does not false-trigger");
    }

    /* Lift all 5 fingers in non-sequential order. */
    const uint32_t lift_order[5] = {2U, 0U, 4U, 1U, 3U};
    for (uint32_t i = 0; i < 5U; ++i) {
        CHECK(kira_gesture_touch_up(&ctx, lift_order[i], 50U + i, &ev) == 0,
              "touch_up succeeds");
        CHECK(kira_gesture_active_count(&ctx) == 4U - i, "active_count decrements");
    }
    CHECK(!kira_gesture_centroid(&ctx, &cx, &cy), "centroid false when 0 fingers active");
    CHECK(kira_gesture_touch_up(&ctx, 0U, 60U, &ev) == -1,
          "touch_up on inactive slot rejected");
    CHECK(kira_gesture_touch_move(&ctx, 0U, 1.0f, 1.0f, 61U, &ev) == -1,
          "touch_move on inactive slot rejected");
}

/* -------------------------------------------------------------------------
 * Test 3: 2-finger scroll delta (standard & natural scroll inversion)
 * ------------------------------------------------------------------------- */
static void test_two_finger_scroll(void) {
    kira_gesture_ctx_t ctx;
    kira_gesture_event_t ev;

    CHECK(kira_gesture_init(&ctx, NULL) == 0, "init for 2-finger scroll");

    /* Use non-zero slots (1 and 3) to verify slot-index independence. */
    CHECK(kira_gesture_touch_down(&ctx, 1U, 100.0f, 100.0f, 100U, &ev) == 0, "finger A down");
    CHECK(kira_gesture_touch_down(&ctx, 3U, 200.0f, 100.0f, 102U, &ev) == 0, "finger B down");

    /* Small jitter below scroll_threshold (4.0) should stay NONE. */
    CHECK(kira_gesture_touch_move(&ctx, 1U, 100.0f, 102.0f, 110U, &ev) == 0, "small move A");
    CHECK(ev.type == KIRA_GESTURE_NONE, "sub-threshold move stays NONE");
    CHECK(kira_gesture_touch_move(&ctx, 3U, 200.0f, 102.0f, 111U, &ev) == 0, "small move B");
    CHECK(ev.type == KIRA_GESTURE_NONE, "sub-threshold centroid disp (2.0 < 4.0) stays NONE");

    /* Move both fingers down by +20 and right by +10 across sequential slot moves. */
    float sum_dx = 0.0f;
    float sum_dy = 0.0f;

    CHECK(kira_gesture_touch_move(&ctx, 1U, 110.0f, 122.0f, 120U, &ev) == 0, "scroll move A");
    CHECK(ev.type == KIRA_GESTURE_SCROLL && ev.phase == KIRA_GESTURE_PHASE_BEGIN,
          "2-finger scroll begins");
    sum_dx += ev.scroll_dx;
    sum_dy += ev.scroll_dy;

    CHECK(kira_gesture_touch_move(&ctx, 3U, 210.0f, 122.0f, 121U, &ev) == 0, "scroll move B");
    CHECK(ev.type == KIRA_GESTURE_SCROLL && ev.phase == KIRA_GESTURE_PHASE_UPDATE,
          "2-finger scroll updates");
    sum_dx += ev.scroll_dx;
    sum_dy += ev.scroll_dy;

    CHECK(near_f(sum_dx, 10.0f, 1e-4f) && near_f(sum_dy, 20.0f, 1e-4f),
          "incremental scroll deltas sum to (10, 20) from previous centroid");
    CHECK(near_f(ev.total_dx, 10.0f, 1e-4f) && near_f(ev.total_dy, 22.0f, 1e-4f),
          "cumulative scroll total matches (10, 22) from anchor");

    /* Lifting one finger ends the scroll gesture cleanly. */
    CHECK(kira_gesture_touch_up(&ctx, 3U, 130U, &ev) == 0, "lift one finger");
    CHECK(ev.type == KIRA_GESTURE_SCROLL && ev.phase == KIRA_GESTURE_PHASE_END,
          "scroll emits PHASE_END on lift");
    CHECK(kira_gesture_touch_up(&ctx, 1U, 135U, &ev) == 0, "lift second finger");

    /* Verify natural_scroll inverts delta signs. */
    kira_gesture_config_t cfg;
    kira_gesture_config_default(&cfg);
    cfg.natural_scroll = true;
    CHECK(kira_gesture_init(&ctx, &cfg) == 0, "init with natural_scroll=true");
    CHECK(kira_gesture_touch_down(&ctx, 0U, 100.0f, 100.0f, 200U, &ev) == 0, "nat down 0");
    CHECK(kira_gesture_touch_down(&ctx, 1U, 200.0f, 100.0f, 201U, &ev) == 0, "nat down 1");
    CHECK(kira_gesture_touch_move(&ctx, 0U, 100.0f, 130.0f, 210U, &ev) == 0, "nat move 0");
    CHECK(ev.type == KIRA_GESTURE_SCROLL && near_f(ev.scroll_dy, -15.0f, 1e-4f),
          "natural scroll inverts positive dy to -15");
    CHECK(kira_gesture_touch_move(&ctx, 1U, 200.0f, 130.0f, 211U, &ev) == 0, "nat move 1");
    CHECK(ev.type == KIRA_GESTURE_SCROLL && near_f(ev.total_dy, -30.0f, 1e-4f),
          "natural scroll cumulative total_dy is -30");
}

/* -------------------------------------------------------------------------
 * Test 4: 2-finger pinch-to-zoom scale ratio (zoom-in & zoom-out)
 * ------------------------------------------------------------------------- */
static void test_two_finger_pinch(void) {
    kira_gesture_ctx_t ctx;
    kira_gesture_event_t ev;

    CHECK(kira_gesture_init(&ctx, NULL) == 0, "init for pinch zoom-in");

    /* Initial distance = 100.0 between (100, 100) and (200, 100). */
    CHECK(kira_gesture_touch_down(&ctx, 0U, 100.0f, 100.0f, 300U, &ev) == 0, "pinch down 0");
    CHECK(kira_gesture_touch_down(&ctx, 1U, 200.0f, 100.0f, 301U, &ev) == 0, "pinch down 1");

    /* Spread fingers apart symmetrically to (50, 100) and (250, 100) -> dist = 200 -> scale = 2.0. */
    CHECK(kira_gesture_touch_move(&ctx, 0U, 50.0f, 100.0f, 310U, &ev) == 0, "spread finger 0");
    CHECK(ev.type == KIRA_GESTURE_PINCH && ev.phase == KIRA_GESTURE_PHASE_BEGIN,
          "pinch begins on spread");
    CHECK(near_f(ev.pinch_scale, 1.5f, 1e-4f), "intermediate scale is 1.5");

    CHECK(kira_gesture_touch_move(&ctx, 1U, 250.0f, 100.0f, 311U, &ev) == 0, "spread finger 1");
    CHECK(ev.type == KIRA_GESTURE_PINCH && ev.phase == KIRA_GESTURE_PHASE_UPDATE,
          "pinch updates on second finger spread");
    CHECK(near_f(ev.pinch_scale, 2.0f, 1e-4f), "final zoom-in scale ratio is 2.0");
    CHECK(near_f(ev.pinch_delta, 200.0f / 150.0f, 1e-4f), "incremental pinch_delta is 4/3");

    /* Lift finger -> PHASE_END preserves last scale. */
    CHECK(kira_gesture_touch_up(&ctx, 0U, 320U, &ev) == 0, "pinch lift 0");
    CHECK(ev.type == KIRA_GESTURE_PINCH && ev.phase == KIRA_GESTURE_PHASE_END &&
              near_f(ev.pinch_scale, 2.0f, 1e-4f),
          "pinch end preserves scale 2.0");

    /* Reset and test zoom-out (pinch inward): initial dist = 200 -> final dist = 100 -> scale = 0.5. */
    kira_gesture_reset(&ctx);
    CHECK(kira_gesture_touch_down(&ctx, 0U, 100.0f, 100.0f, 400U, &ev) == 0, "zoom-out down 0");
    CHECK(kira_gesture_touch_down(&ctx, 1U, 300.0f, 100.0f, 401U, &ev) == 0, "zoom-out down 1");
    CHECK(kira_gesture_touch_move(&ctx, 0U, 150.0f, 100.0f, 410U, &ev) == 0, "pinch in 0");
    CHECK(ev.type == KIRA_GESTURE_PINCH && near_f(ev.pinch_scale, 0.75f, 1e-4f),
          "zoom-out intermediate scale is 0.75");
    CHECK(kira_gesture_touch_move(&ctx, 1U, 250.0f, 100.0f, 411U, &ev) == 0, "pinch in 1");
    CHECK(ev.type == KIRA_GESTURE_PINCH && near_f(ev.pinch_scale, 0.5f, 1e-4f),
          "zoom-out final scale is 0.5");

    /* Diagonal pinch test (3-4-5 triangle): (0,0)-(60,80) dist=100 -> (0,0)-(120,160) dist=200. */
    kira_gesture_reset(&ctx);
    CHECK(kira_gesture_touch_down(&ctx, 2U, 0.0f, 0.0f, 500U, &ev) == 0, "diag down 2");
    CHECK(kira_gesture_touch_down(&ctx, 4U, 60.0f, 80.0f, 501U, &ev) == 0, "diag down 4");
    CHECK(kira_gesture_touch_move(&ctx, 4U, 120.0f, 160.0f, 510U, &ev) == 0, "diag move 4");
    CHECK(ev.type == KIRA_GESTURE_PINCH && near_f(ev.pinch_scale, 2.0f, 1e-4f),
          "diagonal single-anchor pinch gives exact scale 2.0");
}

/* -------------------------------------------------------------------------
 * Test 5: 3-finger workspace swipe (LEFT, RIGHT, UP, DOWN)
 * ------------------------------------------------------------------------- */
static void run_swipe_case(float dx,
                           float dy,
                           kira_gesture_type_t expected_type,
                           const char *label) {
    kira_gesture_ctx_t ctx;
    kira_gesture_event_t ev;

    CHECK(kira_gesture_init(&ctx, NULL) == 0, label);
    CHECK(kira_gesture_process(&ctx, KIRA_TOUCH_DOWN, 0U, 100.0f, 100.0f, 10U, &ev) == 0, label);
    CHECK(kira_gesture_process(&ctx, KIRA_TOUCH_DOWN, 1U, 150.0f, 100.0f, 11U, &ev) == 0, label);
    CHECK(kira_gesture_process(&ctx, KIRA_TOUCH_DOWN, 2U, 200.0f, 100.0f, 12U, &ev) == 0, label);

    kira_gesture_type_t triggered = KIRA_GESTURE_NONE;
    int trigger_count = 0;

    for (uint32_t s = 0; s < 3U; ++s) {
        float base_x = 100.0f + (float)(s * 50U);
        CHECK(kira_gesture_process(&ctx,
                                   KIRA_TOUCH_MOVE,
                                   s,
                                   base_x + dx,
                                   100.0f + dy,
                                   20U + s,
                                   &ev) == 0,
              label);
        if (ev.type != KIRA_GESTURE_NONE) {
            triggered = ev.type;
            trigger_count++;
            CHECK(ev.phase == KIRA_GESTURE_PHASE_TRIGGERED, "swipe phase is TRIGGERED");
            CHECK(ev.finger_count == 3U, "swipe finger_count is 3");
        }
    }

    /* Additional movement after trigger must not double-fire. */
    CHECK(kira_gesture_process(&ctx,
                               KIRA_TOUCH_MOVE,
                               0U,
                               100.0f + dx * 1.5f,
                               100.0f + dy * 1.5f,
                               30U,
                               &ev) == 0,
          label);
    CHECK(ev.type == KIRA_GESTURE_NONE, "swipe does not double-fire while fingers remain down");

    CHECK(triggered == expected_type, label);
    CHECK(trigger_count == 1, "swipe triggers exactly once per 3-finger stroke");
}

static void test_three_finger_swipes(void) {
    run_swipe_case(-60.0f, 5.0f, KIRA_GESTURE_SWIPE_LEFT, "3-finger SWIPE_LEFT");
    run_swipe_case(60.0f, -4.0f, KIRA_GESTURE_SWIPE_RIGHT, "3-finger SWIPE_RIGHT");
    run_swipe_case(3.0f, -65.0f, KIRA_GESTURE_SWIPE_UP, "3-finger SWIPE_UP");
    run_swipe_case(-2.0f, 65.0f, KIRA_GESTURE_SWIPE_DOWN, "3-finger SWIPE_DOWN");
}

/* -------------------------------------------------------------------------
 * Test 6: Formatting, names, and error/edge-case handling
 * ------------------------------------------------------------------------- */
static void test_formatting_and_edges(void) {
    CHECK(strcmp(kira_gesture_type_name(KIRA_GESTURE_SWIPE_LEFT), "SWIPE_LEFT") == 0,
          "type_name SWIPE_LEFT");
    CHECK(strcmp(kira_gesture_type_name(KIRA_GESTURE_SWIPE_RIGHT), "SWIPE_RIGHT") == 0,
          "type_name SWIPE_RIGHT");
    CHECK(strcmp(kira_gesture_type_name(KIRA_GESTURE_SWIPE_UP), "SWIPE_UP") == 0,
          "type_name SWIPE_UP");
    CHECK(strcmp(kira_gesture_type_name(KIRA_GESTURE_SWIPE_DOWN), "SWIPE_DOWN") == 0,
          "type_name SWIPE_DOWN");
    CHECK(strcmp(kira_gesture_type_name(KIRA_GESTURE_SCROLL), "SCROLL") == 0,
          "type_name SCROLL");
    CHECK(strcmp(kira_gesture_type_name(KIRA_GESTURE_PINCH), "PINCH") == 0,
          "type_name PINCH");
    CHECK(strcmp(kira_gesture_phase_name(KIRA_GESTURE_PHASE_TRIGGERED), "TRIGGERED") == 0,
          "phase_name TRIGGERED");

    kira_gesture_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_GESTURE_PINCH;
    ev.phase = KIRA_GESTURE_PHASE_UPDATE;
    ev.finger_count = 2U;
    ev.pinch_scale = 1.75f;
    ev.pinch_delta = 1.05f;

    char buf[128];
    int n = kira_gesture_format_event(&ev, buf, sizeof(buf));
    CHECK(n > 0 && strstr(buf, "PINCH[UPDATE]") != NULL && strstr(buf, "scale=1.750") != NULL,
          "format_event formats pinch summary");
    CHECK(kira_gesture_format_event(&ev, buf, 4U) == -1,
          "format_event rejects too-small buffer");
    CHECK(kira_gesture_init(NULL, NULL) == -1, "init rejects NULL ctx");

    /* Invalid config rejected. */
    kira_gesture_ctx_t ctx;
    kira_gesture_config_t bad_cfg;
    kira_gesture_config_default(&bad_cfg);
    bad_cfg.swipe_threshold = 0.0f;
    CHECK(kira_gesture_init(&ctx, &bad_cfg) == -1, "init rejects swipe_threshold <= 0");

    /* Zero-distance initial pinch guard (two fingers at identical coordinates). */
    CHECK(kira_gesture_init(&ctx, NULL) == 0, "init for zero-dist pinch guard");
    CHECK(kira_gesture_touch_down(&ctx, 0U, 50.0f, 50.0f, 1U, NULL) == 0, "same pos down 0");
    CHECK(kira_gesture_touch_down(&ctx, 1U, 50.0f, 50.0f, 2U, NULL) == 0, "same pos down 1");
    CHECK(kira_gesture_touch_move(&ctx, 1U, 80.0f, 50.0f, 3U, &ev) == 0, "move from zero dist");
    CHECK(ev.type != KIRA_GESTURE_PINCH, "zero initial distance does not divide-by-zero into pinch");
}

int main(void) {
    test_sqrt_math();
    test_five_slot_tracking();
    test_two_finger_scroll();
    test_two_finger_pinch();
    test_three_finger_swipes();
    test_formatting_and_edges();

    printf("KiraOS v%s test_gesture: %d passed, %d failed\n",
           KIRA_GESTURE_VERSION,
           g_pass,
           g_fail);
    return (g_fail == 0) ? 0 : 1;
}
