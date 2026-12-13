#include "kira_profiler_ui.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_ring_buffer_and_stats(void) {
    kira_profui_ctx_t ctx;
    assert(kira_profui_init(&ctx) == KIRA_PROFUI_OK);

    kira_profui_stats_t empty_st;
    assert(kira_profui_compute_stats(&ctx, &empty_st) == KIRA_PROFUI_ERR_EMPTY);
    assert(kira_profui_record_frame(&ctx, 0U) == KIRA_PROFUI_ERR_INVALID);

    /* Feed 30 warm-up frames that will be evicted by the next 120 frames */
    for (uint32_t i = 0U; i < 30U; ++i) {
        assert(kira_profui_record_frame(&ctx, 50000U) == KIRA_PROFUI_OK);
    }

    /* Feed 120 realistic compositor frame timings (total = 150 frames):
     * - 108 smooth green frames: 12000..16280 us (step 40 us)
     * - 9 amber frames:          20000..28000 us (step 1000 us)
     * - 3 red spike frames:      40000, 45000, 52000 us
     * Total dropped (> 16667 us) in active 120-frame window = 9 + 3 = 12.
     */
    for (uint32_t i = 0U; i < 108U; ++i) {
        uint32_t ft = 12000U + i * 40U;
        assert(kira_profui_record_frame(&ctx, ft) == KIRA_PROFUI_OK);
    }
    for (uint32_t i = 0U; i < 9U; ++i) {
        uint32_t ft = 20000U + i * 1000U;
        assert(kira_profui_record_frame(&ctx, ft) == KIRA_PROFUI_OK);
    }
    assert(kira_profui_record_frame(&ctx, 40000U) == KIRA_PROFUI_OK);
    assert(kira_profui_record_frame(&ctx, 45000U) == KIRA_PROFUI_OK);
    assert(kira_profui_record_frame(&ctx, 52000U) == KIRA_PROFUI_OK);

    kira_profui_stats_t st;
    assert(kira_profui_compute_stats(&ctx, &st) == KIRA_PROFUI_OK);

    assert(st.sample_count == 120U);
    assert(st.total_frames == 150U);
    assert(st.min_us == 12000U);
    assert(st.max_us == 52000U);
    assert(st.dropped_frames == 12U);

    /* Exact nearest-rank percentiles on 120 sorted elements:
     * p50 -> idx 59:  12000 + 59 * 40 = 14360 us
     * p95 -> idx 113: amber[5] = 20000 + 5 * 1000 = 25000 us
     * p99 -> idx 118: red[1]   = 45000 us
     */
    assert(st.p50_us == 14360U);
    assert(st.p95_us == 25000U);
    assert(st.p99_us == 45000U);

    /* Verify average FPS is realistic (~60-65 FPS for this workload) */
    assert(st.fps_avg > 55.0 && st.fps_avg < 70.0);
}

static void test_overlay_rendering_and_clipping(void) {
    const int32_t fb_w = 320;
    const int32_t fb_h = 120;
    const size_t fb_pixels = (size_t)fb_w * (size_t)fb_h;
    const size_t guard_pixels = 64U;

    /* Allocate framebuffer with front and back guard sentinels to catch OOB writes */
    uint32_t *raw = (uint32_t *)malloc((fb_pixels + 2U * guard_pixels) * sizeof(uint32_t));
    assert(raw != NULL);

    const uint32_t sentinel = 0xDEADBEEFU;
    const uint32_t bg_color = 0xFF203040U; /* Opaque dark blue-grey ARGB32 */

    for (size_t i = 0U; i < guard_pixels; ++i) {
        raw[i] = sentinel;
        raw[guard_pixels + fb_pixels + i] = sentinel;
    }

    uint32_t *fb = raw + guard_pixels;
    for (size_t i = 0U; i < fb_pixels; ++i) {
        fb[i] = bg_color;
    }

    kira_profui_ctx_t ctx;
    assert(kira_profui_init(&ctx) == KIRA_PROFUI_OK);

    /* Populate 120 frames with green, amber, and red bars */
    for (uint32_t i = 0U; i < 120U; ++i) {
        uint32_t ft = 14000U;
        if (i >= 80U && i < 105U) {
            ft = 24000U; /* Amber */
        } else if (i >= 105U) {
            ft = 42000U; /* Red */
        }
        assert(kira_profui_record_frame(&ctx, ft) == KIRA_PROFUI_OK);
    }

    /* 1. Render main HUD overlay inside bounds */
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, 16, 12, 240, 88) == KIRA_PROFUI_OK);

    size_t modified_inside = 0U;
    size_t modified_outside = 0U;
    bool saw_greenish = false;
    bool saw_amberish = false;
    bool saw_reddish = false;

    for (int32_t py = 0; py < fb_h; ++py) {
        for (int32_t px = 0; px < fb_w; ++px) {
            uint32_t pixel = fb[(size_t)py * (size_t)fb_w + (size_t)px];
            bool inside = (px >= 16 && px < 256 && py >= 12 && py < 100);
            if (inside) {
                if (pixel != bg_color && pixel != 0U) {
                    modified_inside++;
                }
                uint8_t r = (uint8_t)((pixel >> 16) & 0xFFU);
                uint8_t g = (uint8_t)((pixel >> 8) & 0xFFU);
                uint8_t b = (uint8_t)(pixel & 0xFFU);
                if (g > 150U && g > r + 40U) {
                    saw_greenish = true;
                }
                if (r > 180U && g > 120U && b < 100U) {
                    saw_amberish = true;
                }
                if (r > 180U && g < 100U && b < 110U) {
                    saw_reddish = true;
                }
            } else {
                if (pixel != bg_color) {
                    modified_outside++;
                }
            }
        }
    }

    assert(modified_inside == (size_t)(240 * 88));
    assert(modified_outside == 0U);
    assert(saw_greenish);
    assert(saw_amberish);
    assert(saw_reddish);

    /* 2. Clipping safety: negative coords, bottom-right overflow, and fully out-of-bounds */
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, -40, -20, 80, 60) == KIRA_PROFUI_OK);
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, 290, 95, 80, 60) == KIRA_PROFUI_OK);
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, 400, 200, 100, 50) == KIRA_PROFUI_OK);
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, -200, -100, 50, 50) == KIRA_PROFUI_OK);

    /* 3. Verify BGRA32 pixel format also renders cleanly */
    assert(kira_profui_set_pixel_format(&ctx, KIRA_PROFUI_FMT_BGRA32) == KIRA_PROFUI_OK);
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, 20, 20, 120, 60) == KIRA_PROFUI_OK);

    /* 4. Verify invalid argument guards */
    assert(kira_profui_render_overlay(&ctx, NULL, fb_w, fb_h, 0, 0, 10, 10) == KIRA_PROFUI_ERR_INVALID);
    assert(kira_profui_render_overlay(&ctx, fb, 0, fb_h, 0, 0, 10, 10) == KIRA_PROFUI_ERR_INVALID);
    assert(kira_profui_render_overlay(&ctx, fb, fb_w, fb_h, 0, 0, 0, 10) == KIRA_PROFUI_ERR_INVALID);

    /* Verify front & back guard sentinels are completely untouched */
    for (size_t i = 0U; i < guard_pixels; ++i) {
        assert(raw[i] == sentinel);
        assert(raw[guard_pixels + fb_pixels + i] == sentinel);
    }

    free(raw);
}

static void test_json_export(void) {
    kira_profui_ctx_t ctx;
    assert(kira_profui_init(&ctx) == KIRA_PROFUI_OK);

    char small_buf[16];
    assert(kira_profui_export_json(&ctx, small_buf, sizeof(small_buf)) == KIRA_PROFUI_ERR_BUFFER_SMALL);

    char json[256];
    int empty_len = kira_profui_export_json(&ctx, json, sizeof(json));
    assert(empty_len > 0);
    assert(strstr(json, "\"samples\":0") != NULL);

    for (uint32_t i = 0U; i < 120U; ++i) {
        uint32_t ft = (i < 115U) ? 16000U : 35000U;
        assert(kira_profui_record_frame(&ctx, ft) == KIRA_PROFUI_OK);
    }

    int len = kira_profui_export_json(&ctx, json, sizeof(json));
    assert(len > 0 && (size_t)len < sizeof(json));
    assert(json[0] == '{' && json[len - 1] == '}');
    assert(strstr(json, "\"fps_avg\":") != NULL);
    assert(strstr(json, "\"p50_us\":16000") != NULL);
    assert(strstr(json, "\"p95_us\":16000") != NULL);
    assert(strstr(json, "\"p99_us\":35000") != NULL);
    assert(strstr(json, "\"min_us\":16000") != NULL);
    assert(strstr(json, "\"max_us\":35000") != NULL);
    assert(strstr(json, "\"dropped_frames\":5") != NULL);
    assert(strstr(json, "\"samples\":120") != NULL);
    assert(strstr(json, "\"total_frames\":120") != NULL);
}

int main(void) {
    test_ring_buffer_and_stats();
    test_overlay_rendering_and_clipping();
    test_json_export();

    printf("PASS: test_profiler_ui (120-frame ring, exact p50/p95/p99/dropped, 320x120 ARGB32/BGRA32 HUD overlay & clipping, JSON export)\n");
    return 0;
}
