/*
 * test_theme.c — Comprehensive unit tests for KiraOS v0.6.0
 * Silk-Aurora Theme, Responsive Tiling Layout Engine, and N35 Kira-MTR Registry.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_theme.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); \
        return 0; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    int64_t _a = (int64_t)(a); \
    int64_t _b = (int64_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: expected %lld == %lld (%s == %s)\n", \
                __FILE__, __LINE__, (long long)_a, (long long)_b, #a, #b); \
        return 0; \
    } \
} while (0)

#define ASSERT_EQ_U32(a, b) do { \
    uint32_t _a = (uint32_t)(a); \
    uint32_t _b = (uint32_t)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: expected 0x%08X == 0x%08X (%s == %s)\n", \
                __FILE__, __LINE__, _a, _b, #a, #b); \
        return 0; \
    } \
} while (0)

#define ASSERT_STREQ(a, b) do { \
    if (strcmp((a), (b)) != 0) { \
        fprintf(stderr, "FAIL %s:%d: expected \"%s\" == \"%s\"\n", __FILE__, __LINE__, (a), (b)); \
        return 0; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    g_tests_run++; \
    if (fn()) { \
        g_tests_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

static int test_flagship_themes_tokens(void) {
    const kira_theme_t *dark  = kira_theme_get(SILK_AURORA_DARK);
    const kira_theme_t *light = kira_theme_get(SILK_AURORA_LIGHT);
    const kira_theme_t *oled  = kira_theme_get(OLED_MIDNIGHT);

    ASSERT_TRUE(dark != NULL && light != NULL && oled != NULL);
    ASSERT_TRUE(kira_theme_get(KIRA_THEME_COUNT) == NULL);
    ASSERT_TRUE(kira_theme_get((kira_theme_id_t)-1) == NULL);

    ASSERT_EQ_INT(dark->id, SILK_AURORA_DARK);
    ASSERT_EQ_INT(light->id, SILK_AURORA_LIGHT);
    ASSERT_EQ_INT(oled->id, OLED_MIDNIGHT);

    ASSERT_TRUE(dark->is_dark);
    ASSERT_TRUE(!light->is_dark);
    ASSERT_TRUE(oled->is_dark);

    ASSERT_STREQ(kira_theme_name(SILK_AURORA_DARK), "Silk Aurora Dark");
    ASSERT_STREQ(kira_theme_name(SILK_AURORA_LIGHT), "Silk Aurora Light");
    ASSERT_STREQ(kira_theme_name(OLED_MIDNIGHT), "OLED Midnight");
    ASSERT_STREQ(kira_theme_name(KIRA_THEME_COUNT), "Unknown");

    ASSERT_TRUE(kira_theme_get_by_name("Silk Aurora Dark") == dark);
    ASSERT_TRUE(kira_theme_get_by_name("Silk Aurora Light") == light);
    ASSERT_TRUE(kira_theme_get_by_name("OLED Midnight") == oled);
    ASSERT_TRUE(kira_theme_get_by_name("Nonexistent") == NULL);
    ASSERT_TRUE(kira_theme_get_by_name(NULL) == NULL);
    ASSERT_TRUE(kira_theme_get_by_name("") == NULL);

    /* Verify translucent glassmorphic surfaces (0 < alpha < 255) & opaque text/accents */
    const kira_theme_t *all[3] = { dark, light, oled };
    for (int i = 0; i < 3; i++) {
        uint8_t sa = kira_argb_a(all[i]->surface_base);
        ASSERT_TRUE(sa > 0U && sa < 255U);
        ASSERT_TRUE(kira_argb_a(all[i]->border_subtle) > 0U);
        ASSERT_TRUE(kira_argb_a(all[i]->border_focused) > 0U);
        ASSERT_EQ_INT(kira_argb_a(all[i]->accent_primary), 255);
        ASSERT_EQ_INT(kira_argb_a(all[i]->text_primary), 255);
        ASSERT_TRUE(all[i]->blur_radius_px > 0);
        ASSERT_TRUE(all[i]->corner_radius_px > 0);
        ASSERT_EQ_INT(all[i]->topbar_height_px, KIRA_THEME_DEFAULT_TOPBAR_H);
        ASSERT_EQ_INT(all[i]->dock_height_px, KIRA_THEME_DEFAULT_DOCK_H);
    }

    /* Verify OLED Midnight true-black RGB base surface */
    ASSERT_EQ_INT(kira_argb_r(oled->surface_base), 0);
    ASSERT_EQ_INT(kira_argb_g(oled->surface_base), 0);
    ASSERT_EQ_INT(kira_argb_b(oled->surface_base), 0);

    return 1;
}

static int test_argb_blend_and_lerp(void) {
    uint32_t opaque_black = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
    uint32_t opaque_white = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
    uint32_t transparent  = KIRA_ARGB(0x00, 0x12, 0x34, 0x56);
    uint32_t half_white   = KIRA_ARGB(0x80, 0xFF, 0xFF, 0xFF);

    ASSERT_EQ_U32(kira_theme_blend_argb(opaque_black, transparent), opaque_black);
    ASSERT_EQ_U32(kira_theme_blend_argb(opaque_black, opaque_white), opaque_white);

    uint32_t blended = kira_theme_blend_argb(opaque_black, half_white);
    ASSERT_EQ_INT(kira_argb_a(blended), 255);
    ASSERT_TRUE(kira_argb_r(blended) >= 127 && kira_argb_r(blended) <= 129);
    ASSERT_EQ_INT(kira_argb_r(blended), kira_argb_g(blended));
    ASSERT_EQ_INT(kira_argb_g(blended), kira_argb_b(blended));

    ASSERT_EQ_U32(kira_theme_lerp_argb(opaque_black, opaque_white, 0), opaque_black);
    ASSERT_EQ_U32(kira_theme_lerp_argb(opaque_black, opaque_white, 255), opaque_white);
    uint32_t mid = kira_theme_lerp_argb(opaque_black, opaque_white, 128);
    ASSERT_EQ_INT(kira_argb_r(mid), 128);

    return 1;
}

static int test_dpi_scale_helper(void) {
    ASSERT_EQ_INT(kira_theme_scale(0, 2.0f), 0);
    ASSERT_EQ_INT(kira_theme_scale(32, 1.0f), 32);
    ASSERT_EQ_INT(kira_theme_scale(32, 1.25f), 40);
    ASSERT_EQ_INT(kira_theme_scale(32, 1.5f), 48);
    ASSERT_EQ_INT(kira_theme_scale(32, 2.0f), 64);
    ASSERT_EQ_INT(kira_theme_scale(10, 1.25f), 13); /* 12.5 rounds half-up to 13 */
    ASSERT_EQ_INT(kira_theme_scale(-10, 1.5f), -15);

    /* Clamping behavior for out-of-range & invalid scales */
    ASSERT_EQ_INT(kira_theme_scale(32, 0.0f), 32);   /* non-positive -> 1.0x */
    ASSERT_EQ_INT(kira_theme_scale(32, -2.0f), 32);  /* negative -> 1.0x */
    ASSERT_EQ_INT(kira_theme_scale(32, 0.1f), 16);   /* clamped to 0.5x */
    ASSERT_EQ_INT(kira_theme_scale(32, 10.0f), 128); /* clamped to 4.0x */

    /* DPI-based companion helper (96 DPI = 1.0x, 144 = 1.5x, 192 = 2.0x) */
    ASSERT_EQ_INT(kira_theme_scale_from_dpi(32, 96U), 32);
    ASSERT_EQ_INT(kira_theme_scale_from_dpi(32, 144U), 48);
    ASSERT_EQ_INT(kira_theme_scale_from_dpi(32, 192U), 64);
    ASSERT_EQ_INT(kira_theme_scale_from_dpi(32, 0U), 32);

    return 1;
}

static int test_tiling_1080p_safe_insets(void) {
    const kira_theme_t *dark = kira_theme_get(SILK_AURORA_DARK);
    kira_tile_config_t cfg = kira_theme_make_tile_config(1920, 1080, dark, 1.0f);

    ASSERT_EQ_INT(cfg.insets.top, 32);
    ASSERT_EQ_INT(cfg.insets.bottom, 64);
    ASSERT_EQ_INT(cfg.gap_px, 12);

    kira_rect_t work;
    ASSERT_TRUE(kira_theme_calc_work_area(&cfg, &work));
    ASSERT_EQ_INT(work.x, 0);
    ASSERT_EQ_INT(work.y, 32);
    ASSERT_EQ_INT(work.w, 1920);
    ASSERT_EQ_INT(work.h, 984); /* 1080 - 32 - 64 */

    kira_rect_t r_max, r_left, r_right, r_tl, r_tr, r_bl, r_br, r_center;
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_MAXIMIZE, &r_max));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_LEFT, &r_left));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_RIGHT, &r_right));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_TOP_LEFT, &r_tl));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_TOP_RIGHT, &r_tr));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_BOTTOM_LEFT, &r_bl));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_BOTTOM_RIGHT, &r_br));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg, TILE_CENTER, &r_center));

    /* Maximize matches safe work area exactly (never overlaps topbar or dock) */
    ASSERT_EQ_INT(r_max.x, work.x);
    ASSERT_EQ_INT(r_max.y, work.y);
    ASSERT_EQ_INT(r_max.w, work.w);
    ASSERT_EQ_INT(r_max.h, work.h);

    /* Every tiled zone stays strictly inside safe work area */
    ASSERT_TRUE(kira_rect_contains(&work, &r_left));
    ASSERT_TRUE(kira_rect_contains(&work, &r_right));
    ASSERT_TRUE(kira_rect_contains(&work, &r_tl));
    ASSERT_TRUE(kira_rect_contains(&work, &r_tr));
    ASSERT_TRUE(kira_rect_contains(&work, &r_bl));
    ASSERT_TRUE(kira_rect_contains(&work, &r_br));
    ASSERT_TRUE(kira_rect_contains(&work, &r_center));

    /* Left & Right split: disjoint, exact gap, symmetric widths */
    ASSERT_TRUE(!kira_rect_intersects(&r_left, &r_right));
    ASSERT_EQ_INT(r_left.x, 12);
    ASSERT_EQ_INT(r_left.y, 32 + 12);
    ASSERT_EQ_INT(r_right.x - (r_left.x + r_left.w), 12);
    ASSERT_EQ_INT(r_left.w, r_right.w);
    ASSERT_EQ_INT(r_left.h, 984 - 24);
    ASSERT_EQ_INT(r_right.x + r_right.w + 12, 1920);

    /* All 4 quadrants pairwise disjoint and preserve gap */
    ASSERT_TRUE(!kira_rect_intersects(&r_tl, &r_tr));
    ASSERT_TRUE(!kira_rect_intersects(&r_tl, &r_bl));
    ASSERT_TRUE(!kira_rect_intersects(&r_tl, &r_br));
    ASSERT_TRUE(!kira_rect_intersects(&r_tr, &r_bl));
    ASSERT_TRUE(!kira_rect_intersects(&r_tr, &r_br));
    ASSERT_TRUE(!kira_rect_intersects(&r_bl, &r_br));

    ASSERT_EQ_INT(r_br.x - (r_tl.x + r_tl.w), 12);
    ASSERT_EQ_INT(r_br.y - (r_tl.y + r_tl.h), 12);
    ASSERT_EQ_INT(r_br.x + r_br.w + 12, 1920);
    ASSERT_EQ_INT(r_br.y + r_br.h + 12, 1080 - 64);

    /* Center window is centered horizontally and vertically in safe work area */
    int32_t work_cx = work.x + work.w / 2;
    int32_t work_cy = work.y + work.h / 2;
    int32_t rect_cx = r_center.x + r_center.w / 2;
    int32_t rect_cy = r_center.y + r_center.h / 2;
    ASSERT_TRUE(abs(work_cx - rect_cx) <= 1);
    ASSERT_TRUE(abs(work_cy - rect_cy) <= 1);
    ASSERT_TRUE(r_center.y >= 32 + 12);
    ASSERT_TRUE(r_center.y + r_center.h <= 1080 - 64 - 12);

    return 1;
}

static int test_tiling_hidpi_and_odd_resolutions(void) {
    const kira_theme_t *oled = kira_theme_get(OLED_MIDNIGHT);

    /* 4K display at 2.0x DPI scaling */
    kira_tile_config_t cfg_4k = kira_theme_make_tile_config(3840, 2160, oled, 2.0f);
    ASSERT_EQ_INT(cfg_4k.insets.top, 64);
    ASSERT_EQ_INT(cfg_4k.insets.bottom, 128);
    ASSERT_EQ_INT(cfg_4k.gap_px, 24);

    kira_rect_t work_4k, left_4k, right_4k;
    ASSERT_TRUE(kira_theme_calc_work_area(&cfg_4k, &work_4k));
    ASSERT_EQ_INT(work_4k.y, 64);
    ASSERT_EQ_INT(work_4k.h, 2160 - 64 - 128);
    ASSERT_TRUE(kira_theme_calc_tile(&cfg_4k, TILE_LEFT, &left_4k));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg_4k, TILE_RIGHT, &right_4k));
    ASSERT_TRUE(kira_rect_contains(&work_4k, &left_4k));
    ASSERT_TRUE(kira_rect_contains(&work_4k, &right_4k));
    ASSERT_TRUE(!kira_rect_intersects(&left_4k, &right_4k));
    ASSERT_EQ_INT(right_4k.x - (left_4k.x + left_4k.w), 24);

    /* Odd resolution (1365x767) with asymmetric left/right/top/bottom insets */
    kira_tile_config_t cfg_odd = {
        .screen_w = 1365,
        .screen_h = 767,
        .insets   = { .top = 33, .bottom = 65, .left = 7, .right = 9 },
        .gap_px   = 11
    };
    kira_rect_t work_odd, tl, br;
    ASSERT_TRUE(kira_theme_calc_work_area(&cfg_odd, &work_odd));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg_odd, TILE_TOP_LEFT, &tl));
    ASSERT_TRUE(kira_theme_calc_tile(&cfg_odd, TILE_BOTTOM_RIGHT, &br));
    ASSERT_TRUE(kira_rect_contains(&work_odd, &tl));
    ASSERT_TRUE(kira_rect_contains(&work_odd, &br));
    ASSERT_TRUE(!kira_rect_intersects(&tl, &br));
    ASSERT_EQ_INT(br.x + br.w + 11, work_odd.x + work_odd.w);
    ASSERT_EQ_INT(br.y + br.h + 11, work_odd.y + work_odd.h);

    return 1;
}

static int test_tiling_edge_and_error_cases(void) {
    kira_rect_t rect;

    /* NULL arguments */
    ASSERT_TRUE(!kira_theme_calc_work_area(NULL, &rect));
    ASSERT_TRUE(!kira_theme_calc_tile(NULL, TILE_LEFT, &rect));

    kira_tile_config_t bad_screen = {
        .screen_w = 0,
        .screen_h = 720,
        .insets   = { 32, 64, 0, 0 },
        .gap_px   = 12
    };
    ASSERT_TRUE(!kira_theme_calc_work_area(&bad_screen, &rect));
    ASSERT_TRUE(!kira_theme_calc_tile(&bad_screen, TILE_LEFT, &rect));

    /* Insets consuming entire height */
    kira_tile_config_t crushed = {
        .screen_w = 800,
        .screen_h = 96,
        .insets   = { 32, 64, 0, 0 },
        .gap_px   = 12
    };
    ASSERT_TRUE(!kira_theme_calc_work_area(&crushed, &rect));

    /* Oversized gap gracefully clamps on compact screen */
    kira_tile_config_t tiny = {
        .screen_w = 120,
        .screen_h = 120,
        .insets   = { 10, 10, 0, 0 },
        .gap_px   = 500
    };
    kira_rect_t work_tiny, tl_tiny, br_tiny;
    ASSERT_TRUE(kira_theme_calc_work_area(&tiny, &work_tiny));
    ASSERT_TRUE(kira_theme_calc_tile(&tiny, TILE_TOP_LEFT, &tl_tiny));
    ASSERT_TRUE(kira_theme_calc_tile(&tiny, TILE_BOTTOM_RIGHT, &br_tiny));
    ASSERT_TRUE(kira_rect_contains(&work_tiny, &tl_tiny));
    ASSERT_TRUE(kira_rect_contains(&work_tiny, &br_tiny));
    ASSERT_TRUE(!kira_rect_intersects(&tl_tiny, &br_tiny));

    /* Invalid zone enum */
    ASSERT_TRUE(!kira_theme_calc_tile(&tiny, (kira_tile_zone_t)999, &rect));

    return 1;
}

/* =========================================================================
 * N35 Kira-MTR 4096B Sealed Token Registry Unit Tests
 * ========================================================================= */

static int test_mtr_page_size_and_wcag(void) {
    ASSERT_EQ_INT(sizeof(kira_mtr_page_t), 4096);
    ASSERT_EQ_U32(KIRA_MTR_MAGIC, 0x52544D4Bu);
    ASSERT_EQ_U32(KIRA_MTR_ABI_VER, 1u);
    ASSERT_TRUE(kira_mtr_build_page(NULL, 1u, true, false) < 0);

    kira_mtr_page_t dark_page;
    kira_mtr_page_t light_page;
    kira_mtr_page_t dark_hc_page;
    kira_mtr_page_t light_hc_page;

    ASSERT_EQ_INT(kira_mtr_build_page(&dark_page, 10u, true, false), 0);
    ASSERT_EQ_INT(kira_mtr_build_page(&light_page, 11u, false, false), 0);
    ASSERT_EQ_INT(kira_mtr_build_page(&dark_hc_page, 12u, true, true), 0);
    ASSERT_EQ_INT(kira_mtr_build_page(&light_hc_page, 13u, false, true), 0);

    /* Validate headers and WCAG 2.1 AA (>= 4.50:1 -> >= 450) across all modes */
    const kira_mtr_page_t *pages[4] = {
        &dark_page, &light_page, &dark_hc_page, &light_hc_page
    };
    for (int i = 0; i < 4; i++) {
        ASSERT_EQ_U32(pages[i]->magic, KIRA_MTR_MAGIC);
        ASSERT_EQ_U32(pages[i]->abi_ver, KIRA_MTR_ABI_VER);
        ASSERT_EQ_INT(pages[i]->epoch, 10 + i);
        ASSERT_TRUE(pages[i]->wcag_contrast_x100 >= 450u);
        ASSERT_EQ_U32(pages[i]->wcag_contrast_x100,
                      kira_mtr_wcag_contrast_x100(pages[i]->fg_argb, pages[i]->surface_argb));
        /* Reserved padding must be cleanly zeroed */
        for (size_t b = 0; b < sizeof(pages[i]->reserved); b++) {
            ASSERT_EQ_INT(pages[i]->reserved[b], 0);
        }
    }

    /* High contrast modes achieve maximum 21.00:1 contrast and disable glass blur */
    ASSERT_EQ_U32(dark_hc_page.wcag_contrast_x100, 2100u);
    ASSERT_EQ_U32(light_hc_page.wcag_contrast_x100, 2100u);
    ASSERT_EQ_U32(dark_hc_page.glass_blur_passes, 0u);
    ASSERT_EQ_U32(light_hc_page.glass_blur_passes, 0u);

    /* Verify WCAG AA auto-adjustment when foreground/surface have low contrast */
    kira_mtr_page_t low_contrast;
    ASSERT_EQ_INT(kira_mtr_build_page(&low_contrast, 99u, true, false), 0);
    low_contrast.fg_argb      = KIRA_ARGB(0xFF, 0x55, 0x55, 0x55);
    low_contrast.surface_argb = KIRA_ARGB(0xFF, 0x60, 0x60, 0x60);
    ASSERT_TRUE(kira_mtr_wcag_contrast_x100(low_contrast.fg_argb, low_contrast.surface_argb) < 450u);
    ASSERT_EQ_INT(kira_mtr_enforce_wcag_aa(&low_contrast), 0);
    ASSERT_TRUE(low_contrast.wcag_contrast_x100 >= 450u);
    ASSERT_TRUE((low_contrast.flags & KIRA_MTR_FLAG_WCAG_ADJUSTED) != 0u);

    return 1;
}

static int test_mtr_sealed_memfd_immutability(void) {
    kira_mtr_page_t page;
    ASSERT_EQ_INT(kira_mtr_build_page(&page, 77u, true, false), 0);

    ASSERT_TRUE(kira_mtr_publish_sealed_memfd(NULL) < 0);

    kira_mtr_page_t bad_page = page;
    bad_page.magic = 0xDEADBEEFu;
    ASSERT_TRUE(kira_mtr_publish_sealed_memfd(&bad_page) < 0);

    int fd = kira_mtr_publish_sealed_memfd(&page);
    ASSERT_TRUE(fd >= 0);

    /* Verify all required seals are applied */
    int seals = fcntl(fd, F_GET_SEALS);
    ASSERT_TRUE(seals >= 0);
    int expected_seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    ASSERT_EQ_INT(seals & expected_seals, expected_seals);

    /* Verify exact 4096B payload round-trip */
    kira_mtr_page_t readback;
    memset(&readback, 0xA5, sizeof(readback));
    ssize_t r = pread(fd, &readback, sizeof(readback), 0);
    ASSERT_EQ_INT(r, 4096);
    ASSERT_EQ_INT(memcmp(&page, &readback, sizeof(page)), 0);

    /* Prove F_SEAL_WRITE immutability: subsequent pwrite must fail with EPERM */
    uint8_t tamper = 0xFF;
    errno = 0;
    ssize_t w = pwrite(fd, &tamper, 1, 0);
    ASSERT_EQ_INT(w, -1);
    ASSERT_EQ_INT(errno, EPERM);

    /* Prove F_SEAL_SHRINK / F_SEAL_GROW immutability */
    errno = 0;
    ASSERT_EQ_INT(ftruncate(fd, 0), -1);
    ASSERT_EQ_INT(errno, EPERM);
    errno = 0;
    ASSERT_EQ_INT(ftruncate(fd, 8192), -1);
    ASSERT_EQ_INT(errno, EPERM);

    close(fd);
    return 1;
}

static int test_mtr_format_json(void) {
    kira_mtr_page_t page;
    ASSERT_EQ_INT(kira_mtr_build_page(&page, 42u, true, false), 0);

    char json[512];
    int n = kira_mtr_format_json(&page, json, sizeof(json));
    ASSERT_TRUE(n > 0);
    ASSERT_EQ_INT(json[0], '{');
    ASSERT_EQ_INT(json[n - 1], '}');
    ASSERT_TRUE(strstr(json, "\"magic\":\"0x52544d4b\"") != NULL);
    ASSERT_TRUE(strstr(json, "\"abi_ver\":1") != NULL);
    ASSERT_TRUE(strstr(json, "\"epoch\":42") != NULL);
    ASSERT_TRUE(strstr(json, "\"wcag_contrast_x100\":") != NULL);
    ASSERT_TRUE(strstr(json, "\"theme_name\":\"Silk Aurora Dark\"") != NULL);
    ASSERT_TRUE(strstr(json, "\"fg_argb\":\"0x") != NULL);
    ASSERT_TRUE(strstr(json, "\"surface_argb\":\"0x") != NULL);

    /* Error & truncation handling */
    ASSERT_TRUE(kira_mtr_format_json(NULL, json, sizeof(json)) < 0);
    ASSERT_TRUE(kira_mtr_format_json(&page, NULL, sizeof(json)) < 0);
    ASSERT_TRUE(kira_mtr_format_json(&page, json, 0) < 0);
    ASSERT_EQ_INT(kira_mtr_format_json(&page, json, 16), -ENOSPC);

    return 1;
}

int main(void) {
    printf("=== KiraOS v%s Silk-Aurora Theme & Tiling Layout Tests ===\n", KIRA_THEME_VERSION);
    RUN_TEST(test_flagship_themes_tokens);
    RUN_TEST(test_argb_blend_and_lerp);
    RUN_TEST(test_dpi_scale_helper);
    RUN_TEST(test_tiling_1080p_safe_insets);
    RUN_TEST(test_tiling_hidpi_and_odd_resolutions);
    RUN_TEST(test_tiling_edge_and_error_cases);
    RUN_TEST(test_mtr_page_size_and_wcag);
    RUN_TEST(test_mtr_sealed_memfd_immutability);
    RUN_TEST(test_mtr_format_json);

    printf("\nSummary: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? EXIT_SUCCESS : EXIT_FAILURE;
}
