/*
 * KiraOS Bare-Metal Kernel Graphics, Window Manager, Theme, Login & Installer
 * Host-Runnable C11 Contract-Proof Test Suite
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "kira_bootinfo.h"
#include "kira_gfx.h"
#include "kira_gfx_font.h"
#include "kira_gfx_theme.h"
#include "kira_gfx_wm.h"
#include "kira_gfx_login.h"
#include "kira_gfx_installer.h"

#define TEST_W 640U
#define TEST_H 480U
#define TEST_PITCH (TEST_W * 4U)
#define TEST_BYTES ((size_t)TEST_PITCH * (size_t)TEST_H)

static int g_failures = 0;

#define EXPECT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static uint32_t g_fb_mem[TEST_W * TEST_H];

static void test_fb_validation_and_clipping(void) {
    kira_fb_t fb;
    memset(g_fb_mem, 0, sizeof(g_fb_mem));

    /* Invalid inputs must be rejected */
    EXPECT(kira_fb_init(NULL, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_ERR_INVAL,
           "reject NULL fb");
    EXPECT(kira_fb_init(&fb, NULL, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_ERR_INVAL,
           "reject NULL base");
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, 0U, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_ERR_BOUNDS,
           "reject zero width");
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 24U) == KIRA_GFX_ERR_FORMAT,
           "reject non-32bpp");
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH - 4U, 32U) == KIRA_GFX_ERR_BOUNDS,
           "reject pitch < width*4");
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES - 4U, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_ERR_BOUNDS,
           "reject undersized mapped_bytes");
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, KIRA_GFX_MAX_WIDTH + 1U, 10U, (KIRA_GFX_MAX_WIDTH + 1U) * 4U, 32U) == KIRA_GFX_ERR_BOUNDS,
           "reject oversized width");

    /* Valid init */
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_OK,
           "valid fb init");

    /* Clear & pixel readback */
    kira_fb_clear(&fb, 0xFF112233U);
    EXPECT(kira_fb_get_pixel(&fb, 0, 0) == 0xFF112233U, "clear top-left");
    EXPECT(kira_fb_get_pixel(&fb, (int32_t)TEST_W - 1, (int32_t)TEST_H - 1) == 0xFF112233U, "clear bottom-right");
    EXPECT(kira_fb_get_pixel(&fb, -1, 0) == 0U, "oob get_pixel negative");
    EXPECT(kira_fb_get_pixel(&fb, (int32_t)TEST_W, 0) == 0U, "oob get_pixel right");

    /* Overflow-safe negative & INT32_MAX rect clipping (must not crash or OOB write under ASan) */
    kira_fb_fill_rect(&fb, -50, -50, 70, 70, 0xFFAA5500U);
    EXPECT(kira_fb_get_pixel(&fb, 0, 0) == 0xFFAA5500U, "clipped negative rect top-left");
    EXPECT(kira_fb_get_pixel(&fb, 19, 19) == 0xFFAA5500U, "clipped negative rect inner");
    EXPECT(kira_fb_get_pixel(&fb, 20, 20) == 0xFF112233U, "clipped negative rect outside");

    kira_fb_fill_rect(&fb, INT32_MAX - 5, INT32_MAX - 5, 100, 100, 0xFFFFFFFFU);
    kira_fb_fill_rect(&fb, INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX, 0xFFFFFFFFU);
    kira_fb_fill_rect(&fb, 10, 10, 0, 10, 0xFFFFFFFFU);
    kira_fb_fill_rect(&fb, 10, 10, -5, 10, 0xFFFFFFFFU);

    /* Alpha blend check */
    uint32_t blended = kira_gfx_blend_argb(0xFF000000U, 0x80FFFFFFU);
    EXPECT(kira_gfx_r(blended) >= 126U && kira_gfx_r(blended) <= 130U, "50% alpha blend red");
    EXPECT(kira_gfx_a(blended) == 0xFFU, "blended alpha stays opaque");

    /* Dirty rect tracking */
    kira_fb_reset_dirty(&fb);
    EXPECT(!fb.has_dirty, "dirty reset");
    kira_fb_put_pixel(&fb, 100, 120, 0xFF00FF00U);
    EXPECT(fb.has_dirty && fb.dirty.x == 100 && fb.dirty.y == 120, "dirty tracked on put_pixel");

    /* Bootinfo wrapper */
    kira_fb_info_t bi_fb;
    memset(&bi_fb, 0, sizeof(bi_fb));
    bi_fb.phys_addr = (uint64_t)(uintptr_t)g_fb_mem;
    bi_fb.width = TEST_W;
    bi_fb.height = TEST_H;
    bi_fb.pitch = TEST_PITCH;
    bi_fb.bpp = 32U;
    EXPECT(kira_fb_init_from_bootinfo(&fb, g_fb_mem, TEST_BYTES, &bi_fb) == KIRA_GFX_OK,
           "init from bootinfo");
}

static void test_font_and_theme_wcag(void) {
    kira_fb_t fb;
    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_OK,
           "fb init for font/theme");

    /* Measure text */
    EXPECT(kira_gfx_measure_text("KiraOS") == 6 * KIRA_FONT_WIDTH, "measure text width");
    EXPECT(kira_gfx_measure_text("") == 0, "measure empty text");
    EXPECT(kira_gfx_measure_text(NULL) == 0, "measure NULL text");

    /* Render text & verify pixels drawn */
    kira_fb_clear(&fb, 0xFF000000U);
    kira_gfx_draw_text(&fb, 16, 16, "KiraOS 2026!", 0xFFFFFFFFU, 0x00000000U);
    int lit = 0;
    for (int32_t y = 16; y < 32; y++) {
        for (int32_t x = 16; x < 16 + 12 * KIRA_FONT_WIDTH; x++) {
            if (kira_fb_get_pixel(&fb, x, y) == 0xFFFFFFFFU) lit++;
        }
    }
    EXPECT(lit > 50, "font draws visible glyph pixels");

    /* All 2 modes x 8 accents = 16 theme combinations must meet WCAG AA (>= 4.50:1) */
    for (int m = 0; m < (int)KIRA_GFX_MODE_COUNT; m++) {
        for (int a = 0; a < (int)KIRA_GFX_ACCENT_COUNT; a++) {
            kira_gfx_theme_t theme;
            int rc = kira_gfx_theme_resolve((kira_gfx_mode_t)m, (kira_gfx_accent_t)a, &theme);
            EXPECT(rc == KIRA_GFX_OK, "theme resolve ok");
            EXPECT(theme.text_contrast_x100 >= KIRA_GFX_WCAG_AA_X100, "text WCAG AA contrast >= 4.50");
            EXPECT(theme.accent_contrast_x100 >= KIRA_GFX_WCAG_AA_X100, "accent WCAG AA contrast >= 4.50");
            EXPECT(theme.mode_name != NULL && theme.accent_name != NULL, "theme names non-null");
        }
    }

    /* Wallpaper gradient renders distinct top vs bottom colors without FP */
    kira_gfx_theme_t dark_theme;
    EXPECT(kira_gfx_theme_resolve(KIRA_GFX_MODE_SILK_AURORA, KIRA_GFX_ACCENT_BLUE, &dark_theme) == KIRA_GFX_OK,
           "resolve dark theme");
    EXPECT(kira_gfx_wallpaper_render(&fb, &dark_theme) == KIRA_GFX_OK, "wallpaper render ok");
    uint32_t top_px = kira_fb_get_pixel(&fb, 320, 4);
    uint32_t bot_px = kira_fb_get_pixel(&fb, 320, (int32_t)TEST_H - 5);
    EXPECT(top_px != bot_px, "wallpaper gradient varies top-to-bottom");
}

static void test_window_manager(void) {
    kira_fb_t fb;
    kira_gfx_theme_t theme;
    kira_wm_t wm;

    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_OK,
           "fb init for wm");
    EXPECT(kira_gfx_theme_resolve(KIRA_GFX_MODE_DAYLIGHT_GLASS, KIRA_GFX_ACCENT_INDIGO, &theme) == KIRA_GFX_OK,
           "resolve light theme");

    kira_wm_init(&wm);
    uint32_t id1 = 0, id2 = 0;
    EXPECT(kira_wm_create(&wm, "Terminal", 40, 40, 260, 180, &id1) == KIRA_GFX_OK, "create win 1");
    EXPECT(kira_wm_create(&wm, "Files", 100, 80, 260, 180, &id2) == KIRA_GFX_OK, "create win 2");
    EXPECT(wm.z_count == 2U, "2 windows in z_order");

    /* Overlap point (120, 100): win 2 is on top */
    EXPECT(kira_wm_hit_test(&wm, 120, 100) == (int32_t)id2, "hit test top window");

    /* Focus win 1 -> brings win 1 to top */
    EXPECT(kira_wm_focus(&wm, id1) == KIRA_GFX_OK, "focus win 1");
    EXPECT(kira_wm_hit_test(&wm, 120, 100) == (int32_t)id1, "hit test after focus raise");

    /* Move/resize clamps to screen bounds and min dimensions */
    EXPECT(kira_wm_move_resize(&wm, id1, -200, -100, 10, 10, TEST_W, TEST_H) == KIRA_GFX_OK,
           "move_resize clamps");
    EXPECT(wm.windows[0].x >= 0 && wm.windows[0].y >= 0, "clamped non-negative coords");
    EXPECT(wm.windows[0].w >= KIRA_WM_MIN_W && wm.windows[0].h >= KIRA_WM_MIN_H, "clamped min size");

    /* Render windows onto framebuffer */
    kira_gfx_wallpaper_render(&fb, &theme);
    kira_wm_render(&wm, &fb, &theme);

    /* Fill all 16 slots and verify 17th fails cleanly */
    uint32_t extra_id = 0;
    for (uint32_t i = 2U; i < KIRA_WM_MAX_WINDOWS; i++) {
        EXPECT(kira_wm_create(&wm, "App", (int32_t)(i * 10U), (int32_t)(i * 10U), 160, 100, &extra_id) == KIRA_GFX_OK,
               "create up to max windows");
    }
    EXPECT(kira_wm_create(&wm, "Overflow", 0, 0, 160, 100, &extra_id) != KIRA_GFX_OK,
           "reject 17th window");

    /* Destroy win 2 */
    EXPECT(kira_wm_destroy(&wm, id2) == KIRA_GFX_OK, "destroy win 2");
    EXPECT(wm.z_count == KIRA_WM_MAX_WINDOWS - 1U, "z_count decremented");
}

static void test_login_security_and_lockout(void) {
    kira_fb_t fb;
    kira_login_t login;

    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_OK,
           "fb init for login");

    kira_login_init(&login, "shubham", "kira2026", KIRA_GFX_MODE_SILK_AURORA, KIRA_GFX_ACCENT_TEAL);
    EXPECT(login.state == KIRA_LOGIN_STATE_PROMPT, "initial login prompt state");

    /* Toggle Light/Dark mode */
    kira_login_toggle_mode(&login);
    EXPECT(login.mode == KIRA_GFX_MODE_DAYLIGHT_GLASS, "toggled to light mode");
    kira_login_render(&login, &fb);
    kira_login_toggle_mode(&login);
    EXPECT(login.mode == KIRA_GFX_MODE_SILK_AURORA, "toggled back to dark mode");

    /* 5 wrong attempts trigger exponential lockout and wipe input buffer */
    for (uint32_t attempt = 0; attempt < KIRA_LOGIN_MAX_FAILS; attempt++) {
        const char *wrong = "wrongpin";
        for (size_t i = 0; wrong[i] != '\0'; i++) {
            EXPECT(kira_login_key_input(&login, wrong[i], 100ULL + attempt) == KIRA_GFX_OK, "type wrong char");
        }
        int rc = kira_login_key_input(&login, '\n', 100ULL + attempt);
        EXPECT(rc != KIRA_GFX_OK, "wrong pin rejected");
        EXPECT(login.input_len == 0U, "input_len wiped after submit");
        int non_zero = 0;
        for (size_t b = 0; b < KIRA_LOGIN_PASS_MAX; b++) {
            if (login.input_buf[b] != 0U) non_zero++;
        }
        EXPECT(non_zero == 0, "input_buf zeroized in memory");
    }
    EXPECT(login.state == KIRA_LOGIN_STATE_LOCKED_OUT, "locked out after 5 fails");
    EXPECT(login.lockout_until_tick > 105ULL, "lockout tick in future");

    /* Input rejected during lockout */
    EXPECT(kira_login_key_input(&login, 'k', login.lockout_until_tick - 1ULL) != KIRA_GFX_OK,
           "reject input before lockout expires");

    /* After lockout expires, correct password authenticates */
    uint64_t after_lockout = login.lockout_until_tick + 1ULL;
    const char *correct = "kira2026";
    for (size_t i = 0; correct[i] != '\0'; i++) {
        EXPECT(kira_login_key_input(&login, correct[i], after_lockout) == KIRA_GFX_OK, "type correct char");
    }
    EXPECT(kira_login_key_input(&login, '\n', after_lockout) == KIRA_GFX_OK, "correct password succeeds");
    EXPECT(login.state == KIRA_LOGIN_STATE_AUTHENTICATED, "authenticated state");
    kira_login_render(&login, &fb);
}

static void test_installer_wizard_and_latch(void) {
    kira_fb_t fb;
    kira_installer_t inst;

    EXPECT(kira_fb_init(&fb, g_fb_mem, TEST_BYTES, TEST_W, TEST_H, TEST_PITCH, 32U) == KIRA_GFX_OK,
           "fb init for installer");

    kira_installer_init(&inst);
    EXPECT(inst.step == KIRA_INST_STEP_WELCOME, "start on welcome");
    kira_installer_render(&inst, &fb);

    /* Add disks */
    EXPECT(kira_installer_add_disk(&inst, "NVMe0n1 (512 GiB)", 524288ULL, true) == KIRA_GFX_OK, "add nvme disk");
    EXPECT(kira_installer_add_disk(&inst, "SATA0 (1 TiB)", 1048576ULL, false) == KIRA_GFX_OK, "add sata disk");

    /* Step 0 -> Step 1 (Disk) */
    EXPECT(kira_installer_next(&inst) == KIRA_GFX_OK && inst.step == KIRA_INST_STEP_DISK, "advance to disk");

    /* Cannot advance past disk without confirm_wipe */
    EXPECT(kira_installer_select_disk(&inst, 0U, false) == KIRA_GFX_OK, "select disk without wipe");
    EXPECT(kira_installer_next(&inst) != KIRA_GFX_OK, "block advance without confirm_wipe");

    EXPECT(kira_installer_select_disk(&inst, 0U, true) == KIRA_GFX_OK, "select disk with wipe");
    EXPECT(kira_installer_next(&inst) == KIRA_GFX_OK && inst.step == KIRA_INST_STEP_ACCOUNT, "advance to account");

    /* Cannot advance past account with empty name */
    EXPECT(kira_installer_next(&inst) != KIRA_GFX_OK, "block advance without account name");
    EXPECT(kira_installer_set_account(&inst, "shubham", KIRA_GFX_MODE_SILK_AURORA, KIRA_GFX_ACCENT_EMERALD) == KIRA_GFX_OK,
           "set account");

    /* Step 2 -> Step 3 (Install) latches commit_started */
    EXPECT(kira_installer_next(&inst) == KIRA_GFX_OK && inst.step == KIRA_INST_STEP_INSTALL, "advance to install");
    EXPECT(inst.commit_started, "commit_started latched");

    /* Cannot go back once commit_started is latched */
    EXPECT(kira_installer_back(&inst) != KIRA_GFX_OK, "block back after commit_started");
    kira_installer_render(&inst, &fb);

    /* Advance progress to 100% -> Complete */
    EXPECT(kira_installer_advance_progress(&inst, 45U) == KIRA_GFX_OK && inst.progress_pct == 45U, "progress 45%");
    EXPECT(kira_installer_advance_progress(&inst, 80U) == KIRA_GFX_OK && inst.progress_pct == 100U, "progress clamped 100%");
    EXPECT(inst.step == KIRA_INST_STEP_COMPLETE, "auto-transition to complete");
    kira_installer_render(&inst, &fb);
}

int main(void) {
    test_fb_validation_and_clipping();
    test_font_and_theme_wcag();
    test_window_manager();
    test_login_security_and_lockout();
    test_installer_wizard_and_latch();

    if (g_failures > 0) {
        fprintf(stderr, "test_kernel_gfx FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("[PASS] test_kernel_gfx: FB/Clip, Font8x16, 16 WCAG AA+ Themes, 16-Slot WM, Login Lockout/Wipe, 5-Step Installer Latch\n");
    return 0;
}
