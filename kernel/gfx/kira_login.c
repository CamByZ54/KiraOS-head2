/*
 * KiraOS Freestanding Bare-Metal Login Screen & Session Auth UI
 * Constant-time secret verification, exponential lockout backoff after 5 fails,
 * volatile secret buffer wipe, and Light/Dark calm login card rendering.
 */

#include "kira_gfx_login.h"
#include "kira_gfx_font.h"

static void volatile_wipe(uint8_t *buf, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        vp[i] = 0U;
    }
    __asm__ volatile ("" ::: "memory");
}

static bool ct_secret_equal(const uint8_t *a, size_t a_len,
                            const uint8_t *b, size_t b_len) {
    uint8_t diff = (uint8_t)(a_len != b_len);
    for (size_t i = 0; i < KIRA_LOGIN_PASS_MAX; i++) {
        uint8_t ca = (i < a_len) ? a[i] : 0U;
        uint8_t cb = (i < b_len) ? b[i] : 0U;
        diff |= (uint8_t)(ca ^ cb);
    }
    __asm__ volatile ("" : "+r"(diff));
    return diff == 0U;
}

void kira_login_init(kira_login_t *login, const char *username,
                     const char *expected_secret, kira_gfx_mode_t mode,
                     kira_gfx_accent_t accent) {
    if (login == NULL) {
        return;
    }
    login->state = KIRA_LOGIN_STATE_PROMPT;
    login->input_len = 0U;
    login->expected_len = 0U;
    login->failed_attempts = 0U;
    login->lockout_until_tick = 0ULL;
    login->mode = (mode < KIRA_GFX_MODE_COUNT) ? mode : KIRA_GFX_MODE_SILK_AURORA;
    login->accent = (accent < KIRA_GFX_ACCENT_COUNT) ? accent : KIRA_GFX_ACCENT_BLUE;

    volatile_wipe(login->input_buf, sizeof(login->input_buf));
    volatile_wipe(login->expected_buf, sizeof(login->expected_buf));

    size_t u = 0U;
    if (username != NULL) {
        while (username[u] != '\0' && u + 1U < KIRA_LOGIN_USER_MAX) {
            login->username[u] = username[u];
            u++;
        }
    }
    login->username[u] = '\0';

    if (expected_secret != NULL) {
        while (expected_secret[login->expected_len] != '\0' &&
               login->expected_len < KIRA_LOGIN_PASS_MAX) {
            login->expected_buf[login->expected_len] = (uint8_t)expected_secret[login->expected_len];
            login->expected_len++;
        }
    }
}

void kira_login_wipe_input(kira_login_t *login) {
    if (login == NULL) {
        return;
    }
    volatile_wipe(login->input_buf, sizeof(login->input_buf));
    login->input_len = 0U;
}

void kira_login_toggle_mode(kira_login_t *login) {
    if (login == NULL) {
        return;
    }
    login->mode = (login->mode == KIRA_GFX_MODE_DAYLIGHT_GLASS)
                      ? KIRA_GFX_MODE_SILK_AURORA
                      : KIRA_GFX_MODE_DAYLIGHT_GLASS;
}

int kira_login_key_input(kira_login_t *login, char ch, uint64_t now_tick) {
    if (login == NULL) {
        return KIRA_GFX_ERR_INVAL;
    }
    if (login->state == KIRA_LOGIN_STATE_AUTHENTICATED) {
        return KIRA_GFX_OK;
    }
    if (login->state == KIRA_LOGIN_STATE_LOCKED_OUT) {
        if (now_tick < login->lockout_until_tick) {
            return KIRA_GFX_ERR_BOUNDS;
        }
        login->state = KIRA_LOGIN_STATE_PROMPT;
    }

    if (ch == '\b' || (uint8_t)ch == 0x7FU) {
        if (login->input_len > 0U) {
            login->input_len--;
            volatile uint8_t *vp = (volatile uint8_t *)&login->input_buf[login->input_len];
            *vp = 0U;
        }
        return KIRA_GFX_OK;
    }

    if (ch == '\n' || ch == '\r') {
        bool ok = ct_secret_equal(login->input_buf, login->input_len,
                                  login->expected_buf, login->expected_len);
        kira_login_wipe_input(login);
        if (ok) {
            login->failed_attempts = 0U;
            login->lockout_until_tick = 0ULL;
            login->state = KIRA_LOGIN_STATE_AUTHENTICATED;
            return KIRA_GFX_OK;
        }
        if (login->failed_attempts < UINT32_MAX) {
            login->failed_attempts++;
        }
        if (login->failed_attempts >= KIRA_LOGIN_MAX_FAILS) {
            uint32_t shift = login->failed_attempts - KIRA_LOGIN_MAX_FAILS;
            if (shift > 6U) shift = 6U;
            uint64_t penalty = 100ULL << shift; /* Exponential backoff ticks */
            login->lockout_until_tick = now_tick + penalty;
            login->state = KIRA_LOGIN_STATE_LOCKED_OUT;
        }
        return KIRA_GFX_ERR_INVAL;
    }

    if ((uint8_t)ch >= 0x20U && (uint8_t)ch <= 0x7EU) {
        if (login->input_len < KIRA_LOGIN_PASS_MAX) {
            login->input_buf[login->input_len++] = (uint8_t)ch;
        }
    }
    return KIRA_GFX_OK;
}

void kira_login_render(const kira_login_t *login, kira_fb_t *fb) {
    if (login == NULL || fb == NULL || fb->base == NULL) {
        return;
    }
    kira_gfx_theme_t theme;
    if (kira_gfx_theme_resolve(login->mode, login->accent, &theme) != KIRA_GFX_OK) {
        return;
    }
    (void)kira_gfx_wallpaper_render(fb, &theme);

    int32_t card_w = 340;
    int32_t card_h = 200;
    int32_t cx = (int32_t)(((int64_t)fb->width - card_w) / 2);
    int32_t cy = (int32_t)(((int64_t)fb->height - card_h) / 2);

    /* Centered calm glass card */
    kira_fb_fill_rect(fb, cx + 6, cy + 6, card_w, card_h, 0x38000000U);
    kira_fb_fill_rect(fb, cx, cy, card_w, card_h, theme.surface_elevated);
    kira_fb_draw_rect_outline(fb, cx, cy, card_w, card_h, 2, theme.border_focused);

    kira_gfx_draw_text(fb, cx + 24, cy + 20, "KiraOS Sign In", theme.text_primary, 0U);
    kira_gfx_draw_text(fb, cx + 24, cy + 54, login->username, theme.text_secondary, 0U);

    /* Password input field (masked bullets only, never plaintext) */
    kira_fb_fill_rect(fb, cx + 24, cy + 88, card_w - 48, 32, theme.surface_base);
    kira_fb_draw_rect_outline(fb, cx + 24, cy + 88, card_w - 48, 32, 1, theme.border_subtle);
    char mask[KIRA_LOGIN_PASS_MAX + 1U];
    size_t n = login->input_len;
    if (n > 28U) n = 28U;
    for (size_t i = 0; i < n; i++) {
        mask[i] = '*';
    }
    mask[n] = '\0';
    kira_gfx_draw_text(fb, cx + 34, cy + 96, mask, theme.text_primary, 0U);

    const char *status = "Enter passphrase";
    if (login->state == KIRA_LOGIN_STATE_LOCKED_OUT) {
        status = "Temporarily locked";
    } else if (login->state == KIRA_LOGIN_STATE_AUTHENTICATED) {
        status = "Welcome to KiraOS";
    }
    kira_gfx_draw_text(fb, cx + 24, cy + 144, status, theme.text_muted, 0U);
}
