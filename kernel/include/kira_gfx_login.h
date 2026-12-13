#ifndef KIRA_KERNEL_GFX_LOGIN_H
#define KIRA_KERNEL_GFX_LOGIN_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "kira_gfx.h"
#include "kira_gfx_theme.h"

#define KIRA_LOGIN_USER_MAX     32U
#define KIRA_LOGIN_PASS_MAX     32U
#define KIRA_LOGIN_MAX_FAILS    5U

typedef enum {
    KIRA_LOGIN_STATE_PROMPT        = 0,
    KIRA_LOGIN_STATE_LOCKED_OUT    = 1,
    KIRA_LOGIN_STATE_AUTHENTICATED = 2
} kira_login_state_t;

typedef struct {
    kira_login_state_t state;
    char               username[KIRA_LOGIN_USER_MAX];
    uint8_t            input_buf[KIRA_LOGIN_PASS_MAX];
    size_t             input_len;
    uint8_t            expected_buf[KIRA_LOGIN_PASS_MAX];
    size_t             expected_len;
    uint32_t           failed_attempts;
    uint64_t           lockout_until_tick;
    kira_gfx_mode_t    mode;
    kira_gfx_accent_t  accent;
} kira_login_t;

void kira_login_init(kira_login_t *login, const char *username,
                     const char *expected_secret, kira_gfx_mode_t mode,
                     kira_gfx_accent_t accent);
void kira_login_wipe_input(kira_login_t *login);
void kira_login_toggle_mode(kira_login_t *login);
int  kira_login_key_input(kira_login_t *login, char ch, uint64_t now_tick);
void kira_login_render(const kira_login_t *login, kira_fb_t *fb);

#endif /* KIRA_KERNEL_GFX_LOGIN_H */
