#ifndef KIRA_KERNEL_GFX_WM_H
#define KIRA_KERNEL_GFX_WM_H

#include <stdint.h>
#include <stdbool.h>
#include "kira_gfx.h"
#include "kira_gfx_theme.h"

#define KIRA_WM_MAX_WINDOWS     16U
#define KIRA_WM_TITLE_MAX       48U
#define KIRA_WM_TITLEBAR_H      28
#define KIRA_WM_MIN_W           140
#define KIRA_WM_MIN_H           90

typedef struct {
    uint32_t id;
    bool     active;
    bool     visible;
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    char     title[KIRA_WM_TITLE_MAX];
} kira_window_t;

typedef struct {
    kira_window_t windows[KIRA_WM_MAX_WINDOWS];
    uint32_t      z_order[KIRA_WM_MAX_WINDOWS]; /* Bottom -> Top slot indices */
    uint32_t      z_count;
    int32_t       focused_slot;
    uint32_t      next_id;
} kira_wm_t;

void    kira_wm_init(kira_wm_t *wm);
int     kira_wm_create(kira_wm_t *wm, const char *title,
                       int32_t x, int32_t y, int32_t w, int32_t h,
                       uint32_t *out_win_id);
int     kira_wm_destroy(kira_wm_t *wm, uint32_t win_id);
int     kira_wm_focus(kira_wm_t *wm, uint32_t win_id);
int     kira_wm_move_resize(kira_wm_t *wm, uint32_t win_id,
                            int32_t x, int32_t y, int32_t w, int32_t h,
                            uint32_t screen_w, uint32_t screen_h);
int32_t kira_wm_hit_test(const kira_wm_t *wm, int32_t px, int32_t py);
void    kira_wm_render(const kira_wm_t *wm, kira_fb_t *fb,
                       const kira_gfx_theme_t *theme);

#endif /* KIRA_KERNEL_GFX_WM_H */
