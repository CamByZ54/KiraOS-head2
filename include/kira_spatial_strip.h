#ifndef KIRA_SPATIAL_STRIP_H
#define KIRA_SPATIAL_STRIP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_wm.h"

#define KIRA_STRIP_MAX_COLS     32U
#define KIRA_STRIP_MAX_MONITORS 2U

typedef enum {
    KIRA_STRIP_FLOATING = 0,
    KIRA_STRIP_HYBRID   = 1
} kira_strip_mode_t;

typedef enum {
    KIRA_COL_THIRD    = 333,
    KIRA_COL_HALF     = 500,
    KIRA_COL_TWOTHIRD = 667,
    KIRA_COL_FULL     = 1000
} kira_col_preset_t;

typedef struct {
    uint32_t win_id;
    uint16_t width_milli;
    int32_t  strip_x;
    int32_t  pixel_w;
} kira_strip_col_t;

typedef struct {
    kira_strip_mode_t mode;
    uint8_t           col_count;
    uint8_t           focused_col;
    bool              center_focused;
    int32_t           cam_x;
    int32_t           cam_target_x;
    int32_t           gap_px;
    kira_strip_col_t  cols[KIRA_STRIP_MAX_COLS];
} kira_strip_state_t;

typedef struct {
    uint32_t outer_argb;
    uint32_t inner_argb;
    uint8_t  outer_px;
    uint8_t  inner_px;
    uint8_t  radius_px;
    bool     high_contrast;
} kira_focus_ring_t;

void kira_strip_init(kira_strip_state_t *st, kira_strip_mode_t mode, int32_t gap_px);
int  kira_strip_attach(kira_strip_state_t *st, uint32_t win_id, kira_col_preset_t preset, int32_t work_w);
int  kira_strip_detach(kira_strip_state_t *st, uint32_t win_id);
int  kira_strip_focus(kira_strip_state_t *st, uint8_t col_idx, int32_t work_w);
int  kira_strip_layout(kira_strip_state_t *st, int32_t wx, int32_t wy, int32_t ww, int32_t wh, kira_window_t *wins, size_t n);
int  kira_focus_ring_resolve(uint32_t scale_120, bool high_contrast, bool kb_nav_active, kira_focus_ring_t *out);
int  kira_spatial_strip_w30_selftest(void);

#endif /* KIRA_SPATIAL_STRIP_H */
