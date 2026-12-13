/*
 * kira_t2_comp_wiring.c — Team 2 Wave 37 + Wave 39 Live Compositor Wiring Bridge
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_t2_comp_wiring.h"
#include "kira_wayland_seat.h"
#include "kira_w45_continuity.h"
#include "kira_media.h"
#include "kira_scene_veil.h"
#include "kira_syncobj.h"

extern int kira_clip_damage_selftest(void);
extern int kira_focus_vault_selftest(void);
extern int kira_color_pipe_selftest(void);
extern int kira_glass_budget_selftest(void);
extern int kira_w42_t2_selftest(void);
extern int kira_w42_render_polish_selftest(void);

static int kira_w39_exercise_scene_veil(void) {
    if (kira_scene_veil_selftest() != 0) {
        return -5;
    }

    kira_veil_mode_t idle_mode = kira_scene_veil_eval(0u, KIRA_SCENE_ACTIVE, false);
    if (idle_mode != KIRA_VEIL_NONE) {
        return -6;
    }

    uint32_t sens_flags = KIRA_VEIL_FLAG_SENSITIVE |
                          KIRA_VEIL_FLAG_SCREENCOPY_BLOCK |
                          KIRA_VEIL_FLAG_LOCK_REDACT;
    kira_veil_mode_t cap_mode = kira_scene_veil_eval(sens_flags, KIRA_SCENE_ACTIVE, true);
    if (cap_mode == KIRA_VEIL_NONE) {
        return -7;
    }

    kira_veil_mode_t lock_mode = kira_scene_veil_eval(sens_flags, KIRA_SCENE_LOCKED, false);
    if (lock_mode == KIRA_VEIL_NONE) {
        return -8;
    }

    uint32_t scratch_fb[16];
    for (size_t i = 0u; i < 16u; i++) {
        scratch_fb[i] = 0xFFFFFFFFu;
    }
    kira_scene_veil_apply_rect(scratch_fb, 4u, 4u, 0u, 0u, 4u, 4u,
                               KIRA_VEIL_SOLID_MASK, 0xFF0A1020u);
    if (scratch_fb[0] == 0xFFFFFFFFu) {
        return -9;
    }

    return 0;
}

static int kira_w39_exercise_syncobj(void) {
    if (kira_syncobj_selftest() != 0) {
        return -10;
    }

    kira_syncobj_table_t tbl;
    kira_syncobj_init(&tbl);

    const uint32_t surf_id = 1u;
    if (kira_syncobj_set_acquire(&tbl, surf_id, 10, 1u) != KIRA_SYNCOBJ_OK) {
        return -11;
    }
    if (kira_syncobj_set_release(&tbl, surf_id, 11, 2u) != KIRA_SYNCOBJ_OK) {
        return -12;
    }
    if (kira_syncobj_validate_commit(&tbl, surf_id, true) != KIRA_SYNCOBJ_OK) {
        return -13;
    }
    if (kira_syncobj_mark_presented(&tbl, surf_id) != KIRA_SYNCOBJ_OK) {
        return -14;
    }
    if (kira_syncobj_remove_surface(&tbl, surf_id) != KIRA_SYNCOBJ_OK) {
        return -15;
    }

    return 0;
}

extern int kira_font_atlas_selftest(void);

int kira_compositor_w39_selftest(void) {
    if (kira_clip_damage_selftest() != 0) {
        return -1;
    }
    if (kira_focus_vault_selftest() != 0) {
        return -2;
    }
    if (kira_color_pipe_selftest() != 0) {
        return -3;
    }
    if (kira_glass_budget_selftest() != 0) {
        return -4;
    }

    int rc = kira_w39_exercise_scene_veil();
    if (rc != 0) {
        return rc;
    }

    rc = kira_w39_exercise_syncobj();
    if (rc != 0) {
        return rc;
    }

    if (kira_w42_t2_selftest() != 0) {
        return -16;
    }
    if (kira_w42_render_polish_selftest() != 0) {
        return -17;
    }
    if (kira_winsta_selftest() != 0) {
        return -18;
    }
    if (kira_continuity_handoff_selftest() != 0) {
        return -19;
    }
    if (kira_media_shared_audio_selftest() != 0) {
        return -20;
    }

    if (kira_font_atlas_selftest() != 0) {
        return -21;
    }
    return 0;
}
