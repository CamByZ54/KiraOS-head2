/*
 * KiraOS Freestanding Bare-Metal Native OS Installer Wizard UI
 * 5-step state machine with explicit prerequisites and idempotent commit latch.
 */

#include "kira_gfx_installer.h"
#include "kira_gfx_font.h"

static void copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0U) return;
    size_t i = 0U;
    if (src != NULL) {
        while (src[i] != '\0' && i + 1U < cap) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

void kira_installer_init(kira_installer_t *inst) {
    if (inst == NULL) {
        return;
    }
    inst->step = KIRA_INST_STEP_WELCOME;
    inst->disk_count = 0U;
    inst->selected_disk = 0U;
    inst->account_name[0] = '\0';
    inst->selected_mode = KIRA_GFX_MODE_DAYLIGHT_GLASS;
    inst->selected_accent = KIRA_GFX_ACCENT_BLUE;
    inst->confirm_wipe = false;
    inst->commit_started = false;
    inst->progress_pct = 0U;
    for (uint32_t i = 0; i < KIRA_INST_MAX_DISKS; i++) {
        inst->disks[i].label[0] = '\0';
        inst->disks[i].size_mib = 0ULL;
        inst->disks[i].nvme = false;
    }
}

int kira_installer_add_disk(kira_installer_t *inst, const char *label,
                            uint64_t size_mib, bool nvme) {
    if (inst == NULL || label == NULL || size_mib == 0ULL) {
        return KIRA_GFX_ERR_INVAL;
    }
    if (inst->disk_count >= KIRA_INST_MAX_DISKS) {
        return KIRA_GFX_ERR_BOUNDS;
    }
    kira_inst_disk_t *d = &inst->disks[inst->disk_count++];
    copy_str(d->label, sizeof(d->label), label);
    d->size_mib = size_mib;
    d->nvme = nvme;
    return KIRA_GFX_OK;
}

int kira_installer_select_disk(kira_installer_t *inst, uint32_t idx, bool confirm_wipe) {
    if (inst == NULL || idx >= inst->disk_count || inst->commit_started) {
        return KIRA_GFX_ERR_INVAL;
    }
    inst->selected_disk = idx;
    inst->confirm_wipe = confirm_wipe;
    return KIRA_GFX_OK;
}

int kira_installer_set_account(kira_installer_t *inst, const char *name,
                               kira_gfx_mode_t mode, kira_gfx_accent_t accent) {
    if (inst == NULL || name == NULL || name[0] == '\0' ||
        mode >= KIRA_GFX_MODE_COUNT || accent >= KIRA_GFX_ACCENT_COUNT ||
        inst->commit_started) {
        return KIRA_GFX_ERR_INVAL;
    }
    copy_str(inst->account_name, sizeof(inst->account_name), name);
    inst->selected_mode = mode;
    inst->selected_accent = accent;
    return KIRA_GFX_OK;
}

int kira_installer_next(kira_installer_t *inst) {
    if (inst == NULL) {
        return KIRA_GFX_ERR_INVAL;
    }
    switch (inst->step) {
    case KIRA_INST_STEP_WELCOME:
        inst->step = KIRA_INST_STEP_DISK;
        return KIRA_GFX_OK;

    case KIRA_INST_STEP_DISK:
        if (inst->disk_count == 0U || !inst->confirm_wipe) {
            return KIRA_GFX_ERR_BOUNDS;
        }
        inst->step = KIRA_INST_STEP_ACCOUNT;
        return KIRA_GFX_OK;

    case KIRA_INST_STEP_ACCOUNT:
        if (inst->account_name[0] == '\0') {
            return KIRA_GFX_ERR_INVAL;
        }
        if (!inst->commit_started) {
            inst->commit_started = true;
            inst->progress_pct = 0U;
            inst->step = KIRA_INST_STEP_INSTALL;
        }
        return KIRA_GFX_OK;

    case KIRA_INST_STEP_INSTALL:
        if (inst->progress_pct < 100U) {
            return KIRA_GFX_ERR_BOUNDS;
        }
        inst->step = KIRA_INST_STEP_COMPLETE;
        return KIRA_GFX_OK;

    case KIRA_INST_STEP_COMPLETE:
        return KIRA_GFX_OK;

    default:
        inst->step = KIRA_INST_STEP_WELCOME;
        return KIRA_GFX_ERR_INVAL;
    }
}

int kira_installer_back(kira_installer_t *inst) {
    if (inst == NULL || inst->commit_started) {
        return KIRA_GFX_ERR_INVAL;
    }
    if (inst->step == KIRA_INST_STEP_DISK) {
        inst->step = KIRA_INST_STEP_WELCOME;
        return KIRA_GFX_OK;
    }
    if (inst->step == KIRA_INST_STEP_ACCOUNT) {
        inst->step = KIRA_INST_STEP_DISK;
        return KIRA_GFX_OK;
    }
    return KIRA_GFX_ERR_BOUNDS;
}

int kira_installer_advance_progress(kira_installer_t *inst, uint32_t delta_pct) {
    if (inst == NULL || inst->step != KIRA_INST_STEP_INSTALL || !inst->commit_started) {
        return KIRA_GFX_ERR_INVAL;
    }
    uint64_t next = (uint64_t)inst->progress_pct + (uint64_t)delta_pct;
    if (next >= 100ULL) {
        inst->progress_pct = 100U;
        inst->step = KIRA_INST_STEP_COMPLETE;
    } else {
        inst->progress_pct = (uint32_t)next;
    }
    return KIRA_GFX_OK;
}

void kira_installer_render(const kira_installer_t *inst, kira_fb_t *fb) {
    if (inst == NULL || fb == NULL || fb->base == NULL) {
        return;
    }
    kira_gfx_theme_t theme;
    if (kira_gfx_theme_resolve(inst->selected_mode, inst->selected_accent, &theme) != KIRA_GFX_OK) {
        return;
    }
    (void)kira_gfx_wallpaper_render(fb, &theme);

    int32_t card_w = 460;
    int32_t card_h = 260;
    int32_t cx = (int32_t)(((int64_t)fb->width - card_w) / 2);
    int32_t cy = (int32_t)(((int64_t)fb->height - card_h) / 2);

    kira_fb_fill_rect(fb, cx + 6, cy + 6, card_w, card_h, 0x38000000U);
    kira_fb_fill_rect(fb, cx, cy, card_w, card_h, theme.surface_elevated);
    kira_fb_draw_rect_outline(fb, cx, cy, card_w, card_h, 2, theme.border_focused);

    const char *heading = "Welcome to KiraOS Installer";
    if (inst->step == KIRA_INST_STEP_DISK)     heading = "Step 2: Select Target Disk";
    if (inst->step == KIRA_INST_STEP_ACCOUNT)  heading = "Step 3: Theme & Account";
    if (inst->step == KIRA_INST_STEP_INSTALL)  heading = "Step 4: Installing KiraOS...";
    if (inst->step == KIRA_INST_STEP_COMPLETE) heading = "Installation Complete";

    kira_gfx_draw_text(fb, cx + 24, cy + 24, heading, theme.text_primary, 0U);

    if (inst->step == KIRA_INST_STEP_DISK && inst->disk_count > 0U) {
        kira_gfx_draw_text(fb, cx + 24, cy + 72,
                           inst->disks[inst->selected_disk].label,
                           theme.text_secondary, 0U);
    } else if (inst->step == KIRA_INST_STEP_ACCOUNT && inst->account_name[0] != '\0') {
        kira_gfx_draw_text(fb, cx + 24, cy + 72, inst->account_name,
                           theme.text_secondary, 0U);
    } else if (inst->step == KIRA_INST_STEP_INSTALL || inst->step == KIRA_INST_STEP_COMPLETE) {
        int32_t bar_w = card_w - 48;
        int32_t bar_h = 20;
        uint32_t pct = (inst->progress_pct > 100U) ? 100U : inst->progress_pct;
        int32_t fill_w = (int32_t)(((uint64_t)(uint32_t)bar_w * (uint64_t)pct) / 100ULL);
        kira_fb_fill_rect(fb, cx + 24, cy + 120, bar_w, bar_h, theme.surface_base);
        kira_fb_fill_rect(fb, cx + 24, cy + 120, fill_w, bar_h, theme.accent_primary);
        kira_fb_draw_rect_outline(fb, cx + 24, cy + 120, bar_w, bar_h, 1, theme.border_subtle);
    }
}
