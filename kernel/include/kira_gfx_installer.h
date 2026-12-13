#ifndef KIRA_KERNEL_GFX_INSTALLER_H
#define KIRA_KERNEL_GFX_INSTALLER_H

#include <stdint.h>
#include <stdbool.h>
#include "kira_gfx.h"
#include "kira_gfx_theme.h"

#define KIRA_INST_MAX_DISKS     4U
#define KIRA_INST_NAME_MAX      32U

typedef enum {
    KIRA_INST_STEP_WELCOME  = 0,
    KIRA_INST_STEP_DISK     = 1,
    KIRA_INST_STEP_ACCOUNT  = 2,
    KIRA_INST_STEP_INSTALL  = 3,
    KIRA_INST_STEP_COMPLETE = 4
} kira_inst_step_t;

typedef struct {
    char     label[KIRA_INST_NAME_MAX];
    uint64_t size_mib;
    bool     nvme;
} kira_inst_disk_t;

typedef struct {
    kira_inst_step_t  step;
    kira_inst_disk_t  disks[KIRA_INST_MAX_DISKS];
    uint32_t          disk_count;
    uint32_t          selected_disk;
    char              account_name[KIRA_INST_NAME_MAX];
    kira_gfx_mode_t   selected_mode;
    kira_gfx_accent_t selected_accent;
    bool              confirm_wipe;
    bool              commit_started; /* Single-entry idempotent latch */
    uint32_t          progress_pct;   /* 0..100 */
} kira_installer_t;

void kira_installer_init(kira_installer_t *inst);
int  kira_installer_add_disk(kira_installer_t *inst, const char *label,
                             uint64_t size_mib, bool nvme);
int  kira_installer_select_disk(kira_installer_t *inst, uint32_t idx, bool confirm_wipe);
int  kira_installer_set_account(kira_installer_t *inst, const char *name,
                                kira_gfx_mode_t mode, kira_gfx_accent_t accent);
int  kira_installer_next(kira_installer_t *inst);
int  kira_installer_back(kira_installer_t *inst);
int  kira_installer_advance_progress(kira_installer_t *inst, uint32_t delta_pct);
void kira_installer_render(const kira_installer_t *inst, kira_fb_t *fb);

#endif /* KIRA_KERNEL_GFX_INSTALLER_H */
