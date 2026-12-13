/*
 * KiraOS Freestanding Bare-Metal Kernel Entry (kira_kmain)
 * Initializes GDT/TSS/COM1, 2 MiB Huge-Page PMM/VMM, IDT/Ring -1 Fault Engine,
 * Type-1 Micro-Hypervisor/EPT, O(1) Capability-Gated Scheduler, and
 * Freestanding UEFI GOP Framebuffer / WM / Login / Native Installer UI.
 */

#include "kira_bootinfo.h"
#include "kira_vmm.h"
#include "kira_fault.h"
#include "kira_ept.h"
#include "kira_hv.h"
#include "kira_ksched.h"
#include "kira_gfx.h"
#include "kira_gfx_theme.h"
#include "kira_gfx_wm.h"
#include "kira_gfx_login.h"
#include "kira_gfx_installer.h"

/* Static kernel state in .bss (zero dynamic heap, zero large stack frames) */
static uint8_t             g_ist1_df_stack[8192] __attribute__((aligned(16)));
static uint8_t             g_kernel_rsp0_stack[8192] __attribute__((aligned(16)));
static kira_pmm_t          g_pmm;
static kira_vmm_space_t    g_vmm;
static kira_fault_engine_t g_fault;
static kira_ept_ctx_t      g_ept;
static kira_hv_t           g_hv;
static kira_ksched_t       g_sched;
static kira_fb_t           g_fb;
static kira_gfx_theme_t    g_theme;
static kira_wm_t           g_wm;
static kira_login_t        g_login;
static kira_installer_t    g_installer;

void kira_kmain(const kira_bootinfo_t *bootinfo) {
    kira_serial_init();
    kira_serial_puts("[kira-kernel] early boot\n");

    uint64_t rsp0 = (uint64_t)(uintptr_t)&g_kernel_rsp0_stack[sizeof(g_kernel_rsp0_stack)];
    uint64_t ist1 = (uint64_t)(uintptr_t)&g_ist1_df_stack[sizeof(g_ist1_df_stack)];
    kira_gdt_init(rsp0, ist1);

    if (kira_bootinfo_validate(bootinfo) != KIRA_BOOT_OK) {
        kira_serial_puts("[kira-kernel] bootinfo invalid, halting\n");
        return;
    }

    kira_pmm_init(&g_pmm, 0x00400000ULL, 128U, 0x01000000ULL, 16U);
    if (kira_vmm_init(&g_vmm) != KIRA_VMM_OK) {
        kira_serial_puts("[kira-kernel] vmm init failed\n");
        return;
    }
    (void)kira_vmm_map_2m(&g_vmm, 0xffffffff80000000ULL, 0x00200000ULL,
                          KIRA_VMM_PROT_READ | KIRA_VMM_PROT_EXEC);
    (void)kira_vmm_map_2m(&g_vmm, 0xffffffff80200000ULL, 0x00400000ULL,
                          KIRA_VMM_PROT_READ | KIRA_VMM_PROT_WRITE);
    if (kira_vmm_audit_wx(&g_vmm) != KIRA_VMM_OK) {
        kira_serial_puts("[kira-kernel] W^X audit failed\n");
        return;
    }

    kira_fault_init(&g_fault);
    if (kira_ept_init(&g_ept) != KIRA_EPT_OK) {
        kira_serial_puts("[kira-kernel] ept init failed\n");
        return;
    }
    (void)kira_hv_init(&g_hv, &g_fault, &g_ept);
    kira_ksched_init(&g_sched);

    /* Initialize freestanding native graphics, WM, calm login, and installer state */
    (void)kira_gfx_theme_resolve(KIRA_GFX_MODE_SILK_AURORA, KIRA_GFX_ACCENT_BLUE, &g_theme);
    kira_wm_init(&g_wm);
    kira_login_init(&g_login, "kira", "kira-boot", g_theme.mode, g_theme.accent);
    kira_installer_init(&g_installer);

    if (bootinfo->fb.phys_addr != 0ULL &&
        bootinfo->fb.width > 0U &&
        bootinfo->fb.height > 0U &&
        bootinfo->fb.pitch > 0U) {
        size_t fb_bytes = (size_t)bootinfo->fb.pitch * (size_t)bootinfo->fb.height;
        void *fb_virt = (void *)(uintptr_t)bootinfo->fb.phys_addr;
        if (kira_fb_init_from_bootinfo(&g_fb, fb_virt, fb_bytes, &bootinfo->fb) == KIRA_GFX_OK) {
            kira_login_render(&g_login, &g_fb);
            if (g_wm.z_count > 0U) {
                kira_wm_render(&g_wm, &g_fb, &g_theme);
            }
            if (g_installer.commit_started) {
                kira_installer_render(&g_installer, &g_fb);
            }
        }
    }

    kira_serial_puts("[kira-kernel] core subsystems online (W^X verified, gfx=ready, EPTP=");
    kira_serial_put_hex(g_ept.eptp);
    kira_serial_puts(")\n");
}
