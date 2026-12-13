/*
 * KiraOS Freestanding Bare-Metal Kernel Entry (kira_kmain)
 * Initializes GDT/TSS/COM1, 2 MiB Huge-Page PMM/VMM, IDT/Ring -1 Fault Engine,
 * Type-1 Micro-Hypervisor/EPT, and O(1) Capability-Gated Scheduler.
 */

#include "kira_bootinfo.h"
#include "kira_vmm.h"
#include "kira_fault.h"
#include "kira_ept.h"
#include "kira_hv.h"
#include "kira_ksched.h"

/* Static kernel state in .bss (zero dynamic heap, zero large stack frames) */
static uint8_t             g_ist1_df_stack[8192] __attribute__((aligned(16)));
static uint8_t             g_kernel_rsp0_stack[8192] __attribute__((aligned(16)));
static kira_pmm_t          g_pmm;
static kira_vmm_space_t    g_vmm;
static kira_fault_engine_t g_fault;
static kira_ept_ctx_t      g_ept;
static kira_hv_t           g_hv;
static kira_ksched_t       g_sched;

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

    kira_serial_puts("[kira-kernel] core subsystems online (W^X verified, EPTP=");
    kira_serial_put_hex(g_ept.eptp);
    kira_serial_puts(")\n");
}
