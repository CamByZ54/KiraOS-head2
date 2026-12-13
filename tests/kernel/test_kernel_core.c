/*
 * KiraOS Freestanding Kernel & Type-1 Micro-Hypervisor Contract-Proof Suite
 * Compiles and executes all core bare-metal kernel modules on host under
 * -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror AND -fsanitize=address,undefined.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>

#include "kira_bootinfo.h"
#include "kira_vmm.h"
#include "kira_fault.h"
#include "kira_ept.h"
#include "kira_hv.h"
#include "kira_ksched.h"

extern void kira_kmain(const kira_bootinfo_t *bootinfo);

/* Static allocations keep stack frames well below 64 KiB */
static kira_pmm_t          s_pmm;
static kira_vmm_space_t    s_vmm;
static kira_fault_engine_t s_fault;
static kira_ept_ctx_t      s_ept;
static kira_hv_t           s_hv;
static kira_ksched_t       s_sched;

static void test_bootinfo_and_gdt_serial(void) {
    kira_bootinfo_t info;
    memset(&info, 0, sizeof(info));

    assert(kira_bootinfo_validate(NULL) == KIRA_BOOT_ERR_NULL);
    assert(kira_bootinfo_validate(&info) == KIRA_BOOT_ERR_MAGIC);

    info.magic = KIRA_BOOTINFO_MAGIC;
    assert(kira_bootinfo_validate(&info) == KIRA_BOOT_ERR_VERSION);

    info.abi_version = KIRA_BOOTINFO_ABI_VERSION;
    assert(kira_bootinfo_validate(&info) == KIRA_BOOT_ERR_SIZE);

    info.struct_size = (uint32_t)sizeof(kira_bootinfo_t);
    assert(kira_bootinfo_validate(&info) == KIRA_BOOT_ERR_REGIONS);

    info.region_count = 2U;
    info.kernel_phys_base = 0x200001ULL;
    info.kernel_virt_base = 0xffffffff80000000ULL;
    assert(kira_bootinfo_validate(&info) == KIRA_BOOT_ERR_ALIGNMENT);

    info.kernel_phys_base = 0x200000ULL;
    assert(kira_bootinfo_validate(&info) == KIRA_BOOT_OK);

    kira_gdt_init(0xffffffff80100000ULL, 0xffffffff80108000ULL);
    const kira_tss64_t *tss = kira_gdt_get_tss();
    assert(tss != NULL);
    assert(tss->rsp0 == 0xffffffff80100000ULL);
    assert(tss->ist1 == 0xffffffff80108000ULL);
    assert(tss->iomap_base == 104U);

    kira_serial_init();
    kira_serial_puts("boot=");
    kira_serial_put_hex(0x1234ULL);
    char buf[128];
    size_t n = kira_serial_test_read(buf, sizeof(buf));
    assert(n > 0U);
    assert(strstr(buf, "boot=0x0000000000001234") != NULL);
}

static void test_pmm_and_vmm_2m_wx(void) {
    kira_pmm_init(&s_pmm, 0x00100000ULL, 4U, 0x01000000ULL, 3U);

    uint64_t p4k[4] = {0};
    for (int i = 0; i < 4; i++) {
        assert(kira_pmm_alloc_4k(&s_pmm, &p4k[i]) == KIRA_VMM_OK);
    }
    uint64_t extra = 0ULL;
    assert(kira_pmm_alloc_4k(&s_pmm, &extra) == KIRA_VMM_ERR_NOMEM);
    assert(kira_pmm_free_4k(&s_pmm, p4k[1] + 1U) == KIRA_VMM_ERR_ALIGN);
    assert(kira_pmm_free_4k(&s_pmm, p4k[1]) == KIRA_VMM_OK);
    assert(kira_pmm_free_4k(&s_pmm, p4k[1]) == KIRA_VMM_ERR_INVAL); /* double-free */
    assert(kira_pmm_alloc_4k(&s_pmm, &extra) == KIRA_VMM_OK);
    assert(extra == p4k[1]);

    uint64_t p2m[3] = {0};
    for (int i = 0; i < 3; i++) {
        assert(kira_pmm_alloc_2m(&s_pmm, &p2m[i]) == KIRA_VMM_OK);
        assert((p2m[i] & (KIRA_PAGE_SIZE_2M - 1ULL)) == 0ULL);
    }
    assert(kira_pmm_alloc_2m(&s_pmm, &extra) == KIRA_VMM_ERR_NOMEM);
    assert(kira_pmm_free_2m(&s_pmm, p2m[0]) == KIRA_VMM_OK);
    assert(kira_pmm_free_2m(&s_pmm, p2m[0]) == KIRA_VMM_ERR_INVAL);

    assert(kira_vmm_init(&s_vmm) == KIRA_VMM_OK);
    /* Strict W^X rejection */
    assert(kira_vmm_map_2m(&s_vmm, 0xffffffff80000000ULL, 0x00200000ULL,
                           KIRA_VMM_PROT_READ | KIRA_VMM_PROT_WRITE | KIRA_VMM_PROT_EXEC)
           == KIRA_VMM_ERR_WX);
    /* Unaligned rejection */
    assert(kira_vmm_map_2m(&s_vmm, 0xffffffff80001000ULL, 0x00200000ULL,
                           KIRA_VMM_PROT_READ | KIRA_VMM_PROT_EXEC)
           == KIRA_VMM_ERR_ALIGN);

    /* Valid RX and RW 2 MiB huge-page mappings */
    assert(kira_vmm_map_2m(&s_vmm, 0xffffffff80000000ULL, 0x00200000ULL,
                           KIRA_VMM_PROT_READ | KIRA_VMM_PROT_EXEC) == KIRA_VMM_OK);
    assert(kira_vmm_map_2m(&s_vmm, 0xffffffff80000000ULL, 0x00200000ULL,
                           KIRA_VMM_PROT_READ) == KIRA_VMM_ERR_EXISTS);
    assert(kira_vmm_map_2m(&s_vmm, 0xffffffff80200000ULL, 0x00400000ULL,
                           KIRA_VMM_PROT_READ | KIRA_VMM_PROT_WRITE) == KIRA_VMM_OK);

    uint64_t pa = 0ULL, pte = 0ULL;
    assert(kira_vmm_translate(&s_vmm, 0xffffffff80001234ULL, &pa, &pte) == KIRA_VMM_OK);
    assert(pa == 0x00201234ULL);
    assert((pte & KIRA_PTE_HUGE_2M) != 0ULL);
    assert((pte & KIRA_PTE_WRITE) == 0ULL);
    assert((pte & KIRA_PTE_NX) == 0ULL);

    assert(kira_vmm_translate(&s_vmm, 0xffffffff80205678ULL, &pa, &pte) == KIRA_VMM_OK);
    assert(pa == 0x00405678ULL);
    assert((pte & KIRA_PTE_WRITE) != 0ULL);
    assert((pte & KIRA_PTE_NX) != 0ULL);

    assert(kira_vmm_audit_wx(&s_vmm) == KIRA_VMM_OK);
    assert(kira_vmm_unmap_2m(&s_vmm, 0xffffffff80200000ULL) == KIRA_VMM_OK);
    assert(kira_vmm_translate(&s_vmm, 0xffffffff80205678ULL, &pa, &pte) == KIRA_VMM_ERR_NOTFOUND);
}

static void test_idt_and_ring_minus1_fault_recovery(void) {
    kira_fault_init(&s_fault);
    const kira_idt_gate_t *df_gate = kira_fault_get_idt_gate(&s_fault, KIRA_EXC_DF);
    const kira_idt_gate_t *pf_gate = kira_fault_get_idt_gate(&s_fault, KIRA_EXC_PF);
    assert(df_gate != NULL && df_gate->ist == 1U);
    assert(pf_gate != NULL && pf_gate->ist == 0U);

    assert(kira_fault_register_domain(&s_fault, 10U, 3U) == 0);
    assert(kira_fault_register_domain(&s_fault, 10U, 3U) == -2);

    kira_fault_frame_t f = {0};
    f.domain_id = 10U;
    f.from_guest_or_user = true;

    f.vector = KIRA_EXC_UD;
    f.rip = 0x1000ULL;
    assert(kira_fault_handle(&s_fault, &f) == KIRA_FAULT_ACTION_RESTART);
    assert(s_fault.host_panics == 0ULL);

    f.vector = KIRA_EXC_PF;
    f.cr2 = 0xDEADBEEFULL;
    assert(kira_fault_handle(&s_fault, &f) == KIRA_FAULT_ACTION_RESTART);
    const kira_fault_domain_t *d = kira_fault_get_domain(&s_fault, 10U);
    assert(d != NULL && d->last_cr2 == 0xDEADBEEFULL && d->restart_count == 2U);

    f.vector = KIRA_EXC_GP;
    assert(kira_fault_handle(&s_fault, &f) == KIRA_FAULT_ACTION_QUARANTINE);
    assert(d->state == KIRA_DOMAIN_QUARANTINED);
    assert(s_fault.host_panics == 0ULL);

    /* Host Ring 0 fault escalates to host panic */
    f.domain_id = KIRA_FAULT_HOST_DOMAIN;
    f.from_guest_or_user = false;
    assert(kira_fault_handle(&s_fault, &f) == KIRA_FAULT_ACTION_PANIC);
    assert(s_fault.host_panics == 1ULL);
}

static void test_ept_2m_wx_overlap_mmio(void) {
    assert(kira_ept_init(&s_ept) == KIRA_EPT_OK);
    assert(s_ept.eptp != 0ULL);

    /* Reject W^X */
    assert(kira_ept_map_2m(&s_ept, 0x00200000ULL, 0x02000000ULL,
                           KIRA_EPT_PAGE_2M,
                           KIRA_EPT_PROT_R | KIRA_EPT_PROT_W | KIRA_EPT_PROT_X)
           == KIRA_EPT_ERR_WX);
    /* Reject unaligned */
    assert(kira_ept_map_2m(&s_ept, 0x00201000ULL, 0x02000000ULL,
                           KIRA_EPT_PAGE_2M, KIRA_EPT_PROT_R | KIRA_EPT_PROT_X)
           == KIRA_EPT_ERR_ALIGN);

    /* Map RX guest code and 4 MiB RW guest RAM */
    assert(kira_ept_map_2m(&s_ept, 0x00200000ULL, 0x02000000ULL,
                           KIRA_EPT_PAGE_2M, KIRA_EPT_PROT_R | KIRA_EPT_PROT_X) == KIRA_EPT_OK);
    assert(kira_ept_map_2m(&s_ept, 0x00400000ULL, 0x02200000ULL,
                           2ULL * KIRA_EPT_PAGE_2M,
                           KIRA_EPT_PROT_R | KIRA_EPT_PROT_W) == KIRA_EPT_OK);

    /* Reject overlapping GPA */
    assert(kira_ept_map_2m(&s_ept, 0x00800000ULL, 0x02600000ULL,
                           KIRA_EPT_PAGE_2M, KIRA_EPT_PROT_R | KIRA_EPT_PROT_W) == KIRA_EPT_OK);
    assert(kira_ept_map_2m(&s_ept, 0x00400000ULL, 0x02800000ULL,
                           KIRA_EPT_PAGE_2M, KIRA_EPT_PROT_R | KIRA_EPT_PROT_W)
           == KIRA_EPT_ERR_OVERLAP);

    /* Map MMIO trap */
    assert(kira_ept_map_mmio_trap(&s_ept, 0xFE000000ULL, KIRA_EPT_PAGE_2M) == KIRA_EPT_OK);

    uint64_t hpa = 0ULL, entry = 0ULL;
    bool is_mmio = false;
    assert(kira_ept_translate(&s_ept, 0x00200ABCULL, &hpa, &entry, &is_mmio) == KIRA_EPT_OK);
    assert(hpa == 0x02000ABCULL && !is_mmio);
    assert((entry & KIRA_EPT_EXEC) != 0ULL && (entry & KIRA_EPT_WRITE) == 0ULL);

    assert(kira_ept_translate(&s_ept, 0xFE000010ULL, &hpa, &entry, &is_mmio) == KIRA_EPT_OK);
    assert(is_mmio);

    assert(kira_ept_audit_wx(&s_ept) == KIRA_EPT_OK);
    assert(s_ept.invept_count >= 4ULL);
    assert(kira_ept_unmap_2m(&s_ept, 0x00800000ULL) == KIRA_EPT_OK);
}

static void test_type1_hv_and_vmexit_dispatch(void) {
    kira_fault_init(&s_fault);
    assert(kira_fault_register_domain(&s_fault, 20U, 2U) == 0);
    assert(kira_fault_register_domain(&s_fault, 21U, 2U) == 0);

    assert(kira_hv_init(&s_hv, &s_fault, &s_ept) == KIRA_HV_OK);

    uint32_t v0 = 99U, v1 = 99U;
    /* Unaligned RSP fails VMCS validation */
    assert(kira_hv_vcpu_create(&s_hv, 20U, 0x00200000ULL, 0x0040FFF8ULL, &v0) == KIRA_HV_OK);
    assert(kira_hv_vcpu_validate_vmcs(&s_hv, v0) == KIRA_HV_ERR_VMCS);
    assert(kira_hv_vcpu_destroy(&s_hv, v0) == KIRA_HV_OK);

    /* Properly aligned vCPUs */
    assert(kira_hv_vcpu_create(&s_hv, 20U, 0x00200000ULL, 0x0040FFF0ULL, &v0) == KIRA_HV_OK);
    assert(kira_hv_vcpu_validate_vmcs(&s_hv, v0) == KIRA_HV_OK);

    assert(kira_hv_vcpu_create(&s_hv, 21U, 0x00200000ULL, 0x0041FFF0ULL, &v1) == KIRA_HV_OK);
    assert(kira_hv_vcpu_validate_vmcs(&s_hv, v1) == KIRA_HV_OK);

    /* CPUID hypervisor leaf */
    s_hv.vcpus[v0].regs.rax = 0x40000000ULL;
    kira_vmexit_info_t ex = {0};
    ex.exit_reason = KIRA_VMEXIT_CPUID;
    ex.instruction_len = 2U;
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v0, &ex) == KIRA_HV_OK);
    assert(s_hv.vcpus[v0].regs.rbx == 0x6172694BULL); /* "Kira" */
    assert(s_hv.vcpus[v0].regs.rcx == 0x5648534FULL); /* "OSHV" */
    assert(s_hv.vcpus[v0].regs.rip == 0x00200002ULL);

    /* VMCALL serial putc + IO COM1 */
    kira_serial_test_reset();
    s_hv.vcpus[v0].regs.rax = KIRA_HC_SERIAL_PUTC;
    s_hv.vcpus[v0].regs.rdi = (uint64_t)'K';
    ex.exit_reason = KIRA_VMEXIT_VMCALL;
    ex.instruction_len = 3U;
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v0, &ex) == KIRA_HV_OK);

    s_hv.vcpus[v0].regs.rax = (uint64_t)'!';
    ex.exit_reason = KIRA_VMEXIT_IO;
    ex.exit_qualification = (0x3F8ULL << 16);
    ex.instruction_len = 1U;
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v0, &ex) == KIRA_HV_OK);

    char sbuf[32];
    kira_serial_test_read(sbuf, sizeof(sbuf));
    assert(strcmp(sbuf, "K!") == 0);

    /* Expected MMIO trap EPT violation handled cleanly */
    ex.exit_reason = KIRA_VMEXIT_EPT_VIOLATION;
    ex.guest_phys_addr = 0xFE000020ULL;
    ex.instruction_len = 4U;
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v0, &ex) == KIRA_HV_OK);

    /* Repeated unmapped EPT violations quarantine vCPU without host panic */
    ex.guest_phys_addr = 0x99000000ULL;
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v0, &ex) == KIRA_HV_OK);
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v0, &ex) == KIRA_HV_ERR_QUARANTINED);
    assert(s_hv.vcpus[v0].state == KIRA_VCPU_QUARANTINED);
    assert(s_fault.host_panics == 0ULL);

    /* Healthy sibling vCPU v1 continues and halts cleanly */
    ex.exit_reason = KIRA_VMEXIT_HLT;
    ex.instruction_len = 1U;
    assert(kira_hv_vcpu_handle_vmexit(&s_hv, v1, &ex) == KIRA_HV_OK);
    assert(s_hv.vcpus[v1].state == KIRA_VCPU_HALTED);

    assert(kira_hv_vcpu_destroy(&s_hv, v0) == KIRA_HV_OK);
    assert(kira_hv_vcpu_destroy(&s_hv, v1) == KIRA_HV_OK);
    kira_ept_destroy(&s_ept);
}

static void test_ksched_o1_caps_edf_quarantine(void) {
    kira_ksched_init(&s_sched);

    uint32_t t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    assert(kira_ksched_spawn(&s_sched, 1U, 10U, KIRA_CAP_VCPU_RUN, 500ULL, &t1) == KIRA_KSCHED_OK);
    assert(kira_ksched_spawn(&s_sched, 2U,  5U, KIRA_CAP_VCPU_RUN, 300ULL, &t2) == KIRA_KSCHED_OK);
    assert(kira_ksched_spawn(&s_sched, 2U,  5U, KIRA_CAP_VCPU_RUN | KIRA_CAP_IPC_SEND, 100ULL, &t3) == KIRA_KSCHED_OK);
    assert(kira_ksched_spawn(&s_sched, 3U, 20U, KIRA_CAP_ADMIN_SCHED, 50ULL, &t4) == KIRA_KSCHED_OK);

    /* Priority 5 with earliest deadline 100 (t3) wins */
    uint32_t picked = 0;
    assert(kira_ksched_pick_next(&s_sched, &picked) == KIRA_KSCHED_OK);
    assert(picked == t3);
    assert(kira_ksched_tick(&s_sched, 15ULL) == KIRA_KSCHED_OK);
    assert(kira_ksched_get_task(&s_sched, t3)->runtime_ticks == 15ULL);

    /* Capability gating */
    assert(kira_ksched_check_cap(&s_sched, t3, KIRA_CAP_VCPU_RUN) == KIRA_KSCHED_OK);
    assert(kira_ksched_check_cap(&s_sched, t3, KIRA_CAP_ADMIN_SCHED) == KIRA_KSCHED_ERR_CAP);
    assert(kira_ksched_check_cap(&s_sched, t4, KIRA_CAP_ADMIN_SCHED) == KIRA_KSCHED_OK);

    /* Quarantine domain 2 -> both t2 and t3 removed from runqueue and caps stripped */
    assert(kira_ksched_quarantine_domain(&s_sched, 2U) == 2);
    assert(kira_ksched_check_cap(&s_sched, t3, KIRA_CAP_VCPU_RUN) == KIRA_KSCHED_ERR_CAP);
    assert(kira_ksched_pick_next(&s_sched, &picked) == KIRA_KSCHED_OK);
    assert(picked == t1);

    assert(kira_ksched_despawn(&s_sched, t1) == KIRA_KSCHED_OK);
    assert(kira_ksched_despawn(&s_sched, t2) == KIRA_KSCHED_OK);
    assert(kira_ksched_despawn(&s_sched, t3) == KIRA_KSCHED_OK);
    assert(kira_ksched_despawn(&s_sched, t4) == KIRA_KSCHED_OK);
}

static void test_kmain_end_to_end(void) {
    kira_bootinfo_t info;
    memset(&info, 0, sizeof(info));
    info.magic = KIRA_BOOTINFO_MAGIC;
    info.abi_version = KIRA_BOOTINFO_ABI_VERSION;
    info.struct_size = (uint32_t)sizeof(kira_bootinfo_t);
    info.region_count = 1U;
    info.kernel_phys_base = 0x200000ULL;
    info.kernel_virt_base = 0xffffffff80000000ULL;

    kira_kmain(&info);
    char buf[512];
    kira_serial_test_read(buf, sizeof(buf));
    assert(strstr(buf, "[kira-kernel] core subsystems online (W^X verified") != NULL);
}

int main(void) {
    test_bootinfo_and_gdt_serial();
    test_pmm_and_vmm_2m_wx();
    test_idt_and_ring_minus1_fault_recovery();
    test_ept_2m_wx_overlap_mmio();
    test_type1_hv_and_vmexit_dispatch();
    test_ksched_o1_caps_edf_quarantine();
    test_kmain_end_to_end();
    printf("PASS: kira-kernel core contract-proof suite (7/7 suites: bootinfo, GDT/COM1, 2MiB PMM/VMM W^X, IDT Ring-1, 4-level EPT, Type-1 HV VM-exit, O(1) ksched, kmain)\n");
    return 0;
}
