/*
 * KiraOS Freestanding Type-1 Micro-Hypervisor Core
 * CPUID VMX/SVM capability probing, vCPU lifecycle, VMCS/VMCB validation,
 * and VM-exit dispatch (CPUID, HLT, IO, EPT_VIOLATION, VMCALL).
 */

#include "kira_hv.h"
#include "kira_bootinfo.h"

static void cpuid_query(uint32_t leaf, uint32_t subleaf,
                        uint32_t *eax, uint32_t *ebx,
                        uint32_t *ecx, uint32_t *edx) {
#if defined(__x86_64__)
    uint32_t a = 0U, b = 0U, c = 0U, d = 0U;
    __asm__ volatile ("cpuid"
                      : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                      : "a"(leaf), "c"(subleaf));
    if (eax != NULL) *eax = a;
    if (ebx != NULL) *ebx = b;
    if (ecx != NULL) *ecx = c;
    if (edx != NULL) *edx = d;
#else
    (void)leaf;
    (void)subleaf;
    if (eax != NULL) *eax = 0U;
    if (ebx != NULL) *ebx = 0U;
    if (ecx != NULL) *ecx = 0U;
    if (edx != NULL) *edx = 0U;
#endif
}

int kira_hv_probe_caps(kira_hv_caps_t *out_caps) {
    if (out_caps == NULL) {
        return KIRA_HV_ERR_INVAL;
    }
    out_caps->backend = KIRA_HV_BACKEND_NONE;
    out_caps->vmx_supported = false;
    out_caps->svm_supported = false;
    out_caps->ept_or_npt_supported = false;
    out_caps->unrestricted_guest = false;

    uint32_t eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;
    cpuid_query(1U, 0U, &eax, &ebx, &ecx, &edx);
    if ((ecx & (1U << 5)) != 0U) {
        out_caps->vmx_supported = true;
        out_caps->backend = KIRA_HV_BACKEND_VMX;
        out_caps->ept_or_npt_supported = true;
        out_caps->unrestricted_guest = true;
    }

    cpuid_query(0x80000000U, 0U, &eax, &ebx, &ecx, &edx);
    if (eax >= 0x80000001U) {
        cpuid_query(0x80000001U, 0U, &eax, &ebx, &ecx, &edx);
        if ((ecx & (1U << 2)) != 0U) {
            out_caps->svm_supported = true;
            if (out_caps->backend == KIRA_HV_BACKEND_NONE) {
                out_caps->backend = KIRA_HV_BACKEND_SVM;
                out_caps->ept_or_npt_supported = true;
            }
        }
    }
    return KIRA_HV_OK;
}

int kira_hv_init(kira_hv_t *hv, kira_fault_engine_t *fault_eng, kira_ept_ctx_t *ept) {
    if (hv == NULL || fault_eng == NULL || ept == NULL) {
        return KIRA_HV_ERR_INVAL;
    }
    (void)kira_hv_probe_caps(&hv->caps);
    hv->fault_engine = fault_eng;
    hv->ept_ctx = ept;
    for (uint32_t i = 0; i < KIRA_HV_MAX_VCPUS; i++) {
        hv->vcpus[i].vcpu_id = i;
        hv->vcpus[i].domain_id = 0U;
        hv->vcpus[i].state = KIRA_VCPU_UNUSED;
        hv->vcpus[i].eptp = 0ULL;
        hv->vcpus[i].vmexit_count = 0ULL;
        hv->vcpus[i].hypercall_count = 0ULL;
        hv->vcpus[i].vmcs_validated = false;
    }
    hv->initialized = true;
    return KIRA_HV_OK;
}

int kira_hv_vcpu_create(kira_hv_t *hv, uint32_t domain_id, uint64_t entry_rip,
                        uint64_t stack_rsp, uint32_t *out_vcpu_id) {
    if (hv == NULL || !hv->initialized || domain_id == 0U || out_vcpu_id == NULL) {
        return KIRA_HV_ERR_INVAL;
    }
    for (uint32_t i = 0; i < KIRA_HV_MAX_VCPUS; i++) {
        if (hv->vcpus[i].state == KIRA_VCPU_UNUSED) {
            kira_vcpu_t *v = &hv->vcpus[i];
            uint8_t *reg_bytes = (uint8_t *)&v->regs;
            for (size_t b = 0; b < sizeof(v->regs); b++) {
                reg_bytes[b] = 0U;
            }
            v->vcpu_id = i;
            v->domain_id = domain_id;
            v->state = KIRA_VCPU_CREATED;
            v->regs.rip = entry_rip;
            v->regs.rsp = stack_rsp;
            v->regs.rflags = 0x2ULL; /* Reserved bit 1 must be set */
            v->regs.cr0 = 0x80050033ULL; /* PE | MP | ET | NE | WP | PG */
            v->regs.cr4 = 0x00002020ULL; /* PAE | VMXE */
            v->eptp = hv->ept_ctx->eptp;
            v->vmexit_count = 0ULL;
            v->hypercall_count = 0ULL;
            v->vmcs_validated = false;
            *out_vcpu_id = i;
            return KIRA_HV_OK;
        }
    }
    return KIRA_HV_ERR_FULL;
}

int kira_hv_vcpu_validate_vmcs(kira_hv_t *hv, uint32_t vcpu_id) {
    if (hv == NULL || !hv->initialized || vcpu_id >= KIRA_HV_MAX_VCPUS) {
        return KIRA_HV_ERR_INVAL;
    }
    kira_vcpu_t *v = &hv->vcpus[vcpu_id];
    if (v->state == KIRA_VCPU_UNUSED || v->state == KIRA_VCPU_QUARANTINED) {
        return KIRA_HV_ERR_STATE;
    }
    /* Validate critical architectural VMCS/VMCB invariants */
    if ((v->regs.rflags & 0x2ULL) == 0ULL) {
        return KIRA_HV_ERR_VMCS;
    }
    if ((v->regs.rsp & 0xFULL) != 0ULL) {
        return KIRA_HV_ERR_VMCS;
    }
    if (v->eptp == 0ULL) {
        return KIRA_HV_ERR_VMCS;
    }
    if (kira_ept_audit_wx(hv->ept_ctx) != KIRA_EPT_OK) {
        return KIRA_HV_ERR_VMCS;
    }
    v->vmcs_validated = true;
    if (v->state == KIRA_VCPU_CREATED) {
        v->state = KIRA_VCPU_READY;
    }
    return KIRA_HV_OK;
}

int kira_hv_vcpu_handle_vmexit(kira_hv_t *hv, uint32_t vcpu_id,
                               const kira_vmexit_info_t *exit_info) {
    if (hv == NULL || !hv->initialized || vcpu_id >= KIRA_HV_MAX_VCPUS || exit_info == NULL) {
        return KIRA_HV_ERR_INVAL;
    }
    kira_vcpu_t *v = &hv->vcpus[vcpu_id];
    if (v->state == KIRA_VCPU_QUARANTINED) {
        return KIRA_HV_ERR_QUARANTINED;
    }
    if (!v->vmcs_validated || (v->state != KIRA_VCPU_READY && v->state != KIRA_VCPU_RUNNING)) {
        return KIRA_HV_ERR_STATE;
    }

    v->state = KIRA_VCPU_RUNNING;
    v->vmexit_count++;

    switch (exit_info->exit_reason) {
    case KIRA_VMEXIT_CPUID:
        /* Hypervisor signature leaf 0x40000000 ("KiraOSHV") */
        if ((uint32_t)v->regs.rax == 0x40000000U) {
            v->regs.rax = 0x40000001U;
            v->regs.rbx = 0x6172694BULL; /* "Kira" */
            v->regs.rcx = 0x5648534FULL; /* "OSHV" */
            v->regs.rdx = 0x00000001ULL;
        } else {
            v->regs.rax = 0ULL;
            v->regs.rbx = 0ULL;
            v->regs.rcx = 0ULL;
            v->regs.rdx = 0ULL;
        }
        v->regs.rip += exit_info->instruction_len;
        v->state = KIRA_VCPU_READY;
        return KIRA_HV_OK;

    case KIRA_VMEXIT_HLT:
        v->regs.rip += exit_info->instruction_len;
        v->state = KIRA_VCPU_HALTED;
        return KIRA_HV_OK;

    case KIRA_VMEXIT_IO:
        /* Emulate COM1 serial write (port 0x3F8) */
        if (((exit_info->exit_qualification >> 16) & 0xFFFFULL) == 0x3F8ULL) {
            kira_serial_putc((char)(v->regs.rax & 0xFFULL));
        }
        v->regs.rip += exit_info->instruction_len;
        v->state = KIRA_VCPU_READY;
        return KIRA_HV_OK;

    case KIRA_VMEXIT_VMCALL:
        v->hypercall_count++;
        if (v->regs.rax == KIRA_HC_SERIAL_PUTC) {
            kira_serial_putc((char)(v->regs.rdi & 0xFFULL));
            v->regs.rax = 0ULL;
        } else if (v->regs.rax == KIRA_HC_NOP || v->regs.rax == KIRA_HC_YIELD) {
            v->regs.rax = 0ULL;
        } else {
            v->regs.rax = (uint64_t)-1;
        }
        v->regs.rip += exit_info->instruction_len;
        v->state = KIRA_VCPU_READY;
        return KIRA_HV_OK;

    case KIRA_VMEXIT_EPT_VIOLATION: {
        bool is_mmio = false;
        int trc = kira_ept_translate(hv->ept_ctx, exit_info->guest_phys_addr,
                                     NULL, NULL, &is_mmio);
        if (trc == KIRA_EPT_OK && is_mmio) {
            /* Expected MMIO trap handled by virtual device layer */
            v->regs.rip += exit_info->instruction_len;
            v->state = KIRA_VCPU_READY;
            return KIRA_HV_OK;
        }
        /* Unmapped or W^X violation -> escalate to Ring -1 fault engine */
        kira_fault_frame_t ff;
        ff.vector = KIRA_EXC_PF;
        ff.domain_id = v->domain_id;
        ff.error_code = exit_info->exit_qualification;
        ff.rip = v->regs.rip;
        ff.cr2 = exit_info->guest_phys_addr;
        ff.rsp = v->regs.rsp;
        ff.from_guest_or_user = true;

        kira_fault_action_t act = kira_fault_handle(hv->fault_engine, &ff);
        if (act == KIRA_FAULT_ACTION_QUARANTINE) {
            v->state = KIRA_VCPU_QUARANTINED;
            return KIRA_HV_ERR_QUARANTINED;
        }
        v->state = KIRA_VCPU_READY;
        return KIRA_HV_OK;
    }

    default:
        return KIRA_HV_ERR_UNSUPPORTED;
    }
}

int kira_hv_vcpu_destroy(kira_hv_t *hv, uint32_t vcpu_id) {
    if (hv == NULL || !hv->initialized || vcpu_id >= KIRA_HV_MAX_VCPUS) {
        return KIRA_HV_ERR_INVAL;
    }
    if (hv->vcpus[vcpu_id].state == KIRA_VCPU_UNUSED) {
        return KIRA_HV_ERR_STATE;
    }
    hv->vcpus[vcpu_id].state = KIRA_VCPU_UNUSED;
    hv->vcpus[vcpu_id].domain_id = 0U;
    hv->vcpus[vcpu_id].vmcs_validated = false;
    hv->vcpus[vcpu_id].eptp = 0ULL;
    return KIRA_HV_OK;
}

const kira_vcpu_t *kira_hv_get_vcpu(const kira_hv_t *hv, uint32_t vcpu_id) {
    if (hv == NULL || !hv->initialized || vcpu_id >= KIRA_HV_MAX_VCPUS) {
        return NULL;
    }
    if (hv->vcpus[vcpu_id].state == KIRA_VCPU_UNUSED) {
        return NULL;
    }
    return &hv->vcpus[vcpu_id];
}
