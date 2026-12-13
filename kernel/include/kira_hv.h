#ifndef KIRA_KERNEL_HV_H
#define KIRA_KERNEL_HV_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "kira_ept.h"
#include "kira_fault.h"

#define KIRA_HV_MAX_VCPUS       8U

typedef enum {
    KIRA_HV_BACKEND_NONE = 0,
    KIRA_HV_BACKEND_VMX  = 1,
    KIRA_HV_BACKEND_SVM  = 2
} kira_hv_backend_t;

typedef enum {
    KIRA_VCPU_UNUSED      = 0,
    KIRA_VCPU_CREATED     = 1,
    KIRA_VCPU_READY       = 2,
    KIRA_VCPU_RUNNING     = 3,
    KIRA_VCPU_HALTED      = 4,
    KIRA_VCPU_QUARANTINED = 5
} kira_vcpu_state_t;

/* VM-exit reasons */
#define KIRA_VMEXIT_CPUID         10U
#define KIRA_VMEXIT_HLT           12U
#define KIRA_VMEXIT_VMCALL        18U
#define KIRA_VMEXIT_IO            30U
#define KIRA_VMEXIT_EPT_VIOLATION 48U

/* Hypercall numbers (VMCALL) */
#define KIRA_HC_NOP               0U
#define KIRA_HC_YIELD             1U
#define KIRA_HC_SERIAL_PUTC       2U

/* Error codes */
#define KIRA_HV_OK                 0
#define KIRA_HV_ERR_INVAL         -1
#define KIRA_HV_ERR_UNSUPPORTED   -2
#define KIRA_HV_ERR_FULL          -3
#define KIRA_HV_ERR_STATE         -4
#define KIRA_HV_ERR_VMCS          -5
#define KIRA_HV_ERR_QUARANTINED   -6

typedef struct {
    kira_hv_backend_t backend;
    bool              vmx_supported;
    bool              svm_supported;
    bool              ept_or_npt_supported;
    bool              unrestricted_guest;
} kira_hv_caps_t;

typedef struct {
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11;
    uint64_t rip, rflags, cr0, cr3, cr4;
} kira_vcpu_regs_t;

typedef struct {
    uint32_t exit_reason;
    uint64_t exit_qualification;
    uint64_t guest_phys_addr;
    uint32_t instruction_len;
} kira_vmexit_info_t;

typedef struct {
    uint32_t          vcpu_id;
    uint32_t          domain_id;
    kira_vcpu_state_t state;
    kira_vcpu_regs_t  regs;
    uint64_t          eptp;
    uint64_t          vmexit_count;
    uint64_t          hypercall_count;
    bool              vmcs_validated;
} kira_vcpu_t;

typedef struct {
    kira_hv_caps_t       caps;
    kira_vcpu_t          vcpus[KIRA_HV_MAX_VCPUS];
    kira_fault_engine_t *fault_engine;
    kira_ept_ctx_t      *ept_ctx;
    bool                 initialized;
} kira_hv_t;

int  kira_hv_probe_caps(kira_hv_caps_t *out_caps);
int  kira_hv_init(kira_hv_t *hv, kira_fault_engine_t *fault_eng, kira_ept_ctx_t *ept);
int  kira_hv_vcpu_create(kira_hv_t *hv, uint32_t domain_id, uint64_t entry_rip,
                         uint64_t stack_rsp, uint32_t *out_vcpu_id);
int  kira_hv_vcpu_validate_vmcs(kira_hv_t *hv, uint32_t vcpu_id);
int  kira_hv_vcpu_handle_vmexit(kira_hv_t *hv, uint32_t vcpu_id,
                                const kira_vmexit_info_t *exit_info);
int  kira_hv_vcpu_destroy(kira_hv_t *hv, uint32_t vcpu_id);
const kira_vcpu_t *kira_hv_get_vcpu(const kira_hv_t *hv, uint32_t vcpu_id);

#endif /* KIRA_KERNEL_HV_H */
