#ifndef KIRA_KERNEL_FAULT_H
#define KIRA_KERNEL_FAULT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define KIRA_IDT_ENTRIES         256U

/* Architectural x86-64 exception vectors */
#define KIRA_EXC_DE              0U   /* Divide Error */
#define KIRA_EXC_UD              6U   /* Invalid Opcode */
#define KIRA_EXC_DF              8U   /* Double Fault (IST1) */
#define KIRA_EXC_GP              13U  /* General Protection Fault */
#define KIRA_EXC_PF              14U  /* Page Fault (CR2) */

#define KIRA_FAULT_MAX_DOMAINS   16U
#define KIRA_FAULT_HOST_DOMAIN   0U

typedef enum {
    KIRA_DOMAIN_HEALTHY     = 0,
    KIRA_DOMAIN_RESTARTED   = 1,
    KIRA_DOMAIN_QUARANTINED = 2
} kira_domain_state_t;

typedef enum {
    KIRA_FAULT_ACTION_CONTINUE   = 0,
    KIRA_FAULT_ACTION_RESTART    = 1,
    KIRA_FAULT_ACTION_QUARANTINE = 2,
    KIRA_FAULT_ACTION_PANIC      = 3
} kira_fault_action_t;

typedef struct __attribute__((packed)) {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t reserved;
} kira_idt_gate_t;

_Static_assert(sizeof(kira_idt_gate_t) == 16U, "x86-64 IDT gate must be 16 bytes");

typedef struct {
    uint32_t vector;
    uint32_t domain_id;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cr2;
    uint64_t rsp;
    bool     from_guest_or_user;
} kira_fault_frame_t;

typedef struct {
    uint32_t            domain_id;
    uint32_t            fault_count;
    uint32_t            restart_count;
    uint32_t            max_faults_before_quarantine;
    uint32_t            last_vector;
    uint64_t            last_cr2;
    uint64_t            last_rip;
    kira_domain_state_t state;
    bool                active;
} kira_fault_domain_t;

typedef struct {
    kira_idt_gate_t     idt[KIRA_IDT_ENTRIES];
    kira_fault_domain_t domains[KIRA_FAULT_MAX_DOMAINS];
    uint64_t            total_faults;
    uint64_t            host_panics;
    bool                initialized;
} kira_fault_engine_t;

void                kira_fault_init(kira_fault_engine_t *eng);
int                 kira_fault_register_domain(kira_fault_engine_t *eng,
                                               uint32_t domain_id,
                                               uint32_t quarantine_threshold);
kira_fault_action_t kira_fault_handle(kira_fault_engine_t *eng,
                                      const kira_fault_frame_t *frame);
const kira_fault_domain_t *kira_fault_get_domain(const kira_fault_engine_t *eng,
                                                 uint32_t domain_id);
const kira_idt_gate_t     *kira_fault_get_idt_gate(const kira_fault_engine_t *eng,
                                                   uint32_t vector);

#endif /* KIRA_KERNEL_FAULT_H */
