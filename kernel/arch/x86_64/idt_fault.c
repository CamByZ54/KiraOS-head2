/*
 * KiraOS x86-64 256-Entry IDT and Ring -1 Fault-Recovery Engine
 * Isolates, restarts, or quarantines faulting guest/user domains without host panic.
 */

#include "kira_fault.h"
#include "kira_bootinfo.h"

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint64_t base;
} kira_idtr_t;

static void kira_default_isr_stub(void) {
    /* Placeholder vector target address for IDT gate descriptors */
}

static void idt_set_gate(kira_idt_gate_t *gate, uint64_t handler_addr,
                         uint16_t selector, uint8_t ist, uint8_t type_attr) {
    gate->offset_low  = (uint16_t)(handler_addr & 0xFFFFU);
    gate->selector    = selector;
    gate->ist         = (uint8_t)(ist & 0x07U);
    gate->type_attr   = type_attr;
    gate->offset_mid  = (uint16_t)((handler_addr >> 16) & 0xFFFFU);
    gate->offset_high = (uint32_t)((handler_addr >> 32) & 0xFFFFFFFFU);
    gate->reserved    = 0U;
}

void kira_fault_init(kira_fault_engine_t *eng) {
    if (eng == NULL) {
        return;
    }
    uint64_t stub_addr = (uint64_t)(uintptr_t)&kira_default_isr_stub;
    for (uint32_t v = 0; v < KIRA_IDT_ENTRIES; v++) {
        uint8_t ist = (v == KIRA_EXC_DF) ? 1U : 0U; /* IST1 dedicated to #DF */
        idt_set_gate(&eng->idt[v], stub_addr, KIRA_GDT_KERNEL_CODE_SEL, ist, 0x8EU);
    }
    for (uint32_t i = 0; i < KIRA_FAULT_MAX_DOMAINS; i++) {
        eng->domains[i].domain_id = 0U;
        eng->domains[i].fault_count = 0U;
        eng->domains[i].restart_count = 0U;
        eng->domains[i].max_faults_before_quarantine = 0U;
        eng->domains[i].last_vector = 0U;
        eng->domains[i].last_cr2 = 0ULL;
        eng->domains[i].last_rip = 0ULL;
        eng->domains[i].state = KIRA_DOMAIN_HEALTHY;
        eng->domains[i].active = false;
    }
    eng->total_faults = 0ULL;
    eng->host_panics = 0ULL;
    eng->initialized = true;

#ifndef KIRA_KERNEL_HOST_TEST
    kira_idtr_t idtr;
    idtr.limit = (uint16_t)(sizeof(eng->idt) - 1U);
    idtr.base = (uint64_t)(uintptr_t)&eng->idt[0];
    __asm__ volatile ("lidt %0" : : "m"(idtr) : "memory");
#endif
}

int kira_fault_register_domain(kira_fault_engine_t *eng,
                               uint32_t domain_id,
                               uint32_t quarantine_threshold) {
    if (eng == NULL || !eng->initialized || domain_id == KIRA_FAULT_HOST_DOMAIN ||
        quarantine_threshold == 0U) {
        return -1;
    }
    for (uint32_t i = 0; i < KIRA_FAULT_MAX_DOMAINS; i++) {
        if (eng->domains[i].active && eng->domains[i].domain_id == domain_id) {
            return -2; /* Already registered */
        }
    }
    for (uint32_t i = 0; i < KIRA_FAULT_MAX_DOMAINS; i++) {
        if (!eng->domains[i].active) {
            eng->domains[i].domain_id = domain_id;
            eng->domains[i].fault_count = 0U;
            eng->domains[i].restart_count = 0U;
            eng->domains[i].max_faults_before_quarantine = quarantine_threshold;
            eng->domains[i].last_vector = 0U;
            eng->domains[i].last_cr2 = 0ULL;
            eng->domains[i].last_rip = 0ULL;
            eng->domains[i].state = KIRA_DOMAIN_HEALTHY;
            eng->domains[i].active = true;
            return 0;
        }
    }
    return -3;
}

static kira_fault_domain_t *find_domain_mut(kira_fault_engine_t *eng, uint32_t domain_id) {
    for (uint32_t i = 0; i < KIRA_FAULT_MAX_DOMAINS; i++) {
        if (eng->domains[i].active && eng->domains[i].domain_id == domain_id) {
            return &eng->domains[i];
        }
    }
    return NULL;
}

kira_fault_action_t kira_fault_handle(kira_fault_engine_t *eng,
                                      const kira_fault_frame_t *frame) {
    if (eng == NULL || !eng->initialized || frame == NULL) {
        return KIRA_FAULT_ACTION_PANIC;
    }
    eng->total_faults++;

    /* Uncontained Ring 0 host fault or #DF in host kernel -> panic */
    if (!frame->from_guest_or_user || frame->domain_id == KIRA_FAULT_HOST_DOMAIN ||
        frame->vector == KIRA_EXC_DF) {
        if (!frame->from_guest_or_user || frame->domain_id == KIRA_FAULT_HOST_DOMAIN) {
            eng->host_panics++;
            return KIRA_FAULT_ACTION_PANIC;
        }
    }

    kira_fault_domain_t *dom = find_domain_mut(eng, frame->domain_id);
    if (dom == NULL) {
        /* Unknown guest domain -> quarantine immediately, never panic host */
        return KIRA_FAULT_ACTION_QUARANTINE;
    }

    dom->fault_count++;
    dom->last_vector = frame->vector;
    dom->last_rip = frame->rip;
    if (frame->vector == KIRA_EXC_PF) {
        dom->last_cr2 = frame->cr2;
    }

    if (dom->state == KIRA_DOMAIN_QUARANTINED ||
        frame->vector == KIRA_EXC_DF ||
        dom->fault_count >= dom->max_faults_before_quarantine) {
        dom->state = KIRA_DOMAIN_QUARANTINED;
        return KIRA_FAULT_ACTION_QUARANTINE;
    }

    dom->restart_count++;
    dom->state = KIRA_DOMAIN_RESTARTED;
    return KIRA_FAULT_ACTION_RESTART;
}

const kira_fault_domain_t *kira_fault_get_domain(const kira_fault_engine_t *eng,
                                                 uint32_t domain_id) {
    if (eng == NULL || !eng->initialized) {
        return NULL;
    }
    for (uint32_t i = 0; i < KIRA_FAULT_MAX_DOMAINS; i++) {
        if (eng->domains[i].active && eng->domains[i].domain_id == domain_id) {
            return &eng->domains[i];
        }
    }
    return NULL;
}

const kira_idt_gate_t *kira_fault_get_idt_gate(const kira_fault_engine_t *eng,
                                               uint32_t vector) {
    if (eng == NULL || !eng->initialized || vector >= KIRA_IDT_ENTRIES) {
        return NULL;
    }
    return &eng->idt[vector];
}
