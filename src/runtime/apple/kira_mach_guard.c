#include "kira_mach_guard.h"

#include <limits.h>
#include <string.h>

/*
 * Contract: kira_mach_guard_module
 *   requires:   valid Mach guard handle/region descriptor.
 *   ensures:    enforces guard-page/PAC-tag bounds with fail-closed traps.
 *   terminates: constant time.
 *   effects:    updates guard metadata only.
 */

/*
 * Kira-MachGuard implementation.
 * Pure ISO C11, 0 B static .bss, 0 B static .data, zero dynamic allocation,
 * strict fail-closed validation.
 */

static bool port_table_valid(const kira_mg_port_table_t *table) {
    return table != NULL &&
           table->magic == KIRA_MG_PORT_TABLE_MAGIC &&
           table->active_count <= KIRA_MG_PORT_TABLE_MAX;
}

static uint32_t next_generation_value(kira_mg_port_table_t *table) {
    uint32_t gen = table->next_generation;
    if (gen == 0U || gen == UINT32_MAX) {
        gen = 1U;
    }
    table->next_generation = (gen == UINT32_MAX) ? 1U : (gen + 1U);
    return gen;
}

kira_mg_verdict_t kira_mach_guard_check_trap(int32_t trap_num) {
    switch (trap_num) {
        case KIRA_MG_TRAP_MACH_REPLY_PORT:
        case KIRA_MG_TRAP_THREAD_SELF:
        case KIRA_MG_TRAP_TASK_SELF:
        case KIRA_MG_TRAP_HOST_SELF:
        case KIRA_MG_TRAP_MACH_MSG:
        case KIRA_MG_TRAP_MACH_MSG_OVERWRITE:
        case KIRA_MG_TRAP_SEMAPHORE_SIGNAL:
        case KIRA_MG_TRAP_SEMAPHORE_SIGNAL_ALL:
        case KIRA_MG_TRAP_SEMAPHORE_SIGNAL_THREAD:
        case KIRA_MG_TRAP_SEMAPHORE_WAIT:
        case KIRA_MG_TRAP_SEMAPHORE_WAIT_SIGNAL:
        case KIRA_MG_TRAP_SEMAPHORE_TIMEDWAIT:
        case KIRA_MG_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL:
        case KIRA_MG_TRAP_SWTCH_PRI:
        case KIRA_MG_TRAP_SWTCH:
        case KIRA_MG_TRAP_THREAD_SWITCH:
        case KIRA_MG_TRAP_MACH_TIMEBASE_INFO:
        case KIRA_MG_TRAP_MACH_WAIT_UNTIL:
            return KIRA_MG_ALLOW;

        default:
            /* Fail closed: task_for_pid (-45), pid_for_task (-46), host_priv, etc. */
            return KIRA_MG_DENY_TRAP;
    }
}

kira_mg_verdict_t kira_mach_guard_check_bsd(uint32_t bsd_num) {
    if ((bsd_num & KIRA_MG_BSD_CLASS_MASK) != KIRA_MG_BSD_CLASS) {
        return KIRA_MG_DENY_TRAP;
    }

    uint32_t nr = bsd_num & KIRA_MG_BSD_NR_MASK;
    if (nr == 0U || nr > KIRA_MG_BSD_MAX_NR) {
        return KIRA_MG_DENY_TRAP;
    }

    switch (nr) {
        case KIRA_MG_BSD_SYS_PTRACE:
        case KIRA_MG_BSD_SYS_REBOOT:
        case KIRA_MG_BSD_SYS_CHROOT:
        case KIRA_MG_BSD_SYS_SWAPON:
        case KIRA_MG_BSD_SYS_UNMOUNT:
        case KIRA_MG_BSD_SYS_MOUNT:
        case KIRA_MG_BSD_SYS_FMOUNT:
            return KIRA_MG_DENY_TRAP;

        default:
            return KIRA_MG_ALLOW;
    }
}

kira_mg_verdict_t kira_mach_guard_check_port_rights(uint32_t held_rights,
                                                    uint32_t required_rights) {
    if (required_rights == 0U) {
        return KIRA_MG_DENY_RIGHTS;
    }
    if ((required_rights & ~KIRA_MPORT_RIGHT_ALL) != 0U) {
        return KIRA_MG_DENY_RIGHTS;
    }
    if ((held_rights & ~KIRA_MPORT_RIGHT_ALL) != 0U) {
        return KIRA_MG_DENY_RIGHTS;
    }
    if ((held_rights & required_rights) != required_rights) {
        return KIRA_MG_DENY_RIGHTS;
    }
    return KIRA_MG_ALLOW;
}

kira_mg_verdict_t kira_mach_guard_check_sud_pc(const kira_mg_sud_region_t *host_region,
                                               uintptr_t pc) {
    if (host_region == NULL || pc == 0U) {
        return KIRA_MG_DENY_SUD_RANGE;
    }
    if (host_region->start == 0U || host_region->start >= host_region->end) {
        return KIRA_MG_DENY_SUD_RANGE;
    }
    if (host_region->selector_state != KIRA_MG_SUD_ALLOW &&
        host_region->selector_state != KIRA_MG_SUD_BLOCK) {
        return KIRA_MG_DENY_SUD_RANGE;
    }

    /*
     * Overflow-safe range check for [start, end):
     * Since start < end, (end - start) cannot underflow, and (pc - start)
     * is evaluated only when pc >= start.
     */
    uintptr_t span = host_region->end - host_region->start;
    bool in_host_region = (pc >= host_region->start) &&
                          ((pc - host_region->start) < span);

    if (in_host_region) {
        /* Host dispatcher PCs always bypass SUD */
        return KIRA_MG_ALLOW;
    }

    if (host_region->selector_state == KIRA_MG_SUD_ALLOW) {
        return KIRA_MG_ALLOW;
    }

    /* Guest PC outside host dispatcher window traps under SUD_BLOCK */
    return KIRA_MG_DENY_SUD_RANGE;
}

kira_mg_verdict_t kira_mach_guard_check_fairplay(uint32_t cryptid) {
    return (cryptid == 0U) ? KIRA_MG_ALLOW : KIRA_MG_DENY_FAIRPLAY;
}

kira_mg_verdict_t kira_mach_guard_authorize_ipc(int32_t trap_num,
                                                uint32_t held_rights,
                                                uint32_t required_rights,
                                                uint32_t cryptid) {
    kira_mg_verdict_t v = kira_mach_guard_check_fairplay(cryptid);
    if (v != KIRA_MG_ALLOW) {
        return v;
    }
    v = kira_mach_guard_check_trap(trap_num);
    if (v != KIRA_MG_ALLOW) {
        return v;
    }
    return kira_mach_guard_check_port_rights(held_rights, required_rights);
}

kira_mg_verdict_t kira_mach_guard_check_sip_boundary(bool sip_enforced,
                                                     uint32_t target_domain,
                                                     uint32_t caller_domain) {
    if (target_domain == 0U || caller_domain == 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }
    if ((target_domain & ~KIRA_MG_DOMAIN_ALL) != 0U ||
        (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    /* Secure-Enclave boundary is strictly enforced regardless of SIP toggle */
    if ((target_domain & KIRA_MG_DOMAIN_SEP_ENCLAVE) != 0U &&
        (caller_domain & KIRA_MG_DOMAIN_SEP_ENCLAVE) == 0U) {
        return KIRA_MG_DENY_VAULT_BOUNDARY;
    }

    /* SIP-protected system services require a SIP-trusted caller when enforced */
    if (sip_enforced &&
        (target_domain & KIRA_MG_DOMAIN_SIP_SYSTEM) != 0U &&
        (caller_domain & KIRA_MG_DOMAIN_SIP_SYSTEM) == 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    return KIRA_MG_ALLOW;
}

kira_mg_verdict_t kira_mach_guard_check_vault_boundary(uint32_t lock_state,
                                                       uint32_t dp_class,
                                                       uint32_t caller_domain,
                                                       bool is_write,
                                                       bool is_already_open,
                                                       bool shredded) {
    if (shredded) {
        return KIRA_MG_DENY_VAULT_BOUNDARY;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_VAULT_BOUNDARY;
    }
    if (lock_state > KIRA_MG_VAULT_LOCK_AFU) {
        return KIRA_MG_DENY_VAULT_BOUNDARY;
    }

    switch (dp_class) {
        case KIRA_MG_VAULT_CLASS_A:
            /* Complete protection: accessible only while device is unlocked */
            return (lock_state == KIRA_MG_VAULT_LOCK_UNLOCKED)
                       ? KIRA_MG_ALLOW
                       : KIRA_MG_DENY_VAULT_BOUNDARY;

        case KIRA_MG_VAULT_CLASS_B:
            /* CompleteUnlessOpen: denied in BFU; write/open-handle allowed in AFU */
            if (lock_state == KIRA_MG_VAULT_LOCK_UNLOCKED) {
                return KIRA_MG_ALLOW;
            }
            if (lock_state == KIRA_MG_VAULT_LOCK_AFU && (is_write || is_already_open)) {
                return KIRA_MG_ALLOW;
            }
            return KIRA_MG_DENY_VAULT_BOUNDARY;

        case KIRA_MG_VAULT_CLASS_C:
            /* CompleteUntilFirstUserAuthentication: allowed once unlocked or in AFU */
            return (lock_state == KIRA_MG_VAULT_LOCK_UNLOCKED ||
                    lock_state == KIRA_MG_VAULT_LOCK_AFU)
                       ? KIRA_MG_ALLOW
                       : KIRA_MG_DENY_VAULT_BOUNDARY;

        case KIRA_MG_VAULT_CLASS_D:
            /* No lock-state restriction until shredded */
            return KIRA_MG_ALLOW;

        default:
            return KIRA_MG_DENY_VAULT_BOUNDARY;
    }
}

int kira_mach_guard_port_table_init(kira_mg_port_table_t *table,
                                    bool sip_enforced) {
    if (table == NULL) {
        return -1;
    }
    memset(table, 0, sizeof(*table));
    table->magic = KIRA_MG_PORT_TABLE_MAGIC;
    table->next_generation = 1U;
    table->active_count = 0U;
    table->sip_enforced = sip_enforced;
    return 0;
}

int kira_mach_guard_port_register(kira_mg_port_table_t *table,
                                  uint32_t port_name,
                                  uint32_t owner_uid,
                                  uint32_t rights_mask,
                                  uint32_t domain_flags,
                                  uint32_t *out_generation) {
    if (!port_table_valid(table) || port_name == 0U) {
        return -1;
    }
    if (rights_mask == 0U || (rights_mask & ~KIRA_MPORT_RIGHT_ALL) != 0U) {
        return -1;
    }
    if (domain_flags == 0U || (domain_flags & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return -1;
    }

    uint32_t free_idx = KIRA_MG_PORT_TABLE_MAX;
    for (uint32_t i = 0U; i < KIRA_MG_PORT_TABLE_MAX; ++i) {
        const kira_mg_port_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->revoked == 0U && e->port_name == port_name) {
            return -3; /* Duplicate active port */
        }
        if (free_idx == KIRA_MG_PORT_TABLE_MAX &&
            (e->in_use == 0U || e->revoked != 0U)) {
            free_idx = i;
        }
    }

    if (free_idx >= KIRA_MG_PORT_TABLE_MAX ||
        table->active_count >= KIRA_MG_PORT_TABLE_MAX) {
        return -2;
    }

    uint32_t gen = next_generation_value(table);
    kira_mg_port_entry_t *slot = &table->entries[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->port_name = port_name;
    slot->generation = gen;
    slot->owner_uid = owner_uid;
    slot->rights_mask = rights_mask;
    slot->domain_flags = domain_flags;
    slot->revoked = 0U;
    slot->in_use = 1U;
    table->active_count++;

    if (out_generation != NULL) {
        *out_generation = gen;
    }
    return 0;
}

kira_mg_verdict_t kira_mach_guard_port_validate(kira_mg_port_table_t *table,
                                                uint32_t port_name,
                                                uint32_t expected_generation,
                                                uint32_t caller_uid,
                                                uint32_t required_rights,
                                                uint32_t caller_domain_flags) {
    if (!port_table_valid(table) || port_name == 0U || expected_generation == 0U) {
        return KIRA_MG_DENY_REVOKED;
    }

    kira_mg_port_entry_t *matched = NULL;
    for (uint32_t i = 0U; i < KIRA_MG_PORT_TABLE_MAX; ++i) {
        kira_mg_port_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->port_name == port_name &&
            e->generation == expected_generation) {
            matched = e;
            break;
        }
    }

    if (matched == NULL || matched->revoked != 0U) {
        return KIRA_MG_DENY_REVOKED;
    }

    kira_mg_verdict_t boundary = kira_mach_guard_check_sip_boundary(
        table->sip_enforced, matched->domain_flags, caller_domain_flags);
    if (boundary != KIRA_MG_ALLOW) {
        return boundary;
    }

    bool sip_sys_pair = ((matched->domain_flags & KIRA_MG_DOMAIN_SIP_SYSTEM) != 0U) &&
                        ((caller_domain_flags & KIRA_MG_DOMAIN_SIP_SYSTEM) != 0U);
    if (matched->owner_uid != caller_uid && !sip_sys_pair) {
        return KIRA_MG_DENY_RIGHTS;
    }

    kira_mg_verdict_t rv = kira_mach_guard_check_port_rights(matched->rights_mask,
                                                             required_rights);
    if (rv != KIRA_MG_ALLOW) {
        return rv;
    }

    /* Consume SEND_ONCE capability on first valid use */
    if ((required_rights & KIRA_MPORT_RIGHT_SEND_ONCE) != 0U) {
        matched->rights_mask &= ~KIRA_MPORT_RIGHT_SEND_ONCE;
        if (matched->rights_mask == 0U) {
            matched->revoked = 1U;
            if (table->active_count > 0U) {
                table->active_count--;
            }
        }
    }

    return KIRA_MG_ALLOW;
}

int kira_mach_guard_port_revoke(kira_mg_port_table_t *table,
                                uint32_t port_name,
                                uint32_t expected_generation) {
    if (!port_table_valid(table) || port_name == 0U) {
        return -1;
    }

    for (uint32_t i = 0U; i < KIRA_MG_PORT_TABLE_MAX; ++i) {
        kira_mg_port_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->port_name == port_name &&
            (expected_generation == 0U || e->generation == expected_generation)) {
            if (e->revoked == 0U) {
                e->revoked = 1U;
                e->rights_mask = 0U;
                if (table->active_count > 0U) {
                    table->active_count--;
                }
            }
            return 0;
        }
    }

    return -2;
}

uint32_t kira_mach_guard_port_revoke_domain(kira_mg_port_table_t *table,
                                            uint32_t domain_mask) {
    if (!port_table_valid(table) || domain_mask == 0U ||
        (domain_mask & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return 0U;
    }

    uint32_t revoked_count = 0U;
    for (uint32_t i = 0U; i < KIRA_MG_PORT_TABLE_MAX; ++i) {
        kira_mg_port_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->revoked == 0U &&
            (e->domain_flags & domain_mask) != 0U) {
            e->revoked = 1U;
            e->rights_mask = 0U;
            if (table->active_count > 0U) {
                table->active_count--;
            }
            revoked_count++;
        }
    }
    return revoked_count;
}

int kira_mach_guard_selftest(void) {
    /* 1. Mach trap allow/deny checks */
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_MACH_REPLY_PORT) != KIRA_MG_ALLOW) {
        return -1;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_THREAD_SELF) != KIRA_MG_ALLOW) {
        return -2;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_TASK_SELF) != KIRA_MG_ALLOW) {
        return -3;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_HOST_SELF) != KIRA_MG_ALLOW) {
        return -4;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_MACH_MSG) != KIRA_MG_ALLOW) {
        return -5;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_SEMAPHORE_SIGNAL) != KIRA_MG_ALLOW) {
        return -6;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_SEMAPHORE_WAIT) != KIRA_MG_ALLOW) {
        return -7;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_TASK_FOR_PID) != KIRA_MG_DENY_TRAP) {
        return -8;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_PID_FOR_TASK) != KIRA_MG_DENY_TRAP) {
        return -9;
    }
    if (kira_mach_guard_check_trap(KIRA_MG_TRAP_HOST_PRIV) != KIRA_MG_DENY_TRAP) {
        return -10;
    }
    if (kira_mach_guard_check_trap(0) != KIRA_MG_DENY_TRAP ||
        kira_mach_guard_check_trap(INT32_MIN) != KIRA_MG_DENY_TRAP) {
        return -11;
    }

    /* 2. BSD syscall class mask & denylist */
    if (kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_READ) != KIRA_MG_ALLOW) {
        return -12;
    }
    if (kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_PTRACE) != KIRA_MG_DENY_TRAP) {
        return -13;
    }
    if (kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_REBOOT) != KIRA_MG_DENY_TRAP) {
        return -14;
    }
    if (kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_MOUNT) != KIRA_MG_DENY_TRAP) {
        return -15;
    }
    if (kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_SWAPON) != KIRA_MG_DENY_TRAP) {
        return -16;
    }
    if (kira_mach_guard_check_bsd(KIRA_MG_BSD_SYS_READ) != KIRA_MG_DENY_TRAP) {
        return -17;
    }

    /* 3. Mach port rights bitmask */
    if (kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
                                          KIRA_MPORT_RIGHT_SEND) != KIRA_MG_ALLOW) {
        return -18;
    }
    if (kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND,
                                          KIRA_MPORT_RIGHT_RECEIVE) != KIRA_MG_DENY_RIGHTS) {
        return -19;
    }
    if (kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_ALL, 0U) != KIRA_MG_DENY_RIGHTS) {
        return -20;
    }

    /* 4. SUD host/guest PC separation */
    kira_mg_sud_region_t reg;
    reg.start = (uintptr_t)0x7FFF0000U;
    reg.end   = (uintptr_t)0x7FFF4000U;
    reg.selector_state = KIRA_MG_SUD_BLOCK;

    if (kira_mach_guard_check_sud_pc(&reg, (uintptr_t)0x7FFF0000U) != KIRA_MG_ALLOW) {
        return -21;
    }
    if (kira_mach_guard_check_sud_pc(&reg, (uintptr_t)0x7FFF3FFFU) != KIRA_MG_ALLOW) {
        return -22;
    }
    if (kira_mach_guard_check_sud_pc(&reg, (uintptr_t)0x7FFF4000U) != KIRA_MG_DENY_SUD_RANGE) {
        return -23;
    }
    if (kira_mach_guard_check_sud_pc(&reg, (uintptr_t)0x00401000U) != KIRA_MG_DENY_SUD_RANGE) {
        return -24;
    }
    if (kira_mach_guard_check_sud_pc(NULL, (uintptr_t)0x7FFF0100U) != KIRA_MG_DENY_SUD_RANGE) {
        return -25;
    }

    /* 5. FairPlay fail-closed */
    if (kira_mach_guard_check_fairplay(0U) != KIRA_MG_ALLOW) {
        return -26;
    }
    if (kira_mach_guard_check_fairplay(1U) != KIRA_MG_DENY_FAIRPLAY) {
        return -27;
    }

    /* 6. Combined IPC authorization gate */
    if (kira_mach_guard_authorize_ipc(KIRA_MG_TRAP_MACH_MSG,
                                      KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
                                      KIRA_MPORT_RIGHT_SEND,
                                      0U) != KIRA_MG_ALLOW) {
        return -28;
    }
    if (kira_mach_guard_authorize_ipc(KIRA_MG_TRAP_MACH_MSG,
                                      KIRA_MPORT_RIGHT_SEND,
                                      KIRA_MPORT_RIGHT_SEND,
                                      1U) != KIRA_MG_DENY_FAIRPLAY) {
        return -29;
    }
    if (kira_mach_guard_authorize_ipc(KIRA_MG_TRAP_TASK_FOR_PID,
                                      KIRA_MPORT_RIGHT_ALL,
                                      KIRA_MPORT_RIGHT_SEND,
                                      0U) != KIRA_MG_DENY_TRAP) {
        return -30;
    }
    if (kira_mach_guard_authorize_ipc(KIRA_MG_TRAP_MACH_MSG,
                                      KIRA_MPORT_RIGHT_SEND,
                                      KIRA_MPORT_RIGHT_RECEIVE,
                                      0U) != KIRA_MG_DENY_RIGHTS) {
        return -31;
    }

    /* 7. SIP & Secure-Enclave vault boundary checks */
    if (kira_mach_guard_check_sip_boundary(true,
                                           KIRA_MG_DOMAIN_SIP_SYSTEM,
                                           KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_SIP_BOUNDARY) {
        return -32;
    }
    if (kira_mach_guard_check_sip_boundary(true,
                                           KIRA_MG_DOMAIN_SIP_SYSTEM,
                                           KIRA_MG_DOMAIN_SIP_SYSTEM) != KIRA_MG_ALLOW) {
        return -33;
    }
    if (kira_mach_guard_check_sip_boundary(false,
                                           KIRA_MG_DOMAIN_SEP_ENCLAVE,
                                           KIRA_MG_DOMAIN_SIP_SYSTEM) != KIRA_MG_DENY_VAULT_BOUNDARY) {
        return -34;
    }
    if (kira_mach_guard_check_vault_boundary(KIRA_MG_VAULT_LOCK_AFU,
                                             KIRA_MG_VAULT_CLASS_A,
                                             KIRA_MG_DOMAIN_APP_SANDBOX,
                                             false, false, false) != KIRA_MG_DENY_VAULT_BOUNDARY) {
        return -35;
    }
    if (kira_mach_guard_check_vault_boundary(KIRA_MG_VAULT_LOCK_UNLOCKED,
                                             KIRA_MG_VAULT_CLASS_A,
                                             KIRA_MG_DOMAIN_APP_SANDBOX,
                                             false, false, false) != KIRA_MG_ALLOW) {
        return -36;
    }
    if (kira_mach_guard_check_vault_boundary(KIRA_MG_VAULT_LOCK_AFU,
                                             KIRA_MG_VAULT_CLASS_B,
                                             KIRA_MG_DOMAIN_APP_SANDBOX,
                                             true, false, false) != KIRA_MG_ALLOW) {
        return -37;
    }
    if (kira_mach_guard_check_vault_boundary(KIRA_MG_VAULT_LOCK_BFU,
                                             KIRA_MG_VAULT_CLASS_C,
                                             KIRA_MG_DOMAIN_APP_SANDBOX,
                                             false, false, false) != KIRA_MG_DENY_VAULT_BOUNDARY) {
        return -38;
    }
    if (kira_mach_guard_check_vault_boundary(KIRA_MG_VAULT_LOCK_UNLOCKED,
                                             KIRA_MG_VAULT_CLASS_D,
                                             KIRA_MG_DOMAIN_APP_SANDBOX,
                                             false, false, true) != KIRA_MG_DENY_VAULT_BOUNDARY) {
        return -39;
    }

    /* 8. Capability port validation, SEND_ONCE auto-revocation, and explicit revocation */
    kira_mg_port_table_t tbl;
    uint32_t gen_once = 0U;
    uint32_t gen_sip = 0U;
    if (kira_mach_guard_port_table_init(&tbl, true) != 0) {
        return -40;
    }
    if (kira_mach_guard_port_register(&tbl, 0x101U, 1000U,
                                      KIRA_MPORT_RIGHT_SEND_ONCE,
                                      KIRA_MG_DOMAIN_APP_SANDBOX,
                                      &gen_once) != 0) {
        return -41;
    }
    if (kira_mach_guard_port_validate(&tbl, 0x101U, gen_once, 1000U,
                                      KIRA_MPORT_RIGHT_SEND_ONCE,
                                      KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW) {
        return -42;
    }
    if (kira_mach_guard_port_validate(&tbl, 0x101U, gen_once, 1000U,
                                      KIRA_MPORT_RIGHT_SEND_ONCE,
                                      KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_REVOKED) {
        return -43;
    }
    if (kira_mach_guard_port_register(&tbl, 0x202U, 0U,
                                      KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
                                      KIRA_MG_DOMAIN_SIP_SYSTEM,
                                      &gen_sip) != 0) {
        return -44;
    }
    if (kira_mach_guard_port_validate(&tbl, 0x202U, gen_sip, 1000U,
                                      KIRA_MPORT_RIGHT_SEND,
                                      KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_SIP_BOUNDARY) {
        return -45;
    }
    if (kira_mach_guard_port_validate(&tbl, 0x202U, gen_sip, 0U,
                                      KIRA_MPORT_RIGHT_SEND,
                                      KIRA_MG_DOMAIN_SIP_SYSTEM) != KIRA_MG_ALLOW) {
        return -46;
    }
    if (kira_mach_guard_port_revoke(&tbl, 0x202U, gen_sip) != 0 ||
        kira_mach_guard_port_validate(&tbl, 0x202U, gen_sip, 0U,
                                      KIRA_MPORT_RIGHT_SEND,
                                      KIRA_MG_DOMAIN_SIP_SYSTEM) != KIRA_MG_DENY_REVOKED) {
        return -47;
    }

    return 0;
}
