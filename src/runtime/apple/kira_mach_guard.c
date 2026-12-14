#if !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "kira_mach_guard.h"

#include <limits.h>
#include <string.h>

/*
 * Kira-MachGuard implementation.
 * Pure ISO C11, 0 B static .bss, 0 B static .data, zero >=64 KiB stack frames,
 * strict fail-closed validation, 2 MiB MADV_HUGEPAGE policy/audit arenas,
 * W^X/VM_PROT/entitlement enforcement, and 0-float INT8 trap anomaly scoring.
 */

/*
 * Contract: port_table_valid
 *   requires:   table may be NULL
 *   ensures:    returns true iff table != NULL, magic matches
 *               KIRA_MG_PORT_TABLE_MAGIC, and active_count <= KIRA_MG_PORT_TABLE_MAX.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool port_table_valid(const kira_mg_port_table_t *table) {
    return table != NULL &&
           table->magic == KIRA_MG_PORT_TABLE_MAGIC &&
           table->active_count <= KIRA_MG_PORT_TABLE_MAX;
}

/*
 * Contract: next_generation_value
 *   requires:   table != NULL
 *   ensures:    returns a non-zero monotonic generation counter wrapping cleanly
 *               at UINT32_MAX -> 1 and advances table->next_generation.
 *   terminates: O(1)
 *   effects:    mutates table->next_generation
 */
static uint32_t next_generation_value(kira_mg_port_table_t *table) {
    uint32_t gen = table->next_generation;
    if (gen == 0U || gen == UINT32_MAX) {
        gen = 1U;
    }
    table->next_generation = (gen == UINT32_MAX) ? 1U : (gen + 1U);
    return gen;
}

/*
 * Contract: arena_header_ro
 *   requires:   arena may be NULL
 *   ensures:    returns a validated const pointer to the arena header if the
 *               arena is initialized and large enough, else NULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const kira_mg_arena_header_t *arena_header_ro(const kira_mg_arena_t *arena) {
    if (arena == NULL || arena->buf.ptr == NULL) {
        return NULL;
    }
    if (arena->usable_bytes < sizeof(kira_mg_arena_header_t)) {
        return NULL;
    }
    const kira_mg_arena_header_t *hdr =
        (const kira_mg_arena_header_t *)arena->buf.ptr;
    if (hdr->magic != KIRA_MG_ARENA_MAGIC ||
        hdr->version != KIRA_MG_ARENA_VERSION ||
        hdr->arena_bytes < sizeof(kira_mg_arena_header_t) ||
        hdr->audit_count > hdr->audit_capacity) {
        return NULL;
    }
    return hdr;
}

/*
 * Contract: arena_header_rw
 *   requires:   arena may be NULL
 *   ensures:    returns a validated mutable pointer to the arena header if the
 *               arena is initialized and valid, else NULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static kira_mg_arena_header_t *arena_header_rw(kira_mg_arena_t *arena) {
    if (arena_header_ro(arena) == NULL) {
        return NULL;
    }
    return (kira_mg_arena_header_t *)arena->buf.ptr;
}

/*
 * Contract: clamp_i32_to_u8_score
 *   requires:   none
 *   ensures:    clamps signed accumulator val to [0, KIRA_MG_ANOMALY_MAX_SCORE].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint8_t clamp_i32_to_u8_score(int32_t val) {
    if (val <= 0) {
        return 0U;
    }
    if (val >= (int32_t)KIRA_MG_ANOMALY_MAX_SCORE) {
        return (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
    }
    return (uint8_t)val;
}

/*
 * Contract: trap_is_priv_probe
 *   requires:   none
 *   ensures:    returns true iff trap_num is a high-risk privilege/VM/thread
 *               manipulation Mach trap.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool trap_is_priv_probe(int32_t trap_num) {
    switch (trap_num) {
        case KIRA_MG_TRAP_VM_ALLOCATE:
        case KIRA_MG_TRAP_VM_DEALLOCATE:
        case KIRA_MG_TRAP_VM_PROTECT:
        case KIRA_MG_TRAP_HOST_PRIV:
        case KIRA_MG_TRAP_TASK_NAME_FOR_PID:
        case KIRA_MG_TRAP_TASK_FOR_PID:
        case KIRA_MG_TRAP_PID_FOR_TASK:
        case KIRA_MG_TRAP_THREAD_GET_STATE:
        case KIRA_MG_TRAP_THREAD_SET_STATE:
            return true;
        default:
            return false;
    }
}

/*
 * Contract: kira_mach_guard_check_trap
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff trap_num is in the safe Mach trap
 *               allowlist; returns KIRA_MG_DENY_TRAP otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: kira_mach_guard_check_trap_entitled
 *   requires:   none
 *   ensures:    validates entitlements and caller_domain; allows base safe traps
 *               and gates task_for_pid/task_name_for_pid behind platform-binary
 *               plus SIP/SEP domain trust.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_trap_entitled(int32_t trap_num,
                                                      uint32_t entitlements,
                                                      uint32_t caller_domain) {
    if ((entitlements & ~KIRA_MG_ENT_ALL) != 0U) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    if (kira_mach_guard_check_trap(trap_num) == KIRA_MG_ALLOW) {
        return KIRA_MG_ALLOW;
    }

    if (trap_num == KIRA_MG_TRAP_TASK_FOR_PID ||
        trap_num == KIRA_MG_TRAP_TASK_NAME_FOR_PID) {
        bool trusted_domain =
            (caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U;
        bool has_platform = (entitlements & KIRA_MG_ENT_PLATFORM_BINARY) != 0U;
        if (trusted_domain && has_platform) {
            return KIRA_MG_ALLOW;
        }
        return KIRA_MG_DENY_ENTITLEMENT;
    }

    return KIRA_MG_DENY_TRAP;
}

/*
 * Contract: kira_mach_guard_check_bsd
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff bsd_num carries KIRA_MG_BSD_CLASS,
 *               1 <= nr <= KIRA_MG_BSD_MAX_NR, and nr is not a denied syscall.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: kira_mach_guard_check_port_rights
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff required_rights != 0, both masks are
 *               within KIRA_MPORT_RIGHT_ALL, and held_rights covers required_rights.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: kira_mach_guard_check_sud_pc
 *   requires:   host_region may be NULL
 *   ensures:    performs overflow-safe [start, end) check; returns KIRA_MG_ALLOW
 *               when pc is in host_region or selector_state == KIRA_MG_SUD_ALLOW;
 *               returns KIRA_MG_DENY_SUD_RANGE otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

    uintptr_t span = host_region->end - host_region->start;
    bool in_host_region = (pc >= host_region->start) &&
                          ((pc - host_region->start) < span);

    if (in_host_region) {
        return KIRA_MG_ALLOW;
    }

    if (host_region->selector_state == KIRA_MG_SUD_ALLOW) {
        return KIRA_MG_ALLOW;
    }

    return KIRA_MG_DENY_SUD_RANGE;
}

/*
 * Contract: kira_mach_guard_check_fairplay
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff cryptid == 0U; else KIRA_MG_DENY_FAIRPLAY.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_fairplay(uint32_t cryptid) {
    return (cryptid == 0U) ? KIRA_MG_ALLOW : KIRA_MG_DENY_FAIRPLAY;
}

/*
 * Contract: kira_mach_guard_authorize_ipc
 *   requires:   none
 *   ensures:    checks FairPlay, Mach trap allowlist, and port rights in order.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

/*
 * Contract: kira_mach_guard_check_sip_boundary
 *   requires:   none
 *   ensures:    fails closed on zero or unknown domain flags; enforces SEP
 *               unconditionally and SIP_SYSTEM when sip_enforced is true.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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

    if ((target_domain & KIRA_MG_DOMAIN_SEP_ENCLAVE) != 0U &&
        (caller_domain & KIRA_MG_DOMAIN_SEP_ENCLAVE) == 0U) {
        return KIRA_MG_DENY_VAULT_BOUNDARY;
    }

    if (sip_enforced &&
        (target_domain & KIRA_MG_DOMAIN_SIP_SYSTEM) != 0U &&
        (caller_domain & KIRA_MG_DOMAIN_SIP_SYSTEM) == 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    return KIRA_MG_ALLOW;
}

/*
 * Contract: kira_mach_guard_check_vault_boundary
 *   requires:   none
 *   ensures:    enforces Class A-D Data Protection rules across BFU/UNLOCKED/AFU;
 *               fails closed when shredded or given invalid inputs.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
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
            return (lock_state == KIRA_MG_VAULT_LOCK_UNLOCKED)
                       ? KIRA_MG_ALLOW
                       : KIRA_MG_DENY_VAULT_BOUNDARY;

        case KIRA_MG_VAULT_CLASS_B:
            if (lock_state == KIRA_MG_VAULT_LOCK_UNLOCKED) {
                return KIRA_MG_ALLOW;
            }
            if (lock_state == KIRA_MG_VAULT_LOCK_AFU && (is_write || is_already_open)) {
                return KIRA_MG_ALLOW;
            }
            return KIRA_MG_DENY_VAULT_BOUNDARY;

        case KIRA_MG_VAULT_CLASS_C:
            return (lock_state == KIRA_MG_VAULT_LOCK_UNLOCKED ||
                    lock_state == KIRA_MG_VAULT_LOCK_AFU)
                       ? KIRA_MG_ALLOW
                       : KIRA_MG_DENY_VAULT_BOUNDARY;

        case KIRA_MG_VAULT_CLASS_D:
            return KIRA_MG_ALLOW;

        default:
            return KIRA_MG_DENY_VAULT_BOUNDARY;
    }
}

/*
 * Contract: kira_mach_guard_check_vm_prot
 *   requires:   none
 *   ensures:    enforces strict W^X (never WRITE+EXECUTE simultaneously),
 *               validates known VM_PROT/entitlement/domain bits, enforces
 *               next_prot <= max_prot, and gates RW->RX / dynamic EXEC behind
 *               JIT, UNSIGNED_EXEC, or PLATFORM_BINARY entitlements.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_vm_prot(uint32_t cur_prot,
                                                uint32_t max_prot,
                                                uint32_t next_prot,
                                                uint32_t entitlements,
                                                uint32_t caller_domain) {
    if ((cur_prot & ~KIRA_MG_VM_PROT_ALL) != 0U ||
        (max_prot & ~KIRA_MG_VM_PROT_ALL) != 0U ||
        (next_prot & ~KIRA_MG_VM_PROT_ALL) != 0U) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }
    if ((entitlements & ~KIRA_MG_ENT_ALL) != 0U) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    uint32_t rwx_mask = KIRA_MG_VM_PROT_READ |
                        KIRA_MG_VM_PROT_WRITE |
                        KIRA_MG_VM_PROT_EXECUTE;
    uint32_t next_rwx = next_prot & rwx_mask;
    uint32_t max_rwx = max_prot & rwx_mask;

    if ((next_rwx & ~max_rwx) != 0U) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }

    /* Strict W^X: simultaneous WRITE + EXECUTE is never permitted */
    uint32_t wx_bits = KIRA_MG_VM_PROT_WRITE | KIRA_MG_VM_PROT_EXECUTE;
    if ((next_rwx & wx_bits) == wx_bits || (cur_prot & wx_bits) == wx_bits) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }

    /* W -> X transition requires JIT, UNSIGNED_EXEC, or PLATFORM_BINARY */
    bool w_to_x = ((cur_prot & KIRA_MG_VM_PROT_WRITE) != 0U) &&
                  ((next_rwx & KIRA_MG_VM_PROT_EXECUTE) != 0U);
    bool exec_entitled =
        (entitlements & (KIRA_MG_ENT_JIT |
                         KIRA_MG_ENT_UNSIGNED_EXEC |
                         KIRA_MG_ENT_PLATFORM_BINARY)) != 0U;

    if (w_to_x && !exec_entitled) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }

    /* Untrusted/sandboxed domains adding EXECUTE require explicit exec entitlement */
    bool adding_exec = ((cur_prot & KIRA_MG_VM_PROT_EXECUTE) == 0U) &&
                       ((next_rwx & KIRA_MG_VM_PROT_EXECUTE) != 0U);
    bool sandbox_or_user =
        (caller_domain & (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U;
    if (adding_exec && sandbox_or_user && !exec_entitled) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }

    return KIRA_MG_ALLOW;
}

/*
 * Contract: kira_mach_guard_port_table_init
 *   requires:   table != NULL
 *   ensures:    zeroes and initializes *table with KIRA_MG_PORT_TABLE_MAGIC;
 *               returns 0 on success or -1 if table == NULL.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    writes *table
 */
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

/*
 * Contract: kira_mach_guard_port_register
 *   requires:   valid initialized table, port_name != 0, valid rights/domains
 *   ensures:    registers port with monotonic generation; returns 0 on success,
 *               -1 invalid args, -2 table full, -3 duplicate active port.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates *table and optionally *out_generation
 */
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
            return -3;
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

/*
 * Contract: kira_mach_guard_port_validate
 *   requires:   valid initialized table
 *   ensures:    verifies generation, revocation, SIP/SEP boundary, UID, and
 *               rights; consumes SEND_ONCE on success.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    may clear SEND_ONCE and mark slot revoked in *table
 */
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

/*
 * Contract: kira_mach_guard_port_revoke
 *   requires:   valid initialized table, port_name != 0
 *   ensures:    revokes matching active slot; returns 0 on success, -1 invalid
 *               args, -2 not found.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates matching slot and active_count in *table
 */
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

/*
 * Contract: kira_mach_guard_port_revoke_domain
 *   requires:   valid initialized table, valid non-zero domain_mask
 *   ensures:    revokes all active slots matching domain_mask and returns count.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates matching slots and active_count in *table
 */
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

/*
 * Contract: kira_mach_guard_arena_init
 *   requires:   arena != NULL, (entitlement_mask & ~KIRA_MG_ENT_ALL) == 0
 *   ensures:    allocates >= 2 MiB (KIRA_HUGEPAGE_SIZE, no 4 MiB cap) arena via
 *               kira_huge_alloc and initializes policy/audit ring header.
 *   terminates: O(1)
 *   effects:    allocates HugePage-advised memory and initializes *arena
 */
int kira_mach_guard_arena_init(kira_mg_arena_t *arena,
                               size_t min_bytes,
                               uint32_t entitlement_mask,
                               bool sip_enforced) {
    if (arena == NULL || (entitlement_mask & ~KIRA_MG_ENT_ALL) != 0U) {
        return -1;
    }

    memset(arena, 0, sizeof(*arena));
    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE)
                           ? KIRA_HUGEPAGE_SIZE
                           : min_bytes;

    if (!kira_huge_alloc(req_bytes, true, &arena->buf)) {
        return -1;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, req_bytes)) {
        kira_huge_free(&arena->buf);
        return -1;
    }

    size_t actual_bytes = (arena->buf.mapped_len > 0U)
                              ? arena->buf.mapped_len
                              : req_bytes;
    if (actual_bytes <= sizeof(kira_mg_arena_header_t)) {
        kira_huge_free(&arena->buf);
        return -1;
    }

    size_t payload_bytes = actual_bytes - sizeof(kira_mg_arena_header_t);
    size_t cap_slots = payload_bytes / sizeof(kira_mg_audit_event_t);
    if (cap_slots == 0U) {
        kira_huge_free(&arena->buf);
        return -1;
    }
    if (cap_slots > (size_t)UINT32_MAX) {
        cap_slots = (size_t)UINT32_MAX;
    }

    kira_mg_arena_header_t *hdr = (kira_mg_arena_header_t *)arena->buf.ptr;
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = KIRA_MG_ARENA_MAGIC;
    hdr->version = KIRA_MG_ARENA_VERSION;
    hdr->entitlement_mask = entitlement_mask;
    hdr->sip_enforced = sip_enforced ? 1U : 0U;
    hdr->arena_bytes = (uint64_t)actual_bytes;
    hdr->audit_capacity = (uint32_t)cap_slots;
    hdr->audit_head = 0U;
    hdr->audit_count = 0U;

    arena->usable_bytes = (uint64_t)actual_bytes;
    return 0;
}

/*
 * Contract: kira_mach_guard_arena_destroy
 *   requires:   arena may be NULL
 *   ensures:    releases HugePage arena via kira_huge_free and zeroes *arena.
 *   terminates: O(1)
 *   effects:    unmaps/frees arena memory
 */
void kira_mach_guard_arena_destroy(kira_mg_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->buf);
    arena->usable_bytes = 0U;
}

/*
 * Contract: kira_mach_guard_arena_record_audit
 *   requires:   valid initialized arena
 *   ensures:    appends event to circular HugePage audit ring and updates
 *               monotonic counters; returns 0 on success or -1 if invalid.
 *   terminates: O(1)
 *   effects:    mutates arena header and ring slot
 */
int kira_mach_guard_arena_record_audit(kira_mg_arena_t *arena,
                                       uint32_t event_kind,
                                       int32_t code,
                                       kira_mg_verdict_t verdict,
                                       uint32_t caller_domain,
                                       uint8_t anomaly_score) {
    kira_mg_arena_header_t *hdr = arena_header_rw(arena);
    if (hdr == NULL || hdr->audit_capacity == 0U) {
        return -1;
    }

    uint8_t *base = (uint8_t *)arena->buf.ptr;
    kira_mg_audit_event_t *ring =
        (kira_mg_audit_event_t *)(base + sizeof(kira_mg_arena_header_t));

    uint32_t slot_idx = hdr->audit_head % hdr->audit_capacity;
    kira_mg_audit_event_t *ev = &ring[slot_idx];
    memset(ev, 0, sizeof(*ev));
    ev->seq_id = hdr->total_events + 1U;
    ev->event_kind = event_kind;
    ev->code = code;
    ev->verdict = (uint32_t)verdict;
    ev->caller_domain = caller_domain;
    ev->anomaly_score = anomaly_score;

    hdr->total_events++;
    if (verdict != KIRA_MG_ALLOW) {
        hdr->deny_events++;
    }
    if (verdict == KIRA_MG_DENY_WX_VIOLATION) {
        hdr->wx_violations++;
    }
    if (verdict == KIRA_MG_DENY_ANOMALY) {
        hdr->anomaly_alerts++;
    }

    hdr->audit_head = (slot_idx + 1U) % hdr->audit_capacity;
    if (hdr->audit_count < hdr->audit_capacity) {
        hdr->audit_count++;
    }
    return 0;
}

/*
 * Contract: kira_mach_guard_arena_audit_count
 *   requires:   arena may be NULL
 *   ensures:    returns number of retained audit entries (0 if invalid/NULL).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
uint32_t kira_mach_guard_arena_audit_count(const kira_mg_arena_t *arena) {
    const kira_mg_arena_header_t *hdr = arena_header_ro(arena);
    if (hdr == NULL) {
        return 0U;
    }
    return hdr->audit_count;
}

/*
 * Contract: kira_mach_guard_arena_get_audit
 *   requires:   valid arena, out_event != NULL, index < audit_count
 *   ensures:    copies indexed audit event (0 = oldest retained) into *out_event.
 *   terminates: O(1)
 *   effects:    writes *out_event
 */
int kira_mach_guard_arena_get_audit(const kira_mg_arena_t *arena,
                                    uint32_t index,
                                    kira_mg_audit_event_t *out_event) {
    const kira_mg_arena_header_t *hdr = arena_header_ro(arena);
    if (hdr == NULL || out_event == NULL || index >= hdr->audit_count ||
        hdr->audit_capacity == 0U) {
        return -1;
    }

    const uint8_t *base = (const uint8_t *)arena->buf.ptr;
    const kira_mg_audit_event_t *ring =
        (const kira_mg_audit_event_t *)(base + sizeof(kira_mg_arena_header_t));

    uint32_t start_idx = (hdr->audit_count < hdr->audit_capacity)
                             ? 0U
                             : hdr->audit_head;
    uint32_t phys_idx = (start_idx + index) % hdr->audit_capacity;
    *out_event = ring[phys_idx];
    return 0;
}

/*
 * Contract: kira_mach_guard_seq_init
 *   requires:   tracker != NULL
 *   ensures:    initializes 0-float INT8 trap-sequence tracker with threshold
 *               clamped to [1, KIRA_MG_ANOMALY_MAX_SCORE].
 *   terminates: O(KIRA_MG_SEQ_WINDOW)
 *   effects:    zeroes and initializes *tracker
 */
int kira_mach_guard_seq_init(kira_mg_seq_tracker_t *tracker, uint8_t threshold) {
    if (tracker == NULL) {
        return -1;
    }
    memset(tracker, 0, sizeof(*tracker));
    tracker->magic = KIRA_MG_SEQ_MAGIC;
    if (threshold == 0U) {
        tracker->threshold = (uint8_t)KIRA_MG_ANOMALY_DEFAULT_THR;
    } else if (threshold > (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE) {
        tracker->threshold = (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
    } else {
        tracker->threshold = threshold;
    }
    return 0;
}

/*
 * Contract: kira_mach_guard_seq_score_trap
 *   requires:   valid initialized tracker
 *   ensures:    computes 0-float INT8-quantized anomaly score in [0, 127] from
 *               denied-trap density, consecutive denials, privilege-probe
 *               transitions, and untrusted-domain multiplier; returns
 *               KIRA_MG_DENY_ANOMALY if score >= threshold, else trap verdict.
 *   terminates: O(KIRA_MG_SEQ_WINDOW)
 *   effects:    mutates *tracker and optionally *out_score
 */
kira_mg_verdict_t kira_mach_guard_seq_score_trap(kira_mg_seq_tracker_t *tracker,
                                                 int32_t trap_num,
                                                 uint32_t caller_domain,
                                                 uint8_t *out_score) {
    if (tracker == NULL || tracker->magic != KIRA_MG_SEQ_MAGIC) {
        if (out_score != NULL) {
            *out_score = (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return KIRA_MG_DENY_ANOMALY;
    }

    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        if (out_score != NULL) {
            *out_score = (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    kira_mg_verdict_t base_verdict = kira_mach_guard_check_trap(trap_num);
    int32_t prev_trap = 0;
    if (tracker->count > 0U) {
        uint8_t prev_idx = (tracker->head == 0U)
                               ? (uint8_t)(KIRA_MG_SEQ_WINDOW - 1U)
                               : (uint8_t)(tracker->head - 1U);
        prev_trap = tracker->window_traps[prev_idx];
    }

    tracker->window_traps[tracker->head] = trap_num;
    tracker->head = (uint8_t)((tracker->head + 1U) % KIRA_MG_SEQ_WINDOW);
    if (tracker->count < (uint8_t)KIRA_MG_SEQ_WINDOW) {
        tracker->count++;
    }
    tracker->total_probes++;

    if (base_verdict != KIRA_MG_ALLOW) {
        if (tracker->consecutive_denies < UINT32_MAX) {
            tracker->consecutive_denies++;
        }
    } else {
        tracker->consecutive_denies = 0U;
    }

    /* Count denied traps and privilege probes in sliding window (0-float INT8) */
    int32_t deny_in_win = 0;
    int32_t priv_in_win = 0;
    int32_t repeat_in_win = 0;
    for (uint8_t i = 0U; i < tracker->count; ++i) {
        int32_t wt = tracker->window_traps[i];
        if (kira_mach_guard_check_trap(wt) != KIRA_MG_ALLOW) {
            deny_in_win++;
        }
        if (trap_is_priv_probe(wt)) {
            priv_in_win++;
        }
        if (wt == trap_num && base_verdict != KIRA_MG_ALLOW) {
            repeat_in_win++;
        }
    }

    /* INT8 quantized weights (pure integer dot product, zero floating-point) */
    static const int8_t w_deny_density = 6;
    static const int8_t w_priv_probe   = 10;
    static const int8_t w_consec_deny  = 12;
    static const int8_t w_repeat_deny  = 5;
    static const int8_t w_esc_pair     = 24;
    static const int8_t w_untrusted    = 14;
    static const int8_t w_benign_decay = -4;

    int32_t consec_capped = (tracker->consecutive_denies > 8U)
                                ? 8
                                : (int32_t)tracker->consecutive_denies;
    int32_t esc_pair = ((prev_trap == KIRA_MG_TRAP_TASK_SELF ||
                         prev_trap == KIRA_MG_TRAP_HOST_SELF) &&
                        trap_is_priv_probe(trap_num))
                           ? 1
                           : 0;
    int32_t untrusted = ((caller_domain &
                          (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U &&
                         base_verdict != KIRA_MG_ALLOW)
                            ? 1
                            : 0;
    int32_t benign_bonus = (base_verdict == KIRA_MG_ALLOW) ? 1 : 0;

    int32_t acc = (int32_t)w_deny_density * deny_in_win +
                  (int32_t)w_priv_probe * priv_in_win +
                  (int32_t)w_consec_deny * consec_capped +
                  (int32_t)w_repeat_deny * repeat_in_win +
                  (int32_t)w_esc_pair * esc_pair +
                  (int32_t)w_untrusted * untrusted +
                  (int32_t)w_benign_decay * benign_bonus;

    uint8_t score = clamp_i32_to_u8_score(acc);
    tracker->last_score = score;
    if (out_score != NULL) {
        *out_score = score;
    }

    if (score >= tracker->threshold) {
        return KIRA_MG_DENY_ANOMALY;
    }
    return base_verdict;
}

/*
 * Contract: kira_mach_guard_selftest
 *   requires:   none
 *   ensures:    verifies all MachGuard subsystems (traps, BSD, port rights,
 *               SUD PC, FairPlay, IPC gate, SIP/SEP vault, W^X/VM_PROT,
 *               2 MiB HugePage arena, and 0-float INT8 anomaly scoring).
 *   terminates: O(1) bounded
 *   effects:    uses stack-local state and temporary 2 MiB HugePage arena
 */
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

    /* 9. W^X / VM_PROT & entitled trap enforcement */
    uint32_t rw = KIRA_MG_VM_PROT_READ | KIRA_MG_VM_PROT_WRITE;
    uint32_t rx = KIRA_MG_VM_PROT_READ | KIRA_MG_VM_PROT_EXECUTE;
    uint32_t rwx = rw | KIRA_MG_VM_PROT_EXECUTE;
    if (kira_mach_guard_check_vm_prot(rw, rwx, rwx, KIRA_MG_ENT_JIT,
                                      KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_WX_VIOLATION) {
        return -48;
    }
    if (kira_mach_guard_check_vm_prot(rw, rwx, rx, KIRA_MG_ENT_NONE,
                                      KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_ENTITLEMENT) {
        return -49;
    }
    if (kira_mach_guard_check_vm_prot(rw, rwx, rx, KIRA_MG_ENT_JIT,
                                      KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW) {
        return -50;
    }
    if (kira_mach_guard_check_trap_entitled(KIRA_MG_TRAP_TASK_FOR_PID,
                                            KIRA_MG_ENT_NONE,
                                            KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_ENTITLEMENT) {
        return -51;
    }
    if (kira_mach_guard_check_trap_entitled(KIRA_MG_TRAP_TASK_FOR_PID,
                                            KIRA_MG_ENT_PLATFORM_BINARY,
                                            KIRA_MG_DOMAIN_SIP_SYSTEM) != KIRA_MG_ALLOW) {
        return -52;
    }

    /* 10. 0-float INT8 trap-sequence anomaly scoring */
    kira_mg_seq_tracker_t seq;
    uint8_t score = 0U;
    if (kira_mach_guard_seq_init(&seq, KIRA_MG_ANOMALY_DEFAULT_THR) != 0) {
        return -53;
    }
    if (kira_mach_guard_seq_score_trap(&seq, KIRA_MG_TRAP_TASK_SELF,
                                       KIRA_MG_DOMAIN_APP_SANDBOX,
                                       &score) != KIRA_MG_ALLOW ||
        score >= KIRA_MG_ANOMALY_DEFAULT_THR) {
        return -54;
    }
    if (kira_mach_guard_seq_score_trap(&seq, KIRA_MG_TRAP_TASK_FOR_PID,
                                       KIRA_MG_DOMAIN_APP_SANDBOX,
                                       &score) != KIRA_MG_DENY_ANOMALY ||
        score < KIRA_MG_ANOMALY_DEFAULT_THR) {
        return -55;
    }

    /* 11. 2 MiB MADV_HUGEPAGE policy/audit arena (no 4 MiB cap) */
    kira_mg_arena_t arena;
    if (kira_mach_guard_arena_init(&arena, 0U, KIRA_MG_ENT_JIT, true) != 0) {
        return -56;
    }
    if (arena.usable_bytes < KIRA_HUGEPAGE_SIZE) {
        kira_mach_guard_arena_destroy(&arena);
        return -57;
    }
    if (kira_mach_guard_arena_record_audit(&arena, KIRA_MG_AUDIT_KIND_ANOMALY,
                                           KIRA_MG_TRAP_TASK_FOR_PID,
                                           KIRA_MG_DENY_ANOMALY,
                                           KIRA_MG_DOMAIN_APP_SANDBOX,
                                           score) != 0) {
        kira_mach_guard_arena_destroy(&arena);
        return -58;
    }
    kira_mg_audit_event_t ev;
    if (kira_mach_guard_arena_audit_count(&arena) != 1U ||
        kira_mach_guard_arena_get_audit(&arena, 0U, &ev) != 0 ||
        ev.verdict != (uint32_t)KIRA_MG_DENY_ANOMALY ||
        ev.anomaly_score != score) {
        kira_mach_guard_arena_destroy(&arena);
        return -59;
    }
    kira_mach_guard_arena_destroy(&arena);

    return 0;
}
