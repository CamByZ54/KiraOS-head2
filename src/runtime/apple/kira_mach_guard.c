#if !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "kira_mach_guard.h"

#include <limits.h>
#include <string.h>

/*
 * Kira-MachGuard implementation.
 * Pure ISO C11, 0 B static .bss, 0 B static .data, zero >=64 KiB stack frames,
 * strict fail-closed validation, 2 MiB+ MADV_HUGEPAGE policy/audit arenas,
 * Mach port/disposition/voucher/audit-token/OOL bounds, W^X/VM_PROT/segment/
 * PAC/hardened-runtime enforcement, anti-TOCTOU copy-in validation, and
 * 0-float INT8 trap anomaly scoring.
 */

/* Compile-time invariants: 2 MiB HugePage floor, INT8 anomaly ceiling, stack safety */
_Static_assert(KIRA_HUGEPAGE_SIZE == ((size_t)2U * 1024U * 1024U),
               "Kira-MachGuard requires 2 MiB HugePage arena floor");
_Static_assert(KIRA_MG_ANOMALY_MAX_SCORE == 127U,
               "0-float INT8 anomaly score ceiling must fit signed int8_t");
_Static_assert(sizeof(kira_mg_port_table_t) + sizeof(kira_mg_guarded_fd_table_t) +
               sizeof(kira_mg_seq_tracker_t) + sizeof(kira_mg_arena_t) < 65536U,
               "Combined guard tables must remain well below 64 KiB stack limit");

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
           table->next_generation != 0U &&
           table->active_count <= KIRA_MG_PORT_TABLE_MAX;
}

/*
 * Contract: mg_gen_u32_matches
 *   requires:   none
 *   ensures:    returns true iff expected != 0, presented != 0, and all 32 bits
 *               match using a branch-free volatile XOR comparison.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_gen_u32_matches(uint32_t expected, uint32_t presented) {
    if (expected == 0U || presented == 0U) {
        return false;
    }
    volatile uint32_t diff = expected ^ presented;
    return diff == 0U;
}

/*
 * Contract: mg_gen_u64_matches
 *   requires:   none
 *   ensures:    returns true iff expected != 0, presented != 0, and all 64 bits
 *               match using a branch-free volatile XOR comparison.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_gen_u64_matches(uint64_t expected, uint64_t presented) {
    if (expected == 0ULL || presented == 0ULL) {
        return false;
    }
    volatile uint64_t diff = expected ^ presented;
    return diff == 0ULL;
}

/*
 * Contract: mg_gen_u64_is_monotonic
 *   requires:   none
 *   ensures:    returns true iff next_gen is strictly greater than prev_gen and
 *               next_gen != 0, rejecting stale or replayed generations.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_gen_u64_is_monotonic(uint64_t prev_gen, uint64_t next_gen) {
    return (next_gen != 0ULL) && (next_gen > prev_gen);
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
    if (table == NULL) {
        return 1U;
    }
    uint32_t gen = table->next_generation;
    if (gen == 0U || gen == UINT32_MAX) {
        gen = 1U;
    }
    table->next_generation = (gen == UINT32_MAX) ? 1U : (gen + 1U);
    return gen;
}

/*
 * Contract: volatile_zero_bytes
 *   requires:   ptr may be NULL when len == 0
 *   ensures:    writes 0 to ptr[0..len-1] via volatile stores that cannot be
 *               elided by dead-store optimization.
 *   terminates: O(len)
 *   effects:    zeroes ptr[0..len-1]
 */
static void volatile_zero_bytes(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

/*
 * Contract: arena_header_ro
 *   requires:   arena may be NULL
 *   ensures:    returns a validated const pointer to the arena header if the
 *               arena is initialized, truss-valid, within mapped_len, and
 *               audit_capacity/head fit within usable_bytes, else NULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const kira_mg_arena_header_t *arena_header_ro(const kira_mg_arena_t *arena) {
    if (arena == NULL || arena->buf.ptr == NULL) {
        return NULL;
    }
    if (arena->usable_bytes < sizeof(kira_mg_arena_header_t) ||
        arena->usable_bytes > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    if (arena->buf.mapped_len > 0U &&
        arena->usable_bytes > (uint64_t)arena->buf.mapped_len) {
        return NULL;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, (size_t)arena->usable_bytes) ||
        !kira_huge_truss_range_valid(arena->buf.ptr, (size_t)arena->usable_bytes)) {
        return NULL;
    }
    const kira_mg_arena_header_t *hdr =
        (const kira_mg_arena_header_t *)arena->buf.ptr;
    if (hdr->magic != KIRA_MG_ARENA_MAGIC ||
        hdr->version != KIRA_MG_ARENA_VERSION ||
        (hdr->entitlement_mask & ~KIRA_MG_ENT_ALL) != 0U ||
        hdr->sip_enforced > 1U ||
        hdr->arena_bytes < sizeof(kira_mg_arena_header_t) ||
        hdr->arena_bytes > arena->usable_bytes ||
        hdr->audit_count > hdr->audit_capacity) {
        return NULL;
    }
    uint64_t payload_bytes = hdr->arena_bytes - (uint64_t)sizeof(kira_mg_arena_header_t);
    uint64_t max_slots = payload_bytes / (uint64_t)sizeof(kira_mg_audit_event_t);
    if ((uint64_t)hdr->audit_capacity > max_slots) {
        return NULL;
    }
    if (hdr->audit_capacity > 0U && hdr->audit_head >= hdr->audit_capacity) {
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
 * Contract: kira_mach_guard_check_port_disposition
 *   requires:   none
 *   ensures:    validates Mach IPC port disposition against held_rights;
 *               rejects COPY_RECEIVE and unknown dispositions fail-closed.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_port_disposition(uint32_t disposition,
                                                         uint32_t held_rights) {
    if ((held_rights & ~KIRA_MPORT_RIGHT_ALL) != 0U) {
        return KIRA_MG_DENY_RIGHTS;
    }

    uint32_t needed = 0U;
    switch (disposition) {
        case KIRA_MG_DISP_MOVE_RECEIVE:
        case KIRA_MG_DISP_MAKE_SEND:
        case KIRA_MG_DISP_MAKE_SEND_ONCE:
            needed = KIRA_MPORT_RIGHT_RECEIVE;
            break;

        case KIRA_MG_DISP_MOVE_SEND:
        case KIRA_MG_DISP_COPY_SEND:
            needed = KIRA_MPORT_RIGHT_SEND;
            break;

        case KIRA_MG_DISP_MOVE_SEND_ONCE:
            needed = KIRA_MPORT_RIGHT_SEND_ONCE;
            break;

        case KIRA_MG_DISP_COPY_RECEIVE:
        default:
            return KIRA_MG_DENY_RIGHTS;
    }

    return kira_mach_guard_check_port_rights(held_rights, needed);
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
 * Contract: kira_mach_guard_verify_audit_token
 *   requires:   token may be NULL (fails closed)
 *   ensures:    verifies Darwin audit_token_t fields (auid, euid, pid, asid,
 *               pidversion) against caller_domain and entitlements; rejects
 *               pidversion == 0, pid == 0 without SIP+PLATFORM_BINARY, and
 *               euid/pid mismatches.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_verify_audit_token(const kira_mg_audit_token_t *token,
                                                     uint32_t expected_euid,
                                                     uint32_t expected_pid,
                                                     uint32_t caller_domain,
                                                     uint32_t entitlements) {
    if (token == NULL) {
        return KIRA_MG_DENY_AUDIT_TOKEN;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }
    if ((entitlements & ~KIRA_MG_ENT_ALL) != 0U) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }

    uint32_t auid       = token->val[0];
    uint32_t euid       = token->val[1];
    uint32_t pid        = token->val[5];
    uint32_t asid       = token->val[6];
    uint32_t pidversion = token->val[7];

    if (pidversion == 0U) {
        return KIRA_MG_DENY_AUDIT_TOKEN;
    }

    bool sip_platform =
        ((caller_domain & KIRA_MG_DOMAIN_SIP_SYSTEM) != 0U) &&
        ((entitlements & KIRA_MG_ENT_PLATFORM_BINARY) != 0U);

    if (pid == 0U && !sip_platform) {
        return KIRA_MG_DENY_AUDIT_TOKEN;
    }
    if (expected_pid != 0U && pid != expected_pid) {
        return KIRA_MG_DENY_AUDIT_TOKEN;
    }
    if (euid != expected_euid && !sip_platform) {
        return KIRA_MG_DENY_AUDIT_TOKEN;
    }

    if ((caller_domain & (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U) {
        if (asid == 0U) {
            return KIRA_MG_DENY_AUDIT_TOKEN;
        }
        if ((caller_domain & KIRA_MG_DOMAIN_APP_SANDBOX) != 0U &&
            auid == UINT32_MAX) {
            return KIRA_MG_DENY_AUDIT_TOKEN;
        }
    }

    return KIRA_MG_ALLOW;
}

/*
 * Contract: kira_mach_guard_verify_voucher
 *   requires:   voucher may be NULL (fails closed)
 *   ensures:    verifies Mach voucher lifecycle state, non-zero handle and
 *               generation, bounded depth, cycle freedom, priority invariant,
 *               ownership/domain, and required_rights.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_verify_voucher(const kira_mg_voucher_desc_t *voucher,
                                                 uint32_t caller_pid,
                                                 uint32_t caller_domain,
                                                 uint32_t required_rights) {
    if (voucher == NULL) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }
    if (voucher->handle == 0U || voucher->generation == 0U) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->state != KIRA_MG_VOUCHER_ALIVE) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->depth > KIRA_MG_VOUCHER_MAX_DEPTH) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->depth == 0U && voucher->parent_handle != 0U) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->depth > 0U && voucher->parent_handle == 0U) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->parent_handle == voucher->handle) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->base_prio > KIRA_MG_VOUCHER_MAX_PRIO ||
        voucher->eff_prio > KIRA_MG_VOUCHER_MAX_PRIO ||
        voucher->eff_prio < voucher->base_prio) {
        return KIRA_MG_DENY_VOUCHER;
    }

    bool trusted_domain =
        (caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U;
    if ((voucher->owner_pid == 0U || caller_pid == 0U) && !trusted_domain) {
        return KIRA_MG_DENY_VOUCHER;
    }
    if (voucher->owner_pid != caller_pid && !trusted_domain) {
        return KIRA_MG_DENY_VOUCHER;
    }

    return kira_mach_guard_check_port_rights(voucher->rights, required_rights);
}

/*
 * Contract: kira_mach_guard_check_ool_desc
 *   requires:   ool may be NULL (fails closed), max_ool_bytes > 0
 *   ensures:    validates OOL address/size non-zero, overflow-safe [addr, addr+size),
 *               size <= max_ool_bytes, power-of-two/page alignment, valid copy
 *               strategy, and W^X / entitlement bounds on OOL protection.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_ool_desc(const kira_mg_ool_desc_t *ool,
                                                 size_t max_ool_bytes,
                                                 uint32_t entitlements,
                                                 uint32_t caller_domain) {
    if (ool == NULL || max_ool_bytes == 0U) {
        return KIRA_MG_DENY_OOL_BOUNDS;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }
    if ((entitlements & ~KIRA_MG_ENT_ALL) != 0U) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }

    if (ool->addr == 0U || ool->size == 0U || ool->size > max_ool_bytes) {
        return KIRA_MG_DENY_OOL_BOUNDS;
    }
    if (ool->size > (size_t)(UINTPTR_MAX - ool->addr)) {
        return KIRA_MG_DENY_OOL_BOUNDS;
    }
    if (ool->copy_strategy > KIRA_MG_OOL_COPY_ALLOCATE) {
        return KIRA_MG_DENY_OOL_BOUNDS;
    }

    size_t eff_align = (ool->alignment == 0U) ? 1U : ool->alignment;
    if (!kira_huge_truss_is_pow2(eff_align)) {
        return KIRA_MG_DENY_OOL_BOUNDS;
    }
    if (ool->copy_strategy == KIRA_MG_OOL_COPY_VIRTUAL &&
        eff_align < KIRA_MG_OOL_PAGE_SIZE) {
        eff_align = KIRA_MG_OOL_PAGE_SIZE;
    }
    if ((ool->addr & (uintptr_t)(eff_align - 1U)) != 0U) {
        return KIRA_MG_DENY_OOL_BOUNDS;
    }

    if ((ool->protection & ~KIRA_MG_VM_PROT_ALL) != 0U) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }
    uint32_t wx_bits = KIRA_MG_VM_PROT_WRITE | KIRA_MG_VM_PROT_EXECUTE;
    if ((ool->protection & wx_bits) == wx_bits) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }
    if ((ool->protection & KIRA_MG_VM_PROT_EXECUTE) != 0U) {
        bool sandbox_or_user =
            (caller_domain & (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U;
        bool exec_entitled =
            (entitlements & (KIRA_MG_ENT_JIT |
                             KIRA_MG_ENT_UNSIGNED_EXEC |
                             KIRA_MG_ENT_PLATFORM_BINARY)) != 0U;
        if (sandbox_or_user && !exec_entitled) {
            return KIRA_MG_DENY_ENTITLEMENT;
        }
    }

    return KIRA_MG_ALLOW;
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
 * Contract: kira_mach_guard_check_segment_wx
 *   requires:   seg may be NULL (fails closed)
 *   ensures:    enforces page alignment, overflow-safe [vmaddr, vmaddr+vmsize),
 *               strict W^X on initprot/maxprot, non-writable code segments, and
 *               non-executable data segments.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_segment_wx(const kira_mg_segment_desc_t *seg,
                                                   uint32_t entitlements,
                                                   uint32_t caller_domain) {
    if (seg == NULL) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }
    if (seg->vmaddr == 0U || seg->vmsize == 0U ||
        seg->vmsize > (size_t)(UINTPTR_MAX - seg->vmaddr)) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }
    if ((seg->vmaddr & (uintptr_t)(KIRA_MG_OOL_PAGE_SIZE - 1U)) != 0U ||
        (seg->vmsize & (size_t)(KIRA_MG_OOL_PAGE_SIZE - 1U)) != 0U) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }

    kira_mg_verdict_t pv = kira_mach_guard_check_vm_prot(
        seg->initprot, seg->maxprot, seg->initprot, entitlements, caller_domain);
    if (pv != KIRA_MG_ALLOW) {
        return pv;
    }

    uint32_t wx_bits = KIRA_MG_VM_PROT_WRITE | KIRA_MG_VM_PROT_EXECUTE;
    if ((seg->maxprot & wx_bits) == wx_bits &&
        (entitlements & KIRA_MG_ENT_JIT) == 0U) {
        return KIRA_MG_DENY_WX_VIOLATION;
    }

    if (seg->is_code_segment) {
        if ((seg->initprot & KIRA_MG_VM_PROT_WRITE) != 0U) {
            return KIRA_MG_DENY_WX_VIOLATION;
        }
        if ((seg->initprot & (KIRA_MG_VM_PROT_READ | KIRA_MG_VM_PROT_EXECUTE)) !=
            (KIRA_MG_VM_PROT_READ | KIRA_MG_VM_PROT_EXECUTE)) {
            return KIRA_MG_DENY_WX_VIOLATION;
        }
        if ((seg->maxprot & KIRA_MG_VM_PROT_WRITE) != 0U &&
            (entitlements & KIRA_MG_ENT_JIT) == 0U) {
            return KIRA_MG_DENY_WX_VIOLATION;
        }
    } else {
        if ((seg->initprot & KIRA_MG_VM_PROT_EXECUTE) != 0U) {
            return KIRA_MG_DENY_WX_VIOLATION;
        }
    }

    return KIRA_MG_ALLOW;
}

/*
 * Contract: kira_mach_guard_check_pac_and_hardened_runtime
 *   requires:   none
 *   ensures:    enforces Hardened Runtime flags (blocks DYLIB_ENV,
 *               UNSIGNED_EXEC under LIBRARY_VALIDATION, and JIT under
 *               DISABLE_EXEC_MEM) and validates ARM64e PAC signature bits
 *               and context tag when KIRA_MG_HR_PAC_ARM64E is set.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_pac_and_hardened_runtime(uint64_t signed_ptr,
                                                                 uint64_t expected_ctx_tag,
                                                                 uint32_t hr_flags,
                                                                 uint32_t entitlements,
                                                                 uint32_t caller_domain) {
    if ((hr_flags & ~KIRA_MG_HR_ALL) != 0U) {
        return KIRA_MG_DENY_HARDENED_RT;
    }
    if ((entitlements & ~KIRA_MG_ENT_ALL) != 0U) {
        return KIRA_MG_DENY_ENTITLEMENT;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    bool hardened =
        (hr_flags & (KIRA_MG_HR_HARDENED_RUNTIME | KIRA_MG_HR_RESTRICT)) != 0U;

    if (hardened) {
        if ((entitlements & KIRA_MG_ENT_DYLIB_ENV) != 0U) {
            bool allow_env =
                ((hr_flags & KIRA_MG_HR_ALLOW_DYLD_ENV) != 0U) &&
                ((caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM |
                                   KIRA_MG_DOMAIN_APP_SANDBOX)) == 0U);
            if (!allow_env) {
                return KIRA_MG_DENY_HARDENED_RT;
            }
        }
        if ((hr_flags & KIRA_MG_HR_LIBRARY_VALIDATION) != 0U &&
            (entitlements & KIRA_MG_ENT_UNSIGNED_EXEC) != 0U) {
            return KIRA_MG_DENY_HARDENED_RT;
        }
        if ((hr_flags & KIRA_MG_HR_DISABLE_EXEC_MEM) != 0U &&
            (entitlements & KIRA_MG_ENT_JIT) != 0U) {
            return KIRA_MG_DENY_HARDENED_RT;
        }
    }

    if ((hr_flags & KIRA_MG_HR_PAC_ARM64E) != 0U) {
        if (signed_ptr == 0U) {
            return KIRA_MG_DENY_PAC_AUTH;
        }
        uint64_t va_low = signed_ptr & 0x0000FFFFFFFFFFFFULL;
        if (va_low == 0U) {
            return KIRA_MG_DENY_PAC_AUTH;
        }
        /* Upper PAC auth bits [63:48] excluding bit 55 (VA/canonical selector) */
        uint16_t pac_bits = (uint16_t)((signed_ptr >> 48) & 0xFF7FU);
        if (pac_bits == 0U) {
            return KIRA_MG_DENY_PAC_AUTH;
        }
        if (expected_ctx_tag != 0U) {
            if ((expected_ctx_tag & ~0xFF7FULL) != 0ULL) {
                return KIRA_MG_DENY_PAC_AUTH;
            }
            uint16_t exp_bits = (uint16_t)(expected_ctx_tag & 0xFF7FULL);
            if (pac_bits != exp_bits) {
                return KIRA_MG_DENY_PAC_AUTH;
            }
        }
    }

    return KIRA_MG_ALLOW;
}

/*
 * Contract: kira_mach_guard_copyin_validate
 *   requires:   user_src != NULL, kernel_dst != NULL, 0 < len <= max_len,
 *               disjoint [user_src, user_src+len) and [kernel_dst, kernel_dst+len)
 *   ensures:    performs single-pass anti-TOCTOU volatile copy-in from user_src
 *               to kernel_dst and validates magic/version solely from kernel_dst;
 *               zeroes kernel_dst on any validation failure.
 *   terminates: O(len)
 *   effects:    writes kernel_dst[0..len-1]
 */
kira_mg_verdict_t kira_mach_guard_copyin_validate(const void *user_src,
                                                  void *kernel_dst,
                                                  size_t len,
                                                  size_t max_len,
                                                  uint32_t expected_magic,
                                                  size_t magic_offset,
                                                  uint32_t expected_version,
                                                  size_t version_offset) {
    if (user_src == NULL || kernel_dst == NULL || len == 0U || max_len == 0U ||
        len > max_len || user_src == kernel_dst) {
        return KIRA_MG_DENY_TOCTOU;
    }
    if (!kira_huge_truss_range_valid(user_src, len) ||
        !kira_huge_truss_range_valid(kernel_dst, len)) {
        return KIRA_MG_DENY_TOCTOU;
    }

    uintptr_t src_addr = (uintptr_t)user_src;
    uintptr_t dst_addr = (uintptr_t)kernel_dst;
    bool disjoint = (src_addr < dst_addr && (dst_addr - src_addr) >= len) ||
                    (dst_addr < src_addr && (src_addr - dst_addr) >= len);
    if (!disjoint) {
        return KIRA_MG_DENY_TOCTOU;
    }

    if (expected_magic != 0U &&
        (len < sizeof(uint32_t) || magic_offset > len - sizeof(uint32_t))) {
        return KIRA_MG_DENY_TOCTOU;
    }
    if (expected_version != 0U &&
        (len < sizeof(uint32_t) || version_offset > len - sizeof(uint32_t))) {
        return KIRA_MG_DENY_TOCTOU;
    }

    /* Single-pass volatile copy-in prevents compiler double-fetch on user_src */
    const volatile uint8_t *vsrc = (const volatile uint8_t *)user_src;
    uint8_t *dst = (uint8_t *)kernel_dst;
    for (size_t i = 0U; i < len; ++i) {
        dst[i] = vsrc[i];
    }

    if (expected_magic != 0U) {
        uint32_t got_magic = 0U;
        memcpy(&got_magic, dst + magic_offset, sizeof(uint32_t));
        if (got_magic != expected_magic) {
            volatile_zero_bytes(dst, len);
            return KIRA_MG_DENY_TOCTOU;
        }
    }

    if (expected_version != 0U) {
        uint32_t got_version = 0U;
        memcpy(&got_version, dst + version_offset, sizeof(uint32_t));
        if (got_version != expected_version) {
            volatile_zero_bytes(dst, len);
            return KIRA_MG_DENY_TOCTOU;
        }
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
        bool gen_ok = mg_gen_u32_matches(e->generation, expected_generation);
        if (e->in_use != 0U && e->port_name == port_name && gen_ok) {
            matched = e;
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
 *   ensures:    revokes matching active slot (using constant-time generation
 *               comparison when expected_generation != 0); returns 0 on success,
 *               -1 invalid args, -2 not found.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates matching slot and active_count in *table
 */
int kira_mach_guard_port_revoke(kira_mg_port_table_t *table,
                                uint32_t port_name,
                                uint32_t expected_generation) {
    if (!port_table_valid(table) || port_name == 0U) {
        return -1;
    }

    bool found_revoked = false;
    for (uint32_t i = 0U; i < KIRA_MG_PORT_TABLE_MAX; ++i) {
        kira_mg_port_entry_t *e = &table->entries[i];
        bool gen_match = (expected_generation == 0U) ||
                         mg_gen_u32_matches(e->generation, expected_generation);
        if (e->in_use != 0U && e->port_name == port_name && gen_match) {
            if (e->revoked == 0U) {
                e->revoked = 1U;
                e->rights_mask = 0U;
                if (table->active_count > 0U) {
                    table->active_count--;
                }
                return 0;
            }
            found_revoked = true;
        }
    }

    return found_revoked ? 0 : -2;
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

    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf)) {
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
 *   ensures:    zeroes active arena metadata/backing (via volatile wipe and
 *               MADV_DONTNEED for mapped arenas), releases HugePage arena via
 *               kira_huge_free, and zeroes *arena.
 *   terminates: O(1) for mapped arenas, O(usable_bytes) for heap fallback
 *   effects:    zeroes and unmaps/frees arena memory
 */
void kira_mach_guard_arena_destroy(kira_mg_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->buf.ptr != NULL) {
        if (arena->buf.mapped_len > 0U) {
            if (arena->buf.mapped_len >= sizeof(kira_mg_arena_header_t)) {
                volatile_zero_bytes(arena->buf.ptr, sizeof(kira_mg_arena_header_t));
            }
            (void)kira_huge_dontneed(arena->buf.ptr, arena->buf.mapped_len);
        } else if (arena->usable_bytes > 0U &&
                   arena->usable_bytes <= (uint64_t)SIZE_MAX) {
            volatile_zero_bytes(arena->buf.ptr, (size_t)arena->usable_bytes);
        }
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_mach_guard_arena_record_audit
 *   requires:   valid initialized arena
 *   ensures:    appends event to circular HugePage audit ring and updates
 *               saturating monotonic counters; returns 0 on success or -1 if invalid.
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
    ev->seq_id = (hdr->total_events < UINT64_MAX) ? (hdr->total_events + 1U) : UINT64_MAX;
    ev->event_kind = event_kind;
    ev->code = code;
    ev->verdict = (uint32_t)verdict;
    ev->caller_domain = caller_domain;
    ev->anomaly_score = (anomaly_score > (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE)
                            ? (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE
                            : anomaly_score;

    if (hdr->total_events < UINT64_MAX) {
        hdr->total_events++;
    }
    if (verdict != KIRA_MG_ALLOW && hdr->deny_events < UINT64_MAX) {
        hdr->deny_events++;
    }
    if (verdict == KIRA_MG_DENY_WX_VIOLATION && hdr->wx_violations < UINT64_MAX) {
        hdr->wx_violations++;
    }
    if (verdict == KIRA_MG_DENY_ANOMALY && hdr->anomaly_alerts < UINT64_MAX) {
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
 *   ensures:    copies indexed audit event (0 = oldest retained) into *out_event
 *               using overflow-safe 64-bit ring index arithmetic.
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
    uint32_t phys_idx = (uint32_t)(((uint64_t)start_idx + (uint64_t)index) %
                                   (uint64_t)hdr->audit_capacity);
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
 * Contract: kira_mg_lsm_infer
 *   requires:   feats != NULL with 16 non-negative INT8 Q7 features in [0, 127]
 *   ensures:    evaluates 2-layer 16->8->1 .rodata INT8 LSM network with zero
 *               floating-point operations and returns clamped score in [0, 127];
 *               fails closed to KIRA_MG_ANOMALY_MAX_SCORE (127) if feats is NULL
 *               or any feature is outside [0, 127].
 *   terminates: O(1) (fixed 16x8 + 8x1 MACs)
 *   effects:    none (pure)
 */
static uint8_t kira_mg_lsm_infer(const int8_t feats[16]) {
    if (feats == NULL) {
        return (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
    }
    for (uint32_t i = 0U; i < 16U; ++i) {
        if (feats[i] < 0) {
            return (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
    }

    static const int8_t w1[8][16] = {
        /* 0: escalation pair */
        {  0,  0,  0,  0, 16,  0,  0,  8,  8,  0,  0,  0,  0,  0,  0,  0 },
        /* 1: untrusted denial */
        {  0,  0,  0,  0,  0, 12,  0,  8,  0,  0,  4,  4,  0,  0,  0,  0 },
        /* 2: denial & repeat density */
        { 16,  0, 20, 12,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0 },
        /* 3: privilege probe density */
        {  0, 16,  0,  0,  0,  0,  0,  0,  8,  8,  0,  0,  0,  0,  0,  0 },
        /* 4: burst ratio */
        {  0,  0,  0,  0,  0,  0,  0,  8,  0,  0,  0,  0,  0,  0,  0, 16 },
        /* 5: recurrent temporal feedback */
        {  0,  0,  0,  0,  0,  0,  0,  8,  0,  0,  0,  0,  0,  0, 24,  0 },
        /* 6: platform domain trust dampening */
        {  0,  0,  0,  0,  0,  0,  0,  4,  0,  0,  0,  0, 16,  0,  0,  0 },
        /* 7: benign baseline */
        {  0,  0,  0,  0,  0,  0, 16,-16,  0,  0,  0,  0,  0,  0,  0,  0 }
    };
    static const int16_t b1[8] = { -128, -64, 0, -32, -64, -64, -128, 0 };
    static const int8_t w2[8] = { 24, 20, 24, 16, 12, 12, -16, -16 };
    static const int16_t b2 = 0;

    int8_t hidden[8];
    for (uint32_t j = 0U; j < 8U; ++j) {
        int32_t mac = (int32_t)b1[j];
        for (uint32_t i = 0U; i < 16U; ++i) {
            mac += (int32_t)w1[j][i] * (int32_t)feats[i];
        }
        int32_t act = (mac > 0) ? (mac >> 4) : 0;
        if (act > (int32_t)KIRA_MG_ANOMALY_MAX_SCORE) {
            act = (int32_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        hidden[j] = (int8_t)act;
    }

    int32_t out = (int32_t)b2;
    for (uint32_t j = 0U; j < 8U; ++j) {
        out += (int32_t)w2[j] * (int32_t)hidden[j];
    }
    return clamp_i32_to_u8_score(out >> 4);
}

/*
 * Contract: kira_mach_guard_seq_score_trap
 *   requires:   valid initialized tracker (magic == KIRA_MG_SEQ_MAGIC,
 *               head < KIRA_MG_SEQ_WINDOW, count <= KIRA_MG_SEQ_WINDOW,
 *               1 <= threshold <= KIRA_MG_ANOMALY_MAX_SCORE,
 *               last_score <= KIRA_MG_ANOMALY_MAX_SCORE);
 *               caller_domain != 0 and within KIRA_MG_DOMAIN_ALL.
 *   ensures:    extracts 16 integer features and runs 2-layer 16->8->1 .rodata 0-float INT8 LSM
 *               guard producing score in [0, 127]; enters fail-closed storm
 *               lockout at score 127 once consecutive_denies reaches
 *               KIRA_MG_SEQ_WINDOW; returns KIRA_MG_DENY_ANOMALY on corrupt
 *               tracker state, storm lockout, or if score >= threshold, else
 *               base trap verdict.
 *   terminates: O(KIRA_MG_SEQ_WINDOW)
 *   effects:    mutates *tracker and optionally *out_score
 */
kira_mg_verdict_t kira_mach_guard_seq_score_trap(kira_mg_seq_tracker_t *tracker,
                                                 int32_t trap_num,
                                                 uint32_t caller_domain,
                                                 uint8_t *out_score) {
    if (tracker == NULL || tracker->magic != KIRA_MG_SEQ_MAGIC ||
        tracker->head >= KIRA_MG_SEQ_WINDOW ||
        tracker->count > KIRA_MG_SEQ_WINDOW ||
        tracker->threshold == 0U ||
        tracker->threshold > KIRA_MG_ANOMALY_MAX_SCORE ||
        tracker->last_score > KIRA_MG_ANOMALY_MAX_SCORE) {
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

    /* Fail-closed storm lockout: once consecutive denials hit window size, stay locked out */
    if (tracker->consecutive_denies >= KIRA_MG_SEQ_WINDOW) {
        if (tracker->total_probes < UINT32_MAX) {
            tracker->total_probes++;
        }
        tracker->last_score = (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        if (out_score != NULL) {
            *out_score = (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return KIRA_MG_DENY_ANOMALY;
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
    if (tracker->total_probes < UINT32_MAX) {
        tracker->total_probes++;
    }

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

    int32_t consec_capped = (tracker->consecutive_denies > 8U)
                                ? 8
                                : (int32_t)tracker->consecutive_denies;
    int32_t esc_pair = ((prev_trap == KIRA_MG_TRAP_TASK_SELF ||
                         prev_trap == KIRA_MG_TRAP_HOST_SELF) &&
                        trap_is_priv_probe(trap_num))
                           ? 16
                           : 0;
    int32_t untrusted = ((caller_domain &
                          (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U &&
                         base_verdict != KIRA_MG_ALLOW)
                            ? 16
                            : 0;
    int32_t benign_bonus = (base_verdict == KIRA_MG_ALLOW) ? 16 : 0;

    int8_t feats[16];
    feats[0]  = (int8_t)((deny_in_win > 16) ? 16 : deny_in_win);
    feats[1]  = (int8_t)((priv_in_win > 16) ? 16 : priv_in_win);
    feats[2]  = (int8_t)consec_capped;
    feats[3]  = (int8_t)((repeat_in_win > 16) ? 16 : repeat_in_win);
    feats[4]  = (int8_t)esc_pair;
    feats[5]  = (int8_t)untrusted;
    feats[6]  = (int8_t)benign_bonus;
    feats[7]  = (int8_t)((base_verdict != KIRA_MG_ALLOW) ? 16 : 0);
    feats[8]  = (int8_t)(trap_is_priv_probe(trap_num) ? 16 : 0);
    feats[9]  = (int8_t)(trap_is_priv_probe(prev_trap) ? 16 : 0);
    feats[10] = (int8_t)(((caller_domain & KIRA_MG_DOMAIN_APP_SANDBOX) != 0U) ? 16 : 0);
    feats[11] = (int8_t)(((caller_domain & KIRA_MG_DOMAIN_USER) != 0U) ? 16 : 0);
    feats[12] = (int8_t)(((caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U) ? 16 : 0);
    feats[13] = (int8_t)((tracker->count > 16U) ? 16 : tracker->count);
    feats[14] = (int8_t)(tracker->last_score >> 3);
    feats[15] = (int8_t)((deny_in_win > 0 && tracker->count > 0U)
                             ? ((deny_in_win * 16) / (int32_t)tracker->count)
                             : 0);

    uint8_t score = kira_mg_lsm_infer(feats);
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
 * Contract: fd_table_valid
 *   requires:   table may be NULL
 *   ensures:    returns true iff table != NULL, magic == KIRA_MG_FD_TABLE_MAGIC,
 *               and active_count <= KIRA_MG_FD_TABLE_MAX.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool fd_table_valid(const kira_mg_guarded_fd_table_t *table) {
    return table != NULL &&
           table->magic == KIRA_MG_FD_TABLE_MAGIC &&
           table->active_count <= KIRA_MG_FD_TABLE_MAX;
}

/*
 * Contract: fd_find_active_slot
 *   requires:   valid initialized table, fd >= 0
 *   ensures:    returns matching active slot pointer or NULL if not found.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    none (pure)
 */
static const kira_mg_guarded_fd_entry_t *fd_find_active_slot(
    const kira_mg_guarded_fd_table_t *table,
    int32_t fd) {
    if (!fd_table_valid(table) || fd < 0) {
        return NULL;
    }
    for (uint32_t i = 0U; i < KIRA_MG_FD_TABLE_MAX; ++i) {
        const kira_mg_guarded_fd_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->revoked == 0U && e->fd == fd) {
            return e;
        }
    }
    return NULL;
}

/*
 * Contract: kira_mach_guard_fd_table_init
 *   requires:   table != NULL
 *   ensures:    zeroes and initializes *table with KIRA_MG_FD_TABLE_MAGIC and
 *               sip_enforced; returns 0 on success or -1 if table == NULL.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    writes *table
 */
int kira_mach_guard_fd_table_init(kira_mg_guarded_fd_table_t *table,
                                  bool sip_enforced) {
    if (table == NULL) {
        return -1;
    }
    memset(table, 0, sizeof(*table));
    table->magic = KIRA_MG_FD_TABLE_MAGIC;
    table->active_count = 0U;
    table->sip_enforced = sip_enforced;
    return 0;
}

/*
 * Contract: kira_mach_guard_fd_register
 *   requires:   valid initialized table, fd >= 0, guard_id != 0, valid non-zero
 *               guard_flags and domain_flags
 *   ensures:    registers guarded FD in an unused/revoked slot; returns 0 on
 *               success, -1 invalid args, -2 table full, -3 duplicate active fd.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    mutates *table
 */
int kira_mach_guard_fd_register(kira_mg_guarded_fd_table_t *table,
                                int32_t fd,
                                uint64_t guard_id,
                                uint32_t guard_flags,
                                uint32_t owner_pid,
                                uint32_t domain_flags) {
    if (!fd_table_valid(table) || fd < 0 || guard_id == 0ULL) {
        return -1;
    }
    if (guard_flags == 0U || (guard_flags & ~KIRA_MG_FD_GUARD_ALL) != 0U) {
        return -1;
    }
    if (domain_flags == 0U || (domain_flags & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return -1;
    }

    bool trusted_domain =
        (domain_flags & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U;
    if (owner_pid == 0U && !trusted_domain) {
        return -1;
    }

    uint32_t free_idx = KIRA_MG_FD_TABLE_MAX;
    for (uint32_t i = 0U; i < KIRA_MG_FD_TABLE_MAX; ++i) {
        const kira_mg_guarded_fd_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->revoked == 0U && e->fd == fd) {
            return -3;
        }
        if (free_idx == KIRA_MG_FD_TABLE_MAX &&
            (e->in_use == 0U || e->revoked != 0U)) {
            free_idx = i;
        }
    }

    if (free_idx >= KIRA_MG_FD_TABLE_MAX ||
        table->active_count >= KIRA_MG_FD_TABLE_MAX) {
        return -2;
    }

    kira_mg_guarded_fd_entry_t *slot = &table->entries[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->fd = fd;
    slot->guard_flags = guard_flags;
    slot->guard_id = guard_id;
    slot->owner_pid = owner_pid;
    slot->domain_flags = domain_flags;
    slot->in_use = 1U;
    slot->revoked = 0U;
    table->active_count++;
    return 0;
}

/*
 * Contract: mg_guard_id_matches
 *   requires:   none
 *   ensures:    returns true iff expected != 0, presented != 0, and all 64 bits
 *               match using a branch-free volatile XOR fold.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_guard_id_matches(uint64_t expected, uint64_t presented) {
    if (expected == 0ULL || presented == 0ULL) {
        return false;
    }
    volatile uint64_t diff = expected ^ presented;
    return diff == 0ULL;
}

/*
 * Contract: kira_mach_guard_fd_check_op
 *   requires:   valid initialized table, fd >= 0
 *   ensures:    enforces SIP/SEP boundary, owner_pid (unless trusted),
 *               unbypassable GUARD_DUP/GUARD_SOCKET_IPC/GUARD_FILEPORT, and
 *               exact non-zero guard_id match for GUARD_CLOSE/GUARD_WRITE/CHGUARD.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    none (pure read)
 */
kira_mg_verdict_t kira_mach_guard_fd_check_op(const kira_mg_guarded_fd_table_t *table,
                                              int32_t fd,
                                              uint32_t op,
                                              uint64_t presented_guard_id,
                                              uint32_t caller_pid,
                                              uint32_t caller_domain) {
    if (!fd_table_valid(table) || fd < 0) {
        return KIRA_MG_DENY_GUARDED_FD;
    }
    if (op > KIRA_MG_FD_OP_CHGUARD) {
        return KIRA_MG_DENY_GUARDED_FD;
    }

    const kira_mg_guarded_fd_entry_t *entry = fd_find_active_slot(table, fd);
    if (entry == NULL || entry->guard_id == 0ULL ||
        (entry->guard_flags & ~KIRA_MG_FD_GUARD_ALL) != 0U) {
        return KIRA_MG_DENY_GUARDED_FD;
    }

    kira_mg_verdict_t boundary = kira_mach_guard_check_sip_boundary(
        table->sip_enforced, entry->domain_flags, caller_domain);
    if (boundary != KIRA_MG_ALLOW) {
        return boundary;
    }

    bool trusted_pair =
        ((entry->domain_flags & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U) &&
        ((caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U);
    if (caller_pid == 0U && !trusted_pair) {
        return KIRA_MG_DENY_GUARDED_FD;
    }
    if (entry->owner_pid != caller_pid && !trusted_pair) {
        return KIRA_MG_DENY_GUARDED_FD;
    }

    switch (op) {
        case KIRA_MG_FD_OP_READ:
            return KIRA_MG_ALLOW;

        case KIRA_MG_FD_OP_CLOSE:
            if ((entry->guard_flags & KIRA_MG_FD_GUARD_CLOSE) != 0U &&
                !mg_guard_id_matches(entry->guard_id, presented_guard_id)) {
                return KIRA_MG_DENY_EXC_GUARD;
            }
            return KIRA_MG_ALLOW;

        case KIRA_MG_FD_OP_WRITE:
            if ((entry->guard_flags & KIRA_MG_FD_GUARD_WRITE) != 0U &&
                !mg_guard_id_matches(entry->guard_id, presented_guard_id)) {
                return KIRA_MG_DENY_EXC_GUARD;
            }
            return KIRA_MG_ALLOW;

        case KIRA_MG_FD_OP_DUP:
            if ((entry->guard_flags & KIRA_MG_FD_GUARD_DUP) != 0U) {
                return KIRA_MG_DENY_EXC_GUARD;
            }
            return KIRA_MG_ALLOW;

        case KIRA_MG_FD_OP_SOCKET_IPC:
            if ((entry->guard_flags & KIRA_MG_FD_GUARD_SOCKET_IPC) != 0U) {
                return KIRA_MG_DENY_EXC_GUARD;
            }
            return KIRA_MG_ALLOW;

        case KIRA_MG_FD_OP_FILEPORT:
            if ((entry->guard_flags & KIRA_MG_FD_GUARD_FILEPORT) != 0U) {
                return KIRA_MG_DENY_EXC_GUARD;
            }
            return KIRA_MG_ALLOW;

        case KIRA_MG_FD_OP_CHGUARD:
            if (!mg_guard_id_matches(entry->guard_id, presented_guard_id)) {
                return KIRA_MG_DENY_EXC_GUARD;
            }
            return KIRA_MG_ALLOW;

        default:
            return KIRA_MG_DENY_GUARDED_FD;
    }
}

/*
 * Contract: kira_mach_guard_fd_change_guard
 *   requires:   valid initialized table, fd >= 0, old_guard_id != 0,
 *               new_guard_id != 0, valid non-zero new_flags
 *   ensures:    verifies old_guard_id, domain, and ownership before updating
 *               guard_id and guard_flags; returns KIRA_MG_ALLOW or denial.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    mutates matching slot in *table on success
 */
kira_mg_verdict_t kira_mach_guard_fd_change_guard(kira_mg_guarded_fd_table_t *table,
                                                  int32_t fd,
                                                  uint64_t old_guard_id,
                                                  uint64_t new_guard_id,
                                                  uint32_t new_flags,
                                                  uint32_t caller_pid,
                                                  uint32_t caller_domain) {
    if (!fd_table_valid(table) || fd < 0 || new_guard_id == 0ULL ||
        new_flags == 0U || (new_flags & ~KIRA_MG_FD_GUARD_ALL) != 0U) {
        return KIRA_MG_DENY_GUARDED_FD;
    }

    kira_mg_verdict_t chk = kira_mach_guard_fd_check_op(
        table, fd, KIRA_MG_FD_OP_CHGUARD, old_guard_id, caller_pid, caller_domain);
    if (chk != KIRA_MG_ALLOW) {
        return chk;
    }

    for (uint32_t i = 0U; i < KIRA_MG_FD_TABLE_MAX; ++i) {
        kira_mg_guarded_fd_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->revoked == 0U && e->fd == fd) {
            e->guard_id = new_guard_id;
            e->guard_flags = new_flags;
            return KIRA_MG_ALLOW;
        }
    }
    return KIRA_MG_DENY_GUARDED_FD;
}

/*
 * Contract: kira_mach_guard_fd_close
 *   requires:   valid initialized table, fd >= 0
 *   ensures:    enforces KIRA_MG_FD_OP_CLOSE and marks FD slot revoked on
 *               success; returns KIRA_MG_ALLOW or fail-closed denial verdict.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    revokes matching slot and decrements active_count on success
 */
kira_mg_verdict_t kira_mach_guard_fd_close(kira_mg_guarded_fd_table_t *table,
                                           int32_t fd,
                                           uint64_t presented_guard_id,
                                           uint32_t caller_pid,
                                           uint32_t caller_domain) {
    kira_mg_verdict_t chk = kira_mach_guard_fd_check_op(
        table, fd, KIRA_MG_FD_OP_CLOSE, presented_guard_id, caller_pid, caller_domain);
    if (chk != KIRA_MG_ALLOW) {
        return chk;
    }

    for (uint32_t i = 0U; i < KIRA_MG_FD_TABLE_MAX; ++i) {
        kira_mg_guarded_fd_entry_t *e = &table->entries[i];
        if (e->in_use != 0U && e->revoked == 0U && e->fd == fd) {
            e->revoked = 1U;
            e->guard_id = 0ULL;
            e->guard_flags = 0U;
            if (table->active_count > 0U) {
                table->active_count--;
            }
            return KIRA_MG_ALLOW;
        }
    }
    return KIRA_MG_DENY_GUARDED_FD;
}

/*
 * Contract: mg_exc_record_valid
 *   requires:   exc may be NULL
 *   ensures:    returns true iff exc != NULL, guard_type is in
 *               [KIRA_MG_GUARD_TYPE_MACH_PORT, KIRA_MG_GUARD_TYPE_MAX],
 *               caller_domain is a non-zero subset of KIRA_MG_DOMAIN_ALL, and
 *               target_id != 0.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_exc_record_valid(const kira_mg_guard_exception_t *exc) {
    if (exc == NULL) {
        return false;
    }
    if (exc->guard_type < KIRA_MG_GUARD_TYPE_MACH_PORT ||
        exc->guard_type > KIRA_MG_GUARD_TYPE_MAX) {
        return false;
    }
    if (exc->caller_domain == 0U ||
        (exc->caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return false;
    }
    if (exc->target_id == 0ULL) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_mach_guard_enforce_exception
 *   requires:   exc may be NULL, arena may be NULL
 *   ensures:    fail-closed EXC_GUARD enforcement: always returns
 *               KIRA_MG_DENY_EXC_GUARD (never KIRA_MG_ALLOW), records sentinel
 *               code -1 for NULL or -2 for malformed exception records, and
 *               appends an audit event in *arena if arena is valid and initialized.
 *   terminates: O(1)
 *   effects:    optionally appends audit event to *arena
 */
kira_mg_verdict_t kira_mach_guard_enforce_exception(const kira_mg_guard_exception_t *exc,
                                                    kira_mg_arena_t *arena) {
    int32_t code = -1;
    uint32_t domain = KIRA_MG_DOMAIN_USER;

    if (exc != NULL) {
        if (mg_exc_record_valid(exc)) {
            code = (int32_t)((exc->guard_type << 16) | (exc->flavor & 0xFFFFU));
            domain = exc->caller_domain;
        } else {
            code = -2;
            if (exc->caller_domain != 0U &&
                (exc->caller_domain & ~KIRA_MG_DOMAIN_ALL) == 0U) {
                domain = exc->caller_domain;
            }
        }
    }

    if (arena != NULL) {
        (void)kira_mach_guard_arena_record_audit(
            arena,
            KIRA_MG_AUDIT_KIND_EXC_GUARD,
            code,
            KIRA_MG_DENY_EXC_GUARD,
            domain,
            (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE);
    }

    return KIRA_MG_DENY_EXC_GUARD;
}

/*
 * Contract: mg_check_port_lock_order
 *   requires:   port_ids may be NULL iff count == 0
 *   ensures:    returns true iff every port ID is non-zero and strictly ascending
 *               (port_ids[i] > port_ids[i - 1]), guaranteeing duplicate-free,
 *               acyclic lock acquisition order to prevent deadlock.
 *   terminates: O(count)
 *   effects:    none (pure)
 */
static bool mg_check_port_lock_order(const uint32_t *port_ids, size_t count) {
    if (count == 0U) {
        return true;
    }
    if (port_ids == NULL || port_ids[0] == 0U) {
        return false;
    }
    for (size_t i = 1U; i < count; ++i) {
        if (port_ids[i] == 0U || port_ids[i] <= port_ids[i - 1U]) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: mg_check_gen_u64_advance
 *   requires:   out_next_gen != NULL
 *   ensures:    fails closed (returns false, leaves *out_next_gen zeroed) when
 *               current_gen == 0 or current_gen == UINT64_MAX to prevent
 *               generation-counter wraparound and stale-handle reuse; otherwise
 *               writes current_gen + 1 to *out_next_gen and returns true.
 *   terminates: O(1)
 *   effects:    writes *out_next_gen when non-NULL
 */
static bool mg_check_gen_u64_advance(uint64_t current_gen,
                                     uint64_t *out_next_gen) {
    if (out_next_gen == NULL) {
        return false;
    }
    *out_next_gen = 0ULL;
    if (current_gen == 0ULL || current_gen == UINT64_MAX) {
        return false;
    }
    *out_next_gen = current_gen + 1ULL;
    return true;
}

/*
 * Contract: mg_intersect_entitlements
 *   requires:   out_eff_ent != NULL
 *   ensures:    fails closed (writes KIRA_MG_ENT_NONE, returns false) if either
 *               mask contains unknown bits outside KIRA_MG_ENT_ALL; otherwise
 *               writes (caller_ent & target_ent) and returns true.
 *   terminates: O(1)
 *   effects:    writes *out_eff_ent when non-NULL
 */
static bool mg_intersect_entitlements(uint32_t caller_ent,
                                      uint32_t target_ent,
                                      uint32_t *out_eff_ent) {
    if (out_eff_ent == NULL) {
        return false;
    }
    *out_eff_ent = KIRA_MG_ENT_NONE;
    if ((caller_ent & ~KIRA_MG_ENT_ALL) != 0U ||
        (target_ent & ~KIRA_MG_ENT_ALL) != 0U) {
        return false;
    }
    *out_eff_ent = caller_ent & target_ent;
    return true;
}

/*
 * Contract: mg_compute_guard_risk_score
 *   requires:   none
 *   ensures:    computes a 0-float INT8 guard risk/anomaly score combining
 *               base_anomaly with invariant-violation penalties and clamps
 *               cleanly to [0, 127].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int8_t mg_compute_guard_risk_score(bool lock_order_ok,
                                          bool gen_ok,
                                          bool ent_ok,
                                          uint8_t base_anomaly) {
    int32_t acc = (int32_t)base_anomaly;
    if (!lock_order_ok) {
        acc += 64;
    }
    if (!gen_ok) {
        acc += 64;
    }
    if (!ent_ok) {
        acc += 32;
    }
    return (int8_t)clamp_i32_to_u8_score(acc);
}

/* 2 MiB+ MADV_HUGEPAGE proof/audit ring (no 4 MiB cap, < 64 KiB handle) */
#define KIRA_MG_PROOF_RING_MAGIC   0x4B4D5052U /* "KMPR" */
#define KIRA_MG_PROOF_RING_VERSION 1U

typedef struct {
    uint64_t generation;
    int32_t  trap_num;
    uint32_t verdict;
    uint32_t caller_domain;
    int8_t   risk_score;
    uint8_t  _pad[3];
} kira_mg_proof_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t ring_bytes;
    uint64_t last_generation;
    uint64_t accepted_count;
    uint64_t rejected_count;
    uint32_t capacity;
    uint32_t head;
    uint32_t count;
    uint32_t _pad;
} kira_mg_proof_ring_hdr_t;

typedef struct {
    kira_huge_buf_t buf;
    uint64_t        usable_bytes;
} kira_mg_proof_ring_t;

_Static_assert(sizeof(kira_mg_proof_entry_t) < 65536U,
               "kira_mg_proof_entry_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_proof_ring_hdr_t) < 65536U,
               "kira_mg_proof_ring_hdr_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_proof_ring_t) < 65536U,
               "kira_mg_proof_ring_t must stay < 64 KiB");

/*
 * Contract: mg_proof_ring_hdr_ro
 *   requires:   ring may be NULL
 *   ensures:    returns a validated const pointer to the proof ring header iff
 *               buf is truss-valid, mapped bounds match usable_bytes, magic and
 *               version match, and capacity/head/count fit within ring_bytes.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const kira_mg_proof_ring_hdr_t *mg_proof_ring_hdr_ro(
    const kira_mg_proof_ring_t *ring) {
    if (ring == NULL || ring->buf.ptr == NULL) {
        return NULL;
    }
    if (ring->usable_bytes < sizeof(kira_mg_proof_ring_hdr_t) ||
        ring->usable_bytes > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    if (ring->buf.mapped_len > 0U &&
        ring->usable_bytes > (uint64_t)ring->buf.mapped_len) {
        return NULL;
    }
    if (!kira_huge_truss_buf_valid(&ring->buf, (size_t)ring->usable_bytes) ||
        !kira_huge_truss_range_valid(ring->buf.ptr, (size_t)ring->usable_bytes)) {
        return NULL;
    }
    const kira_mg_proof_ring_hdr_t *hdr =
        (const kira_mg_proof_ring_hdr_t *)ring->buf.ptr;
    if (hdr->magic != KIRA_MG_PROOF_RING_MAGIC ||
        hdr->version != KIRA_MG_PROOF_RING_VERSION ||
        hdr->ring_bytes < sizeof(kira_mg_proof_ring_hdr_t) ||
        hdr->ring_bytes > ring->usable_bytes ||
        hdr->capacity == 0U ||
        hdr->count > hdr->capacity ||
        hdr->head >= hdr->capacity) {
        return NULL;
    }
    uint64_t payload_bytes = hdr->ring_bytes - (uint64_t)sizeof(kira_mg_proof_ring_hdr_t);
    uint64_t max_slots = payload_bytes / (uint64_t)sizeof(kira_mg_proof_entry_t);
    if ((uint64_t)hdr->capacity > max_slots) {
        return NULL;
    }
    return hdr;
}

/*
 * Contract: mg_proof_ring_destroy
 *   requires:   ring may be NULL
 *   ensures:    volatile-zeroes header (or full heap fallback), advises
 *               MADV_DONTNEED for mapped rings, releases backing via
 *               kira_huge_free, and zeroes *ring.
 *   terminates: O(1) for mapped rings, O(usable_bytes) for heap fallback
 *   effects:    zeroes and unmaps/frees ring memory
 */
static void mg_proof_ring_destroy(kira_mg_proof_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    if (ring->buf.ptr != NULL) {
        if (ring->buf.mapped_len > 0U) {
            if (ring->buf.mapped_len >= sizeof(kira_mg_proof_ring_hdr_t)) {
                volatile_zero_bytes(ring->buf.ptr, sizeof(kira_mg_proof_ring_hdr_t));
            }
            (void)kira_huge_dontneed(ring->buf.ptr, ring->buf.mapped_len);
        } else if (ring->usable_bytes > 0U &&
                   ring->usable_bytes <= (uint64_t)SIZE_MAX) {
            volatile_zero_bytes(ring->buf.ptr, (size_t)ring->usable_bytes);
        }
    }
    kira_huge_free(&ring->buf);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: mg_proof_ring_init
 *   requires:   ring != NULL
 *   ensures:    allocates >= 2 MiB (KIRA_HUGE_TIER_2M, no 4 MiB cap) via
 *               kira_huge_alloc_tier, validates truss invariants, and initializes
 *               the proof/audit ring header; cleans up with kira_huge_free on failure.
 *   terminates: O(1)
 *   effects:    allocates HugePage-advised memory and initializes *ring
 */
static int mg_proof_ring_init(kira_mg_proof_ring_t *ring, size_t min_bytes) {
    if (ring == NULL) {
        return -1;
    }
    memset(ring, 0, sizeof(*ring));

    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE)
                           ? KIRA_HUGEPAGE_SIZE
                           : min_bytes;
    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &ring->buf)) {
        return -1;
    }
    if (!kira_huge_truss_buf_valid(&ring->buf, req_bytes)) {
        kira_huge_free(&ring->buf);
        memset(ring, 0, sizeof(*ring));
        return -1;
    }

    size_t actual_bytes = (ring->buf.mapped_len > 0U)
                              ? ring->buf.mapped_len
                              : req_bytes;
    if (actual_bytes <= sizeof(kira_mg_proof_ring_hdr_t)) {
        kira_huge_free(&ring->buf);
        memset(ring, 0, sizeof(*ring));
        return -1;
    }

    size_t payload_bytes = actual_bytes - sizeof(kira_mg_proof_ring_hdr_t);
    size_t cap_slots = payload_bytes / sizeof(kira_mg_proof_entry_t);
    if (cap_slots == 0U) {
        kira_huge_free(&ring->buf);
        memset(ring, 0, sizeof(*ring));
        return -1;
    }
    if (cap_slots > (size_t)UINT32_MAX) {
        cap_slots = (size_t)UINT32_MAX;
    }

    kira_mg_proof_ring_hdr_t *hdr = (kira_mg_proof_ring_hdr_t *)ring->buf.ptr;
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = KIRA_MG_PROOF_RING_MAGIC;
    hdr->version = KIRA_MG_PROOF_RING_VERSION;
    hdr->ring_bytes = (uint64_t)actual_bytes;
    hdr->capacity = (uint32_t)cap_slots;
    ring->usable_bytes = (uint64_t)actual_bytes;
    return 0;
}

/*
 * Contract: mg_proof_ring_record
 *   requires:   valid initialized ring, caller_domain valid non-zero subset of
 *               KIRA_MG_DOMAIN_ALL
 *   ensures:    verifies generation via constant-time mg_gen_u64_matches and
 *               strict monotonicity against last_generation, computes 0-float
 *               INT8 risk score in [0, 127], appends proof entry to ring, and
 *               fails closed to KIRA_MG_DENY_REVOKED or KIRA_MG_DENY_ANOMALY.
 *   terminates: O(1)
 *   effects:    mutates ring header and slot; optionally writes *out_verdict
 *               and *out_score
 */
static int mg_proof_ring_record(kira_mg_proof_ring_t *ring,
                                uint64_t presented_gen,
                                uint64_t expected_gen,
                                int32_t trap_num,
                                uint32_t caller_domain,
                                bool lock_order_ok,
                                bool ent_ok,
                                uint8_t base_anomaly,
                                kira_mg_verdict_t *out_verdict,
                                int8_t *out_score) {
    if (mg_proof_ring_hdr_ro(ring) == NULL) {
        if (out_verdict != NULL) {
            *out_verdict = KIRA_MG_DENY_ANOMALY;
        }
        if (out_score != NULL) {
            *out_score = (int8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return -1;
    }

    kira_mg_proof_ring_hdr_t *hdr = (kira_mg_proof_ring_hdr_t *)ring->buf.ptr;
    bool domain_ok = (caller_domain != 0U) &&
                     ((caller_domain & ~KIRA_MG_DOMAIN_ALL) == 0U);
    bool gen_match = mg_gen_u64_matches(expected_gen, presented_gen);
    bool gen_mono = mg_gen_u64_is_monotonic(hdr->last_generation, expected_gen);
    bool gen_ok = gen_match && gen_mono;

    int8_t risk = mg_compute_guard_risk_score(lock_order_ok, gen_ok, ent_ok, base_anomaly);
    kira_mg_verdict_t verdict;
    if (!domain_ok) {
        verdict = KIRA_MG_DENY_SIP_BOUNDARY;
    } else if (!gen_ok) {
        verdict = KIRA_MG_DENY_REVOKED;
    } else if (risk >= (int8_t)KIRA_MG_ANOMALY_DEFAULT_THR) {
        verdict = KIRA_MG_DENY_ANOMALY;
    } else {
        verdict = kira_mach_guard_check_trap(trap_num);
    }

    uint8_t *base = (uint8_t *)ring->buf.ptr;
    kira_mg_proof_entry_t *entries =
        (kira_mg_proof_entry_t *)(base + sizeof(kira_mg_proof_ring_hdr_t));
    uint32_t slot_idx = hdr->head % hdr->capacity;
    kira_mg_proof_entry_t *entry = &entries[slot_idx];
    entry->generation = presented_gen;
    entry->trap_num = trap_num;
    entry->verdict = (uint32_t)verdict;
    entry->caller_domain = caller_domain;
    entry->risk_score = risk;
    entry->_pad[0] = 0U;
    entry->_pad[1] = 0U;
    entry->_pad[2] = 0U;

    hdr->head = (slot_idx + 1U) % hdr->capacity;
    if (hdr->count < hdr->capacity) {
        hdr->count++;
    }
    if (verdict == KIRA_MG_ALLOW) {
        hdr->last_generation = expected_gen;
        if (hdr->accepted_count < UINT64_MAX) {
            hdr->accepted_count++;
        }
    } else if (hdr->rejected_count < UINT64_MAX) {
        hdr->rejected_count++;
    }

    if (out_verdict != NULL) {
        *out_verdict = verdict;
    }
    if (out_score != NULL) {
        *out_score = risk;
    }
    return 0;
}

/* =========================================================================
 * Hardened Guarded-Port & Exception Policy Engine
 * 2 MiB+ MADV_HUGEPAGE guard-table arena (no 4 MiB cap), strict
 * PIN / IMMOBILE / DEAD_NAME / CONTEXT port-right transitions, fail-closed
 * EXC_GUARD violation handling, 0-float INT8 threat score guard, and
 * replayable chained violation digest ring.
 * ========================================================================= */

#define KIRA_MG_GP_ARENA_MAGIC   0x4B4D4747U /* "KMGG" */
#define KIRA_MG_GP_ARENA_VERSION 1U
#define KIRA_MG_GP_GENESIS_SEED  0x9E3779B97F4A7C15ULL

/* Guarded-port attribute flags */
#define KIRA_MG_PFLAG_NONE      0U
#define KIRA_MG_PFLAG_PIN       (1U << 0)
#define KIRA_MG_PFLAG_IMMOBILE  (1U << 1)
#define KIRA_MG_PFLAG_DEAD_NAME (1U << 2)
#define KIRA_MG_PFLAG_CONTEXT   (1U << 3)
#define KIRA_MG_PFLAG_ALL       (KIRA_MG_PFLAG_PIN |       \
                                 KIRA_MG_PFLAG_IMMOBILE |  \
                                 KIRA_MG_PFLAG_DEAD_NAME | \
                                 KIRA_MG_PFLAG_CONTEXT)

/* Guarded-port transition operations */
#define KIRA_MG_POP_USE_SEND     0U
#define KIRA_MG_POP_USE_RECEIVE  1U
#define KIRA_MG_POP_MOVE_SEND    2U
#define KIRA_MG_POP_MOVE_RECEIVE 3U
#define KIRA_MG_POP_DEALLOCATE   4U
#define KIRA_MG_POP_PIN          5U
#define KIRA_MG_POP_IMMOBILE     6U
#define KIRA_MG_POP_UNPIN        7U
#define KIRA_MG_POP_MARK_DEAD    8U
#define KIRA_MG_POP_MAX          KIRA_MG_POP_MARK_DEAD

/* Guarded-port guard flavor bitmask */
#define KIRA_MG_PFLAVOR_NONE         0U
#define KIRA_MG_PFLAVOR_DESTRUCTION  (1U << 0)
#define KIRA_MG_PFLAVOR_MOVE_RECEIVE (1U << 1)
#define KIRA_MG_PFLAVOR_CONTEXT      (1U << 2)
#define KIRA_MG_PFLAVOR_IMMOBILE     (1U << 3)
#define KIRA_MG_PFLAVOR_ALL          (KIRA_MG_PFLAVOR_DESTRUCTION |  \
                                      KIRA_MG_PFLAVOR_MOVE_RECEIVE | \
                                      KIRA_MG_PFLAVOR_CONTEXT |      \
                                      KIRA_MG_PFLAVOR_IMMOBILE)

/* Guarded-port violation reason codes */
#define KIRA_MG_VIOL_NONE             0U
#define KIRA_MG_VIOL_INVALID_ARG      1U
#define KIRA_MG_VIOL_NOT_FOUND        2U
#define KIRA_MG_VIOL_DEAD_NAME        3U
#define KIRA_MG_VIOL_PIN_MOVE         4U
#define KIRA_MG_VIOL_IMMOBILE_MOVE    5U
#define KIRA_MG_VIOL_CONTEXT_MISMATCH 6U
#define KIRA_MG_VIOL_RIGHTS           7U
#define KIRA_MG_VIOL_DOMAIN           8U
#define KIRA_MG_VIOL_GEN_MISMATCH     9U
#define KIRA_MG_VIOL_THREAT_LIMIT     10U
#define KIRA_MG_VIOL_UNPIN_DENIED     11U
#define KIRA_MG_VIOL_DOUBLE_UNGUARD   12U
#define KIRA_MG_VIOL_FLAVOR_INVALID   13U

typedef struct {
    uint64_t generation;
    uint64_t guard_context;
    uint32_t port_name;
    uint32_t rights_mask;
    uint32_t flags;
    uint32_t owner_pid;
    uint32_t domain_flags;
    uint8_t  in_use;
    uint8_t  violation_streak;
    uint8_t  guard_flavor;
    uint8_t  _pad;
} mg_gp_entry_t;

typedef struct {
    uint64_t seq_id;
    uint64_t prev_digest;
    uint64_t digest;
    uint64_t generation;
    uint64_t guard_context;
    uint32_t port_name;
    uint32_t op;
    uint32_t violation_code;
    uint32_t verdict;
    uint32_t caller_domain;
    int8_t   threat_score;
    uint8_t  _pad[3];
} mg_viol_digest_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t arena_bytes;
    uint32_t sip_enforced;
    uint8_t  threat_threshold;
    uint8_t  last_threat_score;
    uint16_t _pad0;
    uint32_t port_capacity;
    uint32_t active_ports;
    uint32_t dead_ports;
    uint32_t _pad1;
    uint64_t next_gen;
    uint64_t digest_offset;
    uint32_t digest_capacity;
    uint32_t digest_head;
    uint32_t digest_count;
    uint32_t _pad2;
    uint64_t total_violations;
    uint64_t genesis_digest;
    uint64_t anchor_digest;
    uint64_t tail_digest;
} mg_gp_arena_hdr_t;

typedef struct {
    kira_huge_buf_t buf;
    uint64_t        usable_bytes;
} mg_gp_arena_t;

_Static_assert(sizeof(mg_gp_entry_t) < 65536U,
               "mg_gp_entry_t must stay < 64 KiB");
_Static_assert(sizeof(mg_viol_digest_entry_t) < 65536U,
               "mg_viol_digest_entry_t must stay < 64 KiB");
_Static_assert(sizeof(mg_gp_arena_hdr_t) < 65536U,
               "mg_gp_arena_hdr_t must stay < 64 KiB");
_Static_assert(sizeof(mg_gp_arena_t) < 65536U,
               "mg_gp_arena_t must stay < 64 KiB");

/*
 * Contract: mg_digest_mix64
 *   requires:   none
 *   ensures:    applies deterministic SplitMix64 avalanche mixing to x with
 *               zero floating-point operations.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t mg_digest_mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

/*
 * Contract: mg_viol_compute_digest
 *   requires:   entry != NULL
 *   ensures:    computes a deterministic 64-bit chained digest over prev_digest
 *               and all immutable fields of *entry (excluding entry->digest).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t mg_viol_compute_digest(uint64_t prev_digest,
                                       const mg_viol_digest_entry_t *entry) {
    if (entry == NULL) {
        return 0ULL;
    }
    uint64_t h = mg_digest_mix64(prev_digest ^ entry->seq_id);
    h = mg_digest_mix64(h ^ entry->generation);
    h = mg_digest_mix64(h ^ entry->guard_context);
    h = mg_digest_mix64(h ^ (((uint64_t)entry->port_name << 32) | (uint64_t)entry->op));
    h = mg_digest_mix64(h ^ (((uint64_t)entry->violation_code << 32) | (uint64_t)entry->verdict));
    h = mg_digest_mix64(h ^ (((uint64_t)entry->caller_domain << 8) |
                             (uint64_t)(uint8_t)entry->threat_score));
    return h;
}

/*
 * Contract: mg_gp_threat_score_i8
 *   requires:   none
 *   ensures:    computes a 0-float INT8 threat score in [0, 127] from violation
 *               category, repeat count, caller domain trust, and damped prior
 *               score; never overflows and never emits negative values.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int8_t mg_gp_threat_score_i8(uint32_t viol_code,
                                    uint32_t repeat_count,
                                    uint32_t caller_domain,
                                    uint8_t prev_score) {
    int32_t base = 0;
    switch (viol_code) {
        case KIRA_MG_VIOL_NONE:
            return 0;
        case KIRA_MG_VIOL_DEAD_NAME:
            base = 48;
            break;
        case KIRA_MG_VIOL_GEN_MISMATCH:
            base = 52;
            break;
        case KIRA_MG_VIOL_PIN_MOVE:
        case KIRA_MG_VIOL_IMMOBILE_MOVE:
            base = 40;
            break;
        case KIRA_MG_VIOL_UNPIN_DENIED:
            base = 44;
            break;
        case KIRA_MG_VIOL_DOUBLE_UNGUARD:
            base = 46;
            break;
        case KIRA_MG_VIOL_FLAVOR_INVALID:
            base = 38;
            break;
        case KIRA_MG_VIOL_CONTEXT_MISMATCH:
            base = 36;
            break;
        case KIRA_MG_VIOL_DOMAIN:
            base = 32;
            break;
        case KIRA_MG_VIOL_RIGHTS:
            base = 20;
            break;
        case KIRA_MG_VIOL_THREAT_LIMIT:
            return (int8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        case KIRA_MG_VIOL_INVALID_ARG:
        case KIRA_MG_VIOL_NOT_FOUND:
        default:
            base = 16;
            break;
    }

    if ((caller_domain & (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U) {
        base += 12;
    }
    uint32_t rep = (repeat_count > 8U) ? 8U : repeat_count;
    base += (int32_t)(rep * 8U);
    base += (int32_t)(prev_score >> 2);

    return (int8_t)clamp_i32_to_u8_score(base);
}

/*
 * Contract: mg_gp_guard_flavor_valid
 *   requires:   none
 *   ensures:    returns true iff flavor is a non-zero subset of
 *               KIRA_MG_PFLAVOR_ALL and guard_context != 0ULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_gp_guard_flavor_valid(uint32_t flavor, uint64_t guard_context) {
    return (flavor != KIRA_MG_PFLAVOR_NONE) &&
           ((flavor & ~KIRA_MG_PFLAVOR_ALL) == 0U) &&
           (guard_context != 0ULL);
}

/*
 * Contract: mg_gp_guard_score_i8
 *   requires:   none
 *   ensures:    computes a 0-float INT8 guard-lifecycle anomaly score in
 *               [0, 127] from flavor validity, context match, double-unguard
 *               detection, caller domain trust, and damped prior score; returns
 *               0 when flavor_valid && context_match && !double_unguard.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int8_t mg_gp_guard_score_i8(bool flavor_valid,
                                   bool context_match,
                                   bool double_unguard,
                                   uint32_t caller_domain,
                                   uint8_t prev_score) {
    if (flavor_valid && context_match && !double_unguard) {
        return 0;
    }
    int32_t score = 0;
    if (!flavor_valid) {
        score += 38;
    }
    if (!context_match) {
        score += 36;
    }
    if (double_unguard) {
        score += 46;
    }
    if ((caller_domain & (KIRA_MG_DOMAIN_USER | KIRA_MG_DOMAIN_APP_SANDBOX)) != 0U) {
        score += 12;
    }
    score += (int32_t)(prev_score >> 2);
    return (int8_t)clamp_i32_to_u8_score(score);
}

/*
 * Contract: mg_gp_arena_hdr_ro
 *   requires:   arena may be NULL
 *   ensures:    returns validated const header pointer iff arena is truss-valid,
 *               magic/version match, port table and digest ring offsets fit
 *               without overflow inside usable_bytes, and indices are in-bounds.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const mg_gp_arena_hdr_t *mg_gp_arena_hdr_ro(const mg_gp_arena_t *arena) {
    if (arena == NULL || arena->buf.ptr == NULL) {
        return NULL;
    }
    if (arena->usable_bytes < sizeof(mg_gp_arena_hdr_t) ||
        arena->usable_bytes > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    if (arena->buf.mapped_len > 0U &&
        arena->usable_bytes > (uint64_t)arena->buf.mapped_len) {
        return NULL;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, (size_t)arena->usable_bytes) ||
        !kira_huge_truss_range_valid(arena->buf.ptr, (size_t)arena->usable_bytes)) {
        return NULL;
    }

    const mg_gp_arena_hdr_t *hdr = (const mg_gp_arena_hdr_t *)arena->buf.ptr;
    if (hdr->magic != KIRA_MG_GP_ARENA_MAGIC ||
        hdr->version != KIRA_MG_GP_ARENA_VERSION ||
        hdr->sip_enforced > 1U ||
        hdr->threat_threshold == 0U ||
        hdr->threat_threshold > KIRA_MG_ANOMALY_MAX_SCORE ||
        hdr->last_threat_score > KIRA_MG_ANOMALY_MAX_SCORE ||
        hdr->arena_bytes < sizeof(mg_gp_arena_hdr_t) ||
        hdr->arena_bytes > arena->usable_bytes ||
        hdr->port_capacity == 0U ||
        hdr->digest_capacity == 0U ||
        hdr->digest_head >= hdr->digest_capacity ||
        hdr->digest_count > hdr->digest_capacity ||
        hdr->active_ports > hdr->port_capacity ||
        hdr->dead_ports > hdr->port_capacity ||
        hdr->active_ports > hdr->port_capacity - hdr->dead_ports ||
        hdr->next_gen == 0ULL) {
        return NULL;
    }

    uint64_t port_bytes = (uint64_t)hdr->port_capacity * (uint64_t)sizeof(mg_gp_entry_t);
    uint64_t table_end = (uint64_t)sizeof(mg_gp_arena_hdr_t) + port_bytes;
    uint64_t digest_align = (uint64_t)_Alignof(mg_viol_digest_entry_t);
    if (table_end < (uint64_t)sizeof(mg_gp_arena_hdr_t) ||
        hdr->digest_offset < table_end ||
        hdr->digest_offset > hdr->arena_bytes ||
        hdr->digest_offset > (uint64_t)SIZE_MAX ||
        (hdr->digest_offset % digest_align) != 0ULL) {
        return NULL;
    }

    uint64_t rem_bytes = hdr->arena_bytes - hdr->digest_offset;
    uint64_t max_digests = rem_bytes / (uint64_t)sizeof(mg_viol_digest_entry_t);
    if ((uint64_t)hdr->digest_capacity > max_digests) {
        return NULL;
    }

    return hdr;
}

/*
 * Contract: mg_gp_arena_destroy
 *   requires:   arena may be NULL
 *   ensures:    volatile-zeroes header (or full heap fallback), advises
 *               MADV_DONTNEED for mapped arenas, frees via kira_huge_free, and
 *               zeroes *arena.
 *   terminates: O(1) for mapped arenas, O(usable_bytes) for heap fallback
 *   effects:    zeroes and unmaps/frees arena memory
 */
static void mg_gp_arena_destroy(mg_gp_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->buf.ptr != NULL) {
        if (arena->buf.mapped_len > 0U) {
            if (arena->buf.mapped_len >= sizeof(mg_gp_arena_hdr_t)) {
                volatile_zero_bytes(arena->buf.ptr, sizeof(mg_gp_arena_hdr_t));
            }
            (void)kira_huge_dontneed(arena->buf.ptr, arena->buf.mapped_len);
        } else if (arena->usable_bytes > 0U &&
                   arena->usable_bytes <= (uint64_t)SIZE_MAX) {
            volatile_zero_bytes(arena->buf.ptr, (size_t)arena->usable_bytes);
        }
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: mg_gp_arena_init
 *   requires:   arena != NULL, port_capacity > 0
 *   ensures:    allocates >= 2 MiB (KIRA_HUGE_TIER_2M, no 4 MiB cap) via
 *               kira_huge_alloc_tier, partitions guard-port table and replayable
 *               violation digest ring without overflow, and initializes header;
 *               returns 0 on success or -1 on invalid args / allocation failure.
 *   terminates: O(1)
 *   effects:    allocates HugePage-advised memory and initializes *arena
 */
static int mg_gp_arena_init(mg_gp_arena_t *arena,
                            size_t min_bytes,
                            uint32_t port_capacity,
                            uint8_t threat_threshold,
                            bool sip_enforced) {
    if (arena == NULL || port_capacity == 0U) {
        return -1;
    }
    memset(arena, 0, sizeof(*arena));

    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE)
                           ? KIRA_HUGEPAGE_SIZE
                           : min_bytes;
    size_t entries_bytes = (size_t)port_capacity * sizeof(mg_gp_entry_t);
    if (entries_bytes / sizeof(mg_gp_entry_t) != (size_t)port_capacity ||
        entries_bytes > SIZE_MAX - sizeof(mg_gp_arena_hdr_t)) {
        return -1;
    }
    size_t table_bytes = sizeof(mg_gp_arena_hdr_t) + entries_bytes;
    size_t digest_off = kira_huge_align_up(table_bytes, 64U);
    if (digest_off == 0U ||
        digest_off > SIZE_MAX - sizeof(mg_viol_digest_entry_t)) {
        return -1;
    }
    if (req_bytes < digest_off + sizeof(mg_viol_digest_entry_t)) {
        req_bytes = digest_off + sizeof(mg_viol_digest_entry_t);
    }

    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf)) {
        return -1;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, req_bytes)) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return -1;
    }

    size_t actual_bytes = (arena->buf.mapped_len > 0U)
                              ? arena->buf.mapped_len
                              : req_bytes;
    if (actual_bytes <= digest_off) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return -1;
    }

    size_t digest_cap = (actual_bytes - digest_off) / sizeof(mg_viol_digest_entry_t);
    if (digest_cap == 0U) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return -1;
    }
    if (digest_cap > (size_t)UINT32_MAX) {
        digest_cap = (size_t)UINT32_MAX;
    }

    uint8_t eff_thr = threat_threshold;
    if (eff_thr == 0U) {
        eff_thr = (uint8_t)KIRA_MG_ANOMALY_DEFAULT_THR;
    } else if (eff_thr > (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE) {
        eff_thr = (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE;
    }

    mg_gp_arena_hdr_t *hdr = (mg_gp_arena_hdr_t *)arena->buf.ptr;
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = KIRA_MG_GP_ARENA_MAGIC;
    hdr->version = KIRA_MG_GP_ARENA_VERSION;
    hdr->arena_bytes = (uint64_t)actual_bytes;
    hdr->sip_enforced = sip_enforced ? 1U : 0U;
    hdr->threat_threshold = eff_thr;
    hdr->port_capacity = port_capacity;
    hdr->next_gen = 1ULL;
    hdr->digest_offset = (uint64_t)digest_off;
    hdr->digest_capacity = (uint32_t)digest_cap;
    hdr->genesis_digest = KIRA_MG_GP_GENESIS_SEED;
    hdr->anchor_digest = KIRA_MG_GP_GENESIS_SEED;
    hdr->tail_digest = KIRA_MG_GP_GENESIS_SEED;

    arena->usable_bytes = (uint64_t)actual_bytes;
    return 0;
}

/*
 * Contract: mg_gp_append_violation
 *   requires:   valid initialized arena; audit_arena may be NULL
 *   ensures:    routes violation through fail-closed kira_mach_guard_enforce_exception
 *               and appends a chained digest entry into the arena's replayable
 *               violation digest ring, updating anchor_digest on wrap.
 *   terminates: O(1)
 *   effects:    mutates digest ring and counters in *arena; optionally appends
 *               audit event to *audit_arena
 */
static void mg_gp_append_violation(mg_gp_arena_t *arena,
                                   uint32_t port_name,
                                   uint64_t generation,
                                   uint64_t guard_context,
                                   uint32_t op,
                                   uint32_t viol_code,
                                   kira_mg_verdict_t verdict,
                                   uint32_t caller_domain,
                                   int8_t threat_score,
                                   kira_mg_arena_t *audit_arena) {
    kira_mg_guard_exception_t exc;
    memset(&exc, 0, sizeof(exc));
    exc.guard_type = KIRA_MG_GUARD_TYPE_MACH_PORT;
    exc.flavor = (op & 0xFFFFU) | ((viol_code & 0xFFFFU) << 16);
    exc.target_id = (uint64_t)port_name;
    exc.guard_id = guard_context;
    exc.caller_domain = caller_domain;
    exc.fatal_policy = (threat_score >= (int8_t)KIRA_MG_ANOMALY_DEFAULT_THR);
    (void)kira_mach_guard_enforce_exception(&exc, audit_arena);

    if (mg_gp_arena_hdr_ro(arena) == NULL) {
        return;
    }
    mg_gp_arena_hdr_t *hdr = (mg_gp_arena_hdr_t *)arena->buf.ptr;
    uint8_t *base = (uint8_t *)arena->buf.ptr;
    mg_viol_digest_entry_t *ring =
        (mg_viol_digest_entry_t *)(base + (size_t)hdr->digest_offset);

    uint32_t slot_idx = hdr->digest_head % hdr->digest_capacity;
    uint64_t prev = hdr->tail_digest;
    if (hdr->digest_count == hdr->digest_capacity) {
        /* Preserve overwritten slot's digest as new replay anchor */
        hdr->anchor_digest = ring[slot_idx].digest;
    }

    mg_viol_digest_entry_t *ev = &ring[slot_idx];
    memset(ev, 0, sizeof(*ev));
    ev->seq_id = (hdr->total_violations < UINT64_MAX)
                     ? (hdr->total_violations + 1ULL)
                     : UINT64_MAX;
    ev->prev_digest = prev;
    ev->generation = generation;
    ev->guard_context = guard_context;
    ev->port_name = port_name;
    ev->op = op;
    ev->violation_code = viol_code;
    ev->verdict = (uint32_t)verdict;
    ev->caller_domain = caller_domain;
    ev->threat_score = threat_score;
    ev->digest = mg_viol_compute_digest(prev, ev);

    hdr->tail_digest = ev->digest;
    hdr->digest_head = (slot_idx + 1U) % hdr->digest_capacity;
    if (hdr->digest_count < hdr->digest_capacity) {
        hdr->digest_count++;
    }
    if (hdr->total_violations < UINT64_MAX) {
        hdr->total_violations++;
    }
    hdr->last_threat_score = (uint8_t)clamp_i32_to_u8_score((int32_t)threat_score);
}

/*
 * Contract: mg_gp_register
 *   requires:   valid initialized arena, port_name != 0, valid rights/domains,
 *               flags subset of KIRA_MG_PFLAG_ALL without DEAD_NAME, and
 *               guard_context != 0 when CONTEXT/PIN/IMMOBILE is set
 *   ensures:    allocates a slot with monotonic non-zero u64 generation; returns
 *               0 on success, -1 invalid args, -2 table full, -3 duplicate, or
 *               -4 generation exhausted.
 *   terminates: O(port_capacity)
 *   effects:    mutates guard-port table and header in *arena, and optionally
 *               writes *out_generation
 */
static int mg_gp_register(mg_gp_arena_t *arena,
                          uint32_t port_name,
                          uint32_t owner_pid,
                          uint32_t rights_mask,
                          uint32_t domain_flags,
                          uint32_t flags,
                          uint64_t guard_context,
                          uint64_t *out_generation) {
    if (mg_gp_arena_hdr_ro(arena) == NULL || port_name == 0U) {
        return -1;
    }
    if (rights_mask == 0U || (rights_mask & ~KIRA_MPORT_RIGHT_ALL) != 0U) {
        return -1;
    }
    if (domain_flags == 0U || (domain_flags & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return -1;
    }
    if ((flags & ~KIRA_MG_PFLAG_ALL) != 0U ||
        (flags & KIRA_MG_PFLAG_DEAD_NAME) != 0U) {
        return -1;
    }
    if ((flags & (KIRA_MG_PFLAG_CONTEXT | KIRA_MG_PFLAG_PIN | KIRA_MG_PFLAG_IMMOBILE)) != 0U &&
        guard_context == 0ULL) {
        return -1;
    }

    mg_gp_arena_hdr_t *hdr = (mg_gp_arena_hdr_t *)arena->buf.ptr;
    mg_gp_entry_t *entries =
        (mg_gp_entry_t *)((uint8_t *)arena->buf.ptr + sizeof(mg_gp_arena_hdr_t));

    uint32_t free_idx = hdr->port_capacity;
    for (uint32_t i = 0U; i < hdr->port_capacity; ++i) {
        const mg_gp_entry_t *e = &entries[i];
        if (e->in_use != 0U && e->port_name == port_name) {
            return -3;
        }
        if (free_idx == hdr->port_capacity && e->in_use == 0U) {
            free_idx = i;
        }
    }
    if (free_idx >= hdr->port_capacity) {
        return -2;
    }

    uint64_t next_gen = 0ULL;
    if (!mg_check_gen_u64_advance(hdr->next_gen, &next_gen)) {
        return -4;
    }
    uint64_t assigned_gen = hdr->next_gen;
    hdr->next_gen = next_gen;

    mg_gp_entry_t *slot = &entries[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->generation = assigned_gen;
    slot->guard_context = guard_context;
    slot->port_name = port_name;
    slot->rights_mask = rights_mask;
    slot->flags = flags;
    slot->owner_pid = owner_pid;
    slot->domain_flags = domain_flags;
    slot->in_use = 1U;
    hdr->active_ports++;

    if (out_generation != NULL) {
        *out_generation = assigned_gen;
    }
    return 0;
}

/*
 * Contract: mg_gp_transition
 *   requires:   valid initialized arena; audit_arena and out_threat_score may be NULL
 *   ensures:    enforces strict SIP/SEP domain boundary, ownership, constant-time
 *               generation and guard_context matching, DEAD_NAME terminal state,
 *               PIN/IMMOBILE move/deallocate restrictions, and required rights;
 *               on any violation computes 0-float INT8 threat score, routes
 *               through fail-closed kira_mach_guard_enforce_exception, appends
 *               to replayable digest ring, and returns KIRA_MG_DENY_ANOMALY
 *               (when threat_score >= threshold) or KIRA_MG_DENY_EXC_GUARD.
 *   terminates: O(port_capacity)
 *   effects:    mutates port entry, counters, and digest ring in *arena;
 *               optionally writes *out_threat_score and appends to *audit_arena
 */
static kira_mg_verdict_t mg_gp_transition(mg_gp_arena_t *arena,
                                          uint32_t port_name,
                                          uint64_t presented_gen,
                                          uint64_t presented_context,
                                          uint32_t caller_pid,
                                          uint32_t caller_domain,
                                          uint32_t op,
                                          kira_mg_arena_t *audit_arena,
                                          int8_t *out_threat_score) {
    if (out_threat_score != NULL) {
        *out_threat_score = 0;
    }
    if (mg_gp_arena_hdr_ro(arena) == NULL) {
        if (out_threat_score != NULL) {
            *out_threat_score = (int8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return KIRA_MG_DENY_EXC_GUARD;
    }

    mg_gp_arena_hdr_t *hdr = (mg_gp_arena_hdr_t *)arena->buf.ptr;
    mg_gp_entry_t *entries =
        (mg_gp_entry_t *)((uint8_t *)arena->buf.ptr + sizeof(mg_gp_arena_hdr_t));

    if (port_name == 0U || op > KIRA_MG_POP_MAX ||
        caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        int8_t score = mg_gp_threat_score_i8(KIRA_MG_VIOL_INVALID_ARG, 1U,
                                             caller_domain, hdr->last_threat_score);
        kira_mg_verdict_t v = (score >= (int8_t)hdr->threat_threshold)
                                  ? KIRA_MG_DENY_ANOMALY
                                  : KIRA_MG_DENY_EXC_GUARD;
        mg_gp_append_violation(arena, port_name, presented_gen, presented_context,
                               op, KIRA_MG_VIOL_INVALID_ARG, v, caller_domain,
                               score, audit_arena);
        if (out_threat_score != NULL) {
            *out_threat_score = score;
        }
        return v;
    }

    mg_gp_entry_t *slot = NULL;
    for (uint32_t i = 0U; i < hdr->port_capacity; ++i) {
        if (entries[i].in_use != 0U && entries[i].port_name == port_name) {
            slot = &entries[i];
            break;
        }
    }

    uint32_t viol = KIRA_MG_VIOL_NONE;
    if (slot == NULL) {
        viol = KIRA_MG_VIOL_NOT_FOUND;
    } else if (!mg_gen_u64_matches(slot->generation, presented_gen)) {
        viol = KIRA_MG_VIOL_GEN_MISMATCH;
    } else if (kira_mach_guard_check_sip_boundary(hdr->sip_enforced != 0U,
                                                  slot->domain_flags,
                                                  caller_domain) != KIRA_MG_ALLOW) {
        viol = KIRA_MG_VIOL_DOMAIN;
    } else {
        bool trusted_pair =
            ((caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U);
        bool owner_ok = (slot->owner_pid == caller_pid) || trusted_pair;
        bool ctx_req = (slot->flags & KIRA_MG_PFLAG_CONTEXT) != 0U;
        bool ctx_ok = !ctx_req ||
                      mg_gen_u64_matches(slot->guard_context, presented_context);

        if (!owner_ok) {
            viol = KIRA_MG_VIOL_DOMAIN;
        } else if (!ctx_ok) {
            viol = KIRA_MG_VIOL_CONTEXT_MISMATCH;
        } else if ((slot->flags & KIRA_MG_PFLAG_DEAD_NAME) != 0U) {
            if (op == KIRA_MG_POP_DEALLOCATE) {
                volatile_zero_bytes(slot, sizeof(*slot));
                if (hdr->dead_ports > 0U) {
                    hdr->dead_ports--;
                }
                return KIRA_MG_ALLOW;
            }
            viol = KIRA_MG_VIOL_DEAD_NAME;
        } else {
            switch (op) {
                case KIRA_MG_POP_USE_SEND:
                    if ((slot->rights_mask & KIRA_MPORT_RIGHT_SEND) == 0U) {
                        viol = KIRA_MG_VIOL_RIGHTS;
                    }
                    break;
                case KIRA_MG_POP_USE_RECEIVE:
                    if ((slot->rights_mask & KIRA_MPORT_RIGHT_RECEIVE) == 0U) {
                        viol = KIRA_MG_VIOL_RIGHTS;
                    }
                    break;
                case KIRA_MG_POP_MOVE_SEND:
                    if ((slot->flags & KIRA_MG_PFLAG_IMMOBILE) != 0U) {
                        viol = KIRA_MG_VIOL_IMMOBILE_MOVE;
                    } else if ((slot->rights_mask & KIRA_MPORT_RIGHT_SEND) == 0U) {
                        viol = KIRA_MG_VIOL_RIGHTS;
                    }
                    break;
                case KIRA_MG_POP_MOVE_RECEIVE:
                    if ((slot->flags & KIRA_MG_PFLAG_PIN) != 0U) {
                        viol = KIRA_MG_VIOL_PIN_MOVE;
                    } else if ((slot->flags & KIRA_MG_PFLAG_IMMOBILE) != 0U) {
                        viol = KIRA_MG_VIOL_IMMOBILE_MOVE;
                    } else if ((slot->rights_mask & KIRA_MPORT_RIGHT_RECEIVE) == 0U) {
                        viol = KIRA_MG_VIOL_RIGHTS;
                    }
                    break;
                case KIRA_MG_POP_DEALLOCATE:
                    if ((slot->flags & KIRA_MG_PFLAG_PIN) != 0U) {
                        viol = KIRA_MG_VIOL_PIN_MOVE;
                    } else if ((slot->flags & KIRA_MG_PFLAG_IMMOBILE) != 0U) {
                        viol = KIRA_MG_VIOL_IMMOBILE_MOVE;
                    } else {
                        volatile_zero_bytes(slot, sizeof(*slot));
                        if (hdr->active_ports > 0U) {
                            hdr->active_ports--;
                        }
                    }
                    break;
                case KIRA_MG_POP_PIN:
                    if ((slot->rights_mask & KIRA_MPORT_RIGHT_RECEIVE) == 0U) {
                        viol = KIRA_MG_VIOL_RIGHTS;
                    } else if (presented_context == 0ULL && slot->guard_context == 0ULL) {
                        viol = KIRA_MG_VIOL_CONTEXT_MISMATCH;
                    } else {
                        if (slot->guard_context == 0ULL) {
                            slot->guard_context = presented_context;
                        }
                        slot->flags |= (KIRA_MG_PFLAG_PIN | KIRA_MG_PFLAG_CONTEXT);
                    }
                    break;
                case KIRA_MG_POP_IMMOBILE:
                    if ((slot->rights_mask & (KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE)) == 0U) {
                        viol = KIRA_MG_VIOL_RIGHTS;
                    } else if (presented_context == 0ULL && slot->guard_context == 0ULL) {
                        viol = KIRA_MG_VIOL_CONTEXT_MISMATCH;
                    } else {
                        if (slot->guard_context == 0ULL) {
                            slot->guard_context = presented_context;
                        }
                        slot->flags |= (KIRA_MG_PFLAG_IMMOBILE | KIRA_MG_PFLAG_CONTEXT);
                    }
                    break;
                case KIRA_MG_POP_UNPIN:
                    if (!trusted_pair) {
                        viol = KIRA_MG_VIOL_UNPIN_DENIED;
                    } else if ((slot->flags & KIRA_MG_PFLAG_PIN) == 0U) {
                        viol = KIRA_MG_VIOL_DOUBLE_UNGUARD;
                    } else if (!mg_gen_u64_matches(slot->guard_context, presented_context)) {
                        viol = KIRA_MG_VIOL_CONTEXT_MISMATCH;
                    } else {
                        slot->flags &= ~KIRA_MG_PFLAG_PIN;
                    }
                    break;
                case KIRA_MG_POP_MARK_DEAD:
                    slot->rights_mask = 0U;
                    slot->flags = (slot->flags & KIRA_MG_PFLAG_CONTEXT) | KIRA_MG_PFLAG_DEAD_NAME;
                    if (hdr->active_ports > 0U) {
                        hdr->active_ports--;
                    }
                    hdr->dead_ports++;
                    break;
                default:
                    viol = KIRA_MG_VIOL_INVALID_ARG;
                    break;
            }
        }
    }

    if (viol == KIRA_MG_VIOL_NONE) {
        if (slot != NULL) {
            slot->violation_streak = 0U;
        }
        return KIRA_MG_ALLOW;
    }

    uint32_t streak = 1U;
    if (slot != NULL) {
        if (slot->violation_streak < UINT8_MAX) {
            slot->violation_streak++;
        }
        streak = (uint32_t)slot->violation_streak;
    }

    int8_t score = mg_gp_threat_score_i8(viol, streak, caller_domain,
                                         hdr->last_threat_score);
    kira_mg_verdict_t verdict = (score >= (int8_t)hdr->threat_threshold)
                                    ? KIRA_MG_DENY_ANOMALY
                                    : KIRA_MG_DENY_EXC_GUARD;
    mg_gp_append_violation(arena, port_name, presented_gen, presented_context,
                           op, viol, verdict, caller_domain, score, audit_arena);
    if (out_threat_score != NULL) {
        *out_threat_score = score;
    }
    return verdict;
}

/*
 * Contract: mg_gp_guard_context_bind
 *   requires:   valid initialized arena; audit_arena and out_threat_score may be NULL
 *   ensures:    validates flavor (non-zero subset of KIRA_MG_PFLAVOR_ALL) and
 *               non-zero guard_context, checks generation/domain/ownership,
 *               rejects DEAD_NAME and mismatched re-guard on an already-guarded
 *               slot, and binds guard_flavor + guard_context + attribute flags;
 *               routes denials through EXC_GUARD and the violation digest ring.
 *   terminates: O(port_capacity)
 *   effects:    mutates port slot, counters, and digest ring in *arena;
 *               optionally writes *out_threat_score and appends to *audit_arena
 */
static kira_mg_verdict_t mg_gp_guard_context_bind(mg_gp_arena_t *arena,
                                                  uint32_t port_name,
                                                  uint64_t presented_gen,
                                                  uint32_t flavor,
                                                  uint64_t new_context,
                                                  uint32_t caller_pid,
                                                  uint32_t caller_domain,
                                                  kira_mg_arena_t *audit_arena,
                                                  int8_t *out_threat_score) {
    if (out_threat_score != NULL) {
        *out_threat_score = 0;
    }
    if (mg_gp_arena_hdr_ro(arena) == NULL) {
        if (out_threat_score != NULL) {
            *out_threat_score = (int8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return KIRA_MG_DENY_EXC_GUARD;
    }

    mg_gp_arena_hdr_t *hdr = (mg_gp_arena_hdr_t *)arena->buf.ptr;
    mg_gp_entry_t *entries =
        (mg_gp_entry_t *)((uint8_t *)arena->buf.ptr + sizeof(mg_gp_arena_hdr_t));

    if (port_name == 0U || caller_domain == 0U ||
        (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        int8_t score = mg_gp_threat_score_i8(KIRA_MG_VIOL_INVALID_ARG, 1U,
                                             caller_domain, hdr->last_threat_score);
        kira_mg_verdict_t v = (score >= (int8_t)hdr->threat_threshold)
                                  ? KIRA_MG_DENY_ANOMALY
                                  : KIRA_MG_DENY_EXC_GUARD;
        mg_gp_append_violation(arena, port_name, presented_gen, new_context,
                               KIRA_MG_POP_PIN, KIRA_MG_VIOL_INVALID_ARG, v,
                               caller_domain, score, audit_arena);
        if (out_threat_score != NULL) {
            *out_threat_score = score;
        }
        return v;
    }

    if (!mg_gp_guard_flavor_valid(flavor, new_context)) {
        uint32_t viol = (flavor == KIRA_MG_PFLAVOR_NONE ||
                         (flavor & ~KIRA_MG_PFLAVOR_ALL) != 0U)
                            ? KIRA_MG_VIOL_FLAVOR_INVALID
                            : KIRA_MG_VIOL_CONTEXT_MISMATCH;
        int8_t score = mg_gp_guard_score_i8(viol != KIRA_MG_VIOL_FLAVOR_INVALID,
                                            new_context != 0ULL, false,
                                            caller_domain, hdr->last_threat_score);
        kira_mg_verdict_t v = (score >= (int8_t)hdr->threat_threshold)
                                  ? KIRA_MG_DENY_ANOMALY
                                  : KIRA_MG_DENY_EXC_GUARD;
        mg_gp_append_violation(arena, port_name, presented_gen, new_context,
                               KIRA_MG_POP_PIN, viol, v,
                               caller_domain, score, audit_arena);
        if (out_threat_score != NULL) {
            *out_threat_score = score;
        }
        return v;
    }

    mg_gp_entry_t *slot = NULL;
    for (uint32_t i = 0U; i < hdr->port_capacity; ++i) {
        if (entries[i].in_use != 0U && entries[i].port_name == port_name) {
            slot = &entries[i];
            break;
        }
    }

    uint32_t viol = KIRA_MG_VIOL_NONE;
    if (slot == NULL) {
        viol = KIRA_MG_VIOL_NOT_FOUND;
    } else if (!mg_gen_u64_matches(slot->generation, presented_gen)) {
        viol = KIRA_MG_VIOL_GEN_MISMATCH;
    } else if (kira_mach_guard_check_sip_boundary(hdr->sip_enforced != 0U,
                                                  slot->domain_flags,
                                                  caller_domain) != KIRA_MG_ALLOW) {
        viol = KIRA_MG_VIOL_DOMAIN;
    } else {
        bool trusted_pair =
            ((caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U);
        if (slot->owner_pid != caller_pid && !trusted_pair) {
            viol = KIRA_MG_VIOL_DOMAIN;
        } else if ((slot->flags & KIRA_MG_PFLAG_DEAD_NAME) != 0U) {
            viol = KIRA_MG_VIOL_DEAD_NAME;
        } else if ((slot->guard_flavor & ~KIRA_MG_PFLAVOR_ALL) != 0U) {
            viol = KIRA_MG_VIOL_FLAVOR_INVALID;
        } else if (slot->guard_flavor != KIRA_MG_PFLAVOR_NONE &&
                   !mg_gen_u64_matches(slot->guard_context, new_context)) {
            viol = KIRA_MG_VIOL_CONTEXT_MISMATCH;
        } else {
            slot->guard_context = new_context;
            slot->guard_flavor = (uint8_t)(slot->guard_flavor | (uint8_t)flavor);
            if ((flavor & (KIRA_MG_PFLAVOR_DESTRUCTION | KIRA_MG_PFLAVOR_MOVE_RECEIVE)) != 0U) {
                slot->flags |= KIRA_MG_PFLAG_PIN;
            }
            if ((flavor & KIRA_MG_PFLAVOR_IMMOBILE) != 0U) {
                slot->flags |= KIRA_MG_PFLAG_IMMOBILE;
            }
            if ((flavor & KIRA_MG_PFLAVOR_CONTEXT) != 0U) {
                slot->flags |= KIRA_MG_PFLAG_CONTEXT;
            }
            slot->flags |= KIRA_MG_PFLAG_CONTEXT;
            slot->violation_streak = 0U;
            return KIRA_MG_ALLOW;
        }
    }

    uint32_t streak = 1U;
    if (slot != NULL) {
        if (slot->violation_streak < UINT8_MAX) {
            slot->violation_streak++;
        }
        streak = (uint32_t)slot->violation_streak;
    }
    int8_t score = mg_gp_threat_score_i8(viol, streak, caller_domain,
                                         hdr->last_threat_score);
    kira_mg_verdict_t verdict = (score >= (int8_t)hdr->threat_threshold)
                                    ? KIRA_MG_DENY_ANOMALY
                                    : KIRA_MG_DENY_EXC_GUARD;
    mg_gp_append_violation(arena, port_name, presented_gen, new_context,
                           KIRA_MG_POP_PIN, viol, verdict, caller_domain,
                           score, audit_arena);
    if (out_threat_score != NULL) {
        *out_threat_score = score;
    }
    return verdict;
}

/*
 * Contract: mg_gp_guard_context_unbind
 *   requires:   valid initialized arena; audit_arena and out_threat_score may be NULL
 *   ensures:    validates flavor and non-zero guard_context, rejects unguarded
 *               slots (double-unguard), flavor mismatches, and constant-time
 *               guard_context mismatches fail-closed, and clears the matched
 *               guard flavor bits and corresponding attribute flags when none
 *               remain; routes denials through EXC_GUARD and the digest ring.
 *   terminates: O(port_capacity)
 *   effects:    mutates port slot, counters, and digest ring in *arena;
 *               optionally writes *out_threat_score and appends to *audit_arena
 */
static kira_mg_verdict_t mg_gp_guard_context_unbind(mg_gp_arena_t *arena,
                                                    uint32_t port_name,
                                                    uint64_t presented_gen,
                                                    uint32_t flavor,
                                                    uint64_t presented_context,
                                                    uint32_t caller_pid,
                                                    uint32_t caller_domain,
                                                    kira_mg_arena_t *audit_arena,
                                                    int8_t *out_threat_score) {
    if (out_threat_score != NULL) {
        *out_threat_score = 0;
    }
    if (mg_gp_arena_hdr_ro(arena) == NULL) {
        if (out_threat_score != NULL) {
            *out_threat_score = (int8_t)KIRA_MG_ANOMALY_MAX_SCORE;
        }
        return KIRA_MG_DENY_EXC_GUARD;
    }

    mg_gp_arena_hdr_t *hdr = (mg_gp_arena_hdr_t *)arena->buf.ptr;
    mg_gp_entry_t *entries =
        (mg_gp_entry_t *)((uint8_t *)arena->buf.ptr + sizeof(mg_gp_arena_hdr_t));

    if (port_name == 0U || caller_domain == 0U ||
        (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        int8_t score = mg_gp_threat_score_i8(KIRA_MG_VIOL_INVALID_ARG, 1U,
                                             caller_domain, hdr->last_threat_score);
        kira_mg_verdict_t v = (score >= (int8_t)hdr->threat_threshold)
                                  ? KIRA_MG_DENY_ANOMALY
                                  : KIRA_MG_DENY_EXC_GUARD;
        mg_gp_append_violation(arena, port_name, presented_gen, presented_context,
                               KIRA_MG_POP_UNPIN, KIRA_MG_VIOL_INVALID_ARG, v,
                               caller_domain, score, audit_arena);
        if (out_threat_score != NULL) {
            *out_threat_score = score;
        }
        return v;
    }

    if (!mg_gp_guard_flavor_valid(flavor, presented_context)) {
        uint32_t viol = (flavor == KIRA_MG_PFLAVOR_NONE ||
                         (flavor & ~KIRA_MG_PFLAVOR_ALL) != 0U)
                            ? KIRA_MG_VIOL_FLAVOR_INVALID
                            : KIRA_MG_VIOL_CONTEXT_MISMATCH;
        int8_t score = mg_gp_guard_score_i8(viol != KIRA_MG_VIOL_FLAVOR_INVALID,
                                            presented_context != 0ULL, false,
                                            caller_domain, hdr->last_threat_score);
        kira_mg_verdict_t v = (score >= (int8_t)hdr->threat_threshold)
                                  ? KIRA_MG_DENY_ANOMALY
                                  : KIRA_MG_DENY_EXC_GUARD;
        mg_gp_append_violation(arena, port_name, presented_gen, presented_context,
                               KIRA_MG_POP_UNPIN, viol, v,
                               caller_domain, score, audit_arena);
        if (out_threat_score != NULL) {
            *out_threat_score = score;
        }
        return v;
    }

    mg_gp_entry_t *slot = NULL;
    for (uint32_t i = 0U; i < hdr->port_capacity; ++i) {
        if (entries[i].in_use != 0U && entries[i].port_name == port_name) {
            slot = &entries[i];
            break;
        }
    }

    uint32_t viol = KIRA_MG_VIOL_NONE;
    if (slot == NULL) {
        viol = KIRA_MG_VIOL_NOT_FOUND;
    } else if (!mg_gen_u64_matches(slot->generation, presented_gen)) {
        viol = KIRA_MG_VIOL_GEN_MISMATCH;
    } else if (kira_mach_guard_check_sip_boundary(hdr->sip_enforced != 0U,
                                                  slot->domain_flags,
                                                  caller_domain) != KIRA_MG_ALLOW) {
        viol = KIRA_MG_VIOL_DOMAIN;
    } else {
        bool trusted_pair =
            ((caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U);
        if (slot->owner_pid != caller_pid && !trusted_pair) {
            viol = KIRA_MG_VIOL_DOMAIN;
        } else if ((slot->flags & KIRA_MG_PFLAG_DEAD_NAME) != 0U) {
            viol = KIRA_MG_VIOL_DEAD_NAME;
        } else if (slot->guard_flavor == KIRA_MG_PFLAVOR_NONE) {
            viol = KIRA_MG_VIOL_DOUBLE_UNGUARD;
        } else if ((slot->guard_flavor & ~KIRA_MG_PFLAVOR_ALL) != 0U ||
                   (slot->guard_flavor & (uint8_t)flavor) != (uint8_t)flavor) {
            viol = KIRA_MG_VIOL_FLAVOR_INVALID;
        } else if (!mg_gen_u64_matches(slot->guard_context, presented_context)) {
            viol = KIRA_MG_VIOL_CONTEXT_MISMATCH;
        } else {
            slot->guard_flavor = (uint8_t)(slot->guard_flavor & (uint8_t)(~flavor));
            if ((slot->guard_flavor &
                 (KIRA_MG_PFLAVOR_DESTRUCTION | KIRA_MG_PFLAVOR_MOVE_RECEIVE)) == 0U) {
                slot->flags &= ~KIRA_MG_PFLAG_PIN;
            }
            if ((slot->guard_flavor & KIRA_MG_PFLAVOR_IMMOBILE) == 0U) {
                slot->flags &= ~KIRA_MG_PFLAG_IMMOBILE;
            }
            if (slot->guard_flavor == KIRA_MG_PFLAVOR_NONE) {
                slot->flags &= ~KIRA_MG_PFLAG_CONTEXT;
                slot->guard_context = 0ULL;
            }
            slot->violation_streak = 0U;
            return KIRA_MG_ALLOW;
        }
    }

    uint32_t streak = 1U;
    if (slot != NULL) {
        if (slot->violation_streak < UINT8_MAX) {
            slot->violation_streak++;
        }
        streak = (uint32_t)slot->violation_streak;
    }
    int8_t score = mg_gp_threat_score_i8(viol, streak, caller_domain,
                                         hdr->last_threat_score);
    kira_mg_verdict_t verdict = (score >= (int8_t)hdr->threat_threshold)
                                    ? KIRA_MG_DENY_ANOMALY
                                    : KIRA_MG_DENY_EXC_GUARD;
    mg_gp_append_violation(arena, port_name, presented_gen, presented_context,
                           KIRA_MG_POP_UNPIN, viol, verdict, caller_domain,
                           score, audit_arena);
    if (out_threat_score != NULL) {
        *out_threat_score = score;
    }
    return verdict;
}

/*
 * Contract: mg_gp_verify_digest_chain
 *   requires:   arena may be NULL; out_verified_count may be NULL
 *   ensures:    replays the entire retained violation digest ring starting from
 *               anchor_digest, verifying prev_digest linkage, recomputed digest,
 *               strictly increasing seq_id, and tail_digest match; returns true
 *               iff intact, false on any tampering or invalid arena.
 *   terminates: O(digest_count)
 *   effects:    optionally writes *out_verified_count
 */
static bool mg_gp_verify_digest_chain(const mg_gp_arena_t *arena,
                                      uint32_t *out_verified_count) {
    if (out_verified_count != NULL) {
        *out_verified_count = 0U;
    }
    const mg_gp_arena_hdr_t *hdr = mg_gp_arena_hdr_ro(arena);
    if (hdr == NULL) {
        return false;
    }
    if (hdr->digest_count == 0U) {
        return (hdr->tail_digest == hdr->anchor_digest) &&
               (hdr->anchor_digest == hdr->genesis_digest);
    }

    const uint8_t *base = (const uint8_t *)arena->buf.ptr;
    const mg_viol_digest_entry_t *ring =
        (const mg_viol_digest_entry_t *)(base + (size_t)hdr->digest_offset);

    uint32_t start_idx = (hdr->digest_count < hdr->digest_capacity)
                             ? 0U
                             : hdr->digest_head;
    uint64_t expected_prev = hdr->anchor_digest;
    uint64_t prev_seq = 0ULL;

    for (uint32_t i = 0U; i < hdr->digest_count; ++i) {
        uint32_t phys_idx = (uint32_t)(((uint64_t)start_idx + (uint64_t)i) %
                                       (uint64_t)hdr->digest_capacity);
        const mg_viol_digest_entry_t *ev = &ring[phys_idx];
        if (ev->prev_digest != expected_prev) {
            return false;
        }
        if (i > 0U && ev->seq_id <= prev_seq) {
            return false;
        }
        uint64_t recomputed = mg_viol_compute_digest(ev->prev_digest, ev);
        if (recomputed != ev->digest) {
            return false;
        }
        expected_prev = ev->digest;
        prev_seq = ev->seq_id;
    }

    if (expected_prev != hdr->tail_digest) {
        return false;
    }
    if (out_verified_count != NULL) {
        *out_verified_count = hdr->digest_count;
    }
    return true;
}

/*
 * Exception port authorization & trap rate-limit gate.
 * Backed by a 2 MiB+ MADV_HUGEPAGE ring via kira_huge_alloc_tier (no 4 MiB cap),
 * enforcing strict monotonic timestamps, domain/entitlement/rights gates on
 * Mach exception masks, per-window rate limiting, and chained FNV-1a64 digests.
 */
#define KIRA_MG_EXCPORT_MAGIC          0x4B4D474550525431ULL /* "KMGEPRT1" */
#define KIRA_MG_EXCPORT_VERSION        1U
#define KIRA_MG_EXCPORT_FNV64_OFFSET   14695981039346656037ULL
#define KIRA_MG_EXCPORT_FNV64_PRIME    1099511628211ULL

/* Mach exception mask bits (modeled in pure ISO C11) */
#define KIRA_MG_EXCM_BAD_ACCESS        (1U << 0)
#define KIRA_MG_EXCM_BAD_INSTRUCTION   (1U << 1)
#define KIRA_MG_EXCM_ARITHMETIC        (1U << 2)
#define KIRA_MG_EXCM_SOFTWARE          (1U << 3)
#define KIRA_MG_EXCM_BREAKPOINT        (1U << 4)
#define KIRA_MG_EXCM_RESOURCE          (1U << 5)
#define KIRA_MG_EXCM_GUARD             (1U << 6)
#define KIRA_MG_EXCM_CORPSE_NOTIFY     (1U << 7)
#define KIRA_MG_EXCM_ALL               0xFFU
#define KIRA_MG_EXCM_PRIVILEGED        (KIRA_MG_EXCM_RESOURCE | KIRA_MG_EXCM_GUARD | KIRA_MG_EXCM_CORPSE_NOTIFY)

/* Exception behavior flags */
#define KIRA_MG_EXCB_DEFAULT           1U
#define KIRA_MG_EXCB_STATE             2U
#define KIRA_MG_EXCB_STATE_IDENTITY    3U
#define KIRA_MG_EXCB_MAX               3U

/* Rejection reason codes recorded in the chained audit ring */
#define KIRA_MG_EXCP_RSN_ALLOW         0U
#define KIRA_MG_EXCP_RSN_INVALID_ARG   1U
#define KIRA_MG_EXCP_RSN_TIME_REGRESS  2U
#define KIRA_MG_EXCP_RSN_DOMAIN_DENY   3U
#define KIRA_MG_EXCP_RSN_RIGHTS_DENY   4U
#define KIRA_MG_EXCP_RSN_RATE_LIMITED  5U

typedef struct mg_exc_port_req {
    uint64_t ts_ns;
    uint32_t port_name;
    uint32_t exc_mask;
    uint32_t behavior;
    uint32_t held_rights;
    uint32_t required_rights;
    uint32_t caller_domain;
    uint32_t entitlements;
} mg_exc_port_req_t;

typedef struct mg_exc_port_audit_entry {
    uint64_t seq_id;
    uint64_t ts_ns;
    uint64_t prev_digest;
    uint64_t digest;
    uint32_t port_name;
    uint32_t exc_mask;
    uint32_t behavior;
    uint32_t caller_domain;
    uint32_t verdict;
    uint32_t reason;
} mg_exc_port_audit_entry_t;

typedef struct mg_exc_port_ring_hdr {
    uint64_t magic;
    uint32_t version;
    uint32_t reserved;
    uint64_t arena_bytes;
    uint64_t window_duration_ns;
    uint64_t window_start_ns;
    uint64_t last_ts_ns;
    uint64_t next_seq_id;
    uint64_t genesis_digest;
    uint64_t anchor_digest;
    uint64_t tail_digest;
    uint32_t max_per_window;
    uint32_t window_count;
    uint32_t capacity;
    uint32_t head;
    uint32_t count;
    uint32_t allow_count;
    uint32_t deny_count;
    uint32_t rate_limit_count;
} mg_exc_port_ring_hdr_t;

typedef struct mg_exc_port_ring {
    kira_huge_buf_t buf;
    uint64_t        usable_bytes;
} mg_exc_port_ring_t;

/*
 * Contract: mg_exc_port_fnv64_u32
 *   requires:   none
 *   ensures:    folds all 4 little-endian bytes of v into FNV-1a64 state h and
 *               returns the updated digest.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t mg_exc_port_fnv64_u32(uint64_t h, uint32_t v) {
    for (uint32_t i = 0U; i < 4U; ++i) {
        h ^= (uint64_t)((v >> (i * 8U)) & 0xFFU);
        h *= KIRA_MG_EXCPORT_FNV64_PRIME;
    }
    return h;
}

/*
 * Contract: mg_exc_port_fnv64_u64
 *   requires:   none
 *   ensures:    folds all 8 little-endian bytes of v into FNV-1a64 state h and
 *               returns the updated digest.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t mg_exc_port_fnv64_u64(uint64_t h, uint64_t v) {
    for (uint32_t i = 0U; i < 8U; ++i) {
        h ^= ((v >> (i * 8U)) & 0xFFULL);
        h *= KIRA_MG_EXCPORT_FNV64_PRIME;
    }
    return h;
}

/*
 * Contract: mg_exc_port_compute_digest
 *   requires:   entry != NULL
 *   ensures:    computes the chained FNV-1a64 digest over prev_digest and every
 *               immutable field of *entry with no padding dependence.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t mg_exc_port_compute_digest(uint64_t prev_digest,
                                           const mg_exc_port_audit_entry_t *entry) {
    if (entry == NULL) {
        return 0ULL;
    }
    uint64_t h = mg_exc_port_fnv64_u64(KIRA_MG_EXCPORT_FNV64_OFFSET, prev_digest);
    h = mg_exc_port_fnv64_u64(h, entry->seq_id);
    h = mg_exc_port_fnv64_u64(h, entry->ts_ns);
    h = mg_exc_port_fnv64_u32(h, entry->port_name);
    h = mg_exc_port_fnv64_u32(h, entry->exc_mask);
    h = mg_exc_port_fnv64_u32(h, entry->behavior);
    h = mg_exc_port_fnv64_u32(h, entry->caller_domain);
    h = mg_exc_port_fnv64_u32(h, entry->verdict);
    h = mg_exc_port_fnv64_u32(h, entry->reason);
    return h;
}

/*
 * Contract: mg_exc_port_ring_hdr_ro
 *   requires:   ring may be NULL
 *   ensures:    returns a validated const pointer to the ring header iff *ring
 *               is initialized, truss-valid, and has consistent capacity/bounds;
 *               returns NULL otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const mg_exc_port_ring_hdr_t *mg_exc_port_ring_hdr_ro(
    const mg_exc_port_ring_t *ring) {
    if (ring == NULL || ring->buf.ptr == NULL) {
        return NULL;
    }
    if (ring->usable_bytes < sizeof(mg_exc_port_ring_hdr_t) ||
        ring->usable_bytes > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    if (ring->buf.mapped_len > 0U &&
        ring->usable_bytes > (uint64_t)ring->buf.mapped_len) {
        return NULL;
    }
    if (!kira_huge_truss_buf_valid(&ring->buf, (size_t)ring->usable_bytes) ||
        !kira_huge_truss_range_valid(ring->buf.ptr, (size_t)ring->usable_bytes)) {
        return NULL;
    }
    const mg_exc_port_ring_hdr_t *hdr =
        (const mg_exc_port_ring_hdr_t *)ring->buf.ptr;
    if (hdr->magic != KIRA_MG_EXCPORT_MAGIC ||
        hdr->version != KIRA_MG_EXCPORT_VERSION ||
        hdr->window_duration_ns == 0ULL ||
        hdr->max_per_window == 0U ||
        hdr->arena_bytes < sizeof(mg_exc_port_ring_hdr_t) ||
        hdr->arena_bytes > ring->usable_bytes ||
        hdr->capacity == 0U ||
        hdr->count > hdr->capacity ||
        hdr->head >= hdr->capacity) {
        return NULL;
    }
    uint64_t payload_bytes = hdr->arena_bytes - (uint64_t)sizeof(mg_exc_port_ring_hdr_t);
    uint64_t max_slots = payload_bytes / (uint64_t)sizeof(mg_exc_port_audit_entry_t);
    if ((uint64_t)hdr->capacity > max_slots) {
        return NULL;
    }
    return hdr;
}

/*
 * Contract: mg_exc_port_ring_destroy
 *   requires:   ring may be NULL
 *   ensures:    volatile-zeroes header (or full heap fallback), advises
 *               MADV_DONTNEED for mapped rings, releases the backing
 *               hugepage/heap allocation, and zeroes *ring.
 *   terminates: O(1) for mapped rings, O(usable_bytes) for heap fallback
 *   effects:    zeroes and frees ring->buf and clears *ring
 */
static void mg_exc_port_ring_destroy(mg_exc_port_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    if (ring->buf.ptr != NULL) {
        if (ring->buf.mapped_len > 0U) {
            if (ring->buf.mapped_len >= sizeof(mg_exc_port_ring_hdr_t)) {
                volatile_zero_bytes(ring->buf.ptr, sizeof(mg_exc_port_ring_hdr_t));
            }
            (void)kira_huge_dontneed(ring->buf.ptr, ring->buf.mapped_len);
        } else if (ring->usable_bytes > 0U &&
                   ring->usable_bytes <= (uint64_t)SIZE_MAX) {
            volatile_zero_bytes(ring->buf.ptr, (size_t)ring->usable_bytes);
        }
    }
    kira_huge_free(&ring->buf);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: mg_exc_port_ring_init
 *   requires:   ring != NULL, window_duration_ns > 0, max_per_window > 0
 *   ensures:    allocates at least max(min_bytes, 2 MiB) aligned to
 *               KIRA_HUGE_TIER_2M via kira_huge_alloc_tier (no 4 MiB cap),
 *               initializes the ring header and genesis FNV-1a64 digest, and
 *               returns 0 on success or -1 on failure with *ring zeroed.
 *   terminates: O(1) allocation
 *   effects:    allocates ring->buf and writes header into backing memory
 */
static int mg_exc_port_ring_init(mg_exc_port_ring_t *ring,
                                 size_t min_bytes,
                                 uint64_t window_duration_ns,
                                 uint32_t max_per_window) {
    if (ring == NULL || window_duration_ns == 0ULL || max_per_window == 0U) {
        return -1;
    }
    memset(ring, 0, sizeof(*ring));

    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    size_t aligned_bytes = kira_huge_align_up(req_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0U) {
        return -1;
    }

    if (!kira_huge_alloc_tier(aligned_bytes, KIRA_HUGE_TIER_2M, true, &ring->buf)) {
        return -1;
    }
    if (!kira_huge_truss_buf_valid(&ring->buf, aligned_bytes)) {
        kira_huge_free(&ring->buf);
        memset(ring, 0, sizeof(*ring));
        return -1;
    }

    size_t usable = (ring->buf.mapped_len > 0U) ? ring->buf.mapped_len : aligned_bytes;
    if (usable < sizeof(mg_exc_port_ring_hdr_t) + sizeof(mg_exc_port_audit_entry_t)) {
        kira_huge_free(&ring->buf);
        memset(ring, 0, sizeof(*ring));
        return -1;
    }

    uint64_t payload_bytes = (uint64_t)(usable - sizeof(mg_exc_port_ring_hdr_t));
    uint64_t slots = payload_bytes / (uint64_t)sizeof(mg_exc_port_audit_entry_t);
    if (slots == 0ULL) {
        kira_huge_free(&ring->buf);
        memset(ring, 0, sizeof(*ring));
        return -1;
    }
    uint32_t cap = (slots > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)slots;

    uint64_t genesis = mg_exc_port_fnv64_u64(KIRA_MG_EXCPORT_FNV64_OFFSET,
                                             KIRA_MG_EXCPORT_MAGIC);
    genesis = mg_exc_port_fnv64_u32(genesis, max_per_window);
    genesis = mg_exc_port_fnv64_u64(genesis, window_duration_ns);

    mg_exc_port_ring_hdr_t *hdr = (mg_exc_port_ring_hdr_t *)ring->buf.ptr;
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = KIRA_MG_EXCPORT_MAGIC;
    hdr->version = KIRA_MG_EXCPORT_VERSION;
    hdr->arena_bytes = (uint64_t)usable;
    hdr->window_duration_ns = window_duration_ns;
    hdr->max_per_window = max_per_window;
    hdr->next_seq_id = 1ULL;
    hdr->genesis_digest = genesis;
    hdr->anchor_digest = genesis;
    hdr->tail_digest = genesis;
    hdr->capacity = cap;

    ring->usable_bytes = (uint64_t)usable;
    return 0;
}

/*
 * Contract: mg_exc_port_append_audit
 *   requires:   hdr != NULL, ring != NULL
 *   ensures:    appends a chained FNV-1a64 audit entry to the ring buffer,
 *               advancing anchor_digest when overwriting the oldest entry so
 *               the retained ring remains verifiable.
 *   terminates: O(1)
 *   effects:    mutates ring entries and header counters/digests
 */
static void mg_exc_port_append_audit(mg_exc_port_ring_t *ring,
                                     mg_exc_port_ring_hdr_t *hdr,
                                     const mg_exc_port_req_t *req,
                                     kira_mg_verdict_t verdict,
                                     uint32_t reason) {
    uint8_t *base = (uint8_t *)ring->buf.ptr;
    mg_exc_port_audit_entry_t *entries =
        (mg_exc_port_audit_entry_t *)(base + sizeof(mg_exc_port_ring_hdr_t));

    if (hdr->count == hdr->capacity) {
        hdr->anchor_digest = entries[hdr->head].digest;
    }

    mg_exc_port_audit_entry_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.seq_id = hdr->next_seq_id;
    if (hdr->next_seq_id < UINT64_MAX) {
        hdr->next_seq_id++;
    }
    ev.ts_ns = (req != NULL) ? req->ts_ns : 0ULL;
    ev.prev_digest = hdr->tail_digest;
    ev.port_name = (req != NULL) ? req->port_name : 0U;
    ev.exc_mask = (req != NULL) ? req->exc_mask : 0U;
    ev.behavior = (req != NULL) ? req->behavior : 0U;
    ev.caller_domain = (req != NULL) ? req->caller_domain : 0U;
    ev.verdict = (uint32_t)verdict;
    ev.reason = reason;
    ev.digest = mg_exc_port_compute_digest(ev.prev_digest, &ev);

    entries[hdr->head] = ev;
    hdr->tail_digest = ev.digest;
    hdr->head = (hdr->head + 1U) % hdr->capacity;
    if (hdr->count < hdr->capacity) {
        hdr->count++;
    }
    if (verdict == KIRA_MG_ALLOW) {
        if (hdr->allow_count < UINT32_MAX) {
            hdr->allow_count++;
        }
    } else {
        if (hdr->deny_count < UINT32_MAX) {
            hdr->deny_count++;
        }
        if (reason == KIRA_MG_EXCP_RSN_RATE_LIMITED &&
            hdr->rate_limit_count < UINT32_MAX) {
            hdr->rate_limit_count++;
        }
    }
}

/*
 * Contract: mg_exc_port_authorize_and_record
 *   requires:   ring initialized; req may be NULL (fails closed)
 *   ensures:    validates strict monotonic timestamp (ts_ns > 0 and
 *               ts_ns >= last_ts_ns), port/mask/behavior/entitlement/domain
 *               bounds, port rights, and per-window rate limit fail-closed;
 *               records every decision in the chained FNV-1a64 audit ring.
 *   terminates: O(1)
 *   effects:    updates ring rate-limit window, timestamps, counters, and audit log
 */
static kira_mg_verdict_t mg_exc_port_authorize_and_record(
    mg_exc_port_ring_t *ring,
    const mg_exc_port_req_t *req) {
    if (mg_exc_port_ring_hdr_ro(ring) == NULL) {
        return KIRA_MG_DENY_EXC_GUARD;
    }
    mg_exc_port_ring_hdr_t *hdr = (mg_exc_port_ring_hdr_t *)ring->buf.ptr;

    if (req == NULL) {
        mg_exc_port_append_audit(ring, hdr, NULL, KIRA_MG_DENY_EXC_GUARD,
                                 KIRA_MG_EXCP_RSN_INVALID_ARG);
        return KIRA_MG_DENY_EXC_GUARD;
    }

    if (req->ts_ns == 0ULL || req->ts_ns < hdr->last_ts_ns) {
        mg_exc_port_append_audit(ring, hdr, req, KIRA_MG_DENY_EXC_GUARD,
                                 KIRA_MG_EXCP_RSN_TIME_REGRESS);
        return KIRA_MG_DENY_EXC_GUARD;
    }

    if (req->port_name == 0U ||
        req->exc_mask == 0U ||
        (req->exc_mask & ~KIRA_MG_EXCM_ALL) != 0U ||
        req->behavior == 0U ||
        req->behavior > KIRA_MG_EXCB_MAX ||
        req->caller_domain == 0U ||
        (req->caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U ||
        (req->entitlements & ~KIRA_MG_ENT_ALL) != 0U) {
        hdr->last_ts_ns = req->ts_ns;
        mg_exc_port_append_audit(ring, hdr, req, KIRA_MG_DENY_EXC_GUARD,
                                 KIRA_MG_EXCP_RSN_INVALID_ARG);
        return KIRA_MG_DENY_EXC_GUARD;
    }

    if ((req->exc_mask & KIRA_MG_EXCM_PRIVILEGED) != 0U) {
        bool trusted_domain =
            (req->caller_domain &
             (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U;
        bool has_platform = (req->entitlements & KIRA_MG_ENT_PLATFORM_BINARY) != 0U;
        if (!trusted_domain && !has_platform) {
            hdr->last_ts_ns = req->ts_ns;
            mg_exc_port_append_audit(ring, hdr, req, KIRA_MG_DENY_ENTITLEMENT,
                                     KIRA_MG_EXCP_RSN_DOMAIN_DENY);
            return KIRA_MG_DENY_ENTITLEMENT;
        }
    }

    if (kira_mach_guard_check_port_rights(req->held_rights,
                                          req->required_rights) != KIRA_MG_ALLOW) {
        hdr->last_ts_ns = req->ts_ns;
        mg_exc_port_append_audit(ring, hdr, req, KIRA_MG_DENY_RIGHTS,
                                 KIRA_MG_EXCP_RSN_RIGHTS_DENY);
        return KIRA_MG_DENY_RIGHTS;
    }

    if (hdr->window_start_ns == 0ULL ||
        (req->ts_ns - hdr->window_start_ns) >= hdr->window_duration_ns) {
        hdr->window_start_ns = req->ts_ns;
        hdr->window_count = 0U;
    }
    if (hdr->window_count >= hdr->max_per_window) {
        hdr->last_ts_ns = req->ts_ns;
        mg_exc_port_append_audit(ring, hdr, req, KIRA_MG_DENY_ANOMALY,
                                 KIRA_MG_EXCP_RSN_RATE_LIMITED);
        return KIRA_MG_DENY_ANOMALY;
    }

    hdr->last_ts_ns = req->ts_ns;
    hdr->window_count++;
    mg_exc_port_append_audit(ring, hdr, req, KIRA_MG_ALLOW,
                             KIRA_MG_EXCP_RSN_ALLOW);
    return KIRA_MG_ALLOW;
}

/*
 * Contract: mg_exc_port_verify_chain
 *   requires:   ring may be NULL; out_verified may be NULL
 *   ensures:    replays the chained FNV-1a64 digest across all retained audit
 *               entries from anchor_digest to tail_digest, verifying strict
 *               sequence ID ordering; returns true iff intact.
 *   terminates: O(count)
 *   effects:    optionally writes *out_verified
 */
static bool mg_exc_port_verify_chain(const mg_exc_port_ring_t *ring,
                                     uint32_t *out_verified) {
    if (out_verified != NULL) {
        *out_verified = 0U;
    }
    const mg_exc_port_ring_hdr_t *hdr = mg_exc_port_ring_hdr_ro(ring);
    if (hdr == NULL) {
        return false;
    }
    if (hdr->count == 0U) {
        return (hdr->tail_digest == hdr->anchor_digest) &&
               (hdr->anchor_digest == hdr->genesis_digest);
    }

    const uint8_t *base = (const uint8_t *)ring->buf.ptr;
    const mg_exc_port_audit_entry_t *entries =
        (const mg_exc_port_audit_entry_t *)(base + sizeof(mg_exc_port_ring_hdr_t));

    uint32_t start_idx = (hdr->count < hdr->capacity) ? 0U : hdr->head;
    uint64_t expected_prev = hdr->anchor_digest;
    uint64_t prev_seq = 0ULL;

    for (uint32_t i = 0U; i < hdr->count; ++i) {
        uint32_t phys = (uint32_t)(((uint64_t)start_idx + (uint64_t)i) %
                                   (uint64_t)hdr->capacity);
        const mg_exc_port_audit_entry_t *ev = &entries[phys];
        if (ev->prev_digest != expected_prev) {
            return false;
        }
        if (i > 0U && ev->seq_id <= prev_seq) {
            return false;
        }
        if (mg_exc_port_compute_digest(ev->prev_digest, ev) != ev->digest) {
            return false;
        }
        expected_prev = ev->digest;
        prev_seq = ev->seq_id;
    }

    if (expected_prev != hdr->tail_digest) {
        return false;
    }
    if (out_verified != NULL) {
        *out_verified = hdr->count;
    }
    return true;
}

/* =========================================================================
 * Hardened Mach Guard-Registry Arena (2 MiB+ HugePage tier, no 4 MiB cap)
 * Enforces immutable guard context tokens via constant-time equality,
 * blocks unguarded port destruction and PID/domain impersonation, rejects
 * W^X (WRITE|EXECUTE) transitions under strict CS policy, and emits a
 * deterministic 0-float INT8 integrity/anomaly score (127 fail-closed).
 * ========================================================================= */

#define KIRA_MG_REG_MAGIC           0x4B4D475245473130ULL /* "KMGREG10" */
#define KIRA_MG_REG_VERSION         1U

#define KIRA_MG_REG_STATE_FREE      0U
#define KIRA_MG_REG_STATE_GUARDED   1U
#define KIRA_MG_REG_STATE_DESTROYED 2U

#define KIRA_MG_REG_OP_USE          1U
#define KIRA_MG_REG_OP_DESTROY      2U
#define KIRA_MG_REG_OP_VM_PROT      3U
#define KIRA_MG_REG_OP_EXC_SET      4U

#define KIRA_MG_REG_SCORE_OK        ((int8_t)0)
#define KIRA_MG_REG_SCORE_FAIL      ((int8_t)127)

typedef struct mg_reg_entry {
    uint64_t guard_token;
    uint64_t generation;
    uint64_t seal_digest;
    uint32_t port_name;
    uint32_t owner_pid;
    uint32_t rights;
    uint32_t caller_domain;
    uint32_t state;
    uint32_t cs_strict;
} mg_reg_entry_t;

typedef struct mg_reg_arena_hdr {
    uint64_t magic;
    uint32_t version;
    uint32_t capacity;
    uint64_t arena_bytes;
    uint64_t next_generation;
    uint32_t active_count;
    uint32_t violation_count;
    int8_t   last_anomaly_score;
    uint8_t  reserved[7];
} mg_reg_arena_hdr_t;

typedef struct mg_reg_arena {
    kira_huge_buf_t buf;
    uint64_t        usable_bytes;
} mg_reg_arena_t;

/*
 * Contract: mg_reg_ct_eq_u64
 *   requires:   none
 *   ensures:    returns true iff expected == presented using constant-time
 *               byte-wise volatile XOR accumulation with no early branch.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool mg_reg_ct_eq_u64(uint64_t expected, uint64_t presented) {
    volatile uint8_t acc = 0U;
    for (uint32_t i = 0U; i < 8U; ++i) {
        uint8_t ea = (uint8_t)((expected >> (i * 8U)) & 0xFFULL);
        uint8_t eb = (uint8_t)((presented >> (i * 8U)) & 0xFFULL);
        acc = (uint8_t)(acc | (uint8_t)(ea ^ eb));
    }
    return acc == 0U;
}

/*
 * Contract: mg_reg_entry_seal
 *   requires:   entry != NULL
 *   ensures:    returns deterministic FNV-1a64 integrity seal over all fields
 *               of *entry excluding seal_digest itself.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t mg_reg_entry_seal(const mg_reg_entry_t *entry) {
    if (entry == NULL) {
        return 0ULL;
    }
    uint64_t h = mg_exc_port_fnv64_u64(KIRA_MG_EXCPORT_FNV64_OFFSET,
                                       entry->guard_token);
    h = mg_exc_port_fnv64_u64(h, entry->generation);
    h = mg_exc_port_fnv64_u32(h, entry->port_name);
    h = mg_exc_port_fnv64_u32(h, entry->owner_pid);
    h = mg_exc_port_fnv64_u32(h, entry->rights);
    h = mg_exc_port_fnv64_u32(h, entry->caller_domain);
    h = mg_exc_port_fnv64_u32(h, entry->state);
    h = mg_exc_port_fnv64_u32(h, entry->cs_strict);
    return h;
}

/*
 * Contract: mg_reg_arena_hdr_ro
 *   requires:   arena may be NULL
 *   ensures:    returns a validated const header pointer iff *arena is
 *               initialized, truss-valid, and capacity fits inside usable_bytes.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const mg_reg_arena_hdr_t *mg_reg_arena_hdr_ro(
    const mg_reg_arena_t *arena) {
    if (arena == NULL || arena->buf.ptr == NULL) {
        return NULL;
    }
    if (arena->usable_bytes < sizeof(mg_reg_arena_hdr_t) ||
        arena->usable_bytes > (uint64_t)SIZE_MAX) {
        return NULL;
    }
    if (arena->buf.mapped_len > 0U &&
        arena->usable_bytes > (uint64_t)arena->buf.mapped_len) {
        return NULL;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, (size_t)arena->usable_bytes) ||
        !kira_huge_truss_range_valid(arena->buf.ptr, (size_t)arena->usable_bytes)) {
        return NULL;
    }
    const mg_reg_arena_hdr_t *hdr = (const mg_reg_arena_hdr_t *)arena->buf.ptr;
    if (hdr->magic != KIRA_MG_REG_MAGIC ||
        hdr->version != KIRA_MG_REG_VERSION ||
        hdr->next_generation == 0ULL ||
        hdr->arena_bytes < sizeof(mg_reg_arena_hdr_t) ||
        hdr->arena_bytes > arena->usable_bytes ||
        hdr->capacity == 0U ||
        hdr->active_count > hdr->capacity) {
        return NULL;
    }
    uint64_t payload = hdr->arena_bytes - (uint64_t)sizeof(mg_reg_arena_hdr_t);
    uint64_t max_slots = payload / (uint64_t)sizeof(mg_reg_entry_t);
    if ((uint64_t)hdr->capacity > max_slots) {
        return NULL;
    }
    return hdr;
}

/*
 * Contract: mg_reg_arena_destroy
 *   requires:   arena may be NULL
 *   ensures:    volatile-zeroes header (or full heap fallback), advises
 *               MADV_DONTNEED for mapped arenas, releases the backing
 *               HugePage allocation, and zeroes *arena.
 *   terminates: O(1) for mapped arenas, O(usable_bytes) for heap fallback
 *   effects:    zeroes and frees arena->buf and clears *arena
 */
static void mg_reg_arena_destroy(mg_reg_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->buf.ptr != NULL) {
        if (arena->buf.mapped_len > 0U) {
            if (arena->buf.mapped_len >= sizeof(mg_reg_arena_hdr_t)) {
                volatile_zero_bytes(arena->buf.ptr, sizeof(mg_reg_arena_hdr_t));
            }
            (void)kira_huge_dontneed(arena->buf.ptr, arena->buf.mapped_len);
        } else if (arena->usable_bytes > 0U &&
                   arena->usable_bytes <= (uint64_t)SIZE_MAX) {
            volatile_zero_bytes(arena->buf.ptr, (size_t)arena->usable_bytes);
        }
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: mg_reg_arena_init
 *   requires:   arena != NULL
 *   ensures:    allocates at least max(min_bytes, 2 MiB) aligned to
 *               KIRA_HUGE_TIER_2M via kira_huge_alloc_tier (no 4 MiB cap),
 *               initializes the registry header, and returns 0 on success or
 *               -1 on failure with *arena zeroed.
 *   terminates: O(1) allocation
 *   effects:    allocates arena->buf and writes header into backing memory
 */
static int mg_reg_arena_init(mg_reg_arena_t *arena, size_t min_bytes) {
    if (arena == NULL) {
        return -1;
    }
    memset(arena, 0, sizeof(*arena));

    size_t req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    size_t aligned_bytes = kira_huge_align_up(req_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0U) {
        return -1;
    }

    if (!kira_huge_alloc_tier(aligned_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf)) {
        return -1;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, aligned_bytes)) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return -1;
    }

    size_t usable = (arena->buf.mapped_len > 0U) ? arena->buf.mapped_len : aligned_bytes;
    if (usable < sizeof(mg_reg_arena_hdr_t) + sizeof(mg_reg_entry_t)) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return -1;
    }

    uint64_t payload = (uint64_t)(usable - sizeof(mg_reg_arena_hdr_t));
    uint64_t slots = payload / (uint64_t)sizeof(mg_reg_entry_t);
    if (slots == 0ULL) {
        kira_huge_free(&arena->buf);
        memset(arena, 0, sizeof(*arena));
        return -1;
    }

    mg_reg_arena_hdr_t *hdr = (mg_reg_arena_hdr_t *)arena->buf.ptr;
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = KIRA_MG_REG_MAGIC;
    hdr->version = KIRA_MG_REG_VERSION;
    hdr->capacity = (slots > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)slots;
    hdr->arena_bytes = (uint64_t)usable;
    hdr->next_generation = 1ULL;
    hdr->last_anomaly_score = KIRA_MG_REG_SCORE_OK;

    arena->usable_bytes = (uint64_t)usable;
    return 0;
}

/*
 * Contract: mg_reg_bind
 *   requires:   arena initialized, port_name != 0, owner_pid != 0,
 *               guard_token != 0, out_generation != NULL
 *   ensures:    binds an immutable guard context token and integrity seal to
 *               port_name in a free slot with monotonic generation; rejects
 *               duplicate active port names and invalid rights/domains.
 *   terminates: O(capacity)
 *   effects:    writes one registry slot, increments active_count and
 *               next_generation, writes *out_generation
 */
static int mg_reg_bind(mg_reg_arena_t *arena,
                       uint32_t port_name,
                       uint32_t owner_pid,
                       uint32_t rights,
                       uint32_t caller_domain,
                       uint64_t guard_token,
                       bool cs_strict,
                       uint64_t *out_generation) {
    if (out_generation != NULL) {
        *out_generation = 0ULL;
    }
    if (mg_reg_arena_hdr_ro(arena) == NULL || out_generation == NULL) {
        return -1;
    }
    if (port_name == 0U || owner_pid == 0U || guard_token == 0ULL) {
        return -1;
    }
    if (rights == 0U || (rights & ~KIRA_MPORT_RIGHT_ALL) != 0U) {
        return -1;
    }
    if (caller_domain == 0U || (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        return -1;
    }

    mg_reg_arena_hdr_t *hdr = (mg_reg_arena_hdr_t *)arena->buf.ptr;
    mg_reg_entry_t *entries =
        (mg_reg_entry_t *)((uint8_t *)arena->buf.ptr + sizeof(mg_reg_arena_hdr_t));

    uint32_t free_idx = hdr->capacity;
    for (uint32_t i = 0U; i < hdr->capacity; ++i) {
        if (entries[i].state == KIRA_MG_REG_STATE_GUARDED &&
            entries[i].port_name == port_name) {
            return -1;
        }
        if (free_idx == hdr->capacity && entries[i].state == KIRA_MG_REG_STATE_FREE) {
            free_idx = i;
        }
    }
    if (free_idx == hdr->capacity) {
        return -1;
    }

    uint64_t next_gen = 0ULL;
    if (!mg_check_gen_u64_advance(hdr->next_generation, &next_gen)) {
        return -1;
    }
    uint64_t gen = hdr->next_generation;
    hdr->next_generation = next_gen;

    mg_reg_entry_t *slot = &entries[free_idx];
    slot->guard_token = guard_token;
    slot->generation = gen;
    slot->port_name = port_name;
    slot->owner_pid = owner_pid;
    slot->rights = rights;
    slot->caller_domain = caller_domain;
    slot->state = KIRA_MG_REG_STATE_GUARDED;
    slot->cs_strict = cs_strict ? 1U : 0U;
    slot->seal_digest = mg_reg_entry_seal(slot);

    hdr->active_count++;
    *out_generation = gen;
    return 0;
}

/*
 * Contract: mg_reg_check_op
 *   requires:   arena initialized, out_score may be NULL
 *   ensures:    verifies slot integrity seal, GUARDED state, constant-time
 *               immutable guard_token and generation match, PID/domain
 *               anti-impersonation, and strict CS W^X policy for OP_VM_PROT;
 *               on any violation emits *out_score = 127 (fail-closed) and
 *               increments violation_count; on allow emits *out_score = 0.
 *   terminates: O(capacity)
 *   effects:    updates header violation_count/last_anomaly_score; transitions
 *               entry state to DESTROYED on authorized OP_DESTROY
 */
static kira_mg_verdict_t mg_reg_check_op(mg_reg_arena_t *arena,
                                         uint32_t port_name,
                                         uint64_t presented_gen,
                                         uint64_t presented_token,
                                         uint32_t caller_pid,
                                         uint32_t caller_domain,
                                         uint32_t op,
                                         uint32_t next_vm_prot,
                                         int8_t *out_score) {
    if (out_score != NULL) {
        *out_score = KIRA_MG_REG_SCORE_FAIL;
    }
    if (mg_reg_arena_hdr_ro(arena) == NULL) {
        return KIRA_MG_DENY_ANOMALY;
    }
    mg_reg_arena_hdr_t *hdr = (mg_reg_arena_hdr_t *)arena->buf.ptr;
    mg_reg_entry_t *entries =
        (mg_reg_entry_t *)((uint8_t *)arena->buf.ptr + sizeof(mg_reg_arena_hdr_t));

    if (port_name == 0U || caller_domain == 0U ||
        (caller_domain & ~KIRA_MG_DOMAIN_ALL) != 0U) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_EXC_GUARD;
    }

    mg_reg_entry_t *slot = NULL;
    for (uint32_t i = 0U; i < hdr->capacity; ++i) {
        if (entries[i].port_name == port_name &&
            entries[i].state != KIRA_MG_REG_STATE_FREE) {
            slot = &entries[i];
            break;
        }
    }
    if (slot == NULL) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_EXC_GUARD;
    }

    /* Fail closed on in-memory tampering of the guard entry */
    if (!mg_reg_ct_eq_u64(slot->seal_digest, mg_reg_entry_seal(slot))) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_ANOMALY;
    }

    /* Block operations against already-destroyed or unguarded ports */
    if (slot->state != KIRA_MG_REG_STATE_GUARDED) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_EXC_GUARD;
    }

    /* Constant-time verification of immutable guard context token & generation */
    if (presented_token == 0ULL ||
        !mg_reg_ct_eq_u64(slot->guard_token, presented_token) ||
        presented_gen == 0ULL ||
        !mg_reg_ct_eq_u64(slot->generation, presented_gen)) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_EXC_GUARD;
    }

    /* Anti-impersonation check: owner PID or trusted SIP/SEP domain required */
    bool trusted_domain =
        (caller_domain & (KIRA_MG_DOMAIN_SIP_SYSTEM | KIRA_MG_DOMAIN_SEP_ENCLAVE)) != 0U;
    if (caller_pid != slot->owner_pid && !trusted_domain) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }
    if ((caller_domain & slot->caller_domain) == 0U && !trusted_domain) {
        if (hdr->violation_count < UINT32_MAX) {
            hdr->violation_count++;
        }
        hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
        return KIRA_MG_DENY_SIP_BOUNDARY;
    }

    switch (op) {
        case KIRA_MG_REG_OP_USE:
            break;

        case KIRA_MG_REG_OP_DESTROY:
            slot->state = KIRA_MG_REG_STATE_DESTROYED;
            slot->seal_digest = mg_reg_entry_seal(slot);
            if (hdr->active_count > 0U) {
                hdr->active_count--;
            }
            break;

        case KIRA_MG_REG_OP_VM_PROT: {
            if ((next_vm_prot & ~KIRA_MG_VM_PROT_ALL) != 0U) {
                if (hdr->violation_count < UINT32_MAX) {
                    hdr->violation_count++;
                }
                hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
                return KIRA_MG_DENY_WX_VIOLATION;
            }
            uint32_t wx_bits = KIRA_MG_VM_PROT_WRITE | KIRA_MG_VM_PROT_EXECUTE;
            if (slot->cs_strict != 0U && (next_vm_prot & wx_bits) == wx_bits) {
                if (hdr->violation_count < UINT32_MAX) {
                    hdr->violation_count++;
                }
                hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
                return KIRA_MG_DENY_WX_VIOLATION;
            }
            break;
        }

        case KIRA_MG_REG_OP_EXC_SET:
            if (kira_mach_guard_check_port_rights(
                    slot->rights,
                    KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE) != KIRA_MG_ALLOW) {
                if (hdr->violation_count < UINT32_MAX) {
                    hdr->violation_count++;
                }
                hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
                return KIRA_MG_DENY_RIGHTS;
            }
            break;

        default:
            if (hdr->violation_count < UINT32_MAX) {
                hdr->violation_count++;
            }
            hdr->last_anomaly_score = KIRA_MG_REG_SCORE_FAIL;
            return KIRA_MG_DENY_EXC_GUARD;
    }

    hdr->last_anomaly_score = KIRA_MG_REG_SCORE_OK;
    if (out_score != NULL) {
        *out_score = KIRA_MG_REG_SCORE_OK;
    }
    return KIRA_MG_ALLOW;
}

/*
 * Contract: kira_mach_guard_selftest
 *   requires:   none
 *   ensures:    verifies all MachGuard subsystems (traps, BSD, port rights &
 *               dispositions, SUD PC, FairPlay, IPC gate, audit token, voucher,
 *               OOL bounds, SIP/SEP vault, W^X/VM_PROT/segment, PAC/hardened
 *               runtime, anti-TOCTOU copy-in, 2 MiB+ HugePage arena with no
 *               4 MiB cap, and 0-float INT8 anomaly scoring).
 *   terminates: O(1) bounded
 *   effects:    uses stack-local state and temporary 2 MiB+ HugePage arenas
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

    /* 3. Mach port rights bitmask & disposition validation */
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
    if (kira_mach_guard_check_port_disposition(KIRA_MG_DISP_COPY_SEND,
                                               KIRA_MPORT_RIGHT_SEND) != KIRA_MG_ALLOW ||
        kira_mach_guard_check_port_disposition(KIRA_MG_DISP_MAKE_SEND,
                                               KIRA_MPORT_RIGHT_SEND) != KIRA_MG_DENY_RIGHTS ||
        kira_mach_guard_check_port_disposition(KIRA_MG_DISP_COPY_RECEIVE,
                                               KIRA_MPORT_RIGHT_ALL) != KIRA_MG_DENY_RIGHTS) {
        return -60;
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

    /* 9. W^X / VM_PROT, segment protection, & entitled trap enforcement */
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

    kira_mg_segment_desc_t seg_text = {
        .vmaddr = (uintptr_t)0x100004000ULL,
        .vmsize = 0x10000U,
        .initprot = rx,
        .maxprot = rx,
        .is_code_segment = true
    };
    if (kira_mach_guard_check_segment_wx(&seg_text, KIRA_MG_ENT_NONE,
                                         KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW) {
        return -61;
    }
    kira_mg_segment_desc_t seg_bad_text = seg_text;
    seg_bad_text.initprot = rw;
    seg_bad_text.maxprot = rwx;
    if (kira_mach_guard_check_segment_wx(&seg_bad_text, KIRA_MG_ENT_NONE,
                                         KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_WX_VIOLATION) {
        return -62;
    }

    /* 10. Audit token, Mach voucher, & OOL memory bounds verification */
    kira_mg_audit_token_t tok = {
        .val = { 501U, 501U, 20U, 501U, 20U, 4242U, 100001U, 17U }
    };
    if (kira_mach_guard_verify_audit_token(&tok, 501U, 4242U,
                                           KIRA_MG_DOMAIN_APP_SANDBOX,
                                           KIRA_MG_ENT_NONE) != KIRA_MG_ALLOW) {
        return -63;
    }
    tok.val[7] = 0U; /* zero pidversion -> stale/forged */
    if (kira_mach_guard_verify_audit_token(&tok, 501U, 4242U,
                                           KIRA_MG_DOMAIN_APP_SANDBOX,
                                           KIRA_MG_ENT_NONE) != KIRA_MG_DENY_AUDIT_TOKEN) {
        return -64;
    }

    kira_mg_voucher_desc_t vch = {
        .handle = 0x11U,
        .parent_handle = 0x01U,
        .generation = 2U,
        .owner_pid = 4242U,
        .rights = KIRA_MPORT_RIGHT_SEND,
        .state = KIRA_MG_VOUCHER_ALIVE,
        .depth = 1U,
        .base_prio = 31U,
        .eff_prio = 47U
    };
    if (kira_mach_guard_verify_voucher(&vch, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                       KIRA_MPORT_RIGHT_SEND) != KIRA_MG_ALLOW) {
        return -65;
    }
    vch.parent_handle = vch.handle; /* self-cycle */
    if (kira_mach_guard_verify_voucher(&vch, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                       KIRA_MPORT_RIGHT_SEND) != KIRA_MG_DENY_VOUCHER) {
        return -66;
    }

    kira_mg_ool_desc_t ool = {
        .addr = (uintptr_t)0x20000000U,
        .size = 8192U,
        .alignment = KIRA_MG_OOL_PAGE_SIZE,
        .copy_strategy = KIRA_MG_OOL_COPY_VIRTUAL,
        .protection = rw,
        .deallocate = false
    };
    if (kira_mach_guard_check_ool_desc(&ool, KIRA_MG_OOL_DEFAULT_MAX,
                                       KIRA_MG_ENT_NONE,
                                       KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW) {
        return -67;
    }
    ool.addr = (uintptr_t)0x20000010U; /* unaligned for VIRTUAL copy */
    if (kira_mach_guard_check_ool_desc(&ool, KIRA_MG_OOL_DEFAULT_MAX,
                                       KIRA_MG_ENT_NONE,
                                       KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_OOL_BOUNDS) {
        return -68;
    }

    /* 11. PAC & Hardened Runtime enforcement */
    uint64_t pac_ptr = 0xA531000100004000ULL;
    if (kira_mach_guard_check_pac_and_hardened_runtime(
            pac_ptr, 0xA531U,
            KIRA_MG_HR_HARDENED_RUNTIME | KIRA_MG_HR_LIBRARY_VALIDATION | KIRA_MG_HR_PAC_ARM64E,
            KIRA_MG_ENT_NONE, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW) {
        return -69;
    }
    if (kira_mach_guard_check_pac_and_hardened_runtime(
            0x0000000100004000ULL, 0xA531U,
            KIRA_MG_HR_HARDENED_RUNTIME | KIRA_MG_HR_PAC_ARM64E,
            KIRA_MG_ENT_NONE, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_PAC_AUTH) {
        return -70;
    }
    if (kira_mach_guard_check_pac_and_hardened_runtime(
            pac_ptr, 0xA531U,
            KIRA_MG_HR_HARDENED_RUNTIME | KIRA_MG_HR_ALLOW_DYLD_ENV,
            KIRA_MG_ENT_DYLIB_ENV, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_HARDENED_RT) {
        return -71;
    }
    if (kira_mach_guard_check_pac_and_hardened_runtime(
            pac_ptr, 0x10000A531ULL,
            KIRA_MG_HR_HARDENED_RUNTIME | KIRA_MG_HR_PAC_ARM64E,
            KIRA_MG_ENT_NONE, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_PAC_AUTH) {
        return -92;
    }

    /* 12. Anti-TOCTOU copy-in validation */
    typedef struct {
        uint32_t magic;
        uint32_t version;
        uint64_t payload;
    } test_copyin_msg_t;
    test_copyin_msg_t u_msg = { 0x4B4D4754U, 1U, 0xCAFEBABEULL };
    test_copyin_msg_t k_msg;
    memset(&k_msg, 0, sizeof(k_msg));
    if (kira_mach_guard_copyin_validate(&u_msg, &k_msg, sizeof(k_msg), sizeof(k_msg),
                                        0x4B4D4754U, 0U,
                                        1U, offsetof(test_copyin_msg_t, version)) != KIRA_MG_ALLOW ||
        k_msg.payload != 0xCAFEBABEULL) {
        return -72;
    }
    u_msg.magic = 0xBAD00000U;
    if (kira_mach_guard_copyin_validate(&u_msg, &k_msg, sizeof(k_msg), sizeof(k_msg),
                                        0x4B4D4754U, 0U,
                                        1U, offsetof(test_copyin_msg_t, version)) != KIRA_MG_DENY_TOCTOU ||
        k_msg.payload != 0U) {
        return -73;
    }

    /* 13. 0-float INT8 trap-sequence anomaly scoring */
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
    kira_mg_seq_tracker_t bad_seq = seq;
    uint8_t bad_score = 0U;
    bad_seq.last_score = (uint8_t)(KIRA_MG_ANOMALY_MAX_SCORE + 1U);
    if (kira_mach_guard_seq_score_trap(&bad_seq, KIRA_MG_TRAP_TASK_SELF,
                                       KIRA_MG_DOMAIN_APP_SANDBOX,
                                       &bad_score) != KIRA_MG_DENY_ANOMALY ||
        bad_score != (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE) {
        return -85;
    }

    /* 14. 2 MiB+ MADV_HUGEPAGE policy/audit arena (verify no 4 MiB cap) */
    kira_mg_arena_t arena;
    if (kira_mach_guard_arena_init(&arena, 3U * KIRA_HUGEPAGE_SIZE, KIRA_MG_ENT_JIT, true) != 0) {
        return -56;
    }
    if (arena.usable_bytes < 3U * KIRA_HUGEPAGE_SIZE) {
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
    kira_mg_guard_exception_t exc = {
        .guard_type = KIRA_MG_GUARD_TYPE_FD,
        .flavor = KIRA_MG_FD_OP_CLOSE,
        .target_id = 7U,
        .guard_id = 0xDEADBEEFCAFE0001ULL,
        .caller_domain = KIRA_MG_DOMAIN_APP_SANDBOX,
        .fatal_policy = true
    };
    if (kira_mach_guard_enforce_exception(&exc, &arena) != KIRA_MG_DENY_EXC_GUARD ||
        kira_mach_guard_enforce_exception(NULL, NULL) != KIRA_MG_DENY_EXC_GUARD) {
        kira_mach_guard_arena_destroy(&arena);
        return -74;
    }
    if (kira_mach_guard_arena_audit_count(&arena) != 2U ||
        kira_mach_guard_arena_get_audit(&arena, 1U, &ev) != 0 ||
        ev.event_kind != KIRA_MG_AUDIT_KIND_EXC_GUARD ||
        ev.verdict != (uint32_t)KIRA_MG_DENY_EXC_GUARD) {
        kira_mach_guard_arena_destroy(&arena);
        return -75;
    }
    kira_mach_guard_arena_destroy(&arena);
    if (arena.buf.ptr != NULL || arena.buf.mapped_len != 0U || arena.usable_bytes != 0U) {
        return -84;
    }

    /* 15. Guarded-FD capability table & unbypassable guard flags */
    kira_mg_guarded_fd_table_t fd_tbl;
    if (kira_mach_guard_fd_table_init(&fd_tbl, true) != 0) {
        return -76;
    }
    uint64_t g1 = 0x1122334455667788ULL;
    uint64_t g2 = 0x8877665544332211ULL;
    if (kira_mach_guard_fd_register(&fd_tbl, 7, g1,
                                    KIRA_MG_FD_GUARD_CLOSE | KIRA_MG_FD_GUARD_DUP |
                                    KIRA_MG_FD_GUARD_SOCKET_IPC | KIRA_MG_FD_GUARD_FILEPORT,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != 0) {
        return -77;
    }
    if (kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_READ, 0ULL,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_CLOSE, 0ULL,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_EXC_GUARD ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_DUP, g1,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_EXC_GUARD ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_SOCKET_IPC, g1,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_EXC_GUARD ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_FILEPORT, g1,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_EXC_GUARD) {
        return -78;
    }
    if (kira_mach_guard_fd_change_guard(&fd_tbl, 7, g1, g2,
                                        KIRA_MG_FD_GUARD_CLOSE | KIRA_MG_FD_GUARD_WRITE,
                                        4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_WRITE, g1,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_EXC_GUARD ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_WRITE, g2,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW) {
        return -79;
    }
    if (kira_mach_guard_fd_close(&fd_tbl, 7, g2, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_ALLOW ||
        kira_mach_guard_fd_check_op(&fd_tbl, 7, KIRA_MG_FD_OP_READ, 0ULL,
                                    4242U, KIRA_MG_DOMAIN_APP_SANDBOX) != KIRA_MG_DENY_GUARDED_FD) {
        return -80;
    }

    /* 16. Hardened voucher structural & priority bounds */
    kira_mg_voucher_desc_t bad_vch = vch;
    bad_vch.parent_handle = 0U; /* depth=1 but parent=0 */
    if (kira_mach_guard_verify_voucher(&bad_vch, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                       KIRA_MPORT_RIGHT_SEND) != KIRA_MG_DENY_VOUCHER) {
        return -81;
    }
    bad_vch = vch;
    bad_vch.depth = 0U; /* root voucher with non-zero parent */
    if (kira_mach_guard_verify_voucher(&bad_vch, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                       KIRA_MPORT_RIGHT_SEND) != KIRA_MG_DENY_VOUCHER) {
        return -82;
    }
    bad_vch = vch;
    bad_vch.eff_prio = 200U; /* exceeds KIRA_MG_VOUCHER_MAX_PRIO */
    if (kira_mach_guard_verify_voucher(&bad_vch, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                       KIRA_MPORT_RIGHT_SEND) != KIRA_MG_DENY_VOUCHER) {
        return -83;
    }

    /* 17. Port lock ordering, u64 generation wraparound, entitlement intersection, and INT8 risk score */
    static const uint32_t ordered_ports[3] = { 0x10U, 0x20U, 0x30U };
    static const uint32_t dup_ports[3] = { 0x10U, 0x20U, 0x20U };
    static const uint32_t cycle_ports[3] = { 0x10U, 0x30U, 0x20U };
    static const uint32_t zero_port[1] = { 0U };
    if (!mg_check_port_lock_order(ordered_ports, 3U) ||
        !mg_check_port_lock_order(NULL, 0U) ||
        mg_check_port_lock_order(NULL, 1U) ||
        mg_check_port_lock_order(dup_ports, 3U) ||
        mg_check_port_lock_order(cycle_ports, 3U) ||
        mg_check_port_lock_order(zero_port, 1U)) {
        return -86;
    }

    uint64_t next_gen = 0ULL;
    if (!mg_check_gen_u64_advance(41ULL, &next_gen) || next_gen != 42ULL) {
        return -87;
    }
    if (mg_check_gen_u64_advance(0ULL, &next_gen) || next_gen != 0ULL ||
        mg_check_gen_u64_advance(UINT64_MAX, &next_gen) || next_gen != 0ULL ||
        mg_check_gen_u64_advance(1ULL, NULL)) {
        return -88;
    }

    uint32_t eff_ent = KIRA_MG_ENT_ALL;
    uint32_t ent_a = KIRA_MG_ENT_JIT | KIRA_MG_ENT_PLATFORM_BINARY;
    uint32_t ent_b = KIRA_MG_ENT_JIT;
    if (!mg_intersect_entitlements(ent_a, ent_b, &eff_ent) ||
        eff_ent != KIRA_MG_ENT_JIT) {
        return -89;
    }
    if (mg_intersect_entitlements(ent_a, ~KIRA_MG_ENT_ALL, &eff_ent) ||
        eff_ent != KIRA_MG_ENT_NONE ||
        mg_intersect_entitlements(~KIRA_MG_ENT_ALL, ent_b, &eff_ent) ||
        eff_ent != KIRA_MG_ENT_NONE ||
        mg_intersect_entitlements(ent_a, ent_b, NULL)) {
        return -90;
    }

    if (mg_compute_guard_risk_score(true, true, true, 0U) != 0 ||
        mg_compute_guard_risk_score(true, true, true, 25U) != 25 ||
        mg_compute_guard_risk_score(false, true, true, 10U) != 74 ||
        mg_compute_guard_risk_score(false, false, false, 100U) != 127 ||
        mg_compute_guard_risk_score(true, true, true, 255U) != 127) {
        return -91;
    }

    /* 18. Constant-time/monotonic generation checks & 2 MiB proof/audit ring */
    if (!mg_gen_u32_matches(7U, 7U) ||
        mg_gen_u32_matches(7U, 8U) ||
        mg_gen_u32_matches(0U, 0U) ||
        !mg_gen_u64_matches(100ULL, 100ULL) ||
        mg_gen_u64_matches(100ULL, 101ULL) ||
        mg_gen_u64_matches(0ULL, 0ULL) ||
        !mg_gen_u64_is_monotonic(1ULL, 2ULL) ||
        mg_gen_u64_is_monotonic(2ULL, 2ULL) ||
        mg_gen_u64_is_monotonic(2ULL, 1ULL) ||
        mg_gen_u64_is_monotonic(0ULL, 0ULL)) {
        return -93;
    }

    kira_mg_proof_ring_t pring;
    if (mg_proof_ring_init(&pring, KIRA_HUGEPAGE_SIZE) != 0 ||
        pring.usable_bytes < KIRA_HUGEPAGE_SIZE ||
        mg_proof_ring_hdr_ro(&pring) == NULL) {
        mg_proof_ring_destroy(&pring);
        return -94;
    }

    kira_mg_verdict_t pverdict = KIRA_MG_DENY_ANOMALY;
    int8_t pscore = 127;
    /* Valid evaluation advances last_generation to 1 */
    if (mg_proof_ring_record(&pring, 1ULL, 1ULL, KIRA_MG_TRAP_MACH_MSG,
                             KIRA_MG_DOMAIN_APP_SANDBOX, true, true, 0U,
                             &pverdict, &pscore) != 0 ||
        pverdict != KIRA_MG_ALLOW || pscore != 0) {
        mg_proof_ring_destroy(&pring);
        return -95;
    }
    /* Stale/replayed generation (1 <= last_generation) and mismatched gen fail closed */
    if (mg_proof_ring_record(&pring, 1ULL, 1ULL, KIRA_MG_TRAP_MACH_MSG,
                             KIRA_MG_DOMAIN_APP_SANDBOX, true, true, 0U,
                             &pverdict, &pscore) != 0 ||
        pverdict != KIRA_MG_DENY_REVOKED || pscore < (int8_t)KIRA_MG_ANOMALY_DEFAULT_THR) {
        mg_proof_ring_destroy(&pring);
        return -96;
    }
    if (mg_proof_ring_record(&pring, 2ULL, 3ULL, KIRA_MG_TRAP_MACH_MSG,
                             KIRA_MG_DOMAIN_APP_SANDBOX, true, true, 0U,
                             &pverdict, &pscore) != 0 ||
        pverdict != KIRA_MG_DENY_REVOKED || pscore < (int8_t)KIRA_MG_ANOMALY_DEFAULT_THR) {
        mg_proof_ring_destroy(&pring);
        return -96;
    }
    /* Valid monotonic gen with anomaly/lock-order violation triggers KIRA_MG_DENY_ANOMALY */
    if (mg_proof_ring_record(&pring, 2ULL, 2ULL, KIRA_MG_TRAP_MACH_MSG,
                             KIRA_MG_DOMAIN_APP_SANDBOX, false, true, 10U,
                             &pverdict, &pscore) != 0 ||
        pverdict != KIRA_MG_DENY_ANOMALY || pscore != 74) {
        mg_proof_ring_destroy(&pring);
        return -97;
    }

    const kira_mg_proof_ring_hdr_t *phdr = mg_proof_ring_hdr_ro(&pring);
    if (phdr == NULL || phdr->accepted_count != 1U ||
        phdr->rejected_count != 3U || phdr->last_generation != 1ULL) {
        mg_proof_ring_destroy(&pring);
        return -98;
    }
    mg_proof_ring_destroy(&pring);
    if (pring.buf.ptr != NULL || pring.buf.mapped_len != 0U || pring.usable_bytes != 0U) {
        return -98;
    }

    /* 19. Guarded-port 2 MiB+ HugePage arena (6 MiB, no 4 MiB cap),
     *     PIN/IMMOBILE/DEAD_NAME/CONTEXT transitions, INT8 threat score guard,
     *     and replayable chained violation digest ring. */
    mg_gp_arena_t gp;
    size_t six_mib = 6U * KIRA_HUGEPAGE_SIZE;
    if (mg_gp_arena_init(&gp, six_mib, 64U, 80U, true) != 0 ||
        gp.usable_bytes < six_mib ||
        mg_gp_arena_hdr_ro(&gp) == NULL) {
        mg_gp_arena_destroy(&gp);
        return -99;
    }

    uint64_t gp_gen = 0ULL;
    uint64_t gp_ctx = 0x51A0B2C3D4E5F601ULL;
    uint64_t bad_ctx = 0x51A0B2C3D4E5F602ULL;
    if (mg_gp_register(&gp, 0x303U, 4242U,
                       KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
                       KIRA_MG_DOMAIN_APP_SANDBOX,
                       KIRA_MG_PFLAG_PIN | KIRA_MG_PFLAG_IMMOBILE | KIRA_MG_PFLAG_CONTEXT,
                       gp_ctx, &gp_gen) != 0 ||
        gp_gen == 0ULL) {
        mg_gp_arena_destroy(&gp);
        return -100;
    }

    /* Reject invalid initial registration (DEAD_NAME or zero context with PIN) */
    if (mg_gp_register(&gp, 0x304U, 4242U, KIRA_MPORT_RIGHT_SEND,
                       KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_PFLAG_DEAD_NAME,
                       gp_ctx, NULL) == 0 ||
        mg_gp_register(&gp, 0x305U, 4242U, KIRA_MPORT_RIGHT_RECEIVE,
                       KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_PFLAG_PIN,
                       0ULL, NULL) == 0) {
        mg_gp_arena_destroy(&gp);
        return -101;
    }

    int8_t ts = 0;
    /* Valid use with matching context */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_USE_SEND,
                         NULL, &ts) != KIRA_MG_ALLOW || ts != 0) {
        mg_gp_arena_destroy(&gp);
        return -102;
    }
    /* Wrong context must fail closed */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, bad_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_USE_SEND,
                         NULL, &ts) == KIRA_MG_ALLOW || ts <= 0) {
        mg_gp_arena_destroy(&gp);
        return -103;
    }
    /* MOVE_RECEIVE on PIN port must fail closed */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_MOVE_RECEIVE,
                         NULL, &ts) == KIRA_MG_ALLOW || ts <= 0) {
        mg_gp_arena_destroy(&gp);
        return -104;
    }
    /* MOVE_SEND on IMMOBILE port must fail closed */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_MOVE_SEND,
                         NULL, &ts) == KIRA_MG_ALLOW || ts <= 0) {
        mg_gp_arena_destroy(&gp);
        return -105;
    }
    /* Repeated violation from untrusted domain escalates INT8 threat score >= threshold */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_UNPIN,
                         NULL, &ts) != KIRA_MG_DENY_ANOMALY || ts < 80) {
        mg_gp_arena_destroy(&gp);
        return -106;
    }
    /* Trusted SIP domain with matching context may unpin */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 0U,
                         KIRA_MG_DOMAIN_SIP_SYSTEM, KIRA_MG_POP_UNPIN,
                         NULL, &ts) != KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gp);
        return -107;
    }
    /* Transition to DEAD_NAME; subsequent USE_SEND must fail closed; DEALLOCATE allowed */
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 0U,
                         KIRA_MG_DOMAIN_SIP_SYSTEM, KIRA_MG_POP_MARK_DEAD,
                         NULL, &ts) != KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gp);
        return -108;
    }
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_USE_SEND,
                         NULL, &ts) == KIRA_MG_ALLOW || ts <= 0) {
        mg_gp_arena_destroy(&gp);
        return -109;
    }
    if (mg_gp_transition(&gp, 0x303U, gp_gen, gp_ctx, 4242U,
                         KIRA_MG_DOMAIN_APP_SANDBOX, KIRA_MG_POP_DEALLOCATE,
                         NULL, &ts) != KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gp);
        return -110;
    }

    /* Replayable violation digest ring verification & tamper detection */
    uint32_t verified_cnt = 0U;
    if (!mg_gp_verify_digest_chain(&gp, &verified_cnt) || verified_cnt != 5U) {
        mg_gp_arena_destroy(&gp);
        return -111;
    }
    const mg_gp_arena_hdr_t *gphdr = mg_gp_arena_hdr_ro(&gp);
    if (gphdr == NULL || gphdr->active_ports != 0U || gphdr->dead_ports != 0U) {
        mg_gp_arena_destroy(&gp);
        return -112;
    }
    /* Tamper with first digest entry and confirm chain replay fails closed */
    mg_viol_digest_entry_t *gring =
        (mg_viol_digest_entry_t *)((uint8_t *)gp.buf.ptr + (size_t)gphdr->digest_offset);
    gring[0].port_name ^= 1U;
    if (mg_gp_verify_digest_chain(&gp, &verified_cnt) || verified_cnt != 0U) {
        mg_gp_arena_destroy(&gp);
        return -113;
    }
    mg_gp_arena_destroy(&gp);
    if (gp.buf.ptr != NULL || gp.buf.mapped_len != 0U || gp.usable_bytes != 0U) {
        return -114;
    }

    /* 20. Guard flavor/context validation, mismatched-context rejection,
     *     double-unguard rejection, and full guard lifecycle. */
    if (!mg_gp_guard_flavor_valid(KIRA_MG_PFLAVOR_DESTRUCTION | KIRA_MG_PFLAVOR_CONTEXT, 1ULL) ||
        mg_gp_guard_flavor_valid(KIRA_MG_PFLAVOR_NONE, 1ULL) ||
        mg_gp_guard_flavor_valid(KIRA_MG_PFLAVOR_ALL << 1, 1ULL) ||
        mg_gp_guard_flavor_valid(KIRA_MG_PFLAVOR_CONTEXT, 0ULL)) {
        return -115;
    }
    if (mg_gp_guard_score_i8(true, true, false, KIRA_MG_DOMAIN_APP_SANDBOX, 0U) != 0 ||
        mg_gp_guard_score_i8(false, true, false, KIRA_MG_DOMAIN_APP_SANDBOX, 0U) != 50 ||
        mg_gp_guard_score_i8(true, false, true, KIRA_MG_DOMAIN_APP_SANDBOX, 0U) != 94 ||
        mg_gp_guard_score_i8(false, false, true, KIRA_MG_DOMAIN_APP_SANDBOX, 127U) != 127) {
        return -116;
    }

    mg_gp_arena_t gpl;
    if (mg_gp_arena_init(&gpl, KIRA_HUGEPAGE_SIZE, 32U, 80U, true) != 0) {
        return -117;
    }
    uint64_t gpl_gen = 0ULL;
    uint64_t ctx_a = 0xCAFEBABE11223344ULL;
    uint64_t ctx_b = 0xCAFEBABE55667788ULL;
    if (mg_gp_register(&gpl, 0x404U, 4242U,
                       KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
                       KIRA_MG_DOMAIN_APP_SANDBOX,
                       KIRA_MG_PFLAG_NONE, 0ULL, &gpl_gen) != 0) {
        mg_gp_arena_destroy(&gpl);
        return -118;
    }
    /* Invalid flavor and zero context bind must fail closed */
    if (mg_gp_guard_context_bind(&gpl, 0x404U, gpl_gen,
                                 KIRA_MG_PFLAVOR_NONE, ctx_a,
                                 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                 NULL, &ts) == KIRA_MG_ALLOW ||
        mg_gp_guard_context_bind(&gpl, 0x404U, gpl_gen,
                                 KIRA_MG_PFLAVOR_DESTRUCTION, 0ULL,
                                 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                 NULL, &ts) == KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gpl);
        return -119;
    }
    /* Valid bind */
    if (mg_gp_guard_context_bind(&gpl, 0x404U, gpl_gen,
                                 KIRA_MG_PFLAVOR_DESTRUCTION | KIRA_MG_PFLAVOR_CONTEXT,
                                 ctx_a, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                 NULL, &ts) != KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gpl);
        return -120;
    }
    /* Mismatched re-guard context and mismatched unbind context must fail closed */
    if (mg_gp_guard_context_bind(&gpl, 0x404U, gpl_gen,
                                 KIRA_MG_PFLAVOR_IMMOBILE, ctx_b,
                                 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                 NULL, &ts) == KIRA_MG_ALLOW ||
        mg_gp_guard_context_unbind(&gpl, 0x404U, gpl_gen,
                                   KIRA_MG_PFLAVOR_DESTRUCTION, ctx_b,
                                   4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                   NULL, &ts) == KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gpl);
        return -121;
    }
    /* Valid unbind, followed by double-unguard rejection on both unbind and POP_UNPIN */
    if (mg_gp_guard_context_unbind(&gpl, 0x404U, gpl_gen,
                                   KIRA_MG_PFLAVOR_DESTRUCTION | KIRA_MG_PFLAVOR_CONTEXT,
                                   ctx_a, 4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                   NULL, &ts) != KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gpl);
        return -122;
    }
    if (mg_gp_guard_context_unbind(&gpl, 0x404U, gpl_gen,
                                   KIRA_MG_PFLAVOR_DESTRUCTION, ctx_a,
                                   4242U, KIRA_MG_DOMAIN_APP_SANDBOX,
                                   NULL, &ts) == KIRA_MG_ALLOW ||
        mg_gp_transition(&gpl, 0x404U, gpl_gen, ctx_a, 0U,
                         KIRA_MG_DOMAIN_SIP_SYSTEM, KIRA_MG_POP_UNPIN,
                         NULL, &ts) == KIRA_MG_ALLOW) {
        mg_gp_arena_destroy(&gpl);
        return -123;
    }
    uint32_t gpl_verified = 0U;
    if (!mg_gp_verify_digest_chain(&gpl, &gpl_verified) || gpl_verified != 6U) {
        mg_gp_arena_destroy(&gpl);
        return -124;
    }
    mg_gp_arena_destroy(&gpl);
    if (gpl.buf.ptr != NULL || gpl.buf.mapped_len != 0U || gpl.usable_bytes != 0U) {
        return -125;
    }

    /* 21. Trap-storm lockout & exception record bounds validation */
    kira_mg_seq_tracker_t storm;
    uint8_t storm_score = 0U;
    if (kira_mach_guard_seq_init(&storm, KIRA_MG_ANOMALY_DEFAULT_THR) != 0) {
        return -126;
    }
    for (uint32_t i = 0U; i < KIRA_MG_SEQ_WINDOW; ++i) {
        if (kira_mach_guard_seq_score_trap(&storm, KIRA_MG_TRAP_TASK_FOR_PID,
                                           KIRA_MG_DOMAIN_APP_SANDBOX,
                                           &storm_score) == KIRA_MG_ALLOW) {
            return -127;
        }
    }
    if (storm.consecutive_denies < KIRA_MG_SEQ_WINDOW ||
        kira_mach_guard_seq_score_trap(&storm, KIRA_MG_TRAP_TASK_SELF,
                                       KIRA_MG_DOMAIN_APP_SANDBOX,
                                       &storm_score) != KIRA_MG_DENY_ANOMALY ||
        storm_score != (uint8_t)KIRA_MG_ANOMALY_MAX_SCORE) {
        return -128;
    }

    kira_mg_guard_exception_t bad_exc = {
        .guard_type = KIRA_MG_GUARD_TYPE_MAX + 1U,
        .flavor = KIRA_MG_FD_OP_CLOSE,
        .target_id = 7U,
        .guard_id = 1ULL,
        .caller_domain = KIRA_MG_DOMAIN_APP_SANDBOX,
        .fatal_policy = true
    };
    kira_mg_guard_exception_t zero_target_exc = {
        .guard_type = KIRA_MG_GUARD_TYPE_FD,
        .flavor = KIRA_MG_FD_OP_CLOSE,
        .target_id = 0ULL,
        .guard_id = 1ULL,
        .caller_domain = KIRA_MG_DOMAIN_APP_SANDBOX,
        .fatal_policy = true
    };
    if (mg_exc_record_valid(NULL) ||
        mg_exc_record_valid(&bad_exc) ||
        mg_exc_record_valid(&zero_target_exc) ||
        !mg_exc_record_valid(&exc)) {
        return -129;
    }
    kira_mg_arena_t exc_arena;
    if (kira_mach_guard_arena_init(&exc_arena, KIRA_HUGEPAGE_SIZE, KIRA_MG_ENT_NONE, true) != 0) {
        return -130;
    }
    if (kira_mach_guard_enforce_exception(&bad_exc, &exc_arena) != KIRA_MG_DENY_EXC_GUARD ||
        kira_mach_guard_arena_get_audit(&exc_arena, 0U, &ev) != 0 ||
        ev.code != -2) {
        kira_mach_guard_arena_destroy(&exc_arena);
        return -131;
    }
    kira_mach_guard_arena_destroy(&exc_arena);

    /* 22. Exception port authorization & rate-limit gate (6 MiB HugePage ring, no 4 MiB cap) */
    mg_exc_port_ring_t ep_ring;
    if (mg_exc_port_ring_init(&ep_ring, 3U * KIRA_HUGEPAGE_SIZE, 1000000ULL, 2U) != 0 ||
        ep_ring.usable_bytes < 3U * KIRA_HUGEPAGE_SIZE ||
        mg_exc_port_ring_hdr_ro(&ep_ring) == NULL) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -132;
    }

    mg_exc_port_req_t ep_req = {
        .ts_ns = 1000ULL,
        .port_name = 0x505U,
        .exc_mask = KIRA_MG_EXCM_BAD_ACCESS,
        .behavior = KIRA_MG_EXCB_STATE,
        .held_rights = KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
        .required_rights = KIRA_MPORT_RIGHT_SEND,
        .caller_domain = KIRA_MG_DOMAIN_APP_SANDBOX,
        .entitlements = KIRA_MG_ENT_NONE
    };
    /* Valid first and second requests within window */
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_ALLOW) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -133;
    }
    ep_req.ts_ns = 2000ULL;
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_ALLOW) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -134;
    }
    /* Third request inside same window hits rate limit */
    ep_req.ts_ns = 3000ULL;
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_DENY_ANOMALY) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -135;
    }
    /* Non-monotonic (regressing) and zero timestamps fail closed */
    ep_req.ts_ns = 2500ULL;
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_DENY_EXC_GUARD) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -136;
    }
    ep_req.ts_ns = 0ULL;
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_DENY_EXC_GUARD) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -137;
    }
    /* Privileged exception mask without trusted domain or platform entitlement fails closed */
    ep_req.ts_ns = 2000000ULL; /* advances to next window */
    ep_req.exc_mask = KIRA_MG_EXCM_GUARD;
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_DENY_ENTITLEMENT) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -138;
    }
    /* Trusted SIP domain allowed in new window */
    ep_req.ts_ns = 2001000ULL;
    ep_req.caller_domain = KIRA_MG_DOMAIN_SIP_SYSTEM;
    if (mg_exc_port_authorize_and_record(&ep_ring, &ep_req) != KIRA_MG_ALLOW) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -139;
    }
    /* Verify chained FNV-1a64 audit digest and detect tampering */
    uint32_t ep_verified = 0U;
    if (!mg_exc_port_verify_chain(&ep_ring, &ep_verified) || ep_verified != 7U) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -140;
    }
    mg_exc_port_audit_entry_t *ep_entries =
        (mg_exc_port_audit_entry_t *)((uint8_t *)ep_ring.buf.ptr +
                                      sizeof(mg_exc_port_ring_hdr_t));
    ep_entries[0].reason ^= 1U;
    if (mg_exc_port_verify_chain(&ep_ring, &ep_verified) || ep_verified != 0U) {
        mg_exc_port_ring_destroy(&ep_ring);
        return -141;
    }
    mg_exc_port_ring_destroy(&ep_ring);
    if (ep_ring.buf.ptr != NULL || ep_ring.buf.mapped_len != 0U || ep_ring.usable_bytes != 0ULL) {
        return -142;
    }

    /* 23. Hardened Mach guard-registry arena (6 MiB HugePage tier, no 4 MiB cap):
     *     immutable context token, anti-impersonation, W^X rejection, guarded
     *     destroy block, and deterministic 0-float INT8 anomaly=127 on tamper. */
    mg_reg_arena_t reg_arena;
    if (mg_reg_arena_init(&reg_arena, 3U * KIRA_HUGEPAGE_SIZE) != 0 ||
        reg_arena.usable_bytes < 3U * KIRA_HUGEPAGE_SIZE ||
        mg_reg_arena_hdr_ro(&reg_arena) == NULL) {
        mg_reg_arena_destroy(&reg_arena);
        return -143;
    }

    uint64_t reg_gen = 0ULL;
    const uint64_t reg_tok_good = 0xD00DF00DCAFE1234ULL;
    const uint64_t reg_tok_bad  = 0xD00DF00DCAFE1235ULL;
    int8_t reg_score = -1;

    if (mg_reg_bind(&reg_arena, 0x606U, 5150U,
                    KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE,
                    KIRA_MG_DOMAIN_APP_SANDBOX,
                    reg_tok_good, true, &reg_gen) != 0 || reg_gen == 0ULL) {
        mg_reg_arena_destroy(&reg_arena);
        return -144;
    }
    /* Duplicate active port bind must fail closed */
    uint64_t dup_gen = 0ULL;
    if (mg_reg_bind(&reg_arena, 0x606U, 5150U,
                    KIRA_MPORT_RIGHT_SEND,
                    KIRA_MG_DOMAIN_APP_SANDBOX,
                    reg_tok_bad, true, &dup_gen) == 0) {
        mg_reg_arena_destroy(&reg_arena);
        return -145;
    }

    /* Positive: valid guarded op and exception-port set with matching token */
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_USE, 0U, &reg_score) != KIRA_MG_ALLOW ||
        reg_score != 0) {
        mg_reg_arena_destroy(&reg_arena);
        return -146;
    }
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_EXC_SET, 0U, &reg_score) != KIRA_MG_ALLOW ||
        reg_score != 0) {
        mg_reg_arena_destroy(&reg_arena);
        return -147;
    }

    /* Negative: wrong guard context token rejected with INT8 anomaly=127 */
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_bad, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_USE, 0U, &reg_score) != KIRA_MG_DENY_EXC_GUARD ||
        reg_score != 127) {
        mg_reg_arena_destroy(&reg_arena);
        return -148;
    }

    /* Negative: W^X (VM_PROT_WRITE|VM_PROT_EXECUTE) rejected under strict CS */
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_VM_PROT,
                        KIRA_MG_VM_PROT_WRITE | KIRA_MG_VM_PROT_EXECUTE,
                        &reg_score) != KIRA_MG_DENY_WX_VIOLATION ||
        reg_score != 127) {
        mg_reg_arena_destroy(&reg_arena);
        return -149;
    }

    /* Negative: unguarded destroy & PID impersonation blocked with anomaly=127 */
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, 0ULL, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_DESTROY, 0U, &reg_score) != KIRA_MG_DENY_EXC_GUARD ||
        reg_score != 127) {
        mg_reg_arena_destroy(&reg_arena);
        return -150;
    }
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 9999U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_DESTROY, 0U, &reg_score) != KIRA_MG_DENY_SIP_BOUNDARY ||
        reg_score != 127) {
        mg_reg_arena_destroy(&reg_arena);
        return -151;
    }

    /* Negative: in-memory tamper triggers seal failure & INT8 anomaly=127 */
    mg_reg_entry_t *reg_entries =
        (mg_reg_entry_t *)((uint8_t *)reg_arena.buf.ptr + sizeof(mg_reg_arena_hdr_t));
    reg_entries[0].guard_token ^= 1ULL;
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_USE, 0U, &reg_score) != KIRA_MG_DENY_ANOMALY ||
        reg_score != 127) {
        mg_reg_arena_destroy(&reg_arena);
        return -152;
    }
    /* Restore token and confirm authorized destroy succeeds, then subsequent use fails */
    reg_entries[0].guard_token ^= 1ULL;
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_DESTROY, 0U, &reg_score) != KIRA_MG_ALLOW ||
        reg_score != 0) {
        mg_reg_arena_destroy(&reg_arena);
        return -153;
    }
    if (mg_reg_check_op(&reg_arena, 0x606U, reg_gen, reg_tok_good, 5150U,
                        KIRA_MG_DOMAIN_APP_SANDBOX,
                        KIRA_MG_REG_OP_USE, 0U, &reg_score) != KIRA_MG_DENY_EXC_GUARD ||
        reg_score != 127) {
        mg_reg_arena_destroy(&reg_arena);
        return -154;
    }

    mg_reg_arena_destroy(&reg_arena);
    if (reg_arena.buf.ptr != NULL || reg_arena.buf.mapped_len != 0U ||
        reg_arena.usable_bytes != 0ULL) {
        return -155;
    }

    return 0;
}
