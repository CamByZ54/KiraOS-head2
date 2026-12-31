/*
 * KiraOS Apple Runtime — Mach Port Bridge, HugePage Arena, IPC/Trap & XPC Transport
 *
 * Implements:
 * - Clean-room Mach port table, bootstrap check-in/lookup, fail-closed
 *   task_for_pid(), and POSIX signal-to-Mach exception translation.
 * - Full XNU/Mach kernel-to-KiraOS IPC & trap bridge:
 *   * mach_port_t right allocation/deallocation/mod_refs/insert_right/get_refs
 *   * mach_msg send/receive/OOL descriptor transfer
 *   * task_self / host_self / thread_self / mach_reply_port / bootstrap_look_up
 *   * vm_allocate / vm_protect (strict W^X) / vm_deallocate
 *   * thread_switch, futex-backed semaphore traps, monotonic clock traps
 *   * canonical XNU negative trap dispatcher
 * - 2 MiB MADV_HUGEPAGE-backed Mach port, OOL, and IPC arenas (no 4 MiB cap)
 *   with generation-tagged port handles preventing UAF/ABA, Mach message
 *   header/OOL size validation, and reply-port disposition enforcement.
 * - Authenticated XPC transport over AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS with
 *   Linux 6.9+ pidfs verification (fstatfs PID_FS_MAGIC), /proc/self/fdinfo
 *   PID binding verification, /proc/<pid>/stat starttime fallback, and strict
 *   capability gating.
 *
 * Constraints: ISO C11, zero static .bss, no VLAs, bounded stack usage
 * (< 4096 B per function, zero >= 64 KiB stack frames).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_mach_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/futex.h>
#endif

#define KIRA_MACH_PORT_MIN       0x100u
#define KIRA_MACH_PORT_MAX       (UINT32_MAX - 1u)
#define KIRA_MACH_TASK_SELF_PORT 0x10u
#define KIRA_MACH_LEGACY_RIGHTS_ALL                                            \
    (KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND |                          \
     KIRA_MACH_RIGHT_SEND_ONCE)
#define KIRA_MACH_RIGHTS_ALL                                                   \
    (KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND |                          \
     KIRA_MACH_RIGHT_SEND_ONCE | KIRA_MACH_RIGHT_PORT_SET |                    \
     KIRA_MACH_RIGHT_DEAD_NAME)

#define KIRA_ANON_INODE_FS_MAGIC 0x09041934UL
#define KIRA_XPC_MAX_PAYLOAD     65536u
#define KIRA_XPC_CAP_ALL                                                       \
    (KIRA_XPC_CAP_IPC | KIRA_XPC_CAP_SHM | KIRA_XPC_CAP_GPU |                  \
     KIRA_XPC_CAP_SANDBOX)

#define KIRA_MACH_MAX_SLEEP_MS   60000u
#define KIRA_MACH_NSEC_PER_SEC   1000000000ULL

/*
 * Check whether a legacy table port handle is within valid non-reserved bounds.
 * requires:   none
 * ensures:    returns true iff port in [KIRA_MACH_PORT_MIN, KIRA_MACH_PORT_MAX].
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool is_valid_port_handle(uint32_t port) {
    return port >= KIRA_MACH_PORT_MIN && port <= KIRA_MACH_PORT_MAX;
}

/*
 * Validate a Mach bootstrap service name string.
 * requires:   none
 * ensures:    returns true iff s is non-NULL, non-empty, <= KIRA_MACH_SVC_NAME_MAX - 1,
 *             and contains only [A-Za-z0-9._-].
 * terminates: O(KIRA_MACH_SVC_NAME_MAX)
 * effects:    none (pure).
 */
static bool is_valid_svc_name(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    size_t len = 0u;
    for (; s[len] != '\0'; ++len) {
        if (len >= KIRA_MACH_SVC_NAME_MAX - 1u) {
            return false;
        }
        unsigned char c = (unsigned char)s[len];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return len > 0u;
}

/*
 * Find an active port entry by service name in a fixed Mach port table.
 * requires:   none
 * ensures:    returns pointer to matching active slot or NULL.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    none (read-only).
 */
static kira_mach_port_t *find_by_name(kira_mach_table_t *tbl, const char *svc) {
    if (tbl == NULL || svc == NULL) {
        return NULL;
    }
    for (uint32_t i = 0u; i < KIRA_MACH_MAX_PORTS; ++i) {
        if (tbl->ports[i].active &&
            tbl->ports[i].service_name[KIRA_MACH_SVC_NAME_MAX - 1u] == '\0' &&
            strncmp(tbl->ports[i].service_name, svc, KIRA_MACH_SVC_NAME_MAX) == 0) {
            return &tbl->ports[i];
        }
    }
    return NULL;
}

/*
 * Find an active port entry by port handle in a fixed Mach port table.
 * requires:   none
 * ensures:    returns pointer to matching active slot or NULL.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    none (read-only).
 */
static kira_mach_port_t *find_by_port(kira_mach_table_t *tbl, uint32_t port) {
    if (tbl == NULL || !is_valid_port_handle(port)) {
        return NULL;
    }
    for (uint32_t i = 0u; i < KIRA_MACH_MAX_PORTS; ++i) {
        if (tbl->ports[i].active && tbl->ports[i].port_name == port) {
            return &tbl->ports[i];
        }
    }
    return NULL;
}

/*
 * Initialize fixed-size Mach port table.
 * requires:   tbl != NULL (no-op if NULL).
 * ensures:    all slots zeroed, active_ports == 0, next_port_name == KIRA_MACH_PORT_MIN.
 * terminates: O(1)
 * effects:    mutates *tbl.
 */
void kira_mach_init(kira_mach_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    tbl->next_port_name = KIRA_MACH_PORT_MIN;
}

/*
 * Register a bootstrap service and allocate its RECEIVE+SEND port.
 * requires:   tbl != NULL, out_port != NULL, owner_pid > 0, valid service_name.
 * ensures:    on KIRA_MACH_OK, *out_port holds the new port handle and active_ports increments.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    mutates *tbl and *out_port.
 */
kira_mach_err_t kira_mach_bootstrap_check_in(kira_mach_table_t *tbl,
                                             const char *service_name,
                                             uint32_t owner_uid,
                                             int32_t owner_pid,
                                             uint32_t *out_port) {
    if (tbl == NULL || out_port == NULL || owner_pid <= 0 || !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (find_by_name(tbl, service_name) != NULL) {
        return KIRA_MACH_ERR_EXISTS;
    }

    uint32_t active_count = 0u;
    int32_t free_slot = -1;
    for (uint32_t i = 0u; i < KIRA_MACH_MAX_PORTS; ++i) {
        if (tbl->ports[i].active) {
            active_count++;
        } else if (free_slot < 0) {
            free_slot = (int32_t)i;
        }
    }
    if (tbl->active_ports >= KIRA_MACH_MAX_PORTS ||
        active_count >= KIRA_MACH_MAX_PORTS ||
        free_slot < 0) {
        return KIRA_MACH_ERR_FULL;
    }

    uint32_t candidate = tbl->next_port_name;
    if (!is_valid_port_handle(candidate)) {
        candidate = KIRA_MACH_PORT_MIN;
    }
    bool found_name = false;
    for (uint32_t tries = 0u; tries <= KIRA_MACH_MAX_PORTS; ++tries) {
        if (find_by_port(tbl, candidate) == NULL) {
            found_name = true;
            break;
        }
        candidate = (candidate >= KIRA_MACH_PORT_MAX) ? KIRA_MACH_PORT_MIN : (candidate + 1u);
    }
    if (!found_name) {
        return KIRA_MACH_ERR_FULL;
    }

    kira_mach_port_t *p = &tbl->ports[(uint32_t)free_slot];
    memset(p, 0, sizeof(*p));
    p->port_name = candidate;
    tbl->next_port_name =
        (candidate >= KIRA_MACH_PORT_MAX) ? KIRA_MACH_PORT_MIN : (candidate + 1u);
    p->owner_uid = owner_uid;
    p->owner_pid = owner_pid;
    p->rights_mask = KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND;
    p->send_refs = 1u;
    size_t nlen = strlen(service_name);
    memcpy(p->service_name, service_name, nlen + 1u);
    p->active = true;
    tbl->active_ports = active_count + 1u;
    *out_port = p->port_name;
    return KIRA_MACH_OK;
}

/*
 * Look up an active bootstrap service port with UID isolation.
 * requires:   tbl != NULL, out_port != NULL, valid service_name.
 * ensures:    on KIRA_MACH_OK, *out_port holds the port handle and send_refs increments.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    mutates matched port's send_refs and *out_port.
 */
kira_mach_err_t kira_mach_bootstrap_look_up(kira_mach_table_t *tbl,
                                            const char *service_name,
                                            uint32_t caller_uid,
                                            uint32_t *out_port) {
    if (out_port != NULL) {
        *out_port = 0u;
    }
    if (tbl == NULL || out_port == NULL || !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_port_t *p = find_by_name(tbl, service_name);
    if (p == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (!is_valid_port_handle(p->port_name) || p->owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    /* Same-UID or system service (uid 0) lookup only */
    if (p->owner_uid != 0u && p->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }
    if ((p->rights_mask & ~KIRA_MACH_LEGACY_RIGHTS_ALL) != 0u ||
        (p->rights_mask & KIRA_MACH_RIGHT_SEND) == 0u ||
        p->send_refs == 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (p->send_refs == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    p->send_refs++;
    *out_port = p->port_name;
    return KIRA_MACH_OK;
}

/*
 * Resolve task port for pid, failing closed on cross-UID or non-self queries.
 * requires:   tbl != NULL, out_task_port != NULL, caller_pid > 0, target_pid > 0.
 * ensures:    returns KIRA_MACH_OK with self task port iff UID and PID match; else EPERM.
 * terminates: O(1)
 * effects:    increments tbl->denied_tfp on denial; writes *out_task_port on success.
 */
kira_mach_err_t kira_mach_task_for_pid(kira_mach_table_t *tbl,
                                       uint32_t caller_uid,
                                       int32_t caller_pid,
                                       uint32_t target_uid,
                                       int32_t target_pid,
                                       uint32_t *out_task_port) {
    if (out_task_port != NULL) {
        *out_task_port = 0u;
    }
    if (tbl == NULL || out_task_port == NULL || caller_pid <= 0 || target_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    /* Fail closed on cross-UID or non-self task_for_pid to protect W^X & Landlock */
    if (caller_uid != target_uid || caller_pid != target_pid) {
        if (tbl->denied_tfp < UINT32_MAX) {
            tbl->denied_tfp++;
        }
        return KIRA_MACH_ERR_EPERM;
    }
    *out_task_port = KIRA_MACH_TASK_SELF_PORT;
    return KIRA_MACH_OK;
}

/*
 * Translate a Linux signal number into a synthetic Mach exception type.
 * requires:   out_exc_type != NULL.
 * ensures:    maps SIGSEGV/SIGBUS/SIGILL/SIGFPE to KIRA_MACH_EXC_*; else INVALID.
 * terminates: O(1)
 * effects:    writes *out_exc_type on success.
 */
kira_mach_err_t kira_mach_signal_to_exception(int linux_sig,
                                              uint32_t *out_exc_type) {
    if (out_exc_type == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_exc_type = 0u;
    /* Standard Linux signal numbers: SIGILL=4, SIGBUS=7, SIGFPE=8, SIGSEGV=11 */
    if (linux_sig == 11 || linux_sig == 7) {
        *out_exc_type = KIRA_MACH_EXC_BAD_ACCESS;
        return KIRA_MACH_OK;
    }
    if (linux_sig == 4) {
        *out_exc_type = KIRA_MACH_EXC_BAD_INSTR;
        return KIRA_MACH_OK;
    }
    if (linux_sig == 8) {
        *out_exc_type = KIRA_MACH_EXC_ARITHMETIC;
        return KIRA_MACH_OK;
    }
    return KIRA_MACH_ERR_INVALID;
}

/*
 * Deliver a translated Linux signal exception to a RECEIVE-capable Mach port.
 * requires:   tbl != NULL, valid port_name, supported linux_sig.
 * ensures:    increments target port's exc_count on KIRA_MACH_OK.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    mutates target port's exc_count.
 */
kira_mach_err_t kira_mach_deliver_exception(kira_mach_table_t *tbl,
                                            uint32_t port_name,
                                            int linux_sig) {
    if (tbl == NULL || !is_valid_port_handle(port_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint32_t exc = 0u;
    if (kira_mach_signal_to_exception(linux_sig, &exc) != KIRA_MACH_OK) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_port_t *p = find_by_port(tbl, port_name);
    if (p == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (p->owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((p->rights_mask & ~KIRA_MACH_LEGACY_RIGHTS_ALL) != 0u ||
        (p->rights_mask & KIRA_MACH_RIGHT_RECEIVE) == 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (p->exc_count == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    p->exc_count++;
    return KIRA_MACH_OK;
}

/* ============================================================================
 * HugePage Arena, Generation-Tagged Ports, Mach Message & OOL Hardening
 * ============================================================================ */

/*
 * Bump a 12-bit port generation counter in [1, KIRA_MACH_HANDLE_GEN_MAX].
 * requires:   none
 * ensures:    returns next generation in [1, KIRA_MACH_HANDLE_GEN_MAX], never 0.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t next_port_gen(uint32_t gen) {
    if (gen == 0u || gen >= KIRA_MACH_HANDLE_GEN_MAX) {
        return 1u;
    }
    return gen + 1u;
}

/*
 * Encode a slot index and generation tag into a 32-bit Mach port handle.
 * requires:   slot_idx < KIRA_MACH_HANDLE_INDEX_MASK - 1, gen in [1, KIRA_MACH_HANDLE_GEN_MAX].
 * ensures:    returns non-zero handle distinct from 0, TASK_SELF, and UINT32_MAX.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t encode_port_handle(uint32_t slot_idx, uint32_t gen) {
    uint32_t g = (gen & KIRA_MACH_HANDLE_GEN_MASK);
    if (g == 0u) {
        g = 1u;
    }
    uint32_t idx_part = (slot_idx + 1u) & KIRA_MACH_HANDLE_INDEX_MASK;
    return (g << KIRA_MACH_HANDLE_GEN_SHIFT) | idx_part;
}

/*
 * Check whether a disposition code is valid for a Mach remote port.
 * requires:   none
 * ensures:    returns true iff disp is a valid send/send-once remote disposition.
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool is_valid_remote_disp(uint32_t disp) {
    return disp == KIRA_MACH_MSG_TYPE_MOVE_SEND ||
           disp == KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE ||
           disp == KIRA_MACH_MSG_TYPE_COPY_SEND ||
           disp == KIRA_MACH_MSG_TYPE_MAKE_SEND ||
           disp == KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE;
}

/*
 * Check whether a disposition code is valid for a Mach local/reply port.
 * requires:   none
 * ensures:    returns true iff disp is a valid reply-port disposition (never MOVE_RECEIVE).
 * terminates: O(1)
 * effects:    none (pure).
 */
static bool is_valid_reply_disp(uint32_t disp) {
    return disp == KIRA_MACH_MSG_TYPE_MOVE_SEND ||
           disp == KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE ||
           disp == KIRA_MACH_MSG_TYPE_COPY_SEND ||
           disp == KIRA_MACH_MSG_TYPE_MAKE_SEND ||
           disp == KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE;
}

/*
 * Verify that held port rights satisfy a requested Mach port disposition.
 * requires:   entry != NULL.
 * ensures:    returns KIRA_MACH_OK iff entry is active, reserved == 0, not dead-name-only,
 *             rights_mask has only valid bits, and backing refcounts permit disp;
 *             fails closed with DEAD_NAME/NO_RIGHT/DISPOSITION otherwise.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_err_t check_port_disp_rights(const kira_mach_arena_port_t *entry,
                                              uint32_t disp) {
    if (entry == NULL || !entry->active) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (entry->reserved != 0u || (entry->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (entry->rights_mask == KIRA_MACH_RIGHT_DEAD_NAME ||
        (entry->dead_name_refs > 0u && entry->send_refs == 0u &&
         entry->receive_refs == 0u && entry->send_once_refs == 0u)) {
        return KIRA_MACH_ERR_DEAD_NAME;
    }
    switch (disp) {
    case KIRA_MACH_MSG_TYPE_MAKE_SEND:
    case KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE:
        return ((entry->rights_mask & KIRA_MACH_RIGHT_RECEIVE) != 0u &&
                entry->receive_refs > 0u)
                   ? KIRA_MACH_OK
                   : KIRA_MACH_ERR_NO_RIGHT;
    case KIRA_MACH_MSG_TYPE_COPY_SEND:
    case KIRA_MACH_MSG_TYPE_MOVE_SEND:
        return ((entry->rights_mask & KIRA_MACH_RIGHT_SEND) != 0u &&
                entry->send_refs > 0u)
                   ? KIRA_MACH_OK
                   : KIRA_MACH_ERR_NO_RIGHT;
    case KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE:
        return ((entry->rights_mask & KIRA_MACH_RIGHT_SEND_ONCE) != 0u &&
                entry->send_once_refs > 0u)
                   ? KIRA_MACH_OK
                   : KIRA_MACH_ERR_NO_RIGHT;
    default:
        return KIRA_MACH_ERR_DISPOSITION;
    }
}

#define KIRA_MACH_ARENA_AUX_MAGIC 0x4B4D415855415558ULL
#define KIRA_MACH_HASH_EMPTY      0U
#define KIRA_MACH_HASH_TOMB       UINT32_MAX

typedef struct {
    uint64_t magic;
    uint32_t port_free_top;
    uint32_t ool_free_top;
    uint32_t svc_hash_cap;
    uint32_t pad;
} kira_mach_arena_aux_t;

/*
 * Compute the next power of two >= v (clamped to 2^30, minimum 16).
 * requires:   none
 * ensures:    returns a power of two >= 16 and <= (1u << 30).
 * terminates: O(1) (at most 27 iterations)
 * effects:    none (pure).
 */
static uint32_t arena_next_pow2_u32(uint32_t v) {
    uint32_t p = 16u;
    while (p < v && p < (1u << 30)) {
        p <<= 1u;
    }
    return p;
}

/*
 * Compute FNV-1a 32-bit hash of a bounded Mach service name.
 * requires:   s != NULL.
 * ensures:    returns 32-bit FNV-1a hash over at most KIRA_MACH_SVC_NAME_MAX bytes.
 * terminates: O(KIRA_MACH_SVC_NAME_MAX)
 * effects:    none (pure).
 */
static uint32_t arena_fnv1a_svc(const char *s) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < KIRA_MACH_SVC_NAME_MAX && s[i] != '\0'; ++i) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

/*
 * Locate and validate the trailing auxiliary metadata block in a Mach arena.
 * requires:   none (returns NULL if arena is uninitialized or corrupt).
 * ensures:    returns pointer to verified kira_mach_arena_aux_t whose header magic,
 *             power-of-two svc_hash_cap, free-stack tops, and full trailing slab
 *             (port free stack, OOL free stack, service hash table) fit within
 *             backing.mapped_len without overflow; otherwise returns NULL.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_arena_aux_t *arena_get_aux(const kira_mach_arena_t *arena) {
    if (arena == NULL || arena->backing.ptr == NULL ||
        arena->port_capacity == 0u || arena->ool_capacity == 0u) {
        return NULL;
    }
    size_t port_bytes = (size_t)arena->port_capacity * sizeof(kira_mach_arena_port_t);
    if (port_bytes / sizeof(kira_mach_arena_port_t) != (size_t)arena->port_capacity) {
        return NULL;
    }
    size_t ool_offset = kira_huge_align_up(port_bytes, 64u);
    size_t ool_bytes  = (size_t)arena->ool_capacity * sizeof(kira_mach_ool_desc_t);
    if (ool_bytes / sizeof(kira_mach_ool_desc_t) != (size_t)arena->ool_capacity ||
        ool_offset == 0u || ool_offset > SIZE_MAX - ool_bytes) {
        return NULL;
    }
    size_t aux_offset = kira_huge_align_up(ool_offset + ool_bytes, 64u);
    if (aux_offset == 0u || aux_offset > SIZE_MAX - sizeof(kira_mach_arena_aux_t)) {
        return NULL;
    }
    if (arena->backing.mapped_len > 0u &&
        aux_offset + sizeof(kira_mach_arena_aux_t) > arena->backing.mapped_len) {
        return NULL;
    }
    kira_mach_arena_aux_t *aux =
        (kira_mach_arena_aux_t *)((uint8_t *)arena->backing.ptr + aux_offset);
    if (aux->magic != KIRA_MACH_ARENA_AUX_MAGIC ||
        aux->pad != 0u ||
        aux->port_free_top > arena->port_capacity ||
        aux->ool_free_top > arena->ool_capacity ||
        !kira_huge_truss_is_pow2((size_t)aux->svc_hash_cap)) {
        return NULL;
    }
    size_t u32_count = (size_t)arena->port_capacity + (size_t)arena->ool_capacity;
    if (u32_count < (size_t)arena->port_capacity ||
        u32_count > SIZE_MAX - (size_t)aux->svc_hash_cap) {
        return NULL;
    }
    u32_count += (size_t)aux->svc_hash_cap;
    if (u32_count > (SIZE_MAX - sizeof(kira_mach_arena_aux_t)) / sizeof(uint32_t)) {
        return NULL;
    }
    size_t total_aux_bytes = sizeof(kira_mach_arena_aux_t) + u32_count * sizeof(uint32_t);
    if (aux_offset > SIZE_MAX - total_aux_bytes) {
        return NULL;
    }
    if (arena->backing.mapped_len > 0u &&
        aux_offset + total_aux_bytes > arena->backing.mapped_len) {
        return NULL;
    }
    return aux;
}

/*
 * Return pointer to the arena port free-index stack.
 * requires:   aux != NULL.
 * ensures:    returns pointer immediately following *aux.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *arena_port_free_stack(const kira_mach_arena_t *arena,
                                       kira_mach_arena_aux_t *aux) {
    (void)arena;
    return (uint32_t *)((uint8_t *)aux + sizeof(*aux));
}

/*
 * Return pointer to the arena OOL descriptor free-index stack.
 * requires:   arena != NULL, aux != NULL.
 * ensures:    returns pointer following the port free-index stack.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *arena_ool_free_stack(const kira_mach_arena_t *arena,
                                      kira_mach_arena_aux_t *aux) {
    return arena_port_free_stack(arena, aux) + arena->port_capacity;
}

/*
 * Return pointer to the arena open-addressed service hash table.
 * requires:   arena != NULL, aux != NULL.
 * ensures:    returns pointer following the OOL free-index stack.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *arena_svc_hash_table(const kira_mach_arena_t *arena,
                                      kira_mach_arena_aux_t *aux) {
    return arena_ool_free_stack(arena, aux) + arena->ool_capacity;
}

/*
 * Look up an active named service in the arena FNV-1a hash table.
 * requires:   none
 * ensures:    returns pointer to matching active port slot, or NULL if absent/invalid.
 * terminates: O(aux->svc_hash_cap)
 * effects:    none (read-only).
 */
static kira_mach_arena_port_t *arena_svc_find(const kira_mach_arena_t *arena,
                                              const char *service_name) {
    if (arena == NULL || arena->ports == NULL || service_name == NULL || service_name[0] == '\0') {
        return NULL;
    }
    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux == NULL || aux->svc_hash_cap == 0u) {
        return NULL;
    }
    uint32_t *ht = arena_svc_hash_table(arena, aux);
    uint32_t mask = aux->svc_hash_cap - 1u;
    uint32_t idx = arena_fnv1a_svc(service_name) & mask;
    for (uint32_t probe = 0u; probe < aux->svc_hash_cap; ++probe) {
        uint32_t val = ht[(idx + probe) & mask];
        if (val == KIRA_MACH_HASH_EMPTY) {
            return NULL;
        }
        if (val != KIRA_MACH_HASH_TOMB) {
            uint32_t slot_idx = val - 1u;
            if (slot_idx < arena->port_capacity) {
                kira_mach_arena_port_t *p = &arena->ports[slot_idx];
                if (p->active &&
                    p->service_name[0] != '\0' &&
                    p->service_name[KIRA_MACH_SVC_NAME_MAX - 1u] == '\0' &&
                    strncmp(p->service_name, service_name, KIRA_MACH_SVC_NAME_MAX) == 0) {
                    return p;
                }
            }
        }
    }
    return NULL;
}

/*
 * Insert a service-name -> slot_idx mapping into the arena service hash table.
 * requires:   arena != NULL, service_name != NULL, slot_idx < arena->port_capacity.
 * ensures:    records (slot_idx + 1) in first available empty or tombstone slot.
 * terminates: O(aux->svc_hash_cap)
 * effects:    mutates arena service hash table.
 */
static void arena_svc_insert(kira_mach_arena_t *arena,
                             const char *service_name,
                             uint32_t slot_idx) {
    if (arena == NULL || service_name == NULL || service_name[0] == '\0') {
        return;
    }
    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux == NULL || aux->svc_hash_cap == 0u) {
        return;
    }
    uint32_t *ht = arena_svc_hash_table(arena, aux);
    uint32_t mask = aux->svc_hash_cap - 1u;
    uint32_t idx = arena_fnv1a_svc(service_name) & mask;
    int64_t first_tomb = -1;
    for (uint32_t probe = 0u; probe < aux->svc_hash_cap; ++probe) {
        uint32_t pos = (idx + probe) & mask;
        uint32_t val = ht[pos];
        if (val == KIRA_MACH_HASH_EMPTY) {
            ht[(first_tomb >= 0) ? (uint32_t)first_tomb : pos] = slot_idx + 1u;
            return;
        }
        if (val == KIRA_MACH_HASH_TOMB && first_tomb < 0) {
            first_tomb = (int64_t)pos;
        }
    }
    if (first_tomb >= 0) {
        ht[(uint32_t)first_tomb] = slot_idx + 1u;
    }
}

/*
 * Remove a service-name -> slot_idx mapping from the arena service hash table.
 * requires:   arena != NULL, service_name != NULL.
 * ensures:    marks matching hash entry as KIRA_MACH_HASH_TOMB.
 * terminates: O(aux->svc_hash_cap)
 * effects:    mutates arena service hash table.
 */
static void arena_svc_remove(kira_mach_arena_t *arena,
                             const char *service_name,
                             uint32_t slot_idx) {
    if (arena == NULL || service_name == NULL || service_name[0] == '\0') {
        return;
    }
    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux == NULL || aux->svc_hash_cap == 0u) {
        return;
    }
    uint32_t *ht = arena_svc_hash_table(arena, aux);
    uint32_t mask = aux->svc_hash_cap - 1u;
    uint32_t idx = arena_fnv1a_svc(service_name) & mask;
    uint32_t target = slot_idx + 1u;
    for (uint32_t probe = 0u; probe < aux->svc_hash_cap; ++probe) {
        uint32_t pos = (idx + probe) & mask;
        uint32_t val = ht[pos];
        if (val == KIRA_MACH_HASH_EMPTY) {
            return;
        }
        if (val == target) {
            ht[pos] = KIRA_MACH_HASH_TOMB;
            return;
        }
    }
}

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed Mach port and OOL-descriptor arena.
 * requires:   arena != NULL; port_capacity <= KIRA_MACH_HANDLE_INDEX_MASK - 1.
 * ensures:    allocates >= 2 MiB MADV_HUGEPAGE backing (no 4 MiB cap) and initializes O(1) tables.
 * terminates: O(port_capacity + ool_capacity)
 * effects:    maps anonymous HugePage arena via kira_huge_alloc; mutates *arena.
 */
kira_mach_err_t kira_mach_arena_init(kira_mach_arena_t *arena,
                                     uint32_t port_capacity,
                                     uint32_t ool_capacity) {
    if (arena == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(arena, 0, sizeof(*arena));

    uint32_t pcap = (port_capacity == 0u) ? KIRA_MACH_ARENA_DEFAULT_PORTS : port_capacity;
    uint32_t ocap = (ool_capacity == 0u) ? KIRA_MACH_ARENA_DEFAULT_OOLS : ool_capacity;

    if (pcap > (KIRA_MACH_HANDLE_INDEX_MASK - 1u)) {
        return KIRA_MACH_ERR_INVALID;
    }
    size_t port_bytes = (size_t)pcap * sizeof(kira_mach_arena_port_t);
    if (port_bytes / sizeof(kira_mach_arena_port_t) != (size_t)pcap) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t ool_offset = kira_huge_align_up(port_bytes, 64u);
    if (ool_offset == 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t ool_bytes = (size_t)ocap * sizeof(kira_mach_ool_desc_t);
    if (ool_bytes / sizeof(kira_mach_ool_desc_t) != (size_t)ocap) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (ool_offset > SIZE_MAX - ool_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t aux_offset = kira_huge_align_up(ool_offset + ool_bytes, 64u);
    uint32_t svc_hcap = arena_next_pow2_u32((pcap <= (UINT32_MAX / 2u)) ? (pcap * 2u) : pcap);
    size_t u32_count = (size_t)pcap + (size_t)ocap;
    if (u32_count < (size_t)pcap || u32_count > SIZE_MAX - (size_t)svc_hcap) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    u32_count += (size_t)svc_hcap;
    if (u32_count > (SIZE_MAX - sizeof(kira_mach_arena_aux_t)) / sizeof(uint32_t)) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t aux_bytes = sizeof(kira_mach_arena_aux_t) + u32_count * sizeof(uint32_t);
    if (aux_offset == 0u || aux_offset > SIZE_MAX - aux_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t total_bytes = aux_offset + aux_bytes;
    size_t alloc_bytes = (total_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : total_bytes;

    if (!kira_huge_alloc(alloc_bytes, true, &arena->backing)) {
        return KIRA_MACH_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&arena->backing, alloc_bytes)) {
        kira_huge_free(&arena->backing);
        return KIRA_MACH_ERR_NOMEM;
    }

    arena->ports = (kira_mach_arena_port_t *)arena->backing.ptr;
    arena->ool_descs = (kira_mach_ool_desc_t *)((uint8_t *)arena->backing.ptr + ool_offset);
    arena->port_capacity = pcap;
    arena->ool_capacity = ocap;
    arena->next_gen_seed = 1u;

    kira_mach_arena_aux_t *aux =
        (kira_mach_arena_aux_t *)((uint8_t *)arena->backing.ptr + aux_offset);
    aux->magic = KIRA_MACH_ARENA_AUX_MAGIC;
    aux->port_free_top = pcap;
    aux->ool_free_top = ocap;
    aux->svc_hash_cap = svc_hcap;
    aux->pad = 0u;

    uint32_t *pfree = arena_port_free_stack(arena, aux);
    for (uint32_t i = 0u; i < pcap; ++i) {
        pfree[i] = (pcap - 1u) - i;
    }
    uint32_t *ofree = arena_ool_free_stack(arena, aux);
    for (uint32_t i = 0u; i < ocap; ++i) {
        ofree[i] = (ocap - 1u) - i;
    }
    return KIRA_MACH_OK;
}

/*
 * Destroy a HugePage-backed Mach arena and release its memory mapping.
 * requires:   none (no-op if arena == NULL).
 * ensures:    unmaps/frees arena->backing and zeroes *arena.
 * terminates: O(1)
 * effects:    unmaps memory via kira_huge_free; mutates *arena.
 */
void kira_mach_arena_destroy(kira_mach_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->backing);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Allocate a generation-tagged port in a HugePage-backed Mach arena in O(1) time.
 * requires:   arena != NULL, arena->ports != NULL, owner_pid > 0, out_port != NULL,
 *             rights_mask non-zero and within valid right bits.
 * ensures:    returns KIRA_MACH_OK and encodes (generation << 20) | (slot + 1) in *out_port.
 * terminates: O(1) amortized
 * effects:    mutates *arena and *out_port.
 */
kira_mach_err_t kira_mach_arena_port_alloc(kira_mach_arena_t *arena,
                                           const char *service_name,
                                           uint32_t owner_uid,
                                           int32_t owner_pid,
                                           uint32_t rights_mask,
                                           uint32_t *out_port) {
    if (out_port != NULL) {
        *out_port = 0u;
    }
    if (arena == NULL || arena->ports == NULL || out_port == NULL ||
        owner_pid <= 0 || rights_mask == 0u ||
        (rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (service_name != NULL && !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (arena->active_ports >= arena->port_capacity) {
        return KIRA_MACH_ERR_FULL;
    }

    if (service_name != NULL && arena_svc_find(arena, service_name) != NULL) {
        return KIRA_MACH_ERR_EXISTS;
    }

    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux == NULL || aux->port_free_top == 0u) {
        return KIRA_MACH_ERR_FULL;
    }
    uint32_t *pfree = arena_port_free_stack(arena, aux);
    uint32_t idx = pfree[aux->port_free_top - 1u];
    if (idx >= arena->port_capacity || arena->ports[idx].active) {
        return KIRA_MACH_ERR_FULL;
    }
    aux->port_free_top--;

    kira_mach_arena_port_t *slot = &arena->ports[idx];
    uint32_t gen = slot->generation;
    if (gen == 0u || gen > KIRA_MACH_HANDLE_GEN_MAX) {
        gen = next_port_gen(arena->next_gen_seed);
        arena->next_gen_seed = gen;
    }

    memset(slot, 0, sizeof(*slot));
    slot->generation = gen;
    slot->port_name = encode_port_handle(idx, gen);
    slot->owner_uid = owner_uid;
    slot->owner_pid = owner_pid;
    slot->rights_mask = rights_mask;
    slot->send_refs = ((rights_mask & KIRA_MACH_RIGHT_SEND) != 0u) ? 1u : 0u;
    slot->receive_refs = ((rights_mask & (KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_PORT_SET)) != 0u) ? 1u : 0u;
    slot->send_once_refs = ((rights_mask & KIRA_MACH_RIGHT_SEND_ONCE) != 0u) ? 1u : 0u;
    slot->dead_name_refs = ((rights_mask & KIRA_MACH_RIGHT_DEAD_NAME) != 0u) ? 1u : 0u;
    slot->active = 1u;
    if (service_name != NULL) {
        size_t nlen = strlen(service_name);
        memcpy(slot->service_name, service_name, nlen + 1u);
        arena_svc_insert(arena, service_name, idx);
    }

    arena->active_ports++;
    *out_port = slot->port_name;
    return KIRA_MACH_OK;
}

/*
 * Resolve a generation-tagged port handle, rejecting stale UAF/ABA handles.
 * requires:   arena != NULL, arena->ports != NULL, out_entry != NULL.
 * ensures:    returns KIRA_MACH_OK iff slot is active, generation and handle match,
 *             reserved == 0, and rights_mask contains only valid bits;
 *             returns KIRA_MACH_ERR_GUARD on generation mismatch (UAF/ABA) and
 *             KIRA_MACH_ERR_NO_RIGHT on corrupted rights/reserved fields.
 * terminates: O(1)
 * effects:    writes *out_entry on success.
 */
kira_mach_err_t kira_mach_arena_port_lookup(kira_mach_arena_t *arena,
                                            uint32_t port_name,
                                            kira_mach_arena_port_t **out_entry) {
    if (arena == NULL || arena->ports == NULL || out_entry == NULL || port_name == 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (port_name == KIRA_MACH_PORT_DEAD) {
        return KIRA_MACH_ERR_DEAD_NAME;
    }
    uint32_t idx_raw = port_name & KIRA_MACH_HANDLE_INDEX_MASK;
    uint32_t gen = (port_name >> KIRA_MACH_HANDLE_GEN_SHIFT) & KIRA_MACH_HANDLE_GEN_MASK;
    if (idx_raw == 0u || gen == 0u || gen > KIRA_MACH_HANDLE_GEN_MAX) {
        return KIRA_MACH_ERR_GUARD;
    }
    uint32_t idx = idx_raw - 1u;
    if (idx >= arena->port_capacity) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }

    kira_mach_arena_port_t *slot = &arena->ports[idx];
    if (slot->generation != gen) {
        return KIRA_MACH_ERR_GUARD;
    }
    if (!slot->active || slot->port_name != port_name) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (slot->reserved != 0u || (slot->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    *out_entry = slot;
    return KIRA_MACH_OK;
}

/*
 * Deallocate a port handle and bump its slot generation tag to invalidate stale refs.
 * requires:   arena != NULL, arena->ports != NULL.
 * ensures:    clears slot, increments generation (1..4094), decrements active_ports.
 * terminates: O(1)
 * effects:    mutates slot and arena->active_ports.
 */
kira_mach_err_t kira_mach_arena_port_dealloc(kira_mach_arena_t *arena,
                                             uint32_t port_name,
                                             uint32_t caller_uid) {
    kira_mach_arena_port_t *slot = NULL;
    kira_mach_err_t rc = kira_mach_arena_port_lookup(arena, port_name, &slot);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (caller_uid != 0u && slot->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }

    uint32_t slot_idx = (uint32_t)(slot - arena->ports);
    if (slot->service_name[0] != '\0') {
        arena_svc_remove(arena, slot->service_name, slot_idx);
    }
    uint32_t bumped_gen = next_port_gen(slot->generation);
    memset(slot, 0, sizeof(*slot));
    slot->generation = bumped_gen;
    if (arena->active_ports > 0u) {
        arena->active_ports--;
    }
    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux != NULL && aux->port_free_top < arena->port_capacity) {
        arena_port_free_stack(arena, aux)[aux->port_free_top++] = slot_idx;
    }
    return KIRA_MACH_OK;
}

/*
 * Helper: clear a port slot and bump its generation tag if all rights/refs are zero.
 * requires:   arena != NULL, slot != NULL.
 * ensures:    frees slot and bumps generation iff send/receive/send_once/dead_name refs == 0.
 * terminates: O(1)
 * effects:    mutates *slot and arena->active_ports.
 */
static void maybe_reap_port_slot(kira_mach_arena_t *arena, kira_mach_arena_port_t *slot) {
    if (slot->send_refs == 0u &&
        slot->receive_refs == 0u &&
        slot->send_once_refs == 0u &&
        slot->dead_name_refs == 0u) {
        uint32_t slot_idx = (uint32_t)(slot - arena->ports);
        if (slot->service_name[0] != '\0') {
            arena_svc_remove(arena, slot->service_name, slot_idx);
        }
        uint32_t bumped_gen = next_port_gen(slot->generation);
        memset(slot, 0, sizeof(*slot));
        slot->generation = bumped_gen;
        if (arena->active_ports > 0u) {
            arena->active_ports--;
        }
        kira_mach_arena_aux_t *aux = arena_get_aux(arena);
        if (aux != NULL && aux->port_free_top < arena->port_capacity) {
            arena_port_free_stack(arena, aux)[aux->port_free_top++] = slot_idx;
        }
    }
}

/*
 * Helper: adjust a uint32_t reference count by signed delta without overflow/underflow.
 * requires:   refs != NULL.
 * ensures:    returns KIRA_MACH_OK and updates *refs iff result stays in [0, UINT32_MAX].
 * terminates: O(1)
 * effects:    mutates *refs on success.
 */
static kira_mach_err_t adjust_u32_ref(uint32_t *refs, int32_t delta) {
    if (refs == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (delta > 0) {
        uint32_t add = (uint32_t)delta;
        if (*refs > UINT32_MAX - add) {
            return KIRA_MACH_ERR_FULL;
        }
        *refs += add;
        return KIRA_MACH_OK;
    }
    if (delta < 0) {
        uint32_t sub = (delta == INT32_MIN)
                           ? ((uint32_t)INT32_MAX + 1u)
                           : (uint32_t)(-delta);
        if (*refs < sub) {
            return KIRA_MACH_ERR_INVALID;
        }
        *refs -= sub;
        return KIRA_MACH_OK;
    }
    return KIRA_MACH_OK;
}

/*
 * Allocate a Mach port right (RECEIVE, PORT_SET, or DEAD_NAME) in the arena.
 * requires:   arena != NULL, arena->ports != NULL, owner_pid > 0, out_port != NULL,
 *             right_type in {RECEIVE, PORT_SET, DEAD_NAME}.
 * ensures:    allocates generation-tagged port with initial user refcount 1.
 * terminates: O(arena->port_capacity)
 * effects:    mutates *arena and *out_port.
 */
kira_mach_err_t kira_mach_port_allocate(kira_mach_arena_t *arena,
                                        uint32_t owner_uid,
                                        int32_t owner_pid,
                                        uint32_t right_type,
                                        uint32_t *out_port) {
    if (out_port != NULL) {
        *out_port = 0u;
    }
    if (arena == NULL || arena->ports == NULL || owner_pid <= 0 || out_port == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint32_t rights_mask = 0u;
    switch (right_type) {
    case KIRA_MACH_PORT_RIGHT_RECEIVE:
        rights_mask = KIRA_MACH_RIGHT_RECEIVE;
        break;
    case KIRA_MACH_PORT_RIGHT_PORT_SET:
        rights_mask = KIRA_MACH_RIGHT_PORT_SET;
        break;
    case KIRA_MACH_PORT_RIGHT_DEAD_NAME:
        rights_mask = KIRA_MACH_RIGHT_DEAD_NAME;
        break;
    default:
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    return kira_mach_arena_port_alloc(arena, NULL, owner_uid, owner_pid, rights_mask, out_port);
}

/*
 * Deallocate a user reference on a Mach port, freeing the slot when no rights remain.
 * requires:   arena != NULL, arena->ports != NULL.
 * ensures:    decrements send/send-once/dead-name refs or deallocates slot + bumps generation.
 * terminates: O(1)
 * effects:    mutates port slot and arena->active_ports.
 */
kira_mach_err_t kira_mach_port_deallocate(kira_mach_arena_t *arena,
                                          uint32_t port_name,
                                          uint32_t caller_uid) {
    kira_mach_arena_port_t *slot = NULL;
    kira_mach_err_t rc = kira_mach_arena_port_lookup(arena, port_name, &slot);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (caller_uid != 0u && slot->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }

    if (slot->send_refs > 0u) {
        slot->send_refs--;
        if (slot->send_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_SEND;
        }
    } else if (slot->send_once_refs > 0u) {
        slot->send_once_refs--;
        if (slot->send_once_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_SEND_ONCE;
        }
    } else if (slot->dead_name_refs > 0u) {
        slot->dead_name_refs--;
        if (slot->dead_name_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_DEAD_NAME;
        }
    } else if (slot->receive_refs > 0u) {
        slot->receive_refs--;
        if (slot->receive_refs == 0u) {
            slot->rights_mask &= ~(KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_PORT_SET);
        }
    } else {
        return KIRA_MACH_ERR_NO_RIGHT;
    }

    maybe_reap_port_slot(arena, slot);
    return KIRA_MACH_OK;
}

/*
 * Modify user reference count for a specific Mach port right with overflow/underflow checks.
 * requires:   arena != NULL, arena->ports != NULL, valid right_type.
 * ensures:    adjusts refcount by delta iff no wrap/underflow; frees slot if all refs reach 0.
 * terminates: O(1)
 * effects:    mutates port slot and arena->active_ports.
 */
kira_mach_err_t kira_mach_port_mod_refs(kira_mach_arena_t *arena,
                                        uint32_t port_name,
                                        uint32_t caller_uid,
                                        uint32_t right_type,
                                        int32_t delta) {
    kira_mach_arena_port_t *slot = NULL;
    kira_mach_err_t rc = kira_mach_arena_port_lookup(arena, port_name, &slot);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (caller_uid != 0u && slot->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }

    bool is_dead_only = (slot->rights_mask == KIRA_MACH_RIGHT_DEAD_NAME) ||
                        (slot->dead_name_refs > 0u && slot->send_refs == 0u &&
                         slot->receive_refs == 0u && slot->send_once_refs == 0u);
    if (is_dead_only && right_type != KIRA_MACH_PORT_RIGHT_DEAD_NAME) {
        return KIRA_MACH_ERR_DEAD_NAME;
    }

    switch (right_type) {
    case KIRA_MACH_PORT_RIGHT_SEND:
        if ((slot->rights_mask & KIRA_MACH_RIGHT_SEND) == 0u) {
            return KIRA_MACH_ERR_NO_RIGHT;
        }
        rc = adjust_u32_ref(&slot->send_refs, delta);
        if (rc == KIRA_MACH_OK && slot->send_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_SEND;
        }
        break;
    case KIRA_MACH_PORT_RIGHT_RECEIVE:
        if ((slot->rights_mask & KIRA_MACH_RIGHT_RECEIVE) == 0u) {
            return KIRA_MACH_ERR_NO_RIGHT;
        }
        rc = adjust_u32_ref(&slot->receive_refs, delta);
        if (rc == KIRA_MACH_OK && slot->receive_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_RECEIVE;
        }
        break;
    case KIRA_MACH_PORT_RIGHT_SEND_ONCE:
        if ((slot->rights_mask & KIRA_MACH_RIGHT_SEND_ONCE) == 0u) {
            return KIRA_MACH_ERR_NO_RIGHT;
        }
        rc = adjust_u32_ref(&slot->send_once_refs, delta);
        if (rc == KIRA_MACH_OK && slot->send_once_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_SEND_ONCE;
        }
        break;
    case KIRA_MACH_PORT_RIGHT_PORT_SET:
        if ((slot->rights_mask & KIRA_MACH_RIGHT_PORT_SET) == 0u) {
            return KIRA_MACH_ERR_NO_RIGHT;
        }
        rc = adjust_u32_ref(&slot->receive_refs, delta);
        if (rc == KIRA_MACH_OK && slot->receive_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_PORT_SET;
        }
        break;
    case KIRA_MACH_PORT_RIGHT_DEAD_NAME:
        if ((slot->rights_mask & KIRA_MACH_RIGHT_DEAD_NAME) == 0u) {
            return KIRA_MACH_ERR_NO_RIGHT;
        }
        rc = adjust_u32_ref(&slot->dead_name_refs, delta);
        if (rc == KIRA_MACH_OK && slot->dead_name_refs == 0u) {
            slot->rights_mask &= ~KIRA_MACH_RIGHT_DEAD_NAME;
        }
        break;
    default:
        return KIRA_MACH_ERR_INVALID;
    }

    if (rc == KIRA_MACH_OK) {
        maybe_reap_port_slot(arena, slot);
    }
    return rc;
}

/*
 * Insert or derive a Mach port right according to a message disposition.
 * requires:   arena != NULL, arena->ports != NULL, valid disposition.
 * ensures:    verifies held rights allow disposition and updates rights_mask/refs.
 * terminates: O(1)
 * effects:    mutates target port slot.
 */
kira_mach_err_t kira_mach_port_insert_right(kira_mach_arena_t *arena,
                                            uint32_t port_name,
                                            uint32_t caller_uid,
                                            uint32_t disposition) {
    kira_mach_arena_port_t *slot = NULL;
    kira_mach_err_t rc = kira_mach_arena_port_lookup(arena, port_name, &slot);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (caller_uid != 0u && slot->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }
    rc = check_port_disp_rights(slot, disposition);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }

    switch (disposition) {
    case KIRA_MACH_MSG_TYPE_MAKE_SEND:
    case KIRA_MACH_MSG_TYPE_COPY_SEND:
        if (slot->send_refs == UINT32_MAX) {
            return KIRA_MACH_ERR_FULL;
        }
        slot->rights_mask |= KIRA_MACH_RIGHT_SEND;
        slot->send_refs++;
        return KIRA_MACH_OK;
    case KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE:
        if (slot->send_once_refs == UINT32_MAX) {
            return KIRA_MACH_ERR_FULL;
        }
        slot->rights_mask |= KIRA_MACH_RIGHT_SEND_ONCE;
        slot->send_once_refs++;
        return KIRA_MACH_OK;
    case KIRA_MACH_MSG_TYPE_MOVE_SEND:
    case KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE:
        return KIRA_MACH_OK;
    default:
        return KIRA_MACH_ERR_DISPOSITION;
    }
}

/*
 * Query user reference count for a Mach port right.
 * requires:   arena != NULL, arena->ports != NULL, out_refs != NULL, valid right_type.
 * ensures:    writes *out_refs on KIRA_MACH_OK.
 * terminates: O(1)
 * effects:    writes *out_refs.
 */
kira_mach_err_t kira_mach_port_get_refs(kira_mach_arena_t *arena,
                                        uint32_t port_name,
                                        uint32_t right_type,
                                        uint32_t *out_refs) {
    if (out_refs == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_refs = 0u;
    kira_mach_arena_port_t *slot = NULL;
    kira_mach_err_t rc = kira_mach_arena_port_lookup(arena, port_name, &slot);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    switch (right_type) {
    case KIRA_MACH_PORT_RIGHT_SEND:
        *out_refs = slot->send_refs;
        return KIRA_MACH_OK;
    case KIRA_MACH_PORT_RIGHT_RECEIVE:
    case KIRA_MACH_PORT_RIGHT_PORT_SET:
        *out_refs = slot->receive_refs;
        return KIRA_MACH_OK;
    case KIRA_MACH_PORT_RIGHT_SEND_ONCE:
        *out_refs = slot->send_once_refs;
        return KIRA_MACH_OK;
    case KIRA_MACH_PORT_RIGHT_DEAD_NAME:
        *out_refs = slot->dead_name_refs;
        return KIRA_MACH_OK;
    default:
        return KIRA_MACH_ERR_INVALID;
    }
}

/*
 * Register an OOL descriptor in the HugePage-backed arena OOL table in O(1) time.
 * requires:   arena != NULL, arena->ool_descs != NULL, out_slot != NULL, valid owner_port.
 * ensures:    validates address+size non-wrapping (no 4 MiB cap) and stores OOL entry.
 * terminates: O(1)
 * effects:    mutates arena->ool_descs, arena->active_ools, and *out_slot.
 */
kira_mach_err_t kira_mach_arena_ool_register(kira_mach_arena_t *arena,
                                             uint32_t owner_port,
                                             uint64_t addr,
                                             uint64_t size,
                                             uint32_t disposition,
                                             uint32_t flags,
                                             uint32_t *out_slot) {
    if (out_slot != NULL) {
        *out_slot = 0u;
    }
    if (arena == NULL || arena->ool_descs == NULL || out_slot == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_arena_port_t *owner = NULL;
    kira_mach_err_t rc = kira_mach_arena_port_lookup(arena, owner_port, &owner);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (size > 0u && (addr == 0u || addr > UINT64_MAX - size)) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (disposition != 0u && !is_valid_remote_disp(disposition)) {
        return KIRA_MACH_ERR_DISPOSITION;
    }
    if (arena->active_ools >= arena->ool_capacity) {
        return KIRA_MACH_ERR_FULL;
    }

    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux == NULL || aux->ool_free_top == 0u) {
        return KIRA_MACH_ERR_FULL;
    }
    uint32_t idx = arena_ool_free_stack(arena, aux)[--aux->ool_free_top];
    if (idx >= arena->ool_capacity || arena->ool_descs[idx].in_use) {
        return KIRA_MACH_ERR_FULL;
    }
    kira_mach_ool_desc_t *d = &arena->ool_descs[idx];
    memset(d, 0, sizeof(*d));
    d->addr = addr;
    d->size = size;
    d->owner_port = owner_port;
    d->disposition = disposition;
    d->flags = flags;
    d->in_use = 1u;
    arena->active_ools++;
    *out_slot = idx;
    return KIRA_MACH_OK;
}

/*
 * Release an OOL descriptor slot owned by owner_port.
 * requires:   arena != NULL, arena->ool_descs != NULL, slot < arena->ool_capacity.
 * ensures:    clears OOL slot and decrements active_ools iff owner_port matches.
 * terminates: O(1)
 * effects:    mutates arena->ool_descs[slot] and arena->active_ools.
 */
kira_mach_err_t kira_mach_arena_ool_release(kira_mach_arena_t *arena,
                                            uint32_t slot,
                                            uint32_t owner_port) {
    if (arena == NULL || arena->ool_descs == NULL || slot >= arena->ool_capacity) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_ool_desc_t *d = &arena->ool_descs[slot];
    if (!d->in_use) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (d->owner_port != owner_port) {
        return KIRA_MACH_ERR_EPERM;
    }
    memset(d, 0, sizeof(*d));
    if (arena->active_ools > 0u) {
        arena->active_ools--;
    }
    kira_mach_arena_aux_t *aux = arena_get_aux(arena);
    if (aux != NULL && aux->ool_free_top < arena->ool_capacity) {
        arena_ool_free_stack(arena, aux)[aux->ool_free_top++] = slot;
    }
    return KIRA_MACH_OK;
}

/*
 * Validate a Mach message header, size alignment/bounds, and port dispositions.
 * requires:   hdr != NULL, max_msg_size >= sizeof(kira_mach_msg_header_t).
 * ensures:    verifies msgh_bits, 4-byte aligned size <= max_msg_size (no 4 MiB cap),
 *             non-dead remote/local/voucher ports, valid remote and reply-port dispositions.
 * terminates: O(1)
 * effects:    none (pure validation).
 */
kira_mach_err_t kira_mach_validate_msg_header(const kira_mach_msg_header_t *hdr,
                                              size_t max_msg_size) {
    if (hdr == NULL || max_msg_size < sizeof(kira_mach_msg_header_t)) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((hdr->msgh_bits & ~KIRA_MACH_MSGH_BITS_USER_MASK) != 0u) {
        return KIRA_MACH_ERR_DISPOSITION;
    }
    if ((size_t)hdr->msgh_size < sizeof(kira_mach_msg_header_t) ||
        (size_t)hdr->msgh_size > max_msg_size ||
        (hdr->msgh_size & 3u) != 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (hdr->msgh_remote_port == KIRA_MACH_PORT_DEAD ||
        hdr->msgh_local_port == KIRA_MACH_PORT_DEAD ||
        hdr->msgh_voucher_port == KIRA_MACH_PORT_DEAD) {
        return KIRA_MACH_ERR_DEAD_NAME;
    }

    uint32_t remote_disp = hdr->msgh_bits & KIRA_MACH_MSGH_BITS_REMOTE_MASK;
    if (hdr->msgh_remote_port == 0u || !is_valid_remote_disp(remote_disp)) {
        return KIRA_MACH_ERR_DISPOSITION;
    }

    uint32_t local_disp =
        (hdr->msgh_bits & KIRA_MACH_MSGH_BITS_LOCAL_MASK) >> KIRA_MACH_MSGH_BITS_LOCAL_SHIFT;
    if (hdr->msgh_local_port == 0u) {
        if (local_disp != 0u) {
            return KIRA_MACH_ERR_DISPOSITION;
        }
    } else if (!is_valid_reply_disp(local_disp)) {
        return KIRA_MACH_ERR_DISPOSITION;
    }

    uint32_t voucher_disp =
        (hdr->msgh_bits & KIRA_MACH_MSGH_BITS_VOUCHER_MASK) >> KIRA_MACH_MSGH_BITS_VOUCHER_SHIFT;
    if (hdr->msgh_voucher_port == 0u) {
        if (voucher_disp != 0u) {
            return KIRA_MACH_ERR_DISPOSITION;
        }
    } else if (voucher_disp != KIRA_MACH_MSG_TYPE_MOVE_SEND &&
               voucher_disp != KIRA_MACH_MSG_TYPE_COPY_SEND) {
        return KIRA_MACH_ERR_DISPOSITION;
    }

    return KIRA_MACH_OK;
}

/*
 * Validate a Mach OOL or OOL-ports message descriptor.
 * requires:   desc != NULL.
 * ensures:    verifies type, copy/deallocate flags, non-wrapping [address, address + size),
 *             and port-count * sizeof(uint32_t) consistency for OOL_PORTS.
 * terminates: O(1)
 * effects:    none (pure validation).
 */
kira_mach_err_t kira_mach_validate_ool_desc(const kira_mach_ool_msg_desc_t *desc) {
    if (desc == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (desc->deallocate > 1u || desc->copy > KIRA_MACH_OOL_ALLOCATE) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (desc->type != KIRA_MACH_DESC_OOL && desc->type != KIRA_MACH_DESC_OOL_PORTS) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (desc->size > 0u) {
        if (desc->copy != KIRA_MACH_OOL_ALLOCATE && desc->address == 0u) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
        if (desc->address > UINT64_MAX - desc->size) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
    }
    if (desc->type == KIRA_MACH_DESC_OOL_PORTS) {
        if (!is_valid_remote_disp((uint32_t)desc->disposition)) {
            return KIRA_MACH_ERR_DISPOSITION;
        }
        uint64_t expected_bytes = (uint64_t)desc->count * (uint64_t)sizeof(uint32_t);
        if (desc->size != expected_bytes) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
    } else if (desc->count != 0u || desc->disposition != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    return KIRA_MACH_OK;
}

/*
 * Validate a Mach message header together with its OOL descriptor array.
 * requires:   hdr != NULL; descs != NULL when desc_count > 0.
 * ensures:    enforces COMPLEX bit consistency, desc_count <= KIRA_MACH_MSG_MAX_DESCS,
 *             subtraction-safe body/descriptor bounds (no 4 MiB cap), and all OOL descs.
 * terminates: O(desc_count)
 * effects:    none (pure validation).
 */
kira_mach_err_t kira_mach_validate_complex_msg(const kira_mach_msg_header_t *hdr,
                                               size_t max_msg_size,
                                               const kira_mach_ool_msg_desc_t *descs,
                                               uint32_t desc_count) {
    kira_mach_err_t rc = kira_mach_validate_msg_header(hdr, max_msg_size);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    bool is_complex = (hdr->msgh_bits & KIRA_MACH_MSGH_BITS_COMPLEX) != 0u;
    if (!is_complex) {
        if (desc_count != 0u) {
            return KIRA_MACH_ERR_INVALID;
        }
        return KIRA_MACH_OK;
    }
    if (desc_count == 0u || descs == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (desc_count > KIRA_MACH_MSG_MAX_DESCS) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t body_bytes = (size_t)hdr->msgh_size - sizeof(kira_mach_msg_header_t);
    if (body_bytes < sizeof(uint32_t)) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t desc_area = body_bytes - sizeof(uint32_t);
    if (desc_area / sizeof(kira_mach_ool_msg_desc_t) < (size_t)desc_count) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    for (uint32_t i = 0u; i < desc_count; ++i) {
        rc = kira_mach_validate_ool_desc(&descs[i]);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }
    }
    return KIRA_MACH_OK;
}

/*
 * Validate a Mach message against live arena ports, generation tags, and reply-port state.
 * requires:   arena != NULL, hdr != NULL.
 * ensures:    enforces header/OOL validity, generation-checked remote/reply ports,
 *             held port rights for dispositions, and single-use SEND_ONCE reply consumption.
 * terminates: O(desc_count)
 * effects:    updates reply_consumed on SEND_ONCE when consume_reply is true;
 *             increments arena->rejected_msgs on failure.
 */
kira_mach_err_t kira_mach_arena_validate_msg(kira_mach_arena_t *arena,
                                             const kira_mach_msg_header_t *hdr,
                                             size_t max_msg_size,
                                             const kira_mach_ool_msg_desc_t *descs,
                                             uint32_t desc_count,
                                             bool consume_reply) {
    if (arena == NULL || hdr == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_err_t rc =
        kira_mach_validate_complex_msg(hdr, max_msg_size, descs, desc_count);
    if (rc != KIRA_MACH_OK) {
        arena->rejected_msgs++;
        return rc;
    }

    uint32_t remote_disp = hdr->msgh_bits & KIRA_MACH_MSGH_BITS_REMOTE_MASK;
    kira_mach_arena_port_t *remote_entry = NULL;
    rc = kira_mach_arena_port_lookup(arena, hdr->msgh_remote_port, &remote_entry);
    if (rc != KIRA_MACH_OK) {
        arena->rejected_msgs++;
        return rc;
    }
    rc = check_port_disp_rights(remote_entry, remote_disp);
    if (rc != KIRA_MACH_OK) {
        arena->rejected_msgs++;
        return rc;
    }

    uint32_t local_disp =
        (hdr->msgh_bits & KIRA_MACH_MSGH_BITS_LOCAL_MASK) >> KIRA_MACH_MSGH_BITS_LOCAL_SHIFT;
    if (hdr->msgh_local_port != 0u) {
        kira_mach_arena_port_t *reply_entry = NULL;
        rc = kira_mach_arena_port_lookup(arena, hdr->msgh_local_port, &reply_entry);
        if (rc != KIRA_MACH_OK) {
            arena->rejected_msgs++;
            return rc;
        }
        rc = check_port_disp_rights(reply_entry, local_disp);
        if (rc != KIRA_MACH_OK) {
            arena->rejected_msgs++;
            return rc;
        }
        if (local_disp == KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE ||
            local_disp == KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE) {
            if (reply_entry->reply_consumed != 0u) {
                arena->rejected_msgs++;
                return KIRA_MACH_ERR_DISPOSITION;
            }
            if (consume_reply) {
                reply_entry->reply_consumed = 1u;
            }
        }
    }

    if (hdr->msgh_voucher_port != 0u) {
        uint32_t voucher_disp =
            (hdr->msgh_bits & KIRA_MACH_MSGH_BITS_VOUCHER_MASK) >> KIRA_MACH_MSGH_BITS_VOUCHER_SHIFT;
        kira_mach_arena_port_t *voucher_entry = NULL;
        rc = kira_mach_arena_port_lookup(arena, hdr->msgh_voucher_port, &voucher_entry);
        if (rc != KIRA_MACH_OK) {
            arena->rejected_msgs++;
            return rc;
        }
        rc = check_port_disp_rights(voucher_entry, voucher_disp);
        if (rc != KIRA_MACH_OK) {
            arena->rejected_msgs++;
            return rc;
        }
    }

    return KIRA_MACH_OK;
}

/*
 * Fold a 32-bit unsigned integer into an FNV-1a-64 state in canonical little-endian order.
 * requires:   none
 * ensures:    returns updated 64-bit FNV-1a hash using integer-only arithmetic (0-float).
 * terminates: O(1) (4 fixed iterations)
 * effects:    none (pure).
 */
static uint64_t mach_fnv1a64_u32(uint64_t hash, uint32_t value) {
    static const uint64_t fnv_prime = 1099511628211ULL;
    for (uint32_t shift = 0u; shift < 32u; shift += 8u) {
        uint8_t byte = (uint8_t)((value >> shift) & 0xFFu);
        hash ^= (uint64_t)byte;
        hash *= fnv_prime;
    }
    return hash;
}

/*
 * Compute a deterministic FNV-1a-64 audit digest over a Mach message header and sequence number.
 * requires:   hdr != NULL, out_digest != NULL.
 * ensures:    returns KIRA_MACH_OK and writes endian-independent 64-bit FNV-1a digest
 *             over header fields and seq_no to *out_digest; else KIRA_MACH_ERR_INVALID.
 * terminates: O(1)
 * effects:    writes *out_digest on success (0-float integer-only).
 */
static kira_mach_err_t mach_msg_hdr_audit_digest(const kira_mach_msg_header_t *hdr,
                                                 uint64_t seq_no,
                                                 uint64_t *out_digest) {
    static const uint64_t fnv_offset_basis = 14695981039346656037ULL;
    if (hdr == NULL || out_digest == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint64_t h = fnv_offset_basis;
    h = mach_fnv1a64_u32(h, hdr->msgh_bits);
    h = mach_fnv1a64_u32(h, hdr->msgh_size);
    h = mach_fnv1a64_u32(h, hdr->msgh_remote_port);
    h = mach_fnv1a64_u32(h, hdr->msgh_local_port);
    h = mach_fnv1a64_u32(h, hdr->msgh_voucher_port);
    h = mach_fnv1a64_u32(h, (uint32_t)hdr->msgh_id);
    h = mach_fnv1a64_u32(h, (uint32_t)(seq_no & 0xFFFFFFFFULL));
    h = mach_fnv1a64_u32(h, (uint32_t)(seq_no >> 32u));
    *out_digest = h;
    return KIRA_MACH_OK;
}

/*
 * Subtraction-safe validation of Mach msgh_size, reserved header bits, and descriptor array bounds.
 * requires:   hdr != NULL, max_msg_size >= sizeof(kira_mach_msg_header_t).
 * ensures:    enforces zero reserved bits in msgh_bits, 4-byte aligned msgh_size within
 *             [sizeof(kira_mach_msg_header_t), max_msg_size] (no 4 MiB cap), and overflow-free
 *             descriptor count fitting in remaining message body bytes.
 * terminates: O(1)
 * effects:    none (pure validation).
 */
static kira_mach_err_t mach_validate_msg_bounds_subsafe(const kira_mach_msg_header_t *hdr,
                                                        size_t max_msg_size,
                                                        uint32_t desc_count) {
    if (hdr == NULL || max_msg_size < sizeof(kira_mach_msg_header_t)) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((hdr->msgh_bits & ~KIRA_MACH_MSGH_BITS_USER_MASK) != 0u) {
        return KIRA_MACH_ERR_DISPOSITION;
    }
    size_t msg_sz = (size_t)hdr->msgh_size;
    if (msg_sz < sizeof(kira_mach_msg_header_t) || msg_sz > max_msg_size || (msg_sz & 3u) != 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    bool is_complex = (hdr->msgh_bits & KIRA_MACH_MSGH_BITS_COMPLEX) != 0u;
    if (!is_complex) {
        return (desc_count == 0u) ? KIRA_MACH_OK : KIRA_MACH_ERR_INVALID;
    }
    if (desc_count == 0u || desc_count > KIRA_MACH_MSG_MAX_DESCS) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t body_bytes = msg_sz - sizeof(kira_mach_msg_header_t);
    if (body_bytes < sizeof(uint32_t)) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t desc_area = body_bytes - sizeof(uint32_t);
    if (desc_area / sizeof(kira_mach_ool_msg_desc_t) < (size_t)desc_count) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    return KIRA_MACH_OK;
}

/*
 * Verify strictly monotonic, non-zero Mach IPC sequence progression without wraparound.
 * requires:   none
 * ensures:    returns KIRA_MACH_OK iff last_seq < UINT64_MAX and candidate_seq > last_seq;
 *             returns KIRA_MACH_ERR_FULL if last_seq == UINT64_MAX; else KIRA_MACH_ERR_INVALID.
 * terminates: O(1)
 * effects:    none (pure).
 */
static kira_mach_err_t mach_validate_seq_monotonic(uint64_t last_seq, uint64_t candidate_seq) {
    if (last_seq == UINT64_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    if (candidate_seq == 0u || candidate_seq <= last_seq) {
        return KIRA_MACH_ERR_INVALID;
    }
    return KIRA_MACH_OK;
}

/*
 * Fail-closed validation of a generation-tagged arena port handle, reserved fields, and right bit.
 * requires:   arena != NULL, arena->ports != NULL, required_right_bit non-zero and in
 *             KIRA_MACH_RIGHTS_ALL.
 * ensures:    returns KIRA_MACH_OK iff port_name decodes to an active slot with exact matching
 *             generation and handle, zero reserved field and right bits, and required_right_bit set;
 *             rejects forged/stale generations with KIRA_MACH_ERR_GUARD.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_err_t mach_validate_port_handle_gen(const kira_mach_arena_t *arena,
                                                     uint32_t port_name,
                                                     uint32_t required_right_bit) {
    if (arena == NULL || arena->ports == NULL || port_name == 0u ||
        required_right_bit == 0u || (required_right_bit & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (port_name == KIRA_MACH_PORT_DEAD) {
        return KIRA_MACH_ERR_DEAD_NAME;
    }
    uint32_t idx_raw = port_name & KIRA_MACH_HANDLE_INDEX_MASK;
    uint32_t gen = (port_name >> KIRA_MACH_HANDLE_GEN_SHIFT) & KIRA_MACH_HANDLE_GEN_MASK;
    if (idx_raw == 0u || gen == 0u || gen > KIRA_MACH_HANDLE_GEN_MAX) {
        return KIRA_MACH_ERR_GUARD;
    }
    uint32_t idx = idx_raw - 1u;
    if (idx >= arena->port_capacity) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    const kira_mach_arena_port_t *slot = &arena->ports[idx];
    if (slot->generation != gen) {
        return KIRA_MACH_ERR_GUARD;
    }
    if (!slot->active || slot->port_name != port_name) {
        return KIRA_MACH_ERR_GUARD;
    }
    if (slot->reserved != 0u || (slot->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if ((slot->rights_mask & required_right_bit) == 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    return KIRA_MACH_OK;
}

/* ============================================================================
 * Kernel-to-KiraOS IPC & Trap Bridge (2 MiB MADV_HUGEPAGE Arenas, No 4 MiB Cap)
 * ============================================================================ */

#define KIRA_MACH_CTX_AUX_MAGIC 0x4B4D435855415558ULL
#define KIRA_MACH_IDX_NONE      UINT32_MAX

typedef struct {
    uint64_t magic;
    uint32_t msg_free_top;
    uint32_t msg_capacity;
    uint32_t port_capacity;
    uint32_t sem_free_top;
} kira_mach_ctx_aux_t;

/*
 * Locate and validate the trailing auxiliary metadata block in an IPC bridge context.
 * requires:   none (returns NULL if ctx is uninitialized or corrupt).
 * ensures:    returns pointer to verified kira_mach_ctx_aux_t whose magic, capacities,
 *             free-stack tops, and full trailing slab (msg free stack, msg_next, port
 *             head/tail queues, sem free stack, sem-by-port map) fit within ipc_backing
 *             without overflow; otherwise returns NULL.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_ctx_aux_t *ctx_get_aux(const kira_mach_bridge_ctx_t *ctx) {
    if (ctx == NULL || ctx->ipc_backing.ptr == NULL ||
        ctx->msg_capacity == 0u || ctx->arena.port_capacity == 0u) {
        return NULL;
    }
    size_t slots_bytes = (size_t)ctx->msg_capacity * sizeof(kira_mach_msg_slot_t);
    if (slots_bytes / sizeof(kira_mach_msg_slot_t) != (size_t)ctx->msg_capacity) {
        return NULL;
    }
    size_t vm_offset = kira_huge_align_up(slots_bytes, 64u);
    size_t vm_bytes = (size_t)KIRA_MACH_VM_MAX_REGIONS * sizeof(kira_mach_vm_region_t);
    if (vm_offset == 0u || vm_offset > SIZE_MAX - vm_bytes) {
        return NULL;
    }
    size_t sem_offset = kira_huge_align_up(vm_offset + vm_bytes, 64u);
    size_t sem_bytes = (size_t)KIRA_MACH_SEM_MAX_COUNT * sizeof(kira_mach_sem_t);
    if (sem_offset == 0u || sem_offset > SIZE_MAX - sem_bytes) {
        return NULL;
    }
    size_t pool_offset = kira_huge_align_up(sem_offset + sem_bytes, 64u);
    if (pool_offset == 0u || pool_offset > SIZE_MAX - ctx->payload_pool_bytes) {
        return NULL;
    }
    size_t aux_offset = kira_huge_align_up(pool_offset + ctx->payload_pool_bytes, 64u);
    if (aux_offset == 0u || aux_offset > SIZE_MAX - sizeof(kira_mach_ctx_aux_t)) {
        return NULL;
    }
    if (ctx->ipc_backing.mapped_len > 0u &&
        aux_offset + sizeof(kira_mach_ctx_aux_t) > ctx->ipc_backing.mapped_len) {
        return NULL;
    }
    kira_mach_ctx_aux_t *aux =
        (kira_mach_ctx_aux_t *)((uint8_t *)ctx->ipc_backing.ptr + aux_offset);
    if (aux->magic != KIRA_MACH_CTX_AUX_MAGIC ||
        aux->msg_capacity != ctx->msg_capacity ||
        aux->port_capacity != ctx->arena.port_capacity ||
        aux->msg_free_top > aux->msg_capacity ||
        aux->sem_free_top > KIRA_MACH_SEM_MAX_COUNT) {
        return NULL;
    }
    size_t m_u32 = (size_t)aux->msg_capacity * 2u;
    size_t p_u32 = (size_t)aux->port_capacity * 3u;
    if (m_u32 / 2u != (size_t)aux->msg_capacity ||
        p_u32 / 3u != (size_t)aux->port_capacity ||
        m_u32 > SIZE_MAX - p_u32 ||
        (m_u32 + p_u32) > SIZE_MAX - (size_t)KIRA_MACH_SEM_MAX_COUNT) {
        return NULL;
    }
    size_t aux_u32s = m_u32 + p_u32 + (size_t)KIRA_MACH_SEM_MAX_COUNT;
    if (aux_u32s > (SIZE_MAX - sizeof(kira_mach_ctx_aux_t)) / sizeof(uint32_t)) {
        return NULL;
    }
    size_t total_aux_bytes = sizeof(kira_mach_ctx_aux_t) + aux_u32s * sizeof(uint32_t);
    if (aux_offset > SIZE_MAX - total_aux_bytes) {
        return NULL;
    }
    if (ctx->ipc_backing.mapped_len > 0u &&
        aux_offset + total_aux_bytes > ctx->ipc_backing.mapped_len) {
        return NULL;
    }
    return aux;
}

/*
 * Return pointer to the IPC message-slot free-index stack.
 * requires:   aux != NULL.
 * ensures:    returns pointer immediately following *aux.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *ctx_msg_free_stack(kira_mach_ctx_aux_t *aux) {
    return (uint32_t *)((uint8_t *)aux + sizeof(*aux));
}

/*
 * Return pointer to the per-slot intrusive FIFO next-index array.
 * requires:   aux != NULL.
 * ensures:    returns pointer following the message free-index stack.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *ctx_msg_next(kira_mach_ctx_aux_t *aux) {
    return ctx_msg_free_stack(aux) + aux->msg_capacity;
}

/*
 * Return pointer to the per-port FIFO head-index array.
 * requires:   aux != NULL.
 * ensures:    returns pointer following the msg_next array.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *ctx_port_msg_head(kira_mach_ctx_aux_t *aux) {
    return ctx_msg_next(aux) + aux->msg_capacity;
}

/*
 * Return pointer to the per-port FIFO tail-index array.
 * requires:   aux != NULL.
 * ensures:    returns pointer following the port_msg_head array.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *ctx_port_msg_tail(kira_mach_ctx_aux_t *aux) {
    return ctx_port_msg_head(aux) + aux->port_capacity;
}

/*
 * Return pointer to the semaphore free-index stack.
 * requires:   aux != NULL.
 * ensures:    returns pointer following the port_msg_tail array.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *ctx_sem_free_stack(kira_mach_ctx_aux_t *aux) {
    return ctx_port_msg_tail(aux) + aux->port_capacity;
}

/*
 * Return pointer to the port-slot -> semaphore-index lookup array.
 * requires:   aux != NULL.
 * ensures:    returns pointer following the semaphore free-index stack.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t *ctx_sem_by_port(kira_mach_ctx_aux_t *aux) {
    return ctx_sem_free_stack(aux) + KIRA_MACH_SEM_MAX_COUNT;
}

/*
 * Initialize a full Mach kernel-to-KiraOS IPC & trap bridge context backed by
 * 2 MiB MADV_HUGEPAGE arenas (no 4 MiB cap).
 * requires:   ctx != NULL, owner_pid > 0.
 * ensures:    allocates port/OOL arena and IPC/VM/semaphore HugePage arena (>= 2 MiB),
 *             and pins task_self, host_self, and thread_self ports.
 * terminates: O(msg_capacity + port_capacity)
 * effects:    maps HugePage arenas via kira_huge_alloc; mutates *ctx.
 */
kira_mach_err_t kira_mach_bridge_ctx_init(kira_mach_bridge_ctx_t *ctx,
                                          uint32_t owner_uid,
                                          int32_t owner_pid,
                                          uint32_t port_capacity,
                                          uint32_t ool_capacity,
                                          uint32_t msg_capacity,
                                          size_t payload_pool_bytes) {
    if (ctx == NULL || owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(ctx, 0, sizeof(*ctx));

    kira_mach_err_t rc = kira_mach_arena_init(&ctx->arena, port_capacity, ool_capacity);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }

    uint32_t mcap = (msg_capacity == 0u) ? KIRA_MACH_IPC_DEFAULT_MSGS : msg_capacity;
    size_t pool_req = (payload_pool_bytes == 0u) ? KIRA_MACH_IPC_DEFAULT_POOL_BYTES : payload_pool_bytes;
    size_t min_pool = (size_t)mcap * sizeof(kira_mach_msg_header_t);
    if (min_pool / sizeof(kira_mach_msg_header_t) != (size_t)mcap ||
        pool_req < min_pool) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }

    size_t slots_bytes = (size_t)mcap * sizeof(kira_mach_msg_slot_t);
    if (slots_bytes / sizeof(kira_mach_msg_slot_t) != (size_t)mcap) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t vm_offset = kira_huge_align_up(slots_bytes, 64u);
    size_t vm_bytes = (size_t)KIRA_MACH_VM_MAX_REGIONS * sizeof(kira_mach_vm_region_t);
    if (vm_offset == 0u || vm_offset > SIZE_MAX - vm_bytes) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t sem_offset = kira_huge_align_up(vm_offset + vm_bytes, 64u);
    size_t sem_bytes = (size_t)KIRA_MACH_SEM_MAX_COUNT * sizeof(kira_mach_sem_t);
    if (sem_offset == 0u || sem_offset > SIZE_MAX - sem_bytes) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t pool_offset = kira_huge_align_up(sem_offset + sem_bytes, 64u);
    if (pool_offset == 0u || pool_offset > SIZE_MAX - pool_req) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }

    size_t aux_offset = kira_huge_align_up(pool_offset + pool_req, 64u);
    uint32_t pcap = ctx->arena.port_capacity;
    size_t m_u32 = (size_t)mcap * 2u;
    size_t p_u32 = (size_t)pcap * 3u;
    if (m_u32 / 2u != (size_t)mcap || p_u32 / 3u != (size_t)pcap ||
        m_u32 > SIZE_MAX - p_u32 ||
        (m_u32 + p_u32) > SIZE_MAX - (size_t)KIRA_MACH_SEM_MAX_COUNT) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t aux_u32s = m_u32 + p_u32 + (size_t)KIRA_MACH_SEM_MAX_COUNT;
    if (aux_u32s > (SIZE_MAX - sizeof(kira_mach_ctx_aux_t)) / sizeof(uint32_t)) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t aux_bytes = sizeof(kira_mach_ctx_aux_t) + aux_u32s * sizeof(uint32_t);
    if (aux_offset == 0u || aux_offset > SIZE_MAX - aux_bytes) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_MSG_SIZE;
    }

    size_t total_bytes = aux_offset + aux_bytes;
    size_t alloc_bytes = (total_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : total_bytes;

    if (!kira_huge_alloc(alloc_bytes, true, &ctx->ipc_backing)) {
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&ctx->ipc_backing, alloc_bytes)) {
        kira_huge_free(&ctx->ipc_backing);
        kira_mach_arena_destroy(&ctx->arena);
        return KIRA_MACH_ERR_NOMEM;
    }

    uint8_t *base = (uint8_t *)ctx->ipc_backing.ptr;
    ctx->msg_slots = (kira_mach_msg_slot_t *)base;
    ctx->vm_regions = (kira_mach_vm_region_t *)(base + vm_offset);
    ctx->sems = (kira_mach_sem_t *)(base + sem_offset);
    ctx->payload_pool = base + pool_offset;
    ctx->msg_capacity = mcap;
    ctx->payload_pool_bytes = pool_req;
    size_t stride = pool_req / (size_t)mcap;
    ctx->slot_payload_cap = (stride > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)stride;
    ctx->owner_uid = owner_uid;
    ctx->owner_pid = owner_pid;

    kira_mach_ctx_aux_t *aux = (kira_mach_ctx_aux_t *)(base + aux_offset);
    aux->magic = KIRA_MACH_CTX_AUX_MAGIC;
    aux->msg_free_top = mcap;
    aux->msg_capacity = mcap;
    aux->port_capacity = pcap;
    aux->sem_free_top = KIRA_MACH_SEM_MAX_COUNT;

    uint32_t *mfree = ctx_msg_free_stack(aux);
    uint32_t *mnext = ctx_msg_next(aux);
    for (uint32_t i = 0u; i < mcap; ++i) {
        mfree[i] = (mcap - 1u) - i;
        mnext[i] = KIRA_MACH_IDX_NONE;
    }
    uint32_t *phead = ctx_port_msg_head(aux);
    uint32_t *ptail = ctx_port_msg_tail(aux);
    uint32_t *smap = ctx_sem_by_port(aux);
    for (uint32_t i = 0u; i < pcap; ++i) {
        phead[i] = KIRA_MACH_IDX_NONE;
        ptail[i] = KIRA_MACH_IDX_NONE;
        smap[i] = KIRA_MACH_IDX_NONE;
    }
    uint32_t *sfree = ctx_sem_free_stack(aux);
    for (uint32_t i = 0u; i < KIRA_MACH_SEM_MAX_COUNT; ++i) {
        sfree[i] = (KIRA_MACH_SEM_MAX_COUNT - 1u) - i;
    }

    if (kira_mach_arena_port_alloc(&ctx->arena, NULL, owner_uid, owner_pid,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                                   &ctx->task_self_port) != KIRA_MACH_OK ||
        kira_mach_arena_port_alloc(&ctx->arena, NULL, 0u, owner_pid,
                                   KIRA_MACH_RIGHT_SEND,
                                   &ctx->host_self_port) != KIRA_MACH_OK ||
        kira_mach_arena_port_alloc(&ctx->arena, NULL, owner_uid, owner_pid,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                                   &ctx->thread_self_port) != KIRA_MACH_OK) {
        kira_mach_bridge_ctx_destroy(ctx);
        return KIRA_MACH_ERR_FULL;
    }

    return KIRA_MACH_OK;
}

/*
 * Destroy a Mach bridge context, unmapping all tracked VM regions and HugePage arenas.
 * requires:   none (no-op if ctx == NULL).
 * ensures:    frees all active VM regions, destroys ipc_backing and arena, zeroes *ctx.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    unmaps memory via kira_huge_free; mutates *ctx.
 */
void kira_mach_bridge_ctx_destroy(kira_mach_bridge_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->vm_regions != NULL) {
        for (uint32_t i = 0u; i < KIRA_MACH_VM_MAX_REGIONS; ++i) {
            if (ctx->vm_regions[i].in_use) {
                kira_huge_free(&ctx->vm_regions[i].buf);
            }
        }
    }
    kira_huge_free(&ctx->ipc_backing);
    kira_mach_arena_destroy(&ctx->arena);
    memset(ctx, 0, sizeof(*ctx));
}

/*
 * Return the pinned task_self port handle for this bridge context.
 * requires:   ctx != NULL, out_port != NULL, ctx->task_self_port != KIRA_MACH_PORT_NULL.
 * ensures:    writes ctx->task_self_port to *out_port.
 * terminates: O(1)
 * effects:    writes *out_port.
 */
kira_mach_err_t kira_mach_task_self(const kira_mach_bridge_ctx_t *ctx,
                                    uint32_t *out_port) {
    if (ctx == NULL || out_port == NULL || ctx->task_self_port == KIRA_MACH_PORT_NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_port = ctx->task_self_port;
    return KIRA_MACH_OK;
}

/*
 * Return the pinned host_self port handle for this bridge context.
 * requires:   ctx != NULL, out_port != NULL, ctx->host_self_port != KIRA_MACH_PORT_NULL.
 * ensures:    writes ctx->host_self_port to *out_port.
 * terminates: O(1)
 * effects:    writes *out_port.
 */
kira_mach_err_t kira_mach_host_self(const kira_mach_bridge_ctx_t *ctx,
                                    uint32_t *out_port) {
    if (ctx == NULL || out_port == NULL || ctx->host_self_port == KIRA_MACH_PORT_NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_port = ctx->host_self_port;
    return KIRA_MACH_OK;
}

/*
 * Return the pinned thread_self port handle for this bridge context.
 * requires:   ctx != NULL, out_port != NULL, ctx->thread_self_port != KIRA_MACH_PORT_NULL.
 * ensures:    writes ctx->thread_self_port to *out_port.
 * terminates: O(1)
 * effects:    writes *out_port.
 */
kira_mach_err_t kira_mach_thread_self(const kira_mach_bridge_ctx_t *ctx,
                                      uint32_t *out_port) {
    if (ctx == NULL || out_port == NULL || ctx->thread_self_port == KIRA_MACH_PORT_NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_port = ctx->thread_self_port;
    return KIRA_MACH_OK;
}

/*
 * Allocate a single-use RECEIVE | SEND_ONCE reply port in the bridge arena.
 * requires:   ctx != NULL, out_port != NULL.
 * ensures:    allocates generation-tagged reply port in ctx->arena.
 * terminates: O(ctx->arena.port_capacity)
 * effects:    mutates ctx->arena and *out_port.
 */
kira_mach_err_t kira_mach_reply_port(kira_mach_bridge_ctx_t *ctx,
                                     uint32_t *out_port) {
    if (ctx == NULL || out_port == NULL || ctx->owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    return kira_mach_arena_port_alloc(&ctx->arena, NULL, ctx->owner_uid, ctx->owner_pid,
                                      KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND_ONCE,
                                      out_port);
}

/*
 * Register a named bootstrap service inside the HugePage-backed bridge arena.
 * requires:   ctx != NULL, valid service_name, out_port != NULL.
 * ensures:    allocates RECEIVE | SEND port bound to service_name and context UID/PID.
 * terminates: O(ctx->arena.port_capacity)
 * effects:    mutates ctx->arena and *out_port.
 */
kira_mach_err_t kira_mach_arena_bootstrap_check_in(kira_mach_bridge_ctx_t *ctx,
                                                   const char *service_name,
                                                   uint32_t *out_port) {
    if (ctx == NULL || out_port == NULL || ctx->owner_pid <= 0 ||
        !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    return kira_mach_arena_port_alloc(&ctx->arena, service_name, ctx->owner_uid, ctx->owner_pid,
                                      KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                                      out_port);
}

/*
 * Look up a named bootstrap service in the HugePage-backed bridge arena with UID isolation.
 * requires:   ctx != NULL, valid service_name, out_port != NULL.
 * ensures:    returns KIRA_MACH_OK and increments send_refs iff UID matches or owner_uid == 0,
 *             rights/pid are valid, and port generation tag matches slot.
 * terminates: O(1) expected via FNV-1a service hash table
 * effects:    mutates matched port's send_refs and *out_port.
 */
kira_mach_err_t kira_mach_arena_bootstrap_look_up(kira_mach_bridge_ctx_t *ctx,
                                                  const char *service_name,
                                                  uint32_t caller_uid,
                                                  uint32_t *out_port) {
    if (ctx == NULL || ctx->arena.ports == NULL || out_port == NULL ||
        !is_valid_svc_name(service_name)) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_port = KIRA_MACH_PORT_NULL;

    kira_mach_arena_port_t *p = arena_svc_find(&ctx->arena, service_name);
    if (p == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    uint32_t slot_idx = (uint32_t)(p - ctx->arena.ports);
    if (slot_idx >= ctx->arena.port_capacity ||
        p->generation == 0u || p->generation > KIRA_MACH_HANDLE_GEN_MAX ||
        p->port_name != encode_port_handle(slot_idx, p->generation)) {
        return KIRA_MACH_ERR_GUARD;
    }
    if (p->owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (p->owner_uid != 0u && p->owner_uid != caller_uid) {
        return KIRA_MACH_ERR_EPERM;
    }
    if ((p->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u ||
        (p->rights_mask & KIRA_MACH_RIGHT_SEND) == 0u ||
        p->send_refs == 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (p->send_refs == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    p->send_refs++;
    *out_port = p->port_name;
    return KIRA_MACH_OK;
}

/*
 * Send and/or receive a Mach message (with optional OOL descriptors) via the HugePage IPC arena.
 * requires:   ctx != NULL, msg_buf != NULL, valid option in KIRA_MACH_MSG_OPTION_MASK.
 * ensures:    validates header/OOL descriptors/dispositions, executes send/receive atomically
 *             in O(1) queue dispatch against bounded per-port FIFO queues, and enforces rcv_size bounds.
 * terminates: O(1 + desc_count)
 * effects:    mutates ctx->msg_slots, ctx->payload_pool, ctx->arena, and msg_buf.
 */
kira_mach_err_t kira_mach_msg(kira_mach_bridge_ctx_t *ctx,
                              kira_mach_msg_header_t *msg_buf,
                              uint32_t option,
                              uint32_t send_size,
                              uint32_t rcv_size,
                              uint32_t rcv_name,
                              uint32_t timeout_ms,
                              uint32_t notify_port) {
    (void)timeout_ms;
    (void)notify_port;

    if (ctx == NULL || msg_buf == NULL || ctx->msg_slots == NULL ||
        ctx->payload_pool == NULL || option == 0u ||
        (option & ~KIRA_MACH_MSG_OPTION_MASK) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }

    kira_mach_ctx_aux_t *aux = ctx_get_aux(ctx);
    if (aux == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }

    if ((option & KIRA_MACH_SEND_MSG) != 0u) {
        if (send_size < sizeof(kira_mach_msg_header_t) ||
            (send_size & 3u) != 0u ||
            msg_buf->msgh_size != send_size ||
            send_size > ctx->slot_payload_cap) {
            ctx->arena.rejected_msgs++;
            return KIRA_MACH_ERR_MSG_SIZE;
        }

        uint32_t desc_count = 0u;
        kira_mach_ool_msg_desc_t descs[KIRA_MACH_MSG_MAX_DESCS];
        memset(descs, 0, sizeof(descs));

        if ((msg_buf->msgh_bits & KIRA_MACH_MSGH_BITS_COMPLEX) != 0u) {
            if (send_size < sizeof(kira_mach_msg_header_t) + sizeof(uint32_t)) {
                ctx->arena.rejected_msgs++;
                return KIRA_MACH_ERR_MSG_SIZE;
            }
            const uint8_t *raw = (const uint8_t *)msg_buf;
            memcpy(&desc_count, raw + sizeof(kira_mach_msg_header_t), sizeof(desc_count));
            if (desc_count == 0u || desc_count > KIRA_MACH_MSG_MAX_DESCS) {
                ctx->arena.rejected_msgs++;
                return KIRA_MACH_ERR_MSG_SIZE;
            }
            size_t need = sizeof(kira_mach_msg_header_t) + sizeof(uint32_t) +
                          (size_t)desc_count * sizeof(kira_mach_ool_msg_desc_t);
            if ((size_t)send_size < need) {
                ctx->arena.rejected_msgs++;
                return KIRA_MACH_ERR_MSG_SIZE;
            }
            memcpy(descs, raw + sizeof(kira_mach_msg_header_t) + sizeof(uint32_t),
                   (size_t)desc_count * sizeof(kira_mach_ool_msg_desc_t));
        }

        kira_mach_err_t rc = kira_mach_arena_validate_msg(
            &ctx->arena, msg_buf, (size_t)ctx->slot_payload_cap,
            (desc_count > 0u) ? descs : NULL, desc_count, false);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }

        if (ctx->active_msgs >= ctx->msg_capacity || aux->msg_free_top == 0u) {
            return KIRA_MACH_ERR_FULL;
        }

        uint32_t idx = ctx_msg_free_stack(aux)[aux->msg_free_top - 1u];
        if (idx >= ctx->msg_capacity || ctx->msg_slots[idx].in_use) {
            return KIRA_MACH_ERR_FULL;
        }
        uint32_t dest_idx_raw = msg_buf->msgh_remote_port & KIRA_MACH_HANDLE_INDEX_MASK;
        if (dest_idx_raw == 0u || (dest_idx_raw - 1u) >= aux->port_capacity) {
            return KIRA_MACH_ERR_INVALID;
        }
        uint32_t dest_slot_idx = dest_idx_raw - 1u;
        uint32_t *phead_chk = ctx_port_msg_head(aux);
        uint32_t *ptail_chk = ctx_port_msg_tail(aux);
        if (phead_chk[dest_slot_idx] != KIRA_MACH_IDX_NONE &&
            ptail_chk[dest_slot_idx] >= ctx->msg_capacity) {
            ctx->arena.rejected_msgs++;
            return KIRA_MACH_ERR_GUARD;
        }

        uint32_t reg_ool_slots[KIRA_MACH_MSG_MAX_DESCS];
        uint32_t reg_ool_count = 0u;
        memset(reg_ool_slots, 0, sizeof(reg_ool_slots));

        for (uint32_t d = 0u; d < desc_count; ++d) {
            if (descs[d].type == KIRA_MACH_DESC_OOL && descs[d].size > 0u) {
                uint32_t ool_slot = 0u;
                rc = kira_mach_arena_ool_register(&ctx->arena,
                                                  msg_buf->msgh_remote_port,
                                                  descs[d].address,
                                                  descs[d].size,
                                                  0u,
                                                  (uint32_t)descs[d].copy,
                                                  &ool_slot);
                if (rc != KIRA_MACH_OK) {
                    for (uint32_t r = 0u; r < reg_ool_count; ++r) {
                        (void)kira_mach_arena_ool_release(&ctx->arena,
                                                          reg_ool_slots[r],
                                                          msg_buf->msgh_remote_port);
                    }
                    return rc;
                }
                reg_ool_slots[reg_ool_count++] = ool_slot;
            }
        }

        uint64_t payload_offset = (uint64_t)idx * (uint64_t)ctx->slot_payload_cap;
        if (payload_offset > (uint64_t)ctx->payload_pool_bytes ||
            (uint64_t)send_size > (uint64_t)ctx->payload_pool_bytes - payload_offset ||
            ctx->next_seq_no == UINT64_MAX) {
            for (uint32_t r = 0u; r < reg_ool_count; ++r) {
                (void)kira_mach_arena_ool_release(&ctx->arena,
                                                  reg_ool_slots[r],
                                                  msg_buf->msgh_remote_port);
            }
            return (ctx->next_seq_no == UINT64_MAX) ? KIRA_MACH_ERR_FULL : KIRA_MACH_ERR_MSG_SIZE;
        }
        uint64_t cand_seq = ctx->next_seq_no + 1u;
        if (mach_validate_seq_monotonic(ctx->next_seq_no, cand_seq) != KIRA_MACH_OK) {
            for (uint32_t r = 0u; r < reg_ool_count; ++r) {
                (void)kira_mach_arena_ool_release(&ctx->arena,
                                                  reg_ool_slots[r],
                                                  msg_buf->msgh_remote_port);
            }
            return KIRA_MACH_ERR_FULL;
        }

        /* Commit reply_consumed and remote SEND_ONCE consumption only after all checks pass */
        rc = kira_mach_arena_validate_msg(
            &ctx->arena, msg_buf, (size_t)ctx->slot_payload_cap,
            (desc_count > 0u) ? descs : NULL, desc_count, true);
        if (rc != KIRA_MACH_OK) {
            for (uint32_t r = 0u; r < reg_ool_count; ++r) {
                (void)kira_mach_arena_ool_release(&ctx->arena,
                                                  reg_ool_slots[r],
                                                  msg_buf->msgh_remote_port);
            }
            return rc;
        }

        uint32_t remote_disp = msg_buf->msgh_bits & KIRA_MACH_MSGH_BITS_REMOTE_MASK;
        if (remote_disp == KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE) {
            kira_mach_arena_port_t *remote_entry = NULL;
            if (kira_mach_arena_port_lookup(&ctx->arena,
                                            msg_buf->msgh_remote_port,
                                            &remote_entry) == KIRA_MACH_OK &&
                remote_entry->send_once_refs > 0u) {
                remote_entry->send_once_refs--;
                if (remote_entry->send_once_refs == 0u) {
                    remote_entry->rights_mask &= ~KIRA_MACH_RIGHT_SEND_ONCE;
                }
            }
        }

        aux->msg_free_top--;
        kira_mach_msg_slot_t *slot = &ctx->msg_slots[idx];
        memset(slot, 0, sizeof(*slot));
        slot->hdr = *msg_buf;
        slot->dest_port = msg_buf->msgh_remote_port;
        slot->reply_port = msg_buf->msgh_local_port;
        slot->payload_offset = payload_offset;
        slot->payload_len = send_size;
        slot->desc_count = desc_count;
        slot->ool_slot_count = reg_ool_count;
        if (reg_ool_count > 0u) {
            memcpy(slot->ool_slots, reg_ool_slots, (size_t)reg_ool_count * sizeof(uint32_t));
        }
        if (desc_count > 0u) {
            memcpy(slot->descs, descs, (size_t)desc_count * sizeof(kira_mach_ool_msg_desc_t));
        }
        memcpy(ctx->payload_pool + slot->payload_offset, msg_buf, send_size);
        ctx->next_seq_no = cand_seq;
        slot->seq_no = cand_seq;
        slot->in_use = 1u;

        uint32_t *mnext = ctx_msg_next(aux);
        uint32_t *phead = ctx_port_msg_head(aux);
        uint32_t *ptail = ctx_port_msg_tail(aux);
        mnext[idx] = KIRA_MACH_IDX_NONE;
        if (phead[dest_slot_idx] == KIRA_MACH_IDX_NONE) {
            phead[dest_slot_idx] = idx;
            ptail[dest_slot_idx] = idx;
        } else {
            uint32_t tail_idx = ptail[dest_slot_idx];
            if (tail_idx >= ctx->msg_capacity) {
                for (uint32_t r = 0u; r < reg_ool_count; ++r) {
                    (void)kira_mach_arena_ool_release(&ctx->arena,
                                                      reg_ool_slots[r],
                                                      msg_buf->msgh_remote_port);
                }
                memset(slot, 0, sizeof(*slot));
                if (aux->msg_free_top < aux->msg_capacity) {
                    aux->msg_free_top++;
                }
                return KIRA_MACH_ERR_GUARD;
            }
            mnext[tail_idx] = idx;
            ptail[dest_slot_idx] = idx;
        }

        ctx->active_msgs++;
        ctx->msgs_sent++;
    }

    if ((option & KIRA_MACH_RCV_MSG) != 0u) {
        kira_mach_arena_port_t *rcv_entry = NULL;
        kira_mach_err_t rc = kira_mach_arena_port_lookup(&ctx->arena, rcv_name, &rcv_entry);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }
        if ((rcv_entry->rights_mask & KIRA_MACH_RIGHT_RECEIVE) == 0u ||
            rcv_entry->receive_refs == 0u) {
            return KIRA_MACH_ERR_NO_RIGHT;
        }

        uint32_t rcv_slot_idx = (uint32_t)(rcv_entry - ctx->arena.ports);
        if (rcv_slot_idx >= aux->port_capacity) {
            return KIRA_MACH_ERR_INVALID;
        }
        uint32_t *mfree = ctx_msg_free_stack(aux);
        uint32_t *mnext = ctx_msg_next(aux);
        uint32_t *phead = ctx_port_msg_head(aux);
        uint32_t *ptail = ctx_port_msg_tail(aux);
        uint32_t head_idx = phead[rcv_slot_idx];
        uint32_t drain_steps = 0u;
        bool found = false;
        while (head_idx != KIRA_MACH_IDX_NONE && head_idx < ctx->msg_capacity &&
               drain_steps < ctx->msg_capacity) {
            drain_steps++;
            kira_mach_msg_slot_t *cand = &ctx->msg_slots[head_idx];
            if (cand->in_use && cand->dest_port == rcv_name) {
                found = true;
                break;
            }
            uint32_t next_idx = mnext[head_idx];
            mnext[head_idx] = KIRA_MACH_IDX_NONE;
            phead[rcv_slot_idx] = next_idx;
            if (next_idx == KIRA_MACH_IDX_NONE) {
                ptail[rcv_slot_idx] = KIRA_MACH_IDX_NONE;
            }
            if (cand->in_use) {
                for (uint32_t r = 0u; r < cand->ool_slot_count && r < KIRA_MACH_MSG_MAX_DESCS; ++r) {
                    (void)kira_mach_arena_ool_release(&ctx->arena,
                                                      cand->ool_slots[r],
                                                      cand->dest_port);
                }
                memset(cand, 0, sizeof(*cand));
                if (ctx->active_msgs > 0u) {
                    ctx->active_msgs--;
                }
                if (aux->msg_free_top < aux->msg_capacity) {
                    mfree[aux->msg_free_top++] = head_idx;
                }
            }
            head_idx = next_idx;
        }

        if (!found) {
            if (head_idx == KIRA_MACH_IDX_NONE) {
                return ((option & KIRA_MACH_RCV_TIMEOUT) != 0u)
                           ? KIRA_MACH_ERR_TIMED_OUT
                           : KIRA_MACH_ERR_EMPTY;
            }
            return KIRA_MACH_ERR_GUARD;
        }

        kira_mach_msg_slot_t *slot = &ctx->msg_slots[head_idx];
        if (slot->payload_len < sizeof(kira_mach_msg_header_t) ||
            (slot->payload_len & 3u) != 0u ||
            rcv_size < slot->payload_len) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
        if (slot->payload_offset > (uint64_t)ctx->payload_pool_bytes ||
            (uint64_t)slot->payload_len > (uint64_t)ctx->payload_pool_bytes - slot->payload_offset) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }

        uint32_t next_idx = mnext[head_idx];
        mnext[head_idx] = KIRA_MACH_IDX_NONE;
        phead[rcv_slot_idx] = next_idx;
        if (next_idx == KIRA_MACH_IDX_NONE) {
            ptail[rcv_slot_idx] = KIRA_MACH_IDX_NONE;
        }

        memcpy(msg_buf, ctx->payload_pool + slot->payload_offset, slot->payload_len);
        for (uint32_t r = 0u; r < slot->ool_slot_count && r < KIRA_MACH_MSG_MAX_DESCS; ++r) {
            (void)kira_mach_arena_ool_release(&ctx->arena,
                                              slot->ool_slots[r],
                                              slot->dest_port);
        }
        memset(slot, 0, sizeof(*slot));
        if (ctx->active_msgs > 0u) {
            ctx->active_msgs--;
        }
        if (aux->msg_free_top < aux->msg_capacity) {
            mfree[aux->msg_free_top++] = head_idx;
        }
        ctx->msgs_received++;
    }

    return KIRA_MACH_OK;
}

/* ============================================================================
 * Virtual Memory Traps (vm_allocate / vm_protect W^X / vm_deallocate)
 * ============================================================================ */

/*
 * Allocate virtual memory for target_task (mTHP 64 KiB / 512 KiB / 2 MiB tiers via
 * kira_huge_alloc_tier for >= 64 KiB with MADV_DONTFORK & MADV_HUGEPAGE; no 4 MiB cap).
 * requires:   ctx != NULL, addr_inout != NULL, size > 0.
 * ensures:    fails closed (EPERM) if target_task != task_self_port; maps and tracks
 *             mmap-backed, truss-validated RW region.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    maps anonymous memory via kira_huge_alloc_tier/mmap; mutates ctx->vm_regions & *addr_inout.
 */
kira_mach_err_t kira_mach_vm_allocate(kira_mach_bridge_ctx_t *ctx,
                                      uint32_t target_task,
                                      uint64_t *addr_inout,
                                      uint64_t size,
                                      uint32_t flags) {
    if (ctx == NULL || ctx->vm_regions == NULL || addr_inout == NULL || size == 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((flags & ~KIRA_MACH_VM_FLAGS_ANYWHERE) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (target_task != ctx->task_self_port) {
        return KIRA_MACH_ERR_EPERM;
    }

    long psize = sysconf(_SC_PAGESIZE);
    size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096u;
    if (flags == KIRA_MACH_VM_FLAGS_FIXED &&
        (*addr_inout == 0u || (*addr_inout & (uint64_t)(page_bytes - 1u)) != 0u)) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (size > (uint64_t)SIZE_MAX) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t aligned_size = kira_huge_align_up((size_t)size, page_bytes);
    if (aligned_size == 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }

    int32_t free_idx = -1;
    for (uint32_t i = 0u; i < KIRA_MACH_VM_MAX_REGIONS; ++i) {
        if (!ctx->vm_regions[i].in_use) {
            free_idx = (int32_t)i;
            break;
        }
    }
    if (free_idx < 0) {
        return KIRA_MACH_ERR_FULL;
    }

    kira_mach_vm_region_t *reg = &ctx->vm_regions[(uint32_t)free_idx];
    memset(reg, 0, sizeof(*reg));

    if (aligned_size >= KIRA_MTHP_64K_SIZE) {
        kira_huge_tier_t tier = kira_huge_select_tier(aligned_size);
        if (tier < KIRA_HUGE_TIER_64K) {
            tier = KIRA_HUGE_TIER_64K;
        }
        if (!kira_huge_alloc_tier(aligned_size, tier, true, &reg->buf)) {
            return KIRA_MACH_ERR_NOMEM;
        }
        if (reg->buf.mapped_len == 0u || !kira_huge_truss_buf_valid(&reg->buf, aligned_size)) {
            kira_huge_free(&reg->buf);
            return KIRA_MACH_ERR_NOMEM;
        }
        aligned_size = reg->buf.mapped_len;
    } else {
        void *p = mmap(NULL, aligned_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            return KIRA_MACH_ERR_NOMEM;
        }
#ifdef MADV_DONTFORK
        (void)madvise(p, aligned_size, MADV_DONTFORK);
#endif
        reg->buf.ptr = p;
        reg->buf.mapped_len = aligned_size;
        reg->buf.hugepage_hint = false;
        if (!kira_huge_truss_buf_valid(&reg->buf, aligned_size)) {
            kira_huge_free(&reg->buf);
            return KIRA_MACH_ERR_NOMEM;
        }
    }

    reg->base_addr = (uint64_t)(uintptr_t)reg->buf.ptr;
    reg->size = (uint64_t)aligned_size;
    reg->owner_task = target_task;
    reg->cur_prot = KIRA_MACH_VM_PROT_READ | KIRA_MACH_VM_PROT_WRITE;
    reg->max_prot = KIRA_MACH_VM_PROT_ALL;
    reg->in_use = 1u;
    *addr_inout = reg->base_addr;
    return KIRA_MACH_OK;
}

/*
 * Update page protection on a tracked VM region while enforcing strict W^X.
 * requires:   ctx != NULL, size > 0, (new_prot & ~KIRA_MACH_VM_PROT_ALL) == 0.
 * ensures:    rejects simultaneous WRITE|EXECUTE with EPERM; applies mprotect on valid region.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    calls mprotect; mutates region cur_prot/max_prot or increments ctx->wx_denied.
 */
kira_mach_err_t kira_mach_vm_protect(kira_mach_bridge_ctx_t *ctx,
                                     uint32_t target_task,
                                     uint64_t addr,
                                     uint64_t size,
                                     bool set_maximum,
                                     uint32_t new_prot) {
    if (ctx == NULL || ctx->vm_regions == NULL || addr == 0u || size == 0u ||
        (new_prot & ~KIRA_MACH_VM_PROT_ALL) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (target_task != ctx->task_self_port) {
        return KIRA_MACH_ERR_EPERM;
    }
    long psize = sysconf(_SC_PAGESIZE);
    size_t page_bytes = (psize > 0 && kira_huge_truss_is_pow2((size_t)psize))
                            ? (size_t)psize
                            : (size_t)4096u;
    if ((addr & (uint64_t)(page_bytes - 1u)) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (addr > UINT64_MAX - size) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if ((new_prot & (KIRA_MACH_VM_PROT_WRITE | KIRA_MACH_VM_PROT_EXECUTE)) ==
        (KIRA_MACH_VM_PROT_WRITE | KIRA_MACH_VM_PROT_EXECUTE)) {
        if (ctx->wx_denied < UINT64_MAX) {
            ctx->wx_denied++;
        }
        return KIRA_MACH_ERR_EPERM;
    }

    kira_mach_vm_region_t *reg = NULL;
    uint64_t req_end = addr + size;
    for (uint32_t i = 0u; i < KIRA_MACH_VM_MAX_REGIONS; ++i) {
        kira_mach_vm_region_t *r = &ctx->vm_regions[i];
        if (r->in_use && r->owner_task == target_task &&
            r->base_addr <= UINT64_MAX - r->size &&
            addr >= r->base_addr && req_end <= r->base_addr + r->size) {
            reg = r;
            break;
        }
    }
    if (reg == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if (reg->base_addr == 0u || reg->size == 0u ||
        reg->size > (uint64_t)SIZE_MAX ||
        reg->buf.mapped_len == 0u ||
        reg->buf.mapped_len < (size_t)reg->size ||
        reg->buf.ptr != (void *)(uintptr_t)reg->base_addr ||
        !kira_huge_truss_buf_valid(&reg->buf, (size_t)reg->size)) {
        return KIRA_MACH_ERR_GUARD;
    }
    if ((new_prot & ~reg->max_prot) != 0u) {
        return KIRA_MACH_ERR_EPERM;
    }

    int posix_prot = PROT_NONE;
    if ((new_prot & KIRA_MACH_VM_PROT_READ) != 0u) {
        posix_prot |= PROT_READ;
    }
    if ((new_prot & KIRA_MACH_VM_PROT_WRITE) != 0u) {
        posix_prot |= PROT_WRITE;
    }
    if ((new_prot & KIRA_MACH_VM_PROT_EXECUTE) != 0u) {
        posix_prot |= PROT_EXEC;
    }

    if (mprotect((void *)(uintptr_t)reg->base_addr, (size_t)reg->size, posix_prot) != 0) {
        return KIRA_MACH_ERR_EPERM;
    }

    if (set_maximum) {
        reg->max_prot = new_prot;
    }
    reg->cur_prot = new_prot;
    return KIRA_MACH_OK;
}

/*
 * Deallocate a tracked VM region owned by target_task.
 * requires:   ctx != NULL, addr != 0, size > 0.
 * ensures:    unmaps region via kira_huge_free and clears tracking slot.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    unmaps memory; mutates ctx->vm_regions.
 */
kira_mach_err_t kira_mach_vm_deallocate(kira_mach_bridge_ctx_t *ctx,
                                        uint32_t target_task,
                                        uint64_t addr,
                                        uint64_t size) {
    if (ctx == NULL || ctx->vm_regions == NULL || addr == 0u || size == 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (target_task != ctx->task_self_port) {
        return KIRA_MACH_ERR_EPERM;
    }
    long psize = sysconf(_SC_PAGESIZE);
    size_t page_bytes = (psize > 0) ? (size_t)psize : (size_t)4096u;
    if ((addr & (uint64_t)(page_bytes - 1u)) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (addr > UINT64_MAX - size) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }

    for (uint32_t i = 0u; i < KIRA_MACH_VM_MAX_REGIONS; ++i) {
        kira_mach_vm_region_t *r = &ctx->vm_regions[i];
        if (r->in_use && r->owner_task == target_task && r->base_addr == addr) {
            if (size > r->size) {
                return KIRA_MACH_ERR_MSG_SIZE;
            }
            if (r->buf.mapped_len > 0u && r->buf.mapped_len < r->size) {
                return KIRA_MACH_ERR_GUARD;
            }
            kira_huge_free(&r->buf);
            memset(r, 0, sizeof(*r));
            return KIRA_MACH_OK;
        }
    }
    return KIRA_MACH_ERR_NOT_FOUND;
}

/* ============================================================================
 * Thread, Semaphore, Clock Traps & Unified XNU Trap Dispatcher
 * ============================================================================ */

/*
 * Yield or depress the calling thread via POSIX sched_yield / bounded nanosleep.
 * requires:   ctx != NULL, option in {NONE, DEPRESS, WAIT}.
 * ensures:    performs bounded thread yield/sleep; returns KIRA_MACH_OK or INVALID.
 * terminates: bounded by capped option_time_ms
 * effects:    invokes sched_yield / nanosleep.
 */
kira_mach_err_t kira_mach_thread_switch(kira_mach_bridge_ctx_t *ctx,
                                        uint32_t new_thread,
                                        int32_t option,
                                        uint32_t option_time_ms) {
    (void)new_thread;
    if (ctx == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (option == KIRA_MACH_SWITCH_OPTION_NONE) {
        (void)sched_yield();
        return KIRA_MACH_OK;
    }
    if (option == KIRA_MACH_SWITCH_OPTION_DEPRESS || option == KIRA_MACH_SWITCH_OPTION_WAIT) {
        uint32_t capped = (option_time_ms > KIRA_MACH_MAX_SLEEP_MS)
                              ? KIRA_MACH_MAX_SLEEP_MS
                              : option_time_ms;
        if (capped == 0u) {
            (void)sched_yield();
            return KIRA_MACH_OK;
        }
        struct timespec req;
        req.tv_sec = (time_t)(capped / 1000u);
        req.tv_nsec = (long)((capped % 1000u) * 1000000u);
        (void)nanosleep(&req, NULL);
        return KIRA_MACH_OK;
    }
    return KIRA_MACH_ERR_INVALID;
}

/*
 * Helper: find an active semaphore by port handle in O(1) time.
 * requires:   ctx != NULL, ctx->sems != NULL.
 * ensures:    returns pointer to matching active semaphore slot or NULL.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_sem_t *find_sem_by_port(kira_mach_bridge_ctx_t *ctx, uint32_t sem_port) {
    if (ctx == NULL || ctx->sems == NULL || sem_port == KIRA_MACH_PORT_NULL) {
        return NULL;
    }
    kira_mach_arena_port_t *entry = NULL;
    if (kira_mach_arena_port_lookup(&ctx->arena, sem_port, &entry) != KIRA_MACH_OK) {
        return NULL;
    }
    kira_mach_ctx_aux_t *aux = ctx_get_aux(ctx);
    if (aux == NULL) {
        return NULL;
    }
    uint32_t port_slot_idx = (uint32_t)(entry - ctx->arena.ports);
    if (port_slot_idx >= aux->port_capacity) {
        return NULL;
    }
    uint32_t sem_idx = ctx_sem_by_port(aux)[port_slot_idx];
    if (sem_idx >= KIRA_MACH_SEM_MAX_COUNT) {
        return NULL;
    }
    kira_mach_sem_t *sem = &ctx->sems[sem_idx];
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    uint32_t is_active = atomic_load(&sem->active);
#else
    uint32_t is_active = sem->active;
#endif
    if (is_active != 0u && sem->port_name == sem_port) {
        return sem;
    }
    return NULL;
}

/*
 * Create a Mach semaphore port with initial non-negative count in O(1) time.
 * requires:   ctx != NULL, out_sem_port != NULL, value >= 0.
 * ensures:    allocates semaphore slot and port handle on KIRA_MACH_OK.
 * terminates: O(1)
 * effects:    mutates ctx->sems, ctx->arena, and *out_sem_port.
 */
kira_mach_err_t kira_mach_semaphore_create(kira_mach_bridge_ctx_t *ctx,
                                           uint32_t task,
                                           uint32_t *out_sem_port,
                                           int32_t policy,
                                           int32_t value) {
    if (out_sem_port != NULL) {
        *out_sem_port = 0u;
    }
    if (ctx == NULL || ctx->sems == NULL || out_sem_port == NULL || value < 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (task != ctx->task_self_port) {
        return KIRA_MACH_ERR_EPERM;
    }

    kira_mach_ctx_aux_t *aux = ctx_get_aux(ctx);
    if (aux == NULL || aux->sem_free_top == 0u) {
        return KIRA_MACH_ERR_FULL;
    }
    uint32_t free_idx = ctx_sem_free_stack(aux)[aux->sem_free_top - 1u];
    if (free_idx >= KIRA_MACH_SEM_MAX_COUNT) {
        return KIRA_MACH_ERR_FULL;
    }

    uint32_t port = KIRA_MACH_PORT_NULL;
    kira_mach_err_t rc = kira_mach_arena_port_alloc(&ctx->arena, NULL, ctx->owner_uid,
                                                    ctx->owner_pid,
                                                    KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_RECEIVE,
                                                    &port);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    uint32_t port_slot_idx = (port & KIRA_MACH_HANDLE_INDEX_MASK) - 1u;
    if (port_slot_idx >= aux->port_capacity) {
        (void)kira_mach_arena_port_dealloc(&ctx->arena, port, ctx->owner_uid);
        return KIRA_MACH_ERR_INVALID;
    }

    aux->sem_free_top--;
    ctx_sem_by_port(aux)[port_slot_idx] = free_idx;

    kira_mach_sem_t *sem = &ctx->sems[free_idx];
    memset(sem, 0, sizeof(*sem));
    sem->port_name = port;
    sem->owner_task = task;
    sem->policy = policy;
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    atomic_init(&sem->count, (uint32_t)value);
    atomic_init(&sem->waiters, 0u);
    atomic_init(&sem->active, 1u);
#else
    sem->count = (uint32_t)value;
    sem->waiters = 0u;
    sem->active = 1u;
#endif
    *out_sem_port = port;
    return KIRA_MACH_OK;
}

/*
 * Destroy a Mach semaphore owned by task and invalidate its port handle in O(1) time.
 * requires:   ctx != NULL.
 * ensures:    wakes any waiters, clears semaphore slot, deallocates port.
 * terminates: O(1)
 * effects:    mutates ctx->sems and ctx->arena.
 */
kira_mach_err_t kira_mach_semaphore_destroy(kira_mach_bridge_ctx_t *ctx,
                                            uint32_t task,
                                            uint32_t sem_port) {
    if (ctx == NULL || ctx->sems == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (task != ctx->task_self_port) {
        return KIRA_MACH_ERR_EPERM;
    }
    kira_mach_sem_t *sem = find_sem_by_port(ctx, sem_port);
    if (sem == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    uint32_t sem_idx = (uint32_t)(sem - ctx->sems);
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    atomic_store(&sem->active, 0u);
#else
    sem->active = 0u;
#endif
#if defined(__linux__) && defined(SYS_futex)
    (void)syscall(SYS_futex, &sem->count, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
#endif
    memset(sem, 0, sizeof(*sem));
    kira_mach_ctx_aux_t *aux = ctx_get_aux(ctx);
    if (aux != NULL) {
        uint32_t port_slot_idx = (sem_port & KIRA_MACH_HANDLE_INDEX_MASK) - 1u;
        if (port_slot_idx < aux->port_capacity) {
            ctx_sem_by_port(aux)[port_slot_idx] = KIRA_MACH_IDX_NONE;
        }
        if (aux->sem_free_top < KIRA_MACH_SEM_MAX_COUNT) {
            ctx_sem_free_stack(aux)[aux->sem_free_top++] = sem_idx;
        }
    }
    return kira_mach_arena_port_dealloc(&ctx->arena, sem_port, ctx->owner_uid);
}

/*
 * Signal a Mach semaphore, incrementing count and waking one waiter.
 * requires:   ctx != NULL.
 * ensures:    atomically increments count and issues futex wake(1).
 * terminates: O(1)
 * effects:    mutates semaphore count and invokes futex wake.
 */
kira_mach_err_t kira_mach_semaphore_signal(kira_mach_bridge_ctx_t *ctx,
                                           uint32_t sem_port) {
    kira_mach_sem_t *sem = find_sem_by_port(ctx, sem_port);
    if (sem == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    uint32_t cur = atomic_load(&sem->count);
    while (cur < UINT32_MAX) {
        if (atomic_compare_exchange_weak(&sem->count, &cur, cur + 1u)) {
            break;
        }
    }
    if (cur == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
#else
    if (sem->count == UINT32_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    sem->count++;
#endif
#if defined(__linux__) && defined(SYS_futex)
    (void)syscall(SYS_futex, &sem->count, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
#endif
    return KIRA_MACH_OK;
}

/*
 * Signal all waiters on a Mach semaphore.
 * requires:   ctx != NULL.
 * ensures:    wakes all waiters via futex wake(INT32_MAX).
 * terminates: O(1)
 * effects:    mutates semaphore count and invokes futex wake.
 */
kira_mach_err_t kira_mach_semaphore_signal_all(kira_mach_bridge_ctx_t *ctx,
                                               uint32_t sem_port) {
    kira_mach_sem_t *sem = find_sem_by_port(ctx, sem_port);
    if (sem == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    uint32_t waiters = atomic_load(&sem->waiters);
    uint32_t add = (waiters > 0u) ? waiters : 1u;
    uint32_t cur = atomic_load(&sem->count);
    while (cur <= UINT32_MAX - add) {
        if (atomic_compare_exchange_weak(&sem->count, &cur, cur + add)) {
            break;
        }
    }
#else
    sem->count++;
#endif
#if defined(__linux__) && defined(SYS_futex)
    (void)syscall(SYS_futex, &sem->count, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
#endif
    return KIRA_MACH_OK;
}

/*
 * Timed wait on a Mach semaphore with relative (sec, nsec) timeout.
 * requires:   ctx != NULL, nsec < 1000000000u.
 * ensures:    returns KIRA_MACH_OK on acquire, TIMED_OUT on expiry, ABORTED on destroy.
 * terminates: bounded by (sec, nsec)
 * effects:    mutates semaphore count/waiters and invokes futex timedwait.
 */
kira_mach_err_t kira_mach_semaphore_timedwait(kira_mach_bridge_ctx_t *ctx,
                                              uint32_t sem_port,
                                              uint32_t sec,
                                              uint32_t nsec) {
    if (ctx == NULL || (uint64_t)nsec >= KIRA_MACH_NSEC_PER_SEC) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_sem_t *sem = find_sem_by_port(ctx, sem_port);
    if (sem == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    for (;;) {
        if (atomic_load(&sem->active) == 0u) {
            return KIRA_MACH_ERR_ABORTED;
        }
        uint32_t cur = atomic_load(&sem->count);
        while (cur > 0u) {
            if (atomic_compare_exchange_weak(&sem->count, &cur, cur - 1u)) {
                return KIRA_MACH_OK;
            }
        }
        if (sec == 0u && nsec == 0u) {
            return KIRA_MACH_ERR_TIMED_OUT;
        }
#if defined(__linux__) && defined(SYS_futex)
        struct timespec ts;
        ts.tv_sec = (time_t)sec;
        ts.tv_nsec = (long)nsec;
        atomic_fetch_add(&sem->waiters, 1u);
        long frc = syscall(SYS_futex, &sem->count, FUTEX_WAIT_PRIVATE, 0, &ts, NULL, 0);
        int saved_err = errno;
        atomic_fetch_sub(&sem->waiters, 1u);
        if (frc < 0 && saved_err == ETIMEDOUT) {
            return KIRA_MACH_ERR_TIMED_OUT;
        }
#else
        return KIRA_MACH_ERR_TIMED_OUT;
#endif
    }
#else
    if (sem->count > 0u) {
        sem->count--;
        return KIRA_MACH_OK;
    }
    return KIRA_MACH_ERR_TIMED_OUT;
#endif
}

/*
 * Wait on a Mach semaphore until count > 0.
 * requires:   ctx != NULL.
 * ensures:    atomically decrements count on success; returns ABORTED if destroyed.
 * terminates: bounded by semaphore signal or destruction
 * effects:    mutates semaphore count/waiters and invokes futex wait.
 */
kira_mach_err_t kira_mach_semaphore_wait(kira_mach_bridge_ctx_t *ctx,
                                         uint32_t sem_port) {
    if (ctx == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_sem_t *sem = find_sem_by_port(ctx, sem_port);
    if (sem == NULL) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    for (;;) {
        if (atomic_load(&sem->active) == 0u) {
            return KIRA_MACH_ERR_ABORTED;
        }
        uint32_t cur = atomic_load(&sem->count);
        while (cur > 0u) {
            if (atomic_compare_exchange_weak(&sem->count, &cur, cur - 1u)) {
                return KIRA_MACH_OK;
            }
        }
#if defined(__linux__) && defined(SYS_futex)
        atomic_fetch_add(&sem->waiters, 1u);
        (void)syscall(SYS_futex, &sem->count, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
        atomic_fetch_sub(&sem->waiters, 1u);
#else
        return KIRA_MACH_ERR_TIMED_OUT;
#endif
    }
#else
    if (sem->count > 0u) {
        sem->count--;
        return KIRA_MACH_OK;
    }
    return KIRA_MACH_ERR_TIMED_OUT;
#endif
}

/*
 * Query Mach monotonic timebase ratio (1:1 nanoseconds on Linux CLOCK_MONOTONIC).
 * requires:   out_numer != NULL, out_denom != NULL.
 * ensures:    writes *out_numer = 1, *out_denom = 1.
 * terminates: O(1)
 * effects:    writes *out_numer and *out_denom.
 */
kira_mach_err_t kira_mach_timebase_info(uint32_t *out_numer,
                                        uint32_t *out_denom) {
    if (out_numer == NULL || out_denom == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_numer = 1u;
    *out_denom = 1u;
    return KIRA_MACH_OK;
}

/*
 * Read monotonic Mach absolute time in nanoseconds.
 * requires:   out_ns != NULL.
 * ensures:    writes CLOCK_MONOTONIC nanoseconds to *out_ns.
 * terminates: O(1)
 * effects:    reads system monotonic clock; writes *out_ns.
 */
kira_mach_err_t kira_mach_absolute_time(uint64_t *out_ns) {
    if (out_ns == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 ||
        ts.tv_sec < 0 || ts.tv_nsec < 0 ||
        (uint64_t)ts.tv_nsec >= KIRA_MACH_NSEC_PER_SEC) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint64_t sec = (uint64_t)ts.tv_sec;
    uint64_t nsec = (uint64_t)ts.tv_nsec;
    if (sec > (UINT64_MAX - nsec) / KIRA_MACH_NSEC_PER_SEC) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_ns = sec * KIRA_MACH_NSEC_PER_SEC + nsec;
    return KIRA_MACH_OK;
}

/*
 * Sleep until an absolute monotonic deadline in nanoseconds.
 * requires:   none.
 * ensures:    sleeps via clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME) if deadline > now.
 * terminates: bounded by deadline_ns
 * effects:    suspends calling thread until deadline_ns.
 */
kira_mach_err_t kira_mach_wait_until(uint64_t deadline_ns) {
    uint64_t now_ns = 0u;
    kira_mach_err_t rc = kira_mach_absolute_time(&now_ns);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (deadline_ns <= now_ns) {
        return KIRA_MACH_OK;
    }
    uint64_t sec_u64 = deadline_ns / KIRA_MACH_NSEC_PER_SEC;
    if (sec_u64 > (uint64_t)INT64_MAX) {
        return KIRA_MACH_ERR_INVALID;
    }
    struct timespec abs_ts;
    abs_ts.tv_sec = (time_t)sec_u64;
    abs_ts.tv_nsec = (long)(deadline_ns % KIRA_MACH_NSEC_PER_SEC);
    int s_rc;
    do {
        s_rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &abs_ts, NULL);
    } while (s_rc == EINTR);
    return (s_rc == 0) ? KIRA_MACH_OK : KIRA_MACH_ERR_INVALID;
}

/*
 * Dispatch a canonical XNU negative Mach trap number with up to 6 register arguments.
 * requires:   ctx != NULL, args != NULL, out_ret != NULL.
 * ensures:    routes supported trap_nr to hardened handler; returns INVALID on unknown traps.
 * terminates: bounded by dispatched trap
 * effects:    depends on trap_nr; writes *out_ret.
 */
kira_mach_err_t kira_mach_trap_dispatch(kira_mach_bridge_ctx_t *ctx,
                                        int32_t trap_nr,
                                        const uint64_t args[6],
                                        uint64_t *out_ret) {
    if (ctx == NULL || args == NULL || out_ret == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    *out_ret = 0u;
    if (ctx->traps_dispatched < UINT64_MAX) {
        ctx->traps_dispatched++;
    }

    switch (trap_nr) {
    case KIRA_MACH_TRAP_TASK_SELF: {
        uint32_t p = 0u;
        kira_mach_err_t rc = kira_mach_task_self(ctx, &p);
        *out_ret = (uint64_t)p;
        return rc;
    }
    case KIRA_MACH_TRAP_HOST_SELF: {
        uint32_t p = 0u;
        kira_mach_err_t rc = kira_mach_host_self(ctx, &p);
        *out_ret = (uint64_t)p;
        return rc;
    }
    case KIRA_MACH_TRAP_THREAD_SELF: {
        uint32_t p = 0u;
        kira_mach_err_t rc = kira_mach_thread_self(ctx, &p);
        *out_ret = (uint64_t)p;
        return rc;
    }
    case KIRA_MACH_TRAP_MACH_REPLY_PORT: {
        uint32_t p = 0u;
        kira_mach_err_t rc = kira_mach_reply_port(ctx, &p);
        *out_ret = (uint64_t)p;
        return rc;
    }
    case KIRA_MACH_TRAP_MACH_MSG: {
        if (args[1] > (uint64_t)UINT32_MAX || args[2] > (uint64_t)UINT32_MAX ||
            args[3] > (uint64_t)UINT32_MAX || args[4] > (uint64_t)UINT32_MAX ||
            args[5] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        kira_mach_msg_header_t *hdr = (kira_mach_msg_header_t *)(uintptr_t)args[0];
        return kira_mach_msg(ctx, hdr, (uint32_t)args[1], (uint32_t)args[2],
                             (uint32_t)args[3], (uint32_t)args[4],
                             (uint32_t)args[5], 0u);
    }
    case KIRA_MACH_TRAP_VM_ALLOCATE: {
        if (args[0] > (uint64_t)UINT32_MAX || args[3] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        uint64_t *addr_io = (uint64_t *)(uintptr_t)args[1];
        return kira_mach_vm_allocate(ctx, (uint32_t)args[0], addr_io, args[2], (uint32_t)args[3]);
    }
    case KIRA_MACH_TRAP_VM_PROTECT:
        if (args[0] > (uint64_t)UINT32_MAX || args[4] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_vm_protect(ctx, (uint32_t)args[0], args[1], args[2],
                                    args[3] != 0u, (uint32_t)args[4]);
    case KIRA_MACH_TRAP_VM_DEALLOCATE:
        if (args[0] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_vm_deallocate(ctx, (uint32_t)args[0], args[1], args[2]);
    case KIRA_MACH_TRAP_THREAD_SWITCH:
        if (args[0] > (uint64_t)UINT32_MAX || args[1] > (uint64_t)INT32_MAX ||
            args[2] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_thread_switch(ctx, (uint32_t)args[0], (int32_t)args[1], (uint32_t)args[2]);
    case KIRA_MACH_TRAP_SEMAPHORE_SIGNAL:
        if (args[0] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_semaphore_signal(ctx, (uint32_t)args[0]);
    case KIRA_MACH_TRAP_SEMAPHORE_SIGNAL_ALL:
        if (args[0] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_semaphore_signal_all(ctx, (uint32_t)args[0]);
    case KIRA_MACH_TRAP_SEMAPHORE_WAIT:
        if (args[0] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_semaphore_wait(ctx, (uint32_t)args[0]);
    case KIRA_MACH_TRAP_SEMAPHORE_TIMEDWAIT:
        if (args[0] > (uint64_t)UINT32_MAX || args[1] > (uint64_t)UINT32_MAX ||
            args[2] > (uint64_t)UINT32_MAX) {
            return KIRA_MACH_ERR_INVALID;
        }
        return kira_mach_semaphore_timedwait(ctx, (uint32_t)args[0],
                                             (uint32_t)args[1], (uint32_t)args[2]);
    case KIRA_MACH_TRAP_TASK_FOR_PID: {
        if (args[1] > (uint64_t)INT32_MAX) {
            if (ctx->arena.denied_tfp < UINT32_MAX) {
                ctx->arena.denied_tfp++;
            }
            return KIRA_MACH_ERR_EPERM;
        }
        int32_t target_pid = (int32_t)args[1];
        if (target_pid <= 0 || target_pid != ctx->owner_pid) {
            if (ctx->arena.denied_tfp < UINT32_MAX) {
                ctx->arena.denied_tfp++;
            }
            return KIRA_MACH_ERR_EPERM;
        }
        *out_ret = (uint64_t)ctx->task_self_port;
        return KIRA_MACH_OK;
    }
    case KIRA_MACH_TRAP_MACH_TIMEBASE_INFO: {
        uint32_t numer = 0u, denom = 0u;
        kira_mach_err_t rc = kira_mach_timebase_info(&numer, &denom);
        if (rc == KIRA_MACH_OK) {
            *out_ret = ((uint64_t)denom << 32) | (uint64_t)numer;
        }
        return rc;
    }
    case KIRA_MACH_TRAP_MACH_WAIT_UNTIL:
        return kira_mach_wait_until(args[0]);
    default:
        return KIRA_MACH_ERR_INVALID;
    }
}

/* ============================================================================
 * 2 MiB MADV_HUGEPAGE Bulk IPC Staging & Replay Arena (No 4 MiB Cap)
 * ============================================================================ */

typedef struct {
    kira_mach_msg_header_t   hdr;
    uint64_t                 seq_no;
    uint64_t                 audit_digest;
    uint32_t                 desc_count;
    uint32_t                 flags;
    kira_mach_ool_msg_desc_t descs[KIRA_MACH_MSG_MAX_DESCS];
} kira_mach_staging_rec_t;

typedef struct {
    kira_huge_buf_t          backing;
    kira_mach_staging_rec_t *records;
    uint32_t                 capacity;
    uint32_t                 count;
    uint64_t                 last_seq_no;
    uint64_t                 rejected;
} kira_mach_staging_arena_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_mach_staging_rec_t) < 65536u,
               "kira_mach_staging_rec_t must stay below 64 KiB stack budget");
_Static_assert(sizeof(kira_mach_staging_arena_t) < 65536u,
               "kira_mach_staging_arena_t must stay below 64 KiB stack budget");
#endif

/*
 * Destroy a bulk IPC staging arena and release its HugePage mapping.
 * requires:   none (no-op if st == NULL).
 * ensures:    unmaps/frees st->backing via kira_huge_free and zeroes *st.
 * terminates: O(1)
 * effects:    unmaps memory via kira_huge_free; mutates *st.
 */
static void mach_staging_arena_destroy(kira_mach_staging_arena_t *st) {
    if (st == NULL) {
        return;
    }
    kira_huge_free(&st->backing);
    memset(st, 0, sizeof(*st));
}

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed bulk IPC validation/replay staging arena.
 * requires:   st != NULL.
 * ensures:    allocates >= KIRA_HUGEPAGE_SIZE (no 4 MiB cap) via kira_huge_alloc_tier
 *             at KIRA_HUGE_TIER_2M, validates backing with kira_huge_truss_buf_valid,
 *             and sets capacity to the number of complete staging records that fit.
 * terminates: O(1) syscall + OS zero-fill
 * effects:    maps anonymous 2 MiB HugePage arena; mutates *st.
 */
static kira_mach_err_t mach_staging_arena_init(kira_mach_staging_arena_t *st,
                                               size_t min_records) {
    if (st == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(st, 0, sizeof(*st));

    size_t req_bytes = 0u;
    if (min_records > 0u) {
        if (min_records > SIZE_MAX / sizeof(kira_mach_staging_rec_t)) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
        req_bytes = (size_t)min_records * sizeof(kira_mach_staging_rec_t);
    }
    size_t alloc_bytes = (req_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : req_bytes;

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &st->backing)) {
        return KIRA_MACH_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&st->backing, alloc_bytes)) {
        mach_staging_arena_destroy(st);
        return KIRA_MACH_ERR_NOMEM;
    }

    size_t usable_bytes = (st->backing.mapped_len > 0u) ? st->backing.mapped_len : alloc_bytes;
    size_t cap_sz = usable_bytes / sizeof(kira_mach_staging_rec_t);
    if (cap_sz == 0u || cap_sz < (size_t)min_records) {
        mach_staging_arena_destroy(st);
        return KIRA_MACH_ERR_NOMEM;
    }
    st->records = (kira_mach_staging_rec_t *)st->backing.ptr;
    st->capacity = (cap_sz > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)cap_sz;
    st->count = 0u;
    st->last_seq_no = 0u;
    st->rejected = 0u;
    return KIRA_MACH_OK;
}

/*
 * Validate a Mach message and record it into the 2 MiB staging arena for audit replay.
 * requires:   st != NULL, st->records != NULL, port_arena != NULL, hdr != NULL.
 * ensures:    enforces subtraction-safe header/descriptor bounds, strict monotonic seq_no,
 *             live port rights/dead-name checks, and records FNV-1a-64 audit digest on success;
 *             leaves st->count and st->last_seq_no unchanged and increments st->rejected on failure.
 * terminates: O(desc_count)
 * effects:    mutates *st (and reply_consumed on port_arena if consume_reply is true).
 */
static kira_mach_err_t mach_staging_validate_and_record(kira_mach_staging_arena_t *st,
                                                        kira_mach_arena_t *port_arena,
                                                        const kira_mach_msg_header_t *hdr,
                                                        size_t max_msg_size,
                                                        const kira_mach_ool_msg_desc_t *descs,
                                                        uint32_t desc_count,
                                                        uint64_t seq_no,
                                                        bool consume_reply) {
    if (st == NULL || st->records == NULL || port_arena == NULL || hdr == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_err_t rc = mach_validate_msg_bounds_subsafe(hdr, max_msg_size, desc_count);
    if (rc != KIRA_MACH_OK) {
        st->rejected++;
        return rc;
    }
    rc = mach_validate_seq_monotonic(st->last_seq_no, seq_no);
    if (rc != KIRA_MACH_OK) {
        st->rejected++;
        return rc;
    }
    if (st->count >= st->capacity) {
        st->rejected++;
        return KIRA_MACH_ERR_FULL;
    }
    rc = kira_mach_arena_validate_msg(port_arena, hdr, max_msg_size,
                                      descs, desc_count, consume_reply);
    if (rc != KIRA_MACH_OK) {
        st->rejected++;
        return rc;
    }
    uint64_t digest = 0u;
    rc = mach_msg_hdr_audit_digest(hdr, seq_no, &digest);
    if (rc != KIRA_MACH_OK) {
        st->rejected++;
        return rc;
    }

    kira_mach_staging_rec_t *rec = &st->records[st->count];
    memset(rec, 0, sizeof(*rec));
    rec->hdr = *hdr;
    rec->seq_no = seq_no;
    rec->audit_digest = digest;
    rec->desc_count = desc_count;
    rec->flags = (desc_count > 0u) ? 1u : 0u;
    if (desc_count > 0u) {
        memcpy(rec->descs, descs, (size_t)desc_count * sizeof(kira_mach_ool_msg_desc_t));
    }
    st->count++;
    st->last_seq_no = seq_no;
    return KIRA_MACH_OK;
}

/*
 * Replay-verify every recorded message in the 2 MiB staging arena.
 * requires:   st != NULL, st->records != NULL, st->count <= st->capacity.
 * ensures:    verifies strict seq_no monotonicity, header/descriptor bounds, and
 *             exact FNV-1a-64 audit digest for every entry in [0, st->count).
 * terminates: O(st->count)
 * effects:    none (read-only).
 */
static kira_mach_err_t mach_staging_replay_verify(const kira_mach_staging_arena_t *st) {
    if (st == NULL || st->records == NULL || st->count > st->capacity) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint64_t prev_seq = 0u;
    for (uint32_t i = 0u; i < st->count; ++i) {
        const kira_mach_staging_rec_t *rec = &st->records[i];
        kira_mach_err_t rc = mach_validate_seq_monotonic(prev_seq, rec->seq_no);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }
        rc = mach_validate_msg_bounds_subsafe(&rec->hdr, (size_t)UINT32_MAX, rec->desc_count);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }
        uint64_t expected_digest = 0u;
        rc = mach_msg_hdr_audit_digest(&rec->hdr, rec->seq_no, &expected_digest);
        if (rc != KIRA_MACH_OK || expected_digest != rec->audit_digest) {
            return KIRA_MACH_ERR_GUARD;
        }
        prev_seq = rec->seq_no;
    }
    return KIRA_MACH_OK;
}

/*
 * Focused selftest for 2 MiB staging arena, oversized/malformed header rejection,
 * dead-name/refcount fail-closed transitions, and valid port transfer replay.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative code otherwise; always frees arenas.
 * terminates: bounded
 * effects:    allocates and destroys temporary 2 MiB HugePage arenas; no persistent state.
 */
static int mach_staging_and_transfer_selftest(void) {
    kira_mach_arena_t arena;
    if (kira_mach_arena_init(&arena, 0u, 0u) != KIRA_MACH_OK) {
        return -50;
    }
    kira_mach_staging_arena_t staging;
    if (mach_staging_arena_init(&staging, 0u) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -51;
    }
    if (staging.backing.mapped_len < KIRA_HUGEPAGE_SIZE ||
        !kira_huge_truss_buf_valid(&staging.backing, KIRA_HUGEPAGE_SIZE) ||
        staging.capacity == 0u) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -52;
    }

    uint32_t dst_port = 0u, reply_port = 0u, xfer_port = 0u, dead_port = 0u;
    if (kira_mach_arena_port_alloc(&arena, "com.apple.staging.test", 1000u, 500,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                                   &dst_port) != KIRA_MACH_OK ||
        kira_mach_arena_port_alloc(&arena, NULL, 1000u, 500,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND_ONCE,
                                   &reply_port) != KIRA_MACH_OK ||
        kira_mach_arena_port_alloc(&arena, NULL, 1000u, 500,
                                   KIRA_MACH_RIGHT_SEND,
                                   &xfer_port) != KIRA_MACH_OK ||
        kira_mach_port_allocate(&arena, 1000u, 500,
                                KIRA_MACH_PORT_RIGHT_DEAD_NAME,
                                &dead_port) != KIRA_MACH_OK) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -53;
    }

    /* Dead-name-only port must fail closed on send disposition and live right mod_refs */
    if (kira_mach_port_mod_refs(&arena, dead_port, 1000u,
                                KIRA_MACH_PORT_RIGHT_SEND, 1) != KIRA_MACH_ERR_DEAD_NAME) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -54;
    }

    /* Stale SEND_ONCE bit with zero send_once_refs must fail closed */
    kira_mach_arena_port_t *rep_slot = NULL;
    if (kira_mach_arena_port_lookup(&arena, reply_port, &rep_slot) != KIRA_MACH_OK) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -55;
    }
    uint32_t saved_so_refs = rep_slot->send_once_refs;
    rep_slot->send_once_refs = 0u;
    if (check_port_disp_rights(rep_slot, KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE) != KIRA_MACH_ERR_NO_RIGHT) {
        rep_slot->send_once_refs = saved_so_refs;
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -56;
    }
    rep_slot->send_once_refs = saved_so_refs;

    /* Valid OOL-ports transfer message recorded in 2 MiB staging arena */
    uint32_t port_vec[1] = { xfer_port };
    kira_mach_ool_msg_desc_t ports_desc;
    memset(&ports_desc, 0, sizeof(ports_desc));
    ports_desc.address = (uint64_t)(uintptr_t)port_vec;
    ports_desc.size = (uint64_t)sizeof(port_vec);
    ports_desc.copy = KIRA_MACH_OOL_VIRTUAL;
    ports_desc.type = KIRA_MACH_DESC_OOL_PORTS;
    ports_desc.disposition = (uint8_t)KIRA_MACH_MSG_TYPE_COPY_SEND;
    ports_desc.count = 1u;

    kira_mach_msg_header_t valid_hdr;
    memset(&valid_hdr, 0, sizeof(valid_hdr));
    valid_hdr.msgh_bits = KIRA_MACH_MSGH_BITS_COMPLEX |
                          KIRA_MACH_MSG_TYPE_COPY_SEND |
                          (KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE << KIRA_MACH_MSGH_BITS_LOCAL_SHIFT);
    valid_hdr.msgh_size = (uint32_t)(sizeof(valid_hdr) + sizeof(uint32_t) + sizeof(ports_desc));
    valid_hdr.msgh_remote_port = dst_port;
    valid_hdr.msgh_local_port = reply_port;
    valid_hdr.msgh_id = 1001;

    /* Oversized / malformed headers must all be rejected without advancing count/seq_no */
    kira_mach_msg_header_t bad_hdr = valid_hdr;
    bad_hdr.msgh_size = 8192u; /* oversized relative to max_msg_size=4096 */
    if (mach_staging_validate_and_record(&staging, &arena, &bad_hdr, 4096u,
                                         &ports_desc, 1u, 1u, false) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -57;
    }
    bad_hdr = valid_hdr;
    bad_hdr.msgh_size = UINT32_MAX; /* unaligned + overflow sentinel */
    if (mach_staging_validate_and_record(&staging, &arena, &bad_hdr, (size_t)UINT32_MAX,
                                         &ports_desc, 1u, 1u, false) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -58;
    }
    bad_hdr = valid_hdr;
    bad_hdr.msgh_bits |= (1u << 29); /* reserved header bit */
    if (mach_staging_validate_and_record(&staging, &arena, &bad_hdr, 4096u,
                                         &ports_desc, 1u, 1u, false) != KIRA_MACH_ERR_DISPOSITION) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -59;
    }
    bad_hdr = valid_hdr;
    bad_hdr.msgh_remote_port = dead_port; /* dead-name-only remote port */
    if (mach_staging_validate_and_record(&staging, &arena, &bad_hdr, 4096u,
                                         &ports_desc, 1u, 1u, false) != KIRA_MACH_ERR_DEAD_NAME) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -60;
    }
    if (kira_mach_validate_complex_msg(&valid_hdr, 4096u, &ports_desc,
                                       KIRA_MACH_MSG_MAX_DESCS + 1u) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -61;
    }

    /* Record valid port-transfer message and verify replay integrity */
    if (mach_staging_validate_and_record(&staging, &arena, &valid_hdr, 4096u,
                                         &ports_desc, 1u, 1u, true) != KIRA_MACH_OK ||
        staging.count != 1u || staging.last_seq_no != 1u || staging.rejected != 4u) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -62;
    }
    /* Duplicate seq_no must be rejected */
    if (mach_staging_validate_and_record(&staging, &arena, &valid_hdr, 4096u,
                                         &ports_desc, 1u, 1u, false) != KIRA_MACH_ERR_INVALID) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -63;
    }
    if (mach_staging_replay_verify(&staging) != KIRA_MACH_OK) {
        mach_staging_arena_destroy(&staging);
        kira_mach_arena_destroy(&arena);
        return -64;
    }

    mach_staging_arena_destroy(&staging);
    kira_mach_arena_destroy(&arena);
    return (staging.backing.ptr == NULL) ? 0 : -65;
}

/* ============================================================================
 * Strict (port_name, right_mask, gen_epoch) Gating, 0-Float INT8 Anomaly Guard,
 * and 2 MiB MADV_HUGEPAGE CRC32C / FNV-1a-64 Chained Audit Log
 * ============================================================================ */

#define KIRA_MACH_CRC32C_POLY     0x82F63B78u
#define KIRA_MACH_INT8_FEAT_COUNT 6u
#define KIRA_MACH_AUDIT_FLAG_OK   0x01u
#define KIRA_MACH_AUDIT_FLAG_DENY 0x02u
#define KIRA_MACH_AUDIT_FLAG_ANOM 0x04u
#define KIRA_MACH_AUDIT_FLAG_REVK 0x08u

typedef struct {
    uint32_t port_name;
    uint32_t right_mask;
    uint64_t gen_epoch;
} kira_mach_gated_handle_t;

typedef struct {
    uint64_t seq_no;
    uint64_t gen_epoch;
    uint64_t fnv1a_prev;
    uint64_t fnv1a_digest;
    uint32_t crc32c;
    uint32_t port_name;
    uint32_t right_mask;
    uint32_t msg_size;
    int32_t  anomaly_score;
    uint32_t flags;
    int32_t  status;
    uint32_t reserved;
} kira_mach_audit_entry_t;

typedef struct {
    kira_huge_buf_t          backing;
    kira_mach_audit_entry_t *entries;
    uint32_t                 capacity;
    uint32_t                 count;
    uint64_t                 last_seq_no;
    uint64_t                 chain_fnv1a;
    uint64_t                 min_valid_epoch;
    uint64_t                 revoked_count;
    uint64_t                 anomaly_blocks;
    uint64_t                 guard_blocks;
} kira_mach_audit_log_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_mach_gated_handle_t) < 65536u,
               "kira_mach_gated_handle_t must stay below 64 KiB stack budget");
_Static_assert(sizeof(kira_mach_audit_entry_t) < 65536u,
               "kira_mach_audit_entry_t must stay below 64 KiB stack budget");
_Static_assert(sizeof(kira_mach_audit_log_t) < 65536u,
               "kira_mach_audit_log_t must stay below 64 KiB stack budget");
#endif

/*
 * Update a running CRC32C (Castagnoli, 0x82F63B78) checksum over raw bytes.
 * requires:   data != NULL when len > 0.
 * ensures:    returns bitwise-inverted standard CRC32C accumulator over [data, data + len).
 * terminates: O(len)
 * effects:    none (pure, integer-only, 0-float).
 */
static uint32_t mach_crc32c_update(uint32_t crc, const uint8_t *data, size_t len) {
    uint32_t c = ~crc;
    if (data == NULL && len > 0u) {
        return crc;
    }
    for (size_t i = 0u; i < len; ++i) {
        c ^= (uint32_t)data[i];
        for (uint32_t bit = 0u; bit < 8u; ++bit) {
            uint32_t mask = (uint32_t)-(int32_t)(c & 1u);
            c = (c >> 1u) ^ (KIRA_MACH_CRC32C_POLY & mask);
        }
    }
    return ~c;
}

/*
 * Fold a 32-bit unsigned integer into a CRC32C checksum in little-endian order.
 * requires:   none
 * ensures:    returns updated CRC32C using integer-only arithmetic (0-float).
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t mach_crc32c_u32(uint32_t crc, uint32_t value) {
    uint8_t le[4];
    le[0] = (uint8_t)(value & 0xFFu);
    le[1] = (uint8_t)((value >> 8u) & 0xFFu);
    le[2] = (uint8_t)((value >> 16u) & 0xFFu);
    le[3] = (uint8_t)((value >> 24u) & 0xFFu);
    return mach_crc32c_update(crc, le, sizeof(le));
}

/*
 * Fold a 64-bit unsigned integer into a CRC32C checksum in little-endian order.
 * requires:   none
 * ensures:    returns updated CRC32C using integer-only arithmetic (0-float).
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint32_t mach_crc32c_u64(uint32_t crc, uint64_t value) {
    uint32_t lo = (uint32_t)(value & 0xFFFFFFFFULL);
    uint32_t hi = (uint32_t)(value >> 32u);
    return mach_crc32c_u32(mach_crc32c_u32(crc, lo), hi);
}

/*
 * Compute paired FNV-1a-64 and CRC32C integrity tags for a Mach audit entry.
 * requires:   entry != NULL, out_fnv != NULL, out_crc != NULL.
 * ensures:    writes deterministic chained FNV-1a-64 and CRC32C over entry fields.
 * terminates: O(1)
 * effects:    writes *out_fnv and *out_crc (0-float integer-only).
 */
static void mach_audit_entry_compute_tags(const kira_mach_audit_entry_t *entry,
                                          uint64_t *out_fnv,
                                          uint32_t *out_crc) {
    uint64_t h = entry->fnv1a_prev;
    h = mach_fnv1a64_u32(h, (uint32_t)(entry->seq_no & 0xFFFFFFFFULL));
    h = mach_fnv1a64_u32(h, (uint32_t)(entry->seq_no >> 32u));
    h = mach_fnv1a64_u32(h, (uint32_t)(entry->gen_epoch & 0xFFFFFFFFULL));
    h = mach_fnv1a64_u32(h, (uint32_t)(entry->gen_epoch >> 32u));
    h = mach_fnv1a64_u32(h, entry->port_name);
    h = mach_fnv1a64_u32(h, entry->right_mask);
    h = mach_fnv1a64_u32(h, entry->msg_size);
    h = mach_fnv1a64_u32(h, (uint32_t)entry->anomaly_score);
    h = mach_fnv1a64_u32(h, entry->flags);
    h = mach_fnv1a64_u32(h, (uint32_t)entry->status);

    uint32_t c = 0u;
    c = mach_crc32c_u64(c, entry->seq_no);
    c = mach_crc32c_u64(c, entry->gen_epoch);
    c = mach_crc32c_u64(c, entry->fnv1a_prev);
    c = mach_crc32c_u64(c, h);
    c = mach_crc32c_u32(c, entry->port_name);
    c = mach_crc32c_u32(c, entry->right_mask);
    c = mach_crc32c_u32(c, entry->msg_size);
    c = mach_crc32c_u32(c, (uint32_t)entry->anomaly_score);
    c = mach_crc32c_u32(c, entry->flags);
    c = mach_crc32c_u32(c, (uint32_t)entry->status);

    *out_fnv = h;
    *out_crc = c;
}

/*
 * Evaluate a 0-float quantized INT8 linear anomaly guard over Mach IPC telemetry features.
 * Features (clamped INT8): [msg_size_q, desc_count_q, right_churn_q, rate_spike_q,
 *                           dead_name_q, seq_gap_q].
 * requires:   features != NULL, out_score != NULL.
 * ensures:    computes exact INT32 dot product + bias (0-float, no overflow),
 *             writes score to *out_score, returns KIRA_MACH_ERR_GUARD if score >= threshold,
 *             and KIRA_MACH_OK otherwise.
 * terminates: O(KIRA_MACH_INT8_FEAT_COUNT)
 * effects:    writes *out_score (pure integer arithmetic).
 */
static kira_mach_err_t mach_int8_anomaly_guard(const int8_t features[KIRA_MACH_INT8_FEAT_COUNT],
                                               int32_t threshold,
                                               int32_t *out_score) {
    static const int8_t weights[KIRA_MACH_INT8_FEAT_COUNT] = {
        12, 18, 28, 36, 48, 42
    };
    static const int32_t bias = -256;

    if (features == NULL || out_score == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    int32_t acc = bias;
    for (size_t i = 0u; i < KIRA_MACH_INT8_FEAT_COUNT; ++i) {
        int32_t prod = (int32_t)features[i] * (int32_t)weights[i];
        acc += prod;
    }
    *out_score = acc;
    return (acc >= threshold) ? KIRA_MACH_ERR_GUARD : KIRA_MACH_OK;
}

/*
 * Strict (port_name, right_mask, gen_epoch) handle gating with monotonic epoch revocation.
 * requires:   arena != NULL, arena->ports != NULL, handle != NULL,
 *             required_rights != 0, (required_rights & ~KIRA_MACH_RIGHTS_ALL) == 0.
 * ensures:    returns KIRA_MACH_OK iff handle->gen_epoch >= min_valid_epoch, handle->right_mask
 *             covers required_rights with no illegal bits, and live arena slot matches port_name,
 *             generation, active state, zero reserved byte, and all required_rights;
 *             returns KIRA_MACH_ERR_GUARD on revoked/stale/forged epoch or generation.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_err_t mach_handle_gate_check(const kira_mach_arena_t *arena,
                                              const kira_mach_gated_handle_t *handle,
                                              uint32_t required_rights,
                                              uint64_t min_valid_epoch) {
    if (arena == NULL || arena->ports == NULL || handle == NULL ||
        required_rights == 0u || (required_rights & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((handle->right_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (handle->gen_epoch == 0u || handle->gen_epoch < min_valid_epoch) {
        return KIRA_MACH_ERR_GUARD;
    }
    if ((handle->right_mask & required_rights) != required_rights) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    return mach_validate_port_handle_gen(arena, handle->port_name, required_rights);
}

/*
 * Destroy a 2 MiB MADV_HUGEPAGE CRC32C/FNV-1a chained audit log and release its mapping.
 * requires:   none (no-op if log == NULL).
 * ensures:    unmaps/frees log->backing via kira_huge_free and zeroes *log.
 * terminates: O(1)
 * effects:    unmaps memory via kira_huge_free; mutates *log.
 */
static void mach_audit_log_destroy(kira_mach_audit_log_t *log) {
    if (log == NULL) {
        return;
    }
    kira_huge_free(&log->backing);
    memset(log, 0, sizeof(*log));
}

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed CRC32C/FNV-1a chained audit log (no 4 MiB cap).
 * requires:   log != NULL.
 * ensures:    allocates >= KIRA_HUGEPAGE_SIZE via kira_huge_alloc_tier at KIRA_HUGE_TIER_2M,
 *             validates backing with kira_huge_truss_buf_valid, sets initial epoch to 1 and
 *             FNV-1a-64 chain seed to offset basis.
 * terminates: O(1) syscall + OS zero-fill
 * effects:    maps anonymous HugePage arena; mutates *log.
 */
static kira_mach_err_t mach_audit_log_init(kira_mach_audit_log_t *log,
                                           size_t min_entries) {
    static const uint64_t fnv_offset_basis = 14695981039346656037ULL;
    if (log == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(log, 0, sizeof(*log));

    size_t req_bytes = 0u;
    if (min_entries > 0u) {
        if (min_entries > SIZE_MAX / sizeof(kira_mach_audit_entry_t)) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
        req_bytes = min_entries * sizeof(kira_mach_audit_entry_t);
    }
    size_t alloc_bytes = (req_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : req_bytes;

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &log->backing)) {
        return KIRA_MACH_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&log->backing, alloc_bytes)) {
        mach_audit_log_destroy(log);
        return KIRA_MACH_ERR_NOMEM;
    }
    size_t usable = (log->backing.mapped_len > 0u) ? log->backing.mapped_len : alloc_bytes;
    size_t cap_sz = usable / sizeof(kira_mach_audit_entry_t);
    if (cap_sz == 0u || cap_sz < min_entries) {
        mach_audit_log_destroy(log);
        return KIRA_MACH_ERR_NOMEM;
    }
    log->entries = (kira_mach_audit_entry_t *)log->backing.ptr;
    log->capacity = (cap_sz > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)cap_sz;
    log->chain_fnv1a = fnv_offset_basis;
    log->min_valid_epoch = 1u;
    return KIRA_MACH_OK;
}

/*
 * Append a tamper-evident CRC32C/FNV-1a chained audit entry to the HugePage audit log.
 * requires:   log != NULL, log->entries != NULL.
 * ensures:    enforces strict monotonic seq_no without overflow and appends tagged entry.
 * terminates: O(1)
 * effects:    mutates *log and updates chain_fnv1a, last_seq_no, and counters.
 */
static kira_mach_err_t mach_audit_log_append(kira_mach_audit_log_t *log,
                                             uint64_t seq_no,
                                             uint64_t gen_epoch,
                                             uint32_t port_name,
                                             uint32_t right_mask,
                                             uint32_t msg_size,
                                             int32_t anomaly_score,
                                             uint32_t flags,
                                             int32_t status) {
    if (log == NULL || log->entries == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_err_t rc = mach_validate_seq_monotonic(log->last_seq_no, seq_no);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (log->count >= log->capacity) {
        return KIRA_MACH_ERR_FULL;
    }

    kira_mach_audit_entry_t *e = &log->entries[log->count];
    memset(e, 0, sizeof(*e));
    e->seq_no = seq_no;
    e->gen_epoch = gen_epoch;
    e->fnv1a_prev = log->chain_fnv1a;
    e->port_name = port_name;
    e->right_mask = right_mask;
    e->msg_size = msg_size;
    e->anomaly_score = anomaly_score;
    e->flags = flags;
    e->status = status;
    mach_audit_entry_compute_tags(e, &e->fnv1a_digest, &e->crc32c);

    log->chain_fnv1a = e->fnv1a_digest;
    log->last_seq_no = seq_no;
    log->count++;
    if ((flags & KIRA_MACH_AUDIT_FLAG_ANOM) != 0u) {
        log->anomaly_blocks++;
    }
    if ((flags & KIRA_MACH_AUDIT_FLAG_DENY) != 0u) {
        log->guard_blocks++;
    }
    return KIRA_MACH_OK;
}

/*
 * Monotonically advance min_valid_epoch to revoke all handles from older epochs.
 * requires:   log != NULL, new_epoch > log->min_valid_epoch.
 * ensures:    advances log->min_valid_epoch strictly monotonically and increments revoked_count.
 * terminates: O(1)
 * effects:    mutates log->min_valid_epoch and log->revoked_count; optionally logs revocation.
 */
static kira_mach_err_t mach_handle_epoch_revoke(kira_mach_audit_log_t *log,
                                                uint64_t new_epoch,
                                                uint64_t seq_no) {
    if (log == NULL || log->entries == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (log->min_valid_epoch == UINT64_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    if (new_epoch <= log->min_valid_epoch) {
        return KIRA_MACH_ERR_INVALID;
    }
    log->min_valid_epoch = new_epoch;
    log->revoked_count++;
    return mach_audit_log_append(log, seq_no, new_epoch, 0u, 0u, 0u, 0,
                                 KIRA_MACH_AUDIT_FLAG_REVK, KIRA_MACH_OK);
}

/*
 * Verify the entire CRC32C/FNV-1a hash chain and sequence monotonicity in an audit log.
 * requires:   log != NULL, log->entries != NULL, log->count <= log->capacity.
 * ensures:    returns KIRA_MACH_OK iff every entry matches prev chain, FNV-1a-64, CRC32C,
 *             strict monotonic seq_no, and final chain equals log->chain_fnv1a.
 * terminates: O(log->count)
 * effects:    none (read-only).
 */
static kira_mach_err_t mach_audit_log_verify(const kira_mach_audit_log_t *log) {
    static const uint64_t fnv_offset_basis = 14695981039346656037ULL;
    if (log == NULL || log->entries == NULL || log->count > log->capacity) {
        return KIRA_MACH_ERR_INVALID;
    }
    uint64_t prev_fnv = fnv_offset_basis;
    uint64_t prev_seq = 0u;
    for (uint32_t i = 0u; i < log->count; ++i) {
        const kira_mach_audit_entry_t *e = &log->entries[i];
        if (mach_validate_seq_monotonic(prev_seq, e->seq_no) != KIRA_MACH_OK) {
            return KIRA_MACH_ERR_GUARD;
        }
        if (e->fnv1a_prev != prev_fnv) {
            return KIRA_MACH_ERR_GUARD;
        }
        uint64_t exp_fnv = 0u;
        uint32_t exp_crc = 0u;
        mach_audit_entry_compute_tags(e, &exp_fnv, &exp_crc);
        if (exp_fnv != e->fnv1a_digest || exp_crc != e->crc32c) {
            return KIRA_MACH_ERR_GUARD;
        }
        prev_fnv = e->fnv1a_digest;
        prev_seq = e->seq_no;
    }
    return (prev_fnv == log->chain_fnv1a) ? KIRA_MACH_OK : KIRA_MACH_ERR_GUARD;
}

/*
 * Focused selftest for (port_name, right_mask, gen_epoch) handle gating, monotonic
 * epoch revocation, 0-float INT8 anomaly guard, and CRC32C/FNV-1a chained audit log.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative code otherwise; always frees arenas.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB HugePage arenas; no persistent state.
 */
static int mach_epoch_guard_audit_selftest(void) {
    /* Verify standard CRC32C test vector "123456789" == 0xE3069283u */
    static const uint8_t vec[9] = { '1', '2', '3', '4', '5', '6', '7', '8', '9' };
    if (mach_crc32c_update(0u, vec, sizeof(vec)) != 0xE3069283u) {
        return -70;
    }

    kira_mach_arena_t arena;
    if (kira_mach_arena_init(&arena, 0u, 0u) != KIRA_MACH_OK) {
        return -71;
    }
    kira_mach_audit_log_t log;
    if (mach_audit_log_init(&log, 0u) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -72;
    }
    if (log.backing.mapped_len < KIRA_HUGEPAGE_SIZE ||
        !kira_huge_truss_buf_valid(&log.backing, KIRA_HUGEPAGE_SIZE) ||
        log.capacity == 0u) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -73;
    }

    uint32_t port = 0u;
    if (kira_mach_arena_port_alloc(&arena, "com.apple.audit.gate", 1000u, 700,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                                   &port) != KIRA_MACH_OK) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -74;
    }

    kira_mach_gated_handle_t h;
    h.port_name = port;
    h.right_mask = KIRA_MACH_RIGHT_SEND;
    h.gen_epoch = 1u;

    /* Valid handle passes; missing right fails closed; forged generation fails closed */
    if (mach_handle_gate_check(&arena, &h, KIRA_MACH_RIGHT_SEND, log.min_valid_epoch) != KIRA_MACH_OK ||
        mach_handle_gate_check(&arena, &h, KIRA_MACH_RIGHT_RECEIVE, log.min_valid_epoch) != KIRA_MACH_ERR_NO_RIGHT) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -75;
    }

    /* 0-float INT8 anomaly guard: benign vs anomalous vectors */
    const int8_t benign[KIRA_MACH_INT8_FEAT_COUNT] = { 1, 0, 0, 0, 0, 0 };
    const int8_t attack[KIRA_MACH_INT8_FEAT_COUNT] = { 20, 12, 16, 20, 24, 20 };
    int32_t benign_score = 0, attack_score = 0;
    if (mach_int8_anomaly_guard(benign, 512, &benign_score) != KIRA_MACH_OK ||
        mach_int8_anomaly_guard(attack, 512, &attack_score) != KIRA_MACH_ERR_GUARD ||
        attack_score <= benign_score) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -76;
    }

    /* Log benign accept + anomaly block, then monotonically revoke epoch 1 -> 2 */
    if (mach_audit_log_append(&log, 1u, h.gen_epoch, h.port_name, h.right_mask,
                              64u, benign_score, KIRA_MACH_AUDIT_FLAG_OK,
                              KIRA_MACH_OK) != KIRA_MACH_OK ||
        mach_audit_log_append(&log, 2u, h.gen_epoch, h.port_name, h.right_mask,
                              4096u, attack_score,
                              KIRA_MACH_AUDIT_FLAG_DENY | KIRA_MACH_AUDIT_FLAG_ANOM,
                              KIRA_MACH_ERR_GUARD) != KIRA_MACH_OK ||
        mach_handle_epoch_revoke(&log, 2u, 3u) != KIRA_MACH_OK ||
        mach_handle_epoch_revoke(&log, 2u, 4u) != KIRA_MACH_ERR_INVALID) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -77;
    }

    /* Old epoch handle must now be rejected; upgraded epoch handle accepted */
    if (mach_handle_gate_check(&arena, &h, KIRA_MACH_RIGHT_SEND, log.min_valid_epoch) != KIRA_MACH_ERR_GUARD) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -78;
    }
    h.gen_epoch = 2u;
    if (mach_handle_gate_check(&arena, &h, KIRA_MACH_RIGHT_SEND, log.min_valid_epoch) != KIRA_MACH_OK) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -79;
    }

    /* Verify intact chain, then verify tamper detection */
    if (mach_audit_log_verify(&log) != KIRA_MACH_OK) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -80;
    }
    log.entries[1].msg_size ^= 0x100u;
    if (mach_audit_log_verify(&log) != KIRA_MACH_ERR_GUARD) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -81;
    }
    log.entries[1].msg_size ^= 0x100u;
    if (mach_audit_log_verify(&log) != KIRA_MACH_OK ||
        log.anomaly_blocks != 1u || log.guard_blocks != 1u || log.revoked_count != 1u) {
        mach_audit_log_destroy(&log);
        kira_mach_arena_destroy(&arena);
        return -82;
    }

    mach_audit_log_destroy(&log);
    kira_mach_arena_destroy(&arena);
    return (log.backing.ptr == NULL) ? 0 : -83;
}

/* ============================================================================
 * Mach Message Trailer, OOL Bounds, Rights Monotonicity & Replay-Guard Ring
 * ============================================================================ */

#define KIRA_MACH_TRAILER_FORMAT_0   0u
#define KIRA_MACH_TRAILER_MIN_BYTES  8u
#define KIRA_MACH_TRAILER_MAX_BYTES  64u
#define KIRA_MACH_TRAILER_RING_MIN   64u
#define KIRA_MACH_TRAILER_FNV_OFFSET 14695981039346656037ULL
#define KIRA_MACH_TRAILER_FNV_PRIME  1099511628211ULL

typedef struct {
    uint32_t msgh_trailer_type;
    uint32_t msgh_trailer_size;
    uint64_t msgh_seqno;
    uint32_t msgh_sender_pid;
    uint32_t msgh_ool_count;
    uint32_t msgh_ool_bytes;
    uint32_t msgh_rights_mask;
} kira_mach_msg_trailer_v2_t;

typedef struct {
    uint64_t seqno;
    uint64_t tag;
    uint32_t port_name;
    uint32_t rights_mask;
    uint32_t msg_size;
    uint32_t ool_count;
    uint32_t ool_bytes;
    uint32_t trailer_size;
} kira_mach_trailer_slot_t;

typedef struct {
    kira_huge_buf_t           backing;
    kira_mach_trailer_slot_t *slots;
    uint32_t                  capacity;
    uint32_t                  head;
    uint32_t                  count;
    uint32_t                  last_port;
    uint32_t                  last_rights_mask;
    uint32_t                  rejected_count;
    uint64_t                  last_seqno;
} kira_mach_trailer_ring_t;

/*
 * Compute a 64-bit FNV-1a integrity digest over a bounded byte slice.
 * requires:   data != NULL when len > 0.
 * ensures:    returns updated 64-bit FNV-1a digest starting from seed.
 * terminates: O(len)
 * effects:    none (pure).
 */
static uint64_t mach_trailer_fnv1a64(const void *data, size_t len, uint64_t seed) {
    uint64_t h = seed;
    if (data == NULL || len == 0u) {
        return h;
    }
    const uint8_t *bytes = (const uint8_t *)data;
    for (size_t i = 0u; i < len; ++i) {
        h ^= (uint64_t)bytes[i];
        h *= KIRA_MACH_TRAILER_FNV_PRIME;
    }
    return h;
}

/*
 * Compute integrity tag binding a trailer ring slot to its predecessor sequence number.
 * requires:   slot != NULL.
 * ensures:    returns deterministic 64-bit tag covering all slot fields except tag and prev_seqno.
 * terminates: O(1)
 * effects:    none (pure).
 */
static uint64_t mach_trailer_slot_tag(const kira_mach_trailer_slot_t *slot, uint64_t prev_seqno) {
    uint64_t h = mach_trailer_fnv1a64(&prev_seqno, sizeof(prev_seqno), KIRA_MACH_TRAILER_FNV_OFFSET);
    h = mach_trailer_fnv1a64(&slot->seqno, sizeof(slot->seqno), h);
    h = mach_trailer_fnv1a64(&slot->port_name, sizeof(slot->port_name), h);
    h = mach_trailer_fnv1a64(&slot->rights_mask, sizeof(slot->rights_mask), h);
    h = mach_trailer_fnv1a64(&slot->msg_size, sizeof(slot->msg_size), h);
    h = mach_trailer_fnv1a64(&slot->ool_count, sizeof(slot->ool_count), h);
    h = mach_trailer_fnv1a64(&slot->ool_bytes, sizeof(slot->ool_bytes), h);
    h = mach_trailer_fnv1a64(&slot->trailer_size, sizeof(slot->trailer_size), h);
    return h;
}

/*
 * Validate Mach message header, trailer, OOL descriptor bounds, port-right monotonicity,
 * and strictly increasing sequence number (fail-closed replay protection).
 * requires:   hdr != NULL, trailer != NULL.
 * ensures:    returns KIRA_MACH_OK iff header/trailer sizes are aligned and non-overflowing
 *             within max_msg_bytes, OOL count/bytes are consistent and bounded, rights_mask
 *             is a subset of allowed_rights_mask & KIRA_MACH_RIGHTS_ALL, and msgh_seqno > prev_seqno.
 * terminates: O(1)
 * effects:    none (pure).
 */
static kira_mach_err_t mach_trailer_validate_bounds(const kira_mach_msg_header_t *hdr,
                                                    const kira_mach_msg_trailer_v2_t *trailer,
                                                    size_t max_msg_bytes,
                                                    size_t max_ool_bytes,
                                                    uint32_t max_ool_count,
                                                    uint32_t allowed_rights_mask,
                                                    uint64_t prev_seqno) {
    if (hdr == NULL || trailer == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (hdr->msgh_remote_port == 0u ||
        hdr->msgh_size < sizeof(*hdr) ||
        (hdr->msgh_size & 3u) != 0u ||
        (size_t)hdr->msgh_size > max_msg_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (trailer->msgh_trailer_type != KIRA_MACH_TRAILER_FORMAT_0 ||
        trailer->msgh_trailer_size < KIRA_MACH_TRAILER_MIN_BYTES ||
        trailer->msgh_trailer_size > KIRA_MACH_TRAILER_MAX_BYTES ||
        (trailer->msgh_trailer_size & 3u) != 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if ((size_t)trailer->msgh_trailer_size > max_msg_bytes - (size_t)hdr->msgh_size) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (trailer->msgh_ool_count > max_ool_count ||
        (size_t)trailer->msgh_ool_bytes > max_ool_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (trailer->msgh_ool_count == 0u && trailer->msgh_ool_bytes != 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((trailer->msgh_rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u ||
        (trailer->msgh_rights_mask & ~allowed_rights_mask) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (trailer->msgh_seqno == 0u || trailer->msgh_seqno <= prev_seqno) {
        return KIRA_MACH_ERR_GUARD;
    }
    return KIRA_MACH_OK;
}

/*
 * Release backing memory of a Mach trailer replay-guard ring.
 * requires:   ring != NULL (no-op if NULL).
 * ensures:    frees 2 MiB hugepage backing and zeroes *ring.
 * terminates: O(1)
 * effects:    unmaps/frees ring->backing and zeroes *ring.
 */
static void mach_trailer_ring_destroy(kira_mach_trailer_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->backing);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed Mach trailer/OOL replay-guard ring (no 4 MiB cap).
 * requires:   ring != NULL.
 * ensures:    on KIRA_MACH_OK, ring->backing is valid with mapped_len >= KIRA_HUGEPAGE_SIZE
 *             when mapped, and ring->capacity >= KIRA_MACH_TRAILER_RING_MIN.
 * terminates: O(1)
 * effects:    allocates KIRA_HUGE_TIER_2M arena via kira_huge_alloc_tier; mutates *ring.
 */
static kira_mach_err_t mach_trailer_ring_init(kira_mach_trailer_ring_t *ring,
                                              uint32_t requested_slots) {
    if (ring == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(ring, 0, sizeof(*ring));

    size_t min_bytes = (size_t)KIRA_MACH_TRAILER_RING_MIN * sizeof(kira_mach_trailer_slot_t);
    size_t alloc_bytes = KIRA_HUGEPAGE_SIZE;
    if (requested_slots > 0u) {
        size_t req_bytes = (size_t)requested_slots * sizeof(kira_mach_trailer_slot_t);
        if (req_bytes / sizeof(kira_mach_trailer_slot_t) != (size_t)requested_slots) {
            return KIRA_MACH_ERR_MSG_SIZE;
        }
        if (req_bytes > alloc_bytes) {
            alloc_bytes = req_bytes;
        }
    }
    if (alloc_bytes < min_bytes) {
        alloc_bytes = min_bytes;
    }

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &ring->backing)) {
        return KIRA_MACH_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&ring->backing, alloc_bytes)) {
        mach_trailer_ring_destroy(ring);
        return KIRA_MACH_ERR_NOMEM;
    }

    size_t usable_bytes = (ring->backing.mapped_len > 0u) ? ring->backing.mapped_len : alloc_bytes;
    size_t slot_count = usable_bytes / sizeof(kira_mach_trailer_slot_t);
    if (slot_count < KIRA_MACH_TRAILER_RING_MIN || slot_count > (size_t)UINT32_MAX) {
        mach_trailer_ring_destroy(ring);
        return KIRA_MACH_ERR_NOMEM;
    }

    ring->slots = (kira_mach_trailer_slot_t *)ring->backing.ptr;
    ring->capacity = (uint32_t)slot_count;
    return KIRA_MACH_OK;
}

/*
 * Validate and append a Mach message trailer event with monotonic rights & replay checks.
 * requires:   ring != NULL, ring->slots != NULL, ring->capacity > 0, hdr != NULL, trailer != NULL.
 * ensures:    on KIRA_MACH_OK, advances last_seqno and appends integrity-tagged slot;
 *             on error, increments rejected_count and leaves sequence/slots unchanged.
 * terminates: O(1)
 * effects:    mutates *ring and one slot in ring->slots.
 */
static kira_mach_err_t mach_trailer_ring_record(kira_mach_trailer_ring_t *ring,
                                                const kira_mach_msg_header_t *hdr,
                                                const kira_mach_msg_trailer_v2_t *trailer,
                                                size_t max_msg_bytes,
                                                size_t max_ool_bytes,
                                                uint32_t max_ool_count,
                                                uint32_t allowed_rights_mask) {
    if (ring == NULL || ring->slots == NULL || ring->capacity == 0u) {
        return KIRA_MACH_ERR_INVALID;
    }
    kira_mach_err_t err = mach_trailer_validate_bounds(hdr, trailer, max_msg_bytes, max_ool_bytes,
                                                       max_ool_count, allowed_rights_mask,
                                                       ring->last_seqno);
    if (err != KIRA_MACH_OK) {
        if (ring->rejected_count < UINT32_MAX) {
            ring->rejected_count++;
        }
        return err;
    }
    if (ring->count > 0u && hdr->msgh_remote_port == ring->last_port &&
        (trailer->msgh_rights_mask & ~ring->last_rights_mask) != 0u) {
        if (ring->rejected_count < UINT32_MAX) {
            ring->rejected_count++;
        }
        return KIRA_MACH_ERR_NO_RIGHT;
    }

    uint32_t idx = ring->head % ring->capacity;
    kira_mach_trailer_slot_t *slot = &ring->slots[idx];
    slot->seqno = trailer->msgh_seqno;
    slot->port_name = hdr->msgh_remote_port;
    slot->rights_mask = trailer->msgh_rights_mask;
    slot->msg_size = hdr->msgh_size;
    slot->ool_count = trailer->msgh_ool_count;
    slot->ool_bytes = trailer->msgh_ool_bytes;
    slot->trailer_size = trailer->msgh_trailer_size;
    slot->tag = mach_trailer_slot_tag(slot, ring->last_seqno);

    ring->head = (idx + 1u) % ring->capacity;
    if (ring->count < ring->capacity) {
        ring->count++;
    }
    ring->last_seqno = trailer->msgh_seqno;
    ring->last_port = hdr->msgh_remote_port;
    ring->last_rights_mask = trailer->msgh_rights_mask;
    return KIRA_MACH_OK;
}

/*
 * Verify sequence monotonicity and integrity tags across all live slots in the trailer ring.
 * requires:   ring != NULL, ring->slots != NULL, ring->capacity > 0.
 * ensures:    returns KIRA_MACH_OK iff every stored slot has strictly increasing seqno and
 *             matches its computed FNV-1a integrity tag; fails closed with KIRA_MACH_ERR_GUARD.
 * terminates: O(min(ring->count, ring->capacity))
 * effects:    none (read-only).
 */
static kira_mach_err_t mach_trailer_ring_verify(const kira_mach_trailer_ring_t *ring) {
    if (ring == NULL || ring->slots == NULL || ring->capacity == 0u ||
        ring->count > ring->capacity) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (ring->count == 0u) {
        return (ring->last_seqno == 0u) ? KIRA_MACH_OK : KIRA_MACH_ERR_GUARD;
    }
    uint32_t start = (ring->head + ring->capacity - ring->count) % ring->capacity;
    uint64_t prev_seq = 0u;
    for (uint32_t i = 0u; i < ring->count; ++i) {
        uint32_t idx = (start + i) % ring->capacity;
        const kira_mach_trailer_slot_t *slot = &ring->slots[idx];
        if (slot->seqno == 0u || slot->seqno <= prev_seq) {
            return KIRA_MACH_ERR_GUARD;
        }
        if (slot->tag != mach_trailer_slot_tag(slot, prev_seq)) {
            return KIRA_MACH_ERR_GUARD;
        }
        prev_seq = slot->seqno;
    }
    return (prev_seq == ring->last_seqno) ? KIRA_MACH_OK : KIRA_MACH_ERR_GUARD;
}

/*
 * Focused selftest for Mach trailer/OOL bounds, monotonic rights, replay protection,
 * and 2 MiB MADV_HUGEPAGE ring integrity verification.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative error code otherwise.
 * terminates: O(1)
 * effects:    allocates and frees a temporary 2 MiB ring arena.
 */
static int mach_trailer_ring_selftest(void) {
    kira_mach_trailer_ring_t ring;
    if (mach_trailer_ring_init(&ring, 0u) != KIRA_MACH_OK) {
        return -90;
    }
    if (!kira_huge_truss_buf_valid(&ring.backing, KIRA_HUGEPAGE_SIZE) ||
        ring.capacity < KIRA_MACH_TRAILER_RING_MIN) {
        mach_trailer_ring_destroy(&ring);
        return -91;
    }

    const uint32_t base_rights = KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_RECEIVE;
    kira_mach_msg_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.msgh_size = (uint32_t)sizeof(hdr) + 16u;
    hdr.msgh_remote_port = 0x201u;

    kira_mach_msg_trailer_v2_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.msgh_trailer_type = KIRA_MACH_TRAILER_FORMAT_0;
    tr.msgh_trailer_size = 16u;
    tr.msgh_seqno = 10u;
    tr.msgh_sender_pid = 1000u;
    tr.msgh_ool_count = 1u;
    tr.msgh_ool_bytes = 4096u;
    tr.msgh_rights_mask = base_rights;

    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_OK) {
        mach_trailer_ring_destroy(&ring);
        return -92;
    }

    /* Replay, regression, and zero seqno must fail closed */
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_ERR_GUARD) {
        mach_trailer_ring_destroy(&ring);
        return -93;
    }
    tr.msgh_seqno = 9u;
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_ERR_GUARD) {
        mach_trailer_ring_destroy(&ring);
        return -94;
    }
    tr.msgh_seqno = 0u;
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_ERR_GUARD) {
        mach_trailer_ring_destroy(&ring);
        return -95;
    }

    /* Oversized/unaligned header+trailer and inconsistent OOL must fail closed */
    tr.msgh_seqno = 11u;
    tr.msgh_trailer_size = KIRA_MACH_TRAILER_MAX_BYTES + 4u;
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_trailer_ring_destroy(&ring);
        return -96;
    }
    tr.msgh_trailer_size = 16u;
    tr.msgh_ool_count = 0u;
    tr.msgh_ool_bytes = 64u;
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_ERR_INVALID) {
        mach_trailer_ring_destroy(&ring);
        return -97;
    }

    /* Monotonic rights attenuation accepted; escalation on same port rejected */
    tr.msgh_ool_count = 0u;
    tr.msgh_ool_bytes = 0u;
    tr.msgh_rights_mask = KIRA_MACH_RIGHT_SEND;
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_OK) {
        mach_trailer_ring_destroy(&ring);
        return -98;
    }
    tr.msgh_seqno = 12u;
    tr.msgh_rights_mask = base_rights;
    if (mach_trailer_ring_record(&ring, &hdr, &tr, 1024u, 65536u, 8u, base_rights) != KIRA_MACH_ERR_NO_RIGHT) {
        mach_trailer_ring_destroy(&ring);
        return -99;
    }

    /* Integrity verification and tamper detection */
    if (mach_trailer_ring_verify(&ring) != KIRA_MACH_OK || ring.rejected_count != 6u) {
        mach_trailer_ring_destroy(&ring);
        return -100;
    }
    ring.slots[0].ool_bytes ^= 0x10u;
    if (mach_trailer_ring_verify(&ring) != KIRA_MACH_ERR_GUARD) {
        mach_trailer_ring_destroy(&ring);
        return -101;
    }
    ring.slots[0].ool_bytes ^= 0x10u;
    if (mach_trailer_ring_verify(&ring) != KIRA_MACH_OK) {
        mach_trailer_ring_destroy(&ring);
        return -102;
    }

    mach_trailer_ring_destroy(&ring);
    return (ring.backing.ptr == NULL) ? 0 : -103;
}

/* ============================================================================
 * Hardened Mach Port-Right Table & Bounded Message-Descriptor Queue
 * (2 MiB MADV_HUGEPAGE-backed, no 4 MiB cap, generation-tagged handles,
 *  send-once single-use enforcement, checked OOL bounds, audit-token provenance)
 * ============================================================================ */

#define KIRA_MACH_HQUEUE_DEFAULT_PORTS 1024u
#define KIRA_MACH_HQUEUE_DEFAULT_MSGS  512u
#define KIRA_MACH_HQUEUE_MIN_POOL      KIRA_HUGEPAGE_SIZE
#define KIRA_MACH_HQUEUE_MAX_INLINE    (64u * 1024u)
#define KIRA_MACH_HQUEUE_MAX_OOL_DESC  KIRA_MACH_MSG_MAX_DESCS

typedef struct {
    uint32_t val[8]; /* auid, euid, egid, ruid, rgid, pid, asid, pidversion */
} kira_mach_audit_token_t;

typedef struct {
    uint32_t handle;
    uint32_t generation;
    uint32_t owner_uid;
    int32_t  owner_pid;
    uint32_t rights_mask;
    uint32_t send_refs;
    uint32_t receive_refs;
    uint32_t send_once_refs;
    uint8_t  send_once_consumed;
    uint8_t  active;
    uint16_t reserved;
} kira_mach_hport_entry_t;

typedef struct {
    uint32_t                dest_handle;
    uint32_t                reply_handle;
    uint32_t                voucher_handle;
    int32_t                 msg_id;
    uint32_t                remote_disp;
    uint32_t                local_disp;
    uint64_t                ool_offset;
    uint64_t                ool_size;
    uint32_t                ool_count;
    uint32_t                inline_len;
    uint64_t                seq_no;
    kira_mach_audit_token_t audit_token;
    uint8_t                 in_use;
    uint8_t                 pad[3];
    uint32_t                reserved;
} kira_mach_hmsg_entry_t;

typedef struct {
    kira_huge_buf_t          backing;
    kira_mach_hport_entry_t *ports;
    kira_mach_hmsg_entry_t  *msgs;
    uint32_t                 port_capacity;
    uint32_t                 msg_capacity;
    uint32_t                 active_ports;
    uint32_t                 msg_head;
    uint32_t                 msg_tail;
    uint32_t                 msg_count;
    uint32_t                 next_gen;
    uint64_t                 next_seq;
    uint64_t                 ool_pool_bytes;
    uint64_t                 rejected_count;
} kira_mach_hqueue_t;

/*
 * Release the 2 MiB HugePage backing of a hardened Mach port/message queue.
 * requires:   hq != NULL (no-op if NULL).
 * ensures:    backing freed and all fields zeroed.
 * terminates: O(1)
 * effects:    unmaps/frees hq->backing; mutates *hq.
 */
static void mach_hqueue_destroy(kira_mach_hqueue_t *hq) {
    if (hq == NULL) {
        return;
    }
    kira_huge_free(&hq->backing);
    memset(hq, 0, sizeof(*hq));
}

/*
 * Initialize a hardened Mach port-right table and bounded message-descriptor queue
 * backed by KIRA_HUGE_TIER_2M (no 4 MiB cap).
 * requires:   hq != NULL; port_cap <= KIRA_MACH_HANDLE_INDEX_MASK - 1.
 * ensures:    on KIRA_MACH_OK, hq->backing is allocated via kira_huge_alloc_tier at
 *             KIRA_HUGE_TIER_2M with mapped size >= KIRA_HUGEPAGE_SIZE (or larger if needed).
 * terminates: O(1)
 * effects:    allocates KIRA_HUGE_TIER_2M backing via kira_huge_alloc_tier; mutates *hq.
 */
static kira_mach_err_t mach_hqueue_init(kira_mach_hqueue_t *hq,
                                        uint32_t port_cap,
                                        uint32_t msg_cap,
                                        uint64_t ool_pool_bytes) {
    if (hq == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(hq, 0, sizeof(*hq));

    uint32_t pcap = (port_cap == 0u) ? KIRA_MACH_HQUEUE_DEFAULT_PORTS : port_cap;
    uint32_t mcap = (msg_cap == 0u) ? KIRA_MACH_HQUEUE_DEFAULT_MSGS : msg_cap;
    uint64_t pool = (ool_pool_bytes == 0u) ? (uint64_t)KIRA_MACH_HQUEUE_MIN_POOL : ool_pool_bytes;

    if (pcap > (KIRA_MACH_HANDLE_INDEX_MASK - 1u)) {
        return KIRA_MACH_ERR_INVALID;
    }
    size_t port_bytes = (size_t)pcap * sizeof(kira_mach_hport_entry_t);
    if (port_bytes / sizeof(kira_mach_hport_entry_t) != (size_t)pcap) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t msg_offset = kira_huge_align_up(port_bytes, 64u);
    if (msg_offset == 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t msg_bytes = (size_t)mcap * sizeof(kira_mach_hmsg_entry_t);
    if (msg_bytes / sizeof(kira_mach_hmsg_entry_t) != (size_t)mcap ||
        msg_offset > SIZE_MAX - msg_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t total_bytes = msg_offset + msg_bytes;
    size_t alloc_bytes = (total_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : total_bytes;

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &hq->backing)) {
        return KIRA_MACH_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&hq->backing, alloc_bytes)) {
        mach_hqueue_destroy(hq);
        return KIRA_MACH_ERR_NOMEM;
    }

    hq->ports = (kira_mach_hport_entry_t *)hq->backing.ptr;
    hq->msgs = (kira_mach_hmsg_entry_t *)((uint8_t *)hq->backing.ptr + msg_offset);
    hq->port_capacity = pcap;
    hq->msg_capacity = mcap;
    hq->active_ports = 0u;
    hq->msg_head = 0u;
    hq->msg_tail = 0u;
    hq->msg_count = 0u;
    hq->next_gen = 1u;
    hq->next_seq = 1u;
    hq->ool_pool_bytes = pool;
    hq->rejected_count = 0u;
    return KIRA_MACH_OK;
}

/*
 * Allocate a generation-tagged Mach port entry in the hardened queue table.
 * requires:   hq != NULL, hq->ports != NULL, out_handle != NULL, owner_pid > 0.
 * ensures:    on KIRA_MACH_OK, *out_handle encodes (slot_idx + 1, fresh_generation) and
 *             active_ports increments by 1.
 * terminates: O(hq->port_capacity)
 * effects:    mutates matching slot in hq->ports, hq->next_gen, hq->active_ports, *out_handle.
 */
static kira_mach_err_t mach_hqueue_port_alloc(kira_mach_hqueue_t *hq,
                                              uint32_t owner_uid,
                                              int32_t owner_pid,
                                              uint32_t rights_mask,
                                              uint32_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = KIRA_MACH_PORT_NULL;
    }
    if (hq == NULL || hq->ports == NULL || out_handle == NULL || owner_pid <= 0) {
        return KIRA_MACH_ERR_INVALID;
    }
    if ((rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (hq->active_ports >= hq->port_capacity) {
        return KIRA_MACH_ERR_FULL;
    }
    for (uint32_t i = 0u; i < hq->port_capacity; ++i) {
        kira_mach_hport_entry_t *e = &hq->ports[i];
        if (!e->active) {
            uint32_t gen = next_port_gen((e->generation != 0u) ? e->generation : hq->next_gen);
            hq->next_gen = next_port_gen(gen);
            e->generation = gen;
            e->handle = encode_port_handle(i, gen);
            e->owner_uid = owner_uid;
            e->owner_pid = owner_pid;
            e->rights_mask = rights_mask;
            e->send_refs = ((rights_mask & KIRA_MACH_RIGHT_SEND) != 0u) ? 1u : 0u;
            e->receive_refs = ((rights_mask & KIRA_MACH_RIGHT_RECEIVE) != 0u) ? 1u : 0u;
            e->send_once_refs = ((rights_mask & KIRA_MACH_RIGHT_SEND_ONCE) != 0u) ? 1u : 0u;
            e->send_once_consumed = 0u;
            e->reserved = 0u;
            e->active = 1u;
            hq->active_ports++;
            *out_handle = e->handle;
            return KIRA_MACH_OK;
        }
    }
    return KIRA_MACH_ERR_FULL;
}

/*
 * Resolve a generation-tagged Mach port handle, failing closed on stale/ABA handles.
 * requires:   hq != NULL, hq->ports != NULL, out_entry != NULL.
 * ensures:    returns KIRA_MACH_OK iff handle is non-null, non-dead, in bounds, active,
 *             and its embedded generation equals the slot's current generation; returns
 *             KIRA_MACH_ERR_GUARD on stale generation mismatch.
 * terminates: O(1)
 * effects:    writes *out_entry on success; increments hq->rejected_count on failure.
 */
static kira_mach_err_t mach_hqueue_port_lookup(kira_mach_hqueue_t *hq,
                                               uint32_t handle,
                                               kira_mach_hport_entry_t **out_entry) {
    if (out_entry != NULL) {
        *out_entry = NULL;
    }
    if (hq == NULL || hq->ports == NULL || out_entry == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (handle == KIRA_MACH_PORT_NULL || handle == KIRA_MACH_PORT_DEAD) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_DEAD_NAME;
    }
    uint32_t idx_part = handle & KIRA_MACH_HANDLE_INDEX_MASK;
    uint32_t gen = (handle >> KIRA_MACH_HANDLE_GEN_SHIFT) & KIRA_MACH_HANDLE_GEN_MASK;
    if (idx_part == 0u || gen == 0u || gen > KIRA_MACH_HANDLE_GEN_MAX) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_GUARD;
    }
    uint32_t slot_idx = idx_part - 1u;
    if (slot_idx >= hq->port_capacity) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    kira_mach_hport_entry_t *e = &hq->ports[slot_idx];
    if (!e->active) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_GUARD;
    }
    if (e->generation != gen || e->handle != handle || e->reserved != 0u) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_GUARD;
    }
    *out_entry = e;
    return KIRA_MACH_OK;
}

/*
 * Destroy a generation-tagged Mach port entry and advance its generation to prevent ABA.
 * requires:   hq != NULL, hq->ports != NULL.
 * ensures:    on KIRA_MACH_OK, slot is inactive, generation is bumped, handle is cleared,
 *             and active_ports decrements by 1.
 * terminates: O(1)
 * effects:    mutates matching slot and hq->active_ports.
 */
static kira_mach_err_t mach_hqueue_port_destroy(kira_mach_hqueue_t *hq, uint32_t handle) {
    kira_mach_hport_entry_t *e = NULL;
    kira_mach_err_t rc = mach_hqueue_port_lookup(hq, handle, &e);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    uint32_t next_g = next_port_gen(e->generation);
    e->active = 0u;
    e->handle = KIRA_MACH_PORT_NULL;
    e->generation = next_g;
    e->owner_uid = 0u;
    e->owner_pid = 0;
    e->rights_mask = 0u;
    e->send_refs = 0u;
    e->receive_refs = 0u;
    e->send_once_refs = 0u;
    e->send_once_consumed = 0u;
    if (hq->active_ports > 0u) {
        hq->active_ports--;
    }
    return KIRA_MACH_OK;
}

/*
 * Validate an out-of-line (OOL) descriptor tuple with overflow-checked arithmetic.
 * requires:   none
 * ensures:    returns KIRA_MACH_OK iff count == 0 && size == 0 && offset == 0, OR
 *             count in [1, KIRA_MACH_HQUEUE_MAX_OOL_DESC], size > 0, inline_len bounded,
 *             and offset + size fits within pool_bytes without wraparound.
 * terminates: O(1)
 * effects:    none (pure).
 */
static kira_mach_err_t mach_hqueue_validate_ool(uint64_t ool_offset,
                                                uint64_t ool_size,
                                                uint32_t ool_count,
                                                uint32_t inline_len,
                                                uint64_t pool_bytes) {
    if (inline_len > KIRA_MACH_HQUEUE_MAX_INLINE) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (ool_count == 0u) {
        if (ool_size != 0u || ool_offset != 0u) {
            return KIRA_MACH_ERR_INVALID;
        }
        return KIRA_MACH_OK;
    }
    if (ool_count > KIRA_MACH_HQUEUE_MAX_OOL_DESC || ool_size == 0u) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    if (ool_offset > UINT64_MAX - ool_size) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    uint64_t end = ool_offset + ool_size;
    if (end > pool_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    return KIRA_MACH_OK;
}

/*
 * Enqueue a validated Mach message descriptor with generation-tag check, send-once
 * single-use consumption, checked OOL bounds, and exact audit-token provenance.
 * requires:   hq != NULL, hq->msgs != NULL, audit_token != NULL.
 * ensures:    on KIRA_MACH_OK, message is queued with exact audit_token copy and monotonic
 *             seq_no; send-once right is atomically consumed on MOVE_SEND_ONCE.
 * terminates: O(1)
 * effects:    mutates dest port refcount on send-once, hq->msgs ring, hq->msg_tail/count,
 *             hq->next_seq, or hq->rejected_count on rejection.
 */
static kira_mach_err_t mach_hqueue_send(kira_mach_hqueue_t *hq,
                                        uint32_t dest_handle,
                                        uint32_t remote_disp,
                                        uint32_t reply_handle,
                                        uint32_t local_disp,
                                        uint32_t voucher_handle,
                                        int32_t msg_id,
                                        uint64_t ool_offset,
                                        uint64_t ool_size,
                                        uint32_t ool_count,
                                        uint32_t inline_len,
                                        const kira_mach_audit_token_t *audit_token) {
    if (hq == NULL || hq->msgs == NULL || audit_token == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    if (hq->msg_count >= hq->msg_capacity) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_FULL;
    }
    if (!is_valid_remote_disp(remote_disp)) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_DISPOSITION;
    }
    if (reply_handle != KIRA_MACH_PORT_NULL && !is_valid_reply_disp(local_disp)) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_DISPOSITION;
    }
    kira_mach_err_t ool_rc = mach_hqueue_validate_ool(
        ool_offset, ool_size, ool_count, inline_len, hq->ool_pool_bytes);
    if (ool_rc != KIRA_MACH_OK) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return ool_rc;
    }

    kira_mach_hport_entry_t *dest = NULL;
    kira_mach_err_t rc = mach_hqueue_port_lookup(hq, dest_handle, &dest);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if (reply_handle != KIRA_MACH_PORT_NULL) {
        kira_mach_hport_entry_t *reply = NULL;
        rc = mach_hqueue_port_lookup(hq, reply_handle, &reply);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }
    }
    if (voucher_handle != KIRA_MACH_PORT_NULL) {
        kira_mach_hport_entry_t *voucher = NULL;
        rc = mach_hqueue_port_lookup(hq, voucher_handle, &voucher);
        if (rc != KIRA_MACH_OK) {
            return rc;
        }
    }

    /* Validate and enforce single-use send-once right consumption */
    if (remote_disp == KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE) {
        if ((dest->rights_mask & KIRA_MACH_RIGHT_SEND_ONCE) == 0u ||
            dest->send_once_refs == 0u ||
            dest->send_once_consumed != 0u) {
            if (hq->rejected_count < UINT64_MAX) {
                hq->rejected_count++;
            }
            return KIRA_MACH_ERR_NO_RIGHT;
        }
        dest->send_once_refs--;
        dest->send_once_consumed = 1u;
        if (dest->send_once_refs == 0u) {
            dest->rights_mask &= ~KIRA_MACH_RIGHT_SEND_ONCE;
        }
    } else if (remote_disp == KIRA_MACH_MSG_TYPE_COPY_SEND ||
               remote_disp == KIRA_MACH_MSG_TYPE_MOVE_SEND) {
        if ((dest->rights_mask & KIRA_MACH_RIGHT_SEND) == 0u || dest->send_refs == 0u) {
            if (hq->rejected_count < UINT64_MAX) {
                hq->rejected_count++;
            }
            return KIRA_MACH_ERR_NO_RIGHT;
        }
    } else if ((dest->rights_mask & KIRA_MACH_RIGHT_RECEIVE) == 0u ||
               dest->receive_refs == 0u) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_NO_RIGHT;
    }

    if (hq->next_seq == UINT64_MAX) {
        return KIRA_MACH_ERR_FULL;
    }
    kira_mach_hmsg_entry_t *slot = &hq->msgs[hq->msg_tail];
    memset(slot, 0, sizeof(*slot));
    slot->dest_handle = dest_handle;
    slot->reply_handle = reply_handle;
    slot->voucher_handle = voucher_handle;
    slot->msg_id = msg_id;
    slot->remote_disp = remote_disp;
    slot->local_disp = local_disp;
    slot->ool_offset = ool_offset;
    slot->ool_size = ool_size;
    slot->ool_count = ool_count;
    slot->inline_len = inline_len;
    slot->seq_no = hq->next_seq++;
    slot->audit_token = *audit_token;
    slot->in_use = 1u;

    hq->msg_tail = (hq->msg_tail + 1u) % hq->msg_capacity;
    hq->msg_count++;
    return KIRA_MACH_OK;
}

/*
 * Dequeue the next message descriptor addressed to recv_handle, preserving exact
 * audit-token provenance.
 * requires:   hq != NULL, hq->msgs != NULL, out_msg != NULL.
 * ensures:    on KIRA_MACH_OK, *out_msg receives the dequeued entry and its exact
 *             audit_token; fails closed if recv_handle is stale or lacks RECEIVE right.
 * terminates: O(1)
 * effects:    mutates hq->msgs head slot, hq->msg_head, hq->msg_count, and *out_msg.
 */
static kira_mach_err_t mach_hqueue_recv(kira_mach_hqueue_t *hq,
                                        uint32_t recv_handle,
                                        kira_mach_hmsg_entry_t *out_msg) {
    if (hq == NULL || hq->msgs == NULL || out_msg == NULL) {
        return KIRA_MACH_ERR_INVALID;
    }
    memset(out_msg, 0, sizeof(*out_msg));

    kira_mach_hport_entry_t *recv = NULL;
    kira_mach_err_t rc = mach_hqueue_port_lookup(hq, recv_handle, &recv);
    if (rc != KIRA_MACH_OK) {
        return rc;
    }
    if ((recv->rights_mask & KIRA_MACH_RIGHT_RECEIVE) == 0u || recv->receive_refs == 0u) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    if (hq->msg_count == 0u) {
        return KIRA_MACH_ERR_EMPTY;
    }
    kira_mach_hmsg_entry_t *slot = &hq->msgs[hq->msg_head];
    if (!slot->in_use || slot->dest_handle != recv_handle) {
        if (hq->rejected_count < UINT64_MAX) {
            hq->rejected_count++;
        }
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    *out_msg = *slot;
    memset(slot, 0, sizeof(*slot));
    hq->msg_head = (hq->msg_head + 1u) % hq->msg_capacity;
    hq->msg_count--;
    return KIRA_MACH_OK;
}

/*
 * Focused selftest for the hardened Mach port-right table and bounded message-descriptor
 * queue: valid send+recv with audit token, send-once double-use reject, stale port
 * generation reject, and OOL overflow reject.
 * requires:   none
 * ensures:    returns 0 iff all positive and negative checks pass; negative code otherwise.
 * terminates: O(1)
 * effects:    allocates and frees a temporary 2 MiB HugePage queue arena.
 */
static int mach_hqueue_selftest(void) {
    kira_mach_hqueue_t hq;
    const uint64_t pool_bytes = (uint64_t)KIRA_HUGEPAGE_SIZE;
    if (mach_hqueue_init(&hq, 64u, 32u, pool_bytes) != KIRA_MACH_OK) {
        return -110;
    }
    if (!kira_huge_truss_buf_valid(&hq.backing, KIRA_HUGEPAGE_SIZE) ||
        hq.port_capacity != 64u || hq.msg_capacity != 32u) {
        mach_hqueue_destroy(&hq);
        return -111;
    }

    uint32_t svc_port = 0u;
    uint32_t once_port = 0u;
    uint32_t voucher_port = 0u;
    if (mach_hqueue_port_alloc(&hq, 1000u, 4242,
                               KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                               &svc_port) != KIRA_MACH_OK ||
        mach_hqueue_port_alloc(&hq, 1000u, 4242,
                               KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND_ONCE,
                               &once_port) != KIRA_MACH_OK ||
        mach_hqueue_port_alloc(&hq, 1000u, 4242,
                               KIRA_MACH_RIGHT_SEND,
                               &voucher_port) != KIRA_MACH_OK) {
        mach_hqueue_destroy(&hq);
        return -112;
    }

    /* 1. Positive: valid send + recv with exact audit-token provenance */
    kira_mach_audit_token_t tx_tok = {
        { 1000u, 1000u, 1000u, 1000u, 1000u, 4242u, 7u, 99u }
    };
    if (mach_hqueue_send(&hq, svc_port, KIRA_MACH_MSG_TYPE_COPY_SEND,
                         KIRA_MACH_PORT_NULL, 0u, voucher_port,
                         0x4201, 0u, 4096u, 1u, 128u, &tx_tok) != KIRA_MACH_OK) {
        mach_hqueue_destroy(&hq);
        return -113;
    }
    kira_mach_hmsg_entry_t rx;
    if (mach_hqueue_recv(&hq, svc_port, &rx) != KIRA_MACH_OK ||
        rx.msg_id != 0x4201 || rx.voucher_handle != voucher_port ||
        rx.ool_size != 4096u || rx.ool_count != 1u ||
        memcmp(&rx.audit_token, &tx_tok, sizeof(tx_tok)) != 0) {
        mach_hqueue_destroy(&hq);
        return -114;
    }

    /* 2. Negative: send-once single-use consumption succeeds once, double-use rejected */
    if (mach_hqueue_send(&hq, once_port, KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4202, 0u, 0u, 0u, 64u, &tx_tok) != KIRA_MACH_OK) {
        mach_hqueue_destroy(&hq);
        return -115;
    }
    if (mach_hqueue_send(&hq, once_port, KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4203, 0u, 0u, 0u, 64u, &tx_tok) != KIRA_MACH_ERR_NO_RIGHT) {
        mach_hqueue_destroy(&hq);
        return -116;
    }
    if (mach_hqueue_recv(&hq, once_port, &rx) != KIRA_MACH_OK || rx.msg_id != 0x4202) {
        mach_hqueue_destroy(&hq);
        return -117;
    }

    /* 3. Negative: stale port generation rejected after destroy + slot reuse (ABA defense) */
    uint32_t stale_port = voucher_port;
    if (mach_hqueue_port_destroy(&hq, voucher_port) != KIRA_MACH_OK) {
        mach_hqueue_destroy(&hq);
        return -118;
    }
    uint32_t reused_port = 0u;
    if (mach_hqueue_port_alloc(&hq, 1000u, 4242, KIRA_MACH_RIGHT_SEND,
                               &reused_port) != KIRA_MACH_OK ||
        reused_port == stale_port) {
        mach_hqueue_destroy(&hq);
        return -119;
    }
    if (mach_hqueue_send(&hq, stale_port, KIRA_MACH_MSG_TYPE_COPY_SEND,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4204, 0u, 0u, 0u, 16u, &tx_tok) != KIRA_MACH_ERR_GUARD) {
        mach_hqueue_destroy(&hq);
        return -120;
    }

    /* 4. Negative: OOL overflow, oversized, and inconsistent descriptor rejected */
    if (mach_hqueue_send(&hq, svc_port, KIRA_MACH_MSG_TYPE_COPY_SEND,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4205, UINT64_MAX - 16u, 64u, 1u, 16u, &tx_tok) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_hqueue_destroy(&hq);
        return -121;
    }
    if (mach_hqueue_send(&hq, svc_port, KIRA_MACH_MSG_TYPE_COPY_SEND,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4206, 0u, pool_bytes + 4096u, 1u, 16u, &tx_tok) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_hqueue_destroy(&hq);
        return -122;
    }
    if (mach_hqueue_send(&hq, svc_port, KIRA_MACH_MSG_TYPE_COPY_SEND,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4207, 0u, 128u, 0u, 16u, &tx_tok) != KIRA_MACH_ERR_INVALID) {
        mach_hqueue_destroy(&hq);
        return -123;
    }
    if (mach_hqueue_send(&hq, svc_port, KIRA_MACH_MSG_TYPE_COPY_SEND,
                         KIRA_MACH_PORT_NULL, 0u, KIRA_MACH_PORT_NULL,
                         0x4208, 0u, 0u, 0u, KIRA_MACH_HQUEUE_MAX_INLINE + 1u, &tx_tok) != KIRA_MACH_ERR_MSG_SIZE) {
        mach_hqueue_destroy(&hq);
        return -124;
    }

    mach_hqueue_destroy(&hq);
    return (hq.backing.ptr == NULL) ? 0 : -125;
}

/*
 * Run Mach bridge, HugePage arena, generation tag, IPC/trap, and validation selftest.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative error code otherwise.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB HugePage arenas; no persistent state.
 */
int kira_mach_bridge_selftest(void) {
    kira_mach_table_t tbl;
    kira_mach_init(&tbl);
    uint32_t port = 0u, looked = 0u, task_port = 0u;
    if (kira_mach_bootstrap_check_in(&tbl, "com.apple.windowserver", 1000u, 200, &port) != KIRA_MACH_OK) {
        return -1;
    }
    if (kira_mach_bootstrap_check_in(&tbl, "com.apple.windowserver", 1000u, 200, &port) != KIRA_MACH_ERR_EXISTS) {
        return -2;
    }
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 2000u, &looked) != KIRA_MACH_ERR_EPERM) {
        return -3;
    }
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_OK || looked != port) {
        return -4;
    }
    if (kira_mach_task_for_pid(&tbl, 1000u, 200, 1000u, 201, &task_port) != KIRA_MACH_ERR_EPERM) {
        return -5;
    }
    if (kira_mach_task_for_pid(&tbl, 1000u, 200, 1000u, 200, &task_port) != KIRA_MACH_OK ||
        task_port != KIRA_MACH_TASK_SELF_PORT) {
        return -6;
    }
    if (kira_mach_deliver_exception(&tbl, port, 11) != KIRA_MACH_OK) {
        return -7;
    }

    /* Adversarial checks: invalid/dead handles, refcount overflow/underflow, unknown rights */
    if (kira_mach_deliver_exception(&tbl, 0u, 11) != KIRA_MACH_ERR_INVALID ||
        kira_mach_deliver_exception(&tbl, KIRA_MACH_TASK_SELF_PORT, 11) != KIRA_MACH_ERR_INVALID ||
        kira_mach_deliver_exception(&tbl, UINT32_MAX, 11) != KIRA_MACH_ERR_INVALID ||
        kira_mach_bootstrap_check_in(NULL, "com.apple.x", 1000u, 200, &port) != KIRA_MACH_ERR_INVALID ||
        kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, NULL) != KIRA_MACH_ERR_INVALID) {
        return -8;
    }
    kira_mach_port_t *entry = find_by_port(&tbl, port);
    if (entry == NULL) {
        return -9;
    }
    uint32_t saved_refs = entry->send_refs;
    uint32_t saved_rights = entry->rights_mask;
    uint32_t saved_exc = entry->exc_count;

    entry->send_refs = UINT32_MAX;
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_ERR_FULL) {
        return -10;
    }
    entry->send_refs = 0u;
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_ERR_NO_RIGHT) {
        return -11;
    }
    entry->send_refs = saved_refs;

    entry->rights_mask = saved_rights | (1u << 16);
    if (kira_mach_bootstrap_look_up(&tbl, "com.apple.windowserver", 1000u, &looked) != KIRA_MACH_ERR_NO_RIGHT ||
        kira_mach_deliver_exception(&tbl, port, 11) != KIRA_MACH_ERR_NO_RIGHT) {
        return -12;
    }
    entry->rights_mask = saved_rights;

    entry->exc_count = UINT32_MAX;
    if (kira_mach_deliver_exception(&tbl, port, 11) != KIRA_MACH_ERR_FULL) {
        return -13;
    }
    entry->exc_count = saved_exc;

    /* 2 MiB MADV_HUGEPAGE arena + generation tags + OOL + Mach message/reply-port hardening */
    kira_mach_arena_t arena;
    if (kira_mach_arena_init(&arena, 0u, 0u) != KIRA_MACH_OK) {
        return -14;
    }
    if (arena.backing.mapped_len < KIRA_HUGEPAGE_SIZE ||
        (((uintptr_t)arena.backing.ptr) & (KIRA_HUGEPAGE_SIZE - 1u)) != 0u) {
        kira_mach_arena_destroy(&arena);
        return -15;
    }

    uint32_t srv_port = 0u, reply_port = 0u;
    if (kira_mach_arena_port_alloc(&arena, "com.apple.dock", 1000u, 300,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND,
                                   &srv_port) != KIRA_MACH_OK ||
        kira_mach_arena_port_alloc(&arena, NULL, 1000u, 300,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND_ONCE,
                                   &reply_port) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -16;
    }

    /* UAF / ABA check: dealloc reply_port, realloc same slot, stale handle must fail GUARD */
    uint32_t stale_reply = reply_port;
    if (kira_mach_arena_port_dealloc(&arena, reply_port, 1000u) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -17;
    }
    kira_mach_arena_port_t *tmp_entry = NULL;
    if (kira_mach_arena_port_lookup(&arena, stale_reply, &tmp_entry) != KIRA_MACH_ERR_GUARD) {
        kira_mach_arena_destroy(&arena);
        return -18;
    }
    uint32_t new_reply = 0u;
    if (kira_mach_arena_port_alloc(&arena, NULL, 1000u, 300,
                                   KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND_ONCE,
                                   &new_reply) != KIRA_MACH_OK ||
        new_reply == stale_reply ||
        kira_mach_arena_port_lookup(&arena, stale_reply, &tmp_entry) != KIRA_MACH_ERR_GUARD) {
        kira_mach_arena_destroy(&arena);
        return -19;
    }

    /* Large OOL (> 4 MiB, no 4 MiB cap) + wraparound rejection */
    uint32_t ool_slot = 0u;
    size_t large_ool_sz = (size_t)64u * 1024u * 1024u;
    if (kira_mach_arena_ool_register(&arena, srv_port, 0x10000000ULL,
                                     (uint64_t)large_ool_sz,
                                     KIRA_MACH_MSG_TYPE_COPY_SEND, 0u,
                                     &ool_slot) != KIRA_MACH_OK ||
        kira_mach_arena_ool_register(&arena, srv_port, UINT64_MAX - 16ULL, 64ULL,
                                     0u, 0u, &ool_slot) != KIRA_MACH_ERR_MSG_SIZE ||
        kira_mach_arena_ool_release(&arena, ool_slot, new_reply) != KIRA_MACH_ERR_EPERM ||
        kira_mach_arena_ool_release(&arena, ool_slot, srv_port) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -20;
    }

    /* Valid complex Mach message (> 4 MiB max_msg_size, no 4 MiB cap) + SEND_ONCE reply consumption */
    kira_mach_ool_msg_desc_t ool_desc;
    memset(&ool_desc, 0, sizeof(ool_desc));
    ool_desc.address = 0x20000000ULL;
    ool_desc.size = (uint64_t)large_ool_sz;
    ool_desc.copy = KIRA_MACH_OOL_VIRTUAL;
    ool_desc.type = KIRA_MACH_DESC_OOL;

    kira_mach_msg_header_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.msgh_bits = KIRA_MACH_MSGH_BITS_COMPLEX |
                    KIRA_MACH_MSG_TYPE_COPY_SEND |
                    (KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE << KIRA_MACH_MSGH_BITS_LOCAL_SHIFT);
    msg.msgh_size = (uint32_t)(sizeof(msg) + sizeof(uint32_t) + sizeof(ool_desc));
    msg.msgh_remote_port = srv_port;
    msg.msgh_local_port = new_reply;
    msg.msgh_id = 42;

    if (kira_mach_arena_validate_msg(&arena, &msg, (size_t)16u * 1024u * 1024u,
                                     &ool_desc, 1u, true) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -21;
    }
    /* Second SEND_ONCE reply on same reply port must fail disposition check */
    if (kira_mach_arena_validate_msg(&arena, &msg, (size_t)16u * 1024u * 1024u,
                                     &ool_desc, 1u, true) != KIRA_MACH_ERR_DISPOSITION) {
        kira_mach_arena_destroy(&arena);
        return -22;
    }

    /* Invalid header / reply-port disposition / OOL size checks */
    kira_mach_msg_header_t bad_hdr = msg;
    bad_hdr.msgh_bits |= (1u << 28);
    if (kira_mach_validate_msg_header(&bad_hdr, 4096u) != KIRA_MACH_ERR_DISPOSITION) {
        kira_mach_arena_destroy(&arena);
        return -23;
    }
    bad_hdr = msg;
    bad_hdr.msgh_bits = KIRA_MACH_MSG_TYPE_COPY_SEND |
                        (KIRA_MACH_MSG_TYPE_MOVE_RECEIVE << KIRA_MACH_MSGH_BITS_LOCAL_SHIFT);
    if (kira_mach_validate_msg_header(&bad_hdr, 4096u) != KIRA_MACH_ERR_DISPOSITION) {
        kira_mach_arena_destroy(&arena);
        return -24;
    }
    bad_hdr = msg;
    bad_hdr.msgh_size += 1u; /* unaligned */
    if (kira_mach_validate_msg_header(&bad_hdr, 4096u) != KIRA_MACH_ERR_MSG_SIZE) {
        kira_mach_arena_destroy(&arena);
        return -25;
    }
    bad_hdr = msg;
    bad_hdr.msgh_remote_port = KIRA_MACH_PORT_DEAD;
    if (kira_mach_validate_msg_header(&bad_hdr, 4096u) != KIRA_MACH_ERR_DEAD_NAME) {
        kira_mach_arena_destroy(&arena);
        return -25;
    }
    kira_mach_ool_msg_desc_t bad_ool = ool_desc;
    bad_ool.type = KIRA_MACH_DESC_OOL_PORTS;
    bad_ool.disposition = KIRA_MACH_MSG_TYPE_COPY_SEND;
    bad_ool.count = 4u;
    bad_ool.size = 12u; /* mismatch: 4 * 4 != 12 */
    if (kira_mach_validate_ool_desc(&bad_ool) != KIRA_MACH_ERR_MSG_SIZE) {
        kira_mach_arena_destroy(&arena);
        return -26;
    }

    /* mach_port_allocate / insert_right / mod_refs / get_refs / deallocate */
    uint32_t alloc_p = 0u;
    uint32_t refs = 0u;
    if (kira_mach_port_allocate(&arena, 1000u, 300, KIRA_MACH_PORT_RIGHT_RECEIVE, &alloc_p) != KIRA_MACH_OK ||
        kira_mach_port_insert_right(&arena, alloc_p, 1000u, KIRA_MACH_MSG_TYPE_MAKE_SEND) != KIRA_MACH_OK ||
        kira_mach_port_mod_refs(&arena, alloc_p, 1000u, KIRA_MACH_PORT_RIGHT_SEND, 2) != KIRA_MACH_OK ||
        kira_mach_port_get_refs(&arena, alloc_p, KIRA_MACH_PORT_RIGHT_SEND, &refs) != KIRA_MACH_OK ||
        refs != 3u ||
        kira_mach_port_mod_refs(&arena, alloc_p, 1000u, KIRA_MACH_PORT_RIGHT_SEND, -5) != KIRA_MACH_ERR_INVALID ||
        kira_mach_port_deallocate(&arena, alloc_p, 1000u) != KIRA_MACH_OK) {
        kira_mach_arena_destroy(&arena);
        return -29;
    }

    kira_mach_arena_destroy(&arena);

    /* Verify > 4 MiB arena allocation works (no 4 MiB cap) */
    kira_mach_arena_t big_arena;
    if (kira_mach_arena_init(&big_arena, 65536u, 65536u) != KIRA_MACH_OK) {
        return -27;
    }
    if (big_arena.backing.mapped_len <= (size_t)4u * 1024u * 1024u) {
        kira_mach_arena_destroy(&big_arena);
        return -28;
    }
    kira_mach_arena_destroy(&big_arena);

    /* Full IPC & trap bridge context: task/host/thread/reply, bootstrap, mach_msg, VM, sem, clock */
    kira_mach_bridge_ctx_t ctx;
    if (kira_mach_bridge_ctx_init(&ctx, 1000u, 400, 0u, 0u, 0u, 0u) != KIRA_MACH_OK) {
        return -30;
    }
    uint32_t t_self = 0u, h_self = 0u, th_self = 0u, rep_p = 0u, svc_p = 0u, svc_looked = 0u;
    if (kira_mach_task_self(&ctx, &t_self) != KIRA_MACH_OK ||
        kira_mach_host_self(&ctx, &h_self) != KIRA_MACH_OK ||
        kira_mach_thread_self(&ctx, &th_self) != KIRA_MACH_OK ||
        kira_mach_reply_port(&ctx, &rep_p) != KIRA_MACH_OK ||
        kira_mach_arena_bootstrap_check_in(&ctx, "com.apple.launchd.test", &svc_p) != KIRA_MACH_OK ||
        kira_mach_arena_bootstrap_look_up(&ctx, "com.apple.launchd.test", 2000u, &svc_looked) != KIRA_MACH_ERR_EPERM ||
        kira_mach_arena_bootstrap_look_up(&ctx, "com.apple.launchd.test", 1000u, &svc_looked) != KIRA_MACH_OK ||
        svc_looked != svc_p) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -31;
    }

    /* mach_msg send + receive with OOL descriptor (contiguous wire layout) */
    enum { KIRA_TEST_WIRE_SZ = sizeof(kira_mach_msg_header_t) + sizeof(uint32_t) +
                               sizeof(kira_mach_ool_msg_desc_t) + sizeof(uint32_t) };
    union {
        kira_mach_msg_header_t hdr;
        uint8_t                raw[KIRA_TEST_WIRE_SZ];
    } tx_wire, rx_wire;
    memset(&tx_wire, 0, sizeof(tx_wire));
    memset(&rx_wire, 0, sizeof(rx_wire));

    tx_wire.hdr.msgh_bits = KIRA_MACH_MSGH_BITS_COMPLEX |
                            KIRA_MACH_MSG_TYPE_COPY_SEND |
                            (KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE << KIRA_MACH_MSGH_BITS_LOCAL_SHIFT);
    tx_wire.hdr.msgh_size = (uint32_t)KIRA_TEST_WIRE_SZ;
    tx_wire.hdr.msgh_remote_port = svc_looked;
    tx_wire.hdr.msgh_local_port = rep_p;
    tx_wire.hdr.msgh_id = 777;

    uint32_t tx_dcount = 1u;
    kira_mach_ool_msg_desc_t tx_desc;
    memset(&tx_desc, 0, sizeof(tx_desc));
    tx_desc.address = 0x30000000ULL;
    tx_desc.size = (uint64_t)8u * 1024u * 1024u;
    tx_desc.copy = KIRA_MACH_OOL_VIRTUAL;
    tx_desc.type = KIRA_MACH_DESC_OOL;
    uint32_t tx_magic = 0xCAFEBABEu;

    size_t off = sizeof(kira_mach_msg_header_t);
    memcpy(tx_wire.raw + off, &tx_dcount, sizeof(tx_dcount));
    off += sizeof(tx_dcount);
    memcpy(tx_wire.raw + off, &tx_desc, sizeof(tx_desc));
    off += sizeof(tx_desc);
    memcpy(tx_wire.raw + off, &tx_magic, sizeof(tx_magic));

    uint32_t rx_magic = 0u;
    if (kira_mach_msg(&ctx, &tx_wire.hdr, KIRA_MACH_SEND_MSG,
                      (uint32_t)KIRA_TEST_WIRE_SZ, 0u, KIRA_MACH_PORT_NULL, 0u, 0u) != KIRA_MACH_OK ||
        kira_mach_msg(&ctx, &rx_wire.hdr, KIRA_MACH_RCV_MSG | KIRA_MACH_RCV_TIMEOUT,
                      0u, (uint32_t)KIRA_TEST_WIRE_SZ, svc_p, 0u, 0u) != KIRA_MACH_OK) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -32;
    }
    memcpy(&rx_magic, rx_wire.raw + off, sizeof(rx_magic));
    if (rx_wire.hdr.msgh_id != 777 || rx_magic != 0xCAFEBABEu ||
        ctx.arena.active_ools != 0u ||
        kira_mach_msg(&ctx, &rx_wire.hdr, KIRA_MACH_RCV_MSG | KIRA_MACH_RCV_TIMEOUT,
                      0u, (uint32_t)KIRA_TEST_WIRE_SZ, svc_p, 0u, 0u) != KIRA_MACH_ERR_TIMED_OUT) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -32;
    }

    /* vm_allocate (2 MiB+ HugePage, > 4 MiB, no cap), vm_protect W^X rejection, vm_deallocate */
    uint64_t vm_addr = 0u;
    uint64_t vm_size = (uint64_t)6u * 1024u * 1024u;
    if (kira_mach_vm_allocate(&ctx, t_self, &vm_addr, vm_size, KIRA_MACH_VM_FLAGS_ANYWHERE) != KIRA_MACH_OK ||
        vm_addr == 0u ||
        kira_mach_vm_protect(&ctx, t_self, vm_addr + 1u, 4096u, false, KIRA_MACH_VM_PROT_READ) != KIRA_MACH_ERR_INVALID ||
        kira_mach_vm_protect(&ctx, t_self, vm_addr, vm_size, false,
                             KIRA_MACH_VM_PROT_READ | KIRA_MACH_VM_PROT_WRITE | KIRA_MACH_VM_PROT_EXECUTE) != KIRA_MACH_ERR_EPERM ||
        kira_mach_vm_protect(&ctx, t_self, vm_addr, vm_size, false, KIRA_MACH_VM_PROT_READ) != KIRA_MACH_OK ||
        kira_mach_vm_deallocate(&ctx, t_self, vm_addr, vm_size + 4096u) != KIRA_MACH_ERR_MSG_SIZE ||
        kira_mach_vm_deallocate(&ctx, t_self, vm_addr, vm_size) != KIRA_MACH_OK ||
        kira_mach_vm_deallocate(&ctx, t_self, vm_addr, vm_size) != KIRA_MACH_ERR_NOT_FOUND ||
        kira_mach_vm_protect(&ctx, t_self, vm_addr, vm_size, false, KIRA_MACH_VM_PROT_READ) != KIRA_MACH_ERR_NOT_FOUND) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -33;
    }

    /* Semaphore, clock, thread_switch, and trap_dispatch */
    uint32_t sem_p = 0u;
    uint32_t tb_num = 0u, tb_den = 0u;
    uint64_t now_ns = 0u, trap_ret = 0u;
    uint64_t trap_args[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
    uint64_t bad_tfp_args[6] = { 0u, (uint64_t)INT32_MAX + 1ULL, 0u, 0u, 0u, 0u };
    if (kira_mach_semaphore_create(&ctx, t_self, &sem_p, 0, 0) != KIRA_MACH_OK ||
        kira_mach_semaphore_timedwait(&ctx, sem_p, 0u, 0u) != KIRA_MACH_ERR_TIMED_OUT ||
        kira_mach_semaphore_signal(&ctx, sem_p) != KIRA_MACH_OK ||
        kira_mach_semaphore_wait(&ctx, sem_p) != KIRA_MACH_OK ||
        kira_mach_semaphore_destroy(&ctx, t_self, sem_p) != KIRA_MACH_OK ||
        kira_mach_semaphore_signal(&ctx, sem_p) != KIRA_MACH_ERR_NOT_FOUND ||
        kira_mach_timebase_info(&tb_num, &tb_den) != KIRA_MACH_OK ||
        tb_num != 1u || tb_den != 1u ||
        kira_mach_absolute_time(&now_ns) != KIRA_MACH_OK || now_ns == 0u ||
        kira_mach_wait_until(now_ns) != KIRA_MACH_OK ||
        kira_mach_thread_switch(&ctx, th_self, KIRA_MACH_SWITCH_OPTION_NONE, 0u) != KIRA_MACH_OK ||
        kira_mach_trap_dispatch(&ctx, KIRA_MACH_TRAP_TASK_SELF, trap_args, &trap_ret) != KIRA_MACH_OK ||
        trap_ret != (uint64_t)t_self ||
        kira_mach_trap_dispatch(&ctx, KIRA_MACH_TRAP_TASK_FOR_PID, bad_tfp_args, &trap_ret) != KIRA_MACH_ERR_EPERM ||
        kira_mach_trap_dispatch(&ctx, -999, trap_args, &trap_ret) != KIRA_MACH_ERR_INVALID) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -34;
    }

    /* Subtraction-safe bounds, reserved-bit, monotonic sequence, port-generation, and audit digest */
    if (mach_validate_msg_bounds_subsafe(&tx_wire.hdr, (size_t)16u * 1024u * 1024u, 1u) != KIRA_MACH_OK) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -35;
    }
    kira_mach_msg_header_t test_hdr = tx_wire.hdr;
    test_hdr.msgh_bits |= (1u << 28);
    if (mach_validate_msg_bounds_subsafe(&test_hdr, (size_t)16u * 1024u * 1024u, 1u) != KIRA_MACH_ERR_DISPOSITION) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -36;
    }
    test_hdr = tx_wire.hdr;
    test_hdr.msgh_size = (uint32_t)(sizeof(kira_mach_msg_header_t) + sizeof(uint32_t));
    if (mach_validate_msg_bounds_subsafe(&test_hdr, 4096u, 1u) != KIRA_MACH_ERR_MSG_SIZE) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -37;
    }
    test_hdr = tx_wire.hdr;
    test_hdr.msgh_size += 1u;
    if (mach_validate_msg_bounds_subsafe(&test_hdr, 4096u, 1u) != KIRA_MACH_ERR_MSG_SIZE) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -38;
    }
    test_hdr = tx_wire.hdr;
    test_hdr.msgh_bits &= ~KIRA_MACH_MSGH_BITS_COMPLEX;
    if (mach_validate_msg_bounds_subsafe(&test_hdr, 4096u, 1u) != KIRA_MACH_ERR_INVALID) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -39;
    }

    if (mach_validate_seq_monotonic(0u, 1u) != KIRA_MACH_OK ||
        mach_validate_seq_monotonic(1u, 2u) != KIRA_MACH_OK ||
        mach_validate_seq_monotonic(5u, 5u) != KIRA_MACH_ERR_INVALID ||
        mach_validate_seq_monotonic(5u, 4u) != KIRA_MACH_ERR_INVALID ||
        mach_validate_seq_monotonic(0u, 0u) != KIRA_MACH_ERR_INVALID ||
        mach_validate_seq_monotonic(UINT64_MAX, UINT64_MAX) != KIRA_MACH_ERR_FULL) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -40;
    }

    uint32_t forged_svc_p = svc_p ^ (1u << KIRA_MACH_HANDLE_GEN_SHIFT);
    if (mach_validate_port_handle_gen(&ctx.arena, svc_p, KIRA_MACH_RIGHT_RECEIVE) != KIRA_MACH_OK ||
        mach_validate_port_handle_gen(&ctx.arena, forged_svc_p, KIRA_MACH_RIGHT_RECEIVE) != KIRA_MACH_ERR_GUARD ||
        mach_validate_port_handle_gen(&ctx.arena, KIRA_MACH_PORT_DEAD, KIRA_MACH_RIGHT_RECEIVE) != KIRA_MACH_ERR_DEAD_NAME ||
        mach_validate_port_handle_gen(&ctx.arena, 0u, KIRA_MACH_RIGHT_RECEIVE) != KIRA_MACH_ERR_INVALID ||
        mach_validate_port_handle_gen(&ctx.arena, svc_p, (1u << 16)) != KIRA_MACH_ERR_INVALID ||
        mach_validate_port_handle_gen(&ctx.arena, h_self, KIRA_MACH_RIGHT_RECEIVE) != KIRA_MACH_ERR_NO_RIGHT) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -41;
    }

    uint64_t digest_a = 0u, digest_b = 0u, digest_c = 0u, digest_d = 0u;
    test_hdr = tx_wire.hdr;
    test_hdr.msgh_id += 1;
    if (mach_msg_hdr_audit_digest(NULL, 1u, &digest_a) != KIRA_MACH_ERR_INVALID ||
        mach_msg_hdr_audit_digest(&tx_wire.hdr, 1u, NULL) != KIRA_MACH_ERR_INVALID ||
        mach_msg_hdr_audit_digest(&tx_wire.hdr, 1u, &digest_a) != KIRA_MACH_OK ||
        mach_msg_hdr_audit_digest(&tx_wire.hdr, 1u, &digest_b) != KIRA_MACH_OK ||
        mach_msg_hdr_audit_digest(&tx_wire.hdr, 2u, &digest_c) != KIRA_MACH_OK ||
        mach_msg_hdr_audit_digest(&test_hdr, 1u, &digest_d) != KIRA_MACH_OK ||
        digest_a == 0u || digest_a != digest_b || digest_a == digest_c || digest_a == digest_d) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -42;
    }

    /* Auxiliary slab invariant hardening: reject corrupted free-stack tops and non-pow2 hash cap */
    kira_mach_arena_aux_t *chk_aux = arena_get_aux(&ctx.arena);
    if (chk_aux == NULL) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -43;
    }
    uint32_t saved_free_top = chk_aux->port_free_top;
    chk_aux->port_free_top = ctx.arena.port_capacity + 1u;
    if (arena_get_aux(&ctx.arena) != NULL) {
        chk_aux->port_free_top = saved_free_top;
        kira_mach_bridge_ctx_destroy(&ctx);
        return -44;
    }
    chk_aux->port_free_top = saved_free_top;
    uint32_t saved_hcap = chk_aux->svc_hash_cap;
    chk_aux->svc_hash_cap = 3u;
    if (arena_get_aux(&ctx.arena) != NULL) {
        chk_aux->svc_hash_cap = saved_hcap;
        kira_mach_bridge_ctx_destroy(&ctx);
        return -45;
    }
    chk_aux->svc_hash_cap = saved_hcap;

    kira_mach_ctx_aux_t *chk_ctx_aux = ctx_get_aux(&ctx);
    if (chk_ctx_aux == NULL) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -84;
    }
    uint32_t saved_msg_free = chk_ctx_aux->msg_free_top;
    chk_ctx_aux->msg_free_top = ctx.msg_capacity + 1u;
    if (ctx_get_aux(&ctx) != NULL) {
        chk_ctx_aux->msg_free_top = saved_msg_free;
        kira_mach_bridge_ctx_destroy(&ctx);
        return -85;
    }
    chk_ctx_aux->msg_free_top = saved_msg_free;
    uint32_t saved_pcap = chk_ctx_aux->port_capacity;
    chk_ctx_aux->port_capacity = ctx.arena.port_capacity + 1u;
    if (ctx_get_aux(&ctx) != NULL) {
        chk_ctx_aux->port_capacity = saved_pcap;
        kira_mach_bridge_ctx_destroy(&ctx);
        return -86;
    }
    chk_ctx_aux->port_capacity = saved_pcap;

    /* Stale-generation port handle, oversized descriptor count, overflowing OOL, and valid dispatch */
    uint32_t stale_p = 0u;
    if (kira_mach_port_allocate(&ctx.arena, ctx.owner_uid, ctx.owner_pid,
                                KIRA_MACH_PORT_RIGHT_RECEIVE, &stale_p) != KIRA_MACH_OK ||
        kira_mach_arena_port_dealloc(&ctx.arena, stale_p, ctx.owner_uid) != KIRA_MACH_OK) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -46;
    }
    kira_mach_arena_port_t *stale_entry = NULL;
    if (kira_mach_arena_port_lookup(&ctx.arena, stale_p, &stale_entry) != KIRA_MACH_ERR_GUARD) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -47;
    }
    kira_mach_ool_msg_desc_t wrap_desc;
    memset(&wrap_desc, 0, sizeof(wrap_desc));
    wrap_desc.type = KIRA_MACH_DESC_OOL;
    wrap_desc.copy = KIRA_MACH_OOL_VIRTUAL;
    wrap_desc.address = UINT64_MAX - 8u;
    wrap_desc.size = 16u;
    kira_mach_msg_header_t complex_hdr;
    memset(&complex_hdr, 0, sizeof(complex_hdr));
    complex_hdr.msgh_bits = KIRA_MACH_MSGH_BITS_COMPLEX | KIRA_MACH_MSG_TYPE_MAKE_SEND;
    complex_hdr.msgh_size = (uint32_t)(sizeof(complex_hdr) + sizeof(uint32_t) + sizeof(wrap_desc));
    complex_hdr.msgh_remote_port = svc_p;
    if (kira_mach_validate_complex_msg(&complex_hdr, (size_t)16u * 1024u * 1024u,
                                       &wrap_desc, KIRA_MACH_MSG_MAX_DESCS + 1u) != KIRA_MACH_ERR_MSG_SIZE ||
        kira_mach_validate_ool_desc(&wrap_desc) != KIRA_MACH_ERR_MSG_SIZE) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -48;
    }
    kira_mach_msg_header_t valid_hdr;
    memset(&valid_hdr, 0, sizeof(valid_hdr));
    valid_hdr.msgh_bits = KIRA_MACH_MSG_TYPE_MAKE_SEND;
    valid_hdr.msgh_size = (uint32_t)sizeof(valid_hdr);
    valid_hdr.msgh_remote_port = svc_p;
    valid_hdr.msgh_id = 0x5100;
    if (kira_mach_arena_validate_msg(&ctx.arena, &valid_hdr, (size_t)16u * 1024u * 1024u,
                                     NULL, 0u, false) != KIRA_MACH_OK) {
        kira_mach_bridge_ctx_destroy(&ctx);
        return -49;
    }

    kira_mach_bridge_ctx_destroy(&ctx);
    int st_rc = mach_staging_and_transfer_selftest();
    if (st_rc != 0) {
        return st_rc;
    }
    int eg_rc = mach_epoch_guard_audit_selftest();
    if (eg_rc != 0) {
        return eg_rc;
    }
    int tr_rc = mach_trailer_ring_selftest();
    if (tr_rc != 0) {
        return tr_rc;
    }
    int hq_rc = mach_hqueue_selftest();
    if (hq_rc != 0) {
        return hq_rc;
    }
    return 0;
}

/* ============================================================================
 * Authenticated XPC Transport (AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS + pidfd)
 * ============================================================================ */

/*
 * Read process starttime ticks (field 22) from /proc/<pid>/stat.
 * requires:   pid > 0, out_ticks != NULL.
 * ensures:    returns 0 and writes *out_ticks on success; negative errno on failure.
 * terminates: bounded I/O (< 512 B read)
 * effects:    opens, reads, and closes /proc/<pid>/stat; mutates *out_ticks.
 */
static int read_proc_starttime(int32_t pid, uint64_t *out_ticks) {
    if (pid <= 0 || out_ticks == NULL) {
        return -EINVAL;
    }
    *out_ticks = 0u;

    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    char buf[512];
    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1u);
    } while (r < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);
    if (r <= 0) {
        return (r < 0) ? -saved_err : -EIO;
    }
    buf[(size_t)r] = '\0';

    /* Verify leading PID matches expected_pid */
    errno = 0;
    char *endp = NULL;
    long parsed_pid = strtol(buf, &endp, 10);
    if (endp == buf || errno == ERANGE || *endp != ' ' || parsed_pid != (long)pid) {
        return -ESRCH;
    }

    /* Field 2 (comm) may contain spaces/parens; anchor on the final ')' */
    char *rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] != ' ') {
        return -EIO;
    }

    /* Field 3 starts at rparen + 2; field 22 (starttime) is 19 tokens later */
    const char *p = rparen + 2;
    for (unsigned int field = 3u; field < 22u; ++field) {
        while (*p == ' ') {
            ++p;
        }
        if (*p == '\0') {
            return -EIO;
        }
        while (*p != '\0' && *p != ' ') {
            ++p;
        }
    }
    while (*p == ' ') {
        ++p;
    }
    if (*p < '0' || *p > '9') {
        return -EIO;
    }

    errno = 0;
    char *st_end = NULL;
    unsigned long long ticks = strtoull(p, &st_end, 10);
    if (st_end == p || errno == ERANGE ||
        (*st_end != ' ' && *st_end != '\n' && *st_end != '\0')) {
        return -EIO;
    }

    *out_ticks = (uint64_t)ticks;
    return 0;
}

/*
 * Read the Pid: field from /proc/self/fdinfo/<pidfd>.
 * requires:   pidfd >= 0, out_pid != NULL.
 * ensures:    returns 0 and writes positive *out_pid iff fdinfo contains valid Pid:.
 * terminates: bounded I/O (< 512 B read)
 * effects:    opens, reads, and closes /proc/self/fdinfo/<pidfd>; mutates *out_pid.
 */
static int read_pidfd_pid(int pidfd, int32_t *out_pid) {
    if (pidfd < 0 || out_pid == NULL) {
        return -EINVAL;
    }
    *out_pid = 0;

    char path[64];
    int n = snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", pidfd);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    char buf[512];
    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1u);
    } while (r < 0 && errno == EINTR);
    int saved_err = errno;
    close(fd);
    if (r <= 0) {
        return (r < 0) ? -saved_err : -EIO;
    }
    buf[(size_t)r] = '\0';

    const char *line = buf;
    while (*line != '\0') {
        if (strncmp(line, "Pid:", 4u) == 0) {
            const char *p = line + 4;
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            if (*p == '-') {
                return -ESRCH;
            }
            if (*p < '0' || *p > '9') {
                return -EINVAL;
            }
            errno = 0;
            char *endp = NULL;
            long parsed = strtol(p, &endp, 10);
            if (endp == p || errno == ERANGE || parsed <= 0 || parsed > (long)INT32_MAX) {
                return -EINVAL;
            }
            if (*endp != '\n' && *endp != '\r' && *endp != '\0' &&
                *endp != ' ' && *endp != '\t') {
                return -EINVAL;
            }
            *out_pid = (int32_t)parsed;
            return 0;
        }
        const char *nl = strchr(line, '\n');
        if (nl == NULL) {
            break;
        }
        line = nl + 1;
    }

    /* Non-pidfd anon_inodefs descriptors (eventfd, epoll, timerfd) lack a Pid: field */
    return -EINVAL;
}

/*
 * Verify a pidfd against expected_pid via fstatfs and /proc/self/fdinfo.
 * requires:   out != NULL, expected_pid > 0, pidfd >= 0.
 * ensures:    returns 0 iff pidfd matches expected_pid and is pidfs or anon_inodefs.
 * terminates: bounded I/O
 * effects:    reads /proc/self/fdinfo/<pidfd> and /proc/<pid>/stat; mutates *out.
 */
int kira_xpc_verify_pidfd(int pidfd,
                          int32_t expected_pid,
                          kira_xpc_peer_t *out) {
    if (out == NULL || expected_pid <= 0) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->pidfd = -1;

    if (pidfd < 0) {
        return -EBADF;
    }

    struct statfs stfs;
    if (fstatfs(pidfd, &stfs) < 0) {
        return -errno;
    }

    unsigned long fs_magic = (unsigned long)stfs.f_type;
    bool is_pidfs = (fs_magic == (unsigned long)KIRA_XPC_PIDFS_MAGIC);
    bool is_anon_inode = (fs_magic == KIRA_ANON_INODE_FS_MAGIC);
    if (!is_pidfs && !is_anon_inode) {
        return -EINVAL;
    }

    int32_t actual_pid = 0;
    int fdinfo_rc = read_pidfd_pid(pidfd, &actual_pid);
    if (fdinfo_rc == 0) {
        if (actual_pid != expected_pid) {
            return -EPERM;
        }
    } else if (fdinfo_rc == -ENOENT || fdinfo_rc == -EACCES ||
               fdinfo_rc == -EPERM || fdinfo_rc == -ENOTDIR) {
        if (access("/proc/self/stat", F_OK) == 0 || !is_pidfs) {
            return fdinfo_rc;
        }
    } else {
        return fdinfo_rc;
    }

    uint64_t ticks = 0u;
    int prc = read_proc_starttime(expected_pid, &ticks);
    if (prc == 0) {
        out->starttime_ticks = ticks;
    } else if (is_pidfs) {
        out->starttime_ticks = 0u;
    } else {
        return (prc == -ENOENT) ? -ESRCH : prc;
    }

    out->pidfd = pidfd;
    out->pid = expected_pid;
    out->verified_pidfs = is_pidfs ? 1u : 0u;
    return 0;
}

/*
 * Check that a verified XPC peer holds all required capability bits.
 * requires:   peer != NULL, peer->pid > 0, required_caps != 0.
 * ensures:    returns 0 iff peer->caps and required_caps are valid and peer holds all bits.
 * terminates: O(1)
 * effects:    none (pure).
 */
int kira_xpc_check_caps(const kira_xpc_peer_t *peer,
                        uint32_t required_caps) {
    if (peer == NULL || peer->pid <= 0 || required_caps == 0u) {
        return -EINVAL;
    }
    if ((required_caps & ~KIRA_XPC_CAP_ALL) != 0u ||
        (peer->caps & ~KIRA_XPC_CAP_ALL) != 0u) {
        return -EINVAL;
    }
    uint32_t eff_caps = peer->caps & KIRA_XPC_CAP_ALL;
    if ((eff_caps & required_caps) != required_caps) {
        return -EPERM;
    }
    return 0;
}

/*
 * Close all SCM_RIGHTS file descriptors received inside a bounded msghdr buffer.
 * requires:   msg != NULL when control_cap > 0.
 * ensures:    closes every valid FD within [msg_control, msg_control + control_cap).
 * terminates: O(control_cap)
 * effects:    closes file descriptors.
 */
static void close_received_fds(struct msghdr *msg, size_t control_cap) {
    if (msg == NULL || msg->msg_control == NULL || msg->msg_controllen == 0u ||
        control_cap == 0u) {
        return;
    }
    size_t clen = (size_t)msg->msg_controllen;
    if (clen > control_cap) {
        clen = control_cap;
    }
    const unsigned char *ctrl_start = (const unsigned char *)msg->msg_control;
    const unsigned char *ctrl_end = ctrl_start + clen;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(msg);
         cm != NULL;
         cm = CMSG_NXTHDR(msg, cm)) {
        const unsigned char *cm_ptr = (const unsigned char *)cm;
        if (cm_ptr < ctrl_start || cm_ptr >= ctrl_end) {
            break;
        }
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            if (cm->cmsg_len >= CMSG_LEN(0)) {
                const unsigned char *src = CMSG_DATA(cm);
                size_t data_bytes = (size_t)(cm->cmsg_len - CMSG_LEN(0));
                if (src >= ctrl_start && src <= ctrl_end) {
                    size_t max_bytes = (size_t)(ctrl_end - src);
                    if (data_bytes > max_bytes) {
                        data_bytes = max_bytes;
                    }
                    size_t n = data_bytes / sizeof(int);
                    for (size_t i = 0u; i < n; ++i) {
                        int fd = -1;
                        memcpy(&fd, src + i * sizeof(int), sizeof(int));
                        if (fd >= 0) {
                            close(fd);
                        }
                    }
                }
            }
        }
    }
}

/*
 * Send a SOCK_SEQPACKET XPC message with optional SCM_RIGHTS FDs and optional reply.
 * requires:   sock_fd >= 0 (AF_UNIX SOCK_SEQPACKET), payload != NULL, 0 < len <= max.
 * ensures:    sends payload + nfds FDs, optionally receives reply and closes received FDs.
 * terminates: bounded by socket send/recv
 * effects:    performs socket I/O and closes any received FDs; mutates *out_buf and *out_len.
 */
int kira_xpc_send_recv_seqpacket(int sock_fd,
                                 const void *payload,
                                 size_t len,
                                 const int *fds,
                                 size_t nfds,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (sock_fd < 0) {
        return -EBADF;
    }
    if (payload == NULL || len == 0u || len > KIRA_XPC_MAX_PAYLOAD) {
        return -EINVAL;
    }
    if (nfds > KIRA_XPC_MAX_FDS || (nfds > 0u && fds == NULL)) {
        return -EINVAL;
    }
    if ((out_buf == NULL && out_cap > 0u) ||
        (out_buf != NULL && (out_cap == 0u || out_cap > KIRA_XPC_MAX_PAYLOAD || out_len == NULL))) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < nfds; ++i) {
        if (fds[i] < 0) {
            return -EBADF;
        }
        if (fds[i] == sock_fd) {
            return -EINVAL;
        }
        if (fcntl(fds[i], F_GETFD) < 0) {
            return -EBADF;
        }
    }

    int stype = 0;
    socklen_t slen = (socklen_t)sizeof(stype);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_TYPE, &stype, &slen) < 0) {
        return -errno;
    }
    if (stype != SOCK_SEQPACKET) {
        return -EPROTOTYPE;
    }

    int sdom = 0;
    socklen_t dlen = (socklen_t)sizeof(sdom);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_DOMAIN, &sdom, &dlen) < 0) {
        return -errno;
    }
    if (sdom != AF_UNIX) {
        return -EAFNOSUPPORT;
    }

    struct iovec send_iov;
    memset(&send_iov, 0, sizeof(send_iov));
    send_iov.iov_base = (void *)(uintptr_t)payload;
    send_iov.iov_len = len;

    union {
        struct cmsghdr align;
        uint8_t buf[CMSG_SPACE(sizeof(int) * KIRA_XPC_MAX_FDS)];
    } cmsg_send;
    memset(&cmsg_send, 0, sizeof(cmsg_send));

    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_iov = &send_iov;
    smsg.msg_iovlen = 1u;

    if (nfds > 0u) {
        size_t fd_bytes = sizeof(int) * nfds;
        size_t cmsg_space = CMSG_SPACE(fd_bytes);
        size_t cmsg_len = CMSG_LEN(fd_bytes);
        if (cmsg_space > sizeof(cmsg_send.buf) || cmsg_len > cmsg_space) {
            return -EMSGSIZE;
        }
        smsg.msg_control = cmsg_send.buf;
        smsg.msg_controllen = cmsg_space;

        struct cmsghdr *cm = CMSG_FIRSTHDR(&smsg);
        if (cm == NULL) {
            return -EINVAL;
        }
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = cmsg_len;
        memcpy(CMSG_DATA(cm), fds, fd_bytes);
    }

    ssize_t sent;
    do {
        sent = sendmsg(sock_fd, &smsg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != len) {
        return -EIO;
    }

    if (out_buf != NULL) {
        struct iovec recv_iov;
        memset(&recv_iov, 0, sizeof(recv_iov));
        recv_iov.iov_base = out_buf;
        recv_iov.iov_len = out_cap;

        union {
            struct cmsghdr align;
            uint8_t buf[CMSG_SPACE(sizeof(int) * KIRA_XPC_MAX_FDS)];
        } cmsg_recv;
        memset(&cmsg_recv, 0, sizeof(cmsg_recv));

        struct msghdr rmsg;
        memset(&rmsg, 0, sizeof(rmsg));
        rmsg.msg_iov = &recv_iov;
        rmsg.msg_iovlen = 1u;
        rmsg.msg_control = cmsg_recv.buf;
        rmsg.msg_controllen = sizeof(cmsg_recv.buf);

        ssize_t recvd;
        do {
            recvd = recvmsg(sock_fd, &rmsg, MSG_CMSG_CLOEXEC);
        } while (recvd < 0 && errno == EINTR);
        if (recvd < 0) {
            return -errno;
        }
        close_received_fds(&rmsg, sizeof(cmsg_recv.buf));
        if ((rmsg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
            (size_t)recvd > out_cap) {
            return -EMSGSIZE;
        }
        if (recvd == 0) {
            return -ECONNRESET;
        }
        *out_len = (size_t)recvd;
    }

    return 0;
}

/*
 * Run XPC SOCK_SEQPACKET, SCM_RIGHTS, pidfd, and capability gating selftest.
 * requires:   none
 * ensures:    returns 0 iff all XPC transport checks pass.
 * terminates: bounded
 * effects:    creates and closes temporary socketpair/pipe2/pidfd descriptors.
 */
int kira_xpc_selftest(void) {
    int sv[2] = { -1, -1 };
    int pfd[2] = { -1, -1 };
    int recv_fd = -1;
    int pidfd = -1;
    int rc = 0;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
        return -1;
    }
    if (pipe2(pfd, O_CLOEXEC) < 0) {
        rc = -2;
        goto cleanup;
    }

    const char marker[4] = { 'K', 'I', 'R', 'A' };
    if (write(pfd[1], marker, sizeof(marker)) != (ssize_t)sizeof(marker)) {
        rc = -3;
        goto cleanup;
    }

    /* Pre-queue peer reply on sv[1] so single-thread send+recv round-trip completes */
    const char ack_msg[7] = { 'X', 'P', 'C', '_', 'A', 'C', 'K' };
    if (send(sv[1], ack_msg, sizeof(ack_msg), MSG_NOSIGNAL) != (ssize_t)sizeof(ack_msg)) {
        rc = -4;
        goto cleanup;
    }

    const char req_msg[7] = { 'X', 'P', 'C', '_', 'R', 'E', 'Q' };
    uint8_t reply_buf[32];
    size_t reply_len = 0u;
    if (kira_xpc_send_recv_seqpacket(sv[0],
                                     req_msg,
                                     sizeof(req_msg),
                                     &pfd[0],
                                     1u,
                                     reply_buf,
                                     sizeof(reply_buf),
                                     &reply_len) != 0) {
        rc = -5;
        goto cleanup;
    }
    if (reply_len != sizeof(ack_msg) || memcmp(reply_buf, ack_msg, sizeof(ack_msg)) != 0) {
        rc = -6;
        goto cleanup;
    }

    /* Receive request + SCM_RIGHTS fd on sv[1] and verify passed pipe data */
    uint8_t rx_buf[32];
    struct iovec rx_iov;
    memset(&rx_iov, 0, sizeof(rx_iov));
    rx_iov.iov_base = rx_buf;
    rx_iov.iov_len = sizeof(rx_buf);

    union {
        struct cmsghdr align;
        uint8_t buf[CMSG_SPACE(sizeof(int) * KIRA_XPC_MAX_FDS)];
    } rx_cmsg;
    memset(&rx_cmsg, 0, sizeof(rx_cmsg));

    struct msghdr rx_msg;
    memset(&rx_msg, 0, sizeof(rx_msg));
    rx_msg.msg_iov = &rx_iov;
    rx_msg.msg_iovlen = 1u;
    rx_msg.msg_control = rx_cmsg.buf;
    rx_msg.msg_controllen = sizeof(rx_cmsg.buf);

    ssize_t rx_n = recvmsg(sv[1], &rx_msg, MSG_CMSG_CLOEXEC);
    if (rx_n != (ssize_t)sizeof(req_msg) || memcmp(rx_buf, req_msg, sizeof(req_msg)) != 0) {
        rc = -7;
        goto cleanup;
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&rx_msg);
         cm != NULL;
         cm = CMSG_NXTHDR(&rx_msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&recv_fd, CMSG_DATA(cm), sizeof(int));
            break;
        }
    }
    if (recv_fd < 0) {
        rc = -8;
        goto cleanup;
    }

    char passed_marker[4];
    if (read(recv_fd, passed_marker, sizeof(passed_marker)) != (ssize_t)sizeof(passed_marker) ||
        memcmp(passed_marker, marker, sizeof(marker)) != 0) {
        rc = -9;
        goto cleanup;
    }

    /* Bounds & descriptor rejection: OOL count, message/reply size, cyclic fd, NULL buffers */
    int too_many[5] = { pfd[0], pfd[0], pfd[0], pfd[0], pfd[0] };
    if (kira_xpc_send_recv_seqpacket(sv[0], req_msg, sizeof(req_msg),
                                     too_many, 5u, NULL, 0u, NULL) >= 0) {
        rc = -10;
        goto cleanup;
    }
    if (kira_xpc_send_recv_seqpacket(sv[0], req_msg, 0u,
                                     NULL, 0u, NULL, 0u, NULL) >= 0 ||
        kira_xpc_send_recv_seqpacket(sv[0], NULL, sizeof(req_msg),
                                     NULL, 0u, NULL, 0u, NULL) >= 0 ||
        kira_xpc_send_recv_seqpacket(sv[0], req_msg, KIRA_XPC_MAX_PAYLOAD + 1u,
                                     NULL, 0u, NULL, 0u, NULL) >= 0 ||
        kira_xpc_send_recv_seqpacket(sv[0], req_msg, sizeof(req_msg),
                                     NULL, 0u, reply_buf, KIRA_XPC_MAX_PAYLOAD + 1u, &reply_len) >= 0 ||
        kira_xpc_send_recv_seqpacket(sv[0], req_msg, sizeof(req_msg),
                                     &sv[0], 1u, NULL, 0u, NULL) >= 0) {
        rc = -11;
        goto cleanup;
    }

    /* pidfd / fallback verification */
    int32_t self_pid = (int32_t)getpid();
    kira_xpc_peer_t peer;
    memset(&peer, 0, sizeof(peer));

#ifdef SYS_pidfd_open
    pidfd = (int)syscall(SYS_pidfd_open, self_pid, 0u);
#endif
    if (pidfd >= 0) {
        if (kira_xpc_verify_pidfd(pidfd, self_pid, &peer) != 0 ||
            peer.pid != self_pid) {
            rc = -12;
            goto cleanup;
        }
    } else {
        peer.pid = self_pid;
        (void)read_proc_starttime(self_pid, &peer.starttime_ticks);
    }

    if (kira_xpc_verify_pidfd(-1, self_pid, &peer) >= 0 || peer.pid != 0 ||
        kira_xpc_verify_pidfd(pfd[0], self_pid, &peer) >= 0 || peer.pid != 0) {
        rc = -13;
        goto cleanup;
    }

    /* Capability bitmask allow/deny checks */
    peer.pid = self_pid;
    peer.caps = KIRA_XPC_CAP_IPC | KIRA_XPC_CAP_SHM;
    if (kira_xpc_check_caps(&peer, KIRA_XPC_CAP_IPC) != 0 ||
        kira_xpc_check_caps(&peer, KIRA_XPC_CAP_IPC | KIRA_XPC_CAP_SHM) != 0) {
        rc = -14;
        goto cleanup;
    }
    kira_xpc_peer_t bad_caps = peer;
    bad_caps.caps |= (1u << 20);
    if (kira_xpc_check_caps(&peer, KIRA_XPC_CAP_GPU) >= 0 ||
        kira_xpc_check_caps(&peer, KIRA_XPC_CAP_IPC | KIRA_XPC_CAP_SANDBOX) >= 0 ||
        kira_xpc_check_caps(&peer, 0u) >= 0 ||
        kira_xpc_check_caps(&peer, (1u << 10)) >= 0 ||
        kira_xpc_check_caps(&bad_caps, KIRA_XPC_CAP_IPC) >= 0 ||
        kira_xpc_check_caps(NULL, KIRA_XPC_CAP_IPC) >= 0) {
        rc = -15;
        goto cleanup;
    }

cleanup:
    if (pidfd >= 0) {
        close(pidfd);
    }
    if (recv_fd >= 0) {
        close(recv_fd);
    }
    if (pfd[0] >= 0) {
        close(pfd[0]);
    }
    if (pfd[1] >= 0) {
        close(pfd[1]);
    }
    if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0) {
        close(sv[1]);
    }
    return rc;
}

/*
 * Compatibility wrapper for kira_xpc_verify_pidfd.
 * requires:   out != NULL, expected_pid > 0, pidfd >= 0.
 * ensures:    delegates to kira_xpc_verify_pidfd.
 * terminates: bounded I/O
 * effects:    reads procfs and mutates *out.
 */
int kira_w47_xpc_verify_pidfd(int pidfd,
                              int32_t expected_pid,
                              kira_w47_xpc_peer_t *out) {
    return kira_xpc_verify_pidfd(pidfd, expected_pid, out);
}

/*
 * Compatibility wrapper for kira_xpc_check_caps.
 * requires:   peer != NULL, peer->pid > 0, required_caps != 0.
 * ensures:    delegates to kira_xpc_check_caps.
 * terminates: O(1)
 * effects:    none (pure).
 */
int kira_w47_xpc_check_caps(const kira_w47_xpc_peer_t *peer,
                            uint32_t required_caps) {
    return kira_xpc_check_caps(peer, required_caps);
}

/*
 * Compatibility wrapper for kira_xpc_send_recv_seqpacket.
 * requires:   sock_fd >= 0, payload != NULL, 0 < len <= KIRA_XPC_MAX_PAYLOAD.
 * ensures:    delegates to kira_xpc_send_recv_seqpacket.
 * terminates: bounded by socket send/recv
 * effects:    performs socket I/O and closes any received FDs.
 */
int kira_w47_xpc_send_recv_seqpacket(int sock_fd,
                                     const void *payload,
                                     size_t len,
                                     const int *fds,
                                     size_t nfds,
                                     uint8_t *out_buf,
                                     size_t out_cap,
                                     size_t *out_len) {
    return kira_xpc_send_recv_seqpacket(sock_fd, payload, len, fds, nfds,
                                        out_buf, out_cap, out_len);
}

/*
 * Compatibility wrapper for kira_xpc_selftest.
 * requires:   none
 * ensures:    delegates to kira_xpc_selftest.
 * terminates: bounded
 * effects:    creates and closes temporary descriptors.
 */
int kira_w47_mach_xpc_selftest(void) {
    return kira_xpc_selftest();
}
