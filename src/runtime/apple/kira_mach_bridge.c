/*
 * KiraOS Apple Runtime — Mach Port Bridge, HugePage Arena & XPC Transport
 *
 * Implements:
 * - Clean-room Mach port table, bootstrap check-in/lookup, fail-closed
 *   task_for_pid(), and POSIX signal-to-Mach exception translation.
 * - 2 MiB MADV_HUGEPAGE-backed Mach port and OOL-descriptor arenas (no 4 MiB cap)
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

#define KIRA_MACH_PORT_MIN       0x100u
#define KIRA_MACH_PORT_MAX       (UINT32_MAX - 1u)
#define KIRA_MACH_TASK_SELF_PORT 0x10u
#define KIRA_MACH_RIGHTS_ALL                                                   \
    (KIRA_MACH_RIGHT_RECEIVE | KIRA_MACH_RIGHT_SEND |                          \
     KIRA_MACH_RIGHT_SEND_ONCE)

#define KIRA_ANON_INODE_FS_MAGIC 0x09041934UL
#define KIRA_XPC_MAX_PAYLOAD     65536u
#define KIRA_XPC_CAP_ALL                                                       \
    (KIRA_XPC_CAP_IPC | KIRA_XPC_CAP_SHM | KIRA_XPC_CAP_GPU |                  \
     KIRA_XPC_CAP_SANDBOX)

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
    if ((p->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u ||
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
 * ensures:    returns KIRA_MACH_OK iff entry->rights_mask and refcounts permit disp.
 * terminates: O(1)
 * effects:    none (read-only).
 */
static kira_mach_err_t check_port_disp_rights(const kira_mach_arena_port_t *entry,
                                              uint32_t disp) {
    if (entry == NULL || !entry->active) {
        return KIRA_MACH_ERR_NOT_FOUND;
    }
    if ((entry->rights_mask & ~KIRA_MACH_RIGHTS_ALL) != 0u) {
        return KIRA_MACH_ERR_NO_RIGHT;
    }
    switch (disp) {
    case KIRA_MACH_MSG_TYPE_MAKE_SEND:
    case KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE:
        return ((entry->rights_mask & KIRA_MACH_RIGHT_RECEIVE) != 0u)
                   ? KIRA_MACH_OK
                   : KIRA_MACH_ERR_NO_RIGHT;
    case KIRA_MACH_MSG_TYPE_COPY_SEND:
    case KIRA_MACH_MSG_TYPE_MOVE_SEND:
        return ((entry->rights_mask & KIRA_MACH_RIGHT_SEND) != 0u &&
                entry->send_refs > 0u)
                   ? KIRA_MACH_OK
                   : KIRA_MACH_ERR_NO_RIGHT;
    case KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE:
        return ((entry->rights_mask & KIRA_MACH_RIGHT_SEND_ONCE) != 0u)
                   ? KIRA_MACH_OK
                   : KIRA_MACH_ERR_NO_RIGHT;
    default:
        return KIRA_MACH_ERR_DISPOSITION;
    }
}

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed Mach port and OOL-descriptor arena.
 * requires:   arena != NULL; port_capacity <= KIRA_MACH_HANDLE_INDEX_MASK - 1.
 * ensures:    allocates >= 2 MiB MADV_HUGEPAGE backing (no 4 MiB cap) and initializes tables.
 * terminates: O(1) syscall + page zeroing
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
    size_t total_bytes = ool_offset + ool_bytes;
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
 * Allocate a generation-tagged port in a HugePage-backed Mach arena.
 * requires:   arena != NULL, arena->ports != NULL, owner_pid > 0, out_port != NULL,
 *             rights_mask non-zero and within valid right bits.
 * ensures:    returns KIRA_MACH_OK and encodes (generation << 20) | (slot + 1) in *out_port.
 * terminates: O(arena->port_capacity)
 * effects:    mutates *arena and *out_port.
 */
kira_mach_err_t kira_mach_arena_port_alloc(kira_mach_arena_t *arena,
                                           const char *service_name,
                                           uint32_t owner_uid,
                                           int32_t owner_pid,
                                           uint32_t rights_mask,
                                           uint32_t *out_port) {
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

    int32_t free_idx = -1;
    for (uint32_t i = 0u; i < arena->port_capacity; ++i) {
        kira_mach_arena_port_t *p = &arena->ports[i];
        if (p->active) {
            if (service_name != NULL &&
                p->service_name[0] != '\0' &&
                p->service_name[KIRA_MACH_SVC_NAME_MAX - 1u] == '\0' &&
                strncmp(p->service_name, service_name, KIRA_MACH_SVC_NAME_MAX) == 0) {
                return KIRA_MACH_ERR_EXISTS;
            }
        } else if (free_idx < 0) {
            free_idx = (int32_t)i;
        }
    }
    if (free_idx < 0) {
        return KIRA_MACH_ERR_FULL;
    }

    uint32_t idx = (uint32_t)free_idx;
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
    slot->active = 1u;
    if (service_name != NULL) {
        size_t nlen = strlen(service_name);
        memcpy(slot->service_name, service_name, nlen + 1u);
    }

    arena->active_ports++;
    *out_port = slot->port_name;
    return KIRA_MACH_OK;
}

/*
 * Resolve a generation-tagged port handle, rejecting stale UAF/ABA handles.
 * requires:   arena != NULL, arena->ports != NULL, out_entry != NULL.
 * ensures:    returns KIRA_MACH_OK iff slot is active and generation matches handle;
 *             returns KIRA_MACH_ERR_GUARD on generation mismatch (UAF/ABA).
 * terminates: O(1)
 * effects:    writes *out_entry on success.
 */
kira_mach_err_t kira_mach_arena_port_lookup(kira_mach_arena_t *arena,
                                            uint32_t port_name,
                                            kira_mach_arena_port_t **out_entry) {
    if (arena == NULL || arena->ports == NULL || out_entry == NULL || port_name == 0u) {
        return KIRA_MACH_ERR_INVALID;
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

    uint32_t bumped_gen = next_port_gen(slot->generation);
    memset(slot, 0, sizeof(*slot));
    slot->generation = bumped_gen;
    if (arena->active_ports > 0u) {
        arena->active_ports--;
    }
    return KIRA_MACH_OK;
}

/*
 * Register an OOL descriptor in the HugePage-backed arena OOL table.
 * requires:   arena != NULL, arena->ool_descs != NULL, out_slot != NULL, valid owner_port.
 * ensures:    validates address+size non-wrapping (no 4 MiB cap) and stores OOL entry.
 * terminates: O(arena->ool_capacity)
 * effects:    mutates arena->ool_descs, arena->active_ools, and *out_slot.
 */
kira_mach_err_t kira_mach_arena_ool_register(kira_mach_arena_t *arena,
                                             uint32_t owner_port,
                                             uint64_t addr,
                                             uint64_t size,
                                             uint32_t disposition,
                                             uint32_t flags,
                                             uint32_t *out_slot) {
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

    for (uint32_t i = 0u; i < arena->ool_capacity; ++i) {
        if (!arena->ool_descs[i].in_use) {
            kira_mach_ool_desc_t *d = &arena->ool_descs[i];
            memset(d, 0, sizeof(*d));
            d->addr = addr;
            d->size = size;
            d->owner_port = owner_port;
            d->disposition = disposition;
            d->flags = flags;
            d->in_use = 1u;
            arena->active_ools++;
            *out_slot = i;
            return KIRA_MACH_OK;
        }
    }
    return KIRA_MACH_ERR_FULL;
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
    return KIRA_MACH_OK;
}

/*
 * Validate a Mach message header, size alignment/bounds, and port dispositions.
 * requires:   hdr != NULL, max_msg_size >= sizeof(kira_mach_msg_header_t).
 * ensures:    verifies msgh_bits, 4-byte aligned size <= max_msg_size (no 4 MiB cap),
 *             valid remote disposition, and valid reply-port disposition.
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
 * ensures:    enforces COMPLEX bit consistency, overflow-safe body size, and all OOL descs.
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
    size_t descs_bytes = (size_t)desc_count * sizeof(kira_mach_ool_msg_desc_t);
    if (descs_bytes / sizeof(kira_mach_ool_msg_desc_t) != (size_t)desc_count) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t base_bytes = sizeof(kira_mach_msg_header_t) + sizeof(uint32_t);
    if (descs_bytes > SIZE_MAX - base_bytes) {
        return KIRA_MACH_ERR_MSG_SIZE;
    }
    size_t min_complex_bytes = base_bytes + descs_bytes;
    if ((size_t)hdr->msgh_size < min_complex_bytes) {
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

    return KIRA_MACH_OK;
}

/*
 * Run Mach bridge, HugePage arena, generation tag, and message validation selftest.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative error code otherwise.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB HugePage arena; no persistent state.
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
    kira_mach_ool_msg_desc_t bad_ool = ool_desc;
    bad_ool.type = KIRA_MACH_DESC_OOL_PORTS;
    bad_ool.disposition = KIRA_MACH_MSG_TYPE_COPY_SEND;
    bad_ool.count = 4u;
    bad_ool.size = 12u; /* mismatch: 4 * 4 != 12 */
    if (kira_mach_validate_ool_desc(&bad_ool) != KIRA_MACH_ERR_MSG_SIZE) {
        kira_mach_arena_destroy(&arena);
        return -26;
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

    int fd = open(path, O_RDONLY | O_CLOEXEC);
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

    int fd = open(path, O_RDONLY | O_CLOEXEC);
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
