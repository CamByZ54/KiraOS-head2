#ifndef KIRA_OBJ_TABLE_H
#define KIRA_OBJ_TABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdatomic.h>
#endif

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-ObjTable: Unified Cross-OS Capability Handle Table
 *
 * Clean-room unified object handle manager bridging:
 *   - Windows NT Handles (FILE, SECTION, EVENT, MUTANT, TOKEN)
 *   - Darwin Mach Port Rights (Kira-MachBridge SEND/RECEIVE/SEND_ONCE)
 *   - Android Binder References (Kira-BinderBox node/ref descriptors)
 *   - Linux File Descriptors (fd / pidfd / memfd)
 *
 * Security & Runtime Guarantees:
 *   - O(1) direct-indexed slot lookup and granted-access bitmask check
 *   - 32-bit monotonic generation-ID packed into each 64-bit handle token
 *     to block handle-reuse use-after-free (UAF) and forged handle tokens
 *   - Layer-3 2 MiB HugePage slabs (no 4 MiB cap), NT5 0->1 atomic CAS guard,
 *     keyed CapVault MAC verification with 5-retry lockout, and 0-float INT8 guard
 *   - Handle duplication with strict rights attenuation (never escalation)
 *   - Refcount overflow and underflow guards on retain/release/close
 *   - Pure ISO C11, 0 B static BSS, 0 >= 64 KiB stack frames
 */

#define KIRA_OBJ_MAX_SLOTS       128u
#define KIRA_OBJ_REFCOUNT_MAX    65535u
#define KIRA_HANDLE_INVALID      ((kira_handle_t)0u)

/* Unified cross-OS granted-access bitmask */
#define KIRA_OBJ_RIGHT_READ       (1u << 0)
#define KIRA_OBJ_RIGHT_WRITE      (1u << 1)
#define KIRA_OBJ_RIGHT_EXEC       (1u << 2)
#define KIRA_OBJ_RIGHT_DUP        (1u << 3)
#define KIRA_OBJ_RIGHT_CLOSE      (1u << 4)
#define KIRA_OBJ_RIGHT_WAIT       (1u << 5)
#define KIRA_OBJ_RIGHT_SEND       (1u << 6)
#define KIRA_OBJ_RIGHT_RECEIVE    (1u << 7)
#define KIRA_OBJ_RIGHT_SEND_ONCE  (1u << 8)
#define KIRA_OBJ_RIGHT_QUERY_INFO (1u << 9)
#define KIRA_OBJ_RIGHT_ALL_VALID  0x000003FFu

/* Flags for kira_obj_duplicate() and kira_l3_obj_duplicate() */
#define KIRA_OBJ_DUP_NONE         0u
#define KIRA_OBJ_DUP_SAME_ACCESS  (1u << 0)
#define KIRA_OBJ_DUP_VALID_FLAGS  (KIRA_OBJ_DUP_SAME_ACCESS)

typedef uint64_t kira_handle_t;

typedef enum {
    KIRA_OBJ_NONE       = 0u,
    KIRA_OBJ_NT_HANDLE  = 1u,
    KIRA_OBJ_MACH_PORT  = 2u,
    KIRA_OBJ_BINDER_REF = 3u,
    KIRA_OBJ_LINUX_FD   = 4u
} kira_obj_type_t;

typedef enum {
    KIRA_OBJ_OK                =  0,
    KIRA_OBJ_ERR_INVALID       = -1,
    KIRA_OBJ_ERR_FULL          = -2,
    KIRA_OBJ_ERR_NOT_FOUND     = -3,
    KIRA_OBJ_ERR_STALE_HANDLE  = -4,
    KIRA_OBJ_ERR_ACCESS_DENIED = -5,
    KIRA_OBJ_ERR_ESCALATION    = -6,
    KIRA_OBJ_ERR_OVERFLOW      = -7,
    KIRA_OBJ_ERR_UNDERFLOW     = -8
} kira_obj_err_t;

typedef struct {
    uint64_t        object_id;
    int64_t         native_id;
    uint32_t        owner_uid;
    uint32_t        granted_mask;
    uint32_t        gen_id;
    uint32_t        refcount;
    kira_obj_type_t type;
    bool            active;
} kira_obj_entry_t;

typedef struct {
    uint64_t        object_id;
    int64_t         native_id;
    uint32_t        owner_uid;
    uint32_t        granted_mask;
    uint32_t        gen_id;
    uint32_t        refcount;
    kira_obj_type_t type;
} kira_obj_info_t;

typedef struct {
    kira_obj_entry_t slots[KIRA_OBJ_MAX_SLOTS];
    uint32_t         active_count;
    uint32_t         total_allocs;
    uint32_t         total_dups;
    uint32_t         denied_escalations;
    uint32_t         stale_uaf_blocked;
} kira_obj_table_t;

/* Initialize/reset a caller-owned handle table (zero BSS, zero heap). */
void kira_obj_init(kira_obj_table_t *tbl);

/* Allocate a new handle slot with initial refcount = 1 and generation-ID token. */
kira_obj_err_t kira_obj_alloc(kira_obj_table_t *tbl,
                              kira_obj_type_t type,
                              uint64_t object_id,
                              int64_t native_id,
                              uint32_t owner_uid,
                              uint32_t granted_mask,
                              kira_handle_t *out_handle);

/* O(1) generation-ID + granted-access bitmask check. */
kira_obj_err_t kira_obj_check_access(const kira_obj_table_t *tbl,
                                     kira_handle_t handle,
                                     uint32_t required_rights);

/* O(1) validated lookup; enforces required_rights when non-zero. */
kira_obj_err_t kira_obj_lookup(const kira_obj_table_t *tbl,
                               kira_handle_t handle,
                               uint32_t required_rights,
                               kira_obj_info_t *out_info);

/* Increment handle refcount with overflow guard (KIRA_OBJ_REFCOUNT_MAX). */
kira_obj_err_t kira_obj_retain(kira_obj_table_t *tbl,
                               kira_handle_t handle,
                               uint32_t *out_refcount);

/* Decrement handle refcount with underflow guard; frees slot + bumps gen_id at 0. */
kira_obj_err_t kira_obj_release(kira_obj_table_t *tbl,
                                kira_handle_t handle,
                                uint32_t *out_refcount);

/* Close handle (requires KIRA_OBJ_RIGHT_CLOSE); releases 1 ref and frees at 0. */
kira_obj_err_t kira_obj_close(kira_obj_table_t *tbl, kira_handle_t handle);

/*
 * Duplicate handle into a new slot referencing the same object_id with strict
 * rights attenuation (requires KIRA_OBJ_RIGHT_DUP on src_handle).
 * Any bit in desired_rights not present in src_handle's granted_mask is
 * rejected with KIRA_OBJ_ERR_ESCALATION.
 */
kira_obj_err_t kira_obj_duplicate(kira_obj_table_t *tbl,
                                  kira_handle_t src_handle,
                                  uint32_t desired_rights,
                                  uint32_t dup_flags,
                                  kira_handle_t *out_new_handle);

/* In-place rights attenuation; rejects any rights escalation attempt. */
kira_obj_err_t kira_obj_attenuate(kira_obj_table_t *tbl,
                                  kira_handle_t handle,
                                  uint32_t new_rights);

/* Revoke all active handles bound to object_id (bumps gen_id on each). */
kira_obj_err_t kira_obj_revoke_object(kira_obj_table_t *tbl,
                                      uint64_t object_id,
                                      uint32_t *out_revoked);

/* Count active handle slots referencing object_id. */
uint32_t kira_obj_count_by_object(const kira_obj_table_t *tbl,
                                  uint64_t object_id);

/* ============================================================================
 * Layer-3 2 MiB HugePage Slab Object Manager, NT5 0->1 CAS Guard & CapVault
 * (0 B static .bss; no 4 MiB cap; <= 256 B stack manager; 0-float INT8 guard)
 *
 * Packed 64-bit Layer-3 capability handle layout:
 *   [63:32] gen_id   (32 bits, non-zero; 0 reserved for KIRA_HANDLE_INVALID)
 *   [31:28] type     (4 bits, kira_obj_type_t)
 *   [27:15] slab_idx (13 bits, 0..KIRA_L3_MAX_DIR_SLABS-1)
 *   [14:0]  slot_idx (15 bits, 0..KIRA_L3_SLOTS_PER_SLAB-1)
 * ============================================================================ */

#define KIRA_L3_SLOTS_PER_SLAB   (KIRA_HUGEPAGE_SIZE / 64u) /* 32,768 slots / 2 MiB slab */
#define KIRA_L3_MAX_DIR_SLABS    4096u                      /* 4096 * 32,768 = 134,217,728 handles */
#define KIRA_L3_REF_DELETING     (1u << 31)
#define KIRA_L3_REF_PROTECT      (1u << 30)
#define KIRA_L3_REF_MASK         0x3FFFFFFFu
#define KIRA_L3_FREE_NONE        UINT64_MAX
#define KIRA_L3_CAP_MAX_RETRIES  5u
#define KIRA_L3_DEFER_CAP        64u
#define KIRA_L3_NS_BUCKETS       1024u
#define KIRA_L3_NS_MAX_PROBE     8u
#define KIRA_L3_NS_MAX_DEPTH     16u
#define KIRA_L3_NS_MAX_SYMLINKS  8u

typedef struct {
    uint64_t           object_id;     /* 8 */
    int64_t            native_id;     /* 16 */
    uint64_t           cap_mac_tag;   /* 24 */
    uint32_t           owner_uid;     /* 28 */
    uint32_t           granted_mask;  /* 32 */
    uint32_t           gen_id;        /* 36 */
#ifndef __cplusplus
    _Atomic uint32_t   refcnt_state;  /* 40: [DELETING:1 | PROTECT_CLOSE:1 | refcnt:30] */
#else
    uint32_t           refcnt_state;  /* 40 */
#endif
    uint64_t           next_free;     /* 48: O(1) global free-list link */
    int8_t             prio_guard;    /* 49: 0-float INT8 [0, 127] */
    uint8_t            type;          /* 50 */
    uint8_t            active;        /* 51 */
    uint8_t            retry_lockout; /* 52: CapVault 5-retry lockout */
    uint8_t            pad[12];       /* 64 */
} kira_l3_obj_slot_t;

typedef struct {
    uint64_t ring[KIRA_L3_DEFER_CAP];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint32_t drained_total;
} kira_l3_defer_q_t;

typedef struct {
    uint64_t name_hash;
    uint64_t parent_hash;
    uint64_t handle;
    uint8_t  occupied;
    uint8_t  is_symlink;
    uint8_t  depth;
    uint8_t  probe_dist;
    uint8_t  pad[4];
} kira_l3_ns_entry_t;

typedef struct {
    kira_huge_buf_t    dir_buf;       /* Array of kira_huge_buf_t (each a 2 MiB HugePage slab) */
    kira_huge_buf_t    ns_buf;        /* Optional 64 KiB mTHP / 2 MiB Robin-Hood namespace dir */
    uint64_t           free_head;     /* O(1) free-list head */
    uint64_t           cap_secret[2]; /* Keyed CapVault MAC secret */
    uint64_t           active_count;
    uint64_t           total_allocs;
    uint64_t           total_dups;
    uint32_t           num_slabs;
    uint32_t           max_slabs;
    uint32_t           stale_uaf_blocked;
    uint32_t           mac_failures;
    uint32_t           escalations_denied;
    uint32_t           ns_race_blocked;
    kira_l3_defer_q_t  *defer_q;
    kira_huge_buf_t    defer_buf;
} kira_l3_obj_mgr_t;

#ifndef __cplusplus
_Static_assert(sizeof(kira_obj_table_t) < 65536u,
               "kira_obj_table_t must stay < 64 KiB to prevent stack overflow");
_Static_assert(sizeof(kira_l3_obj_slot_t) == 64u,
               "kira_l3_obj_slot_t must be exactly 64 B");
_Static_assert(KIRA_L3_SLOTS_PER_SLAB == 32768u,
               "2 MiB slab must hold exactly 32,768 64 B slots");
_Static_assert(KIRA_L3_MAX_DIR_SLABS <= 8192u,
               "KIRA_L3_MAX_DIR_SLABS must fit in 13-bit packed handle slab field");
_Static_assert(sizeof(kira_l3_ns_entry_t) == 32u,
               "kira_l3_ns_entry_t must be 32 B");
_Static_assert(sizeof(kira_l3_defer_q_t) < 65536u,
               "kira_l3_defer_q_t must stay < 64 KiB");
_Static_assert(sizeof(kira_l3_obj_mgr_t) <= 256u,
               "kira_l3_obj_mgr_t must remain <= 256 B on stack");
#endif

/*
 * Truss contract:
 *   requires:   mgr != NULL, initial_slabs >= 1, max_slabs >= initial_slabs && <= KIRA_L3_MAX_DIR_SLABS.
 *   ensures:    initializes 2-level radix directory with initial_slabs 2 MiB HugePage slabs (no 4 MiB cap),
 *               deferred-delete ring, and Robin-Hood namespace directory.
 *   terminates: always (bounded by initial_slabs * 32,768).
 *   effects:    allocates HugePage arenas and writes *mgr.
 */
kira_obj_err_t kira_l3_obj_mgr_init(kira_l3_obj_mgr_t *mgr,
                                    uint32_t initial_slabs,
                                    uint32_t max_slabs);

/*
 * Truss contract:
 *   requires:   mgr == NULL or initialized kira_l3_obj_mgr_t.
 *   ensures:    releases all 2 MiB HugePage slabs, directory, namespace, and defer buffers, and zeroes *mgr.
 *   terminates: always (O(num_slabs)).
 *   effects:    unmaps/frees all arenas and zeroes *mgr.
 */
void kira_l3_obj_mgr_destroy(kira_l3_obj_mgr_t *mgr);

/*
 * Truss contract:
 *   requires:   mgr != NULL.
 *   ensures:    allocates one 2 MiB HugePage slab (32,768 x 64 B slots), validates via
 *               kira_huge_truss_buf_valid, and links all slots into mgr->free_head in O(N_slab).
 *   terminates: always (32,768 iterations).
 *   effects:    allocates 2 MiB HugePage mapping and updates mgr->num_slabs / free_head.
 */
kira_obj_err_t kira_l3_grow_slab(kira_l3_obj_mgr_t *mgr);

/*
 * Truss contract:
 *   requires:   mgr != NULL, out_handle != NULL, valid type, object_id != 0,
 *               granted_mask != 0 and within KIRA_OBJ_RIGHT_ALL_VALID.
 *   ensures:    O(1) allocates from free_head (growing a new 2 MiB slab if empty), sets refcnt = 1,
 *               signs CapVault MAC, and writes packed 64-bit capability handle to *out_handle.
 *   terminates: always (O(1) steady-state; bounded slab init on growth).
 *   effects:    mutates mgr->free_head, slot metadata, mgr->active_count, mgr->total_allocs, *out_handle.
 */
kira_obj_err_t kira_l3_obj_alloc(kira_l3_obj_mgr_t *mgr,
                                 kira_obj_type_t type,
                                 uint64_t object_id,
                                 int64_t native_id,
                                 uint32_t owner_uid,
                                 uint32_t granted_mask,
                                 kira_handle_t *out_handle);

/*
 * Truss contract (Layer-3 capability access verification):
 *   requires:   mgr != NULL, required_rights != 0, (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    returns KIRA_OBJ_OK iff handle resolves to active non-deleting slot, passes CapVault MAC
 *               (and 5-retry lockout), and granted_mask covers required_rights.
 *   terminates: always (O(1)).
 *   effects:    updates mac_failures/retry_lockout/prio_guard on MAC mismatch, stale_uaf_blocked on stale handle.
 */
kira_obj_err_t kira_l3_obj_check_access(kira_l3_obj_mgr_t *mgr,
                                        kira_handle_t handle,
                                        uint32_t required_rights);

/*
 * Truss contract (Layer-3 capability metadata lookup):
 *   requires:   mgr != NULL, out_info != NULL, (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    on KIRA_OBJ_OK, *out_info holds validated slot metadata; on error, *out_info is zeroed.
 *   terminates: always (O(1)).
 *   effects:    writes *out_info; updates mac_failures/retry_lockout/stale_uaf_blocked on security mismatch.
 */
kira_obj_err_t kira_l3_obj_lookup(kira_l3_obj_mgr_t *mgr,
                                  kira_handle_t handle,
                                  uint32_t required_rights,
                                  kira_obj_info_t *out_info);

/*
 * Truss contract (NT5 0->1 atomic refcount CAS guard):
 *   requires:   mgr != NULL; out_refcnt == NULL or writable.
 *   ensures:    atomically increments refcnt iff active, non-deleting, gen_id & type match, CapVault MAC
 *               verifies, and prior refcnt > 0 (blocks 0->1 resurrection UAF).
 *   terminates: always (bounded CAS loop).
 *   effects:    atomically updates slot refcnt_state and telemetry counters; writes *out_refcnt if non-NULL.
 */
kira_obj_err_t kira_l3_retain_safe(kira_l3_obj_mgr_t *mgr,
                                   kira_handle_t handle,
                                   uint32_t *out_refcnt);

/*
 * Truss contract:
 *   requires:   mgr != NULL; out_refcnt == NULL or writable.
 *   ensures:    verifies handle + CapVault MAC and atomically decrements refcnt; on 0, sets DELETING bit
 *               and enqueues to defer_q (draining immediately if defer_q is full).
 *   terminates: always (bounded CAS loop + O(1) enqueue).
 *   effects:    updates slot refcnt_state, defer_q, and *out_refcnt if non-NULL.
 */
kira_obj_err_t kira_l3_obj_release_defer(kira_l3_obj_mgr_t *mgr,
                                         kira_handle_t handle,
                                         uint32_t *out_refcnt);

/*
 * Truss contract:
 *   requires:   mgr != NULL.
 *   ensures:    requires KIRA_OBJ_RIGHT_CLOSE and valid CapVault MAC; releases 1 ref via kira_l3_obj_release_defer.
 *   terminates: always (bounded CAS loop).
 *   effects:    mutates slot refcnt_state/defer_q and telemetry counters.
 */
kira_obj_err_t kira_l3_obj_close(kira_l3_obj_mgr_t *mgr, kira_handle_t handle);

/*
 * Truss contract:
 *   requires:   mgr != NULL && out_new_handle != NULL.
 *   ensures:    enforces KIRA_OBJ_RIGHT_DUP, CapVault MAC, and strict rights attenuation (no escalation);
 *               allocates new Layer-3 capability handle on KIRA_OBJ_OK.
 *   terminates: always (O(1) steady-state; bounded slab init on growth).
 *   effects:    allocates slot, updates total_dups/escalations_denied, writes *out_new_handle.
 */
kira_obj_err_t kira_l3_obj_duplicate(kira_l3_obj_mgr_t *mgr,
                                     kira_handle_t src_handle,
                                     uint32_t desired_rights,
                                     uint32_t dup_flags,
                                     kira_handle_t *out_new_handle);

/*
 * Truss contract:
 *   requires:   mgr != NULL, new_rights != 0, (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    verifies CapVault MAC, restricts slot granted_mask to subset new_rights, and re-signs MAC;
 *               rejects escalation with KIRA_OBJ_ERR_ESCALATION.
 *   terminates: always (O(1)).
 *   effects:    mutates slot granted_mask/cap_mac_tag or escalations_denied.
 */
kira_obj_err_t kira_l3_obj_attenuate(kira_l3_obj_mgr_t *mgr,
                                     kira_handle_t handle,
                                     uint32_t new_rights);

/*
 * Truss contract:
 *   requires:   mgr != NULL.
 *   ensures:    verifies CapVault MAC and atomically sets or clears KIRA_L3_REF_PROTECT on active handle.
 *   terminates: always (bounded CAS loop).
 *   effects:    mutates slot refcnt_state protect bit.
 */
kira_obj_err_t kira_l3_obj_protect_close(kira_l3_obj_mgr_t *mgr,
                                         kira_handle_t handle,
                                         bool protect);

/*
 * Truss contract:
 *   requires:   mgr != NULL && mgr->defer_q != NULL.
 *   ensures:    drains all pending deferred-delete slots, advancing gen_id and pushing to O(1) free-list.
 *   terminates: always (bounded by KIRA_L3_DEFER_CAP).
 *   effects:    mutates slots, mgr->free_head, mgr->active_count, and mgr->defer_q.
 */
uint32_t kira_l3_defer_drain(kira_l3_obj_mgr_t *mgr);

/*
 * Truss contract (bounded O(1) Robin-Hood namespace insert):
 *   requires:   mgr != NULL && mgr->ns_buf.ptr != NULL, name_hash != 0, depth < KIRA_L3_NS_MAX_DEPTH.
 *   ensures:    inserts (parent_hash, name_hash) -> handle with MAX_PROBE = 8u, blocking depth amplification.
 *   terminates: always (bounded by KIRA_L3_NS_MAX_PROBE).
 *   effects:    mutates mgr->ns_buf on insert; increments ns_race_blocked on depth limit.
 */
kira_obj_err_t kira_l3_ns_insert(kira_l3_obj_mgr_t *mgr,
                                 uint64_t parent_hash,
                                 uint64_t name_hash,
                                 uint64_t handle,
                                 uint8_t depth,
                                 bool is_symlink);

/*
 * Truss contract (bounded O(1) Robin-Hood namespace lookup):
 *   requires:   mgr != NULL && mgr->ns_buf.ptr != NULL && out_handle != NULL.
 *   ensures:    looks up (parent_hash, name_hash) with MAX_PROBE = 8u and symlink_hops < KIRA_L3_NS_MAX_SYMLINKS.
 *   terminates: always (bounded by KIRA_L3_NS_MAX_PROBE).
 *   effects:    writes *out_handle; increments ns_race_blocked on symlink limit.
 */
kira_obj_err_t kira_l3_ns_lookup(kira_l3_obj_mgr_t *mgr,
                                 uint64_t parent_hash,
                                 uint64_t name_hash,
                                 uint8_t symlink_hops,
                                 uint64_t *out_handle);

/* Built-in selftest (returns 0 on pass, negative error code on failure). */
int kira_obj_table_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_OBJ_TABLE_H */
