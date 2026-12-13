#ifndef KIRA_OBJ_TABLE_H
#define KIRA_OBJ_TABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N133 Kira-ObjTable: Unified Fixed-Slot Cross-OS Handle Table
 *
 * Clean-room unified object handle manager bridging:
 *   - Windows NT Handles (FILE, SECTION, EVENT, MUTANT, TOKEN)
 *   - Darwin Mach Port Rights (N123 Kira-MachBridge SEND/RECEIVE/SEND_ONCE)
 *   - Android Binder References (N120 Kira-BinderBox node/ref descriptors)
 *   - Linux File Descriptors (fd / pidfd / memfd)
 *
 * Security & Runtime Guarantees:
 *   - O(1) direct-indexed slot lookup and granted-access bitmask check
 *   - 32-bit monotonic generation-ID packed into each 64-bit handle token
 *     to block handle-reuse use-after-free (UAF) and forged handle tokens
 *   - Handle duplication with strict rights attenuation (never escalation)
 *   - Refcount overflow and underflow guards on retain/release/close
 *   - Pure ISO C11, 0 B static BSS, zero heap allocations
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

/* Flags for kira_obj_duplicate() */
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

/* 16-bucket wait-queue hash & contention-aware 3-bit adaptive pushlock (0 B .bss) */
#define KIRA_OBJ_WAIT_BUCKETS 16u
#define KIRA_PL_LOCK_BIT      (1u << 0)
#define KIRA_PL_WAITING_BIT   (1u << 1)
#define KIRA_PL_NOSPIN_BIT    (1u << 2)

typedef struct {
    uint32_t state;
    uint32_t spin_limit;
    uint32_t contention_count;
} kira_pl_t;

static inline uint32_t kira_obj_wait_bucket(kira_handle_t handle) {
    return (uint32_t)(handle & (KIRA_OBJ_WAIT_BUCKETS - 1u));
}

void kira_pl_init(kira_pl_t *pl, uint32_t spin_limit);
bool kira_pl_try_lock(kira_pl_t *pl);
kira_obj_err_t kira_pl_lock_adaptive(kira_pl_t *pl, uint32_t *out_spins);
kira_obj_err_t kira_pl_unlock(kira_pl_t *pl);
kira_obj_err_t kira_ht_lookup_wf(const kira_obj_table_t *tbl,
                                 kira_handle_t handle,
                                 uint32_t required_rights,
                                 kira_obj_info_t *out_info);
int kira_ht_pushlock_selftest(void);

/* Built-in selftest (returns 0 on pass, negative error code on failure). */
int kira_obj_table_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_OBJ_TABLE_H */
