#if !defined(_GNU_SOURCE) && defined(__linux__)
#define _GNU_SOURCE
#endif
#include "kira_obj_table.h"
#include "kira_hugepage.h"

#include <stdatomic.h>
#include <string.h>

_Static_assert(KIRA_OBJ_MAX_SLOTS > 0u,
               "KIRA_OBJ_MAX_SLOTS must be non-zero");
_Static_assert(KIRA_OBJ_MAX_SLOTS <= 0xFFFFu,
               "KIRA_OBJ_MAX_SLOTS must fit in 16-bit handle slot field");
_Static_assert(KIRA_OBJ_REFCOUNT_MAX > 0u,
               "KIRA_OBJ_REFCOUNT_MAX must be non-zero");

/*
 * Truss contract:
 *   requires:   true (any enum bit-pattern is accepted).
 *   ensures:    returns true iff t is one of the 4 supported cross-OS object types.
 *   terminates: always (O(1)).
 *   effects:    none (pure predicate).
 */
static bool is_valid_type(kira_obj_type_t t) {
    return t == KIRA_OBJ_NT_HANDLE ||
           t == KIRA_OBJ_MACH_PORT ||
           t == KIRA_OBJ_BINDER_REF ||
           t == KIRA_OBJ_LINUX_FD;
}

/*
 * Truss contract (ABA generation counter advance):
 *   requires:   true (any uint32_t generation counter value is valid).
 *   ensures:    result != 0u and advances gen by 1 (wrapping UINT32_MAX -> 1u).
 *   terminates: always (O(1)).
 *   effects:    none (pure function; 0 is permanently reserved for KIRA_HANDLE_INVALID).
 */
static uint32_t next_gen_id(uint32_t gen) {
    uint32_t next = (gen == UINT32_MAX) ? 1u : (gen + 1u);
    if (next == 0u) {
        next = 1u; /* Reserve 0 so KIRA_HANDLE_INVALID can never alias */
    }
    return next;
}

/*
 * Truss contract (handle token packing):
 *   requires:   slot_idx < KIRA_OBJ_MAX_SLOTS && is_valid_type(type) && gen_id != 0u.
 *   ensures:    returns packed 64-bit handle token on valid inputs, or KIRA_HANDLE_INVALID.
 *   terminates: always (O(1)).
 *   effects:    none (pure function).
 */
static kira_handle_t pack_handle(uint32_t slot_idx, kira_obj_type_t type, uint32_t gen_id) {
    if (slot_idx >= KIRA_OBJ_MAX_SLOTS || gen_id == 0u || !is_valid_type(type)) {
        return KIRA_HANDLE_INVALID;
    }
    return ((uint64_t)gen_id << 32) |
           (((uint64_t)(uint32_t)type & 0xFFFFu) << 16) |
           (uint64_t)(slot_idx + 1u);
}

/*
 * Truss contract (const handle/generation lookup):
 *   requires:   tbl == NULL or readable kira_obj_table_t; out_idx == NULL or writable.
 *   ensures:    returns KIRA_OBJ_OK and sets *out_idx < KIRA_OBJ_MAX_SLOTS iff handle
 *               matches an active slot with matching generation and type; else *out_idx == 0u.
 *   terminates: always (O(1), loop-free).
 *   effects:    writes *out_idx when out_idx != NULL; no table state mutated.
 */
static kira_obj_err_t resolve_slot_const(const kira_obj_table_t *tbl,
                                         kira_handle_t handle,
                                         uint32_t *out_idx) {
    if (out_idx != NULL) {
        *out_idx = 0u;
    }
    if (tbl == NULL || out_idx == NULL || handle == KIRA_HANDLE_INVALID) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t raw_idx = (uint32_t)(handle & 0xFFFFu);
    uint32_t h_type  = (uint32_t)((handle >> 16) & 0xFFFFu);
    uint32_t h_gen   = (uint32_t)(handle >> 32);

    if (raw_idx == 0u || raw_idx > KIRA_OBJ_MAX_SLOTS || h_gen == 0u ||
        !is_valid_type((kira_obj_type_t)h_type)) {
        return KIRA_OBJ_ERR_INVALID;
    }

    uint32_t idx = raw_idx - 1u;
    const kira_obj_entry_t *e = &tbl->slots[idx];
    if (!e->active) {
        return (e->gen_id != 0u) ? KIRA_OBJ_ERR_STALE_HANDLE : KIRA_OBJ_ERR_NOT_FOUND;
    }
    if (e->gen_id == 0u || e->gen_id != h_gen ||
        !is_valid_type(e->type) || (uint32_t)e->type != h_type ||
        e->object_id == 0u) {
        return KIRA_OBJ_ERR_STALE_HANDLE;
    }
    *out_idx = idx;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (mutable handle/generation lookup with UAF telemetry):
 *   requires:   tbl == NULL or writable kira_obj_table_t; out_idx == NULL or writable.
 *   ensures:    same slot/generation postconditions as resolve_slot_const(); increments
 *               tbl->stale_uaf_blocked (saturating) on KIRA_OBJ_ERR_STALE_HANDLE.
 *   terminates: always (O(1), loop-free).
 *   effects:    writes *out_idx when out_idx != NULL; updates tbl->stale_uaf_blocked.
 */
static kira_obj_err_t resolve_slot_mut(kira_obj_table_t *tbl,
                                       kira_handle_t handle,
                                       uint32_t *out_idx) {
    kira_obj_err_t rc = resolve_slot_const(tbl, handle, out_idx);
    if (rc == KIRA_OBJ_ERR_STALE_HANDLE && tbl != NULL) {
        if (tbl->stale_uaf_blocked < UINT32_MAX) {
            tbl->stale_uaf_blocked++;
        }
    }
    return rc;
}

/*
 * Truss contract:
 *   requires:   tbl == NULL or writable kira_obj_table_t; idx < KIRA_OBJ_MAX_SLOTS.
 *   ensures:    clears tbl->slots[idx], sets active = false, advances gen_id (non-zero),
 *               and decrements tbl->active_count without underflow.
 *   terminates: always (O(1)).
 *   effects:    mutates tbl->slots[idx] and tbl->active_count.
 */
static void deactivate_slot(kira_obj_table_t *tbl, uint32_t idx) {
    if (tbl == NULL || idx >= KIRA_OBJ_MAX_SLOTS) {
        return;
    }
    kira_obj_entry_t *e = &tbl->slots[idx];
    uint32_t bumped = next_gen_id(e->gen_id);
    memset(e, 0, sizeof(*e));
    e->gen_id = bumped;
    e->active = false;
    if (tbl->active_count > 0u) {
        tbl->active_count--;
    }
}

/*
 * Truss contract:
 *   requires:   tbl == NULL or writable kira_obj_table_t.
 *   ensures:    zero-initializes *tbl if non-NULL.
 *   terminates: always (O(1)).
 *   effects:    writes *tbl.
 */
void kira_obj_init(kira_obj_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Truss contract:
 *   requires:   tbl != NULL, out_handle != NULL, valid type, object_id != 0,
 *               granted_mask != 0 and within KIRA_OBJ_RIGHT_ALL_VALID.
 *   ensures:    on KIRA_OBJ_OK, *out_handle != KIRA_HANDLE_INVALID and slot refcount == 1;
 *               on error, *out_handle == KIRA_HANDLE_INVALID (when non-NULL).
 *   terminates: always (bounded loop over KIRA_OBJ_MAX_SLOTS).
 *   effects:    claims one inactive slot, advances its generation ID, writes *out_handle.
 */
kira_obj_err_t kira_obj_alloc(kira_obj_table_t *tbl,
                              kira_obj_type_t type,
                              uint64_t object_id,
                              int64_t native_id,
                              uint32_t owner_uid,
                              uint32_t granted_mask,
                              kira_handle_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = KIRA_HANDLE_INVALID;
    }
    if (tbl == NULL || out_handle == NULL || !is_valid_type(type) ||
        object_id == 0u || granted_mask == 0u ||
        (granted_mask & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }

    if (tbl->active_count >= KIRA_OBJ_MAX_SLOTS) {
        return KIRA_OBJ_ERR_FULL;
    }

    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS; ++i) {
        if (!tbl->slots[i].active) {
            kira_obj_entry_t *e = &tbl->slots[i];
            uint32_t gen = next_gen_id(e->gen_id);
            kira_handle_t packed = pack_handle(i, type, gen);
            if (packed == KIRA_HANDLE_INVALID) {
                return KIRA_OBJ_ERR_INVALID;
            }
            e->object_id    = object_id;
            e->native_id    = native_id;
            e->owner_uid    = owner_uid;
            e->granted_mask = granted_mask;
            e->gen_id       = gen;
            e->refcount     = 1u;
            e->type         = type;
            e->active       = true;
            if (tbl->active_count < KIRA_OBJ_MAX_SLOTS) {
                tbl->active_count++;
            }
            if (tbl->total_allocs < UINT32_MAX) {
                tbl->total_allocs++;
            }
            *out_handle = packed;
            return KIRA_OBJ_OK;
        }
    }
    return KIRA_OBJ_ERR_FULL;
}

/*
 * Truss contract (handle/generation access verification):
 *   requires:   tbl != NULL, required_rights != 0, within KIRA_OBJ_RIGHT_ALL_VALID.
 *   ensures:    returns KIRA_OBJ_OK iff handle resolves to an active slot whose
 *               granted_mask covers required_rights.
 *   terminates: always (O(1)).
 *   effects:    none (pure read-only verification).
 */
kira_obj_err_t kira_obj_check_access(const kira_obj_table_t *tbl,
                                     kira_handle_t handle,
                                     uint32_t required_rights) {
    if (required_rights == 0u || (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_const(tbl, handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if ((tbl->slots[idx].granted_mask & required_rights) != required_rights) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (handle/generation metadata lookup):
 *   requires:   tbl != NULL, out_info != NULL, (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    on KIRA_OBJ_OK, out_info holds validated slot metadata; on error, *out_info is zeroed.
 *   terminates: always (O(1)).
 *   effects:    writes *out_info when out_info != NULL; no table state mutated.
 */
kira_obj_err_t kira_obj_lookup(const kira_obj_table_t *tbl,
                               kira_handle_t handle,
                               uint32_t required_rights,
                               kira_obj_info_t *out_info) {
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (out_info == NULL || (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_const(tbl, handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    const kira_obj_entry_t *e = &tbl->slots[idx];
    if (required_rights != 0u && (e->granted_mask & required_rights) != required_rights) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    out_info->object_id    = e->object_id;
    out_info->native_id    = e->native_id;
    out_info->owner_uid    = e->owner_uid;
    out_info->granted_mask = e->granted_mask;
    out_info->gen_id       = e->gen_id;
    out_info->refcount     = e->refcount;
    out_info->type         = e->type;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   tbl != NULL; out_refcount == NULL or writable.
 *   ensures:    increments refcount on active non-stale handle up to KIRA_OBJ_REFCOUNT_MAX;
 *               returns KIRA_OBJ_ERR_UNDERFLOW if refcount == 0, KIRA_OBJ_ERR_OVERFLOW at max.
 *   terminates: always (O(1)).
 *   effects:    mutates slot refcount, stale_uaf_blocked on stale handle, and *out_refcount.
 */
kira_obj_err_t kira_obj_retain(kira_obj_table_t *tbl,
                               kira_handle_t handle,
                               uint32_t *out_refcount) {
    if (out_refcount != NULL) {
        *out_refcount = 0u;
    }
    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_mut(tbl, handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    kira_obj_entry_t *e = &tbl->slots[idx];
    if (e->refcount == 0u) {
        return KIRA_OBJ_ERR_UNDERFLOW;
    }
    if (e->refcount >= KIRA_OBJ_REFCOUNT_MAX) {
        return KIRA_OBJ_ERR_OVERFLOW;
    }
    e->refcount++;
    if (out_refcount != NULL) {
        *out_refcount = e->refcount;
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   tbl != NULL; out_refcount == NULL or writable.
 *   ensures:    decrements refcount on active non-stale handle and deactivates slot (bumping gen_id) when 0.
 *   terminates: always (O(1)).
 *   effects:    mutates slot refcount/state and writes *out_refcount if non-NULL.
 */
kira_obj_err_t kira_obj_release(kira_obj_table_t *tbl,
                                kira_handle_t handle,
                                uint32_t *out_refcount) {
    if (out_refcount != NULL) {
        *out_refcount = 0u;
    }
    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_mut(tbl, handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    kira_obj_entry_t *e = &tbl->slots[idx];
    if (e->refcount == 0u) {
        return KIRA_OBJ_ERR_UNDERFLOW;
    }
    e->refcount--;
    uint32_t rem = e->refcount;
    if (rem == 0u) {
        deactivate_slot(tbl, idx);
    }
    if (out_refcount != NULL) {
        *out_refcount = rem;
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   tbl != NULL.
 *   ensures:    requires KIRA_OBJ_RIGHT_CLOSE; decrements refcount and deactivates slot when 0.
 *   terminates: always (O(1)).
 *   effects:    mutates slot refcount/state and stale_uaf_blocked on stale handle.
 */
kira_obj_err_t kira_obj_close(kira_obj_table_t *tbl, kira_handle_t handle) {
    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_mut(tbl, handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    kira_obj_entry_t *e = &tbl->slots[idx];
    if ((e->granted_mask & KIRA_OBJ_RIGHT_CLOSE) == 0u) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    if (e->refcount == 0u) {
        return KIRA_OBJ_ERR_UNDERFLOW;
    }
    e->refcount--;
    if (e->refcount == 0u) {
        deactivate_slot(tbl, idx);
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   tbl != NULL && out_new_handle != NULL.
 *   ensures:    enforces KIRA_OBJ_RIGHT_DUP and strict rights attenuation (no escalation);
 *               allocates new handle on KIRA_OBJ_OK.
 *   terminates: always (bounded by KIRA_OBJ_MAX_SLOTS).
 *   effects:    allocates slot, updates total_dups/denied_escalations, writes *out_new_handle.
 */
kira_obj_err_t kira_obj_duplicate(kira_obj_table_t *tbl,
                                  kira_handle_t src_handle,
                                  uint32_t desired_rights,
                                  uint32_t dup_flags,
                                  kira_handle_t *out_new_handle) {
    if (out_new_handle != NULL) {
        *out_new_handle = KIRA_HANDLE_INVALID;
    }
    if (tbl == NULL || out_new_handle == NULL ||
        (dup_flags & ~KIRA_OBJ_DUP_VALID_FLAGS) != 0u ||
        (desired_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }

    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_mut(tbl, src_handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }

    const kira_obj_entry_t *src = &tbl->slots[idx];
    if ((src->granted_mask & KIRA_OBJ_RIGHT_DUP) == 0u) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }

    uint32_t effective_rights = desired_rights;
    if ((dup_flags & KIRA_OBJ_DUP_SAME_ACCESS) != 0u && desired_rights == 0u) {
        effective_rights = src->granted_mask;
    }
    if (effective_rights == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    /* Strict attenuation invariant: never allow granting any right not held by src */
    if ((effective_rights & ~src->granted_mask) != 0u) {
        if (tbl->denied_escalations < UINT32_MAX) {
            tbl->denied_escalations++;
        }
        return KIRA_OBJ_ERR_ESCALATION;
    }

    kira_obj_type_t src_type   = src->type;
    uint64_t        src_obj_id = src->object_id;
    int64_t         src_nat_id = src->native_id;
    uint32_t        src_uid    = src->owner_uid;

    rc = kira_obj_alloc(tbl, src_type, src_obj_id, src_nat_id, src_uid,
                        effective_rights, out_new_handle);
    if (rc == KIRA_OBJ_OK && tbl->total_dups < UINT32_MAX) {
        tbl->total_dups++;
    }
    return rc;
}

/*
 * Truss contract:
 *   requires:   tbl != NULL, new_rights != 0, (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    restricts slot granted_mask to subset new_rights; rejects escalation with KIRA_OBJ_ERR_ESCALATION.
 *   terminates: always (O(1)).
 *   effects:    mutates slot granted_mask or denied_escalations.
 */
kira_obj_err_t kira_obj_attenuate(kira_obj_table_t *tbl,
                                  kira_handle_t handle,
                                  uint32_t new_rights) {
    if (tbl == NULL || new_rights == 0u || (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t idx = 0u;
    kira_obj_err_t rc = resolve_slot_mut(tbl, handle, &idx);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    kira_obj_entry_t *e = &tbl->slots[idx];
    if ((new_rights & ~e->granted_mask) != 0u) {
        if (tbl->denied_escalations < UINT32_MAX) {
            tbl->denied_escalations++;
        }
        return KIRA_OBJ_ERR_ESCALATION;
    }
    e->granted_mask = new_rights;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   tbl != NULL && object_id != 0.
 *   ensures:    deactivates all active slots matching object_id and writes count to *out_revoked if non-NULL.
 *   terminates: always (O(KIRA_OBJ_MAX_SLOTS)).
 *   effects:    deactivates matching slots and writes *out_revoked.
 */
kira_obj_err_t kira_obj_revoke_object(kira_obj_table_t *tbl,
                                      uint64_t object_id,
                                      uint32_t *out_revoked) {
    if (out_revoked != NULL) {
        *out_revoked = 0u;
    }
    if (tbl == NULL || object_id == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t revoked = 0u;
    const uint32_t initial_active = tbl->active_count;
    if (initial_active == 0u) {
        return KIRA_OBJ_OK;
    }
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS && seen_active < initial_active; ++i) {
        if (tbl->slots[i].active) {
            seen_active++;
            if (tbl->slots[i].object_id == object_id) {
                deactivate_slot(tbl, i);
                revoked++;
            }
        }
    }
    if (out_revoked != NULL) {
        *out_revoked = revoked;
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   tbl == NULL or readable kira_obj_table_t.
 *   ensures:    returns count of active slots with matching object_id (0 if tbl == NULL or object_id == 0).
 *   terminates: always (O(KIRA_OBJ_MAX_SLOTS)).
 *   effects:    none (pure read-only).
 */
uint32_t kira_obj_count_by_object(const kira_obj_table_t *tbl,
                                  uint64_t object_id) {
    if (tbl == NULL || object_id == 0u) {
        return 0u;
    }
    const uint32_t initial_active = tbl->active_count;
    if (initial_active == 0u) {
        return 0u;
    }
    uint32_t count = 0u;
    uint32_t seen_active = 0u;
    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS && seen_active < initial_active; ++i) {
        if (tbl->slots[i].active) {
            seen_active++;
            if (tbl->slots[i].object_id == object_id) {
                count++;
            }
        }
    }
    return count;
}

/* ============================================================================
 * Layer-3 2 MiB HugePage Slab Object Manager, NT5 0->1 CAS Guard & CapVault
 * (0 B static .bss; no 4 MiB cap; <= 256 B stack manager; 0-float INT8 guard)
 * ============================================================================ */

#define KIRA_L3_SLOT_IDX_MASK   ((uint64_t)0x7FFFu)
#define KIRA_L3_SLAB_IDX_SHIFT  15u
#define KIRA_L3_SLAB_IDX_MASK   ((uint64_t)0x1FFFu)
#define KIRA_L3_TYPE_SHIFT      28u
#define KIRA_L3_TYPE_MASK       ((uint64_t)0xFu)
#define KIRA_L3_GEN_SHIFT       32u

#define KIRA_L3_QUOTA_BUCKETS   256u
#define KIRA_L3_QUOTA_NONE      UINT32_MAX
#define KIRA_L3_SEQLOCK_RETRIES 64u
#define KIRA_L3_DEFER_EXT_MAGIC 0x4B334F42u /* "K3OB" */

/* NT 3.5-style generic access & MAXIMUM_ALLOWED mapping bits (non-overlapping with specific rights) */
#define KIRA_L3_GENERIC_READ     (1u << 31)
#define KIRA_L3_GENERIC_WRITE    (1u << 30)
#define KIRA_L3_GENERIC_EXECUTE  (1u << 29)
#define KIRA_L3_GENERIC_ALL      (1u << 28)
#define KIRA_L3_MAXIMUM_ALLOWED  (1u << 25)
#define KIRA_L3_GENERIC_KNOWN_MASK \
    (KIRA_L3_GENERIC_READ | KIRA_L3_GENERIC_WRITE | \
     KIRA_L3_GENERIC_EXECUTE | KIRA_L3_GENERIC_ALL | \
     KIRA_L3_MAXIMUM_ALLOWED)

typedef struct {
    uint32_t generic_read;
    uint32_t generic_write;
    uint32_t generic_exec;
    uint32_t generic_all;
} kira_l3_generic_map_t;

static const kira_l3_generic_map_t KIRA_L3_GENERIC_MAPS[5] = {
    /* KIRA_OBJ_NONE (unused) */
    { 0u, 0u, 0u, 0u },
    /* KIRA_OBJ_NT_HANDLE */
    { KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_QUERY_INFO,
      KIRA_OBJ_RIGHT_WRITE,
      KIRA_OBJ_RIGHT_EXEC,
      KIRA_OBJ_RIGHT_ALL_VALID },
    /* KIRA_OBJ_MACH_PORT */
    { KIRA_OBJ_RIGHT_RECEIVE | KIRA_OBJ_RIGHT_QUERY_INFO,
      KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_SEND_ONCE,
      KIRA_OBJ_RIGHT_EXEC,
      KIRA_OBJ_RIGHT_ALL_VALID },
    /* KIRA_OBJ_BINDER_REF */
    { KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_RECEIVE | KIRA_OBJ_RIGHT_QUERY_INFO,
      KIRA_OBJ_RIGHT_WRITE | KIRA_OBJ_RIGHT_SEND,
      KIRA_OBJ_RIGHT_EXEC,
      KIRA_OBJ_RIGHT_ALL_VALID },
    /* KIRA_OBJ_LINUX_FD */
    { KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_QUERY_INFO,
      KIRA_OBJ_RIGHT_WRITE,
      KIRA_OBJ_RIGHT_EXEC,
      KIRA_OBJ_RIGHT_ALL_VALID }
};

typedef struct {
    _Atomic uint32_t audit_mask;
    uint32_t         scope_tag;
} kira_l3_audit_sidecar_t;

typedef struct {
    uint32_t         uid;
    uint32_t         limit;
    _Atomic uint32_t used;
    uint32_t         active;
} kira_l3_quota_entry_t;

typedef struct {
    kira_l3_defer_q_t     q;
    uint32_t              magic;
    uint32_t              quota_configured;
    uint64_t              ns_hash_key[2];
    kira_l3_quota_entry_t quotas[KIRA_L3_QUOTA_BUCKETS];
    kira_huge_buf_t       audit_slabs[KIRA_L3_MAX_DIR_SLABS];
} kira_l3_defer_ext_t;

_Static_assert(sizeof(kira_l3_audit_sidecar_t) == 8u,
               "kira_l3_audit_sidecar_t must be 8 B");

_Static_assert(sizeof(kira_l3_obj_slot_t) == 64u,
               "kira_l3_obj_slot_t must remain exactly 64 B");
_Static_assert(offsetof(kira_l3_obj_slot_t, pad) == 52u,
               "kira_l3_obj_slot_t.pad must start at 4-byte aligned offset 52");
_Static_assert(sizeof(((kira_l3_obj_slot_t *)0)->pad) == 12u,
               "kira_l3_obj_slot_t.pad must hold seq(4) + quota_idx(4) + ns_refs(4)");
_Static_assert(sizeof(kira_l3_quota_entry_t) == 16u,
               "kira_l3_quota_entry_t must be 16 B");
_Static_assert(_Alignof(_Atomic uint32_t) <= 4u,
               "_Atomic uint32_t must fit 4-byte slot pad alignment");

/*
 * Truss contract (slot pad overlay: atomic seqlock counter at pad[0..3]):
 *   requires:   s != NULL.
 *   ensures:    returns pointer to 4-byte-aligned even-to-even seqlock sequence counter.
 *   terminates: always (O(1)).
 *   effects:    none (pure address calculation).
 */
static inline _Atomic uint32_t *l3_slot_seq_ptr(kira_l3_obj_slot_t *s) {
    return (_Atomic uint32_t *)(void *)(s->pad + 0u);
}

/*
 * Truss contract (slot pad overlay: quota bucket index read at pad[4..7]):
 *   requires:   s != NULL.
 *   ensures:    returns stored quota bucket index or KIRA_L3_QUOTA_NONE.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline uint32_t l3_slot_quota_idx_get(const kira_l3_obj_slot_t *s) {
    uint32_t idx = KIRA_L3_QUOTA_NONE;
    memcpy(&idx, s->pad + 4u, sizeof(idx));
    return idx;
}

/*
 * Truss contract (slot pad overlay: quota bucket index write at pad[4..7]):
 *   requires:   s != NULL.
 *   ensures:    stores idx into slot pad[4..7].
 *   terminates: always (O(1)).
 *   effects:    mutates s->pad[4..7].
 */
static inline void l3_slot_quota_idx_set(kira_l3_obj_slot_t *s, uint32_t idx) {
    memcpy(s->pad + 4u, &idx, sizeof(idx));
}

/*
 * Truss contract (slot pad overlay: atomic namespace refcount at pad[8..11]):
 *   requires:   s != NULL.
 *   ensures:    returns pointer to 4-byte-aligned atomic namespace refcount.
 *   terminates: always (O(1)).
 *   effects:    none (pure address calculation).
 */
static inline _Atomic uint32_t *l3_slot_ns_refs_ptr(kira_l3_obj_slot_t *s) {
    return (_Atomic uint32_t *)(void *)(s->pad + 8u);
}

/*
 * Truss contract (seqlock writer begin):
 *   requires:   s != NULL.
 *   ensures:    transitions slot seq to odd value with release ordering.
 *   terminates: always (O(1)).
 *   effects:    mutates slot seq atomic.
 */
static inline uint32_t l3_slot_seq_begin_write(kira_l3_obj_slot_t *s) {
    _Atomic uint32_t *sp = l3_slot_seq_ptr(s);
    uint32_t even_seq = atomic_load_explicit(sp, memory_order_relaxed) & ~1u;
    atomic_store_explicit(sp, even_seq + 1u, memory_order_release);
    atomic_thread_fence(memory_order_release);
    return even_seq;
}

/*
 * Truss contract (seqlock writer end):
 *   requires:   s != NULL; even_seq is the even value returned by l3_slot_seq_begin_write.
 *   ensures:    transitions slot seq to next even value with release ordering.
 *   terminates: always (O(1)).
 *   effects:    mutates slot seq atomic.
 */
static inline void l3_slot_seq_end_write(kira_l3_obj_slot_t *s, uint32_t even_seq) {
    atomic_store_explicit(l3_slot_seq_ptr(s), even_seq + 2u, memory_order_release);
}

/*
 * Truss contract (extended defer/quota/ns-key metadata accessor):
 *   requires:   mgr == NULL or initialized kira_l3_obj_mgr_t.
 *   ensures:    returns validated kira_l3_defer_ext_t* iff magic matches, else NULL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline kira_l3_defer_ext_t *l3_mgr_ext(const kira_l3_obj_mgr_t *mgr) {
    if (mgr == NULL || mgr->defer_buf.ptr == NULL) {
        return NULL;
    }
    kira_l3_defer_ext_t *ext = (kira_l3_defer_ext_t *)mgr->defer_buf.ptr;
    if (ext->magic != KIRA_L3_DEFER_EXT_MAGIC) {
        return NULL;
    }
    return ext;
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    returns deterministic 0-float INT8 score in [0, 127]; saturates at 127.
 *   terminates: always (O(1), branch-free clamping).
 *   effects:    none (pure).
 */
static int8_t kira_l3_obj_score_guard_i8(uint32_t mac_failures,
                                         uint32_t stale_uaf_hits,
                                         uint32_t escalation_hits,
                                         uint8_t retry_lockout) {
    uint32_t score = (mac_failures > 4u ? 4u : mac_failures) * 20u +
                     (stale_uaf_hits > 4u ? 4u : stale_uaf_hits) * 16u +
                     (escalation_hits > 4u ? 4u : escalation_hits) * 12u +
                     (uint32_t)retry_lockout * 10u;
    if (score > 127u) {
        score = 127u;
    }
    return (int8_t)score;
}

/*
 * Truss contract (0-float INT8 batch pressure/security guard):
 *   requires:   mgr == NULL or initialized kira_l3_obj_mgr_t.
 *   ensures:    returns deterministic 0-float INT8 risk score in [0, 127];
 *               returns 127 (fail-closed) if mgr == NULL, batch_size == 0,
 *               or CapVault secret is zero.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
int8_t kira_l3_obj_batch_guard_i8(const kira_l3_obj_mgr_t *mgr,
                                  uint32_t batch_size,
                                  uint32_t max_retry_lockout) {
    if (mgr == NULL || batch_size == 0u ||
        (mgr->cap_secret[0] == 0u && mgr->cap_secret[1] == 0u)) {
        return (int8_t)127;
    }
    uint8_t clamped_lockout = (max_retry_lockout > 255u) ? 255u : (uint8_t)max_retry_lockout;
    uint32_t base = (uint32_t)kira_l3_obj_score_guard_i8(mgr->mac_failures,
                                                         mgr->stale_uaf_blocked,
                                                         mgr->escalations_denied,
                                                         clamped_lockout);
    uint32_t ns_pen = (mgr->ns_race_blocked > 4u ? 4u : mgr->ns_race_blocked) * 8u;
    uint32_t batch_pen = (batch_size > 1024u) ? 20u : (batch_size / 64u);
    uint32_t total = base + ns_pen + batch_pen;
    if (total > 127u) {
        total = 127u;
    }
    return (int8_t)total;
}

/*
 * Truss contract:
 *   requires:   secret != NULL (2x uint64_t), s != NULL.
 *   ensures:    returns deterministic 64-bit keyed CapVault MAC over slot metadata.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static uint64_t kira_l3_cap_sign(const uint64_t secret[2],
                                 const kira_l3_obj_slot_t *s) {
    if (secret == NULL || s == NULL) {
        return 0u;
    }
    uint64_t h = secret[0] ^ 0xCBF29CE484222325ULL;
    const uint64_t fields[5] = {
        s->object_id,
        (uint64_t)s->native_id,
        ((uint64_t)s->owner_uid << 32) | (uint64_t)s->granted_mask,
        ((uint64_t)s->gen_id << 32) | (uint64_t)s->type,
        secret[1]
    };
    for (size_t i = 0u; i < 5u; ++i) {
        h ^= fields[i];
        h *= 0x100000001B3ULL;
        h ^= (h >> 29);
    }
    return h;
}

/*
 * Truss contract:
 *   requires:   a and b are 64-bit MAC tags.
 *   ensures:    returns true iff a == b using constant-time bitwise fold.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static bool kira_l3_cap_verify_ct(uint64_t a, uint64_t b) {
    volatile uint64_t diff = a ^ b;
    return diff == 0u;
}

/*
 * Truss contract (Layer-3 packed 64-bit capability handle):
 *   requires:   global_idx < (uint64_t)KIRA_L3_MAX_DIR_SLABS * KIRA_L3_SLOTS_PER_SLAB,
 *               is_valid_type(type), gen_id != 0u.
 *   ensures:    returns non-zero packed [gen_id:32 | type:4 | slab_idx:13 | slot_idx:15] token,
 *               or KIRA_HANDLE_INVALID on invalid arguments.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_handle_t l3_pack_handle(uint64_t global_idx,
                                    kira_obj_type_t type,
                                    uint32_t gen_id) {
    uint64_t slab_idx = global_idx >> KIRA_L3_SLAB_IDX_SHIFT;
    uint64_t slot_idx = global_idx & KIRA_L3_SLOT_IDX_MASK;
    if (slab_idx >= KIRA_L3_MAX_DIR_SLABS || gen_id == 0u || !is_valid_type(type)) {
        return KIRA_HANDLE_INVALID;
    }
    return ((uint64_t)gen_id << KIRA_L3_GEN_SHIFT) |
           (((uint64_t)(uint32_t)type & KIRA_L3_TYPE_MASK) << KIRA_L3_TYPE_SHIFT) |
           ((slab_idx & KIRA_L3_SLAB_IDX_MASK) << KIRA_L3_SLAB_IDX_SHIFT) |
           slot_idx;
}

/*
 * Truss contract (Layer-3 capability handle decode):
 *   requires:   out_global_idx != NULL, out_type != NULL, out_gen != NULL.
 *   ensures:    on KIRA_OBJ_OK, extracts valid global_idx, type, and non-zero gen_id;
 *               on error, zeroes outputs.
 *   terminates: always (O(1)).
 *   effects:    writes *out_global_idx, *out_type, *out_gen.
 */
static kira_obj_err_t l3_unpack_handle(kira_handle_t handle,
                                       uint64_t *out_global_idx,
                                       kira_obj_type_t *out_type,
                                       uint32_t *out_gen) {
    if (out_global_idx != NULL) {
        *out_global_idx = 0u;
    }
    if (out_type != NULL) {
        *out_type = KIRA_OBJ_NONE;
    }
    if (out_gen != NULL) {
        *out_gen = 0u;
    }
    if (out_global_idx == NULL || out_type == NULL || out_gen == NULL ||
        handle == KIRA_HANDLE_INVALID) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t gen      = (uint32_t)(handle >> KIRA_L3_GEN_SHIFT);
    uint32_t raw_type = (uint32_t)((handle >> KIRA_L3_TYPE_SHIFT) & KIRA_L3_TYPE_MASK);
    uint64_t slab_idx = (handle >> KIRA_L3_SLAB_IDX_SHIFT) & KIRA_L3_SLAB_IDX_MASK;
    uint64_t slot_idx = handle & KIRA_L3_SLOT_IDX_MASK;
    if (gen == 0u || !is_valid_type((kira_obj_type_t)raw_type) ||
        slab_idx >= KIRA_L3_MAX_DIR_SLABS) {
        return KIRA_OBJ_ERR_INVALID;
    }
    *out_global_idx = (slab_idx << KIRA_L3_SLAB_IDX_SHIFT) | slot_idx;
    *out_type       = (kira_obj_type_t)raw_type;
    *out_gen        = gen;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   mgr != NULL, global_idx < (uint64_t)mgr->num_slabs * KIRA_L3_SLOTS_PER_SLAB.
 *   ensures:    returns pointer to 64 B slot in the corresponding 2 MiB HugePage slab, or NULL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_l3_obj_slot_t *kira_l3_slot_ptr(const kira_l3_obj_mgr_t *mgr, uint64_t global_idx) {
    if (mgr == NULL || mgr->dir_buf.ptr == NULL) {
        return NULL;
    }
    uint64_t slab_idx = global_idx >> KIRA_L3_SLAB_IDX_SHIFT;
    uint64_t local_idx = global_idx & KIRA_L3_SLOT_IDX_MASK;
    if (slab_idx >= mgr->num_slabs) {
        return NULL;
    }
    const kira_huge_buf_t *slabs = (const kira_huge_buf_t *)mgr->dir_buf.ptr;
    if (slabs[slab_idx].ptr == NULL) {
        return NULL;
    }
    kira_l3_obj_slot_t *base = (kira_l3_obj_slot_t *)slabs[slab_idx].ptr;
    return &base[local_idx];
}

/*
 * Truss contract (seqlock-consistent handle resolution + CapVault MAC + lockout guard):
 *   requires:   mgr != NULL, out_global_idx != NULL, out_slot != NULL.
 *   ensures:    on KIRA_OBJ_OK, *out_slot matched an even-to-even seqlock snapshot that is active,
 *               non-deleting, matches handle gen/type, is below KIRA_L3_CAP_MAX_RETRIES, and
 *               passes constant-time CapVault MAC check. Never increments retry_lockout on a torn read.
 *   terminates: always (bounded by KIRA_L3_SEQLOCK_RETRIES).
 *   effects:    writes *out_global_idx, *out_slot, optional *out_snap; updates telemetry counters
 *               and slot retry_lockout/prio_guard on confirmed MAC mismatch.
 */
static kira_obj_err_t l3_resolve_and_verify_snap(kira_l3_obj_mgr_t *mgr,
                                                 kira_handle_t handle,
                                                 uint64_t *out_global_idx,
                                                 kira_l3_obj_slot_t **out_slot,
                                                 kira_obj_info_t *out_snap) {
    if (out_global_idx != NULL) {
        *out_global_idx = 0u;
    }
    if (out_slot != NULL) {
        *out_slot = NULL;
    }
    if (out_snap != NULL) {
        memset(out_snap, 0, sizeof(*out_snap));
    }
    if (mgr == NULL || out_global_idx == NULL || out_slot == NULL) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint64_t gidx = 0u;
    kira_obj_type_t htype = KIRA_OBJ_NONE;
    uint32_t hgen = 0u;
    kira_obj_err_t rc = l3_unpack_handle(handle, &gidx, &htype, &hgen);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    kira_l3_obj_slot_t *s = kira_l3_slot_ptr(mgr, gidx);
    if (s == NULL) {
        return KIRA_OBJ_ERR_INVALID;
    }

    kira_l3_obj_slot_t snap;
    uint32_t cur_state = 0u;
    bool consistent = false;
    _Atomic uint32_t *sp = l3_slot_seq_ptr(s);

    for (uint32_t attempt = 0u; attempt < KIRA_L3_SEQLOCK_RETRIES; ++attempt) {
        uint32_t seq1 = atomic_load_explicit(sp, memory_order_acquire);
        if ((seq1 & 1u) != 0u) {
            continue;
        }
        memset(&snap, 0, sizeof(snap));
        snap.object_id     = s->object_id;
        snap.native_id     = s->native_id;
        snap.cap_mac_tag   = s->cap_mac_tag;
        snap.owner_uid     = s->owner_uid;
        snap.granted_mask  = s->granted_mask;
        snap.gen_id        = s->gen_id;
        snap.type          = s->type;
        snap.active        = s->active;
        snap.retry_lockout = s->retry_lockout;
        cur_state = atomic_load_explicit(&s->refcnt_state, memory_order_acquire);
        atomic_thread_fence(memory_order_acquire);
        uint32_t seq2 = atomic_load_explicit(sp, memory_order_acquire);
        if (seq1 == seq2) {
            consistent = true;
            break;
        }
    }
    if (!consistent) {
        /* Fail-closed without falsely incrementing retry_lockout on writer contention */
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }

    if (!snap.active || snap.gen_id != hgen || (uint32_t)snap.type != (uint32_t)htype ||
        snap.object_id == 0u || (cur_state & KIRA_L3_REF_DELETING) != 0u) {
        if (mgr->stale_uaf_blocked < UINT32_MAX) {
            mgr->stale_uaf_blocked++;
        }
        return KIRA_OBJ_ERR_STALE_HANDLE;
    }
    if (snap.retry_lockout >= KIRA_L3_CAP_MAX_RETRIES) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    uint64_t expect_mac = kira_l3_cap_sign(mgr->cap_secret, &snap);
    if (!kira_l3_cap_verify_ct(expect_mac, snap.cap_mac_tag)) {
        uint32_t even_seq = l3_slot_seq_begin_write(s);
        if (s->retry_lockout < KIRA_L3_CAP_MAX_RETRIES) {
            s->retry_lockout++;
        }
        if (mgr->mac_failures < UINT32_MAX) {
            mgr->mac_failures++;
        }
        s->prio_guard = kira_l3_obj_score_guard_i8(mgr->mac_failures,
                                                   mgr->stale_uaf_blocked,
                                                   mgr->escalations_denied,
                                                   s->retry_lockout);
        l3_slot_seq_end_write(s, even_seq);
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }

    if (out_snap != NULL) {
        out_snap->object_id    = snap.object_id;
        out_snap->native_id    = snap.native_id;
        out_snap->owner_uid    = snap.owner_uid;
        out_snap->granted_mask = snap.granted_mask;
        out_snap->gen_id       = snap.gen_id;
        out_snap->refcount     = cur_state & KIRA_L3_REF_MASK;
        out_snap->type         = (kira_obj_type_t)snap.type;
    }
    *out_global_idx = gidx;
    *out_slot = s;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract: l3_resolve_and_verify
 *   requires:   mgr != NULL, out_global_idx != NULL, out_slot != NULL.
 *   ensures:    delegates to l3_resolve_and_verify_snap with snap == NULL; returns
 *               KIRA_OBJ_OK with resolved slot/index or error status without OOB access.
 *   terminates: always (O(1)).
 *   effects:    writes *out_global_idx and *out_slot on success.
 */
static kira_obj_err_t l3_resolve_and_verify(kira_l3_obj_mgr_t *mgr,
                                            kira_handle_t handle,
                                            uint64_t *out_global_idx,
                                            kira_l3_obj_slot_t **out_slot) {
    return l3_resolve_and_verify_snap(mgr, handle, out_global_idx, out_slot, NULL);
}

/*
 * Truss contract:
 *   requires:   mgr != NULL.
 *   ensures:    allocates one 2 MiB HugePage slab (32,768 x 64 B slots), validates via
 *               kira_huge_truss_buf_valid, and links all slots into mgr->free_head in O(N_slab).
 *   terminates: always (32,768 iterations).
 *   effects:    allocates 2 MiB HugePage mapping and updates mgr->num_slabs / free_head.
 */
kira_obj_err_t kira_l3_grow_slab(kira_l3_obj_mgr_t *mgr) {
    if (mgr == NULL || mgr->dir_buf.ptr == NULL || mgr->num_slabs >= mgr->max_slabs) {
        return KIRA_OBJ_ERR_FULL;
    }
    kira_huge_buf_t *slabs = (kira_huge_buf_t *)mgr->dir_buf.ptr;
    uint32_t sidx = mgr->num_slabs;
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &slabs[sidx]) ||
        !kira_huge_truss_buf_valid(&slabs[sidx], KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&slabs[sidx]);
        return KIRA_OBJ_ERR_FULL;
    }

    kira_l3_obj_slot_t *arr = (kira_l3_obj_slot_t *)slabs[sidx].ptr;
    uint64_t base_idx = (uint64_t)sidx * KIRA_L3_SLOTS_PER_SLAB;
    for (uint32_t i = 0u; i < KIRA_L3_SLOTS_PER_SLAB; ++i) {
        atomic_init(&arr[i].refcnt_state, 0u);
        atomic_init(l3_slot_seq_ptr(&arr[i]), 0u);
        l3_slot_quota_idx_set(&arr[i], KIRA_L3_QUOTA_NONE);
        atomic_init(l3_slot_ns_refs_ptr(&arr[i]), 0u);
        arr[i].next_free = (i + 1u < KIRA_L3_SLOTS_PER_SLAB)
                               ? (base_idx + (uint64_t)(i + 1u))
                               : mgr->free_head;
    }
    mgr->free_head = base_idx;
    mgr->num_slabs++;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   mgr == NULL or initialized kira_l3_obj_mgr_t.
 *   ensures:    releases all 2 MiB HugePage slabs, directory, namespace, and defer buffers.
 *   terminates: always (O(num_slabs)).
 *   effects:    unmaps/frees all arenas and zeroes *mgr.
 */
void kira_l3_obj_mgr_destroy(kira_l3_obj_mgr_t *mgr) {
    if (mgr == NULL) {
        return;
    }
    if (mgr->dir_buf.ptr != NULL) {
        kira_huge_buf_t *slabs = (kira_huge_buf_t *)mgr->dir_buf.ptr;
        for (uint32_t i = 0u; i < mgr->num_slabs; ++i) {
            kira_huge_free(&slabs[i]);
        }
        kira_huge_free(&mgr->dir_buf);
    }
    kira_huge_free(&mgr->ns_buf);
    if (mgr->defer_buf.ptr != NULL) {
        kira_l3_defer_ext_t *ext = l3_mgr_ext(mgr);
        if (ext != NULL) {
            for (uint32_t i = 0u; i < mgr->num_slabs && i < KIRA_L3_MAX_DIR_SLABS; ++i) {
                if (ext->audit_slabs[i].ptr != NULL) {
                    kira_huge_free(&ext->audit_slabs[i]);
                }
            }
        }
        kira_huge_free(&mgr->defer_buf);
    }
    memset(mgr, 0, sizeof(*mgr));
}

/*
 * Truss contract (extended Layer-3 manager init with mandatory non-zero secret):
 *   requires:   mgr != NULL, initial_slabs >= 1, max_slabs >= initial_slabs && <= KIRA_L3_MAX_DIR_SLABS,
 *               secret != NULL && (secret[0] != 0 || secret[1] != 0).
 *   ensures:    rejects zero secret with KIRA_OBJ_ERR_INVALID; initializes 2-level radix directory with
 *               initial_slabs 2 MiB HugePage slabs (no 4 MiB cap), extended defer/quota/keyed-NS state,
 *               and Robin-Hood namespace directory.
 *   terminates: always (bounded by initial_slabs * 32,768 + KIRA_L3_QUOTA_BUCKETS).
 *   effects:    allocates HugePage arenas and writes *mgr.
 */
kira_obj_err_t kira_l3_obj_mgr_init_ex(kira_l3_obj_mgr_t *mgr,
                                       uint32_t initial_slabs,
                                       uint32_t max_slabs,
                                       const uint64_t secret[2]) {
    if (mgr == NULL || initial_slabs == 0u || max_slabs < initial_slabs ||
        max_slabs > KIRA_L3_MAX_DIR_SLABS || secret == NULL ||
        (secret[0] == 0u && secret[1] == 0u)) {
        return KIRA_OBJ_ERR_INVALID;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->free_head = KIRA_L3_FREE_NONE;
    mgr->max_slabs = max_slabs;
    mgr->cap_secret[0] = secret[0];
    mgr->cap_secret[1] = secret[1];

    size_t dir_bytes = (size_t)max_slabs * sizeof(kira_huge_buf_t);
    if (!kira_huge_alloc_tier(dir_bytes, KIRA_HUGE_TIER_64K, true, &mgr->dir_buf)) {
        return KIRA_OBJ_ERR_FULL;
    }
    if (!kira_huge_alloc_tier(sizeof(kira_l3_defer_ext_t), KIRA_HUGE_TIER_NONE, true, &mgr->defer_buf)) {
        kira_l3_obj_mgr_destroy(mgr);
        return KIRA_OBJ_ERR_FULL;
    }
    kira_l3_defer_ext_t *ext = (kira_l3_defer_ext_t *)mgr->defer_buf.ptr;
    ext->magic = KIRA_L3_DEFER_EXT_MAGIC;
    ext->quota_configured = 0u;
    /* Domain-separated keyed namespace hash key derived from CapVault secret */
    ext->ns_hash_key[0] = secret[0] ^ 0xA0761D6478BD642FULL;
    ext->ns_hash_key[1] = secret[1] ^ 0xE7037ED1A0B428DBULL;
    for (uint32_t i = 0u; i < KIRA_L3_QUOTA_BUCKETS; ++i) {
        atomic_init(&ext->quotas[i].used, 0u);
    }
    mgr->defer_q = &ext->q;

    size_t ns_bytes = (size_t)KIRA_L3_NS_BUCKETS * sizeof(kira_l3_ns_entry_t);
    if (!kira_huge_alloc_tier(ns_bytes, KIRA_HUGE_TIER_64K, true, &mgr->ns_buf)) {
        kira_l3_obj_mgr_destroy(mgr);
        return KIRA_OBJ_ERR_FULL;
    }

    for (uint32_t i = 0u; i < initial_slabs; ++i) {
        kira_obj_err_t rc = kira_l3_grow_slab(mgr);
        if (rc != KIRA_OBJ_OK) {
            kira_l3_obj_mgr_destroy(mgr);
            return rc;
        }
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   mgr != NULL, initial_slabs >= 1, max_slabs >= initial_slabs && <= KIRA_L3_MAX_DIR_SLABS.
 *   ensures:    initializes manager via kira_l3_obj_mgr_init_ex with default non-zero seed.
 *   terminates: always (bounded by initial_slabs * 32,768 + KIRA_L3_QUOTA_BUCKETS).
 *   effects:    allocates HugePage arenas and writes *mgr.
 */
kira_obj_err_t kira_l3_obj_mgr_init(kira_l3_obj_mgr_t *mgr,
                                    uint32_t initial_slabs,
                                    uint32_t max_slabs) {
    const uint64_t default_secret[2] = {
        0x9E3779B97F4A7C15ULL,
        0xBF58476D1CE4E5B9ULL
    };
    return kira_l3_obj_mgr_init_ex(mgr, initial_slabs, max_slabs, default_secret);
}

/*
 * Truss contract (per-UID handle quota configuration):
 *   requires:   mgr != NULL with extended defer/quota metadata.
 *   ensures:    inserts or updates quota bucket for uid with handle cap limit;
 *               returns KIRA_OBJ_ERR_FULL if all KIRA_L3_QUOTA_BUCKETS are occupied.
 *   terminates: always (bounded by KIRA_L3_QUOTA_BUCKETS).
 *   effects:    updates ext->quotas[] and ext->quota_configured.
 */
kira_obj_err_t kira_l3_quota_set_uid(kira_l3_obj_mgr_t *mgr,
                                     uint32_t uid,
                                     uint32_t limit) {
    kira_l3_defer_ext_t *ext = l3_mgr_ext(mgr);
    if (ext == NULL) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t start = (uid * 2654435761u) % KIRA_L3_QUOTA_BUCKETS;
    uint32_t free_idx = KIRA_L3_QUOTA_NONE;
    for (uint32_t p = 0u; p < KIRA_L3_QUOTA_BUCKETS; ++p) {
        uint32_t b = (start + p) % KIRA_L3_QUOTA_BUCKETS;
        if (ext->quotas[b].active) {
            if (ext->quotas[b].uid == uid) {
                ext->quotas[b].limit = limit;
                ext->quota_configured = 1u;
                return KIRA_OBJ_OK;
            }
        } else if (free_idx == KIRA_L3_QUOTA_NONE) {
            free_idx = b;
        }
    }
    if (free_idx == KIRA_L3_QUOTA_NONE) {
        return KIRA_OBJ_ERR_FULL;
    }
    ext->quotas[free_idx].uid = uid;
    ext->quotas[free_idx].limit = limit;
    atomic_store_explicit(&ext->quotas[free_idx].used, 0u, memory_order_release);
    ext->quotas[free_idx].active = 1u;
    ext->quota_configured = 1u;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (lock-free per-UID quota charge):
 *   requires:   ext == NULL or valid kira_l3_defer_ext_t*; out_idx != NULL.
 *   ensures:    if uid has an active quota bucket, atomically increments used iff cur < limit;
 *               returns KIRA_OBJ_ERR_FULL when limit is reached; sets *out_idx to bucket or KIRA_L3_QUOTA_NONE.
 *   terminates: always (bounded probe + CAS retry loop).
 *   effects:    atomically increments quota entry used counter and writes *out_idx.
 */
static kira_obj_err_t l3_quota_try_charge(kira_l3_defer_ext_t *ext,
                                          uint32_t uid,
                                          uint32_t *out_idx) {
    *out_idx = KIRA_L3_QUOTA_NONE;
    if (ext == NULL || !ext->quota_configured) {
        return KIRA_OBJ_OK;
    }
    uint32_t start = (uid * 2654435761u) % KIRA_L3_QUOTA_BUCKETS;
    for (uint32_t p = 0u; p < KIRA_L3_QUOTA_BUCKETS; ++p) {
        uint32_t b = (start + p) % KIRA_L3_QUOTA_BUCKETS;
        kira_l3_quota_entry_t *qe = &ext->quotas[b];
        if (!qe->active) {
            continue;
        }
        if (qe->uid != uid) {
            continue;
        }
        uint32_t cur = atomic_load_explicit(&qe->used, memory_order_acquire);
        for (;;) {
            if (cur >= qe->limit) {
                return KIRA_OBJ_ERR_FULL;
            }
            if (atomic_compare_exchange_weak_explicit(&qe->used, &cur, cur + 1u,
                                                      memory_order_acq_rel,
                                                      memory_order_acquire)) {
                *out_idx = b;
                return KIRA_OBJ_OK;
            }
        }
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (lock-free per-UID quota return):
 *   requires:   ext == NULL or valid kira_l3_defer_ext_t*.
 *   ensures:    atomically decrements ext->quotas[quota_idx].used without underflow.
 *   terminates: always (bounded CAS retry loop).
 *   effects:    atomically decrements quota entry used counter.
 */
static void l3_quota_return_idx(kira_l3_defer_ext_t *ext, uint32_t quota_idx) {
    if (ext == NULL || quota_idx >= KIRA_L3_QUOTA_BUCKETS) {
        return;
    }
    kira_l3_quota_entry_t *qe = &ext->quotas[quota_idx];
    uint32_t cur = atomic_load_explicit(&qe->used, memory_order_acquire);
    while (cur > 0u) {
        if (atomic_compare_exchange_weak_explicit(&qe->used, &cur, cur - 1u,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            return;
        }
    }
}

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
                                   uint32_t *out_refcnt) {
    if (out_refcnt != NULL) {
        *out_refcnt = 0u;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }

    uint32_t cur = atomic_load_explicit(&s->refcnt_state, memory_order_acquire);
    for (;;) {
        if ((cur & KIRA_L3_REF_DELETING) != 0u) {
            if (mgr->stale_uaf_blocked < UINT32_MAX) {
                mgr->stale_uaf_blocked++;
            }
            return KIRA_OBJ_ERR_STALE_HANDLE;
        }
        uint32_t cnt = cur & KIRA_L3_REF_MASK;
        if (cnt == 0u) {
            /* NT5 0->1 CAS guard: never resurrect a zero-refcount object */
            return KIRA_OBJ_ERR_UNDERFLOW;
        }
        if (cnt >= KIRA_OBJ_REFCOUNT_MAX) {
            return KIRA_OBJ_ERR_OVERFLOW;
        }
        uint32_t desired = (cur & ~KIRA_L3_REF_MASK) | (cnt + 1u);
        if (atomic_compare_exchange_weak_explicit(&s->refcnt_state, &cur, desired,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            if (out_refcnt != NULL) {
                *out_refcnt = cnt + 1u;
            }
            return KIRA_OBJ_OK;
        }
    }
}

/*
 * Truss contract:
 *   requires:   mgr != NULL && mgr->defer_q != NULL.
 *   ensures:    drains all pending deferred-delete slots, advancing gen_id and pushing to O(1) free-list.
 *   terminates: always (bounded by KIRA_L3_DEFER_CAP).
 *   effects:    mutates slots, mgr->free_head, mgr->active_count, and mgr->defer_q.
 */
uint32_t kira_l3_defer_drain(kira_l3_obj_mgr_t *mgr) {
    if (mgr == NULL || mgr->defer_q == NULL) {
        return 0u;
    }
    kira_l3_defer_q_t *q = mgr->defer_q;
    kira_l3_defer_ext_t *ext = l3_mgr_ext(mgr);
    if (q->head >= KIRA_L3_DEFER_CAP || q->count > KIRA_L3_DEFER_CAP) {
        return 0u;
    }
    uint32_t drained = 0u;
    while (q->count > 0u) {
        uint64_t gidx = q->ring[q->head];
        q->head = (q->head + 1u) % KIRA_L3_DEFER_CAP;
        q->count--;

        kira_l3_obj_slot_t *s = kira_l3_slot_ptr(mgr, gidx);
        if (s != NULL) {
            uint32_t even_seq = l3_slot_seq_begin_write(s);
            uint32_t qidx = l3_slot_quota_idx_get(s);
            if (qidx != KIRA_L3_QUOTA_NONE) {
                l3_quota_return_idx(ext, qidx);
            }
            if (ext != NULL) {
                uint64_t sidx = gidx >> KIRA_L3_SLAB_IDX_SHIFT;
                uint64_t lidx = gidx & KIRA_L3_SLOT_IDX_MASK;
                if (sidx < KIRA_L3_MAX_DIR_SLABS && ext->audit_slabs[sidx].ptr != NULL) {
                    kira_l3_audit_sidecar_t *sc =
                        (kira_l3_audit_sidecar_t *)ext->audit_slabs[sidx].ptr;
                    atomic_store_explicit(&sc[lidx].audit_mask, 0u, memory_order_release);
                    sc[lidx].scope_tag = 0u;
                }
            }
            uint32_t bumped = next_gen_id(s->gen_id);
            memset(s, 0, sizeof(*s));
            s->gen_id = bumped;
            atomic_init(&s->refcnt_state, 0u);
            l3_slot_quota_idx_set(s, KIRA_L3_QUOTA_NONE);
            atomic_init(l3_slot_ns_refs_ptr(s), 0u);
            s->next_free = mgr->free_head;
            mgr->free_head = gidx;
            l3_slot_seq_end_write(s, even_seq);
            if (mgr->active_count > 0u) {
                mgr->active_count--;
            }
            drained++;
        }
    }
    if (UINT32_MAX - q->drained_total >= drained) {
        q->drained_total += drained;
    } else {
        q->drained_total = UINT32_MAX;
    }
    return drained;
}

/*
 * Truss contract (parallel per-slab audit sidecar accessor):
 *   requires:   ext != NULL, gidx < (uint64_t)KIRA_L3_MAX_DIR_SLABS * KIRA_L3_SLOTS_PER_SLAB.
 *   ensures:    returns pointer to 8 B sidecar for gidx, lazily allocating the 256 KiB slab
 *               sidecar buffer when create is true; returns NULL on bounds error or OOM.
 *   terminates: always (O(1) steady-state; bounded slab zero-init on first touch).
 *   effects:    may allocate ext->audit_slabs[sidx] when create is true.
 */
static kira_l3_audit_sidecar_t *l3_audit_sidecar_get(kira_l3_defer_ext_t *ext,
                                                     uint64_t gidx,
                                                     bool create) {
    if (ext == NULL) {
        return NULL;
    }
    uint64_t sidx = gidx >> KIRA_L3_SLAB_IDX_SHIFT;
    uint64_t lidx = gidx & KIRA_L3_SLOT_IDX_MASK;
    if (sidx >= KIRA_L3_MAX_DIR_SLABS) {
        return NULL;
    }
    if (ext->audit_slabs[sidx].ptr == NULL) {
        if (!create) {
            return NULL;
        }
        size_t sidecar_bytes = (size_t)KIRA_L3_SLOTS_PER_SLAB * sizeof(kira_l3_audit_sidecar_t);
        if (!kira_huge_alloc_tier(sidecar_bytes, KIRA_HUGE_TIER_64K, true,
                                  &ext->audit_slabs[sidx])) {
            return NULL;
        }
        kira_l3_audit_sidecar_t *arr = (kira_l3_audit_sidecar_t *)ext->audit_slabs[sidx].ptr;
        for (uint32_t i = 0u; i < KIRA_L3_SLOTS_PER_SLAB; ++i) {
            atomic_init(&arr[i].audit_mask, 0u);
            arr[i].scope_tag = 0u;
        }
    }
    kira_l3_audit_sidecar_t *arr = (kira_l3_audit_sidecar_t *)ext->audit_slabs[sidx].ptr;
    return &arr[lidx];
}

/*
 * Truss contract (NT5-style one-shot atomic audit_mask CAS latch):
 *   requires:   mgr != NULL, right_mask != 0, (right_mask & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    verifies handle and CapVault MAC, then atomically latches right_mask into the
 *               parallel slab sidecar audit_mask via atomic_compare_exchange_weak_explicit;
 *               writes exact newly latched bits (right_mask & ~prev) to *out_newly_latched so
 *               each right emits an audit event at most once per handle lifetime.
 *   terminates: always (bounded CAS retry loop on live slot sidecar).
 *   effects:    may lazily allocate slab sidecar, updates sidecar audit_mask, writes *out_newly_latched.
 */
static kira_obj_err_t kira_l3_obj_audit_latch(kira_l3_obj_mgr_t *mgr,
                                              kira_handle_t handle,
                                              uint32_t right_mask,
                                              uint32_t *out_newly_latched) {
    if (out_newly_latched != NULL) {
        *out_newly_latched = 0u;
    }
    if (mgr == NULL || right_mask == 0u ||
        (right_mask & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    kira_l3_defer_ext_t *ext = l3_mgr_ext(mgr);
    if (ext == NULL) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    kira_l3_audit_sidecar_t *sc = l3_audit_sidecar_get(ext, gidx, true);
    if (sc == NULL) {
        return KIRA_OBJ_ERR_FULL;
    }
    uint32_t cur = atomic_load_explicit(&sc->audit_mask, memory_order_acquire);
    for (;;) {
        uint32_t next = cur | right_mask;
        if (next == cur) {
            if (out_newly_latched != NULL) {
                *out_newly_latched = 0u;
            }
            return KIRA_OBJ_OK;
        }
        if (atomic_compare_exchange_weak_explicit(&sc->audit_mask, &cur, next,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            if (out_newly_latched != NULL) {
                *out_newly_latched = right_mask & ~cur;
            }
            return KIRA_OBJ_OK;
        }
    }
}

/*
 * Truss contract (NT 3.5-style MAXIMUM_ALLOWED & generic access mapping):
 *   requires:   is_valid_type(type), desired_access != 0, out_mapped != NULL,
 *               (granted_ceiling & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    zeroes *out_mapped on entry/error; rejects unknown bits with KIRA_OBJ_ERR_INVALID;
 *               maps KIRA_L3_MAXIMUM_ALLOWED to granted_ceiling (denying if 0); maps generic bits
 *               via .rodata KIRA_L3_GENERIC_MAPS and fails closed with KIRA_OBJ_ERR_ACCESS_DENIED
 *               if granted_ceiling != 0 and any mapped bit exceeds granted_ceiling.
 *   terminates: always (O(1), branch-bounded).
 *   effects:    writes *out_mapped when non-NULL; no table state mutated.
 */
static kira_obj_err_t kira_l3_map_generic_rights(kira_obj_type_t type,
                                                 uint32_t desired_access,
                                                 uint32_t granted_ceiling,
                                                 uint32_t *out_mapped) {
    if (out_mapped != NULL) {
        *out_mapped = 0u;
    }
    if (out_mapped == NULL || !is_valid_type(type) || desired_access == 0u ||
        (granted_ceiling & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u ||
        (desired_access & ~(KIRA_OBJ_RIGHT_ALL_VALID | KIRA_L3_GENERIC_KNOWN_MASK)) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if ((desired_access & KIRA_L3_MAXIMUM_ALLOWED) != 0u) {
        if (granted_ceiling == 0u) {
            return KIRA_OBJ_ERR_ACCESS_DENIED;
        }
        *out_mapped = granted_ceiling;
        return KIRA_OBJ_OK;
    }
    const kira_l3_generic_map_t *m = &KIRA_L3_GENERIC_MAPS[(uint32_t)type];
    uint32_t mapped = desired_access & KIRA_OBJ_RIGHT_ALL_VALID;
    if ((desired_access & KIRA_L3_GENERIC_READ) != 0u) {
        mapped |= m->generic_read;
    }
    if ((desired_access & KIRA_L3_GENERIC_WRITE) != 0u) {
        mapped |= m->generic_write;
    }
    if ((desired_access & KIRA_L3_GENERIC_EXECUTE) != 0u) {
        mapped |= m->generic_exec;
    }
    if ((desired_access & KIRA_L3_GENERIC_ALL) != 0u) {
        mapped |= m->generic_all;
    }
    if (mapped == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if (granted_ceiling != 0u && (mapped & ~granted_ceiling) != 0u) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    *out_mapped = mapped;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   mgr != NULL, out_handle != NULL, valid type, object_id != 0,
 *               granted_mask != 0 and within KIRA_OBJ_RIGHT_ALL_VALID.
 *   ensures:    enforces per-UID quota if configured, O(1) allocates from free_head (growing a new
 *               2 MiB slab if empty), sets refcnt = 1, signs CapVault MAC under seqlock, and writes
 *               packed 64-bit capability handle to *out_handle.
 *   terminates: always (O(1) steady-state; bounded slab init on growth).
 *   effects:    mutates quota counter, mgr->free_head, slot metadata/seq, mgr->active_count,
 *               mgr->total_allocs, *out_handle.
 */
kira_obj_err_t kira_l3_obj_alloc(kira_l3_obj_mgr_t *mgr,
                                 kira_obj_type_t type,
                                 uint64_t object_id,
                                 int64_t native_id,
                                 uint32_t owner_uid,
                                 uint32_t granted_mask,
                                 kira_handle_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = KIRA_HANDLE_INVALID;
    }
    if (mgr == NULL || out_handle == NULL || !is_valid_type(type) ||
        object_id == 0u || granted_mask == 0u ||
        (granted_mask & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    kira_l3_defer_ext_t *ext = l3_mgr_ext(mgr);
    uint32_t quota_idx = KIRA_L3_QUOTA_NONE;
    kira_obj_err_t qrc = l3_quota_try_charge(ext, owner_uid, &quota_idx);
    if (qrc != KIRA_OBJ_OK) {
        return qrc;
    }
    if (mgr->free_head == KIRA_L3_FREE_NONE) {
        (void)kira_l3_defer_drain(mgr);
    }
    if (mgr->free_head == KIRA_L3_FREE_NONE) {
        kira_obj_err_t grc = kira_l3_grow_slab(mgr);
        if (grc != KIRA_OBJ_OK) {
            if (quota_idx != KIRA_L3_QUOTA_NONE) {
                l3_quota_return_idx(ext, quota_idx);
            }
            return grc;
        }
    }

    uint64_t gidx = mgr->free_head;
    kira_l3_obj_slot_t *s = kira_l3_slot_ptr(mgr, gidx);
    if (s == NULL) {
        if (quota_idx != KIRA_L3_QUOTA_NONE) {
            l3_quota_return_idx(ext, quota_idx);
        }
        return KIRA_OBJ_ERR_FULL;
    }
    uint32_t gen = next_gen_id(s->gen_id);
    kira_handle_t packed = l3_pack_handle(gidx, type, gen);
    if (packed == KIRA_HANDLE_INVALID) {
        if (quota_idx != KIRA_L3_QUOTA_NONE) {
            l3_quota_return_idx(ext, quota_idx);
        }
        return KIRA_OBJ_ERR_INVALID;
    }
    mgr->free_head = s->next_free;

    uint32_t even_seq = l3_slot_seq_begin_write(s);
    s->object_id     = object_id;
    s->native_id     = native_id;
    s->owner_uid     = owner_uid;
    s->granted_mask  = granted_mask;
    s->gen_id        = gen;
    s->next_free     = KIRA_L3_FREE_NONE;
    s->type          = (uint8_t)type;
    s->active        = 1u;
    s->retry_lockout = 0u;
    s->prio_guard    = kira_l3_obj_score_guard_i8(mgr->mac_failures,
                                               mgr->stale_uaf_blocked,
                                               mgr->escalations_denied,
                                               0u);
    l3_slot_quota_idx_set(s, quota_idx);
    atomic_store_explicit(l3_slot_ns_refs_ptr(s), 0u, memory_order_release);
    s->cap_mac_tag   = kira_l3_cap_sign(mgr->cap_secret, s);
    atomic_store_explicit(&s->refcnt_state, 1u, memory_order_release);
    l3_slot_seq_end_write(s, even_seq);

    if (mgr->active_count < UINT32_MAX) { mgr->active_count++; }
    if (mgr->total_allocs < UINT32_MAX) { mgr->total_allocs++; }
    *out_handle = packed;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (Layer-3 capability access verification):
 *   requires:   mgr != NULL, required_rights != 0, (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    returns KIRA_OBJ_OK iff handle resolves to active non-deleting slot via even-to-even
 *               seqlock snapshot, passes CapVault MAC (and 5-retry lockout), and granted_mask covers
 *               required_rights.
 *   terminates: always (bounded by KIRA_L3_SEQLOCK_RETRIES).
 *   effects:    updates mac_failures/retry_lockout/prio_guard on MAC mismatch, stale_uaf_blocked on stale handle.
 */
kira_obj_err_t kira_l3_obj_check_access(kira_l3_obj_mgr_t *mgr,
                                        kira_handle_t handle,
                                        uint32_t required_rights) {
    if (mgr == NULL || required_rights == 0u ||
        (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_info_t snap;
    kira_obj_err_t rc = l3_resolve_and_verify_snap(mgr, handle, &gidx, &s, &snap);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if ((snap.granted_mask & required_rights) != required_rights) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (seqlock-consistent Layer-3 capability metadata lookup):
 *   requires:   mgr != NULL, out_info != NULL, (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    on KIRA_OBJ_OK, *out_info holds an even-to-even seqlock-consistent slot snapshot;
 *               on error, *out_info is zeroed.
 *   terminates: always (bounded by KIRA_L3_SEQLOCK_RETRIES).
 *   effects:    writes *out_info; updates mac_failures/retry_lockout/stale_uaf_blocked on security mismatch.
 */
kira_obj_err_t kira_l3_obj_lookup(kira_l3_obj_mgr_t *mgr,
                                  kira_handle_t handle,
                                  uint32_t required_rights,
                                  kira_obj_info_t *out_info) {
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (mgr == NULL || out_info == NULL ||
        (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_info_t snap;
    kira_obj_err_t rc = l3_resolve_and_verify_snap(mgr, handle, &gidx, &s, &snap);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if (required_rights != 0u && (snap.granted_mask & required_rights) != required_rights) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    *out_info = snap;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   mgr != NULL; out_refcnt == NULL or writable.
 *   ensures:    verifies handle + CapVault MAC and atomically decrements refcnt; on 0, sets DELETING bit
 *               and enqueues to defer_q (draining immediately if defer_q is full).
 *   terminates: always (bounded CAS loop + O(1) enqueue).
 *   effects:    updates slot refcnt_state, defer_q, and *out_refcnt if non-NULL.
 */
static kira_obj_err_t l3_release_verified_slot(kira_l3_obj_mgr_t *mgr,
                                               uint64_t gidx,
                                               kira_l3_obj_slot_t *s,
                                               uint32_t *out_refcnt) {
    uint32_t cur = atomic_load_explicit(&s->refcnt_state, memory_order_acquire);
    for (;;) {
        if ((cur & KIRA_L3_REF_DELETING) != 0u) {
            if (mgr->stale_uaf_blocked < UINT32_MAX) {
                mgr->stale_uaf_blocked++;
            }
            return KIRA_OBJ_ERR_STALE_HANDLE;
        }
        uint32_t cnt = cur & KIRA_L3_REF_MASK;
        if (cnt == 0u) {
            return KIRA_OBJ_ERR_UNDERFLOW;
        }
        if ((cnt == 1u) && (cur & KIRA_L3_REF_PROTECT) != 0u) {
            return KIRA_OBJ_ERR_ACCESS_DENIED;
        }
        uint32_t desired = (cnt == 1u)
                               ? ((cur & ~KIRA_L3_REF_MASK) | KIRA_L3_REF_DELETING)
                               : ((cur & ~KIRA_L3_REF_MASK) | (cnt - 1u));
        if (atomic_compare_exchange_weak_explicit(&s->refcnt_state, &cur, desired,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            uint32_t rem = cnt - 1u;
            if (cnt == 1u) {
                s->active = 0u;
                kira_l3_defer_q_t *q = mgr->defer_q;
                if (q != NULL) {
                    if (q->count >= KIRA_L3_DEFER_CAP) {
                        (void)kira_l3_defer_drain(mgr);
                    }
                    if (q->count < KIRA_L3_DEFER_CAP) {
                        q->tail %= KIRA_L3_DEFER_CAP;
                        q->ring[q->tail] = gidx;
                        q->tail = (q->tail + 1u) % KIRA_L3_DEFER_CAP;
                        q->count++;
                    }
                }
            }
            if (out_refcnt != NULL) {
                *out_refcnt = rem;
            }
            return KIRA_OBJ_OK;
        }
    }
}

/*
 * Truss contract (Layer-3 deferred capability release):
 *   requires:   mgr != NULL; out_refcnt may be NULL.
 *   ensures:    zeroes *out_refcnt on entry if non-NULL; on KIRA_OBJ_OK, decrements refcount
 *               and enqueues slot for deferred reclaim when refcount hits 0.
 *   terminates: always (bounded CAS loop on live refcount; O(1) amortized enqueue).
 *   effects:    mutates slot refcnt_state/active, mgr->defer_q, and optional *out_refcnt.
 */
kira_obj_err_t kira_l3_obj_release_defer(kira_l3_obj_mgr_t *mgr,
                                         kira_handle_t handle,
                                         uint32_t *out_refcnt) {
    if (out_refcnt != NULL) {
        *out_refcnt = 0u;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    return l3_release_verified_slot(mgr, gidx, s, out_refcnt);
}

/*
 * Truss contract:
 *   requires:   mgr != NULL.
 *   ensures:    requires KIRA_OBJ_RIGHT_CLOSE and valid CapVault MAC; releases 1 ref via l3_release_verified_slot.
 *   terminates: always (bounded CAS loop).
 *   effects:    mutates slot refcnt_state/defer_q and telemetry counters.
 */
kira_obj_err_t kira_l3_obj_close(kira_l3_obj_mgr_t *mgr, kira_handle_t handle) {
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if ((s->granted_mask & KIRA_OBJ_RIGHT_CLOSE) != KIRA_OBJ_RIGHT_CLOSE) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    return l3_release_verified_slot(mgr, gidx, s, NULL);
}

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
                                     kira_handle_t *out_new_handle) {
    if (out_new_handle != NULL) {
        *out_new_handle = KIRA_HANDLE_INVALID;
    }
    if (mgr == NULL || out_new_handle == NULL ||
        (dup_flags & ~KIRA_OBJ_DUP_VALID_FLAGS) != 0u ||
        (desired_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }

    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *src = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, src_handle, &gidx, &src);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if ((src->granted_mask & KIRA_OBJ_RIGHT_DUP) == 0u) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }

    uint32_t effective_rights = desired_rights;
    if ((dup_flags & KIRA_OBJ_DUP_SAME_ACCESS) != 0u && desired_rights == 0u) {
        effective_rights = src->granted_mask;
    }
    if (effective_rights == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if ((effective_rights & ~src->granted_mask) != 0u) {
        if (mgr->escalations_denied < UINT32_MAX) {
            mgr->escalations_denied++;
        }
        return KIRA_OBJ_ERR_ESCALATION;
    }

    kira_obj_type_t src_type   = (kira_obj_type_t)src->type;
    uint64_t        src_obj_id = src->object_id;
    int64_t         src_nat_id = src->native_id;
    uint32_t        src_uid    = src->owner_uid;

    rc = kira_l3_obj_alloc(mgr, src_type, src_obj_id, src_nat_id, src_uid,
                           effective_rights, out_new_handle);
    if (rc == KIRA_OBJ_OK && mgr->total_dups < UINT32_MAX) {
        mgr->total_dups++;
    }
    return rc;
}

/*
 * Truss contract (seqlock-consistent rights attenuation):
 *   requires:   mgr != NULL, new_rights != 0, (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    verifies CapVault MAC, restricts slot granted_mask to subset new_rights, and re-signs
 *               MAC under even-to-even seqlock; rejects escalation with KIRA_OBJ_ERR_ESCALATION.
 *   terminates: always (bounded by KIRA_L3_SEQLOCK_RETRIES).
 *   effects:    mutates slot granted_mask/cap_mac_tag/seq or escalations_denied.
 */
kira_obj_err_t kira_l3_obj_attenuate(kira_l3_obj_mgr_t *mgr,
                                     kira_handle_t handle,
                                     uint32_t new_rights) {
    if (mgr == NULL || new_rights == 0u || (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    uint32_t even_seq = l3_slot_seq_begin_write(s);
    if ((new_rights & ~s->granted_mask) != 0u) {
        l3_slot_seq_end_write(s, even_seq);
        if (mgr->escalations_denied < UINT32_MAX) {
            mgr->escalations_denied++;
        }
        return KIRA_OBJ_ERR_ESCALATION;
    }
    s->granted_mask = new_rights;
    s->cap_mac_tag  = kira_l3_cap_sign(mgr->cap_secret, s);
    l3_slot_seq_end_write(s, even_seq);
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   mgr != NULL.
 *   ensures:    verifies CapVault MAC and atomically sets or clears KIRA_L3_REF_PROTECT on active handle.
 *   terminates: always (bounded CAS loop).
 *   effects:    mutates slot refcnt_state protect bit.
 */
kira_obj_err_t kira_l3_obj_protect_close(kira_l3_obj_mgr_t *mgr,
                                         kira_handle_t handle,
                                         bool protect) {
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    uint32_t cur = atomic_load_explicit(&s->refcnt_state, memory_order_acquire);
    for (;;) {
        if ((cur & KIRA_L3_REF_DELETING) != 0u) {
            return KIRA_OBJ_ERR_STALE_HANDLE;
        }
        uint32_t desired = protect ? (cur | KIRA_L3_REF_PROTECT) : (cur & ~KIRA_L3_REF_PROTECT);
        if (atomic_compare_exchange_weak_explicit(&s->refcnt_state, &cur, desired,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) {
            return KIRA_OBJ_OK;
        }
    }
}

/*
 * Truss contract (Layer-3 bulk object revocation across all 2 MiB slabs):
 *   requires:   mgr != NULL && object_id != 0.
 *   ensures:    marks every active slot bound to object_id as DELETING/inactive under seqlock,
 *               enqueues each into defer_q for reclaim & UID quota return, and writes total
 *               revoked count to *out_revoked if non-NULL.
 *   terminates: always (bounded by mgr->num_slabs * KIRA_L3_SLOTS_PER_SLAB).
 *   effects:    mutates matching slots, defer_q, and optional *out_revoked.
 */
kira_obj_err_t kira_l3_obj_revoke_object(kira_l3_obj_mgr_t *mgr,
                                         uint64_t object_id,
                                         uint32_t *out_revoked) {
    if (out_revoked != NULL) {
        *out_revoked = 0u;
    }
    if (mgr == NULL || object_id == 0u || mgr->dir_buf.ptr == NULL) {
        return KIRA_OBJ_ERR_INVALID;
    }
    const uint64_t initial_active = mgr->active_count;
    if (initial_active == 0u) {
        return KIRA_OBJ_OK;
    }
    const kira_huge_buf_t *slabs = (const kira_huge_buf_t *)mgr->dir_buf.ptr;
    kira_l3_defer_q_t *q = mgr->defer_q;
    uint64_t seen_active = 0u;
    uint32_t revoked = 0u;

    for (uint32_t sidx = 0u; sidx < mgr->num_slabs && seen_active < initial_active; ++sidx) {
        if (slabs[sidx].ptr == NULL) {
            continue;
        }
        kira_l3_obj_slot_t *arr = (kira_l3_obj_slot_t *)slabs[sidx].ptr;
        uint64_t base_idx = (uint64_t)sidx * KIRA_L3_SLOTS_PER_SLAB;
        for (uint32_t i = 0u; i < KIRA_L3_SLOTS_PER_SLAB && seen_active < initial_active; ++i) {
            kira_l3_obj_slot_t *s = &arr[i];
            if (!s->active) {
                continue;
            }
            seen_active++;
            if (s->object_id != object_id) {
                continue;
            }
            uint32_t even_seq = l3_slot_seq_begin_write(s);
            atomic_fetch_or_explicit(&s->refcnt_state, KIRA_L3_REF_DELETING, memory_order_acq_rel);
            s->active = 0u;
            l3_slot_seq_end_write(s, even_seq);

            if (q != NULL) {
                if (q->count >= KIRA_L3_DEFER_CAP) {
                    (void)kira_l3_defer_drain(mgr);
                }
                if (q->count < KIRA_L3_DEFER_CAP) {
                    q->tail %= KIRA_L3_DEFER_CAP;
                    q->ring[q->tail] = base_idx + (uint64_t)i;
                    q->tail = (q->tail + 1u) % KIRA_L3_DEFER_CAP;
                    q->count++;
                }
            }
            if (revoked < UINT32_MAX) {
                revoked++;
            }
        }
    }
    if (out_revoked != NULL) {
        *out_revoked = revoked;
    }
    return KIRA_OBJ_OK;
}

/*
 * Truss contract (keyed namespace bucket hash):
 *   requires:   mgr != NULL.
 *   ensures:    returns deterministic 64-bit keyed mix of (parent_hash, name_hash) using
 *               per-manager ns_hash_key (or cap_secret fallback), isolating hash collisions across keys.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static uint64_t l3_ns_keyed_hash(const kira_l3_obj_mgr_t *mgr,
                                 uint64_t parent_hash,
                                 uint64_t name_hash) {
    const kira_l3_defer_ext_t *ext = l3_mgr_ext(mgr);
    uint64_t k0 = (ext != NULL) ? ext->ns_hash_key[0] : mgr->cap_secret[0];
    uint64_t k1 = (ext != NULL) ? ext->ns_hash_key[1] : mgr->cap_secret[1];

    uint64_t h = k0 ^ 0x9E3779B97F4A7C15ULL;
    h ^= parent_hash;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= (h >> 30);
    h ^= (name_hash + k1);
    h *= 0x94D049BB133111EBULL;
    h ^= (h >> 31);
    return h;
}

/*
 * Truss contract (best-effort namespace refcount update on active L3 handle):
 *   requires:   mgr != NULL.
 *   ensures:    if handle decodes to an active matching L3 slot, atomically adjusts ns_refs
 *               by +1 (delta > 0) or -1 with underflow guard (delta < 0).
 *   terminates: always (bounded CAS loop on decrement; O(1) on increment).
 *   effects:    may mutate slot ns_refs atomic.
 */
static void l3_ns_adjust_slot_ref(kira_l3_obj_mgr_t *mgr, uint64_t handle, int delta) {
    uint64_t gidx = 0u;
    kira_obj_type_t htype = KIRA_OBJ_NONE;
    uint32_t hgen = 0u;
    if (l3_unpack_handle(handle, &gidx, &htype, &hgen) != KIRA_OBJ_OK) {
        return;
    }
    kira_l3_obj_slot_t *s = kira_l3_slot_ptr(mgr, gidx);
    if (s == NULL || !s->active || s->gen_id != hgen || (uint32_t)s->type != (uint32_t)htype) {
        return;
    }
    _Atomic uint32_t *nr = l3_slot_ns_refs_ptr(s);
    if (delta > 0) {
        atomic_fetch_add_explicit(nr, 1u, memory_order_relaxed);
    } else if (delta < 0) {
        uint32_t cur = atomic_load_explicit(nr, memory_order_acquire);
        while (cur > 0u) {
            if (atomic_compare_exchange_weak_explicit(nr, &cur, cur - 1u,
                                                      memory_order_acq_rel,
                                                      memory_order_acquire)) {
                return;
            }
        }
    }
}

/*
 * Truss contract (bounded O(1) keyed Robin-Hood namespace insert):
 *   requires:   mgr != NULL && mgr->ns_buf.ptr != NULL, name_hash != 0, depth < KIRA_L3_NS_MAX_DEPTH.
 *   ensures:    inserts or updates (parent_hash, name_hash) via l3_ns_keyed_hash with MAX_PROBE = 8u,
 *               blocking symlink/depth race amplification and maintaining slot ns_refs.
 *   terminates: always (bounded by KIRA_L3_NS_MAX_PROBE).
 *   effects:    mutates mgr->ns_buf and optional slot ns_refs; increments ns_race_blocked on depth limit.
 */
kira_obj_err_t kira_l3_ns_insert(kira_l3_obj_mgr_t *mgr,
                                 uint64_t parent_hash,
                                 uint64_t name_hash,
                                 uint64_t handle,
                                 uint8_t depth,
                                 bool is_symlink) {
    if (mgr == NULL || mgr->ns_buf.ptr == NULL || name_hash == 0u || handle == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if (depth >= KIRA_L3_NS_MAX_DEPTH) {
        if (mgr->ns_race_blocked < UINT32_MAX) {
            mgr->ns_race_blocked++;
        }
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    kira_l3_ns_entry_t *tbl = (kira_l3_ns_entry_t *)mgr->ns_buf.ptr;
    uint32_t idx = (uint32_t)(l3_ns_keyed_hash(mgr, parent_hash, name_hash) % KIRA_L3_NS_BUCKETS);
    kira_l3_ns_entry_t cand = {
        .name_hash = name_hash,
        .parent_hash = parent_hash,
        .handle = handle,
        .occupied = 1u,
        .is_symlink = is_symlink ? 1u : 0u,
        .depth = depth,
        .probe_dist = 0u,
        .pad = {0}
    };

    for (uint32_t p = 0u; p < KIRA_L3_NS_MAX_PROBE; ++p) {
        uint32_t b = (idx + p) % KIRA_L3_NS_BUCKETS;
        if (!tbl[b].occupied) {
            tbl[b] = cand;
            l3_ns_adjust_slot_ref(mgr, handle, 1);
            return KIRA_OBJ_OK;
        }
        if (tbl[b].parent_hash == cand.parent_hash && tbl[b].name_hash == cand.name_hash) {
            uint64_t old_handle = tbl[b].handle;
            tbl[b].handle = cand.handle;
            if (old_handle != cand.handle) {
                l3_ns_adjust_slot_ref(mgr, old_handle, -1);
                l3_ns_adjust_slot_ref(mgr, cand.handle, 1);
            }
            return KIRA_OBJ_OK;
        }
        if (tbl[b].probe_dist < cand.probe_dist) {
            kira_l3_ns_entry_t tmp = tbl[b];
            tbl[b] = cand;
            cand = tmp;
        }
        cand.probe_dist++;
    }
    return KIRA_OBJ_ERR_FULL;
}

/*
 * Truss contract (bounded O(1) keyed Robin-Hood namespace lookup):
 *   requires:   mgr != NULL && mgr->ns_buf.ptr != NULL && out_handle != NULL.
 *   ensures:    looks up (parent_hash, name_hash) via l3_ns_keyed_hash with MAX_PROBE = 8u
 *               and symlink_hops < KIRA_L3_NS_MAX_SYMLINKS.
 *   terminates: always (bounded by KIRA_L3_NS_MAX_PROBE).
 *   effects:    writes *out_handle; increments ns_race_blocked on symlink limit.
 */
kira_obj_err_t kira_l3_ns_lookup(kira_l3_obj_mgr_t *mgr,
                                 uint64_t parent_hash,
                                 uint64_t name_hash,
                                 uint8_t symlink_hops,
                                 uint64_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = 0u;
    }
    if (mgr == NULL || mgr->ns_buf.ptr == NULL || out_handle == NULL) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if (symlink_hops >= KIRA_L3_NS_MAX_SYMLINKS) {
        if (mgr->ns_race_blocked < UINT32_MAX) {
            mgr->ns_race_blocked++;
        }
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    const kira_l3_ns_entry_t *tbl = (const kira_l3_ns_entry_t *)mgr->ns_buf.ptr;
    uint32_t idx = (uint32_t)(l3_ns_keyed_hash(mgr, parent_hash, name_hash) % KIRA_L3_NS_BUCKETS);
    for (uint32_t p = 0u; p < KIRA_L3_NS_MAX_PROBE; ++p) {
        uint32_t b = (idx + p) % KIRA_L3_NS_BUCKETS;
        if (!tbl[b].occupied || tbl[b].probe_dist < (uint8_t)p) {
            return KIRA_OBJ_ERR_NOT_FOUND;
        }
        if (tbl[b].parent_hash == parent_hash && tbl[b].name_hash == name_hash) {
            *out_handle = tbl[b].handle;
            return KIRA_OBJ_OK;
        }
    }
    return KIRA_OBJ_ERR_NOT_FOUND;
}

/*
 * Truss contract (bounded O(1) keyed Robin-Hood namespace remove):
 *   requires:   mgr != NULL && mgr->ns_buf.ptr != NULL.
 *   ensures:    removes (parent_hash, name_hash) with backward-shift Robin-Hood compaction
 *               so subsequent lookups remain intact, and decrements slot ns_refs if active.
 *   terminates: always (bounded by KIRA_L3_NS_MAX_PROBE + KIRA_L3_NS_BUCKETS).
 *   effects:    mutates mgr->ns_buf and optional slot ns_refs.
 */
kira_obj_err_t kira_l3_ns_remove(kira_l3_obj_mgr_t *mgr,
                                 uint64_t parent_hash,
                                 uint64_t name_hash) {
    if (mgr == NULL || mgr->ns_buf.ptr == NULL || name_hash == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    kira_l3_ns_entry_t *tbl = (kira_l3_ns_entry_t *)mgr->ns_buf.ptr;
    uint32_t idx = (uint32_t)(l3_ns_keyed_hash(mgr, parent_hash, name_hash) % KIRA_L3_NS_BUCKETS);
    uint32_t found_b = KIRA_L3_NS_BUCKETS;
    uint64_t old_handle = 0u;

    for (uint32_t p = 0u; p < KIRA_L3_NS_MAX_PROBE; ++p) {
        uint32_t b = (idx + p) % KIRA_L3_NS_BUCKETS;
        if (!tbl[b].occupied || tbl[b].probe_dist < (uint8_t)p) {
            return KIRA_OBJ_ERR_NOT_FOUND;
        }
        if (tbl[b].parent_hash == parent_hash && tbl[b].name_hash == name_hash) {
            found_b = b;
            old_handle = tbl[b].handle;
            break;
        }
    }
    if (found_b >= KIRA_L3_NS_BUCKETS) {
        return KIRA_OBJ_ERR_NOT_FOUND;
    }

    uint32_t hole = found_b;
    for (uint32_t step = 1u; step < KIRA_L3_NS_BUCKETS; ++step) {
        uint32_t next = (hole + 1u) % KIRA_L3_NS_BUCKETS;
        if (!tbl[next].occupied || tbl[next].probe_dist == 0u) {
            memset(&tbl[hole], 0, sizeof(tbl[hole]));
            break;
        }
        tbl[hole] = tbl[next];
        tbl[hole].probe_dist--;
        hole = next;
    }
    l3_ns_adjust_slot_ref(mgr, old_handle, -1);
    return KIRA_OBJ_OK;
}

/* ============================================================================
 * Atomic Generation-Tagged Handle Lookup & Replayable Proof
 * ============================================================================ */

#define KIRA_HENT_GEN_SHIFT  48u
#define KIRA_HENT_GEN_MASK   ((uint64_t)0xFFFFULL)
#define KIRA_HENT_PTR_MASK   ((uint64_t)0x0000FFFFFFFFFFFFULL)
#define KIRA_HENT_LSM_MAX_OK 126u
#define KIRA_HENT_LSM_DENY   127u

typedef struct {
    _Atomic uint64_t ptr_gen;
    uint32_t         rights;
    uint32_t         type_id;
    uint8_t          lsm_i8;
} kira_hent_t;

typedef struct {
    uint64_t handle;
    uint64_t gen;
    uint32_t type_id;
    uint32_t granted;
    uint64_t digest;
} kira_ob_proof_t;

typedef struct {
    kira_hent_t *entries;
    size_t       cap;
} kira_otab_t;

/*
 * Truss contract: kira_hent_pack_ptr_gen
 *   requires:   true.
 *   ensures:    packs generation tag and masked pointer value into a 64-bit atomic slot word.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline uint64_t kira_hent_pack_ptr_gen(const void *ptr, uint64_t gen) {
    return ((gen & KIRA_HENT_GEN_MASK) << KIRA_HENT_GEN_SHIFT) |
           ((uint64_t)(uintptr_t)ptr & KIRA_HENT_PTR_MASK);
}

/*
 * Truss contract: kira_hent_pack_handle
 *   requires:   true.
 *   ensures:    packs generation tag and masked table index into a 64-bit handle word.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static inline uint64_t kira_hent_pack_handle(size_t idx, uint64_t gen) {
    return ((gen & KIRA_HENT_GEN_MASK) << KIRA_HENT_GEN_SHIFT) |
           ((uint64_t)idx & KIRA_HENT_PTR_MASK);
}

/*
 * Truss contract (deterministic 64-bit proof digest):
 *   requires:   none.
 *   ensures:    returns deterministic FNV-1a 64-bit digest over handle reference inputs.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static uint64_t kira_ob_proof_digest(uint64_t handle,
                                     uint64_t gen,
                                     uint32_t type_id,
                                     uint32_t granted,
                                     uint32_t req,
                                     uint8_t eff_lsm_i8) {
    uint64_t h = 0xCBF29CE484222325ULL;
    const uint64_t words[4] = {
        handle,
        gen,
        ((uint64_t)type_id << 32) | (uint64_t)granted,
        ((uint64_t)req << 8) | (uint64_t)eff_lsm_i8
    };
    for (size_t i = 0u; i < 4u; ++i) {
        h ^= words[i];
        h *= 0x100000001B3ULL;
        h ^= (h >> 29);
    }
    return h;
}

/*
 * Truss contract (atomic generation-tagged checked handle reference):
 *   requires:   t != NULL, t->entries != NULL, out != NULL, pf != NULL.
 *   ensures:    enforces strict ABA generation match (non-zero 16-bit tag),
 *               type_id equality, (req & rights) == req, and 0-float INT8 LSM guard
 *               ([0..126] allow, >= 127 fail-closed). Writes *out and *pf with
 *               deterministic digest only on KIRA_OBJ_OK; zeroes outputs on failure.
 *   terminates: always (O(1), lock-free acquire load).
 *   effects:    writes *out and *pf.
 */
int kira_obj_ref_checked(kira_otab_t *t, uint64_t h, uint32_t type,
                         uint32_t req, const int8_t *ctx_i8,
                         void **out, kira_ob_proof_t *pf) {
    if (out != NULL) {
        *out = NULL;
    }
    if (pf != NULL) {
        memset(pf, 0, sizeof(*pf));
    }
    if (t == NULL || t->entries == NULL || out == NULL || pf == NULL || type == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }

    const uint64_t h_gen = (h >> KIRA_HENT_GEN_SHIFT) & KIRA_HENT_GEN_MASK;
    const size_t   h_idx = (size_t)(h & KIRA_HENT_PTR_MASK);
    if (h_gen == 0u || h_idx >= t->cap) {
        return KIRA_OBJ_ERR_STALE_HANDLE;
    }

    const kira_hent_t *e = &t->entries[h_idx];
    const uint64_t pg = atomic_load_explicit(&e->ptr_gen, memory_order_acquire);
    const uint64_t e_gen = (pg >> KIRA_HENT_GEN_SHIFT) & KIRA_HENT_GEN_MASK;
    const uintptr_t e_ptr_raw = (uintptr_t)(pg & KIRA_HENT_PTR_MASK);
    if (e_gen == 0u || e_gen != h_gen || e_ptr_raw == 0u) {
        return KIRA_OBJ_ERR_STALE_HANDLE;
    }
    if (e->type_id != type) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if ((req & e->rights) != req) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }

    int32_t lsm_ctx = 0;
    if (ctx_i8 != NULL) {
        if (*ctx_i8 < 0 || (uint32_t)*ctx_i8 >= KIRA_HENT_LSM_DENY) {
            return KIRA_OBJ_ERR_ACCESS_DENIED;
        }
        lsm_ctx = (int32_t)*ctx_i8;
    }
    if (e->lsm_i8 > KIRA_HENT_LSM_MAX_OK) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    int32_t eff_lsm = (int32_t)e->lsm_i8 + lsm_ctx;
    if (eff_lsm > (int32_t)KIRA_HENT_LSM_MAX_OK) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }

    pf->handle  = h;
    pf->gen     = e_gen;
    pf->type_id = e->type_id;
    pf->granted = e->rights;
    pf->digest  = kira_ob_proof_digest(h, e_gen, e->type_id, e->rights, req, (uint8_t)eff_lsm);
    *out = (void *)e_ptr_raw;
    return KIRA_OBJ_OK;
}

/*
 * Truss contract:
 *   requires:   true.
 *   ensures:    returns 0 iff fixed-slot 128-entry checks AND Layer-3 2 MiB HugePage slab,
 *               packed 64-bit capability handle, 0->1 CAS guard, CapVault MAC + lockout,
 *               attenuation/duplication, deferred-delete, Robin-Hood NS, and 0-float INT8 guard pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    none outside stack frame and temporary HugePage arenas freed before return.
 */
int kira_obj_table_selftest(void) {
    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t h_nt = KIRA_HANDLE_INVALID;
    kira_handle_t h_dup = KIRA_HANDLE_INVALID;
    kira_handle_t h_reused = KIRA_HANDLE_INVALID;

    uint32_t base_rights = KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_DUP | KIRA_OBJ_RIGHT_CLOSE;
    if (kira_obj_alloc(&tbl, KIRA_OBJ_NT_HANDLE, 0x1001u, 42, 1000u, base_rights, &h_nt) != KIRA_OBJ_OK) {
        return -1;
    }
    if (kira_obj_check_access(&tbl, h_nt, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_OK) {
        return -2;
    }
    if (kira_obj_check_access(&tbl, h_nt, KIRA_OBJ_RIGHT_WRITE) != KIRA_OBJ_ERR_ACCESS_DENIED) {
        return -3;
    }
    if (kira_obj_duplicate(&tbl, h_nt, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE,
                           KIRA_OBJ_DUP_NONE, &h_dup) != KIRA_OBJ_ERR_ESCALATION) {
        return -4;
    }
    if (kira_obj_duplicate(&tbl, h_nt, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                           KIRA_OBJ_DUP_NONE, &h_dup) != KIRA_OBJ_OK) {
        return -5;
    }
    if (kira_obj_close(&tbl, h_nt) != KIRA_OBJ_OK) {
        return -6;
    }
    if (kira_obj_alloc(&tbl, KIRA_OBJ_MACH_PORT, 0x2002u, 0x100, 1000u,
                       KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_CLOSE, &h_reused) != KIRA_OBJ_OK) {
        return -7;
    }
    if (kira_obj_check_access(&tbl, h_nt, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_ERR_STALE_HANDLE) {
        return -8;
    }
    if (kira_obj_close(&tbl, h_dup) != KIRA_OBJ_OK || kira_obj_close(&tbl, h_reused) != KIRA_OBJ_OK) {
        return -9;
    }
    tbl.slots[0].gen_id = UINT32_MAX;
    kira_handle_t h_wrap = KIRA_HANDLE_INVALID;
    if (kira_obj_alloc(&tbl, KIRA_OBJ_LINUX_FD, 0x3003u, 7, 1000u,
                       KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &h_wrap) != KIRA_OBJ_OK) {
        return -10;
    }
    if ((uint32_t)(h_wrap >> 32) != 1u ||
        kira_obj_check_access(&tbl, h_reused, KIRA_OBJ_RIGHT_SEND) != KIRA_OBJ_ERR_STALE_HANDLE ||
        kira_obj_close(&tbl, h_wrap) != KIRA_OBJ_OK) {
        return -11;
    }

    /* Layer-3 2 MiB HugePage slab + packed capability handle + 0->1 CAS + CapVault + NS */
    kira_l3_obj_mgr_t mgr;
    if (kira_l3_obj_mgr_init(&mgr, 1u, 16u) != KIRA_OBJ_OK) {
        return -12;
    }
    kira_handle_t l3_h = KIRA_HANDLE_INVALID;
    if (kira_l3_obj_alloc(&mgr, KIRA_OBJ_NT_HANDLE, 0x5001u, 11, 1000u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_DUP | KIRA_OBJ_RIGHT_CLOSE,
                          &l3_h) != KIRA_OBJ_OK ||
        l3_h == KIRA_HANDLE_INVALID) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -13;
    }
    if (kira_l3_obj_check_access(&mgr, l3_h, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_OK ||
        kira_l3_obj_check_access(&mgr, l3_h, KIRA_OBJ_RIGHT_WRITE) != KIRA_OBJ_ERR_ACCESS_DENIED) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -14;
    }
    kira_handle_t l3_dup = KIRA_HANDLE_INVALID;
    if (kira_l3_obj_duplicate(&mgr, l3_h, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE,
                              KIRA_OBJ_DUP_NONE, &l3_dup) != KIRA_OBJ_ERR_ESCALATION ||
        kira_l3_obj_duplicate(&mgr, l3_h, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                              KIRA_OBJ_DUP_NONE, &l3_dup) != KIRA_OBJ_OK ||
        kira_l3_obj_attenuate(&mgr, l3_dup, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE) != KIRA_OBJ_ERR_ESCALATION ||
        kira_l3_obj_attenuate(&mgr, l3_dup, KIRA_OBJ_RIGHT_CLOSE) != KIRA_OBJ_OK ||
        kira_l3_obj_close(&mgr, l3_dup) != KIRA_OBJ_OK) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -15;
    }

    uint32_t rcnt = 0u;
    if (kira_l3_retain_safe(&mgr, l3_h, &rcnt) != KIRA_OBJ_OK || rcnt != 2u) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -16;
    }
    if (kira_l3_obj_protect_close(&mgr, l3_h, true) != KIRA_OBJ_OK ||
        kira_l3_obj_release_defer(&mgr, l3_h, &rcnt) != KIRA_OBJ_OK || rcnt != 1u ||
        kira_l3_obj_release_defer(&mgr, l3_h, &rcnt) != KIRA_OBJ_ERR_ACCESS_DENIED ||
        kira_l3_obj_protect_close(&mgr, l3_h, false) != KIRA_OBJ_OK ||
        kira_l3_obj_release_defer(&mgr, l3_h, &rcnt) != KIRA_OBJ_OK || rcnt != 0u) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -17;
    }
    /* NT5 0->1 CAS guard must block resurrection after final release */
    if (kira_l3_retain_safe(&mgr, l3_h, &rcnt) != KIRA_OBJ_ERR_STALE_HANDLE) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -18;
    }
    if (kira_l3_defer_drain(&mgr) != 2u || mgr.active_count != 0u) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -19;
    }
    /* Robin-Hood namespace directory + symlink depth guard */
    uint64_t found = 0u;
    if (kira_l3_ns_insert(&mgr, 1u, 0xABCDu, 0x42u, 1u, false) != KIRA_OBJ_OK ||
        kira_l3_ns_lookup(&mgr, 1u, 0xABCDu, 0u, &found) != KIRA_OBJ_OK ||
        found != 0x42u ||
        kira_l3_ns_lookup(&mgr, 1u, 0xABCDu, KIRA_L3_NS_MAX_SYMLINKS, &found) != KIRA_OBJ_ERR_ACCESS_DENIED) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -20;
    }
    /* Verify scaling across > 4 MiB (3 slabs = 6 MiB = 98,304 slots, no 4 MiB cap) */
    if (kira_l3_grow_slab(&mgr) != KIRA_OBJ_OK ||
        kira_l3_grow_slab(&mgr) != KIRA_OBJ_OK ||
        mgr.num_slabs != 3u) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -21;
    }
    /* Replayable Case 1: Zero-secret rejection & fail-closed INT8 batch guard */
    const uint64_t zero_secret[2] = { 0u, 0u };
    const uint64_t alt_secret[2]  = { 0xD1B54A32D192ED03ULL, 0x94D049BB133111EBULL };
    kira_l3_obj_mgr_t mgr_alt;
    if (kira_l3_obj_mgr_init_ex(&mgr_alt, 1u, 4u, NULL) != KIRA_OBJ_ERR_INVALID ||
        kira_l3_obj_mgr_init_ex(&mgr_alt, 1u, 4u, zero_secret) != KIRA_OBJ_ERR_INVALID ||
        kira_l3_obj_batch_guard_i8(NULL, 16u, 0u) != (int8_t)127 ||
        kira_l3_obj_batch_guard_i8(&mgr, 0u, 0u) != (int8_t)127) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -22;
    }

    /* Replayable Case 2: Seqlock even-to-even attenuate/lookup consistency */
    kira_handle_t h_seq = KIRA_HANDLE_INVALID;
    kira_obj_info_t info;
    if (kira_l3_obj_alloc(&mgr, KIRA_OBJ_LINUX_FD, 0x7001u, 99, 2000u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE | KIRA_OBJ_RIGHT_CLOSE,
                          &h_seq) != KIRA_OBJ_OK) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -23;
    }
    uint64_t seq_gidx = 0u;
    kira_obj_type_t seq_type = KIRA_OBJ_NONE;
    uint32_t seq_gen = 0u;
    if (l3_unpack_handle(h_seq, &seq_gidx, &seq_type, &seq_gen) != KIRA_OBJ_OK) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -23;
    }
    kira_l3_obj_slot_t *s_seq = kira_l3_slot_ptr(&mgr, seq_gidx);
    uint32_t seq_before = (s_seq != NULL) ? atomic_load_explicit(l3_slot_seq_ptr(s_seq), memory_order_acquire) : 1u;
    uint32_t mac_fail_before = mgr.mac_failures;
    if ((seq_before & 1u) != 0u ||
        kira_l3_obj_attenuate(&mgr, h_seq, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE) != KIRA_OBJ_OK ||
        kira_l3_obj_lookup(&mgr, h_seq, KIRA_OBJ_RIGHT_READ, &info) != KIRA_OBJ_OK ||
        info.granted_mask != (KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE) ||
        mgr.mac_failures != mac_fail_before) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -23;
    }
    uint32_t seq_after = atomic_load_explicit(l3_slot_seq_ptr(s_seq), memory_order_acquire);
    if ((seq_after & 1u) != 0u || seq_after <= seq_before || s_seq->retry_lockout != 0u) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -23;
    }

    /* Replayable Case 3: Keyed namespace hash isolation across secrets */
    if (kira_l3_obj_mgr_init_ex(&mgr_alt, 1u, 4u, alt_secret) != KIRA_OBJ_OK) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -24;
    }
    uint64_t kh_a = l3_ns_keyed_hash(&mgr, 0x1111u, 0x2222u);
    uint64_t kh_b = l3_ns_keyed_hash(&mgr_alt, 0x1111u, 0x2222u);
    kira_l3_obj_mgr_destroy(&mgr_alt);
    if (kh_a == kh_b) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -24;
    }

    /* Replayable Case 4: Namespace remove & slot ns_refs accounting */
    uint64_t ns_found = 0u;
    if (kira_l3_ns_insert(&mgr, 7u, 0xBEEFu, h_seq, 2u, false) != KIRA_OBJ_OK ||
        atomic_load_explicit(l3_slot_ns_refs_ptr(s_seq), memory_order_acquire) != 1u ||
        kira_l3_ns_lookup(&mgr, 7u, 0xBEEFu, 0u, &ns_found) != KIRA_OBJ_OK ||
        ns_found != h_seq ||
        kira_l3_ns_remove(&mgr, 7u, 0xBEEFu) != KIRA_OBJ_OK ||
        atomic_load_explicit(l3_slot_ns_refs_ptr(s_seq), memory_order_acquire) != 0u ||
        kira_l3_ns_lookup(&mgr, 7u, 0xBEEFu, 0u, &ns_found) != KIRA_OBJ_ERR_NOT_FOUND ||
        kira_l3_ns_remove(&mgr, 7u, 0xBEEFu) != KIRA_OBJ_ERR_NOT_FOUND) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -25;
    }

    /* Replayable Case 5: Lock-free UID quota enforcement & reclaim */
    kira_handle_t q_h1 = KIRA_HANDLE_INVALID, q_h2 = KIRA_HANDLE_INVALID, q_h3 = KIRA_HANDLE_INVALID;
    kira_handle_t q_other = KIRA_HANDLE_INVALID;
    if (kira_l3_quota_set_uid(&mgr, 3001u, 2u) != KIRA_OBJ_OK ||
        kira_l3_obj_alloc(&mgr, KIRA_OBJ_NT_HANDLE, 0x8001u, 1, 3001u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &q_h1) != KIRA_OBJ_OK ||
        kira_l3_obj_alloc(&mgr, KIRA_OBJ_NT_HANDLE, 0x8001u, 2, 3001u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &q_h2) != KIRA_OBJ_OK ||
        kira_l3_obj_alloc(&mgr, KIRA_OBJ_NT_HANDLE, 0x8001u, 3, 3001u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &q_h3) != KIRA_OBJ_ERR_FULL ||
        kira_l3_obj_alloc(&mgr, KIRA_OBJ_NT_HANDLE, 0x8002u, 4, 3002u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &q_other) != KIRA_OBJ_OK ||
        kira_l3_obj_close(&mgr, q_h1) != KIRA_OBJ_OK ||
        kira_l3_defer_drain(&mgr) != 1u ||
        kira_l3_obj_alloc(&mgr, KIRA_OBJ_NT_HANDLE, 0x8001u, 5, 3001u,
                          KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE, &q_h3) != KIRA_OBJ_OK) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -26;
    }

    /* Replayable Case 6: Layer-3 bulk revoke across objects */
    uint32_t revoked = 0u;
    if (kira_l3_obj_revoke_object(&mgr, 0x8001u, &revoked) != KIRA_OBJ_OK ||
        revoked != 2u ||
        kira_l3_obj_check_access(&mgr, q_h2, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_ERR_STALE_HANDLE ||
        kira_l3_obj_check_access(&mgr, q_h3, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_ERR_STALE_HANDLE ||
        kira_l3_obj_check_access(&mgr, q_other, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_OK ||
        kira_l3_obj_check_access(&mgr, h_seq, KIRA_OBJ_RIGHT_READ) != KIRA_OBJ_OK ||
        kira_l3_obj_batch_guard_i8(&mgr, 64u, 0u) >= (int8_t)127) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -27;
    }

    /* Replayable Case 7: One-shot audit_mask CAS latch & MAXIMUM_ALLOWED generic mapping */
    uint32_t newly_latched = 0u;
    uint32_t mapped_rights = 0u;
    if (kira_l3_obj_audit_latch(&mgr, h_seq, KIRA_OBJ_RIGHT_READ, &newly_latched) != KIRA_OBJ_OK ||
        newly_latched != KIRA_OBJ_RIGHT_READ ||
        kira_l3_obj_audit_latch(&mgr, h_seq, KIRA_OBJ_RIGHT_READ, &newly_latched) != KIRA_OBJ_OK ||
        newly_latched != 0u ||
        kira_l3_obj_audit_latch(&mgr, h_seq, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                                &newly_latched) != KIRA_OBJ_OK ||
        newly_latched != KIRA_OBJ_RIGHT_CLOSE ||
        kira_l3_obj_audit_latch(&mgr, q_h2, KIRA_OBJ_RIGHT_READ, &newly_latched) != KIRA_OBJ_ERR_STALE_HANDLE ||
        kira_l3_obj_audit_latch(&mgr, h_seq, 0u, &newly_latched) != KIRA_OBJ_ERR_INVALID) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -28;
    }
    if (kira_l3_map_generic_rights(KIRA_OBJ_NT_HANDLE, KIRA_L3_MAXIMUM_ALLOWED,
                                   KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                                   &mapped_rights) != KIRA_OBJ_OK ||
        mapped_rights != (KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE) ||
        kira_l3_map_generic_rights(KIRA_OBJ_NT_HANDLE, KIRA_L3_MAXIMUM_ALLOWED, 0u,
                                   &mapped_rights) != KIRA_OBJ_ERR_ACCESS_DENIED ||
        kira_l3_map_generic_rights(KIRA_OBJ_MACH_PORT, KIRA_L3_GENERIC_WRITE,
                                   KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_SEND_ONCE,
                                   &mapped_rights) != KIRA_OBJ_OK ||
        mapped_rights != (KIRA_OBJ_RIGHT_SEND | KIRA_OBJ_RIGHT_SEND_ONCE) ||
        kira_l3_map_generic_rights(KIRA_OBJ_NT_HANDLE, KIRA_L3_GENERIC_WRITE,
                                   KIRA_OBJ_RIGHT_READ,
                                   &mapped_rights) != KIRA_OBJ_ERR_ACCESS_DENIED ||
        kira_l3_map_generic_rights(KIRA_OBJ_NONE, KIRA_L3_GENERIC_READ, 0u,
                                   &mapped_rights) != KIRA_OBJ_ERR_INVALID ||
        kira_l3_map_generic_rights(KIRA_OBJ_NT_HANDLE, (1u << 26), 0u,
                                   &mapped_rights) != KIRA_OBJ_ERR_INVALID) {
        kira_l3_obj_mgr_destroy(&mgr);
        return -29;
    }

    /* Atomic generation-tagged handle lookup, ABA/type/rights/LSM guard, deterministic proof */
    {
        uint32_t target = 0x5A5Au;
        kira_hent_t ents[2];
        memset(ents, 0, sizeof(ents));
        atomic_init(&ents[1].ptr_gen, kira_hent_pack_ptr_gen(&target, 7u));
        ents[1].rights  = KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_QUERY_INFO;
        ents[1].type_id = (uint32_t)KIRA_OBJ_NT_HANDLE;
        ents[1].lsm_i8  = 64u;

        kira_otab_t otab = { .entries = ents, .cap = 2u };
        uint64_t h_ok  = kira_hent_pack_handle(1u, 7u);
        uint64_t h_aba = kira_hent_pack_handle(1u, 6u);
        int8_t ctx_ok   = 62;  /* 64 + 62 = 126 -> allow */
        int8_t ctx_sum  = 63;  /* 64 + 63 = 127 -> deny */
        int8_t ctx_deny = 127; /* fail-closed */
        void *ref_out = NULL;
        kira_ob_proof_t pf1, pf2;

        if (kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_READ, &ctx_ok, &ref_out, &pf1) != KIRA_OBJ_OK ||
            ref_out != (void *)&target || pf1.handle != h_ok || pf1.gen != 7u ||
            pf1.type_id != (uint32_t)KIRA_OBJ_NT_HANDLE || pf1.granted != ents[1].rights ||
            pf1.digest == 0u) {
            kira_l3_obj_mgr_destroy(&mgr);
            return -30;
        }
        if (kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_READ, &ctx_ok, &ref_out, &pf2) != KIRA_OBJ_OK ||
            pf2.digest != pf1.digest) {
            kira_l3_obj_mgr_destroy(&mgr);
            return -31;
        }
        if (kira_obj_ref_checked(&otab, h_aba, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_READ, &ctx_ok, &ref_out, &pf2) != KIRA_OBJ_ERR_STALE_HANDLE ||
            ref_out != NULL || pf2.digest != 0u ||
            kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_MACH_PORT,
                                 KIRA_OBJ_RIGHT_READ, &ctx_ok, &ref_out, &pf2) != KIRA_OBJ_ERR_INVALID ||
            kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_WRITE, &ctx_ok, &ref_out, &pf2) != KIRA_OBJ_ERR_ACCESS_DENIED ||
            kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_READ, &ctx_sum, &ref_out, &pf2) != KIRA_OBJ_ERR_ACCESS_DENIED ||
            kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_READ, &ctx_deny, &ref_out, &pf2) != KIRA_OBJ_ERR_ACCESS_DENIED) {
            kira_l3_obj_mgr_destroy(&mgr);
            return -32;
        }
        ents[1].lsm_i8 = 127u;
        if (kira_obj_ref_checked(&otab, h_ok, (uint32_t)KIRA_OBJ_NT_HANDLE,
                                 KIRA_OBJ_RIGHT_READ, NULL, &ref_out, &pf2) != KIRA_OBJ_ERR_ACCESS_DENIED) {
            kira_l3_obj_mgr_destroy(&mgr);
            return -33;
        }
    }

    kira_l3_obj_mgr_destroy(&mgr);
    return 0;
}
