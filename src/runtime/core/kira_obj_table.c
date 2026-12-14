#include "kira_obj_table.h"

#include <string.h>

_Static_assert(KIRA_OBJ_MAX_SLOTS > 0u,
               "KIRA_OBJ_MAX_SLOTS must be non-zero");
_Static_assert(KIRA_OBJ_MAX_SLOTS <= 0xFFFFu,
               "KIRA_OBJ_MAX_SLOTS must fit in 16-bit handle slot field");
_Static_assert(KIRA_OBJ_REFCOUNT_MAX > 0u,
               "KIRA_OBJ_REFCOUNT_MAX must be non-zero");

/*
 * Formal contract:
 *   requires: true (any enum bit-pattern is accepted)
 *   ensures:  \result <==> (t is one of the 4 supported cross-OS object types)
 *   terminates: always (O(1))
 *   effects:  none (pure predicate)
 */
static bool is_valid_type(kira_obj_type_t t) {
    return t == KIRA_OBJ_NT_HANDLE ||
           t == KIRA_OBJ_MACH_PORT ||
           t == KIRA_OBJ_BINDER_REF ||
           t == KIRA_OBJ_LINUX_FD;
}

/*
 * Formal contract (ABA generation counter advance):
 *   requires: true (any uint32_t generation counter value is valid)
 *   ensures:  \result != 0u &&
 *             ((gen != UINT32_MAX ==> \result == gen + 1u) &&
 *              (gen == UINT32_MAX ==> \result == 1u))
 *   terminates: always (O(1))
 *   effects:  none (pure function; 0 is permanently reserved for KIRA_HANDLE_INVALID)
 */
static uint32_t next_gen_id(uint32_t gen) {
    uint32_t next = (gen == UINT32_MAX) ? 1u : (gen + 1u);
    if (next == 0u) {
        next = 1u; /* Reserve 0 so KIRA_HANDLE_INVALID can never alias */
    }
    return next;
}

/*
 * Formal contract (handle token packing):
 *   requires: slot_idx < KIRA_OBJ_MAX_SLOTS && is_valid_type(type) && gen_id != 0u
 *   ensures:  (slot_idx < KIRA_OBJ_MAX_SLOTS && is_valid_type(type) && gen_id != 0u)
 *               ==> (\result != KIRA_HANDLE_INVALID &&
 *                    (uint32_t)(\result & 0xFFFFu) == slot_idx + 1u &&
 *                    (uint32_t)((\result >> 16) & 0xFFFFu) == (uint32_t)type &&
 *                    (uint32_t)(\result >> 32) == gen_id)
 *             !(slot_idx < KIRA_OBJ_MAX_SLOTS && is_valid_type(type) && gen_id != 0u)
 *               ==> \result == KIRA_HANDLE_INVALID
 *   terminates: always (O(1))
 *   effects:  none (pure function)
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
 * Formal contract (const handle/generation lookup):
 *   requires: tbl != NULL ==> \valid_read(tbl)
 *             out_idx != NULL ==> \valid(out_idx)
 *   ensures:  (tbl == NULL || out_idx == NULL || handle == KIRA_HANDLE_INVALID)
 *               ==> \result == KIRA_OBJ_ERR_INVALID
 *             \result == KIRA_OBJ_OK ==>
 *               (*out_idx < KIRA_OBJ_MAX_SLOTS &&
 *                tbl->slots[*out_idx].active &&
 *                tbl->slots[*out_idx].gen_id != 0u &&
 *                tbl->slots[*out_idx].gen_id == (uint32_t)(handle >> 32) &&
 *                is_valid_type(tbl->slots[*out_idx].type) &&
 *                (uint32_t)tbl->slots[*out_idx].type == (uint32_t)((handle >> 16) & 0xFFFFu) &&
 *                tbl->slots[*out_idx].object_id != 0u)
 *             (\result != KIRA_OBJ_OK && out_idx != NULL) ==> *out_idx == 0u
 *   terminates: always (O(1), loop-free)
 *   effects:  writes *out_idx when out_idx != NULL; no table state mutated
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
 * Formal contract (mutable handle/generation lookup with UAF telemetry):
 *   requires: tbl != NULL ==> \valid(tbl)
 *             out_idx != NULL ==> \valid(out_idx)
 *   ensures:  same slot/generation postconditions as resolve_slot_const()
 *             (\result == KIRA_OBJ_ERR_STALE_HANDLE && tbl != NULL)
 *               ==> tbl->stale_uaf_blocked incremented (saturating at UINT32_MAX)
 *   terminates: always (O(1), loop-free)
 *   effects:  writes *out_idx when out_idx != NULL; increments tbl->stale_uaf_blocked on stale handle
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
 * Formal contract:
 *   requires: tbl != NULL ==> \valid(tbl)
 *             idx < KIRA_OBJ_MAX_SLOTS
 *   ensures:  (tbl != NULL && idx < KIRA_OBJ_MAX_SLOTS) ==>
 *               (!tbl->slots[idx].active &&
 *                tbl->slots[idx].gen_id == next_gen_id(\old(tbl->slots[idx].gen_id)) &&
 *                tbl->slots[idx].gen_id != 0u)
 *   terminates: always (O(1))
 *   effects:  clears tbl->slots[idx] metadata, advances generation, decrements tbl->active_count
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
 * Formal contract:
 *   requires: tbl == NULL or writable kira_obj_table_t.
 *   ensures:  zero-initializes *tbl if non-NULL.
 *   terminates: always (O(1)).
 *   effects:  writes *tbl.
 */
void kira_obj_init(kira_obj_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Formal contract:
 *   requires: tbl != NULL ==> \valid(tbl)
 *             out_handle != NULL ==> \valid(out_handle)
 *   ensures:  \result == KIRA_OBJ_OK ==> (*out_handle != KIRA_HANDLE_INVALID)
 *             (\result != KIRA_OBJ_OK && out_handle != NULL) ==> *out_handle == KIRA_HANDLE_INVALID
 *   terminates: always (bounded loop over KIRA_OBJ_MAX_SLOTS)
 *   effects:  claims one inactive slot, advances its generation ID (skipping 0), writes *out_handle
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
 * Formal contract (handle/generation access verification):
 *   requires: tbl != NULL ==> \valid_read(tbl)
 *   ensures:  \result == KIRA_OBJ_OK ==>
 *               (required_rights != 0u &&
 *                (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0u &&
 *                handle resolves to an active slot whose granted_mask covers required_rights)
 *   terminates: always (O(1))
 *   effects:  none (pure read-only verification)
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
 * Formal contract (handle/generation metadata lookup):
 *   requires: tbl != NULL ==> \valid_read(tbl)
 *             out_info != NULL ==> \valid(out_info)
 *   ensures:  \result == KIRA_OBJ_OK ==>
 *               (out_info populated from validated active slot with matching generation/type and
 *                (required_rights == 0u || (out_info->granted_mask & required_rights) == required_rights))
 *             (\result != KIRA_OBJ_OK && out_info != NULL) ==> *out_info zero-initialized
 *   terminates: always (O(1))
 *   effects:  writes *out_info when out_info != NULL; no table state mutated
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
 * Formal contract:
 *   requires: tbl != NULL; out_refcount == NULL or writable.
 *   ensures:  increments refcount on active non-stale handle up to KIRA_OBJ_REFCOUNT_MAX;
 *             returns KIRA_OBJ_OK or error without overflow.
 *   terminates: always (O(1)).
 *   effects:  mutates slot refcount, stale_uaf_blocked on stale handle, and *out_refcount.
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
 * Formal contract:
 *   requires: tbl != NULL; out_refcount == NULL or writable.
 *   ensures:  decrements refcount on active non-stale handle and deactivates slot (bumping gen_id) when 0.
 *   terminates: always (O(1)).
 *   effects:  mutates slot refcount/state and writes *out_refcount if non-NULL.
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
 * Formal contract:
 *   requires: tbl != NULL.
 *   ensures:  requires KIRA_OBJ_RIGHT_CLOSE; decrements refcount and deactivates slot when 0.
 *   terminates: always (O(1)).
 *   effects:  mutates slot refcount/state and stale_uaf_blocked on stale handle.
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
 * Formal contract:
 *   requires: tbl != NULL && out_new_handle != NULL.
 *   ensures:  enforces KIRA_OBJ_RIGHT_DUP and strict rights attenuation (no escalation);
 *             allocates new handle on KIRA_OBJ_OK.
 *   terminates: always (bounded by KIRA_OBJ_MAX_SLOTS).
 *   effects:  allocates slot, updates total_dups/denied_escalations, writes *out_new_handle.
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

    /* Copy metadata before kira_obj_alloc() in case table layout mutates */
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
 * Formal contract:
 *   requires: tbl != NULL, new_rights != 0, (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:  restricts slot granted_mask to subset new_rights; rejects escalation with KIRA_OBJ_ERR_ESCALATION.
 *   terminates: always (O(1)).
 *   effects:  mutates slot granted_mask or denied_escalations.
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
 * Formal contract:
 *   requires: tbl != NULL && object_id != 0.
 *   ensures:  deactivates all active slots matching object_id and writes count to *out_revoked if non-NULL.
 *   terminates: always (O(KIRA_OBJ_MAX_SLOTS)).
 *   effects:  deactivates matching slots and writes *out_revoked.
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
 * Formal contract:
 *   requires: tbl == NULL or readable kira_obj_table_t.
 *   ensures:  returns count of active slots with matching object_id (0 if tbl == NULL or object_id == 0).
 *   terminates: always (O(KIRA_OBJ_MAX_SLOTS)).
 *   effects:  none (pure read-only).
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

/*
 * Formal contract:
 *   requires: true.
 *   ensures:  returns 0 iff alloc, access check, attenuation, UAF generation bump, and wraparound checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:  none outside stack frame.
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
    /* Rights escalation must be rejected */
    if (kira_obj_duplicate(&tbl, h_nt, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_WRITE,
                           KIRA_OBJ_DUP_NONE, &h_dup) != KIRA_OBJ_ERR_ESCALATION) {
        return -4;
    }
    /* Valid attenuation */
    if (kira_obj_duplicate(&tbl, h_nt, KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_CLOSE,
                           KIRA_OBJ_DUP_NONE, &h_dup) != KIRA_OBJ_OK) {
        return -5;
    }
    /* Close original handle and re-allocate to verify generation-ID blocks UAF */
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
    /* Verify UINT32_MAX generation wraparound skips 0 and blocks prior handle */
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
    return 0;
}
