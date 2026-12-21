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

#define KIRA_L3_SLOT_IDX_MASK  ((uint64_t)0x7FFFu)
#define KIRA_L3_SLAB_IDX_SHIFT 15u
#define KIRA_L3_SLAB_IDX_MASK  ((uint64_t)0x1FFFu)
#define KIRA_L3_TYPE_SHIFT     28u
#define KIRA_L3_TYPE_MASK      ((uint64_t)0xFu)
#define KIRA_L3_GEN_SHIFT      32u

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
 * Truss contract (Layer-3 handle resolution + CapVault MAC + lockout guard):
 *   requires:   mgr != NULL, out_global_idx != NULL, out_slot != NULL.
 *   ensures:    on KIRA_OBJ_OK, *out_slot is active, non-deleting, matches handle gen/type,
 *               is below KIRA_L3_CAP_MAX_RETRIES, and passes constant-time CapVault MAC check.
 *   terminates: always (O(1)).
 *   effects:    updates telemetry counters and slot retry_lockout/prio_guard on mismatch.
 */
static kira_obj_err_t l3_resolve_and_verify(kira_l3_obj_mgr_t *mgr,
                                            kira_handle_t handle,
                                            uint64_t *out_global_idx,
                                            kira_l3_obj_slot_t **out_slot) {
    if (out_global_idx != NULL) {
        *out_global_idx = 0u;
    }
    if (out_slot != NULL) {
        *out_slot = NULL;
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
    uint32_t cur_state = atomic_load_explicit(&s->refcnt_state, memory_order_acquire);
    if (!s->active || s->gen_id != hgen || (uint32_t)s->type != (uint32_t)htype ||
        s->object_id == 0u || (cur_state & KIRA_L3_REF_DELETING) != 0u) {
        if (mgr->stale_uaf_blocked < UINT32_MAX) {
            mgr->stale_uaf_blocked++;
        }
        return KIRA_OBJ_ERR_STALE_HANDLE;
    }
    if (s->retry_lockout >= KIRA_L3_CAP_MAX_RETRIES) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    uint64_t expect_mac = kira_l3_cap_sign(mgr->cap_secret, s);
    if (!kira_l3_cap_verify_ct(expect_mac, s->cap_mac_tag)) {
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
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    *out_global_idx = gidx;
    *out_slot = s;
    return KIRA_OBJ_OK;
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
    kira_huge_free(&mgr->defer_buf);
    memset(mgr, 0, sizeof(*mgr));
}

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
                                    uint32_t max_slabs) {
    if (mgr == NULL || initial_slabs == 0u || max_slabs < initial_slabs ||
        max_slabs > KIRA_L3_MAX_DIR_SLABS) {
        return KIRA_OBJ_ERR_INVALID;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->free_head = KIRA_L3_FREE_NONE;
    mgr->max_slabs = max_slabs;
    mgr->cap_secret[0] = 0x9E3779B97F4A7C15ULL;
    mgr->cap_secret[1] = 0xBF58476D1CE4E5B9ULL;

    size_t dir_bytes = (size_t)max_slabs * sizeof(kira_huge_buf_t);
    if (!kira_huge_alloc_tier(dir_bytes, KIRA_HUGE_TIER_64K, true, &mgr->dir_buf)) {
        return KIRA_OBJ_ERR_FULL;
    }
    if (!kira_huge_alloc_tier(sizeof(kira_l3_defer_q_t), KIRA_HUGE_TIER_NONE, true, &mgr->defer_buf)) {
        kira_l3_obj_mgr_destroy(mgr);
        return KIRA_OBJ_ERR_FULL;
    }
    mgr->defer_q = (kira_l3_defer_q_t *)mgr->defer_buf.ptr;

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
            uint32_t bumped = next_gen_id(s->gen_id);
            memset(s, 0, sizeof(*s));
            s->gen_id = bumped;
            atomic_init(&s->refcnt_state, 0u);
            s->next_free = mgr->free_head;
            mgr->free_head = gidx;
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
                                 kira_handle_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = KIRA_HANDLE_INVALID;
    }
    if (mgr == NULL || out_handle == NULL || !is_valid_type(type) ||
        object_id == 0u || granted_mask == 0u ||
        (granted_mask & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    if (mgr->free_head == KIRA_L3_FREE_NONE) {
        (void)kira_l3_defer_drain(mgr);
    }
    if (mgr->free_head == KIRA_L3_FREE_NONE) {
        kira_obj_err_t grc = kira_l3_grow_slab(mgr);
        if (grc != KIRA_OBJ_OK) {
            return grc;
        }
    }

    uint64_t gidx = mgr->free_head;
    kira_l3_obj_slot_t *s = kira_l3_slot_ptr(mgr, gidx);
    if (s == NULL) {
        return KIRA_OBJ_ERR_FULL;
    }
    uint32_t gen = next_gen_id(s->gen_id);
    kira_handle_t packed = l3_pack_handle(gidx, type, gen);
    if (packed == KIRA_HANDLE_INVALID) {
        return KIRA_OBJ_ERR_INVALID;
    }
    mgr->free_head = s->next_free;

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
    s->cap_mac_tag   = kira_l3_cap_sign(mgr->cap_secret, s);
    atomic_store_explicit(&s->refcnt_state, 1u, memory_order_release);

    if (mgr->active_count < UINT32_MAX) { mgr->active_count++; }
    if (mgr->total_allocs < UINT32_MAX) { mgr->total_allocs++; }
    *out_handle = packed;
    return KIRA_OBJ_OK;
}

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
                                        uint32_t required_rights) {
    if (mgr == NULL || required_rights == 0u ||
        (required_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint64_t gidx = 0u;
    kira_l3_obj_slot_t *s = NULL;
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if ((s->granted_mask & required_rights) != required_rights) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    return KIRA_OBJ_OK;
}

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
    kira_obj_err_t rc = l3_resolve_and_verify(mgr, handle, &gidx, &s);
    if (rc != KIRA_OBJ_OK) {
        return rc;
    }
    if (required_rights != 0u && (s->granted_mask & required_rights) != required_rights) {
        return KIRA_OBJ_ERR_ACCESS_DENIED;
    }
    uint32_t cur = atomic_load_explicit(&s->refcnt_state, memory_order_acquire);
    out_info->object_id    = s->object_id;
    out_info->native_id    = s->native_id;
    out_info->owner_uid    = s->owner_uid;
    out_info->granted_mask = s->granted_mask;
    out_info->gen_id       = s->gen_id;
    out_info->refcount     = cur & KIRA_L3_REF_MASK;
    out_info->type         = (kira_obj_type_t)s->type;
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
 * Truss contract:
 *   requires:   mgr != NULL, new_rights != 0, (new_rights & ~KIRA_OBJ_RIGHT_ALL_VALID) == 0.
 *   ensures:    verifies CapVault MAC, restricts slot granted_mask to subset new_rights, and re-signs MAC;
 *               rejects escalation with KIRA_OBJ_ERR_ESCALATION.
 *   terminates: always (O(1)).
 *   effects:    mutates slot granted_mask/cap_mac_tag or escalations_denied.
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
    if ((new_rights & ~s->granted_mask) != 0u) {
        if (mgr->escalations_denied < UINT32_MAX) {
            mgr->escalations_denied++;
        }
        return KIRA_OBJ_ERR_ESCALATION;
    }
    s->granted_mask = new_rights;
    s->cap_mac_tag  = kira_l3_cap_sign(mgr->cap_secret, s);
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
 * Truss contract (bounded O(1) Robin-Hood namespace insert/lookup):
 *   requires:   mgr != NULL && mgr->ns_buf.ptr != NULL, name_hash != 0, depth < KIRA_L3_NS_MAX_DEPTH.
 *   ensures:    inserts or looks up (parent_hash, name_hash) with MAX_PROBE = 8u,
 *               blocking symlink/depth race amplification.
 *   terminates: always (bounded by KIRA_L3_NS_MAX_PROBE).
 *   effects:    mutates mgr->ns_buf on insert; increments ns_race_blocked on symlink/depth limit.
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
    uint32_t idx = (uint32_t)((parent_hash ^ name_hash) % KIRA_L3_NS_BUCKETS);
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
            return KIRA_OBJ_OK;
        }
        if (tbl[b].parent_hash == cand.parent_hash && tbl[b].name_hash == cand.name_hash) {
            tbl[b].handle = cand.handle;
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
    uint32_t idx = (uint32_t)((parent_hash ^ name_hash) % KIRA_L3_NS_BUCKETS);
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
    kira_l3_obj_mgr_destroy(&mgr);
    return 0;
}
