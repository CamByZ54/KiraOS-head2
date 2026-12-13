#include "kira_obj_table.h"

#include <string.h>

static bool is_valid_type(kira_obj_type_t t) {
    return t == KIRA_OBJ_NT_HANDLE ||
           t == KIRA_OBJ_MACH_PORT ||
           t == KIRA_OBJ_BINDER_REF ||
           t == KIRA_OBJ_LINUX_FD;
}

static uint32_t next_gen_id(uint32_t gen) {
    uint32_t next = gen + 1u;
    if (next == 0u) {
        next = 1u; /* Reserve 0 so KIRA_HANDLE_INVALID can never alias */
    }
    return next;
}

static kira_handle_t pack_handle(uint32_t slot_idx, kira_obj_type_t type, uint32_t gen_id) {
    return ((uint64_t)gen_id << 32) |
           (((uint64_t)(uint32_t)type & 0xFFFFu) << 16) |
           (uint64_t)(slot_idx + 1u);
}

static kira_obj_err_t resolve_slot_const(const kira_obj_table_t *tbl,
                                         kira_handle_t handle,
                                         uint32_t *out_idx) {
    if (tbl == NULL || handle == KIRA_HANDLE_INVALID) {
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
    if (e->gen_id != h_gen || (uint32_t)e->type != h_type) {
        return KIRA_OBJ_ERR_STALE_HANDLE;
    }
    *out_idx = idx;
    return KIRA_OBJ_OK;
}

static kira_obj_err_t resolve_slot_mut(kira_obj_table_t *tbl,
                                       kira_handle_t handle,
                                       uint32_t *out_idx) {
    kira_obj_err_t rc = resolve_slot_const(tbl, handle, out_idx);
    if (rc == KIRA_OBJ_ERR_STALE_HANDLE && tbl != NULL) {
        tbl->stale_uaf_blocked++;
    }
    return rc;
}

static void deactivate_slot(kira_obj_table_t *tbl, uint32_t idx) {
    kira_obj_entry_t *e = &tbl->slots[idx];
    uint32_t bumped = next_gen_id(e->gen_id);
    memset(e, 0, sizeof(*e));
    e->gen_id = bumped;
    e->active = false;
    if (tbl->active_count > 0u) {
        tbl->active_count--;
    }
}

void kira_obj_init(kira_obj_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

kira_obj_err_t kira_obj_alloc(kira_obj_table_t *tbl,
                              kira_obj_type_t type,
                              uint64_t object_id,
                              int64_t native_id,
                              uint32_t owner_uid,
                              uint32_t granted_mask,
                              kira_handle_t *out_handle) {
    if (tbl == NULL || out_handle == NULL || !is_valid_type(type) ||
        object_id == 0u || granted_mask == 0u ||
        (granted_mask & ~KIRA_OBJ_RIGHT_ALL_VALID) != 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }

    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS; ++i) {
        if (!tbl->slots[i].active) {
            kira_obj_entry_t *e = &tbl->slots[i];
            uint32_t gen = next_gen_id(e->gen_id);
            e->object_id    = object_id;
            e->native_id    = native_id;
            e->owner_uid    = owner_uid;
            e->granted_mask = granted_mask;
            e->gen_id       = gen;
            e->refcount     = 1u;
            e->type         = type;
            e->active       = true;
            tbl->active_count++;
            tbl->total_allocs++;
            *out_handle = pack_handle(i, type, gen);
            return KIRA_OBJ_OK;
        }
    }
    return KIRA_OBJ_ERR_FULL;
}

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

kira_obj_err_t kira_obj_lookup(const kira_obj_table_t *tbl,
                               kira_handle_t handle,
                               uint32_t required_rights,
                               kira_obj_info_t *out_info) {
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

kira_obj_err_t kira_obj_retain(kira_obj_table_t *tbl,
                               kira_handle_t handle,
                               uint32_t *out_refcount) {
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

kira_obj_err_t kira_obj_release(kira_obj_table_t *tbl,
                                kira_handle_t handle,
                                uint32_t *out_refcount) {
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

kira_obj_err_t kira_obj_duplicate(kira_obj_table_t *tbl,
                                  kira_handle_t src_handle,
                                  uint32_t desired_rights,
                                  uint32_t dup_flags,
                                  kira_handle_t *out_new_handle) {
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
        tbl->denied_escalations++;
        return KIRA_OBJ_ERR_ESCALATION;
    }

    /* Copy metadata before kira_obj_alloc() in case table layout mutates */
    kira_obj_type_t src_type   = src->type;
    uint64_t        src_obj_id = src->object_id;
    int64_t         src_nat_id = src->native_id;
    uint32_t        src_uid    = src->owner_uid;

    rc = kira_obj_alloc(tbl, src_type, src_obj_id, src_nat_id, src_uid,
                        effective_rights, out_new_handle);
    if (rc == KIRA_OBJ_OK) {
        tbl->total_dups++;
    }
    return rc;
}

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
        tbl->denied_escalations++;
        return KIRA_OBJ_ERR_ESCALATION;
    }
    e->granted_mask = new_rights;
    return KIRA_OBJ_OK;
}

kira_obj_err_t kira_obj_revoke_object(kira_obj_table_t *tbl,
                                      uint64_t object_id,
                                      uint32_t *out_revoked) {
    if (tbl == NULL || object_id == 0u) {
        return KIRA_OBJ_ERR_INVALID;
    }
    uint32_t revoked = 0u;
    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS; ++i) {
        if (tbl->slots[i].active && tbl->slots[i].object_id == object_id) {
            deactivate_slot(tbl, i);
            revoked++;
        }
    }
    if (out_revoked != NULL) {
        *out_revoked = revoked;
    }
    return KIRA_OBJ_OK;
}

uint32_t kira_obj_count_by_object(const kira_obj_table_t *tbl,
                                  uint64_t object_id) {
    if (tbl == NULL || object_id == 0u) {
        return 0u;
    }
    uint32_t count = 0u;
    for (uint32_t i = 0u; i < KIRA_OBJ_MAX_SLOTS; ++i) {
        if (tbl->slots[i].active && tbl->slots[i].object_id == object_id) {
            count++;
        }
    }
    return count;
}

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
    return 0;
}

/* Wait-free handle lookup & contention-aware adaptive pushlock (0 B .bss) */
void kira_pl_init(kira_pl_t *pl, uint32_t spin_limit) {
    if (!pl) return;
    pl->state = 0u;
    pl->spin_limit = (spin_limit == 0u) ? 64u : spin_limit;
    pl->contention_count = 0u;
}

bool kira_pl_try_lock(kira_pl_t *pl) {
    if (!pl) return false;
    if ((pl->state & KIRA_PL_LOCK_BIT) == 0u) {
        pl->state |= KIRA_PL_LOCK_BIT;
        return true;
    }
    return false;
}

kira_obj_err_t kira_pl_lock_adaptive(kira_pl_t *pl, uint32_t *out_spins) {
    uint32_t spins = 0u;
    if (!pl) return KIRA_OBJ_ERR_INVALID;
    if (kira_pl_try_lock(pl)) {
        if (out_spins) *out_spins = 0u;
        return KIRA_OBJ_OK;
    }
    if ((pl->state & KIRA_PL_NOSPIN_BIT) == 0u) {
        while (spins < pl->spin_limit) {
            spins++;
            if ((pl->state & KIRA_PL_LOCK_BIT) == 0u) {
                pl->state |= KIRA_PL_LOCK_BIT;
                if (out_spins) *out_spins = spins;
                return KIRA_OBJ_OK;
            }
        }
        /* Latch NOSPIN when spin budget is exhausted under contention */
        pl->state |= (KIRA_PL_WAITING_BIT | KIRA_PL_NOSPIN_BIT);
    } else {
        pl->state |= KIRA_PL_WAITING_BIT;
    }
    pl->contention_count++;
    if (out_spins) *out_spins = spins;
    return KIRA_OBJ_ERR_ACCESS_DENIED;
}

kira_obj_err_t kira_pl_unlock(kira_pl_t *pl) {
    if (!pl || (pl->state & KIRA_PL_LOCK_BIT) == 0u) {
        return KIRA_OBJ_ERR_UNDERFLOW;
    }
    pl->state &= ~(KIRA_PL_LOCK_BIT | KIRA_PL_WAITING_BIT | KIRA_PL_NOSPIN_BIT);
    return KIRA_OBJ_OK;
}

kira_obj_err_t kira_ht_lookup_wf(const kira_obj_table_t *tbl,
                                 kira_handle_t handle,
                                 uint32_t required_rights,
                                 kira_obj_info_t *out_info) {
    return kira_obj_lookup(tbl, handle, required_rights, out_info);
}

int kira_ht_pushlock_selftest(void) {
    kira_pl_t pl;
    kira_pl_init(&pl, 8u);
    uint32_t spins = 0u;
    if (kira_pl_lock_adaptive(&pl, &spins) != KIRA_OBJ_OK || spins != 0u) {
        return -1;
    }
    if (kira_pl_lock_adaptive(&pl, &spins) != KIRA_OBJ_ERR_ACCESS_DENIED ||
        (pl.state & KIRA_PL_NOSPIN_BIT) == 0u || spins != 8u) {
        return -2;
    }
    /* Subsequent attempt observes NOSPIN latch immediately (0 spins) */
    if (kira_pl_lock_adaptive(&pl, &spins) != KIRA_OBJ_ERR_ACCESS_DENIED || spins != 0u) {
        return -3;
    }
    if (kira_pl_unlock(&pl) != KIRA_OBJ_OK || (pl.state & KIRA_PL_NOSPIN_BIT) != 0u) {
        return -4;
    }
    if (kira_obj_wait_bucket(0x100000015ULL) != (0x15u & (KIRA_OBJ_WAIT_BUCKETS - 1u))) {
        return -5;
    }
    return 0;
}
