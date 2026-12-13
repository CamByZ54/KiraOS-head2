#include "kira_mach_voucher.h"

#include <string.h>

static kira_mach_voucher_t *kira_mach_lookup_slot(kira_mach_vtable_t *vt,
                                                  uint32_t handle)
{
    uint32_t raw_idx;
    kira_mach_voucher_t *slot;

    if (vt == NULL || handle == KIRA_MACH_HANDLE_NONE) {
        return NULL;
    }

    raw_idx = handle & 0xFFU;
    if (raw_idx == 0U || raw_idx > KIRA_MACH_MAX_VOUCHERS) {
        return NULL;
    }

    slot = &vt->entries[raw_idx - 1U];
    if (slot->state == KIRA_MACH_STATE_FREE || slot->handle != handle) {
        return NULL;
    }

    return slot;
}

static uint32_t kira_mach_alloc_handle(kira_mach_vtable_t *vt,
                                       uint32_t slot_idx)
{
    uint32_t gen = vt->next_gen;

    if (gen == 0U || gen > 0x00FFFFFFU) {
        gen = 1U;
    }
    vt->next_gen = (gen == 0x00FFFFFFU) ? 1U : (gen + 1U);

    return (gen << 8) | (slot_idx + 1U);
}

int kira_mach_voucher_table_init(kira_mach_vtable_t *vt)
{
    if (vt == NULL) {
        return KIRA_MACH_ERR_INVAL;
    }

    memset(vt, 0, sizeof(*vt));
    vt->next_gen = 1U;
    return KIRA_MACH_OK;
}

int kira_mach_voucher_create(kira_mach_vtable_t *vt,
                             uint32_t owner_pid,
                             uint32_t rights,
                             uint8_t base_prio,
                             uint32_t *out_handle)
{
    uint32_t i;

    if (vt == NULL || out_handle == NULL || owner_pid == 0U) {
        return KIRA_MACH_ERR_INVAL;
    }
    if (rights == 0U || (rights & ~KIRA_MACH_RIGHT_ALL_MASK) != 0U) {
        return KIRA_MACH_ERR_INVAL;
    }

    for (i = 0U; i < KIRA_MACH_MAX_VOUCHERS; ++i) {
        if (vt->entries[i].state == KIRA_MACH_STATE_FREE) {
            uint32_t handle = kira_mach_alloc_handle(vt, i);
            kira_mach_voucher_t *slot = &vt->entries[i];

            slot->handle = handle;
            slot->parent_handle = KIRA_MACH_HANDLE_NONE;
            slot->owner_pid = owner_pid;
            slot->rights = rights;
            slot->base_prio = base_prio;
            slot->eff_prio = base_prio;
            slot->state = KIRA_MACH_STATE_ALIVE;
            slot->depth = 0U;

            vt->active_count++;
            *out_handle = handle;
            return KIRA_MACH_OK;
        }
    }

    return KIRA_MACH_ERR_FULL;
}

int kira_mach_voucher_attenuate(kira_mach_vtable_t *vt,
                                uint32_t parent_handle,
                                uint32_t new_owner_pid,
                                uint32_t child_rights,
                                uint32_t *out_child)
{
    kira_mach_voucher_t *parent;
    uint32_t i;

    if (vt == NULL || out_child == NULL || new_owner_pid == 0U) {
        return KIRA_MACH_ERR_INVAL;
    }
    if (child_rights == 0U) {
        return KIRA_MACH_ERR_INVAL;
    }

    parent = kira_mach_lookup_slot(vt, parent_handle);
    if (parent == NULL) {
        return KIRA_MACH_ERR_NOENT;
    }
    if (parent->state != KIRA_MACH_STATE_ALIVE) {
        return KIRA_MACH_ERR_DEAD;
    }

    /* Fail-closed strict monotonic attenuation: never escalate rights */
    if ((child_rights & ~parent->rights) != 0U) {
        return KIRA_MACH_ERR_PERM;
    }

    for (i = 0U; i < KIRA_MACH_MAX_VOUCHERS; ++i) {
        if (vt->entries[i].state == KIRA_MACH_STATE_FREE) {
            uint32_t handle = kira_mach_alloc_handle(vt, i);
            kira_mach_voucher_t *slot = &vt->entries[i];

            slot->handle = handle;
            slot->parent_handle = parent->handle;
            slot->owner_pid = new_owner_pid;
            slot->rights = child_rights;
            slot->base_prio = parent->base_prio;
            slot->eff_prio = parent->base_prio;
            slot->state = KIRA_MACH_STATE_ALIVE;
            slot->depth = (parent->depth < 255U)
                              ? (uint8_t)(parent->depth + 1U)
                              : 255U;

            vt->active_count++;
            *out_child = handle;
            return KIRA_MACH_OK;
        }
    }

    return KIRA_MACH_ERR_FULL;
}

int kira_mach_voucher_pi_boost(kira_mach_vtable_t *vt,
                               uint32_t handle,
                               uint8_t caller_prio,
                               uint8_t *out_eff_prio)
{
    kira_mach_voucher_t *chain[KIRA_MACH_MAX_PI_DEPTH];
    uint32_t visited_mask = 0U;
    uint32_t count = 0U;
    uint32_t cur_handle = handle;
    uint8_t prop_prio;
    uint32_t i;

    if (vt == NULL || out_eff_prio == NULL) {
        return KIRA_MACH_ERR_INVAL;
    }

    /* Pass 1: validate entire ancestor chain (alive, cycle-free, bounded depth) */
    while (cur_handle != KIRA_MACH_HANDLE_NONE) {
        kira_mach_voucher_t *node = kira_mach_lookup_slot(vt, cur_handle);
        uint32_t slot_idx;

        if (node == NULL) {
            return KIRA_MACH_ERR_NOENT;
        }
        if (node->state != KIRA_MACH_STATE_ALIVE) {
            return KIRA_MACH_ERR_DEAD;
        }
        if (count == 0U && (node->rights & KIRA_MACH_RIGHT_PI_BOOST) == 0U) {
            return KIRA_MACH_ERR_PERM;
        }

        slot_idx = (uint32_t)(node - vt->entries);
        if ((visited_mask & (1U << slot_idx)) != 0U) {
            return KIRA_MACH_ERR_CYCLE;
        }
        if (count >= KIRA_MACH_MAX_PI_DEPTH) {
            return KIRA_MACH_ERR_DEPTH;
        }

        visited_mask |= (1U << slot_idx);
        chain[count++] = node;
        cur_handle = node->parent_handle;
    }

    if (count == 0U) {
        return KIRA_MACH_ERR_NOENT;
    }

    /* Pass 2: propagate boosted priority monotonically up the validated chain */
    prop_prio = caller_prio;
    for (i = 0U; i < count; ++i) {
        if (chain[i]->base_prio > prop_prio) {
            prop_prio = chain[i]->base_prio;
        }
        if (chain[i]->eff_prio > prop_prio) {
            prop_prio = chain[i]->eff_prio;
        }
        chain[i]->eff_prio = prop_prio;
    }

    *out_eff_prio = prop_prio;
    return KIRA_MACH_OK;
}

int kira_mach_voucher_mark_dead(kira_mach_vtable_t *vt,
                                uint32_t handle)
{
    kira_mach_voucher_t *target;
    uint32_t pass;
    uint32_t i;

    if (vt == NULL) {
        return KIRA_MACH_ERR_INVAL;
    }

    target = kira_mach_lookup_slot(vt, handle);
    if (target == NULL) {
        return KIRA_MACH_ERR_NOENT;
    }

    if (target->state == KIRA_MACH_STATE_ALIVE) {
        target->state = KIRA_MACH_STATE_DEAD;
        if (vt->active_count > 0U) {
            vt->active_count--;
        }
        vt->dead_count++;
    }

    /* Bounded fixed-point cascade: invalidate all descendants without recursion */
    for (pass = 0U; pass < KIRA_MACH_MAX_VOUCHERS; ++pass) {
        uint32_t changed = 0U;

        for (i = 0U; i < KIRA_MACH_MAX_VOUCHERS; ++i) {
            kira_mach_voucher_t *entry = &vt->entries[i];

            if (entry->state == KIRA_MACH_STATE_ALIVE &&
                entry->parent_handle != KIRA_MACH_HANDLE_NONE) {
                kira_mach_voucher_t *parent =
                    kira_mach_lookup_slot(vt, entry->parent_handle);

                if (parent == NULL || parent->state != KIRA_MACH_STATE_ALIVE) {
                    entry->state = KIRA_MACH_STATE_DEAD;
                    if (vt->active_count > 0U) {
                        vt->active_count--;
                    }
                    vt->dead_count++;
                    changed = 1U;
                }
            }
        }

        if (changed == 0U) {
            break;
        }
    }

    return KIRA_MACH_OK;
}

int kira_mach_voucher_selftest(void)
{
    kira_mach_vtable_t vt;
    uint32_t root = KIRA_MACH_HANDLE_NONE;
    uint32_t child = KIRA_MACH_HANDLE_NONE;
    uint32_t grandchild = KIRA_MACH_HANDLE_NONE;
    uint32_t no_pi = KIRA_MACH_HANDLE_NONE;
    uint32_t bogus = KIRA_MACH_HANDLE_NONE;
    uint32_t chain_cur = KIRA_MACH_HANDLE_NONE;
    uint32_t chain_next = KIRA_MACH_HANDLE_NONE;
    uint8_t eff_prio = 0U;
    uint32_t depth;
    kira_mach_voucher_t *root_slot;

    /* 1. Table initialization */
    if (kira_mach_voucher_table_init(NULL) != KIRA_MACH_ERR_INVAL) {
        return -1;
    }
    if (kira_mach_voucher_table_init(&vt) != KIRA_MACH_OK) {
        return -2;
    }

    /* 2. Root voucher creation */
    if (kira_mach_voucher_create(
            &vt,
            100U,
            KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_RECV |
                KIRA_MACH_RIGHT_BANK | KIRA_MACH_RIGHT_PI_BOOST,
            20U,
            &root) != KIRA_MACH_OK) {
        return -3;
    }
    if (root == KIRA_MACH_HANDLE_NONE || vt.active_count != 1U) {
        return -4;
    }

    /* 3. Valid monotonic attenuation */
    if (kira_mach_voucher_attenuate(
            &vt,
            root,
            200U,
            KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_PI_BOOST,
            &child) != KIRA_MACH_OK) {
        return -5;
    }

    /* 4. Privilege-escalation rejection (fail-closed) */
    if (kira_mach_voucher_attenuate(
            &vt,
            child,
            201U,
            KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_BANK,
            &bogus) != KIRA_MACH_ERR_PERM) {
        return -6;
    }
    if (kira_mach_voucher_attenuate(
            &vt,
            root,
            202U,
            KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_SEND_ONCE,
            &bogus) != KIRA_MACH_ERR_PERM) {
        return -7;
    }

    /* 5. PI boost propagation and missing-right rejection */
    if (kira_mach_voucher_pi_boost(&vt, child, 90U, &eff_prio) != KIRA_MACH_OK) {
        return -8;
    }
    root_slot = kira_mach_lookup_slot(&vt, root);
    if (eff_prio != 90U || root_slot == NULL || root_slot->eff_prio != 90U) {
        return -9;
    }

    if (kira_mach_voucher_attenuate(
            &vt, root, 203U, KIRA_MACH_RIGHT_SEND, &no_pi) != KIRA_MACH_OK) {
        return -10;
    }
    if (kira_mach_voucher_pi_boost(&vt, no_pi, 100U, &eff_prio) !=
        KIRA_MACH_ERR_PERM) {
        return -11;
    }

    /* 6. Depth limit enforcement (KIRA_MACH_MAX_PI_DEPTH = 8) */
    if (kira_mach_voucher_table_init(&vt) != KIRA_MACH_OK) {
        return -12;
    }
    if (kira_mach_voucher_create(
            &vt, 300U, KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_PI_BOOST, 10U,
            &chain_cur) != KIRA_MACH_OK) {
        return -13;
    }
    root = chain_cur;
    for (depth = 1U; depth < KIRA_MACH_MAX_PI_DEPTH; ++depth) {
        if (kira_mach_voucher_attenuate(
                &vt,
                chain_cur,
                300U + depth,
                KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_PI_BOOST,
                &chain_next) != KIRA_MACH_OK) {
            return -14;
        }
        chain_cur = chain_next;
    }
    /* Exactly KIRA_MACH_MAX_PI_DEPTH nodes must succeed */
    if (kira_mach_voucher_pi_boost(&vt, chain_cur, 64U, &eff_prio) !=
            KIRA_MACH_OK ||
        eff_prio != 64U) {
        return -15;
    }
    /* One more hop (9 nodes) must fail with KIRA_MACH_ERR_DEPTH */
    if (kira_mach_voucher_attenuate(
            &vt,
            chain_cur,
            399U,
            KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_PI_BOOST,
            &chain_next) != KIRA_MACH_OK) {
        return -16;
    }
    if (kira_mach_voucher_pi_boost(&vt, chain_next, 80U, &eff_prio) !=
        KIRA_MACH_ERR_DEPTH) {
        return -17;
    }

    /* 7. Cycle detection */
    root_slot = kira_mach_lookup_slot(&vt, root);
    if (root_slot == NULL) {
        return -18;
    }
    root_slot->parent_handle = chain_cur;
    if (kira_mach_voucher_pi_boost(&vt, chain_cur, 85U, &eff_prio) !=
        KIRA_MACH_ERR_CYCLE) {
        return -19;
    }

    /* 8. Dead-name invalidation and descendant cascade */
    if (kira_mach_voucher_table_init(&vt) != KIRA_MACH_OK) {
        return -20;
    }
    if (kira_mach_voucher_create(
            &vt, 400U, KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_PI_BOOST, 15U,
            &root) != KIRA_MACH_OK) {
        return -21;
    }
    if (kira_mach_voucher_attenuate(
            &vt, root, 401U, KIRA_MACH_RIGHT_SEND | KIRA_MACH_RIGHT_PI_BOOST,
            &child) != KIRA_MACH_OK) {
        return -22;
    }
    if (kira_mach_voucher_attenuate(
            &vt, child, 402U, KIRA_MACH_RIGHT_PI_BOOST, &grandchild) !=
        KIRA_MACH_OK) {
        return -23;
    }
    if (kira_mach_voucher_mark_dead(&vt, root) != KIRA_MACH_OK) {
        return -24;
    }
    if (vt.active_count != 0U || vt.dead_count != 3U) {
        return -25;
    }
    if (kira_mach_voucher_attenuate(
            &vt, child, 403U, KIRA_MACH_RIGHT_SEND, &bogus) !=
        KIRA_MACH_ERR_DEAD) {
        return -26;
    }
    if (kira_mach_voucher_pi_boost(&vt, grandchild, 95U, &eff_prio) !=
        KIRA_MACH_ERR_DEAD) {
        return -27;
    }

    return 0;
}
