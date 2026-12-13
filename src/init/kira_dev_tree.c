#include "kira_dev_tree.h"

#include <errno.h>
#include <string.h>

/*
 * KiraOS Clean-Room PnP Device Tree & Bounded Two-Phase Transactional Resource Arbiter
 * 0 B static .bss (100% caller-owned structs; only const .rodata lookup tables).
 */

#define KIRA_STATE_BIT(s) ((uint16_t)(1U << (unsigned)(s)))

/* Strict 10-state transition bitmask table (placed in .rodata, 0 B .bss) */
static const uint16_t k_state_valid_mask[KIRA_DEV_STATE_COUNT] = {
    [KIRA_DEV_STATE_FREE] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_DISCOVERED),

    [KIRA_DEV_STATE_DISCOVERED] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_RESOURCES_HELD) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FAULTED) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FREE),

    [KIRA_DEV_STATE_RESOURCES_HELD] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_STARTING) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_DISCOVERED) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FAULTED),

    [KIRA_DEV_STATE_STARTING] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_ACTIVE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_STOPPED) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FAULTED),

    [KIRA_DEV_STATE_ACTIVE] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_QUIESCING) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FAULTED),

    [KIRA_DEV_STATE_QUIESCING] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_STOPPED) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_ACTIVE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FAULTED),

    [KIRA_DEV_STATE_STOPPED] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_RESOURCES_HELD) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_DISCOVERED) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_DRAINING) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FREE),

    [KIRA_DEV_STATE_SURPRISE_GONE] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_DRAINING) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FREE),

    [KIRA_DEV_STATE_DRAINING] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_FREE),

    [KIRA_DEV_STATE_FAULTED] =
        KIRA_STATE_BIT(KIRA_DEV_STATE_DRAINING) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_DISCOVERED) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_SURPRISE_GONE) |
        KIRA_STATE_BIT(KIRA_DEV_STATE_FREE),
};

static inline uint16_t bump_generation(uint16_t gen)
{
    uint16_t next = (uint16_t)(gen + 1U);
    return (next == 0U) ? 1U : next;
}

static inline bool is_valid_edge_kind(kira_dev_edge_kind_t kind)
{
    return (kind == KIRA_DEV_EDGE_POWER_SUPPLIER) ||
           (kind == KIRA_DEV_EDGE_IOMMU_SUPPLIER) ||
           (kind == KIRA_DEV_EDGE_TUNNEL_HOST);
}

static inline bool is_valid_res_type(uint8_t type)
{
    return (type >= (uint8_t)KIRA_DEV_RES_MMIO) &&
           (type <= (uint8_t)KIRA_DEV_RES_IOMMU_IOVA);
}

static inline bool is_dying_or_free_state(uint8_t state)
{
    return (state == (uint8_t)KIRA_DEV_STATE_FREE) ||
           (state == (uint8_t)KIRA_DEV_STATE_SURPRISE_GONE) ||
           (state == (uint8_t)KIRA_DEV_STATE_DRAINING);
}

static int resolve_slot(const kira_dev_tree_t *tree,
                        kira_dev_handle_t handle,
                        uint16_t *out_slot)
{
    if ((tree == NULL) || (out_slot == NULL)) {
        return -EINVAL;
    }
    if (handle == KIRA_DEV_HANDLE_INVALID) {
        return -EINVAL;
    }

    uint16_t slot = kira_dev_handle_slot(handle);
    uint16_t gen = kira_dev_handle_gen(handle);
    if ((slot >= KIRA_DEV_MAX_NODES) || (gen == 0U)) {
        return -EINVAL;
    }

    const kira_dev_node_t *node = &tree->nodes[slot];
    if ((node->state == (uint8_t)KIRA_DEV_STATE_FREE) || (node->generation != gen)) {
        return -ESTALE;
    }

    *out_slot = slot;
    return 0;
}

static void copy_name_bounded(char dst[KIRA_DEV_NAME_MAX], const char *src)
{
    memset(dst, 0, KIRA_DEV_NAME_MAX);
    if (src == NULL) {
        return;
    }
    size_t len = strlen(src);
    if (len >= KIRA_DEV_NAME_MAX) {
        len = KIRA_DEV_NAME_MAX - 1U;
    }
    if (len > 0U) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static inline bool align_up_u64(uint64_t value, uint64_t align, uint64_t *out)
{
    uint64_t mask = align - 1U;
    if (value > (UINT64_MAX - mask)) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

static inline bool ranges_overlap(uint64_t a_base, uint64_t a_len,
                                  uint64_t b_base, uint64_t b_len)
{
    /* Callers guarantee base <= UINT64_MAX - len for both ranges */
    uint64_t a_end = a_base + a_len;
    uint64_t b_end = b_base + b_len;
    return (a_base < b_end) && (b_base < a_end);
}

static void recompute_node_resource_counts(kira_dev_tree_t *tree)
{
    for (uint32_t i = 0U; i < KIRA_DEV_MAX_NODES; ++i) {
        tree->nodes[i].resource_count = 0U;
    }
    for (uint32_t i = 0U; i < KIRA_DEV_MAX_RANGES; ++i) {
        const kira_dev_res_range_t *r = &tree->live_ranges[i];
        if (!r->active) {
            continue;
        }
        uint16_t slot = kira_dev_handle_slot(r->owner);
        uint16_t gen = kira_dev_handle_gen(r->owner);
        if ((slot < KIRA_DEV_MAX_NODES) &&
            (tree->nodes[slot].state != (uint8_t)KIRA_DEV_STATE_FREE) &&
            (tree->nodes[slot].generation == gen)) {
            tree->nodes[slot].resource_count++;
        }
    }
}

static uint32_t revoke_live_ranges_for_slot(kira_dev_tree_t *tree, uint16_t slot)
{
    uint32_t revoked = 0U;
    for (uint32_t i = 0U; i < KIRA_DEV_MAX_RANGES; ++i) {
        kira_dev_res_range_t *r = &tree->live_ranges[i];
        if (!r->active) {
            continue;
        }
        if (kira_dev_handle_slot(r->owner) == slot) {
            memset(r, 0, sizeof(*r));
            if (tree->live_range_count > 0U) {
                tree->live_range_count--;
            }
            revoked++;
        }
    }
    tree->nodes[slot].resource_count = 0U;
    tree->nodes[slot].mappings_revoked = 1U;
    return revoked;
}

static void unlink_edges_for_slot(kira_dev_tree_t *tree, uint16_t slot)
{
    for (uint32_t i = 0U; i < KIRA_DEV_MAX_EDGES; ++i) {
        kira_dev_edge_t *e = &tree->edges[i];
        if (!e->active) {
            continue;
        }
        if ((e->supplier_slot == slot) || (e->consumer_slot == slot)) {
            memset(e, 0, sizeof(*e));
            if (tree->edge_count > 0U) {
                tree->edge_count--;
            }
        }
    }
}

/*
 * Iterative reachability check (DFS using fixed stack, zero recursion, zero VLA).
 * Returns true if target_slot is reachable from start_slot via directed
 * supplier->consumer DAG edges or parent->child tree edges.
 */
static bool graph_can_reach(const kira_dev_tree_t *tree,
                            uint16_t start_slot,
                            uint16_t target_slot)
{
    uint16_t stack[KIRA_DEV_MAX_NODES];
    uint64_t visited[(KIRA_DEV_MAX_NODES + 63U) / 64U];
    memset(visited, 0, sizeof(visited));

    uint32_t sp = 0U;
    stack[sp++] = start_slot;
    visited[start_slot / 64U] |= (UINT64_C(1) << (start_slot % 64U));

    while (sp > 0U) {
        uint16_t u = stack[--sp];
        if (u == target_slot) {
            return true;
        }

        /* Outgoing DAG edges: u (supplier) -> v (consumer) */
        for (uint32_t e = 0U; e < KIRA_DEV_MAX_EDGES; ++e) {
            if (!tree->edges[e].active || (tree->edges[e].supplier_slot != u)) {
                continue;
            }
            uint16_t v = tree->edges[e].consumer_slot;
            if (v >= KIRA_DEV_MAX_NODES) {
                continue;
            }
            if ((visited[v / 64U] & (UINT64_C(1) << (v % 64U))) == 0U) {
                if (v == target_slot) {
                    return true;
                }
                visited[v / 64U] |= (UINT64_C(1) << (v % 64U));
                if (sp < KIRA_DEV_MAX_NODES) {
                    stack[sp++] = v;
                }
            }
        }

        /* Outgoing tree edges: u (parent) -> v (child) */
        for (uint16_t v = 0U; v < KIRA_DEV_MAX_NODES; ++v) {
            if ((tree->nodes[v].state == (uint8_t)KIRA_DEV_STATE_FREE) ||
                (tree->nodes[v].parent_slot != u)) {
                continue;
            }
            if ((visited[v / 64U] & (UINT64_C(1) << (v % 64U))) == 0U) {
                if (v == target_slot) {
                    return true;
                }
                visited[v / 64U] |= (UINT64_C(1) << (v % 64U));
                if (sp < KIRA_DEV_MAX_NODES) {
                    stack[sp++] = v;
                }
            }
        }
    }

    return false;
}

void kira_dev_tree_init(kira_dev_tree_t *tree)
{
    if (tree == NULL) {
        return;
    }
    memset(tree, 0, sizeof(*tree));
    for (uint32_t i = 0U; i < KIRA_DEV_MAX_NODES; ++i) {
        tree->nodes[i].parent_slot = KIRA_DEV_SLOT_NONE;
    }
    tree->max_arb_steps = KIRA_DEV_DEFAULT_MAX_ARB_STEPS;
}

void kira_dev_tree_set_arb_budget(kira_dev_tree_t *tree, uint32_t max_steps)
{
    if (tree == NULL) {
        return;
    }
    tree->max_arb_steps = (max_steps == 0U) ? KIRA_DEV_DEFAULT_MAX_ARB_STEPS : max_steps;
}

bool kira_dev_state_transition_valid(kira_dev_state_t from, kira_dev_state_t to)
{
    if (((unsigned)from >= (unsigned)KIRA_DEV_STATE_COUNT) ||
        ((unsigned)to >= (unsigned)KIRA_DEV_STATE_COUNT)) {
        return false;
    }
    return (k_state_valid_mask[from] & KIRA_STATE_BIT(to)) != 0U;
}

int kira_dev_add_node(kira_dev_tree_t *tree,
                      kira_dev_handle_t parent,
                      const char *name,
                      uint32_t bus_id,
                      kira_dev_handle_t *out_handle)
{
    if ((tree == NULL) || (out_handle == NULL)) {
        return -EINVAL;
    }

    uint16_t parent_slot = KIRA_DEV_SLOT_NONE;
    if (parent != KIRA_DEV_HANDLE_INVALID) {
        int rc = resolve_slot(tree, parent, &parent_slot);
        if (rc != 0) {
            return rc;
        }
        if (is_dying_or_free_state(tree->nodes[parent_slot].state) ||
            (tree->nodes[parent_slot].state == (uint8_t)KIRA_DEV_STATE_FAULTED)) {
            return -EINVAL;
        }
    }

    uint16_t free_slot = KIRA_DEV_SLOT_NONE;
    for (uint16_t i = 0U; i < KIRA_DEV_MAX_NODES; ++i) {
        if (tree->nodes[i].state == (uint8_t)KIRA_DEV_STATE_FREE) {
            free_slot = i;
            break;
        }
    }
    if (free_slot == KIRA_DEV_SLOT_NONE) {
        return -ENOSPC;
    }

    kira_dev_node_t *node = &tree->nodes[free_slot];
    uint16_t next_gen = bump_generation(node->generation);

    node->generation = next_gen;
    node->parent_slot = parent_slot;
    node->open_handles = 0U;
    node->resource_count = 0U;
    node->state = (uint8_t)KIRA_DEV_STATE_DISCOVERED;
    node->mappings_revoked = 0U;
    node->bus_id = bus_id;
    copy_name_bounded(node->name, name);

    tree->node_count++;
    *out_handle = kira_dev_handle_make(free_slot, next_gen);
    return 0;
}

int kira_dev_get_state(const kira_dev_tree_t *tree,
                       kira_dev_handle_t handle,
                       kira_dev_state_t *out_state)
{
    if (out_state == NULL) {
        return -EINVAL;
    }
    uint16_t slot = 0U;
    int rc = resolve_slot(tree, handle, &slot);
    if (rc != 0) {
        return rc;
    }
    *out_state = (kira_dev_state_t)tree->nodes[slot].state;
    return 0;
}

const kira_dev_node_t *kira_dev_lookup(const kira_dev_tree_t *tree,
                                       kira_dev_handle_t handle)
{
    uint16_t slot = 0U;
    if (resolve_slot(tree, handle, &slot) != 0) {
        return NULL;
    }
    return &tree->nodes[slot];
}

int kira_dev_transition(kira_dev_tree_t *tree,
                        kira_dev_handle_t handle,
                        kira_dev_state_t next_state)
{
    uint16_t slot = 0U;
    int rc = resolve_slot(tree, handle, &slot);
    if (rc != 0) {
        return rc;
    }

    kira_dev_node_t *node = &tree->nodes[slot];
    kira_dev_state_t cur = (kira_dev_state_t)node->state;
    if (!kira_dev_state_transition_valid(cur, next_state)) {
        return -EINVAL;
    }

    if (next_state == KIRA_DEV_STATE_SURPRISE_GONE) {
        return kira_dev_surprise_remove(tree, handle, NULL);
    }

    if (next_state == KIRA_DEV_STATE_FREE) {
        (void)revoke_live_ranges_for_slot(tree, slot);
        if (tree->tx_active) {
            memset(tree->scratch_ranges, 0, sizeof(tree->scratch_ranges));
            tree->scratch_range_count = 0U;
            tree->tx_active = 0U;
        }
        unlink_edges_for_slot(tree, slot);
        for (uint16_t i = 0U; i < KIRA_DEV_MAX_NODES; ++i) {
            if (tree->nodes[i].parent_slot == slot) {
                tree->nodes[i].parent_slot = KIRA_DEV_SLOT_NONE;
            }
        }
        node->generation = bump_generation(node->generation);
        node->parent_slot = KIRA_DEV_SLOT_NONE;
        node->open_handles = 0U;
        node->resource_count = 0U;
        node->state = (uint8_t)KIRA_DEV_STATE_FREE;
        node->mappings_revoked = 0U;
        node->bus_id = 0U;
        memset(node->name, 0, sizeof(node->name));
        if (tree->node_count > 0U) {
            tree->node_count--;
        }
        return 0;
    }

    node->state = (uint8_t)next_state;
    return 0;
}

int kira_dev_acquire_user_handle(kira_dev_tree_t *tree, kira_dev_handle_t handle)
{
    uint16_t slot = 0U;
    int rc = resolve_slot(tree, handle, &slot);
    if (rc != 0) {
        return rc;
    }
    if (is_dying_or_free_state(tree->nodes[slot].state)) {
        return -EINVAL;
    }
    if (tree->nodes[slot].open_handles == UINT16_MAX) {
        return -EOVERFLOW;
    }
    tree->nodes[slot].open_handles++;
    return 0;
}

int kira_dev_release_user_handle(kira_dev_tree_t *tree, kira_dev_handle_t handle)
{
    uint16_t slot = 0U;
    int rc = resolve_slot(tree, handle, &slot);
    if (rc != 0) {
        return rc;
    }
    if (tree->nodes[slot].open_handles == 0U) {
        return -EINVAL;
    }
    tree->nodes[slot].open_handles--;
    return 0;
}

int kira_dev_add_edge(kira_dev_tree_t *tree,
                      kira_dev_handle_t supplier,
                      kira_dev_handle_t consumer,
                      kira_dev_edge_kind_t kind)
{
    if (!is_valid_edge_kind(kind)) {
        return -EINVAL;
    }

    uint16_t sup_slot = 0U;
    uint16_t con_slot = 0U;
    int rc = resolve_slot(tree, supplier, &sup_slot);
    if (rc != 0) {
        return rc;
    }
    rc = resolve_slot(tree, consumer, &con_slot);
    if (rc != 0) {
        return rc;
    }

    if (is_dying_or_free_state(tree->nodes[sup_slot].state) ||
        is_dying_or_free_state(tree->nodes[con_slot].state)) {
        return -EINVAL;
    }

    if (sup_slot == con_slot) {
        return -ELOOP;
    }

    uint32_t free_idx = KIRA_DEV_MAX_EDGES;
    for (uint32_t i = 0U; i < KIRA_DEV_MAX_EDGES; ++i) {
        const kira_dev_edge_t *e = &tree->edges[i];
        if (!e->active) {
            if (free_idx == KIRA_DEV_MAX_EDGES) {
                free_idx = i;
            }
            continue;
        }
        if ((e->supplier_slot == sup_slot) &&
            (e->consumer_slot == con_slot) &&
            (e->kind == (uint8_t)kind)) {
            return -EEXIST;
        }
    }
    if (free_idx == KIRA_DEV_MAX_EDGES) {
        return -ENOSPC;
    }

    /* Adding sup_slot -> con_slot creates a cycle iff sup_slot is reachable from con_slot */
    if (graph_can_reach(tree, con_slot, sup_slot)) {
        return -ELOOP;
    }

    tree->edges[free_idx].supplier_slot = sup_slot;
    tree->edges[free_idx].consumer_slot = con_slot;
    tree->edges[free_idx].kind = (uint8_t)kind;
    tree->edges[free_idx].active = 1U;
    tree->edge_count++;
    return 0;
}

int kira_dev_remove_edge(kira_dev_tree_t *tree,
                         kira_dev_handle_t supplier,
                         kira_dev_handle_t consumer,
                         kira_dev_edge_kind_t kind)
{
    if (!is_valid_edge_kind(kind)) {
        return -EINVAL;
    }

    uint16_t sup_slot = 0U;
    uint16_t con_slot = 0U;
    int rc = resolve_slot(tree, supplier, &sup_slot);
    if (rc != 0) {
        return rc;
    }
    rc = resolve_slot(tree, consumer, &con_slot);
    if (rc != 0) {
        return rc;
    }

    for (uint32_t i = 0U; i < KIRA_DEV_MAX_EDGES; ++i) {
        kira_dev_edge_t *e = &tree->edges[i];
        if (e->active &&
            (e->supplier_slot == sup_slot) &&
            (e->consumer_slot == con_slot) &&
            (e->kind == (uint8_t)kind)) {
            memset(e, 0, sizeof(*e));
            if (tree->edge_count > 0U) {
                tree->edge_count--;
            }
            return 0;
        }
    }

    return -ENOENT;
}

int kira_dev_arb_begin(kira_dev_tree_t *tree)
{
    if (tree == NULL) {
        return -EINVAL;
    }
    if (tree->tx_active) {
        return -EBUSY;
    }

    memcpy(tree->scratch_ranges, tree->live_ranges, sizeof(tree->live_ranges));
    tree->scratch_range_count = tree->live_range_count;
    tree->last_arb_steps = 0U;
    tree->tx_active = 1U;
    return 0;
}

static bool scratch_has_conflict(const kira_dev_res_range_t scratch[KIRA_DEV_MAX_RANGES],
                                 uint8_t type,
                                 uint8_t req_flags,
                                 uint64_t cand_base,
                                 uint64_t cand_len,
                                 uint64_t *out_conflict_end)
{
    bool conflict = false;
    uint64_t max_end = 0U;

    for (uint32_t i = 0U; i < KIRA_DEV_MAX_RANGES; ++i) {
        const kira_dev_res_range_t *r = &scratch[i];
        if (!r->active || (r->type != type)) {
            continue;
        }
        if (!ranges_overlap(cand_base, cand_len, r->base, r->length)) {
            continue;
        }
        /* Overlapping ranges are permitted only when BOTH are marked SHARED */
        if (((req_flags & KIRA_DEV_RES_FLAG_SHARED) != 0U) &&
            ((r->flags & KIRA_DEV_RES_FLAG_SHARED) != 0U)) {
            continue;
        }
        conflict = true;
        uint64_t r_end = r->base + r->length;
        if (r_end > max_end) {
            max_end = r_end;
        }
    }

    if (conflict && (out_conflict_end != NULL)) {
        *out_conflict_end = max_end;
    }
    return conflict;
}

int kira_dev_arb_test_alloc(kira_dev_tree_t *tree,
                            const kira_dev_res_req_t *reqs,
                            size_t req_count,
                            kira_dev_res_range_t *out_assigned)
{
    if ((tree == NULL) || !tree->tx_active) {
        return -EINVAL;
    }
    if (req_count == 0U) {
        return 0;
    }
    if ((reqs == NULL) || (req_count > KIRA_DEV_MAX_RANGES)) {
        return -EINVAL;
    }

    /* Validate all requests up front before mutating scratch_ranges */
    for (size_t i = 0U; i < req_count; ++i) {
        const kira_dev_res_req_t *req = &reqs[i];
        uint16_t owner_slot = 0U;
        int rc = resolve_slot(tree, req->owner, &owner_slot);
        if (rc != 0) {
            return rc;
        }
        if (is_dying_or_free_state(tree->nodes[owner_slot].state)) {
            return -EINVAL;
        }
        if (!is_valid_res_type(req->type) || (req->length == 0U)) {
            return -EINVAL;
        }
        if (req->min_base > (UINT64_MAX - req->length)) {
            return -EOVERFLOW;
        }

        uint64_t align = (req->align == 0U) ? 1U : req->align;
        if ((align & (align - 1U)) != 0U) {
            return -EINVAL;
        }

        uint64_t max_end = (req->max_end == 0U) ? UINT64_MAX : req->max_end;
        if (max_end < req->min_base) {
            return -EINVAL;
        }
        if ((max_end - req->min_base) < req->length) {
            return -ENOSPC;
        }
        if (req->fixed && ((req->min_base & (align - 1U)) != 0U)) {
            return -EINVAL;
        }
    }

    /* Snapshot scratch for clean rollback if this batch fails midway */
    kira_dev_res_range_t saved_scratch[KIRA_DEV_MAX_RANGES];
    memcpy(saved_scratch, tree->scratch_ranges, sizeof(saved_scratch));
    uint32_t saved_count = tree->scratch_range_count;

    /* Sort request indices: fixed first, then descending align, then descending length */
    uint16_t order[KIRA_DEV_MAX_RANGES];
    for (size_t i = 0U; i < req_count; ++i) {
        order[i] = (uint16_t)i;
    }
    for (size_t i = 1U; i < req_count; ++i) {
        uint16_t key_idx = order[i];
        const kira_dev_res_req_t *key = &reqs[key_idx];
        uint64_t key_align = (key->align == 0U) ? 1U : key->align;
        size_t j = i;
        while (j > 0U) {
            const kira_dev_res_req_t *prev = &reqs[order[j - 1U]];
            uint64_t prev_align = (prev->align == 0U) ? 1U : prev->align;
            bool key_before_prev = false;
            if ((key->fixed != 0U) != (prev->fixed != 0U)) {
                key_before_prev = (key->fixed != 0U);
            } else if (key_align != prev_align) {
                key_before_prev = (key_align > prev_align);
            } else if (key->length != prev->length) {
                key_before_prev = (key->length > prev->length);
            }
            if (!key_before_prev) {
                break;
            }
            order[j] = order[j - 1U];
            j--;
        }
        order[j] = key_idx;
    }

    uint32_t budget = (tree->max_arb_steps == 0U) ? KIRA_DEV_DEFAULT_MAX_ARB_STEPS : tree->max_arb_steps;
    uint32_t steps = tree->last_arb_steps;
    int err = 0;

    for (size_t k = 0U; k < req_count; ++k) {
        uint16_t idx = order[k];
        const kira_dev_res_req_t *req = &reqs[idx];
        uint64_t align = (req->align == 0U) ? 1U : req->align;
        uint64_t max_end = (req->max_end == 0U) ? UINT64_MAX : req->max_end;

        uint32_t free_slot = KIRA_DEV_MAX_RANGES;
        for (uint32_t s = 0U; s < KIRA_DEV_MAX_RANGES; ++s) {
            if (!tree->scratch_ranges[s].active) {
                free_slot = s;
                break;
            }
        }
        if (free_slot == KIRA_DEV_MAX_RANGES) {
            err = -ENOSPC;
            break;
        }

        uint64_t placed_base = 0U;
        bool placed = false;

        if (req->fixed) {
            if (steps >= budget) {
                err = -ETIMEDOUT;
                break;
            }
            steps++;
            if (!scratch_has_conflict(tree->scratch_ranges,
                                      req->type,
                                      req->flags,
                                      req->min_base,
                                      req->length,
                                      NULL)) {
                placed_base = req->min_base;
                placed = true;
            } else {
                err = -EBUSY;
                break;
            }
        } else {
            uint64_t cand = 0U;
            if (!align_up_u64(req->min_base, align, &cand)) {
                err = -EOVERFLOW;
                break;
            }

            while ((cand <= (UINT64_MAX - req->length)) &&
                   ((cand + req->length) <= max_end)) {
                if (steps >= budget) {
                    err = -ETIMEDOUT;
                    break;
                }
                steps++;

                uint64_t conflict_end = 0U;
                if (!scratch_has_conflict(tree->scratch_ranges,
                                          req->type,
                                          req->flags,
                                          cand,
                                          req->length,
                                          &conflict_end)) {
                    placed_base = cand;
                    placed = true;
                    break;
                }

                uint64_t next_cand = 0U;
                if (!align_up_u64(conflict_end, align, &next_cand) ||
                    (next_cand <= cand)) {
                    break;
                }
                cand = next_cand;
            }

            if ((err == 0) && !placed) {
                err = -ENOSPC;
                break;
            }
            if (err != 0) {
                break;
            }
        }

        kira_dev_res_range_t assigned;
        memset(&assigned, 0, sizeof(assigned));
        assigned.base = placed_base;
        assigned.length = req->length;
        assigned.align = align;
        assigned.owner = req->owner;
        assigned.type = req->type;
        assigned.flags = req->flags;
        assigned.active = 1U;

        tree->scratch_ranges[free_slot] = assigned;
        tree->scratch_range_count++;
        if (out_assigned != NULL) {
            out_assigned[idx] = assigned;
        }
    }

    tree->last_arb_steps = steps;
    if (err != 0) {
        memcpy(tree->scratch_ranges, saved_scratch, sizeof(saved_scratch));
        tree->scratch_range_count = saved_count;
        return err;
    }

    return 0;
}

int kira_dev_arb_commit(kira_dev_tree_t *tree)
{
    if ((tree == NULL) || !tree->tx_active) {
        return -EINVAL;
    }

    memcpy(tree->live_ranges, tree->scratch_ranges, sizeof(tree->live_ranges));
    tree->live_range_count = tree->scratch_range_count;
    recompute_node_resource_counts(tree);

    memset(tree->scratch_ranges, 0, sizeof(tree->scratch_ranges));
    tree->scratch_range_count = 0U;
    tree->tx_active = 0U;
    tree->commit_count++;
    return 0;
}

int kira_dev_arb_rollback(kira_dev_tree_t *tree)
{
    if ((tree == NULL) || !tree->tx_active) {
        return -EINVAL;
    }

    memset(tree->scratch_ranges, 0, sizeof(tree->scratch_ranges));
    tree->scratch_range_count = 0U;
    tree->tx_active = 0U;
    tree->rollback_count++;
    return 0;
}

int kira_dev_count_resources(const kira_dev_tree_t *tree,
                             kira_dev_handle_t handle,
                             uint32_t *out_count)
{
    if (out_count == NULL) {
        return -EINVAL;
    }
    uint16_t slot = 0U;
    int rc = resolve_slot(tree, handle, &slot);
    if (rc != 0) {
        return rc;
    }
    *out_count = tree->nodes[slot].resource_count;
    return 0;
}

int kira_dev_surprise_remove(kira_dev_tree_t *tree,
                             kira_dev_handle_t handle,
                             kira_dev_revoke_stats_t *out_stats)
{
    uint16_t root_slot = 0U;
    int rc = resolve_slot(tree, handle, &root_slot);
    if (rc != 0) {
        return rc;
    }

    /* Iterative BFS across tree descendants and supplier->consumer DAG edges */
    uint16_t queue[KIRA_DEV_MAX_NODES];
    uint64_t visited[(KIRA_DEV_MAX_NODES + 63U) / 64U];
    memset(visited, 0, sizeof(visited));

    uint32_t q_head = 0U;
    uint32_t q_tail = 0U;
    queue[q_tail++] = root_slot;
    visited[root_slot / 64U] |= (UINT64_C(1) << (root_slot % 64U));

    while (q_head < q_tail) {
        uint16_t u = queue[q_head++];

        /* Tree children */
        for (uint16_t v = 0U; v < KIRA_DEV_MAX_NODES; ++v) {
            if ((tree->nodes[v].state == (uint8_t)KIRA_DEV_STATE_FREE) ||
                (tree->nodes[v].parent_slot != u)) {
                continue;
            }
            if ((visited[v / 64U] & (UINT64_C(1) << (v % 64U))) == 0U) {
                visited[v / 64U] |= (UINT64_C(1) << (v % 64U));
                if (q_tail < KIRA_DEV_MAX_NODES) {
                    queue[q_tail++] = v;
                }
            }
        }

        /* DAG consumers */
        for (uint32_t e = 0U; e < KIRA_DEV_MAX_EDGES; ++e) {
            if (!tree->edges[e].active || (tree->edges[e].supplier_slot != u)) {
                continue;
            }
            uint16_t v = tree->edges[e].consumer_slot;
            if ((v >= KIRA_DEV_MAX_NODES) ||
                (tree->nodes[v].state == (uint8_t)KIRA_DEV_STATE_FREE)) {
                continue;
            }
            if ((visited[v / 64U] & (UINT64_C(1) << (v % 64U))) == 0U) {
                visited[v / 64U] |= (UINT64_C(1) << (v % 64U));
                if (q_tail < KIRA_DEV_MAX_NODES) {
                    queue[q_tail++] = v;
                }
            }
        }
    }

    /* Abort any in-flight 2PC transaction so stale mappings cannot commit */
    if (tree->tx_active) {
        memset(tree->scratch_ranges, 0, sizeof(tree->scratch_ranges));
        tree->scratch_range_count = 0U;
        tree->tx_active = 0U;
        tree->rollback_count++;
    }

    kira_dev_revoke_stats_t stats;
    memset(&stats, 0, sizeof(stats));

    for (uint32_t i = 0U; i < q_tail; ++i) {
        uint16_t u = queue[i];
        kira_dev_node_t *node = &tree->nodes[u];

        /* Immediately revoke all hardware mappings regardless of open_handles */
        stats.revoked_ranges += revoke_live_ranges_for_slot(tree, u);
        if (node->open_handles > 0U) {
            stats.leaked_handle_nodes++;
        }

        if ((node->state != (uint8_t)KIRA_DEV_STATE_SURPRISE_GONE) &&
            (node->state != (uint8_t)KIRA_DEV_STATE_DRAINING) &&
            (node->state != (uint8_t)KIRA_DEV_STATE_FREE)) {
            node->state = (uint8_t)KIRA_DEV_STATE_SURPRISE_GONE;
        }
        stats.cascaded_nodes++;
    }

    tree->surprise_revocations++;
    if (out_stats != NULL) {
        *out_stats = stats;
    }
    return 0;
}

int kira_dev_tree_selftest(void)
{
    kira_dev_tree_t tree;
    kira_dev_tree_init(&tree);

    kira_dev_handle_t h_root = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t h_child = KIRA_DEV_HANDLE_INVALID;
    kira_dev_handle_t h_consumer = KIRA_DEV_HANDLE_INVALID;

    if (kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "usb4_host", 0x01U, &h_root) != 0) {
        return -1;
    }
    if (kira_dev_add_node(&tree, h_root, "pcie_ep", 0x02U, &h_child) != 0) {
        return -2;
    }
    if (kira_dev_add_node(&tree, KIRA_DEV_HANDLE_INVALID, "gpu_ext", 0x03U, &h_consumer) != 0) {
        return -3;
    }

    /* Invalid direct jump DISCOVERED -> ACTIVE must fail */
    if (kira_dev_transition(&tree, h_root, KIRA_DEV_STATE_ACTIVE) != -EINVAL) {
        return -4;
    }
    /* Valid progression DISCOVERED -> RESOURCES_HELD -> STARTING -> ACTIVE */
    if ((kira_dev_transition(&tree, h_root, KIRA_DEV_STATE_RESOURCES_HELD) != 0) ||
        (kira_dev_transition(&tree, h_root, KIRA_DEV_STATE_STARTING) != 0) ||
        (kira_dev_transition(&tree, h_root, KIRA_DEV_STATE_ACTIVE) != 0)) {
        return -5;
    }

    /* DAG edge + cycle rejection */
    if (kira_dev_add_edge(&tree, h_child, h_consumer, KIRA_DEV_EDGE_TUNNEL_HOST) != 0) {
        return -6;
    }
    if (kira_dev_add_edge(&tree, h_consumer, h_root, KIRA_DEV_EDGE_POWER_SUPPLIER) != -ELOOP) {
        return -7;
    }

    /* 2PC allocation + overflow rejection + shared IRQ */
    if (kira_dev_arb_begin(&tree) != 0) {
        return -8;
    }
    kira_dev_res_req_t bad_ovf = {
        .owner = h_child,
        .min_base = UINT64_MAX - 0x10U,
        .max_end = UINT64_MAX,
        .length = 0x100U,
        .align = 0x10U,
        .type = KIRA_DEV_RES_MMIO,
        .flags = KIRA_DEV_RES_FLAG_NONE,
        .fixed = 1U
    };
    if (kira_dev_arb_test_alloc(&tree, &bad_ovf, 1U, NULL) != -EOVERFLOW) {
        return -9;
    }

    kira_dev_res_req_t reqs[3] = {
        {
            .owner = h_child,
            .min_base = 0xFE000000ULL,
            .max_end = 0xFE100000ULL,
            .length = 0x10000ULL,
            .align = 0x10000ULL,
            .type = KIRA_DEV_RES_MMIO,
            .flags = KIRA_DEV_RES_FLAG_NONE,
            .fixed = 1U
        },
        {
            .owner = h_child,
            .min_base = 16ULL,
            .max_end = 17ULL,
            .length = 1ULL,
            .align = 1ULL,
            .type = KIRA_DEV_RES_IRQ,
            .flags = KIRA_DEV_RES_FLAG_SHARED,
            .fixed = 1U
        },
        {
            .owner = h_consumer,
            .min_base = 16ULL,
            .max_end = 17ULL,
            .length = 1ULL,
            .align = 1ULL,
            .type = KIRA_DEV_RES_IRQ,
            .flags = KIRA_DEV_RES_FLAG_SHARED,
            .fixed = 1U
        }
    };
    if ((kira_dev_arb_test_alloc(&tree, reqs, 3U, NULL) != 0) ||
        (kira_dev_arb_commit(&tree) != 0)) {
        return -10;
    }

    /* Surprise removal cascades to child and DAG consumer even with leaked handle */
    if (kira_dev_acquire_user_handle(&tree, h_consumer) != 0) {
        return -11;
    }
    kira_dev_revoke_stats_t st;
    if (kira_dev_surprise_remove(&tree, h_root, &st) != 0) {
        return -12;
    }
    if ((st.cascaded_nodes != 3U) || (st.revoked_ranges != 3U) || (st.leaked_handle_nodes != 1U)) {
        return -13;
    }

    /* Drain + free -> stale handle returns -ESTALE */
    if ((kira_dev_transition(&tree, h_consumer, KIRA_DEV_STATE_DRAINING) != 0) ||
        (kira_dev_transition(&tree, h_consumer, KIRA_DEV_STATE_FREE) != 0)) {
        return -14;
    }
    kira_dev_state_t tmp_state = KIRA_DEV_STATE_FREE;
    if (kira_dev_get_state(&tree, h_consumer, &tmp_state) != -ESTALE) {
        return -15;
    }

    return 0;
}
