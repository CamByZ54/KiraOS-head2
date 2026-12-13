#include "kira_wait_graph.h"

#include <string.h>

/*
 * N153 Kira-WaitGraph implementation.
 * Zero static/global mutable state (0 B .bss), zero recursion, pure ISO C11.
 */

static uint8_t find_slot_by_tid(const kira_wait_graph_t *g, uint32_t tid) {
    if (g == NULL || tid == KIRA_WAIT_TID_NONE) {
        return KIRA_WAIT_SLOT_NONE;
    }
    for (uint8_t i = 0U; i < KIRA_WAIT_GRAPH_MAX_NODES; ++i) {
        if (g->nodes[i].active != 0U && g->nodes[i].tid == tid) {
            return i;
        }
    }
    return KIRA_WAIT_SLOT_NONE;
}

static uint8_t find_free_slot(const kira_wait_graph_t *g) {
    for (uint8_t i = 0U; i < KIRA_WAIT_GRAPH_MAX_NODES; ++i) {
        if (g->nodes[i].active == 0U) {
            return i;
        }
    }
    return KIRA_WAIT_SLOT_NONE;
}

static bool victim_prefers_candidate(uint8_t cand_base_prio,
                                     uint64_t cand_wait_seq,
                                     uint32_t cand_tid,
                                     uint8_t best_base_prio,
                                     uint64_t best_wait_seq,
                                     uint32_t best_tid) {
    if (cand_base_prio != best_base_prio) {
        return cand_base_prio < best_base_prio;
    }
    if (cand_wait_seq != best_wait_seq) {
        return cand_wait_seq > best_wait_seq;
    }
    return cand_tid > best_tid;
}

static uint32_t pick_victim_for_slots(const kira_wait_graph_t *g,
                                      const uint8_t *slots,
                                      size_t len,
                                      uint8_t tentative_slot,
                                      uint64_t tentative_seq) {
    uint32_t best_tid = KIRA_WAIT_TID_NONE;
    uint8_t  best_prio = 255U;
    uint64_t best_seq = 0U;
    bool     have_best = false;

    for (size_t i = 0U; i < len; ++i) {
        uint8_t s = slots[i];
        if (s >= KIRA_WAIT_GRAPH_MAX_NODES || g->nodes[s].active == 0U) {
            continue;
        }
        uint8_t  prio = g->nodes[s].base_prio;
        uint64_t seq  = (s == tentative_slot) ? tentative_seq : g->nodes[s].wait_seq;
        uint32_t tid  = g->nodes[s].tid;

        if (!have_best ||
            victim_prefers_candidate(prio, seq, tid, best_prio, best_seq, best_tid)) {
            best_prio = prio;
            best_seq  = seq;
            best_tid  = tid;
            have_best = true;
        }
    }
    return best_tid;
}

static void recompute_pi(kira_wait_graph_t *g) {
    for (uint8_t i = 0U; i < KIRA_WAIT_GRAPH_MAX_NODES; ++i) {
        if (g->nodes[i].active != 0U) {
            g->nodes[i].eff_prio = g->nodes[i].base_prio;
        }
    }

    for (uint8_t src = 0U; src < KIRA_WAIT_GRAPH_MAX_NODES; ++src) {
        if (g->nodes[src].active == 0U) {
            continue;
        }
        uint8_t  src_prio = g->nodes[src].base_prio;
        uint64_t seen = UINT64_C(1) << src;
        uint8_t  cur = g->nodes[src].waiting_on_slot;

        for (uint32_t depth = 0U; depth < KIRA_WAIT_PI_MAX_DEPTH; ++depth) {
            if (cur >= KIRA_WAIT_GRAPH_MAX_NODES || g->nodes[cur].active == 0U) {
                cur = KIRA_WAIT_SLOT_NONE;
                break;
            }
            uint64_t bit = UINT64_C(1) << cur;
            if ((seen & bit) != 0U) {
                cur = KIRA_WAIT_SLOT_NONE;
                break;
            }
            seen |= bit;

            if (src_prio > g->nodes[cur].eff_prio) {
                g->nodes[cur].eff_prio = src_prio;
            }
            cur = g->nodes[cur].waiting_on_slot;
        }

        if (cur < KIRA_WAIT_GRAPH_MAX_NODES &&
            g->nodes[cur].active != 0U &&
            (seen & (UINT64_C(1) << cur)) == 0U) {
            g->stats.pi_depth_clamps++;
        }
    }

    g->stats.pi_recomputes++;
}

kira_wait_err_t kira_wait_graph_init(kira_wait_graph_t *g) {
    if (g == NULL) {
        return KIRA_WAIT_ERR_INVALID;
    }
    memset(g, 0, sizeof(*g));
    for (uint8_t i = 0U; i < KIRA_WAIT_GRAPH_MAX_NODES; ++i) {
        g->nodes[i].waiting_on_slot = KIRA_WAIT_SLOT_NONE;
    }
    g->next_seq = 1U;
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_add_node(kira_wait_graph_t *g,
                                         uint32_t tid,
                                         uint8_t base_prio) {
    if (g == NULL || tid == KIRA_WAIT_TID_NONE) {
        return KIRA_WAIT_ERR_INVALID;
    }
    if (find_slot_by_tid(g, tid) != KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_EXISTS;
    }
    uint8_t slot = find_free_slot(g);
    if (slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_FULL;
    }

    g->nodes[slot].wait_seq         = 0U;
    g->nodes[slot].tid              = tid;
    g->nodes[slot].wait_resource_id = KIRA_WAIT_RESOURCE_NONE;
    g->nodes[slot].base_prio        = base_prio;
    g->nodes[slot].eff_prio         = base_prio;
    g->nodes[slot].waiting_on_slot  = KIRA_WAIT_SLOT_NONE;
    g->nodes[slot].active           = 1U;
    g->nodes[slot].reserved         = 0U;
    g->node_count++;
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_remove_node(kira_wait_graph_t *g,
                                            uint32_t tid) {
    if (g == NULL || tid == KIRA_WAIT_TID_NONE) {
        return KIRA_WAIT_ERR_INVALID;
    }
    uint8_t slot = find_slot_by_tid(g, tid);
    if (slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }

    if (g->nodes[slot].waiting_on_slot != KIRA_WAIT_SLOT_NONE) {
        g->nodes[slot].waiting_on_slot  = KIRA_WAIT_SLOT_NONE;
        g->nodes[slot].wait_resource_id = KIRA_WAIT_RESOURCE_NONE;
        g->nodes[slot].wait_seq         = 0U;
        if (g->edge_count > 0U) {
            g->edge_count--;
        }
        g->stats.edges_cleared++;
    }

    for (uint8_t i = 0U; i < KIRA_WAIT_GRAPH_MAX_NODES; ++i) {
        if (g->nodes[i].active != 0U && g->nodes[i].waiting_on_slot == slot) {
            g->nodes[i].waiting_on_slot  = KIRA_WAIT_SLOT_NONE;
            g->nodes[i].wait_resource_id = KIRA_WAIT_RESOURCE_NONE;
            g->nodes[i].wait_seq         = 0U;
            if (g->edge_count > 0U) {
                g->edge_count--;
            }
            g->stats.edges_cleared++;
        }
    }

    memset(&g->nodes[slot], 0, sizeof(g->nodes[slot]));
    g->nodes[slot].waiting_on_slot = KIRA_WAIT_SLOT_NONE;
    if (g->node_count > 0U) {
        g->node_count--;
    }

    recompute_pi(g);
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_set_base_prio(kira_wait_graph_t *g,
                                              uint32_t tid,
                                              uint8_t new_base_prio) {
    if (g == NULL || tid == KIRA_WAIT_TID_NONE) {
        return KIRA_WAIT_ERR_INVALID;
    }
    uint8_t slot = find_slot_by_tid(g, tid);
    if (slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }
    g->nodes[slot].base_prio = new_base_prio;
    recompute_pi(g);
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_add_wait(kira_wait_graph_t *g,
                                         uint32_t waiter_tid,
                                         uint32_t owner_tid,
                                         uint32_t resource_id,
                                         kira_wait_cycle_info_t *out_cycle) {
    if (g == NULL ||
        waiter_tid == KIRA_WAIT_TID_NONE ||
        owner_tid == KIRA_WAIT_TID_NONE ||
        resource_id == KIRA_WAIT_RESOURCE_NONE) {
        return KIRA_WAIT_ERR_INVALID;
    }

    uint8_t waiter_slot = find_slot_by_tid(g, waiter_tid);
    uint8_t owner_slot  = find_slot_by_tid(g, owner_tid);
    if (waiter_slot == KIRA_WAIT_SLOT_NONE || owner_slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }
    if (g->nodes[waiter_slot].waiting_on_slot != KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_ALREADY_WAITING;
    }

    /* Self-deadlock check: waiter == owner. */
    if (waiter_slot == owner_slot) {
        if (out_cycle != NULL) {
            memset(out_cycle, 0, sizeof(*out_cycle));
            out_cycle->cycle_tids[0] = waiter_tid;
            out_cycle->cycle_len     = 1U;
            out_cycle->victim_tid    = waiter_tid;
        }
        g->stats.deadlocks_detected++;
        return KIRA_WAIT_ERR_DEADLOCK;
    }

    /*
     * Iterative O(V) cycle check along owner_slot's outgoing wait chain.
     * Adding (waiter_slot -> owner_slot) creates a cycle iff waiter_slot is
     * reachable from owner_slot.
     */
    uint8_t  path_slots[KIRA_WAIT_GRAPH_MAX_NODES];
    size_t   path_len = 0U;
    uint64_t visited = 0U;

    path_slots[path_len++] = waiter_slot;
    uint8_t cur = owner_slot;

    for (uint32_t step = 0U; step < KIRA_WAIT_GRAPH_MAX_NODES; ++step) {
        if (cur == waiter_slot) {
            if (out_cycle != NULL) {
                memset(out_cycle, 0, sizeof(*out_cycle));
                for (size_t i = 0U; i < path_len; ++i) {
                    out_cycle->cycle_tids[i] = g->nodes[path_slots[i]].tid;
                }
                out_cycle->cycle_len = path_len;
                out_cycle->victim_tid = pick_victim_for_slots(
                    g, path_slots, path_len, waiter_slot, g->next_seq);
            }
            g->stats.deadlocks_detected++;
            return KIRA_WAIT_ERR_DEADLOCK;
        }

        if (cur >= KIRA_WAIT_GRAPH_MAX_NODES || g->nodes[cur].active == 0U) {
            break;
        }
        uint64_t bit = UINT64_C(1) << cur;
        if ((visited & bit) != 0U) {
            /* Pre-existing disjoint cycle guard (should not happen). */
            break;
        }
        visited |= bit;
        if (path_len < KIRA_WAIT_GRAPH_MAX_NODES) {
            path_slots[path_len++] = cur;
        }
        cur = g->nodes[cur].waiting_on_slot;
    }

    g->nodes[waiter_slot].waiting_on_slot  = owner_slot;
    g->nodes[waiter_slot].wait_resource_id = resource_id;
    g->nodes[waiter_slot].wait_seq         = g->next_seq++;
    g->edge_count++;
    g->stats.edges_added++;

    recompute_pi(g);
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_clear_wait(kira_wait_graph_t *g,
                                           uint32_t waiter_tid) {
    if (g == NULL || waiter_tid == KIRA_WAIT_TID_NONE) {
        return KIRA_WAIT_ERR_INVALID;
    }
    uint8_t slot = find_slot_by_tid(g, waiter_tid);
    if (slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }
    if (g->nodes[slot].waiting_on_slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_OK;
    }

    g->nodes[slot].waiting_on_slot  = KIRA_WAIT_SLOT_NONE;
    g->nodes[slot].wait_resource_id = KIRA_WAIT_RESOURCE_NONE;
    g->nodes[slot].wait_seq         = 0U;
    if (g->edge_count > 0U) {
        g->edge_count--;
    }
    g->stats.edges_cleared++;

    recompute_pi(g);
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_transfer_owner(kira_wait_graph_t *g,
                                               uint32_t resource_id,
                                               uint32_t old_owner_tid,
                                               uint32_t new_owner_tid,
                                               kira_wait_cycle_info_t *out_cycle) {
    if (g == NULL ||
        resource_id == KIRA_WAIT_RESOURCE_NONE ||
        old_owner_tid == KIRA_WAIT_TID_NONE ||
        new_owner_tid == KIRA_WAIT_TID_NONE) {
        return KIRA_WAIT_ERR_INVALID;
    }

    uint8_t old_slot = find_slot_by_tid(g, old_owner_tid);
    uint8_t new_slot = find_slot_by_tid(g, new_owner_tid);
    if (old_slot == KIRA_WAIT_SLOT_NONE || new_slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }
    if (old_slot == new_slot) {
        return KIRA_WAIT_OK;
    }

    bool new_was_waiting_on_old =
        (g->nodes[new_slot].waiting_on_slot == old_slot &&
         g->nodes[new_slot].wait_resource_id == resource_id);

    /*
     * If new_owner is currently waiting on something else (not this resource),
     * verify that retargeting waiters of (old_owner, resource_id) to new_owner
     * will not close a cycle before mutating any edges.
     */
    if (!new_was_waiting_on_old &&
        g->nodes[new_slot].waiting_on_slot != KIRA_WAIT_SLOT_NONE) {
        uint8_t  path_slots[KIRA_WAIT_GRAPH_MAX_NODES];
        size_t   path_len = 0U;
        uint64_t visited = UINT64_C(1) << new_slot;
        path_slots[path_len++] = new_slot;

        uint8_t cur = g->nodes[new_slot].waiting_on_slot;
        for (uint32_t step = 0U; step < KIRA_WAIT_GRAPH_MAX_NODES; ++step) {
            if (cur >= KIRA_WAIT_GRAPH_MAX_NODES || g->nodes[cur].active == 0U) {
                break;
            }
            uint64_t bit = UINT64_C(1) << cur;
            if ((visited & bit) != 0U) {
                break;
            }
            visited |= bit;
            if (path_len < KIRA_WAIT_GRAPH_MAX_NODES) {
                path_slots[path_len++] = cur;
            }

            if (g->nodes[cur].waiting_on_slot == old_slot &&
                g->nodes[cur].wait_resource_id == resource_id) {
                if (out_cycle != NULL) {
                    memset(out_cycle, 0, sizeof(*out_cycle));
                    for (size_t i = 0U; i < path_len; ++i) {
                        out_cycle->cycle_tids[i] = g->nodes[path_slots[i]].tid;
                    }
                    out_cycle->cycle_len = path_len;
                    out_cycle->victim_tid = pick_victim_for_slots(
                        g, path_slots, path_len, KIRA_WAIT_SLOT_NONE, 0U);
                }
                g->stats.deadlocks_detected++;
                return KIRA_WAIT_ERR_DEADLOCK;
            }
            cur = g->nodes[cur].waiting_on_slot;
        }
    }

    if (new_was_waiting_on_old) {
        g->nodes[new_slot].waiting_on_slot  = KIRA_WAIT_SLOT_NONE;
        g->nodes[new_slot].wait_resource_id = KIRA_WAIT_RESOURCE_NONE;
        g->nodes[new_slot].wait_seq         = 0U;
        if (g->edge_count > 0U) {
            g->edge_count--;
        }
        g->stats.edges_cleared++;
    }

    for (uint8_t i = 0U; i < KIRA_WAIT_GRAPH_MAX_NODES; ++i) {
        if (i == new_slot || g->nodes[i].active == 0U) {
            continue;
        }
        if (g->nodes[i].waiting_on_slot == old_slot &&
            g->nodes[i].wait_resource_id == resource_id) {
            g->nodes[i].waiting_on_slot = new_slot;
        }
    }

    recompute_pi(g);
    return KIRA_WAIT_OK;
}

bool kira_wait_graph_detect_cycle(const kira_wait_graph_t *g,
                                  kira_wait_cycle_info_t *out_cycle) {
    if (g == NULL) {
        return false;
    }

    uint64_t done_mask = 0U;

    for (uint8_t start = 0U; start < KIRA_WAIT_GRAPH_MAX_NODES; ++start) {
        if (g->nodes[start].active == 0U) {
            continue;
        }
        if ((done_mask & (UINT64_C(1) << start)) != 0U) {
            continue;
        }

        uint8_t  path_slots[KIRA_WAIT_GRAPH_MAX_NODES];
        size_t   path_len = 0U;
        uint64_t in_path = 0U;
        uint8_t  cur = start;

        for (uint32_t step = 0U; step <= KIRA_WAIT_GRAPH_MAX_NODES; ++step) {
            if (cur >= KIRA_WAIT_GRAPH_MAX_NODES || g->nodes[cur].active == 0U) {
                break;
            }
            uint64_t bit = UINT64_C(1) << cur;
            if ((in_path & bit) != 0U) {
                size_t cycle_start = 0U;
                while (cycle_start < path_len && path_slots[cycle_start] != cur) {
                    cycle_start++;
                }
                size_t cycle_len = path_len - cycle_start;
                if (out_cycle != NULL) {
                    memset(out_cycle, 0, sizeof(*out_cycle));
                    for (size_t i = 0U; i < cycle_len; ++i) {
                        out_cycle->cycle_tids[i] =
                            g->nodes[path_slots[cycle_start + i]].tid;
                    }
                    out_cycle->cycle_len = cycle_len;
                    out_cycle->victim_tid = pick_victim_for_slots(
                        g, &path_slots[cycle_start], cycle_len,
                        KIRA_WAIT_SLOT_NONE, 0U);
                }
                return true;
            }
            if ((done_mask & bit) != 0U) {
                break;
            }
            in_path |= bit;
            if (path_len < KIRA_WAIT_GRAPH_MAX_NODES) {
                path_slots[path_len++] = cur;
            }
            cur = g->nodes[cur].waiting_on_slot;
        }

        done_mask |= in_path;
    }

    return false;
}

kira_wait_err_t kira_wait_graph_select_victim(const kira_wait_graph_t *g,
                                              const uint32_t *cycle_tids,
                                              size_t cycle_len,
                                              uint32_t *out_victim_tid) {
    if (g == NULL ||
        cycle_tids == NULL ||
        out_victim_tid == NULL ||
        cycle_len == 0U ||
        cycle_len > KIRA_WAIT_GRAPH_MAX_NODES) {
        return KIRA_WAIT_ERR_INVALID;
    }

    uint8_t slots[KIRA_WAIT_GRAPH_MAX_NODES];
    for (size_t i = 0U; i < cycle_len; ++i) {
        uint8_t s = find_slot_by_tid(g, cycle_tids[i]);
        if (s == KIRA_WAIT_SLOT_NONE) {
            return KIRA_WAIT_ERR_NOT_FOUND;
        }
        slots[i] = s;
    }

    *out_victim_tid = pick_victim_for_slots(
        g, slots, cycle_len, KIRA_WAIT_SLOT_NONE, 0U);
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_get_node(const kira_wait_graph_t *g,
                                         uint32_t tid,
                                         kira_wait_node_info_t *out_info) {
    if (g == NULL || tid == KIRA_WAIT_TID_NONE || out_info == NULL) {
        return KIRA_WAIT_ERR_INVALID;
    }
    uint8_t slot = find_slot_by_tid(g, tid);
    if (slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }

    const kira_wait_node_t *n = &g->nodes[slot];
    memset(out_info, 0, sizeof(*out_info));
    out_info->tid              = n->tid;
    out_info->wait_resource_id = n->wait_resource_id;
    out_info->wait_seq         = n->wait_seq;
    out_info->base_prio        = n->base_prio;
    out_info->eff_prio         = n->eff_prio;

    if (n->waiting_on_slot < KIRA_WAIT_GRAPH_MAX_NODES &&
        g->nodes[n->waiting_on_slot].active != 0U) {
        out_info->is_waiting     = true;
        out_info->waiting_on_tid = g->nodes[n->waiting_on_slot].tid;
    } else {
        out_info->is_waiting     = false;
        out_info->waiting_on_tid = KIRA_WAIT_TID_NONE;
    }

    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_effective_prio(const kira_wait_graph_t *g,
                                               uint32_t tid,
                                               uint8_t *out_prio) {
    if (g == NULL || tid == KIRA_WAIT_TID_NONE || out_prio == NULL) {
        return KIRA_WAIT_ERR_INVALID;
    }
    uint8_t slot = find_slot_by_tid(g, tid);
    if (slot == KIRA_WAIT_SLOT_NONE) {
        return KIRA_WAIT_ERR_NOT_FOUND;
    }
    *out_prio = g->nodes[slot].eff_prio;
    return KIRA_WAIT_OK;
}

kira_wait_err_t kira_wait_graph_get_stats(const kira_wait_graph_t *g,
                                          kira_wait_graph_stats_t *out_stats) {
    if (g == NULL || out_stats == NULL) {
        return KIRA_WAIT_ERR_INVALID;
    }
    *out_stats = g->stats;
    return KIRA_WAIT_OK;
}

uint32_t kira_wait_graph_node_count(const kira_wait_graph_t *g) {
    return (g == NULL) ? 0U : g->node_count;
}

uint32_t kira_wait_graph_edge_count(const kira_wait_graph_t *g) {
    return (g == NULL) ? 0U : g->edge_count;
}

int kira_wait_graph_selftest(void) {
    kira_wait_graph_t g;
    kira_wait_cycle_info_t cyc;
    uint8_t prio = 0U;

    if (kira_wait_graph_init(&g) != KIRA_WAIT_OK) {
        return -1;
    }

    /* 1. Build 3-node chain: T1(80) -> T2(40) -> T3(20) */
    if (kira_wait_graph_add_node(&g, 1U, 80U) != KIRA_WAIT_OK ||
        kira_wait_graph_add_node(&g, 2U, 40U) != KIRA_WAIT_OK ||
        kira_wait_graph_add_node(&g, 3U, 20U) != KIRA_WAIT_OK) {
        return -2;
    }
    if (kira_wait_graph_add_wait(&g, 1U, 2U, 100U, &cyc) != KIRA_WAIT_OK ||
        kira_wait_graph_add_wait(&g, 2U, 3U, 200U, &cyc) != KIRA_WAIT_OK) {
        return -3;
    }

    /* Verify PI propagation: T3 inherits 80 from T1. */
    if (kira_wait_graph_effective_prio(&g, 3U, &prio) != KIRA_WAIT_OK ||
        prio != 80U) {
        return -4;
    }

    /* 2. Closing cycle T3 -> T1 must fail closed and pick T3 (lowest base_prio=20). */
    if (kira_wait_graph_add_wait(&g, 3U, 1U, 300U, &cyc) != KIRA_WAIT_ERR_DEADLOCK) {
        return -5;
    }
    if (cyc.cycle_len != 3U || cyc.victim_tid != 3U) {
        return -6;
    }
    if (kira_wait_graph_detect_cycle(&g, NULL)) {
        return -7;
    }

    /* 3. Safe removal of T2 clears T1->T2 and T2->T3 and restores T3 eff_prio to 20. */
    if (kira_wait_graph_remove_node(&g, 2U) != KIRA_WAIT_OK) {
        return -8;
    }
    if (kira_wait_graph_edge_count(&g) != 0U) {
        return -9;
    }
    if (kira_wait_graph_effective_prio(&g, 3U, &prio) != KIRA_WAIT_OK ||
        prio != 20U) {
        return -10;
    }

    /* 4. Re-add T2 and verify PI depth bound <= 8 (10-node chain). */
    if (kira_wait_graph_init(&g) != KIRA_WAIT_OK) {
        return -11;
    }
    if (kira_wait_graph_add_node(&g, 1U, 200U) != KIRA_WAIT_OK) {
        return -12;
    }
    for (uint32_t t = 2U; t <= 10U; ++t) {
        if (kira_wait_graph_add_node(&g, t, 10U) != KIRA_WAIT_OK) {
            return -13;
        }
    }
    for (uint32_t t = 1U; t <= 9U; ++t) {
        if (kira_wait_graph_add_wait(&g, t, t + 1U, t, NULL) != KIRA_WAIT_OK) {
            return -14;
        }
    }
    /* Node 9 is 8 hops from Node 1 (boosted); Node 10 is 9 hops (clamped at base 10). */
    if (kira_wait_graph_effective_prio(&g, 9U, &prio) != KIRA_WAIT_OK || prio != 200U) {
        return -15;
    }
    if (kira_wait_graph_effective_prio(&g, 10U, &prio) != KIRA_WAIT_OK || prio != 10U) {
        return -16;
    }

    return 0;
}
