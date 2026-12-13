#include "kira_task_coalition.h"

#include <limits.h>
#include <string.h>

static uint64_t coal_sat_add_u64(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

static bool coal_role_valid(kira_coal_role_t role) {
    return role == KIRA_COAL_ROLE_SYSTEM ||
           role == KIRA_COAL_ROLE_UI_APP ||
           role == KIRA_COAL_ROLE_DAEMON ||
           role == KIRA_COAL_ROLE_SANDBOX;
}

static bool coal_band_valid(kira_coal_band_t band) {
    return band == KIRA_COAL_BAND_CRITICAL ||
           band == KIRA_COAL_BAND_VISIBLE ||
           band == KIRA_COAL_BAND_BACKGROUND ||
           band == KIRA_COAL_BAND_SUSPENDED;
}

static int coal_validate_name(const char *name, size_t *out_len) {
    size_t len = 0U;
    size_t i;

    if (name == NULL || out_len == NULL) {
        return KIRA_COAL_ERR_INVALID;
    }

    while (name[len] != '\0') {
        unsigned char ch = (unsigned char)name[len];
        if (len >= (KIRA_COAL_NAME_MAX - 1U)) {
            return KIRA_COAL_ERR_INVALID;
        }
        if (ch <= 0x20U || ch >= 0x7FU || ch == '/' || ch == '\\') {
            return KIRA_COAL_ERR_INVALID;
        }
        len++;
    }

    if (len == 0U) {
        return KIRA_COAL_ERR_INVALID;
    }

    for (i = 0U; i + 1U < len; i++) {
        if (name[i] == '.' && name[i + 1U] == '.') {
            return KIRA_COAL_ERR_INVALID;
        }
    }

    *out_len = len;
    return KIRA_COAL_OK;
}

static int coal_validate_budget(const kira_coal_budget_t *b, uint64_t total_ram) {
    if (b == NULL || total_ram < KIRA_COAL_MIN_RAM_BYTES) {
        return KIRA_COAL_ERR_INVALID;
    }
    if (b->mem_max_bytes == 0ULL || b->pid_max == 0U) {
        return KIRA_COAL_ERR_BUDGET;
    }
    if (b->mem_min_bytes > b->mem_high_bytes ||
        b->mem_high_bytes > b->mem_max_bytes ||
        b->mem_max_bytes > total_ram) {
        return KIRA_COAL_ERR_BUDGET;
    }
    return KIRA_COAL_OK;
}

static int coal_find_index(const kira_coalition_mgr_t *mgr, uint32_t coalition_id) {
    uint32_t i;

    if (mgr == NULL || coalition_id == 0U) {
        return -1;
    }
    for (i = 0U; i < KIRA_COAL_MAX_COALITIONS; i++) {
        if (mgr->coalitions[i].in_use &&
            !mgr->coalitions[i].closed &&
            mgr->coalitions[i].id == coalition_id) {
            return (int)i;
        }
    }
    return -1;
}

static int coal_find_task_index(const kira_coalition_mgr_t *mgr, uint32_t pid) {
    uint32_t i;

    if (mgr == NULL || pid == 0U) {
        return -1;
    }
    for (i = 0U; i < KIRA_COAL_MAX_TASKS; i++) {
        if (mgr->tasks[i].active && mgr->tasks[i].pid == pid) {
            return (int)i;
        }
    }
    return -1;
}

static kira_coal_watermark_t coal_eval_watermark(const kira_coalition_t *c) {
    if (c->mem_tree_bytes > c->mem_max_bytes) {
        return KIRA_COAL_WM_MAX_EXCEEDED;
    }
    if (c->mem_tree_bytes >= c->mem_high_bytes) {
        return KIRA_COAL_WM_HIGH_BREACH;
    }
    if (c->mem_tree_bytes < c->mem_min_bytes) {
        return KIRA_COAL_WM_BELOW_MIN;
    }
    return KIRA_COAL_WM_NOMINAL;
}

static void coal_mark_subtree(const kira_coalition_mgr_t *mgr,
                              int root_idx,
                              bool include_descendants,
                              bool marked[KIRA_COAL_MAX_COALITIONS]) {
    uint32_t pass;
    uint32_t i;

    memset(marked, 0, sizeof(bool) * KIRA_COAL_MAX_COALITIONS);
    if (root_idx < 0 || root_idx >= (int)KIRA_COAL_MAX_COALITIONS) {
        return;
    }
    marked[root_idx] = true;
    if (!include_descendants) {
        return;
    }

    for (pass = 0U; pass < KIRA_COAL_MAX_COALITIONS; pass++) {
        bool changed = false;
        for (i = 0U; i < KIRA_COAL_MAX_COALITIONS; i++) {
            const kira_coalition_t *c = &mgr->coalitions[i];
            int pidx;
            if (!c->in_use || c->closed || marked[i] || c->parent_id == 0U) {
                continue;
            }
            pidx = coal_find_index(mgr, c->parent_id);
            if (pidx >= 0 && marked[pidx]) {
                marked[i] = true;
                changed = true;
            }
        }
        if (!changed) {
            break;
        }
    }
}

static bool coal_victim_outranks(const kira_coal_task_t *cand,
                                 const kira_coal_task_t *best) {
    if (cand->band != best->band) {
        return cand->band > best->band;
    }
    if (cand->oom_score_adj != best->oom_score_adj) {
        return cand->oom_score_adj > best->oom_score_adj;
    }
    if (cand->rss_bytes != best->rss_bytes) {
        return cand->rss_bytes > best->rss_bytes;
    }
    if (cand->attach_seq != best->attach_seq) {
        return cand->attach_seq > best->attach_seq;
    }
    return cand->pid > best->pid;
}

static void coal_sub_tree_accounting(kira_coalition_mgr_t *mgr,
                                     uint32_t start_coalition_id,
                                     uint64_t rss_bytes,
                                     uint32_t pid_count,
                                     bool sub_direct_on_start) {
    uint32_t cur_id = start_coalition_id;
    uint32_t hops = 0U;
    bool is_first = true;

    while (cur_id != 0U && hops <= KIRA_COAL_MAX_DEPTH) {
        int idx = coal_find_index(mgr, cur_id);
        kira_coalition_t *c;
        if (idx < 0) {
            break;
        }
        c = &mgr->coalitions[idx];
        if (is_first && sub_direct_on_start) {
            if (c->mem_current_bytes >= rss_bytes) {
                c->mem_current_bytes -= rss_bytes;
            } else {
                c->mem_current_bytes = 0ULL;
            }
            if (c->direct_pids >= pid_count) {
                c->direct_pids -= pid_count;
            } else {
                c->direct_pids = 0U;
            }
        }
        if (c->mem_tree_bytes >= rss_bytes) {
            c->mem_tree_bytes -= rss_bytes;
        } else {
            c->mem_tree_bytes = 0ULL;
        }
        if (c->tree_pids >= pid_count) {
            c->tree_pids -= pid_count;
        } else {
            c->tree_pids = 0U;
        }
        cur_id = c->parent_id;
        is_first = false;
        hops++;
    }
}

int kira_coal_mgr_init(kira_coalition_mgr_t *mgr,
                       uint64_t total_ram_bytes,
                       uint32_t cpu_cores) {
    if (mgr == NULL ||
        total_ram_bytes < KIRA_COAL_MIN_RAM_BYTES ||
        cpu_cores == 0U ||
        cpu_cores > 256U) {
        return KIRA_COAL_ERR_INVALID;
    }

    memset(mgr, 0, sizeof(*mgr));
    mgr->total_ram_bytes = total_ram_bytes;
    mgr->cpu_cores = cpu_cores;
    mgr->next_coalition_id = 1U;
    mgr->next_attach_seq = 1ULL;
    return KIRA_COAL_OK;
}

int kira_coal_compute_laptop_watermarks(uint64_t total_ram_bytes,
                                        kira_coal_role_t role,
                                        kira_coal_budget_t *out_budget) {
    uint64_t min_pct;
    uint64_t high_pct;
    uint64_t max_pct;
    uint32_t pid_cap;

    if (out_budget == NULL ||
        total_ram_bytes < KIRA_COAL_MIN_RAM_BYTES ||
        !coal_role_valid(role)) {
        return KIRA_COAL_ERR_INVALID;
    }

    switch (role) {
        case KIRA_COAL_ROLE_SYSTEM:
            min_pct = 10ULL;
            high_pct = 30ULL;
            max_pct = 40ULL;
            pid_cap = 48U;
            break;
        case KIRA_COAL_ROLE_UI_APP:
            min_pct = 5ULL;
            high_pct = 40ULL;
            max_pct = 55ULL;
            pid_cap = 32U;
            break;
        case KIRA_COAL_ROLE_DAEMON:
            min_pct = 2ULL;
            high_pct = 15ULL;
            max_pct = 25ULL;
            pid_cap = 16U;
            break;
        case KIRA_COAL_ROLE_SANDBOX:
            min_pct = 0ULL;
            high_pct = 20ULL;
            max_pct = 30ULL;
            pid_cap = 16U;
            break;
        default:
            return KIRA_COAL_ERR_INVALID;
    }

    /* Tighten background/sandbox high-watermark slightly on 2 GiB laptops */
    if (total_ram_bytes <= KIRA_COAL_LAPTOP_2G_BYTES &&
        (role == KIRA_COAL_ROLE_DAEMON || role == KIRA_COAL_ROLE_SANDBOX)) {
        high_pct = (high_pct > 2ULL) ? (high_pct - 2ULL) : high_pct;
    }

    out_budget->mem_min_bytes = (total_ram_bytes / 100ULL) * min_pct;
    out_budget->mem_high_bytes = (total_ram_bytes / 100ULL) * high_pct;
    out_budget->mem_max_bytes = (total_ram_bytes / 100ULL) * max_pct;
    out_budget->pid_max = pid_cap;

    if (out_budget->mem_max_bytes == 0ULL) {
        out_budget->mem_max_bytes = total_ram_bytes;
    }
    if (out_budget->mem_high_bytes > out_budget->mem_max_bytes) {
        out_budget->mem_high_bytes = out_budget->mem_max_bytes;
    }
    if (out_budget->mem_min_bytes > out_budget->mem_high_bytes) {
        out_budget->mem_min_bytes = out_budget->mem_high_bytes;
    }
    return KIRA_COAL_OK;
}

int kira_coal_create(kira_coalition_mgr_t *mgr,
                     uint32_t parent_id,
                     const char *name,
                     kira_coal_role_t role,
                     const kira_coal_budget_t *budget,
                     uint32_t flags,
                     uint32_t *out_id) {
    size_t name_len = 0U;
    uint32_t i;
    int free_idx = -1;
    uint32_t depth = 0U;
    uint32_t effective_flags = flags;
    kira_coalition_t *slot;
    int rc;

    if (mgr == NULL || out_id == NULL || !coal_role_valid(role)) {
        return KIRA_COAL_ERR_INVALID;
    }
    if ((flags & ~KIRA_COAL_FLAG_VALID_MASK) != 0U) {
        return KIRA_COAL_ERR_INVALID;
    }
    rc = coal_validate_name(name, &name_len);
    if (rc != KIRA_COAL_OK) {
        return rc;
    }
    rc = coal_validate_budget(budget, mgr->total_ram_bytes);
    if (rc != KIRA_COAL_OK) {
        return rc;
    }

    if (parent_id != 0U) {
        int pidx = coal_find_index(mgr, parent_id);
        const kira_coalition_t *parent;
        if (pidx < 0) {
            return KIRA_COAL_ERR_NOT_FOUND;
        }
        parent = &mgr->coalitions[pidx];
        if (parent->depth + 1U >= KIRA_COAL_MAX_DEPTH) {
            return KIRA_COAL_ERR_DEPTH;
        }
        if (budget->mem_max_bytes > parent->mem_max_bytes ||
            budget->mem_high_bytes > parent->mem_max_bytes ||
            budget->mem_min_bytes > parent->mem_max_bytes ||
            budget->pid_max > parent->pid_max) {
            return KIRA_COAL_ERR_BUDGET;
        }
        depth = parent->depth + 1U;
        if ((parent->flags & KIRA_COAL_FLAG_BREAKAWAY_FORBID) != 0U) {
            effective_flags |= KIRA_COAL_FLAG_BREAKAWAY_FORBID;
        }
    }

    for (i = 0U; i < KIRA_COAL_MAX_COALITIONS; i++) {
        if (!mgr->coalitions[i].in_use) {
            if (free_idx < 0) {
                free_idx = (int)i;
            }
        } else if (!mgr->coalitions[i].closed &&
                   mgr->coalitions[i].parent_id == parent_id &&
                   strcmp(mgr->coalitions[i].name, name) == 0) {
            return KIRA_COAL_ERR_EXISTS;
        }
    }

    if (free_idx < 0) {
        return KIRA_COAL_ERR_FULL;
    }

    slot = &mgr->coalitions[free_idx];
    memset(slot, 0, sizeof(*slot));
    slot->id = mgr->next_coalition_id++;
    if (mgr->next_coalition_id == 0U) {
        mgr->next_coalition_id = 1U;
    }
    slot->parent_id = parent_id;
    slot->depth = depth;
    slot->flags = effective_flags;
    slot->role = role;
    slot->psi_state = KIRA_COAL_PSI_NOMINAL;
    slot->cpu_throttle_pct = 100U;
    slot->mem_min_bytes = budget->mem_min_bytes;
    slot->mem_high_bytes = budget->mem_high_bytes;
    slot->mem_max_bytes = budget->mem_max_bytes;
    slot->pid_max = budget->pid_max;
    memcpy(slot->name, name, name_len);
    slot->name[name_len] = '\0';
    slot->in_use = true;
    slot->closed = false;

    mgr->active_coalitions++;
    *out_id = slot->id;
    return KIRA_COAL_OK;
}

int kira_coal_update_budget(kira_coalition_mgr_t *mgr,
                            uint32_t coalition_id,
                            const kira_coal_budget_t *new_budget) {
    int idx;
    kira_coalition_t *c;
    uint32_t i;
    int rc;

    if (mgr == NULL || new_budget == NULL) {
        return KIRA_COAL_ERR_INVALID;
    }
    idx = coal_find_index(mgr, coalition_id);
    if (idx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }
    rc = coal_validate_budget(new_budget, mgr->total_ram_bytes);
    if (rc != KIRA_COAL_OK) {
        return rc;
    }

    c = &mgr->coalitions[idx];

    /* Child cannot exceed parent's mem_max_bytes or pid_max. */
    if (c->parent_id != 0U) {
        int pidx = coal_find_index(mgr, c->parent_id);
        if (pidx < 0) {
            return KIRA_COAL_ERR_NOT_FOUND;
        }
        if (new_budget->mem_max_bytes > mgr->coalitions[pidx].mem_max_bytes ||
            new_budget->pid_max > mgr->coalitions[pidx].pid_max) {
            return KIRA_COAL_ERR_BUDGET;
        }
    }

    /* Parent cannot shrink below active child caps or current live usage. */
    if (new_budget->mem_max_bytes < c->mem_tree_bytes ||
        new_budget->pid_max < c->tree_pids) {
        return KIRA_COAL_ERR_BUDGET;
    }
    for (i = 0U; i < KIRA_COAL_MAX_COALITIONS; i++) {
        const kira_coalition_t *child = &mgr->coalitions[i];
        if (child->in_use && !child->closed && child->parent_id == c->id) {
            if (child->mem_max_bytes > new_budget->mem_max_bytes ||
                child->pid_max > new_budget->pid_max) {
                return KIRA_COAL_ERR_BUDGET;
            }
        }
    }

    c->mem_min_bytes = new_budget->mem_min_bytes;
    c->mem_high_bytes = new_budget->mem_high_bytes;
    c->mem_max_bytes = new_budget->mem_max_bytes;
    c->pid_max = new_budget->pid_max;
    return KIRA_COAL_OK;
}

int kira_coal_attach_task(kira_coalition_mgr_t *mgr,
                          uint32_t coalition_id,
                          uint32_t pid,
                          kira_coal_band_t band,
                          int32_t oom_score_adj,
                          uint64_t initial_rss_bytes) {
    int cidx;
    int free_task = -1;
    uint32_t i;
    uint32_t cur_id;
    uint32_t hops;
    kira_coal_task_t *task;

    if (mgr == NULL ||
        pid == 0U ||
        !coal_band_valid(band) ||
        oom_score_adj < KIRA_COAL_OOM_ADJ_MIN ||
        oom_score_adj > KIRA_COAL_OOM_ADJ_MAX) {
        return KIRA_COAL_ERR_INVALID;
    }

    cidx = coal_find_index(mgr, coalition_id);
    if (cidx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    if (coal_find_task_index(mgr, pid) >= 0) {
        return KIRA_COAL_ERR_EXISTS;
    }

    for (i = 0U; i < KIRA_COAL_MAX_TASKS; i++) {
        if (!mgr->tasks[i].active) {
            free_task = (int)i;
            break;
        }
    }
    if (free_task < 0) {
        return KIRA_COAL_ERR_FULL;
    }

    /* Pre-validate PID and memory caps along entire ancestor chain. */
    cur_id = coalition_id;
    hops = 0U;
    while (cur_id != 0U && hops <= KIRA_COAL_MAX_DEPTH) {
        int idx = coal_find_index(mgr, cur_id);
        const kira_coalition_t *c;
        if (idx < 0) {
            return KIRA_COAL_ERR_NOT_FOUND;
        }
        c = &mgr->coalitions[idx];
        if (c->tree_pids >= c->pid_max) {
            return KIRA_COAL_ERR_PID_LIMIT;
        }
        if (initial_rss_bytes > c->mem_max_bytes ||
            c->mem_tree_bytes > (c->mem_max_bytes - initial_rss_bytes)) {
            return KIRA_COAL_ERR_MEM_LIMIT;
        }
        cur_id = c->parent_id;
        hops++;
    }

    /* Commit task slot and propagate accounting upward. */
    task = &mgr->tasks[free_task];
    memset(task, 0, sizeof(*task));
    task->pid = pid;
    task->coalition_id = coalition_id;
    task->band = band;
    task->oom_score_adj = oom_score_adj;
    task->rss_bytes = initial_rss_bytes;
    task->attach_seq = mgr->next_attach_seq++;
    task->kill_reason = KIRA_COAL_KILL_NONE;
    task->active = true;
    task->killed = false;

    cur_id = coalition_id;
    hops = 0U;
    while (cur_id != 0U && hops <= KIRA_COAL_MAX_DEPTH) {
        int idx = coal_find_index(mgr, cur_id);
        kira_coalition_t *c;
        if (idx < 0) {
            break;
        }
        c = &mgr->coalitions[idx];
        if (hops == 0U) {
            c->direct_pids++;
            c->mem_current_bytes = coal_sat_add_u64(c->mem_current_bytes,
                                                    initial_rss_bytes);
        }
        c->tree_pids++;
        c->mem_tree_bytes = coal_sat_add_u64(c->mem_tree_bytes,
                                             initial_rss_bytes);
        if (c->mem_tree_bytes > c->mem_peak_bytes) {
            c->mem_peak_bytes = c->mem_tree_bytes;
        }
        cur_id = c->parent_id;
        hops++;
    }

    mgr->active_tasks++;
    return KIRA_COAL_OK;
}

int kira_coal_detach_task(kira_coalition_mgr_t *mgr, uint32_t pid) {
    int tidx;
    int cidx;
    kira_coal_task_t *task;

    if (mgr == NULL || pid == 0U) {
        return KIRA_COAL_ERR_INVALID;
    }
    tidx = coal_find_task_index(mgr, pid);
    if (tidx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }
    task = &mgr->tasks[tidx];
    cidx = coal_find_index(mgr, task->coalition_id);
    if (cidx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }
    if ((mgr->coalitions[cidx].flags & KIRA_COAL_FLAG_BREAKAWAY_FORBID) != 0U) {
        return KIRA_COAL_ERR_PERM;
    }

    coal_sub_tree_accounting(mgr, task->coalition_id, task->rss_bytes, 1U, true);
    task->active = false;
    task->rss_bytes = 0ULL;
    if (mgr->active_tasks > 0U) {
        mgr->active_tasks--;
    }
    return KIRA_COAL_OK;
}

int kira_coal_charge_resources(kira_coalition_mgr_t *mgr,
                               uint32_t pid,
                               uint64_t new_rss_bytes,
                               uint64_t delta_cpu_us,
                               uint64_t delta_io_read,
                               uint64_t delta_io_write,
                               uint64_t delta_energy_uj,
                               kira_coal_watermark_t *out_watermark) {
    int tidx;
    kira_coal_task_t *task;
    uint64_t old_rss;
    bool growing;
    uint64_t delta_rss;
    uint32_t cur_id;
    uint32_t hops;
    kira_coal_watermark_t worst_wm = KIRA_COAL_WM_BELOW_MIN;

    if (mgr == NULL || pid == 0U) {
        return KIRA_COAL_ERR_INVALID;
    }
    tidx = coal_find_task_index(mgr, pid);
    if (tidx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    task = &mgr->tasks[tidx];
    old_rss = task->rss_bytes;
    growing = (new_rss_bytes >= old_rss);
    delta_rss = growing ? (new_rss_bytes - old_rss) : (old_rss - new_rss_bytes);

    /* Validate mem_max_bytes across the entire ancestry before committing. */
    if (growing && delta_rss > 0ULL) {
        cur_id = task->coalition_id;
        hops = 0U;
        while (cur_id != 0U && hops <= KIRA_COAL_MAX_DEPTH) {
            int idx = coal_find_index(mgr, cur_id);
            kira_coalition_t *c;
            if (idx < 0) {
                return KIRA_COAL_ERR_NOT_FOUND;
            }
            c = &mgr->coalitions[idx];
            if (delta_rss > c->mem_max_bytes ||
                c->mem_tree_bytes > (c->mem_max_bytes - delta_rss)) {
                c->oom_events++;
                if (out_watermark != NULL) {
                    *out_watermark = KIRA_COAL_WM_MAX_EXCEEDED;
                }
                return KIRA_COAL_ERR_MEM_LIMIT;
            }
            cur_id = c->parent_id;
            hops++;
        }
    }

    /* Commit task and hierarchical ledger updates. */
    task->rss_bytes = new_rss_bytes;
    task->cpu_time_us = coal_sat_add_u64(task->cpu_time_us, delta_cpu_us);
    task->io_read_bytes = coal_sat_add_u64(task->io_read_bytes, delta_io_read);
    task->io_write_bytes = coal_sat_add_u64(task->io_write_bytes, delta_io_write);

    cur_id = task->coalition_id;
    hops = 0U;
    while (cur_id != 0U && hops <= KIRA_COAL_MAX_DEPTH) {
        int idx = coal_find_index(mgr, cur_id);
        kira_coalition_t *c;
        kira_coal_watermark_t wm;
        if (idx < 0) {
            break;
        }
        c = &mgr->coalitions[idx];
        if (growing) {
            if (hops == 0U) {
                c->mem_current_bytes = coal_sat_add_u64(c->mem_current_bytes,
                                                        delta_rss);
            }
            c->mem_tree_bytes = coal_sat_add_u64(c->mem_tree_bytes, delta_rss);
            if (c->mem_tree_bytes > c->mem_peak_bytes) {
                c->mem_peak_bytes = c->mem_tree_bytes;
            }
        } else {
            if (hops == 0U) {
                if (c->mem_current_bytes >= delta_rss) {
                    c->mem_current_bytes -= delta_rss;
                } else {
                    c->mem_current_bytes = 0ULL;
                }
            }
            if (c->mem_tree_bytes >= delta_rss) {
                c->mem_tree_bytes -= delta_rss;
            } else {
                c->mem_tree_bytes = 0ULL;
            }
        }
        c->cpu_time_us = coal_sat_add_u64(c->cpu_time_us, delta_cpu_us);
        c->io_read_bytes = coal_sat_add_u64(c->io_read_bytes, delta_io_read);
        c->io_write_bytes = coal_sat_add_u64(c->io_write_bytes, delta_io_write);
        c->energy_uj = coal_sat_add_u64(c->energy_uj, delta_energy_uj);

        wm = coal_eval_watermark(c);
        if (wm > worst_wm) {
            worst_wm = wm;
        }
        cur_id = c->parent_id;
        hops++;
    }

    if (out_watermark != NULL) {
        *out_watermark = worst_wm;
    }
    return KIRA_COAL_OK;
}

int kira_coal_update_psi(kira_coalition_mgr_t *mgr,
                         uint32_t coalition_id,
                         uint32_t some_avg10_bp,
                         uint32_t full_avg10_bp,
                         kira_coal_psi_decision_t *out_decision) {
    int idx;
    kira_coalition_t *c;
    kira_coal_psi_decision_t dec;

    if (mgr == NULL ||
        some_avg10_bp > KIRA_COAL_PSI_BP_MAX ||
        full_avg10_bp > KIRA_COAL_PSI_BP_MAX) {
        return KIRA_COAL_ERR_INVALID;
    }
    idx = coal_find_index(mgr, coalition_id);
    if (idx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    c = &mgr->coalitions[idx];
    memset(&dec, 0, sizeof(dec));

    if (full_avg10_bp >= 1000U || some_avg10_bp >= 4000U) {
        dec.state = KIRA_COAL_PSI_CRITICAL;
        dec.cpu_throttle_pct = 15U;
        dec.should_throttle = true;
        dec.should_reclaim = true;
        dec.should_oom_kill = true;
    } else if (some_avg10_bp >= 1500U || full_avg10_bp >= 300U) {
        dec.state = KIRA_COAL_PSI_THROTTLED;
        dec.cpu_throttle_pct = 50U;
        dec.should_throttle = true;
        dec.should_reclaim = true;
        dec.should_oom_kill = false;
    } else if (some_avg10_bp >= 500U) {
        dec.state = KIRA_COAL_PSI_ELEVATED;
        dec.cpu_throttle_pct = 80U;
        dec.should_throttle = false;
        dec.should_reclaim = true;
        dec.should_oom_kill = false;
    } else {
        dec.state = KIRA_COAL_PSI_NOMINAL;
        dec.cpu_throttle_pct = 100U;
        dec.should_throttle = false;
        dec.should_reclaim = false;
        dec.should_oom_kill = false;
    }

    /* Escalate to throttled reclaim if memory.high watermark is breached. */
    if (c->mem_tree_bytes >= c->mem_high_bytes &&
        dec.state < KIRA_COAL_PSI_THROTTLED) {
        dec.state = KIRA_COAL_PSI_THROTTLED;
        dec.cpu_throttle_pct = 50U;
        dec.should_throttle = true;
        dec.should_reclaim = true;
    }

    c->psi_some_avg10_bp = some_avg10_bp;
    c->psi_full_avg10_bp = full_avg10_bp;
    c->psi_state = dec.state;
    c->cpu_throttle_pct = dec.cpu_throttle_pct;

    if (out_decision != NULL) {
        *out_decision = dec;
    }
    return KIRA_COAL_OK;
}

int kira_coal_select_oom_victim(const kira_coalition_mgr_t *mgr,
                                uint32_t coalition_id,
                                bool include_descendants,
                                kira_coal_victim_t *out_victim) {
    int root_idx;
    bool in_scope[KIRA_COAL_MAX_COALITIONS];
    int best_idx = -1;
    uint32_t i;

    if (mgr == NULL || out_victim == NULL) {
        return KIRA_COAL_ERR_INVALID;
    }
    root_idx = coal_find_index(mgr, coalition_id);
    if (root_idx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    coal_mark_subtree(mgr, root_idx, include_descendants, in_scope);

    for (i = 0U; i < KIRA_COAL_MAX_TASKS; i++) {
        const kira_coal_task_t *t = &mgr->tasks[i];
        int cidx;
        if (!t->active) {
            continue;
        }
        cidx = coal_find_index(mgr, t->coalition_id);
        if (cidx < 0 || !in_scope[cidx]) {
            continue;
        }
        if ((mgr->coalitions[cidx].flags & KIRA_COAL_FLAG_JETSAM_PROTECTED) != 0U) {
            continue;
        }
        if (t->band == KIRA_COAL_BAND_CRITICAL ||
            t->oom_score_adj == KIRA_COAL_OOM_ADJ_MIN) {
            continue;
        }
        if (best_idx < 0 || coal_victim_outranks(t, &mgr->tasks[best_idx])) {
            best_idx = (int)i;
        }
    }

    if (best_idx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    out_victim->pid = mgr->tasks[best_idx].pid;
    out_victim->coalition_id = mgr->tasks[best_idx].coalition_id;
    out_victim->band = mgr->tasks[best_idx].band;
    out_victim->oom_score_adj = mgr->tasks[best_idx].oom_score_adj;
    out_victim->rss_bytes = mgr->tasks[best_idx].rss_bytes;
    out_victim->attach_seq = mgr->tasks[best_idx].attach_seq;
    return KIRA_COAL_OK;
}

int kira_coal_reap_oom_victim(kira_coalition_mgr_t *mgr,
                              uint32_t coalition_id,
                              bool include_descendants,
                              kira_coal_victim_t *out_victim) {
    kira_coal_victim_t victim;
    int rc;
    int tidx;
    int cidx;
    kira_coal_task_t *task;

    if (mgr == NULL) {
        return KIRA_COAL_ERR_INVALID;
    }

    memset(&victim, 0, sizeof(victim));
    rc = kira_coal_select_oom_victim(mgr, coalition_id, include_descendants, &victim);
    if (rc != KIRA_COAL_OK) {
        return rc;
    }

    tidx = coal_find_task_index(mgr, victim.pid);
    if (tidx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }
    task = &mgr->tasks[tidx];

    coal_sub_tree_accounting(mgr, task->coalition_id, task->rss_bytes, 1U, true);
    task->active = false;
    task->killed = true;
    task->kill_reason = KIRA_COAL_KILL_OOM;
    task->rss_bytes = 0ULL;

    if (mgr->active_tasks > 0U) {
        mgr->active_tasks--;
    }
    mgr->total_kills++;
    mgr->total_oom_kills++;

    cidx = coal_find_index(mgr, victim.coalition_id);
    if (cidx >= 0) {
        mgr->coalitions[cidx].kill_events++;
        mgr->coalitions[cidx].oom_events++;
    }

    if (out_victim != NULL) {
        *out_victim = victim;
    }
    return KIRA_COAL_OK;
}

int kira_coal_close(kira_coalition_mgr_t *mgr,
                    uint32_t coalition_id,
                    kira_coal_close_report_t *out_report) {
    int root_idx;
    bool marked[KIRA_COAL_MAX_COALITIONS];
    kira_coal_close_report_t report;
    uint32_t parent_id;
    bool kill_on_close;
    uint32_t i;

    if (mgr == NULL) {
        return KIRA_COAL_ERR_INVALID;
    }
    root_idx = coal_find_index(mgr, coalition_id);
    if (root_idx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    memset(&report, 0, sizeof(report));
    coal_mark_subtree(mgr, root_idx, true, marked);
    kill_on_close = ((mgr->coalitions[root_idx].flags &
                      KIRA_COAL_FLAG_KILL_ON_CLOSE) != 0U);
    parent_id = mgr->coalitions[root_idx].parent_id;

    if (!kill_on_close) {
        if (mgr->coalitions[root_idx].tree_pids > 0U) {
            return KIRA_COAL_ERR_BUSY;
        }
        for (i = 0U; i < KIRA_COAL_MAX_COALITIONS; i++) {
            if (marked[i] && (int)i != root_idx) {
                return KIRA_COAL_ERR_BUSY;
            }
        }
    }

    /* Atomically terminate every active task in the closed subtree. */
    for (i = 0U; i < KIRA_COAL_MAX_TASKS; i++) {
        kira_coal_task_t *t = &mgr->tasks[i];
        int cidx;
        if (!t->active) {
            continue;
        }
        cidx = coal_find_index(mgr, t->coalition_id);
        if (cidx < 0 || !marked[cidx]) {
            continue;
        }

        if (report.killed_tasks < KIRA_COAL_MAX_TASKS) {
            report.killed_pids[report.killed_tasks] = t->pid;
        }
        report.killed_tasks++;
        report.reclaimed_bytes = coal_sat_add_u64(report.reclaimed_bytes,
                                                  t->rss_bytes);

        t->active = false;
        t->killed = true;
        t->kill_reason = KIRA_COAL_KILL_ON_CLOSE;
        t->rss_bytes = 0ULL;

        if (mgr->active_tasks > 0U) {
            mgr->active_tasks--;
        }
        mgr->total_kills++;
        mgr->coalitions[cidx].kill_events++;
    }

    /* Reclaim subtree RSS and PID counts from surviving ancestors above root. */
    if (parent_id != 0U &&
        (report.reclaimed_bytes > 0ULL || report.killed_tasks > 0U)) {
        coal_sub_tree_accounting(mgr, parent_id, report.reclaimed_bytes,
                                 report.killed_tasks, false);
    }

    /* Mark all coalitions in the subtree closed and release their slots. */
    for (i = 0U; i < KIRA_COAL_MAX_COALITIONS; i++) {
        if (marked[i] && mgr->coalitions[i].in_use && !mgr->coalitions[i].closed) {
            mgr->coalitions[i].direct_pids = 0U;
            mgr->coalitions[i].tree_pids = 0U;
            mgr->coalitions[i].mem_current_bytes = 0ULL;
            mgr->coalitions[i].mem_tree_bytes = 0ULL;
            mgr->coalitions[i].closed = true;
            mgr->coalitions[i].in_use = false;
            report.closed_coalitions++;
            if (mgr->active_coalitions > 0U) {
                mgr->active_coalitions--;
            }
        }
    }

    if (out_report != NULL) {
        *out_report = report;
    }
    return KIRA_COAL_OK;
}

int kira_coal_get_stats(const kira_coalition_mgr_t *mgr,
                        uint32_t coalition_id,
                        kira_coal_stats_t *out_stats) {
    int idx;
    const kira_coalition_t *c;

    if (mgr == NULL || out_stats == NULL) {
        return KIRA_COAL_ERR_INVALID;
    }
    idx = coal_find_index(mgr, coalition_id);
    if (idx < 0) {
        return KIRA_COAL_ERR_NOT_FOUND;
    }

    c = &mgr->coalitions[idx];
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->id = c->id;
    out_stats->parent_id = c->parent_id;
    out_stats->depth = c->depth;
    out_stats->flags = c->flags;
    out_stats->role = c->role;
    out_stats->psi_state = c->psi_state;
    out_stats->watermark = coal_eval_watermark(c);
    out_stats->cpu_throttle_pct = c->cpu_throttle_pct;
    out_stats->direct_pids = c->direct_pids;
    out_stats->tree_pids = c->tree_pids;
    out_stats->pid_max = c->pid_max;
    out_stats->kill_events = c->kill_events;
    out_stats->oom_events = c->oom_events;
    out_stats->mem_min_bytes = c->mem_min_bytes;
    out_stats->mem_high_bytes = c->mem_high_bytes;
    out_stats->mem_max_bytes = c->mem_max_bytes;
    out_stats->mem_current_bytes = c->mem_current_bytes;
    out_stats->mem_tree_bytes = c->mem_tree_bytes;
    out_stats->mem_peak_bytes = c->mem_peak_bytes;
    out_stats->cpu_time_us = c->cpu_time_us;
    out_stats->io_read_bytes = c->io_read_bytes;
    out_stats->io_write_bytes = c->io_write_bytes;
    out_stats->energy_uj = c->energy_uj;
    memcpy(out_stats->name, c->name, KIRA_COAL_NAME_MAX);
    return KIRA_COAL_OK;
}

const char *kira_coal_psi_state_name(kira_coal_psi_state_t state) {
    switch (state) {
        case KIRA_COAL_PSI_NOMINAL:   return "NOMINAL";
        case KIRA_COAL_PSI_ELEVATED:  return "ELEVATED";
        case KIRA_COAL_PSI_THROTTLED: return "THROTTLED";
        case KIRA_COAL_PSI_CRITICAL:  return "CRITICAL";
        default:                      return "UNKNOWN";
    }
}

const char *kira_coal_watermark_name(kira_coal_watermark_t wm) {
    switch (wm) {
        case KIRA_COAL_WM_BELOW_MIN:    return "BELOW_MIN";
        case KIRA_COAL_WM_NOMINAL:      return "NOMINAL";
        case KIRA_COAL_WM_HIGH_BREACH:  return "HIGH_BREACH";
        case KIRA_COAL_WM_MAX_EXCEEDED: return "MAX_EXCEEDED";
        default:                        return "UNKNOWN";
    }
}

int kira_task_coalition_selftest(void) {
    kira_coalition_mgr_t mgr;
    kira_coal_budget_t root_budget;
    kira_coal_budget_t child_budget;
    kira_coal_budget_t bad_budget;
    kira_coal_psi_decision_t psi;
    kira_coal_victim_t victim;
    kira_coal_close_report_t report;
    kira_coal_stats_t stats;
    kira_coal_watermark_t wm = KIRA_COAL_WM_BELOW_MIN;
    uint32_t root_id = 0U;
    uint32_t child_id = 0U;

    if (kira_coal_mgr_init(&mgr, KIRA_COAL_LAPTOP_2G_BYTES, 2U) != KIRA_COAL_OK) {
        return -1;
    }
    if (kira_coal_compute_laptop_watermarks(KIRA_COAL_LAPTOP_2G_BYTES,
                                            KIRA_COAL_ROLE_UI_APP,
                                            &root_budget) != KIRA_COAL_OK) {
        return -2;
    }
    if (kira_coal_create(&mgr, 0U, "ui.slice", KIRA_COAL_ROLE_UI_APP,
                         &root_budget, KIRA_COAL_FLAG_KILL_ON_CLOSE,
                         &root_id) != KIRA_COAL_OK) {
        return -3;
    }

    /* Child exceeding parent budget must be rejected. */
    bad_budget = root_budget;
    bad_budget.mem_max_bytes = root_budget.mem_max_bytes + 4096ULL;
    if (kira_coal_create(&mgr, root_id, "bad-child", KIRA_COAL_ROLE_SANDBOX,
                         &bad_budget, KIRA_COAL_FLAG_NONE, &child_id) != KIRA_COAL_ERR_BUDGET) {
        return -4;
    }

    child_budget.mem_min_bytes = 0ULL;
    child_budget.mem_high_bytes = 64ULL * 1024ULL * 1024ULL;
    child_budget.mem_max_bytes = 128ULL * 1024ULL * 1024ULL;
    child_budget.pid_max = 4U;
    if (kira_coal_create(&mgr, root_id, "tab-1", KIRA_COAL_ROLE_SANDBOX,
                         &child_budget,
                         KIRA_COAL_FLAG_KILL_ON_CLOSE | KIRA_COAL_FLAG_BREAKAWAY_FORBID,
                         &child_id) != KIRA_COAL_OK) {
        return -5;
    }

    if (kira_coal_attach_task(&mgr, child_id, 101U, KIRA_COAL_BAND_BACKGROUND,
                              300, 32ULL * 1024ULL * 1024ULL) != KIRA_COAL_OK) {
        return -6;
    }
    if (kira_coal_attach_task(&mgr, child_id, 102U, KIRA_COAL_BAND_SUSPENDED,
                              500, 48ULL * 1024ULL * 1024ULL) != KIRA_COAL_OK) {
        return -7;
    }

    /* Charge resources and verify high watermark breach. */
    if (kira_coal_charge_resources(&mgr, 102U, 64ULL * 1024ULL * 1024ULL,
                                   15000ULL, 4096ULL, 1024ULL, 900ULL,
                                   &wm) != KIRA_COAL_OK ||
        wm != KIRA_COAL_WM_HIGH_BREACH) {
        return -8;
    }

    /* Verify PSI throttle transition. */
    if (kira_coal_update_psi(&mgr, child_id, 2000U, 400U, &psi) != KIRA_COAL_OK ||
        psi.state != KIRA_COAL_PSI_THROTTLED || !psi.should_throttle) {
        return -9;
    }

    /* Verify deterministic OOM victim selection picks suspended PID 102. */
    if (kira_coal_reap_oom_victim(&mgr, root_id, true, &victim) != KIRA_COAL_OK ||
        victim.pid != 102U) {
        return -10;
    }

    /* Verify atomic kill-on-close reaps remaining PID 101 and frees parent tree. */
    if (kira_coal_close(&mgr, child_id, &report) != KIRA_COAL_OK ||
        report.killed_tasks != 1U || report.killed_pids[0] != 101U) {
        return -11;
    }

    if (kira_coal_get_stats(&mgr, root_id, &stats) != KIRA_COAL_OK ||
        stats.tree_pids != 0U || stats.mem_tree_bytes != 0ULL) {
        return -12;
    }

    return 0;
}
