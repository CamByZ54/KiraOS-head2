/*
 * KiraOS v1.8.0 Parallel Boot-Wave Service Dependency DAG Planner (kira-init PID 1)
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_dag.h"

#include <stdio.h>
#include <string.h>

/* DFS node states for cycle detection */
#define DAG_COLOR_WHITE 0U
#define DAG_COLOR_GRAY  1U
#define DAG_COLOR_BLACK 2U

/* Saturating uint32 addition to prevent wraparound on extreme latencies */
static uint32_t sat_add_u32(uint32_t a, uint32_t b) {
    if (UINT32_MAX - a < b) {
        return UINT32_MAX;
    }
    return a + b;
}

void kira_dag_init(kira_dag_t *dag) {
    if (!dag) {
        return;
    }
    memset(dag, 0, sizeof(*dag));
}

int kira_dag_find_service(const kira_dag_t *dag,
                          const char       *name,
                          uint16_t         *out_index) {
    if (!dag || !name || name[0] == '\0') {
        return KIRA_DAG_ERR_ARGS;
    }
    for (uint16_t i = 0U; i < dag->service_count; i++) {
        if (strcmp(dag->services[i].name, name) == 0) {
            if (out_index) {
                *out_index = i;
            }
            return KIRA_DAG_OK;
        }
    }
    return KIRA_DAG_ERR_NOT_FOUND;
}

int kira_dag_add_service(kira_dag_t *dag,
                         const char *name,
                         uint32_t    startup_ms,
                         uint32_t    flags,
                         uint16_t   *out_index) {
    if (!dag || !name || name[0] == '\0') {
        return KIRA_DAG_ERR_ARGS;
    }
    size_t len = strlen(name);
    if (len >= KIRA_DAG_NAME_MAX) {
        return KIRA_DAG_ERR_ARGS;
    }
    if (kira_dag_find_service(dag, name, NULL) == KIRA_DAG_OK) {
        return KIRA_DAG_ERR_DUP_SERVICE;
    }
    if (dag->service_count >= KIRA_DAG_MAX_SERVICES) {
        return KIRA_DAG_ERR_FULL;
    }

    uint16_t idx = dag->service_count;
    kira_dag_service_t *svc = &dag->services[idx];
    memset(svc, 0, sizeof(*svc));
    memcpy(svc->name, name, len + 1U);
    svc->startup_ms = startup_ms;
    svc->flags      = flags;
    dag->service_count++;

    if (out_index) {
        *out_index = idx;
    }
    return KIRA_DAG_OK;
}

int kira_dag_add_dependency_by_index(kira_dag_t *dag,
                                     uint16_t    service_idx,
                                     uint16_t    depends_on_idx) {
    if (!dag) {
        return KIRA_DAG_ERR_ARGS;
    }
    if (service_idx >= dag->service_count || depends_on_idx >= dag->service_count) {
        return KIRA_DAG_ERR_NOT_FOUND;
    }
    if (service_idx == depends_on_idx) {
        return KIRA_DAG_ERR_SELF_DEP;
    }

    kira_dag_service_t *svc = &dag->services[service_idx];
    for (uint16_t i = 0U; i < svc->dep_count; i++) {
        if (svc->dep_indices[i] == depends_on_idx) {
            return KIRA_DAG_ERR_DUP_EDGE;
        }
    }
    if (svc->dep_count >= KIRA_DAG_MAX_DEPS) {
        return KIRA_DAG_ERR_FULL;
    }

    svc->dep_indices[svc->dep_count] = depends_on_idx;
    svc->dep_count++;
    return KIRA_DAG_OK;
}

int kira_dag_add_dependency(kira_dag_t *dag,
                            const char *service_name,
                            const char *depends_on_name) {
    if (!dag || !service_name || !depends_on_name) {
        return KIRA_DAG_ERR_ARGS;
    }
    uint16_t svc_idx = 0U;
    uint16_t dep_idx = 0U;
    int rc = kira_dag_find_service(dag, service_name, &svc_idx);
    if (rc != KIRA_DAG_OK) {
        return rc;
    }
    rc = kira_dag_find_service(dag, depends_on_name, &dep_idx);
    if (rc != KIRA_DAG_OK) {
        return rc;
    }
    return kira_dag_add_dependency_by_index(dag, svc_idx, dep_idx);
}

/* Recursive DFS along `depends_on` edges to detect and record a cycle */
static bool dfs_find_cycle(const kira_dag_t *dag,
                           uint16_t          u,
                           uint8_t           color[KIRA_DAG_MAX_SERVICES],
                           uint16_t          stack[KIRA_DAG_MAX_SERVICES],
                           uint16_t          stack_pos[KIRA_DAG_MAX_SERVICES],
                           uint16_t         *stack_len,
                           kira_dag_cycle_t *out_cycle) {
    color[u] = DAG_COLOR_GRAY;
    stack_pos[u] = *stack_len;
    stack[*stack_len] = u;
    (*stack_len)++;

    const kira_dag_service_t *svc = &dag->services[u];
    for (uint16_t i = 0U; i < svc->dep_count; i++) {
        uint16_t dep = svc->dep_indices[i];
        if (dep >= dag->service_count) {
            continue;
        }
        if (color[dep] == DAG_COLOR_GRAY) {
            if (out_cycle) {
                uint16_t start = stack_pos[dep];
                uint16_t len   = (uint16_t)(*stack_len - start);
                out_cycle->has_cycle = true;
                out_cycle->length    = len;
                for (uint16_t k = 0U; k < len; k++) {
                    out_cycle->node_indices[k] = stack[start + k];
                }
            }
            return true;
        }
        if (color[dep] == DAG_COLOR_WHITE) {
            if (dfs_find_cycle(dag, dep, color, stack, stack_pos, stack_len, out_cycle)) {
                return true;
            }
        }
    }

    (*stack_len)--;
    color[u] = DAG_COLOR_BLACK;
    return false;
}

int kira_dag_detect_cycle(const kira_dag_t *dag, kira_dag_cycle_t *out_cycle) {
    if (!dag) {
        return KIRA_DAG_ERR_ARGS;
    }
    if (out_cycle) {
        memset(out_cycle, 0, sizeof(*out_cycle));
    }
    if (dag->service_count > KIRA_DAG_MAX_SERVICES) {
        return KIRA_DAG_ERR_ARGS;
    }
    for (uint16_t i = 0U; i < dag->service_count; i++) {
        if (dag->services[i].dep_count > KIRA_DAG_MAX_DEPS) {
            return KIRA_DAG_ERR_ARGS;
        }
    }

    uint8_t  color[KIRA_DAG_MAX_SERVICES];
    uint16_t stack[KIRA_DAG_MAX_SERVICES];
    uint16_t stack_pos[KIRA_DAG_MAX_SERVICES];
    memset(color, 0, sizeof(color));
    memset(stack, 0, sizeof(stack));
    memset(stack_pos, 0, sizeof(stack_pos));

    for (uint16_t i = 0U; i < dag->service_count; i++) {
        if (color[i] == DAG_COLOR_WHITE) {
            uint16_t stack_len = 0U;
            if (dfs_find_cycle(dag, i, color, stack, stack_pos, &stack_len, out_cycle)) {
                return KIRA_DAG_ERR_CYCLE;
            }
        }
    }
    return KIRA_DAG_OK;
}

/*
 * Deterministic intra-wave ordering:
 *   1) Higher startup_ms first (so slowest services start immediately)
 *   2) Lexicographically smaller service name
 */
static void sort_wave_services(const kira_dag_t *dag,
                               uint16_t         *indices,
                               uint16_t          count) {
    for (uint16_t i = 1U; i < count; i++) {
        uint16_t key = indices[i];
        uint16_t j   = i;
        while (j > 0U) {
            uint16_t prev = indices[j - 1U];
            const kira_dag_service_t *a = &dag->services[prev];
            const kira_dag_service_t *b = &dag->services[key];
            bool swap = false;
            if (b->startup_ms > a->startup_ms) {
                swap = true;
            } else if (b->startup_ms == a->startup_ms && strcmp(b->name, a->name) < 0) {
                swap = true;
            }
            if (!swap) {
                break;
            }
            indices[j] = prev;
            j--;
        }
        indices[j] = key;
    }
}

int kira_dag_plan(const kira_dag_t *dag, kira_dag_plan_t *out_plan) {
    if (!dag || !out_plan) {
        return KIRA_DAG_ERR_ARGS;
    }
    if (dag->service_count > KIRA_DAG_MAX_SERVICES) {
        return KIRA_DAG_ERR_ARGS;
    }

    memset(out_plan, 0, sizeof(*out_plan));

    uint16_t n = dag->service_count;
    if (n == 0U) {
        out_plan->speedup_factor = 1.0;
        return KIRA_DAG_OK;
    }

    /* Validate edges and build in-degree counts + reverse adjacency (dependents) */
    uint16_t in_degree[KIRA_DAG_MAX_SERVICES];
    uint16_t dependents[KIRA_DAG_MAX_SERVICES][KIRA_DAG_MAX_SERVICES];
    uint16_t dependent_count[KIRA_DAG_MAX_SERVICES];
    memset(in_degree, 0, sizeof(in_degree));
    memset(dependent_count, 0, sizeof(dependent_count));

    for (uint16_t u = 0U; u < n; u++) {
        const kira_dag_service_t *svc = &dag->services[u];
        if (svc->dep_count > KIRA_DAG_MAX_DEPS) {
            return KIRA_DAG_ERR_ARGS;
        }
        in_degree[u] = svc->dep_count;
        for (uint16_t k = 0U; k < svc->dep_count; k++) {
            uint16_t dep = svc->dep_indices[k];
            if (dep >= n) {
                return KIRA_DAG_ERR_NOT_FOUND;
            }
            if (dependent_count[dep] >= KIRA_DAG_MAX_SERVICES) {
                return KIRA_DAG_ERR_ARGS;
            }
            dependents[dep][dependent_count[dep]++] = u;
        }
    }

    /* Kahn's levelized topological sort -> parallel boot waves */
    uint16_t current_wave[KIRA_DAG_MAX_SERVICES];
    uint16_t next_wave[KIRA_DAG_MAX_SERVICES];
    uint16_t current_count = 0U;

    for (uint16_t u = 0U; u < n; u++) {
        if (in_degree[u] == 0U) {
            current_wave[current_count++] = u;
        }
    }

    uint16_t topo_count = 0U;
    uint16_t wave_idx   = 0U;

    while (current_count > 0U) {
        sort_wave_services(dag, current_wave, current_count);

        kira_dag_wave_t *wave = &out_plan->waves[wave_idx];
        wave->wave_index       = wave_idx;
        wave->count            = current_count;
        wave->wave_duration_ms = 0U;
        wave->wave_sum_ms      = 0U;

        uint16_t next_count = 0U;

        for (uint16_t i = 0U; i < current_count; i++) {
            uint16_t u = current_wave[i];
            wave->service_indices[i] = u;
            out_plan->topo_order[topo_count++] = u;
            out_plan->timings[u].service_index = u;
            out_plan->timings[u].wave_index    = wave_idx;

            uint32_t ms = dag->services[u].startup_ms;
            if (ms > wave->wave_duration_ms) {
                wave->wave_duration_ms = ms;
            }
            wave->wave_sum_ms = sat_add_u32(wave->wave_sum_ms, ms);

            for (uint16_t d = 0U; d < dependent_count[u]; d++) {
                uint16_t v = dependents[u][d];
                if (in_degree[v] > 0U) {
                    in_degree[v]--;
                    if (in_degree[v] == 0U) {
                        next_wave[next_count++] = v;
                    }
                }
            }
        }

        if (current_count > out_plan->max_parallelism) {
            out_plan->max_parallelism = current_count;
        }
        out_plan->wave_barrier_boot_ms = sat_add_u32(out_plan->wave_barrier_boot_ms,
                                                     wave->wave_duration_ms);
        out_plan->sequential_boot_ms   = sat_add_u32(out_plan->sequential_boot_ms,
                                                     wave->wave_sum_ms);

        wave_idx++;
        memcpy(current_wave, next_wave, (size_t)next_count * sizeof(uint16_t));
        current_count = next_count;
    }

    /* If not all services were placed, a dependency cycle exists */
    if (topo_count < n) {
        kira_dag_cycle_t cyc;
        memset(&cyc, 0, sizeof(cyc));
        (void)kira_dag_detect_cycle(dag, &cyc);
        memset(out_plan, 0, sizeof(*out_plan));
        out_plan->cycle = cyc;
        return KIRA_DAG_ERR_CYCLE;
    }

    out_plan->wave_count = wave_idx;
    out_plan->topo_count = topo_count;

    /* CPM Forward Pass: earliest start (ES) & earliest finish (EF) */
    uint32_t makespan = 0U;
    for (uint16_t i = 0U; i < topo_count; i++) {
        uint16_t u = out_plan->topo_order[i];
        const kira_dag_service_t *svc = &dag->services[u];

        uint32_t es = 0U;
        for (uint16_t k = 0U; k < svc->dep_count; k++) {
            uint16_t dep = svc->dep_indices[k];
            uint32_t dep_ef = out_plan->timings[dep].earliest_finish_ms;
            if (dep_ef > es) {
                es = dep_ef;
            }
        }
        uint32_t ef = sat_add_u32(es, svc->startup_ms);
        out_plan->timings[u].earliest_start_ms  = es;
        out_plan->timings[u].earliest_finish_ms = ef;

        if (ef > makespan) {
            makespan = ef;
        }
    }
    out_plan->critical_path_ms = makespan;

    /* CPM Backward Pass: latest finish (LF), latest start (LS), and slack */
    for (uint16_t i = topo_count; i > 0U; i--) {
        uint16_t u = out_plan->topo_order[i - 1U];
        const kira_dag_service_t *svc = &dag->services[u];

        uint32_t lf = makespan;
        if (dependent_count[u] > 0U) {
            lf = UINT32_MAX;
            for (uint16_t d = 0U; d < dependent_count[u]; d++) {
                uint16_t v = dependents[u][d];
                uint32_t v_ls = out_plan->timings[v].latest_start_ms;
                if (v_ls < lf) {
                    lf = v_ls;
                }
            }
        }

        uint32_t ls = (lf >= svc->startup_ms) ? (lf - svc->startup_ms) : 0U;
        uint32_t es = out_plan->timings[u].earliest_start_ms;
        uint32_t slack = (ls >= es) ? (ls - es) : 0U;

        out_plan->timings[u].latest_finish_ms = lf;
        out_plan->timings[u].latest_start_ms  = ls;
        out_plan->timings[u].slack_ms         = slack;
        out_plan->timings[u].is_critical      = (slack == 0U);
    }

    /* Reconstruct one deterministic critical path from a root to a makespan sink */
    uint16_t best_sink = out_plan->topo_order[0];
    bool     found_sink = false;
    for (uint16_t i = 0U; i < topo_count; i++) {
        uint16_t u = out_plan->topo_order[i];
        if (out_plan->timings[u].earliest_finish_ms == makespan) {
            if (!found_sink ||
                out_plan->timings[u].wave_index > out_plan->timings[best_sink].wave_index) {
                best_sink  = u;
                found_sink = true;
            }
        }
    }

    uint16_t rev_path[KIRA_DAG_MAX_SERVICES];
    uint16_t rev_len = 0U;
    uint16_t cur = best_sink;

    while (rev_len < n) {
        rev_path[rev_len++] = cur;
        const kira_dag_service_t *svc = &dag->services[cur];
        if (svc->dep_count == 0U) {
            break;
        }
        uint32_t target_ef = out_plan->timings[cur].earliest_start_ms;
        bool     found_pred = false;
        uint16_t best_pred  = 0U;

        for (uint16_t k = 0U; k < svc->dep_count; k++) {
            uint16_t dep = svc->dep_indices[k];
            if (out_plan->timings[dep].is_critical &&
                out_plan->timings[dep].earliest_finish_ms == target_ef) {
                if (!found_pred ||
                    out_plan->timings[dep].wave_index > out_plan->timings[best_pred].wave_index) {
                    best_pred  = dep;
                    found_pred = true;
                }
            }
        }
        if (!found_pred) {
            break;
        }
        cur = best_pred;
    }

    out_plan->critical_path_len = rev_len;
    for (uint16_t i = 0U; i < rev_len; i++) {
        out_plan->critical_path[i] = rev_path[rev_len - 1U - i];
    }

    if (out_plan->critical_path_ms > 0U) {
        out_plan->speedup_factor =
            (double)out_plan->sequential_boot_ms / (double)out_plan->critical_path_ms;
    } else {
        out_plan->speedup_factor = 1.0;
    }

    return KIRA_DAG_OK;
}

int kira_dag_simulate_workers(const kira_dag_t      *dag,
                              const kira_dag_plan_t *plan,
                              uint16_t               max_workers,
                              uint32_t              *out_boot_ms) {
    if (!dag || !plan || !out_boot_ms || max_workers == 0U) {
        return KIRA_DAG_ERR_ARGS;
    }
    uint16_t n = dag->service_count;
    if (n > KIRA_DAG_MAX_SERVICES) {
        return KIRA_DAG_ERR_ARGS;
    }
    if (n == 0U) {
        *out_boot_ms = 0U;
        return KIRA_DAG_OK;
    }
    if (plan->topo_count != n) {
        return KIRA_DAG_ERR_ARGS;
    }

    /* Validate dependency counts and indices before indexing state[] */
    for (uint16_t u = 0U; u < n; u++) {
        const kira_dag_service_t *svc = &dag->services[u];
        if (svc->dep_count > KIRA_DAG_MAX_DEPS) {
            return KIRA_DAG_ERR_ARGS;
        }
        for (uint16_t k = 0U; k < svc->dep_count; k++) {
            if (svc->dep_indices[k] >= n) {
                return KIRA_DAG_ERR_NOT_FOUND;
            }
        }
    }

    /* State: 0 = waiting, 1 = running, 2 = done */
    uint8_t  state[KIRA_DAG_MAX_SERVICES];
    uint32_t finish_time[KIRA_DAG_MAX_SERVICES];
    memset(state, 0, sizeof(state));
    memset(finish_time, 0, sizeof(finish_time));

    uint32_t now          = 0U;
    uint16_t done_count   = 0U;
    uint16_t running_cnt  = 0U;

    while (done_count < n) {
        /* Complete any running services that finish at `now` */
        for (uint16_t u = 0U; u < n; u++) {
            if (state[u] == 1U && finish_time[u] <= now) {
                state[u] = 2U;
                running_cnt--;
                done_count++;
            }
        }
        if (done_count >= n) {
            break;
        }

        /* Launch ready services while worker slots are available */
        bool launched_zero = true;
        while (launched_zero && done_count < n) {
            launched_zero = false;
            while (running_cnt < max_workers) {
                /* Pick ready service with smallest latest_start_ms, then largest startup_ms */
                bool     found = false;
                uint16_t best  = 0U;

                for (uint16_t u = 0U; u < n; u++) {
                    if (state[u] != 0U) {
                        continue;
                    }
                    const kira_dag_service_t *svc = &dag->services[u];
                    bool ready = true;
                    for (uint16_t k = 0U; k < svc->dep_count; k++) {
                        if (state[svc->dep_indices[k]] != 2U) {
                            ready = false;
                            break;
                        }
                    }
                    if (!ready) {
                        continue;
                    }
                    if (!found) {
                        best  = u;
                        found = true;
                    } else {
                        uint32_t best_ls = plan->timings[best].latest_start_ms;
                        uint32_t u_ls    = plan->timings[u].latest_start_ms;
                        if (u_ls < best_ls ||
                            (u_ls == best_ls &&
                             dag->services[u].startup_ms > dag->services[best].startup_ms)) {
                            best = u;
                        }
                    }
                }

                if (!found) {
                    break;
                }

                if (dag->services[best].startup_ms == 0U) {
                    state[best]       = 2U;
                    finish_time[best] = now;
                    done_count++;
                    launched_zero = true;
                } else {
                    state[best]       = 1U;
                    finish_time[best] = sat_add_u32(now, dag->services[best].startup_ms);
                    running_cnt++;
                }
            }
        }

        if (done_count >= n) {
            break;
        }

        /* Advance clock to earliest completion among running services */
        bool     have_next = false;
        uint32_t next_t    = UINT32_MAX;
        for (uint16_t u = 0U; u < n; u++) {
            if (state[u] == 1U && (!have_next || finish_time[u] < next_t)) {
                next_t    = finish_time[u];
                have_next = true;
            }
        }
        if (!have_next) {
            return KIRA_DAG_ERR_CYCLE;
        }
        now = next_t;
    }

    *out_boot_ms = now;
    return KIRA_DAG_OK;
}

int kira_dag_format_plan(const kira_dag_t      *dag,
                         const kira_dag_plan_t *plan,
                         char                  *buf,
                         size_t                 buf_size,
                         size_t                *out_len) {
    if (!dag || !plan || !buf || buf_size == 0U) {
        return KIRA_DAG_ERR_ARGS;
    }
    if (dag->service_count > KIRA_DAG_MAX_SERVICES ||
        plan->wave_count > KIRA_DAG_MAX_WAVES ||
        plan->critical_path_len > KIRA_DAG_MAX_SERVICES) {
        return KIRA_DAG_ERR_ARGS;
    }
    for (uint16_t w = 0U; w < plan->wave_count; w++) {
        const kira_dag_wave_t *wave = &plan->waves[w];
        if (wave->count > KIRA_DAG_MAX_SERVICES) {
            return KIRA_DAG_ERR_ARGS;
        }
        for (uint16_t i = 0U; i < wave->count; i++) {
            if (wave->service_indices[i] >= dag->service_count) {
                return KIRA_DAG_ERR_NOT_FOUND;
            }
        }
    }
    for (uint16_t i = 0U; i < plan->critical_path_len; i++) {
        if (plan->critical_path[i] >= dag->service_count) {
            return KIRA_DAG_ERR_NOT_FOUND;
        }
    }

    size_t pos = 0U;
    int n = snprintf(buf + pos, buf_size - pos,
                     "kira-init Boot Plan (%u services, %u waves)\n"
                     "  Critical-path boot : %u ms\n"
                     "  Wave-barrier boot  : %u ms\n"
                     "  Sequential boot    : %u ms (speedup %.2fx, max parallel %u)\n",
                     (unsigned)dag->service_count,
                     (unsigned)plan->wave_count,
                     (unsigned)plan->critical_path_ms,
                     (unsigned)plan->wave_barrier_boot_ms,
                     (unsigned)plan->sequential_boot_ms,
                     plan->speedup_factor,
                     (unsigned)plan->max_parallelism);
    if (n < 0 || (size_t)n >= buf_size - pos) {
        return KIRA_DAG_ERR_BUFSIZE;
    }
    pos += (size_t)n;

    for (uint16_t w = 0U; w < plan->wave_count; w++) {
        const kira_dag_wave_t *wave = &plan->waves[w];
        n = snprintf(buf + pos, buf_size - pos,
                     "  Wave %u (%u ms): ",
                     (unsigned)wave->wave_index,
                     (unsigned)wave->wave_duration_ms);
        if (n < 0 || (size_t)n >= buf_size - pos) {
            return KIRA_DAG_ERR_BUFSIZE;
        }
        pos += (size_t)n;

        for (uint16_t i = 0U; i < wave->count; i++) {
            uint16_t idx = wave->service_indices[i];
            const kira_dag_service_t *svc = &dag->services[idx];
            bool crit = plan->timings[idx].is_critical;
            n = snprintf(buf + pos, buf_size - pos, "%s%s(%ums%s)",
                         (i > 0U) ? ", " : "",
                         svc->name,
                         (unsigned)svc->startup_ms,
                         crit ? "*" : "");
            if (n < 0 || (size_t)n >= buf_size - pos) {
                return KIRA_DAG_ERR_BUFSIZE;
            }
            pos += (size_t)n;
        }

        n = snprintf(buf + pos, buf_size - pos, "\n");
        if (n < 0 || (size_t)n >= buf_size - pos) {
            return KIRA_DAG_ERR_BUFSIZE;
        }
        pos += (size_t)n;
    }

    if (plan->critical_path_len > 0U) {
        n = snprintf(buf + pos, buf_size - pos, "  Critical path      : ");
        if (n < 0 || (size_t)n >= buf_size - pos) {
            return KIRA_DAG_ERR_BUFSIZE;
        }
        pos += (size_t)n;

        for (uint16_t i = 0U; i < plan->critical_path_len; i++) {
            uint16_t idx = plan->critical_path[i];
            n = snprintf(buf + pos, buf_size - pos, "%s%s",
                         (i > 0U) ? " -> " : "",
                         dag->services[idx].name);
            if (n < 0 || (size_t)n >= buf_size - pos) {
                return KIRA_DAG_ERR_BUFSIZE;
            }
            pos += (size_t)n;
        }

        n = snprintf(buf + pos, buf_size - pos, "\n");
        if (n < 0 || (size_t)n >= buf_size - pos) {
            return KIRA_DAG_ERR_BUFSIZE;
        }
        pos += (size_t)n;
    }

    if (out_len) {
        *out_len = pos;
    }
    return KIRA_DAG_OK;
}

const char *kira_dag_strerror(int err) {
    switch (err) {
        case KIRA_DAG_OK:               return "ok";
        case KIRA_DAG_ERR_ARGS:         return "invalid argument";
        case KIRA_DAG_ERR_FULL:         return "capacity exceeded";
        case KIRA_DAG_ERR_DUP_SERVICE:  return "duplicate service";
        case KIRA_DAG_ERR_NOT_FOUND:    return "service not found";
        case KIRA_DAG_ERR_SELF_DEP:     return "self dependency";
        case KIRA_DAG_ERR_DUP_EDGE:     return "duplicate dependency edge";
        case KIRA_DAG_ERR_CYCLE:        return "dependency cycle detected";
        case KIRA_DAG_ERR_EMPTY:        return "empty graph";
        case KIRA_DAG_ERR_BUFSIZE:      return "buffer too small";
        default:                        return "unknown error";
    }
}
