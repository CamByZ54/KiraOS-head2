/*
 * KiraOS v3.0.0 - Vulkan Timeline Semaphore (VK_KHR_timeline_semaphore) &
 * Render-Graph Barrier Dependency Scheduler (VK_KHR_synchronization2)
 */

#include "kira_vk_sync2.h"
#include "kira_hugepage.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal helpers
 * ========================================================================= */

/*
 * Contract: copy_name
 *   requires:   dst != NULL, fallback != NULL.
 *   ensures:    dst is NUL-terminated and bounded by KIRA_VKSYNC_NAME_MAX.
 *   terminates: O(KIRA_VKSYNC_NAME_MAX).
 *   effects:    writes dst[0..KIRA_VKSYNC_NAME_MAX-1].
 */
static void copy_name(char dst[KIRA_VKSYNC_NAME_MAX], const char *src, const char *fallback) {
    const char *text = (src != NULL && src[0] != '\0') ? src : fallback;
    size_t len = strlen(text);
    if (len >= KIRA_VKSYNC_NAME_MAX) {
        len = KIRA_VKSYNC_NAME_MAX - 1u;
    }
    memcpy(dst, text, len);
    dst[len] = '\0';
}

/*
 * Contract: kira_vksync_stage_valid_for_queue
 *   requires:   none (fail-closed on unknown queue).
 *   ensures:    returns true iff all bits in stage_mask are valid for queue.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_vksync_stage_valid_for_queue(kira_vksync_queue_t queue,
                                       kira_vksync_stage2_t stage_mask) {
    const kira_vksync_stage2_t common_stages =
        KIRA_VKSYNC_STAGE2_TOP_OF_PIPE |
        KIRA_VKSYNC_STAGE2_BOTTOM_OF_PIPE |
        KIRA_VKSYNC_STAGE2_HOST |
        KIRA_VKSYNC_STAGE2_ALL_COMMANDS;

    const kira_vksync_stage2_t transfer_stages =
        common_stages |
        KIRA_VKSYNC_STAGE2_ALL_TRANSFER |
        KIRA_VKSYNC_STAGE2_COPY;

    const kira_vksync_stage2_t compute_stages =
        transfer_stages |
        KIRA_VKSYNC_STAGE2_DRAW_INDIRECT |
        KIRA_VKSYNC_STAGE2_COMPUTE_SHADER |
        KIRA_VKSYNC_STAGE2_CLEAR;

    const kira_vksync_stage2_t graphics_stages =
        compute_stages |
        KIRA_VKSYNC_STAGE2_VERTEX_INPUT |
        KIRA_VKSYNC_STAGE2_VERTEX_SHADER |
        KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER |
        KIRA_VKSYNC_STAGE2_EARLY_FRAGMENT_TESTS |
        KIRA_VKSYNC_STAGE2_LATE_FRAGMENT_TESTS |
        KIRA_VKSYNC_STAGE2_COLOR_ATTACHMENT_OUTPUT |
        KIRA_VKSYNC_STAGE2_ALL_GRAPHICS |
        KIRA_VKSYNC_STAGE2_RESOLVE |
        KIRA_VKSYNC_STAGE2_BLIT;

    switch (queue) {
        case KIRA_VKSYNC_QUEUE_GRAPHICS:
            return (stage_mask & ~graphics_stages) == 0ULL;
        case KIRA_VKSYNC_QUEUE_COMPUTE:
            return (stage_mask & ~compute_stages) == 0ULL;
        case KIRA_VKSYNC_QUEUE_TRANSFER:
            return (stage_mask & ~transfer_stages) == 0ULL;
        default:
            return false;
    }
}

/*
 * Contract: kira_vksync_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated status string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vksync_status_str(kira_vksync_status_t status) {
    switch (status) {
        case KIRA_VKSYNC_OK:                   return "OK";
        case KIRA_VKSYNC_ERR_INVALID_ARG:      return "ERR_INVALID_ARG";
        case KIRA_VKSYNC_ERR_NOT_FOUND:        return "ERR_NOT_FOUND";
        case KIRA_VKSYNC_ERR_CAPACITY:         return "ERR_CAPACITY";
        case KIRA_VKSYNC_ERR_NON_MONOTONIC:    return "ERR_NON_MONOTONIC";
        case KIRA_VKSYNC_ERR_CYCLE_DEADLOCK:   return "ERR_CYCLE_DEADLOCK";
        case KIRA_VKSYNC_ERR_UNSATISFIED_WAIT: return "ERR_UNSATISFIED_WAIT";
        case KIRA_VKSYNC_ERR_INVALID_STAGE:    return "ERR_INVALID_STAGE";
        default:                               return "ERR_UNKNOWN";
    }
}

/*
 * Contract: kira_vksync_queue_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated queue name.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vksync_queue_name(kira_vksync_queue_t queue) {
    switch (queue) {
        case KIRA_VKSYNC_QUEUE_GRAPHICS: return "GRAPHICS";
        case KIRA_VKSYNC_QUEUE_COMPUTE:  return "COMPUTE";
        case KIRA_VKSYNC_QUEUE_TRANSFER: return "TRANSFER";
        default:                         return "UNKNOWN";
    }
}

/*
 * Contract: kira_vksync_hazard_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated hazard name.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vksync_hazard_name(kira_vksync_hazard_t hazard) {
    switch (hazard) {
        case KIRA_VKSYNC_HAZARD_NONE:   return "NONE";
        case KIRA_VKSYNC_HAZARD_RAW:    return "RAW";
        case KIRA_VKSYNC_HAZARD_WAR:    return "WAR";
        case KIRA_VKSYNC_HAZARD_WAW:    return "WAW";
        case KIRA_VKSYNC_HAZARD_LAYOUT: return "LAYOUT";
        default:                        return "UNKNOWN";
    }
}

/* =========================================================================
 * Part 1: Monotonic 64-bit Timeline Semaphore Pool
 * ========================================================================= */

/*
 * Contract: kira_vksync_sem_pool_init
 *   requires:   pool may be NULL (no-op) or valid writable storage.
 *   ensures:    all slots cleared and active_count == 0 when pool != NULL.
 *   terminates: O(KIRA_VKSYNC_MAX_SEMAPHORES).
 *   effects:    zeroes *pool.
 */
void kira_vksync_sem_pool_init(kira_vksync_sem_pool_t *pool) {
    if (pool == NULL) {
        return;
    }
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_vksync_sem_create
 *   requires:   pool != NULL, out_sem_id != NULL.
 *   ensures:    allocates an inactive slot < KIRA_VKSYNC_MAX_SEMAPHORES or
 *               fails closed with ERR_INVALID_ARG / ERR_CAPACITY.
 *   terminates: bounded by KIRA_VKSYNC_MAX_SEMAPHORES.
 *   effects:    updates pool->slots[*out_sem_id], pool->active_count, *out_sem_id.
 */
kira_vksync_status_t kira_vksync_sem_create(kira_vksync_sem_pool_t *pool,
                                            uint64_t initial_value,
                                            const char *name,
                                            uint32_t *out_sem_id) {
    if (pool == NULL || out_sem_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    for (uint32_t i = 0; i < KIRA_VKSYNC_MAX_SEMAPHORES; ++i) {
        if (!pool->slots[i].active) {
            kira_vksync_sem_t *sem = &pool->slots[i];
            sem->active = true;
            sem->id = i;
            sem->value = initial_value;
            sem->signal_count = 0u;
            copy_name(sem->name, name, "timeline_sem");
            pool->active_count++;
            *out_sem_id = i;
            return KIRA_VKSYNC_OK;
        }
    }
    return KIRA_VKSYNC_ERR_CAPACITY;
}

/*
 * Contract: kira_vksync_sem_destroy
 *   requires:   pool != NULL, sem_id < KIRA_VKSYNC_MAX_SEMAPHORES and active.
 *   ensures:    slot is zeroed and active_count decremented, or fails closed.
 *   terminates: O(1).
 *   effects:    zeroes pool->slots[sem_id] and decrements pool->active_count.
 */
kira_vksync_status_t kira_vksync_sem_destroy(kira_vksync_sem_pool_t *pool,
                                             uint32_t sem_id) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    memset(&pool->slots[sem_id], 0, sizeof(pool->slots[sem_id]));
    if (pool->active_count > 0u) {
        pool->active_count--;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_signal
 *   requires:   pool != NULL, sem_id active, value > current sem->value.
 *   ensures:    strictly monotonic advance of sem->value; rejects regressions
 *               or duplicate values with ERR_NON_MONOTONIC.
 *   terminates: O(1).
 *   effects:    updates pool->slots[sem_id].value and signal_count on OK.
 */
kira_vksync_status_t kira_vksync_sem_signal(kira_vksync_sem_pool_t *pool,
                                            uint32_t sem_id,
                                            uint64_t value) {
    if (pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }

    kira_vksync_sem_t *sem = &pool->slots[sem_id];
    /* VK_KHR_timeline_semaphore requires strictly monotonically increasing signals */
    if (value <= sem->value) {
        return KIRA_VKSYNC_ERR_NON_MONOTONIC;
    }
    sem->value = value;
    if (sem->signal_count < UINT64_MAX) {
        sem->signal_count++;
    }
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_query
 *   requires:   pool != NULL, out_value != NULL, sem_id active.
 *   ensures:    *out_value receives current timeline value, or fails closed.
 *   terminates: O(1).
 *   effects:    writes *out_value on OK.
 */
kira_vksync_status_t kira_vksync_sem_query(const kira_vksync_sem_pool_t *pool,
                                           uint32_t sem_id,
                                           uint64_t *out_value) {
    if (pool == NULL || out_value == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    *out_value = pool->slots[sem_id].value;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_sem_is_signaled
 *   requires:   pool != NULL, sem_id < KIRA_VKSYNC_MAX_SEMAPHORES, slot active.
 *   ensures:    returns true iff slot is valid, active, and value >= wait_value;
 *               fails closed (returns false) on invalid pool or sem_id.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_vksync_sem_is_signaled(const kira_vksync_sem_pool_t *pool,
                                 uint32_t sem_id,
                                 uint64_t wait_value) {
    if (pool == NULL || sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES) {
        return false;
    }
    if (!pool->slots[sem_id].active) {
        return false;
    }
    return pool->slots[sem_id].value >= wait_value;
}

/*
 * Contract: kira_vksync_sem_wait_all
 *   requires:   pool != NULL; if count > 0, sem_ids != NULL and wait_values != NULL.
 *   ensures:    returns true iff all count waits are satisfied; fails closed
 *               (false) on NULL args or any unsatisfied/invalid semaphore.
 *   terminates: bounded by count.
 *   effects:    none (pure).
 */
bool kira_vksync_sem_wait_all(const kira_vksync_sem_pool_t *pool,
                              const uint32_t *sem_ids,
                              const uint64_t *wait_values,
                              size_t count) {
    if (pool == NULL) {
        return false;
    }
    if (count == 0u) {
        return true;
    }
    if (sem_ids == NULL || wait_values == NULL) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!kira_vksync_sem_is_signaled(pool, sem_ids[i], wait_values[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_vksync_sem_wait_any
 *   requires:   pool != NULL, count > 0, sem_ids != NULL, wait_values != NULL.
 *   ensures:    returns true iff at least one wait is valid, active, and signaled;
 *               fails closed (false) on invalid arguments or zero waits.
 *   terminates: bounded by count.
 *   effects:    none (pure).
 */
bool kira_vksync_sem_wait_any(const kira_vksync_sem_pool_t *pool,
                              const uint32_t *sem_ids,
                              const uint64_t *wait_values,
                              size_t count) {
    if (pool == NULL || count == 0u || sem_ids == NULL || wait_values == NULL) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (kira_vksync_sem_is_signaled(pool, sem_ids[i], wait_values[i])) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_vksync_drm_point_validate
 *   requires:   pool != NULL, pt != NULL, pool->active_count <= KIRA_VKSYNC_MAX_SEMAPHORES.
 *   ensures:    fail-closed DMA-BUF/DRM syncobj bounds & timeline validation:
 *               rejects zero syncobj_handle, unknown flags, WAIT_AVAIL on signal,
 *               out-of-range/inactive sem_id, non-zero binary point, zero
 *               timeline signal point, and non-monotonic timeline signals.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_vksync_status_t kira_vksync_drm_point_validate(
    const kira_vksync_sem_pool_t *pool,
    const kira_vksync_drm_point_t *pt) {
    if (pool == NULL || pt == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pool->active_count > KIRA_VKSYNC_MAX_SEMAPHORES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pt->syncobj_handle == 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((pt->flags & ~KIRA_VKSYNC_DRM_POINT_FLAG_VALID_MASK) != 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pt->is_signal && (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_WAIT_AVAIL) != 0u) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pt->sem_id >= KIRA_VKSYNC_MAX_SEMAPHORES || !pool->slots[pt->sem_id].active) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }

    const bool is_binary = (pt->flags & KIRA_VKSYNC_DRM_POINT_FLAG_BINARY) != 0u;
    if (is_binary) {
        if (pt->point != 0u) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        return KIRA_VKSYNC_OK;
    }

    if (pt->is_signal) {
        if (pt->point == 0u) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        const uint64_t current_value = pool->slots[pt->sem_id].value;
        if (pt->point <= current_value) {
            return KIRA_VKSYNC_ERR_NON_MONOTONIC;
        }
    }

    return KIRA_VKSYNC_OK;
}

/* =========================================================================
 * Part 2: Render-Graph Construction API
 * ========================================================================= */

/*
 * Contract: kira_vksync_graph_init
 *   requires:   graph may be NULL (no-op) or valid caller-provided storage.
 *   ensures:    zero-initializes *graph when graph != NULL.
 *   terminates: O(sizeof(*graph)).
 *   effects:    zeroes *graph.
 */
void kira_vksync_graph_init(kira_vksync_graph_t *graph) {
    if (graph == NULL) {
        return;
    }
    memset(graph, 0, sizeof(*graph));
}

/*
 * Contract: kira_vksync_graph_add_resource
 *   requires:   graph != NULL, out_res_id != NULL, valid type/queue/layout.
 *   ensures:    registers resource within KIRA_VKSYNC_MAX_RESOURCES or fails closed.
 *   terminates: O(1).
 *   effects:    appends to graph->resources and writes *out_res_id on OK.
 */
kira_vksync_status_t kira_vksync_graph_add_resource(
    kira_vksync_graph_t *graph,
    const char *name,
    kira_vksync_res_type_t type,
    kira_vksync_layout_t initial_layout,
    kira_vksync_queue_t initial_queue,
    uint32_t *out_res_id) {
    if (graph == NULL || out_res_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (type != KIRA_VKSYNC_RES_BUFFER && type != KIRA_VKSYNC_RES_IMAGE) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (type == KIRA_VKSYNC_RES_IMAGE &&
        (uint32_t)initial_layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((uint32_t)initial_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->resource_count >= KIRA_VKSYNC_MAX_RESOURCES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    uint32_t id = graph->resource_count++;
    kira_vksync_resource_t *res = &graph->resources[id];
    res->id = id;
    res->type = type;
    res->initial_layout = (type == KIRA_VKSYNC_RES_IMAGE)
                              ? initial_layout
                              : KIRA_VKSYNC_LAYOUT_UNDEFINED;
    res->initial_queue = initial_queue;
    copy_name(res->name, name, "resource");

    *out_res_id = id;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_add_pass
 *   requires:   graph != NULL, out_pass_id != NULL, queue < KIRA_VKSYNC_QUEUE_COUNT.
 *   ensures:    registers pass within KIRA_VKSYNC_MAX_PASSES or fails closed.
 *   terminates: O(1).
 *   effects:    appends to graph->passes and writes *out_pass_id on OK.
 */
kira_vksync_status_t kira_vksync_graph_add_pass(
    kira_vksync_graph_t *graph,
    const char *name,
    kira_vksync_queue_t queue,
    uint32_t *out_pass_id) {
    if (graph == NULL || out_pass_id == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if ((uint32_t)queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->pass_count >= KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    uint32_t id = graph->pass_count++;
    kira_vksync_pass_t *pass = &graph->passes[id];
    memset(pass, 0, sizeof(*pass));
    pass->id = id;
    pass->queue = queue;
    copy_name(pass->name, name, "pass");

    *out_pass_id = id;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_pass_use_resource
 *   requires:   graph != NULL, valid pass_id and resource_id, valid usage/stage/layout.
 *   ensures:    appends resource usage to pass or fails closed on invalid stage/bounds.
 *   terminates: O(1).
 *   effects:    updates graph->passes[pass_id].uses.
 */
kira_vksync_status_t kira_vksync_graph_pass_use_resource(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t resource_id,
    kira_vksync_usage_t usage,
    kira_vksync_stage2_t stage_mask,
    kira_vksync_access2_t access_mask,
    kira_vksync_layout_t layout) {
    if (graph == NULL ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        graph->resource_count > KIRA_VKSYNC_MAX_RESOURCES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pass_id >= graph->pass_count || resource_id >= graph->resource_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (usage != KIRA_VKSYNC_USAGE_READ &&
        usage != KIRA_VKSYNC_USAGE_WRITE &&
        usage != KIRA_VKSYNC_USAGE_READ_WRITE) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->resources[resource_id].type == KIRA_VKSYNC_RES_IMAGE &&
        (uint32_t)layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    kira_vksync_pass_t *pass = &graph->passes[pass_id];
    if (!kira_vksync_stage_valid_for_queue(pass->queue, stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (pass->use_count >= KIRA_VKSYNC_MAX_USAGES_PER_PASS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    kira_vksync_res_use_t *use = &pass->uses[pass->use_count++];
    use->resource_id = resource_id;
    use->usage = usage;
    use->stage_mask = stage_mask;
    use->access_mask = access_mask;
    use->layout = (graph->resources[resource_id].type == KIRA_VKSYNC_RES_IMAGE)
                      ? layout
                      : KIRA_VKSYNC_LAYOUT_UNDEFINED;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_add_dependency
 *   requires:   graph != NULL, src_pass_id < pass_count, dst_pass_id < pass_count.
 *   ensures:    records explicit pass dependency or fails closed on bounds/capacity.
 *   terminates: O(1).
 *   effects:    appends to graph->explicit_deps.
 */
kira_vksync_status_t kira_vksync_graph_add_dependency(
    kira_vksync_graph_t *graph,
    uint32_t src_pass_id,
    uint32_t dst_pass_id) {
    if (graph == NULL || graph->pass_count > KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (src_pass_id >= graph->pass_count || dst_pass_id >= graph->pass_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    if (graph->explicit_dep_count >= KIRA_VKSYNC_MAX_EXPLICIT_DEPS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    graph->explicit_deps[graph->explicit_dep_count].src_pass = src_pass_id;
    graph->explicit_deps[graph->explicit_dep_count].dst_pass = dst_pass_id;
    graph->explicit_dep_count++;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_pass_wait_sem
 *   requires:   graph != NULL, sem_id != KIRA_VKSYNC_INVALID_ID, valid pass_id/stage.
 *   ensures:    records timeline semaphore wait op or fails closed.
 *   terminates: O(1).
 *   effects:    appends to graph->passes[pass_id].waits.
 */
kira_vksync_status_t kira_vksync_graph_pass_wait_sem(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t sem_id,
    uint64_t wait_value,
    kira_vksync_stage2_t stage_mask) {
    if (graph == NULL ||
        sem_id == KIRA_VKSYNC_INVALID_ID ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pass_id >= graph->pass_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_pass_t *pass = &graph->passes[pass_id];
    if (!kira_vksync_stage_valid_for_queue(pass->queue, stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (pass->wait_count >= KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_vksync_sem_op_t *op = &pass->waits[pass->wait_count++];
    op->sem_id = sem_id;
    op->value = wait_value;
    op->stage_mask = stage_mask;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_pass_signal_sem
 *   requires:   graph != NULL, sem_id != KIRA_VKSYNC_INVALID_ID, valid pass_id/stage.
 *   ensures:    records timeline semaphore signal op or fails closed.
 *   terminates: O(1).
 *   effects:    appends to graph->passes[pass_id].signals.
 */
kira_vksync_status_t kira_vksync_graph_pass_signal_sem(
    kira_vksync_graph_t *graph,
    uint32_t pass_id,
    uint32_t sem_id,
    uint64_t signal_value,
    kira_vksync_stage2_t stage_mask) {
    if (graph == NULL ||
        sem_id == KIRA_VKSYNC_INVALID_ID ||
        graph->pass_count > KIRA_VKSYNC_MAX_PASSES) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (pass_id >= graph->pass_count) {
        return KIRA_VKSYNC_ERR_NOT_FOUND;
    }
    kira_vksync_pass_t *pass = &graph->passes[pass_id];
    if (!kira_vksync_stage_valid_for_queue(pass->queue, stage_mask)) {
        return KIRA_VKSYNC_ERR_INVALID_STAGE;
    }
    if (pass->signal_count >= KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    kira_vksync_sem_op_t *op = &pass->signals[pass->signal_count++];
    op->sem_id = sem_id;
    op->value = signal_value;
    op->stage_mask = stage_mask;
    return KIRA_VKSYNC_OK;
}

/* =========================================================================
 * Part 3: Render-Graph Compiler (Hazard Analysis, Cycle Detection,
 *         Topological Sort, Minimal Barrier Coalescing & Cross-Queue Sync)
 * ========================================================================= */

typedef struct {
    bool has_writer;
    uint32_t last_writer_pass;
    kira_vksync_stage2_t last_writer_stage;
    kira_vksync_access2_t last_writer_access;

    kira_vksync_layout_t current_layout;
    kira_vksync_queue_t current_queue;

    uint32_t reader_count;
    uint32_t reader_passes[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_stage2_t reader_stages[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_access2_t reader_accesses[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_queue_t reader_queues[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_layout_t reader_layouts[KIRA_VKSYNC_MAX_PASSES];
} res_tracker_t;

/*
 * Contract: hazard_priority
 *   requires:   none.
 *   ensures:    returns deterministic priority rank in [0, 4].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int hazard_priority(kira_vksync_hazard_t h) {
    switch (h) {
        case KIRA_VKSYNC_HAZARD_RAW:    return 4;
        case KIRA_VKSYNC_HAZARD_WAW:    return 3;
        case KIRA_VKSYNC_HAZARD_LAYOUT: return 2;
        case KIRA_VKSYNC_HAZARD_WAR:    return 1;
        default:                        return 0;
    }
}

/*
 * Contract: emit_or_coalesce_barrier
 *   requires:   sched != NULL, cand != NULL, sched->barrier_count <= KIRA_VKSYNC_MAX_BARRIERS.
 *   ensures:    coalesces matching barrier or appends within KIRA_VKSYNC_MAX_BARRIERS.
 *   terminates: bounded by KIRA_VKSYNC_MAX_BARRIERS.
 *   effects:    updates sched->barriers, sched->barrier_count, or sched->coalesced_count.
 */
static kira_vksync_status_t emit_or_coalesce_barrier(
    kira_vksync_schedule_t *sched,
    const kira_vksync_barrier2_t *cand) {
    if (sched == NULL || cand == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (sched->barrier_count > KIRA_VKSYNC_MAX_BARRIERS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    /*
     * Coalesce barriers targeting the same (dst_pass, resource_id, layouts, queues)
     * by OR-ing stage and access bitmasks to keep emitted sync2 barriers minimal.
     */
    for (uint32_t i = 0; i < sched->barrier_count; ++i) {
        kira_vksync_barrier2_t *b = &sched->barriers[i];
        if (b->dst_pass == cand->dst_pass &&
            b->resource_id == cand->resource_id &&
            b->old_layout == cand->old_layout &&
            b->new_layout == cand->new_layout &&
            b->src_queue == cand->src_queue &&
            b->dst_queue == cand->dst_queue) {
            b->src_stage_mask |= cand->src_stage_mask;
            b->src_access_mask |= cand->src_access_mask;
            b->dst_stage_mask |= cand->dst_stage_mask;
            b->dst_access_mask |= cand->dst_access_mask;
            if (hazard_priority(cand->hazard) > hazard_priority(b->hazard)) {
                b->hazard = cand->hazard;
            }
            sched->coalesced_count++;
            return KIRA_VKSYNC_OK;
        }
    }

    if (sched->barrier_count >= KIRA_VKSYNC_MAX_BARRIERS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    sched->barriers[sched->barrier_count++] = *cand;
    return KIRA_VKSYNC_OK;
}

/*
 * Contract: add_edge
 *   requires:   adj, edge_src_stage, edge_dst_stage != NULL; src, dst < KIRA_VKSYNC_MAX_PASSES.
 *   ensures:    records directed edge src -> dst and accumulates stage masks; ignores OOB.
 *   terminates: O(1).
 *   effects:    updates adj[src][dst], edge_src_stage[src][dst], edge_dst_stage[src][dst].
 */
static void add_edge(bool adj[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
                     kira_vksync_stage2_t edge_src_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
                     kira_vksync_stage2_t edge_dst_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
                     uint32_t src,
                     uint32_t dst,
                     kira_vksync_stage2_t src_stage,
                     kira_vksync_stage2_t dst_stage) {
    if (src >= KIRA_VKSYNC_MAX_PASSES || dst >= KIRA_VKSYNC_MAX_PASSES) {
        return;
    }
    adj[src][dst] = true;
    edge_src_stage[src][dst] |= src_stage;
    edge_dst_stage[src][dst] |= dst_stage;
}

/*
 * Contract: kahn_topo_sort
 *   requires:   n <= KIRA_VKSYNC_MAX_PASSES; adj, out_order, out_rank,
 *               out_cycle_passes, out_cycle_count != NULL.
 *   ensures:    produces valid topological permutation in out_order[0..n-1] and
 *               ranks in out_rank[0..n-1], or fails closed with ERR_CYCLE_DEADLOCK
 *               populating out_cycle_passes[0..*out_cycle_count-1].
 *   terminates: O(n^2) bounded by KIRA_VKSYNC_MAX_PASSES^2.
 *   effects:    writes out_order, out_rank, out_cycle_passes, *out_cycle_count.
 */
static kira_vksync_status_t kahn_topo_sort(
    uint32_t n,
    bool adj[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES],
    uint32_t out_order[KIRA_VKSYNC_MAX_PASSES],
    uint32_t out_rank[KIRA_VKSYNC_MAX_PASSES],
    uint32_t out_cycle_passes[KIRA_VKSYNC_MAX_PASSES],
    uint32_t *out_cycle_count) {
    if (n > KIRA_VKSYNC_MAX_PASSES ||
        adj == NULL ||
        out_order == NULL ||
        out_rank == NULL ||
        out_cycle_passes == NULL ||
        out_cycle_count == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    uint32_t in_deg[KIRA_VKSYNC_MAX_PASSES];
    bool visited[KIRA_VKSYNC_MAX_PASSES];
    memset(in_deg, 0, sizeof(in_deg));
    memset(visited, 0, sizeof(visited));
    memset(out_rank, 0, sizeof(uint32_t) * KIRA_VKSYNC_MAX_PASSES);

    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t v = 0; v < n; ++v) {
            if (adj[u][v]) {
                in_deg[v]++;
            }
        }
    }

    uint32_t ordered_count = 0u;
    while (ordered_count < n) {
        uint32_t next_pass = KIRA_VKSYNC_INVALID_ID;
        for (uint32_t p = 0; p < n; ++p) {
            if (!visited[p] && in_deg[p] == 0u) {
                next_pass = p;
                break;
            }
        }

        if (next_pass == KIRA_VKSYNC_INVALID_ID) {
            /* Cycle deadlock detected: record all blocked/cyclic passes */
            *out_cycle_count = 0u;
            for (uint32_t p = 0; p < n; ++p) {
                if (!visited[p]) {
                    out_cycle_passes[(*out_cycle_count)++] = p;
                }
            }
            return KIRA_VKSYNC_ERR_CYCLE_DEADLOCK;
        }

        visited[next_pass] = true;
        out_rank[next_pass] = ordered_count;
        out_order[ordered_count++] = next_pass;

        for (uint32_t v = 0; v < n; ++v) {
            if (adj[next_pass][v] && in_deg[v] > 0u) {
                in_deg[v]--;
            }
        }
    }

    return KIRA_VKSYNC_OK;
}

/*
 * Contract: kira_vksync_graph_compile
 *   requires:   graph != NULL, out_schedule != NULL; sem_pool optional (NULL allowed).
 *   ensures:    fail-closed validation of all pass stages, resource bounds,
 *               timeline semaphore waits/monotonicity, and DAG acyclicity;
 *               allocates large compile workspace via kira_huge_alloc (< 64 KiB stack).
 *   terminates: bounded by KIRA_VKSYNC_MAX_PASSES^2 and KIRA_VKSYNC_MAX_BARRIERS.
 *   effects:    writes *out_schedule; may create cross-queue semaphores in *sem_pool.
 */
kira_vksync_status_t kira_vksync_graph_compile(
    const kira_vksync_graph_t *graph,
    kira_vksync_sem_pool_t *sem_pool,
    kira_vksync_schedule_t *out_schedule) {
    if (graph == NULL || out_schedule == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    memset(out_schedule, 0, sizeof(*out_schedule));
    for (uint32_t q = 0; q < KIRA_VKSYNC_QUEUE_COUNT; ++q) {
        out_schedule->queue_sem_ids[q] = KIRA_VKSYNC_INVALID_ID;
    }

    if (graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        graph->resource_count > KIRA_VKSYNC_MAX_RESOURCES ||
        graph->explicit_dep_count > KIRA_VKSYNC_MAX_EXPLICIT_DEPS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }

    const uint32_t n = graph->pass_count;
    for (uint32_t r = 0; r < graph->resource_count; ++r) {
        const kira_vksync_resource_t *res = &graph->resources[r];
        if (res->type != KIRA_VKSYNC_RES_BUFFER && res->type != KIRA_VKSYNC_RES_IMAGE) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (res->type == KIRA_VKSYNC_RES_IMAGE &&
            (uint32_t)res->initial_layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if ((uint32_t)res->initial_queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
    }
    for (uint32_t p = 0; p < n; ++p) {
        const kira_vksync_pass_t *pass = &graph->passes[p];
        if ((uint32_t)pass->queue >= (uint32_t)KIRA_VKSYNC_QUEUE_COUNT) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        if (pass->use_count > KIRA_VKSYNC_MAX_USAGES_PER_PASS ||
            pass->wait_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS ||
            pass->signal_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }
        for (uint32_t u = 0; u < pass->use_count; ++u) {
            const kira_vksync_res_use_t *use = &pass->uses[u];
            if (use->resource_id >= graph->resource_count) {
                return KIRA_VKSYNC_ERR_NOT_FOUND;
            }
            if (use->usage != KIRA_VKSYNC_USAGE_READ &&
                use->usage != KIRA_VKSYNC_USAGE_WRITE &&
                use->usage != KIRA_VKSYNC_USAGE_READ_WRITE) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!kira_vksync_stage_valid_for_queue(pass->queue, use->stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
            if (graph->resources[use->resource_id].type == KIRA_VKSYNC_RES_IMAGE &&
                (uint32_t)use->layout > (uint32_t)KIRA_VKSYNC_LAYOUT_PRESENT_SRC) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
        }
        for (uint32_t wi = 0; wi < pass->wait_count; ++wi) {
            if (pass->waits[wi].sem_id == KIRA_VKSYNC_INVALID_ID) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!kira_vksync_stage_valid_for_queue(pass->queue, pass->waits[wi].stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
        }
        for (uint32_t si = 0; si < pass->signal_count; ++si) {
            if (pass->signals[si].sem_id == KIRA_VKSYNC_INVALID_ID) {
                return KIRA_VKSYNC_ERR_INVALID_ARG;
            }
            if (!kira_vksync_stage_valid_for_queue(pass->queue, pass->signals[si].stage_mask)) {
                return KIRA_VKSYNC_ERR_INVALID_STAGE;
            }
        }
    }
    for (uint32_t i = 0; i < graph->explicit_dep_count; ++i) {
        if (graph->explicit_deps[i].src_pass >= n ||
            graph->explicit_deps[i].dst_pass >= n) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
    }

    if (n == 0u) {
        return KIRA_VKSYNC_OK;
    }

    typedef struct {
        uint32_t sem_id;
        uint64_t value;
    } sem_sim_entry_t;
    typedef struct {
        bool adj[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES];
        kira_vksync_stage2_t edge_src_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES];
        kira_vksync_stage2_t edge_dst_stage[KIRA_VKSYNC_MAX_PASSES][KIRA_VKSYNC_MAX_PASSES];
        res_tracker_t trackers[KIRA_VKSYNC_MAX_RESOURCES];
        sem_sim_entry_t sim_sems[KIRA_VKSYNC_MAX_PASSES * KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS];
    } vksync_compile_ws_t;

    kira_huge_buf_t ws_buf;
    if (!kira_huge_alloc(sizeof(vksync_compile_ws_t), true, &ws_buf)) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    vksync_compile_ws_t *ws = (vksync_compile_ws_t *)ws_buf.ptr;
    #define adj (ws->adj)
    #define edge_src_stage (ws->edge_src_stage)
    #define edge_dst_stage (ws->edge_dst_stage)
    #define trackers (ws->trackers)
    #define sim_sems (ws->sim_sems)
    kira_vksync_status_t ws_ret_st = KIRA_VKSYNC_OK;

    /*
     * Phase 1: Explicit pass-to-pass dependencies.
     * Collect explicit & semaphore ordering constraints BEFORE resource hazard
     * tracking so reverse-registered DAGs (e.g. explicit pass[1] -> pass[0]
     * touching the same resource) orient hazard edges along the declared DAG
     * order rather than raw registration index order.
     */
    for (uint32_t i = 0; i < graph->explicit_dep_count; ++i) {
        const uint32_t src = graph->explicit_deps[i].src_pass;
        const uint32_t dst = graph->explicit_deps[i].dst_pass;
        add_edge(adj, edge_src_stage, edge_dst_stage,
                 src, dst,
                 KIRA_VKSYNC_STAGE2_ALL_COMMANDS,
                 KIRA_VKSYNC_STAGE2_ALL_COMMANDS);
    }

    /* Phase 2: Explicit timeline semaphore wait -> producer signal edges */
    for (uint32_t dst = 0; dst < n; ++dst) {
        const kira_vksync_pass_t *dst_pass = &graph->passes[dst];
        for (uint32_t wi = 0; wi < dst_pass->wait_count; ++wi) {
            const kira_vksync_sem_op_t *w = &dst_pass->waits[wi];

            bool already_signaled = false;
            if (sem_pool != NULL) {
                uint64_t cur_val = 0u;
                kira_vksync_status_t qst = kira_vksync_sem_query(sem_pool, w->sem_id, &cur_val);
                if (qst != KIRA_VKSYNC_OK) {
                    { ws_ret_st = qst; goto compile_out; }
                }
                if (cur_val >= w->value) {
                    already_signaled = true;
                }
            }

            if (already_signaled) {
                continue;
            }

            /* Find earliest producer pass signaling sem_id to >= w->value */
            uint32_t best_src = KIRA_VKSYNC_INVALID_ID;
            uint64_t best_val = UINT64_MAX;
            kira_vksync_stage2_t best_src_stage = KIRA_VKSYNC_STAGE2_ALL_COMMANDS;

            for (uint32_t src = 0; src < n; ++src) {
                const kira_vksync_pass_t *src_pass = &graph->passes[src];
                for (uint32_t si = 0; si < src_pass->signal_count; ++si) {
                    const kira_vksync_sem_op_t *s = &src_pass->signals[si];
                    if (s->sem_id == w->sem_id && s->value >= w->value) {
                        if (best_src == KIRA_VKSYNC_INVALID_ID || s->value < best_val) {
                            best_src = src;
                            best_val = s->value;
                            best_src_stage = s->stage_mask;
                        }
                    }
                }
            }

            if (best_src == KIRA_VKSYNC_INVALID_ID) {
                { ws_ret_st = KIRA_VKSYNC_ERR_UNSATISFIED_WAIT; goto compile_out; }
            }

            add_edge(adj, edge_src_stage, edge_dst_stage,
                     best_src, dst, best_src_stage, w->stage_mask);
        }
    }

    /*
     * Phase 3: Preliminary Kahn's topological sort over explicit & semaphore
     * dependencies. Detects genuine explicit/semaphore cycles immediately and
     * establishes a dependency-respecting evaluation order (breaking ties by
     * lowest pass index) for resource hazard tracking.
     */
    uint32_t eval_order[KIRA_VKSYNC_MAX_PASSES];
    uint32_t eval_rank[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_status_t pre_st = kahn_topo_sort(
        n, adj, eval_order, eval_rank,
        out_schedule->cycle_passes, &out_schedule->cycle_pass_count);
    if (pre_st != KIRA_VKSYNC_OK) {
        { ws_ret_st = pre_st; goto compile_out; }
    }

    /* Initialize per-resource hazard trackers (zeroed in ws) */
    for (uint32_t r = 0; r < graph->resource_count; ++r) {
        trackers[r].current_layout = graph->resources[r].initial_layout;
        trackers[r].current_queue = graph->resources[r].initial_queue;
    }

    /* Phase 4: Resource hazard tracking (RAW, WAR, WAW, layout transitions) in eval_order */
    for (uint32_t ord = 0; ord < n; ++ord) {
        const uint32_t p = eval_order[ord];
        const kira_vksync_pass_t *pass = &graph->passes[p];
        for (uint32_t u_idx = 0; u_idx < pass->use_count; ++u_idx) {
            const kira_vksync_res_use_t *use = &pass->uses[u_idx];
            const kira_vksync_resource_t *res = &graph->resources[use->resource_id];
            res_tracker_t *tr = &trackers[use->resource_id];

            const bool is_read = (use->usage == KIRA_VKSYNC_USAGE_READ ||
                                  use->usage == KIRA_VKSYNC_USAGE_READ_WRITE);
            const bool is_write = (use->usage == KIRA_VKSYNC_USAGE_WRITE ||
                                   use->usage == KIRA_VKSYNC_USAGE_READ_WRITE);
            const bool is_image = (res->type == KIRA_VKSYNC_RES_IMAGE);

            if (is_read && !is_write) {
                /* Pure read */
                if (tr->has_writer && tr->last_writer_pass != p) {
                    const kira_vksync_queue_t src_q = graph->passes[tr->last_writer_pass].queue;
                    add_edge(adj, edge_src_stage, edge_dst_stage,
                             tr->last_writer_pass, p,
                             tr->last_writer_stage, use->stage_mask);
                    out_schedule->raw_count++;

                    kira_vksync_barrier2_t b;
                    memset(&b, 0, sizeof(b));
                    b.src_pass = tr->last_writer_pass;
                    b.dst_pass = p;
                    b.resource_id = use->resource_id;
                    b.hazard = KIRA_VKSYNC_HAZARD_RAW;
                    b.src_stage_mask = tr->last_writer_stage;
                    b.src_access_mask = tr->last_writer_access;
                    b.dst_stage_mask = use->stage_mask;
                    b.dst_access_mask = use->access_mask;
                    b.old_layout = tr->current_layout;
                    b.new_layout = use->layout;
                    b.src_queue = src_q;
                    b.dst_queue = pass->queue;
                    b.is_queue_transfer = (src_q != pass->queue);

                    kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                    if (st != KIRA_VKSYNC_OK) {
                        { ws_ret_st = st; goto compile_out; }
                    }
                } else if (is_image && tr->current_layout != use->layout) {
                    if (tr->reader_count > 0u) {
                        for (uint32_t ri = 0; ri < tr->reader_count; ++ri) {
                            uint32_t rp = tr->reader_passes[ri];
                            if (rp == p) {
                                continue;
                            }
                            add_edge(adj, edge_src_stage, edge_dst_stage,
                                     rp, p, tr->reader_stages[ri], use->stage_mask);

                            kira_vksync_barrier2_t b;
                            memset(&b, 0, sizeof(b));
                            b.src_pass = rp;
                            b.dst_pass = p;
                            b.resource_id = use->resource_id;
                            b.hazard = KIRA_VKSYNC_HAZARD_LAYOUT;
                            b.src_stage_mask = tr->reader_stages[ri];
                            b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                            b.dst_stage_mask = use->stage_mask;
                            b.dst_access_mask = use->access_mask;
                            b.old_layout = tr->reader_layouts[ri];
                            b.new_layout = use->layout;
                            b.src_queue = tr->reader_queues[ri];
                            b.dst_queue = pass->queue;
                            b.is_queue_transfer = (tr->reader_queues[ri] != pass->queue);

                            kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                            if (st != KIRA_VKSYNC_OK) {
                                { ws_ret_st = st; goto compile_out; }
                            }
                        }
                        tr->reader_count = 0u;
                    } else {
                        /* Initial layout transition before first read */
                        kira_vksync_barrier2_t b;
                        memset(&b, 0, sizeof(b));
                        b.src_pass = KIRA_VKSYNC_INVALID_ID;
                        b.dst_pass = p;
                        b.resource_id = use->resource_id;
                        b.hazard = KIRA_VKSYNC_HAZARD_LAYOUT;
                        b.src_stage_mask = KIRA_VKSYNC_STAGE2_TOP_OF_PIPE;
                        b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                        b.dst_stage_mask = use->stage_mask;
                        b.dst_access_mask = use->access_mask;
                        b.old_layout = tr->current_layout;
                        b.new_layout = use->layout;
                        b.src_queue = tr->current_queue;
                        b.dst_queue = pass->queue;
                        b.is_queue_transfer = (tr->current_queue != pass->queue);

                        kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                        if (st != KIRA_VKSYNC_OK) {
                            { ws_ret_st = st; goto compile_out; }
                        }
                    }
                }
                /* Else: RAR with identical layout -> zero barriers emitted! */

                /* Record this pass as an active reader (fail-closed on capacity) */
                if (tr->reader_count >= KIRA_VKSYNC_MAX_PASSES) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_CAPACITY; goto compile_out; }
                }
                {
                    uint32_t ri = tr->reader_count++;
                    tr->reader_passes[ri] = p;
                    tr->reader_stages[ri] = use->stage_mask;
                    tr->reader_accesses[ri] = use->access_mask;
                    tr->reader_queues[ri] = pass->queue;
                    tr->reader_layouts[ri] = use->layout;
                }
                tr->current_layout = use->layout;
                tr->current_queue = pass->queue;
            } else if (is_write) {
                /* Write or Read-Write */
                if (tr->reader_count > 0u) {
                    /* WAR against all active readers since the last write */
                    for (uint32_t ri = 0; ri < tr->reader_count; ++ri) {
                        uint32_t rp = tr->reader_passes[ri];
                        if (rp == p) {
                            continue;
                        }
                        add_edge(adj, edge_src_stage, edge_dst_stage,
                                 rp, p, tr->reader_stages[ri], use->stage_mask);
                        out_schedule->war_count++;

                        const bool layout_changed = (is_image && tr->reader_layouts[ri] != use->layout);
                        const bool queue_changed = (tr->reader_queues[ri] != pass->queue);

                        kira_vksync_barrier2_t b;
                        memset(&b, 0, sizeof(b));
                        b.src_pass = rp;
                        b.dst_pass = p;
                        b.resource_id = use->resource_id;
                        b.hazard = KIRA_VKSYNC_HAZARD_WAR;
                        b.src_stage_mask = tr->reader_stages[ri];
                        /*
                         * Minimal Vulkan sync2 WAR optimization:
                         * Pure WAR on same layout/queue needs execution dependency only
                         * (src_access = NONE, dst_access = NONE unless also reading or
                         * transitioning layout).
                         */
                        b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                        b.dst_stage_mask = use->stage_mask;
                        b.dst_access_mask = (layout_changed || queue_changed || is_read)
                                                ? use->access_mask
                                                : KIRA_VKSYNC_ACCESS2_NONE;
                        b.old_layout = tr->reader_layouts[ri];
                        b.new_layout = use->layout;
                        b.src_queue = tr->reader_queues[ri];
                        b.dst_queue = pass->queue;
                        b.is_queue_transfer = queue_changed;

                        kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                        if (st != KIRA_VKSYNC_OK) {
                            { ws_ret_st = st; goto compile_out; }
                        }
                    }
                } else if (tr->has_writer && tr->last_writer_pass != p) {
                    /* WAW (and RAW if READ_WRITE) against last writer */
                    const kira_vksync_queue_t src_q = graph->passes[tr->last_writer_pass].queue;
                    add_edge(adj, edge_src_stage, edge_dst_stage,
                             tr->last_writer_pass, p,
                             tr->last_writer_stage, use->stage_mask);
                    out_schedule->waw_count++;
                    if (is_read) {
                        out_schedule->raw_count++;
                    }

                    kira_vksync_barrier2_t b;
                    memset(&b, 0, sizeof(b));
                    b.src_pass = tr->last_writer_pass;
                    b.dst_pass = p;
                    b.resource_id = use->resource_id;
                    b.hazard = is_read ? KIRA_VKSYNC_HAZARD_RAW : KIRA_VKSYNC_HAZARD_WAW;
                    b.src_stage_mask = tr->last_writer_stage;
                    b.src_access_mask = tr->last_writer_access;
                    b.dst_stage_mask = use->stage_mask;
                    b.dst_access_mask = use->access_mask;
                    b.old_layout = tr->current_layout;
                    b.new_layout = use->layout;
                    b.src_queue = src_q;
                    b.dst_queue = pass->queue;
                    b.is_queue_transfer = (src_q != pass->queue);

                    kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                    if (st != KIRA_VKSYNC_OK) {
                        { ws_ret_st = st; goto compile_out; }
                    }
                } else if (is_image && tr->current_layout != use->layout) {
                    /* Initial layout transition before first write */
                    kira_vksync_barrier2_t b;
                    memset(&b, 0, sizeof(b));
                    b.src_pass = KIRA_VKSYNC_INVALID_ID;
                    b.dst_pass = p;
                    b.resource_id = use->resource_id;
                    b.hazard = KIRA_VKSYNC_HAZARD_LAYOUT;
                    b.src_stage_mask = KIRA_VKSYNC_STAGE2_TOP_OF_PIPE;
                    b.src_access_mask = KIRA_VKSYNC_ACCESS2_NONE;
                    b.dst_stage_mask = use->stage_mask;
                    b.dst_access_mask = use->access_mask;
                    b.old_layout = tr->current_layout;
                    b.new_layout = use->layout;
                    b.src_queue = tr->current_queue;
                    b.dst_queue = pass->queue;
                    b.is_queue_transfer = (tr->current_queue != pass->queue);

                    kira_vksync_status_t st = emit_or_coalesce_barrier(out_schedule, &b);
                    if (st != KIRA_VKSYNC_OK) {
                        { ws_ret_st = st; goto compile_out; }
                    }
                }

                /* Update writer state & clear previous readers */
                tr->has_writer = true;
                tr->last_writer_pass = p;
                tr->last_writer_stage = use->stage_mask;
                tr->last_writer_access = use->access_mask;
                tr->current_layout = use->layout;
                tr->current_queue = pass->queue;
                tr->reader_count = 0u;
            }
        }
    }

    /* Phase 5: Final Kahn's topological sort over complete dependency graph */
    uint32_t topo_rank[KIRA_VKSYNC_MAX_PASSES];
    kira_vksync_status_t final_st = kahn_topo_sort(
        n, adj, out_schedule->ordered_passes, topo_rank,
        out_schedule->cycle_passes, &out_schedule->cycle_pass_count);
    if (final_st != KIRA_VKSYNC_OK) {
        { ws_ret_st = final_st; goto compile_out; }
    }
    out_schedule->ordered_count = n;

    /* Phase 5: Sort emitted barriers by topological execution rank of dst_pass */
    for (uint32_t i = 1u; i < out_schedule->barrier_count; ++i) {
        kira_vksync_barrier2_t key = out_schedule->barriers[i];
        uint32_t key_rank = topo_rank[key.dst_pass];
        uint32_t j = i;
        while (j > 0u && topo_rank[out_schedule->barriers[j - 1u].dst_pass] > key_rank) {
            out_schedule->barriers[j] = out_schedule->barriers[j - 1u];
            j--;
        }
        out_schedule->barriers[j] = key;
    }

    /*
     * Phase 5b: Verify strict monotonic progression of all explicit timeline
     * semaphore signals in topological execution order (catches regressions,
     * duplicate signals, and signals against UINT64_MAX-saturated semaphores
     * at compile time before mutating sem_pool).
     */
    {
        /* sim_sems backed by heap/hugepage workspace */
        uint32_t sim_sem_count = 0u;

        for (uint32_t idx = 0; idx < n; ++idx) {
            const uint32_t p = out_schedule->ordered_passes[idx];
            const kira_vksync_pass_t *pass = &graph->passes[p];
            for (uint32_t si = 0; si < pass->signal_count; ++si) {
                const kira_vksync_sem_op_t *sig = &pass->signals[si];
                if (sig->sem_id == KIRA_VKSYNC_INVALID_ID) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_INVALID_ARG; goto compile_out; }
                }
                uint32_t found_idx = UINT32_MAX;
                for (uint32_t k = 0; k < sim_sem_count; ++k) {
                    if (sim_sems[k].sem_id == sig->sem_id) {
                        found_idx = k;
                        break;
                    }
                }
                if (found_idx == UINT32_MAX) {
                    if (sim_sem_count >= KIRA_VKSYNC_MAX_PASSES * KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
                        { ws_ret_st = KIRA_VKSYNC_ERR_CAPACITY; goto compile_out; }
                    }
                    if (sem_pool != NULL) {
                        uint64_t cur_val = 0u;
                        kira_vksync_status_t qst =
                            kira_vksync_sem_query(sem_pool, sig->sem_id, &cur_val);
                        if (qst != KIRA_VKSYNC_OK) {
                            { ws_ret_st = qst; goto compile_out; }
                        }
                        if (sig->value <= cur_val) {
                            { ws_ret_st = KIRA_VKSYNC_ERR_NON_MONOTONIC; goto compile_out; }
                        }
                    }
                    sim_sems[sim_sem_count].sem_id = sig->sem_id;
                    sim_sems[sim_sem_count].value = sig->value;
                    sim_sem_count++;
                } else {
                    if (sig->value <= sim_sems[found_idx].value) {
                        { ws_ret_st = KIRA_VKSYNC_ERR_NON_MONOTONIC; goto compile_out; }
                    }
                    sim_sems[found_idx].value = sig->value;
                }
            }
        }
    }

    /*
     * Phase 6: Synthesize minimal cross-queue timeline semaphore syncs.
     * Each queue gets at most one timeline semaphore; each pass with outgoing
     * cross-queue edges advances its queue's timeline counter by 1, and each
     * consumer waits on the maximum required timeline value from each source queue.
     */
    uint64_t queue_timeline[KIRA_VKSYNC_QUEUE_COUNT] = { 0u, 0u, 0u };
    uint64_t pass_signal_val[KIRA_VKSYNC_MAX_PASSES];
    memset(pass_signal_val, 0, sizeof(pass_signal_val));

    for (uint32_t idx = 0; idx < n; ++idx) {
        const uint32_t src = out_schedule->ordered_passes[idx];
        const kira_vksync_queue_t src_q = graph->passes[src].queue;

        bool has_cross_queue_out = false;
        for (uint32_t dst = 0; dst < n; ++dst) {
            if (adj[src][dst] && graph->passes[dst].queue != src_q) {
                has_cross_queue_out = true;
                break;
            }
        }
        if (!has_cross_queue_out) {
            continue;
        }

        if (out_schedule->queue_sem_ids[src_q] == KIRA_VKSYNC_INVALID_ID) {
            if (sem_pool != NULL) {
                uint32_t created_id = KIRA_VKSYNC_INVALID_ID;
                kira_vksync_status_t st = kira_vksync_sem_create(
                    sem_pool, 0u, kira_vksync_queue_name(src_q), &created_id);
                if (st != KIRA_VKSYNC_OK) {
                    { ws_ret_st = st; goto compile_out; }
                }
                out_schedule->queue_sem_ids[src_q] = created_id;
            } else {
                out_schedule->queue_sem_ids[src_q] = 0x80000000u + (uint32_t)src_q;
            }
        }

        queue_timeline[src_q]++;
        pass_signal_val[src] = queue_timeline[src_q];
    }

    for (uint32_t idx = 0; idx < n; ++idx) {
        const uint32_t dst = out_schedule->ordered_passes[idx];
        const kira_vksync_queue_t dst_q = graph->passes[dst].queue;

        /* For each foreign source queue, pick only the highest timeline value needed */
        for (uint32_t sq = 0; sq < KIRA_VKSYNC_QUEUE_COUNT; ++sq) {
            if ((kira_vksync_queue_t)sq == dst_q) {
                continue;
            }
            uint32_t best_src = KIRA_VKSYNC_INVALID_ID;
            uint64_t max_val = 0u;
            kira_vksync_stage2_t merged_dst_stage = KIRA_VKSYNC_STAGE2_NONE;
            kira_vksync_stage2_t best_src_stage = KIRA_VKSYNC_STAGE2_NONE;

            for (uint32_t src = 0; src < n; ++src) {
                if (adj[src][dst] && graph->passes[src].queue == (kira_vksync_queue_t)sq) {
                    merged_dst_stage |= edge_dst_stage[src][dst];
                    if (pass_signal_val[src] > max_val) {
                        max_val = pass_signal_val[src];
                        best_src = src;
                        best_src_stage = edge_src_stage[src][dst];
                    }
                }
            }

            if (best_src != KIRA_VKSYNC_INVALID_ID) {
                if (out_schedule->queue_sync_count >= KIRA_VKSYNC_MAX_SEM_TRANSFERS) {
                    { ws_ret_st = KIRA_VKSYNC_ERR_CAPACITY; goto compile_out; }
                }
                kira_vksync_queue_sync_t *qs =
                    &out_schedule->queue_syncs[out_schedule->queue_sync_count++];
                qs->src_pass = best_src;
                qs->dst_pass = dst;
                qs->src_queue = (kira_vksync_queue_t)sq;
                qs->dst_queue = dst_q;
                qs->sem_id = out_schedule->queue_sem_ids[sq];
                qs->signal_value = max_val;
                qs->src_stage_mask = best_src_stage;
                qs->dst_stage_mask = merged_dst_stage;
            }
        }
    }

    { ws_ret_st = KIRA_VKSYNC_OK; goto compile_out; }
compile_out:
    #undef adj
    #undef edge_src_stage
    #undef edge_dst_stage
    #undef trackers
    #undef sim_sems
    kira_huge_free(&ws_buf);
    return ws_ret_st;
}

/*
 * Contract: kira_vksync_schedule_execute
 *   requires:   graph != NULL, schedule != NULL, sem_pool != NULL.
 *   ensures:    fail-closed execution: validates schedule bounds, unique pass
 *               ordering, wait satisfaction, and strictly monotonic signal updates.
 *   terminates: bounded by ordered_count * (MAX_SEM_OPS_PER_PASS + MAX_SEM_TRANSFERS).
 *   effects:    advances timeline semaphores in *sem_pool monotonically.
 */
kira_vksync_status_t kira_vksync_schedule_execute(
    const kira_vksync_graph_t *graph,
    const kira_vksync_schedule_t *schedule,
    kira_vksync_sem_pool_t *sem_pool) {
    if (graph == NULL || schedule == NULL || sem_pool == NULL) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }
    if (graph->pass_count > KIRA_VKSYNC_MAX_PASSES ||
        schedule->ordered_count > KIRA_VKSYNC_MAX_PASSES ||
        schedule->barrier_count > KIRA_VKSYNC_MAX_BARRIERS ||
        schedule->queue_sync_count > KIRA_VKSYNC_MAX_SEM_TRANSFERS) {
        return KIRA_VKSYNC_ERR_CAPACITY;
    }
    if (schedule->ordered_count != graph->pass_count) {
        return KIRA_VKSYNC_ERR_INVALID_ARG;
    }

    bool executed[KIRA_VKSYNC_MAX_PASSES];
    memset(executed, 0, sizeof(executed));

    for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
        const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
        if (qs->src_pass >= graph->pass_count || qs->dst_pass >= graph->pass_count) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
    }

    for (uint32_t i = 0; i < schedule->ordered_count; ++i) {
        const uint32_t p = schedule->ordered_passes[i];
        if (p >= graph->pass_count) {
            return KIRA_VKSYNC_ERR_NOT_FOUND;
        }
        if (executed[p]) {
            return KIRA_VKSYNC_ERR_INVALID_ARG;
        }
        executed[p] = true;

        const kira_vksync_pass_t *pass = &graph->passes[p];
        if (pass->wait_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS ||
            pass->signal_count > KIRA_VKSYNC_MAX_SEM_OPS_PER_PASS) {
            return KIRA_VKSYNC_ERR_CAPACITY;
        }

        /* 1. Verify all explicit timeline semaphore waits are satisfied */
        for (uint32_t wi = 0; wi < pass->wait_count; ++wi) {
            const kira_vksync_sem_op_t *w = &pass->waits[wi];
            if (!kira_vksync_sem_is_signaled(sem_pool, w->sem_id, w->value)) {
                return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
            }
        }

        /* 2. Verify all synthesized cross-queue timeline waits are satisfied */
        for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
            const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
            if (qs->dst_pass == p) {
                if (!kira_vksync_sem_is_signaled(sem_pool, qs->sem_id, qs->signal_value)) {
                    return KIRA_VKSYNC_ERR_UNSATISFIED_WAIT;
                }
            }
        }

        /* 3. Signal explicit pass output semaphores monotonically */
        for (uint32_t si = 0; si < pass->signal_count; ++si) {
            const kira_vksync_sem_op_t *s = &pass->signals[si];
            kira_vksync_status_t st = kira_vksync_sem_signal(sem_pool, s->sem_id, s->value);
            if (st != KIRA_VKSYNC_OK) {
                return st;
            }
        }

        /* 4. Signal synthesized cross-queue semaphore for this pass (once per pass) */
        bool signaled_queue_sem = false;
        for (uint32_t qi = 0; qi < schedule->queue_sync_count; ++qi) {
            const kira_vksync_queue_sync_t *qs = &schedule->queue_syncs[qi];
            if (qs->src_pass == p && !signaled_queue_sem) {
                kira_vksync_status_t st =
                    kira_vksync_sem_signal(sem_pool, qs->sem_id, qs->signal_value);
                if (st != KIRA_VKSYNC_OK) {
                    return st;
                }
                signaled_queue_sem = true;
            }
        }
    }

    return KIRA_VKSYNC_OK;
}
