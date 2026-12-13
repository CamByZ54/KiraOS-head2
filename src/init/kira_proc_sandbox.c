/*
 * KiraOS Nested Process & Job Sandbox Engine
 *
 * Clean-room ISO C11 implementation:
 *   - 0 B static .bss (100% caller-owned kira_psb_arena_t)
 *   - Zero heap allocations, zero VLAs
 *   - Nested sandboxes (max depth 8) with root-to-leaf quota admission & rollback
 *   - Generation-tagged kira_proc_token_t eliminating PID-reuse races
 *   - Lock-free 64-bit rundown protection with bit-63 teardown latch
 *   - Exactly-once ACCT_FOLDED and MEM_ALERT_SENT atomic latches
 *   - KILL_ON_CLOSE recursive handle-drop termination
 *   - Coalition Jetsam role-ordered victim selection
 *   - Embedded post-exit diagnostic records preserved until supervisor reap
 */

#include "kira_proc_sandbox.h"

#include <string.h>

/* --- Internal helpers --- */

static bool psb_role_valid(kira_psb_role_t role) {
    return role == KIRA_PSB_ROLE_LEADER ||
           role == KIRA_PSB_ROLE_XPC_SERVICE ||
           role == KIRA_PSB_ROLE_EXTENSION ||
           role == KIRA_PSB_ROLE_BACKGROUND;
}

static bool psb_sandbox_valid_id(const kira_psb_arena_t *arena, uint32_t sandbox_id) {
    return arena != NULL &&
           sandbox_id < KIRA_PSB_MAX_SANDBOXES &&
           arena->sandboxes[sandbox_id].in_use;
}

/*
 * Collect ancestor chain from root (chain[0]) to leaf (chain[len - 1]).
 * Detects cycles and depth bounds, failing closed on any corruption.
 */
static kira_psb_err_t psb_collect_chain(const kira_psb_arena_t *arena,
                                        uint32_t leaf_id,
                                        uint32_t chain[KIRA_PSB_MAX_DEPTH],
                                        size_t *out_len) {
    if (!psb_sandbox_valid_id(arena, leaf_id) || chain == NULL || out_len == NULL) {
        return KIRA_PSB_ERR_NOT_FOUND;
    }

    uint32_t rev[KIRA_PSB_MAX_DEPTH];
    size_t count = 0U;
    uint32_t cur = leaf_id;

    while (cur != KIRA_PSB_NO_PARENT) {
        if (count >= KIRA_PSB_MAX_DEPTH || !psb_sandbox_valid_id(arena, cur)) {
            return KIRA_PSB_ERR_DEPTH;
        }
        /* Defensive cycle check */
        for (size_t i = 0U; i < count; ++i) {
            if (rev[i] == cur) {
                return KIRA_PSB_ERR_STATE;
            }
        }
        rev[count++] = cur;
        cur = arena->sandboxes[cur].parent_id;
    }

    for (size_t i = 0U; i < count; ++i) {
        chain[i] = rev[count - 1U - i];
    }
    *out_len = count;
    return KIRA_PSB_OK;
}

static bool psb_sandbox_is_descendant_or_self(const kira_psb_arena_t *arena,
                                              uint32_t candidate_id,
                                              uint32_t root_id) {
    uint32_t cur = candidate_id;
    for (uint32_t step = 0U; step < KIRA_PSB_MAX_DEPTH && cur != KIRA_PSB_NO_PARENT; ++step) {
        if (!psb_sandbox_valid_id(arena, cur)) {
            return false;
        }
        if (cur == root_id) {
            return true;
        }
        cur = arena->sandboxes[cur].parent_id;
    }
    return false;
}

static kira_psb_err_t psb_lookup_proc_mut(kira_psb_arena_t *arena,
                                          kira_proc_token_t token,
                                          kira_proc_node_t **out_proc) {
    if (arena == NULL || out_proc == NULL) {
        return KIRA_PSB_ERR_INVAL;
    }
    if (token.pid == 0U || token.pid > KIRA_PSB_MAX_PROCS || token.generation == 0U) {
        return KIRA_PSB_ERR_STALE;
    }
    kira_proc_node_t *proc = &arena->procs[token.pid - 1U];
    if (!proc->in_use || proc->generation != token.generation) {
        return KIRA_PSB_ERR_STALE;
    }
    *out_proc = proc;
    return KIRA_PSB_OK;
}

static kira_psb_err_t psb_acquire_proc_checked(kira_psb_arena_t *arena,
                                               kira_proc_token_t token,
                                               kira_proc_node_t **out_proc) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }
    if (!kira_psb_rundown_acquire(&proc->rundown)) {
        return KIRA_PSB_ERR_TERMINATING;
    }
    /* Re-validate token identity after acquiring rundown */
    if (!proc->in_use || proc->generation != token.generation) {
        (void)kira_psb_rundown_release(&proc->rundown);
        return KIRA_PSB_ERR_STALE;
    }
    uint32_t flags = atomic_load_explicit(&proc->flags, memory_order_acquire);
    if ((flags & (KIRA_PSB_PROC_TERMINATING | KIRA_PSB_PROC_EXITING | KIRA_PSB_PROC_REAPED)) != 0U) {
        (void)kira_psb_rundown_release(&proc->rundown);
        return KIRA_PSB_ERR_TERMINATING;
    }
    *out_proc = proc;
    return KIRA_PSB_OK;
}

static uint64_t psb_sat_add_u64(uint64_t a, uint64_t b) {
    uint64_t sum = 0ULL;
    if (__builtin_add_overflow(a, b, &sum)) {
        return UINT64_MAX;
    }
    return sum;
}

static void psb_fold_accounting_internal(kira_psb_arena_t *arena,
                                         kira_proc_node_t *proc,
                                         bool *out_folded_now) {
    if (out_folded_now != NULL) {
        *out_folded_now = false;
    }
    uint32_t prev = atomic_fetch_or_explicit(&proc->flags,
                                             KIRA_PSB_PROC_ACCT_FOLDED,
                                             memory_order_acq_rel);
    if ((prev & KIRA_PSB_PROC_ACCT_FOLDED) != 0U) {
        return;
    }

    uint32_t chain[KIRA_PSB_MAX_DEPTH];
    size_t chain_len = 0U;
    if (psb_collect_chain(arena, proc->sandbox_id, chain, &chain_len) == KIRA_PSB_OK) {
        for (size_t i = 0U; i < chain_len; ++i) {
            kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
            sb->folded_cpu_ns = psb_sat_add_u64(sb->folded_cpu_ns, proc->cpu_ns);
            sb->folded_io_read_bytes = psb_sat_add_u64(sb->folded_io_read_bytes, proc->io_read_bytes);
            sb->folded_io_write_bytes = psb_sat_add_u64(sb->folded_io_write_bytes, proc->io_write_bytes);
            sb->folded_exits = psb_sat_add_u64(sb->folded_exits, 1ULL);
        }
    }

    if (out_folded_now != NULL) {
        *out_folded_now = true;
    }
}

static void psb_release_proc_quotas_once(kira_psb_arena_t *arena,
                                         kira_proc_node_t *proc) {
    if (proc->quota_released) {
        return;
    }
    proc->quota_released = true;

    uint32_t chain[KIRA_PSB_MAX_DEPTH];
    size_t chain_len = 0U;
    if (psb_collect_chain(arena, proc->sandbox_id, chain, &chain_len) != KIRA_PSB_OK) {
        return;
    }

    for (size_t i = chain_len; i > 0U; --i) {
        kira_sandbox_t *sb = &arena->sandboxes[chain[i - 1U]];
        if (sb->active_procs > 0U) {
            sb->active_procs -= 1U;
        }
        if (sb->mem_current_bytes >= proc->mem_bytes) {
            sb->mem_current_bytes -= proc->mem_bytes;
        } else {
            sb->mem_current_bytes = 0ULL;
        }
    }
}

static void psb_finalize_proc_exit(kira_psb_arena_t *arena,
                                   kira_proc_node_t *proc,
                                   int32_t exit_code,
                                   uint32_t term_signal,
                                   kira_psb_exit_reason_t reason,
                                   uint64_t timestamp_ns) {
    uint32_t prev = atomic_fetch_or_explicit(&proc->flags,
                                             KIRA_PSB_PROC_TERMINATING | KIRA_PSB_PROC_EXITING,
                                             memory_order_acq_rel);

    /* Flip bit 63 on rundown so no new readers/IPC lookups can enter */
    (void)kira_psb_rundown_begin(&proc->rundown);

    /* Populate embedded immutable exit record on first exit transition */
    if ((prev & KIRA_PSB_PROC_EXITING) == 0U && !proc->exit_record.valid) {
        proc->exit_record.valid = true;
        proc->exit_record.exit_code = exit_code;
        proc->exit_record.term_signal = term_signal;
        proc->exit_record.reason = reason;
        proc->exit_record.sandbox_id = proc->sandbox_id;
        proc->exit_record.exit_timestamp_ns = timestamp_ns;
        proc->exit_record.final_cpu_ns = proc->cpu_ns;
        proc->exit_record.final_io_read_bytes = proc->io_read_bytes;
        proc->exit_record.final_io_write_bytes = proc->io_write_bytes;
        proc->exit_record.peak_mem_bytes = proc->peak_mem_bytes;
    }

    /* Fold accounting exactly once and release live sandbox quotas */
    psb_fold_accounting_internal(arena, proc, NULL);
    psb_release_proc_quotas_once(arena, proc);
}

/* --- Lock-free 64-bit rundown protection API --- */

void kira_psb_rundown_init(kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return;
    }
    atomic_init(&ref->state, 0ULL);
}

bool kira_psb_rundown_acquire(kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return false;
    }
    uint64_t cur = atomic_load_explicit(&ref->state, memory_order_relaxed);
    for (;;) {
        if ((cur & KIRA_PSB_RUNDOWN_ACTIVE_BIT) != 0ULL) {
            return false;
        }
        uint64_t count = cur & KIRA_PSB_RUNDOWN_COUNT_MASK;
        if (count == KIRA_PSB_RUNDOWN_COUNT_MASK) {
            return false;
        }
        uint64_t next = count + 1ULL;
        if (atomic_compare_exchange_weak_explicit(&ref->state, &cur, next,
                                                  memory_order_acquire,
                                                  memory_order_relaxed)) {
            return true;
        }
    }
}

kira_psb_err_t kira_psb_rundown_release(kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return KIRA_PSB_ERR_INVAL;
    }
    uint64_t cur = atomic_load_explicit(&ref->state, memory_order_relaxed);
    for (;;) {
        uint64_t count = cur & KIRA_PSB_RUNDOWN_COUNT_MASK;
        if (count == 0ULL) {
            return KIRA_PSB_ERR_UNDERFLOW;
        }
        uint64_t next = (cur & KIRA_PSB_RUNDOWN_ACTIVE_BIT) | (count - 1ULL);
        if (atomic_compare_exchange_weak_explicit(&ref->state, &cur, next,
                                                  memory_order_release,
                                                  memory_order_relaxed)) {
            return KIRA_PSB_OK;
        }
    }
}

uint64_t kira_psb_rundown_begin(kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return 0ULL;
    }
    uint64_t prev = atomic_fetch_or_explicit(&ref->state,
                                             KIRA_PSB_RUNDOWN_ACTIVE_BIT,
                                             memory_order_acq_rel);
    return prev & KIRA_PSB_RUNDOWN_COUNT_MASK;
}

bool kira_psb_rundown_is_active(const kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return true;
    }
    uint64_t cur = atomic_load_explicit(&ref->state, memory_order_acquire);
    return (cur & KIRA_PSB_RUNDOWN_ACTIVE_BIT) != 0ULL;
}

bool kira_psb_rundown_is_drained(const kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return false;
    }
    uint64_t cur = atomic_load_explicit(&ref->state, memory_order_acquire);
    return cur == KIRA_PSB_RUNDOWN_ACTIVE_BIT;
}

uint64_t kira_psb_rundown_active_count(const kira_psb_rundown_ref_t *ref) {
    if (ref == NULL) {
        return 0ULL;
    }
    uint64_t cur = atomic_load_explicit(&ref->state, memory_order_acquire);
    return cur & KIRA_PSB_RUNDOWN_COUNT_MASK;
}

/* --- Arena & sandbox hierarchy API --- */

kira_psb_err_t kira_psb_arena_init(kira_psb_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_PSB_ERR_INVAL;
    }
    memset(arena, 0, sizeof(*arena));
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_SANDBOXES; ++i) {
        arena->sandboxes[i].id = i;
        arena->sandboxes[i].parent_id = KIRA_PSB_NO_PARENT;
    }
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_PROCS; ++i) {
        arena->procs[i].pid = i + 1U;
        arena->procs[i].generation = 1U;
        kira_psb_rundown_init(&arena->procs[i].rundown);
        atomic_init(&arena->procs[i].flags, KIRA_PSB_PROC_NONE);
    }
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_sandbox_create(kira_psb_arena_t *arena,
                                       uint32_t parent_id,
                                       const char *name,
                                       uint32_t flags,
                                       const kira_psb_quota_t *quota,
                                       uint32_t *out_sandbox_id) {
    if (arena == NULL || out_sandbox_id == NULL) {
        return KIRA_PSB_ERR_INVAL;
    }
    if ((flags & ~KIRA_PSB_FLAG_VALID_MASK) != 0U) {
        return KIRA_PSB_ERR_INVAL;
    }
    if (quota != NULL && quota->mem_hard_bytes > 0ULL &&
        quota->mem_soft_bytes > quota->mem_hard_bytes) {
        return KIRA_PSB_ERR_INVAL;
    }

    uint32_t depth = 0U;
    if (parent_id != KIRA_PSB_NO_PARENT) {
        if (!psb_sandbox_valid_id(arena, parent_id)) {
            return KIRA_PSB_ERR_NOT_FOUND;
        }
        if (arena->sandboxes[parent_id].closing) {
            return KIRA_PSB_ERR_CLOSING;
        }
        depth = arena->sandboxes[parent_id].depth + 1U;
        if (depth >= KIRA_PSB_MAX_DEPTH) {
            return KIRA_PSB_ERR_DEPTH;
        }
    }

    uint32_t slot = KIRA_PSB_MAX_SANDBOXES;
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_SANDBOXES; ++i) {
        if (!arena->sandboxes[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == KIRA_PSB_MAX_SANDBOXES) {
        return KIRA_PSB_ERR_FULL;
    }

    kira_sandbox_t *sb = &arena->sandboxes[slot];
    memset(sb, 0, sizeof(*sb));
    sb->in_use = true;
    sb->closing = false;
    sb->id = slot;
    sb->parent_id = parent_id;
    sb->depth = depth;
    sb->flags = flags;
    sb->open_handles = 1U;

    if (name != NULL) {
        size_t len = 0U;
        while (len < (KIRA_PSB_NAME_MAX - 1U) && name[len] != '\0') {
            sb->name[len] = name[len];
            ++len;
        }
        sb->name[len] = '\0';
    }

    if (quota != NULL) {
        sb->max_procs = quota->max_procs;
        sb->mem_soft_bytes = quota->mem_soft_bytes;
        sb->mem_hard_bytes = quota->mem_hard_bytes;
    }

    if (parent_id != KIRA_PSB_NO_PARENT) {
        arena->sandboxes[parent_id].child_sandboxes += 1U;
    }
    arena->sandbox_count += 1U;
    *out_sandbox_id = slot;
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_sandbox_open_handle(kira_psb_arena_t *arena,
                                            uint32_t sandbox_id) {
    if (!psb_sandbox_valid_id(arena, sandbox_id)) {
        return KIRA_PSB_ERR_NOT_FOUND;
    }
    kira_sandbox_t *sb = &arena->sandboxes[sandbox_id];
    if (sb->closing) {
        return KIRA_PSB_ERR_CLOSING;
    }
    if (sb->open_handles == UINT32_MAX) {
        return KIRA_PSB_ERR_OVERFLOW;
    }
    sb->open_handles += 1U;
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_sandbox_close_handle(kira_psb_arena_t *arena,
                                             uint32_t sandbox_id,
                                             uint64_t timestamp_ns,
                                             uint32_t *out_killed_count) {
    if (out_killed_count != NULL) {
        *out_killed_count = 0U;
    }
    if (!psb_sandbox_valid_id(arena, sandbox_id)) {
        return KIRA_PSB_ERR_NOT_FOUND;
    }
    kira_sandbox_t *sb = &arena->sandboxes[sandbox_id];
    if (sb->open_handles == 0U) {
        return KIRA_PSB_ERR_UNDERFLOW;
    }

    sb->open_handles -= 1U;
    if (sb->open_handles > 0U || (sb->flags & KIRA_PSB_FLAG_KILL_ON_CLOSE) == 0U) {
        return KIRA_PSB_OK;
    }

    /* Mark target sandbox and all descendants as closing */
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_SANDBOXES; ++i) {
        if (arena->sandboxes[i].in_use &&
            psb_sandbox_is_descendant_or_self(arena, i, sandbox_id)) {
            arena->sandboxes[i].closing = true;
        }
    }

    /* Recursively terminate all active processes in the subtree */
    uint32_t killed = 0U;
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_PROCS; ++i) {
        kira_proc_node_t *proc = &arena->procs[i];
        if (!proc->in_use) {
            continue;
        }
        if (!psb_sandbox_is_descendant_or_self(arena, proc->sandbox_id, sandbox_id)) {
            continue;
        }
        uint32_t flags = atomic_load_explicit(&proc->flags, memory_order_acquire);
        if ((flags & KIRA_PSB_PROC_EXITING) != 0U) {
            continue;
        }
        proc->active_threads = 0U;
        proc->last_signal = 9U;
        psb_finalize_proc_exit(arena, proc, -9, 9U, KIRA_PSB_EXIT_KILL_ON_CLOSE, timestamp_ns);
        killed += 1U;
    }

    if (out_killed_count != NULL) {
        *out_killed_count = killed;
    }
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_sandbox_destroy(kira_psb_arena_t *arena,
                                        uint32_t sandbox_id) {
    if (!psb_sandbox_valid_id(arena, sandbox_id)) {
        return KIRA_PSB_ERR_NOT_FOUND;
    }
    kira_sandbox_t *sb = &arena->sandboxes[sandbox_id];
    if (sb->open_handles != 0U || sb->active_procs != 0U || sb->child_sandboxes != 0U) {
        return KIRA_PSB_ERR_BUSY;
    }
    /* Ensure no unreaped processes still reference this sandbox */
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_PROCS; ++i) {
        if (arena->procs[i].in_use && arena->procs[i].sandbox_id == sandbox_id) {
            return KIRA_PSB_ERR_BUSY;
        }
    }

    uint32_t parent_id = sb->parent_id;
    if (parent_id != KIRA_PSB_NO_PARENT && psb_sandbox_valid_id(arena, parent_id)) {
        if (arena->sandboxes[parent_id].child_sandboxes > 0U) {
            arena->sandboxes[parent_id].child_sandboxes -= 1U;
        }
    }

    sb->in_use = false;
    sb->closing = false;
    sb->parent_id = KIRA_PSB_NO_PARENT;
    if (arena->sandbox_count > 0U) {
        arena->sandbox_count -= 1U;
    }
    return KIRA_PSB_OK;
}

const kira_sandbox_t *kira_psb_sandbox_get(const kira_psb_arena_t *arena,
                                           uint32_t sandbox_id) {
    if (!psb_sandbox_valid_id(arena, sandbox_id)) {
        return NULL;
    }
    return &arena->sandboxes[sandbox_id];
}

/* --- Process lifecycle, rundown, quota, accounting & Jetsam API --- */

kira_psb_err_t kira_psb_proc_create(kira_psb_arena_t *arena,
                                    uint32_t sandbox_id,
                                    kira_psb_role_t role,
                                    uint64_t initial_mem_bytes,
                                    kira_proc_token_t *out_token) {
    if (arena == NULL || out_token == NULL || !psb_role_valid(role)) {
        return KIRA_PSB_ERR_INVAL;
    }

    uint32_t chain[KIRA_PSB_MAX_DEPTH];
    size_t chain_len = 0U;
    kira_psb_err_t err = psb_collect_chain(arena, sandbox_id, chain, &chain_len);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    /* Find a free process slot before mutating any ancestor quota */
    uint32_t slot = KIRA_PSB_MAX_PROCS;
    for (uint32_t i = 0U; i < KIRA_PSB_MAX_PROCS; ++i) {
        if (!arena->procs[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == KIRA_PSB_MAX_PROCS) {
        return KIRA_PSB_ERR_FULL;
    }

    /*
     * Monotonic root-to-leaf quota admission:
     * Reserve active_procs and mem_current_bytes at every ancestor from root
     * to leaf; on any breach, roll back in reverse before exposing the process.
     */
    size_t admitted = 0U;
    kira_psb_err_t breach_err = KIRA_PSB_OK;

    for (size_t i = 0U; i < chain_len; ++i) {
        kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
        if (sb->closing) {
            breach_err = KIRA_PSB_ERR_CLOSING;
            break;
        }
        if (sb->active_procs == UINT32_MAX) {
            breach_err = KIRA_PSB_ERR_OVERFLOW;
            break;
        }
        if (sb->max_procs > 0U && sb->active_procs >= sb->max_procs) {
            breach_err = KIRA_PSB_ERR_PROC_LIMIT;
            break;
        }
        uint64_t next_mem = 0ULL;
        if (__builtin_add_overflow(sb->mem_current_bytes, initial_mem_bytes, &next_mem)) {
            breach_err = KIRA_PSB_ERR_OVERFLOW;
            break;
        }
        if (sb->mem_hard_bytes > 0ULL && next_mem > sb->mem_hard_bytes) {
            breach_err = KIRA_PSB_ERR_MEM_LIMIT;
            break;
        }

        sb->active_procs += 1U;
        sb->mem_current_bytes = next_mem;
        admitted += 1U;
    }

    if (breach_err != KIRA_PSB_OK) {
        /* Exact reverse rollback across already-admitted ancestors */
        for (size_t i = admitted; i > 0U; --i) {
            kira_sandbox_t *sb = &arena->sandboxes[chain[i - 1U]];
            sb->active_procs -= 1U;
            sb->mem_current_bytes -= initial_mem_bytes;
        }
        return breach_err;
    }

    /* Commit peaks and spawn totals after full-chain admission succeeds */
    bool soft_breached = false;
    for (size_t i = 0U; i < chain_len; ++i) {
        kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
        sb->total_procs_spawned = psb_sat_add_u64(sb->total_procs_spawned, 1ULL);
        if (sb->mem_current_bytes > sb->mem_peak_bytes) {
            sb->mem_peak_bytes = sb->mem_current_bytes;
        }
        if (sb->mem_soft_bytes > 0ULL && sb->mem_current_bytes > sb->mem_soft_bytes) {
            soft_breached = true;
        }
    }

    kira_proc_node_t *proc = &arena->procs[slot];
    uint32_t gen = proc->generation;
    if (gen == 0U) {
        gen = 1U;
    }
    memset(proc, 0, sizeof(*proc));
    proc->in_use = true;
    proc->pid = slot + 1U;
    proc->generation = gen;
    proc->sandbox_id = sandbox_id;
    proc->role = role;
    kira_psb_rundown_init(&proc->rundown);
    atomic_init(&proc->flags, KIRA_PSB_PROC_NONE);
    proc->active_threads = 1U;
    proc->mem_bytes = initial_mem_bytes;
    proc->peak_mem_bytes = initial_mem_bytes;
    proc->quota_released = false;

    if (soft_breached) {
        uint32_t prev = atomic_fetch_or_explicit(&proc->flags,
                                                 KIRA_PSB_PROC_MEM_ALERT_SENT,
                                                 memory_order_acq_rel);
        if ((prev & KIRA_PSB_PROC_MEM_ALERT_SENT) == 0U) {
            for (size_t i = 0U; i < chain_len; ++i) {
                kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
                if (sb->mem_soft_bytes > 0ULL && sb->mem_current_bytes > sb->mem_soft_bytes) {
                    sb->mem_alert_count = psb_sat_add_u64(sb->mem_alert_count, 1ULL);
                }
            }
        }
    }

    arena->proc_count += 1U;
    out_token->pid = proc->pid;
    out_token->generation = proc->generation;
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_spawn_thread(kira_psb_arena_t *arena,
                                          kira_proc_token_t token) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_acquire_proc_checked(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    if (proc->active_threads == UINT32_MAX) {
        (void)kira_psb_rundown_release(&proc->rundown);
        return KIRA_PSB_ERR_OVERFLOW;
    }

    proc->active_threads += 1U;
    (void)kira_psb_rundown_release(&proc->rundown);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_exit_thread(kira_psb_arena_t *arena,
                                         kira_proc_token_t token,
                                         int32_t exit_code,
                                         uint64_t timestamp_ns) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    uint32_t flags = atomic_load_explicit(&proc->flags, memory_order_acquire);
    if ((flags & KIRA_PSB_PROC_EXITING) != 0U || proc->active_threads == 0U) {
        return KIRA_PSB_ERR_STATE;
    }

    proc->active_threads -= 1U;
    if (proc->active_threads == 0U) {
        psb_finalize_proc_exit(arena, proc, exit_code, 0U, KIRA_PSB_EXIT_NORMAL, timestamp_ns);
    }
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_charge_mem(kira_psb_arena_t *arena,
                                        kira_proc_token_t token,
                                        uint64_t delta_bytes,
                                        bool *out_alert_triggered) {
    if (out_alert_triggered != NULL) {
        *out_alert_triggered = false;
    }
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_acquire_proc_checked(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    uint64_t next_proc_mem = 0ULL;
    if (__builtin_add_overflow(proc->mem_bytes, delta_bytes, &next_proc_mem)) {
        (void)kira_psb_rundown_release(&proc->rundown);
        return KIRA_PSB_ERR_OVERFLOW;
    }

    uint32_t chain[KIRA_PSB_MAX_DEPTH];
    size_t chain_len = 0U;
    err = psb_collect_chain(arena, proc->sandbox_id, chain, &chain_len);
    if (err != KIRA_PSB_OK) {
        (void)kira_psb_rundown_release(&proc->rundown);
        return err;
    }

    /* Root-to-leaf memory charge with exact reverse rollback on breach */
    size_t charged = 0U;
    kira_psb_err_t breach_err = KIRA_PSB_OK;

    for (size_t i = 0U; i < chain_len; ++i) {
        kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
        uint64_t next_sb_mem = 0ULL;
        if (__builtin_add_overflow(sb->mem_current_bytes, delta_bytes, &next_sb_mem)) {
            breach_err = KIRA_PSB_ERR_OVERFLOW;
            break;
        }
        if (sb->mem_hard_bytes > 0ULL && next_sb_mem > sb->mem_hard_bytes) {
            breach_err = KIRA_PSB_ERR_MEM_LIMIT;
            break;
        }
        sb->mem_current_bytes = next_sb_mem;
        charged += 1U;
    }

    if (breach_err != KIRA_PSB_OK) {
        for (size_t i = charged; i > 0U; --i) {
            arena->sandboxes[chain[i - 1U]].mem_current_bytes -= delta_bytes;
        }
        (void)kira_psb_rundown_release(&proc->rundown);
        return breach_err;
    }

    proc->mem_bytes = next_proc_mem;
    if (proc->mem_bytes > proc->peak_mem_bytes) {
        proc->peak_mem_bytes = proc->mem_bytes;
    }

    bool soft_breached = false;
    for (size_t i = 0U; i < chain_len; ++i) {
        kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
        if (sb->mem_current_bytes > sb->mem_peak_bytes) {
            sb->mem_peak_bytes = sb->mem_current_bytes;
        }
        if (sb->mem_soft_bytes > 0ULL && sb->mem_current_bytes > sb->mem_soft_bytes) {
            soft_breached = true;
        }
    }

    /* Exactly-once MEM_ALERT_SENT atomic latch prevents alert storms */
    if (soft_breached) {
        uint32_t prev = atomic_fetch_or_explicit(&proc->flags,
                                                 KIRA_PSB_PROC_MEM_ALERT_SENT,
                                                 memory_order_acq_rel);
        if ((prev & KIRA_PSB_PROC_MEM_ALERT_SENT) == 0U) {
            for (size_t i = 0U; i < chain_len; ++i) {
                kira_sandbox_t *sb = &arena->sandboxes[chain[i]];
                if (sb->mem_soft_bytes > 0ULL && sb->mem_current_bytes > sb->mem_soft_bytes) {
                    sb->mem_alert_count = psb_sat_add_u64(sb->mem_alert_count, 1ULL);
                }
            }
            if (out_alert_triggered != NULL) {
                *out_alert_triggered = true;
            }
        }
    }

    (void)kira_psb_rundown_release(&proc->rundown);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_record_usage(kira_psb_arena_t *arena,
                                          kira_proc_token_t token,
                                          uint64_t cpu_delta_ns,
                                          uint64_t io_read_delta,
                                          uint64_t io_write_delta) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_acquire_proc_checked(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    uint64_t next_cpu = 0ULL;
    uint64_t next_rd = 0ULL;
    uint64_t next_wr = 0ULL;
    if (__builtin_add_overflow(proc->cpu_ns, cpu_delta_ns, &next_cpu) ||
        __builtin_add_overflow(proc->io_read_bytes, io_read_delta, &next_rd) ||
        __builtin_add_overflow(proc->io_write_bytes, io_write_delta, &next_wr)) {
        (void)kira_psb_rundown_release(&proc->rundown);
        return KIRA_PSB_ERR_OVERFLOW;
    }

    proc->cpu_ns = next_cpu;
    proc->io_read_bytes = next_rd;
    proc->io_write_bytes = next_wr;

    (void)kira_psb_rundown_release(&proc->rundown);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_signal(kira_psb_arena_t *arena,
                                    kira_proc_token_t token,
                                    uint32_t sig,
                                    uint64_t timestamp_ns) {
    if (sig == 0U) {
        return KIRA_PSB_ERR_INVAL;
    }
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_acquire_proc_checked(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    proc->last_signal = sig;
    bool fatal = (sig == 9U || sig == 15U);

    (void)kira_psb_rundown_release(&proc->rundown);

    if (fatal) {
        proc->active_threads = 0U;
        psb_finalize_proc_exit(arena, proc, 128 + (int32_t)sig, sig,
                               KIRA_PSB_EXIT_SIGNAL, timestamp_ns);
    }
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_freeze(kira_psb_arena_t *arena,
                                    kira_proc_token_t token) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_acquire_proc_checked(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }
    (void)atomic_fetch_or_explicit(&proc->flags, KIRA_PSB_PROC_FROZEN, memory_order_acq_rel);
    (void)kira_psb_rundown_release(&proc->rundown);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_thaw(kira_psb_arena_t *arena,
                                  kira_proc_token_t token) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_acquire_proc_checked(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }
    (void)atomic_fetch_and_explicit(&proc->flags, ~KIRA_PSB_PROC_FROZEN, memory_order_acq_rel);
    (void)kira_psb_rundown_release(&proc->rundown);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_terminate(kira_psb_arena_t *arena,
                                       kira_proc_token_t token,
                                       int32_t exit_code,
                                       uint32_t term_signal,
                                       kira_psb_exit_reason_t reason,
                                       uint64_t timestamp_ns) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    uint32_t flags = atomic_load_explicit(&proc->flags, memory_order_acquire);
    if ((flags & KIRA_PSB_PROC_EXITING) != 0U) {
        return KIRA_PSB_OK;
    }

    proc->active_threads = 0U;
    if (term_signal != 0U) {
        proc->last_signal = term_signal;
    }
    psb_finalize_proc_exit(arena, proc, exit_code, term_signal, reason, timestamp_ns);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_fold_accounting(kira_psb_arena_t *arena,
                                             kira_proc_token_t token,
                                             bool *out_folded_now) {
    if (out_folded_now != NULL) {
        *out_folded_now = false;
    }
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }
    psb_fold_accounting_internal(arena, proc, out_folded_now);
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_acquire_rundown(kira_psb_arena_t *arena,
                                             kira_proc_token_t token) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }
    if (!kira_psb_rundown_acquire(&proc->rundown)) {
        return KIRA_PSB_ERR_TERMINATING;
    }
    return KIRA_PSB_OK;
}

kira_psb_err_t kira_psb_proc_release_rundown(kira_psb_arena_t *arena,
                                             kira_proc_token_t token) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }
    return kira_psb_rundown_release(&proc->rundown);
}

kira_psb_err_t kira_psb_proc_reap(kira_psb_arena_t *arena,
                                  kira_proc_token_t token,
                                  kira_exit_record_t *out_record) {
    kira_proc_node_t *proc = NULL;
    kira_psb_err_t err = psb_lookup_proc_mut(arena, token, &proc);
    if (err != KIRA_PSB_OK) {
        return err;
    }

    uint32_t flags = atomic_load_explicit(&proc->flags, memory_order_acquire);
    if ((flags & KIRA_PSB_PROC_EXITING) == 0U) {
        return KIRA_PSB_ERR_BUSY;
    }

    /* Wait/drain invariant: cannot reclaim while in-flight rundown readers exist */
    if (!kira_psb_rundown_is_drained(&proc->rundown)) {
        return KIRA_PSB_ERR_BUSY;
    }

    if (out_record != NULL) {
        *out_record = proc->exit_record;
    }

    (void)atomic_fetch_or_explicit(&proc->flags, KIRA_PSB_PROC_REAPED, memory_order_acq_rel);

    /* Advance generation (skipping 0 on wrap) so old tokens fail with ERR_STALE */
    uint32_t next_gen = proc->generation + 1U;
    if (next_gen == 0U) {
        next_gen = 1U;
    }
    proc->generation = next_gen;
    proc->in_use = false;

    if (arena->proc_count > 0U) {
        arena->proc_count -= 1U;
    }
    return KIRA_PSB_OK;
}

const kira_proc_node_t *kira_psb_proc_inspect(const kira_psb_arena_t *arena,
                                              kira_proc_token_t token) {
    if (arena == NULL || token.pid == 0U || token.pid > KIRA_PSB_MAX_PROCS || token.generation == 0U) {
        return NULL;
    }
    const kira_proc_node_t *proc = &arena->procs[token.pid - 1U];
    if (!proc->in_use || proc->generation != token.generation) {
        return NULL;
    }
    return proc;
}

kira_psb_err_t kira_psb_select_jetsam_victim(const kira_psb_arena_t *arena,
                                             uint32_t root_sandbox_id,
                                             kira_psb_jetsam_victim_t *out_victim) {
    if (arena == NULL || out_victim == NULL) {
        return KIRA_PSB_ERR_INVAL;
    }
    if (!psb_sandbox_valid_id(arena, root_sandbox_id)) {
        return KIRA_PSB_ERR_NOT_FOUND;
    }

    bool found = false;
    kira_psb_jetsam_victim_t best;
    memset(&best, 0, sizeof(best));

    for (uint32_t i = 0U; i < KIRA_PSB_MAX_PROCS; ++i) {
        const kira_proc_node_t *proc = &arena->procs[i];
        if (!proc->in_use) {
            continue;
        }
        uint32_t flags = atomic_load_explicit(&proc->flags, memory_order_acquire);
        if ((flags & (KIRA_PSB_PROC_TERMINATING | KIRA_PSB_PROC_EXITING | KIRA_PSB_PROC_REAPED)) != 0U) {
            continue;
        }
        if (!psb_sandbox_is_descendant_or_self(arena, proc->sandbox_id, root_sandbox_id)) {
            continue;
        }

        bool frozen = (flags & KIRA_PSB_PROC_FROZEN) != 0U;
        bool better = false;

        if (!found) {
            better = true;
        } else if ((uint32_t)proc->role > (uint32_t)best.role) {
            better = true;
        } else if (proc->role == best.role) {
            if (frozen && !best.frozen) {
                better = true;
            } else if (frozen == best.frozen) {
                if (proc->mem_bytes > best.mem_bytes) {
                    better = true;
                } else if (proc->mem_bytes == best.mem_bytes && proc->pid > best.token.pid) {
                    better = true;
                }
            }
        }

        if (better) {
            found = true;
            best.token.pid = proc->pid;
            best.token.generation = proc->generation;
            best.sandbox_id = proc->sandbox_id;
            best.role = proc->role;
            best.frozen = frozen;
            best.mem_bytes = proc->mem_bytes;
        }
    }

    if (!found) {
        return KIRA_PSB_ERR_NOT_FOUND;
    }
    *out_victim = best;
    return KIRA_PSB_OK;
}

/* --- Built-in deterministic self-test (0 B static .bss) --- */

int kira_proc_sandbox_selftest(void) {
    kira_psb_arena_t arena;
    if (kira_psb_arena_init(&arena) != KIRA_PSB_OK) {
        return -1;
    }

    /* 1. Root + child sandbox with KILL_ON_CLOSE and quotas */
    kira_psb_quota_t root_q = { .max_procs = 4U, .mem_soft_bytes = 512ULL, .mem_hard_bytes = 1024ULL };
    kira_psb_quota_t child_q = { .max_procs = 2U, .mem_soft_bytes = 256ULL, .mem_hard_bytes = 768ULL };
    uint32_t root_id = 0U;
    uint32_t child_id = 0U;

    if (kira_psb_sandbox_create(&arena, KIRA_PSB_NO_PARENT, "root",
                                KIRA_PSB_FLAG_KILL_ON_CLOSE, &root_q, &root_id) != KIRA_PSB_OK) {
        return -2;
    }
    if (kira_psb_sandbox_create(&arena, root_id, "child",
                                KIRA_PSB_FLAG_NONE, &child_q, &child_id) != KIRA_PSB_OK) {
        return -3;
    }

    /* 2. Spawn process, verify quota rollback on breach */
    kira_proc_token_t p1 = {0U, 0U};
    if (kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_BACKGROUND, 400ULL, &p1) != KIRA_PSB_OK) {
        return -4;
    }
    kira_proc_token_t p_fail = {0U, 0U};
    if (kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_EXTENSION, 500ULL, &p_fail) != KIRA_PSB_ERR_MEM_LIMIT) {
        return -5;
    }
    const kira_sandbox_t *root_sb = kira_psb_sandbox_get(&arena, root_id);
    if (root_sb == NULL || root_sb->active_procs != 1U || root_sb->mem_current_bytes != 400ULL) {
        return -6;
    }

    /* 3. Rundown-during-exit + exactly-once accounting fold + reap */
    if (kira_psb_proc_record_usage(&arena, p1, 1000ULL, 200ULL, 50ULL) != KIRA_PSB_OK) {
        return -7;
    }
    if (kira_psb_proc_acquire_rundown(&arena, p1) != KIRA_PSB_OK) {
        return -8;
    }
    if (kira_psb_proc_exit_thread(&arena, p1, 0, 42000ULL) != KIRA_PSB_OK) {
        return -9;
    }
    /* Reap must fail while rundown ref is held */
    kira_exit_record_t rec;
    if (kira_psb_proc_reap(&arena, p1, &rec) != KIRA_PSB_ERR_BUSY) {
        return -10;
    }
    /* Second fold attempt must be a no-op */
    bool folded_now = true;
    if (kira_psb_proc_fold_accounting(&arena, p1, &folded_now) != KIRA_PSB_OK || folded_now) {
        return -11;
    }
    if (kira_psb_proc_release_rundown(&arena, p1) != KIRA_PSB_OK) {
        return -12;
    }
    if (kira_psb_proc_reap(&arena, p1, &rec) != KIRA_PSB_OK || !rec.valid || rec.final_cpu_ns != 1000ULL) {
        return -13;
    }
    /* Stale token must be rejected */
    if (kira_psb_proc_signal(&arena, p1, 10U, 43000ULL) != KIRA_PSB_ERR_STALE) {
        return -14;
    }

    /* 4. Jetsam eviction order + KILL_ON_CLOSE */
    kira_proc_token_t leader = {0U, 0U};
    kira_proc_token_t ext = {0U, 0U};
    if (kira_psb_proc_create(&arena, root_id, KIRA_PSB_ROLE_LEADER, 100ULL, &leader) != KIRA_PSB_OK ||
        kira_psb_proc_create(&arena, child_id, KIRA_PSB_ROLE_EXTENSION, 100ULL, &ext) != KIRA_PSB_OK) {
        return -15;
    }
    kira_psb_jetsam_victim_t victim;
    if (kira_psb_select_jetsam_victim(&arena, root_id, &victim) != KIRA_PSB_OK ||
        victim.token.pid != ext.pid || victim.token.generation != ext.generation) {
        return -16;
    }

    uint32_t killed = 0U;
    if (kira_psb_sandbox_close_handle(&arena, root_id, 50000ULL, &killed) != KIRA_PSB_OK || killed != 2U) {
        return -17;
    }

    return 0;
}
