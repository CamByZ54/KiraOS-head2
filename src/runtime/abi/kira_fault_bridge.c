#include "kira_fault_bridge.h"

#include <string.h>

/*
 * N161 Kira-FaultBridge implementation.
 * Pure ISO C11, 0 B static .bss, zero heap allocations, zero libm.
 */

#define KIRA_FB_VALID_ENTRY_FLAGS \
    (KIRA_FB_ENTRY_FLAG_SEHOP | KIRA_FB_ENTRY_FLAG_CET_SS | KIRA_FB_ENTRY_FLAG_JIT)
#define KIRA_FB_VALID_CTX_FLAGS \
    (KIRA_FB_CTX_FLAG_SEHOP | KIRA_FB_CTX_FLAG_SHADOW_STACK)
#define KIRA_FB_VALID_STEP_FLAGS \
    (KIRA_FB_STEP_FLAG_END_OF_CHAIN)

/*
 * Contract:
 *   requires: kind is any kira_fb_unwind_kind_t enumerator value.
 *   ensures:  returns true iff kind is one of the 4 supported unwind formats.
 *   terminates: always, in O(1) time.
 *   effects:  none (pure).
 */
static bool kira_fb_kind_is_valid(kira_fb_unwind_kind_t kind) {
    switch (kind) {
        case KIRA_FB_UNWIND_MACHO_COMPACT:
        case KIRA_FB_UNWIND_PE_PDATA:
        case KIRA_FB_UNWIND_ELF_EHFRAME:
        case KIRA_FB_UNWIND_JIT_FDE:
            return true;
        case KIRA_FB_UNWIND_NONE:
        default:
            return false;
    }
}

/*
 * Contract:
 *   requires: addr is any 64-bit virtual address.
 *   ensures:  returns true iff (addr & 0x7ULL) == 0ULL.
 *   terminates: always, in O(1) time.
 *   effects:  none (pure).
 */
static bool kira_fb_addr_aligned_8(uint64_t addr) {
    return (addr & 0x7ULL) == 0ULL;
}

/*
 * Contract:
 *   requires: sp, low, high are 64-bit stack addresses.
 *   ensures:  returns true iff low != 0, low < high, and sp in [low, high].
 *   terminates: always, in O(1) time.
 *   effects:  none (pure).
 */
static bool kira_fb_sp_in_bounds(uint64_t sp, uint64_t low, uint64_t high) {
    return (low != 0ULL) && (low < high) && (sp >= low) && (sp <= high);
}

/*
 * Contract:
 *   requires: ctx != NULL; ctx->pc_history is a fixed KIRA_FB_PC_HISTORY_LEN vector.
 *   ensures:  returns true iff pc matches ctx->current_pc or any valid slot in
 *             ctx->pc_history[0 .. min(ctx->pc_history_count, KIRA_FB_PC_HISTORY_LEN) - 1].
 *   terminates: always, in at most KIRA_FB_PC_HISTORY_LEN iterations.
 *   effects:  none (reads ctx only).
 */
static bool kira_fb_pc_seen(const kira_fb_unwind_ctx_t *ctx, uint64_t pc) {
    uint32_t limit = ctx->pc_history_count;
    uint32_t i;

    if (limit > KIRA_FB_PC_HISTORY_LEN) {
        limit = KIRA_FB_PC_HISTORY_LEN;
    }
    if (pc == ctx->current_pc) {
        return true;
    }
    for (i = 0u; i < limit; ++i) {
        if (ctx->pc_history[i] == pc) {
            return true;
        }
    }
    return false;
}

/*
 * Contract:
 *   requires: ctx != NULL.
 *   ensures:  writes pc into ctx->pc_history[idx] with idx in [0, KIRA_FB_PC_HISTORY_LEN - 1],
 *             advances pc_history_head modulo KIRA_FB_PC_HISTORY_LEN, and saturates
 *             pc_history_count at KIRA_FB_PC_HISTORY_LEN.
 *   terminates: always, in O(1) time.
 *   effects:  mutates ctx->pc_history, ctx->pc_history_head, ctx->pc_history_count.
 */
static void kira_fb_pc_history_push(kira_fb_unwind_ctx_t *ctx, uint64_t pc) {
    uint32_t idx = ctx->pc_history_head % KIRA_FB_PC_HISTORY_LEN;
    ctx->pc_history[idx] = pc;
    ctx->pc_history_head = (idx + 1u) % KIRA_FB_PC_HISTORY_LEN;
    if (ctx->pc_history_count < KIRA_FB_PC_HISTORY_LEN) {
        ctx->pc_history_count++;
    }
}

/*
 * Contract:
 *   requires: arena points to caller-owned storage of sizeof(kira_fb_arena_t) or is NULL.
 *   ensures:  if arena == NULL returns KIRA_FB_ERR_INVALID; otherwise zeroes *arena,
 *             initializes seqlock to 0 (even/unlocked), count = 0, sealed = 0, returns KIRA_FB_OK.
 *   terminates: always, in O(sizeof(*arena)) time.
 *   effects:  mutates *arena; zero heap allocations, zero static state.
 */
kira_fb_err_t kira_fb_arena_init(kira_fb_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    memset(arena, 0, sizeof(*arena));
    atomic_init(&arena->seqlock, 0ULL);
    arena->count = 0u;
    arena->sealed = 0u;
    return KIRA_FB_OK;
}

/*
 * Contract:
 *   requires: arena and entry are valid pointers (or NULL for error return);
 *             entry->text_start != 0, entry->text_start < entry->text_end,
 *             entry->unwind_table != 0, entry->unwind_size > 0,
 *             entry->unwind_table + entry->unwind_size does not overflow uint64_t,
 *             entry->flags uses only KIRA_FB_VALID_ENTRY_FLAGS.
 *   ensures:  on KIRA_FB_OK, entry is inserted into arena->entries[0 .. count-1] sorted by
 *             text_start with no overlapping [text_start, text_end) intervals, and seqlock
 *             is incremented by 2 (even). On error, *arena is unmodified.
 *   terminates: always, in at most 2 * KIRA_FB_MAX_UNWIND_ENTRIES iterations.
 *   effects:  mutates *arena on success; zero heap allocations.
 */
kira_fb_err_t kira_fb_arena_register(kira_fb_arena_t *arena,
                                     const kira_fb_unwind_entry_t *entry) {
    uint64_t seq;
    uint32_t i;
    uint32_t insert_pos;

    if (arena == NULL || entry == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (arena->sealed != 0u) {
        return KIRA_FB_ERR_SEALED;
    }
    if (!kira_fb_kind_is_valid(entry->kind)) {
        return KIRA_FB_ERR_INVALID;
    }
    if ((entry->flags & ~KIRA_FB_VALID_ENTRY_FLAGS) != 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    if (entry->text_start == 0ULL || entry->text_start >= entry->text_end) {
        return KIRA_FB_ERR_INVALID;
    }
    if (entry->unwind_table == 0ULL || entry->unwind_size == 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    if (entry->unwind_table > UINT64_MAX - (uint64_t)entry->unwind_size) {
        return KIRA_FB_ERR_INVALID;
    }
    if (arena->count >= KIRA_FB_MAX_UNWIND_ENTRIES) {
        return KIRA_FB_ERR_FULL;
    }

    /* Check for overlapping [text_start, text_end) ranges and find sorted slot */
    insert_pos = arena->count;
    for (i = 0u; i < arena->count; ++i) {
        const kira_fb_unwind_entry_t *cur = &arena->entries[i];
        if (entry->text_start < cur->text_end && cur->text_start < entry->text_end) {
            return KIRA_FB_ERR_OVERLAP;
        }
        if (insert_pos == arena->count && entry->text_start < cur->text_start) {
            insert_pos = i;
        }
    }

    if (insert_pos > arena->count) {
        return KIRA_FB_ERR_INVALID;
    }

    /* 64-bit seqlock writer begin (odd sequence) */
    seq = atomic_load_explicit(&arena->seqlock, memory_order_relaxed);
    atomic_store_explicit(&arena->seqlock, seq + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_release);

    for (i = arena->count; i > insert_pos; --i) {
        arena->entries[i] = arena->entries[i - 1u];
    }
    arena->entries[insert_pos] = *entry;
    arena->count++;

    /* 64-bit seqlock writer end (even sequence) */
    atomic_store_explicit(&arena->seqlock, seq + 2ULL, memory_order_release);
    return KIRA_FB_OK;
}

/*
 * Contract:
 *   requires: arena != NULL (or NULL for KIRA_FB_ERR_INVALID).
 *   ensures:  marks arena->sealed = 1 under seqlock protection and returns KIRA_FB_OK.
 *   terminates: always, in O(1) time.
 *   effects:  mutates arena->seqlock and arena->sealed.
 */
kira_fb_err_t kira_fb_arena_seal(kira_fb_arena_t *arena) {
    uint64_t seq;

    if (arena == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (arena->sealed != 0u) {
        return KIRA_FB_OK;
    }

    seq = atomic_load_explicit(&arena->seqlock, memory_order_relaxed);
    atomic_store_explicit(&arena->seqlock, seq + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_release);

    arena->sealed = 1u;

    atomic_store_explicit(&arena->seqlock, seq + 2ULL, memory_order_release);
    return KIRA_FB_OK;
}

/*
 * Contract:
 *   requires: arena != NULL, out_entry != NULL, pc != 0ULL.
 *   ensures:  performs lock-free seqlock binary search over arena->entries[0 .. min(count, 64)-1];
 *             if a consistent snapshot contains an entry with pc in [text_start, text_end),
 *             writes it to *out_entry and returns KIRA_FB_OK; otherwise returns
 *             KIRA_FB_ERR_NOT_FOUND, KIRA_FB_ERR_CONTENDED, or KIRA_FB_ERR_INVALID.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES * log2(KIRA_FB_MAX_UNWIND_ENTRIES) steps.
 *   effects:  writes *out_entry only on KIRA_FB_OK; zero mutations to *arena.
 */
kira_fb_err_t kira_fb_arena_lookup(const kira_fb_arena_t *arena,
                                   uint64_t pc,
                                   kira_fb_unwind_entry_t *out_entry) {
    uint32_t attempt;

    if (arena == NULL || out_entry == NULL || pc == 0ULL) {
        return KIRA_FB_ERR_INVALID;
    }

    for (attempt = 0u; attempt < KIRA_FB_SEQLOCK_MAX_RETRIES; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&arena->seqlock, memory_order_acquire);
        uint64_t s2;
        uint32_t n;
        uint32_t lo;
        uint32_t hi;
        bool found = false;
        kira_fb_unwind_entry_t candidate;

        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }

        memset(&candidate, 0, sizeof(candidate));
        n = arena->count;
        if (n > KIRA_FB_MAX_UNWIND_ENTRIES) {
            n = KIRA_FB_MAX_UNWIND_ENTRIES;
        }

        lo = 0u;
        hi = n;
        while (lo < hi) {
            uint32_t mid = lo + ((hi - lo) / 2u);
            uint64_t start = arena->entries[mid].text_start;
            uint64_t end = arena->entries[mid].text_end;
            if (start == 0ULL || start >= end) {
                break;
            }
            if (pc < start) {
                hi = mid;
            } else if (pc >= end) {
                lo = mid + 1u;
            } else {
                candidate = arena->entries[mid];
                found = true;
                break;
            }
        }

        atomic_thread_fence(memory_order_acquire);
        s2 = atomic_load_explicit(&arena->seqlock, memory_order_relaxed);
        if (s1 == s2) {
            if (found) {
                *out_entry = candidate;
                return KIRA_FB_OK;
            }
            return KIRA_FB_ERR_NOT_FOUND;
        }
    }

    return KIRA_FB_ERR_CONTENDED;
}

/*
 * Contract (Fault/Signal Translation):
 *   requires: out_rec != NULL; posix_sig is a positive POSIX signal number;
 *             posix_code is a POSIX si_code selector; fault_pc and fault_addr
 *             are 64-bit architectural fault addresses (fault_addr may be 0 for
 *             NULL dereferences or non-memory faults).
 *   ensures:  if out_rec == NULL returns KIRA_FB_ERR_INVALID.
 *             if posix_sig <= 0 zeroes *out_rec and returns KIRA_FB_ERR_INVALID.
 *             if posix_sig is in {ILL, TRAP, ABRT, BUS, FPE, SEGV, SYS}, populates
 *             *out_rec with deterministic Darwin Mach exception type/code, Windows
 *             NTSTATUS, fault_flags, fault_pc, and fault_addr, and returns KIRA_FB_OK.
 *             otherwise zeroes *out_rec and returns KIRA_FB_ERR_UNSUPPORTED.
 *   terminates: always, in O(1) time (branch-bounded switch, no loops).
 *   effects:  mutates *out_rec only; zero heap allocations, zero global/static state.
 */
kira_fb_err_t kira_fb_map_posix_signal(int posix_sig,
                                       int posix_code,
                                       uint64_t fault_pc,
                                       uint64_t fault_addr,
                                       kira_fb_record_t *out_rec) {
    kira_fb_record_t rec;

    if (out_rec == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (posix_sig <= 0) {
        memset(out_rec, 0, sizeof(*out_rec));
        return KIRA_FB_ERR_INVALID;
    }

    memset(&rec, 0, sizeof(rec));
    rec.posix_sig = (int32_t)posix_sig;
    rec.posix_code = (int32_t)posix_code;
    rec.fault_pc = fault_pc;
    rec.fault_addr = fault_addr;

    switch (posix_sig) {
        case KIRA_FB_SIG_SEGV:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_BAD_ACCESS;
            rec.mach_exc_code = (posix_code == 2)
                                    ? KIRA_FB_MACH_KERN_PROTECTION_FAILURE
                                    : KIRA_FB_MACH_KERN_INVALID_ADDRESS;
            rec.ntstatus = KIRA_FB_NTSTATUS_ACCESS_VIOLATION;
            rec.fault_flags = KIRA_FB_FAULT_FLAG_MEMORY;
            break;

        case KIRA_FB_SIG_BUS:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_BAD_ACCESS;
            rec.mach_exc_code = KIRA_FB_MACH_KERN_PROTECTION_FAILURE;
            rec.ntstatus = (posix_code == KIRA_FB_BUS_ADRALN)
                               ? KIRA_FB_NTSTATUS_DATATYPE_MISALIGNMENT
                               : KIRA_FB_NTSTATUS_IN_PAGE_ERROR;
            rec.fault_flags = KIRA_FB_FAULT_FLAG_MEMORY;
            break;

        case KIRA_FB_SIG_ILL:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_BAD_INSTRUCTION;
            rec.mach_exc_code = KIRA_FB_MACH_CODE_NONE;
            rec.ntstatus = KIRA_FB_NTSTATUS_ILLEGAL_INSTRUCTION;
            rec.fault_flags = KIRA_FB_FAULT_FLAG_INSTRUCTION;
            break;

        case KIRA_FB_SIG_FPE:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_ARITHMETIC;
            rec.mach_exc_code = KIRA_FB_MACH_CODE_NONE;
            rec.ntstatus = (posix_code == KIRA_FB_FPE_FLTINV)
                               ? KIRA_FB_NTSTATUS_FLOAT_INVALID_OP
                               : KIRA_FB_NTSTATUS_INTEGER_DIVIDE_BY_ZERO;
            rec.fault_flags = KIRA_FB_FAULT_FLAG_ARITHMETIC;
            break;

        case KIRA_FB_SIG_TRAP:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_BREAKPOINT;
            rec.mach_exc_code = KIRA_FB_MACH_CODE_NONE;
            rec.ntstatus = KIRA_FB_NTSTATUS_BREAKPOINT;
            rec.fault_flags = KIRA_FB_FAULT_FLAG_INSTRUCTION;
            break;

        case KIRA_FB_SIG_ABRT:
        case KIRA_FB_SIG_SYS:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_SOFTWARE;
            rec.mach_exc_code = KIRA_FB_MACH_CODE_NONE;
            rec.ntstatus = KIRA_FB_NTSTATUS_NONCONTINUABLE;
            rec.fault_flags = KIRA_FB_FAULT_FLAG_FATAL;
            break;

        default:
            memset(out_rec, 0, sizeof(*out_rec));
            return KIRA_FB_ERR_UNSUPPORTED;
    }

    *out_rec = rec;
    return KIRA_FB_OK;
}

/*
 * Contract:
 *   requires: ctx != NULL, initial_pc != 0ULL, nested_faults <= KIRA_FB_MAX_NESTED_FAULTS,
 *             stack_low_limit != 0ULL, stack_low_limit < stack_high_limit,
 *             initial_sp in [stack_low_limit, stack_high_limit] and 8-byte aligned,
 *             flags uses only KIRA_FB_VALID_CTX_FLAGS.
 *   ensures:  on KIRA_FB_OK, *ctx is initialized with depth = 0, sehop_sentinel_addr =
 *             KIRA_FB_SEHOP_SENTINEL, and initial_pc recorded in pc_history.
 *             on error, *ctx is unmodified.
 *   terminates: always, in O(1) time.
 *   effects:  mutates *ctx only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_unwind_ctx_init(kira_fb_unwind_ctx_t *ctx,
                                      uint64_t stack_low_limit,
                                      uint64_t stack_high_limit,
                                      uint64_t initial_pc,
                                      uint64_t initial_sp,
                                      uint32_t nested_faults,
                                      uint32_t flags) {
    if (ctx == NULL || initial_pc == 0ULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if ((flags & ~KIRA_FB_VALID_CTX_FLAGS) != 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    if (nested_faults > KIRA_FB_MAX_NESTED_FAULTS) {
        return KIRA_FB_ERR_NESTED_LIMIT;
    }
    if (!kira_fb_sp_in_bounds(initial_sp, stack_low_limit, stack_high_limit) ||
        !kira_fb_addr_aligned_8(initial_sp)) {
        return KIRA_FB_ERR_STACK_BOUNDS;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->stack_low_limit = stack_low_limit;
    ctx->stack_high_limit = stack_high_limit;
    ctx->sehop_sentinel_addr = KIRA_FB_SEHOP_SENTINEL;
    ctx->current_pc = initial_pc;
    ctx->current_sp = initial_sp;
    ctx->nested_faults = nested_faults;
    ctx->flags = flags;
    kira_fb_pc_history_push(ctx, initial_pc);
    return KIRA_FB_OK;
}

/*
 * Contract:
 *   requires: ctx != NULL, ssp_low_limit != 0ULL, ssp_low_limit < ssp_high_limit,
 *             initial_ssp in [ssp_low_limit, ssp_high_limit] and 8-byte aligned.
 *   ensures:  on KIRA_FB_OK, configures shadow stack bounds and enables
 *             KIRA_FB_CTX_FLAG_SHADOW_STACK in ctx->flags.
 *   terminates: always, in O(1) time.
 *   effects:  mutates *ctx only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_unwind_ctx_set_shadow_stack(kira_fb_unwind_ctx_t *ctx,
                                                  uint64_t ssp_low_limit,
                                                  uint64_t ssp_high_limit,
                                                  uint64_t initial_ssp) {
    if (ctx == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (!kira_fb_sp_in_bounds(initial_ssp, ssp_low_limit, ssp_high_limit) ||
        !kira_fb_addr_aligned_8(initial_ssp)) {
        return KIRA_FB_ERR_SHADOW_STACK;
    }

    ctx->ssp_low_limit = ssp_low_limit;
    ctx->ssp_high_limit = ssp_high_limit;
    ctx->current_ssp = initial_ssp;
    ctx->flags |= KIRA_FB_CTX_FLAG_SHADOW_STACK;
    return KIRA_FB_OK;
}

/*
 * Contract:
 *   requires: ctx != NULL, sentinel_addr != 0ULL.
 *   ensures:  sets ctx->sehop_sentinel_addr and enables KIRA_FB_CTX_FLAG_SEHOP.
 *   terminates: always, in O(1) time.
 *   effects:  mutates *ctx only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_unwind_ctx_set_sehop(kira_fb_unwind_ctx_t *ctx,
                                           uint64_t sentinel_addr) {
    if (ctx == NULL || sentinel_addr == 0ULL) {
        return KIRA_FB_ERR_INVALID;
    }
    ctx->sehop_sentinel_addr = sentinel_addr;
    ctx->flags |= KIRA_FB_CTX_FLAG_SEHOP;
    return KIRA_FB_OK;
}

/*
 * Contract (Fault Unwind Step Verification):
 *   requires: arena != NULL, ctx != NULL, step != NULL;
 *             step->step_flags uses only KIRA_FB_VALID_STEP_FLAGS.
 *   ensures:  fail-closed verification of nested fault limit, depth limit, stack bounds &
 *             alignment & strict monotonic SP progression, PC cycle detection over
 *             pc_history[KIRA_FB_PC_HISTORY_LEN], arena lookup, SEHOP chain/sentinel integrity,
 *             and CET/ARM64 GCS shadow-stack monotonic SSP & return-PC match.
 *             On error, *ctx is unmodified; on KIRA_FB_OK, *ctx is updated atomically
 *             and *out_entry (if non-NULL) receives the resolved unwind entry.
 *   terminates: always, bounded by kira_fb_pc_seen and kira_fb_arena_lookup.
 *   effects:  mutates *ctx and optional *out_entry only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_step_unwind(const kira_fb_arena_t *arena,
                                  kira_fb_unwind_ctx_t *ctx,
                                  const kira_fb_step_in_t *step,
                                  kira_fb_unwind_entry_t *out_entry) {
    kira_fb_unwind_entry_t resolved;
    bool has_resolved = false;
    bool end_of_chain;
    bool enforce_sehop;
    bool enforce_shadow;
    bool step_hit_sentinel = false;

    if (arena == NULL || ctx == NULL || step == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if ((step->step_flags & ~KIRA_FB_VALID_STEP_FLAGS) != 0u) {
        return KIRA_FB_ERR_INVALID;
    }

    /* 1. Nested fault depth and total unwind depth caps */
    if (ctx->nested_faults > KIRA_FB_MAX_NESTED_FAULTS) {
        return KIRA_FB_ERR_NESTED_LIMIT;
    }
    if (ctx->depth >= KIRA_FB_MAX_UNWIND_DEPTH) {
        return KIRA_FB_ERR_DEPTH_LIMIT;
    }

    /* 2. Stack bounds [low_limit, high_limit], 8-byte alignment, and monotonic upward progression */
    if (!kira_fb_sp_in_bounds(ctx->current_sp, ctx->stack_low_limit, ctx->stack_high_limit) ||
        !kira_fb_addr_aligned_8(ctx->current_sp) ||
        !kira_fb_sp_in_bounds(step->next_sp, ctx->stack_low_limit, ctx->stack_high_limit) ||
        !kira_fb_addr_aligned_8(step->next_sp) ||
        step->next_sp <= ctx->current_sp) {
        return KIRA_FB_ERR_STACK_BOUNDS;
    }

    end_of_chain = (step->step_flags & KIRA_FB_STEP_FLAG_END_OF_CHAIN) != 0u;
    memset(&resolved, 0, sizeof(resolved));

    /* 3. PC validity, 8-slot pc_history[8] cycle check, and arena lookup */
    if (!end_of_chain) {
        kira_fb_err_t lookup_rc;

        if (step->next_pc == 0ULL) {
            return KIRA_FB_ERR_INVALID;
        }
        if (kira_fb_pc_seen(ctx, step->next_pc)) {
            return KIRA_FB_ERR_CYCLE;
        }

        lookup_rc = kira_fb_arena_lookup(arena, step->next_pc, &resolved);
        if (lookup_rc != KIRA_FB_OK) {
            return lookup_rc;
        }
        has_resolved = true;
    }

    enforce_sehop = ((ctx->flags & KIRA_FB_CTX_FLAG_SEHOP) != 0u) ||
                    (has_resolved && ((resolved.flags & KIRA_FB_ENTRY_FLAG_SEHOP) != 0u));
    enforce_shadow = ((ctx->flags & KIRA_FB_CTX_FLAG_SHADOW_STACK) != 0u) ||
                     (has_resolved && ((resolved.flags & KIRA_FB_ENTRY_FLAG_CET_SS) != 0u));

    /* 4. SEHOP sentinel validation */
    if (enforce_sehop) {
        uint64_t expected_sentinel = (ctx->sehop_sentinel_addr != 0ULL)
                                         ? ctx->sehop_sentinel_addr
                                         : KIRA_FB_SEHOP_SENTINEL;
        bool is_sentinel = (step->seh_next_record == expected_sentinel) ||
                           (step->seh_next_record == KIRA_FB_SEHOP_SENTINEL);

        if (is_sentinel) {
            step_hit_sentinel = true;
        } else if (end_of_chain) {
            if (ctx->sehop_verified == 0u) {
                return KIRA_FB_ERR_SEHOP;
            }
        } else {
            if (step->seh_next_record == 0ULL ||
                !kira_fb_sp_in_bounds(step->seh_next_record,
                                      ctx->stack_low_limit,
                                      ctx->stack_high_limit) ||
                !kira_fb_addr_aligned_8(step->seh_next_record) ||
                step->seh_next_record < ctx->current_sp) {
                return KIRA_FB_ERR_SEHOP;
            }
        }
    }

    /* 5. CET / ARM64 GCS shadow-stack step validation */
    if (enforce_shadow) {
        if (!kira_fb_sp_in_bounds(ctx->current_ssp, ctx->ssp_low_limit, ctx->ssp_high_limit) ||
            !kira_fb_addr_aligned_8(ctx->current_ssp) ||
            !kira_fb_sp_in_bounds(step->next_ssp, ctx->ssp_low_limit, ctx->ssp_high_limit) ||
            !kira_fb_addr_aligned_8(step->next_ssp) ||
            step->next_ssp <= ctx->current_ssp) {
            return KIRA_FB_ERR_SHADOW_STACK;
        }
        if (!end_of_chain && step->shadow_return_pc != step->next_pc) {
            return KIRA_FB_ERR_SHADOW_STACK;
        }
    }

    /* All invariants verified; commit step atomically to caller context */
    ctx->current_sp = step->next_sp;
    if (enforce_shadow) {
        ctx->current_ssp = step->next_ssp;
    }
    if (step_hit_sentinel) {
        ctx->sehop_verified = 1u;
    }
    if (!end_of_chain) {
        ctx->current_pc = step->next_pc;
        kira_fb_pc_history_push(ctx, step->next_pc);
    }
    ctx->depth++;

    if (out_entry != NULL) {
        *out_entry = resolved;
    }
    return KIRA_FB_OK;
}

int kira_fb_selftest(void) {
    kira_fb_arena_t arena;
    kira_fb_unwind_entry_t e_macho;
    kira_fb_unwind_entry_t e_pe;
    kira_fb_unwind_entry_t e_elf;
    kira_fb_unwind_entry_t e_jit;
    kira_fb_unwind_entry_t e_overlap;
    kira_fb_unwind_entry_t found;
    kira_fb_record_t rec;
    kira_fb_unwind_ctx_t ctx;
    kira_fb_step_in_t step;
    uint32_t i;

    /* 1. Arena init, 4 unwind kinds, overlap rejection, seal, lookup */
    if (kira_fb_arena_init(&arena) != KIRA_FB_OK) {
        return -1;
    }

    e_macho.text_start = 0x100000ULL;
    e_macho.text_end = 0x110000ULL;
    e_macho.unwind_table = 0x180000ULL;
    e_macho.unwind_size = 4096u;
    e_macho.image_id = 1u;
    e_macho.kind = KIRA_FB_UNWIND_MACHO_COMPACT;
    e_macho.flags = KIRA_FB_ENTRY_FLAG_CET_SS;

    e_pe.text_start = 0x200000ULL;
    e_pe.text_end = 0x220000ULL;
    e_pe.unwind_table = 0x280000ULL;
    e_pe.unwind_size = 2048u;
    e_pe.image_id = 2u;
    e_pe.kind = KIRA_FB_UNWIND_PE_PDATA;
    e_pe.flags = KIRA_FB_ENTRY_FLAG_SEHOP | KIRA_FB_ENTRY_FLAG_CET_SS;

    e_elf.text_start = 0x300000ULL;
    e_elf.text_end = 0x340000ULL;
    e_elf.unwind_table = 0x380000ULL;
    e_elf.unwind_size = 8192u;
    e_elf.image_id = 3u;
    e_elf.kind = KIRA_FB_UNWIND_ELF_EHFRAME;
    e_elf.flags = KIRA_FB_ENTRY_FLAG_CET_SS;

    e_jit.text_start = 0x400000ULL;
    e_jit.text_end = 0x410000ULL;
    e_jit.unwind_table = 0x480000ULL;
    e_jit.unwind_size = 1024u;
    e_jit.image_id = 4u;
    e_jit.kind = KIRA_FB_UNWIND_JIT_FDE;
    e_jit.flags = KIRA_FB_ENTRY_FLAG_JIT | KIRA_FB_ENTRY_FLAG_CET_SS;

    /* Reject unwind_table + unwind_size 64-bit address wraparound */
    e_overlap = e_jit;
    e_overlap.text_start = 0x500000ULL;
    e_overlap.text_end = 0x510000ULL;
    e_overlap.unwind_table = UINT64_MAX - 15ULL;
    e_overlap.unwind_size = 64u;
    if (kira_fb_arena_register(&arena, &e_overlap) != KIRA_FB_ERR_INVALID) {
        return -29;
    }

    /* Register out of order to verify sorted insertion */
    if (kira_fb_arena_register(&arena, &e_elf) != KIRA_FB_OK ||
        kira_fb_arena_register(&arena, &e_macho) != KIRA_FB_OK ||
        kira_fb_arena_register(&arena, &e_jit) != KIRA_FB_OK ||
        kira_fb_arena_register(&arena, &e_pe) != KIRA_FB_OK) {
        return -2;
    }

    e_overlap = e_pe;
    e_overlap.text_start = 0x210000ULL;
    e_overlap.text_end = 0x230000ULL;
    if (kira_fb_arena_register(&arena, &e_overlap) != KIRA_FB_ERR_OVERLAP) {
        return -3;
    }

    if (kira_fb_arena_seal(&arena) != KIRA_FB_OK) {
        return -4;
    }
    e_overlap.text_start = 0x500000ULL;
    e_overlap.text_end = 0x510000ULL;
    if (kira_fb_arena_register(&arena, &e_overlap) != KIRA_FB_ERR_SEALED) {
        return -5;
    }

    if (kira_fb_arena_lookup(&arena, 0x100500ULL, &found) != KIRA_FB_OK ||
        found.kind != KIRA_FB_UNWIND_MACHO_COMPACT) {
        return -6;
    }
    if (kira_fb_arena_lookup(&arena, 0x200500ULL, &found) != KIRA_FB_OK ||
        found.kind != KIRA_FB_UNWIND_PE_PDATA) {
        return -7;
    }
    if (kira_fb_arena_lookup(&arena, 0x300500ULL, &found) != KIRA_FB_OK ||
        found.kind != KIRA_FB_UNWIND_ELF_EHFRAME) {
        return -8;
    }
    if (kira_fb_arena_lookup(&arena, 0x400500ULL, &found) != KIRA_FB_OK ||
        found.kind != KIRA_FB_UNWIND_JIT_FDE) {
        return -9;
    }
    if (kira_fb_arena_lookup(&arena, 0x999999ULL, &found) != KIRA_FB_ERR_NOT_FOUND) {
        return -10;
    }

    /* 2. Cross-OS POSIX signal mapping */
    if (kira_fb_map_posix_signal(KIRA_FB_SIG_SEGV, 1, 0x100100ULL, 0xDEAD0000ULL, &rec) != KIRA_FB_OK ||
        rec.mach_exc_type != KIRA_FB_MACH_EXC_BAD_ACCESS ||
        rec.ntstatus != KIRA_FB_NTSTATUS_ACCESS_VIOLATION) {
        return -11;
    }
    if (kira_fb_map_posix_signal(KIRA_FB_SIG_ILL, 0, 0x200100ULL, 0ULL, &rec) != KIRA_FB_OK ||
        rec.mach_exc_type != KIRA_FB_MACH_EXC_BAD_INSTRUCTION ||
        rec.ntstatus != KIRA_FB_NTSTATUS_ILLEGAL_INSTRUCTION) {
        return -12;
    }
    if (kira_fb_map_posix_signal(KIRA_FB_SIG_FPE, KIRA_FB_FPE_INTDIV, 0x300100ULL, 0ULL, &rec) != KIRA_FB_OK ||
        rec.mach_exc_type != KIRA_FB_MACH_EXC_ARITHMETIC ||
        rec.ntstatus != KIRA_FB_NTSTATUS_INTEGER_DIVIDE_BY_ZERO) {
        return -13;
    }
    if (kira_fb_map_posix_signal(99, 0, 0ULL, 0ULL, &rec) != KIRA_FB_ERR_UNSUPPORTED) {
        return -14;
    }
    if (kira_fb_map_posix_signal(0, 0, 0ULL, 0ULL, &rec) != KIRA_FB_ERR_INVALID ||
        kira_fb_map_posix_signal(-1, 0, 0ULL, 0ULL, &rec) != KIRA_FB_ERR_INVALID) {
        return -30;
    }

    /* 3. Nested fault limit (> 4 rejected) */
    if (kira_fb_unwind_ctx_init(&ctx, 0x700000ULL, 0x710000ULL,
                                0x100100ULL, 0x700100ULL, 5u,
                                KIRA_FB_CTX_FLAG_NONE) != KIRA_FB_ERR_NESTED_LIMIT) {
        return -15;
    }

    /* 4. Valid unwind with SEHOP + CET/ARM64 GCS shadow stack */
    if (kira_fb_unwind_ctx_init(&ctx, 0x700000ULL, 0x710000ULL,
                                0x100100ULL, 0x700100ULL, 4u,
                                KIRA_FB_CTX_FLAG_SEHOP | KIRA_FB_CTX_FLAG_SHADOW_STACK) != KIRA_FB_OK) {
        return -16;
    }
    if (kira_fb_unwind_ctx_set_shadow_stack(&ctx, 0x800000ULL, 0x810000ULL, 0x800100ULL) != KIRA_FB_OK) {
        return -17;
    }
    if (kira_fb_unwind_ctx_set_sehop(&ctx, 0x70FFF8ULL) != KIRA_FB_OK) {
        return -18;
    }

    /* Step into PE .pdata frame */
    memset(&step, 0, sizeof(step));
    step.next_pc = 0x200200ULL;
    step.next_sp = 0x700140ULL;
    step.next_ssp = 0x800108ULL;
    step.shadow_return_pc = 0x200200ULL;
    step.seh_next_record = 0x700180ULL;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_OK ||
        found.kind != KIRA_FB_UNWIND_PE_PDATA) {
        return -19;
    }

    /* Unknown step_flags must fail closed */
    step.step_flags = 0x80u;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_ERR_INVALID) {
        return -31;
    }
    step.step_flags = KIRA_FB_STEP_FLAG_NONE;

    /* Shadow-stack return PC mismatch must fail closed */
    step.next_pc = 0x300200ULL;
    step.next_sp = 0x700180ULL;
    step.next_ssp = 0x800110ULL;
    step.shadow_return_pc = 0x300204ULL;
    step.seh_next_record = 0x70FFF8ULL;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_ERR_SHADOW_STACK) {
        return -20;
    }

    /* Stack bounds violation (non-monotonic SP) must fail closed */
    step.next_sp = 0x700140ULL;
    step.shadow_return_pc = 0x300200ULL;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_ERR_STACK_BOUNDS) {
        return -21;
    }

    /* SEHOP corrupted chain (null next record) must fail closed */
    step.next_sp = 0x700180ULL;
    step.seh_next_record = 0ULL;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_ERR_SEHOP) {
        return -22;
    }

    /* Cycle detection against pc_history[8] (revisit 0x100100ULL) */
    step.next_pc = 0x100100ULL;
    step.shadow_return_pc = 0x100100ULL;
    step.seh_next_record = 0x70FFF8ULL;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_ERR_CYCLE) {
        return -23;
    }

    /* Valid terminal step hitting SEHOP sentinel */
    step.next_pc = 0ULL;
    step.next_sp = 0x7001C0ULL;
    step.next_ssp = 0x800110ULL;
    step.shadow_return_pc = 0ULL;
    step.seh_next_record = 0x70FFF8ULL;
    step.step_flags = KIRA_FB_STEP_FLAG_END_OF_CHAIN;
    if (kira_fb_step_unwind(&arena, &ctx, &step, &found) != KIRA_FB_OK ||
        ctx.sehop_verified != 1u) {
        return -24;
    }

    /* 5. Max unwind depth 256 cap */
    if (kira_fb_unwind_ctx_init(&ctx, 0x700000ULL, 0x720000ULL,
                                0x300000ULL, 0x700000ULL, 0u,
                                KIRA_FB_CTX_FLAG_SHADOW_STACK) != KIRA_FB_OK) {
        return -25;
    }
    if (kira_fb_unwind_ctx_set_shadow_stack(&ctx, 0x800000ULL, 0x820000ULL, 0x800000ULL) != KIRA_FB_OK) {
        return -26;
    }
    for (i = 0u; i < KIRA_FB_MAX_UNWIND_DEPTH; ++i) {
        uint64_t next_pc = 0x300008ULL + ((uint64_t)i * 8ULL);
        memset(&step, 0, sizeof(step));
        step.next_pc = next_pc;
        step.next_sp = 0x700008ULL + ((uint64_t)i * 8ULL);
        step.next_ssp = 0x800008ULL + ((uint64_t)i * 8ULL);
        step.shadow_return_pc = next_pc;
        if (kira_fb_step_unwind(&arena, &ctx, &step, NULL) != KIRA_FB_OK) {
            return -27;
        }
    }
    memset(&step, 0, sizeof(step));
    step.next_pc = 0x302000ULL;
    step.next_sp = 0x701000ULL;
    step.next_ssp = 0x801000ULL;
    step.shadow_return_pc = 0x302000ULL;
    if (kira_fb_step_unwind(&arena, &ctx, &step, NULL) != KIRA_FB_ERR_DEPTH_LIMIT) {
        return -28;
    }

    return 0;
}
