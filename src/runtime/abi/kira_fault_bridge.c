#include "kira_fault_bridge.h"

#include <string.h>

/*
 * Kira-FaultBridge implementation.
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
 * Contract: kira_fb_table_register
 *   requires:   seqlock, count, entries, entry non-NULL; capacity > 0; sealed == 0.
 *   ensures:    inserts validated entry in sorted text_start order with no range overlap,
 *               updating *count and seqlock; returns KIRA_FB_ERR_INVALID on malformed entry
 *               or corrupted count > capacity.
 *   terminates: always, in at most 2 * capacity iterations.
 *   effects:    mutates *seqlock, *count, and entries[0 .. *count].
 */
static kira_fb_err_t kira_fb_table_register(kira_fb_atomic_u64_t *seqlock,
                                            uint32_t *count,
                                            uint32_t capacity,
                                            uint32_t sealed,
                                            kira_fb_unwind_entry_t *entries,
                                            const kira_fb_unwind_entry_t *entry) {
    uint64_t seq;
    uint32_t i;
    uint32_t insert_pos;
    uint32_t cur_count;

    if (seqlock == NULL || count == NULL || entries == NULL || entry == NULL || capacity == 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    if (sealed != 0u) {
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
    cur_count = *count;
    if (cur_count > capacity) {
        return KIRA_FB_ERR_INVALID;
    }
    if (cur_count == capacity) {
        return KIRA_FB_ERR_FULL;
    }

    /* Check for overlapping [text_start, text_end) ranges and find sorted slot */
    insert_pos = cur_count;
    for (i = 0u; i < cur_count; ++i) {
        const kira_fb_unwind_entry_t *cur = &entries[i];
        if (entry->text_start < cur->text_end && cur->text_start < entry->text_end) {
            return KIRA_FB_ERR_OVERLAP;
        }
        if (insert_pos == cur_count && entry->text_start < cur->text_start) {
            insert_pos = i;
        }
    }

    if (insert_pos > cur_count) {
        return KIRA_FB_ERR_INVALID;
    }

    /* 64-bit seqlock writer begin (odd sequence) */
    seq = atomic_load_explicit(seqlock, memory_order_relaxed);
    atomic_store_explicit(seqlock, seq + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_release);

    for (i = cur_count; i > insert_pos; --i) {
        entries[i] = entries[i - 1u];
    }
    entries[insert_pos] = *entry;
    *count = cur_count + 1u;

    /* 64-bit seqlock writer end (even sequence) */
    atomic_store_explicit(seqlock, seq + 2ULL, memory_order_release);
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_table_seal
 *   requires:   seqlock != NULL, sealed != NULL.
 *   ensures:    sets *sealed = 1 under seqlock protection and returns KIRA_FB_OK.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *seqlock and *sealed.
 */
static kira_fb_err_t kira_fb_table_seal(kira_fb_atomic_u64_t *seqlock, uint32_t *sealed) {
    uint64_t seq;

    if (seqlock == NULL || sealed == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (*sealed != 0u) {
        return KIRA_FB_OK;
    }

    seq = atomic_load_explicit(seqlock, memory_order_relaxed);
    atomic_store_explicit(seqlock, seq + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_release);

    *sealed = 1u;

    atomic_store_explicit(seqlock, seq + 2ULL, memory_order_release);
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_table_lookup
 *   requires:   seqlock, entries, out_entry non-NULL; pc != 0ULL; capacity > 0.
 *   ensures:    performs lock-free seqlock binary search over entries[0 .. count-1];
 *               returns KIRA_FB_OK with *out_entry populated on match, KIRA_FB_ERR_NOT_FOUND
 *               if absent, KIRA_FB_ERR_CONTENDED on retry exhaustion, or KIRA_FB_ERR_INVALID
 *               on malformed header/entry.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES * log2(capacity + 1) steps.
 *   effects:    mutates *out_entry only on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_table_lookup(const kira_fb_atomic_u64_t *seqlock,
                                          uint32_t count,
                                          uint32_t capacity,
                                          const kira_fb_unwind_entry_t *entries,
                                          uint64_t pc,
                                          kira_fb_unwind_entry_t *out_entry) {
    uint32_t attempt;

    if (seqlock == NULL || entries == NULL || out_entry == NULL || pc == 0ULL || capacity == 0u) {
        return KIRA_FB_ERR_INVALID;
    }

    for (attempt = 0u; attempt < KIRA_FB_SEQLOCK_MAX_RETRIES; ++attempt) {
        uint64_t s1 = atomic_load_explicit(seqlock, memory_order_acquire);
        uint64_t s2;
        uint32_t n;
        uint32_t lo;
        uint32_t hi;
        bool found = false;
        bool malformed = false;
        kira_fb_unwind_entry_t candidate;

        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }

        memset(&candidate, 0, sizeof(candidate));
        n = count;
        if (n > capacity) {
            malformed = true;
            n = 0u;
        }

        lo = 0u;
        hi = n;
        while (lo < hi) {
            uint32_t mid = lo + ((hi - lo) / 2u);
            uint64_t start = entries[mid].text_start;
            uint64_t end = entries[mid].text_end;
            if (start == 0ULL || start >= end) {
                malformed = true;
                break;
            }
            if (pc < start) {
                hi = mid;
            } else if (pc >= end) {
                lo = mid + 1u;
            } else {
                candidate = entries[mid];
                found = true;
                break;
            }
        }

        atomic_thread_fence(memory_order_acquire);
        s2 = atomic_load_explicit(seqlock, memory_order_relaxed);
        if (s1 == s2) {
            if (malformed) {
                return KIRA_FB_ERR_INVALID;
            }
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
    if (arena == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_table_register(&arena->seqlock, &arena->count,
                                  KIRA_FB_MAX_UNWIND_ENTRIES, arena->sealed,
                                  arena->entries, entry);
}

/*
 * Contract:
 *   requires: arena != NULL (or NULL for KIRA_FB_ERR_INVALID).
 *   ensures:  marks arena->sealed = 1 under seqlock protection and returns KIRA_FB_OK.
 *   terminates: always, in O(1) time.
 *   effects:  mutates arena->seqlock and arena->sealed.
 */
kira_fb_err_t kira_fb_arena_seal(kira_fb_arena_t *arena) {
    if (arena == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_table_seal(&arena->seqlock, &arena->sealed);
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
    if (arena == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_table_lookup(&arena->seqlock, arena->count,
                                KIRA_FB_MAX_UNWIND_ENTRIES, arena->entries,
                                pc, out_entry);
}

/*
 * Contract: kira_fb_arena_view_init
 *   requires: view != NULL, entries != NULL, capacity > 0 (and capacity * sizeof(*entries) fits size_t).
 *   ensures:  zeroes *view and entries[0 .. capacity-1], initializes seqlock = 0,
 *             removes the 64-entry cap with no 4 MiB limit.
 *   terminates: always, in O(capacity) time.
 *   effects:  mutates *view and entries[0 .. capacity-1].
 */
kira_fb_err_t kira_fb_arena_view_init(kira_fb_arena_view_t *view,
                                          kira_fb_unwind_entry_t *entries,
                                          uint32_t capacity) {
    if (view == NULL || entries == NULL || capacity == 0u) {
        return KIRA_FB_ERR_INVALID;
    }
#if SIZE_MAX <= UINT32_MAX
    if ((size_t)capacity > (SIZE_MAX / sizeof(kira_fb_unwind_entry_t))) {
        return KIRA_FB_ERR_INVALID;
    }
#endif
    memset(view, 0, sizeof(*view));
    memset(entries, 0, (size_t)capacity * sizeof(kira_fb_unwind_entry_t));
    atomic_init(&view->seqlock, 0ULL);
    view->count = 0u;
    view->capacity = capacity;
    view->sealed = 0u;
    view->entries = entries;
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_arena_view_register
 *   requires:   view != NULL, entry != NULL.
 *   ensures:    registers entry in view->entries in sorted non-overlapping order under seqlock.
 *   terminates: always, in at most 2 * view->capacity iterations.
 *   effects:    mutates *view and view->entries on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_arena_view_register(kira_fb_arena_view_t *view,
                                          const kira_fb_unwind_entry_t *entry) {
    if (view == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_table_register(&view->seqlock, &view->count,
                                  view->capacity, view->sealed,
                                  view->entries, entry);
}

/*
 * Contract: kira_fb_arena_view_seal
 *   requires:   view != NULL.
 *   ensures:    marks view->sealed = 1 under seqlock protection and returns KIRA_FB_OK.
 *   terminates: always, in O(1) time.
 *   effects:    mutates view->seqlock and view->sealed.
 */
kira_fb_err_t kira_fb_arena_view_seal(kira_fb_arena_view_t *view) {
    if (view == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_table_seal(&view->seqlock, &view->sealed);
}

/*
 * Contract: kira_fb_arena_view_lookup
 *   requires:   view != NULL, out_entry != NULL, pc != 0ULL.
 *   ensures:    performs lock-free seqlock binary search over view->entries.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES * log2(view->capacity + 1) steps.
 *   effects:    mutates *out_entry only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_arena_view_lookup(const kira_fb_arena_view_t *view,
                                        uint64_t pc,
                                        kira_fb_unwind_entry_t *out_entry) {
    if (view == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_table_lookup(&view->seqlock, view->count,
                                view->capacity, view->entries,
                                pc, out_entry);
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
 *             For KIRA_FB_SIG_SYS with KIRA_FB_SYS_USER_DISPATCH, maps to continuable
 *             syscall-dispatch semantics instead of fatal termination.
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

        case KIRA_FB_SIG_SYS:
            rec.mach_exc_type = KIRA_FB_MACH_EXC_SOFTWARE;
            if (posix_code == KIRA_FB_SYS_USER_DISPATCH) {
                rec.mach_exc_code = KIRA_FB_MACH_CODE_SYSCALL_DISPATCH;
                rec.ntstatus = KIRA_FB_NTSTATUS_SYSCALL_DISPATCH;
                rec.fault_flags = KIRA_FB_FAULT_FLAG_SYSCALL | KIRA_FB_FAULT_FLAG_CONTINUABLE;
            } else {
                rec.mach_exc_code = KIRA_FB_MACH_CODE_NONE;
                rec.ntstatus = KIRA_FB_NTSTATUS_NONCONTINUABLE;
                rec.fault_flags = KIRA_FB_FAULT_FLAG_FATAL;
            }
            break;

        case KIRA_FB_SIG_ABRT:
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
 * Contract: kira_fb_sud_pc_excluded
 *   requires:   sud is NULL or points to a valid kira_fb_sud_bounds_t.
 *   ensures:    returns true iff sud != NULL, sud->excl_start != 0, sud->excl_start < sud->excl_end,
 *               and pc in [sud->excl_start, sud->excl_end).
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
bool kira_fb_sud_pc_excluded(const kira_fb_sud_bounds_t *sud, uint64_t pc) {
    if (sud == NULL || sud->excl_start == 0ULL || sud->excl_start >= sud->excl_end) {
        return false;
    }
    return (pc >= sud->excl_start) && (pc < sud->excl_end);
}

/*
 * Contract: kira_fb_prepare_user_dispatch
 *   requires:   req != NULL, out_plan != NULL.
 *   ensures:    KiDispatchException-style user-stack, alignment, continuability, and
 *               SYSCALL_USER_DISPATCH exclusion-region probe. On KIRA_FB_OK, populates
 *               *out_plan with aligned prepared_sp, frame_addr, handler_pc, and
 *               continuable = 1. Rejects non-continuable faults, stack underflow/bounds,
 *               unaligned stack pointers, and SIGSYS SYS_USER_DISPATCH inside excl_region.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *out_plan only.
 */
kira_fb_err_t kira_fb_prepare_user_dispatch(const kira_fb_user_dispatch_req_t *req,
                                            kira_fb_user_dispatch_plan_t *out_plan) {
    uint32_t align;
    uint32_t aligned_size;
    uint64_t candidate_sp;
    uint32_t pc_in_excl = 0u;

    if (req == NULL || out_plan == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    memset(out_plan, 0, sizeof(*out_plan));

    if (req->fault_pc == 0ULL || req->handler_pc == 0ULL || req->frame_size == 0u) {
        return KIRA_FB_ERR_INVALID;
    }

    align = (req->sp_align == 0u) ? 16u : req->sp_align;
    if (align < 8u || align > 4096u || (align & (align - 1u)) != 0u) {
        return KIRA_FB_ERR_INVALID;
    }

    if (!kira_fb_sp_in_bounds(req->user_sp, req->stack_low_limit, req->stack_high_limit) ||
        !kira_fb_addr_aligned_8(req->user_sp)) {
        return KIRA_FB_ERR_STACK_BOUNDS;
    }

    if (req->frame_size > UINT32_MAX - (align - 1u)) {
        return KIRA_FB_ERR_INVALID;
    }
    aligned_size = (req->frame_size + (align - 1u)) & ~(align - 1u);

    if (req->user_sp < (uint64_t)aligned_size) {
        return KIRA_FB_ERR_STACK_BOUNDS;
    }
    candidate_sp = (req->user_sp - (uint64_t)aligned_size) & ~((uint64_t)align - 1ULL);
    if (!kira_fb_sp_in_bounds(candidate_sp, req->stack_low_limit, req->stack_high_limit)) {
        return KIRA_FB_ERR_STACK_BOUNDS;
    }

    if (req->fault_rec != NULL) {
        if (req->fault_rec->posix_sig <= 0) {
            return KIRA_FB_ERR_INVALID;
        }
        if ((req->fault_rec->fault_flags & KIRA_FB_FAULT_FLAG_FATAL) != 0u ||
            req->fault_rec->ntstatus == KIRA_FB_NTSTATUS_NONCONTINUABLE) {
            return KIRA_FB_ERR_UNSUPPORTED;
        }
    }

    if (req->sud_bounds != NULL) {
        if (req->sud_bounds->excl_start != 0ULL || req->sud_bounds->excl_end != 0ULL) {
            if (req->sud_bounds->excl_start == 0ULL ||
                req->sud_bounds->excl_start >= req->sud_bounds->excl_end) {
                return KIRA_FB_ERR_INVALID;
            }
            if (kira_fb_sud_pc_excluded(req->sud_bounds, req->fault_pc)) {
                pc_in_excl = 1u;
                if (req->fault_rec != NULL &&
                    req->fault_rec->posix_sig == KIRA_FB_SIG_SYS &&
                    req->fault_rec->posix_code == KIRA_FB_SYS_USER_DISPATCH) {
                    return KIRA_FB_ERR_INVALID;
                }
            }
        }
    }

    out_plan->prepared_sp = candidate_sp;
    out_plan->frame_addr = candidate_sp;
    out_plan->handler_pc = req->handler_pc;
    out_plan->aligned_frame_size = aligned_size;
    out_plan->continuable = 1u;
    out_plan->pc_in_sud_exclusion = pc_in_excl;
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
 * Contract: kira_fb_step_unwind_impl
 *   requires:   seqlock, entries, ctx, step non-NULL; capacity > 0.
 *   ensures:    verifies ctx->flags, ctx->current_pc != 0, nested/depth caps, stack bounds,
 *               monotonic SP, PC cycle detection, table lookup, SEHOP, and shadow stack.
 *               Mutates *ctx and *out_entry only on KIRA_FB_OK.
 *   terminates: always, bounded by kira_fb_pc_seen and kira_fb_table_lookup.
 *   effects:    mutates *ctx and optional *out_entry only on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_step_unwind_impl(const kira_fb_atomic_u64_t *seqlock,
                                               uint32_t count,
                                               uint32_t capacity,
                                               const kira_fb_unwind_entry_t *entries,
                                               kira_fb_unwind_ctx_t *ctx,
                                               const kira_fb_step_in_t *step,
                                               kira_fb_unwind_entry_t *out_entry) {
    kira_fb_unwind_entry_t resolved;
    bool has_resolved = false;
    bool end_of_chain;
    bool enforce_sehop;
    bool enforce_shadow;
    bool step_hit_sentinel = false;

    if (seqlock == NULL || entries == NULL || capacity == 0u ||
        ctx == NULL || step == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if ((step->step_flags & ~KIRA_FB_VALID_STEP_FLAGS) != 0u ||
        (ctx->flags & ~KIRA_FB_VALID_CTX_FLAGS) != 0u ||
        ctx->current_pc == 0ULL) {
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

    /* 3. PC validity, 8-slot pc_history[8] cycle check, and table lookup */
    if (!end_of_chain) {
        kira_fb_err_t lookup_rc;

        if (step->next_pc == 0ULL) {
            return KIRA_FB_ERR_INVALID;
        }
        if (kira_fb_pc_seen(ctx, step->next_pc)) {
            return KIRA_FB_ERR_CYCLE;
        }

        lookup_rc = kira_fb_table_lookup(seqlock, count, capacity, entries,
                                         step->next_pc, &resolved);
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
    if (arena == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_step_unwind_impl(&arena->seqlock, arena->count,
                                    KIRA_FB_MAX_UNWIND_ENTRIES, arena->entries,
                                    ctx, step, out_entry);
}

/*
 * Contract: kira_fb_step_unwind_view
 *   requires:   view != NULL, ctx != NULL, step != NULL.
 *   ensures:    executes fail-closed unwind step verification against external view->entries.
 *   terminates: always, bounded by kira_fb_pc_seen and kira_fb_table_lookup.
 *   effects:    mutates *ctx and optional *out_entry only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_step_unwind_view(const kira_fb_arena_view_t *view,
                                       kira_fb_unwind_ctx_t *ctx,
                                       const kira_fb_step_in_t *step,
                                       kira_fb_unwind_entry_t *out_entry) {
    if (view == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    return kira_fb_step_unwind_impl(&view->seqlock, view->count,
                                    view->capacity, view->entries,
                                    ctx, step, out_entry);
}

/*
 * Contract: kira_fb_score_unwind_anomaly_i8
 *   requires:   ctx and step may be NULL or point to valid structures.
 *   ensures:    0-float deterministic INT8 anomaly scorer returning [0, 127]
 *               (fail-closed 127 on NULL inputs). Returns 0 for a clean, bounded,
 *               acyclic unwind step with valid shadow-stack/SEHOP invariants.
 *   terminates: always, bounded by kira_fb_pc_seen.
 *   effects:    pure; zero floating-point operations, zero mutations.
 */
int8_t kira_fb_score_unwind_anomaly_i8(const kira_fb_unwind_ctx_t *ctx,
                                       const kira_fb_step_in_t *step) {
    if (ctx == NULL || step == NULL) {
        return (int8_t)127;
    }

    int32_t score = 0;
    bool end_of_chain = (step->step_flags & KIRA_FB_STEP_FLAG_END_OF_CHAIN) != 0u;

    if ((step->step_flags & ~KIRA_FB_VALID_STEP_FLAGS) != 0u ||
        (ctx->flags & ~KIRA_FB_VALID_CTX_FLAGS) != 0u ||
        ctx->current_pc == 0ULL) {
        score += 64;
    }
    if (ctx->nested_faults > KIRA_FB_MAX_NESTED_FAULTS) {
        score += 48;
    } else if (ctx->nested_faults == KIRA_FB_MAX_NESTED_FAULTS) {
        score += 12;
    }
    if (ctx->depth >= KIRA_FB_MAX_UNWIND_DEPTH) {
        score += 48;
    } else if (ctx->depth >= (KIRA_FB_MAX_UNWIND_DEPTH * 3u) / 4u) {
        score += 8;
    }

    if (!kira_fb_sp_in_bounds(ctx->current_sp, ctx->stack_low_limit, ctx->stack_high_limit) ||
        !kira_fb_addr_aligned_8(ctx->current_sp) ||
        !kira_fb_sp_in_bounds(step->next_sp, ctx->stack_low_limit, ctx->stack_high_limit) ||
        !kira_fb_addr_aligned_8(step->next_sp) ||
        step->next_sp <= ctx->current_sp) {
        score += 64;
    }

    if (!end_of_chain) {
        if (step->next_pc == 0ULL) {
            score += 48;
        } else if (kira_fb_pc_seen(ctx, step->next_pc)) {
            score += 64;
        }
    }

    if ((ctx->flags & KIRA_FB_CTX_FLAG_SHADOW_STACK) != 0u) {
        if (!kira_fb_sp_in_bounds(ctx->current_ssp, ctx->ssp_low_limit, ctx->ssp_high_limit) ||
            !kira_fb_addr_aligned_8(ctx->current_ssp) ||
            !kira_fb_sp_in_bounds(step->next_ssp, ctx->ssp_low_limit, ctx->ssp_high_limit) ||
            !kira_fb_addr_aligned_8(step->next_ssp) ||
            step->next_ssp <= ctx->current_ssp) {
            score += 64;
        }
        if (!end_of_chain && step->shadow_return_pc != step->next_pc) {
            score += 64;
        }
    }

    if ((ctx->flags & KIRA_FB_CTX_FLAG_SEHOP) != 0u) {
        uint64_t expected_sentinel = (ctx->sehop_sentinel_addr != 0ULL)
                                         ? ctx->sehop_sentinel_addr
                                         : KIRA_FB_SEHOP_SENTINEL;
        bool is_sentinel = (step->seh_next_record == expected_sentinel) ||
                           (step->seh_next_record == KIRA_FB_SEHOP_SENTINEL);
        if (!is_sentinel) {
            if (end_of_chain) {
                if (ctx->sehop_verified == 0u) {
                    score += 48;
                }
            } else if (step->seh_next_record == 0ULL ||
                       !kira_fb_sp_in_bounds(step->seh_next_record,
                                             ctx->stack_low_limit,
                                             ctx->stack_high_limit) ||
                       !kira_fb_addr_aligned_8(step->seh_next_record) ||
                       step->seh_next_record < ctx->current_sp) {
                score += 48;
            }
        }
    }

    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_fb_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff external arena view (> 64 entries), continuable SIGSYS,
 *               SUD exclusion/dispatch probe, and INT8 unwind scorer checks pass.
 *   terminates: always, in constant bounded steps.
 *   effects:    stack-local structs (< 64 KiB) only; no heap or static state.
 */
int kira_fb_layer3_selftest(void) {
    kira_fb_unwind_entry_t ext_entries[128];
    kira_fb_arena_view_t view;
    kira_fb_unwind_entry_t found;
    kira_fb_record_t rec;
    kira_fb_sud_bounds_t sud;
    kira_fb_user_dispatch_req_t dreq;
    kira_fb_user_dispatch_plan_t dplan;
    kira_fb_unwind_ctx_t ctx;
    kira_fb_step_in_t step;
    uint32_t i;

    /* 1. External arena view (> 64 entries, no 4 MiB limit) */
    if (kira_fb_arena_view_init(&view, ext_entries, 128u) != KIRA_FB_OK) {
        return -101;
    }
    for (i = 0u; i < 100u; ++i) {
        uint32_t idx = 99u - i; /* Register in reverse order to test sorted insertion */
        kira_fb_unwind_entry_t e;
        memset(&e, 0, sizeof(e));
        e.text_start = 0x1000000ULL + ((uint64_t)idx * 0x10000ULL);
        e.text_end = e.text_start + 0x8000ULL;
        e.unwind_table = 0x9000000ULL + ((uint64_t)idx * 0x1000ULL);
        e.unwind_size = 512u;
        e.image_id = idx + 1u;
        e.kind = KIRA_FB_UNWIND_ELF_EHFRAME;
        e.flags = KIRA_FB_ENTRY_FLAG_CET_SS;
        if (kira_fb_arena_view_register(&view, &e) != KIRA_FB_OK) {
            return -102;
        }
    }
    if (view.count != 100u || kira_fb_arena_view_seal(&view) != KIRA_FB_OK) {
        return -103;
    }
    if (kira_fb_arena_view_lookup(&view, 0x1000000ULL + (99ULL * 0x10000ULL) + 0x100ULL, &found) != KIRA_FB_OK ||
        found.image_id != 100u) {
        return -104;
    }

    /* 2. Continuable SIGSYS (KIRA_FB_SYS_USER_DISPATCH) vs fatal generic SIGSYS */
    if (kira_fb_map_posix_signal(KIRA_FB_SIG_SYS, KIRA_FB_SYS_USER_DISPATCH,
                                 0x1200000ULL, 0ULL, &rec) != KIRA_FB_OK ||
        rec.ntstatus != KIRA_FB_NTSTATUS_SYSCALL_DISPATCH ||
        (rec.fault_flags & KIRA_FB_FAULT_FLAG_CONTINUABLE) == 0u ||
        (rec.fault_flags & KIRA_FB_FAULT_FLAG_SYSCALL) == 0u ||
        (rec.fault_flags & KIRA_FB_FAULT_FLAG_FATAL) != 0u) {
        return -105;
    }

    /* 3. SYSCALL_USER_DISPATCH exclusion bounds + kira_fb_prepare_user_dispatch */
    memset(&sud, 0, sizeof(sud));
    sud.excl_start = 0x7FFF0000ULL;
    sud.excl_end = 0x7FFF8000ULL;
    if (!kira_fb_sud_pc_excluded(&sud, 0x7FFF1000ULL) ||
        kira_fb_sud_pc_excluded(&sud, 0x7FFF8000ULL)) {
        return -106;
    }

    memset(&dreq, 0, sizeof(dreq));
    dreq.stack_low_limit = 0x600000ULL;
    dreq.stack_high_limit = 0x620000ULL;
    dreq.user_sp = 0x610008ULL;
    dreq.fault_pc = 0x1200000ULL;
    dreq.handler_pc = 0x7FFF0100ULL;
    dreq.frame_size = 136u;
    dreq.sp_align = 16u;
    dreq.fault_rec = &rec;
    dreq.sud_bounds = &sud;

    if (kira_fb_prepare_user_dispatch(&dreq, &dplan) != KIRA_FB_OK ||
        dplan.continuable != 1u ||
        (dplan.prepared_sp & 15ULL) != 0ULL ||
        dplan.aligned_frame_size != 144u ||
        dplan.pc_in_sud_exclusion != 0u) {
        return -107;
    }

    /* SIGSYS SYS_USER_DISPATCH originating inside exclusion region must be rejected */
    dreq.fault_pc = 0x7FFF2000ULL;
    if (kira_fb_prepare_user_dispatch(&dreq, &dplan) != KIRA_FB_ERR_INVALID) {
        return -108;
    }

    /* Fatal/noncontinuable signal must be rejected by user dispatch probe */
    dreq.fault_pc = 0x1200000ULL;
    if (kira_fb_map_posix_signal(KIRA_FB_SIG_SYS, KIRA_FB_SI_CODE_GENERIC,
                                 0x1200000ULL, 0ULL, &rec) != KIRA_FB_OK ||
        rec.ntstatus != KIRA_FB_NTSTATUS_NONCONTINUABLE ||
        kira_fb_prepare_user_dispatch(&dreq, &dplan) != KIRA_FB_ERR_UNSUPPORTED) {
        return -109;
    }

    /* 4. Unwind view step + 0-float INT8 unwind anomaly scorer */
    if (kira_fb_unwind_ctx_init(&ctx, 0x700000ULL, 0x710000ULL,
                                0x1000100ULL, 0x700100ULL, 0u,
                                KIRA_FB_CTX_FLAG_SHADOW_STACK) != KIRA_FB_OK ||
        kira_fb_unwind_ctx_set_shadow_stack(&ctx, 0x800000ULL, 0x810000ULL, 0x800100ULL) != KIRA_FB_OK) {
        return -110;
    }
    memset(&step, 0, sizeof(step));
    step.next_pc = 0x1640100ULL; /* entry index 100 (0x1000000 + 100*0x10000? no, 0x1000000 + 100*0x10000 is 0x1640000; use 99*0x10000 = 0x1630100) */
    step.next_pc = 0x1000000ULL + (99ULL * 0x10000ULL) + 0x100ULL;
    step.next_sp = 0x700140ULL;
    step.next_ssp = 0x800108ULL;
    step.shadow_return_pc = step.next_pc;

    if (kira_fb_score_unwind_anomaly_i8(&ctx, &step) != 0) {
        return -111;
    }
    if (kira_fb_step_unwind_view(&view, &ctx, &step, &found) != KIRA_FB_OK ||
        found.image_id != 100u) {
        return -112;
    }

    /* Cycle / shadow-stack mismatch must score >= 64; NULL must fail-closed 127 */
    step.next_pc = 0x1000100ULL;
    if (kira_fb_score_unwind_anomaly_i8(&ctx, &step) < 64) {
        return -113;
    }
    if (kira_fb_score_unwind_anomaly_i8(NULL, &step) != 127 ||
        kira_fb_score_unwind_anomaly_i8(&ctx, NULL) != 127) {
        return -114;
    }

    return 0;
}

/*
 * Contract: kira_fb_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all arena, signal mapping, unwind verifier, SEHOP,
 *               shadow-stack, depth limit, and external view checks pass.
 *   terminates: always, in constant bounded steps.
 *   effects:    stack-local structs (< 64 KiB) only; no heap or static state.
 */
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

    return kira_fb_layer3_selftest();
}
