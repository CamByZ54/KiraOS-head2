#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fault_bridge.h"
#include "kira_hugepage.h"
#include "kira_abins.h"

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
#define KIRA_FB_VALID_FAULT_FLAGS \
    (KIRA_FB_FAULT_FLAG_MEMORY | KIRA_FB_FAULT_FLAG_INSTRUCTION | \
     KIRA_FB_FAULT_FLAG_ARITHMETIC | KIRA_FB_FAULT_FLAG_FATAL | \
     KIRA_FB_FAULT_FLAG_SYSCALL | KIRA_FB_FAULT_FLAG_CONTINUABLE)

/* Android ARM64 MTE and Apple ARM64e PAC si_code sub-selectors */
#define KIRA_FB_SEGV_MTEAERR 8
#define KIRA_FB_SEGV_MTESERR 9
#define KIRA_FB_ILL_PACAUTH  9

/* VEH/VCH ring & Guard EH continuation limits */
#define KIRA_FB_VEH_MAX_SLOTS       16u
#define KIRA_FB_VEH_STAGE_PRE       0u
#define KIRA_FB_VEH_STAGE_POST      1u
#define KIRA_FB_VEH_CONTINUE_SEARCH 0
#define KIRA_FB_VEH_CONTINUE_EXEC   1

typedef int (*kira_fb_veh_fn)(const kira_fb_record_t *rec, void *user_ctx);

typedef struct {
    uint64_t       handler_pc;
    kira_fb_veh_fn fn;
    void          *user_ctx;
    uint32_t       stage;
    uint32_t       priority;
} kira_fb_veh_slot_t;

typedef struct {
    kira_fb_atomic_u64_t seqlock;
    uint32_t             count;
    uint32_t             sealed;
    kira_fb_veh_slot_t   slots[KIRA_FB_VEH_MAX_SLOTS];
} kira_fb_veh_ring_t;

typedef struct {
    uint64_t alt_low;
    uint64_t alt_high;
    uint32_t armed;
    uint32_t pivoted;
} kira_fb_altstack_t;

typedef struct {
    kira_fb_atomic_u64_t seqlock;
    uint32_t             count;
    uint32_t             capacity;
    const uint64_t      *targets; /* Sorted Guard EH continuation target PCs */
} kira_fb_ehcont_view_t;

/* Fault-storm EWMA guard (0-float INT8 Q7 math, trips fail-closed at >= 96) */
#define KIRA_FB_STORM_TRIP_Q7    96
#define KIRA_FB_STORM_MAX_Q7     127
#define KIRA_FB_STEP_PROOF_MAGIC 0x4B535031u /* "KSP1" */
#define KIRA_FB_FNV1A_64_OFFSET  14695981039346656037ULL
#define KIRA_FB_FNV1A_64_PRIME   1099511628211ULL

typedef struct {
    int8_t   rate_q7;      /* 0-float INT8 EWMA in [0, 127] */
    uint8_t  tripped;      /* 1 once rate_q7 >= 96 or on invalid input */
    uint16_t fault_count;  /* Saturating fault counter */
    uint32_t last_seq;     /* Last observed sequence number */
} kira_fb_storm_guard_t;

/* 48 B replayable unwind step proof record (FNV-1a chained) */
typedef struct {
    uint64_t next_pc;
    uint64_t next_sp;
    uint64_t prev_hash;
    uint64_t step_hash;
    uint32_t magic;
    uint32_t depth;
    uint32_t step_flags;
    int32_t  status;
} kira_fb_step_proof_t;

_Static_assert(sizeof(kira_fb_arena_t) < 65536u,
               "kira_fb_arena_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_arena_view_t) < 65536u,
               "kira_fb_arena_view_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_unwind_ctx_t) < 65536u,
               "kira_fb_unwind_ctx_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_user_dispatch_req_t) < 65536u,
               "kira_fb_user_dispatch_req_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_user_dispatch_plan_t) < 65536u,
               "kira_fb_user_dispatch_plan_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_record_t) < 65536u,
               "kira_fb_record_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_veh_ring_t) < 65536u,
               "kira_fb_veh_ring_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_altstack_t) < 65536u,
               "kira_fb_altstack_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_ehcont_view_t) < 65536u,
               "kira_fb_ehcont_view_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_storm_guard_t) == 8u,
               "kira_fb_storm_guard_t must be exactly 8 B");
_Static_assert(sizeof(kira_fb_step_proof_t) == 48u,
               "kira_fb_step_proof_t must be exactly 48 B");
_Static_assert(sizeof(kira_fb_unwind_entry_t[128]) < 65536u,
               "selftest ext_entries[128] must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_sud_bounds_t) < 65536u,
               "kira_fb_sud_bounds_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_fb_step_in_t) < 65536u,
               "kira_fb_step_in_t must stay below 64 KiB stack frame limit");
_Static_assert(sizeof(kira_pb_msg_hdr_t) == 64u,
               "kira_pb_msg_hdr_t must be exactly 64 B");
_Static_assert(sizeof(kira_pb_proof_rec_t) == 48u,
               "kira_pb_proof_rec_t must be exactly 48 B");
_Static_assert(sizeof(kira_pb_port_t) < 4096u,
               "kira_pb_port_t must stay below 4 KiB");
_Static_assert(sizeof(kira_fb_unwind_entry_t[128]) + sizeof(kira_fb_arena_view_t) +
                   sizeof(kira_fb_unwind_ctx_t) + sizeof(kira_fb_veh_ring_t) +
                   sizeof(kira_fb_user_dispatch_req_t) + sizeof(kira_fb_user_dispatch_plan_t) +
                   sizeof(kira_abins_ctx_t) + sizeof(kira_pb_port_t) +
                   sizeof(kira_pb_msg_hdr_t) + (2u * sizeof(kira_pb_proof_rec_t)) +
                   sizeof(kira_fb_storm_guard_t) + (2u * sizeof(kira_fb_step_proof_t)) < 65536u,
               "combined fault_bridge selftest structs must stay below 64 KiB stack frame limit");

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
        if (cur->text_start == 0ULL || cur->text_start >= cur->text_end) {
            return KIRA_FB_ERR_INVALID;
        }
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
    if ((seq & 1ULL) != 0ULL) {
        return KIRA_FB_ERR_CONTENDED;
    }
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
    if ((seq & 1ULL) != 0ULL) {
        return KIRA_FB_ERR_CONTENDED;
    }
    atomic_store_explicit(seqlock, seq + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_release);

    *sealed = 1u;

    atomic_store_explicit(seqlock, seq + 2ULL, memory_order_release);
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_table_lookup
 *   requires:   seqlock, count_ptr, entries, out_entry non-NULL; pc != 0ULL; capacity > 0.
 *   ensures:    performs lock-free seqlock binary search over entries[0 .. *count_ptr-1]
 *               snapshotted inside the seqlock retry loop; returns KIRA_FB_OK with
 *               *out_entry populated on match, KIRA_FB_ERR_NOT_FOUND if absent,
 *               KIRA_FB_ERR_CONTENDED on retry exhaustion, or KIRA_FB_ERR_INVALID
 *               on malformed header/entry.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES * log2(capacity + 1) steps.
 *   effects:    mutates *out_entry only on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_table_lookup(const kira_fb_atomic_u64_t *seqlock,
                                          const uint32_t *count_ptr,
                                          uint32_t capacity,
                                          const kira_fb_unwind_entry_t *entries,
                                          uint64_t pc,
                                          kira_fb_unwind_entry_t *out_entry) {
    uint32_t attempt;

    if (seqlock == NULL || count_ptr == NULL || entries == NULL || out_entry == NULL ||
        pc == 0ULL || capacity == 0u) {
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

        n = *count_ptr;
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
            if (start == 0ULL || start >= end ||
                (mid > 0u && (entries[mid - 1u].text_start >= start ||
                              entries[mid - 1u].text_end > start))) {
                malformed = true;
                break;
            }
            if (pc < start) {
                hi = mid;
            } else if (pc >= end) {
                lo = mid + 1u;
            } else {
                candidate = entries[mid];
                if (!kira_fb_kind_is_valid(candidate.kind) ||
                    (candidate.flags & ~KIRA_FB_VALID_ENTRY_FLAGS) != 0u ||
                    candidate.unwind_table == 0ULL ||
                    candidate.unwind_size == 0u ||
                    candidate.unwind_table > UINT64_MAX - (uint64_t)candidate.unwind_size) {
                    malformed = true;
                } else {
                    found = true;
                }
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
    return kira_fb_table_lookup(&arena->seqlock, &arena->count,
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
    return kira_fb_table_lookup(&view->seqlock, &view->count,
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
            rec.mach_exc_code = (posix_code == 2 ||
                                 posix_code == KIRA_FB_SEGV_MTEAERR ||
                                 posix_code == KIRA_FB_SEGV_MTESERR)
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
            rec.mach_exc_code = (posix_code == KIRA_FB_ILL_PACAUTH)
                                    ? KIRA_FB_MACH_KERN_PROTECTION_FAILURE
                                    : KIRA_FB_MACH_CODE_NONE;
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
        if (req->fault_rec->posix_sig <= 0 ||
            (req->fault_rec->fault_flags & ~KIRA_FB_VALID_FAULT_FLAGS) != 0u) {
            return KIRA_FB_ERR_INVALID;
        }
        if ((req->fault_rec->fault_flags & KIRA_FB_FAULT_FLAG_FATAL) != 0u ||
            req->fault_rec->ntstatus == KIRA_FB_NTSTATUS_NONCONTINUABLE) {
            return KIRA_FB_ERR_UNSUPPORTED;
        }
    }

    if (req->sud_bounds != NULL) {
        if (req->sud_bounds->selector_addr != 0ULL) {
            if (req->sud_bounds->selector_val > 1u) {
                return KIRA_FB_ERR_INVALID;
            }
            if (req->sud_bounds->selector_val == 0u &&
                req->fault_rec != NULL &&
                req->fault_rec->posix_sig == KIRA_FB_SIG_SYS &&
                req->fault_rec->posix_code == KIRA_FB_SYS_USER_DISPATCH) {
                return KIRA_FB_ERR_INVALID;
            }
        }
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
    if (ctx == NULL || ctx->current_pc == 0ULL ||
        (ctx->flags & ~KIRA_FB_VALID_CTX_FLAGS) != 0u) {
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
 *   requires: ctx != NULL (initialized), sentinel_addr != 0ULL.
 *   ensures:  sets ctx->sehop_sentinel_addr and enables KIRA_FB_CTX_FLAG_SEHOP.
 *   terminates: always, in O(1) time.
 *   effects:  mutates *ctx only on KIRA_FB_OK.
 */
kira_fb_err_t kira_fb_unwind_ctx_set_sehop(kira_fb_unwind_ctx_t *ctx,
                                           uint64_t sentinel_addr) {
    if (ctx == NULL || sentinel_addr == 0ULL || ctx->current_pc == 0ULL ||
        (ctx->flags & ~KIRA_FB_VALID_CTX_FLAGS) != 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    ctx->sehop_sentinel_addr = sentinel_addr;
    ctx->flags |= KIRA_FB_CTX_FLAG_SEHOP;
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_l3_pc_not_on_stack
 *   requires:   pc is a 64-bit continuation/handler PC; ctx and alt may be NULL.
 *   ensures:    returns false (fail-closed) if pc == 0, ctx == NULL, primary stack
 *               bounds are invalid/overflowing, pc is in [stack_low_limit, stack_high_limit),
 *               or (when alt != NULL and alt->armed != 0) alt stack bounds are
 *               invalid/overflowing or pc is in [alt_low, alt_high).
 *               Returns true iff pc is strictly outside all checked stack ranges.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only check).
 */
static bool kira_fb_l3_pc_not_on_stack(uint64_t pc,
                                       const kira_fb_unwind_ctx_t *ctx,
                                       const kira_fb_altstack_t *alt) {
    if (pc == 0ULL || ctx == NULL) {
        return false;
    }
    if (ctx->stack_low_limit == 0ULL ||
        ctx->stack_high_limit == UINT64_MAX ||
        ctx->stack_low_limit >= ctx->stack_high_limit) {
        return false;
    }
    if (pc >= ctx->stack_low_limit && pc < ctx->stack_high_limit) {
        return false;
    }
    if (alt != NULL && alt->armed != 0u) {
        if (alt->alt_low == 0ULL ||
            alt->alt_high == UINT64_MAX ||
            alt->alt_low >= alt->alt_high) {
            return false;
        }
        if (pc >= alt->alt_low && pc < alt->alt_high) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_fb_step_unwind_impl
 *   requires:   seqlock, entries, ctx, step non-NULL; capacity > 0.
 *   ensures:    verifies ctx->flags, ctx->current_pc != 0, nested/depth caps, stack bounds,
 *               monotonic SP, continuation-PC not on stack, PC cycle detection, table lookup,
 *               SEHOP, and shadow stack. Mutates *ctx and *out_entry only on KIRA_FB_OK.
 *   terminates: always, bounded by kira_fb_pc_seen and kira_fb_table_lookup.
 *   effects:    mutates *ctx and optional *out_entry only on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_step_unwind_impl(const kira_fb_atomic_u64_t *seqlock,
                                               const uint32_t *count_ptr,
                                               uint32_t capacity,
                                               const kira_fb_unwind_entry_t *entries,
                                               kira_fb_unwind_ctx_t *ctx,
                                               const kira_fb_step_in_t *step,
                                               kira_fb_unwind_entry_t *out_entry) {
    kira_fb_unwind_entry_t resolved;
    memset(&resolved, 0, sizeof(resolved));
    bool has_resolved = false;
    bool end_of_chain;
    bool enforce_sehop;
    bool enforce_shadow;
    bool step_hit_sentinel = false;

    if (seqlock == NULL || count_ptr == NULL || entries == NULL || capacity == 0u ||
        ctx == NULL || step == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if ((step->step_flags & ~KIRA_FB_VALID_STEP_FLAGS) != 0u ||
        (ctx->flags & ~KIRA_FB_VALID_CTX_FLAGS) != 0u ||
        ctx->current_pc == 0ULL ||
        ctx->sehop_verified > 1u ||
        ctx->pc_history_count > KIRA_FB_PC_HISTORY_LEN) {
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

    /* 3. PC validity, stack-PC exclusion, 8-slot pc_history[8] cycle check, and table lookup */
    if (!end_of_chain) {
        kira_fb_err_t lookup_rc;

        if (step->next_pc == 0ULL) {
            return KIRA_FB_ERR_INVALID;
        }
        if (!kira_fb_l3_pc_not_on_stack(step->next_pc, ctx, NULL)) {
            return KIRA_FB_ERR_STACK_BOUNDS;
        }
        if (kira_fb_pc_seen(ctx, step->next_pc)) {
            return KIRA_FB_ERR_CYCLE;
        }

        lookup_rc = kira_fb_table_lookup(seqlock, count_ptr, capacity, entries,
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
    return kira_fb_step_unwind_impl(&arena->seqlock, &arena->count,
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
    return kira_fb_step_unwind_impl(&view->seqlock, &view->count,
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
        ctx->current_pc == 0ULL ||
        ctx->sehop_verified > 1u ||
        ctx->pc_history_count > KIRA_FB_PC_HISTORY_LEN) {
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
 * Contract: kira_fb_arena_view_bind_huge
 *   requires:   view != NULL; buf is a valid kira_huge_buf_t (2 MiB+ HugePage arena,
 *               no 4 MiB cap) with buf_bytes >= sizeof(kira_fb_unwind_entry_t).
 *   ensures:    validates buf via kira_huge_truss_buf_valid(), clamps span to buf_bytes
 *               when 0 < buf_bytes < buf->mapped_len, and initializes *view over the
 *               validated HugePage span without a 4 MiB cap (calling MADV_DONTNEED
 *               only when span == buf->mapped_len).
 *   terminates: always, in O(capacity) time.
 *   effects:    mutates *view and zeroes bound HugePage entries on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_arena_view_bind_huge(kira_fb_arena_view_t *view,
                                                  const kira_huge_buf_t *buf,
                                                  size_t buf_bytes) {
    if (view == NULL || !kira_huge_truss_buf_valid(buf, sizeof(kira_fb_unwind_entry_t)) ||
        !kira_huge_truss_is_aligned(buf->ptr, _Alignof(kira_fb_unwind_entry_t))) {
        return KIRA_FB_ERR_INVALID;
    }
    size_t span = (buf->mapped_len > 0u) ? buf->mapped_len : buf_bytes;
    if (buf->mapped_len > 0u && buf_bytes > 0u && buf_bytes < span) {
        span = buf_bytes;
    }
    if (span < sizeof(kira_fb_unwind_entry_t) ||
        !kira_huge_truss_range_valid(buf->ptr, span)) {
        return KIRA_FB_ERR_INVALID;
    }
    size_t entries_cap = span / sizeof(kira_fb_unwind_entry_t);
    if (entries_cap == 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    uint32_t cap_u32 = (entries_cap > (size_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)entries_cap;
    if (buf->mapped_len > 0u && span == buf->mapped_len &&
        kira_huge_dontneed(buf->ptr, buf->mapped_len)) {
        memset(view, 0, sizeof(*view));
        atomic_init(&view->seqlock, 0ULL);
        view->count = 0u;
        view->capacity = cap_u32;
        view->sealed = 0u;
        view->entries = (kira_fb_unwind_entry_t *)buf->ptr;
        return KIRA_FB_OK;
    }
    return kira_fb_arena_view_init(view, (kira_fb_unwind_entry_t *)buf->ptr, cap_u32);
}

/*
 * Contract: kira_fb_veh_ring_init
 *   requires:   ring != NULL.
 *   ensures:    zeroes *ring, sets seqlock = 0, count = 0, sealed = 0.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *ring only.
 */
static kira_fb_err_t kira_fb_veh_ring_init(kira_fb_veh_ring_t *ring) {
    if (ring == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    memset(ring, 0, sizeof(*ring));
    atomic_init(&ring->seqlock, 0ULL);
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_veh_ring_register
 *   requires:   ring != NULL, slot != NULL, slot->fn != NULL, slot->handler_pc != 0,
 *               slot->stage in {KIRA_FB_VEH_STAGE_PRE, KIRA_FB_VEH_STAGE_POST}.
 *   ensures:    inserts slot in ascending priority order under 64-bit seqlock;
 *               returns KIRA_FB_ERR_FULL when count == KIRA_FB_VEH_MAX_SLOTS.
 *   terminates: always, in at most 2 * KIRA_FB_VEH_MAX_SLOTS iterations.
 *   effects:    mutates *ring on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_veh_ring_register(kira_fb_veh_ring_t *ring,
                                               const kira_fb_veh_slot_t *slot) {
    if (ring == NULL || slot == NULL || slot->fn == NULL || slot->handler_pc == 0ULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (slot->stage != KIRA_FB_VEH_STAGE_PRE && slot->stage != KIRA_FB_VEH_STAGE_POST) {
        return KIRA_FB_ERR_INVALID;
    }
    uint64_t seq = atomic_load_explicit(&ring->seqlock, memory_order_relaxed);
    if ((seq & 1ULL) != 0ULL) {
        return KIRA_FB_ERR_CONTENDED;
    }
    if (ring->sealed != 0u) {
        return KIRA_FB_ERR_SEALED;
    }
    uint32_t cur_count = ring->count;
    if (cur_count > KIRA_FB_VEH_MAX_SLOTS) {
        return KIRA_FB_ERR_INVALID;
    }
    if (cur_count == KIRA_FB_VEH_MAX_SLOTS) {
        return KIRA_FB_ERR_FULL;
    }

    uint32_t insert_pos = cur_count;
    for (uint32_t i = 0u; i < cur_count; ++i) {
        if (slot->priority < ring->slots[i].priority) {
            insert_pos = i;
            break;
        }
    }

    atomic_store_explicit(&ring->seqlock, seq + 1ULL, memory_order_release);
    atomic_thread_fence(memory_order_release);

    for (uint32_t i = cur_count; i > insert_pos; --i) {
        ring->slots[i] = ring->slots[i - 1u];
    }
    ring->slots[insert_pos] = *slot;
    ring->count = cur_count + 1u;

    atomic_store_explicit(&ring->seqlock, seq + 2ULL, memory_order_release);
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_veh_ring_dispatch
 *   requires:   ring != NULL, rec != NULL, stage in {PRE, POST}.
 *   ensures:    snapshots ring under 64-bit seqlock and invokes matching stage handlers
 *               in priority order; stops immediately if a handler returns
 *               KIRA_FB_VEH_CONTINUE_EXEC.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES + KIRA_FB_VEH_MAX_SLOTS steps.
 *   effects:    invokes registered callbacks; no mutation to *ring.
 */
static int kira_fb_veh_ring_dispatch(const kira_fb_veh_ring_t *ring,
                                     const kira_fb_record_t *rec,
                                     uint32_t stage) {
    if (ring == NULL || rec == NULL ||
        (stage != KIRA_FB_VEH_STAGE_PRE && stage != KIRA_FB_VEH_STAGE_POST)) {
        return KIRA_FB_ERR_INVALID;
    }
    kira_fb_veh_slot_t snap[KIRA_FB_VEH_MAX_SLOTS];
    uint32_t n = 0u;
    bool ok = false;

    for (uint32_t attempt = 0u; attempt < KIRA_FB_SEQLOCK_MAX_RETRIES; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&ring->seqlock, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }
        n = ring->count;
        if (n > KIRA_FB_VEH_MAX_SLOTS) {
            return KIRA_FB_ERR_INVALID;
        }
        for (uint32_t i = 0u; i < n; ++i) {
            snap[i] = ring->slots[i];
        }
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&ring->seqlock, memory_order_relaxed);
        if (s1 == s2) {
            ok = true;
            break;
        }
    }
    if (!ok) {
        return KIRA_FB_ERR_CONTENDED;
    }
    for (uint32_t i = 0u; i < n; ++i) {
        if (snap[i].stage == stage && snap[i].fn != NULL && snap[i].handler_pc != 0ULL) {
            if (snap[i].fn(rec, snap[i].user_ctx) == KIRA_FB_VEH_CONTINUE_EXEC) {
                return KIRA_FB_VEH_CONTINUE_EXEC;
            }
        }
    }
    return KIRA_FB_VEH_CONTINUE_SEARCH;
}

/*
 * Contract: kira_fb_altstack_init
 *   requires:   alt != NULL, low != 0, low < high, 8-byte aligned.
 *   ensures:    initializes 1-shot altstack pivot descriptor (armed = 1, pivoted = 0).
 *   terminates: always, in O(1) time.
 *   effects:    mutates *alt only.
 */
static kira_fb_err_t kira_fb_altstack_init(kira_fb_altstack_t *alt,
                                           uint64_t low,
                                           uint64_t high) {
    if (alt == NULL || low == 0ULL || low >= high || (high - low) < 16ULL ||
        !kira_fb_addr_aligned_8(low) || !kira_fb_addr_aligned_8(high)) {
        return KIRA_FB_ERR_INVALID;
    }
    alt->alt_low = low;
    alt->alt_high = high;
    alt->armed = 1u;
    alt->pivoted = 0u;
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_altstack_pivot_once
 *   requires:   alt != NULL, ctx != NULL.
 *   ensures:    performs a 1-shot bounded pivot of ctx stack bounds to [alt_low, alt_high]
 *               and sets pivoted = 1; rejects repeat pivots with KIRA_FB_ERR_NESTED_LIMIT.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *alt and *ctx on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_altstack_pivot_once(kira_fb_altstack_t *alt,
                                                 kira_fb_unwind_ctx_t *ctx) {
    if (alt == NULL || ctx == NULL || alt->armed == 0u ||
        alt->alt_low == 0ULL || alt->alt_low >= alt->alt_high ||
        (alt->alt_high - alt->alt_low) < 16ULL ||
        !kira_fb_addr_aligned_8(alt->alt_low) ||
        !kira_fb_addr_aligned_8(alt->alt_high)) {
        return KIRA_FB_ERR_INVALID;
    }
    if (alt->pivoted != 0u) {
        return KIRA_FB_ERR_NESTED_LIMIT;
    }
    ctx->stack_low_limit = alt->alt_low;
    ctx->stack_high_limit = alt->alt_high;
    ctx->current_sp = alt->alt_high - 16ULL;
    alt->pivoted = 1u;
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_ehcont_view_init
 *   requires:   view != NULL; targets != NULL and strictly ascending for count elements.
 *   ensures:    initializes sorted Guard EH continuation target view under seqlock.
 *   terminates: always, in O(count) time.
 *   effects:    mutates *view only.
 */
static kira_fb_err_t kira_fb_ehcont_view_init(kira_fb_ehcont_view_t *view,
                                              const uint64_t *targets,
                                              uint32_t count,
                                              uint32_t capacity) {
    if (view == NULL || targets == NULL || capacity == 0u || count > capacity) {
        return KIRA_FB_ERR_INVALID;
    }
    for (uint32_t i = 0u; i < count; ++i) {
        if (targets[i] == 0ULL || (i > 0u && targets[i] <= targets[i - 1u])) {
            return KIRA_FB_ERR_INVALID;
        }
    }
    memset(view, 0, sizeof(*view));
    atomic_init(&view->seqlock, 0ULL);
    view->count = count;
    view->capacity = capacity;
    view->targets = targets;
    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_ehcont_view_contains
 *   requires:   view != NULL, target_pc != 0ULL.
 *   ensures:    returns true iff target_pc is present in sorted view->targets under seqlock.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES * log2(capacity + 1) steps.
 *   effects:    none (pure read-only search).
 */
static bool kira_fb_ehcont_view_contains(const kira_fb_ehcont_view_t *view,
                                         uint64_t target_pc) {
    if (view == NULL || view->targets == NULL || view->capacity == 0u ||
        target_pc == 0ULL) {
        return false;
    }
    for (uint32_t attempt = 0u; attempt < KIRA_FB_SEQLOCK_MAX_RETRIES; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&view->seqlock, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }
        uint32_t n = view->count;
        if (n > view->capacity) {
            return false;
        }
        uint32_t lo = 0u;
        uint32_t hi = n;
        bool found = false;
        bool malformed = false;
        while (lo < hi) {
            uint32_t mid = lo + ((hi - lo) / 2u);
            uint64_t val = view->targets[mid];
            if (val == 0ULL || (mid > 0u && view->targets[mid - 1u] >= val)) {
                malformed = true;
                break;
            }
            if (target_pc < val) {
                hi = mid;
            } else if (target_pc > val) {
                lo = mid + 1u;
            } else {
                found = true;
                break;
            }
        }
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&view->seqlock, memory_order_relaxed);
        if (s1 == s2) {
            return (!malformed) && found;
        }
    }
    return false;
}

/*
 * Contract: kira_fb_score_dispatch_guard_i8
 *   requires:   ctx, step may be NULL; ehcont, abins, open_req may be NULL if unused;
 *               load_q7 in [0, 127].
 *   ensures:    0-float INT8 dispatch guard returning [0, 127] (fail-closed 127 on NULL
 *               ctx/step, mismatched abins/open_req, or load_q7 >= 120). Combines unwind
 *               anomaly score, Guard EH continuation check, cross-namespace
 *               kira_abins_ctx_t anomaly, and Q7 load.
 *   terminates: always, bounded by unwind/ehcont/abins checks.
 *   effects:    pure; zero floating-point operations, zero mutations.
 */
static int8_t kira_fb_score_dispatch_guard_i8(const kira_fb_unwind_ctx_t *ctx,
                                              const kira_fb_step_in_t *step,
                                              const kira_fb_ehcont_view_t *ehcont,
                                              const kira_abins_ctx_t *abins,
                                              const kira_abins_open_req_t *open_req,
                                              int8_t load_q7) {
    if (ctx == NULL || step == NULL || load_q7 < 0 || load_q7 >= 120) {
        return (int8_t)127;
    }
    if ((abins != NULL) != (open_req != NULL)) {
        return (int8_t)127;
    }
    int32_t score = (int32_t)kira_fb_score_unwind_anomaly_i8(ctx, step);
    if (ehcont != NULL && (step->step_flags & KIRA_FB_STEP_FLAG_END_OF_CHAIN) == 0u) {
        if (!kira_fb_ehcont_view_contains(ehcont, step->next_pc)) {
            score += 48;
        }
    }
    if (abins != NULL && open_req != NULL) {
        score += (int32_t)kira_abins_score_open_anomaly_i8(abins, open_req);
    }
    if (load_q7 >= 96) {
        score += 16;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_fb_step_unwind_l3
 *   requires:   view != NULL, ctx != NULL, step != NULL; optional ehcont and abins/open_req.
 *   ensures:    verifies Guard EH continuation target (when ehcont != NULL and not end_of_chain),
 *               verifies handler namespace policy via kira_abins_validate_open_policy (when
 *               abins != NULL && open_req != NULL), and advances unwind via kira_fb_step_unwind_view.
 *   terminates: always, bounded by ehcont, abins, and unwind view lookup.
 *   effects:    mutates *ctx and optional *out_entry only on KIRA_FB_OK.
 */
static kira_fb_err_t kira_fb_step_unwind_l3(const kira_fb_arena_view_t *view,
                                            kira_fb_unwind_ctx_t *ctx,
                                            const kira_fb_step_in_t *step,
                                            const kira_fb_ehcont_view_t *ehcont,
                                            const kira_abins_ctx_t *abins,
                                            const kira_abins_open_req_t *open_req,
                                            kira_fb_unwind_entry_t *out_entry) {
    if (view == NULL || ctx == NULL || step == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    bool end_of_chain = (step->step_flags & KIRA_FB_STEP_FLAG_END_OF_CHAIN) != 0u;
    if (ehcont != NULL && !end_of_chain) {
        if (!kira_fb_ehcont_view_contains(ehcont, step->next_pc)) {
            return KIRA_FB_ERR_INVALID;
        }
    }
    if (abins != NULL || open_req != NULL) {
        if (abins == NULL || open_req == NULL ||
            kira_abins_validate_open_policy(abins, open_req) != KIRA_ABINS_OK) {
            return KIRA_FB_ERR_INVALID;
        }
    }
    return kira_fb_step_unwind_view(view, ctx, step, out_entry);
}

/*
 * Contract: kira_pb_store16_le / kira_pb_store32_le / kira_pb_store64_le
 *   requires:   dst points to 2, 4, or 8 writable bytes respectively.
 *   ensures:    encodes v in little-endian byte order into dst.
 *   terminates: always, in O(1) time.
 *   effects:    mutates dst[0..1], dst[0..3], or dst[0..7].
 */
static inline void kira_pb_store16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void kira_pb_store32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void kira_pb_store64_le(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
    dst[4] = (uint8_t)((v >> 32) & 0xFFu);
    dst[5] = (uint8_t)((v >> 40) & 0xFFu);
    dst[6] = (uint8_t)((v >> 48) & 0xFFu);
    dst[7] = (uint8_t)((v >> 56) & 0xFFu);
}

/*
 * Contract: kira_fb_storm_guard_update
 *   requires:   g != NULL; delta_q7 in [0, 127].
 *   ensures:    updates 0-float INT8 EWMA rate_q7 = ((prev * 7 + delta) >> 3),
 *               clamped to [0, 127], increments saturating fault_count, and tracks
 *               monotonic last_seq. Trips fail-closed (tripped = 1, returns false)
 *               if g == NULL, delta_q7 < 0, corrupted state, already tripped, or
 *               updated rate_q7 >= KIRA_FB_STORM_TRIP_Q7 (96).
 *   terminates: always, in O(1) time.
 *   effects:    mutates *g when non-NULL; zero floating-point operations.
 */
static bool kira_fb_storm_guard_update(kira_fb_storm_guard_t *g,
                                       uint32_t seq,
                                       int8_t delta_q7) {
    if (g == NULL) {
        return false;
    }
    if (delta_q7 < 0 || g->rate_q7 < 0 || g->tripped > 1u) {
        g->tripped = 1u;
        return false;
    }
    if (g->tripped != 0u) {
        return false;
    }
    int32_t prev = (int32_t)g->rate_q7;
    int32_t delta = (int32_t)delta_q7;
    int32_t next = (prev * 7 + delta) >> 3;
    if (next > KIRA_FB_STORM_MAX_Q7) {
        next = KIRA_FB_STORM_MAX_Q7;
    }
    g->rate_q7 = (int8_t)next;
    if (g->fault_count < UINT16_MAX) {
        g->fault_count++;
    }
    if (seq > g->last_seq) {
        g->last_seq = seq;
    }
    if (next >= KIRA_FB_STORM_TRIP_Q7) {
        g->tripped = 1u;
        return false;
    }
    return true;
}

/*
 * Contract: kira_fb_veh_ring_dispatch_l3
 *   requires:   ring, rec, ctx non-NULL; stage in {PRE, POST}; optional alt, ehcont,
 *               and storm guard pointers.
 *   ensures:    updates storm guard fail-closed when non-NULL (returns KIRA_FB_ERR_GUARD
 *               on trip), snapshots ring under 64-bit seqlock, and validates each
 *               matching-stage handler_pc against kira_fb_l3_pc_not_on_stack() and
 *               kira_fb_ehcont_view_contains() (when ehcont != NULL) before invoking
 *               the callback. Returns KIRA_FB_ERR_INVALID without invoking any
 *               unvalidated callback, or stops on KIRA_FB_VEH_CONTINUE_EXEC.
 *   terminates: always, in at most KIRA_FB_SEQLOCK_MAX_RETRIES + KIRA_FB_VEH_MAX_SLOTS steps.
 *   effects:    mutates *storm (if non-NULL) and invokes validated callbacks; no mutation to *ring.
 */
static int kira_fb_veh_ring_dispatch_l3(const kira_fb_veh_ring_t *ring,
                                        const kira_fb_record_t *rec,
                                        uint32_t stage,
                                        const kira_fb_unwind_ctx_t *ctx,
                                        const kira_fb_altstack_t *alt,
                                        const kira_fb_ehcont_view_t *ehcont,
                                        kira_fb_storm_guard_t *storm,
                                        uint32_t storm_seq,
                                        int8_t storm_delta_q7) {
    if (ring == NULL || rec == NULL || ctx == NULL ||
        (stage != KIRA_FB_VEH_STAGE_PRE && stage != KIRA_FB_VEH_STAGE_POST)) {
        return KIRA_FB_ERR_INVALID;
    }
    if (storm != NULL && !kira_fb_storm_guard_update(storm, storm_seq, storm_delta_q7)) {
        return KIRA_FB_ERR_GUARD;
    }
    kira_fb_veh_slot_t snap[KIRA_FB_VEH_MAX_SLOTS];
    uint32_t n = 0u;
    bool ok = false;

    for (uint32_t attempt = 0u; attempt < KIRA_FB_SEQLOCK_MAX_RETRIES; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&ring->seqlock, memory_order_acquire);
        if ((s1 & 1ULL) != 0ULL) {
            continue;
        }
        n = ring->count;
        if (n > KIRA_FB_VEH_MAX_SLOTS) {
            return KIRA_FB_ERR_INVALID;
        }
        for (uint32_t i = 0u; i < n; ++i) {
            snap[i] = ring->slots[i];
        }
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&ring->seqlock, memory_order_relaxed);
        if (s1 == s2) {
            ok = true;
            break;
        }
    }
    if (!ok) {
        return KIRA_FB_ERR_CONTENDED;
    }
    for (uint32_t i = 0u; i < n; ++i) {
        if (snap[i].stage == stage && snap[i].fn != NULL && snap[i].handler_pc != 0ULL) {
            if (!kira_fb_l3_pc_not_on_stack(snap[i].handler_pc, ctx, alt)) {
                return KIRA_FB_ERR_INVALID;
            }
            if (ehcont != NULL && !kira_fb_ehcont_view_contains(ehcont, snap[i].handler_pc)) {
                return KIRA_FB_ERR_INVALID;
            }
            if (snap[i].fn(rec, snap[i].user_ctx) == KIRA_FB_VEH_CONTINUE_EXEC) {
                return KIRA_FB_VEH_CONTINUE_EXEC;
            }
        }
    }
    return KIRA_FB_VEH_CONTINUE_SEARCH;
}

/*
 * Contract: kira_fb_fnv1a_mix
 *   requires:   h != NULL, data != NULL (or len == 0).
 *   ensures:    updates *h with 64-bit FNV-1a byte-by-byte mixing over data[0 .. len-1].
 *   terminates: always, in O(len) time.
 *   effects:    mutates *h only.
 */
static void kira_fb_fnv1a_mix(uint64_t *h, const uint8_t *data, size_t len) {
    uint64_t acc = *h;
    for (size_t i = 0u; i < len; ++i) {
        acc ^= (uint64_t)data[i];
        acc *= KIRA_FB_FNV1A_64_PRIME;
    }
    *h = acc;
}

/*
 * Contract: kira_fb_step_proof_hash
 *   requires:   none.
 *   ensures:    returns deterministic 64-bit FNV-1a witness hash chaining prev_hash,
 *               next_pc, next_sp, depth, step_flags, and status.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static uint64_t kira_fb_step_proof_hash(uint64_t prev_hash,
                                        uint64_t next_pc,
                                        uint64_t next_sp,
                                        uint32_t depth,
                                        uint32_t step_flags,
                                        int32_t status) {
    uint8_t buf[36];
    uint64_t h = KIRA_FB_FNV1A_64_OFFSET;
    kira_pb_store64_le(&buf[0], prev_hash);
    kira_pb_store64_le(&buf[8], next_pc);
    kira_pb_store64_le(&buf[16], next_sp);
    kira_pb_store32_le(&buf[24], depth);
    kira_pb_store32_le(&buf[28], step_flags);
    kira_pb_store32_le(&buf[32], (uint32_t)status);
    kira_fb_fnv1a_mix(&h, buf, sizeof(buf));
    return h;
}

/*
 * Contract: kira_fb_step_unwind_l3_proved
 *   requires:   view, ctx, step non-NULL; optional alt, ehcont, abins/open_req,
 *               out_entry, and out_proof.
 *   ensures:    checks handler/continuation stack-PC exclusion (including armed altstack),
 *               delegates to kira_fb_step_unwind_l3(), and emits a 48 B FNV-1a chained
 *               kira_fb_step_proof_t witness in *out_proof (if non-NULL) recording
 *               both allow and reject outcomes.
 *   terminates: always, bounded by ehcont, abins, and unwind view lookup.
 *   effects:    mutates *ctx and optional *out_entry on KIRA_FB_OK; mutates *out_proof
 *               when non-NULL.
 */
static kira_fb_err_t kira_fb_step_unwind_l3_proved(const kira_fb_arena_view_t *view,
                                                   kira_fb_unwind_ctx_t *ctx,
                                                   const kira_fb_step_in_t *step,
                                                   const kira_fb_altstack_t *alt,
                                                   const kira_fb_ehcont_view_t *ehcont,
                                                   const kira_abins_ctx_t *abins,
                                                   const kira_abins_open_req_t *open_req,
                                                   kira_fb_unwind_entry_t *out_entry,
                                                   uint64_t prev_hash,
                                                   kira_fb_step_proof_t *out_proof) {
    kira_fb_err_t rc;
    uint64_t rec_pc = (step != NULL) ? step->next_pc : 0ULL;
    uint64_t rec_sp = (step != NULL) ? step->next_sp : 0ULL;
    uint32_t rec_flags = (step != NULL) ? step->step_flags : 0u;
    uint32_t rec_depth = (ctx != NULL) ? ctx->depth : 0u;

    if (view == NULL || ctx == NULL || step == NULL) {
        rc = KIRA_FB_ERR_INVALID;
    } else if ((step->step_flags & KIRA_FB_STEP_FLAG_END_OF_CHAIN) == 0u &&
               !kira_fb_l3_pc_not_on_stack(step->next_pc, ctx, alt)) {
        rc = KIRA_FB_ERR_STACK_BOUNDS;
    } else {
        rc = kira_fb_step_unwind_l3(view, ctx, step, ehcont, abins, open_req, out_entry);
        rec_depth = ctx->depth;
    }

    if (out_proof != NULL) {
        out_proof->next_pc = rec_pc;
        out_proof->next_sp = rec_sp;
        out_proof->prev_hash = prev_hash;
        out_proof->magic = KIRA_FB_STEP_PROOF_MAGIC;
        out_proof->depth = rec_depth;
        out_proof->step_flags = rec_flags;
        out_proof->status = (int32_t)rc;
        out_proof->step_hash = kira_fb_step_proof_hash(prev_hash, rec_pc, rec_sp,
                                                       rec_depth, rec_flags, (int32_t)rc);
    }
    return rc;
}

/*
 * Contract: kira_pb_port_is_valid
 *   requires:   port is NULL or points to a kira_pb_port_t.
 *   ensures:    returns true iff port is non-NULL, carries KIRA_PB_MAGIC, is connected,
 *               has a >= 2 MiB section_size and non-zero section_base, and valid namespace IDs.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only check).
 */
static inline bool kira_pb_port_is_valid(const kira_pb_port_t *port) {
    if (port == NULL ||
        port->magic != KIRA_PB_MAGIC ||
        port->connected != 1u ||
        port->section_base == 0ULL ||
        port->section_size < (uint64_t)KIRA_HUGEPAGE_SIZE ||
        port->section_base > (UINT64_MAX - port->section_size) ||
        port->caller_ns >= KIRA_ABINS_MAX_NS ||
        port->target_ns >= KIRA_ABINS_MAX_NS ||
        port->reply_pending > 1u) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_pb_ns_1hop_allowed
 *   requires:   abins is NULL or points to a kira_abins_ctx_t.
 *   ensures:    returns true iff abins carries KIRA_ABINS_MAGIC, caller_ns and target_ns
 *               are registered in abins->ns_present_mask, and either caller_ns == target_ns
 *               or direct 1-hop bit target_ns is set in caller's allow_mask (non-transitive).
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only check).
 */
static inline bool kira_pb_ns_1hop_allowed(const kira_abins_ctx_t *abins,
                                           uint32_t caller_ns,
                                           uint32_t target_ns) {
    if (abins == NULL || abins->magic != KIRA_ABINS_MAGIC ||
        caller_ns >= KIRA_ABINS_MAX_NS || target_ns >= KIRA_ABINS_MAX_NS) {
        return false;
    }
    if ((abins->ns_present_mask & (1u << caller_ns)) == 0u ||
        (abins->ns_present_mask & (1u << target_ns)) == 0u) {
        return false;
    }
    const kira_abins_ns_t *caller = &abins->namespaces[caller_ns];
    const kira_abins_ns_t *target = &abins->namespaces[target_ns];
    if (caller->ns_id != caller_ns || target->ns_id != target_ns) {
        return false;
    }
    if (caller_ns != target_ns && (caller->allow_mask & (1u << target_ns)) == 0u) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_pb_section_range_valid
 *   requires:   port is valid, msg != NULL.
 *   ensures:    returns true iff either no section view is referenced (flag unset,
 *               section_offset == 0, and section_len == 0) or [section_offset,
 *               section_offset + section_len) fits without overflow inside [0, port->section_size].
 *   terminates: always, in O(1) time.
 *   effects:    none (pure read-only check).
 */
static inline bool kira_pb_section_range_valid(const kira_pb_port_t *port,
                                               const kira_pb_msg_hdr_t *msg) {
    if ((msg->flags & KIRA_PB_MSG_FLAG_SECTION_VIEW) == 0u) {
        return (msg->section_offset == 0ULL) && (msg->section_len == 0ULL);
    }
    if (msg->section_len == 0ULL ||
        msg->section_offset > port->section_size ||
        msg->section_len > (port->section_size - msg->section_offset)) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_pb_ct_diff_u64
 *   requires:   none.
 *   ensures:    returns 0ULL iff a == b, non-zero otherwise, without data-dependent branches.
 *   terminates: always, in O(1) time.
 *   effects:    none (pure).
 */
static inline uint64_t kira_pb_ct_diff_u64(uint64_t a, uint64_t b) {
    uint64_t diff = 0ULL;
    for (unsigned int i = 0u; i < 8u; ++i) {
        uint64_t ba = (a >> (i * 8u)) & 0xFFULL;
        uint64_t bb = (b >> (i * 8u)) & 0xFFULL;
        diff |= (ba ^ bb);
    }
    return diff;
}

/*
 * Contract: kira_pb_port_bind_huge_section
 *   requires:   port != NULL, buf != NULL, key != NULL (16 bytes),
 *               caller_ns < KIRA_ABINS_MAX_NS, target_ns < KIRA_ABINS_MAX_NS,
 *               kira_huge_truss_buf_valid(buf, KIRA_HUGEPAGE_SIZE) and
 *               buf->mapped_len >= KIRA_HUGEPAGE_SIZE (no 4 MiB cap).
 *   ensures:    on KIRA_FB_OK, initializes *port bound to buf's HugePage section with
 *               KIRA_PB_MAGIC, sip_key == key[0..15], connected = 1, and cleared reply lock;
 *               returns KIRA_FB_ERR_INVALID without partial state on invalid inputs.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *port only on KIRA_FB_OK; zero heap allocation, zero static state.
 */
kira_fb_err_t kira_pb_port_bind_huge_section(kira_pb_port_t *port,
                                             const kira_huge_buf_t *buf,
                                             uint32_t caller_ns,
                                             uint32_t target_ns,
                                             const uint8_t key[16]) {
    if (port == NULL || key == NULL ||
        caller_ns >= KIRA_ABINS_MAX_NS || target_ns >= KIRA_ABINS_MAX_NS) {
        return KIRA_FB_ERR_INVALID;
    }
    if (!kira_huge_truss_buf_valid(buf, KIRA_HUGEPAGE_SIZE) ||
        buf->mapped_len < KIRA_HUGEPAGE_SIZE) {
        return KIRA_FB_ERR_INVALID;
    }

    memset(port, 0, sizeof(*port));
    port->magic = KIRA_PB_MAGIC;
    port->state = 1u;
    port->caller_ns = caller_ns;
    port->target_ns = target_ns;
    port->section_base = (uint64_t)(uintptr_t)buf->ptr;
    port->section_size = (uint64_t)buf->mapped_len;
    memcpy(port->sip_key, key, sizeof(port->sip_key));
    port->connected = 1u;
    port->reply_pending = 0u;
    return KIRA_FB_OK;
}

/*
 * Contract: kira_pb_compute_cookie
 *   requires:   port is valid and bound; msg != NULL.
 *   ensures:    returns 64-bit SipHash-2-4 guard_cookie over port->section_base and
 *               msg metadata fields (excluding msg->guard_cookie), or 0ULL on invalid args.
 *   terminates: always, in O(1) time.
 *   effects:    pure; zero heap allocation, zero static state.
 */
uint64_t kira_pb_compute_cookie(const kira_pb_port_t *port,
                                const kira_pb_msg_hdr_t *msg) {
    if (!kira_pb_port_is_valid(port) || msg == NULL) {
        return 0ULL;
    }
    uint8_t buf[64];
    kira_pb_store64_le(&buf[0], port->section_base);
    kira_pb_store64_le(&buf[8], msg->msg_id);
    kira_pb_store64_le(&buf[16], msg->client_tid);
    kira_pb_store64_le(&buf[24], msg->server_tid);
    kira_pb_store64_le(&buf[32], msg->section_offset);
    kira_pb_store64_le(&buf[40], msg->section_len);
    kira_pb_store32_le(&buf[48], msg->caller_ns);
    kira_pb_store32_le(&buf[52], msg->target_ns);
    kira_pb_store16_le(&buf[56], msg->msg_type);
    kira_pb_store16_le(&buf[58], msg->flags);
    kira_pb_store32_le(&buf[60], msg->total_len);
    return kira_abins_siphash24(buf, sizeof(buf), port->sip_key);
}

/*
 * Contract: kira_pb_score_port_guard_i8
 *   requires:   port, abins, msg may be NULL or point to valid structures; load_q7 in [0, 127].
 *   ensures:    0-float INT8 guard scorer returning [0, 127] (fail-closed 127 on NULL/invalid
 *               port or abins or msg, or load_q7 < 0 || load_q7 >= 120).
 *               Returns < 64 only when message length <= 512, 1-hop abins policy holds,
 *               SipHash guard_cookie matches, section range fits, and REPLY matches
 *               (active_reply_client_tid, active_reply_msg_id).
 *   terminates: always, in O(1) time.
 *   effects:    pure; zero floating-point operations, zero memory mutation.
 */
int8_t kira_pb_score_port_guard_i8(const kira_pb_port_t *port,
                                   const kira_abins_ctx_t *abins,
                                   const kira_pb_msg_hdr_t *msg,
                                   int8_t load_q7) {
    if (!kira_pb_port_is_valid(port) ||
        abins == NULL || abins->magic != KIRA_ABINS_MAGIC ||
        msg == NULL || load_q7 < 0 || load_q7 >= 120) {
        return (int8_t)127;
    }

    int32_t score = 0;

    if (msg->total_len < (uint32_t)sizeof(kira_pb_msg_hdr_t) ||
        msg->total_len > KIRA_PB_MAX_MSG_BYTES) {
        score += 64;
    }
    if (msg->msg_type != KIRA_PB_MSG_REQUEST && msg->msg_type != KIRA_PB_MSG_REPLY) {
        score += 64;
    }
    if ((msg->flags & KIRA_PB_MSG_FLAG_KERNELMODE) != 0u ||
        (msg->flags & ~KIRA_PB_MSG_FLAG_ALL) != 0u) {
        score += 64;
    }
    if (msg->msg_id == 0ULL || msg->client_tid == 0ULL || msg->server_tid == 0ULL) {
        score += 48;
    }
    if (msg->caller_ns != port->caller_ns || msg->target_ns != port->target_ns ||
        !kira_pb_ns_1hop_allowed(abins, msg->caller_ns, msg->target_ns)) {
        score += 64;
    }
    if (!kira_pb_section_range_valid(port, msg)) {
        score += 64;
    }
    uint64_t expected_cookie = kira_pb_compute_cookie(port, msg);
    if (kira_pb_ct_diff_u64(expected_cookie, msg->guard_cookie) != 0ULL) {
        score += 64;
    }
    if (msg->msg_type == KIRA_PB_MSG_REPLY) {
        if (port->reply_pending == 0u ||
            msg->client_tid != port->active_reply_client_tid ||
            msg->msg_id != port->active_reply_msg_id) {
            score += 64;
        }
    }
    if (load_q7 >= 96) {
        score += 16;
    }

    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_pb_send_and_verify_impersonation
 *   requires:   port != NULL (bound), abins != NULL (valid), msg != NULL, out_proof != NULL.
 *   ensures:    fail-closed enforcement of:
 *               (1) total_len in [sizeof(kira_pb_msg_hdr_t), KIRA_PB_MAX_MSG_BYTES (512)],
 *               (2) valid msg_type and flags (rejects KIRA_PB_MSG_FLAG_KERNELMODE),
 *               (3) non-transitive 1-hop abins namespace policy,
 *               (4) SipHash-2-4 guard_cookie constant-time match,
 *               (5) section view bounds within [0, port->section_size] (no 4 MiB cap),
 *               (6) exact (active_reply_client_tid, active_reply_msg_id) impersonation lock on REPLY,
 *               (7) INT8 guard score < 64.
 *               On KIRA_FB_OK, updates port reply-lock & proof chain and writes 48 B *out_proof.
 *               On error, *port is unmodified and *out_proof is zeroed.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *port and *out_proof; zero heap allocations, zero static state.
 */
kira_fb_err_t kira_pb_send_and_verify_impersonation(kira_pb_port_t *port,
                                                    const kira_abins_ctx_t *abins,
                                                    const kira_pb_msg_hdr_t *msg,
                                                    int8_t load_q7,
                                                    kira_pb_proof_rec_t *out_proof) {
    if (out_proof == NULL) {
        return KIRA_FB_ERR_INVALID;
    }
    memset(out_proof, 0, sizeof(*out_proof));

    if (!kira_pb_port_is_valid(port) ||
        abins == NULL || abins->magic != KIRA_ABINS_MAGIC ||
        msg == NULL) {
        return KIRA_FB_ERR_INVALID;
    }

    if (msg->total_len > KIRA_PB_MAX_MSG_BYTES) {
        return KIRA_FB_ERR_MSG_TOO_LONG;
    }
    if (msg->total_len < (uint32_t)sizeof(kira_pb_msg_hdr_t)) {
        return KIRA_FB_ERR_INVALID;
    }
    if (msg->msg_type != KIRA_PB_MSG_REQUEST && msg->msg_type != KIRA_PB_MSG_REPLY) {
        return KIRA_FB_ERR_INVALID;
    }
    if ((msg->flags & KIRA_PB_MSG_FLAG_KERNELMODE) != 0u ||
        (msg->flags & ~KIRA_PB_MSG_FLAG_ALL) != 0u) {
        return KIRA_FB_ERR_INVALID;
    }
    if (msg->msg_id == 0ULL || msg->client_tid == 0ULL || msg->server_tid == 0ULL) {
        return KIRA_FB_ERR_INVALID;
    }
    if (!kira_pb_section_range_valid(port, msg)) {
        return KIRA_FB_ERR_INVALID;
    }
    if (msg->caller_ns != port->caller_ns || msg->target_ns != port->target_ns ||
        !kira_pb_ns_1hop_allowed(abins, msg->caller_ns, msg->target_ns)) {
        return KIRA_FB_ERR_NS_DENIED;
    }

    uint64_t expected_cookie = kira_pb_compute_cookie(port, msg);
    if (kira_pb_ct_diff_u64(expected_cookie, msg->guard_cookie) != 0ULL) {
        return KIRA_FB_ERR_COOKIE;
    }

    if (msg->msg_type == KIRA_PB_MSG_REPLY) {
        if (port->reply_pending == 0u ||
            msg->client_tid != port->active_reply_client_tid ||
            msg->msg_id != port->active_reply_msg_id) {
            return KIRA_FB_ERR_IMPERSONATE;
        }
    }

    /* All structural, namespace, section, SipHash cookie, and reply-lock checks
     * have already passed; evaluate the remaining INT8 load_q7 guard directly. */
    if (load_q7 < 0 || load_q7 >= 120) {
        return KIRA_FB_ERR_GUARD;
    }
    int8_t score = (load_q7 >= 96) ? (int8_t)16 : (int8_t)0;

    if (msg->msg_type == KIRA_PB_MSG_REQUEST) {
        port->active_reply_client_tid = msg->client_tid;
        port->active_reply_msg_id = msg->msg_id;
        port->reply_pending = 1u;
    } else {
        port->reply_pending = 0u;
        port->active_reply_client_tid = 0ULL;
        port->active_reply_msg_id = 0ULL;
    }

    if (port->proof_seq < UINT64_MAX) {
        port->proof_seq++;
    }
    out_proof->seq = port->proof_seq;
    out_proof->msg_id = msg->msg_id;
    out_proof->client_tid = msg->client_tid;
    out_proof->prev_hash = port->last_proof_hash;
    out_proof->magic = KIRA_PB_PROOF_MAGIC;
    out_proof->msg_type = msg->msg_type;
    out_proof->guard_score = score;
    out_proof->verdict = 1u;

    uint8_t pbuf[40];
    kira_pb_store64_le(&pbuf[0], out_proof->seq);
    kira_pb_store64_le(&pbuf[8], out_proof->msg_id);
    kira_pb_store64_le(&pbuf[16], out_proof->client_tid);
    kira_pb_store64_le(&pbuf[24], out_proof->prev_hash);
    kira_pb_store32_le(&pbuf[32], out_proof->magic);
    kira_pb_store16_le(&pbuf[36], out_proof->msg_type);
    pbuf[38] = (uint8_t)out_proof->guard_score;
    pbuf[39] = out_proof->verdict;
    out_proof->rec_hash = kira_abins_siphash24(pbuf, sizeof(pbuf), port->sip_key);
    port->last_proof_hash = out_proof->rec_hash;

    return KIRA_FB_OK;
}

/*
 * Contract: kira_fb_selftest_veh_cb
 *   requires:   rec may be NULL; user_ctx points to a uint32_t counter or is NULL.
 *   ensures:    increments *(uint32_t *)user_ctx (if non-NULL) and returns
 *               KIRA_FB_VEH_CONTINUE_EXEC.
 *   terminates: always, in O(1) time.
 *   effects:    mutates *(uint32_t *)user_ctx when non-NULL.
 */
static int kira_fb_selftest_veh_cb(const kira_fb_record_t *rec, void *user_ctx) {
    (void)rec;
    if (user_ctx != NULL) {
        uint32_t *calls = (uint32_t *)user_ctx;
        (*calls)++;
    }
    return KIRA_FB_VEH_CONTINUE_EXEC;
}

/*
 * Contract: kira_fb_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff external arena view (> 64 entries), continuable SIGSYS,
 *               SUD exclusion/dispatch probe, INT8 unwind scorer, stack-PC exclusion,
 *               storm guard, ehcont-gated VEH dispatch, and proved unwind step checks pass.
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

    /* 5. MTE/PAC si_code mapping */
    if (kira_fb_map_posix_signal(KIRA_FB_SIG_SEGV, KIRA_FB_SEGV_MTESERR,
                                 0x1000000ULL, 0x2000000ULL, &rec) != KIRA_FB_OK ||
        rec.mach_exc_code != KIRA_FB_MACH_KERN_PROTECTION_FAILURE ||
        kira_fb_map_posix_signal(KIRA_FB_SIG_ILL, KIRA_FB_ILL_PACAUTH,
                                 0x1000000ULL, 0ULL, &rec) != KIRA_FB_OK ||
        rec.mach_exc_code != KIRA_FB_MACH_KERN_PROTECTION_FAILURE) {
        return -115;
    }

    /* 6. VEH/VCH ring, 1-shot altstack pivot, Guard ehcont, and 2 MiB HugePage binding */
    kira_fb_veh_ring_t veh;
    if (kira_fb_veh_ring_init(&veh) != KIRA_FB_OK) {
        return -116;
    }
    kira_fb_altstack_t alt;
    if (kira_fb_altstack_init(&alt, 0x900000ULL, 0x910000ULL) != KIRA_FB_OK ||
        kira_fb_altstack_pivot_once(&alt, &ctx) != KIRA_FB_OK ||
        kira_fb_altstack_pivot_once(&alt, &ctx) != KIRA_FB_ERR_NESTED_LIMIT) {
        return -117;
    }

    const uint64_t eh_targets[2] = {
        0x1000100ULL,
        0x1000000ULL + (99ULL * 0x10000ULL) + 0x100ULL
    };
    kira_fb_ehcont_view_t ehcont;
    if (kira_fb_ehcont_view_init(&ehcont, eh_targets, 2u, 2u) != KIRA_FB_OK ||
        !kira_fb_ehcont_view_contains(&ehcont, eh_targets[1]) ||
        kira_fb_ehcont_view_contains(&ehcont, 0x1000200ULL)) {
        return -118;
    }

    const size_t arena_6m = 3u * KIRA_HUGEPAGE_SIZE;
    kira_huge_buf_t huge_buf;
    kira_fb_arena_view_t huge_view;
    if (!kira_huge_alloc_tier(arena_6m, KIRA_HUGE_TIER_2M, true, &huge_buf)) {
        return -119;
    }
    if (kira_fb_arena_view_bind_huge(&huge_view, &huge_buf, arena_6m) != KIRA_FB_OK ||
        huge_view.capacity < 100000u) {
        kira_huge_free(&huge_buf);
        return -120;
    }
    if (kira_fb_arena_view_bind_huge(&huge_view, &huge_buf,
                                     4u * sizeof(kira_fb_unwind_entry_t)) != KIRA_FB_OK ||
        huge_view.capacity != 4u) {
        kira_huge_free(&huge_buf);
        return -136;
    }
    kira_huge_free(&huge_buf);

    /* 0-float INT8 dispatch guard (with Q7 backpressure and mismatched abins pair) */
    kira_abins_ctx_t pb_abins;
    memset(&pb_abins, 0, sizeof(pb_abins));
    if (kira_fb_score_dispatch_guard_i8(&ctx, &step, &ehcont, NULL, NULL, 120) != 127 ||
        kira_fb_score_dispatch_guard_i8(&ctx, &step, &ehcont, &pb_abins, NULL, 0) != 127) {
        return -121;
    }
    (void)kira_fb_veh_ring_dispatch(&veh, &rec, KIRA_FB_VEH_STAGE_PRE);
    (void)kira_fb_veh_ring_register;
    (void)kira_fb_step_unwind_l3;

    /* 7. Kira-PortBridge: 512 B cap, 1-hop abins, SipHash cookie, impersonation lock, 6 MiB section */
    static const uint8_t pb_key[16] = {
        0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
        0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu
    };
    if (kira_abins_ctx_init(&pb_abins, pb_key) != KIRA_ABINS_OK ||
        kira_abins_register_ns(&pb_abins, KIRA_ABINS_NS_DARWIN_DYLD,
                               (1u << KIRA_ABINS_NS_LINUX_ELF), KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK ||
        kira_abins_register_ns(&pb_abins, KIRA_ABINS_NS_LINUX_ELF,
                               (1u << KIRA_ABINS_NS_WIN32_SXS), KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK ||
        kira_abins_register_ns(&pb_abins, KIRA_ABINS_NS_WIN32_SXS,
                               0u, KIRA_ABINS_FLAG_NONE) != KIRA_ABINS_OK) {
        return -122;
    }

    if (!kira_huge_alloc_tier(arena_6m, KIRA_HUGE_TIER_2M, true, &huge_buf)) {
        return -123;
    }

    kira_pb_port_t pb_port;
    if (kira_pb_port_bind_huge_section(&pb_port, &huge_buf,
                                       KIRA_ABINS_NS_DARWIN_DYLD,
                                       KIRA_ABINS_NS_LINUX_ELF,
                                       pb_key) != KIRA_FB_OK ||
        pb_port.section_size < arena_6m) {
        kira_huge_free(&huge_buf);
        return -124;
    }

    kira_pb_msg_hdr_t pb_msg;
    kira_pb_proof_rec_t pb_proof_req;
    kira_pb_proof_rec_t pb_proof_rep;
    memset(&pb_msg, 0, sizeof(pb_msg));
    pb_msg.msg_id = 42ULL;
    pb_msg.client_tid = 0x1001ULL;
    pb_msg.server_tid = 0x2001ULL;
    pb_msg.section_offset = (4ULL * 1024ULL * 1024ULL) + 64ULL; /* > 4 MiB offset */
    pb_msg.section_len = 4096ULL;
    pb_msg.caller_ns = KIRA_ABINS_NS_DARWIN_DYLD;
    pb_msg.target_ns = KIRA_ABINS_NS_LINUX_ELF;
    pb_msg.msg_type = KIRA_PB_MSG_REQUEST;
    pb_msg.flags = KIRA_PB_MSG_FLAG_SECTION_VIEW;
    pb_msg.total_len = 513u; /* > 512 B NT64 cap */
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);

    /* Reject > 512 B message */
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_req) !=
        KIRA_FB_ERR_MSG_TOO_LONG) {
        kira_huge_free(&huge_buf);
        return -125;
    }

    /* Reject forged guard_cookie */
    pb_msg.total_len = 256u;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg) ^ 1ULL;
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_req) !=
        KIRA_FB_ERR_COOKIE) {
        kira_huge_free(&huge_buf);
        return -126;
    }

    /* Valid 6 MiB section-backed REQUEST */
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_score_port_guard_i8(&pb_port, &pb_abins, &pb_msg, 0) != 0 ||
        kira_pb_score_port_guard_i8(&pb_port, &pb_abins, &pb_msg, 120) != 127 ||
        kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 16, &pb_proof_req) !=
            KIRA_FB_OK ||
        pb_proof_req.magic != KIRA_PB_PROOF_MAGIC ||
        pb_proof_req.seq != 1ULL ||
        pb_proof_req.prev_hash != 0ULL ||
        pb_proof_req.rec_hash == 0ULL ||
        pb_proof_req.verdict != 1u ||
        pb_proof_req.guard_score >= KIRA_PB_GUARD_THRESHOLD_I8) {
        kira_huge_free(&huge_buf);
        return -127;
    }

    /* Reject stale/forged REPLY impersonation (wrong msg_id, then wrong client_tid) */
    pb_msg.msg_type = KIRA_PB_MSG_REPLY;
    pb_msg.msg_id = 41ULL;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_rep) !=
        KIRA_FB_ERR_IMPERSONATE) {
        kira_huge_free(&huge_buf);
        return -128;
    }

    pb_msg.msg_id = 42ULL;
    pb_msg.client_tid = 0x1002ULL;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_rep) !=
        KIRA_FB_ERR_IMPERSONATE) {
        kira_huge_free(&huge_buf);
        return -129;
    }

    /* Valid REPLY matching (active_reply_client_tid, active_reply_msg_id) & chained 48 B proof */
    pb_msg.client_tid = 0x1001ULL;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 16, &pb_proof_rep) !=
            KIRA_FB_OK ||
        pb_proof_rep.magic != KIRA_PB_PROOF_MAGIC ||
        pb_proof_rep.seq != 2ULL ||
        pb_proof_rep.prev_hash != pb_proof_req.rec_hash ||
        pb_proof_rep.rec_hash == 0ULL ||
        pb_proof_rep.rec_hash == pb_proof_req.rec_hash ||
        pb_proof_rep.verdict != 1u ||
        pb_port.reply_pending != 0u) {
        kira_huge_free(&huge_buf);
        return -130;
    }

    /* Replay of completed REPLY must be rejected as stale impersonation */
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_rep) !=
        KIRA_FB_ERR_IMPERSONATE) {
        kira_huge_free(&huge_buf);
        return -131;
    }

    /* Negative regressions: smuggled section range without flag, offset+len overflow,
     * truncated total_len, and KERNELMODE flag */
    pb_msg.msg_type = KIRA_PB_MSG_REQUEST;
    pb_msg.msg_id = 43ULL;
    pb_msg.flags = 0u;
    pb_msg.section_offset = 0ULL;
    pb_msg.section_len = 4096ULL;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_req) !=
        KIRA_FB_ERR_INVALID) {
        kira_huge_free(&huge_buf);
        return -132;
    }
    pb_msg.flags = KIRA_PB_MSG_FLAG_SECTION_VIEW;
    pb_msg.section_offset = UINT64_MAX - 16ULL;
    pb_msg.section_len = 64ULL;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_req) !=
        KIRA_FB_ERR_INVALID) {
        kira_huge_free(&huge_buf);
        return -133;
    }
    pb_msg.section_offset = 0ULL;
    pb_msg.section_len = 4096ULL;
    pb_msg.total_len = (uint32_t)sizeof(kira_pb_msg_hdr_t) - 1u;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_req) !=
        KIRA_FB_ERR_INVALID) {
        kira_huge_free(&huge_buf);
        return -134;
    }
    pb_msg.total_len = 256u;
    pb_msg.flags = KIRA_PB_MSG_FLAG_SECTION_VIEW | KIRA_PB_MSG_FLAG_KERNELMODE;
    pb_msg.guard_cookie = kira_pb_compute_cookie(&pb_port, &pb_msg);
    if (kira_pb_send_and_verify_impersonation(&pb_port, &pb_abins, &pb_msg, 0, &pb_proof_req) !=
        KIRA_FB_ERR_INVALID) {
        kira_huge_free(&huge_buf);
        return -135;
    }

    kira_huge_free(&huge_buf);

    /* 8. Stack-PC exclusion, 8 B INT8 storm guard, ehcont-gated VEH dispatch, 48 B step proof */
    kira_fb_unwind_ctx_t l3_ctx;
    kira_fb_altstack_t l3_alt;
    if (kira_fb_unwind_ctx_init(&l3_ctx, 0x700000ULL, 0x710000ULL,
                                0x1000100ULL, 0x700100ULL, 0u,
                                KIRA_FB_CTX_FLAG_SHADOW_STACK) != KIRA_FB_OK ||
        kira_fb_unwind_ctx_set_shadow_stack(&l3_ctx, 0x800000ULL, 0x810000ULL, 0x800100ULL) != KIRA_FB_OK ||
        kira_fb_altstack_init(&l3_alt, 0x900000ULL, 0x910000ULL) != KIRA_FB_OK) {
        return -137;
    }
    if (!kira_fb_l3_pc_not_on_stack(eh_targets[0], &l3_ctx, &l3_alt) ||
        kira_fb_l3_pc_not_on_stack(0x700200ULL, &l3_ctx, &l3_alt) ||
        kira_fb_l3_pc_not_on_stack(0x900200ULL, &l3_ctx, &l3_alt) ||
        kira_fb_l3_pc_not_on_stack(eh_targets[0], NULL, &l3_alt)) {
        return -138;
    }

    kira_fb_storm_guard_t storm;
    memset(&storm, 0, sizeof(storm));
    if (!kira_fb_storm_guard_update(&storm, 1u, 127) || storm.tripped != 0u) {
        return -139;
    }
    bool tripped = false;
    for (i = 2u; i <= 24u; ++i) {
        if (!kira_fb_storm_guard_update(&storm, i, 127)) {
            tripped = true;
            break;
        }
    }
    if (!tripped || storm.rate_q7 < KIRA_FB_STORM_TRIP_Q7 || storm.tripped != 1u ||
        kira_fb_storm_guard_update(&storm, 25u, 0)) {
        return -140;
    }

    kira_fb_veh_ring_t l3_veh;
    kira_fb_veh_slot_t vslot;
    uint32_t veh_calls = 0u;
    if (kira_fb_veh_ring_init(&l3_veh) != KIRA_FB_OK) {
        return -141;
    }
    memset(&vslot, 0, sizeof(vslot));
    vslot.handler_pc = 0x700200ULL; /* On primary stack -> must reject */
    vslot.fn = kira_fb_selftest_veh_cb;
    vslot.user_ctx = &veh_calls;
    vslot.stage = KIRA_FB_VEH_STAGE_PRE;
    if (kira_fb_veh_ring_register(&l3_veh, &vslot) != KIRA_FB_OK ||
        kira_fb_veh_ring_dispatch_l3(&l3_veh, &rec, KIRA_FB_VEH_STAGE_PRE,
                                     &l3_ctx, &l3_alt, &ehcont, NULL, 0u, 0) != KIRA_FB_ERR_INVALID ||
        veh_calls != 0u) {
        return -142;
    }

    if (kira_fb_veh_ring_init(&l3_veh) != KIRA_FB_OK) {
        return -143;
    }
    vslot.handler_pc = 0x1000200ULL; /* Not in ehcont -> must reject */
    if (kira_fb_veh_ring_register(&l3_veh, &vslot) != KIRA_FB_OK ||
        kira_fb_veh_ring_dispatch_l3(&l3_veh, &rec, KIRA_FB_VEH_STAGE_PRE,
                                     &l3_ctx, &l3_alt, &ehcont, NULL, 0u, 0) != KIRA_FB_ERR_INVALID ||
        veh_calls != 0u) {
        return -144;
    }

    if (kira_fb_veh_ring_init(&l3_veh) != KIRA_FB_OK) {
        return -145;
    }
    vslot.handler_pc = eh_targets[1]; /* Valid off-stack ehcont handler */
    memset(&storm, 0, sizeof(storm));
    if (kira_fb_veh_ring_register(&l3_veh, &vslot) != KIRA_FB_OK ||
        kira_fb_veh_ring_dispatch_l3(&l3_veh, &rec, KIRA_FB_VEH_STAGE_PRE,
                                     &l3_ctx, &l3_alt, &ehcont, &storm, 1u, 16) != KIRA_FB_VEH_CONTINUE_EXEC ||
        veh_calls != 1u) {
        return -146;
    }

    kira_fb_step_proof_t p1;
    kira_fb_step_proof_t p2;
    kira_fb_step_in_t l3_step;
    memset(&l3_step, 0, sizeof(l3_step));
    l3_step.next_pc = 0x900200ULL; /* Inside armed altstack -> rejected */
    l3_step.next_sp = 0x700140ULL;
    l3_step.next_ssp = 0x800108ULL;
    l3_step.shadow_return_pc = l3_step.next_pc;
    if (kira_fb_step_unwind_l3_proved(&view, &l3_ctx, &l3_step, &l3_alt, &ehcont,
                                      NULL, NULL, &found, 0ULL, &p1) != KIRA_FB_ERR_STACK_BOUNDS ||
        p1.magic != KIRA_FB_STEP_PROOF_MAGIC ||
        p1.status != (int32_t)KIRA_FB_ERR_STACK_BOUNDS ||
        p1.step_hash == 0ULL) {
        return -147;
    }
    l3_step.next_pc = eh_targets[1];
    l3_step.shadow_return_pc = l3_step.next_pc;
    if (kira_fb_step_unwind_l3_proved(&view, &l3_ctx, &l3_step, &l3_alt, &ehcont,
                                      NULL, NULL, &found, p1.step_hash, &p2) != KIRA_FB_OK ||
        p2.magic != KIRA_FB_STEP_PROOF_MAGIC ||
        p2.prev_hash != p1.step_hash ||
        p2.step_hash == 0ULL ||
        p2.step_hash == p1.step_hash ||
        p2.status != (int32_t)KIRA_FB_OK) {
        return -148;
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
