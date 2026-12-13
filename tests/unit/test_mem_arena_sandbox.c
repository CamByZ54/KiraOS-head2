/*
 * Unit tests for Kira-MemArena-Sandbox:
 *   - 32-bit guest aperture [0x00010000, 0xFFFF0000) boundaries
 *   - Deterministic bottom-up vs MEM_TOP_DOWN placement & gap reuse
 *   - MAP_FIXED_NOREPLACE overlap & out-of-aperture rejection
 *   - UINT64_MAX overflow resistance & alignment validation
 *   - Syscall User Dispatch (SUD) dispatcher exclusion & fail-closed checks
 */

#include "kira_mem_arena.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_mem_arena.c"
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void assert_vad_invariants(const kira_arena_vad_table_t *table) {
    assert(table != NULL);
    assert(table->initialized);
    assert(table->count <= KIRA_VAD_MAX_ENTRIES);

    uint64_t total = 0U;
    for (size_t i = 0U; i < table->count; i++) {
        const kira_vad_entry_t *e = &table->entries[i];
        assert(e->size > 0U);
        assert((e->base & (KIRA_VAD_PAGE_SIZE - 1U)) == 0U);
        assert((e->size & (KIRA_VAD_PAGE_SIZE - 1U)) == 0U);
        assert(e->base >= KIRA_VAD_APERTURE_MIN);
        assert(e->base < KIRA_VAD_APERTURE_MAX);
        assert(e->size <= KIRA_VAD_APERTURE_MAX - e->base);
        if (i > 0U) {
            const kira_vad_entry_t *prev = &table->entries[i - 1U];
            assert(prev->base + prev->size <= e->base);
        }
        total += e->size;
    }
    assert(total == table->total_reserved_bytes);
}

static void test_aperture_boundaries(void) {
    kira_arena_vad_table_t table;
    assert(kira_vad_init(NULL) == KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_init(&table) == KIRA_ARENA_OK);
    assert_vad_invariants(&table);

    /* Reject reservations below 0x00010000 or at/above 0xFFFF0000. */
    assert(kira_vad_reserve_fixed(&table, 0x00000000ULL, 0x1000ULL, KIRA_VM_TAG_DOS_LOW) ==
           KIRA_ARENA_ERR_OUT_OF_RANGE);
    assert(kira_vad_reserve_fixed(&table, 0x0000F000ULL, 0x2000ULL, KIRA_VM_TAG_DOS_LOW) ==
           KIRA_ARENA_ERR_OUT_OF_RANGE);
    assert(kira_vad_reserve_fixed(&table, 0xFFFF0000ULL, 0x1000ULL, KIRA_VM_TAG_HEAP) ==
           KIRA_ARENA_ERR_OUT_OF_RANGE);
    assert(kira_vad_reserve_fixed(&table, 0xFFFE0000ULL, 0x20000ULL, KIRA_VM_TAG_HEAP) ==
           KIRA_ARENA_ERR_OUT_OF_RANGE);
    assert(kira_vad_reserve_fixed(&table, 0x100000000ULL, 0x1000ULL, KIRA_VM_TAG_CODE) ==
           KIRA_ARENA_ERR_OUT_OF_RANGE);

    /* Exact lower and upper boundary pages succeed. */
    assert(kira_vad_reserve_fixed(&table, KIRA_VAD_APERTURE_MIN, KIRA_VAD_PAGE_SIZE,
                                  KIRA_VM_TAG_DOS_LOW) == KIRA_ARENA_OK);
    assert(kira_vad_reserve_fixed(&table, KIRA_VAD_APERTURE_MAX - KIRA_VAD_PAGE_SIZE,
                                  KIRA_VAD_PAGE_SIZE, KIRA_VM_TAG_STACK) == KIRA_ARENA_OK);
    assert_vad_invariants(&table);

    /* Lookup at exact inclusive start, inclusive last byte, and exclusive end. */
    const kira_vad_entry_t *low = kira_vad_lookup(&table, KIRA_VAD_APERTURE_MIN);
    assert(low != NULL && low->tag == KIRA_VM_TAG_DOS_LOW);
    assert(kira_vad_lookup(&table, KIRA_VAD_APERTURE_MIN + KIRA_VAD_PAGE_SIZE - 1U) == low);
    assert(kira_vad_lookup(&table, KIRA_VAD_APERTURE_MIN + KIRA_VAD_PAGE_SIZE) == NULL);
    assert(kira_vad_lookup(&table, KIRA_VAD_APERTURE_MIN - 1U) == NULL);

    const kira_vad_entry_t *high =
        kira_vad_lookup(&table, KIRA_VAD_APERTURE_MAX - KIRA_VAD_PAGE_SIZE);
    assert(high != NULL && high->tag == KIRA_VM_TAG_STACK);
    assert(kira_vad_lookup(&table, KIRA_VAD_APERTURE_MAX - 1U) == high);
    assert(kira_vad_lookup(&table, KIRA_VAD_APERTURE_MAX) == NULL);

    /* Free both and verify empty table. */
    assert(kira_vad_free(&table, KIRA_VAD_APERTURE_MIN) == KIRA_ARENA_OK);
    assert(kira_vad_free(&table, KIRA_VAD_APERTURE_MAX - KIRA_VAD_PAGE_SIZE) == KIRA_ARENA_OK);
    assert(kira_vad_free(&table, KIRA_VAD_APERTURE_MIN) == KIRA_ARENA_ERR_NOT_FOUND);
    assert(table.count == 0U);
    assert_vad_invariants(&table);
}

static void test_bottom_up_and_top_down(void) {
    kira_arena_vad_table_t table;
    assert(kira_vad_init(&table) == KIRA_ARENA_OK);

    uint64_t b1 = 0U, b2 = 0U, t1 = 0U, t2 = 0U, aligned_b = 0U;

    /* Bottom-up starts at 0x00010000 and packs upward deterministically. */
    assert(kira_vad_alloc(&table, 0x10000ULL, 0x10000ULL, KIRA_VM_TAG_CODE, false, &b1) ==
           KIRA_ARENA_OK);
    assert(b1 == 0x00010000ULL);

    assert(kira_vad_alloc(&table, 0x20000ULL, 0x10000ULL, KIRA_VM_TAG_HEAP, false, &b2) ==
           KIRA_ARENA_OK);
    assert(b2 == 0x00020000ULL);

    /* Top-down (MEM_TOP_DOWN) packs downward from 0xFFFF0000. */
    assert(kira_vad_alloc(&table, 0x10000ULL, 0x10000ULL, KIRA_VM_TAG_STACK, true, &t1) ==
           KIRA_ARENA_OK);
    assert(t1 == 0xFFFE0000ULL);

    assert(kira_vad_alloc(&table, 0x04000ULL, 0x01000ULL, KIRA_VM_TAG_WIN32_PE, true, &t2) ==
           KIRA_ARENA_OK);
    assert(t2 == 0xFFFDC000ULL);

    /* Higher alignment (2 MiB) rounds up cleanly in bottom-up mode. */
    assert(kira_vad_alloc(&table, 0x10000ULL, 0x200000ULL, KIRA_VM_TAG_WIN32_PE, false,
                          &aligned_b) == KIRA_ARENA_OK);
    assert(aligned_b == 0x00200000ULL);
    assert((aligned_b % 0x200000ULL) == 0U);
    assert_vad_invariants(&table);

    /* Free b1 and verify bottom-up reuses the reclaimed low gap. */
    assert(kira_vad_free(&table, b1) == KIRA_ARENA_OK);
    uint64_t reused = 0U;
    assert(kira_vad_alloc(&table, 0x08000ULL, 0x01000ULL, KIRA_VM_TAG_DOS_LOW, false, &reused) ==
           KIRA_ARENA_OK);
    assert(reused == 0x00010000ULL);

    /* Top-down with 64 KiB alignment below t2 (0xFFFDC000) aligns down to 0xFFFC0000. */
    uint64_t t3 = 0U;
    assert(kira_vad_alloc(&table, 0x10000ULL, 0x10000ULL, KIRA_VM_TAG_STACK, true, &t3) ==
           KIRA_ARENA_OK);
    assert(t3 == 0xFFFC0000ULL);
    assert_vad_invariants(&table);
}

static void test_fixed_noreplace_overlap_rejection(void) {
    kira_arena_vad_table_t table;
    assert(kira_vad_init(&table) == KIRA_ARENA_OK);

    /* Reserve a classic Win32 PE image base at 0x00400000..0x00440000. */
    assert(kira_vad_reserve_fixed(&table, 0x00400000ULL, 0x40000ULL, KIRA_VM_TAG_WIN32_PE) ==
           KIRA_ARENA_OK);

    /* Exact duplicate, interior subset, leading overlap, trailing overlap, enclosing superset. */
    assert(kira_vad_reserve_fixed(&table, 0x00400000ULL, 0x40000ULL, KIRA_VM_TAG_WIN32_PE) ==
           KIRA_ARENA_ERR_OVERLAP);
    assert(kira_vad_reserve_fixed(&table, 0x00410000ULL, 0x10000ULL, KIRA_VM_TAG_CODE) ==
           KIRA_ARENA_ERR_OVERLAP);
    assert(kira_vad_reserve_fixed(&table, 0x003F0000ULL, 0x20000ULL, KIRA_VM_TAG_CODE) ==
           KIRA_ARENA_ERR_OVERLAP);
    assert(kira_vad_reserve_fixed(&table, 0x0043F000ULL, 0x10000ULL, KIRA_VM_TAG_HEAP) ==
           KIRA_ARENA_ERR_OVERLAP);
    assert(kira_vad_reserve_fixed(&table, 0x00300000ULL, 0x200000ULL, KIRA_VM_TAG_HEAP) ==
           KIRA_ARENA_ERR_OVERLAP);

    /* Directly adjacent ranges [0x003F0000, 0x00400000) and [0x00440000, 0x00450000) succeed. */
    assert(kira_vad_reserve_fixed(&table, 0x003F0000ULL, 0x10000ULL, KIRA_VM_TAG_CODE) ==
           KIRA_ARENA_OK);
    assert(kira_vad_reserve_fixed(&table, 0x00440000ULL, 0x10000ULL, KIRA_VM_TAG_HEAP) ==
           KIRA_ARENA_OK);
    assert(table.count == 3U);
    assert_vad_invariants(&table);
}

static void test_overflow_and_invalid_args(void) {
    kira_arena_vad_table_t table;
    assert(kira_vad_init(&table) == KIRA_ARENA_OK);

    uint64_t out = 0U;

    /* Zero size, non-page-aligned size, sub-page or non-pow2 alignment, bad tag. */
    assert(kira_vad_alloc(&table, 0U, 0x1000ULL, KIRA_VM_TAG_HEAP, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, 0x1234ULL, 0x1000ULL, KIRA_VM_TAG_HEAP, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, 0x1000ULL, 0U, KIRA_VM_TAG_HEAP, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, 0x1000ULL, 0x800ULL, KIRA_VM_TAG_HEAP, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, 0x1000ULL, 0x3000ULL, KIRA_VM_TAG_HEAP, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, 0x1000ULL, 0x1000ULL, (kira_vm_tag_t)0, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, 0x1000ULL, 0x1000ULL, KIRA_VM_TAG_HEAP, false, NULL) ==
           KIRA_ARENA_ERR_INVALID_ARG);

    /* UINT64_MAX & near-overflow sizes and alignments. */
    assert(kira_vad_alloc(&table, UINT64_MAX, 0x1000ULL, KIRA_VM_TAG_HEAP, false, &out) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_vad_alloc(&table, UINT64_C(0xFFFFFFFFFFFFF000), 0x1000ULL,
                          KIRA_VM_TAG_HEAP, false, &out) == KIRA_ARENA_ERR_OOM);
    assert(kira_vad_alloc(&table, UINT64_C(0xFFFFFFFFFFFFF000), 0x1000ULL,
                          KIRA_VM_TAG_HEAP, true, &out) == KIRA_ARENA_ERR_OOM);
    assert(kira_vad_alloc(&table, 0x1000ULL, UINT64_C(1) << 63,
                          KIRA_VM_TAG_HEAP, false, &out) == KIRA_ARENA_ERR_OOM);
    assert(kira_vad_alloc(&table, 0x1000ULL, UINT64_C(1) << 63,
                          KIRA_VM_TAG_HEAP, true, &out) == KIRA_ARENA_ERR_OOM);

    /* Fixed reserve wraparound (base + size overflows uint64_t). */
    assert(kira_vad_reserve_fixed(&table, 0x00400000ULL, UINT64_C(0xFFFFFFFFFFFFF000),
                                  KIRA_VM_TAG_HEAP) == KIRA_ARENA_ERR_OUT_OF_RANGE);
    assert(kira_vad_reserve_fixed(&table, UINT64_C(0xFFFFFFFFFFFFF000), 0x2000ULL,
                                  KIRA_VM_TAG_HEAP) == KIRA_ARENA_ERR_OUT_OF_RANGE);
    assert(kira_vad_reserve_fixed(&table, 0x00400001ULL, 0x1000ULL,
                                  KIRA_VM_TAG_HEAP) == KIRA_ARENA_ERR_INVALID_ARG);
    assert(table.count == 0U);
    assert_vad_invariants(&table);
}

static void test_sud_dispatcher_exclusion(void) {
    kira_sud_gate_t gate;
    const uint64_t disp_start = UINT64_C(0x00007F0000000000);
    const uint64_t disp_end   = UINT64_C(0x00007F0000020000);

    /* Reject invalid dispatcher regions at or below 0x100000000ULL, or inverted. */
    assert(kira_sud_gate_init(NULL, disp_start, disp_end, KIRA_SUD_SELECTOR_BLOCK) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_sud_gate_init(&gate, 0x00400000ULL, 0x00410000ULL, KIRA_SUD_SELECTOR_BLOCK) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_sud_gate_init(&gate, KIRA_SUD_HOST_FLOOR, KIRA_SUD_HOST_FLOOR + 0x1000ULL,
                              KIRA_SUD_SELECTOR_BLOCK) == KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_sud_gate_init(&gate, disp_start, disp_start, KIRA_SUD_SELECTOR_BLOCK) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_sud_gate_init(&gate, disp_end, disp_start, KIRA_SUD_SELECTOR_BLOCK) ==
           KIRA_ARENA_ERR_INVALID_ARG);
    assert(kira_sud_gate_init(&gate, disp_start, disp_end, (uint8_t)2U) ==
           KIRA_ARENA_ERR_INVALID_ARG);

    /* Valid gate strictly above 4 GiB with BLOCK selector. */
    assert(kira_sud_gate_init(&gate, disp_start, disp_end, KIRA_SUD_SELECTOR_BLOCK) ==
           KIRA_ARENA_OK);
    assert(kira_sud_gate_is_valid(&gate));

    /* Guest 32-bit PCs must be intercepted when selector == BLOCK. */
    assert(kira_sud_should_intercept(&gate, 0x00401234ULL) == true);
    assert(kira_sud_should_intercept(&gate, disp_start - 1U) == true);
    assert(kira_sud_should_intercept(&gate, disp_end) == true);

    /* PCs strictly inside [disp_start, disp_end) bypass interception even under BLOCK. */
    assert(kira_sud_should_intercept(&gate, disp_start) == false);
    assert(kira_sud_should_intercept(&gate, disp_start + 0x100ULL) == false);
    assert(kira_sud_should_intercept(&gate, disp_end - 1U) == false);

    /* Switching selector to ALLOW permits non-dispatcher syscalls. */
    gate.selector = KIRA_SUD_SELECTOR_ALLOW;
    assert(kira_sud_should_intercept(&gate, 0x00401234ULL) == false);
    assert(kira_sud_should_intercept(&gate, disp_start) == false);

    /* Corrupted selector or forged low-4GiB exclusion region fails closed (intercept=true). */
    gate.selector = (uint8_t)0xFFU;
    assert(kira_sud_should_intercept(&gate, disp_start) == true);
    assert(kira_sud_should_intercept(&gate, 0x00401234ULL) == true);

    kira_sud_gate_t forged = {
        .disp_start = 0x00400000ULL,
        .disp_end   = 0x00410000ULL,
        .selector   = KIRA_SUD_SELECTOR_ALLOW
    };
    assert(!kira_sud_gate_is_valid(&forged));
    assert(kira_sud_should_intercept(&forged, 0x00400500ULL) == true);
    assert(kira_sud_should_intercept(NULL, disp_start) == true);
}

int main(void) {
    test_aperture_boundaries();
    test_bottom_up_and_top_down();
    test_fixed_noreplace_overlap_rejection();
    test_overflow_and_invalid_args();
    test_sud_dispatcher_exclusion();
    printf("test_mem_arena_sandbox: PASS (all 5 suites)\n");
    return 0;
}
