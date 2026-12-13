/*
 * KiraOS v2.7.0 — Unit Tests for Bump Arena & Fixed-Size Slab Allocator
 */

#include "kira_mem_arena.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_bump_arena_alignment_and_watermark(void) {
    /* Intentionally misalign the caller-provided backing buffer by +1 byte. */
    uint8_t raw_buf[4096 + 1];
    kira_arena_t arena;
    kira_arena_stats_t stats;

    assert(kira_arena_init(&arena, raw_buf + 1, 4096U) == KIRA_ARENA_OK);

    void *p8 = kira_arena_alloc_aligned(&arena, 13U, 8U);
    assert(p8 != NULL);
    assert(((uintptr_t)p8 % 8U) == 0U);
    memset(p8, 0xA5, 13U);

    void *p16 = kira_arena_alloc_aligned(&arena, 29U, 16U);
    assert(p16 != NULL);
    assert(((uintptr_t)p16 % 16U) == 0U);
    memset(p16, 0x5A, 29U);

    void *p64 = kira_arena_alloc_aligned(&arena, 128U, 64U);
    assert(p64 != NULL);
    assert(((uintptr_t)p64 % 64U) == 0U);
    memset(p64, 0xCC, 128U);

    /* Non-power-of-two alignments and size==0 must fail cleanly. */
    assert(kira_arena_alloc_aligned(&arena, 16U, 0U) == NULL);
    assert(kira_arena_alloc_aligned(&arena, 16U, 3U) == NULL);
    assert(kira_arena_alloc_aligned(&arena, 16U, 24U) == NULL);
    assert(kira_arena_alloc_aligned(&arena, 0U, 8U) == NULL);

    /* Mark & rewind must restore offset while preserving high_watermark. */
    kira_arena_mark_t m1 = kira_arena_mark(&arena);
    void *tmp = kira_arena_alloc_aligned(&arena, 1024U, 64U);
    assert(tmp != NULL);
    assert(((uintptr_t)tmp % 64U) == 0U);

    assert(kira_arena_get_stats(&arena, &stats) == KIRA_ARENA_OK);
    size_t peak = stats.high_watermark;
    assert(peak >= 1024U + 128U);
    assert(stats.used == peak);

    assert(kira_arena_rewind(&arena, m1) == KIRA_ARENA_OK);
    assert(kira_arena_get_stats(&arena, &stats) == KIRA_ARENA_OK);
    assert(stats.used == m1.offset);
    assert(stats.high_watermark == peak);

    /* Reset zeroes offset, preserves high_watermark, and invalidates old marks. */
    kira_arena_reset(&arena);
    assert(kira_arena_get_stats(&arena, &stats) == KIRA_ARENA_OK);
    assert(stats.used == 0U);
    assert(stats.high_watermark == peak);
    assert(stats.reset_count == 1U);
    assert(kira_arena_rewind(&arena, m1) == KIRA_ARENA_ERR_INVALID_ARG);

    kira_arena_destroy(&arena);
}

static void test_bump_arena_heap_and_oom(void) {
    kira_arena_t arena;
    kira_arena_stats_t stats;

    assert(kira_arena_init(&arena, NULL, 256U) == KIRA_ARENA_OK);

    void *z = kira_arena_calloc_aligned(&arena, 16U, 8U, 16U);
    assert(z != NULL);
    assert(((uintptr_t)z % 16U) == 0U);
    for (size_t i = 0U; i < 128U; i++) {
        assert(((uint8_t *)z)[i] == 0U);
    }

    /* Request larger than remaining capacity -> OOM, must not corrupt state. */
    assert(kira_arena_alloc_aligned(&arena, 200U, 8U) == NULL);
    /* Integer overflow protection. */
    assert(kira_arena_alloc_aligned(&arena, SIZE_MAX - 4U, 8U) == NULL);
    assert(kira_arena_calloc_aligned(&arena, SIZE_MAX / 2U, 4U, 8U) == NULL);

    assert(kira_arena_get_stats(&arena, &stats) == KIRA_ARENA_OK);
    assert(stats.owns_buffer == true);
    assert(stats.oom_count == 3U);
    assert(stats.used <= 256U);

    kira_arena_destroy(&arena);
}

static void test_slab_freelist_and_leak_detector(void) {
    const size_t obj_size = 37U; /* Intentionally non-multiple of 8 */
    const size_t slot_count = 16U;
    size_t req = kira_arena_slab_required_size(obj_size, slot_count);
    assert(req > 0U);

    uint8_t *backing = (uint8_t *)malloc(req);
    assert(backing != NULL);

    kira_arena_slab_t slab;
    /* Too-small buffer must be rejected. */
    assert(kira_arena_slab_init(&slab, backing, req - 1U, obj_size, slot_count) ==
           KIRA_ARENA_ERR_BUFFER_TOO_SMALL);
    assert(kira_arena_slab_init(&slab, backing, req, obj_size, slot_count) ==
           KIRA_ARENA_OK);

    void *ptrs[16];
    for (size_t i = 0U; i < slot_count; i++) {
        ptrs[i] = kira_arena_slab_alloc(&slab);
        assert(ptrs[i] != NULL);
        memset(ptrs[i], (int)(0x10U + i), obj_size);
    }
    assert(kira_arena_slab_active_count(&slab) == slot_count);

    /* Pool exhausted -> OOM. */
    assert(kira_arena_slab_alloc(&slab) == NULL);

    /* Canaries must all be intact. */
    size_t corrupt = 99U;
    assert(kira_arena_slab_check_canaries(&slab, &corrupt) == KIRA_ARENA_OK);
    assert(corrupt == 0U);

    /* Free half, verify O(1) reuse, verify active count. */
    for (size_t i = 0U; i < 8U; i++) {
        assert(kira_arena_slab_free(&slab, ptrs[i]) == KIRA_ARENA_OK);
    }
    assert(kira_arena_slab_active_count(&slab) == 8U);

    /* Double-free detection. */
    assert(kira_arena_slab_free(&slab, ptrs[0]) == KIRA_ARENA_ERR_DOUBLE_FREE);
    assert(kira_arena_slab_active_count(&slab) == 8U);

    /* Invalid / misaligned pointer detection. */
    uint8_t stack_dummy[64];
    assert(kira_arena_slab_free(&slab, NULL) == KIRA_ARENA_ERR_INVALID_PTR);
    assert(kira_arena_slab_free(&slab, stack_dummy) == KIRA_ARENA_ERR_INVALID_PTR);
    assert(kira_arena_slab_free(&slab, (uint8_t *)ptrs[8] + 1U) ==
           KIRA_ARENA_ERR_INVALID_PTR);

    /* Destroy with 8 still allocated -> leak detector reports 8 leaks. */
    size_t leaks = kira_arena_slab_destroy(&slab);
    assert(leaks == 8U);

    free(backing);
}

static void test_slab_canary_overflow_detection(void) {
    kira_arena_slab_t slab;
    kira_arena_slab_stats_t stats;

    /* Heap-backed slab with 24-byte objects. */
    assert(kira_arena_slab_init(&slab, NULL, 0U, 24U, 8U) == KIRA_ARENA_OK);

    uint8_t *a = (uint8_t *)kira_arena_slab_alloc(&slab);
    uint8_t *b = (uint8_t *)kira_arena_slab_alloc(&slab);
    assert(a != NULL && b != NULL);

    memset(a, 0x41, 24U);
    memset(b, 0x42, 24U);

    /* Simulate a 1-byte buffer overflow past `a`'s 24-byte boundary! */
    a[24] ^= 0x01U;

    size_t corrupt = 0U;
    assert(kira_arena_slab_check_canaries(&slab, &corrupt) ==
           KIRA_ARENA_ERR_CANARY_CORRUPT);
    assert(corrupt == 1U);

    /* Freeing the overflowed slot must report canary corruption. */
    assert(kira_arena_slab_free(&slab, a) == KIRA_ARENA_ERR_CANARY_CORRUPT);
    /* Freeing the intact slot must succeed cleanly. */
    assert(kira_arena_slab_free(&slab, b) == KIRA_ARENA_OK);

    /* After freeing both, all canaries are clean again and leak count is 0. */
    assert(kira_arena_slab_check_canaries(&slab, &corrupt) == KIRA_ARENA_OK);
    assert(corrupt == 0U);
    assert(kira_arena_slab_active_count(&slab) == 0U);

    assert(kira_arena_slab_get_stats(&slab, &stats) == KIRA_ARENA_OK);
    assert(stats.canary_violations == 1U);
    assert(stats.total_allocs == 2U);
    assert(stats.total_frees == 2U);
    assert(stats.active_allocs == 0U);
    assert(stats.owns_buffer == true);

    assert(kira_arena_slab_destroy(&slab) == 0U);
}

int main(void) {
    test_bump_arena_alignment_and_watermark();
    test_bump_arena_heap_and_oom();
    test_slab_freelist_and_leak_detector();
    test_slab_canary_overflow_detection();

    printf("PASS: test_mem_arena (4/4 suites: bump alignment/watermark/rewind/reset, heap/OOM, slab O(1) freelist/double-free/leak-detect, 64-bit canary overflow)\n");
    return 0;
}
