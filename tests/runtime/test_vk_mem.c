/*
 * KiraOS v3.1.0 - Unit & Stress Tests for Vulkan GPU Device-Memory Sub-Allocator
 */

#include "kira_vk_mem.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static uint32_t g_tests_passed = 0u;

#define RUN_TEST(fn)              \
    do {                          \
        fn();                     \
        g_tests_passed += 1u;     \
    } while (0)

/* 1. Pool initialization, heap flags, invalid arguments, and stats */
static void test_pool_init_and_validation(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t bad_cfg = {0u, 4096u, KIRA_VKMEM_HEAP_DEVICE_LOCAL};
    assert(kira_vkmem_pool_init(&pool, &bad_cfg) == KIRA_VKMEM_ERR_INVALID_ARG);

    /* Non-power-of-two granularity must be rejected */
    kira_vkmem_pool_config_t bad_gran = {65536u, 3000u, KIRA_VKMEM_HEAP_DEVICE_LOCAL};
    assert(kira_vkmem_pool_init(&pool, &bad_gran) == KIRA_VKMEM_ERR_INVALID_ARG);

    kira_vkmem_pool_config_t cfg = {
        .total_size = 1024u * 1024u, /* 1 MiB */
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL |
                      KIRA_VKMEM_HEAP_HOST_VISIBLE |
                      KIRA_VKMEM_HEAP_HOST_COHERENT
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);

    kira_vkmem_stats_t stats;
    assert(kira_vkmem_get_stats(&pool, &stats) == KIRA_VKMEM_OK);
    assert(stats.total_size == 1024u * 1024u);
    assert(stats.used_bytes == 0u);
    assert(stats.free_bytes == 1024u * 1024u);
    assert(stats.alloc_count == 0u);
    assert(stats.free_block_count == 1u);
    assert(stats.largest_free_block == 1024u * 1024u);
    assert(stats.smallest_free_block == 1024u * 1024u);
    assert(stats.utilization_q16 == 0u);
    assert(stats.utilization_bps == 0u);
    assert(stats.external_fragmentation_q16 == 0u);
    assert(stats.external_fragmentation_bps == 0u);

    /* Invalid alignment and zero size must fail cleanly */
    kira_vkmem_alloc_t a;
    assert(kira_vkmem_alloc(&pool, 0u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_INVALID_ARG);
    assert(kira_vkmem_alloc(&pool, 256u, 0u, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_INVALID_ALIGNMENT);
    assert(kira_vkmem_alloc(&pool, 256u, 300u, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_INVALID_ALIGNMENT);

    kira_vkmem_pool_destroy(&pool);
}

/* 2. Power-of-two alignment & same-type tight packing */
static void test_alignment_and_same_type_packing(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = 65536u,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    kira_vkmem_alloc_t b1, b2, b3;
    assert(kira_vkmem_alloc(&pool, 100u, 16u, KIRA_VKMEM_TYPE_BUFFER, &b1) == KIRA_VKMEM_OK);
    assert(b1.offset == 0u);
    assert(b1.granularity_padding == 0u);
    assert(b1.heap_flags == KIRA_VKMEM_HEAP_DEVICE_LOCAL);

    /* Same type (BUFFER): no granularity padding, only 256-byte alignment */
    assert(kira_vkmem_alloc(&pool, 512u, 256u, KIRA_VKMEM_TYPE_BUFFER, &b2) == KIRA_VKMEM_OK);
    assert(b2.offset == 256u);
    assert((b2.offset % 256u) == 0u);
    assert(b2.granularity_padding == 0u);

    /* Same type (BUFFER): 1024-byte alignment */
    assert(kira_vkmem_alloc(&pool, 300u, 1024u, KIRA_VKMEM_TYPE_BUFFER, &b3) == KIRA_VKMEM_OK);
    assert(b3.offset == 1024u);
    assert((b3.offset % 1024u) == 0u);
    assert(b3.granularity_padding == 0u);

    /* Lookup by alloc_id */
    kira_vkmem_alloc_t found;
    assert(kira_vkmem_find_alloc(&pool, b2.alloc_id, &found) == KIRA_VKMEM_OK);
    assert(found.offset == b2.offset && found.size == b2.size);

    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
    kira_vkmem_pool_destroy(&pool);
}

/* 3. Vulkan bufferImageGranularity page-boundary protection (left & right neighbors) */
static void test_buffer_image_granularity_protection(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = 65536u,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    /* Place BUFFER at [0, 256) (page 0) */
    kira_vkmem_alloc_t buf1;
    assert(kira_vkmem_alloc(&pool, 256u, 256u, KIRA_VKMEM_TYPE_BUFFER, &buf1) == KIRA_VKMEM_OK);
    assert(buf1.offset == 0u);

    /* Place IMAGE next: must NOT share page 0 -> pushed to 4096 (page 1) */
    kira_vkmem_alloc_t img1;
    assert(kira_vkmem_alloc(&pool, 512u, 256u, KIRA_VKMEM_TYPE_IMAGE, &img1) == KIRA_VKMEM_OK);
    assert(img1.offset == 4096u);
    assert(img1.granularity_padding == (4096u - 256u));

    /*
     * Now free space [256, 4096) exists between buf1 (BUFFER, page 0) and
     * img1 (IMAGE, page 1).
     * A BUFFER of 3840 bytes fits [256, 4096) (last byte 4095 -> page 0 < page 1)!
     */
    kira_vkmem_alloc_t buf2;
    assert(kira_vkmem_alloc(&pool, 3840u, 256u, KIRA_VKMEM_TYPE_BUFFER, &buf2) == KIRA_VKMEM_OK);
    assert(buf2.offset == 256u);
    assert(buf2.granularity_padding == 0u);

    /* Next IMAGE can pack tightly right after img1 on page 1 at 4608 */
    kira_vkmem_alloc_t img2;
    assert(kira_vkmem_alloc(&pool, 256u, 256u, KIRA_VKMEM_TYPE_IMAGE, &img2) == KIRA_VKMEM_OK);
    assert(img2.offset == 4608u);
    assert(img2.granularity_padding == 0u);

    /* Next BUFFER after img2 (on page 1) must jump to page 2 (8192) */
    kira_vkmem_alloc_t buf3;
    assert(kira_vkmem_alloc(&pool, 256u, 256u, KIRA_VKMEM_TYPE_BUFFER, &buf3) == KIRA_VKMEM_OK);
    assert(buf3.offset == 8192u);
    assert(buf3.granularity_padding == (8192u - 4864u));

    /*
     * Test right-neighbor conflict rejection:
     * Free img2 ([4608, 4864)), leaving free block [4608, 8192) between
     * img1 (IMAGE, ends 4608 on page 1) and buf3 (BUFFER, starts 8192 on page 2).
     * A 3584-byte IMAGE fills [4608, 8192) (last byte 8191 -> page 1 < page 2) -> fits!
     */
    assert(kira_vkmem_free(&pool, img2.alloc_id) == KIRA_VKMEM_OK);
    kira_vkmem_alloc_t img3;
    assert(kira_vkmem_alloc(&pool, 3584u, 256u, KIRA_VKMEM_TYPE_IMAGE, &img3) == KIRA_VKMEM_OK);
    assert(img3.offset == 4608u);

    /*
     * Now free buf2 ([256, 4096)) and try to put an IMAGE inside [256, 4096):
     * Left neighbor is buf1 (BUFFER, page 0), so IMAGE cannot start on page 0.
     * It must skip [256, 4096) entirely and allocate after buf3 (page 2 -> page 3 = 12288).
     */
    assert(kira_vkmem_free(&pool, buf2.alloc_id) == KIRA_VKMEM_OK);
    kira_vkmem_alloc_t img4;
    assert(kira_vkmem_alloc(&pool, 1024u, 256u, KIRA_VKMEM_TYPE_IMAGE, &img4) == KIRA_VKMEM_OK);
    assert(img4.offset == 12288u);

    kira_vkmem_stats_t stats;
    assert(kira_vkmem_get_stats(&pool, &stats) == KIRA_VKMEM_OK);
    assert(stats.granularity_pad_events == 3u);
    assert(stats.granularity_pad_bytes > 0u);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);

    kira_vkmem_pool_destroy(&pool);
}

/* 4. Right-neighbor granularity conflict when free block crosses a page boundary */
static void test_right_neighbor_granularity_rejection(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = 32768u,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    /*
     * Allocate:
     *   a1 (BUFFER): [0, 4096)
     *   a2 (BUFFER): [4096, 4352)  (on page 1)
     *   a3 (BUFFER): [4352, 4608)  (on page 1)
     * Free a1 and a2 -> free block [0, 4352) followed by a3 (BUFFER at 4352, page 1).
     * Now request an IMAGE of size 4352:
     *   Free block [0, 4352) has size 4352, and left is NULL,
     *   BUT last byte 4351 is on page 1, same page as a3 (BUFFER at 4352, page 1)!
     *   Must NOT place IMAGE at [0, 4352); must place it on page 2 (8192).
     */
    kira_vkmem_alloc_t a1, a2, a3, img;
    assert(kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a1) == KIRA_VKMEM_OK);
    assert(kira_vkmem_alloc(&pool, 256u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a2) == KIRA_VKMEM_OK);
    assert(kira_vkmem_alloc(&pool, 256u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a3) == KIRA_VKMEM_OK);

    assert(kira_vkmem_free(&pool, a1.alloc_id) == KIRA_VKMEM_OK);
    assert(kira_vkmem_free(&pool, a2.alloc_id) == KIRA_VKMEM_OK);

    assert(kira_vkmem_alloc(&pool, 4352u, 256u, KIRA_VKMEM_TYPE_IMAGE, &img) == KIRA_VKMEM_OK);
    assert(img.offset == 8192u);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);

    kira_vkmem_pool_destroy(&pool);
}

/* 5. Best-fit selection & immediate left+right coalescing */
static void test_best_fit_and_coalescing(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = 32768u,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_HOST_VISIBLE | KIRA_VKMEM_HEAP_HOST_COHERENT
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    /* Create 5 contiguous blocks: 4096, 1024, 2048, 1024, 4096 */
    kira_vkmem_alloc_t a[5];
    uint64_t sizes[5] = {4096u, 1024u, 2048u, 1024u, 4096u};
    for (int i = 0; i < 5; ++i) {
        assert(kira_vkmem_alloc(&pool, sizes[i], 256u, KIRA_VKMEM_TYPE_BUFFER, &a[i]) ==
               KIRA_VKMEM_OK);
    }

    /* Free a[0] (4096) and a[2] (2048) -> holes of 4096 and 2048, plus tail 20480 */
    assert(kira_vkmem_free(&pool, a[0].alloc_id) == KIRA_VKMEM_OK);
    assert(kira_vkmem_free(&pool, a[2].alloc_id) == KIRA_VKMEM_OK);

    /* Double-free must return NOT_FOUND */
    assert(kira_vkmem_free(&pool, a[2].alloc_id) == KIRA_VKMEM_ERR_NOT_FOUND);

    /* Allocate 1536 bytes: best-fit MUST choose the 2048 hole (offset 5120), not 4096 */
    kira_vkmem_alloc_t bf;
    assert(kira_vkmem_alloc(&pool, 1536u, 256u, KIRA_VKMEM_TYPE_BUFFER, &bf) == KIRA_VKMEM_OK);
    assert(bf.offset == a[2].offset);

    /* Free bf (1536), then free a[1] (between free a[0] and free a[2]) -> 3-way coalesce! */
    assert(kira_vkmem_free(&pool, bf.alloc_id) == KIRA_VKMEM_OK);
    kira_vkmem_stats_t before;
    assert(kira_vkmem_get_stats(&pool, &before) == KIRA_VKMEM_OK);
    assert(kira_vkmem_free(&pool, a[1].alloc_id) == KIRA_VKMEM_OK);

    kira_vkmem_stats_t after;
    assert(kira_vkmem_get_stats(&pool, &after) == KIRA_VKMEM_OK);
    assert(after.total_coalesce_ops == before.total_coalesce_ops + 2u);
    assert(after.free_block_count == before.free_block_count - 1u);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);

    /* Free remaining allocations -> pool must coalesce back into 1 single 32768-byte block */
    assert(kira_vkmem_free(&pool, a[3].alloc_id) == KIRA_VKMEM_OK);
    assert(kira_vkmem_free(&pool, a[4].alloc_id) == KIRA_VKMEM_OK);

    assert(kira_vkmem_get_stats(&pool, &after) == KIRA_VKMEM_OK);
    assert(after.used_bytes == 0u);
    assert(after.free_bytes == 32768u);
    assert(after.alloc_count == 0u);
    assert(after.free_block_count == 1u);
    assert(after.largest_free_block == 32768u);
    assert(after.utilization_q16 == 0u);
    assert(after.utilization_bps == 0u);
    assert(after.external_fragmentation_q16 == 0u);
    assert(after.external_fragmentation_bps == 0u);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);

    kira_vkmem_pool_destroy(&pool);
}

/* 6. Fragmentation telemetry & OOM behavior */
static void test_fragmentation_telemetry_and_oom(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = 16384u,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    /* Fill entire 16 KiB with 8 x 2 KiB buffers */
    kira_vkmem_alloc_t a[8];
    for (int i = 0; i < 8; ++i) {
        assert(kira_vkmem_alloc(&pool, 2048u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a[i]) ==
               KIRA_VKMEM_OK);
    }

    /* Pool is 100% full -> next allocation must return OOM */
    kira_vkmem_alloc_t extra;
    assert(kira_vkmem_alloc(&pool, 64u, 64u, KIRA_VKMEM_TYPE_BUFFER, &extra) ==
           KIRA_VKMEM_ERR_OUT_OF_MEMORY);

    kira_vkmem_stats_t stats;
    assert(kira_vkmem_get_stats(&pool, &stats) == KIRA_VKMEM_OK);
    assert(stats.utilization_q16 == KIRA_VKMEM_Q16_ONE);
    assert(stats.utilization_bps == KIRA_VKMEM_BPS_ONE);
    assert(stats.free_block_count == 0u);
    assert(stats.external_fragmentation_q16 == 0u);
    assert(stats.external_fragmentation_bps == 0u);

    /* Checkerboard free: free indices 0, 2, 4, 6 -> 4 x 2 KiB = 8 KiB free, largest = 2 KiB */
    for (int i = 0; i < 8; i += 2) {
        assert(kira_vkmem_free(&pool, a[i].alloc_id) == KIRA_VKMEM_OK);
    }

    assert(kira_vkmem_get_stats(&pool, &stats) == KIRA_VKMEM_OK);
    assert(stats.used_bytes == 8192u);
    assert(stats.free_bytes == 8192u);
    assert(stats.free_block_count == 4u);
    assert(stats.largest_free_block == 2048u);
    assert(stats.utilization_q16 == (KIRA_VKMEM_Q16_ONE / 2u));
    assert(stats.utilization_bps == (KIRA_VKMEM_BPS_ONE / 2u));
    /* External fragmentation = 1 - (2048 / 8192) = 0.75 */
    assert(stats.external_fragmentation_q16 == ((KIRA_VKMEM_Q16_ONE * 3u) / 4u));
    assert(stats.external_fragmentation_bps == ((KIRA_VKMEM_BPS_ONE * 3u) / 4u));

    /* 4 KiB request must fail due to fragmentation despite 8 KiB total free */
    assert(kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &extra) ==
           KIRA_VKMEM_ERR_OUT_OF_MEMORY);

    /* Pool reset clears everything cleanly */
    assert(kira_vkmem_pool_reset(&pool) == KIRA_VKMEM_OK);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
    assert(kira_vkmem_alloc(&pool, 16384u, 4096u, KIRA_VKMEM_TYPE_IMAGE, &extra) ==
           KIRA_VKMEM_OK);
    assert(extra.offset == 0u);

    kira_vkmem_pool_destroy(&pool);
}

/* 7. Deterministic randomized gaming-workload stress test (mixed BUFFER + IMAGE) */
static uint32_t test_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void test_randomized_mixed_workload_stress(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = 4u * 1024u * 1024u, /* 4 MiB VRAM block */
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    enum { MAX_LIVE = 128 };
    kira_vkmem_alloc_t live[MAX_LIVE];
    bool live_used[MAX_LIVE];
    for (int i = 0; i < MAX_LIVE; ++i) {
        live_used[i] = false;
    }

    uint32_t rng = 0xC0FFEE42u;
    const uint64_t alignments[5] = {16u, 64u, 256u, 1024u, 4096u};

    for (int step = 0; step < 1500; ++step) {
        uint32_t slot = test_xorshift32(&rng) % MAX_LIVE;
        if (live_used[slot]) {
            assert(kira_vkmem_free(&pool, live[slot].alloc_id) == KIRA_VKMEM_OK);
            live_used[slot] = false;
        } else {
            uint64_t sz = (uint64_t)(256u + (test_xorshift32(&rng) % 65536u));
            uint64_t align = alignments[test_xorshift32(&rng) % 5u];
            kira_vkmem_suballoc_type_t type =
                (test_xorshift32(&rng) & 1u) ? KIRA_VKMEM_TYPE_IMAGE
                                             : KIRA_VKMEM_TYPE_BUFFER;
            kira_vkmem_status_t st = kira_vkmem_alloc(&pool, sz, align, type, &live[slot]);
            if (st == KIRA_VKMEM_OK) {
                assert((live[slot].offset % align) == 0u);
                live_used[slot] = true;
            } else {
                assert(st == KIRA_VKMEM_ERR_OUT_OF_MEMORY);
            }
        }

        if ((step % 50) == 0) {
            assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
        }
    }

    /* Free all remaining live allocations and confirm full coalescing */
    for (int i = 0; i < MAX_LIVE; ++i) {
        if (live_used[i]) {
            assert(kira_vkmem_free(&pool, live[i].alloc_id) == KIRA_VKMEM_OK);
            live_used[i] = false;
        }
    }

    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
    kira_vkmem_stats_t stats;
    assert(kira_vkmem_get_stats(&pool, &stats) == KIRA_VKMEM_OK);
    assert(stats.used_bytes == 0u);
    assert(stats.free_bytes == cfg.total_size);
    assert(stats.alloc_count == 0u);
    assert(stats.free_block_count == 1u);
    assert(stats.largest_free_block == cfg.total_size);
    assert(stats.granularity_pad_events > 0u);

    kira_vkmem_pool_destroy(&pool);
}

/* 8. Overflow, zero-size, and non-power-of-two alignment hardening regressions */
static void test_overflow_and_alignment_hardening(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = UINT64_MAX,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    kira_vkmem_alloc_t a;
    /* Zero size must be rejected */
    assert(kira_vkmem_alloc(&pool, 0u, 1u, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_INVALID_ARG);
    assert(kira_vkmem_alloc(&pool, 0u, 4096u, KIRA_VKMEM_TYPE_IMAGE, &a) ==
           KIRA_VKMEM_ERR_INVALID_ARG);

    /* Non-power-of-two alignments (including high-bit values) must be rejected */
    const uint64_t bad_aligns[] = {
        0u, 3u, 6u, 4095u, 0x8000000000000001ULL, UINT64_MAX
    };
    for (size_t i = 0; i < sizeof(bad_aligns) / sizeof(bad_aligns[0]); ++i) {
        assert(kira_vkmem_alloc(&pool, 64u, bad_aligns[i], KIRA_VKMEM_TYPE_BUFFER, &a) ==
               KIRA_VKMEM_ERR_INVALID_ALIGNMENT);
    }

    /* Place small block at offset 0 -> free block is [16, UINT64_MAX) */
    kira_vkmem_alloc_t first;
    assert(kira_vkmem_alloc(&pool, 16u, 16u, KIRA_VKMEM_TYPE_BUFFER, &first) == KIRA_VKMEM_OK);
    assert(first.offset == 0u);

    /* offset + size overflow attempt must fail cleanly without wrapping */
    assert(kira_vkmem_alloc(&pool, UINT64_MAX, 16u, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_OUT_OF_MEMORY);
    assert(kira_vkmem_alloc(&pool, UINT64_MAX - 8u, 16u, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_OUT_OF_MEMORY);

    /* Alignment to 2^63 succeeds from offset 16 -> placed at 2^63 */
    kira_vkmem_alloc_t high_blk;
    const uint64_t pow2_63 = (1ULL << 63);
    assert(kira_vkmem_alloc(&pool, 16u, pow2_63, KIRA_VKMEM_TYPE_BUFFER, &high_blk) ==
           KIRA_VKMEM_OK);
    assert(high_blk.offset == pow2_63);

    /*
     * Now remaining free blocks are [16, 2^63) and [2^63 + 16, UINT64_MAX).
     * Requesting alignment = 2^63 on [2^63 + 16, UINT64_MAX) would wrap align_up
     * past UINT64_MAX, and [16, 2^63) cannot hold 16 bytes at 2^63 -> must return OOM.
     */
    assert(kira_vkmem_alloc(&pool, 16u, pow2_63, KIRA_VKMEM_TYPE_BUFFER, &a) ==
           KIRA_VKMEM_ERR_OUT_OF_MEMORY);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
    kira_vkmem_pool_destroy(&pool);

    /* Granularity page-advance overflow check with granularity = 2^63 */
    kira_vkmem_pool_config_t gran_cfg = {
        .total_size = UINT64_MAX,
        .buffer_image_granularity = pow2_63,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    assert(kira_vkmem_pool_init(&pool, &gran_cfg) == KIRA_VKMEM_OK);
    kira_vkmem_alloc_t b_low, b_high;
    assert(kira_vkmem_alloc(&pool, 16u, 16u, KIRA_VKMEM_TYPE_BUFFER, &b_low) == KIRA_VKMEM_OK);
    assert(kira_vkmem_alloc(&pool, 16u, pow2_63, KIRA_VKMEM_TYPE_BUFFER, &b_high) == KIRA_VKMEM_OK);
    assert(b_high.offset == pow2_63);
    /* IMAGE cannot share page 0 (b_low) or page 1 (b_high), and page 2 overflows uint64_t */
    assert(kira_vkmem_alloc(&pool, 16u, 16u, KIRA_VKMEM_TYPE_IMAGE, &a) ==
           KIRA_VKMEM_ERR_OUT_OF_MEMORY);
    assert(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
    kira_vkmem_pool_destroy(&pool);
}

int main(void) {
    RUN_TEST(test_pool_init_and_validation);
    RUN_TEST(test_alignment_and_same_type_packing);
    RUN_TEST(test_buffer_image_granularity_protection);
    RUN_TEST(test_right_neighbor_granularity_rejection);
    RUN_TEST(test_best_fit_and_coalescing);
    RUN_TEST(test_fragmentation_telemetry_and_oom);
    RUN_TEST(test_randomized_mixed_workload_stress);
    RUN_TEST(test_overflow_and_alignment_hardening);

    printf("PASS: test_vk_mem (%u/8 suites, VMA best-fit, coalescing, bufferImageGranularity & overflow hardening verified)\n",
           g_tests_passed);
    return 0;
}
