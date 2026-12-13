#include "kira_kvcache.h"

#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            exit(1);                                                           \
        }                                                                      \
        g_checks++;                                                            \
    } while (0)

static void fill_seq_tokens(int32_t *buf, uint32_t count, int32_t base) {
    for (uint32_t i = 0U; i < count; ++i) {
        buf[i] = base + (int32_t)i;
    }
}

static void assert_pool_invariants(const kira_kvc_ctx_t *ctx) {
    kira_kvc_stats_t st;
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.used_blocks + st.free_blocks == st.total_blocks);
    CHECK(st.shared_blocks <= st.used_blocks);
    CHECK(st.evictable_blocks <= st.free_blocks);
    CHECK(st.evictable_blocks <= st.cached_blocks);
    CHECK(st.total_memory_bytes == (size_t)st.total_blocks * st.bytes_per_block);
    CHECK(st.used_memory_bytes == (size_t)st.used_blocks * st.bytes_per_block);
    if (st.prefix_lookups == 0ULL) {
        CHECK(st.hit_rate == 0.0);
    } else {
        double expected = (double)st.prefix_hits / (double)st.prefix_lookups;
        double diff = st.hit_rate - expected;
        CHECK((diff < 0.0 ? -diff : diff) < 1e-9);
    }
}

/* 1. Config validation & FNV-1a chained hash determinism */
static void test_config_and_hashing(void) {
    kira_kvc_config_t bad;
    kira_kvc_config_default(&bad, 0U, 16U, 4096U);
    CHECK(kira_kvc_create(&bad) == NULL);

    bad.num_blocks = 8U;
    bad.block_size_tokens = 0U;
    CHECK(kira_kvc_create(&bad) == NULL);

    bad.block_size_tokens = 16U;
    bad.bytes_per_block = 0U;
    CHECK(kira_kvc_create(&bad) == NULL);
    CHECK(kira_kvc_create(NULL) == NULL);

    int32_t toks_a[4] = {10, 20, 30, 40};
    int32_t toks_b[4] = {10, 20, 30, 41};
    uint64_t h1 = kira_kvc_fnv1a_prefix_hash(0ULL, toks_a, 4U);
    uint64_t h2 = kira_kvc_fnv1a_prefix_hash(0ULL, toks_a, 4U);
    uint64_t h3 = kira_kvc_fnv1a_prefix_hash(0ULL, toks_b, 4U);
    uint64_t h4 = kira_kvc_fnv1a_prefix_hash(h1, toks_a, 4U);

    CHECK(h1 == h2);
    CHECK(h1 != h3);
    CHECK(h1 != h4);
}

/* 2. Basic sequence lifecycle & memory stats */
static void test_basic_lifecycle(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 16U, 16U, 4096U);
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    uint32_t s1 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);
    CHECK(s1 != 0U);

    /* Zero-token append is a valid no-op */
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, NULL, 0U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, NULL, 4U) == KIRA_KVC_ERR_ARGS);

    int32_t prompt[37]; /* 2 full blocks (32) + 1 partial block (5) = 3 blocks */
    fill_seq_tokens(prompt, 37U, 100);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, prompt, 37U) == KIRA_KVC_OK);

    uint32_t tok_count = 0U;
    CHECK(kira_kvc_seq_get_token_count(ctx, s1, &tok_count) == KIRA_KVC_OK);
    CHECK(tok_count == 37U);

    uint32_t blks[8];
    uint32_t n_blks = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s1, blks, 8U, &n_blks) == KIRA_KVC_OK);
    CHECK(n_blks == 3U);

    kira_kvc_stats_t st;
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.used_blocks == 3U);
    CHECK(st.free_blocks == 13U);
    CHECK(st.shared_blocks == 0U);
    CHECK(st.cached_blocks == 2U); /* Only full blocks are cached */
    CHECK(st.used_memory_bytes == 3U * 4096U);
    CHECK(st.total_memory_bytes == 16U * 4096U);
    assert_pool_invariants(ctx);

    CHECK(kira_kvc_seq_free(ctx, s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, s1) == KIRA_KVC_ERR_NOT_FOUND);

    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.used_blocks == 0U);
    CHECK(st.free_blocks == 16U);
    CHECK(st.evictable_blocks == 2U); /* 2 full blocks remain warm in LRU */
    assert_pool_invariants(ctx);

    kira_kvc_destroy(ctx);
}

/* 3. Automatic prefix-cache deduplication (bulk + token-by-token + chain isolation) */
static void test_prefix_sharing_and_chaining(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 32U, 16U, 2048U);
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    int32_t sys_prompt[32]; /* 2 full blocks */
    fill_seq_tokens(sys_prompt, 32U, 1000);

    int32_t user_a[20]; /* 1 full + 4 partial */
    fill_seq_tokens(user_a, 20U, 2000);

    int32_t user_b[20]; /* Diverging suffix */
    fill_seq_tokens(user_b, 20U, 3000);

    uint32_t s1 = 0U, s2 = 0U, s3 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_create(ctx, &s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_create(ctx, &s3) == KIRA_KVC_OK);

    /* Sequence 1 populates system prompt + user_a (4 blocks) */
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, sys_prompt, 32U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, user_a, 20U) == KIRA_KVC_OK);

    /* Write recognizable KV payload into s1's block 0 and seal prefix before s2 shares it */
    const char kv_tag[] = "KIRA_SYS_KV_BLK0";
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 0U, 0U, kv_tag, sizeof(kv_tag)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_seal_prefix(ctx, s1) == KIRA_KVC_OK);

    /* Sequence 2 appends identical sys_prompt + diverging user_b */
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, sys_prompt, 32U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, user_b, 20U) == KIRA_KVC_OK);

    uint32_t b1[8], b2[8];
    uint32_t n1 = 0U, n2 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s1, b1, 8U, &n1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_blocks(ctx, s2, b2, 8U, &n2) == KIRA_KVC_OK);
    CHECK(n1 == 4U && n2 == 4U);

    /* First 2 prefix blocks MUST be physically identical */
    CHECK(b1[0] == b2[0]);
    CHECK(b1[1] == b2[1]);
    /* Diverging suffix blocks MUST be distinct */
    CHECK(b1[2] != b2[2]);
    CHECK(b1[3] != b2[3]);

    /* Verify refcounts */
    uint32_t rc = 0U;
    CHECK(kira_kvc_block_get_refcount(ctx, b1[0], &rc) == KIRA_KVC_OK && rc == 2U);
    CHECK(kira_kvc_block_get_refcount(ctx, b1[1], &rc) == KIRA_KVC_OK && rc == 2U);
    CHECK(kira_kvc_block_get_refcount(ctx, b1[2], &rc) == KIRA_KVC_OK && rc == 1U);

    /* s2 reads the shared KV payload from block 0 */
    char read_buf[32];
    memset(read_buf, 0, sizeof(read_buf));
    CHECK(kira_kvc_seq_read_block_data(ctx, s2, 0U, 0U, read_buf, sizeof(kv_tag)) == KIRA_KVC_OK);
    CHECK(memcmp(read_buf, kv_tag, sizeof(kv_tag)) == 0);

    /* Sequence 3 streams the same sys_prompt token-by-token (1 token at a time) */
    for (uint32_t i = 0U; i < 32U; ++i) {
        CHECK(kira_kvc_seq_append_tokens(ctx, s3, &sys_prompt[i], 1U) == KIRA_KVC_OK);
    }
    uint32_t b3[8];
    uint32_t n3 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s3, b3, 8U, &n3) == KIRA_KVC_OK);
    CHECK(n3 == 2U);
    CHECK(b3[0] == b1[0]);
    CHECK(b3[1] == b1[1]);
    CHECK(kira_kvc_block_get_refcount(ctx, b1[0], &rc) == KIRA_KVC_OK && rc == 3U);

    /* Chain isolation test: different block 0, SAME block 1 tokens -> MUST NOT share block 1 */
    uint32_t s4 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s4) == KIRA_KVC_OK);
    int32_t diff_b0[16];
    fill_seq_tokens(diff_b0, 16U, 9000);
    CHECK(kira_kvc_seq_append_tokens(ctx, s4, diff_b0, 16U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s4, sys_prompt + 16, 16U) == KIRA_KVC_OK);
    uint32_t b4[4];
    uint32_t n4 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s4, b4, 4U, &n4) == KIRA_KVC_OK);
    CHECK(n4 == 2U);
    CHECK(b4[0] != b1[0]);
    CHECK(b4[1] != b1[1]); /* Chained prefix hash prevented false sharing! */

    kira_kvc_stats_t st;
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.shared_blocks == 2U);
    CHECK(st.saved_memory_bytes == 4U * 2048U); /* 2 blocks * (refcount 3 - 1) */
    CHECK(st.prefix_hits == 4U); /* s2 hit 2 + s3 hit 2 */
    CHECK(st.hit_rate > 0.35);
    assert_pool_invariants(ctx);

    kira_kvc_destroy(ctx);
}

/* 4. Copy-on-Write on fork divergence, KV payload write, and truncation */
static void test_copy_on_write(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 16U, 8U, 1024U);
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    uint32_t parent = 0U, child = 0U;
    CHECK(kira_kvc_seq_create(ctx, &parent) == KIRA_KVC_OK);

    int32_t init_toks[12]; /* 1 full block (8) + 1 partial block (4) */
    fill_seq_tokens(init_toks, 12U, 50);
    CHECK(kira_kvc_seq_append_tokens(ctx, parent, init_toks, 12U) == KIRA_KVC_OK);

    const char tail_kv[] = "PARTIAL_TAIL_KV_STATE";
    CHECK(kira_kvc_seq_write_block_data(ctx, parent, 1U, 16U, tail_kv, sizeof(tail_kv)) == KIRA_KVC_OK);

    /* Fork parent -> child: both full and partial blocks are shared (refcount == 2) */
    CHECK(kira_kvc_seq_fork(ctx, parent, &child) == KIRA_KVC_OK);

    uint32_t bp[4], bc[4];
    uint32_t np = 0U, nc = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, parent, bp, 4U, &np) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_blocks(ctx, child, bc, 4U, &nc) == KIRA_KVC_OK);
    CHECK(np == 2U && nc == 2U);
    CHECK(bp[0] == bc[0] && bp[1] == bc[1]);

    uint32_t rc = 0U;
    CHECK(kira_kvc_block_get_refcount(ctx, bp[1], &rc) == KIRA_KVC_OK && rc == 2U);

    /* Child diverges by appending 2 tokens to the shared partial tail block -> triggers COW */
    int32_t child_div[2] = {777, 778};
    CHECK(kira_kvc_seq_append_tokens(ctx, child, child_div, 2U) == KIRA_KVC_OK);

    CHECK(kira_kvc_seq_get_blocks(ctx, parent, bp, 4U, &np) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_blocks(ctx, child, bc, 4U, &nc) == KIRA_KVC_OK);
    CHECK(bp[0] == bc[0]); /* Block 0 still shared */
    CHECK(bp[1] != bc[1]); /* Block 1 split via COW */
    CHECK(kira_kvc_block_get_refcount(ctx, bp[1], &rc) == KIRA_KVC_OK && rc == 1U);
    CHECK(kira_kvc_block_get_refcount(ctx, bc[1], &rc) == KIRA_KVC_OK && rc == 1U);

    /* Child's COW block must have inherited parent's KV payload */
    char kv_check[32];
    CHECK(kira_kvc_seq_read_block_data(ctx, child, 1U, 16U, kv_check, sizeof(tail_kv)) == KIRA_KVC_OK);
    CHECK(memcmp(kv_check, tail_kv, sizeof(tail_kv)) == 0);

    /* Direct KV payload mutation on shared block 0 also triggers COW */
    const char blk0_parent_kv[] = "PARENT_BLK0";
    const char blk0_child_kv[]  = "CHILD_BLK0!";
    CHECK(kira_kvc_seq_write_block_data(ctx, parent, 0U, 0U, blk0_parent_kv, sizeof(blk0_parent_kv)) == KIRA_KVC_OK);

    CHECK(kira_kvc_seq_get_blocks(ctx, parent, bp, 4U, &np) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_blocks(ctx, child, bc, 4U, &nc) == KIRA_KVC_OK);
    CHECK(bp[0] != bc[0]);

    CHECK(kira_kvc_seq_write_block_data(ctx, child, 0U, 0U, blk0_child_kv, sizeof(blk0_child_kv)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_read_block_data(ctx, parent, 0U, 0U, kv_check, sizeof(blk0_parent_kv)) == KIRA_KVC_OK);
    CHECK(memcmp(kv_check, blk0_parent_kv, sizeof(blk0_parent_kv)) == 0);
    CHECK(kira_kvc_seq_read_block_data(ctx, child, 0U, 0U, kv_check, sizeof(blk0_child_kv)) == KIRA_KVC_OK);
    CHECK(memcmp(kv_check, blk0_child_kv, sizeof(blk0_child_kv)) == 0);

    /* Truncating into the middle of a shared full block triggers COW */
    uint32_t s3 = 0U;
    CHECK(kira_kvc_seq_fork(ctx, child, &s3) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_truncate(ctx, s3, 5U) == KIRA_KVC_OK);
    uint32_t tc = 0U;
    CHECK(kira_kvc_seq_get_token_count(ctx, s3, &tc) == KIRA_KVC_OK && tc == 5U);
    uint32_t bs3[4];
    uint32_t ns3 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s3, bs3, 4U, &ns3) == KIRA_KVC_OK);
    CHECK(ns3 == 1U);
    CHECK(bs3[0] != bc[0]); /* Isolated from child's block 0 */

    /* 4 COWs: child append on shared tail, parent write on shared block 0,
     * child write on cached block 0 (immutable prefix), s3 truncate on shared block 0. */
    kira_kvc_stats_t st;
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.cow_copies == 4U);
    assert_pool_invariants(ctx);

    kira_kvc_destroy(ctx);
}

/* 5. Warm LRU prefix cache reuse, LRU eviction under pressure, and atomic OOM */
static void test_lru_eviction_and_oom(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 4U, 8U, 512U); /* Tiny 4-block pool */
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    int32_t p1[16], p2[16], p3[16], p4[16];
    fill_seq_tokens(p1, 16U, 100); /* 2 blocks */
    fill_seq_tokens(p2, 16U, 200); /* 2 blocks */
    fill_seq_tokens(p3, 16U, 300); /* 2 blocks */
    fill_seq_tokens(p4, 16U, 400); /* 2 blocks */

    /* Populate p1 (blocks 0,1) and free -> 2 warm LRU blocks */
    uint32_t s1 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, p1, 16U) == KIRA_KVC_OK);
    const char warm_payload[] = "WARM_PREFIX_P1";
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 0U, 0U, warm_payload, sizeof(warm_payload)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_seal_prefix(ctx, s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, s1) == KIRA_KVC_OK);

    /* Re-create with p1 -> warm cache hit! */
    uint32_t s1b = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1b) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1b, p1, 16U) == KIRA_KVC_OK);
    char buf[32];
    CHECK(kira_kvc_seq_read_block_data(ctx, s1b, 0U, 0U, buf, sizeof(warm_payload)) == KIRA_KVC_OK);
    CHECK(memcmp(buf, warm_payload, sizeof(warm_payload)) == 0);
    CHECK(kira_kvc_seq_free(ctx, s1b) == KIRA_KVC_OK);

    /* Populate p2 (2 clean blocks) and free -> pool now has 4 warm LRU blocks (p1 older, p2 newer) */
    uint32_t s2 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, p2, 16U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, s2) == KIRA_KVC_OK);

    kira_kvc_stats_t st;
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.evictable_blocks == 4U);
    CHECK(st.evictions == 0U);

    /* Populate p3 (2 blocks) -> MUST evict p1 (oldest LRU) while keeping p2 warm */
    uint32_t s3 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s3) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s3, p3, 16U) == KIRA_KVC_OK);

    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.evictions == 2U);
    CHECK(st.used_blocks == 2U);
    CHECK(st.evictable_blocks == 2U);

    /* Now append p2 to s4 -> hits warm p2 without evictions, filling all 4 active blocks */
    uint32_t s4 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s4) == KIRA_KVC_OK);
    uint64_t hits_before = st.prefix_hits;
    CHECK(kira_kvc_seq_append_tokens(ctx, s4, p2, 16U) == KIRA_KVC_OK);
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.prefix_hits == hits_before + 2U);
    CHECK(st.used_blocks == 4U);
    CHECK(st.free_blocks == 0U);

    /* Pool is 100% actively used -> appending p4 MUST fail atomically with OOM */
    uint32_t s5 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s5) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s5, p4, 16U) == KIRA_KVC_ERR_OOM);
    uint32_t s5_toks = 99U;
    CHECK(kira_kvc_seq_get_token_count(ctx, s5, &s5_toks) == KIRA_KVC_OK && s5_toks == 0U);
    assert_pool_invariants(ctx);

    /* Free s3 & s4, flush prefix cache */
    CHECK(kira_kvc_seq_free(ctx, s3) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, s4) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, s5) == KIRA_KVC_OK);
    CHECK(kira_kvc_flush_prefix_cache(ctx) == KIRA_KVC_OK);
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.cached_blocks == 0U);
    CHECK(st.evictable_blocks == 0U);
    CHECK(st.free_blocks == 4U);
    assert_pool_invariants(ctx);

    kira_kvc_destroy(ctx);
}

/* 6. Prefix-cache disabled mode & metadata-only mode (no backing allocation) */
static void test_optional_modes(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 16U, 8U, 1024U * 1024U); /* 1 MiB virtual block */
    cfg.enable_prefix_cache = false;
    cfg.allocate_backing_memory = false;

    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    int32_t toks[16];
    fill_seq_tokens(toks, 16U, 1);

    uint32_t s1 = 0U, s2 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_create(ctx, &s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, toks, 16U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, toks, 16U) == KIRA_KVC_OK);

    /* No prefix sharing when disabled */
    uint32_t b1[4], b2[4];
    uint32_t n1 = 0U, n2 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s1, b1, 4U, &n1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_blocks(ctx, s2, b2, 4U, &n2) == KIRA_KVC_OK);
    CHECK(n1 == 2U && n2 == 2U);
    CHECK(b1[0] != b2[0] && b1[1] != b2[1]);

    /* Payload read/write returns ERR_STATE when backing memory is disabled */
    uint8_t dummy = 0U;
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 0U, 0U, &dummy, 1U) == KIRA_KVC_ERR_STATE);
    CHECK(kira_kvc_seq_read_block_data(ctx, s1, 0U, 0U, &dummy, 1U) == KIRA_KVC_ERR_STATE);

    kira_kvc_stats_t st;
    CHECK(kira_kvc_get_stats(ctx, &st) == KIRA_KVC_OK);
    CHECK(st.used_blocks == 4U);
    CHECK(st.shared_blocks == 0U);
    CHECK(st.used_memory_bytes == 4U * 1024U * 1024U);
    assert_pool_invariants(ctx);

    kira_kvc_destroy(ctx);
}

/* 7. Adversarial integer overflow, out-of-bounds layer/pos/token, and NaN/Inf safety */
static void test_adversarial_bounds_overflow_and_nan(void) {
    /* 7a. Integer overflow guards in cache size / tensor size calculations */
    size_t out_bytes = 0U;
    CHECK(kira_kvc_compute_tensor_bytes(0U, 1024U, 128U, sizeof(float), &out_bytes) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_compute_tensor_bytes(32U, 0U, 128U, sizeof(float), &out_bytes) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_compute_tensor_bytes(32U, 1024U, 0U, sizeof(float), &out_bytes) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_compute_tensor_bytes(32U, 1024U, 128U, 0U, &out_bytes) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_compute_tensor_bytes(32U, 1024U, 128U, sizeof(float), NULL) == KIRA_KVC_ERR_ARGS);

    /* Overflow on layers * max_seq * kv_dim * 2 * elem_size */
    CHECK(kira_kvc_compute_tensor_bytes(UINT32_MAX, UINT32_MAX, UINT32_MAX, sizeof(float), &out_bytes) == KIRA_KVC_ERR_OVERFLOW);
    CHECK(kira_kvc_compute_tensor_bytes(1U << 20, 1U << 24, 1U << 20, sizeof(float), &out_bytes) == KIRA_KVC_ERR_OVERFLOW);
    CHECK(kira_kvc_compute_block_bytes(UINT32_MAX, UINT32_MAX, UINT32_MAX, &out_bytes) == KIRA_KVC_ERR_OVERFLOW);

    /* Valid tensor / block byte calculation */
    CHECK(kira_kvc_compute_tensor_bytes(4U, 16U, 8U, sizeof(float), &out_bytes) == KIRA_KVC_OK);
    CHECK(out_bytes == (size_t)4U * 16U * 8U * 2U * sizeof(float));

    size_t blk_bytes = 0U;
    CHECK(kira_kvc_compute_block_bytes(4U, 8U, 4U, &blk_bytes) == KIRA_KVC_OK);
    CHECK(blk_bytes == (size_t)4U * 8U * 4U * 2U * sizeof(float));

    /* Config overflow & sentinel ID rejection in kira_kvc_create */
    kira_kvc_config_t bad;
    kira_kvc_config_default(&bad, 4U, 8U, SIZE_MAX / 2U);
    CHECK(kira_kvc_create(&bad) == NULL);

    kira_kvc_config_default(&bad, KIRA_KVC_INVALID_ID, 8U, 64U);
    CHECK(kira_kvc_create(&bad) == NULL);

    kira_kvc_config_default(&bad, 4U, KIRA_KVC_INVALID_ID, 64U);
    CHECK(kira_kvc_create(&bad) == NULL);

    kira_kvc_config_default(&bad, 4U, 8U, 64U);
    bad.max_sequences = KIRA_KVC_INVALID_ID;
    CHECK(kira_kvc_create(&bad) == NULL);

    /* 7b. Out-of-bounds token, block, offset, layer, and pos rejection */
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 8U, 8U, blk_bytes); /* 4 layers, 8 tokens/block, kv_dim=4 */
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    uint32_t s1 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);

    /* Negative token ID rejected atomically before mutating sequence */
    int32_t bad_toks[4] = {10, 20, -1, 40};
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, bad_toks, 4U) == KIRA_KVC_ERR_ARGS);
    uint32_t tc = 99U;
    CHECK(kira_kvc_seq_get_token_count(ctx, s1, &tc) == KIRA_KVC_OK && tc == 0U);

    /* Append 10 valid tokens (block 0: 8 tokens, block 1: 2 tokens) */
    int32_t good_toks[10];
    fill_seq_tokens(good_toks, 10U, 500);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, good_toks, 10U) == KIRA_KVC_OK);

    /* Raw block data offset wraparound & out-of-bounds block index */
    uint8_t byte_buf[4] = {1U, 2U, 3U, 4U};
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 0U, SIZE_MAX, byte_buf, 1U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_block_data(ctx, s1, 0U, SIZE_MAX, byte_buf, 1U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 2U, 0U, byte_buf, 1U) == KIRA_KVC_ERR_NOT_FOUND);
    CHECK(kira_kvc_seq_read_block_data(ctx, s1, 2U, 0U, byte_buf, 1U) == KIRA_KVC_ERR_NOT_FOUND);
    uint32_t dummy_rc = 0U;
    CHECK(kira_kvc_block_get_refcount(ctx, 8U, &dummy_rc) == KIRA_KVC_ERR_NOT_FOUND);

    /* Valid float32 K/V write & read across layers and across block boundary (pos 0 and pos 9) */
    const uint32_t num_layers = 4U;
    const uint32_t kv_dim = 4U;
    float k_ok[4] = {1.25f, -2.5f, 0.0f, 3.75f};
    float v_ok[4] = {-0.5f, 4.0f, 1.5f, -8.25f};
    float k_out[4] = {0.0f};
    float v_out[4] = {0.0f};

    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, 0U, 0U, kv_dim, k_ok, v_ok) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, 3U, 9U, kv_dim, k_ok, v_ok) == KIRA_KVC_OK);

    CHECK(kira_kvc_seq_read_kv_f32(ctx, s1, num_layers, 0U, 0U, kv_dim, k_out, v_out) == KIRA_KVC_OK);
    CHECK(memcmp(k_out, k_ok, sizeof(k_ok)) == 0 && memcmp(v_out, v_ok, sizeof(v_ok)) == 0);
    memset(k_out, 0, sizeof(k_out));
    memset(v_out, 0, sizeof(v_out));
    CHECK(kira_kvc_seq_read_kv_f32(ctx, s1, num_layers, 3U, 9U, kv_dim, k_out, v_out) == KIRA_KVC_OK);
    CHECK(memcmp(k_out, k_ok, sizeof(k_ok)) == 0 && memcmp(v_out, v_ok, sizeof(v_ok)) == 0);

    /* Out-of-bounds layer (>= num_layers) and token_pos (>= seq->num_tokens) */
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, 4U, 0U, kv_dim, k_ok, v_ok) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, UINT32_MAX, 0U, kv_dim, k_ok, v_ok) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, 0U, 10U, kv_dim, k_ok, v_ok) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, 0U, UINT32_MAX, kv_dim, k_ok, v_ok) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, s1, num_layers, 4U, 0U, kv_dim, k_out, v_out) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, s1, num_layers, 0U, 10U, kv_dim, k_out, v_out) == KIRA_KVC_ERR_ARGS);

    /* Oversized kv_dim / overflow in slot calculation */
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, num_layers, 0U, 0U, 8U, k_ok, v_ok) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s1, UINT32_MAX, 0U, 0U, UINT32_MAX, k_ok, v_ok) == KIRA_KVC_ERR_OVERFLOW);

    /* 7c. NaN / +Inf / -Inf rejection without corrupting data or triggering COW */
    uint32_t s2 = 0U;
    CHECK(kira_kvc_seq_fork(ctx, s1, &s2) == KIRA_KVC_OK);

    kira_kvc_stats_t st_before, st_after;
    CHECK(kira_kvc_get_stats(ctx, &st_before) == KIRA_KVC_OK);

    float k_nan[4] = {1.0f, NAN, 2.0f, 3.0f};
    float v_pinf[4] = {1.0f, 2.0f, INFINITY, 3.0f};
    float k_ninf[4] = {-INFINITY, 0.0f, 1.0f, 2.0f};

    CHECK(kira_kvc_seq_write_kv_f32(ctx, s2, num_layers, 0U, 0U, kv_dim, k_nan, v_ok) == KIRA_KVC_ERR_NAN);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s2, num_layers, 0U, 0U, kv_dim, k_ok, v_pinf) == KIRA_KVC_ERR_NAN);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s2, num_layers, 0U, 0U, kv_dim, k_ninf, v_ok) == KIRA_KVC_ERR_NAN);

    /* Confirm zero spurious COW copies and original K/V values remain intact */
    CHECK(kira_kvc_get_stats(ctx, &st_after) == KIRA_KVC_OK);
    CHECK(st_after.cow_copies == st_before.cow_copies);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, s1, num_layers, 0U, 0U, kv_dim, k_out, v_out) == KIRA_KVC_OK);
    CHECK(memcmp(k_out, k_ok, sizeof(k_ok)) == 0 && memcmp(v_out, v_ok, sizeof(v_ok)) == 0);

    /* Valid write on forked s2 triggers COW cleanly and isolates s1 */
    float k_s2[4] = {9.0f, 8.0f, 7.0f, 6.0f};
    float v_s2[4] = {-9.0f, -8.0f, -7.0f, -6.0f};
    CHECK(kira_kvc_seq_write_kv_f32(ctx, s2, num_layers, 0U, 0U, kv_dim, k_s2, v_s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_get_stats(ctx, &st_after) == KIRA_KVC_OK);
    CHECK(st_after.cow_copies == st_before.cow_copies + 1U);

    CHECK(kira_kvc_seq_read_kv_f32(ctx, s1, num_layers, 0U, 0U, kv_dim, k_out, v_out) == KIRA_KVC_OK);
    CHECK(memcmp(k_out, k_ok, sizeof(k_ok)) == 0 && memcmp(v_out, v_ok, sizeof(v_ok)) == 0);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, s2, num_layers, 0U, 0U, kv_dim, k_out, v_out) == KIRA_KVC_OK);
    CHECK(memcmp(k_out, k_s2, sizeof(k_s2)) == 0 && memcmp(v_out, v_s2, sizeof(v_s2)) == 0);

    assert_pool_invariants(ctx);
    kira_kvc_destroy(ctx);
}

/* 8. RFC-W19-T4-B: Prefix-cache immutability (COW on is_cached), seal_prefix, and layout validation */
static void test_prefix_cache_immutability_seal_and_layout_validation(void) {
    size_t blk_bytes = 0U;
    CHECK(kira_kvc_compute_block_bytes(4U, 8U, 4U, &blk_bytes) == KIRA_KVC_OK);

    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 16U, 8U, blk_bytes);
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    /* seal_prefix argument validation */
    CHECK(kira_kvc_seq_seal_prefix(NULL, 1U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_seal_prefix(ctx, 9999U) == KIRA_KVC_ERR_NOT_FOUND);

    int32_t prefix[8];
    fill_seq_tokens(prefix, 8U, 4200);

    /* s1 populates KV payload, seals prefix, then frees -> warm LRU block */
    uint32_t s1 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, prefix, 8U) == KIRA_KVC_OK);

    const char clean_tag[] = "CLEAN_PREFIX_V1";
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 0U, 0U, clean_tag, sizeof(clean_tag)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_seal_prefix(ctx, s1) == KIRA_KVC_OK);
    /* Sealing again is idempotent */
    CHECK(kira_kvc_seq_seal_prefix(ctx, s1) == KIRA_KVC_OK);

    uint32_t b1[2], n1 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s1, b1, 2U, &n1) == KIRA_KVC_OK && n1 == 1U);
    CHECK(kira_kvc_seq_free(ctx, s1) == KIRA_KVC_OK);

    /* s2 hits warm cached block (refcount == 1, is_cached == true) */
    uint32_t s2 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, prefix, 8U) == KIRA_KVC_OK);
    uint32_t b2[2], n2 = 0U, rc = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s2, b2, 2U, &n2) == KIRA_KVC_OK && n2 == 1U);
    CHECK(b2[0] == b1[0]);
    CHECK(kira_kvc_block_get_refcount(ctx, b2[0], &rc) == KIRA_KVC_OK && rc == 1U);

    /* s2 writes to cached block while refcount == 1 -> MUST trigger COW, never poison cache */
    kira_kvc_stats_t st_before, st_after;
    CHECK(kira_kvc_get_stats(ctx, &st_before) == KIRA_KVC_OK);
    const char poison_tag[] = "POISONED_BYTES!";
    CHECK(kira_kvc_seq_write_block_data(ctx, s2, 0U, 0U, poison_tag, sizeof(poison_tag)) == KIRA_KVC_OK);
    CHECK(kira_kvc_get_stats(ctx, &st_after) == KIRA_KVC_OK);
    CHECK(st_after.cow_copies == st_before.cow_copies + 1U);

    uint32_t b2_after[2];
    CHECK(kira_kvc_seq_get_blocks(ctx, s2, b2_after, 2U, &n2) == KIRA_KVC_OK && n2 == 1U);
    CHECK(b2_after[0] != b1[0]);

    /* s3 hits original cached prefix -> MUST read clean_tag, NOT poison_tag */
    uint32_t s3 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s3) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s3, prefix, 8U) == KIRA_KVC_OK);
    char read_buf[32];
    memset(read_buf, 0, sizeof(read_buf));
    CHECK(kira_kvc_seq_read_block_data(ctx, s3, 0U, 0U, read_buf, sizeof(clean_tag)) == KIRA_KVC_OK);
    CHECK(memcmp(read_buf, clean_tag, sizeof(clean_tag)) == 0);
    CHECK(kira_kvc_seq_free(ctx, s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, s3) == KIRA_KVC_OK);

    /* Same immutability check via kira_kvc_seq_write_kv_f32 + consistent (num_layers, kv_dim) check */
    int32_t prefix_f32[8];
    fill_seq_tokens(prefix_f32, 8U, 5200);
    uint32_t sf1 = 0U, sf2 = 0U, sf3 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &sf1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, sf1, prefix_f32, 8U) == KIRA_KVC_OK);

    float k_clean[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    float v_clean[4] = {-1.0f, -2.0f, -3.0f, -4.0f};
    float k_poison[4] = {99.0f, 98.0f, 97.0f, 96.0f};
    float v_poison[4] = {-99.0f, -98.0f, -97.0f, -96.0f};
    float k_out[4] = {0.0f}, v_out[4] = {0.0f};

    CHECK(kira_kvc_seq_write_kv_f32(ctx, sf1, 4U, 1U, 2U, 4U, k_clean, v_clean) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_seal_prefix(ctx, sf1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_free(ctx, sf1) == KIRA_KVC_OK);

    CHECK(kira_kvc_seq_create(ctx, &sf2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, sf2, prefix_f32, 8U) == KIRA_KVC_OK);
    CHECK(kira_kvc_get_stats(ctx, &st_before) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, sf2, 4U, 1U, 2U, 4U, k_poison, v_poison) == KIRA_KVC_OK);
    CHECK(kira_kvc_get_stats(ctx, &st_after) == KIRA_KVC_OK);
    CHECK(st_after.cow_copies == st_before.cow_copies + 1U);

    CHECK(kira_kvc_seq_create(ctx, &sf3) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, sf3, prefix_f32, 8U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, sf3, 4U, 1U, 2U, 4U, k_out, v_out) == KIRA_KVC_OK);
    CHECK(memcmp(k_out, k_clean, sizeof(k_clean)) == 0);
    CHECK(memcmp(v_out, v_clean, sizeof(v_clean)) == 0);

    /* Consistent (num_layers, kv_dim) validation: same byte size (2x8 or 8x2) or smaller (2x4) MUST fail */
    float k_alt[8] = {0.0f}, v_alt[8] = {0.0f};
    CHECK(kira_kvc_seq_write_kv_f32(ctx, sf2, 2U, 0U, 0U, 8U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, sf2, 8U, 0U, 0U, 2U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, sf2, 2U, 0U, 0U, 4U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_write_kv_f32(ctx, sf2, 4U, 0U, 0U, 2U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, sf3, 2U, 0U, 0U, 8U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, sf3, 8U, 0U, 0U, 2U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, sf3, 2U, 0U, 0U, 4U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_read_kv_f32(ctx, sf3, 4U, 0U, 0U, 2U, k_alt, v_alt) == KIRA_KVC_ERR_ARGS);

    assert_pool_invariants(ctx);
    kira_kvc_destroy(ctx);
}


/* 9. RFC-W21-T4-A Part 2: Aborted KV tail zeroize prevents cross-session leakage */
static void test_abort_zeroize_and_no_cross_session_leakage(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 16U, 8U, 256U);
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    /* Argument validation */
    CHECK(kira_kvc_seq_abort_zeroize(NULL, 1U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_abort_zeroize(ctx, 9999U) == KIRA_KVC_ERR_NOT_FOUND);
    bool is_zero = false;
    CHECK(kira_kvc_block_is_zeroized(NULL, 0U, &is_zero) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_block_is_zeroized(ctx, 0U, NULL) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_block_is_zeroized(ctx, 16U, &is_zero) == KIRA_KVC_ERR_NOT_FOUND);

    /* s1: block 0 = sealed system prefix; block 1 = unsealed full COW; block 2 = unsealed partial tail */
    uint32_t s1 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);

    int32_t sys_toks[8];
    fill_seq_tokens(sys_toks, 8U, 7000);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, sys_toks, 8U) == KIRA_KVC_OK);
    const char sealed_kv[] = "SEALED_SYS_PREFIX_KV";
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 0U, 0U, sealed_kv, sizeof(sealed_kv)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_seal_prefix(ctx, s1) == KIRA_KVC_OK);

    /* Append 12 user tokens (1 full block + 4 partial tail) and write secret KV data */
    int32_t user_toks[12];
    fill_seq_tokens(user_toks, 12U, 8000);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, user_toks, 12U) == KIRA_KVC_OK);

    uint8_t secret_full[256];
    uint8_t secret_tail[256];
    memset(secret_full, 0xA5, sizeof(secret_full));
    memset(secret_tail, 0x5A, sizeof(secret_tail));
    /* Writing to block 1 triggers COW -> unsealed private block; block 2 is partial unsealed */
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 1U, 0U, secret_full, sizeof(secret_full)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_write_block_data(ctx, s1, 2U, 0U, secret_tail, sizeof(secret_tail)) == KIRA_KVC_OK);

    uint32_t b1[4];
    uint32_t n1 = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, s1, b1, 4U, &n1) == KIRA_KVC_OK && n1 == 3U);

    CHECK(kira_kvc_block_is_zeroized(ctx, b1[0], &is_zero) == KIRA_KVC_OK && !is_zero);
    CHECK(kira_kvc_block_is_zeroized(ctx, b1[1], &is_zero) == KIRA_KVC_OK && !is_zero);
    CHECK(kira_kvc_block_is_zeroized(ctx, b1[2], &is_zero) == KIRA_KVC_OK && !is_zero);

    /* Abort & zeroize s1 */
    CHECK(kira_kvc_seq_abort_zeroize(ctx, s1) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_abort_zeroize(ctx, s1) == KIRA_KVC_ERR_NOT_FOUND);

    /* Unsealed blocks b1[1] and b1[2] MUST immediately read all-zero before any reallocation */
    CHECK(kira_kvc_block_is_zeroized(ctx, b1[1], &is_zero) == KIRA_KVC_OK && is_zero);
    CHECK(kira_kvc_block_is_zeroized(ctx, b1[2], &is_zero) == KIRA_KVC_OK && is_zero);
    /* Sealed prefix block b1[0] MUST remain intact in warm LRU cache */
    CHECK(kira_kvc_block_is_zeroized(ctx, b1[0], &is_zero) == KIRA_KVC_OK && !is_zero);

    /* Next session s2 reuses sealed prefix intact and sees strictly zeroed fresh blocks */
    uint32_t s2 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s2) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, sys_toks, 8U) == KIRA_KVC_OK);
    int32_t next_toks[4] = {9001, 9002, 9003, 9004};
    CHECK(kira_kvc_seq_append_tokens(ctx, s2, next_toks, 4U) == KIRA_KVC_OK);

    char sealed_read[32];
    memset(sealed_read, 0, sizeof(sealed_read));
    CHECK(kira_kvc_seq_read_block_data(ctx, s2, 0U, 0U, sealed_read, sizeof(sealed_kv)) == KIRA_KVC_OK);
    CHECK(memcmp(sealed_read, sealed_kv, sizeof(sealed_kv)) == 0);

    uint8_t fresh_read[256];
    uint8_t zeros[256];
    memset(fresh_read, 0xFF, sizeof(fresh_read));
    memset(zeros, 0, sizeof(zeros));
    CHECK(kira_kvc_seq_read_block_data(ctx, s2, 1U, 0U, fresh_read, sizeof(fresh_read)) == KIRA_KVC_OK);
    CHECK(memcmp(fresh_read, zeros, sizeof(zeros)) == 0);
    CHECK(kira_kvc_seq_free(ctx, s2) == KIRA_KVC_OK);

    /* Forked unsealed block: aborting first owner preserves live sibling; aborting last wipes it */
    uint32_t sa = 0U, sb = 0U;
    CHECK(kira_kvc_seq_create(ctx, &sa) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_append_tokens(ctx, sa, next_toks, 4U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_write_block_data(ctx, sa, 0U, 0U, secret_tail, sizeof(secret_tail)) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_fork(ctx, sa, &sb) == KIRA_KVC_OK);

    uint32_t ba[2], na = 0U;
    CHECK(kira_kvc_seq_get_blocks(ctx, sa, ba, 2U, &na) == KIRA_KVC_OK && na == 1U);

    CHECK(kira_kvc_seq_abort_zeroize(ctx, sa) == KIRA_KVC_OK);
    CHECK(kira_kvc_block_is_zeroized(ctx, ba[0], &is_zero) == KIRA_KVC_OK && !is_zero);
    CHECK(kira_kvc_seq_read_block_data(ctx, sb, 0U, 0U, fresh_read, sizeof(fresh_read)) == KIRA_KVC_OK);
    CHECK(memcmp(fresh_read, secret_tail, sizeof(secret_tail)) == 0);

    CHECK(kira_kvc_seq_abort_zeroize(ctx, sb) == KIRA_KVC_OK);
    CHECK(kira_kvc_block_is_zeroized(ctx, ba[0], &is_zero) == KIRA_KVC_OK && is_zero);

    assert_pool_invariants(ctx);
    kira_kvc_destroy(ctx);
}

/* 10. RFC-W21-T4-A A5: Safety-pinned [0, n_sys) prefix guard & underflow/overflow bounds */
static void test_safety_prefix_pinning_and_bounds(void) {
    kira_kvc_config_t cfg;
    kira_kvc_config_default(&cfg, 32U, 16U, 256U);
    kira_kvc_ctx_t *ctx = kira_kvc_create(&cfg);
    CHECK(ctx != NULL);

    uint32_t s1 = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s1) == KIRA_KVC_OK);

    /* Argument validation & unsigned underflow / overflow rejection */
    CHECK(kira_kvc_pin_safety_prefix(NULL, s1, 16U, 128U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_pin_safety_prefix(ctx, 9999U, 16U, 128U) == KIRA_KVC_ERR_NOT_FOUND);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 0U, 128U) == KIRA_KVC_ERR_ARGS);

    /* Unsigned underflow traps (n_ctx_limit < 64) */
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 1U, 0U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 16U, 32U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 1U, 63U) == KIRA_KVC_ERR_ARGS);

    /* Unsigned overflow traps (n_sys_tokens + 64 wraps around uint32_t) */
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, UINT32_MAX, UINT32_MAX) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, UINT32_MAX - 10U, 100U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, UINT32_MAX - 63U, UINT32_MAX) == KIRA_KVC_ERR_ARGS);

    /* Exact headroom boundary: 65 + 64 = 129 > 128 rejected; 64 + 64 = 128 accepted */
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 65U, 128U) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 64U, 128U) == KIRA_KVC_OK);

    uint32_t pinned = 0U, limit = 0U;
    CHECK(kira_kvc_seq_get_pinned_prefix(ctx, s1, &pinned, &limit) == KIRA_KVC_OK);
    CHECK(pinned == 64U && limit == 128U);
    CHECK(kira_kvc_seq_get_pinned_prefix(NULL, s1, &pinned, &limit) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_get_pinned_prefix(ctx, s1, NULL, NULL) == KIRA_KVC_ERR_ARGS);
    CHECK(kira_kvc_seq_get_pinned_prefix(ctx, 9999U, &pinned, &limit) == KIRA_KVC_ERR_NOT_FOUND);

    /* Immutability: cannot re-pin, shrink, or overwrite pinned_prefix_tokens */
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 32U, 128U) == KIRA_KVC_ERR_STATE);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s1, 64U, 128U) == KIRA_KVC_ERR_STATE);
    CHECK(kira_kvc_seq_get_pinned_prefix(ctx, s1, &pinned, &limit) == KIRA_KVC_OK);
    CHECK(pinned == 64U && limit == 128U);

    /* Populate 80 tokens (64 pinned safety prefix + 16 user tokens) */
    int32_t toks[80];
    fill_seq_tokens(toks, 80U, 100);
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, toks, 80U) == KIRA_KVC_OK);

    /* Truncation below pinned_prefix_tokens MUST be rejected so [0, n_sys) is never dropped */
    CHECK(kira_kvc_seq_truncate(ctx, s1, 63U) == KIRA_KVC_ERR_STATE);
    CHECK(kira_kvc_seq_truncate(ctx, s1, 0U) == KIRA_KVC_ERR_STATE);
    uint32_t tc = 0U;
    CHECK(kira_kvc_seq_get_token_count(ctx, s1, &tc) == KIRA_KVC_OK && tc == 80U);

    /* Truncation down to exact pinned boundary (64) is allowed */
    CHECK(kira_kvc_seq_truncate(ctx, s1, 64U) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_token_count(ctx, s1, &tc) == KIRA_KVC_OK && tc == 64U);

    /* Appending up to n_ctx_limit (128) succeeds; exceeding n_ctx_limit fails cleanly */
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, toks, 64U) == KIRA_KVC_OK);
    int32_t extra = 999;
    CHECK(kira_kvc_seq_append_tokens(ctx, s1, &extra, 1U) == KIRA_KVC_ERR_LIMIT);
    CHECK(kira_kvc_seq_get_token_count(ctx, s1, &tc) == KIRA_KVC_OK && tc == 128U);

    /* Forked sequence inherits immutable safety prefix guard */
    uint32_t s_child = 0U;
    CHECK(kira_kvc_seq_fork(ctx, s1, &s_child) == KIRA_KVC_OK);
    pinned = 0U;
    limit = 0U;
    CHECK(kira_kvc_seq_get_pinned_prefix(ctx, s_child, &pinned, &limit) == KIRA_KVC_OK);
    CHECK(pinned == 64U && limit == 128U);
    CHECK(kira_kvc_seq_truncate(ctx, s_child, 32U) == KIRA_KVC_ERR_STATE);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s_child, 16U, 128U) == KIRA_KVC_ERR_STATE);

    /* High-end exact boundary without uint32_t overflow: (UINT32_MAX - 64) + 64 == UINT32_MAX */
    uint32_t s_hi = 0U;
    CHECK(kira_kvc_seq_create(ctx, &s_hi) == KIRA_KVC_OK);
    CHECK(kira_kvc_pin_safety_prefix(ctx, s_hi, UINT32_MAX - 64U, UINT32_MAX) == KIRA_KVC_OK);
    CHECK(kira_kvc_seq_get_pinned_prefix(ctx, s_hi, &pinned, &limit) == KIRA_KVC_OK);
    CHECK(pinned == UINT32_MAX - 64U && limit == UINT32_MAX);

    assert_pool_invariants(ctx);
    kira_kvc_destroy(ctx);
}

/* 11. RFC-W23-T4 D6: Radix Prefix 128-bit Hash & SEQ_PRIV/SEQ_QUAR Taint-Namespace Isolation */
static void test_radix_prefix_hash_and_taint_namespace_isolation(void) {
    const uint32_t toks_a[8] = {101U, 202U, 303U, 404U, 505U, 606U, 707U, 808U};
    const uint32_t toks_b[8] = {101U, 202U, 303U, 404U, 505U, 606U, 707U, 809U};
    const uint32_t toks_swapped[8] = {101U, 202U, 404U, 303U, 505U, 606U, 707U, 808U};

    /* Determinism within same namespace */
    uint64_t priv_lo1 = 0ULL, priv_hi1 = 0ULL;
    uint64_t priv_lo2 = 0ULL, priv_hi2 = 0ULL;
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, toks_a, 8U, &priv_lo1, &priv_hi1);
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, toks_a, 8U, &priv_lo2, &priv_hi2);
    CHECK(priv_lo1 == priv_lo2);
    CHECK(priv_hi1 == priv_hi2);
    CHECK(priv_lo1 != 0ULL || priv_hi1 != 0ULL);

    /* Namespace separation: identical tokens in SEQ_PRIV vs SEQ_QUAR produce distinct 128-bit hashes */
    uint64_t quar_lo = 0ULL, quar_hi = 0ULL;
    kira_kv_prefix_hash(KIRA_KV_NS_QUAR, toks_a, 8U, &quar_lo, &quar_hi);
    CHECK(priv_lo1 != quar_lo);
    CHECK(priv_hi1 != quar_hi);

    /* Token sensitivity & order sensitivity */
    uint64_t b_lo = 0ULL, b_hi = 0ULL;
    uint64_t sw_lo = 0ULL, sw_hi = 0ULL;
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, toks_b, 8U, &b_lo, &b_hi);
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, toks_swapped, 8U, &sw_lo, &sw_hi);
    CHECK(priv_lo1 != b_lo || priv_hi1 != b_hi);
    CHECK(priv_lo1 != sw_lo || priv_hi1 != sw_hi);

    /* Partial NULL output pointers are safe */
    uint64_t only_lo = 0ULL, only_hi = 0ULL;
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, toks_a, 8U, &only_lo, NULL);
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, toks_a, 8U, NULL, &only_hi);
    CHECK(only_lo == priv_lo1);
    CHECK(only_hi == priv_hi1);

    /* Populate SEQ_PRIV and SEQ_QUAR entries with identical tokens */
    kira_kv_prefix_entry_t priv_entry;
    memset(&priv_entry, 0, sizeof(priv_entry));
    priv_entry.taint_ns = KIRA_KV_NS_PRIV;
    priv_entry.len = 8U;
    memcpy(priv_entry.tokens, toks_a, sizeof(toks_a));
    kira_kv_prefix_hash(priv_entry.taint_ns, priv_entry.tokens, priv_entry.len,
                        &priv_entry.hash_lo, &priv_entry.hash_hi);

    kira_kv_prefix_entry_t quar_entry;
    memset(&quar_entry, 0, sizeof(quar_entry));
    quar_entry.taint_ns = KIRA_KV_NS_QUAR;
    quar_entry.len = 8U;
    memcpy(quar_entry.tokens, toks_a, sizeof(toks_a));
    kira_kv_prefix_hash(quar_entry.taint_ns, quar_entry.tokens, quar_entry.len,
                        &quar_entry.hash_lo, &quar_entry.hash_hi);

    /* Identical tokens match strictly within the same namespace */
    CHECK(kira_kv_prefix_match(&priv_entry, KIRA_KV_NS_PRIV, toks_a, 8U) == 1);
    CHECK(kira_kv_prefix_match(&quar_entry, KIRA_KV_NS_QUAR, toks_a, 8U) == 1);

    /* Cross-namespace match MUST fail (SEQ_QUAR can NEVER match SEQ_PRIV) */
    CHECK(kira_kv_prefix_match(&priv_entry, KIRA_KV_NS_QUAR, toks_a, 8U) == 0);
    CHECK(kira_kv_prefix_match(&quar_entry, KIRA_KV_NS_PRIV, toks_a, 8U) == 0);

    /* Even if hashes are forged to match the other namespace, taint_ns guard rejects it */
    kira_kv_prefix_entry_t forged_ns = quar_entry;
    forged_ns.hash_lo = priv_lo1;
    forged_ns.hash_hi = priv_hi1;
    CHECK(kira_kv_prefix_match(&forged_ns, KIRA_KV_NS_PRIV, toks_a, 8U) == 0);

    /* Simulated 128-bit hash collision with differing tokens MUST fail via exact memcmp */
    kira_kv_prefix_entry_t collided_entry = priv_entry;
    collided_entry.hash_lo = b_lo;
    collided_entry.hash_hi = b_hi;
    CHECK(kira_kv_prefix_match(&collided_entry, KIRA_KV_NS_PRIV, toks_b, 8U) == 0);

    /* Token diff & length diff fail */
    CHECK(kira_kv_prefix_match(&priv_entry, KIRA_KV_NS_PRIV, toks_b, 8U) == 0);
    CHECK(kira_kv_prefix_match(&priv_entry, KIRA_KV_NS_PRIV, toks_a, 7U) == 0);

    /* Corrupted single bit in hash_lo or hash_hi fails */
    kira_kv_prefix_entry_t bad_lo = priv_entry;
    bad_lo.hash_lo ^= 1ULL;
    CHECK(kira_kv_prefix_match(&bad_lo, KIRA_KV_NS_PRIV, toks_a, 8U) == 0);

    kira_kv_prefix_entry_t bad_hi = priv_entry;
    bad_hi.hash_hi ^= 1ULL;
    CHECK(kira_kv_prefix_match(&bad_hi, KIRA_KV_NS_PRIV, toks_a, 8U) == 0);

    /* Boundary conditions: NULL entry, NULL tokens with len > 0, len > KIRA_KV_PREFIX_MAX_TOKS */
    CHECK(kira_kv_prefix_match(NULL, KIRA_KV_NS_PRIV, toks_a, 8U) == 0);
    CHECK(kira_kv_prefix_match(&priv_entry, KIRA_KV_NS_PRIV, NULL, 8U) == 0);
    CHECK(kira_kv_prefix_match(&priv_entry, KIRA_KV_NS_PRIV, toks_a, KIRA_KV_PREFIX_MAX_TOKS + 1U) == 0);

    kira_kv_prefix_entry_t oversized = priv_entry;
    oversized.len = KIRA_KV_PREFIX_MAX_TOKS + 1U;
    CHECK(kira_kv_prefix_match(&oversized, KIRA_KV_NS_PRIV, toks_a, KIRA_KV_PREFIX_MAX_TOKS + 1U) == 0);

    /* Max-length (64 tokens) exact match and namespace isolation */
    uint32_t max_toks[KIRA_KV_PREFIX_MAX_TOKS];
    for (size_t i = 0U; i < KIRA_KV_PREFIX_MAX_TOKS; ++i) {
        max_toks[i] = (uint32_t)(10000U + i);
    }
    kira_kv_prefix_entry_t max_entry;
    memset(&max_entry, 0, sizeof(max_entry));
    max_entry.taint_ns = KIRA_KV_NS_PRIV;
    max_entry.len = KIRA_KV_PREFIX_MAX_TOKS;
    memcpy(max_entry.tokens, max_toks, sizeof(max_toks));
    kira_kv_prefix_hash(max_entry.taint_ns, max_entry.tokens, max_entry.len,
                        &max_entry.hash_lo, &max_entry.hash_hi);
    CHECK(kira_kv_prefix_match(&max_entry, KIRA_KV_NS_PRIV, max_toks, KIRA_KV_PREFIX_MAX_TOKS) == 1);
    CHECK(kira_kv_prefix_match(&max_entry, KIRA_KV_NS_QUAR, max_toks, KIRA_KV_PREFIX_MAX_TOKS) == 0);

    /* Empty prefix (len == 0) still enforces taint_ns isolation */
    kira_kv_prefix_entry_t empty_priv;
    memset(&empty_priv, 0, sizeof(empty_priv));
    empty_priv.taint_ns = KIRA_KV_NS_PRIV;
    empty_priv.len = 0U;
    kira_kv_prefix_hash(KIRA_KV_NS_PRIV, NULL, 0U, &empty_priv.hash_lo, &empty_priv.hash_hi);
    CHECK(kira_kv_prefix_match(&empty_priv, KIRA_KV_NS_PRIV, NULL, 0U) == 1);
    CHECK(kira_kv_prefix_match(&empty_priv, KIRA_KV_NS_QUAR, NULL, 0U) == 0);
}

/* 12. RFC-W26-T4 F5: Safety-Pinned Tool-Span KV Eviction */
static void test_safety_pinned_tool_span_eviction(void) {
    kira_kv_span_table_t tbl;
    kira_kvc_span_table_init(NULL, 128u); /* NULL safe no-op */
    kira_kvc_span_table_init(&tbl, 128u);
    CHECK(tbl.n_sys_pinned == 128u);
    CHECK(tbl.total_tokens == 0u);
    CHECK(tbl.span_count == 0u);

    /* Argument validation */
    uint32_t id = 0u;
    uint32_t freed = 99u;
    CHECK(kira_kvc_span_register(NULL, 0u, 16u, false, true, &id) == -EINVAL);
    CHECK(kira_kvc_span_register(&tbl, 0u, 0u, false, true, &id) == -EINVAL);
    CHECK(kira_kvc_evict_tool_span(NULL, 1u, &freed) == -EINVAL);
    CHECK(kira_kvc_evict_tool_span(&tbl, 0u, &freed) == -EINVAL);
    CHECK(kira_kvc_evict_tool_span(&tbl, 99u, &freed) == -ENOENT);

    /* [0, n_sys_pinned) system prefix is auto-pinned and immutable (-EPERM) */
    uint32_t sys_id = 0u;
    CHECK(kira_kvc_span_register(&tbl, 0u, 100u, false, true, &sys_id) == 0);
    CHECK(tbl.spans[0].pinned == true);
    CHECK(tbl.spans[0].active == true);
    CHECK(kira_kvc_evict_tool_span(&tbl, sys_id, &freed) == -EPERM);
    CHECK(freed == 0u);
    CHECK(tbl.spans[0].active == true);
    CHECK(tbl.total_tokens == 100u);

    /* Span intersecting [0, n_sys_pinned) boundary [100, 160) is also auto-pinned (-EPERM) */
    uint32_t overlap_id = 0u;
    CHECK(kira_kvc_span_register(&tbl, 100u, 60u, false, true, &overlap_id) == 0);
    CHECK(tbl.spans[1].pinned == true);
    CHECK(kira_kvc_evict_tool_span(&tbl, overlap_id, &freed) == -EPERM);
    CHECK(tbl.spans[1].active == true);

    /* Even if pinned bit were tampered to false, start_pos < n_sys_pinned still returns -EPERM */
    tbl.spans[1].pinned = false;
    CHECK(kira_kvc_evict_tool_span(&tbl, overlap_id, &freed) == -EPERM);
    tbl.spans[1].pinned = true;

    /* Explicitly pinned tool span outside [0, n_sys_pinned) -> -EPERM */
    uint32_t pinned_tool_id = 0u;
    CHECK(kira_kvc_span_register(&tbl, 160u, 40u, true, true, &pinned_tool_id) == 0);
    CHECK(kira_kvc_evict_tool_span(&tbl, pinned_tool_id, &freed) == -EPERM);
    CHECK(tbl.spans[2].active == true);

    /* Unpinned non-tool span -> -EPERM */
    uint32_t user_id = 0u;
    CHECK(kira_kvc_span_register(&tbl, 200u, 56u, false, false, &user_id) == 0);
    CHECK(kira_kvc_evict_tool_span(&tbl, user_id, &freed) == -EPERM);
    CHECK(tbl.spans[3].active == true);

    /* Unpinned tool-output spans followed by subsequent spans */
    uint32_t tool1_id = 0u, tail_user_id = 0u, tool2_id = 0u;
    CHECK(kira_kvc_span_register(&tbl, 256u, 192u, false, true, &tool1_id) == 0);
    CHECK(kira_kvc_span_register(&tbl, 448u, 64u, false, false, &tail_user_id) == 0);
    CHECK(kira_kvc_span_register(&tbl, 512u, 128u, false, true, &tool2_id) == 0);
    CHECK(tbl.total_tokens == 640u);
    CHECK(tbl.span_count == 7u);

    /* Evict tool1 (192 tokens): marks inactive, shifts subsequent spans left by 192, decrements total_tokens */
    freed = 0u;
    CHECK(kira_kvc_evict_tool_span(&tbl, tool1_id, &freed) == 0);
    CHECK(freed == 192u);
    CHECK(tbl.spans[4].active == false);
    CHECK(tbl.total_tokens == 448u);
    /* Earlier spans untouched */
    CHECK(tbl.spans[0].start_pos == 0u);
    CHECK(tbl.spans[1].start_pos == 100u);
    CHECK(tbl.spans[2].start_pos == 160u);
    CHECK(tbl.spans[3].start_pos == 200u);
    /* Subsequent spans shifted left cleanly by 192 */
    CHECK(tbl.spans[5].start_pos == 256u); /* 448 - 192 */
    CHECK(tbl.spans[6].start_pos == 320u); /* 512 - 192 */

    /* Double-eviction of inactive span returns -ENOENT */
    CHECK(kira_kvc_evict_tool_span(&tbl, tool1_id, &freed) == -ENOENT);
    CHECK(freed == 0u);

    /* Evict shifted tool2 (128 tokens) */
    CHECK(kira_kvc_evict_tool_span(&tbl, tool2_id, &freed) == 0);
    CHECK(freed == 128u);
    CHECK(tbl.spans[6].active == false);
    CHECK(tbl.total_tokens == 320u);
    CHECK(tbl.spans[5].start_pos == 256u);

    /* > 65536 (KIRA_KVC_MAX_EVICT_TOK) overflow & wraparound guards */
    kira_kv_span_table_t guard_tbl;
    kira_kvc_span_table_init(&guard_tbl, 64u);
    CHECK(kira_kvc_span_register(&guard_tbl, 0u, KIRA_KVC_MAX_EVICT_TOK + 1u, false, true, &id) == -ERANGE);
    CHECK(kira_kvc_span_register(&guard_tbl, KIRA_KVC_MAX_EVICT_TOK, 1u, false, true, &id) == -ERANGE);
    CHECK(kira_kvc_span_register(&guard_tbl, 65000u, 537u, false, true, &id) == -ERANGE);
    CHECK(kira_kvc_span_register(&guard_tbl, UINT32_MAX, 1u, false, true, &id) == -ERANGE);
    CHECK(guard_tbl.span_count == 0u);
    CHECK(guard_tbl.total_tokens == 0u);

    /* Exact 65536 token boundary is accepted */
    CHECK(kira_kvc_span_register(&guard_tbl, 0u, KIRA_KVC_MAX_EVICT_TOK, false, false, &id) == 0);
    CHECK(guard_tbl.total_tokens == KIRA_KVC_MAX_EVICT_TOK);
    CHECK(guard_tbl.spans[0].pinned == true);
    /* Adding 1 more token beyond 65536 is rejected */
    CHECK(kira_kvc_span_register(&guard_tbl, 64u, 1u, false, true, &id) == -ERANGE);

    /* Max spans capacity guard (KIRA_KVC_MAX_SPANS == 64u) */
    kira_kv_span_table_t cap_tbl;
    kira_kvc_span_table_init(&cap_tbl, 16u);
    for (uint32_t i = 0u; i < KIRA_KVC_MAX_SPANS; ++i) {
        CHECK(kira_kvc_span_register(&cap_tbl, i * 16u, 16u, false, true, &id) == 0);
    }
    CHECK(cap_tbl.span_count == KIRA_KVC_MAX_SPANS);
    CHECK(kira_kvc_span_register(&cap_tbl, KIRA_KVC_MAX_SPANS * 16u, 16u, false, true, &id) == -ENOSPC);
}

/* 13. RFC-W27-T4 G6: kira_kvguard selftest, slot mark/clear, and out-of-range rejection */
static void test_kvguard(void) {
    /* Selftest: mmap 4096B page, sentinel write, slot mark, teardown, munmap, epoch++ */
    CHECK(kira_kvguard_selftest() == 0);

    /* Init & NULL safety */
    kira_kvguard_init(NULL, 42U);
    kira_kvguard_t g;
    kira_kvguard_init(&g, 7U);
    CHECK(g.epoch == 7U);
    CHECK(g.active_slots == 0U);
    CHECK(g.used_madv_guard == false);
    for (uint32_t i = 0U; i < 128U; ++i) {
        CHECK(!kira_kvguard_is_slot_occupied(&g, i));
    }

    /* Slot mark & clear across byte boundaries (0, 7, 8, 63, 64, 127) */
    const uint32_t slots[] = {0U, 7U, 8U, 63U, 64U, 127U};
    for (size_t i = 0U; i < sizeof(slots) / sizeof(slots[0]); ++i) {
        CHECK(kira_kvguard_mark_slot(&g, slots[i], true) == 0);
        CHECK(kira_kvguard_is_slot_occupied(&g, slots[i]));
    }
    CHECK(g.active_slots == 6U);

    /* Idempotent mark does not double-increment active_slots */
    CHECK(kira_kvguard_mark_slot(&g, 0U, true) == 0);
    CHECK(kira_kvguard_mark_slot(&g, 127U, true) == 0);
    CHECK(g.active_slots == 6U);

    /* Clear individual slots & idempotent clear */
    CHECK(kira_kvguard_mark_slot(&g, 63U, false) == 0);
    CHECK(!kira_kvguard_is_slot_occupied(&g, 63U));
    CHECK(g.active_slots == 5U);
    CHECK(kira_kvguard_mark_slot(&g, 63U, false) == 0);
    CHECK(g.active_slots == 5U);

    /* Clear all remaining slots */
    for (size_t i = 0U; i < sizeof(slots) / sizeof(slots[0]); ++i) {
        CHECK(kira_kvguard_mark_slot(&g, slots[i], false) == 0);
        CHECK(!kira_kvguard_is_slot_occupied(&g, slots[i]));
    }
    CHECK(g.active_slots == 0U);

    /* Out-of-range slot rejection (>= 128) and NULL guard rejection */
    CHECK(kira_kvguard_mark_slot(&g, 128U, true) == -EINVAL);
    CHECK(kira_kvguard_mark_slot(&g, 128U, false) == -EINVAL);
    CHECK(kira_kvguard_mark_slot(&g, 255U, true) == -EINVAL);
    CHECK(kira_kvguard_mark_slot(&g, UINT32_MAX, true) == -EINVAL);
    CHECK(kira_kvguard_mark_slot(NULL, 0U, true) == -EINVAL);
    CHECK(!kira_kvguard_is_slot_occupied(&g, 128U));
    CHECK(!kira_kvguard_is_slot_occupied(&g, UINT32_MAX));
    CHECK(!kira_kvguard_is_slot_occupied(NULL, 0U));

    /* Teardown argument validation */
    uint8_t dummy = 0U;
    CHECK(kira_kvguard_teardown_page(NULL, 4096U, &g) == -EINVAL);
    CHECK(kira_kvguard_teardown_page(&dummy, 0U, &g) == -EINVAL);
    CHECK(kira_kvguard_teardown_page(&dummy, 4096U, NULL) == -EINVAL);
}

int main(void) {
    test_config_and_hashing();
    test_basic_lifecycle();
    test_prefix_sharing_and_chaining();
    test_copy_on_write();
    test_lru_eviction_and_oom();
    test_optional_modes();
    test_adversarial_bounds_overflow_and_nan();
    test_prefix_cache_immutability_seal_and_layout_validation();
    test_abort_zeroize_and_no_cross_session_leakage();
    test_safety_prefix_pinning_and_bounds();
    test_radix_prefix_hash_and_taint_namespace_isolation();
    test_safety_pinned_tool_span_eviction();
    test_kvguard();

    printf("PASS: test_kvcache (%d checks passed)\n", g_checks);
    return 0;
}
