#include "kira_worm_ratchet.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int kira_wr_verify_checkpoint(const kira_wr_checkpoint_t *ckpt,
                                     const uint8_t epoch_key[32]);

static void test_checkpoint_header_bitflip_regression(const kira_wr_checkpoint_t *ckpt,
                                                      const uint8_t epoch_key[32],
                                                      const uint8_t wrong_key[32]) {
    assert(kira_wr_verify_checkpoint(ckpt, epoch_key) == 0);
    assert(kira_wr_verify_checkpoint(ckpt, wrong_key) == -EACCES);
    assert(kira_wr_verify_checkpoint(NULL, epoch_key) == -EINVAL);
    assert(kira_wr_verify_checkpoint(ckpt, NULL) == -EINVAL);

    /* Flip every bit in epoch_id, first_seq, and last_seq */
    for (unsigned bit = 0; bit < 64U; ++bit) {
        uint64_t mask = (uint64_t)1U << bit;
        kira_wr_checkpoint_t bad;

        bad = *ckpt;
        bad.epoch_id ^= mask;
        assert(kira_wr_verify_checkpoint(&bad, epoch_key) == -EACCES);

        bad = *ckpt;
        bad.first_seq ^= mask;
        assert(kira_wr_verify_checkpoint(&bad, epoch_key) == -EACCES);

        bad = *ckpt;
        bad.last_seq ^= mask;
        assert(kira_wr_verify_checkpoint(&bad, epoch_key) == -EACCES);
    }

    /* Flip every bit in merkle_root and chain_mac */
    for (size_t i = 0; i < 32U; ++i) {
        for (unsigned bit = 0; bit < 8U; ++bit) {
            uint8_t mask = (uint8_t)(1U << bit);
            kira_wr_checkpoint_t bad;

            bad = *ckpt;
            bad.merkle_root[i] ^= mask;
            assert(kira_wr_verify_checkpoint(&bad, epoch_key) == -EACCES);

            bad = *ckpt;
            bad.chain_mac[i] ^= mask;
            assert(kira_wr_verify_checkpoint(&bad, epoch_key) == -EACCES);
        }
    }
}

static void seal_one_epoch(const uint8_t seed[32],
                           uint64_t r0_mono_ns,
                           uint16_t r0_flags,
                           const void *r0_msg,
                           size_t r0_len,
                           kira_wr_checkpoint_t *out_ckpt) {
    kira_wr_ctx_t *c = (kira_wr_ctx_t *)calloc(1, sizeof(*c));
    assert(c != NULL);
    kira_wr_init(c, seed);

    uint8_t exe[8] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    bool sealed = false;
    assert(kira_wr_append(c, 1000U, 42U, r0_mono_ns, r0_flags, exe,
                          r0_msg, r0_len, out_ckpt, &sealed) == 0);
    assert(!sealed);
    for (uint32_t i = 1U; i < KIRA_WR_EPOCH_SPAN; ++i) {
        assert(kira_wr_append(c, 1000U, 42U, 1000U + i, 0U, exe,
                              "pad", 3U, out_ckpt, &sealed) == 0);
    }
    assert(sealed);
    assert(kira_wr_verify_checkpoint(out_ckpt, seed) == 0);
    free(c);
}

static void test_leaf_canonical_fields_regression(const uint8_t seed[32]) {
    kira_wr_checkpoint_t base, diff_mono, diff_flags, diff_len;
    const uint8_t zero_byte[1] = { 0x00U };

    seal_one_epoch(seed, 500U, 0U, NULL, 0U, &base);
    seal_one_epoch(seed, 501U, 0U, NULL, 0U, &diff_mono);
    seal_one_epoch(seed, 500U, (uint16_t)(1U << 2), NULL, 0U, &diff_flags);
    seal_one_epoch(seed, 500U, 0U, zero_byte, 1U, &diff_len);

    assert(memcmp(base.merkle_root, diff_mono.merkle_root, 32) != 0);
    assert(memcmp(base.merkle_root, diff_flags.merkle_root, 32) != 0);
    assert(memcmp(base.merkle_root, diff_len.merkle_root, 32) != 0);
}

int main(void) {
    kira_wr_ctx_t *ctx = (kira_wr_ctx_t *)calloc(1, sizeof(*ctx));
    assert(ctx != NULL);

    uint8_t root_seed[32];
    for (size_t i = 0; i < 32; ++i) root_seed[i] = (uint8_t)(0x33U + i);
    kira_wr_init(ctx, root_seed);

    uint8_t exe[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    kira_wr_checkpoint_t ckpt, first_ckpt;
    bool sealed = false;
    bool have_first_ckpt = false;

    /* 1. Lane A security record + verify + tamper detection */
    assert(kira_wr_append(ctx, 0, 100, 1000, KIRA_WR_FLAG_SECURITY, exe,
                          "boot-sec-ok", 11, &ckpt, &sealed) == 0);
    assert(ctx->lane_a_count == 1);
    assert(!sealed);
    assert(kira_wr_verify_record(&ctx->lane_a[0], root_seed) == 0);
    kira_wr_record_t tampered = ctx->lane_a[0];
    tampered.payload[0] ^= 0x01U;
    assert(kira_wr_verify_record(&tampered, root_seed) == -EACCES);

    /* 2. Flood 100 records from UID 1001 into Lane B -> Lane A & UID 1002 intact */
    assert(kira_wr_append(ctx, 1002, 202, 2000, 0, exe,
                          "peer-ok", 7, &ckpt, &sealed) == 0);
    uint32_t b1002 = 1002U % KIRA_WR_UID_BUCKETS;
    uint32_t sealed_count = 0;
    for (uint32_t i = 0; i < 100; ++i) {
        sealed = false;
        assert(kira_wr_append(ctx, 1001, 201, 3000 + i, 0, exe,
                              "flood-msg", 9, &ckpt, &sealed) == 0);
        if (sealed) {
            if (!have_first_ckpt) {
                first_ckpt = ckpt;
                have_first_ckpt = true;
            }
            sealed_count++;
        }
    }
    assert(ctx->lane_a_count == 1);
    assert(memcmp(ctx->lane_a[0].payload, "boot-sec-ok", 11) == 0);
    assert(ctx->lane_b_counts[b1002] == 1);
    assert(memcmp(ctx->lane_b[b1002][0].payload, "peer-ok", 7) == 0);

    /* 3. Forward-secure ratchet triggered after >= 64 records */
    assert(sealed_count >= 1);
    assert(have_first_ckpt);
    assert(ctx->epoch_id >= 1);
    assert(memcmp(ctx->cur_key, root_seed, 32) != 0);

    /* 4. Checkpoint header bit-flip & leaf canonical serialization regressions */
    test_checkpoint_header_bitflip_regression(&first_ckpt, root_seed, ctx->cur_key);
    test_leaf_canonical_fields_regression(root_seed);

    /* 5. 64-entry (pid, starttime) LRU cache hit/miss & eviction */
    uint8_t got[8];
    for (uint32_t i = 0; i < 70; ++i) {
        uint8_t h[8] = { (uint8_t)i, 0xAA, 0xBB, 0xCC, 0, 0, 0, 0 };
        kira_wr_lru_put(ctx, 5000 + i, 9000 + i, h);
    }
    assert(kira_wr_lru_get(ctx, 5069, 9069, got));
    assert(got[0] == 69);
    assert(!kira_wr_lru_get(ctx, 5000, 9000, got)); /* evicted */

    /* 6. Selftest */
    assert(kira_wr_selftest() == 0);
    free(ctx);
    printf("PASS: test_worm_ratchet (all N54 + W29 P1 assertions passed)\n");
    return 0;
}
