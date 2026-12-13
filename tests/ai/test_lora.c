#include "kira_lora.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LORA_ASSERT(cond, msg)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s (line %d): %s\n", __FILE__, __LINE__,    \
                    (msg));                                                    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

/* Deterministic LCG PRNG for reproducible tests */
static uint32_t test_rng_state = 0x270C11A5u;

static float test_rand_uniform(float lo, float hi) {
    test_rng_state = test_rng_state * 1664525u + 1013904223u;
    float u = (float)((test_rng_state >> 8) & 0x00FFFFFFu) / 16777216.0f;
    return lo + u * (hi - lo);
}

/* Fill buffer with dyadic rationals (multiples of 1/16) for exact IEEE-754 tests */
static void fill_dyadic(float *buf, size_t n) {
    for (size_t i = 0u; i < n; ++i) {
        test_rng_state = test_rng_state * 1664525u + 1013904223u;
        int32_t q = (int32_t)((test_rng_state >> 24) & 0x1Fu) - 16; /* [-16, 15] */
        buf[i] = (float)q * 0.0625f;
    }
}

static void fill_random(float *buf, size_t n, float lo, float hi) {
    for (size_t i = 0u; i < n; ++i) {
        buf[i] = test_rand_uniform(lo, hi);
    }
}

static float max_abs_diff(const float *a, const float *b, size_t n) {
    float max_err = 0.0f;
    for (size_t i = 0u; i < n; ++i) {
        float err = fabsf(a[i] - b[i]);
        if (err > max_err) {
            max_err = err;
        }
    }
    return max_err;
}

/*
 * Test 1: Mathematical equivalence between merged-weight matvec
 *         (W + scale*B*A)x and runtime Wx + scale*B(Ax) within 1e-5f,
 *         plus exact unmerge round-trip restoring original W.
 */
static int test_equivalence_and_exact_unmerge(void) {
    const size_t out_dim = 64u;
    const size_t in_dim  = 96u;
    const size_t r       = 8u;
    const float  alpha   = 16.0f;
    const float  strength = 0.75f; /* scale = 0.75 * 16 / 8 = 1.5 */

    float *W_orig = (float *)malloc(out_dim * in_dim * sizeof(float));
    float *W_work = (float *)malloc(out_dim * in_dim * sizeof(float));
    float *x      = (float *)malloc(in_dim * sizeof(float));
    float *y_rt   = (float *)malloc(out_dim * sizeof(float));
    float *y_mrg  = (float *)malloc(out_dim * sizeof(float));
    LORA_ASSERT(W_orig && W_work && x && y_rt && y_mrg, "malloc failed");

    /* Part A: Exact dyadic weights -> bit-exact unmerge round-trip (err == 0) */
    fill_dyadic(W_orig, out_dim * in_dim);
    memcpy(W_work, W_orig, out_dim * in_dim * sizeof(float));
    fill_random(x, in_dim, -1.0f, 1.0f);

    kira_lora_adapter_t ad;
    LORA_ASSERT(kira_lora_adapter_init(&ad, "kira-code-r8", r, alpha,
                                       in_dim, out_dim) == KIRA_LORA_OK,
                "adapter_init failed");
    LORA_ASSERT(kira_lora_set_strength(&ad, strength) == KIRA_LORA_OK,
                "set_strength failed");
    LORA_ASSERT(fabsf(kira_lora_effective_scale(&ad) - 1.5f) < 1e-7f,
                "effective_scale mismatch");

    fill_dyadic(ad.A, r * in_dim);
    fill_dyadic(ad.B, out_dim * r);

    /* Runtime path: y_rt = Wx + scale * B(Ax) without touching W_orig */
    LORA_ASSERT(kira_lora_matvec_f32(W_orig, out_dim, in_dim, x, y_rt) == KIRA_LORA_OK,
                "base matvec failed");
    LORA_ASSERT(kira_lora_forward_add(&ad, x, y_rt) == KIRA_LORA_OK,
                "forward_add failed");

    /* Merged path: W_work += scale * (B @ A), y_mrg = W_work @ x */
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, +1) == KIRA_LORA_OK,
                "merge +1 failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_work, out_dim, in_dim, x, y_mrg) == KIRA_LORA_OK,
                "merged matvec failed");

    float fwd_err = max_abs_diff(y_rt, y_mrg, out_dim);
    LORA_ASSERT(fwd_err < 1e-5f,
                "merged vs runtime forward equivalence exceeded 1e-5f");

    /* Unmerge path: W_work -= scale * (B @ A) must restore W_orig */
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, -1) == KIRA_LORA_OK,
                "unmerge -1 failed");
    float exact_unmerge_err = max_abs_diff(W_work, W_orig, out_dim * in_dim);
    LORA_ASSERT(exact_unmerge_err == 0.0f,
                "exact dyadic unmerge did not restore original W");

    /* Part B: General continuous floats -> equivalence < 1e-5f and tight unmerge */
    fill_random(W_orig, out_dim * in_dim, -0.5f, 0.5f);
    memcpy(W_work, W_orig, out_dim * in_dim * sizeof(float));
    fill_random(ad.A, r * in_dim, -0.25f, 0.25f);
    fill_random(ad.B, out_dim * r, -0.25f, 0.25f);
    LORA_ASSERT(kira_lora_set_strength(&ad, 1.25f) == KIRA_LORA_OK,
                "set_strength 1.25 failed");

    LORA_ASSERT(kira_lora_matvec_f32(W_orig, out_dim, in_dim, x, y_rt) == KIRA_LORA_OK,
                "base matvec continuous failed");
    LORA_ASSERT(kira_lora_forward_add(&ad, x, y_rt) == KIRA_LORA_OK,
                "forward_add continuous failed");

    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, +1) == KIRA_LORA_OK,
                "merge continuous failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_work, out_dim, in_dim, x, y_mrg) == KIRA_LORA_OK,
                "merged matvec continuous failed");

    float cont_fwd_err = max_abs_diff(y_rt, y_mrg, out_dim);
    LORA_ASSERT(cont_fwd_err < 1e-5f,
                "continuous merged vs runtime equivalence exceeded 1e-5f");

    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, -1) == KIRA_LORA_OK,
                "unmerge continuous failed");
    float cont_unmerge_err = max_abs_diff(W_work, W_orig, out_dim * in_dim);
    LORA_ASSERT(cont_unmerge_err < 1e-6f,
                "continuous unmerge round-trip exceeded 1e-6f");

    kira_lora_adapter_free(&ad);
    free(W_orig);
    free(W_work);
    free(x);
    free(y_rt);
    free(y_mrg);
    return 0;
}

/*
 * Test 2: Runtime Hot-Swapper (both merged hot-swap and zero-copy active swap)
 *         plus multi-adapter composition.
 */
static int test_hotswap_and_multi_adapter(void) {
    const size_t out_dim = 32u;
    const size_t in_dim  = 48u;

    float W_orig[32u * 48u];
    float W_live[32u * 48u];
    float x[48u];
    float y_mrg[32u];
    float y_rt[32u];

    fill_dyadic(W_orig, out_dim * in_dim);
    memcpy(W_live, W_orig, sizeof(W_orig));
    fill_random(x, in_dim, -1.0f, 1.0f);

    kira_lora_adapter_t ad_coder, ad_math;
    LORA_ASSERT(kira_lora_adapter_init(&ad_coder, "coder-v2", 4u, 8.0f,
                                       in_dim, out_dim) == KIRA_LORA_OK,
                "init ad_coder failed");
    LORA_ASSERT(kira_lora_adapter_init(&ad_math, "math-v2", 6u, 12.0f,
                                       in_dim, out_dim) == KIRA_LORA_OK,
                "init ad_math failed");
    fill_dyadic(ad_coder.A, ad_coder.r * in_dim);
    fill_dyadic(ad_coder.B, out_dim * ad_coder.r);
    fill_dyadic(ad_math.A, ad_math.r * in_dim);
    fill_dyadic(ad_math.B, out_dim * ad_math.r);

    kira_lora_bank_t bank;
    LORA_ASSERT(kira_lora_bank_init(&bank, out_dim, in_dim) == KIRA_LORA_OK,
                "bank_init failed");
    LORA_ASSERT(kira_lora_bank_register(&bank, &ad_coder) == KIRA_LORA_OK,
                "register ad_coder failed");
    LORA_ASSERT(kira_lora_bank_register(&bank, &ad_math) == KIRA_LORA_OK,
                "register ad_math failed");
    LORA_ASSERT(kira_lora_bank_register(&bank, &ad_math) == KIRA_LORA_ERR_EXISTS,
                "duplicate register should fail");
    LORA_ASSERT(kira_lora_bank_find(&bank, "coder-v2") == &ad_coder,
                "bank_find failed");

    /* Swap 1: merge coder-v2 into W_live, compare against zero-copy active coder-v2 */
    LORA_ASSERT(kira_lora_hotswap_merged(&bank, W_live, "coder-v2") == KIRA_LORA_OK,
                "hotswap_merged coder-v2 failed");
    LORA_ASSERT(kira_lora_hotswap_active(&bank, "coder-v2") == KIRA_LORA_OK,
                "hotswap_active coder-v2 failed");

    LORA_ASSERT(kira_lora_matvec_f32(W_live, out_dim, in_dim, x, y_mrg) == KIRA_LORA_OK,
                "matvec coder merged failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_orig, out_dim, in_dim, x, y_rt) == KIRA_LORA_OK,
                "matvec coder base failed");
    LORA_ASSERT(kira_lora_bank_forward_add(&bank, x, y_rt) == KIRA_LORA_OK,
                "bank_forward_add coder failed");
    LORA_ASSERT(max_abs_diff(y_mrg, y_rt, out_dim) < 1e-5f,
                "coder merged vs active hotswap mismatch");

    /* Swap 2: hot-swap directly from coder-v2 -> math-v2 */
    LORA_ASSERT(kira_lora_hotswap_merged(&bank, W_live, "math-v2") == KIRA_LORA_OK,
                "hotswap_merged math-v2 failed");
    LORA_ASSERT(kira_lora_hotswap_active(&bank, "math-v2") == KIRA_LORA_OK,
                "hotswap_active math-v2 failed");

    LORA_ASSERT(kira_lora_matvec_f32(W_live, out_dim, in_dim, x, y_mrg) == KIRA_LORA_OK,
                "matvec math merged failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_orig, out_dim, in_dim, x, y_rt) == KIRA_LORA_OK,
                "matvec math base failed");
    LORA_ASSERT(kira_lora_bank_forward_add(&bank, x, y_rt) == KIRA_LORA_OK,
                "bank_forward_add math failed");
    LORA_ASSERT(max_abs_diff(y_mrg, y_rt, out_dim) < 1e-5f,
                "math merged vs active hotswap mismatch");

    /* Swap 3: hot-swap to NULL -> restores exact base weights W_orig */
    LORA_ASSERT(kira_lora_hotswap_merged(&bank, W_live, NULL) == KIRA_LORA_OK,
                "hotswap_merged NULL failed");
    LORA_ASSERT(max_abs_diff(W_live, W_orig, out_dim * in_dim) == 0.0f,
                "hotswap to NULL did not restore exact base weights");

    /* Multi-adapter composition: merge both vs kira_lora_forward_multi_add */
    const kira_lora_adapter_t *pair[2] = { &ad_coder, &ad_math };
    LORA_ASSERT(kira_lora_merge_weights(W_live, &ad_coder, +1) == KIRA_LORA_OK,
                "merge coder failed");
    LORA_ASSERT(kira_lora_merge_weights(W_live, &ad_math, +1) == KIRA_LORA_OK,
                "merge math failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_live, out_dim, in_dim, x, y_mrg) == KIRA_LORA_OK,
                "matvec multi merged failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_orig, out_dim, in_dim, x, y_rt) == KIRA_LORA_OK,
                "matvec multi base failed");
    LORA_ASSERT(kira_lora_forward_multi_add(pair, 2u, x, y_rt) == KIRA_LORA_OK,
                "forward_multi_add failed");
    LORA_ASSERT(max_abs_diff(y_mrg, y_rt, out_dim) < 1e-5f,
                "multi-adapter merged vs runtime mismatch");

    kira_lora_adapter_free(&ad_coder);
    kira_lora_adapter_free(&ad_math);
    return 0;
}

/*
 * Test 3: Large rank (> 256 heap scratch path), strength=0 no-op,
 *         caller-bound buffers, and error-handling validation.
 */
static int test_edge_cases_and_errors(void) {
    const size_t out_dim = 16u;
    const size_t in_dim  = 24u;
    const size_t big_r   = 300u; /* > KIRA_LORA_STACK_RANK_LIMIT (256) */

    float W_orig[16u * 24u];
    float W_work[16u * 24u];
    float x[24u];
    float y_rt[16u];
    float y_mrg[16u];

    fill_random(W_orig, out_dim * in_dim, -0.5f, 0.5f);
    memcpy(W_work, W_orig, sizeof(W_orig));
    fill_random(x, in_dim, -1.0f, 1.0f);

    float *A_buf = (float *)malloc(big_r * in_dim * sizeof(float));
    float *B_buf = (float *)malloc(out_dim * big_r * sizeof(float));
    LORA_ASSERT(A_buf && B_buf, "malloc A_buf/B_buf failed");
    fill_random(A_buf, big_r * in_dim, -0.05f, 0.05f);
    fill_random(B_buf, out_dim * big_r, -0.05f, 0.05f);

    kira_lora_adapter_t ad;
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "big-rank", big_r, 300.0f,
                                       in_dim, out_dim, A_buf, B_buf, 0.5f) == KIRA_LORA_OK,
                "adapter_bind failed");

    /* Equivalence on heap-fallback path */
    LORA_ASSERT(kira_lora_matvec_f32(W_orig, out_dim, in_dim, x, y_rt) == KIRA_LORA_OK,
                "base matvec big_r failed");
    LORA_ASSERT(kira_lora_forward_add(&ad, x, y_rt) == KIRA_LORA_OK,
                "forward_add big_r failed");
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, +1) == KIRA_LORA_OK,
                "merge big_r failed");
    LORA_ASSERT(kira_lora_matvec_f32(W_work, out_dim, in_dim, x, y_mrg) == KIRA_LORA_OK,
                "merged matvec big_r failed");
    LORA_ASSERT(max_abs_diff(y_rt, y_mrg, out_dim) < 1e-5f,
                "big_r equivalence exceeded 1e-5f");

    /* Unmerge */
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, -1) == KIRA_LORA_OK,
                "unmerge big_r failed");
    LORA_ASSERT(max_abs_diff(W_work, W_orig, out_dim * in_dim) < 1e-6f,
                "big_r unmerge exceeded 1e-6f");

    /* strength == 0.0f must be an exact no-op */
    LORA_ASSERT(kira_lora_set_strength(&ad, 0.0f) == KIRA_LORA_OK,
                "set_strength 0 failed");
    memcpy(W_work, W_orig, sizeof(W_orig));
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, +1) == KIRA_LORA_OK,
                "zero-strength merge failed");
    LORA_ASSERT(max_abs_diff(W_work, W_orig, out_dim * in_dim) == 0.0f,
                "zero-strength merge modified W");

    /* Invalid argument checks */
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, 0) == KIRA_LORA_ERR_ARGS,
                "sign=0 should fail");
    LORA_ASSERT(kira_lora_merge_weights(W_work, &ad, 2) == KIRA_LORA_ERR_ARGS,
                "sign=2 should fail");
    LORA_ASSERT(kira_lora_merge_weights(NULL, &ad, +1) == KIRA_LORA_ERR_ARGS,
                "NULL W should fail");
    LORA_ASSERT(kira_lora_forward_add(&ad, NULL, y_rt) == KIRA_LORA_ERR_ARGS,
                "NULL x should fail");
    LORA_ASSERT(kira_lora_forward_add(&ad, x, NULL) == KIRA_LORA_ERR_ARGS,
                "NULL y_out should fail");

    kira_lora_bank_t bank;
    LORA_ASSERT(kira_lora_bank_init(&bank, out_dim, in_dim) == KIRA_LORA_OK,
                "bank_init failed");
    LORA_ASSERT(kira_lora_hotswap_merged(&bank, W_work, "missing") == KIRA_LORA_ERR_NOT_FOUND,
                "missing adapter hotswap should fail");

    /* owns_memory == false: free() must not free caller's A_buf/B_buf */
    kira_lora_adapter_free(&ad);
    free(A_buf);
    free(B_buf);
    return 0;
}

/*
 * Test 4: Adversarial hardening regressions:
 *   - rank == 0 rejection (no division by zero in alpha / rank)
 *   - zero dimension rejection
 *   - NaN / Inf alpha, strength, weights (A, B, W), and inputs (x, y_out)
 *   - integer overflow in matrix dimension products (in_dim * rank,
 *     out_dim * rank, out_dim * in_dim, and byte-size products)
 */
static int test_adversarial_rank_zero_nan_overflow(void) {
    float A_small[8u] = { 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f };
    float B_small[8u] = { 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f };
    float W_small[16u];
    float W_snap[16u];
    float x_small[4u] = { 0.5f, -0.5f, 1.0f, -1.0f };
    float y_small[4u] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float y_snap[4u]  = { 1.0f, 2.0f, 3.0f, 4.0f };

    for (size_t i = 0u; i < 16u; ++i) {
        W_small[i] = (float)(i + 1u) * 0.25f;
        W_snap[i]  = W_small[i];
    }

    kira_lora_adapter_t ad;
    kira_lora_bank_t bank;

    /* 1. rank == 0 and zero dimensions */
    LORA_ASSERT(kira_lora_adapter_init(&ad, "r0", 0u, 16.0f, 4u, 4u) == KIRA_LORA_ERR_ARGS,
                "adapter_init rank==0 must fail");
    LORA_ASSERT(kira_lora_adapter_init(&ad, "in0", 2u, 16.0f, 0u, 4u) == KIRA_LORA_ERR_ARGS,
                "adapter_init in_dim==0 must fail");
    LORA_ASSERT(kira_lora_adapter_init(&ad, "out0", 2u, 16.0f, 4u, 0u) == KIRA_LORA_ERR_ARGS,
                "adapter_init out_dim==0 must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "r0", 0u, 16.0f, 4u, 4u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_ERR_ARGS,
                "adapter_bind rank==0 must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "in0", 2u, 16.0f, 0u, 4u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_ERR_ARGS,
                "adapter_bind in_dim==0 must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "out0", 2u, 16.0f, 4u, 0u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_ERR_ARGS,
                "adapter_bind out_dim==0 must fail");
    LORA_ASSERT(kira_lora_matvec_f32(W_small, 0u, 4u, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "matvec out_dim==0 must fail");
    LORA_ASSERT(kira_lora_matvec_f32(W_small, 4u, 0u, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "matvec in_dim==0 must fail");
    LORA_ASSERT(kira_lora_bank_init(&bank, 0u, 4u) == KIRA_LORA_ERR_ARGS,
                "bank_init out_dim==0 must fail");
    LORA_ASSERT(kira_lora_bank_init(&bank, 4u, 0u) == KIRA_LORA_ERR_ARGS,
                "bank_init in_dim==0 must fail");

    /* Manually corrupted rank==0 descriptor must never divide by zero */
    memset(&ad, 0, sizeof(ad));
    memcpy(ad.name, "corrupt-r0", 11u);
    ad.r = 0u;
    ad.alpha = 8.0f;
    ad.in_dim = 4u;
    ad.out_dim = 4u;
    ad.A = A_small;
    ad.B = B_small;
    ad.strength = 1.0f;
    LORA_ASSERT(kira_lora_effective_scale(&ad) == 0.0f,
                "effective_scale with rank==0 must return 0.0f");
    LORA_ASSERT(kira_lora_merge_weights(W_small, &ad, +1) == KIRA_LORA_ERR_ARGS,
                "merge_weights with rank==0 must fail");
    LORA_ASSERT(kira_lora_forward_add(&ad, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "forward_add with rank==0 must fail");

    /* 2. NaN / Inf alpha, strength, weights, and inputs */
    const float nan_val = (float)NAN;
    const float inf_val = (float)INFINITY;
    const float ninf_val = -(float)INFINITY;

    LORA_ASSERT(kira_lora_adapter_init(&ad, "nan-a", 2u, nan_val, 4u, 4u) == KIRA_LORA_ERR_ARGS,
                "adapter_init NaN alpha must fail");
    LORA_ASSERT(kira_lora_adapter_init(&ad, "inf-a", 2u, inf_val, 4u, 4u) == KIRA_LORA_ERR_ARGS,
                "adapter_init +Inf alpha must fail");
    LORA_ASSERT(kira_lora_adapter_init(&ad, "ninf-a", 2u, ninf_val, 4u, 4u) == KIRA_LORA_ERR_ARGS,
                "adapter_init -Inf alpha must fail");

    LORA_ASSERT(kira_lora_adapter_bind(&ad, "nan-a", 2u, nan_val, 4u, 4u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_ERR_ARGS,
                "adapter_bind NaN alpha must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "nan-s", 2u, 4.0f, 4u, 4u,
                                       A_small, B_small, nan_val) == KIRA_LORA_ERR_ARGS,
                "adapter_bind NaN strength must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "inf-s", 2u, 4.0f, 4u, 4u,
                                       A_small, B_small, inf_val) == KIRA_LORA_ERR_ARGS,
                "adapter_bind +Inf strength must fail");

    /* NaN / Inf in A or B rejected at bind time */
    A_small[3] = nan_val;
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "nan-A", 2u, 4.0f, 4u, 4u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_ERR_ARGS,
                "adapter_bind NaN in A must fail");
    A_small[3] = 4.0f;

    B_small[5] = inf_val;
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "inf-B", 2u, 4.0f, 4u, 4u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_ERR_ARGS,
                "adapter_bind +Inf in B must fail");
    B_small[5] = 6.0f;

    /* Valid bind, then mutate weights / inputs to NaN/Inf -> rejected atomically */
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "valid-ad", 2u, 4.0f, 4u, 4u,
                                       A_small, B_small, 1.0f) == KIRA_LORA_OK,
                "valid adapter_bind failed");
    LORA_ASSERT(kira_lora_set_strength(&ad, nan_val) == KIRA_LORA_ERR_ARGS,
                "set_strength NaN must fail");
    LORA_ASSERT(kira_lora_set_strength(&ad, ninf_val) == KIRA_LORA_ERR_ARGS,
                "set_strength -Inf must fail");

    /* Mutate A to NaN after bind; even with strength=0, merge/forward must reject */
    A_small[0] = nan_val;
    LORA_ASSERT(kira_lora_merge_weights(W_small, &ad, +1) == KIRA_LORA_ERR_ARGS,
                "merge_weights with NaN in A must fail");
    LORA_ASSERT(max_abs_diff(W_small, W_snap, 16u) == 0.0f,
                "failed NaN-A merge must not mutate W");
    LORA_ASSERT(kira_lora_forward_add(&ad, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "forward_add with NaN in A must fail");
    LORA_ASSERT(max_abs_diff(y_small, y_snap, 4u) == 0.0f,
                "failed NaN-A forward_add must not mutate y_out");

    LORA_ASSERT(kira_lora_set_strength(&ad, 0.0f) == KIRA_LORA_OK,
                "set_strength 0 failed");
    LORA_ASSERT(kira_lora_merge_weights(W_small, &ad, +1) == KIRA_LORA_ERR_ARGS,
                "zero-strength merge_weights with NaN in A must fail");
    LORA_ASSERT(kira_lora_forward_add(&ad, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "zero-strength forward_add with NaN in A must fail");
    LORA_ASSERT(kira_lora_set_strength(&ad, 1.0f) == KIRA_LORA_OK,
                "restore strength 1 failed");
    A_small[0] = 1.0f;

    /* NaN in W rejected by merge_weights and matvec_f32 */
    W_small[7] = nan_val;
    LORA_ASSERT(kira_lora_merge_weights(W_small, &ad, +1) == KIRA_LORA_ERR_ARGS,
                "merge_weights with NaN in W must fail");
    LORA_ASSERT(kira_lora_matvec_f32(W_small, 4u, 4u, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "matvec_f32 with NaN in W must fail");
    W_small[7] = W_snap[7];

    /* NaN / Inf in x or y_out rejected */
    x_small[2] = inf_val;
    LORA_ASSERT(kira_lora_forward_add(&ad, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "forward_add with Inf in x must fail");
    LORA_ASSERT(kira_lora_matvec_f32(W_small, 4u, 4u, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "matvec_f32 with Inf in x must fail");
    x_small[2] = 1.0f;

    y_small[1] = nan_val;
    LORA_ASSERT(kira_lora_forward_add(&ad, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "forward_add with NaN in y_out must fail");
    y_small[1] = y_snap[1];

    /* Multi-adapter atomic rejection: second adapter poisoned leaves y_out intact */
    float A_bad[8u] = { 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f };
    float B_bad[8u] = { 1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f };
    kira_lora_adapter_t ad_bad;
    LORA_ASSERT(kira_lora_adapter_bind(&ad_bad, "bad-ad", 2u, 4.0f, 4u, 4u,
                                       A_bad, B_bad, 1.0f) == KIRA_LORA_OK,
                "bind ad_bad failed");
    B_bad[7] = nan_val;
    const kira_lora_adapter_t *multi[2] = { &ad, &ad_bad };
    LORA_ASSERT(kira_lora_forward_multi_add(multi, 2u, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "forward_multi_add with NaN in second adapter must fail");
    LORA_ASSERT(max_abs_diff(y_small, y_snap, 4u) == 0.0f,
                "failed forward_multi_add must not partially mutate y_out");

    LORA_ASSERT(kira_lora_bank_init(&bank, 4u, 4u) == KIRA_LORA_OK,
                "bank_init 4x4 failed");
    LORA_ASSERT(kira_lora_bank_register(&bank, &ad_bad) == KIRA_LORA_ERR_ARGS,
                "bank_register with NaN in B must fail");

    /* 3. Integer overflow in matrix dimension products */
    const size_t half_max_plus_1 = (SIZE_MAX / 2u) + 1u;
    const size_t f32_half_plus_1 = ((SIZE_MAX / sizeof(float)) / 2u) + 1u;

    /* in_dim * rank overflow */
    LORA_ASSERT(kira_lora_adapter_init(&ad, "ovf-ir", half_max_plus_1, 4.0f,
                                       2u, 1u) == KIRA_LORA_ERR_DIM,
                "adapter_init in_dim*rank overflow must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "ovf-ir", half_max_plus_1, 4.0f,
                                       2u, 1u, A_small, B_small, 1.0f) == KIRA_LORA_ERR_DIM,
                "adapter_bind in_dim*rank overflow must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "ovf-ir-f32", f32_half_plus_1, 4.0f,
                                       2u, 1u, A_small, B_small, 1.0f) == KIRA_LORA_ERR_DIM,
                "adapter_bind in_dim*rank*sizeof(float) overflow must fail");

    /* out_dim * rank overflow */
    LORA_ASSERT(kira_lora_adapter_init(&ad, "ovf-or", half_max_plus_1, 4.0f,
                                       1u, 2u) == KIRA_LORA_ERR_DIM,
                "adapter_init out_dim*rank overflow must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "ovf-or", half_max_plus_1, 4.0f,
                                       1u, 2u, A_small, B_small, 1.0f) == KIRA_LORA_ERR_DIM,
                "adapter_bind out_dim*rank overflow must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "ovf-or-f32", f32_half_plus_1, 4.0f,
                                       1u, 2u, A_small, B_small, 1.0f) == KIRA_LORA_ERR_DIM,
                "adapter_bind out_dim*rank*sizeof(float) overflow must fail");

    /* out_dim * in_dim overflow */
    LORA_ASSERT(kira_lora_adapter_init(&ad, "ovf-io", 1u, 4.0f,
                                       half_max_plus_1, 2u) == KIRA_LORA_ERR_DIM,
                "adapter_init out_dim*in_dim overflow must fail");
    LORA_ASSERT(kira_lora_adapter_bind(&ad, "ovf-io", 1u, 4.0f,
                                       half_max_plus_1, 2u, A_small, B_small, 1.0f) == KIRA_LORA_ERR_DIM,
                "adapter_bind out_dim*in_dim overflow must fail");
    LORA_ASSERT(kira_lora_matvec_f32(W_small, half_max_plus_1, 2u,
                                     x_small, y_small) == KIRA_LORA_ERR_DIM,
                "matvec_f32 out_dim*in_dim overflow must fail");
    LORA_ASSERT(kira_lora_bank_init(&bank, half_max_plus_1, 2u) == KIRA_LORA_ERR_DIM,
                "bank_init out_dim*in_dim overflow must fail");

    /* Manually crafted overflow descriptor passed directly to merge / forward */
    memset(&ad, 0, sizeof(ad));
    memcpy(ad.name, "corrupt-ovf", 12u);
    ad.r = half_max_plus_1;
    ad.alpha = 4.0f;
    ad.in_dim = 2u;
    ad.out_dim = 2u;
    ad.A = A_small;
    ad.B = B_small;
    ad.strength = 1.0f;
    LORA_ASSERT(kira_lora_merge_weights(W_small, &ad, +1) == KIRA_LORA_ERR_ARGS,
                "merge_weights with overflowed dims must fail");
    LORA_ASSERT(kira_lora_forward_add(&ad, x_small, y_small) == KIRA_LORA_ERR_ARGS,
                "forward_add with overflowed dims must fail");

    return 0;
}

int main(void) {
    if (test_equivalence_and_exact_unmerge() != 0) {
        return 1;
    }
    if (test_hotswap_and_multi_adapter() != 0) {
        return 1;
    }
    if (test_edge_cases_and_errors() != 0) {
        return 1;
    }
    if (test_adversarial_rank_zero_nan_overflow() != 0) {
        return 1;
    }

    printf("PASS: test_lora (equivalence <1e-5f, exact unmerge round-trip, "
           "merged & zero-copy hotswap, multi-adapter, big-rank, error checks, "
           "rank-zero/NaN/Inf/overflow hardening)\n");
    return 0;
}
