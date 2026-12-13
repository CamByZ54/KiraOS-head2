/*
 * KiraOS v0.1.0-alpha Offline KiraAI Vector Embedding & Cosine Top-K Search Engine
 * Self-Contained Test Suite (pure C11, zero -lm).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_vec.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static void check_near(const char *label, float actual, float expected, float tol) {
    g_tests_run++;
    float diff = kira_vec_fabsf(actual - expected);
    if (!(diff <= tol)) {
        g_tests_failed++;
        fprintf(stderr,
                "[FAIL] %s: expected=%.6f actual=%.6f diff=%.6e tol=%.6e\n",
                label, (double)expected, (double)actual, (double)diff, (double)tol);
    } else {
        printf("[PASS] %s (actual=%.6f, err=%.2e)\n",
               label, (double)actual, (double)diff);
    }
}

/* 1. Self-contained Newton sqrtf & fabsf */
static void test_math_primitives(void) {
    check_near("fabsf(-3.25)", kira_vec_fabsf(-3.25f), 3.25f, 1e-6f);
    check_near("fabsf(0.0)", kira_vec_fabsf(0.0f), 0.0f, 1e-7f);

    check_near("sqrtf(0.0)", kira_vec_sqrtf(0.0f), 0.0f, 1e-7f);
    check_near("sqrtf(-9.0) clamped", kira_vec_sqrtf(-9.0f), 0.0f, 1e-7f);
    check_near("sqrtf(1.0)", kira_vec_sqrtf(1.0f), 1.0f, 1e-6f);
    check_near("sqrtf(2.0)", kira_vec_sqrtf(2.0f), 1.41421356f, 1e-6f);
    check_near("sqrtf(144.0)", kira_vec_sqrtf(144.0f), 12.0f, 1e-5f);
    check_near("sqrtf(1e-12)", kira_vec_sqrtf(1e-12f), 1e-6f, 1e-9f);
    check_near("sqrtf(1e12)", kira_vec_sqrtf(1e12f), 1e6f, 1e-1f);
}

/* 2. Dot product, L2 norm, normalize & cosine similarity */
static void test_vector_primitives(void) {
    const float a[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float b[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    const float c[4] = {-2.0f, 0.0f, 0.0f, 0.0f};
    const float d[4] = {3.0f, 4.0f, 0.0f, 0.0f};
    const float z[4] = {0.0f, 0.0f, 0.0f, 0.0f};

    check_near("dot(d, d)", kira_vec_dot(d, d, 4U), 25.0f, 1e-5f);
    check_near("l2_norm(3,4,0,0)", kira_vec_l2_norm(d, 4U), 5.0f, 1e-6f);
    check_near("l2_norm(zero)", kira_vec_l2_norm(z, 4U), 0.0f, 1e-7f);

    check_near("cosine(a, a) == 1.0", kira_vec_cosine_similarity(a, a, 4U), 1.0f, 1e-6f);
    check_near("cosine(a, b) == 0.0 (orthogonal)", kira_vec_cosine_similarity(a, b, 4U), 0.0f, 1e-6f);
    check_near("cosine(a, c) == -1.0 (opposite)", kira_vec_cosine_similarity(a, c, 4U), -1.0f, 1e-6f);
    check_near("cosine(a, d) == 0.6", kira_vec_cosine_similarity(a, d, 4U), 0.6f, 1e-6f);
    check_near("cosine(a, zero) == 0.0", kira_vec_cosine_similarity(a, z, 4U), 0.0f, 1e-7f);

    /* In-place normalization */
    float buf[4] = {3.0f, 4.0f, 0.0f, 0.0f};
    check_cond("normalize in-place ok", kira_vec_normalize(buf, buf, 4U) == KIRA_VEC_OK);
    check_near("normalized[0] == 0.6", buf[0], 0.6f, 1e-6f);
    check_near("normalized[1] == 0.8", buf[1], 0.8f, 1e-6f);
    check_near("normalized l2_norm == 1.0", kira_vec_l2_norm(buf, 4U), 1.0f, 1e-6f);

    /* Zero vector normalization */
    float zout[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    check_cond("normalize zero vector ok", kira_vec_normalize(z, zout, 4U) == KIRA_VEC_OK);
    check_near("normalize zero vector norm == 0.0", kira_vec_l2_norm(zout, 4U), 0.0f, 1e-7f);
}

/* 3. Store add, get, upsert, remove, and dynamic growth */
static void test_store_crud_and_growth(void) {
    kira_vec_store_t store;
    check_cond("store_init(dim=4, cap=2)", kira_vec_store_init(&store, 4U, 2U) == KIRA_VEC_OK);
    check_cond("initial count == 0", kira_vec_store_count(&store) == 0U);
    check_cond("store dim == 4", kira_vec_store_dim(&store) == 4U);

    /* Add 20 vectors to force multiple reallocations */
    for (uint64_t i = 1U; i <= 20U; i++) {
        float v[4] = {(float)i, 1.0f, 0.5f * (float)i, -0.25f};
        char lbl[32];
        snprintf(lbl, sizeof(lbl), "chunk_%llu", (unsigned long long)i);
        check_cond("store_add growth", kira_vec_store_add(&store, i, v, lbl) == KIRA_VEC_OK);
    }
    check_cond("count after 20 adds == 20", kira_vec_store_count(&store) == 20U);

    /* Get and verify */
    float got_v[4] = {0};
    char got_lbl[64] = {0};
    check_cond("store_get id=10",
               kira_vec_store_get(&store, 10U, got_v, got_lbl, sizeof(got_lbl)) == KIRA_VEC_OK);
    check_near("store_get id=10 v[0]", got_v[0], 10.0f, 1e-6f);
    check_cond("store_get id=10 label", strcmp(got_lbl, "chunk_10") == 0);

    /* Upsert existing id=10 */
    const float updated[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    check_cond("store_add upsert id=10",
               kira_vec_store_add(&store, 10U, updated, "chunk_10_v2") == KIRA_VEC_OK);
    check_cond("count unchanged after upsert == 20", kira_vec_store_count(&store) == 20U);
    check_cond("store_get updated id=10",
               kira_vec_store_get(&store, 10U, got_v, got_lbl, sizeof(got_lbl)) == KIRA_VEC_OK);
    check_near("updated id=10 v[0]", got_v[0], 0.0f, 1e-6f);
    check_near("updated id=10 v[1]", got_v[1], 1.0f, 1e-6f);
    check_cond("updated id=10 label", strcmp(got_lbl, "chunk_10_v2") == 0);

    /* Remove middle element (id=5) and last element (id=20) */
    check_cond("store_remove id=5", kira_vec_store_remove(&store, 5U) == KIRA_VEC_OK);
    check_cond("store_remove id=5 again -> NOT_FOUND",
               kira_vec_store_remove(&store, 5U) == KIRA_VEC_ERR_NOT_FOUND);
    check_cond("store_get removed id=5 -> NOT_FOUND",
               kira_vec_store_get(&store, 5U, got_v, NULL, 0U) == KIRA_VEC_ERR_NOT_FOUND);
    check_cond("count after 1 remove == 19", kira_vec_store_count(&store) == 19U);

    check_cond("store_remove id=20", kira_vec_store_remove(&store, 20U) == KIRA_VEC_OK);
    check_cond("count after 2 removes == 18", kira_vec_store_count(&store) == 18U);

    /* Clear keeps capacity usable */
    kira_vec_store_clear(&store);
    check_cond("count after clear == 0", kira_vec_store_count(&store) == 0U);
    check_cond("add after clear ok",
               kira_vec_store_add(&store, 99U, updated, "fresh") == KIRA_VEC_OK);
    check_cond("count after re-add == 1", kira_vec_store_count(&store) == 1U);

    kira_vec_store_free(&store);
    check_cond("count after free == 0", kira_vec_store_count(&store) == 0U);
}

/* 4. Offline RAG Top-K Cosine Search (descending order + tie breaking + threshold) */
static void test_search_topk_rag(void) {
    kira_vec_store_t store;
    check_cond("rag store_init(dim=8)", kira_vec_store_init(&store, 8U, 8U) == KIRA_VEC_OK);

    /* Simulated 8-dim RAG document chunk embeddings */
    const float v_kernel[8]   = {1.0f, 0.2f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const float v_sched[8]    = {0.9f, 0.5f, 0.1f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    const float v_audio[8]    = {0.0f, 0.0f, 1.0f, 0.8f, 0.0f, 0.0f, 0.0f, 0.0f};
    const float v_net[8]      = {0.1f, 0.0f, 0.0f, 0.0f, 1.0f, 0.2f, 0.0f, 0.0f};
    const float v_opp[8]      = {-1.0f, -0.2f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    /* Scaled copy of v_kernel to verify scale invariance & tie-breaking by id */
    const float v_kernel_2x[8] = {2.0f, 0.4f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};

    kira_vec_store_add(&store, 102U, v_kernel_2x, "doc:kernel_copy");
    kira_vec_store_add(&store, 101U, v_kernel,    "doc:kernel_main");
    kira_vec_store_add(&store, 103U, v_sched,     "doc:scheduler");
    kira_vec_store_add(&store, 104U, v_audio,     "doc:audio_eq");
    kira_vec_store_add(&store, 105U, v_net,       "doc:dhcp_net");
    kira_vec_store_add(&store, 106U, v_opp,       "doc:opposite");

    const float query[8] = {1.0f, 0.2f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    kira_vec_hit_t hits[4];
    size_t n_hits = 0U;

    check_cond("search_topk(k=4) ok",
               kira_vec_store_search_topk(&store, query, 4U, hits, &n_hits) == KIRA_VEC_OK);
    check_cond("search_topk(k=4) returned 4 hits", n_hits == 4U);

    /* Verify strict descending score order */
    int descending = 1;
    for (size_t i = 1U; i < n_hits; i++) {
        if (hits[i].score > hits[i - 1U].score) {
            descending = 0;
        }
    }
    check_cond("search_topk results sorted descending", descending);

    /* Top 2 should be 101 then 102 (both score 1.0, tie-broken by ascending id) */
    check_cond("hit[0].id == 101 (tie-break)", hits[0].id == 101U);
    check_near("hit[0].score == 1.0", hits[0].score, 1.0f, 1e-5f);
    check_cond("hit[0].label == doc:kernel_main", strcmp(hits[0].label, "doc:kernel_main") == 0);

    check_cond("hit[1].id == 102 (scale-invariant)", hits[1].id == 102U);
    check_near("hit[1].score == 1.0", hits[1].score, 1.0f, 1e-5f);

    check_cond("hit[2].id == 103 (scheduler)", hits[2].id == 103U);
    check_cond("hit[3].id == 105 (dhcp_net)", hits[3].id == 105U);

    /* Remove id=101 and re-query: 102 must now be hit[0] */
    check_cond("remove id=101", kira_vec_store_remove(&store, 101U) == KIRA_VEC_OK);
    check_cond("search_topk after remove ok",
               kira_vec_store_search_topk(&store, query, 3U, hits, &n_hits) == KIRA_VEC_OK);
    check_cond("hit[0].id == 102 after removing 101", hits[0].id == 102U);
    check_cond("hit[1].id == 103 after removing 101", hits[1].id == 103U);

    /* Threshold search: only hits with score >= 0.8 */
    check_cond("search_threshold(min=0.8, k=4) ok",
               kira_vec_store_search_threshold(&store, query, 0.8f, 4U, hits, &n_hits) == KIRA_VEC_OK);
    check_cond("search_threshold(min=0.8) returned 2 hits", n_hits == 2U);
    check_cond("threshold hit[0] == 102", hits[0].id == 102U);
    check_cond("threshold hit[1] == 103", hits[1].id == 103U);

    /* k > count returns all available entries */
    kira_vec_hit_t all_hits[16];
    check_cond("search_topk(k=16 > count=5) ok",
               kira_vec_store_search_topk(&store, query, 16U, all_hits, &n_hits) == KIRA_VEC_OK);
    check_cond("search_topk(k=16) returned 5 hits", n_hits == 5U);
    check_cond("last hit is opposite vector id=106", all_hits[4].id == 106U);
    check_near("last hit score == -1.0", all_hits[4].score, -1.0f, 1e-5f);

    kira_vec_store_free(&store);
}

/* 5. High-dimensional (384-d) realistic offline RAG embedding benchmark/verification */
static void test_high_dim_384(void) {
    const size_t dim = 384U;
    kira_vec_store_t store;
    check_cond("init 384-dim store", kira_vec_store_init(&store, dim, 64U) == KIRA_VEC_OK);

    float vec[384];
    float query[384];
    for (size_t d = 0; d < dim; d++) {
        query[d] = ((d % 3U) == 0U) ? 1.0f : -0.25f;
    }

    for (uint64_t id = 1U; id <= 64U; id++) {
        for (size_t d = 0; d < dim; d++) {
            /* id=42 closely aligns with query */
            if (id == 42U) {
                vec[d] = query[d] + 0.01f * (float)(d % 5U);
            } else {
                vec[d] = (float)((int)((id * 17U + d * 13U) % 19U) - 9) * 0.1f;
            }
        }
        check_cond("add 384-d vector",
                   kira_vec_store_add(&store, id, vec, NULL) == KIRA_VEC_OK);
    }

    kira_vec_hit_t top3[3];
    size_t n_hits = 0U;
    check_cond("search_topk 384-d ok",
               kira_vec_store_search_topk(&store, query, 3U, top3, &n_hits) == KIRA_VEC_OK);
    check_cond("search_topk 384-d returned 3 hits", n_hits == 3U);
    check_cond("384-d top hit is id=42", top3[0].id == 42U);
    check_cond("384-d top hit score > 0.99", top3[0].score > 0.99f);
    check_cond("384-d descending order",
               top3[0].score >= top3[1].score && top3[1].score >= top3[2].score);

    kira_vec_store_free(&store);
}

/* 6. Error handling & edge cases (NULLs, zero dims, NaN/Inf, k=0, empty store) */
static void test_edge_cases(void) {
    kira_vec_store_t store;
    float v[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    kira_vec_hit_t hit;
    size_t n_hits = 99U;

    check_cond("init NULL store -> ERR_ARGS",
               kira_vec_store_init(NULL, 4U, 0U) == KIRA_VEC_ERR_ARGS);
    check_cond("init dim=0 -> ERR_DIM",
               kira_vec_store_init(&store, 0U, 0U) == KIRA_VEC_ERR_DIM);
    check_cond("init dim>MAX -> ERR_DIM",
               kira_vec_store_init(&store, KIRA_VEC_MAX_DIM + 1U, 0U) == KIRA_VEC_ERR_DIM);

    check_cond("init dim=4 cap=0", kira_vec_store_init(&store, 4U, 0U) == KIRA_VEC_OK);

    /* Search on empty store */
    check_cond("search empty store ok",
               kira_vec_store_search_topk(&store, v, 5U, &hit, &n_hits) == KIRA_VEC_OK);
    check_cond("search empty store n_hits == 0", n_hits == 0U);

    /* Reject NaN and +Inf */
    uint32_t nan_bits = 0x7FC00000U;
    uint32_t inf_bits = 0x7F800000U;
    float bad_nan[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    float bad_inf[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    memcpy(&bad_nan[2], &nan_bits, sizeof(nan_bits));
    memcpy(&bad_inf[1], &inf_bits, sizeof(inf_bits));

    check_cond("add NaN rejected",
               kira_vec_store_add(&store, 1U, bad_nan, "bad") == KIRA_VEC_ERR_ARGS);
    check_cond("add Inf rejected",
               kira_vec_store_add(&store, 2U, bad_inf, "bad") == KIRA_VEC_ERR_ARGS);
    check_cond("search NaN query rejected",
               kira_vec_store_search_topk(&store, bad_nan, 1U, &hit, &n_hits) == KIRA_VEC_ERR_ARGS);

    /* k=0 with NULL out_hits allowed */
    check_cond("add valid vec", kira_vec_store_add(&store, 1U, v, NULL) == KIRA_VEC_OK);
    check_cond("search k=0 ok",
               kira_vec_store_search_topk(&store, v, 0U, NULL, &n_hits) == KIRA_VEC_OK);
    check_cond("search k=0 n_hits == 0", n_hits == 0U);

    /* k>0 with NULL out_hits rejected */
    check_cond("search k>0 NULL out_hits rejected",
               kira_vec_store_search_topk(&store, v, 1U, NULL, &n_hits) == KIRA_VEC_ERR_ARGS);

    kira_vec_store_free(&store);
}

/* 7. RFC-W17-T4-A: Extreme-scale rescaled norms & NaN/Inf hardening */
static void test_extreme_scale_and_nonfinite_hardening(void) {
    const float huge[2] = {1e20f, 1e20f};
    const float tiny[2] = {1e-25f, 1e-25f};
    float norm_out[2] = {0.0f, 0.0f};

    /* Overflow-prone {1e20f, 1e20f}: norm, normalize, cosine == 1.0f */
    check_near("l2_norm({1e20,1e20})", kira_vec_l2_norm(huge, 2U), 1.41421356e20f, 1e15f);
    check_cond("normalize({1e20,1e20}) ok", kira_vec_normalize(huge, norm_out, 2U) == KIRA_VEC_OK);
    check_near("normalize({1e20,1e20})[0]", norm_out[0], 0.70710678f, 1e-6f);
    check_near("normalize({1e20,1e20})[1]", norm_out[1], 0.70710678f, 1e-6f);
    check_near("cosine({1e20,1e20}, {1e20,1e20}) == 1.0",
               kira_vec_cosine_similarity(huge, huge, 2U), 1.0f, 1e-6f);

    /* Underflow-prone {1e-25f, 1e-25f}: norm, normalize, cosine == 1.0f */
    check_near("l2_norm({1e-25,1e-25})", kira_vec_l2_norm(tiny, 2U), 1.41421356e-25f, 1e-30f);
    check_cond("normalize({1e-25,1e-25}) ok", kira_vec_normalize(tiny, norm_out, 2U) == KIRA_VEC_OK);
    check_near("normalize({1e-25,1e-25})[0]", norm_out[0], 0.70710678f, 1e-6f);
    check_near("normalize({1e-25,1e-25})[1]", norm_out[1], 0.70710678f, 1e-6f);
    check_near("cosine({1e-25,1e-25}, {1e-25,1e-25}) == 1.0",
               kira_vec_cosine_similarity(tiny, tiny, 2U), 1.0f, 1e-6f);

    /* Cross-scale cosine */
    check_near("cosine({1e20,1e20}, {1e-25,1e-25}) == 1.0",
               kira_vec_cosine_similarity(huge, tiny, 2U), 1.0f, 1e-6f);

    /* Store search on extreme-scale vectors */
    kira_vec_store_t store;
    check_cond("extreme store_init(dim=2)", kira_vec_store_init(&store, 2U, 4U) == KIRA_VEC_OK);
    check_cond("extreme store_add huge", kira_vec_store_add(&store, 1U, huge, "huge") == KIRA_VEC_OK);
    check_cond("extreme store_add tiny", kira_vec_store_add(&store, 2U, tiny, "tiny") == KIRA_VEC_OK);

    kira_vec_hit_t hits[2];
    size_t n_hits = 0U;
    check_cond("extreme store search huge ok",
               kira_vec_store_search_topk(&store, huge, 2U, hits, &n_hits) == KIRA_VEC_OK);
    check_cond("extreme store search huge count == 2", n_hits == 2U);
    check_near("extreme store search huge hit[0] == 1.0", hits[0].score, 1.0f, 1e-6f);
    check_near("extreme store search huge hit[1] == 1.0", hits[1].score, 1.0f, 1e-6f);

    check_cond("extreme store search tiny ok",
               kira_vec_store_search_topk(&store, tiny, 2U, hits, &n_hits) == KIRA_VEC_OK);
    check_cond("extreme store search tiny count == 2", n_hits == 2U);
    check_near("extreme store search tiny hit[0] == 1.0", hits[0].score, 1.0f, 1e-6f);
    check_near("extreme store search tiny hit[1] == 1.0", hits[1].score, 1.0f, 1e-6f);

    /* Non-finite inputs return 0.0f (never NaN) in dot, l2_norm, cosine_similarity */
    uint32_t nan_bits  = 0x7FC00000U;
    uint32_t pinf_bits = 0x7F800000U;
    uint32_t ninf_bits = 0xFF800000U;
    float f_nan = 0.0f, f_pinf = 0.0f, f_ninf = 0.0f;
    memcpy(&f_nan, &nan_bits, sizeof(f_nan));
    memcpy(&f_pinf, &pinf_bits, sizeof(f_pinf));
    memcpy(&f_ninf, &ninf_bits, sizeof(f_ninf));

    const float v_ok[2]   = {1.0f, 2.0f};
    const float v_zero[2] = {0.0f, 1.0f};
    const float v_nan[2]  = {f_nan, 1.0f};
    const float v_pinf[2] = {f_pinf, 1.0f};
    const float v_ninf[2] = {f_ninf, 1.0f};

    check_cond("dot(v_nan, v_ok) == 0.0f", kira_vec_dot(v_nan, v_ok, 2U) == 0.0f);
    check_cond("dot(v_ok, v_nan) == 0.0f", kira_vec_dot(v_ok, v_nan, 2U) == 0.0f);
    check_cond("dot(v_pinf, v_zero) == 0.0f (no 0*Inf NaN)",
               kira_vec_dot(v_pinf, v_zero, 2U) == 0.0f);
    check_cond("dot(v_ninf, v_ok) == 0.0f", kira_vec_dot(v_ninf, v_ok, 2U) == 0.0f);

    check_cond("l2_norm(v_nan) == 0.0f", kira_vec_l2_norm(v_nan, 2U) == 0.0f);
    check_cond("l2_norm(v_pinf) == 0.0f", kira_vec_l2_norm(v_pinf, 2U) == 0.0f);
    check_cond("l2_norm(v_ninf) == 0.0f", kira_vec_l2_norm(v_ninf, 2U) == 0.0f);

    check_cond("cosine(v_nan, v_ok) == 0.0f", kira_vec_cosine_similarity(v_nan, v_ok, 2U) == 0.0f);
    check_cond("cosine(v_ok, v_nan) == 0.0f", kira_vec_cosine_similarity(v_ok, v_nan, 2U) == 0.0f);
    check_cond("cosine(v_pinf, v_ok) == 0.0f", kira_vec_cosine_similarity(v_pinf, v_ok, 2U) == 0.0f);
    check_cond("cosine(v_ok, v_pinf) == 0.0f", kira_vec_cosine_similarity(v_ok, v_pinf, 2U) == 0.0f);
    check_cond("cosine(v_pinf, v_pinf) == 0.0f", kira_vec_cosine_similarity(v_pinf, v_pinf, 2U) == 0.0f);

    /* min_score = NaN / +Inf / -Inf rejected with KIRA_VEC_ERR_ARGS */
    check_cond("search_threshold(min_score=NaN) -> ERR_ARGS",
               kira_vec_store_search_threshold(&store, huge, f_nan, 2U, hits, &n_hits) == KIRA_VEC_ERR_ARGS);
    check_cond("search_threshold(min_score=+Inf) -> ERR_ARGS",
               kira_vec_store_search_threshold(&store, huge, f_pinf, 2U, hits, &n_hits) == KIRA_VEC_ERR_ARGS);
    check_cond("search_threshold(min_score=-Inf) -> ERR_ARGS",
               kira_vec_store_search_threshold(&store, huge, f_ninf, 2U, hits, &n_hits) == KIRA_VEC_ERR_ARGS);

    kira_vec_store_free(&store);
}

/* 8. RFC-W19/W20-T4-B: 1-bit binary 512-dim encode + Hamming scan */
static void test_bin512_encode_and_hamming(void) {
    float v_pos[512];
    float v_neg[512];
    float v_mix[512];

    for (size_t i = 0U; i < 512U; i++) {
        v_pos[i] = 1.0f;
        v_neg[i] = -1.0f;
        /* Flip exactly 37 bits (indices 0..36) */
        v_mix[i] = (i < 37U) ? -0.5f : 0.5f;
    }

    kira_vec_bin512_t b_pos, b_neg, b_mix;
    check_cond("bin512_encode(v_pos, 512) ok",
               kira_vec_bin512_encode(v_pos, 512U, &b_pos) == KIRA_VEC_OK);
    check_cond("bin512_encode(v_neg, 512) ok",
               kira_vec_bin512_encode(v_neg, 512U, &b_neg) == KIRA_VEC_OK);
    check_cond("bin512_encode(v_mix, 512) ok",
               kira_vec_bin512_encode(v_mix, 512U, &b_mix) == KIRA_VEC_OK);

    check_cond("bin512_hamming(pos, pos) == 0",
               kira_vec_bin512_hamming(&b_pos, &b_pos) == 0U);
    check_cond("bin512_hamming(pos, neg) == 512",
               kira_vec_bin512_hamming(&b_pos, &b_neg) == 512U);
    check_cond("bin512_hamming(pos, mix) == 37",
               kira_vec_bin512_hamming(&b_pos, &b_mix) == 37U);
    check_cond("bin512_hamming(mix, neg) == 475",
               kira_vec_bin512_hamming(&b_mix, &b_neg) == 475U);

    /* Partial dimension (384-d): unused upper 128 bits must be zeroed */
    kira_vec_bin512_t b_384;
    memset(&b_384, 0xFF, sizeof(b_384));
    check_cond("bin512_encode(v_pos, 384) ok",
               kira_vec_bin512_encode(v_pos, 384U, &b_384) == KIRA_VEC_OK);
    check_cond("bin512 384-d upper words zeroed",
               b_384.bits[6] == 0ULL && b_384.bits[7] == 0ULL);
    check_cond("bin512_hamming(384-d all-ones, all-zero) == 384",
               kira_vec_bin512_hamming(&b_384, &b_neg) == 384U);

    /* Error cases */
    uint32_t nan_bits = 0x7FC00000U;
    float v_nan[4] = {1.0f, 0.0f, -1.0f, 2.0f};
    memcpy(&v_nan[1], &nan_bits, sizeof(nan_bits));
    check_cond("bin512_encode NULL -> ERR_ARGS",
               kira_vec_bin512_encode(NULL, 4U, &b_pos) == KIRA_VEC_ERR_ARGS);
    check_cond("bin512_encode dim=0 -> ERR_DIM",
               kira_vec_bin512_encode(v_pos, 0U, &b_pos) == KIRA_VEC_ERR_DIM);
    check_cond("bin512_encode dim=513 -> ERR_DIM",
               kira_vec_bin512_encode(v_pos, 513U, &b_pos) == KIRA_VEC_ERR_DIM);
    check_cond("bin512_encode NaN -> ERR_ARGS",
               kira_vec_bin512_encode(v_nan, 4U, &b_pos) == KIRA_VEC_ERR_ARGS);
    check_cond("bin512_hamming NULL -> UINT32_MAX",
               kira_vec_bin512_hamming(NULL, &b_pos) == UINT32_MAX);
}

/* Helper to write a checksummed [magic][crc32][int8 data[dim]] record at offset */
static int write_int8_record(int fd, off_t offset, uint32_t magic,
                             uint32_t crc32, const int8_t *data, size_t dim) {
    uint8_t rec[8U + 64U];
    if (dim > 64U) {
        return -1;
    }
    memcpy(rec, &magic, sizeof(magic));
    memcpy(rec + 4U, &crc32, sizeof(crc32));
    memcpy(rec + 8U, data, dim);
    ssize_t wr = pwrite(fd, rec, 8U + dim, offset);
    return (wr == (ssize_t)(8U + dim)) ? 0 : -1;
}

/* 9. RFC-W19/W20-T4-B: Bounded pread() int8 rescore + corrupt/truncated rejection */
static void test_rescore_int8_pread(void) {
    const char *path = "build/.test_vec_int8.bin";
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    check_cond("open build/.test_vec_int8.bin", fd >= 0);
    if (fd < 0) {
        return;
    }

    const size_t dim = 8U;
    const size_t rec_size = 8U + dim;
    const int8_t d0[8] = {100, 50, 0, 0, 0, 0, 0, 0};
    const int8_t d1[8] = {-100, -50, 0, 0, 0, 0, 0, 0};
    const int8_t d2[8] = {0, 0, 120, 0, 0, 0, 0, 0};
    const float query[8] = {2.0f, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};

    uint32_t crc0 = kira_vec_crc32(d0, dim);
    uint32_t crc1 = kira_vec_crc32(d1, dim);
    uint32_t crc2 = kira_vec_crc32(d2, dim);

    /* Write 3 valid records at offsets 0, 16, 32 */
    check_cond("write valid record 0",
               write_int8_record(fd, 0, KIRA_VEC_INT8_MAGIC, crc0, d0, dim) == 0);
    check_cond("write valid record 1",
               write_int8_record(fd, (off_t)rec_size, KIRA_VEC_INT8_MAGIC, crc1, d1, dim) == 0);
    check_cond("write valid record 2",
               write_int8_record(fd, (off_t)(2U * rec_size), KIRA_VEC_INT8_MAGIC, crc2, d2, dim) == 0);

    float score = -99.0f;
    check_cond("pread rescore record 0 ok",
               kira_vec_rescore_int8_pread(fd, 0, dim, query, &score) == KIRA_VEC_OK);
    check_near("pread rescore record 0 == 1.0", score, 1.0f, 1e-5f);

    check_cond("pread rescore record 1 ok",
               kira_vec_rescore_int8_pread(fd, (off_t)rec_size, dim, query, &score) == KIRA_VEC_OK);
    check_near("pread rescore record 1 == -1.0", score, -1.0f, 1e-5f);

    check_cond("pread rescore record 2 ok",
               kira_vec_rescore_int8_pread(fd, (off_t)(2U * rec_size), dim, query, &score) == KIRA_VEC_OK);
    check_near("pread rescore record 2 == 0.0", score, 0.0f, 1e-5f);

    /* Corrupt magic rejected */
    check_cond("write bad-magic record 3",
               write_int8_record(fd, (off_t)(3U * rec_size), 0xDEADBEEFU, crc0, d0, dim) == 0);
    score = 1.0f;
    check_cond("pread bad-magic -> ERR_CORRUPT",
               kira_vec_rescore_int8_pread(fd, (off_t)(3U * rec_size), dim, query, &score) == KIRA_VEC_ERR_CORRUPT);
    check_near("pread bad-magic zeroes out_score", score, 0.0f, 1e-7f);

    /* Corrupt checksum (single bit flip in payload) rejected */
    int8_t d_corrupt[8];
    memcpy(d_corrupt, d0, dim);
    d_corrupt[3] ^= 0x01;
    check_cond("write bad-crc record 4",
               write_int8_record(fd, (off_t)(4U * rec_size), KIRA_VEC_INT8_MAGIC, crc0, d_corrupt, dim) == 0);
    score = 1.0f;
    check_cond("pread bad-crc -> ERR_CORRUPT",
               kira_vec_rescore_int8_pread(fd, (off_t)(4U * rec_size), dim, query, &score) == KIRA_VEC_ERR_CORRUPT);
    check_near("pread bad-crc zeroes out_score", score, 0.0f, 1e-7f);

    /* Truncated file mid-record: must return ERR_IO without SIGBUS */
    check_cond("ftruncate mid-record 1", ftruncate(fd, (off_t)(rec_size + 5U)) == 0);
    score = 1.0f;
    check_cond("pread truncated record -> ERR_IO (no SIGBUS)",
               kira_vec_rescore_int8_pread(fd, (off_t)rec_size, dim, query, &score) == KIRA_VEC_ERR_IO);
    check_near("pread truncated zeroes out_score", score, 0.0f, 1e-7f);

    /* Offset past EOF: must return ERR_IO without SIGBUS */
    check_cond("pread past EOF -> ERR_IO (no SIGBUS)",
               kira_vec_rescore_int8_pread(fd, 4096, dim, query, &score) == KIRA_VEC_ERR_IO);

    /* Invalid arguments */
    check_cond("pread negative fd -> ERR_ARGS",
               kira_vec_rescore_int8_pread(-1, 0, dim, query, &score) == KIRA_VEC_ERR_ARGS);
    check_cond("pread negative offset -> ERR_ARGS",
               kira_vec_rescore_int8_pread(fd, -1, dim, query, &score) == KIRA_VEC_ERR_ARGS);
    check_cond("pread dim=0 -> ERR_DIM",
               kira_vec_rescore_int8_pread(fd, 0, 0U, query, &score) == KIRA_VEC_ERR_DIM);

    close(fd);
    unlink(path);
}

/* 10. Wave 21: kira_vec_safe_cosine NaN/Inf, zero-norm, dim-cap & clamp hardening */
static void test_safe_cosine_hardening(void) {
    const float a[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float b[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    const float c[4] = {-2.0f, 0.0f, 0.0f, 0.0f};
    const float d[4] = {3.0f, 4.0f, 0.0f, 0.0f};
    const float z[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    const float nz[4] = {-0.0f, -0.0f, -0.0f, -0.0f};
    float sim = -99.0f;

    /* Dimension cap constant verification */
    check_cond("KIRA_VEC_MAX_DIM == 16384U", KIRA_VEC_MAX_DIM == 16384U);

    /* Valid cases */
    check_cond("safe_cosine(a, a) ok", kira_vec_safe_cosine(a, a, 4U, &sim) == KIRA_VEC_OK);
    check_near("safe_cosine(a, a) == 1.0", sim, 1.0f, 1e-6f);
    check_cond("safe_cosine(a, a) clamped <= 1.0", sim <= 1.0f && sim >= -1.0f);

    check_cond("safe_cosine(a, b) ok", kira_vec_safe_cosine(a, b, 4U, &sim) == KIRA_VEC_OK);
    check_near("safe_cosine(a, b) == 0.0", sim, 0.0f, 1e-6f);

    check_cond("safe_cosine(a, c) ok", kira_vec_safe_cosine(a, c, 4U, &sim) == KIRA_VEC_OK);
    check_near("safe_cosine(a, c) == -1.0", sim, -1.0f, 1e-6f);
    check_cond("safe_cosine(a, c) clamped >= -1.0", sim <= 1.0f && sim >= -1.0f);

    check_cond("safe_cosine(a, d) ok", kira_vec_safe_cosine(a, d, 4U, &sim) == KIRA_VEC_OK);
    check_near("safe_cosine(a, d) == 0.6", sim, 0.6f, 1e-6f);

    /* NULL pointer rejection */
    sim = 0.5f;
    check_cond("safe_cosine NULL a -> ERR_ARGS",
               kira_vec_safe_cosine(NULL, b, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_near("safe_cosine NULL a zeroes out_sim", sim, 0.0f, 1e-7f);

    sim = 0.5f;
    check_cond("safe_cosine NULL b -> ERR_ARGS",
               kira_vec_safe_cosine(a, NULL, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_near("safe_cosine NULL b zeroes out_sim", sim, 0.0f, 1e-7f);

    check_cond("safe_cosine NULL out_sim -> ERR_ARGS",
               kira_vec_safe_cosine(a, b, 4U, NULL) == KIRA_VEC_ERR_ARGS);

    /* Dimension bounds: dim == 0 and dim > KIRA_VEC_MAX_DIM */
    sim = 0.5f;
    check_cond("safe_cosine dim=0 -> ERR_DIM",
               kira_vec_safe_cosine(a, b, 0U, &sim) == KIRA_VEC_ERR_DIM);
    check_near("safe_cosine dim=0 zeroes out_sim", sim, 0.0f, 1e-7f);

    sim = 0.5f;
    check_cond("safe_cosine dim=MAX+1 -> ERR_DIM",
               kira_vec_safe_cosine(a, b, KIRA_VEC_MAX_DIM + 1U, &sim) == KIRA_VEC_ERR_DIM);
    check_near("safe_cosine dim=MAX+1 zeroes out_sim", sim, 0.0f, 1e-7f);

    /* Zero-norm rejection (+0.0f and -0.0f) */
    sim = 0.5f;
    check_cond("safe_cosine zero a -> ERR_ARGS",
               kira_vec_safe_cosine(z, a, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_near("safe_cosine zero a zeroes out_sim", sim, 0.0f, 1e-7f);

    sim = 0.5f;
    check_cond("safe_cosine zero b -> ERR_ARGS",
               kira_vec_safe_cosine(a, z, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_cond("safe_cosine neg-zero both -> ERR_ARGS",
               kira_vec_safe_cosine(nz, nz, 4U, &sim) == KIRA_VEC_ERR_ARGS);

    /* NaN / +Inf / -Inf poisoning in a or b */
    uint32_t qnan_bits = 0x7FC00000U;
    uint32_t snan_bits = 0x7FA00001U;
    uint32_t pinf_bits = 0x7F800000U;
    uint32_t ninf_bits = 0xFF800000U;
    float v_qnan[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    float v_snan[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    float v_pinf[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    float v_ninf[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    memcpy(&v_qnan[3], &qnan_bits, sizeof(qnan_bits));
    memcpy(&v_snan[0], &snan_bits, sizeof(snan_bits));
    memcpy(&v_pinf[2], &pinf_bits, sizeof(pinf_bits));
    memcpy(&v_ninf[1], &ninf_bits, sizeof(ninf_bits));

    sim = 0.5f;
    check_cond("safe_cosine qNaN in a -> ERR_ARGS",
               kira_vec_safe_cosine(v_qnan, d, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_near("safe_cosine qNaN zeroes out_sim", sim, 0.0f, 1e-7f);
    check_cond("safe_cosine qNaN in b -> ERR_ARGS",
               kira_vec_safe_cosine(d, v_qnan, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_cond("safe_cosine sNaN in a -> ERR_ARGS",
               kira_vec_safe_cosine(v_snan, d, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_cond("safe_cosine +Inf in a -> ERR_ARGS",
               kira_vec_safe_cosine(v_pinf, d, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_cond("safe_cosine +Inf in b -> ERR_ARGS",
               kira_vec_safe_cosine(d, v_pinf, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_cond("safe_cosine -Inf in a -> ERR_ARGS",
               kira_vec_safe_cosine(v_ninf, d, 4U, &sim) == KIRA_VEC_ERR_ARGS);
    check_cond("safe_cosine -Inf in b -> ERR_ARGS",
               kira_vec_safe_cosine(d, v_ninf, 4U, &sim) == KIRA_VEC_ERR_ARGS);

    /* Extreme-scale & subnormal vectors */
    const float huge[2] = {1e20f, 1e20f};
    const float tiny[2] = {1e-25f, 1e-25f};
    const float subn[2] = {1e-40f, 1e-40f};
    check_cond("safe_cosine(huge, tiny) ok",
               kira_vec_safe_cosine(huge, tiny, 2U, &sim) == KIRA_VEC_OK);
    check_near("safe_cosine(huge, tiny) == 1.0", sim, 1.0f, 1e-6f);
    check_cond("safe_cosine(subn, subn) ok",
               kira_vec_safe_cosine(subn, subn, 2U, &sim) == KIRA_VEC_OK);
    check_near("safe_cosine(subn, subn) == 1.0", sim, 1.0f, 1e-6f);

    /* Exact boundary dim == KIRA_VEC_MAX_DIM (16384) + clamping check */
    float *big_a = (float *)malloc(KIRA_VEC_MAX_DIM * sizeof(float));
    float *big_b = (float *)malloc(KIRA_VEC_MAX_DIM * sizeof(float));
    check_cond("alloc 16384-d test vectors", big_a != NULL && big_b != NULL);
    if (big_a && big_b) {
        for (size_t i = 0U; i < KIRA_VEC_MAX_DIM; i++) {
            big_a[i] = 0.33333334f;
            big_b[i] = -0.33333334f;
        }
        check_cond("safe_cosine(16384-d identical) ok",
                   kira_vec_safe_cosine(big_a, big_a, KIRA_VEC_MAX_DIM, &sim) == KIRA_VEC_OK);
        check_near("safe_cosine(16384-d identical) == 1.0", sim, 1.0f, 1e-5f);
        check_cond("safe_cosine(16384-d identical) clamped <= 1.0",
                   sim <= 1.0f && sim >= -1.0f);

        check_cond("safe_cosine(16384-d opposite) ok",
                   kira_vec_safe_cosine(big_a, big_b, KIRA_VEC_MAX_DIM, &sim) == KIRA_VEC_OK);
        check_near("safe_cosine(16384-d opposite) == -1.0", sim, -1.0f, 1e-5f);
        check_cond("safe_cosine(16384-d opposite) clamped >= -1.0",
                   sim <= 1.0f && sim >= -1.0f);

        /* Poison last element (index 16383) with NaN */
        memcpy(&big_b[KIRA_VEC_MAX_DIM - 1U], &qnan_bits, sizeof(qnan_bits));
        check_cond("safe_cosine(16384-d tail NaN) -> ERR_ARGS",
                   kira_vec_safe_cosine(big_a, big_b, KIRA_VEC_MAX_DIM, &sim) == KIRA_VEC_ERR_ARGS);
    }
    free(big_a);
    free(big_b);
}

int main(void) {
    printf("=== KiraOS v0.1.0-alpha Offline Vector Embedding & Cosine Top-K Engine Tests ===\n");
    test_math_primitives();
    test_vector_primitives();
    test_store_crud_and_growth();
    test_search_topk_rag();
    test_high_dim_384();
    test_edge_cases();
    test_extreme_scale_and_nonfinite_hardening();
    test_bin512_encode_and_hamming();
    test_rescore_int8_pread();
    test_safe_cosine_hardening();

    printf("=== Summary: %d/%d passed ===\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
