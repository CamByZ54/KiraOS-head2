#include "kira_rag_index.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

#define CHECK_NEAR(a, b, eps)                                                  \
    do {                                                                       \
        ++g_checks;                                                            \
        float _va = (a);                                                       \
        float _vb = (b);                                                       \
        if (fabsf(_va - _vb) > (eps)) {                                        \
            fprintf(stderr, "FAIL at %s:%d: %s (%.6f) != %s (%.6f)\n",         \
                    __FILE__, __LINE__, #a, (double)_va, #b, (double)_vb);     \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void test_tokenizer(void) {
    char toks[16][KIRA_RAG_MAX_TOKEN_LEN];
    size_t n = kira_rag_tokenize("KiraOS v2.5.0: Hybrid BM25+RRF, Local-RAG!", toks, 16);
    CHECK(n == 9U);
    CHECK(strcmp(toks[0], "kiraos") == 0);
    CHECK(strcmp(toks[1], "v2") == 0);
    CHECK(strcmp(toks[2], "5") == 0);
    CHECK(strcmp(toks[3], "0") == 0);
    CHECK(strcmp(toks[4], "hybrid") == 0);
    CHECK(strcmp(toks[5], "bm25") == 0);
    CHECK(strcmp(toks[6], "rrf") == 0);
    CHECK(strcmp(toks[7], "local") == 0);
    CHECK(strcmp(toks[8], "rag") == 0);

    /* Punctuation-only yields 0 tokens */
    CHECK(kira_rag_tokenize("...---!!!   ", toks, 16) == 0U);
}

static void test_cosine_similarity(void) {
    const float a[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float b[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float c[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    const float d[4] = {-2.0f, 0.0f, 0.0f, 0.0f};
    const float z[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    const float u[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float v[4] = {2.0f, 4.0f, 6.0f, 8.0f};

    CHECK_NEAR(kira_rag_cosine_similarity(a, b, 4), 1.0f, 1e-5f);
    CHECK_NEAR(kira_rag_cosine_similarity(a, c, 4), 0.0f, 1e-5f);
    CHECK_NEAR(kira_rag_cosine_similarity(a, d, 4), -1.0f, 1e-5f);
    CHECK_NEAR(kira_rag_cosine_similarity(a, z, 4), 0.0f, 1e-5f);
    CHECK_NEAR(kira_rag_cosine_similarity(u, v, 4), 1.0f, 1e-5f);
}

static void test_bm25_exact_math(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);

    const float v1[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float v2[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    const float v3[4] = {0.0f, 0.0f, 1.0f, 0.0f};

    /* N = 3, token counts: doc1=4, doc2=2, doc3=3 => avgdl = 9/3 = 3.0 */
    CHECK(kira_rag_add_doc(&idx, 10, "kernel scheduler kernel tick", v1, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 20, "kernel boot", v2, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 30, "wayland compositor display", v3, 4) == KIRA_RAG_OK);

    /* Query "KERNEL" (case-insensitive): df = 2, N = 3 */
    float expected_idf = (float)log(((3.0 - 2.0 + 0.5) / (2.0 + 0.5)) + 1.0);
    CHECK_NEAR(kira_rag_bm25_idf(3, 2), expected_idf, 1e-5f);

    /* doc1: tf=2, dl=4, avgdl=3.0, k1=1.5, b=0.75 */
    float k1 = 1.5f;
    float b  = 0.75f;
    float expected_s1 = expected_idf * (2.0f * (k1 + 1.0f)) /
                        (2.0f + k1 * (1.0f - b + b * (4.0f / 3.0f)));
    /* doc2: tf=1, dl=2, avgdl=3.0 */
    float expected_s2 = expected_idf * (1.0f * (k1 + 1.0f)) /
                        (1.0f + k1 * (1.0f - b + b * (2.0f / 3.0f)));

    CHECK_NEAR(kira_rag_bm25_score_doc(&idx, 0, "KERNEL"), expected_s1, 1e-5f);
    CHECK_NEAR(kira_rag_bm25_score_doc(&idx, 1, "kernel"), expected_s2, 1e-5f);
    CHECK_NEAR(kira_rag_bm25_score_doc(&idx, 2, "kernel"), 0.0f, 1e-5f);

    kira_rag_hit_t hits[3];
    size_t n = kira_rag_search_bm25(&idx, "KERNEL", 3, hits);
    CHECK(n == 3U);
    CHECK(hits[0].doc_id == 10U);
    CHECK(hits[1].doc_id == 20U);
    CHECK(hits[2].doc_id == 30U);
    CHECK(hits[0].bm25_rank == 1U);
    CHECK(hits[1].bm25_rank == 2U);
    CHECK(hits[2].bm25_rank == 3U);
    CHECK_NEAR(hits[0].score, expected_s1, 1e-5f);
    CHECK_NEAR(hits[1].score, expected_s2, 1e-5f);
    CHECK_NEAR(hits[2].score, 0.0f, 1e-5f);
}

static void test_hybrid_rrf_fusion(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);
    CHECK_NEAR(idx.rrf_k, 10.0f, 1e-6f);

    /*
     * Construct 4 documents so that:
     *   Doc 101: #1 in BM25 (mentions "gpu vulkan shader" heavily), #4 in Vector
     *   Doc 102: no lexical overlap (bm25 == 0 -> BM25 RRF gated out!), #1 in Vector
     *   Doc 103: #2 in BM25 AND #2 in Vector (balanced hybrid match)
     *   Doc 104: #3 in BM25 AND #3 in Vector
     *
     * Under RRF (k=10) with zero-match BM25 gating:
     *   Doc 103: 1/12 + 1/12 = 0.1666667  <-- WINS hybrid search!
     *   Doc 101: 1/11 + 1/14 = 0.1623377
     *   Doc 104: 1/13 + 1/13 = 0.1538462
     *   Doc 102:    0 + 1/11 = 0.0909091  (no phantom BM25 RRF)
     */
    const float v101[4] = {-1.0f,  0.0f, 0.0f, 0.0f}; /* cos = -1.0  -> vec rank 4 */
    const float v102[4] = { 1.0f,  0.0f, 0.0f, 0.0f}; /* cos =  1.0  -> vec rank 1 */
    const float v103[4] = { 0.9f,  0.4f, 0.0f, 0.0f}; /* cos =  0.91 -> vec rank 2 */
    const float v104[4] = { 0.4f,  0.9f, 0.0f, 0.0f}; /* cos =  0.41 -> vec rank 3 */

    CHECK(kira_rag_add_doc(&idx, 101, "gpu vulkan shader pipeline gpu vulkan shader", v101, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 102, "audio mixer alsa bluetooth codec", v102, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 103, "gpu vulkan shader compiler optimization", v103, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 104, "vulkan driver memory allocator", v104, 4) == KIRA_RAG_OK);

    const float qvec[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    kira_rag_hit_t hits[4];
    size_t n = kira_rag_search_hybrid(&idx, "gpu vulkan shader", qvec, 4, 4, hits);
    CHECK(n == 4U);

    /* Balanced doc 103 must beat single-modality specialists 101 and 102 */
    CHECK(hits[0].doc_id == 103U);
    CHECK(hits[0].bm25_rank == 2U);
    CHECK(hits[0].vec_rank == 2U);
    CHECK_NEAR(hits[0].score, (1.0f / 12.0f) + (1.0f / 12.0f), 1e-6f);

    /* Doc 101: BM25 #1 + Vec #4 -> 1/11 + 1/14 */
    CHECK(hits[1].doc_id == 101U);
    CHECK(hits[1].bm25_rank == 1U);
    CHECK(hits[1].vec_rank == 4U);
    CHECK_NEAR(hits[1].score, (1.0f / 11.0f) + (1.0f / 14.0f), 1e-6f);

    /* Doc 104 is rank 3 in both -> 1/13 + 1/13 */
    CHECK(hits[2].doc_id == 104U);
    CHECK(hits[2].bm25_rank == 3U);
    CHECK(hits[2].vec_rank == 3U);
    CHECK_NEAR(hits[2].score, (1.0f / 13.0f) + (1.0f / 13.0f), 1e-6f);

    /* Doc 102 had zero lexical match -> bm25_rank == 0, only Vec #1 (1/11) */
    CHECK(hits[3].doc_id == 102U);
    CHECK(hits[3].bm25_rank == 0U);
    CHECK(hits[3].vec_rank == 1U);
    CHECK_NEAR(hits[3].score, (1.0f / 11.0f), 1e-6f);

    /* Verify top_k truncation works */
    kira_rag_hit_t top2[2];
    CHECK(kira_rag_search_hybrid(&idx, "gpu vulkan shader", qvec, 4, 2, top2) == 2U);
    CHECK(top2[0].doc_id == 103U);
}

static void test_capacity_upsert_remove_and_32d(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);

    /* Fill all 64 slots with 32-dim vectors */
    for (uint64_t i = 0; i < KIRA_RAG_MAX_DOCS; ++i) {
        float vec[KIRA_RAG_MAX_DIM];
        memset(vec, 0, sizeof(vec));
        vec[i % KIRA_RAG_MAX_DIM] = 1.0f;
        char buf[64];
        snprintf(buf, sizeof(buf), "kiraos document number %llu memory store",
                 (unsigned long long)i);
        CHECK(kira_rag_add_doc(&idx, 1000U + i, buf, vec, KIRA_RAG_MAX_DIM) == KIRA_RAG_OK);
    }
    CHECK(kira_rag_count(&idx) == KIRA_RAG_MAX_DOCS);

    /* 65th distinct doc must fail with FULL */
    float extra_vec[KIRA_RAG_MAX_DIM];
    memset(extra_vec, 0, sizeof(extra_vec));
    extra_vec[0] = 1.0f;
    CHECK(kira_rag_add_doc(&idx, 9999U, "overflow doc", extra_vec, KIRA_RAG_MAX_DIM) == KIRA_RAG_ERR_FULL);

    /* Dimension > 32 must fail with DIM */
    CHECK(kira_rag_add_doc(&idx, 1000U, "bad dim", extra_vec, KIRA_RAG_MAX_DIM + 1U) == KIRA_RAG_ERR_DIM);

    /* Upsert existing doc_id 1005 succeeds even when full */
    float target_vec[KIRA_RAG_MAX_DIM];
    memset(target_vec, 0, sizeof(target_vec));
    target_vec[7] = 1.0f;
    target_vec[15] = 1.0f;
    CHECK(kira_rag_add_doc(&idx, 1005U, "ebpf verifier bytecode sandbox runtime",
                           target_vec, KIRA_RAG_MAX_DIM) == KIRA_RAG_OK);
    CHECK(kira_rag_count(&idx) == KIRA_RAG_MAX_DOCS);
    CHECK(kira_rag_get_doc(&idx, 1005U) != NULL);

    /* Hybrid query should rank upserted doc 1005 at #1 (k=10 -> 1/11 + 1/11) */
    kira_rag_hit_t hits[3];
    size_t n = kira_rag_search_hybrid(&idx, "ebpf verifier sandbox",
                                      target_vec, KIRA_RAG_MAX_DIM, 3, hits);
    CHECK(n == 3U);
    CHECK(hits[0].doc_id == 1005U);
    CHECK(hits[0].bm25_rank == 1U);
    CHECK(hits[0].vec_rank == 1U);
    CHECK_NEAR(hits[0].score, (1.0f / 11.0f) + (1.0f / 11.0f), 1e-6f);

    /* Remove doc 1005 and verify count drops and lookup returns NULL */
    CHECK(kira_rag_remove_doc(&idx, 1005U) == KIRA_RAG_OK);
    CHECK(kira_rag_count(&idx) == KIRA_RAG_MAX_DOCS - 1U);
    CHECK(kira_rag_get_doc(&idx, 1005U) == NULL);
    CHECK(kira_rag_remove_doc(&idx, 1005U) == KIRA_RAG_ERR_NOT_FOUND);

    /* Clear resets index */
    kira_rag_clear(&idx);
    CHECK(kira_rag_count(&idx) == 0U);
    CHECK(kira_rag_search_hybrid(&idx, "ebpf", target_vec, KIRA_RAG_MAX_DIM, 3, hits) == 0U);
}

static void test_nan_inf_rejection(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);

    const float good_a[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float good_b[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    const float nan_vec[4] = {1.0f, NAN, 0.0f, 0.0f};
    const float pinf_vec[4] = {INFINITY, 0.0f, 0.0f, 0.0f};
    const float ninf_vec[4] = {0.0f, 0.0f, -INFINITY, 0.0f};

    /* Seed index with two clean documents */
    CHECK(kira_rag_add_doc(&idx, 1U, "kernel memory allocator", good_a, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 2U, "wayland compositor frame", good_b, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_count(&idx) == 2U);

    /* Reject NaN / +Inf / -Inf on insert without modifying index count */
    CHECK(kira_rag_add_doc(&idx, 3U, "poison nan", nan_vec, 4) == KIRA_RAG_ERR_ARGS);
    CHECK(kira_rag_add_doc(&idx, 4U, "poison pinf", pinf_vec, 4) == KIRA_RAG_ERR_ARGS);
    CHECK(kira_rag_add_doc(&idx, 5U, "poison ninf", ninf_vec, 4) == KIRA_RAG_ERR_ARGS);
    CHECK(kira_rag_count(&idx) == 2U);

    /* Reject NaN / Inf on upsert and verify existing doc 1 remains intact */
    CHECK(kira_rag_add_doc(&idx, 1U, "overwritten by nan", nan_vec, 4) == KIRA_RAG_ERR_ARGS);
    CHECK(kira_rag_add_doc(&idx, 1U, "overwritten by inf", pinf_vec, 4) == KIRA_RAG_ERR_ARGS);
    const kira_rag_doc_t *d1 = kira_rag_get_doc(&idx, 1U);
    CHECK(d1 != NULL);
    CHECK(strcmp(d1->text, "kernel memory allocator") == 0);
    CHECK_NEAR(d1->vec_norm, 1.0f, 1e-6f);

    /* Cosine similarity helper must return finite 0.0f on NaN / Inf inputs */
    float s_nan  = kira_rag_cosine_similarity(nan_vec, good_a, 4);
    float s_pinf = kira_rag_cosine_similarity(good_a, pinf_vec, 4);
    float s_ninf = kira_rag_cosine_similarity(ninf_vec, good_b, 4);
    CHECK(isfinite(s_nan) && s_nan == 0.0f);
    CHECK(isfinite(s_pinf) && s_pinf == 0.0f);
    CHECK(isfinite(s_ninf) && s_ninf == 0.0f);

    /* Reject NaN / +Inf / -Inf on vector and hybrid queries */
    kira_rag_hit_t hits[4];
    CHECK(kira_rag_search_vector(&idx, nan_vec, 4, 4, hits) == 0U);
    CHECK(kira_rag_search_vector(&idx, pinf_vec, 4, 4, hits) == 0U);
    CHECK(kira_rag_search_vector(&idx, ninf_vec, 4, 4, hits) == 0U);

    CHECK(kira_rag_search_hybrid(&idx, "kernel", nan_vec, 4, 4, hits) == 0U);
    CHECK(kira_rag_search_hybrid(&idx, "kernel", pinf_vec, 4, 4, hits) == 0U);
    CHECK(kira_rag_search_hybrid(&idx, "kernel", ninf_vec, 4, 4, hits) == 0U);

    /* Clean query after rejected attempts still ranks deterministically with finite scores */
    size_t n = kira_rag_search_vector(&idx, good_a, 4, 2, hits);
    CHECK(n == 2U);
    CHECK(hits[0].doc_id == 1U);
    CHECK(isfinite(hits[0].score) && fabsf(hits[0].score - 1.0f) < 1e-5f);
    CHECK(hits[1].doc_id == 2U);
    CHECK(isfinite(hits[1].score) && fabsf(hits[1].score - 0.0f) < 1e-5f);
}

static void test_zero_norm_and_boundary_guards(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);

    const float unit_vec[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float zero_vec[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    const float tiny_vec[4] = {1e-15f, -1e-15f, 0.0f, 0.0f}; /* norm ~1.41e-15 <= 1e-12 */
    const float dim2_vec[2] = {1.0f, 0.0f};

    /* Direct cosine similarity with zero / sub-epsilon norm must return finite 0.0f */
    float c_zero = kira_rag_cosine_similarity(unit_vec, zero_vec, 4);
    float c_tiny = kira_rag_cosine_similarity(unit_vec, tiny_vec, 4);
    float c_both = kira_rag_cosine_similarity(tiny_vec, tiny_vec, 4);
    CHECK(isfinite(c_zero) && c_zero == 0.0f);
    CHECK(isfinite(c_tiny) && c_tiny == 0.0f);
    CHECK(isfinite(c_both) && c_both == 0.0f);

    /* Insert unit, zero-norm, and sub-epsilon-norm documents */
    CHECK(kira_rag_add_doc(&idx, 10U, "alpha kernel doc", unit_vec, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 20U, "beta zero doc", zero_vec, 4) == KIRA_RAG_OK);
    CHECK(kira_rag_add_doc(&idx, 30U, "gamma tiny doc", tiny_vec, 4) == KIRA_RAG_OK);

    const kira_rag_doc_t *d20 = kira_rag_get_doc(&idx, 20U);
    const kira_rag_doc_t *d30 = kira_rag_get_doc(&idx, 30U);
    CHECK(d20 != NULL && d20->vec_norm == 0.0f);
    CHECK(d30 != NULL && d30->vec_norm == 0.0f);

    /* Querying with zero-norm and sub-epsilon-norm vectors yields finite 0.0f scores */
    kira_rag_hit_t hits[4];
    size_t n = kira_rag_search_vector(&idx, zero_vec, 4, 3, hits);
    CHECK(n == 3U);
    for (size_t i = 0; i < n; ++i) {
        CHECK(isfinite(hits[i].score) && hits[i].score == 0.0f);
        CHECK(isfinite(hits[i].vec_score) && hits[i].vec_score == 0.0f);
    }
    /* Deterministic doc_id tie-break */
    CHECK(hits[0].doc_id == 10U && hits[1].doc_id == 20U && hits[2].doc_id == 30U);

    n = kira_rag_search_vector(&idx, tiny_vec, 4, 3, hits);
    CHECK(n == 3U);
    for (size_t i = 0; i < n; ++i) {
        CHECK(isfinite(hits[i].score) && hits[i].score == 0.0f);
    }

    /* Hybrid query with zero-norm vector still ranks cleanly via BM25 with finite vec_score */
    n = kira_rag_search_hybrid(&idx, "alpha kernel", zero_vec, 4, 3, hits);
    CHECK(n == 3U);
    CHECK(hits[0].doc_id == 10U);
    CHECK(hits[0].bm25_rank == 1U);
    CHECK(hits[0].vec_rank == 0U);
    CHECK_NEAR(hits[0].score, 1.0f / 11.0f, 1e-6f);
    for (size_t i = 0; i < n; ++i) {
        CHECK(isfinite(hits[i].score));
        CHECK(isfinite(hits[i].vec_score) && hits[i].vec_score == 0.0f);
    }

    /* Dimension mismatch on query yields safe 0.0f cosine scores without OOB */
    n = kira_rag_search_vector(&idx, dim2_vec, 2, 3, hits);
    CHECK(n == 3U);
    for (size_t i = 0; i < n; ++i) {
        CHECK(isfinite(hits[i].score) && hits[i].score == 0.0f);
    }

    /* Guard top_k == 0, NULL out_hits, NULL query_vec with dim > 0, and oversized dim */
    CHECK(kira_rag_search_bm25(&idx, "alpha", 0U, hits) == 0U);
    CHECK(kira_rag_search_bm25(&idx, "alpha", 3U, NULL) == 0U);
    CHECK(kira_rag_search_bm25(NULL, "alpha", 3U, hits) == 0U);

    CHECK(kira_rag_search_vector(&idx, unit_vec, 4, 0U, hits) == 0U);
    CHECK(kira_rag_search_vector(&idx, unit_vec, 4, 3U, NULL) == 0U);
    CHECK(kira_rag_search_vector(&idx, NULL, 4, 3U, hits) == 0U);
    CHECK(kira_rag_search_vector(&idx, unit_vec, KIRA_RAG_MAX_DIM + 1U, 3U, hits) == 0U);

    CHECK(kira_rag_search_hybrid(&idx, "alpha", unit_vec, 4, 0U, hits) == 0U);
    CHECK(kira_rag_search_hybrid(&idx, "alpha", unit_vec, 4, 3U, NULL) == 0U);
    CHECK(kira_rag_search_hybrid(&idx, "alpha", NULL, 4, 3U, hits) == 0U);
    CHECK(kira_rag_search_hybrid(&idx, "alpha", unit_vec, KIRA_RAG_MAX_DIM + 1U, 3U, hits) == 0U);
}

/* RFC-W19/W20-T4-B: Zero-match RRF gating + RRF k=10 verification */
static void test_rrf_k10_and_zero_match_gating(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);
    CHECK_NEAR(KIRA_RAG_RRF_K, 10.0f, 1e-6f);
    CHECK_NEAR(idx.rrf_k, 10.0f, 1e-6f);

    const float v4_match[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float v4_zero[4]  = {0.0f, 0.0f, 0.0f, 0.0f};
    const float v2_other[2] = {1.0f, 0.0f};

    /* Doc 1: matches BM25 only (zero-norm vector -> vector RRF gated out) */
    CHECK(kira_rag_add_doc(&idx, 1U, "kiraos landlock sandbox", v4_zero, 4) == KIRA_RAG_OK);
    /* Doc 2: matches Vector only (no lexical overlap -> BM25 RRF gated out) */
    CHECK(kira_rag_add_doc(&idx, 2U, "totally unrelated audio text", v4_match, 4) == KIRA_RAG_OK);
    /* Doc 3: mismatched vec_dim=2 and no lexical match -> BOTH gated out (score == 0.0f) */
    CHECK(kira_rag_add_doc(&idx, 3U, "another unrelated network note", v2_other, 2) == KIRA_RAG_OK);

    kira_rag_hit_t hits[3];
    size_t n = kira_rag_search_hybrid(&idx, "landlock sandbox", v4_match, 4, 3, hits);
    CHECK(n == 3U);

    /* Doc 1 and Doc 2 each get exactly 1/(10+1) = 1/11 from their single active modality */
    int saw_d1 = 0, saw_d2 = 0;
    for (size_t i = 0; i < 2U; ++i) {
        CHECK_NEAR(hits[i].score, 1.0f / 11.0f, 1e-6f);
        if (hits[i].doc_id == 1U) {
            CHECK(hits[i].bm25_rank == 1U && hits[i].vec_rank == 0U);
            saw_d1 = 1;
        } else if (hits[i].doc_id == 2U) {
            CHECK(hits[i].bm25_rank == 0U && hits[i].vec_rank == 1U);
            saw_d2 = 1;
        }
    }
    CHECK(saw_d1 && saw_d2);

    /* Doc 3 matched neither modality -> score == 0.0f, ranks both 0 */
    CHECK(hits[2].doc_id == 3U);
    CHECK(hits[2].bm25_rank == 0U && hits[2].vec_rank == 0U);
    CHECK_NEAR(hits[2].score, 0.0f, 1e-7f);

    /* Punctuation-only query (n_terms == 0) must NOT add BM25 RRF */
    n = kira_rag_search_hybrid(&idx, "!!! --- ...", v4_match, 4, 3, hits);
    CHECK(n == 3U);
    CHECK(hits[0].doc_id == 2U);
    CHECK(hits[0].bm25_rank == 0U && hits[0].vec_rank == 1U);
    CHECK_NEAR(hits[0].score, 1.0f / 11.0f, 1e-6f);
    CHECK(hits[1].bm25_rank == 0U && hits[1].vec_rank == 0U);
    CHECK_NEAR(hits[1].score, 0.0f, 1e-7f);
}

/* RFC-W19/W20-T4-B: Indexed-only total_tokens, UTF-8 truncation, header & taint_mask */
static void test_utf8_truncation_header_taint_and_token_count(void) {
    static kira_rag_index_t idx;
    kira_rag_init(&idx);

    /* 1. More than KIRA_RAG_MAX_DOC_TERMS (96) unique tokens: total_tokens counts only indexed terms */
    char many_terms[512];
    size_t pos = 0U;
    for (int i = 0; i < 110 && pos + 5U < sizeof(many_terms); ++i) {
        int w = snprintf(many_terms + pos, sizeof(many_terms) - pos, "t%02d ", i);
        if (w > 0) {
            pos += (size_t)w;
        }
    }
    CHECK(kira_rag_add_doc(&idx, 50U, many_terms, NULL, 0) == KIRA_RAG_OK);
    const kira_rag_doc_t *d50 = kira_rag_get_doc(&idx, 50U);
    CHECK(d50 != NULL);
    CHECK(d50->unique_terms == KIRA_RAG_MAX_DOC_TERMS);
    uint32_t tf_sum = 0U;
    for (size_t i = 0; i < d50->unique_terms; ++i) {
        tf_sum += d50->terms[i].tf;
    }
    CHECK(d50->token_count == tf_sum);
    CHECK(d50->token_count == KIRA_RAG_MAX_DOC_TERMS);
    CHECK(idx.total_tokens == (uint64_t)tf_sum);

    /* 2. UTF-8 truncation boundary: 509 'a' + 3-byte Euro sign (0xE2 0x82 0xAC) = 512 bytes */
    char utf8_text[520];
    memset(utf8_text, 'a', 509U);
    utf8_text[509] = (char)0xE2;
    utf8_text[510] = (char)0x82;
    utf8_text[511] = (char)0xAC;
    utf8_text[512] = '\0';

    CHECK(kira_rag_add_doc(&idx, 51U, utf8_text, NULL, 0) == KIRA_RAG_OK);
    const kira_rag_doc_t *d51 = kira_rag_get_doc(&idx, 51U);
    CHECK(d51 != NULL);
    /* Must trim back to 509 instead of leaving broken 0xE2 0x82 at 509..510 */
    CHECK(strlen(d51->text) == 509U);

    /* 3. Sanitized header[128] & default quarantine taint_mask == 1ULL */
    CHECK(kira_rag_add_doc(&idx, 52U, "  \x1B[31mSafe\tHeader\x07\nSecond Line", NULL, 0) == KIRA_RAG_OK);
    const kira_rag_doc_t *d52 = kira_rag_get_doc(&idx, 52U);
    CHECK(d52 != NULL);
    CHECK(d52->taint_mask == 1ULL);
    CHECK(strcmp(d52->header, "[31mSafe Header") == 0);
}

/* RFC-W26-T4 F9: Breadcrumb sanitization, keyed SipHash-2-4, and Adaptive WRRF */
static void test_breadcrumb_siphash_and_adaptive_wrrf(void) {
    /* 1. Breadcrumb XSS & control-char stripping + NUL termination + truncation */
    char crumb[128];
    size_t len = kira_rag_sanitize_breadcrumb(
        "docs/arch/<script>alert(\"x\")</script>'\r\n\x07\x1B[31mSection\x7F",
        crumb);
    CHECK(len == strlen(crumb));
    CHECK(strcmp(crumb, "docs/arch/scriptalert(x)/script[31mSection") == 0);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)crumb[i];
        CHECK(c >= 0x20U && c != 0x7FU);
        CHECK(c != '<' && c != '>' && c != '"' && c != '\'');
    }

    /* Long breadcrumb clamps safely at 127 bytes + NUL */
    char long_in[200];
    memset(long_in, 'p', 199U);
    long_in[199] = '\0';
    size_t long_len = kira_rag_sanitize_breadcrumb(long_in, crumb);
    CHECK(long_len == 127U);
    CHECK(crumb[127] == '\0');

    /* NULL raw input produces empty NUL-terminated output */
    CHECK(kira_rag_sanitize_breadcrumb(NULL, crumb) == 0U);
    CHECK(crumb[0] == '\0');
    CHECK(kira_rag_sanitize_breadcrumb("ok", NULL) == 0U);

    /* 2. Deterministic keyed SipHash-2-4 over normalized term bytes */
    const uint8_t key_a[16] = {
        0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0aU, 0x0bU, 0x0cU, 0x0dU, 0x0eU, 0x0fU
    };
    const uint8_t key_b[16] = {
        0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1aU, 0x1bU, 0x1cU, 0x1dU, 0x1eU, 0x1fU
    };

    /* Standard SipHash-2-4 0-byte reference vector for key 00..0f */
    CHECK(kira_rag_siphash24_term(key_a, "", 0U) == 0x726fdb47dd0e0e31ULL);

    /* Deterministic + case-normalized equivalence */
    uint64_t h1 = kira_rag_siphash24_term(key_a, "kira_rag_index", 14U);
    uint64_t h2 = kira_rag_siphash24_term(key_a, "KIRA_RAG_INDEX", 14U);
    CHECK(h1 == h2);
    CHECK(h1 != 0ULL);

    /* Different keys -> different hashes (anti-hash-flooding DoS) */
    uint64_t h_other_key = kira_rag_siphash24_term(key_b, "kira_rag_index", 14U);
    CHECK(h_other_key != h1);

    /* Different terms -> different hashes */
    uint64_t h_other_term = kira_rag_siphash24_term(key_a, "kira_rag_store", 14U);
    CHECK(h_other_term != h1);

    /* NULL guards */
    CHECK(kira_rag_siphash24_term(NULL, "term", 4U) == 0ULL);
    CHECK(kira_rag_siphash24_term(key_a, NULL, 4U) == 0ULL);

    /* 3. Adaptive WRRF weighting bounds [0.2f, 0.8f] for code vs prose queries */
    const char *code_queries[] = {
        "kira_rag_init",
        "src/kira_rag_index.c",
        "std::vector",
        "main()",
        "gcc --version",
        "rfc26"
    };
    for (size_t i = 0; i < sizeof(code_queries) / sizeof(code_queries[0]); ++i) {
        float wl = 0.0f, wv = 0.0f;
        float s = kira_rag_adaptive_wrrf(code_queries[i], 1U, 10U, &wl, &wv);
        CHECK(wl >= 0.2f && wl <= 0.8f);
        CHECK(wv >= 0.2f && wv <= 0.8f);
        CHECK_NEAR(wl + wv, 1.0f, 1e-6f);
        CHECK_NEAR(wl, 0.75f, 1e-6f);
        CHECK_NEAR(wv, 0.25f, 1e-6f);
        CHECK_NEAR(s, (0.75f / 61.0f) + (0.25f / 70.0f), 1e-6f);
    }

    float wl_prose = 0.0f, wv_prose = 0.0f;
    float s_prose = kira_rag_adaptive_wrrf("how does the compositor schedule frames",
                                           10U, 1U, &wl_prose, &wv_prose);
    CHECK(wl_prose >= 0.2f && wl_prose <= 0.8f);
    CHECK(wv_prose >= 0.2f && wv_prose <= 0.8f);
    CHECK_NEAR(wl_prose + wv_prose, 1.0f, 1e-6f);
    CHECK_NEAR(wl_prose, 0.30f, 1e-6f);
    CHECK_NEAR(wv_prose, 0.70f, 1e-6f);
    CHECK_NEAR(s_prose, (0.30f / 70.0f) + (0.70f / 61.0f), 1e-6f);

    /* Code query ranks lex #1 / vec #10 higher than lex #10 / vec #1; prose reverses it */
    float code_lex_win = kira_rag_adaptive_wrrf("src/kira_rag_index.c", 1U, 10U, NULL, NULL);
    float code_vec_win = kira_rag_adaptive_wrrf("src/kira_rag_index.c", 10U, 1U, NULL, NULL);
    CHECK(code_lex_win > code_vec_win);

    float prose_lex_win = kira_rag_adaptive_wrrf("explain hybrid search ranking", 1U, 10U, NULL, NULL);
    float prose_vec_win = kira_rag_adaptive_wrrf("explain hybrid search ranking", 10U, 1U, NULL, NULL);
    CHECK(prose_vec_win > prose_lex_win);
}

int main(void) {
    test_tokenizer();
    test_cosine_similarity();
    test_bm25_exact_math();
    test_hybrid_rrf_fusion();
    test_capacity_upsert_remove_and_32d();
    test_nan_inf_rejection();
    test_zero_norm_and_boundary_guards();
    test_rrf_k10_and_zero_match_gating();
    test_utf8_truncation_header_taint_and_token_count();
    test_breadcrumb_siphash_and_adaptive_wrrf();

    printf("PASS: test_rag_index (%d checks, BM25+Cosine+RRF+F9 hybrid RAG verified)\n", g_checks);
    return 0;
}
