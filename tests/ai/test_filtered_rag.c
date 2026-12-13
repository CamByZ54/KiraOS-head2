#include "kira_filtered_rag.h"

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

/* Deterministic PRNG for reproducible 128-dim synthetic embeddings */
static uint32_t test_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static float test_rand_sym(uint32_t *state) {
    /* Approximate zero-mean Gaussian via sum of 4 uniforms in [-1, 1] */
    float sum = 0.0f;
    for (int i = 0; i < 4; ++i) {
        float u = (float)(test_xorshift32(state) & 0xFFFFu) / 32767.5f - 1.0f;
        sum += u;
    }
    return sum * 0.5f;
}

static void test_gen_unit_vec(uint32_t *state, float out[KIRA_FRAG_DIM]) {
    float norm_sq = 0.0f;
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        out[i] = test_rand_sym(state);
        norm_sq += out[i] * out[i];
    }
    float inv = 1.0f / sqrtf(norm_sq);
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        out[i] *= inv;
    }
}

static void test_blend_unit_vec(const float base[KIRA_FRAG_DIM],
                                const float noise[KIRA_FRAG_DIM],
                                float alpha,
                                float out[KIRA_FRAG_DIM]) {
    float norm_sq = 0.0f;
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        out[i] = alpha * base[i] + (1.0f - alpha) * noise[i];
        norm_sq += out[i] * out[i];
    }
    float inv = 1.0f / sqrtf(norm_sq);
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        out[i] *= inv;
    }
}

static float test_fp32_cosine(const float a[KIRA_FRAG_DIM],
                              const float b[KIRA_FRAG_DIM]) {
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        dot += (double)a[i] * (double)b[i];
        na  += (double)a[i] * (double)a[i];
        nb  += (double)b[i] * (double)b[i];
    }
    return (float)(dot / (sqrt(na) * sqrt(nb)));
}

/* -------------------------------------------------------------------------
 * Test 1: Secret-path deny filter (ingest-time + query-time defense)
 * ------------------------------------------------------------------------- */
static void test_secret_file_blocking(void) {
    static const char *const denied_paths[] = {
        ".env",
        "/home/kira/app/.env",
        "/home/kira/app/.env.local",
        "/home/kira/app/.env.production",
        "config/.ENV",
        "prod.env",
        "C:\\Users\\dev\\.env",
        ".env-staging",
        "/home/kira/.ssh/id_rsa",
        "/home/kira/.ssh/id_rsa.pub",
        "backup/ID_RSA_2026",
        "/etc/ssl/private/server.pem",
        "certs/root.PEM",
        "certs/leaf.pem.bak",
        "/etc/tls/private.key",
        "secrets/jwt.KEY",
        "secrets/tls.key.old",
        "/home/kira/.aws/credentials",
        "config/credentials.json",
        "deploy/GCP_CREDENTIALS.yaml"
    };

    static const char *const allowed_paths[] = {
        "docs/environment.md",
        "src/env_loader.c",
        "src/pem_parser.c",
        "src/keymap.c",
        "docs/keyboard_shortcuts.md",
        "src/ai/kira_filtered_rag.c",
        "include/kira_auth.h"
    };

    CHECK(kira_frag_path_is_denied(NULL) == true);

    for (size_t i = 0u; i < sizeof(denied_paths) / sizeof(denied_paths[0]); ++i) {
        CHECK(kira_frag_path_is_denied(denied_paths[i]) == true);
    }
    for (size_t i = 0u; i < sizeof(allowed_paths) / sizeof(allowed_paths[0]); ++i) {
        CHECK(kira_frag_path_is_denied(allowed_paths[i]) == false);
    }

    static kira_frag_index_t idx;
    kira_frag_init(&idx);

    uint32_t seed = 0x12345678u;
    float vec[KIRA_FRAG_DIM];
    test_gen_unit_vec(&seed, vec);

    /* Attempt to ingest every denied secret path */
    size_t n_denied = sizeof(denied_paths) / sizeof(denied_paths[0]);
    for (size_t i = 0u; i < n_denied; ++i) {
        int rc = kira_frag_add_doc(&idx, 1000u + i, 0x1ULL, denied_paths[i],
                                   "SECRET_API_TOKEN=supersecret", vec);
        CHECK(rc == KIRA_FRAG_ERR_DENIED);
    }
    CHECK(kira_frag_count(&idx) == 0u);
    CHECK(idx.blocked_secret_docs == (uint32_t)n_denied);

    /* Add one legitimate doc and one tampered-in-memory secret doc to verify
     * query-time defense-in-depth (ACORN pre-filter before any scoring). */
    CHECK(kira_frag_add_doc(&idx, 1u, 0x1ULL, "src/auth.c",
                            "token verification handler", vec) == KIRA_FRAG_OK);
    CHECK(kira_frag_add_doc(&idx, 2u, 0x1ULL, "src/temp.c",
                            "token verification handler secret", vec) == KIRA_FRAG_OK);

    /* Baseline BM25 score with only doc 1 (before tamper) vs after doc 2 becomes secret */
    strcpy(idx.docs[1].path, "/etc/ssl/private.key");

    kira_frag_hit_t hits[4];
    size_t n = kira_frag_search(&idx, 0x1ULL, "token secret", vec, 1.0f, 1.0f, 4u, hits);
    CHECK(n == 1u);
    CHECK(hits[0].doc_id == 1u);
}

/* -------------------------------------------------------------------------
 * Test 2: ACORN scope-mask isolation & zero IDF side-channel leakage
 * ------------------------------------------------------------------------- */
static void test_scope_mask_isolation(void) {
    const uint64_t SCOPE_WORK_A = 1ULL << 0;
    const uint64_t SCOPE_WORK_B = 1ULL << 1;
    const uint64_t SCOPE_ADMIN  = 1ULL << 3;

    static kira_frag_index_t idx;
    kira_frag_init(&idx);

    uint32_t seed = 0xCAFEBABEu;
    float v_base[KIRA_FRAG_DIM];
    test_gen_unit_vec(&seed, v_base);

    /* Zero scope_mask must be rejected fail-closed */
    CHECK(kira_frag_add_doc(&idx, 1u, 0ULL, "src/a.c", "kernel boot", v_base) == KIRA_FRAG_ERR_ARGS);

    /* Populate SCOPE_WORK_A docs */
    CHECK(kira_frag_add_doc(&idx, 10u, SCOPE_WORK_A, "work_a/boot.c",
                            "kernel scheduler tick timer", v_base) == KIRA_FRAG_OK);
    CHECK(kira_frag_add_doc(&idx, 11u, SCOPE_WORK_A, "work_a/net.c",
                            "socket buffer packet", v_base) == KIRA_FRAG_OK);
    /* Multi-capability doc: requires BOTH SCOPE_WORK_A and SCOPE_ADMIN */
    CHECK(kira_frag_add_doc(&idx, 12u, SCOPE_WORK_A | SCOPE_ADMIN, "work_a/admin.c",
                            "kernel scheduler root override", v_base) == KIRA_FRAG_OK);

    /* Measure baseline BM25 score for doc 10 in SCOPE_WORK_A */
    kira_frag_hit_t hits_before[8];
    size_t n_before = kira_frag_search(&idx, SCOPE_WORK_A, "kernel scheduler",
                                       NULL, 1.0f, 0.0f, 8u, hits_before);
    CHECK(n_before == 1u);
    CHECK(hits_before[0].doc_id == 10u);
    float baseline_bm25 = hits_before[0].bm25_score;
    CHECK(baseline_bm25 > 0.0f);

    /* Now inject 10 SCOPE_WORK_B docs all containing "kernel scheduler" */
    for (uint64_t i = 0u; i < 10u; ++i) {
        CHECK(kira_frag_add_doc(&idx, 200u + i, SCOPE_WORK_B, "work_b/sched.c",
                                "kernel scheduler kernel scheduler", v_base) == KIRA_FRAG_OK);
    }

    /* Re-query with SCOPE_WORK_A:
     * 1. Zero SCOPE_WORK_B or SCOPE_ADMIN docs may appear.
     * 2. Doc 10's BM25 score must be IDENTICAL (zero IDF/avgdl side-channel!). */
    kira_frag_hit_t hits_after[8];
    size_t n_after = kira_frag_search(&idx, SCOPE_WORK_A, "kernel scheduler",
                                      NULL, 1.0f, 0.0f, 8u, hits_after);
    CHECK(n_after == 1u);
    CHECK(hits_after[0].doc_id == 10u);
    CHECK_NEAR(hits_after[0].bm25_score, baseline_bm25, 1e-7f);

    /* Querying with SCOPE_WORK_A | SCOPE_ADMIN unlocks doc 12 (and still blocks WORK_B) */
    size_t n_admin = kira_frag_search(&idx, SCOPE_WORK_A | SCOPE_ADMIN, "kernel scheduler",
                                      v_base, 1.0f, 1.0f, 8u, hits_after);
    CHECK(n_admin == 3u);
    for (size_t i = 0u; i < n_admin; ++i) {
        CHECK((hits_after[i].scope_mask & SCOPE_WORK_B) == 0ULL);
    }

    /* Zero allowed_scope_mask returns 0 hits fail-closed */
    CHECK(kira_frag_search(&idx, 0ULL, "kernel", v_base, 1.0f, 1.0f, 8u, hits_after) == 0u);
}

/* -------------------------------------------------------------------------
 * Test 3: 1-Bit Rotational Quantization recall on synthetic 128-dim embeddings
 * ------------------------------------------------------------------------- */
static void test_rq128_recall_and_invariants(void) {
    uint32_t seed = 0x517CC1B7u;
    float v[KIRA_FRAG_DIM];
    float v_scaled[KIRA_FRAG_DIM];
    float v_neg[KIRA_FRAG_DIM];
    float v_zero[KIRA_FRAG_DIM];
    memset(v_zero, 0, sizeof(v_zero));

    test_gen_unit_vec(&seed, v);
    for (size_t i = 0u; i < KIRA_FRAG_DIM; ++i) {
        v_scaled[i] = v[i] * 1e6f;
        v_neg[i] = -v[i];
    }

    kira_frag_rq128_t rq_v, rq_scaled, rq_neg;
    CHECK(kira_frag_rq_encode(v, &rq_v) == KIRA_FRAG_OK);
    CHECK(kira_frag_rq_encode(v_scaled, &rq_scaled) == KIRA_FRAG_OK);
    CHECK(kira_frag_rq_encode(v_neg, &rq_neg) == KIRA_FRAG_OK);

    /* Scale invariance & exact self/antipode Hamming distances */
    CHECK(kira_frag_rq_hamming(&rq_v, &rq_scaled) == 0u);
    CHECK_NEAR(kira_frag_rq_similarity(&rq_v, &rq_v), 1.0f, 1e-6f);
    CHECK(kira_frag_rq_hamming(&rq_v, &rq_neg) == KIRA_FRAG_DIM);
    CHECK_NEAR(kira_frag_rq_similarity(&rq_v, &rq_neg), -1.0f, 1e-6f);

    /* Non-finite & zero-vector rejection */
    CHECK(kira_frag_rq_encode(v_zero, &rq_v) == KIRA_FRAG_ERR_ARGS);
    v_scaled[17] = NAN;
    CHECK(kira_frag_rq_encode(v_scaled, &rq_v) == KIRA_FRAG_ERR_NONFINITE);
    v_scaled[17] = INFINITY;
    CHECK(kira_frag_rq_encode(v_scaled, &rq_v) == KIRA_FRAG_ERR_NONFINITE);

    /* One-hot structured vector spreads isotropically via Rademacher + FWHT */
    float onehot[KIRA_FRAG_DIM];
    memset(onehot, 0, sizeof(onehot));
    onehot[0] = 1.0f;
    kira_frag_rq128_t rq_oh;
    CHECK(kira_frag_rq_encode(onehot, &rq_oh) == KIRA_FRAG_OK);
    /* Every coordinate has non-zero magnitude after FWHT, and ~half are 1s */
    uint32_t pop = (uint32_t)__builtin_popcountll(rq_oh.bits[0]) +
                   (uint32_t)__builtin_popcountll(rq_oh.bits[1]);
    CHECK(pop == 128u || pop == 0u ? false : true); /* Must not be degenerate */

    /* Synthetic 100-doc corpus recall benchmark (20 queries against 100 128-dim vectors) */
    static kira_frag_index_t idx;
    kira_frag_init(&idx);

    float corpus[100][KIRA_FRAG_DIM];
    float queries[20][KIRA_FRAG_DIM];
    for (size_t i = 0u; i < 80u; ++i) {
        test_gen_unit_vec(&seed, corpus[i]);
        CHECK(kira_frag_add_doc(&idx, 1000u + i, 0x1ULL, "corpus/bg.txt",
                                "background document", corpus[i]) == KIRA_FRAG_OK);
    }
    for (size_t q = 0u; q < 20u; ++q) {
        float noise[KIRA_FRAG_DIM];
        test_gen_unit_vec(&seed, queries[q]);
        test_gen_unit_vec(&seed, noise);
        /* Planted neighbor with cosine ~0.88 */
        test_blend_unit_vec(queries[q], noise, 0.72f, corpus[80u + q]);
        float true_cos = test_fp32_cosine(queries[q], corpus[80u + q]);
        CHECK(true_cos > 0.75f);
        CHECK(kira_frag_add_doc(&idx, 2000u + q, 0x1ULL, "corpus/target.txt",
                                "planted neighbor", corpus[80u + q]) == KIRA_FRAG_OK);
    }

    size_t recall1 = 0u;
    size_t recall5 = 0u;
    for (size_t q = 0u; q < 20u; ++q) {
        kira_frag_hit_t hits[5];
        size_t n = kira_frag_search(&idx, 0x1ULL, NULL, queries[q], 0.0f, 1.0f, 5u, hits);
        CHECK(n == 5u);
        uint64_t expected_id = 2000u + q;
        if (hits[0].doc_id == expected_id) {
            ++recall1;
        }
        for (size_t r = 0u; r < n; ++r) {
            if (hits[r].doc_id == expected_id) {
                ++recall5;
                break;
            }
        }
    }
    printf("  [1-bit RQ 128-dim] Recall@1 = %zu/20 (%.1f%%), Recall@5 = %zu/20 (%.1f%%)\n",
           recall1, (double)recall1 * 5.0, recall5, (double)recall5 * 5.0);
    CHECK(recall1 >= 18u); /* >= 90% Recall@1 */
    CHECK(recall5 == 20u); /* 100% Recall@5 */
}

/* -------------------------------------------------------------------------
 * Test 4: BM25 exact identifier match (AUTH_JWT_ROTATION_ENABLED) wins
 *         over semantic-only retrieval
 * ------------------------------------------------------------------------- */
static void test_exact_identifier_match(void) {
    static kira_frag_index_t idx;
    kira_frag_init(&idx);

    uint32_t seed = 0xA11CE001u;
    float q_vec[KIRA_FRAG_DIM];
    float noise1[KIRA_FRAG_DIM];
    float noise2[KIRA_FRAG_DIM];
    float noise3[KIRA_FRAG_DIM];
    test_gen_unit_vec(&seed, q_vec);
    test_gen_unit_vec(&seed, noise1);
    test_gen_unit_vec(&seed, noise2);
    test_gen_unit_vec(&seed, noise3);

    float v_exact[KIRA_FRAG_DIM];
    float v_prose1[KIRA_FRAG_DIM];
    float v_prose2[KIRA_FRAG_DIM];
    float v_prose3[KIRA_FRAG_DIM];

    /* Generic prose docs have closer embeddings to q_vec than the exact flag doc */
    test_blend_unit_vec(q_vec, noise1, 0.92f, v_prose1);
    test_blend_unit_vec(q_vec, noise2, 0.85f, v_prose2);
    test_blend_unit_vec(q_vec, noise3, 0.78f, v_prose3);
    /* Exact identifier doc has noisier semantic vector (ranked lower by RQ alone) */
    test_blend_unit_vec(q_vec, noise1, 0.45f, v_exact);

    CHECK(kira_frag_add_doc(&idx, 101u, 0x1ULL, "src/auth/jwt_flags.c",
                            "const bool AUTH_JWT_ROTATION_ENABLED = true; /* toggle */",
                            v_exact) == KIRA_FRAG_OK);
    CHECK(kira_frag_add_doc(&idx, 102u, 0x1ULL, "docs/jwt_overview.md",
                            "JSON Web Token signing and automated key rollover guide",
                            v_prose1) == KIRA_FRAG_OK);
    CHECK(kira_frag_add_doc(&idx, 103u, 0x1ULL, "docs/auth_tokens.md",
                            "Authentication middleware handles bearer token refresh",
                            v_prose2) == KIRA_FRAG_OK);
    CHECK(kira_frag_add_doc(&idx, 104u, 0x1ULL, "docs/rotation_notes.md",
                            "auth jwt rotation enabled in staging cluster rollout",
                            v_prose3) == KIRA_FRAG_OK);

    kira_frag_hit_t hits[4];

    /* 1. Semantic-only (1-bit RQ) puts prose doc 102 at #1, missing exact flag doc 101 */
    size_t n_rq = kira_frag_search(&idx, 0x1ULL, NULL, q_vec, 0.0f, 1.0f, 4u, hits);
    CHECK(n_rq == 4u);
    CHECK(hits[0].doc_id == 102u);
    CHECK(hits[0].doc_id != 101u);

    /* 2. BM25-only puts exact identifier doc 101 at #1 (and does NOT match split words) */
    size_t n_bm25 = kira_frag_search(&idx, 0x1ULL, "AUTH_JWT_ROTATION_ENABLED",
                                     NULL, 1.0f, 0.0f, 4u, hits);
    CHECK(n_bm25 == 1u);
    CHECK(hits[0].doc_id == 101u);
    CHECK(hits[0].bm25_rank == 1u);

    /* 3. Hybrid k=10 WRRF puts exact identifier doc 101 decisively at #1 */
    size_t n_hyb = kira_frag_search(&idx, 0x1ULL, "AUTH_JWT_ROTATION_ENABLED",
                                    q_vec, 1.0f, 1.0f, 4u, hits);
    CHECK(n_hyb == 4u);
    CHECK(hits[0].doc_id == 101u);
    CHECK(hits[0].bm25_rank == 1u);
    CHECK(hits[0].score > hits[1].score);
    printf("  [Exact Identifier] AUTH_JWT_ROTATION_ENABLED: RQ-only=#%llu, BM25=#%llu, WRRF=#%llu (score=%.4f vs %.4f)\n",
           (unsigned long long)102u,
           (unsigned long long)101u,
           (unsigned long long)hits[0].doc_id,
           (double)hits[0].score,
           (double)hits[1].score);
}

/* -------------------------------------------------------------------------
 * Test 5: k=10 WRRF Hybrid Fusion beats BOTH BM25-only and 1-bit RQ-only
 *         individually across a 16-query adversarial benchmark
 * ------------------------------------------------------------------------- */
static void test_wrrf_hybrid_beats_both(void) {
    static kira_frag_index_t idx;
    kira_frag_init(&idx);

    uint32_t seed = 0xBEEF2026u;
    float topic_vecs[16][KIRA_FRAG_DIM];
    float ortho_vecs[16][KIRA_FRAG_DIM];
    char  queries[16][64];

    for (size_t q = 0u; q < 16u; ++q) {
        test_gen_unit_vec(&seed, topic_vecs[q]);
        float raw_decoy[KIRA_FRAG_DIM];
        test_gen_unit_vec(&seed, raw_decoy);
        /* Ensure lexical decoy is semantically unrelated (cos <= -0.3) */
        float neg_topic[KIRA_FRAG_DIM];
        for (size_t d = 0u; d < KIRA_FRAG_DIM; ++d) {
            neg_topic[d] = -topic_vecs[q][d];
        }
        test_blend_unit_vec(neg_topic, raw_decoy, 0.45f, ortho_vecs[q]);
        snprintf(queries[q], sizeof(queries[q]), "module_%zu subsystem_%zu", q, q);

        char lex_decoy_text[128];
        char sem_decoy_text[128];
        char target_text[128];
        snprintf(lex_decoy_text, sizeof(lex_decoy_text),
                 "module_%zu module_%zu module_%zu subsystem_%zu subsystem_%zu",
                 q, q, q, q, q);
        snprintf(sem_decoy_text, sizeof(sem_decoy_text),
                 "conceptual overview architecture notes without literal identifiers");
        snprintf(target_text, sizeof(target_text),
                 "implementation of module_%zu and subsystem_%zu with full context",
                 q, q);

        float v_target[KIRA_FRAG_DIM];
        float noise[KIRA_FRAG_DIM];
        test_gen_unit_vec(&seed, noise);
        /* Target vector is close to topic_vecs[q] (cos ~0.82), slightly behind exact topic_vecs[q] */
        test_blend_unit_vec(topic_vecs[q], noise, 0.68f, v_target);

        /* Doc 3q+1: Lexical decoy (BM25 #1, unrelated vector) */
        CHECK(kira_frag_add_doc(&idx, (uint64_t)(q * 3u + 1u), 0x1ULL,
                                "src/lex_decoy.c", lex_decoy_text, ortho_vecs[q]) == KIRA_FRAG_OK);
        /* Doc 3q+2: Semantic decoy (RQ #1, zero keyword match) */
        CHECK(kira_frag_add_doc(&idx, (uint64_t)(q * 3u + 2u), 0x1ULL,
                                "docs/sem_decoy.md", sem_decoy_text, topic_vecs[q]) == KIRA_FRAG_OK);
        /* Doc 3q+3: True target (BM25 #2 + RQ #2 -> WRRF #1!) */
        CHECK(kira_frag_add_doc(&idx, (uint64_t)(q * 3u + 3u), 0x1ULL,
                                "src/true_target.c", target_text, v_target) == KIRA_FRAG_OK);
    }

    size_t bm25_top1 = 0u;
    size_t rq_top1   = 0u;
    size_t wrrf_top1 = 0u;

    for (size_t q = 0u; q < 16u; ++q) {
        uint64_t target_id = (uint64_t)(q * 3u + 3u);
        kira_frag_hit_t hits[5];

        size_t nb = kira_frag_search(&idx, 0x1ULL, queries[q], NULL, 1.0f, 0.0f, 5u, hits);
        CHECK(nb > 0u);
        if (hits[0].doc_id == target_id) {
            ++bm25_top1;
        }

        size_t nr = kira_frag_search(&idx, 0x1ULL, NULL, topic_vecs[q], 0.0f, 1.0f, 5u, hits);
        CHECK(nr > 0u);
        if (hits[0].doc_id == target_id) {
            ++rq_top1;
        }

        size_t nh = kira_frag_search(&idx, 0x1ULL, queries[q], topic_vecs[q], 1.0f, 1.0f, 5u, hits);
        CHECK(nh > 0u);
        if (hits[0].doc_id == target_id) {
            ++wrrf_top1;
        }

        /* Verify exact k=10 WRRF formula on winning hit:
         * bm25_rank=2, rq_rank=2 => 1/(10+2) + 1/(10+2) = 2/12 */
        CHECK(hits[0].doc_id == target_id);
        CHECK(hits[0].bm25_rank == 2u);
        CHECK(hits[0].rq_rank == 2u);
        CHECK_NEAR(hits[0].score, (1.0f / 12.0f) + (1.0f / 12.0f), 1e-6f);
    }

    printf("  [Hybrid WRRF k=10] Top-1 Accuracy: BM25-only=%zu/16, RQ-only=%zu/16, WRRF-Hybrid=%zu/16\n",
           bm25_top1, rq_top1, wrrf_top1);
    CHECK(wrrf_top1 == 16u);
    CHECK(wrrf_top1 > bm25_top1);
    CHECK(wrrf_top1 > rq_top1);
}

/* -------------------------------------------------------------------------
 * Test 6: Upsert, remove, clear, and capacity bounds
 * ------------------------------------------------------------------------- */
static void test_lifecycle_and_bounds(void) {
    static kira_frag_index_t idx;
    kira_frag_init(&idx);
    CHECK(kira_frag_count(&idx) == 0u);

    uint32_t seed = 0x7777u;
    float v[KIRA_FRAG_DIM];
    test_gen_unit_vec(&seed, v);

    /* Fill to KIRA_FRAG_MAX_DOCS (128) */
    for (uint64_t i = 0u; i < KIRA_FRAG_MAX_DOCS; ++i) {
        CHECK(kira_frag_add_doc(&idx, i + 1u, 0x1ULL, "src/doc.c",
                                "alpha beta", v) == KIRA_FRAG_OK);
    }
    CHECK(kira_frag_count(&idx) == KIRA_FRAG_MAX_DOCS);

    /* 129th distinct doc fails with KIRA_FRAG_ERR_FULL */
    CHECK(kira_frag_add_doc(&idx, 999u, 0x1ULL, "src/extra.c",
                            "gamma", v) == KIRA_FRAG_ERR_FULL);

    /* Upsert existing doc_id succeeds even when full */
    CHECK(kira_frag_add_doc(&idx, 1u, 0x1ULL, "src/updated.c",
                            "unique_upserted_symbol", v) == KIRA_FRAG_OK);
    CHECK(kira_frag_count(&idx) == KIRA_FRAG_MAX_DOCS);

    kira_frag_hit_t hit;
    CHECK(kira_frag_search(&idx, 0x1ULL, "unique_upserted_symbol", NULL, 1.0f, 0.0f, 1u, &hit) == 1u);
    CHECK(hit.doc_id == 1u);

    /* Remove & verify */
    CHECK(kira_frag_remove_doc(&idx, 1u) == KIRA_FRAG_OK);
    CHECK(kira_frag_count(&idx) == KIRA_FRAG_MAX_DOCS - 1u);
    CHECK(kira_frag_remove_doc(&idx, 1u) == KIRA_FRAG_ERR_NOT_FOUND);

    kira_frag_clear(&idx);
    CHECK(kira_frag_count(&idx) == 0u);
}

int main(void) {
    CHECK(kira_frag_selftest() == KIRA_FRAG_OK);
    test_secret_file_blocking();
    test_scope_mask_isolation();
    test_rq128_recall_and_invariants();
    test_exact_identifier_match();
    test_wrrf_hybrid_beats_both();
    test_lifecycle_and_bounds();

    printf("PASS test_filtered_rag (%d checks)\n", g_checks);
    return 0;
}
