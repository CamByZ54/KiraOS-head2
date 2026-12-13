#include "kira_flash_attn.h"

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define FA2_TEST_TOL 1e-5f

/* Deterministic PRNG (xorshift32) for reproducible matrix generation */
static uint32_t test_rng_state = 0x5EED1234u;

static float test_rand_range(float lo, float hi) {
    uint32_t x = test_rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    test_rng_state = x;
    float u = (float)(x & 0x00FFFFFFu) / (float)0x01000000u;
    return lo + u * (hi - lo);
}

static void fill_matrix(float *buf, size_t count, float lo, float hi) {
    for (size_t i = 0; i < count; ++i) {
        buf[i] = test_rand_range(lo, hi);
    }
}

/*
 * Naive reference full-matrix scaled dot-product attention.
 * Materializes the full [seq_q * seq_kv] score and probability matrices.
 */
static void naive_attention_ref(const float *Q,
                                const float *K,
                                const float *V,
                                float       *O,
                                size_t       seq_q,
                                size_t       seq_kv,
                                size_t       head_dim,
                                bool         causal,
                                size_t       q_offset) {
    const float scale = 1.0f / sqrtf((float)head_dim);
    float *scores = (float *)malloc(seq_q * seq_kv * sizeof(float));
    float *probs  = (float *)malloc(seq_q * seq_kv * sizeof(float));
    if (scores == NULL || probs == NULL) {
        fprintf(stderr, "FAIL: OOM in naive_attention_ref\n");
        exit(1);
    }

    for (size_t i = 0; i < seq_q; ++i) {
        const size_t q_pos = q_offset + i;
        float row_max = -INFINITY;

        for (size_t j = 0; j < seq_kv; ++j) {
            if (causal && j > q_pos) {
                scores[i * seq_kv + j] = -INFINITY;
                continue;
            }
            float dot = 0.0f;
            for (size_t d = 0; d < head_dim; ++d) {
                dot += Q[i * head_dim + d] * K[j * head_dim + d];
            }
            float s = dot * scale;
            scores[i * seq_kv + j] = s;
            if (s > row_max) {
                row_max = s;
            }
        }

        float denom = 0.0f;
        for (size_t j = 0; j < seq_kv; ++j) {
            float s = scores[i * seq_kv + j];
            if (s == -INFINITY) {
                probs[i * seq_kv + j] = 0.0f;
            } else {
                float e = expf(s - row_max);
                probs[i * seq_kv + j] = e;
                denom += e;
            }
        }

        for (size_t d = 0; d < head_dim; ++d) {
            float acc = 0.0f;
            if (denom > 0.0f) {
                for (size_t j = 0; j < seq_kv; ++j) {
                    acc += (probs[i * seq_kv + j] / denom) * V[j * head_dim + d];
                }
            }
            O[i * head_dim + d] = acc;
        }
    }

    free(scores);
    free(probs);
}

static float max_abs_diff(const float *a, const float *b, size_t n) {
    float max_err = 0.0f;
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(a[i]) || !isfinite(b[i])) {
            return INFINITY;
        }
        float diff = fabsf(a[i] - b[i]);
        if (diff > max_err) {
            max_err = diff;
        }
    }
    return max_err;
}

static float verify_case(const char *label,
                         size_t      seq_q,
                         size_t      seq_kv,
                         size_t      head_dim,
                         float       lo,
                         float       hi,
                         bool        causal,
                         const size_t *block_sizes,
                         size_t      n_blocks) {
    float *Q     = (float *)malloc(seq_q  * head_dim * sizeof(float));
    float *K     = (float *)malloc(seq_kv * head_dim * sizeof(float));
    float *V     = (float *)malloc(seq_kv * head_dim * sizeof(float));
    float *O_ref = (float *)malloc(seq_q  * head_dim * sizeof(float));
    float *O_fa2 = (float *)malloc(seq_q  * head_dim * sizeof(float));

    if (!Q || !K || !V || !O_ref || !O_fa2) {
        fprintf(stderr, "FAIL: OOM in verify_case (%s)\n", label);
        exit(1);
    }

    fill_matrix(Q, seq_q * head_dim, lo, hi);
    fill_matrix(K, seq_kv * head_dim, lo, hi);
    fill_matrix(V, seq_kv * head_dim, lo, hi);

    naive_attention_ref(Q, K, V, O_ref, seq_q, seq_kv, head_dim, causal, 0u);

    float worst_err = 0.0f;
    for (size_t bi = 0; bi < n_blocks; ++bi) {
        const size_t bkv = block_sizes[bi];
        kira_fa2_stats_t stats;
        int rc = kira_fa2_forward_with_stats(Q, K, V, O_fa2,
                                             seq_q, seq_kv, head_dim,
                                             bkv, causal, &stats);
        if (rc != KIRA_FA2_OK) {
            fprintf(stderr, "FAIL: %s block_kv=%zu returned rc=%d\n",
                    label, bkv, rc);
            exit(1);
        }

        if (stats.workspace_bytes != bkv * sizeof(float)) {
            fprintf(stderr, "FAIL: %s workspace_bytes=%zu expected=%zu\n",
                    label, stats.workspace_bytes, bkv * sizeof(float));
            exit(1);
        }

        float err = max_abs_diff(O_ref, O_fa2, seq_q * head_dim);
        if (!(err < FA2_TEST_TOL)) {
            fprintf(stderr,
                    "FAIL: %s causal=%d block_kv=%zu max_err=%.3e >= %.1e\n",
                    label, (int)causal, bkv, err, FA2_TEST_TOL);
            exit(1);
        }
        if (err > worst_err) {
            worst_err = err;
        }

        /* Also exercise direct kira_fa2_forward() entry point */
        rc = kira_fa2_forward(Q, K, V, O_fa2, seq_q, seq_kv, head_dim, bkv, causal);
        if (rc != KIRA_FA2_OK) {
            fprintf(stderr, "FAIL: kira_fa2_forward returned rc=%d\n", rc);
            exit(1);
        }
        float err2 = max_abs_diff(O_ref, O_fa2, seq_q * head_dim);
        if (!(err2 < FA2_TEST_TOL)) {
            fprintf(stderr, "FAIL: kira_fa2_forward err=%.3e\n", err2);
            exit(1);
        }
    }

    free(Q);
    free(K);
    free(V);
    free(O_ref);
    free(O_fa2);
    return worst_err;
}

static float verify_gqa_and_offset(void) {
    const size_t n_q_heads  = 4;
    const size_t n_kv_heads = 2;
    const size_t seq_q      = 6;
    const size_t seq_kv     = 22;
    const size_t head_dim   = 16;
    const size_t q_offset   = 16; /* chunked prefill / decode tail */
    const size_t block_kv   = 7;

    float *Q     = (float *)malloc(n_q_heads  * seq_q  * head_dim * sizeof(float));
    float *K     = (float *)malloc(n_kv_heads * seq_kv * head_dim * sizeof(float));
    float *V     = (float *)malloc(n_kv_heads * seq_kv * head_dim * sizeof(float));
    float *O_fa2 = (float *)malloc(n_q_heads  * seq_q  * head_dim * sizeof(float));
    float *O_ref = (float *)malloc(seq_q      * head_dim * sizeof(float));

    if (!Q || !K || !V || !O_fa2 || !O_ref) {
        fprintf(stderr, "FAIL: OOM in verify_gqa_and_offset\n");
        exit(1);
    }

    fill_matrix(Q, n_q_heads  * seq_q  * head_dim, -1.5f, 1.5f);
    fill_matrix(K, n_kv_heads * seq_kv * head_dim, -1.5f, 1.5f);
    fill_matrix(V, n_kv_heads * seq_kv * head_dim, -1.5f, 1.5f);

    int rc = kira_fa2_forward_gqa(Q, K, V, O_fa2,
                                  n_q_heads, n_kv_heads,
                                  seq_q, seq_kv, head_dim,
                                  block_kv, true, q_offset);
    if (rc != KIRA_FA2_OK) {
        fprintf(stderr, "FAIL: kira_fa2_forward_gqa rc=%d\n", rc);
        exit(1);
    }

    float worst_err = 0.0f;
    const size_t group = n_q_heads / n_kv_heads;
    for (size_t qh = 0; qh < n_q_heads; ++qh) {
        const size_t kvh = qh / group;
        naive_attention_ref(Q + qh * seq_q * head_dim,
                            K + kvh * seq_kv * head_dim,
                            V + kvh * seq_kv * head_dim,
                            O_ref, seq_q, seq_kv, head_dim,
                            true, q_offset);
        float err = max_abs_diff(O_ref, O_fa2 + qh * seq_q * head_dim,
                                 seq_q * head_dim);
        if (!(err < FA2_TEST_TOL)) {
            fprintf(stderr, "FAIL: GQA head %zu err=%.3e\n", qh, err);
            exit(1);
        }
        if (err > worst_err) {
            worst_err = err;
        }
    }

    free(Q);
    free(K);
    free(V);
    free(O_fa2);
    free(O_ref);
    return worst_err;
}

static void verify_causal_skip_and_errors(void) {
    float buf[16];
    float out[16];
    for (size_t i = 0; i < 16; ++i) {
        buf[i] = 0.25f * (float)(i + 1);
        out[i] = 42.0f;
    }

    /* NULL pointer rejection */
    if (kira_fa2_forward(NULL, buf, buf, out, 4, 4, 4, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward(buf, NULL, buf, out, 4, 4, 4, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward(buf, buf, NULL, out, 4, 4, 4, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward(buf, buf, buf, NULL, 4, 4, 4, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(NULL, buf, buf, out, 2, 2, 2, 2, 4, 4, false, 0) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, NULL, 2, 2, 2, 2, 4, 4, false, 0) != KIRA_FA2_ERR_ARGS) {
        fprintf(stderr, "FAIL: NULL pointer checks did not return KIRA_FA2_ERR_ARGS\n");
        exit(1);
    }

    /* Zero-dimension & invalid GQA argument rejection */
    if (kira_fa2_forward(buf, buf, buf, out, 0, 4, 4, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward(buf, buf, buf, out, 4, 0, 4, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward(buf, buf, buf, out, 4, 4, 0, 4, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward(buf, buf, buf, out, 4, 4, 4, 0, false) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_with_stats(buf, buf, buf, out, 0, 4, 4, 4, false, NULL) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_with_stats(buf, buf, buf, out, 4, 0, 4, 4, false, NULL) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_with_stats(buf, buf, buf, out, 4, 4, 0, 4, false, NULL) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_scaled(buf, buf, buf, out, 4, 4, 4, 4, NAN, false, 0, NULL) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_scaled(buf, buf, buf, out, 4, 4, 4, 4, INFINITY, false, 0, NULL) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, out, 0, 2, 1, 1, 4, 4, true, 0) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, out, 2, 0, 1, 1, 4, 4, true, 0) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, out, 3, 2, 1, 1, 4, 4, true, 0) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, out, 2, 2, 0, 1, 4, 4, true, 0) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, out, 2, 2, 1, 0, 4, 4, true, 0) != KIRA_FA2_ERR_ARGS ||
        kira_fa2_forward_gqa(buf, buf, buf, out, 2, 2, 1, 1, 0, 4, true, 0) != KIRA_FA2_ERR_ARGS) {
        fprintf(stderr, "FAIL: zero-dimension / invalid argument checks did not return KIRA_FA2_ERR_ARGS\n");
        exit(1);
    }

    /* Verify causal tile skipping on 16x16 with block_kv=4 */
    float Q[64], K[64], V[64], O[64];
    fill_matrix(Q, 64, -1.0f, 1.0f);
    fill_matrix(K, 64, -1.0f, 1.0f);
    fill_matrix(V, 64, -1.0f, 1.0f);
    kira_fa2_stats_t stats;
    int rc = kira_fa2_forward_with_stats(Q, K, V, O, 16, 16, 4, 4, true, &stats);
    if (rc != KIRA_FA2_OK || stats.tiles_skipped_causal == 0 || stats.tiles_processed == 0) {
        fprintf(stderr, "FAIL: causal skip stats unexpected (rc=%d, proc=%zu, skip=%zu)\n",
                rc, stats.tiles_processed, stats.tiles_skipped_causal);
        exit(1);
    }
}

static void verify_nonfinite_and_overflow_rejection(void) {
    float Q[16], K[16], V[16], O[16];
    for (size_t i = 0; i < 16; ++i) {
        Q[i] = 0.5f;
        K[i] = 0.5f;
        V[i] = 1.0f;
        O[i] = -7.0f; /* sentinel */
    }

    /* NaN in Q */
    Q[5] = NAN;
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, false) != KIRA_FA2_ERR_ARGS ||
        O[0] != -7.0f) {
        fprintf(stderr, "FAIL: NaN in Q was not cleanly rejected\n");
        exit(1);
    }
    Q[5] = 0.5f;

    /* NaN in K (even in causally masked position) */
    K[15] = NAN;
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, true) != KIRA_FA2_ERR_ARGS ||
        O[0] != -7.0f) {
        fprintf(stderr, "FAIL: NaN in K was not cleanly rejected\n");
        exit(1);
    }
    K[15] = 0.5f;

    /* NaN in V */
    V[2] = NAN;
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, false) != KIRA_FA2_ERR_ARGS ||
        O[0] != -7.0f) {
        fprintf(stderr, "FAIL: NaN in V was not cleanly rejected\n");
        exit(1);
    }
    V[2] = 1.0f;

    /* +Inf and -Inf in Q, K, V */
    Q[0] = INFINITY;
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, false) != KIRA_FA2_ERR_ARGS) {
        fprintf(stderr, "FAIL: +Inf in Q was not rejected\n");
        exit(1);
    }
    Q[0] = 0.5f;

    K[3] = -INFINITY;
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, false) != KIRA_FA2_ERR_ARGS) {
        fprintf(stderr, "FAIL: -Inf in K was not rejected\n");
        exit(1);
    }
    K[3] = 0.5f;

    V[7] = INFINITY;
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, false) != KIRA_FA2_ERR_ARGS) {
        fprintf(stderr, "FAIL: +Inf in V was not rejected\n");
        exit(1);
    }
    V[7] = 1.0f;

    /* NaN in second head of GQA must reject atomically without corrupting O */
    Q[12] = NAN;
    if (kira_fa2_forward_gqa(Q, K, V, O, 2, 2, 2, 2, 4, 2, false, 0) != KIRA_FA2_ERR_ARGS ||
        O[0] != -7.0f) {
        fprintf(stderr, "FAIL: NaN in GQA second head was not atomically rejected\n");
        exit(1);
    }
    Q[12] = 0.5f;

    /* Finite large Q/K that overflow intermediate dot product to +Inf must be rejected without NaN */
    for (size_t i = 0; i < 16; ++i) {
        Q[i] = 1e30f;
        K[i] = 1e30f;
        V[i] = 1.0f;
        O[i] = 1.0f;
    }
    if (kira_fa2_forward(Q, K, V, O, 4, 4, 4, 2, false) != KIRA_FA2_ERR_ARGS) {
        fprintf(stderr, "FAIL: non-finite intermediate QK^T score was not rejected\n");
        exit(1);
    }
    for (size_t i = 0; i < 4; ++i) {
        if (!isfinite(O[i])) {
            fprintf(stderr, "FAIL: non-finite value leaked into O after score overflow\n");
            exit(1);
        }
    }
}

int main(void) {
    const size_t tiles[] = { 4u, 7u, 16u };
    const size_t n_tiles = sizeof(tiles) / sizeof(tiles[0]);

    float max_err = 0.0f;
    float e;

    /* 1. Square attention: bidirectional & causal across block_kv = 4, 7, 16 */
    e = verify_case("square_bidir", 32, 32, 32, -1.5f, 1.5f, false, tiles, n_tiles);
    if (e > max_err) max_err = e;

    e = verify_case("square_causal", 32, 32, 32, -1.5f, 1.5f, true, tiles, n_tiles);
    if (e > max_err) max_err = e;

    /* 2. Rectangular attention (seq_q != seq_kv, non-power-of-two dims) */
    e = verify_case("rect_bidir", 19, 45, 24, -1.0f, 1.0f, false, tiles, n_tiles);
    if (e > max_err) max_err = e;

    e = verify_case("rect_causal", 19, 45, 24, -1.0f, 1.0f, true, tiles, n_tiles);
    if (e > max_err) max_err = e;

    /* 3. High-magnitude logits to stress online-softmax rescaling stability */
    e = verify_case("high_logit_causal", 24, 24, 16, -4.0f, 4.0f, true, tiles, n_tiles);
    if (e > max_err) max_err = e;

    /* 4. Large block_kv (> KIRA_FA2_STACK_TILE_CAP) to test heap scratch path */
    const size_t big_tile[] = { 160u };
    e = verify_case("heap_tile_bidir", 12, 20, 16, -1.0f, 1.0f, false, big_tile, 1u);
    if (e > max_err) max_err = e;

    /* 5. GQA + q_offset incremental decode / chunked prefill */
    e = verify_gqa_and_offset();
    if (e > max_err) max_err = e;

    /* 6. Causal tile skip telemetry & error handling */
    verify_causal_skip_and_errors();

    /* 7. Adversarial NaN/Inf input & intermediate score overflow rejection */
    verify_nonfinite_and_overflow_rejection();

    printf("PASS: test_flash_attn (causal & bidir, block_kv=4/7/16/160, GQA+offset, NaN/Inf/zero-dim guards, max_err=%.2e < 1e-5)\n",
           max_err);
    return 0;
}
