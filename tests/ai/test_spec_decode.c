#include "kira_spec_decode.h"

#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond) do {                                                \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);\
        return 1;                                                       \
    }                                                                   \
    g_checks++;                                                         \
} while (0)

static int test_all_accepted_and_bonus_token(void) {
    kira_spec_engine_t eng;
    CHECK(kira_spec_engine_init(&eng, NULL) == KIRA_SPEC_OK);
    CHECK(kira_spec_recommended_draft_len(&eng) == 4u);

    /* K = 3, V = 4; target matches or exceeds draft on drafted tokens */
    const int32_t draft_tokens[3] = { 1, 2, 0 };
    const float q[3 * 4] = {
        0.10f, 0.60f, 0.20f, 0.10f,
        0.10f, 0.10f, 0.70f, 0.10f,
        0.50f, 0.20f, 0.20f, 0.10f
    };
    const float p[4 * 4] = {
        0.10f, 0.70f, 0.10f, 0.10f, /* p(1)/q(1) = 7/6 -> min(1) = 1.0 */
        0.05f, 0.15f, 0.70f, 0.10f, /* p(2)/q(2) = 1.0 */
        0.40f, 0.30f, 0.20f, 0.10f, /* p(0)/q(0) = 0.8 */
        0.05f, 0.15f, 0.20f, 0.60f  /* bonus p[K]: token 3 has mass [0.40, 1.00] */
    };
    const float u[3] = { 0.99f, 0.99f, 0.75f }; /* all <= accept_prob */

    kira_spec_step_result_t res;
    CHECK(kira_spec_verify_step(&eng, 3, 4, draft_tokens, q, p, u, 0.50f, &res)
          == KIRA_SPEC_OK);

    CHECK(res.accepted_count == 3u);
    CHECK(res.emitted_count == 4u);
    CHECK(res.kv_rollback_count == 0u);
    CHECK(res.rejected_index == KIRA_SPEC_INVALID_TOKEN);
    CHECK(res.replacement_token == KIRA_SPEC_INVALID_TOKEN);
    CHECK(res.bonus_token == 3);
    CHECK(res.emitted_tokens[0] == 1);
    CHECK(res.emitted_tokens[1] == 2);
    CHECK(res.emitted_tokens[2] == 0);
    CHECK(res.emitted_tokens[3] == 3);
    CHECK(fabsf(res.step_accept_rate - 1.0f) < 1e-6f);
    /* First step EMA = 1.0 >= 0.75 -> K grows from 4 to 5 */
    CHECK(res.next_draft_len == 5u);
    CHECK(eng.total_bonus_tokens == 1u);
    CHECK(eng.total_rejections == 0u);
    return 0;
}

static int test_first_rejection_and_residual_resampling(void) {
    kira_spec_engine_t eng;
    CHECK(kira_spec_engine_init(&eng, NULL) == KIRA_SPEC_OK);

    /* K = 3, V = 4 */
    const int32_t draft_tokens[3] = { 0, 1, 2 };
    const float q[3 * 4] = {
        0.50f, 0.20f, 0.20f, 0.10f, /* step 0: p(0)=0.50 -> accept */
        0.10f, 0.60f, 0.20f, 0.10f, /* step 1: p(1)=0.20 -> ratio=1/3 */
        0.10f, 0.10f, 0.70f, 0.10f
    };
    const float p[4 * 4] = {
        0.50f, 0.20f, 0.20f, 0.10f,
        0.10f, 0.20f, 0.50f, 0.20f, /* diff = [0, -0.4, +0.3, +0.1], Z = 0.4, r = [0, 0, 0.75, 0.25] */
        0.10f, 0.10f, 0.70f, 0.10f,
        0.25f, 0.25f, 0.25f, 0.25f
    };

    /* Verify explicit residual helper first */
    float residual[4];
    float z = 0.0f;
    CHECK(kira_spec_compute_residual(&p[4], &q[4], residual, 4, &z) == KIRA_SPEC_OK);
    CHECK(fabsf(z - 0.40f) < 1e-6f);
    CHECK(fabsf(residual[0] - 0.00f) < 1e-6f);
    CHECK(fabsf(residual[1] - 0.00f) < 1e-6f);
    CHECK(fabsf(residual[2] - 0.75f) < 1e-6f);
    CHECK(fabsf(residual[3] - 0.25f) < 1e-6f);

    /* Reject at k = 1 (u[1] = 0.50 > 1/3); resample_u = 0.80 -> token 3 (since r[2]=0.75) */
    const float u[3] = { 0.40f, 0.50f, 0.01f };
    kira_spec_step_result_t res;
    CHECK(kira_spec_verify_step(&eng, 3, 4, draft_tokens, q, p, u, 0.80f, &res)
          == KIRA_SPEC_OK);

    CHECK(res.accepted_count == 1u);
    CHECK(res.emitted_count == 2u);
    CHECK(res.kv_rollback_count == 2u);
    CHECK(res.rejected_index == 1);
    CHECK(res.replacement_token == 3);
    CHECK(res.bonus_token == KIRA_SPEC_INVALID_TOKEN);
    CHECK(res.emitted_tokens[0] == 0);
    CHECK(res.emitted_tokens[1] == 3);
    CHECK(fabsf(res.residual_norm_z - 0.40f) < 1e-6f);

    /* With resample_u = 0.50 -> token 2 */
    CHECK(kira_spec_verify_step(&eng, 3, 4, draft_tokens, q, p, u, 0.50f, &res)
          == KIRA_SPEC_OK);
    CHECK(res.replacement_token == 2);
    CHECK(res.emitted_tokens[1] == 2);
    return 0;
}

static int test_exact_target_distribution_monte_carlo(void) {
    /*
     * Mathematical invariant of Leviathan/Chen speculative decoding:
     * For ANY draft distribution q and target distribution p (K = 1),
     * the marginal distribution of the first emitted token equals p EXACTLY.
     */
    const float q[5] = { 0.45f, 0.30f, 0.15f, 0.07f, 0.03f };
    const float p_rows[2 * 5] = {
        0.10f, 0.20f, 0.35f, 0.25f, 0.10f, /* target p[0] */
        0.20f, 0.20f, 0.20f, 0.20f, 0.20f  /* bonus p[1] */
    };

    kira_spec_engine_t eng;
    CHECK(kira_spec_engine_init(&eng, NULL) == KIRA_SPEC_OK);

    kira_spec_rng_t rng;
    kira_spec_rng_seed(&rng, UINT64_C(0x2800C0DE12345678));

    uint64_t counts[5] = { 0, 0, 0, 0, 0 };
    const uint64_t trials = 120000u;

    for (uint64_t t = 0; t < trials; ++t) {
        float u_draft = kira_spec_rng_next_f32(&rng);
        int32_t x = kira_spec_sample_categorical(q, 5, u_draft);
        CHECK(x >= 0 && x < 5);

        kira_spec_step_result_t res;
        CHECK(kira_spec_verify_step_rng(&eng, &rng, 1, 5, &x, q, p_rows, &res)
              == KIRA_SPEC_OK);
        CHECK(res.emitted_count >= 1u && res.emitted_count <= 2u);
        counts[res.emitted_tokens[0]] += 1u;
    }

    double tvd = 0.0;
    for (int i = 0; i < 5; ++i) {
        double empirical = (double)counts[i] / (double)trials;
        tvd += fabs(empirical - (double)p_rows[i]);
    }
    tvd *= 0.5;
    /* Total variation distance over 120k trials should be well under 0.01 */
    CHECK(tvd < 0.01);
    return 0;
}

static int test_adaptive_draft_length_clamping_1_to_8(void) {
    kira_spec_engine_t eng;
    CHECK(kira_spec_engine_init(&eng, NULL) == KIRA_SPEC_OK);
    CHECK(kira_spec_recommended_draft_len(&eng) == 4u);

    const float dist[9 * 2] = {
        0.8f, 0.2f, 0.8f, 0.2f, 0.8f, 0.2f, 0.8f, 0.2f,
        0.8f, 0.2f, 0.8f, 0.2f, 0.8f, 0.2f, 0.8f, 0.2f,
        0.8f, 0.2f
    };
    const int32_t toks[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    const float u_accept[8] = { 0.1f, 0.1f, 0.1f, 0.1f, 0.1f, 0.1f, 0.1f, 0.1f };

    /* Repeated 100% acceptance should grow K up to 8 and clamp at 8 */
    for (int step = 0; step < 10; ++step) {
        uint32_t k = kira_spec_recommended_draft_len(&eng);
        kira_spec_step_result_t res;
        CHECK(kira_spec_verify_step(&eng, k, 2, toks, dist, dist,
                                    u_accept, 0.1f, &res) == KIRA_SPEC_OK);
    }
    CHECK(kira_spec_recommended_draft_len(&eng) == 8u);
    CHECK(kira_spec_ema_accept_rate(&eng) > 0.99f);

    /* Now force 0% acceptance (target gives 0 probability to token 0) */
    const float p_reject[9 * 2] = {
        0.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f,
        0.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f, 1.0f,
        0.0f, 1.0f
    };
    for (int step = 0; step < 25; ++step) {
        uint32_t k = kira_spec_recommended_draft_len(&eng);
        kira_spec_step_result_t res;
        CHECK(kira_spec_verify_step(&eng, k, 2, toks, dist, p_reject,
                                    u_accept, 0.5f, &res) == KIRA_SPEC_OK);
        CHECK(res.accepted_count == 0u);
        CHECK(res.replacement_token == 1);
    }
    CHECK(kira_spec_recommended_draft_len(&eng) == 1u);
    CHECK(kira_spec_ema_accept_rate(&eng) < 0.05f);
    CHECK(kira_spec_tokens_per_step(&eng) > 1.0f);
    CHECK(kira_spec_overall_accept_rate(&eng) > 0.0f);

    /* Reset restores initial_draft_len and zeroes counters */
    CHECK(kira_spec_engine_reset(&eng) == KIRA_SPEC_OK);
    CHECK(kira_spec_recommended_draft_len(&eng) == 4u);
    CHECK(eng.total_steps == 0u);
    return 0;
}

static int test_softmax_and_error_handling(void) {
    const float logits[4] = { 1000.0f, 1001.0f, 1002.0f, 1000.0f };
    float probs[4];
    CHECK(kira_spec_softmax(logits, probs, 4, 1.0f) == KIRA_SPEC_OK);

    float sum = probs[0] + probs[1] + probs[2] + probs[3];
    CHECK(fabsf(sum - 1.0f) < 1e-5f);
    CHECK(probs[2] > probs[1] && probs[1] > probs[0]);
    CHECK(fabsf(probs[0] - probs[3]) < 1e-6f);

    /* Invalid arguments */
    kira_spec_engine_t eng;
    kira_spec_step_result_t res;
    CHECK(kira_spec_engine_init(NULL, NULL) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_engine_init(&eng, NULL) == KIRA_SPEC_OK);

    const int32_t bad_tok[1] = { 5 };
    const float u[1] = { 0.5f };
    CHECK(kira_spec_verify_step(&eng, 0, 4, bad_tok, probs, probs, u, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_verify_step(&eng, 9, 4, bad_tok, probs, probs, u, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_verify_step(&eng, 1, 4, bad_tok, probs, probs, u, 0.5f, &res)
          == KIRA_SPEC_ERR_RANGE);
    CHECK(kira_spec_softmax(logits, probs, 4, 0.0f) == KIRA_SPEC_ERR_ARGS);
    return 0;
}

static int test_adversarial_probabilities_and_div_by_zero(void) {
    kira_spec_engine_t eng;
    CHECK(kira_spec_engine_init(&eng, NULL) == KIRA_SPEC_OK);

    const int32_t tok0[1] = { 0 };
    const float u_mid[1] = { 0.5f };
    const float q_valid[4] = { 0.50f, 0.20f, 0.20f, 0.10f };
    const float p_valid[2 * 4] = {
        0.50f, 0.20f, 0.20f, 0.10f,
        0.25f, 0.25f, 0.25f, 0.25f
    };
    kira_spec_step_result_t res;

    /* 1. Reject NaN/Inf/negative probabilities in draft_probs & target_probs */
    const float q_nan_x[4] = { NAN, 0.50f, 0.25f, 0.25f };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_nan_x, p_valid, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);

    /* NaN at non-drafted index must still be rejected even when x would accept */
    const float q_nan_other[4] = { 0.50f, NAN, 0.25f, 0.25f };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_nan_other, p_valid, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);

    const float p_nan_x[2 * 4] = {
        NAN,   0.50f, 0.25f, 0.25f,
        0.25f, 0.25f, 0.25f, 0.25f
    };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_valid, p_nan_x, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);

    /* NaN in bonus row p[K] must return KIRA_SPEC_ERR_ARGS (not ERR_DEGEN) */
    const float p_nan_bonus[2 * 4] = {
        0.50f, 0.20f, 0.20f, 0.10f,
        0.25f, NAN,   0.25f, 0.50f
    };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_valid, p_nan_bonus, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);

    const float q_inf[4] = { INFINITY, 0.20f, 0.20f, 0.10f };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_inf, p_valid, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);

    const float p_neg[2 * 4] = {
        0.50f, -0.10f, 0.30f, 0.30f,
        0.25f,  0.25f, 0.25f, 0.25f
    };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_valid, p_neg, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);

    const float u_nan[1] = { NAN };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_valid, p_valid, u_nan, 0.5f, &res)
          == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_valid, p_valid, u_mid, NAN, &res)
          == KIRA_SPEC_ERR_ARGS);

    /* Engine counters must remain untouched after rejected calls */
    CHECK(eng.total_steps == 0u);

    /* 2. Reject NaN/Inf/negative and zero-sum residual in compute_residual & categorical */
    float residual[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    float z = -1.0f;
    CHECK(kira_spec_compute_residual(p_nan_x, q_valid, residual, 4, &z) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_compute_residual(p_valid, q_nan_x, residual, 4, &z) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_compute_residual(p_neg, q_valid, residual, 4, &z) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_compute_residual(p_valid, q_inf, residual, 4, &z) == KIRA_SPEC_ERR_ARGS);

    /* Zero-sum residual (p == q) must return KIRA_SPEC_ERR_DEGEN and zero residual */
    CHECK(kira_spec_compute_residual(q_valid, q_valid, residual, 4, &z) == KIRA_SPEC_ERR_DEGEN);
    CHECK(fabsf(z) < 1e-12f);
    CHECK(residual[0] == 0.0f && residual[1] == 0.0f &&
          residual[2] == 0.0f && residual[3] == 0.0f);

    CHECK(kira_spec_sample_categorical(q_nan_x, 4, 0.5f) == KIRA_SPEC_INVALID_TOKEN);
    CHECK(kira_spec_sample_categorical(q_inf, 4, 0.5f) == KIRA_SPEC_INVALID_TOKEN);
    CHECK(kira_spec_sample_categorical(p_neg, 4, 0.5f) == KIRA_SPEC_INVALID_TOKEN);

    /* 3. Guard p_draft == 0.0f against division-by-zero */
    /* 3a. p_draft(x) == 0.0f, p_target(x) > 0.0f -> accept cleanly with ratio clamped to 1.0 */
    const float q_zero_x[4] = { 0.0f, 0.40f, 0.40f, 0.20f };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_zero_x, p_valid, u_mid, 0.5f, &res)
          == KIRA_SPEC_OK);
    CHECK(res.accepted_count == 1u);
    CHECK(res.emitted_count == 2u);
    CHECK(res.emitted_tokens[0] == 0);
    CHECK(res.bonus_token >= 0 && res.bonus_token < 4);

    /* 3b. p_draft(x) == 0.0f, p_target(x) == 0.0f -> reject cleanly, resample residual */
    const float p_zero_x[2 * 4] = {
        0.0f,  0.10f, 0.10f, 0.80f, /* diff = [0, -0.3, -0.3, +0.6], Z = 0.6 -> token 3 */
        0.25f, 0.25f, 0.25f, 0.25f
    };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_zero_x, p_zero_x, u_mid, 0.5f, &res)
          == KIRA_SPEC_OK);
    CHECK(res.accepted_count == 0u);
    CHECK(res.rejected_index == 0);
    CHECK(res.replacement_token == 3);
    CHECK(fabsf(res.residual_norm_z - 0.60f) < 1e-6f);

    /* 3c. p_draft(x) == 0.0f, p_target(x) == 0.0f, p == q (zero-sum residual) -> fallback to p */
    const float p_same_zero_x[2 * 4] = {
        0.0f,  0.40f, 0.40f, 0.20f,
        0.25f, 0.25f, 0.25f, 0.25f
    };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_zero_x, p_same_zero_x, u_mid, 0.5f, &res)
          == KIRA_SPEC_OK);
    CHECK(res.accepted_count == 0u);
    CHECK(res.rejected_index == 0);
    CHECK(res.replacement_token == 2);
    CHECK(fabsf(res.residual_norm_z) < 1e-12f);

    /* 3d. p_draft == 0 and all-zero target distribution -> KIRA_SPEC_ERR_DEGEN */
    const float p_all_zero[2 * 4] = {
        0.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 0.0f, 0.0f
    };
    CHECK(kira_spec_verify_step(&eng, 1, 4, tok0, q_zero_x, p_all_zero, u_mid, 0.5f, &res)
          == KIRA_SPEC_ERR_DEGEN);
    return 0;
}

static int test_ngram_drafter_repetitive_json_and_code(void) {
    kira_spec_ngram_drafter_t drafter;

    /* Bounds validation for n in [4, 12] */
    CHECK(kira_spec_ngram_init(NULL, 4u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_ngram_init(&drafter, 3u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_ngram_init(&drafter, 13u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_spec_ngram_init(&drafter, 4u) == KIRA_SPEC_OK);

    /*
     * Simulated repetitive JSON/code token stream:
     *   {"id": 1, "name": "alpha", "ok": true, "role": "dev"},
     * followed by the repeated prefix {"id": 1
     */
    const int32_t json_rec[] = {
        10, 11, 12, 101, 13, 14, 12, 201, 13, 15, 12, 16, 13, 17, 12, 301, 18
    };
    CHECK(kira_spec_ngram_ingest(&drafter, json_rec,
                                 sizeof(json_rec) / sizeof(json_rec[0])) == KIRA_SPEC_OK);

    /* Re-ingest the 4-token prefix [10, 11, 12, 101] and propose from ring tail */
    const int32_t repeat_prefix[4] = { 10, 11, 12, 101 };
    CHECK(kira_spec_ngram_ingest(&drafter, repeat_prefix, 4u) == KIRA_SPEC_OK);

    int32_t proposed[KIRA_SPEC_MAX_DRAFT_LEN];
    /* Request k_max = 12 -> must clamp to KIRA_SPEC_MAX_DRAFT_LEN (8) */
    size_t n_prop = kira_spec_ngram_propose(&drafter, NULL, 0u, 0.80f, 12u, proposed);
    CHECK(n_prop == KIRA_SPEC_MAX_DRAFT_LEN);
    const int32_t expected[8] = { 13, 14, 12, 201, 13, 15, 12, 16 };
    for (size_t i = 0; i < 8u; ++i) {
        CHECK(proposed[i] == expected[i]);
    }
    CHECK(drafter.hits == 1u);

    /* Explicit context slice with k_max = 5 */
    const int32_t ctx_slice[6] = { 999, 998, 13, 14, 12, 201 };
    n_prop = kira_spec_ngram_propose(&drafter, ctx_slice, 6u, 0.35f, 5u, proposed);
    CHECK(n_prop == 5u);
    CHECK(proposed[0] == 13);
    CHECK(proposed[1] == 15);
    CHECK(proposed[2] == 12);
    CHECK(proposed[3] == 16);
    CHECK(proposed[4] == 13);

    /* Verify upper bound n = 12 on repetitive code boilerplate */
    kira_spec_ngram_drafter_t drafter12;
    CHECK(kira_spec_ngram_init(&drafter12, 12u) == KIRA_SPEC_OK);
    const int32_t code_block[18] = {
        50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61,
        70, 71, 72, 73, 74, 75
    };
    CHECK(kira_spec_ngram_ingest(&drafter12, code_block, 18u) == KIRA_SPEC_OK);
    n_prop = kira_spec_ngram_propose(&drafter12, code_block, 12u, 0.90f, 8u, proposed);
    CHECK(n_prop == 6u);
    for (size_t i = 0; i < 6u; ++i) {
        CHECK(proposed[i] == 70 + (int32_t)i);
    }
    return 0;
}

static int test_ngram_drafter_ema_auto_bypass(void) {
    kira_spec_ngram_drafter_t drafter;
    CHECK(kira_spec_ngram_init(&drafter, 4u) == KIRA_SPEC_OK);

    const int32_t stream[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4 };
    CHECK(kira_spec_ngram_ingest(&drafter, stream, 12u) == KIRA_SPEC_OK);

    int32_t proposed[KIRA_SPEC_MAX_DRAFT_LEN];
    /* Strictly below 0.35f -> must auto-bypass and return 0 */
    CHECK(kira_spec_ngram_propose(&drafter, NULL, 0u, 0.349f, 8u, proposed) == 0u);
    CHECK(kira_spec_ngram_propose(&drafter, NULL, 0u, 0.00f, 8u, proposed) == 0u);
    CHECK(kira_spec_ngram_propose(&drafter, NULL, 0u, -0.10f, 8u, proposed) == 0u);
    CHECK(kira_spec_ngram_propose(&drafter, NULL, 0u, NAN, 8u, proposed) == 0u);
    CHECK(drafter.bypasses == 4u);
    CHECK(drafter.hits == 0u);

    /* At exact threshold 0.35f -> allowed to propose */
    size_t n_prop = kira_spec_ngram_propose(&drafter, NULL, 0u, 0.35f, 4u, proposed);
    CHECK(n_prop == 4u);
    CHECK(proposed[0] == 5 && proposed[1] == 6 &&
          proposed[2] == 7 && proposed[3] == 8);
    CHECK(drafter.hits == 1u);
    return 0;
}

static int test_ngram_drafter_reset_session_isolation(void) {
    kira_spec_ngram_drafter_t drafter;
    CHECK(kira_spec_ngram_init(&drafter, 4u) == KIRA_SPEC_OK);

    const int32_t secret_session[12] = {
        401, 402, 403, 404, 901, 902, 903, 904, 401, 402, 403, 404
    };
    CHECK(kira_spec_ngram_ingest(&drafter, secret_session, 12u) == KIRA_SPEC_OK);

    int32_t proposed[KIRA_SPEC_MAX_DRAFT_LEN];
    CHECK(kira_spec_ngram_propose(&drafter, NULL, 0u, 0.90f, 4u, proposed) == 4u);
    CHECK(proposed[0] == 901);

    /* Reset must scrub all ring buffer tokens, hash slots, and counters */
    CHECK(kira_spec_ngram_reset(&drafter) == KIRA_SPEC_OK);
    CHECK(drafter.ngram_len == 4u);
    CHECK(drafter.total_tokens == 0u);
    CHECK(drafter.table_used == 0u);
    CHECK(drafter.hits == 0u);
    CHECK(drafter.misses == 0u);
    CHECK(drafter.bypasses == 0u);

    for (size_t i = 0; i < KIRA_SPEC_NGRAM_RING_CAP; ++i) {
        CHECK(drafter.ring[i] == 0);
    }
    for (size_t i = 0; i < KIRA_SPEC_NGRAM_TABLE_CAP; ++i) {
        CHECK(drafter.table[i].hash == 0u);
        CHECK(drafter.table[i].end_pos == 0u);
    }

    /* Old session prefix must yield 0 tokens after reset */
    const int32_t old_prefix[4] = { 401, 402, 403, 404 };
    CHECK(kira_spec_ngram_propose(&drafter, old_prefix, 4u, 0.90f, 4u, proposed) == 0u);

    /* New session works cleanly and cannot see old session data */
    const int32_t new_session[10] = { 701, 702, 703, 704, 801, 802, 701, 702, 703, 704 };
    CHECK(kira_spec_ngram_ingest(&drafter, new_session, 10u) == KIRA_SPEC_OK);
    CHECK(kira_spec_ngram_propose(&drafter, old_prefix, 4u, 0.90f, 4u, proposed) == 0u);
    CHECK(kira_spec_ngram_propose(&drafter, NULL, 0u, 0.90f, 4u, proposed) == 4u);
    CHECK(proposed[0] == 801 && proposed[1] == 802 &&
          proposed[2] == 701 && proposed[3] == 702);

    /* Ring wrap-around evicts stale entries cleanly without false hits */
    for (int32_t i = 0; i < (int32_t)(KIRA_SPEC_NGRAM_RING_CAP + 32u); ++i) {
        int32_t tok = 10000 + i;
        CHECK(kira_spec_ngram_ingest(&drafter, &tok, 1u) == KIRA_SPEC_OK);
    }
    const int32_t evicted_prefix[4] = { 701, 702, 703, 704 };
    CHECK(kira_spec_ngram_propose(&drafter, evicted_prefix, 4u, 0.90f, 4u, proposed) == 0u);
    return 0;
}

static int test_sam_ctx_copy_repeated_code_and_logs(void) {
    kira_sam_ctx_t sam;
    kira_sam_init(&sam);
    CHECK(sam.count == 0u);

    /* Repeated C code + structured log patterns */
    const uint32_t code_and_log_stream[] = {
        /* Code block: if ( rc != 0 ) { return -1 ; } */
        100u, 101u, 102u, 103u, 104u, 105u, 106u, 107u, 108u, 109u, 110u,
        /* Log line 1: [INFO] svc=auth status=OK lat=12 */
        200u, 201u, 202u, 203u, 204u, 205u, 206u, 207u,
        /* Shorter recent suffix [102, 103] with different continuation [900, 901] */
        102u, 103u, 900u, 901u,
        /* Log line 2 (same 4-token prefix, newer continuation [304, 305, 306]) */
        200u, 201u, 202u, 203u, 304u, 305u, 306u
    };
    const size_t stream_len = sizeof(code_and_log_stream) / sizeof(code_and_log_stream[0]);
    for (size_t i = 0u; i < stream_len; ++i) {
        CHECK(kira_sam_push(&sam, code_and_log_stream[i]) == 0);
    }
    CHECK(sam.count == stream_len);

    /* 1. Longest suffix match beats shorter more-recent match:
     *    suffix [100, 101, 102, 103] matches length 4 at start -> drafts 104..109 */
    const uint32_t code_suffix[4] = { 100u, 101u, 102u, 103u };
    uint32_t draft[8];
    memset(draft, 0, sizeof(draft));
    draft[6] = 0xDEADBEEFu;
    size_t n_draft = kira_sam_ctx_copy(&sam, code_suffix, 4u, draft, 6u);
    CHECK(n_draft == 6u);
    CHECK(draft[0] == 104u && draft[1] == 105u && draft[2] == 106u &&
          draft[3] == 107u && draft[4] == 108u && draft[5] == 109u);
    /* Must not write past max_draft */
    CHECK(draft[6] == 0xDEADBEEFu);

    /* 2. Tie-breaker by recency: [200, 201, 202, 203] appears twice;
     *    must draft newer log continuation [304, 305, 306] */
    const uint32_t log_suffix[4] = { 200u, 201u, 202u, 203u };
    n_draft = kira_sam_ctx_copy(&sam, log_suffix, 4u, draft, 8u);
    CHECK(n_draft == 3u);
    CHECK(draft[0] == 304u && draft[1] == 305u && draft[2] == 306u);

    /* 3. Exact 2-token suffix match drafts continuation from most recent hit */
    const uint32_t short_suffix[2] = { 102u, 103u };
    n_draft = kira_sam_ctx_copy(&sam, short_suffix, 2u, draft, 2u);
    CHECK(n_draft == 2u);
    CHECK(draft[0] == 900u && draft[1] == 901u);

    return 0;
}

static int test_sam_ctx_copy_unknown_and_bounds(void) {
    kira_sam_ctx_t sam;
    kira_sam_init(NULL); /* must be safe no-op */
    kira_sam_init(&sam);

    uint32_t draft[4] = { 0u, 0u, 0u, 0u };
    const uint32_t pat[3] = { 500u, 501u, 502u };

    /* NULL / empty / short suffix guards */
    CHECK(kira_sam_push(NULL, 1u) == -1);
    CHECK(kira_sam_ctx_copy(NULL, pat, 3u, draft, 4u) == 0u);
    CHECK(kira_sam_ctx_copy(&sam, NULL, 3u, draft, 4u) == 0u);
    CHECK(kira_sam_ctx_copy(&sam, pat, 3u, NULL, 4u) == 0u);
    CHECK(kira_sam_ctx_copy(&sam, pat, 3u, draft, 0u) == 0u);
    CHECK(kira_sam_ctx_copy(&sam, pat, 0u, draft, 4u) == 0u);
    CHECK(kira_sam_ctx_copy(&sam, pat, 1u, draft, 4u) == 0u);
    CHECK(kira_sam_ctx_copy(&sam, pat, 3u, draft, 4u) == 0u);

    /* Push small stream */
    const uint32_t base[6] = { 10u, 20u, 30u, 40u, 50u, 60u };
    for (size_t i = 0u; i < 6u; ++i) {
        CHECK(kira_sam_push(&sam, base[i]) == 0);
    }

    /* Unknown pattern returns 0 */
    const uint32_t unknown[3] = { 777u, 888u, 999u };
    CHECK(kira_sam_ctx_copy(&sam, unknown, 3u, draft, 4u) == 0u);

    /* Single-token match only (length 1) must return 0 (min length 2) */
    const uint32_t single_match[2] = { 999u, 30u };
    CHECK(kira_sam_ctx_copy(&sam, single_match, 2u, draft, 4u) == 0u);

    /* Match at very end of buffer with 0 continuation tokens must return 0 */
    const uint32_t tail_only[2] = { 50u, 60u };
    CHECK(kira_sam_ctx_copy(&sam, tail_only, 2u, draft, 4u) == 0u);

    /* Bounded capacity check: fill to KIRA_SAM_MAX_TOKENS, next push returns -1 */
    kira_sam_init(&sam);
    for (uint32_t i = 0u; i < KIRA_SAM_MAX_TOKENS; ++i) {
        CHECK(kira_sam_push(&sam, 1000u + (i % 64u)) == 0);
    }
    CHECK(sam.count == KIRA_SAM_MAX_TOKENS);
    CHECK(kira_sam_push(&sam, 42u) == -1);
    CHECK(sam.count == KIRA_SAM_MAX_TOKENS);

    /* Query at full capacity still drafts exact continuation */
    const uint32_t full_suffix[3] = { 1010u, 1011u, 1012u };
    size_t n_draft = kira_sam_ctx_copy(&sam, full_suffix, 3u, draft, 4u);
    CHECK(n_draft == 4u);
    CHECK(draft[0] == 1013u && draft[1] == 1014u &&
          draft[2] == 1015u && draft[3] == 1016u);
    return 0;
}

static int test_sd_ctrl_nan_inf_and_clamping(void) {
    kira_sd_ctrl_t ctrl;

    /* Invalid init arguments */
    CHECK(kira_sd_ctrl_init(NULL, 1u, 8u, 4u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_sd_ctrl_init(&ctrl, 5u, 4u, 4u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_sd_ctrl_init(&ctrl, 1u, KIRA_SPEC_MAX_DRAFT_LEN + 1u, 4u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_sd_ctrl_update(NULL, 0.5f) == 0u);

    /* Initial draft_len clamps cleanly to [min, max] */
    CHECK(kira_sd_ctrl_init(&ctrl, 2u, 6u, 0u) == KIRA_SPEC_OK);
    CHECK(ctrl.draft_len == 2u);
    CHECK(kira_sd_ctrl_init(&ctrl, 2u, 6u, 99u) == KIRA_SPEC_OK);
    CHECK(ctrl.draft_len == 6u);

    /* Standard [0, 8] controller starting at 4 */
    CHECK(kira_sd_ctrl_init(&ctrl, 0u, 8u, 4u) == KIRA_SPEC_OK);
    CHECK(ctrl.draft_len == 4u);

    /* NaN / +Inf / -Inf inputs must be ignored without corrupting state */
    CHECK(kira_sd_ctrl_update(&ctrl, NAN) == 4u);
    CHECK(kira_sd_ctrl_update(&ctrl, INFINITY) == 4u);
    CHECK(kira_sd_ctrl_update(&ctrl, -INFINITY) == 4u);
    CHECK(kira_sd_ctrl_update(&ctrl, -NAN) == 4u);
    CHECK(ctrl.rejected_nonfinite == 4u);
    CHECK(ctrl.total_updates == 0u);
    CHECK(isfinite(ctrl.ema_accept_rate));

    /* Out-of-range finite rates clamp to [0, 1] and grow cleanly to max (8) */
    for (int i = 0; i < 16; ++i) {
        uint32_t k = kira_sd_ctrl_update(&ctrl, 5.0f);
        CHECK(k <= 8u);
    }
    CHECK(ctrl.draft_len == 8u);
    CHECK(ctrl.ema_accept_rate <= 1.0f && ctrl.ema_accept_rate >= 0.99f);

    /* Non-finite injection at max keeps draft_len == 8 and EMA finite */
    CHECK(kira_sd_ctrl_update(&ctrl, NAN) == 8u);
    CHECK(isfinite(ctrl.ema_accept_rate));

    /* Negative finite rates clamp to 0.0f and shrink cleanly to min (0) */
    for (int i = 0; i < 40; ++i) {
        uint32_t k = kira_sd_ctrl_update(&ctrl, -2.5f);
        CHECK(k <= 8u);
    }
    CHECK(ctrl.draft_len == 0u);
    CHECK(ctrl.ema_accept_rate >= 0.0f && ctrl.ema_accept_rate < 0.05f);
    return 0;
}

static int test_sd_ctrl_hysteresis_no_oscillation(void) {
    kira_sd_ctrl_t ctrl;
    CHECK(kira_sd_ctrl_init(&ctrl, 1u, 8u, 4u) == KIRA_SPEC_OK);

    /* 1. Single-step spike above grow_threshold does NOT step K (hysteresis_steps = 2) */
    CHECK(kira_sd_ctrl_update(&ctrl, 0.80f) == 4u); /* ema = 0.80 >= 0.75 -> grow_streak = 1 */
    CHECK(ctrl.grow_streak == 1u);
    CHECK(kira_sd_ctrl_update(&ctrl, 0.40f) == 4u); /* ema = 0.70 (deadband) -> streak = 0 */
    CHECK(ctrl.grow_streak == 0u);
    CHECK(ctrl.draft_len == 4u);

    /* 2. Alternating noisy acceptance rates must NOT oscillate draft_len */
    for (int i = 0; i < 30; ++i) {
        float rate = (i % 2 == 0) ? 0.90f : 0.15f;
        uint32_t k = kira_sd_ctrl_update(&ctrl, rate);
        CHECK(k == 4u);
    }

    /* 3. Two consecutive updates >= grow_threshold step K from 4 -> 5 */
    CHECK(kira_sd_ctrl_init(&ctrl, 1u, 8u, 4u) == KIRA_SPEC_OK);
    CHECK(kira_sd_ctrl_update(&ctrl, 0.95f) == 4u);
    CHECK(kira_sd_ctrl_update(&ctrl, 0.95f) == 5u);
    CHECK(ctrl.grow_streak == 0u);

    /* 4. Single-step dip <= shrink_threshold does NOT shrink K; two consecutive dips do */
    CHECK(kira_sd_ctrl_init(&ctrl, 1u, 8u, 4u) == KIRA_SPEC_OK);
    CHECK(kira_sd_ctrl_update(&ctrl, 0.20f) == 4u); /* ema = 0.20 <= 0.35 -> shrink_streak = 1 */
    CHECK(ctrl.shrink_streak == 1u);
    CHECK(kira_sd_ctrl_update(&ctrl, 1.00f) == 4u); /* ema = 0.40 (deadband) -> streak = 0 */
    CHECK(ctrl.shrink_streak == 0u);
    CHECK(kira_sd_ctrl_update(&ctrl, 0.10f) == 4u); /* ema = 0.325 <= 0.35 -> shrink_streak = 1 */
    CHECK(kira_sd_ctrl_update(&ctrl, 0.10f) == 3u); /* ema = 0.26875 <= 0.35 -> K shrinks to 3 */
    CHECK(ctrl.shrink_streak == 0u);
    return 0;
}

static int test_tr_token_recycling_hit_and_max_nodes_cap(void) {
    const uint64_t PRIV_TAG  = UINT64_C(0x5052495600000001);
    const uint64_t OTHER_TAG = UINT64_C(0x5052495600000002);
    kira_tr_ctx_t tr;

    CHECK(kira_tr_init(NULL, PRIV_TAG, 65536u) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_tr_init(&tr, PRIV_TAG, 65536u) == KIRA_SPEC_OK);
    CHECK(tr.seq_tag == PRIV_TAG);
    CHECK(tr.active_entries == 0u);

    /* Record 5-hop chain using >32K vocab IDs to verify full vocab-ID tagging */
    const uint32_t c0[2] = { 40001u, 40099u };
    const uint32_t c1[2] = { 40002u, 40098u };
    const uint32_t c2[1] = { 40003u };
    const uint32_t c3[1] = { 40004u };
    const uint32_t c4[1] = { 40005u };
    CHECK(kira_tr_record(&tr, PRIV_TAG, 40000u, c0, 2u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, PRIV_TAG, 40001u, c1, 2u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, PRIV_TAG, 40002u, c2, 1u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, PRIV_TAG, 40003u, c3, 1u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, PRIV_TAG, 40004u, c4, 1u) == KIRA_SPEC_OK);
    CHECK(tr.active_entries == 5u);

    /* Vocab bounds enforcement */
    const uint32_t bad_cand[1] = { 65536u };
    CHECK(kira_tr_record(&tr, PRIV_TAG, 65536u, c0, 1u) == KIRA_SPEC_ERR_RANGE);
    CHECK(kira_tr_record(&tr, PRIV_TAG, 40000u, bad_cand, 1u) == KIRA_SPEC_ERR_RANGE);

    /* Wrong seq_tag must be rejected on both record and draft */
    CHECK(kira_tr_record(&tr, OTHER_TAG, 10u, c0, 1u) == KIRA_SPEC_ERR_ARGS);

    uint32_t draft[8];
    for (size_t i = 0u; i < 8u; ++i) {
        draft[i] = 0xCAFEBABEu;
    }
    CHECK(kira_tr_draft(&tr, OTHER_TAG, 40000u, draft, 4u) == 0u);
    CHECK(tr.misses == 1u);

    /* Request max_nodes = 8 -> hard CPU cap must clamp to KIRA_TR_MAX_NODES (4) */
    size_t n_draft = kira_tr_draft(&tr, PRIV_TAG, 40000u, draft, 8u);
    CHECK(n_draft == KIRA_TR_MAX_NODES);
    CHECK(draft[0] == 40001u && draft[1] == 40002u &&
          draft[2] == 40003u && draft[3] == 40004u);
    CHECK(draft[4] == 0xCAFEBABEu);
    CHECK(tr.hits == 1u);

    /* Request smaller max_nodes = 2 respects caller bound */
    n_draft = kira_tr_draft(&tr, PRIV_TAG, 40000u, draft, 2u);
    CHECK(n_draft == 2u);
    CHECK(draft[0] == 40001u && draft[1] == 40002u);
    return 0;
}

static int test_tr_switch_session_quar_to_priv_zero_leak(void) {
    const uint64_t SEQ_QUAR_TAG = UINT64_C(0x5345515F51554152);
    const uint64_t SEQ_PRIV_TAG = UINT64_C(0x5345515F50524956);
    kira_tr_ctx_t tr;

    CHECK(kira_tr_init(&tr, SEQ_QUAR_TAG, 100000u) == KIRA_SPEC_OK);

    /* Populate sensitive SEQ_QUAR token chains */
    const uint32_t q1[2] = { 200u, 201u };
    const uint32_t q2[2] = { 300u, 301u };
    const uint32_t q3[1] = { 400u };
    CHECK(kira_tr_record(&tr, SEQ_QUAR_TAG, 100u, q1, 2u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, SEQ_QUAR_TAG, 200u, q2, 2u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, SEQ_QUAR_TAG, 300u, q3, 1u) == KIRA_SPEC_OK);

    uint32_t draft[4] = { 0u, 0u, 0u, 0u };
    CHECK(kira_tr_draft(&tr, SEQ_QUAR_TAG, 100u, draft, 4u) == 3u);
    CHECK(draft[0] == 200u && draft[1] == 300u && draft[2] == 400u);

    /* Before switch, PRIV cannot read SEQ_QUAR entries */
    CHECK(kira_tr_draft(&tr, SEQ_PRIV_TAG, 100u, draft, 4u) == 0u);

    /* Switch session from SEQ_QUAR -> SEQ_PRIV: MUST volatile-wipe all entries */
    CHECK(kira_tr_switch_session(NULL, SEQ_PRIV_TAG) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_tr_switch_session(&tr, SEQ_PRIV_TAG) == KIRA_SPEC_OK);
    CHECK(tr.seq_tag == SEQ_PRIV_TAG);
    CHECK(tr.active_entries == 0u);
    CHECK(tr.hits == 0u);
    CHECK(tr.misses == 0u);
    CHECK(tr.session_wipes == 1u);

    /* Exhaustively verify every single table slot is zeroed in memory */
    for (size_t i = 0u; i < KIRA_TR_TABLE_CAP; ++i) {
        CHECK(tr.table[i].key_token == 0u);
        CHECK(tr.table[i].valid_count == 0u);
        for (size_t j = 0u; j < KIRA_TR_TOPK; ++j) {
            CHECK(tr.table[i].next_tokens[j] == 0u);
        }
    }

    /* Zero cross-session leak: prior SEQ_QUAR anchor yields 0 in PRIV and QUAR */
    CHECK(kira_tr_draft(&tr, SEQ_PRIV_TAG, 100u, draft, 4u) == 0u);
    CHECK(kira_tr_draft(&tr, SEQ_QUAR_TAG, 100u, draft, 4u) == 0u);

    /* Fresh PRIV session works normally without seeing any prior QUAR data */
    const uint32_t p1[1] = { 501u };
    const uint32_t p2[1] = { 502u };
    CHECK(kira_tr_record(&tr, SEQ_PRIV_TAG, 500u, p1, 1u) == KIRA_SPEC_OK);
    CHECK(kira_tr_record(&tr, SEQ_PRIV_TAG, 501u, p2, 1u) == KIRA_SPEC_OK);
    CHECK(kira_tr_draft(&tr, SEQ_PRIV_TAG, 500u, draft, 4u) == 2u);
    CHECK(draft[0] == 501u && draft[1] == 502u);
    CHECK(kira_tr_draft(&tr, SEQ_PRIV_TAG, 100u, draft, 4u) == 0u);
    return 0;
}

static int test_sd_txgate_commit_and_atomic_rollback(void) {
    kira_sd_txgate_t g;

    /* NULL guards and default init */
    kira_sd_txgate_init(NULL, 0u);
    CHECK(!kira_sd_txgate_should_draft(NULL));

    kira_sd_txgate_init(&g, 0u);
    CHECK(g.min_speedup_x100 == 100u);
    CHECK(g.ema_speedup_x100 == 120u);
    CHECK(!g.active);
    CHECK(g.commits == 0u);
    CHECK(g.rollbacks == 0u);
    CHECK(kira_sd_txgate_should_draft(&g));

    /* Commit/rollback without active transaction must fail */
    uint32_t kv_pos = 128u;
    kira_grammar_dfa_snap_t dfa = { 7u, true };
    CHECK(kira_sd_txgate_commit_or_rollback(&g, true, 140u, &kv_pos, &dfa)
          == KIRA_SPEC_ERR_ARGS);

    /* 1. Commit path: kv_pos and dfa advance and remain committed */
    CHECK(kira_sd_txgate_begin(NULL, kv_pos, dfa) == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_sd_txgate_begin(&g, kv_pos, dfa) == KIRA_SPEC_OK);
    CHECK(g.active);
    CHECK(g.saved_kv_pos == 128u);
    CHECK(g.saved_dfa.state == 7u && g.saved_dfa.trigger_active);

    /* Nested begin while active must fail without clobbering snapshot */
    kira_grammar_dfa_snap_t other_dfa = { 99u, false };
    CHECK(kira_sd_txgate_begin(&g, 999u, other_dfa) == KIRA_SPEC_ERR_ARGS);
    CHECK(g.saved_kv_pos == 128u);
    CHECK(g.saved_dfa.state == 7u && g.saved_dfa.trigger_active);

    /* Simulate speculative draft advancing KV position and E7 DFA state */
    kv_pos = 132u;
    dfa.state = 11u;
    dfa.trigger_active = false;

    /* Commit with observed_speedup_x100 = 160 -> ema = (3*120 + 160)/4 = 130 */
    CHECK(kira_sd_txgate_commit_or_rollback(&g, true, 160u, &kv_pos, &dfa)
          == KIRA_SPEC_OK);
    CHECK(!g.active);
    CHECK(g.commits == 1u);
    CHECK(g.rollbacks == 0u);
    CHECK(g.ema_speedup_x100 == 130u);
    CHECK(kv_pos == 132u);
    CHECK(dfa.state == 11u && !dfa.trigger_active);

    /* 2. Atomic rollback path: rejection restores BOTH kv_pos and dfa_snap */
    CHECK(kira_sd_txgate_begin(&g, kv_pos, dfa) == KIRA_SPEC_OK);
    kv_pos = 136u;
    dfa.state = 42u;
    dfa.trigger_active = true;

    /* NULL io pointers on rollback must fail without mutating gate state */
    CHECK(kira_sd_txgate_commit_or_rollback(&g, false, 90u, NULL, &dfa)
          == KIRA_SPEC_ERR_ARGS);
    CHECK(kira_sd_txgate_commit_or_rollback(&g, false, 90u, &kv_pos, NULL)
          == KIRA_SPEC_ERR_ARGS);
    CHECK(g.active);

    /* Reject with observed_speedup_x100 = 90 -> ema = (3*130 + 90)/4 = 120 */
    CHECK(kira_sd_txgate_commit_or_rollback(&g, false, 90u, &kv_pos, &dfa)
          == KIRA_SPEC_OK);
    CHECK(!g.active);
    CHECK(g.commits == 1u);
    CHECK(g.rollbacks == 1u);
    CHECK(g.ema_speedup_x100 == 120u);
    CHECK(kv_pos == 132u);
    CHECK(dfa.state == 11u && !dfa.trigger_active);
    return 0;
}

static int test_sd_txgate_ema_speedup_disables_speculation(void) {
    kira_sd_txgate_t g;
    kira_sd_txgate_init(&g, 0u); /* min_speedup_x100 = 100 (1.00x), ema = 120 */
    CHECK(kira_sd_txgate_should_draft(&g));

    uint32_t kv_pos = 64u;
    kira_grammar_dfa_snap_t dfa = { 3u, false };

    /* Step 1: obs = 60 -> ema = (3*120 + 60)/4 = 105 (>= 100, still enabled) */
    CHECK(kira_sd_txgate_begin(&g, kv_pos, dfa) == KIRA_SPEC_OK);
    kv_pos = 68u;
    dfa.state = 9u;
    dfa.trigger_active = true;
    CHECK(kira_sd_txgate_commit_or_rollback(&g, false, 60u, &kv_pos, &dfa)
          == KIRA_SPEC_OK);
    CHECK(g.ema_speedup_x100 == 105u);
    CHECK(kv_pos == 64u && dfa.state == 3u && !dfa.trigger_active);
    CHECK(kira_sd_txgate_should_draft(&g));

    /* Step 2: obs = 60 -> ema = (3*105 + 60)/4 = 93 (< 100 -> speculation disabled) */
    CHECK(kira_sd_txgate_begin(&g, kv_pos, dfa) == KIRA_SPEC_OK);
    kv_pos = 72u;
    dfa.state = 15u;
    CHECK(kira_sd_txgate_commit_or_rollback(&g, false, 60u, &kv_pos, &dfa)
          == KIRA_SPEC_OK);
    CHECK(g.ema_speedup_x100 == 93u);
    CHECK(kv_pos == 64u && dfa.state == 3u && !dfa.trigger_active);
    CHECK(!kira_sd_txgate_should_draft(&g));
    CHECK(g.rollbacks == 2u);

    /* Custom threshold (e.g. 115 -> 1.15x) respected by should_draft */
    kira_sd_txgate_t g2;
    kira_sd_txgate_init(&g2, 115u);
    CHECK(g2.min_speedup_x100 == 115u);
    CHECK(g2.ema_speedup_x100 == 120u);
    CHECK(kira_sd_txgate_should_draft(&g2));
    CHECK(kira_sd_txgate_begin(&g2, kv_pos, dfa) == KIRA_SPEC_OK);
    /* obs = 80 -> ema = (3*120 + 80)/4 = 110 (< 115 -> disabled) */
    CHECK(kira_sd_txgate_commit_or_rollback(&g2, false, 80u, &kv_pos, &dfa)
          == KIRA_SPEC_OK);
    CHECK(g2.ema_speedup_x100 == 110u);
    CHECK(!kira_sd_txgate_should_draft(&g2));
    return 0;
}

static int test_sd_mtree_bounds_and_branching_verify(void) {
    CHECK(sizeof(kira_sd_mtree_t) <= 128U);

    kira_sd_mtree_t t;
    kira_sd_mtree_init(&t, 42U, false);
    CHECK(t.count == 0U);
    CHECK(t.seq_id == 42U);
    CHECK(t.flags == 0U);
    CHECK(t.accepted_mask == 0U);

    /* Invalid args & invalid parent */
    CHECK(kira_sd_mtree_add_draft(NULL, 1, KIRA_SD_MTREE_NO_PARENT, 100U) == -EINVAL);
    CHECK(kira_sd_mtree_add_draft(&t, 10, 0U, 100U) == -EINVAL);
    CHECK(kira_sd_mtree_add_draft(&t, 10, 5U, 100U) == -EINVAL);

    /* Branching micro-tree (N = 4):
     *   0 (tok=100, root)
     *   +-- 1 (tok=200, parent=0)
     *   +-- 2 (tok=201, parent=0)
     *       +-- 3 (tok=301, parent=2)
     */
    CHECK(kira_sd_mtree_add_draft(&t, 100, KIRA_SD_MTREE_NO_PARENT, 30000U) == 0);
    CHECK(kira_sd_mtree_add_draft(&t, 200, 0U, 22000U) == 1);
    CHECK(kira_sd_mtree_add_draft(&t, 201, 0U, 25000U) == 2);
    CHECK(kira_sd_mtree_add_draft(&t, 301, 2U, 26000U) == 3);
    CHECK(t.count == KIRA_SD_MTREE_MAX_NODES);

    /* Full tree rejects 5th node with -ENOSPC */
    CHECK(kira_sd_mtree_add_draft(&t, 401, 3U, 15000U) == -ENOSPC);

    /* Longest matching path on branch B (nodes 0, 2, 3) */
    const int32_t target_b[3] = { 100, 201, 301 };
    uint32_t accepted = 0U;
    /* Non-isolated tree allows different caller_seq_id */
    CHECK(kira_sd_mtree_verify(&t, target_b, 3U, 99U, &accepted) == 0);
    CHECK(accepted == 3U);
    CHECK(t.accepted_mask == ((1U << 0) | (1U << 2) | (1U << 3)));

    /* Partial match on branch A (nodes 0, 1) */
    const int32_t target_a[3] = { 100, 200, 999 };
    CHECK(kira_sd_mtree_verify(&t, target_a, 3U, 42U, &accepted) == 0);
    CHECK(accepted == 2U);
    CHECK(t.accepted_mask == ((1U << 0) | (1U << 1)));

    /* Root-only match */
    const int32_t target_r[2] = { 100, 777 };
    CHECK(kira_sd_mtree_verify(&t, target_r, 2U, 42U, &accepted) == 0);
    CHECK(accepted == 1U);
    CHECK(t.accepted_mask == (1U << 0));

    /* Full miss */
    const int32_t target_m[2] = { 555, 201 };
    CHECK(kira_sd_mtree_verify(&t, target_m, 2U, 42U, &accepted) == 0);
    CHECK(accepted == 0U);
    CHECK(t.accepted_mask == 0U);

    /* Empty target & invalid args */
    CHECK(kira_sd_mtree_verify(&t, NULL, 0U, 42U, &accepted) == 0);
    CHECK(accepted == 0U);
    CHECK(kira_sd_mtree_verify(&t, NULL, 1U, 42U, &accepted) == -EINVAL);
    CHECK(kira_sd_mtree_verify(NULL, target_b, 3U, 42U, &accepted) == -EINVAL);
    return 0;
}

static int test_sd_mtree_quarantine_isolation_and_selftest(void) {
    kira_sd_mtree_t t;
    kira_sd_mtree_init(&t, 123U, true);
    CHECK((t.flags & KIRA_SD_QUAR_ISOLATED) != 0U);
    CHECK(kira_sd_mtree_add_draft(&t, 11, KIRA_SD_MTREE_NO_PARENT, 28000U) == 0);
    CHECK(kira_sd_mtree_add_draft(&t, 22, 0U, 27000U) == 1);

    const int32_t target[2] = { 11, 22 };
    uint32_t accepted = 7U;

    /* Cross-sequence caller must be rejected with -EACCES */
    CHECK(kira_sd_mtree_verify(&t, target, 2U, 124U, &accepted) == -EACCES);
    CHECK(accepted == 0U);
    CHECK(t.accepted_mask == 0U);

    /* Same sequence succeeds */
    CHECK(kira_sd_mtree_verify(&t, target, 2U, 123U, &accepted) == 0);
    CHECK(accepted == 2U);
    CHECK(t.accepted_mask == ((1U << 0) | (1U << 1)));

    /* Built-in selftest passes */
    CHECK(kira_sd_mtree_selftest() == 0);
    return 0;
}

int main(void) {
    if (test_all_accepted_and_bonus_token() != 0) return 1;
    if (test_first_rejection_and_residual_resampling() != 0) return 1;
    if (test_exact_target_distribution_monte_carlo() != 0) return 1;
    if (test_adaptive_draft_length_clamping_1_to_8() != 0) return 1;
    if (test_softmax_and_error_handling() != 0) return 1;
    if (test_adversarial_probabilities_and_div_by_zero() != 0) return 1;
    if (test_ngram_drafter_repetitive_json_and_code() != 0) return 1;
    if (test_ngram_drafter_ema_auto_bypass() != 0) return 1;
    if (test_ngram_drafter_reset_session_isolation() != 0) return 1;
    if (test_sam_ctx_copy_repeated_code_and_logs() != 0) return 1;
    if (test_sam_ctx_copy_unknown_and_bounds() != 0) return 1;
    if (test_sd_ctrl_nan_inf_and_clamping() != 0) return 1;
    if (test_sd_ctrl_hysteresis_no_oscillation() != 0) return 1;
    if (test_tr_token_recycling_hit_and_max_nodes_cap() != 0) return 1;
    if (test_tr_switch_session_quar_to_priv_zero_leak() != 0) return 1;
    if (test_sd_txgate_commit_and_atomic_rollback() != 0) return 1;
    if (test_sd_txgate_ema_speedup_disables_speculation() != 0) return 1;
    if (test_sd_mtree_bounds_and_branching_verify() != 0) return 1;
    if (test_sd_mtree_quarantine_isolation_and_selftest() != 0) return 1;

    printf("PASS: test_spec_decode (%d checks: acceptance, residual, exact TVD, adaptive K 1..8, softmax/errors, adversarial NaN/Inf/div0, ngram drafter/bypass/reset, sam ctx copy, sd_ctrl NaN/hysteresis, tr_ctx recycling/session wipe, sd_txgate commit/rollback/ema, sd_mtree L1 micro-tree/isolation/selftest)\n",
           g_checks);
    return 0;
}
