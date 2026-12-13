#include "kira_moe_router.h"

#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOE_TOL 1e-5f

static int g_checks = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

#define CHECK_NEAR(actual, expected, tol, msg)                                 \
    do {                                                                       \
        float _a = (actual);                                                   \
        float _e = (expected);                                                 \
        ++g_checks;                                                            \
        if (!isfinite(_a) || fabsf(_a - _e) > (tol)) {                         \
            fprintf(stderr,                                                    \
                    "FAIL [%s:%d]: %s (got %.7g, expected %.7g, tol %.2g)\n",  \
                    __FILE__, __LINE__, (msg), (double)_a, (double)_e,         \
                    (double)(tol));                                            \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_softmax_stability(void) {
    /* Shift invariance & extreme positive/negative logits */
    const float base[4]   = { 1.0f, 3.0f, 2.0f, 0.5f };
    const float hi[4]     = { 1001.0f, 1003.0f, 1002.0f, 1000.5f };
    const float lo[4]     = { -999.0f, -997.0f, -998.0f, -999.5f };
    float p_base[4], p_hi[4], p_lo[4];

    CHECK(kira_moe_softmax(base, 4, p_base) == KIRA_MOE_OK, "softmax base");
    CHECK(kira_moe_softmax(hi,   4, p_hi)   == KIRA_MOE_OK, "softmax +1000");
    CHECK(kira_moe_softmax(lo,   4, p_lo)   == KIRA_MOE_OK, "softmax -1000");

    float sum = 0.0f;
    for (size_t i = 0; i < 4; ++i) {
        CHECK_NEAR(p_hi[i], p_base[i], MOE_TOL, "shift invariance +1000");
        CHECK_NEAR(p_lo[i], p_base[i], MOE_TOL, "shift invariance -1000");
        sum += p_base[i];
    }
    CHECK_NEAR(sum, 1.0f, MOE_TOL, "softmax sum == 1.0");

    /* Masked experts (-INFINITY) */
    const float masked[4] = { -INFINITY, 2.0f, -INFINITY, 2.0f };
    float p_mask[4];
    CHECK(kira_moe_softmax(masked, 4, p_mask) == KIRA_MOE_OK, "softmax masked");
    CHECK_NEAR(p_mask[0], 0.0f, MOE_TOL, "masked expert 0");
    CHECK_NEAR(p_mask[1], 0.5f, MOE_TOL, "unmasked expert 1");
    CHECK_NEAR(p_mask[2], 0.0f, MOE_TOL, "masked expert 2");
    CHECK_NEAR(p_mask[3], 0.5f, MOE_TOL, "unmasked expert 3");

    return 0;
}

static int test_route_token_topk_and_renorm(void) {
    /* Mixtral-style 8 experts, Top-2 */
    const float logits[8] = { -1.2f, 2.5f, 0.3f, 4.1f, 4.1f, -0.5f, 3.0f, 1.1f };
    kira_moe_token_route_t r_renorm, r_raw;

    CHECK(kira_moe_route_token(logits, 8, 3, 1, &r_renorm) == KIRA_MOE_OK,
          "route_token renorm=1");
    CHECK(kira_moe_route_token(logits, 8, 3, 0, &r_raw) == KIRA_MOE_OK,
          "route_token renorm=0");

    /* Exact descending order + deterministic tie-breaking (3 before 4, then 6) */
    CHECK(r_renorm.expert_ids[0] == 3u, "top-0 expert == 3");
    CHECK(r_renorm.expert_ids[1] == 4u, "top-1 expert == 4 (tie break)");
    CHECK(r_renorm.expert_ids[2] == 6u, "top-2 expert == 6");

    CHECK(r_raw.expert_ids[0] == 3u && r_raw.expert_ids[1] == 4u &&
          r_raw.expert_ids[2] == 6u, "raw top-k ids match");

    /* Descending weights */
    CHECK(r_renorm.weights[0] >= r_renorm.weights[1], "weights descending 0>=1");
    CHECK(r_renorm.weights[1] >= r_renorm.weights[2], "weights descending 1>=2");

    /* Renormalized sum == 1.0f, raw sum < 1.0f */
    float sum_renorm = r_renorm.weights[0] + r_renorm.weights[1] + r_renorm.weights[2];
    CHECK_NEAR(sum_renorm, 1.0f, MOE_TOL, "renormed weights sum == 1.0f");
    CHECK_NEAR(r_renorm.weight_sum, 1.0f, MOE_TOL, "renormed weight_sum == 1.0f");
    CHECK(r_raw.weight_sum > 0.0f && r_raw.weight_sum < 1.0f,
          "unnormalized top-k weight_sum < 1.0f");

    /* Ratio preservation between raw and renormed weights */
    for (size_t k = 0; k < 3; ++k) {
        CHECK_NEAR(r_raw.weights[k], r_raw.raw_probs[r_raw.expert_ids[k]],
                   MOE_TOL, "raw weight matches raw_prob");
        CHECK_NEAR(r_renorm.weights[k],
                   r_raw.weights[k] / r_raw.weight_sum,
                   MOE_TOL, "renormed weight == raw / sum");
    }

    /* Entropy of uniform distribution over 64 experts == log(64) */
    float uni64[KIRA_MOE_MAX_EXPERTS];
    for (size_t i = 0; i < KIRA_MOE_MAX_EXPERTS; ++i) {
        uni64[i] = 7.5f;
    }
    kira_moe_token_route_t r64;
    CHECK(kira_moe_route_token(uni64, KIRA_MOE_MAX_EXPERTS, 8, 1, &r64) == KIRA_MOE_OK,
          "route 64 experts top-8");
    CHECK_NEAR(r64.entropy, logf(64.0f), 1e-4f, "uniform 64-expert entropy");
    CHECK_NEAR(r64.weight_sum, 1.0f, MOE_TOL, "64-expert renorm sum == 1.0");
    for (size_t k = 0; k < 8; ++k) {
        CHECK(r64.expert_ids[k] == (uint32_t)k, "deterministic tie-break 0..7");
        CHECK_NEAR(r64.weights[k], 1.0f / 8.0f, MOE_TOL, "uniform top-8 weight");
    }

    return 0;
}

static int test_dispatch_balanced_aux_loss(void) {
    /*
     * Case A: Perfectly uniform logits (all 0.0f) with cyclic tie-breaking isn't
     * balanced on f_i because deterministic tie-breaking always picks 0..k-1.
     * To test perfectly balanced uniform routing where f_i = 1/E and P_i = 1/E
     * (and also strong symmetric balanced routing where each expert gets equal
     * tokens & equal mean probability), test cyclic rotated logits across E experts!
     */
    const size_t configs[][2] = {
        { 4u,  1u },
        { 8u,  2u },
        { 16u, 4u },
        { 64u, 2u }
    };

    for (size_t c = 0; c < sizeof(configs) / sizeof(configs[0]); ++c) {
        const size_t E = configs[c][0];
        const size_t K = configs[c][1];
        const size_t T = E * 2u; /* 2 full cycles -> every expert gets 2*K tokens */
        const size_t cap = 2u * K;

        float *logits = (float *)calloc(T * E, sizeof(float));
        CHECK(logits != NULL, "alloc balanced logits");

        /* Cyclic shift of a fixed logit profile: P_i == 1/E and f_i == 1/E */
        for (size_t t = 0; t < T; ++t) {
            for (size_t e = 0; e < E; ++e) {
                size_t shifted = (e + E - (t % E)) % E;
                logits[t * E + e] = (shifted < K) ? (5.0f - 0.25f * (float)shifted) : -2.0f;
            }
        }

        kira_moe_dispatch_t d;
        CHECK(kira_moe_dispatch_batch(logits, T, E, K, cap, &d) == KIRA_MOE_OK,
              "dispatch balanced batch");

        CHECK(d.total_assigned == T * K, "balanced total_assigned == T*K");
        CHECK(d.total_dropped == 0u, "balanced total_dropped == 0");
        CHECK(d.tokens_with_drop == 0u, "balanced tokens_with_drop == 0");
        CHECK_NEAR(d.aux_loss, 1.0f, MOE_TOL, "balanced Switch aux_loss == 1.0f");

        for (size_t e = 0; e < E; ++e) {
            CHECK(d.experts[e].count == cap, "balanced per-expert count");
            CHECK(d.experts[e].dropped == 0u, "balanced per-expert dropped == 0");
            CHECK_NEAR(d.experts[e].load_frac, 1.0f / (float)E, MOE_TOL,
                       "balanced f_i == 1/E");
            CHECK_NEAR(d.experts[e].mean_prob, 1.0f / (float)E, MOE_TOL,
                       "balanced P_i == 1/E");
        }

        kira_moe_dispatch_free(&d);
        free(logits);
    }

    return 0;
}

static int test_dispatch_imbalanced_and_overflow(void) {
    /*
     * Collapsed routing: 8 tokens, 8 experts, top_k = 1, capacity = 3.
     * Every token strongly routes to expert 5 (logit +50 vs 0).
     * Expect:
     *   - Expert 5 selected = 8, count = 3 (tokens 0, 1, 2), dropped = 5 (tokens 3..7)
     *   - All other experts: selected = 0, count = 0, dropped = 0
     *   - f_5 = 1.0, P_5 = 1.0 -> Switch aux_loss = 8 * (1.0 * 1.0) = 8.0f
     */
    const size_t T = 8u;
    const size_t E = 8u;
    const size_t K = 1u;
    const size_t cap = 3u;
    float logits[8u * 8u];
    for (size_t t = 0; t < T; ++t) {
        for (size_t e = 0; e < E; ++e) {
            logits[t * E + e] = (e == 5u) ? 50.0f : 0.0f;
        }
    }

    kira_moe_dispatch_t d;
    CHECK(kira_moe_dispatch_batch(logits, T, E, K, cap, &d) == KIRA_MOE_OK,
          "dispatch collapsed batch");

    CHECK(d.total_assigned == 3u, "collapsed total_assigned == 3");
    CHECK(d.total_dropped == 5u, "collapsed total_dropped == 5");
    CHECK(d.tokens_with_drop == 5u, "collapsed tokens_with_drop == 5");
    CHECK_NEAR(d.aux_loss, (float)E, MOE_TOL, "collapsed Switch aux_loss == E");

    CHECK(d.experts[5].selected == 8u, "expert 5 selected == 8");
    CHECK(d.experts[5].count == 3u, "expert 5 accepted == 3");
    CHECK(d.experts[5].dropped == 5u, "expert 5 dropped == 5");
    for (size_t s = 0; s < 3u; ++s) {
        CHECK(d.experts[5].entries[s].token_idx == (uint32_t)s, "accepted token idx");
        CHECK_NEAR(d.experts[5].entries[s].weight, 1.0f, MOE_TOL, "accepted weight");
        CHECK(d.experts[5].entries[s].rank == 0u, "accepted rank == 0");
    }
    for (size_t t = 0; t < T; ++t) {
        uint8_t expected_drop = (t < 3u) ? 0u : 1u;
        CHECK(d.token_dropped[t] == expected_drop, "per-token drop flag");
    }
    kira_moe_dispatch_free(&d);

    /* Partial drop with top_k = 2:
     * 4 tokens, 4 experts, top_k = 2, capacity = 2.
     * Tokens 0,1,2,3 all pick expert 0 as rank-0;
     * Tokens 0,1 pick expert 1 as rank-1; tokens 2,3 pick expert 2 as rank-1.
     * Expert 0 accepts tokens 0,1 and drops tokens 2,3 (2 drops).
     * Expert 1 accepts tokens 0,1 (0 drops).
     * Expert 2 accepts tokens 2,3 (0 drops).
     */
    const float logits2[4u * 4u] = {
        10.0f,  5.0f, -5.0f, -5.0f, /* tok 0 -> (0, 1) */
        10.0f,  5.0f, -5.0f, -5.0f, /* tok 1 -> (0, 1) */
        10.0f, -5.0f,  5.0f, -5.0f, /* tok 2 -> (0, 2) */
        10.0f, -5.0f,  5.0f, -5.0f  /* tok 3 -> (0, 2) */
    };
    CHECK(kira_moe_dispatch_batch(logits2, 4u, 4u, 2u, 2u, &d) == KIRA_MOE_OK,
          "dispatch partial top-2 overflow");
    CHECK(d.total_assigned == 6u, "top-2 partial total_assigned == 6");
    CHECK(d.total_dropped == 2u, "top-2 partial total_dropped == 2");
    CHECK(d.tokens_with_drop == 2u, "top-2 partial tokens_with_drop == 2");
    CHECK(d.token_dropped[0] == 0u && d.token_dropped[1] == 0u, "tok 0,1 intact");
    CHECK(d.token_dropped[2] == 1u && d.token_dropped[3] == 1u, "tok 2,3 partial drop");
    CHECK(d.experts[0].count == 2u && d.experts[0].dropped == 2u, "expert 0 cap=2 drop=2");
    CHECK(d.experts[1].count == 2u && d.experts[1].dropped == 0u, "expert 1 cap=2 drop=0");
    CHECK(d.experts[2].count == 2u && d.experts[2].dropped == 0u, "expert 2 cap=2 drop=0");
    CHECK(d.experts[3].count == 0u && d.experts[3].dropped == 0u, "expert 3 unused");
    CHECK(d.aux_loss > 1.0f, "imbalanced aux_loss > 1.0f");
    kira_moe_dispatch_free(&d);

    /* Zero capacity edge case: all assignments dropped cleanly */
    CHECK(kira_moe_dispatch_batch(logits2, 4u, 4u, 2u, 0u, &d) == KIRA_MOE_OK,
          "dispatch capacity=0");
    CHECK(d.total_assigned == 0u, "cap=0 total_assigned == 0");
    CHECK(d.total_dropped == 8u, "cap=0 total_dropped == 8");
    CHECK(d.tokens_with_drop == 4u, "cap=0 tokens_with_drop == 4");
    CHECK(d.entry_pool == NULL, "cap=0 entry_pool == NULL");
    kira_moe_dispatch_free(&d);

    return 0;
}

static int test_combine_outputs(void) {
    /* 3 tokens, 4 experts, top_k = 2, capacity = 3, d_model = 2 */
    const float logits[3u * 4u] = {
        3.0f, 1.0f, -2.0f, -3.0f, /* tok 0 -> experts 0, 1 */
        -2.0f, 4.0f, 2.0f, -1.0f, /* tok 1 -> experts 1, 2 */
        0.0f, -3.0f, 1.0f,  5.0f  /* tok 2 -> experts 3, 2 */
    };

    kira_moe_dispatch_t d;
    CHECK(kira_moe_dispatch_batch(logits, 3u, 4u, 2u, 3u, &d) == KIRA_MOE_OK,
          "dispatch for combine");

    /* Give each expert e a distinct constant output vector [(e+1)*10, (e+1)*100] */
    float exp_bufs[4][3 * 2];
    const float *exp_ptrs[4];
    for (size_t e = 0; e < 4u; ++e) {
        exp_ptrs[e] = exp_bufs[e];
        for (size_t s = 0; s < d.experts[e].count; ++s) {
            exp_bufs[e][s * 2u + 0u] = (float)(e + 1u) * 10.0f;
            exp_bufs[e][s * 2u + 1u] = (float)(e + 1u) * 100.0f;
        }
    }

    float out[3 * 2];
    CHECK(kira_moe_combine_outputs(&d, exp_ptrs, 2u, out) == KIRA_MOE_OK,
          "combine_outputs");

    /* Verify each token output matches direct weighted sum of its Top-2 experts */
    for (size_t t = 0; t < 3u; ++t) {
        kira_moe_token_route_t r;
        CHECK(kira_moe_route_token(logits + t * 4u, 4u, 2u, 1, &r) == KIRA_MOE_OK,
              "route ref for combine");
        float ref0 = 0.0f, ref1 = 0.0f;
        for (size_t k = 0; k < 2u; ++k) {
            float eid = (float)(r.expert_ids[k] + 1u);
            ref0 += r.weights[k] * eid * 10.0f;
            ref1 += r.weights[k] * eid * 100.0f;
        }
        CHECK_NEAR(out[t * 2u + 0u], ref0, MOE_TOL, "combined dim 0");
        CHECK_NEAR(out[t * 2u + 1u], ref1, MOE_TOL, "combined dim 1");
    }

    kira_moe_dispatch_free(&d);
    return 0;
}

static int test_error_handling(void) {
    float logits[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float probs[4];
    kira_moe_token_route_t r;
    kira_moe_dispatch_t d;

    CHECK(kira_moe_softmax(NULL, 4, probs) == KIRA_MOE_ERR_ARGS, "softmax NULL logits");
    CHECK(kira_moe_softmax(logits, 4, NULL) == KIRA_MOE_ERR_ARGS, "softmax NULL probs");
    CHECK(kira_moe_softmax(logits, 0, probs) == KIRA_MOE_ERR_ARGS, "softmax n=0");
    CHECK(kira_moe_softmax(logits, KIRA_MOE_MAX_EXPERTS + 1u, probs) == KIRA_MOE_ERR_ARGS,
          "softmax n>64");

    CHECK(kira_moe_route_token(NULL, 4, 2, 1, &r) == KIRA_MOE_ERR_ARGS, "route NULL logits");
    CHECK(kira_moe_route_token(logits, 4, 2, 1, NULL) == KIRA_MOE_ERR_ARGS, "route NULL out");
    CHECK(kira_moe_route_token(logits, 0, 0, 1, &r) == KIRA_MOE_ERR_ARGS, "route E=0 top_k=0");
    CHECK(kira_moe_route_token(logits, 0, 1, 1, &r) == KIRA_MOE_ERR_ARGS, "route E=0 top_k=1");
    CHECK(kira_moe_route_token(logits, 4, 0, 1, &r) == KIRA_MOE_ERR_ARGS, "route top_k=0");
    CHECK(kira_moe_route_token(logits, 4, 5, 1, &r) == KIRA_MOE_ERR_ARGS, "route top_k>E");
    CHECK(kira_moe_route_token(logits, 65, 2, 1, &r) == KIRA_MOE_ERR_ARGS, "route E>64");

    float bad_nan[4] = { 1.0f, NAN, 2.0f, 3.0f };
    float bad_pinf[4] = { 1.0f, INFINITY, 2.0f, 3.0f };
    float bad_all_ninf[4] = { -INFINITY, -INFINITY, -INFINITY, -INFINITY };
    CHECK(kira_moe_route_token(bad_nan, 4, 2, 1, &r) == KIRA_MOE_ERR_NUMERIC,
          "route NaN rejected");
    CHECK(kira_moe_route_token(bad_pinf, 4, 2, 1, &r) == KIRA_MOE_ERR_NUMERIC,
          "route +Inf rejected");
    CHECK(kira_moe_route_token(bad_all_ninf, 4, 2, 1, &r) == KIRA_MOE_ERR_NUMERIC,
          "route all -Inf rejected");

    CHECK(kira_moe_dispatch_batch(NULL, 4, 4, 2, 2, &d) == KIRA_MOE_ERR_ARGS,
          "dispatch NULL logits");
    CHECK(kira_moe_dispatch_batch(logits, 0, 4, 2, 2, &d) == KIRA_MOE_ERR_ARGS,
          "dispatch n_tokens=0");
    CHECK(kira_moe_dispatch_batch(logits, 1, 0, 1, 2, &d) == KIRA_MOE_ERR_ARGS,
          "dispatch n_experts=0");
    CHECK(kira_moe_dispatch_batch(logits, 1, 4, 0, 2, &d) == KIRA_MOE_ERR_ARGS,
          "dispatch top_k=0");
    CHECK(kira_moe_dispatch_batch(logits, 1, 4, 5, 2, &d) == KIRA_MOE_ERR_ARGS,
          "dispatch top_k>E");
    CHECK(kira_moe_dispatch_batch(logits, 1, KIRA_MOE_MAX_EXPERTS + 1u, 2, 2, &d) == KIRA_MOE_ERR_ARGS,
          "dispatch E>64");
    CHECK(kira_moe_dispatch_batch(logits, 1, 4, 2, 2, NULL) == KIRA_MOE_ERR_ARGS,
          "dispatch NULL out");
    CHECK(kira_moe_dispatch_batch(bad_nan, 1, 4, 2, 2, &d) == KIRA_MOE_ERR_NUMERIC,
          "dispatch NaN rejected");

    /* Safe free on NULL */
    kira_moe_dispatch_free(NULL);

    return 0;
}

static int test_adversarial_nan_inf_rejection(void) {
    /* Softmax rejects NaN, -NaN, +Inf, and all -Inf without mutating probs */
    const float cases[4][4] = {
        { NAN, 1.0f, 2.0f, 3.0f },
        { 1.0f, -NAN, 2.0f, 3.0f },
        { 1.0f, 2.0f, INFINITY, 3.0f },
        { -INFINITY, -INFINITY, -INFINITY, -INFINITY }
    };

    for (size_t c = 0u; c < 4u; ++c) {
        float probs[4] = { 42.0f, 42.0f, 42.0f, 42.0f };
        CHECK(kira_moe_softmax(cases[c], 4u, probs) == KIRA_MOE_ERR_NUMERIC,
              "softmax rejects NaN/Inf");
        for (size_t i = 0u; i < 4u; ++i) {
            CHECK(probs[i] == 42.0f, "softmax error preserves probs buffer");
        }

        /* route_token must reject and leave out cleanly zeroed (no partial metadata) */
        kira_moe_token_route_t route;
        memset(&route, 0x5A, sizeof(route));
        CHECK(kira_moe_route_token(cases[c], 4u, 2u, 1, &route) == KIRA_MOE_ERR_NUMERIC,
              "route_token rejects NaN/Inf");
        CHECK(route.n_experts == 0u, "route_token error zeroes n_experts");
        CHECK(route.top_k == 0u, "route_token error zeroes top_k");
        CHECK(route.weight_sum == 0.0f && isfinite(route.weight_sum),
              "route_token error zeroes weight_sum");
        CHECK(route.weights[0] == 0.0f && route.weights[1] == 0.0f,
              "route_token error zeroes weights");
    }

    /* Mid-batch NaN and +Inf rejection must free buffers and zero dispatch */
    float batch_nan[3u * 4u] = {
        1.0f, 2.0f, 3.0f, 4.0f,
        2.0f, 1.0f, 0.0f, -1.0f,
        0.5f, 0.5f, NAN,  0.5f
    };
    float batch_inf[3u * 4u] = {
        1.0f, 2.0f, 3.0f, 4.0f,
        2.0f, INFINITY, 0.0f, -1.0f,
        0.5f, 0.5f, 0.5f, 0.5f
    };
    kira_moe_dispatch_t d;
    memset(&d, 0, sizeof(d));
    CHECK(kira_moe_dispatch_batch(batch_nan, 3u, 4u, 2u, 2u, &d) == KIRA_MOE_ERR_NUMERIC,
          "mid-batch NaN rejected");
    CHECK(d.entry_pool == NULL && d.token_dropped == NULL,
          "mid-batch NaN frees pools");
    CHECK(d.n_tokens == 0u && d.total_assigned == 0u,
          "mid-batch NaN zeroes dispatch");

    CHECK(kira_moe_dispatch_batch_ex(batch_inf, 3u, 4u, 2u, 2u, 0, &d) == KIRA_MOE_ERR_NUMERIC,
          "mid-batch +Inf rejected");
    CHECK(d.entry_pool == NULL && d.token_dropped == NULL,
          "mid-batch +Inf frees pools");
    CHECK(d.n_tokens == 0u && d.total_assigned == 0u,
          "mid-batch +Inf zeroes dispatch");

    /* combine_outputs rejects NaN/Inf weights and expert outputs cleanly */
    const float valid_logits[2u * 4u] = {
        3.0f, 1.0f, -1.0f, -2.0f,
        -1.0f, 3.0f, 1.0f, -2.0f
    };
    CHECK(kira_moe_dispatch_batch(valid_logits, 2u, 4u, 2u, 2u, &d) == KIRA_MOE_OK,
          "dispatch valid for combine numeric check");

    float ebuf0[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float ebuf1[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float ebuf2[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float ebuf3[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    const float *eptrs[4] = { ebuf0, ebuf1, ebuf2, ebuf3 };
    float tok_out[4] = { 9.0f, 9.0f, 9.0f, 9.0f };

    /* Poison an expert activation with NaN */
    ebuf1[0] = NAN;
    CHECK(kira_moe_combine_outputs(&d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_NUMERIC,
          "combine rejects NaN expert output");
    CHECK(tok_out[0] == 9.0f, "combine NaN error preserves token_outputs");

    /* Poison an expert activation with -Inf */
    ebuf1[0] = -INFINITY;
    CHECK(kira_moe_combine_outputs(&d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_NUMERIC,
          "combine rejects -Inf expert output");

    /* Restore activation and poison assignment weight with NaN */
    ebuf1[0] = 1.0f;
    d.experts[0].entries[0].weight = NAN;
    CHECK(kira_moe_combine_outputs(&d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_NUMERIC,
          "combine rejects NaN assignment weight");

    kira_moe_dispatch_free(&d);
    return 0;
}

static int test_adversarial_bounds_and_null_guards(void) {
    float dummy_buf[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    const float *eptrs[4] = { dummy_buf, dummy_buf, dummy_buf, dummy_buf };
    float tok_out[4];

    /* combine_outputs NULL and invalid bounds guards */
    kira_moe_dispatch_t bad_d;
    memset(&bad_d, 0, sizeof(bad_d));
    bad_d.n_tokens = 2u;
    bad_d.n_experts = 4u;
    bad_d.top_k = 2u;

    CHECK(kira_moe_combine_outputs(NULL, eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine NULL dispatch");
    CHECK(kira_moe_combine_outputs(&bad_d, NULL, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine NULL expert_outputs");
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 2u, NULL) == KIRA_MOE_ERR_ARGS,
          "combine NULL token_outputs");
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 0u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine d_model=0");

    /* top_k == 0 and top_k > n_experts on dispatch struct */
    bad_d.top_k = 0u;
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine top_k=0");
    bad_d.top_k = 5u;
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine top_k>n_experts");
    bad_d.n_experts = 0u;
    bad_d.top_k = 0u;
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine n_experts=0");

    /* count > 0 with NULL entries pointer */
    bad_d.n_experts = 4u;
    bad_d.top_k = 2u;
    bad_d.experts[0].count = 1u;
    bad_d.experts[0].entries = NULL;
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine NULL bucket entries");

    /* OOB token_idx guard */
    kira_moe_assignment_t oob_assign = { 99u, 1.0f, 0u };
    bad_d.experts[0].entries = &oob_assign;
    CHECK(kira_moe_combine_outputs(&bad_d, eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine OOB token_idx rejected");

    /* NULL expert_outputs[e] when count > 0 */
    oob_assign.token_idx = 0u;
    const float *null_eptrs[4] = { NULL, dummy_buf, dummy_buf, dummy_buf };
    CHECK(kira_moe_combine_outputs(&bad_d, null_eptrs, 2u, tok_out) == KIRA_MOE_ERR_ARGS,
          "combine NULL expert_outputs[e]");

    return 0;
}

static int test_branchless_expert_clamping(void) {
    /* Negative indices clamp to 0 */
    CHECK(kira_moe_clamp_expert_id(-1, 8u) == 0u, "clamp -1 -> 0");
    CHECK(kira_moe_clamp_expert_id(-1024, 8u) == 0u, "clamp -1024 -> 0");
    CHECK(kira_moe_clamp_expert_id(INT64_MIN, 8u) == 0u, "clamp INT64_MIN -> 0");

    /* In-range indices preserved exactly */
    for (size_t e = 0u; e < 8u; ++e) {
        CHECK(kira_moe_clamp_expert_id((int64_t)e, 8u) == (uint32_t)e,
              "clamp in-range id preserved");
    }

    /* OOB high indices clamp to n_experts - 1 */
    CHECK(kira_moe_clamp_expert_id(8, 8u) == 7u, "clamp E -> E-1");
    CHECK(kira_moe_clamp_expert_id(64, 8u) == 7u, "clamp 64 -> 7");
    CHECK(kira_moe_clamp_expert_id((int64_t)UINT32_MAX, 8u) == 7u,
          "clamp UINT32_MAX -> 7");
    CHECK(kira_moe_clamp_expert_id(INT64_MAX, 8u) == 7u, "clamp INT64_MAX -> 7");

    /* Boundary n_experts = 1 and degenerate n_experts = 0 */
    CHECK(kira_moe_clamp_expert_id(-5, 1u) == 0u, "clamp E=1 neg -> 0");
    CHECK(kira_moe_clamp_expert_id(0, 1u) == 0u, "clamp E=1 zero -> 0");
    CHECK(kira_moe_clamp_expert_id(42, 1u) == 0u, "clamp E=1 high -> 0");
    CHECK(kira_moe_clamp_expert_id(-5, 0u) == 0u, "clamp E=0 neg -> 0");
    CHECK(kira_moe_clamp_expert_id(5, 0u) == 0u, "clamp E=0 pos -> 0");

    /* KIRA_MOE_MAX_EXPERTS boundary */
    CHECK(kira_moe_clamp_expert_id(63, KIRA_MOE_MAX_EXPERTS) == 63u,
          "clamp max-1 preserved");
    CHECK(kira_moe_clamp_expert_id(64, KIRA_MOE_MAX_EXPERTS) == 63u,
          "clamp max -> max-1");
    CHECK(kira_moe_clamp_expert_id(999999, KIRA_MOE_MAX_EXPERTS) == 63u,
          "clamp huge -> max-1");

    return 0;
}

static int test_nan_inf_safe_fallback_and_extremes(void) {
    /* kira_moe_logits_are_safe predicate checks */
    const float valid[4]   = { -2.0f, 0.0f, 1.5f, 3.0f };
    const float masked[4]  = { -INFINITY, 1.0f, -INFINITY, -2.0f };
    const float has_nan[4] = { 1.0f, NAN, 2.0f, 3.0f };
    const float has_inf[4] = { 1.0f, INFINITY, 2.0f, 3.0f };
    const float all_ninf[4]= { -INFINITY, -INFINITY, -INFINITY, -INFINITY };

    CHECK(kira_moe_logits_are_safe(valid, 4u) == 1, "valid logits safe");
    CHECK(kira_moe_logits_are_safe(masked, 4u) == 1, "partially masked logits safe");
    CHECK(kira_moe_logits_are_safe(has_nan, 4u) == 0, "NaN logits unsafe");
    CHECK(kira_moe_logits_are_safe(has_inf, 4u) == 0, "+Inf logits unsafe");
    CHECK(kira_moe_logits_are_safe(all_ninf, 4u) == 0, "all -Inf logits unsafe");
    CHECK(kira_moe_logits_are_safe(NULL, 4u) == 0, "NULL logits unsafe");
    CHECK(kira_moe_logits_are_safe(valid, 0u) == 0, "n_experts=0 unsafe");
    CHECK(kira_moe_logits_are_safe(valid, KIRA_MOE_MAX_EXPERTS + 1u) == 0,
          "n_experts>MAX unsafe");

    /* kira_moe_route_token_safe on valid logits matches kira_moe_route_token */
    kira_moe_token_route_t r_norm, r_safe;
    int used_fb = -1;
    CHECK(kira_moe_route_token(valid, 4u, 2u, 1, &r_norm) == KIRA_MOE_OK,
          "baseline route_token");
    CHECK(kira_moe_route_token_safe(valid, 4u, 2u, 1, &r_safe, &used_fb) == KIRA_MOE_OK,
          "route_token_safe valid");
    CHECK(used_fb == 0, "valid logits do not trigger fallback");
    for (size_t k = 0u; k < 2u; ++k) {
        CHECK(r_safe.expert_ids[k] == r_norm.expert_ids[k], "safe ids match baseline");
        CHECK_NEAR(r_safe.weights[k], r_norm.weights[k], MOE_TOL, "safe weights match");
    }

    /* Deterministic uniform fallback on NaN, -NaN, +Inf, all -Inf */
    const float corrupt_cases[4][4] = {
        { NAN, 1.0f, 2.0f, 3.0f },
        { 1.0f, -NAN, 2.0f, 3.0f },
        { 1.0f, 2.0f, INFINITY, 3.0f },
        { -INFINITY, -INFINITY, -INFINITY, -INFINITY }
    };

    for (size_t c = 0u; c < 4u; ++c) {
        /* renorm = 1 */
        used_fb = 0;
        CHECK(kira_moe_route_token_safe(corrupt_cases[c], 4u, 2u, 1, &r_safe, &used_fb) == KIRA_MOE_OK,
              "route_token_safe fallback renorm=1");
        CHECK(used_fb == 1, "fallback flag set on NaN/Inf");
        CHECK(r_safe.n_experts == 4u && r_safe.top_k == 2u, "fallback dims");
        CHECK_NEAR(r_safe.weight_sum, 1.0f, MOE_TOL, "fallback renorm weight_sum == 1.0");
        CHECK_NEAR(r_safe.entropy, logf(4.0f), 1e-4f, "fallback uniform entropy");
        for (size_t k = 0u; k < 2u; ++k) {
            CHECK(r_safe.expert_ids[k] == (uint32_t)k && r_safe.expert_ids[k] < 4u,
                  "fallback expert_id deterministic and in-bounds");
            CHECK(isfinite(r_safe.weights[k]), "fallback weight finite");
            CHECK_NEAR(r_safe.weights[k], 0.5f, MOE_TOL, "fallback renorm weight == 1/top_k");
        }
        for (size_t e = 0u; e < 4u; ++e) {
            CHECK(isfinite(r_safe.raw_probs[e]), "fallback raw_prob finite");
            CHECK_NEAR(r_safe.raw_probs[e], 0.25f, MOE_TOL, "fallback raw_prob == 1/E");
        }

        /* renorm = 0 */
        used_fb = 0;
        CHECK(kira_moe_route_token_safe(corrupt_cases[c], 4u, 2u, 0, &r_safe, &used_fb) == KIRA_MOE_OK,
              "route_token_safe fallback renorm=0");
        CHECK(used_fb == 1, "fallback flag set renorm=0");
        CHECK_NEAR(r_safe.weight_sum, 0.5f, MOE_TOL, "fallback raw weight_sum == top_k/E");
        CHECK_NEAR(r_safe.weights[0], 0.25f, MOE_TOL, "fallback raw weight 0");
        CHECK_NEAR(r_safe.weights[1], 0.25f, MOE_TOL, "fallback raw weight 1");
    }

    /* Invalid dimensions still rejected by route_token_safe */
    CHECK(kira_moe_route_token_safe(NULL, 4u, 2u, 1, &r_safe, &used_fb) == KIRA_MOE_ERR_ARGS,
          "route_token_safe NULL logits");
    CHECK(kira_moe_route_token_safe(valid, 4u, 2u, 1, NULL, &used_fb) == KIRA_MOE_ERR_ARGS,
          "route_token_safe NULL out");
    CHECK(kira_moe_route_token_safe(valid, 0u, 1u, 1, &r_safe, &used_fb) == KIRA_MOE_ERR_ARGS,
          "route_token_safe E=0");
    CHECK(kira_moe_route_token_safe(valid, 4u, 0u, 1, &r_safe, &used_fb) == KIRA_MOE_ERR_ARGS,
          "route_token_safe top_k=0");
    CHECK(kira_moe_route_token_safe(valid, 4u, 5u, 1, &r_safe, &used_fb) == KIRA_MOE_ERR_ARGS,
          "route_token_safe top_k>E");
    CHECK(kira_moe_route_token_safe(valid, KIRA_MOE_MAX_EXPERTS + 1u, 2u, 1, &r_safe, &used_fb) == KIRA_MOE_ERR_ARGS,
          "route_token_safe E>MAX");

    /* Extreme finite logits (FLT_MAX / -FLT_MAX) produce finite probabilities */
    const float extreme[4] = { -FLT_MAX, FLT_MAX, 0.0f, -FLT_MAX };
    CHECK(kira_moe_route_token(extreme, 4u, 2u, 1, &r_norm) == KIRA_MOE_OK,
          "extreme FLT_MAX/-FLT_MAX route_token");
    CHECK(r_norm.expert_ids[0] == 1u && r_norm.expert_ids[1] == 2u,
          "extreme logits top-2 order");
    CHECK(isfinite(r_norm.weights[0]) && isfinite(r_norm.weights[1]),
          "extreme logits finite weights");
    CHECK_NEAR(r_norm.weight_sum, 1.0f, MOE_TOL, "extreme logits weight_sum == 1.0");

    /* In-place softmax (probs == logits) produces identical output */
    float inplace[4] = { 1.0f, 3.0f, 2.0f, 0.5f };
    float outplace[4];
    CHECK(kira_moe_softmax(inplace, 4u, outplace) == KIRA_MOE_OK, "out-of-place softmax");
    CHECK(kira_moe_softmax(inplace, 4u, inplace) == KIRA_MOE_OK, "in-place softmax");
    for (size_t i = 0u; i < 4u; ++i) {
        CHECK_NEAR(inplace[i], outplace[i], MOE_TOL, "in-place == out-of-place softmax");
    }

    return 0;
}

int main(void) {
    if (test_softmax_stability() != 0)                  return 1;
    if (test_route_token_topk_and_renorm() != 0)        return 1;
    if (test_dispatch_balanced_aux_loss() != 0)         return 1;
    if (test_dispatch_imbalanced_and_overflow() != 0)   return 1;
    if (test_combine_outputs() != 0)                    return 1;
    if (test_error_handling() != 0)                     return 1;
    if (test_adversarial_nan_inf_rejection() != 0)      return 1;
    if (test_adversarial_bounds_and_null_guards() != 0) return 1;
    if (test_branchless_expert_clamping() != 0)         return 1;
    if (test_nan_inf_safe_fallback_and_extremes() != 0) return 1;

    printf("PASS: test_moe_router (%d checks, max_experts=%u, Switch aux_loss=1.0 verified)\n",
           g_checks, KIRA_MOE_MAX_EXPERTS);
    return 0;
}
