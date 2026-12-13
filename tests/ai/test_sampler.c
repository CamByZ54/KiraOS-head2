#include "kira_sampler.h"

#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void test_prng_determinism(void) {
    kira_sampler_rng_t r1, r2, r3;
    kira_sampler_rng_seed(&r1, UINT64_C(0x123456789ABCDEF0));
    kira_sampler_rng_seed(&r2, UINT64_C(0x123456789ABCDEF0));
    kira_sampler_rng_seed(&r3, UINT64_C(0x0FEDCBA987654321));

    bool differs_from_r3 = false;
    for (int i = 0; i < 1000; ++i) {
        uint64_t a = kira_sampler_rng_u64(&r1);
        uint64_t b = kira_sampler_rng_u64(&r2);
        uint64_t c = kira_sampler_rng_u64(&r3);
        assert(a == b);
        if (a != c) {
            differs_from_r3 = true;
        }
    }
    assert(differs_from_r3);

    /* Verify f32 bounds [0.0f, 1.0f) and repeatability */
    kira_sampler_rng_seed(&r1, 0U);
    kira_sampler_rng_seed(&r2, 0U);
    double sum = 0.0;
    for (int i = 0; i < 4096; ++i) {
        float f1 = kira_sampler_rng_f32(&r1);
        float f2 = kira_sampler_rng_f32(&r2);
        assert(f1 == f2);
        assert(f1 >= 0.0f && f1 < 1.0f);
        sum += (double)f1;
    }
    double mean = sum / 4096.0;
    assert(mean > 0.45 && mean < 0.55);
}

static void test_greedy_argmax(void) {
    const float logits[6] = {-2.5f, 0.0f, 3.75f, 3.75f, -10.0f, 1.2f};
    kira_sampler_params_t p = {
        .temperature = 0.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };

    /* Ties break deterministically to lowest token ID (index 2 over index 3) */
    int32_t tok = kira_sampler_sample(logits, 6U, NULL, 0U, &p, NULL);
    assert(tok == 2);

    /* Negative temperature also triggers greedy argmax */
    p.temperature = -0.5f;
    tok = kira_sampler_sample(logits, 6U, NULL, 0U, &p, NULL);
    assert(tok == 2);

    /* Large logit stability check */
    const float huge_logits[4] = {1000.0f, 1002.0f, 999.0f, 1001.0f};
    tok = kira_sampler_argmax(huge_logits, 4U);
    assert(tok == 1);
}

static void test_repetition_penalty(void) {
    /* Positive logit 4.0 penalized by 2.0 -> 2.0 (drops below token 1's 3.0) */
    /* Negative logit -1.0 penalized by 2.0 -> -2.0 (drops below token 3's -1.5) */
    const float logits[4] = {4.0f, 3.0f, -1.0f, -1.5f};
    const uint32_t recent[3] = {0U, 0U, 2U}; /* Duplicate 0 must only be penalized once */

    float copy[4] = {4.0f, 3.0f, -1.0f, -1.5f};
    kira_sampler_apply_rep_penalty(copy, 4U, recent, 3U, 2.0f);
    assert(fabsf(copy[0] - 2.0f) < 1e-6f);
    assert(fabsf(copy[1] - 3.0f) < 1e-6f);
    assert(fabsf(copy[2] - (-2.0f)) < 1e-6f);
    assert(fabsf(copy[3] - (-1.5f)) < 1e-6f);

    /* In pipeline: without penalty greedy picks 0; with penalty 2.0 greedy picks 1 */
    kira_sampler_params_t p = {
        .temperature = 0.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };
    assert(kira_sampler_sample(logits, 4U, recent, 3U, &p, NULL) == 0);

    p.rep_penalty = 2.0f;
    assert(kira_sampler_sample(logits, 4U, recent, 3U, &p, NULL) == 1);
}

static void test_top_k_one_equals_greedy(void) {
    const float logits[8] = {-1.0f, 0.5f, 2.1f, 5.4f, 4.9f, 1.2f, -3.0f, 0.0f};
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 42U);

    kira_sampler_params_t p_greedy = {
        .temperature = 0.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };
    int32_t expected = kira_sampler_sample(logits, 8U, NULL, 0U, &p_greedy, NULL);
    assert(expected == 3);

    kira_sampler_params_t p_topk1 = {
        .temperature = 1.5f,
        .top_k       = 1U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };
    for (int i = 0; i < 200; ++i) {
        int32_t tok = kira_sampler_sample(logits, 8U, NULL, 0U, &p_topk1, &rng);
        assert(tok == expected);
    }
}

static void test_top_p_nucleus_bounds(void) {
    /*
     * Construct logits with exact softmax probabilities at T=1:
     *   tok 0: 0.50 -> log(0.50)
     *   tok 1: 0.30 -> log(0.30)
     *   tok 2: 0.15 -> log(0.15)
     *   tok 3: 0.04 -> log(0.04)
     *   tok 4: 0.01 -> log(0.01)
     * With top_p = 0.75: cumulative(0)=0.50 < 0.75, cumulative(0,1)=0.80 >= 0.75,
     * so ONLY tokens 0 and 1 may ever be sampled.
     */
    const float logits[5] = {
        logf(0.50f), logf(0.30f), logf(0.15f), logf(0.04f), logf(0.01f)
    };
    kira_sampler_params_t p = {
        .temperature = 1.0f,
        .top_k       = 0U,
        .top_p       = 0.75f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 2026U);

    int counts[5] = {0, 0, 0, 0, 0};
    for (int i = 0; i < 2000; ++i) {
        int32_t tok = kira_sampler_sample(logits, 5U, NULL, 0U, &p, &rng);
        assert(tok == 0 || tok == 1);
        counts[tok]++;
    }
    assert(counts[0] > 1000 && counts[1] > 500);
    assert(counts[2] == 0 && counts[3] == 0 && counts[4] == 0);
}

static void test_min_p_cutoff(void) {
    /*
     * Probabilities at T=1:
     *   tok 0: 0.60 (max_p)
     *   tok 1: 0.24 (0.40 * max_p >= 0.20 * max_p -> kept)
     *   tok 2: 0.12 (0.20 * max_p -> borderline, use 0.15 for clear keep)
     *   tok 3: 0.03 (0.05 * max_p < 0.20 * max_p -> filtered)
     *   tok 4: 0.01 (< threshold -> filtered)
     */
    const float logits[5] = {
        logf(0.60f), logf(0.21f), logf(0.15f), logf(0.03f), logf(0.01f)
    };
    /* min_p = 0.20 => threshold = 0.20 * 0.60 = 0.12 => keeps {0, 1, 2}, drops {3, 4} */
    kira_sampler_params_t p = {
        .temperature = 1.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.20f,
        .rep_penalty = 1.0f
    };
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 777U);

    int counts[5] = {0, 0, 0, 0, 0};
    for (int i = 0; i < 3000; ++i) {
        int32_t tok = kira_sampler_sample(logits, 5U, NULL, 0U, &p, &rng);
        assert(tok >= 0 && tok <= 2);
        counts[tok]++;
    }
    assert(counts[0] > 1400 && counts[1] > 400 && counts[2] > 250);
    assert(counts[3] == 0 && counts[4] == 0);
}

static void test_large_vocab_and_repeatability(void) {
    /* Vocab larger than stack threshold (1024) exercises heap path cleanly */
    const size_t V = 2048U;
    float *logits = (float *)malloc(V * sizeof(float));
    assert(logits != NULL);
    for (size_t i = 0U; i < V; ++i) {
        logits[i] = -5.0f + 0.004f * (float)(i % 500U);
    }
    logits[1337] = 6.0f;
    logits[1500] = 5.5f;

    kira_sampler_params_t p = kira_sampler_params_default();
    const uint32_t recent[2] = {1337U, 42U};

    kira_sampler_rng_t r1, r2;
    kira_sampler_rng_seed(&r1, 99999U);
    kira_sampler_rng_seed(&r2, 99999U);

    for (int i = 0; i < 64; ++i) {
        int32_t t1 = kira_sampler_sample(logits, V, recent, 2U, &p, &r1);
        int32_t t2 = kira_sampler_sample(logits, V, recent, 2U, &p, &r2);
        assert(t1 >= 0 && (size_t)t1 < V);
        assert(t1 == t2);
    }

    /* Invalid argument checks */
    assert(kira_sampler_sample(NULL, V, NULL, 0U, &p, &r1) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_sample(logits, 0U, NULL, 0U, &p, &r1) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_sample(logits, V, NULL, 0U, NULL, &r1) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_sample(logits, V, NULL, 0U, &p, NULL) == KIRA_SAMPLER_INVALID_TOKEN);

    free(logits);
}

static void test_nan_and_inf_logits(void) {
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 314159U);

    kira_sampler_params_t p = {
        .temperature = 1.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };

    /* Mixed NaN, -Inf, and finite logits: NaN/-Inf must get 0 prob and never be sampled */
    const float mixed[5] = {NAN, -INFINITY, 1.0f, 2.0f, NAN};
    float probs[5] = {0};
    assert(kira_sampler_argmax(mixed, 5U) == 3);
    assert(kira_sampler_softmax(mixed, probs, 5U, 1.0f) == KIRA_SAMPLER_OK);
    double sum = 0.0;
    for (size_t i = 0U; i < 5U; ++i) {
        assert(isfinite(probs[i]));
        assert(probs[i] >= 0.0f && probs[i] <= 1.0f);
        sum += (double)probs[i];
    }
    assert(probs[0] == 0.0f && probs[1] == 0.0f && probs[4] == 0.0f);
    assert(fabs(sum - 1.0) < 1e-5);

    for (int i = 0; i < 1000; ++i) {
        int32_t tok = kira_sampler_sample(mixed, 5U, NULL, 0U, &p, &rng);
        assert(tok == 2 || tok == 3);
    }

    /* Finite -FLT_MAX must beat NaN in argmax */
    const float nan_vs_min[2] = {NAN, -FLT_MAX};
    assert(kira_sampler_argmax(nan_vs_min, 2U) == 1);

    /* All-NaN logits: argmax returns INVALID_TOKEN; softmax keeps uniform fallback */
    const float all_nan[4] = {NAN, NAN, NAN, NAN};
    float probs4[4] = {0};
    assert(kira_sampler_argmax(all_nan, 4U) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_softmax(all_nan, probs4, 4U, 1.0f) == KIRA_SAMPLER_OK);
    for (size_t i = 0U; i < 4U; ++i) {
        assert(isfinite(probs4[i]));
        assert(fabsf(probs4[i] - 0.25f) < 1e-6f);
    }
    for (int i = 0; i < 100; ++i) {
        int32_t tok = kira_sampler_sample(all_nan, 4U, NULL, 0U, &p, &rng);
        assert(tok >= 0 && tok < 4);
    }

    /* +Inf logits: clamped cleanly so softmax never hits (+Inf - +Inf) = NaN */
    const float pos_inf[4] = {1.0f, INFINITY, 2.0f, NAN};
    assert(kira_sampler_argmax(pos_inf, 4U) == 1);
    assert(kira_sampler_softmax(pos_inf, probs4, 4U, 0.5f) == KIRA_SAMPLER_OK);
    for (size_t i = 0U; i < 4U; ++i) {
        assert(isfinite(probs4[i]));
    }
    assert(fabsf(probs4[1] - 1.0f) < 1e-6f);
    assert(probs4[0] == 0.0f && probs4[2] == 0.0f && probs4[3] == 0.0f);
    for (int i = 0; i < 100; ++i) {
        assert(kira_sampler_sample(pos_inf, 4U, NULL, 0U, &p, &rng) == 1);
    }

    /* Tied +Inf logits split mass evenly without NaN */
    const float tied_inf[4] = {1.0f, INFINITY, INFINITY, -INFINITY};
    assert(kira_sampler_argmax(tied_inf, 4U) == 1);
    assert(kira_sampler_softmax(tied_inf, probs4, 4U, 1.0f) == KIRA_SAMPLER_OK);
    assert(fabsf(probs4[1] - 0.5f) < 1e-6f);
    assert(fabsf(probs4[2] - 0.5f) < 1e-6f);
    assert(probs4[0] == 0.0f && probs4[3] == 0.0f);

    /* Extreme finite logits with small temperature must not overflow to NaN */
    const float extreme[3] = {FLT_MAX, FLT_MAX * 0.5f, -FLT_MAX};
    float probs3[3] = {0};
    assert(kira_sampler_softmax(extreme, probs3, 3U, 0.01f) == KIRA_SAMPLER_OK);
    assert(isfinite(probs3[0]) && isfinite(probs3[1]) && isfinite(probs3[2]));
    assert(fabsf(probs3[0] - 1.0f) < 1e-6f);

    /* Non-finite rep_penalty is a safe no-op; negative overflow clamps to -FLT_MAX */
    float rep_buf[3] = {2.0f, -FLT_MAX, NAN};
    const uint32_t rec[3] = {0U, 1U, 2U};
    kira_sampler_apply_rep_penalty(rep_buf, 3U, rec, 3U, INFINITY);
    assert(rep_buf[0] == 2.0f && rep_buf[1] == -FLT_MAX && isnan(rep_buf[2]));
    kira_sampler_apply_rep_penalty(rep_buf, 3U, rec, 3U, 2.0f);
    assert(fabsf(rep_buf[0] - 1.0f) < 1e-6f);
    assert(isfinite(rep_buf[1]) && rep_buf[1] == -FLT_MAX);
    assert(isnan(rep_buf[2]));
}

static void test_temperature_zero_greedy_stability(void) {
    const float logits[6] = {NAN, 1.5f, 4.25f, 4.25f, -INFINITY, 0.0f};
    kira_sampler_params_t p = {
        .temperature = 0.0f,
        .top_k       = 2U,
        .top_p       = 0.9f,
        .min_p       = 0.1f,
        .rep_penalty = 1.0f
    };

    /* temperature == 0.0f is strictly deterministic greedy argmax (tie -> index 2) */
    for (int i = 0; i < 200; ++i) {
        assert(kira_sampler_sample(logits, 6U, NULL, 0U, &p, NULL) == 2);
    }

    /* -0.0f and finite negative temperatures select greedy argmax */
    const float greedy_temps[2] = {-0.0f, -2.5f};
    for (size_t i = 0U; i < 2U; ++i) {
        p.temperature = greedy_temps[i];
        assert(kira_sampler_sample(logits, 6U, NULL, 0U, &p, NULL) == 2);
    }

    /* Non-finite temperatures (+Inf, -Inf, NaN) are rejected cleanly */
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 1234U);
    const float bad_temps[3] = {INFINITY, -INFINITY, NAN};
    for (size_t i = 0U; i < 3U; ++i) {
        p.temperature = bad_temps[i];
        assert(kira_sampler_sample(logits, 6U, NULL, 0U, &p, &rng) == KIRA_SAMPLER_INVALID_TOKEN);
    }

    float probs[6] = {0};
    assert(kira_sampler_softmax(logits, probs, 6U, 0.0f) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_sampler_softmax(logits, probs, 6U, -1.0f) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_sampler_softmax(logits, probs, 6U, NAN) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_sampler_softmax(logits, probs, 6U, INFINITY) == KIRA_SAMPLER_ERR_ARGS);

    /* vocab_size == 0 handled safely across all entry points */
    assert(kira_sampler_argmax(logits, 0U) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_softmax(logits, probs, 0U, 1.0f) == KIRA_SAMPLER_ERR_ARGS);
    p.temperature = 0.0f;
    assert(kira_sampler_sample(logits, 0U, NULL, 0U, &p, NULL) == KIRA_SAMPLER_INVALID_TOKEN);
    float dummy = 1.0f;
    const uint32_t rec[1] = {0U};
    kira_sampler_apply_rep_penalty(&dummy, 0U, rec, 1U, 1.5f);
    assert(dummy == 1.0f);
}

static void test_out_of_range_top_p(void) {
    const float logits[4] = {1.0f, 3.0f, 2.0f, 0.5f};
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 555U);

    const float bad_top_p[] = {0.0f, -0.0f, -0.25f, 1.0001f, 2.5f, NAN, INFINITY, -INFINITY};
    for (size_t i = 0U; i < sizeof(bad_top_p) / sizeof(bad_top_p[0]); ++i) {
        kira_sampler_params_t p = {
            .temperature = 1.0f,
            .top_k       = 0U,
            .top_p       = bad_top_p[i],
            .min_p       = 0.0f,
            .rep_penalty = 1.0f
        };
        assert(kira_sampler_sample(logits, 4U, NULL, 0U, &p, &rng) == KIRA_SAMPLER_INVALID_TOKEN);
    }

    /* Boundary valid top_p values: 1.0f and tiny positive 1e-6f */
    kira_sampler_params_t p_valid = {
        .temperature = 1.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };
    for (int i = 0; i < 100; ++i) {
        int32_t tok = kira_sampler_sample(logits, 4U, NULL, 0U, &p_valid, &rng);
        assert(tok >= 0 && tok < 4);
    }

    p_valid.top_p = 1e-6f;
    for (int i = 0; i < 100; ++i) {
        assert(kira_sampler_sample(logits, 4U, NULL, 0U, &p_valid, &rng) == 1);
    }
}

static void test_rfc_w19_t4_b_numerical_safety(void) {
    const float logits[4] = {1.0f, 3.0f, 2.0f, 0.5f};
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 20261208U);

    /* 1. Invalid min_p rejected: NaN, +Inf, -Inf, < 0.0f, > 1.0f */
    const float bad_min_p[] = {NAN, INFINITY, -INFINITY, -0.001f, -1.0f, 1.001f, 2.0f};
    for (size_t i = 0U; i < sizeof(bad_min_p) / sizeof(bad_min_p[0]); ++i) {
        kira_sampler_params_t p = {
            .temperature = 1.0f,
            .top_k       = 0U,
            .top_p       = 1.0f,
            .min_p       = bad_min_p[i],
            .rep_penalty = 1.0f
        };
        assert(kira_sampler_sample(logits, 4U, NULL, 0U, &p, &rng) == KIRA_SAMPLER_INVALID_TOKEN);
    }

    /* Boundary valid min_p values: 0.0f and 1.0f */
    kira_sampler_params_t p_ok = {
        .temperature = 1.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 1.0f,
        .rep_penalty = 1.0f
    };
    assert(kira_sampler_sample(logits, 4U, NULL, 0U, &p_ok, &rng) == 1);

    /* 2. Invalid rep_penalty rejected: NaN, +Inf, -Inf, <= 0.0f */
    const float bad_rep[] = {NAN, INFINITY, -INFINITY, 0.0f, -0.0f, -0.5f, -2.0f};
    for (size_t i = 0U; i < sizeof(bad_rep) / sizeof(bad_rep[0]); ++i) {
        kira_sampler_params_t p = {
            .temperature = 1.0f,
            .top_k       = 0U,
            .top_p       = 1.0f,
            .min_p       = 0.0f,
            .rep_penalty = bad_rep[i]
        };
        assert(kira_sampler_sample(logits, 4U, NULL, 0U, &p, &rng) == KIRA_SAMPLER_INVALID_TOKEN);
    }

    /* 3. All-NaN / all-(-Inf) / mixed NaN & -Inf logits in argmax and greedy sample */
    const float all_ninf[4]   = {-INFINITY, -INFINITY, -INFINITY, -INFINITY};
    const float mixed_bad[4]  = {NAN, -INFINITY, NAN, -INFINITY};
    assert(kira_sampler_argmax(all_ninf, 4U) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_argmax(mixed_bad, 4U) == KIRA_SAMPLER_INVALID_TOKEN);

    kira_sampler_params_t p_greedy = {
        .temperature = 0.0f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 1.0f
    };
    assert(kira_sampler_sample(all_ninf, 4U, NULL, 0U, &p_greedy, NULL) == KIRA_SAMPLER_INVALID_TOKEN);
    assert(kira_sampler_sample(mixed_bad, 4U, NULL, 0U, &p_greedy, NULL) == KIRA_SAMPLER_INVALID_TOKEN);

    /* 4. Zero-initialized RNG auto-seeds deterministically instead of collapsing to 0 */
    kira_sampler_rng_t zero_a = {{0U, 0U, 0U, 0U}};
    kira_sampler_rng_t zero_b = {{0U, 0U, 0U, 0U}};
    bool saw_nonzero = false;
    bool saw_distinct = false;
    uint64_t first = kira_sampler_rng_u64(&zero_a);
    uint64_t first_b = kira_sampler_rng_u64(&zero_b);
    assert(first == first_b);
    if (first != 0U) {
        saw_nonzero = true;
    }
    for (int i = 0; i < 64; ++i) {
        uint64_t va = kira_sampler_rng_u64(&zero_a);
        uint64_t vb = kira_sampler_rng_u64(&zero_b);
        assert(va == vb);
        if (va != 0U) {
            saw_nonzero = true;
        }
        if (va != first) {
            saw_distinct = true;
        }
    }
    assert(saw_nonzero && saw_distinct);
}

static void test_think_gate_trivial_budgets(void) {
    enum {
        V         = 16,
        TOK_OPEN  = 10,
        TOK_CLOSE = 11,
        TOK_NL    = 12,
        TOK_WORD  = 3
    };

    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, 20261209U);
    kira_sampler_params_t p_stoch = {
        .temperature = 1.5f,
        .top_k       = 0U,
        .top_p       = 1.0f,
        .min_p       = 0.0f,
        .rep_penalty = 2.0f
    };
    const uint32_t recent[1] = {TOK_CLOSE};

    /* Budget 0: opening <think> immediately forces </think> with 0 thinking tokens */
    kira_think_gate_t g0;
    assert(kira_think_gate_init(&g0, TOK_OPEN, TOK_CLOSE, TOK_NL, 0U) == KIRA_SAMPLER_OK);
    assert(g0.state == KIRA_THINK_IDLE && g0.used == 0U);

    float logits[V];
    for (size_t i = 0U; i < V; ++i) {
        logits[i] = (i == TOK_WORD) ? 9.0f : 0.5f;
    }
    /* Non-open token in IDLE leaves state IDLE and logits untouched */
    assert(kira_think_gate_apply(&g0, logits, V, TOK_WORD) == KIRA_SAMPLER_OK);
    assert(g0.state == KIRA_THINK_IDLE && logits[TOK_WORD] == 9.0f);

    /* Emit verified <think> special token -> immediate FORCE_CLOSE */
    assert(kira_think_gate_apply(&g0, logits, V, TOK_OPEN) == KIRA_SAMPLER_OK);
    assert(g0.state == KIRA_THINK_FORCE_CLOSE && g0.used == 0U);
    assert(logits[TOK_CLOSE] >= 1e5f);
    assert(kira_sampler_argmax(logits, V) == TOK_CLOSE);
    assert(kira_sampler_sample(logits, V, recent, 1U, &p_stoch, &rng) == TOK_CLOSE);

    /* Emit verified </think> -> back to IDLE */
    assert(kira_think_gate_apply(&g0, logits, V, TOK_CLOSE) == KIRA_SAMPLER_OK);
    assert(g0.state == KIRA_THINK_IDLE);

    /* Sweep trivial budgets 1, 5, 16, 64 */
    const uint32_t budgets[] = {1U, 5U, 16U, 64U};
    for (size_t bi = 0U; bi < sizeof(budgets) / sizeof(budgets[0]); ++bi) {
        const uint32_t B = budgets[bi];
        const uint32_t soft = (B * 80U) / 100U;
        kira_think_gate_t g;
        assert(kira_think_gate_init(&g, TOK_OPEN, TOK_CLOSE, TOK_NL, B) == KIRA_SAMPLER_OK);

        for (size_t i = 0U; i < V; ++i) {
            logits[i] = 1.0f;
        }
        logits[TOK_WORD] = 8.0f;
        assert(kira_think_gate_apply(&g, logits, V, TOK_OPEN) == KIRA_SAMPLER_OK);
        assert(g.state == KIRA_THINK_COUNTING && g.used == 0U);
        assert(logits[TOK_WORD] == 8.0f);

        for (uint32_t step = 1U; step <= B; ++step) {
            for (size_t i = 0U; i < V; ++i) {
                logits[i] = 1.0f;
            }
            logits[TOK_WORD] = 8.0f;
            assert(kira_think_gate_apply(&g, logits, V, TOK_WORD) == KIRA_SAMPLER_OK);
            assert(g.used == step);
            if (step < B) {
                if (step < soft) {
                    assert(g.state == KIRA_THINK_COUNTING);
                } else {
                    assert(g.state == KIRA_THINK_SOFT_WARN);
                }
                assert(logits[TOK_WORD] == 8.0f);
            } else {
                assert(g.state == KIRA_THINK_FORCE_CLOSE);
                assert(kira_sampler_argmax(logits, V) == TOK_CLOSE);
                assert(kira_sampler_sample(logits, V, NULL, 0U, &p_stoch, &rng) == TOK_CLOSE);
            }
        }

        assert(kira_think_gate_apply(&g, logits, V, TOK_CLOSE) == KIRA_SAMPLER_OK);
        assert(g.state == KIRA_THINK_IDLE);
    }
}

static void test_think_gate_soft_warn_newline_wrapup(void) {
    enum {
        V         = 16,
        TOK_OPEN  = 10,
        TOK_CLOSE = 11,
        TOK_NL    = 12,
        TOK_WORD  = 4
    };

    /* Budget 50 -> 80% SOFT_WARN at used == 40 */
    kira_think_gate_t g;
    assert(kira_think_gate_init(&g, TOK_OPEN, TOK_CLOSE, TOK_NL, 50U) == KIRA_SAMPLER_OK);

    float logits[V];
    for (size_t i = 0U; i < V; ++i) {
        logits[i] = 0.0f;
    }
    assert(kira_think_gate_apply(&g, logits, V, TOK_OPEN) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_COUNTING);

    /* Newlines emitted BEFORE 80% threshold (steps 10 and 39) must NOT force close */
    for (uint32_t step = 1U; step <= 39U; ++step) {
        uint32_t tok = (step == 10U || step == 39U) ? TOK_NL : TOK_WORD;
        logits[TOK_WORD]  = 5.0f;
        logits[TOK_CLOSE] = -2.0f;
        assert(kira_think_gate_apply(&g, logits, V, tok) == KIRA_SAMPLER_OK);
        assert(g.state == KIRA_THINK_COUNTING);
        assert(g.used == step);
        assert(logits[TOK_WORD] == 5.0f && logits[TOK_CLOSE] == -2.0f);
    }

    /* Step 40 (80% of 50) with ordinary token -> enters SOFT_WARN without forcing yet */
    logits[TOK_WORD]  = 5.0f;
    logits[TOK_CLOSE] = -2.0f;
    assert(kira_think_gate_apply(&g, logits, V, TOK_WORD) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_SOFT_WARN && g.used == 40U);
    assert(logits[TOK_WORD] == 5.0f && logits[TOK_CLOSE] == -2.0f);

    /* Step 41 with newline during SOFT_WARN -> transitions to FORCE_CLOSE early (< 50) */
    logits[TOK_WORD]  = INFINITY; /* Even +Inf competitor must be clamped safely */
    logits[0]         = NAN;
    logits[TOK_CLOSE] = -50.0f;
    assert(kira_think_gate_apply(&g, logits, V, TOK_NL) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_FORCE_CLOSE && g.used == 41U);
    assert(isfinite(logits[TOK_CLOSE]) && logits[TOK_CLOSE] >= 1e5f);
    for (size_t i = 0U; i < V; ++i) {
        assert(isfinite(logits[i]));
        if (i != TOK_CLOSE) {
            assert(logits[i] < logits[TOK_CLOSE] - 1e5f);
        }
    }
    assert(kira_sampler_argmax(logits, V) == TOK_CLOSE);

    /* Closing with verified tok_close_id returns to IDLE */
    assert(kira_think_gate_apply(&g, logits, V, TOK_CLOSE) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_IDLE);

    /* Also verify newline landing directly on the 80% token triggers FORCE_CLOSE */
    assert(kira_think_gate_apply(&g, logits, V, TOK_OPEN) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_COUNTING && g.used == 0U);
    for (uint32_t step = 1U; step <= 39U; ++step) {
        assert(kira_think_gate_apply(&g, logits, V, TOK_WORD) == KIRA_SAMPLER_OK);
    }
    assert(g.state == KIRA_THINK_COUNTING);
    assert(kira_think_gate_apply(&g, logits, V, TOK_NL) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_FORCE_CLOSE && g.used == 40U);
    assert(kira_sampler_argmax(logits, V) == TOK_CLOSE);
}

static void test_think_gate_spoof_and_guardrails(void) {
    enum {
        V            = 32,
        TOK_OPEN     = 20,
        TOK_CLOSE    = 21,
        TOK_NL       = 22,
        TOK_LT       = 1,
        TOK_SLASH    = 2,
        TOK_THINK_TX = 3,
        TOK_GT       = 4,
        TOK_FAKE_END = 23
    };

    kira_think_gate_t g;
    assert(kira_think_gate_init(&g, TOK_OPEN, TOK_CLOSE, TOK_NL, 10U) == KIRA_SAMPLER_OK);

    float logits[V];
    for (size_t i = 0U; i < V; ++i) {
        logits[i] = 0.0f;
    }

    /* Spoofed raw-text tokens cannot open a thinking block */
    const uint32_t fake_open_seq[3] = {TOK_LT, TOK_THINK_TX, TOK_GT};
    for (size_t i = 0U; i < 3U; ++i) {
        assert(kira_think_gate_apply(&g, logits, V, fake_open_seq[i]) == KIRA_SAMPLER_OK);
        assert(g.state == KIRA_THINK_IDLE && g.used == 0U);
    }

    /* Enter via verified special token ID */
    assert(kira_think_gate_apply(&g, logits, V, TOK_OPEN) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_COUNTING && g.used == 0U);

    /*
     * Non-special token IDs (e.g. raw text fragments "<", "/", "think", ">",
     * a fake close token ID, out-of-range ID, or nested TOK_OPEN) MUST NOT
     * spoof </think> or reset the budget counter!
     */
    const uint32_t spoof_tokens[7] = {
        TOK_LT, TOK_SLASH, TOK_THINK_TX, TOK_GT, TOK_FAKE_END, UINT32_MAX, TOK_OPEN
    };
    for (size_t i = 0U; i < 7U; ++i) {
        assert(kira_think_gate_apply(&g, logits, V, spoof_tokens[i]) == KIRA_SAMPLER_OK);
        assert(g.state == KIRA_THINK_COUNTING);
        assert(g.used == (uint32_t)(i + 1U));
    }

    /* Step 8 -> SOFT_WARN, Step 9 -> SOFT_WARN, Step 10 -> hard FORCE_CLOSE */
    assert(kira_think_gate_apply(&g, logits, V, TOK_FAKE_END) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_SOFT_WARN && g.used == 8U);
    assert(kira_think_gate_apply(&g, logits, V, TOK_FAKE_END) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_SOFT_WARN && g.used == 9U);
    assert(kira_think_gate_apply(&g, logits, V, TOK_FAKE_END) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_FORCE_CLOSE && g.used == 10U);
    assert(kira_sampler_argmax(logits, V) == TOK_CLOSE);

    /* Non-special token during FORCE_CLOSE keeps forcing TOK_CLOSE */
    logits[TOK_FAKE_END] = 9999.0f;
    logits[TOK_CLOSE]    = -9999.0f;
    assert(kira_think_gate_apply(&g, logits, V, TOK_FAKE_END) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_FORCE_CLOSE && g.used == 11U);
    assert(kira_sampler_argmax(logits, V) == TOK_CLOSE);

    /* Only verified TOK_CLOSE exits FORCE_CLOSE */
    assert(kira_think_gate_apply(&g, logits, V, TOK_CLOSE) == KIRA_SAMPLER_OK);
    assert(g.state == KIRA_THINK_IDLE);

    /* Invalid arguments & vocab bounds checks */
    assert(kira_think_gate_init(NULL, TOK_OPEN, TOK_CLOSE, TOK_NL, 10U) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_think_gate_init(&g, TOK_OPEN, TOK_OPEN, TOK_NL, 10U) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_think_gate_apply(NULL, logits, V, TOK_OPEN) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_think_gate_apply(&g, NULL, V, TOK_OPEN) == KIRA_SAMPLER_ERR_ARGS);
    assert(kira_think_gate_apply(&g, logits, 0U, TOK_OPEN) == KIRA_SAMPLER_ERR_ARGS);
    /* vocab_size smaller than tok_close_id (21) must be rejected cleanly */
    assert(kira_think_gate_apply(&g, logits, TOK_CLOSE, TOK_OPEN) == KIRA_SAMPLER_ERR_ARGS);
}

static void test_entropy_gate_d12(void) {
    float entropy = -1.0f;

    /* 1. Sharp distribution passes even on command/path spans */
    float sharp[32];
    for (size_t i = 0U; i < 32U; ++i) {
        sharp[i] = 0.0f;
    }
    sharp[7] = 20.0f;
    assert(kira_sampler_entropy_gate(sharp, 32U, 1.5f, 1, &entropy) == KIRA_ENTROPY_OK);
    assert(isfinite(entropy) && entropy >= 0.0f && entropy < 0.01f);

    /* Single-element vocab yields 0.0 bits and passes */
    const float single[1] = {3.5f};
    entropy = -1.0f;
    assert(kira_sampler_entropy_gate(single, 1U, 0.0f, 1, &entropy) == KIRA_ENTROPY_OK);
    assert(entropy == 0.0f);

    /* 2. Uniform high-entropy distribution (n_vocab > 20 -> top-20, H = log2(20) ~= 4.3219 bits) */
    float uniform32[32];
    for (size_t i = 0U; i < 32U; ++i) {
        uniform32[i] = 1.25f;
    }
    entropy = -1.0f;
    assert(kira_sampler_entropy_gate(uniform32, 32U, 2.0f, 1, &entropy) == KIRA_ABSTAIN_LOW_CONF);
    assert(fabsf(entropy - log2f(20.0f)) < 1e-4f);

    /* Same uniform distribution on non-command/path span returns KIRA_ENTROPY_OK */
    entropy = -1.0f;
    assert(kira_sampler_entropy_gate(uniform32, 32U, 2.0f, 0, &entropy) == KIRA_ENTROPY_OK);
    assert(fabsf(entropy - log2f(20.0f)) < 1e-4f);

    /* NULL out_entropy pointer is accepted safely */
    assert(kira_sampler_entropy_gate(uniform32, 32U, 2.0f, 1, NULL) == KIRA_ABSTAIN_LOW_CONF);
    assert(kira_sampler_entropy_gate(sharp, 32U, 1.5f, 1, NULL) == KIRA_ENTROPY_OK);

    /* Uniform distribution with n_vocab < 20 (n_vocab = 8 -> H = 3.0 bits) */
    const float uniform8[8] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    entropy = -1.0f;
    assert(kira_sampler_entropy_gate(uniform8, 8U, 2.5f, 1, &entropy) == KIRA_ABSTAIN_LOW_CONF);
    assert(fabsf(entropy - 3.0f) < 1e-4f);
    assert(kira_sampler_entropy_gate(uniform8, 8U, 3.5f, 1, &entropy) == KIRA_ENTROPY_OK);

    /* Top-K selection ignores low-tail logits when n_vocab > 20 */
    float top_two_dominant[32];
    for (size_t i = 0U; i < 32U; ++i) {
        top_two_dominant[i] = -100.0f;
    }
    top_two_dominant[25] = 5.0f;
    top_two_dominant[31] = 5.0f;
    entropy = -1.0f;
    assert(kira_sampler_entropy_gate(top_two_dominant, 32U, 0.5f, 1, &entropy) == KIRA_ABSTAIN_LOW_CONF);
    assert(fabsf(entropy - 1.0f) < 1e-4f);
    assert(kira_sampler_entropy_gate(top_two_dominant, 32U, 1.5f, 1, &entropy) == KIRA_ENTROPY_OK);

    /* Extreme finite logits stay numerically stable without overflow/NaN */
    const float extreme_fin[4] = {FLT_MAX, FLT_MAX, -FLT_MAX, -FLT_MAX};
    entropy = -1.0f;
    assert(kira_sampler_entropy_gate(extreme_fin, 4U, 1.5f, 1, &entropy) == KIRA_ENTROPY_OK);
    assert(fabsf(entropy - 1.0f) < 1e-4f);

    /* 3. NaN, +Inf, -Inf logits (including tail elements beyond top-20) emit KIRA_ENTROPY_ERR_NAN */
    float bad_nan[32];
    float bad_pinf[32];
    float bad_ninf[32];
    for (size_t i = 0U; i < 32U; ++i) {
        bad_nan[i]  = 1.0f;
        bad_pinf[i] = 1.0f;
        bad_ninf[i] = 1.0f;
    }
    bad_nan[31]  = NAN;
    bad_pinf[30] = INFINITY;
    bad_ninf[29] = -INFINITY;

    assert(kira_sampler_entropy_gate(bad_nan, 32U, 2.0f, 1, &entropy) == KIRA_ENTROPY_ERR_NAN);
    assert(kira_sampler_entropy_gate(bad_pinf, 32U, 2.0f, 1, &entropy) == KIRA_ENTROPY_ERR_NAN);
    assert(kira_sampler_entropy_gate(bad_ninf, 32U, 2.0f, 0, &entropy) == KIRA_ENTROPY_ERR_NAN);

    /* Invalid arguments emit KIRA_ENTROPY_ERR_NAN */
    assert(kira_sampler_entropy_gate(NULL, 8U, 2.0f, 1, &entropy) == KIRA_ENTROPY_ERR_NAN);
    assert(kira_sampler_entropy_gate(sharp, 0U, 2.0f, 1, &entropy) == KIRA_ENTROPY_ERR_NAN);
    assert(kira_sampler_entropy_gate(sharp, 32U, NAN, 1, &entropy) == KIRA_ENTROPY_ERR_NAN);
}

int main(void) {
    test_prng_determinism();
    test_greedy_argmax();
    test_repetition_penalty();
    test_top_k_one_equals_greedy();
    test_top_p_nucleus_bounds();
    test_min_p_cutoff();
    test_large_vocab_and_repeatability();
    test_nan_and_inf_logits();
    test_temperature_zero_greedy_stability();
    test_out_of_range_top_p();
    test_rfc_w19_t4_b_numerical_safety();
    test_think_gate_trivial_budgets();
    test_think_gate_soft_warn_newline_wrapup();
    test_think_gate_spoof_and_guardrails();
    test_entropy_gate_d12();

    printf("PASS: test_sampler (PRNG determinism, greedy argmax, rep penalty, Top-K=1, Top-P nucleus, Min-P cutoff, large vocab, NaN/Inf logits, temp=0 greedy stability, out-of-range top_p, RFC-W19-T4-B numerical safety, RFC-W22-T4 B11 kira_think_gate FSM, RFC-W23-T4 D12 entropy abstention gate)\n");
    return 0;
}
