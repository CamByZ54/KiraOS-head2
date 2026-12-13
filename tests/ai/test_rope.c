#include "kira_rope.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static double l2_norm(const float *v, size_t n) {
    double sum = 0.0;
    for (size_t i = 0U; i < n; ++i) {
        sum += (double)v[i] * (double)v[i];
    }
    return sqrt(sum);
}

static double dot_product(const float *a, const float *b, size_t n) {
    double sum = 0.0;
    for (size_t i = 0U; i < n; ++i) {
        sum += (double)a[i] * (double)b[i];
    }
    return sum;
}

static void test_rope_pos0_identity(void) {
    const size_t head_dim = 64U;
    float orig[64];
    float direct[64];
    float cached[64];

    for (size_t i = 0U; i < head_dim; ++i) {
        orig[i] = sinf((float)(i + 1U) * 0.37f) * 2.5f - 0.4f;
    }
    memcpy(direct, orig, sizeof(orig));
    memcpy(cached, orig, sizeof(orig));

    assert(kira_rope_apply(direct, head_dim, 0U, KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_OK);

    kira_rope_cache_t cache;
    assert(kira_rope_precompute(&cache, 32U, head_dim, KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_OK);
    assert(kira_rope_apply_cached(&cache, cached, 0U) == KIRA_ROPE_OK);

    for (size_t i = 0U; i < head_dim; ++i) {
        assert(fabsf(direct[i] - orig[i]) == 0.0f);
        assert(fabsf(cached[i] - orig[i]) < 1e-6f);
    }

    kira_rope_cache_free(&cache);
}

static void test_rope_l2_norm_invariance(void) {
    const size_t head_dim = 128U;
    const size_t positions[] = {1U, 7U, 42U, 255U, 1024U, 4095U};
    const size_t n_pos = sizeof(positions) / sizeof(positions[0]);

    float base_vec[128];
    for (size_t i = 0U; i < head_dim; ++i) {
        base_vec[i] = cosf((float)i * 0.21f + 0.5f) * 3.1f;
    }
    double expected_norm = l2_norm(base_vec, head_dim);

    kira_rope_cache_t cache;
    assert(kira_rope_precompute(&cache, 4096U, head_dim, 500000.0f, 0.5f) == KIRA_ROPE_OK);

    for (size_t p = 0U; p < n_pos; ++p) {
        float v_direct[128];
        float v_cached[128];
        memcpy(v_direct, base_vec, sizeof(base_vec));
        memcpy(v_cached, base_vec, sizeof(base_vec));

        assert(kira_rope_apply(v_direct, head_dim, positions[p], 500000.0f, 0.5f) == KIRA_ROPE_OK);
        assert(kira_rope_apply_cached(&cache, v_cached, positions[p]) == KIRA_ROPE_OK);

        double norm_direct = l2_norm(v_direct, head_dim);
        double norm_cached = l2_norm(v_cached, head_dim);
        assert(fabs(norm_direct - expected_norm) < 1e-5);
        assert(fabs(norm_cached - expected_norm) < 1e-5);

        /* Direct and cached rotations must agree tightly */
        for (size_t i = 0U; i < head_dim; ++i) {
            assert(fabsf(v_direct[i] - v_cached[i]) < 1e-5f);
        }
    }

    kira_rope_cache_free(&cache);
}

static void test_rope_relative_position_invariance(void) {
    const size_t head_dim = 64U;
    float q_base[64];
    float k_base[64];

    for (size_t i = 0U; i < head_dim; ++i) {
        q_base[i] = sinf((float)i * 0.43f + 0.1f);
        k_base[i] = cosf((float)i * 0.29f - 0.7f);
    }

    /* Pairs (m, n) with identical relative offset m - n = 13 */
    const size_t ms[] = {13U, 20U, 55U, 137U, 512U};
    const size_t ns[] = { 0U,  7U, 42U, 124U, 499U};
    const size_t count = sizeof(ms) / sizeof(ms[0]);

    double ref_dot = 0.0;
    for (size_t idx = 0U; idx < count; ++idx) {
        float q[64];
        float k[64];
        memcpy(q, q_base, sizeof(q_base));
        memcpy(k, k_base, sizeof(k_base));

        assert(kira_rope_apply(q, head_dim, ms[idx], KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_OK);
        assert(kira_rope_apply(k, head_dim, ns[idx], KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_OK);

        double d = dot_product(q, k, head_dim);
        if (idx == 0U) {
            ref_dot = d;
        } else {
            assert(fabs(d - ref_dot) < 1e-4);
        }
    }

    /* Different relative offset (m - n = 5) should yield a distinct dot product */
    float q_diff[64];
    float k_diff[64];
    memcpy(q_diff, q_base, sizeof(q_base));
    memcpy(k_diff, k_base, sizeof(k_base));
    assert(kira_rope_apply(q_diff, head_dim, 25U, KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_OK);
    assert(kira_rope_apply(k_diff, head_dim, 20U, KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_OK);
    assert(fabs(dot_product(q_diff, k_diff, head_dim) - ref_dot) > 1e-2);
}

static void test_gqa_attention_accuracy(void) {
    /*
     * 4 query heads mapped to 2 KV heads (group_size = 2):
     *   q_head 0, 1 -> kv_head 0
     *   q_head 2, 3 -> kv_head 1
     * seq_len = 3, head_dim = 4 => scale = 1/sqrt(4) = 0.5
     */
    const size_t n_q_heads  = 4U;
    const size_t n_kv_heads = 2U;
    const size_t seq_len    = 3U;
    const size_t head_dim   = 4U;

    const float q[4 * 4] = {
        /* q_head 0 (kv 0) */  2.0f,  0.0f,  0.0f,  0.0f,
        /* q_head 1 (kv 0) */  0.0f,  2.0f,  0.0f,  0.0f,
        /* q_head 2 (kv 1) */  1.0f,  1.0f,  0.0f,  0.0f,
        /* q_head 3 (kv 1) */ -1.0f,  0.0f,  2.0f,  1.0f
    };

    /* k_cache[pos][kv_head][d] */
    const float k_cache[3 * 2 * 4] = {
        /* pos 0, kv 0 */  1.0f, 0.0f, 0.0f, 0.0f,
        /* pos 0, kv 1 */  0.5f, 0.5f, 0.0f, 0.0f,
        /* pos 1, kv 0 */  0.0f, 1.0f, 0.0f, 0.0f,
        /* pos 1, kv 1 */  0.0f, 0.0f, 1.0f, 0.0f,
        /* pos 2, kv 0 */  0.0f, 0.0f, 1.0f, 0.0f,
        /* pos 2, kv 1 */ -1.0f, 0.0f, 1.0f, 1.0f
    };

    /* v_cache[pos][kv_head][d] */
    const float v_cache[3 * 2 * 4] = {
        /* pos 0, kv 0 */  1.0f,  2.0f,  3.0f,  4.0f,
        /* pos 0, kv 1 */ 10.0f, 20.0f, 30.0f, 40.0f,
        /* pos 1, kv 0 */  5.0f,  6.0f,  7.0f,  8.0f,
        /* pos 1, kv 1 */ 50.0f, 60.0f, 70.0f, 80.0f,
        /* pos 2, kv 0 */  9.0f, 10.0f, 11.0f, 12.0f,
        /* pos 2, kv 1 */ 90.0f,100.0f,110.0f,120.0f
    };

    float out[4 * 4];
    assert(kira_rope_gqa_attention(q, k_cache, v_cache, out,
                                   n_q_heads, n_kv_heads, seq_len, head_dim) == KIRA_ROPE_OK);

    /* Independent double-precision reference calculation */
    const size_t group_size = n_q_heads / n_kv_heads;
    const double inv_sqrt_d = 1.0 / sqrt((double)head_dim);

    for (size_t qh = 0U; qh < n_q_heads; ++qh) {
        size_t kvh = qh / group_size;
        double s[3];
        double max_s = -INFINITY;
        for (size_t t = 0U; t < seq_len; ++t) {
            double dot = 0.0;
            for (size_t d = 0U; d < head_dim; ++d) {
                dot += (double)q[qh * head_dim + d] *
                       (double)k_cache[(t * n_kv_heads + kvh) * head_dim + d];
            }
            s[t] = dot * inv_sqrt_d;
            if (s[t] > max_s) {
                max_s = s[t];
            }
        }
        double sum_e = 0.0;
        for (size_t t = 0U; t < seq_len; ++t) {
            s[t] = exp(s[t] - max_s);
            sum_e += s[t];
        }
        for (size_t d = 0U; d < head_dim; ++d) {
            double expected = 0.0;
            for (size_t t = 0U; t < seq_len; ++t) {
                expected += (s[t] / sum_e) *
                            (double)v_cache[(t * n_kv_heads + kvh) * head_dim + d];
            }
            assert(fabs((double)out[qh * head_dim + d] - expected) < 1e-5);
        }
    }

    /* Verify numerical stability with huge logits (no NaN / Inf overflow) */
    const float huge_q[4] = {1000.0f, 0.0f, 0.0f, 0.0f};
    const float huge_k[2 * 4] = {
        1.0f, 0.0f, 0.0f, 0.0f,
        2.0f, 0.0f, 0.0f, 0.0f
    };
    const float huge_v[2 * 4] = {
        1.0f, 1.0f, 1.0f, 1.0f,
        7.0f, 8.0f, 9.0f, 10.0f
    };
    float huge_out[4];
    assert(kira_rope_gqa_attention(huge_q, huge_k, huge_v, huge_out,
                                   1U, 1U, 2U, 4U) == KIRA_ROPE_OK);
    for (size_t d = 0U; d < 4U; ++d) {
        assert(isfinite(huge_out[d]));
        assert(fabsf(huge_out[d] - huge_v[4U + d]) < 1e-5f);
    }
}

static void test_gqa_nonfinite_qkv_rejection(void) {
    const float good_q[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float good_k[8] = {1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
    const float good_v[8] = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f};
    const float bad_vals[3] = {NAN, INFINITY, -INFINITY};

    for (size_t b = 0U; b < 3U; ++b) {
        float q[4], k[8], v[8], out[4];
        for (size_t d = 0U; d < 4U; ++d) {
            out[d] = -42.0f;
        }

        /* Non-finite Q */
        memcpy(q, good_q, sizeof(q));
        q[2] = bad_vals[b];
        assert(kira_rope_gqa_attention(q, good_k, good_v, out, 1U, 1U, 2U, 4U) == KIRA_ROPE_ERR_NUMERIC);
        assert(out[0] == -42.0f);

        /* Non-finite K */
        memcpy(k, good_k, sizeof(k));
        k[5] = bad_vals[b];
        assert(kira_rope_gqa_attention(good_q, k, good_v, out, 1U, 1U, 2U, 4U) == KIRA_ROPE_ERR_NUMERIC);
        assert(out[0] == -42.0f);

        /* Non-finite V */
        memcpy(v, good_v, sizeof(v));
        v[7] = bad_vals[b];
        assert(kira_rope_gqa_attention(good_q, good_k, v, out, 1U, 1U, 2U, 4U) == KIRA_ROPE_ERR_NUMERIC);
        assert(out[0] == -42.0f);

        /* Non-finite RoPE input vector */
        memcpy(q, good_q, sizeof(q));
        q[1] = bad_vals[b];
        assert(kira_rope_apply(q, 4U, 3U, KIRA_ROPE_DEFAULT_THETA, 1.0f) == KIRA_ROPE_ERR_NUMERIC);
    }
}

static void test_gqa_large_logit_stability(void) {
    /*
     * Logits that exceed FLT_MAX (~3.4e38):
     *   q = [1e20, 0, 0, 0], k0 = [1e20, 0, 0, 0], k1 = [2e20, 0, 0, 0]
     *   scaled scores = 0.5e40 and 1.0e40 (overflow float -> +Inf -> NaN if stored as float)
     */
    const float q[4] = {1e20f, 0.0f, 0.0f, 0.0f};
    const float k_pos[2 * 4] = {
        1e20f, 0.0f, 0.0f, 0.0f,
        2e20f, 0.0f, 0.0f, 0.0f
    };
    const float v[2 * 4] = {
        1.0f,  2.0f,  3.0f,  4.0f,
        11.0f, 12.0f, 13.0f, 14.0f
    };
    float out[4];
    assert(kira_rope_gqa_attention(q, k_pos, v, out, 1U, 1U, 2U, 4U) == KIRA_ROPE_OK);
    for (size_t d = 0U; d < 4U; ++d) {
        assert(isfinite(out[d]));
        assert(fabsf(out[d] - v[4U + d]) < 1e-5f);
    }

    /* Very negative logits exceeding -FLT_MAX */
    const float k_neg[2 * 4] = {
        -2e20f, 0.0f, 0.0f, 0.0f,
        -1e20f, 0.0f, 0.0f, 0.0f
    };
    assert(kira_rope_gqa_attention(q, k_neg, v, out, 1U, 1U, 2U, 4U) == KIRA_ROPE_OK);
    for (size_t d = 0U; d < 4U; ++d) {
        assert(isfinite(out[d]));
        assert(fabsf(out[d] - v[4U + d]) < 1e-5f);
    }

    /* Equal huge logits must produce exact 50/50 average */
    const float k_eq[2 * 4] = {
        1e20f, 0.0f, 0.0f, 0.0f,
        1e20f, 0.0f, 0.0f, 0.0f
    };
    assert(kira_rope_gqa_attention(q, k_eq, v, out, 1U, 1U, 2U, 4U) == KIRA_ROPE_OK);
    for (size_t d = 0U; d < 4U; ++d) {
        assert(isfinite(out[d]));
        float expected = 0.5f * (v[d] + v[4U + d]);
        assert(fabsf(out[d] - expected) < 1e-5f);
    }

    /* Heap-allocated double scores path (seq_len > 1024) with large logits */
    const size_t long_seq = 1100U;
    float *long_k = (float *)calloc(long_seq * 4U, sizeof(float));
    float *long_v = (float *)calloc(long_seq * 4U, sizeof(float));
    assert(long_k != NULL && long_v != NULL);
    for (size_t t = 0U; t < long_seq; ++t) {
        long_k[t * 4U] = (t == 1050U) ? 2e20f : 1e20f;
        for (size_t d = 0U; d < 4U; ++d) {
            long_v[t * 4U + d] = (t == 1050U) ? (float)(20U + d) : 1.0f;
        }
    }
    assert(kira_rope_gqa_attention(q, long_k, long_v, out, 1U, 1U, long_seq, 4U) == KIRA_ROPE_OK);
    for (size_t d = 0U; d < 4U; ++d) {
        assert(isfinite(out[d]));
        assert(fabsf(out[d] - (float)(20U + d)) < 1e-5f);
    }
    free(long_k);
    free(long_v);
}

static void test_error_handling_and_multihead(void) {
    float buf[8] = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f};
    kira_rope_cache_t cache;

    /* Invalid head_dim (odd or zero), theta_base, scale */
    assert(kira_rope_apply(NULL, 4U, 1U, 10000.0f, 1.0f) == KIRA_ROPE_ERR_ARGS);
    assert(kira_rope_apply(buf, 3U, 1U, 10000.0f, 1.0f) == KIRA_ROPE_ERR_ARGS);
    assert(kira_rope_apply(buf, 4U, 1U, 0.0f, 1.0f) == KIRA_ROPE_ERR_ARGS);
    assert(kira_rope_apply(buf, 4U, 1U, 10000.0f, -1.0f) == KIRA_ROPE_ERR_ARGS);

    /* Overflow guard for half_dim * sizeof(double) even when max_seq_len == 1 */
    size_t overflow_head_dim = ((SIZE_MAX / sizeof(double)) + 1U) * 2U;
    assert(kira_rope_precompute(&cache, 1U, overflow_head_dim, 10000.0f, 1.0f) == KIRA_ROPE_ERR_ARGS);

    assert(kira_rope_precompute(&cache, 16U, 4U, 10000.0f, 1.0f) == KIRA_ROPE_OK);
    assert(kira_rope_apply_cached(&cache, buf, 16U) == KIRA_ROPE_ERR_ARGS);
    assert(kira_rope_apply_multihead(&cache, buf, 2U, 5U) == KIRA_ROPE_OK);
    assert(kira_rope_apply_multihead(&cache, buf, (SIZE_MAX / 4U) + 1U, 5U) == KIRA_ROPE_ERR_ARGS);
    kira_rope_cache_free(&cache);

    /* Non-divisible GQA heads and stride overflow must fail cleanly */
    assert(kira_rope_gqa_attention(buf, buf, buf, buf, 5U, 2U, 1U, 2U) == KIRA_ROPE_ERR_ARGS);
    assert(kira_rope_gqa_attention(buf, buf, buf, buf, 2U, 2U, SIZE_MAX / 2U, 4U) == KIRA_ROPE_ERR_ARGS);
    assert(kira_rope_gqa_attention(buf, buf, buf, buf, SIZE_MAX / 2U, SIZE_MAX / 2U, 1U, 4U) == KIRA_ROPE_ERR_ARGS);
}

int main(void) {
    test_rope_pos0_identity();
    test_rope_l2_norm_invariance();
    test_rope_relative_position_invariance();
    test_gqa_attention_accuracy();
    test_gqa_nonfinite_qkv_rejection();
    test_gqa_large_logit_stability();
    test_error_handling_and_multihead();

    printf("PASS: test_rope (pos0 identity, L2 norm invariance, relative-pos dot invariance, GQA attention accuracy, non-finite QKV rejection, large-logit double GQA stability, overflow guards)\n");
    return 0;
}
