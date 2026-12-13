#include "kira_paged_kv_quant.h"

#include <assert.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Deterministic PRNG (xorshift32) for repeatable realistic KV vectors */
static uint32_t g_rng_state = 0x5EED1234u;

static float rng_uniform_pm1(void) {
    uint32_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng_state = x;
    return ((float)(x & 0x00FFFFFFu) / 8388608.0f) - 1.0f;
}

/* Approximate Gaussian via Irwin-Hall (sum of 6 uniforms) */
static float rng_normal_approx(float sigma) {
    float s = 0.0f;
    for (int i = 0; i < 6; ++i) {
        s += rng_uniform_pm1();
    }
    /* Var(uniform[-1,1]) = 1/3 -> Var(sum of 6) = 2 -> std = sqrt(2) */
    return s * (sigma / 1.41421356f);
}

static float cosine_similarity(const float *a, const float *b, size_t n) {
    double dot = 0.0;
    double na = 0.0;
    double nb = 0.0;
    for (size_t i = 0u; i < n; ++i) {
        dot += (double)a[i] * (double)b[i];
        na  += (double)a[i] * (double)a[i];
        nb  += (double)b[i] * (double)b[i];
    }
    if (na == 0.0 || nb == 0.0) {
        return 0.0f;
    }
    return (float)(dot / (sqrt(na) * sqrt(nb)));
}

static void test_fp8_scalar_exhaustive_and_specials(void) {
    /* Exhaustive round-trip over all 256 FP8 E4M3 encodings */
    for (uint32_t b = 0u; b < 256u; ++b) {
        uint8_t enc = (uint8_t)b;
        float f = kira_kvq_fp8_e4m3_to_fp32(enc);
        if (enc == KIRA_KVQ_FP8_E4M3_POS_NAN || enc == KIRA_KVQ_FP8_E4M3_NEG_NAN) {
            assert(isnan(f));
            uint8_t rt = kira_kvq_fp32_to_fp8_e4m3(f);
            assert(rt == KIRA_KVQ_FP8_E4M3_POS_NAN || rt == KIRA_KVQ_FP8_E4M3_NEG_NAN);
        } else {
            assert(isfinite(f));
            uint8_t rt = kira_kvq_fp32_to_fp8_e4m3(f);
            assert(rt == enc);
        }
    }

    /* Key exact values */
    assert(kira_kvq_fp32_to_fp8_e4m3(0.0f) == 0x00u);
    assert(kira_kvq_fp32_to_fp8_e4m3(-0.0f) == 0x80u);
    assert(kira_kvq_fp8_e4m3_to_fp32(0x38u) == 1.0f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0xB8u) == -1.0f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0x40u) == 2.0f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0x7Eu) == 448.0f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0xFEu) == -448.0f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0x08u) == 0.015625f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0x01u) == 0.001953125f);
    assert(kira_kvq_fp8_e4m3_to_fp32(0x07u) == 7.0f / 512.0f);

    /* Saturation on overflow and +/-Inf */
    assert(kira_kvq_fp32_to_fp8_e4m3(448.0f) == 0x7Eu);
    assert(kira_kvq_fp32_to_fp8_e4m3(449.0f) == 0x7Eu);
    assert(kira_kvq_fp32_to_fp8_e4m3(10000.0f) == 0x7Eu);
    assert(kira_kvq_fp32_to_fp8_e4m3(-10000.0f) == 0xFEu);
    assert(kira_kvq_fp32_to_fp8_e4m3(INFINITY) == 0x7Eu);
    assert(kira_kvq_fp32_to_fp8_e4m3(-INFINITY) == 0xFEu);

    /* NaN preservation */
    assert((kira_kvq_fp32_to_fp8_e4m3(NAN) & 0x7Fu) == 0x7Fu);

    /* Round-to-nearest-even (RNE) midpoint checks */
    /* Between 1.0 (0x38, even) and 1.125 (0x39, odd): 1.0625 -> 1.0 (0x38) */
    assert(kira_kvq_fp32_to_fp8_e4m3(1.0625f) == 0x38u);
    /* Between 1.125 (0x39, odd) and 1.25 (0x3A, even): 1.1875 -> 1.25 (0x3A) */
    assert(kira_kvq_fp32_to_fp8_e4m3(1.1875f) == 0x3Au);
    /* Subnormal tie at 0.5 * 2^-9 = 2^-10: rounds to even 0 (0x00) */
    assert(kira_kvq_fp32_to_fp8_e4m3(1.0f / 1024.0f) == 0x00u);
    /* Strictly above 2^-10: rounds up to min subnormal (0x01) */
    assert(kira_kvq_fp32_to_fp8_e4m3(1.001f / 1024.0f) == 0x01u);
    /* Subnormal carry to min normal: 0.015625f - 0.0001f -> 0x08 */
    assert(kira_kvq_fp32_to_fp8_e4m3(0.015525f) == 0x08u);
}

static void test_kv_per_head_fidelity(float *out_min_cos_i8,
                                      float *out_min_cos_fp8_scaled,
                                      float *out_min_cos_fp8_unscaled) {
    /* Realistic Llama-style GQA KV layout: 8 KV heads x 128 head_dim */
    enum { NUM_HEADS = 8, HEAD_DIM = 128, TOTAL = NUM_HEADS * HEAD_DIM };

    float kv_src[TOTAL];
    float q_vec[HEAD_DIM];
    int8_t kv_i8[TOTAL];
    uint8_t kv_fp8_scaled[TOTAL];
    uint8_t kv_fp8_unscaled[TOTAL];
    float scales_i8[NUM_HEADS];
    float scales_fp8[NUM_HEADS];
    float kv_deq_i8[TOTAL];
    float kv_deq_fp8_scaled[TOTAL];
    float kv_deq_fp8_unscaled[TOTAL];

    /* Diverse per-head scales (common in RoPE attention keys/values) */
    const float head_sigmas[NUM_HEADS] = {
        0.35f, 0.80f, 1.50f, 2.40f, 0.12f, 4.00f, 0.65f, 1.90f
    };

    for (size_t h = 0u; h < NUM_HEADS; ++h) {
        for (size_t d = 0u; d < HEAD_DIM; ++d) {
            float v = rng_normal_approx(head_sigmas[h]);
            /* Inject realistic occasional channel outliers (~3.5x sigma) */
            if (d == 3u || d == 71u) {
                v *= 2.5f;
            }
            kv_src[h * HEAD_DIM + d] = v;
        }
    }
    for (size_t d = 0u; d < HEAD_DIM; ++d) {
        q_vec[d] = rng_normal_approx(1.0f);
    }

    assert(kira_kvq_quant_i8_per_head(kv_src, NUM_HEADS, HEAD_DIM, kv_i8, scales_i8) == KIRA_KVQ_OK);
    assert(kira_kvq_dequant_i8_per_head(kv_i8, NUM_HEADS, HEAD_DIM, scales_i8, kv_deq_i8) == KIRA_KVQ_OK);

    assert(kira_kvq_quant_fp8_per_head(kv_src, NUM_HEADS, HEAD_DIM, kv_fp8_scaled, scales_fp8) == KIRA_KVQ_OK);
    assert(kira_kvq_dequant_fp8_per_head(kv_fp8_scaled, NUM_HEADS, HEAD_DIM, scales_fp8, kv_deq_fp8_scaled) == KIRA_KVQ_OK);

    assert(kira_kvq_quant_fp8_per_head(kv_src, NUM_HEADS, HEAD_DIM, kv_fp8_unscaled, NULL) == KIRA_KVQ_OK);
    assert(kira_kvq_dequant_fp8_per_head(kv_fp8_unscaled, NUM_HEADS, HEAD_DIM, NULL, kv_deq_fp8_unscaled) == KIRA_KVQ_OK);

    float min_cos_i8 = 1.0f;
    float min_cos_fp8_s = 1.0f;
    float min_cos_fp8_u = 1.0f;

    for (size_t h = 0u; h < NUM_HEADS; ++h) {
        size_t off = h * HEAD_DIM;
        float c_i8 = cosine_similarity(kv_src + off, kv_deq_i8 + off, HEAD_DIM);
        float c_fp8_s = cosine_similarity(kv_src + off, kv_deq_fp8_scaled + off, HEAD_DIM);
        float c_fp8_u = cosine_similarity(kv_src + off, kv_deq_fp8_unscaled + off, HEAD_DIM);

        assert(c_i8 > 0.995f);
        assert(c_fp8_s > 0.995f);
        assert(c_fp8_u > 0.995f);

        if (c_i8 < min_cos_i8) min_cos_i8 = c_i8;
        if (c_fp8_s < min_cos_fp8_s) min_cos_fp8_s = c_fp8_s;
        if (c_fp8_u < min_cos_fp8_u) min_cos_fp8_u = c_fp8_u;

        /* Verify fused quantized dot products match dequantized reference */
        float ref_dot_i8 = 0.0f;
        float ref_dot_fp8 = 0.0f;
        for (size_t d = 0u; d < HEAD_DIM; ++d) {
            ref_dot_i8 += q_vec[d] * kv_deq_i8[off + d];
            ref_dot_fp8 += q_vec[d] * kv_deq_fp8_scaled[off + d];
        }
        float fused_i8 = kira_kvq_dot_f32_i8(q_vec, kv_i8 + off, HEAD_DIM, scales_i8[h]);
        float fused_fp8 = kira_kvq_dot_f32_fp8(q_vec, kv_fp8_scaled + off, HEAD_DIM, scales_fp8[h]);
        assert(fabsf(fused_i8 - ref_dot_i8) < 1e-4f);
        assert(fabsf(fused_fp8 - ref_dot_fp8) < 1e-4f);
    }

    *out_min_cos_i8 = min_cos_i8;
    *out_min_cos_fp8_scaled = min_cos_fp8_s;
    *out_min_cos_fp8_unscaled = min_cos_fp8_u;
}

static void test_zero_and_error_edges(void) {
    float zeros[32] = {0.0f};
    float out[32];
    int8_t qi8[32];
    uint8_t qfp8[32];
    float scale = 123.0f;

    /* All-zero vectors should produce scale=0 and exact zeros */
    assert(kira_kvq_quant_i8(zeros, 32u, qi8, &scale) == KIRA_KVQ_OK);
    assert(scale == 0.0f);
    assert(kira_kvq_dequant_i8(qi8, 32u, scale, out) == KIRA_KVQ_OK);
    for (size_t i = 0u; i < 32u; ++i) {
        assert(out[i] == 0.0f);
    }

    scale = 123.0f;
    assert(kira_kvq_quant_fp8(zeros, 32u, qfp8, &scale) == KIRA_KVQ_OK);
    assert(scale == 0.0f);
    assert(kira_kvq_dequant_fp8(qfp8, 32u, scale, out) == KIRA_KVQ_OK);
    for (size_t i = 0u; i < 32u; ++i) {
        assert(out[i] == 0.0f);
    }

    /* Invalid argument checks */
    assert(kira_kvq_quant_i8(NULL, 32u, qi8, &scale) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quant_i8(zeros, 0u, qi8, &scale) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_dequant_i8(NULL, 32u, 1.0f, out) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quant_fp8(NULL, 32u, qfp8, &scale) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_dequant_fp8(qfp8, 0u, 1.0f, out) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quant_i8_per_head(zeros, 0u, 32u, qi8, &scale) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quant_fp8_per_head(zeros, 1u, 0u, qfp8, &scale) == KIRA_KVQ_ERR_ARGS);
}

static void test_nan_inf_input_rejection(void) {
    float bad_nan[8] = {0.5f, -1.25f, 0.0f, NAN, 2.0f, -0.5f, 1.0f, 0.25f};
    float bad_pinf[8] = {0.5f, -1.25f, INFINITY, 0.1f, 2.0f, -0.5f, 1.0f, 0.25f};
    float bad_ninf[8] = {0.5f, -INFINITY, 0.0f, 0.1f, 2.0f, -0.5f, 1.0f, 0.25f};
    int8_t dst_i8[8];
    uint8_t dst_fp8[8];
    float dst_f32[8];
    float scales[2] = {7.0f, 9.0f};
    float scale = 42.0f;

    memset(dst_i8, 0x5A, sizeof(dst_i8));
    memset(dst_fp8, 0xA5, sizeof(dst_fp8));
    for (size_t i = 0u; i < 8u; ++i) {
        dst_f32[i] = 3.5f;
    }

    /* Single-vector INT8 and FP8 (scaled + unscaled) must reject NaN and +/-Inf */
    assert(kira_kvq_quant_i8(bad_nan, 8u, dst_i8, &scale) == KIRA_KVQ_ERR_NONFINITE);
    assert(scale == 42.0f);
    assert(dst_i8[0] == 0x5A);

    assert(kira_kvq_quant_i8(bad_pinf, 8u, dst_i8, &scale) == KIRA_KVQ_ERR_NONFINITE);
    assert(kira_kvq_quant_i8(bad_ninf, 8u, dst_i8, &scale) == KIRA_KVQ_ERR_NONFINITE);

    assert(kira_kvq_quant_fp8(bad_nan, 8u, dst_fp8, &scale) == KIRA_KVQ_ERR_NONFINITE);
    assert(scale == 42.0f);
    assert(dst_fp8[0] == 0xA5u);

    assert(kira_kvq_quant_fp8(bad_nan, 8u, dst_fp8, NULL) == KIRA_KVQ_ERR_NONFINITE);
    assert(dst_fp8[0] == 0xA5u);

    assert(kira_kvq_quant_fp8(bad_pinf, 8u, dst_fp8, &scale) == KIRA_KVQ_ERR_NONFINITE);
    assert(kira_kvq_quant_fp8(bad_ninf, 8u, dst_fp8, NULL) == KIRA_KVQ_ERR_NONFINITE);

    /* Per-head batch: NaN in head 1 must reject cleanly without mutating head 0 */
    assert(kira_kvq_quant_i8_per_head(bad_nan, 2u, 4u, dst_i8, scales) == KIRA_KVQ_ERR_NONFINITE);
    assert(scales[0] == 7.0f && scales[1] == 9.0f);
    assert(dst_i8[0] == 0x5A);

    assert(kira_kvq_quant_fp8_per_head(bad_nan, 2u, 4u, dst_fp8, scales) == KIRA_KVQ_ERR_NONFINITE);
    assert(scales[0] == 7.0f && scales[1] == 9.0f);
    assert(dst_fp8[0] == 0xA5u);

    /* Non-finite scales rejected in dequant and guarded in dot products */
    assert(kira_kvq_dequant_i8(dst_i8, 8u, NAN, dst_f32) == KIRA_KVQ_ERR_NONFINITE);
    assert(kira_kvq_dequant_i8(dst_i8, 8u, INFINITY, dst_f32) == KIRA_KVQ_ERR_NONFINITE);
    assert(kira_kvq_dequant_fp8(dst_fp8, 8u, -INFINITY, dst_f32) == KIRA_KVQ_ERR_NONFINITE);
    assert(dst_f32[0] == 3.5f);

    scales[1] = NAN;
    assert(kira_kvq_dequant_i8_per_head(dst_i8, 2u, 4u, scales, dst_f32) == KIRA_KVQ_ERR_NONFINITE);
    assert(kira_kvq_dequant_fp8_per_head(dst_fp8, 2u, 4u, scales, dst_f32) == KIRA_KVQ_ERR_NONFINITE);

    assert(kira_kvq_dot_f32_i8(dst_f32, dst_i8, 8u, NAN) == 0.0f);
    assert(kira_kvq_dot_f32_fp8(dst_f32, dst_fp8, 8u, INFINITY) == 0.0f);
}

static void test_q8_0_layout_fidelity_and_edges(float *out_min_cos_q8_0) {
    /* 1. Prove exact 34-byte Q8_0 block layout and enum constant */
    static_assert(sizeof(kira_kvq_q8_0_block_t) == 34,
                  "kira_kvq_q8_0_block_t must be 34 bytes");
    assert(sizeof(kira_kvq_q8_0_block_t) == 34u);
    assert(offsetof(kira_kvq_q8_0_block_t, f16_scale) == 0u);
    assert(offsetof(kira_kvq_q8_0_block_t, qs) == 2u);
    assert(KIRA_KVQ_FMT_Q8_0 != KIRA_KVQ_FMT_FP32);
    assert(KIRA_KVQ_FMT_Q8_0 != KIRA_KVQ_FMT_INT8);
    assert(KIRA_KVQ_FMT_Q8_0 != KIRA_KVQ_FMT_FP8_E4M3);

    /* 2. Round-trip cosine similarity >= 0.999 across 8 heads x 128 dims */
    enum { NUM_HEADS = 8, HEAD_DIM = 128, TOTAL = NUM_HEADS * HEAD_DIM, NUM_BLOCKS = TOTAL / 32 };
    float kv_src[TOTAL];
    float kv_deq[TOTAL];
    kira_kvq_q8_0_block_t blocks[NUM_BLOCKS];

    const float head_sigmas[NUM_HEADS] = {
        0.35f, 0.80f, 1.50f, 2.40f, 0.12f, 4.00f, 0.65f, 1.90f
    };

    for (size_t h = 0u; h < NUM_HEADS; ++h) {
        for (size_t d = 0u; d < HEAD_DIM; ++d) {
            float v = rng_normal_approx(head_sigmas[h]);
            if (d == 3u || d == 71u) {
                v *= 2.5f;
            }
            kv_src[h * HEAD_DIM + d] = v;
        }
    }

    assert(kira_kvq_quantize_q8_0(kv_src, TOTAL, blocks) == KIRA_KVQ_OK);
    assert(kira_kvq_dequantize_q8_0(blocks, TOTAL, kv_deq) == KIRA_KVQ_OK);

    float min_cos = 1.0f;
    for (size_t h = 0u; h < NUM_HEADS; ++h) {
        float c = cosine_similarity(kv_src + h * HEAD_DIM, kv_deq + h * HEAD_DIM, HEAD_DIM);
        assert(c >= 0.999f);
        if (c < min_cos) {
            min_cos = c;
        }
    }
    float full_cos = cosine_similarity(kv_src, kv_deq, TOTAL);
    assert(full_cos >= 0.999f);
    *out_min_cos_q8_0 = min_cos;

    /* 3. Zero-vector handling (all-zero and mixed zero/non-zero blocks) */
    float zeros[64] = {0.0f};
    float z_out[64];
    kira_kvq_q8_0_block_t z_blks[2];
    memset(z_blks, 0x55, sizeof(z_blks));
    for (size_t i = 0u; i < 64u; ++i) {
        z_out[i] = 99.0f;
    }

    assert(kira_kvq_quantize_q8_0(zeros, 64u, z_blks) == KIRA_KVQ_OK);
    for (size_t b = 0u; b < 2u; ++b) {
        assert(z_blks[b].f16_scale == 0u);
        for (size_t i = 0u; i < 32u; ++i) {
            assert(z_blks[b].qs[i] == 0);
        }
    }
    assert(kira_kvq_dequantize_q8_0(z_blks, 64u, z_out) == KIRA_KVQ_OK);
    for (size_t i = 0u; i < 64u; ++i) {
        assert(isfinite(z_out[i]) && z_out[i] == 0.0f);
    }

    /* 4. NaN / +/-Inf rejection without mutating output buffers */
    float bad_vec[64];
    for (size_t i = 0u; i < 64u; ++i) {
        bad_vec[i] = (float)i * 0.1f - 3.0f;
    }
    memset(z_blks, 0x5A, sizeof(z_blks));

    bad_vec[45] = NAN;
    assert(kira_kvq_quantize_q8_0(bad_vec, 64u, z_blks) == KIRA_KVQ_ERR_NONFINITE);
    assert(z_blks[0].f16_scale == 0x5A5Au);
    assert(z_blks[0].qs[0] == 0x5A);

    bad_vec[45] = INFINITY;
    assert(kira_kvq_quantize_q8_0(bad_vec, 64u, z_blks) == KIRA_KVQ_ERR_NONFINITE);
    bad_vec[45] = -INFINITY;
    assert(kira_kvq_quantize_q8_0(bad_vec, 64u, z_blks) == KIRA_KVQ_ERR_NONFINITE);

    /* Non-finite f16_scale rejected in dequant without mutating z_out */
    for (size_t i = 0u; i < 64u; ++i) {
        z_out[i] = 7.25f;
    }
    z_blks[0].f16_scale = 0x3C00u; /* 1.0 */
    z_blks[1].f16_scale = 0x7E00u; /* NaN */
    assert(kira_kvq_dequantize_q8_0(z_blks, 64u, z_out) == KIRA_KVQ_ERR_NONFINITE);
    assert(z_out[0] == 7.25f);

    z_blks[1].f16_scale = 0x7C00u; /* +Inf */
    assert(kira_kvq_dequantize_q8_0(z_blks, 64u, z_out) == KIRA_KVQ_ERR_NONFINITE);
    z_blks[1].f16_scale = 0xFC00u; /* -Inf */
    assert(kira_kvq_dequantize_q8_0(z_blks, 64u, z_out) == KIRA_KVQ_ERR_NONFINITE);

    /* 5. Invalid argument checks (NULL, n == 0, n not multiple of 32) */
    assert(kira_kvq_quantize_q8_0(NULL, 32u, z_blks) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quantize_q8_0(zeros, 32u, NULL) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quantize_q8_0(zeros, 0u, z_blks) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quantize_q8_0(zeros, 16u, z_blks) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_quantize_q8_0(zeros, 33u, z_blks) == KIRA_KVQ_ERR_ARGS);

    assert(kira_kvq_dequantize_q8_0(NULL, 32u, z_out) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_dequantize_q8_0(z_blks, 32u, NULL) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_dequantize_q8_0(z_blks, 0u, z_out) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_dequantize_q8_0(z_blks, 31u, z_out) == KIRA_KVQ_ERR_ARGS);

    /* 6. Page-table integration with KIRA_KVQ_FMT_Q8_0 */
    kira_kvq_page_table_t pt;
    uint32_t blk_id = 0u;
    size_t out_n = 0u;
    assert(kira_kvq_pt_init(&pt, 4u, 4u, 64u) == KIRA_KVQ_OK);
    assert(kira_kvq_pt_alloc_block(&pt, &blk_id) == KIRA_KVQ_OK);
    assert(kira_kvq_pt_quant_block(&pt, blk_id, KIRA_KVQ_FMT_Q8_0, kv_src, 64u) == KIRA_KVQ_OK);
    assert(kira_kvq_pt_map_page(&pt, 0u, blk_id) == KIRA_KVQ_OK);
    assert(kira_kvq_pt_dequant_page(&pt, 0u, z_out, 64u, &out_n) == KIRA_KVQ_OK);
    assert(out_n == 64u);
    assert(cosine_similarity(kv_src, z_out, 64u) >= 0.999f);
}

static void test_page_table_oob_and_double_free(void) {
    kira_kvq_page_table_t pt;
    uint32_t blk0 = 999u;
    uint32_t blk1 = 999u;
    float src[16];
    float out[16];
    size_t out_n = 0u;

    for (size_t i = 0u; i < 16u; ++i) {
        src[i] = (float)i * 0.25f - 2.0f;
    }

    /* Invalid init bounds */
    assert(kira_kvq_pt_init(&pt, 0u, 4u, 16u) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_pt_init(&pt, KIRA_KVQ_MAX_BLOCKS + 1u, 4u, 16u) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_pt_init(&pt, 4u, KIRA_KVQ_MAX_PAGES + 1u, 16u) == KIRA_KVQ_ERR_ARGS);
    assert(kira_kvq_pt_init(&pt, 4u, 4u, KIRA_KVQ_BLOCK_MAX_ELEMS + 1u) == KIRA_KVQ_ERR_ARGS);

    assert(kira_kvq_pt_init(&pt, 4u, 8u, 16u) == KIRA_KVQ_OK);
    assert(pt.free_blocks == 4u);

    /* Allocate and map block 0 to page 0 and page 1 (shared COW refcount) */
    assert(kira_kvq_pt_alloc_block(&pt, &blk0) == KIRA_KVQ_OK);
    assert(pt.free_blocks == 3u);
    assert(pt.blocks[blk0].refcount == 1u);

    /* Reject NaN/Inf before writing to block storage */
    float poison[16];
    memcpy(poison, src, sizeof(src));
    poison[7] = NAN;
    assert(kira_kvq_pt_quant_block(&pt, blk0, KIRA_KVQ_FMT_FP8_E4M3, poison, 16u) == KIRA_KVQ_ERR_NONFINITE);
    poison[7] = INFINITY;
    assert(kira_kvq_pt_quant_block(&pt, blk0, KIRA_KVQ_FMT_INT8, poison, 16u) == KIRA_KVQ_ERR_NONFINITE);

    /* Valid quantization + round-trip via mapped page */
    assert(kira_kvq_pt_quant_block(&pt, blk0, KIRA_KVQ_FMT_FP8_E4M3, src, 16u) == KIRA_KVQ_OK);
    assert(kira_kvq_pt_map_page(&pt, 0u, blk0) == KIRA_KVQ_OK);
    assert(kira_kvq_pt_map_page(&pt, 1u, blk0) == KIRA_KVQ_OK);
    assert(pt.blocks[blk0].refcount == 3u);

    assert(kira_kvq_pt_dequant_page(&pt, 0u, out, 16u, &out_n) == KIRA_KVQ_OK);
    assert(out_n == 16u);
    assert(cosine_similarity(src, out, 16u) > 0.995f);

    /* Out-of-bounds block and page IDs must be rejected */
    assert(kira_kvq_pt_retain_block(&pt, 4u) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_retain_block(&pt, UINT32_MAX) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_release_block(&pt, 4u) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_release_block(&pt, UINT32_MAX) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_map_page(&pt, 8u, blk0) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_map_page(&pt, 0u, 4u) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_unmap_page(&pt, 8u) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_quant_block(&pt, 4u, KIRA_KVQ_FMT_INT8, src, 16u) == KIRA_KVQ_ERR_OOB);
    assert(kira_kvq_pt_dequant_page(&pt, 8u, out, 16u, &out_n) == KIRA_KVQ_ERR_OOB);

    /* Unmap page 0, then double-unmap page 0 must be rejected without refcount underflow */
    assert(kira_kvq_pt_unmap_page(&pt, 0u) == KIRA_KVQ_OK);
    assert(pt.blocks[blk0].refcount == 2u);
    assert(kira_kvq_pt_unmap_page(&pt, 0u) == KIRA_KVQ_ERR_UNMAPPED);
    assert(pt.blocks[blk0].refcount == 2u);
    assert(kira_kvq_pt_dequant_page(&pt, 0u, out, 16u, &out_n) == KIRA_KVQ_ERR_UNMAPPED);

    /* Unmap page 1 and release allocator reference -> block 0 freed */
    assert(kira_kvq_pt_unmap_page(&pt, 1u) == KIRA_KVQ_OK);
    assert(pt.blocks[blk0].refcount == 1u);
    assert(kira_kvq_pt_release_block(&pt, blk0) == KIRA_KVQ_OK);
    assert(pt.blocks[blk0].in_use == 0u);
    assert(pt.blocks[blk0].refcount == 0u);
    assert(pt.free_blocks == 4u);

    /* Double-free / refcount underflow / use-after-free guards on freed blk0 */
    assert(kira_kvq_pt_release_block(&pt, blk0) == KIRA_KVQ_ERR_DOUBLE_FREE);
    assert(pt.blocks[blk0].refcount == 0u);
    assert(pt.free_blocks == 4u);
    assert(kira_kvq_pt_retain_block(&pt, blk0) == KIRA_KVQ_ERR_DOUBLE_FREE);
    assert(kira_kvq_pt_map_page(&pt, 2u, blk0) == KIRA_KVQ_ERR_DOUBLE_FREE);
    assert(kira_kvq_pt_quant_block(&pt, blk0, KIRA_KVQ_FMT_INT8, src, 16u) == KIRA_KVQ_ERR_DOUBLE_FREE);

    /* Refcount overflow guard */
    assert(kira_kvq_pt_alloc_block(&pt, &blk1) == KIRA_KVQ_OK);
    pt.blocks[blk1].refcount = UINT32_MAX;
    assert(kira_kvq_pt_retain_block(&pt, blk1) == KIRA_KVQ_ERR_REFCOUNT);
    assert(pt.blocks[blk1].refcount == UINT32_MAX);
    pt.blocks[blk1].refcount = 1u;
    assert(kira_kvq_pt_release_block(&pt, blk1) == KIRA_KVQ_OK);
    assert(pt.free_blocks == 4u);
}

int main(void) {
    test_fp8_scalar_exhaustive_and_specials();

    float min_cos_i8 = 0.0f;
    float min_cos_fp8_s = 0.0f;
    float min_cos_fp8_u = 0.0f;
    test_kv_per_head_fidelity(&min_cos_i8, &min_cos_fp8_s, &min_cos_fp8_u);

    float min_cos_q8_0 = 0.0f;
    test_q8_0_layout_fidelity_and_edges(&min_cos_q8_0);

    test_zero_and_error_edges();
    test_nan_inf_input_rejection();
    test_page_table_oob_and_double_free();

    printf("PASS: test_paged_kv_quant (256/256 FP8 E4M3 round-trip, min_cos: i8=%.5f fp8_scaled=%.5f fp8_unscaled=%.5f q8_0=%.5f, 34B Q8_0 layout, NaN/Inf & OOB/double-free hardened)\n",
           min_cos_i8, min_cos_fp8_s, min_cos_fp8_u, min_cos_q8_0);
    return 0;
}
