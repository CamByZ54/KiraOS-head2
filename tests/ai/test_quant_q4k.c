#include "kira_quant_q4k.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic xorshift32 PRNG for reproducible tests */
static uint32_t g_rng_state = 0x243F6A88u;

static float rng_uniform(float lo, float hi) {
    uint32_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng_state = x;
    float u = (float)(x & 0x00FFFFFFu) / (float)0x01000000u;
    return lo + u * (hi - lo);
}

static uint32_t float_to_bits(float f) {
    uint32_t b = 0u;
    memcpy(&b, &f, sizeof(b));
    return b;
}

static void test_fp16_fp32_exact(void) {
    /* 1. Exact known IEEE 754 binary16 bit patterns */
    assert(kira_q4k_fp32_to_fp16(0.0f) == 0x0000u);
    assert(kira_q4k_fp32_to_fp16(-0.0f) == 0x8000u);
    assert(kira_q4k_fp32_to_fp16(1.0f) == 0x3C00u);
    assert(kira_q4k_fp32_to_fp16(-1.0f) == 0xBC00u);
    assert(kira_q4k_fp32_to_fp16(2.0f) == 0x4000u);
    assert(kira_q4k_fp32_to_fp16(-2.0f) == 0xC000u);
    assert(kira_q4k_fp32_to_fp16(0.5f) == 0x3800u);
    assert(kira_q4k_fp32_to_fp16(65504.0f) == 0x7BFFu);  /* max finite fp16 */
    assert(kira_q4k_fp32_to_fp16(-65504.0f) == 0xFBFFu);
    assert(kira_q4k_fp32_to_fp16(65536.0f) == 0x7C00u);  /* overflow -> +Inf */
    assert(kira_q4k_fp32_to_fp16(-65536.0f) == 0xFC00u); /* overflow -> -Inf */
    assert(kira_q4k_fp32_to_fp16(INFINITY) == 0x7C00u);
    assert(kira_q4k_fp32_to_fp16(-INFINITY) == 0xFC00u);

    /* Min normal (2^-14 = 6.103515625e-5) and max/min subnormals */
    assert(kira_q4k_fp32_to_fp16(ldexpf(1.0f, -14)) == 0x0400u);
    assert(kira_q4k_fp32_to_fp16(ldexpf(1.0f, -24)) == 0x0001u); /* min pos subnormal */
    assert(kira_q4k_fp32_to_fp16(-ldexpf(1.0f, -24)) == 0x8001u);
    assert(kira_q4k_fp32_to_fp16(ldexpf(1023.0f, -24)) == 0x03FFu); /* max subnormal */
    assert(kira_q4k_fp32_to_fp16(ldexpf(1.0f, -25)) == 0x0000u); /* tie to even -> +0 */
    assert(kira_q4k_fp32_to_fp16(ldexpf(1.5f, -25)) == 0x0001u); /* > half -> 0x0001 */
    assert(kira_q4k_fp32_to_fp16(ldexpf(1.0f, -30)) == 0x0000u); /* underflow -> +0 */
    assert(kira_q4k_fp32_to_fp16(-ldexpf(1.0f, -30)) == 0x8000u); /* underflow -> -0 */

    /* Subnormal rounding up to min normal */
    assert(kira_q4k_fp32_to_fp16(ldexpf(1023.75f, -24)) == 0x0400u);

    /* NaN handling */
    uint16_t h_nan = kira_q4k_fp32_to_fp16(NAN);
    assert((h_nan & 0x7C00u) == 0x7C00u && (h_nan & 0x03FFu) != 0u);
    assert(isnan(kira_q4k_fp16_to_fp32(h_nan)));

    /* Signed zero & Inf decode */
    assert(float_to_bits(kira_q4k_fp16_to_fp32(0x0000u)) == 0x00000000u);
    assert(float_to_bits(kira_q4k_fp16_to_fp32(0x8000u)) == 0x80000000u);
    assert(isinf(kira_q4k_fp16_to_fp32(0x7C00u)) && kira_q4k_fp16_to_fp32(0x7C00u) > 0.0f);
    assert(isinf(kira_q4k_fp16_to_fp32(0xFC00u)) && kira_q4k_fp16_to_fp32(0xFC00u) < 0.0f);

    /* 2. Exhaustive round-trip over ALL 65,536 fp16 encodings */
    for (uint32_t h = 0; h <= 0xFFFFu; h++) {
        uint16_t h16 = (uint16_t)h;
        float f = kira_q4k_fp16_to_fp32(h16);
        uint16_t rt = kira_q4k_fp32_to_fp16(f);
        if ((h16 & 0x7C00u) == 0x7C00u && (h16 & 0x03FFu) != 0u) {
            /* NaN must stay NaN */
            assert(isnan(f));
            assert((rt & 0x7C00u) == 0x7C00u && (rt & 0x03FFu) != 0u);
        } else {
            /* Every finite (zero, subnormal, normal) and +/-Inf bit pattern round-trips bit-exact */
            assert(rt == h16);
        }
    }
}

static void test_q8_0_roundtrip(void) {
    assert(sizeof(kira_q4k_block_q8_0_t) == 34u);

    /* All-zeros edge case */
    float zeros[KIRA_Q4K_QK8_0] = {0};
    float out_z[KIRA_Q4K_QK8_0];
    kira_q4k_block_q8_0_t bz;
    kira_q4k_quantize_block_q8_0(zeros, &bz);
    kira_q4k_dequantize_block_q8_0(&bz, out_z);
    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        assert(out_z[i] == 0.0f);
    }

    /* Multi-block accuracy check */
    enum { N = 1024 };
    float src[N], dst[N];
    kira_q4k_block_q8_0_t blocks[N / KIRA_Q4K_QK8_0];

    for (size_t i = 0; i < N; i++) {
        src[i] = rng_uniform(-3.5f, 3.5f);
    }

    assert(kira_q4k_quantize_q8_0(src, blocks, N) == KIRA_Q4K_OK);
    assert(kira_q4k_dequantize_q8_0(blocks, dst, N) == KIRA_Q4K_OK);

    double sq_err = 0.0, sq_ref = 0.0;
    float max_abs_err = 0.0f;
    for (size_t i = 0; i < N; i++) {
        float err = fabsf(src[i] - dst[i]);
        if (err > max_abs_err) {
            max_abs_err = err;
        }
        sq_err += (double)err * (double)err;
        sq_ref += (double)src[i] * (double)src[i];
    }

    double rel_rmse = sqrt(sq_err / sq_ref);
    assert(rel_rmse < 0.01);       /* < 1% relative RMSE for Q8_0 */
    assert(max_abs_err < 0.05f);

    /* Alignment / argument validation */
    assert(kira_q4k_quantize_q8_0(NULL, blocks, N) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_quantize_q8_0(src, blocks, 31u) == KIRA_Q4K_ERR_ALIGN);
}

static void test_q4_k_roundtrip(void) {
    assert(sizeof(kira_q4k_block_q4_k_t) == 144u);

    /* All-zeros edge case */
    float zeros[KIRA_Q4K_QK_K] = {0};
    float out_z[KIRA_Q4K_QK_K];
    kira_q4k_block_q4_k_t bz;
    kira_q4k_quantize_block_q4_k(zeros, &bz);
    kira_q4k_dequantize_block_q4_k(&bz, out_z);
    for (size_t i = 0; i < KIRA_Q4K_QK_K; i++) {
        assert(out_z[i] == 0.0f);
    }

    /* Multi-super-block test with varied per-sub-block asymmetric distributions */
    enum { N = 2048 };
    float src[N], dst[N];
    kira_q4k_block_q4_k_t blocks[N / KIRA_Q4K_QK_K];

    for (size_t sb = 0; sb < N / KIRA_Q4K_SUBBLOCK_N; sb++) {
        float shift = rng_uniform(-2.0f, 1.5f);
        float amp   = rng_uniform(0.25f, 3.0f);
        for (size_t l = 0; l < KIRA_Q4K_SUBBLOCK_N; l++) {
            src[sb * KIRA_Q4K_SUBBLOCK_N + l] = shift + rng_uniform(-amp, amp);
        }
    }

    assert(kira_q4k_quantize_q4_k(src, blocks, N) == KIRA_Q4K_OK);
    assert(kira_q4k_dequantize_q4_k(blocks, dst, N) == KIRA_Q4K_OK);

    double sq_err = 0.0, sq_ref = 0.0;
    for (size_t i = 0; i < N; i++) {
        double err = (double)src[i] - (double)dst[i];
        sq_err += err * err;
        sq_ref += (double)src[i] * (double)src[i];
    }

    double rel_rmse = sqrt(sq_err / sq_ref);
    assert(rel_rmse < 0.06); /* 4-bit asymmetric super-block typical RMSE ~2-4% */

    /* Alignment / argument validation */
    assert(kira_q4k_quantize_q4_k(NULL, blocks, N) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_quantize_q4_k(src, blocks, 128u) == KIRA_Q4K_ERR_ALIGN);
}

static void test_fused_dot_and_matvec(void) {
    /* 1. Fused Q4_K x Q8_0 dot product vs fp32 reference across multiple vectors */
    enum { N = 4096 };
    float w[N], x[N];
    float w_deq[N], x_deq[N];
    kira_q4k_block_q4_k_t w_q4k[N / KIRA_Q4K_QK_K];
    kira_q4k_block_q8_0_t x_q8[N / KIRA_Q4K_QK8_0];

    double max_rel_err_vs_fp32 = 0.0;

    for (int trial = 0; trial < 16; trial++) {
        for (size_t i = 0; i < N; i++) {
            /* Correlated + random components so reference dot product is well-conditioned */
            float base = rng_uniform(-1.5f, 1.5f);
            w[i] = base + rng_uniform(-0.8f, 0.8f);
            x[i] = 0.7f * base + rng_uniform(-0.9f, 0.9f);
        }

        assert(kira_q4k_quantize_q4_k(w, w_q4k, N) == KIRA_Q4K_OK);
        assert(kira_q4k_quantize_q8_0(x, x_q8, N) == KIRA_Q4K_OK);
        assert(kira_q4k_dequantize_q4_k(w_q4k, w_deq, N) == KIRA_Q4K_OK);
        assert(kira_q4k_dequantize_q8_0(x_q8, x_deq, N) == KIRA_Q4K_OK);

        double ref_fp32 = 0.0;
        double ref_deq  = 0.0;
        for (size_t i = 0; i < N; i++) {
            ref_fp32 += (double)w[i] * (double)x[i];
            ref_deq  += (double)w_deq[i] * (double)x_deq[i];
        }

        float fused_dot = 0.0f;
        assert(kira_q4k_dot_q4k_q8_0(w_q4k, x_q8, N, &fused_dot) == KIRA_Q4K_OK);

        /* Fused kernel must match dequantized dot product to float rounding precision */
        double err_deq = fabs((double)fused_dot - ref_deq) / (fabs(ref_deq) + 1e-6);
        assert(err_deq < 1e-5);

        /* Fused kernel vs original fp32 reference must stay well below 3% */
        double rel_err = fabs((double)fused_dot - ref_fp32) / (fabs(ref_fp32) + 1e-6);
        if (rel_err > max_rel_err_vs_fp32) {
            max_rel_err_vs_fp32 = rel_err;
        }
        assert(rel_err < 0.03);
    }

    /* 2. Fused Q4_K x Q8_0 matvec verification (8 x 512) */
    enum { ROWS = 8, COLS = 512 };
    float mat[ROWS * COLS];
    float vec[COLS];
    float y_fused[ROWS];
    kira_q4k_block_q4_k_t mat_q4k[ROWS * (COLS / KIRA_Q4K_QK_K)];
    kira_q4k_block_q8_0_t vec_q8[COLS / KIRA_Q4K_QK8_0];

    for (size_t c = 0; c < COLS; c++) {
        vec[c] = rng_uniform(-1.0f, 1.0f);
    }
    for (size_t r = 0; r < ROWS; r++) {
        for (size_t c = 0; c < COLS; c++) {
            mat[r * COLS + c] = 0.5f * vec[c] + rng_uniform(-0.6f, 0.6f);
        }
        assert(kira_q4k_quantize_q4_k(mat + r * COLS,
                                      mat_q4k + r * (COLS / KIRA_Q4K_QK_K),
                                      COLS) == KIRA_Q4K_OK);
    }
    assert(kira_q4k_quantize_q8_0(vec, vec_q8, COLS) == KIRA_Q4K_OK);
    assert(kira_q4k_matvec_q4k_q8_0(mat_q4k, vec_q8, ROWS, COLS, y_fused) == KIRA_Q4K_OK);

    for (size_t r = 0; r < ROWS; r++) {
        double ref = 0.0;
        for (size_t c = 0; c < COLS; c++) {
            ref += (double)mat[r * COLS + c] * (double)vec[c];
        }
        double rel = fabs((double)y_fused[r] - ref) / (fabs(ref) + 1e-6);
        assert(rel < 0.03);
    }

    /* Error path checks */
    float dummy = 0.0f;
    assert(kira_q4k_dot_q4k_q8_0(NULL, x_q8, N, &dummy) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dot_q4k_q8_0(w_q4k, x_q8, 64u, &dummy) == KIRA_Q4K_ERR_ALIGN);

    printf("PASS: test_quant_q4k (65536 fp16 roundtrips, Q8_0=34B, Q4_K=144B, fused dot max_rel_err=%.4f%% < 3%%)\n",
           max_rel_err_vs_fp32 * 100.0);
}

static void test_adversarial_nan_inf_and_alignment(void) {
    /* 1. Multi-block quantization rejects NaN, +Inf, and -Inf inputs */
    float q8_bad[KIRA_Q4K_QK8_0];
    kira_q4k_block_q8_0_t q8_blk;
    float q8_out[KIRA_Q4K_QK8_0];

    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        q8_bad[i] = (float)i * 0.1f - 1.5f;
    }
    q8_bad[7] = NAN;
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, KIRA_Q4K_QK8_0) == KIRA_Q4K_ERR_NONFINITE);
    q8_bad[7] = INFINITY;
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, KIRA_Q4K_QK8_0) == KIRA_Q4K_ERR_NONFINITE);
    q8_bad[7] = -INFINITY;
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, KIRA_Q4K_QK8_0) == KIRA_Q4K_ERR_NONFINITE);

    /* Single-block Q8_0 sanitizes NaN/Inf safely with finite fp16 scale */
    q8_bad[0] = NAN;
    q8_bad[1] = INFINITY;
    q8_bad[2] = -INFINITY;
    q8_bad[7] = 1.5f;
    kira_q4k_quantize_block_q8_0(q8_bad, &q8_blk);
    assert(isfinite(kira_q4k_fp16_to_fp32(q8_blk.d)));
    assert(q8_blk.qs[0] == 0 && q8_blk.qs[1] == 0 && q8_blk.qs[2] == 0);
    kira_q4k_dequantize_block_q8_0(&q8_blk, q8_out);
    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        assert(isfinite(q8_out[i]));
    }

    /* Extreme finite magnitudes must not overflow fp16 scale to Inf or trigger UB */
    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        q8_bad[i] = (i % 2u == 0u) ? 1.0e30f : -1.0e30f;
    }
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, KIRA_Q4K_QK8_0) == KIRA_Q4K_OK);
    assert(isfinite(kira_q4k_fp16_to_fp32(q8_blk.d)));
    assert(kira_q4k_dequantize_q8_0(&q8_blk, q8_out, KIRA_Q4K_QK8_0) == KIRA_Q4K_OK);
    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        assert(isfinite(q8_out[i]));
    }

    /* 2. Multi-block Q4_K rejects NaN, +Inf, and -Inf (including index 0 of sub-block) */
    float q4_bad[KIRA_Q4K_QK_K];
    kira_q4k_block_q4_k_t q4_blk;
    float q4_out[KIRA_Q4K_QK_K];

    for (size_t i = 0; i < KIRA_Q4K_QK_K; i++) {
        q4_bad[i] = rng_uniform(-2.0f, 2.0f);
    }
    q4_bad[0] = NAN;
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, KIRA_Q4K_QK_K) == KIRA_Q4K_ERR_NONFINITE);
    q4_bad[0] = INFINITY;
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, KIRA_Q4K_QK_K) == KIRA_Q4K_ERR_NONFINITE);
    q4_bad[0] = -INFINITY;
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, KIRA_Q4K_QK_K) == KIRA_Q4K_ERR_NONFINITE);

    /* Single-block Q4_K sanitizes NaN/Inf at index 0 and interior indices */
    q4_bad[0]   = NAN;
    q4_bad[32]  = INFINITY;
    q4_bad[64]  = -INFINITY;
    q4_bad[129] = NAN;
    kira_q4k_quantize_block_q4_k(q4_bad, &q4_blk);
    assert(isfinite(kira_q4k_fp16_to_fp32(q4_blk.d)));
    assert(isfinite(kira_q4k_fp16_to_fp32(q4_blk.dmin)));
    kira_q4k_dequantize_block_q4_k(&q4_blk, q4_out);
    for (size_t i = 0; i < KIRA_Q4K_QK_K; i++) {
        assert(isfinite(q4_out[i]));
    }

    /* Extreme finite magnitudes in Q4_K (smax - smin > FLT_MAX) stay finite */
    for (size_t i = 0; i < KIRA_Q4K_QK_K; i++) {
        q4_bad[i] = (i % 2u == 0u) ? 3.0e38f : -3.0e38f;
    }
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, KIRA_Q4K_QK_K) == KIRA_Q4K_OK);
    assert(isfinite(kira_q4k_fp16_to_fp32(q4_blk.d)));
    assert(isfinite(kira_q4k_fp16_to_fp32(q4_blk.dmin)));

    /* 3. Dequantization and fused dot guard against corrupted NaN/Inf FP16 scales/mins */
    const uint16_t bad_fp16[] = { 0x7C00u, 0xFC00u, 0x7E00u, 0xFE01u };
    kira_q4k_block_q8_0_t q8_vec[KIRA_Q4K_SUBBLOCKS];
    memset(q8_vec, 0, sizeof(q8_vec));
    for (size_t k = 0; k < sizeof(bad_fp16) / sizeof(bad_fp16[0]); k++) {
        memset(&q8_blk, 0x55, sizeof(q8_blk));
        q8_blk.d = bad_fp16[k];
        kira_q4k_dequantize_block_q8_0(&q8_blk, q8_out);
        for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
            assert(isfinite(q8_out[i]) && q8_out[i] == 0.0f);
        }

        memset(&q4_blk, 0x55, sizeof(q4_blk));
        q4_blk.d    = bad_fp16[k];
        q4_blk.dmin = bad_fp16[(k + 1u) % 4u];
        kira_q4k_dequantize_block_q4_k(&q4_blk, q4_out);
        for (size_t i = 0; i < KIRA_Q4K_QK_K; i++) {
            assert(isfinite(q4_out[i]) && q4_out[i] == 0.0f);
        }

        for (size_t sb = 0; sb < KIRA_Q4K_SUBBLOCKS; sb++) {
            q8_vec[sb] = q8_blk;
        }
        float dot_val = 123.0f;
        assert(kira_q4k_dot_q4k_q8_0(&q4_blk, q8_vec, KIRA_Q4K_QK_K, &dot_val) == KIRA_Q4K_OK);
        assert(isfinite(dot_val) && dot_val == 0.0f);
    }

    /* 4. NULL pointer, zero-length, and misaligned length rejection */
    float y_buf[2] = {0.0f, 0.0f};
    float dot_out = 0.0f;
    uint8_t sc = 99u, m = 99u;

    /* Void helpers tolerate NULL pointers and out-of-range sub-block index */
    kira_q4k_quantize_block_q8_0(NULL, &q8_blk);
    kira_q4k_quantize_block_q8_0(q8_bad, NULL);
    kira_q4k_dequantize_block_q8_0(NULL, q8_out);
    kira_q4k_dequantize_block_q8_0(&q8_blk, NULL);
    kira_q4k_quantize_block_q4_k(NULL, &q4_blk);
    kira_q4k_quantize_block_q4_k(q4_bad, NULL);
    kira_q4k_dequantize_block_q4_k(NULL, q4_out);
    kira_q4k_dequantize_block_q4_k(&q4_blk, NULL);
    kira_q4k_get_scale_min_k4(0, NULL, &sc, &m);
    kira_q4k_get_scale_min_k4(0, q4_blk.scales, NULL, &m);
    kira_q4k_get_scale_min_k4(0, q4_blk.scales, &sc, NULL);
    kira_q4k_get_scale_min_k4(-1, q4_blk.scales, &sc, &m);
    assert(sc == 0u && m == 0u);
    sc = 99u; m = 99u;
    kira_q4k_get_scale_min_k4(8, q4_blk.scales, &sc, &m);
    assert(sc == 0u && m == 0u);

    /* Zero-length rejection */
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, 0u) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dequantize_q8_0(&q8_blk, q8_out, 0u) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, 0u) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dequantize_q4_k(&q4_blk, q4_out, 0u) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dot_q4k_q8_0(&q4_blk, q8_vec, 0u, &dot_out) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_matvec_q4k_q8_0(&q4_blk, q8_vec, 0u, KIRA_Q4K_QK_K, y_buf) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_matvec_q4k_q8_0(&q4_blk, q8_vec, 1u, 0u, y_buf) == KIRA_Q4K_ERR_ARGS);

    /* NULL pointer rejection on multi-block / matvec APIs */
    assert(kira_q4k_quantize_q8_0(q8_bad, NULL, KIRA_Q4K_QK8_0) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dequantize_q8_0(NULL, q8_out, KIRA_Q4K_QK8_0) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dequantize_q8_0(&q8_blk, NULL, KIRA_Q4K_QK8_0) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_quantize_q4_k(q4_bad, NULL, KIRA_Q4K_QK_K) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dequantize_q4_k(NULL, q4_out, KIRA_Q4K_QK_K) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dequantize_q4_k(&q4_blk, NULL, KIRA_Q4K_QK_K) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dot_q4k_q8_0(&q4_blk, NULL, KIRA_Q4K_QK_K, &dot_out) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_dot_q4k_q8_0(&q4_blk, q8_vec, KIRA_Q4K_QK_K, NULL) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_matvec_q4k_q8_0(NULL, q8_vec, 1u, KIRA_Q4K_QK_K, y_buf) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_matvec_q4k_q8_0(&q4_blk, NULL, 1u, KIRA_Q4K_QK_K, y_buf) == KIRA_Q4K_ERR_ARGS);
    assert(kira_q4k_matvec_q4k_q8_0(&q4_blk, q8_vec, 1u, KIRA_Q4K_QK_K, NULL) == KIRA_Q4K_ERR_ARGS);

    /* Non-multiple-of-block-size rejection */
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, 1u) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_quantize_q8_0(q8_bad, &q8_blk, 33u) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_dequantize_q8_0(&q8_blk, q8_out, 15u) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, 32u) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_quantize_q4_k(q4_bad, &q4_blk, 255u) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_dequantize_q4_k(&q4_blk, q4_out, 257u) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_dot_q4k_q8_0(&q4_blk, q8_vec, 128u, &dot_out) == KIRA_Q4K_ERR_ALIGN);
    assert(kira_q4k_matvec_q4k_q8_0(&q4_blk, q8_vec, 1u, 192u, y_buf) == KIRA_Q4K_ERR_ALIGN);

    printf("PASS: test_adversarial_nan_inf_and_alignment (NaN/Inf rejection & sanitization, FP16 scale guards, NULL/zero/misaligned checks)\n");
}

int main(void) {
    test_fp16_fp32_exact();
    test_q8_0_roundtrip();
    test_q4_k_roundtrip();
    test_fused_dot_and_matvec();
    test_adversarial_nan_inf_and_alignment();
    return 0;
}
