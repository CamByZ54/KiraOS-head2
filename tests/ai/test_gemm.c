/*
 * KiraOS v1.5.0 Local AI Quantized Q4_0 / Int8 MatMul, RMSNorm, SiLU & Softmax
 * Self-Contained Test Suite (zero -lm, pure C11).
 */

#include "kira_gemm.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static float make_f32_bits(uint32_t bits) {
    float x = 0.0f;
    memcpy(&x, &bits, sizeof(x));
    return x;
}

static uint32_t read_f32_bits(float x) {
    uint32_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    return bits;
}

static int is_f32_nan(float x) {
    uint32_t b = read_f32_bits(x);
    return ((b & 0x7F800000U) == 0x7F800000U) && ((b & 0x007FFFFFU) != 0U);
}

static int is_f32_pos_inf(float x) {
    return read_f32_bits(x) == 0x7F800000U;
}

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
    float diff = kira_gemm_fabsf(actual - expected);
    if (is_f32_nan(actual) || diff > tol) {
        g_tests_failed++;
        fprintf(stderr,
                "[FAIL] %s: expected=%.6f actual=%.6f diff=%.6e tol=%.6e\n",
                label, (double)expected, (double)actual, (double)diff, (double)tol);
    } else {
        printf("[PASS] %s (actual=%.6f, err=%.2e)\n",
               label, (double)actual, (double)diff);
    }
}

/* 1. Self-contained Newton sqrtf & polynomial expf accuracy */
static void test_math_primitives(void) {
    check_near("sqrtf(0.0)", kira_gemm_sqrtf(0.0f), 0.0f, 1e-6f);
    check_near("sqrtf(-4.0) clamped", kira_gemm_sqrtf(-4.0f), 0.0f, 1e-6f);
    check_near("sqrtf(1.0)", kira_gemm_sqrtf(1.0f), 1.0f, 1e-6f);
    check_near("sqrtf(2.0)", kira_gemm_sqrtf(2.0f), 1.41421356f, 1e-6f);
    check_near("sqrtf(144.0)", kira_gemm_sqrtf(144.0f), 12.0f, 1e-5f);
    check_near("sqrtf(1e-6)", kira_gemm_sqrtf(1e-6f), 1e-3f, 1e-6f);
    check_near("sqrtf(1e8)", kira_gemm_sqrtf(1e8f), 1e4f, 1e-3f);

    check_near("expf(0.0)", kira_gemm_expf(0.0f), 1.0f, 1e-6f);
    check_near("expf(1.0)", kira_gemm_expf(1.0f), 2.71828183f, 1e-5f);
    check_near("expf(-1.0)", kira_gemm_expf(-1.0f), 0.36787944f, 1e-6f);
    check_near("expf(5.0)", kira_gemm_expf(5.0f), 148.413159f, 1e-4f);
    check_near("expf(-10.0)", kira_gemm_expf(-10.0f), 4.539993e-5f, 1e-7f);
    check_near("expf(-100.0) underflow clamp", kira_gemm_expf(-100.0f), 0.0f, 1e-9f);
}

/* 2. Q4_0 block quantize / dequantize & dot product */
static void test_q4_0_quant_and_dot(void) {
    float src[64];
    float deq[64];
    float vec_b[64];

    for (size_t i = 0; i < 64; i++) {
        /* Exact representable multiples of 0.25 in [-1.75, +1.75] for block 0 */
        int v0 = (int)(i % 15U) - 7; /* [-7, +7] */
        src[i]   = (i < 32U) ? ((float)v0 * 0.25f) : ((float)v0 * 0.5f);
        vec_b[i] = ((i % 2U) == 0U) ? 1.0f : -0.5f;
    }

    kira_q4_0_block_t qa[2];
    kira_q4_0_block_t qb[2];
    check_cond("q4_0_quantize 64 floats",
               kira_q4_0_quantize(src, qa, 64U) == KIRA_GEMM_OK);
    check_cond("q4_0_dequantize 64 floats",
               kira_q4_0_dequantize(qa, deq, 64U) == KIRA_GEMM_OK);

    float max_err = 0.0f;
    for (size_t i = 0; i < 64; i++) {
        float err = kira_gemm_fabsf(src[i] - deq[i]);
        if (err > max_err) {
            max_err = err;
        }
    }
    check_cond("q4_0 exact grid roundtrip error < 1e-5", max_err < 1e-5f);

    /* Zero block handling */
    float zeros[32];
    float zeros_out[32];
    memset(zeros, 0, sizeof(zeros));
    kira_q4_0_block_t qz;
    check_cond("q4_0_quantize_block all zeros",
               kira_q4_0_quantize_block(zeros, &qz) == KIRA_GEMM_OK);
    check_cond("q4_0_dequantize_block all zeros",
               kira_q4_0_dequantize_block(&qz, zeros_out) == KIRA_GEMM_OK);
    float zero_err = 0.0f;
    for (size_t i = 0; i < 32; i++) {
        zero_err += kira_gemm_fabsf(zeros_out[i]);
    }
    check_near("q4_0 zero block sum", zero_err, 0.0f, 1e-7f);

    /* Reference FP32 dot product */
    float ref_dot = 0.0f;
    for (size_t i = 0; i < 64; i++) {
        ref_dot += src[i] * vec_b[i];
    }

    float q4_f32_dot = 0.0f;
    check_cond("q4_0_dot_f32 status",
               kira_q4_0_dot_f32(qa, vec_b, 2U, &q4_f32_dot) == KIRA_GEMM_OK);
    check_near("q4_0_dot_f32 vs FP32 reference", q4_f32_dot, ref_dot, 1e-4f);

    check_cond("q4_0_quantize vec_b",
               kira_q4_0_quantize(vec_b, qb, 64U) == KIRA_GEMM_OK);
    float q4_q4_dot = 0.0f;
    check_cond("q4_0_dot (Q4_0 x Q4_0) status",
               kira_q4_0_dot(qa, qb, 2U, &q4_q4_dot) == KIRA_GEMM_OK);
    /* Q4_0 x Q4_0 introduces quantization on vec_b (1.0 and -0.5 -> scale=1/7, -0.5 -> -3 or -4) */
    float deq_b[64];
    kira_q4_0_dequantize(qb, deq_b, 64U);
    float ref_q4_q4 = 0.0f;
    for (size_t i = 0; i < 64; i++) {
        ref_q4_q4 += deq[i] * deq_b[i];
    }
    check_near("q4_0_dot matches dequantized dot", q4_q4_dot, ref_q4_q4, 1e-4f);
}

/* 3. Q4_0 MatVec */
static void test_q4_0_matvec(void) {
    const size_t rows = 4U;
    const size_t cols = 64U;
    float W[4 * 64];
    float x[64];
    float y_ref[4];
    float y_q4[4];
    kira_q4_0_block_t W_q4[4 * 2];

    for (size_t c = 0; c < cols; c++) {
        x[c] = (float)((int)(c % 9U) - 4) * 0.2f;
    }
    for (size_t r = 0; r < rows; r++) {
        y_ref[r] = 0.0f;
        for (size_t c = 0; c < cols; c++) {
            int val = (int)((r * 3U + c) % 15U) - 7;
            W[r * cols + c] = (float)val * 0.125f;
            y_ref[r] += W[r * cols + c] * x[c];
        }
        kira_q4_0_quantize(W + r * cols, W_q4 + r * 2U, cols);
    }

    check_cond("q4_0_matvec status",
               kira_q4_0_matvec(W_q4, x, y_q4, rows, cols) == KIRA_GEMM_OK);
    for (size_t r = 0; r < rows; r++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "q4_0_matvec row %zu", r);
        check_near(buf, y_q4[r], y_ref[r], 1e-3f);
    }
}

/* 4. Int8 Quantize, Dot & MatVec */
static void test_int8_matvec(void) {
    const size_t rows = 3U;
    const size_t cols = 16U;
    float W_f32[3 * 16];
    int8_t W_i8[3 * 16];
    float row_scales[3];
    float x_f32[16];
    int8_t x_i8[16];
    float x_scale = 0.0f;
    float y_ref[3];
    float y_i8[3];
    float y_mixed[3];

    for (size_t c = 0; c < cols; c++) {
        x_f32[c] = ((float)c - 7.5f) * 0.1f;
    }
    check_cond("int8_quantize x",
               kira_int8_quantize(x_f32, x_i8, cols, &x_scale) == KIRA_GEMM_OK);

    for (size_t r = 0; r < rows; r++) {
        y_ref[r] = 0.0f;
        for (size_t c = 0; c < cols; c++) {
            W_f32[r * cols + c] = (float)((int)((r + 1U) * (c + 2U)) - 20) * 0.05f;
            y_ref[r] += W_f32[r * cols + c] * x_f32[c];
        }
        check_cond("int8_quantize W row",
                   kira_int8_quantize(W_f32 + r * cols,
                                      W_i8 + r * cols,
                                      cols,
                                      &row_scales[r]) == KIRA_GEMM_OK);
    }

    check_cond("int8_matvec status",
               kira_int8_matvec(W_i8, row_scales, x_i8, x_scale, y_i8, rows, cols) == KIRA_GEMM_OK);
    check_cond("int8_matvec_f32 status",
               kira_int8_matvec_f32(W_i8, row_scales, x_f32, y_mixed, rows, cols) == KIRA_GEMM_OK);

    for (size_t r = 0; r < rows; r++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "int8_matvec row %zu vs FP32", r);
        check_near(buf, y_i8[r], y_ref[r], 2e-2f);
        snprintf(buf, sizeof(buf), "int8_matvec_f32 row %zu vs FP32", r);
        check_near(buf, y_mixed[r], y_ref[r], 1e-2f);
    }

    /* Exact integer dot product check */
    int8_t a_exact[4] = { 10, -20, 30, -40 };
    int8_t b_exact[4] = {  2,   3, -1,  -2 };
    /* 20 - 60 - 30 + 80 = 10; scaled by 0.5 * 0.25 = 1.25 */
    float dot_exact = 0.0f;
    check_cond("int8_dot exact",
               kira_int8_dot(a_exact, b_exact, 4U, 0.5f, 0.25f, &dot_exact) == KIRA_GEMM_OK);
    check_near("int8_dot exact value", dot_exact, 1.25f, 1e-6f);
}

/* 5. RMSNorm */
static void test_rmsnorm(void) {
    /* x = [3, 4], mean(x^2) = (9 + 16)/2 = 12.5, sqrt(12.5) = 3.5355339 */
    float x[2] = { 3.0f, 4.0f };
    float w[2] = { 1.0f, 2.0f };
    float out[2];
    const float eps = 1e-6f;
    float expected_rms = kira_gemm_sqrtf(12.5f + eps);

    check_cond("rmsnorm weighted status",
               kira_rmsnorm(x, w, out, 2U, eps) == KIRA_GEMM_OK);
    check_near("rmsnorm out[0]", out[0], (3.0f / expected_rms) * 1.0f, 1e-5f);
    check_near("rmsnorm out[1]", out[1], (4.0f / expected_rms) * 2.0f, 1e-5f);

    /* In-place unit-weight RMSNorm: output RMS must equal 1.0 */
    float vec[6] = { -2.0f, -1.0f, 0.5f, 1.5f, 2.5f, 3.0f };
    check_cond("rmsnorm in-place NULL weight",
               kira_rmsnorm(vec, NULL, vec, 6U, 1e-6f) == KIRA_GEMM_OK);
    float sum_sq = 0.0f;
    for (size_t i = 0; i < 6; i++) {
        sum_sq += vec[i] * vec[i];
    }
    check_near("rmsnorm output unit RMS", kira_gemm_sqrtf(sum_sq / 6.0f), 1.0f, 1e-5f);
}

/* 6. SiLU & SwiGLU */
static void test_silu_and_swiglu(void) {
    float x[5] = { -10.0f, -1.0f, 0.0f, 1.0f, 10.0f };
    float out[5];

    check_cond("silu status", kira_silu(x, out, 5U) == KIRA_GEMM_OK);
    check_near("silu(-10.0)", out[0], -0.00045398f, 1e-5f);
    check_near("silu(-1.0)",  out[1], -0.26894142f, 1e-5f);
    check_near("silu(0.0)",   out[2],  0.0f,        1e-6f);
    check_near("silu(1.0)",   out[3],  0.73105858f, 1e-5f);
    check_near("silu(10.0)",  out[4],  9.99954602f, 1e-4f);

    /* Large negative stability check (no NaN/Inf) */
    float neg_extreme = kira_silu_scalar(-200.0f);
    check_near("silu(-200.0) stable", neg_extreme, 0.0f, 1e-7f);

    /* SwiGLU in-place check */
    float gate[3] = { 0.0f, 1.0f, -1.0f };
    float up[3]   = { 5.0f, 2.0f,  4.0f };
    check_cond("swiglu in-place status",
               kira_swiglu(gate, up, gate, 3U) == KIRA_GEMM_OK);
    check_near("swiglu[0]", gate[0], 0.0f, 1e-6f);
    check_near("swiglu[1]", gate[1], 0.73105858f * 2.0f, 1e-5f);
    check_near("swiglu[2]", gate[2], -0.26894142f * 4.0f, 1e-5f);
}

/* 7. Numerically stable Softmax */
static void test_softmax(void) {
    /* Standard logits */
    float logits[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float probs[4];
    check_cond("softmax standard status",
               kira_softmax(logits, probs, 4U) == KIRA_GEMM_OK);

    float sum = probs[0] + probs[1] + probs[2] + probs[3];
    check_near("softmax standard sum == 1.0", sum, 1.0f, 1e-4f);
    check_near("softmax[0]", probs[0], 0.0320586f, 1e-5f);
    check_near("softmax[1]", probs[1], 0.0871443f, 1e-5f);
    check_near("softmax[2]", probs[2], 0.2368828f, 1e-5f);
    check_near("softmax[3]", probs[3], 0.6439143f, 1e-5f);

    /* Shift invariance & extreme large positive logits (in-place) */
    float extreme_pos[4] = { 1001.0f, 1002.0f, 1003.0f, 1004.0f };
    check_cond("softmax extreme positive in-place",
               kira_softmax(extreme_pos, extreme_pos, 4U) == KIRA_GEMM_OK);
    float sum_pos = extreme_pos[0] + extreme_pos[1] + extreme_pos[2] + extreme_pos[3];
    check_near("softmax extreme positive sum == 1.0", sum_pos, 1.0f, 1e-4f);
    check_near("softmax extreme positive shift invariance", extreme_pos[3], probs[3], 1e-5f);

    /* Extreme negative logits */
    float extreme_neg[4] = { -1003.0f, -1002.0f, -1001.0f, -1000.0f };
    float probs_neg[4];
    check_cond("softmax extreme negative",
               kira_softmax(extreme_neg, probs_neg, 4U) == KIRA_GEMM_OK);
    float sum_neg = probs_neg[0] + probs_neg[1] + probs_neg[2] + probs_neg[3];
    check_near("softmax extreme negative sum == 1.0", sum_neg, 1.0f, 1e-4f);
    check_near("softmax extreme negative shift invariance", probs_neg[3], probs[3], 1e-5f);
}

/* 8. Error handling & argument validation */
static void test_error_handling(void) {
    float dummy[32] = { 0.0f };
    kira_q4_0_block_t blk;
    float scalar = 0.0f;

    check_cond("q4_0_quantize NULL src",
               kira_q4_0_quantize(NULL, &blk, 32U) == KIRA_GEMM_ERR_ARGS);
    check_cond("q4_0_quantize unaligned n=30",
               kira_q4_0_quantize(dummy, &blk, 30U) == KIRA_GEMM_ERR_ALIGN);
    check_cond("q4_0_matvec unaligned cols=16",
               kira_q4_0_matvec(&blk, dummy, &scalar, 1U, 16U) == KIRA_GEMM_ERR_ALIGN);
    check_cond("rmsnorm negative eps",
               kira_rmsnorm(dummy, NULL, dummy, 4U, -1e-5f) == KIRA_GEMM_ERR_ARGS);
    check_cond("softmax zero length",
               kira_softmax(dummy, dummy, 0U) == KIRA_GEMM_ERR_ARGS);
    check_cond("silu NULL out",
               kira_silu(dummy, NULL, 4U) == KIRA_GEMM_ERR_ARGS);
}

/* 9. RFC-W16-T4-A: NaN/+Inf/-Inf numeric hardening */
static void test_numeric_hardening(void) {
    const float f_nan  = make_f32_bits(0x7FC00000U);
    const float f_pinf = make_f32_bits(0x7F800000U);
    const float f_ninf = make_f32_bits(0xFF800000U);
    const float bad_vals[3] = { f_nan, f_pinf, f_ninf };
    const char *bad_names[3] = { "NaN", "+Inf", "-Inf" };

    /* Scalar math primitives (no NaN->int32 UB) */
    check_cond("expf(NaN) returns NaN", is_f32_nan(kira_gemm_expf(f_nan)));
    check_cond("expf(+Inf) returns +Inf", is_f32_pos_inf(kira_gemm_expf(f_pinf)));
    check_near("expf(-Inf) returns 0.0", kira_gemm_expf(f_ninf), 0.0f, 1e-9f);

    check_cond("sqrtf(NaN) returns NaN", is_f32_nan(kira_gemm_sqrtf(f_nan)));
    check_cond("sqrtf(+Inf) returns +Inf", is_f32_pos_inf(kira_gemm_sqrtf(f_pinf)));
    check_near("sqrtf(-Inf) returns 0.0", kira_gemm_sqrtf(f_ninf), 0.0f, 1e-9f);

    check_cond("silu_scalar(NaN) returns NaN", is_f32_nan(kira_silu_scalar(f_nan)));
    check_cond("silu_scalar(+Inf) returns +Inf", is_f32_pos_inf(kira_silu_scalar(f_pinf)));
    check_near("silu_scalar(-Inf) returns 0.0", kira_silu_scalar(f_ninf), 0.0f, 1e-9f);

    for (size_t k = 0; k < 3U; k++) {
        float bad = bad_vals[k];
        char label[96];

        /* Q4_0 quantize / dequantize / dot / matvec */
        float q4_in[32];
        float q4_out[32];
        for (size_t i = 0; i < 32U; i++) {
            q4_in[i] = 1.0f;
        }
        q4_in[17] = bad;
        kira_q4_0_block_t blk;
        memset(&blk, 0, sizeof(blk));

        snprintf(label, sizeof(label), "q4_0_quantize_block rejects %s", bad_names[k]);
        check_cond(label, kira_q4_0_quantize_block(q4_in, &blk) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "q4_0_quantize rejects %s", bad_names[k]);
        check_cond(label, kira_q4_0_quantize(q4_in, &blk, 32U) == KIRA_GEMM_ERR_NUMERIC);

        blk.scale = bad;
        snprintf(label, sizeof(label), "q4_0_dequantize_block rejects %s scale", bad_names[k]);
        check_cond(label, kira_q4_0_dequantize_block(&blk, q4_out) == KIRA_GEMM_ERR_NUMERIC);

        kira_q4_0_block_t ok_blk;
        memset(&ok_blk, 0, sizeof(ok_blk));
        ok_blk.scale = 1.0f;
        float dot_out = 0.0f;

        snprintf(label, sizeof(label), "q4_0_dot rejects %s scale", bad_names[k]);
        check_cond(label, kira_q4_0_dot(&blk, &ok_blk, 1U, &dot_out) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "q4_0_dot_f32 rejects %s activation", bad_names[k]);
        check_cond(label, kira_q4_0_dot_f32(&ok_blk, q4_in, 1U, &dot_out) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "q4_0_matvec rejects %s activation", bad_names[k]);
        check_cond(label, kira_q4_0_matvec(&ok_blk, q4_in, &dot_out, 1U, 32U) == KIRA_GEMM_ERR_NUMERIC);

        /* Int8 quantize / dequantize / dot / matvec */
        float i8_in[4] = { 1.0f, bad, -1.0f, 0.5f };
        int8_t i8_q[4] = { 1, 2, 3, 4 };
        float i8_out[4] = { 0.0f };
        float i8_scale = 0.0f;

        snprintf(label, sizeof(label), "int8_quantize rejects %s", bad_names[k]);
        check_cond(label, kira_int8_quantize(i8_in, i8_q, 4U, &i8_scale) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "int8_dequantize rejects %s scale", bad_names[k]);
        check_cond(label, kira_int8_dequantize(i8_q, i8_out, 4U, bad) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "int8_dot rejects %s scale", bad_names[k]);
        check_cond(label, kira_int8_dot(i8_q, i8_q, 4U, bad, 1.0f, &dot_out) == KIRA_GEMM_ERR_NUMERIC);

        float rscale[1] = { bad };
        snprintf(label, sizeof(label), "int8_matvec rejects %s x_scale", bad_names[k]);
        check_cond(label, kira_int8_matvec(i8_q, NULL, i8_q, bad, &dot_out, 1U, 4U) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "int8_matvec rejects %s row_scale", bad_names[k]);
        check_cond(label, kira_int8_matvec(i8_q, rscale, i8_q, 1.0f, &dot_out, 1U, 4U) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "int8_matvec_f32 rejects %s x", bad_names[k]);
        check_cond(label, kira_int8_matvec_f32(i8_q, NULL, i8_in, &dot_out, 1U, 4U) == KIRA_GEMM_ERR_NUMERIC);

        /* RMSNorm, SiLU, SwiGLU, Softmax */
        float vec_ok[4]  = { 1.0f, 2.0f, 3.0f, 4.0f };
        float vec_bad[4] = { 1.0f, 2.0f, bad, 4.0f };
        float vec_out[4] = { 0.0f };

        snprintf(label, sizeof(label), "rmsnorm rejects %s x", bad_names[k]);
        check_cond(label, kira_rmsnorm(vec_bad, NULL, vec_out, 4U, 1e-6f) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "rmsnorm rejects %s weight", bad_names[k]);
        check_cond(label, kira_rmsnorm(vec_ok, vec_bad, vec_out, 4U, 1e-6f) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "rmsnorm rejects %s eps", bad_names[k]);
        check_cond(label, kira_rmsnorm(vec_ok, NULL, vec_out, 4U, bad) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "silu rejects %s", bad_names[k]);
        check_cond(label, kira_silu(vec_bad, vec_out, 4U) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "swiglu rejects %s gate", bad_names[k]);
        check_cond(label, kira_swiglu(vec_bad, vec_ok, vec_out, 4U) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "swiglu rejects %s up", bad_names[k]);
        check_cond(label, kira_swiglu(vec_ok, vec_bad, vec_out, 4U) == KIRA_GEMM_ERR_NUMERIC);

        snprintf(label, sizeof(label), "softmax rejects %s", bad_names[k]);
        check_cond(label, kira_softmax(vec_bad, vec_out, 4U) == KIRA_GEMM_ERR_NUMERIC);
    }
}

/* 10. RFC-W16-T4-A: Oversized dimension size_t overflow rejection */
static void test_dimension_overflow(void) {
    float dummy_f[32] = { 0.0f };
    int8_t dummy_i8[4] = { 0 };
    kira_q4_0_block_t dummy_blk;
    memset(&dummy_blk, 0, sizeof(dummy_blk));
    float scalar = 0.0f;

    const size_t huge_n_aligned = ((SIZE_MAX / sizeof(float)) + 64U) & ~(size_t)31U;
    const size_t huge_n_f32     = (SIZE_MAX / sizeof(float)) + 1U;
    const size_t huge_rows      = (SIZE_MAX / 2U) + 1U;
    const size_t huge_blocks    = (SIZE_MAX / sizeof(kira_q4_0_block_t)) + 1U;

    check_cond("q4_0_quantize rejects size_t byte overflow",
               kira_q4_0_quantize(dummy_f, &dummy_blk, huge_n_aligned) == KIRA_GEMM_ERR_ARGS);
    check_cond("q4_0_dequantize rejects size_t byte overflow",
               kira_q4_0_dequantize(&dummy_blk, dummy_f, huge_n_aligned) == KIRA_GEMM_ERR_ARGS);
    check_cond("q4_0_dot rejects num_blocks overflow",
               kira_q4_0_dot(&dummy_blk, &dummy_blk, huge_blocks, &scalar) == KIRA_GEMM_ERR_ARGS);
    check_cond("q4_0_dot_f32 rejects num_blocks overflow",
               kira_q4_0_dot_f32(&dummy_blk, dummy_f, huge_blocks, &scalar) == KIRA_GEMM_ERR_ARGS);
    check_cond("q4_0_matvec rejects rows*blocks overflow",
               kira_q4_0_matvec(&dummy_blk, dummy_f, &scalar, huge_rows, 64U) == KIRA_GEMM_ERR_ARGS);

    check_cond("int8_quantize rejects size_t overflow",
               kira_int8_quantize(dummy_f, dummy_i8, huge_n_f32, &scalar) == KIRA_GEMM_ERR_ARGS);
    check_cond("int8_dequantize rejects size_t overflow",
               kira_int8_dequantize(dummy_i8, dummy_f, huge_n_f32, 1.0f) == KIRA_GEMM_ERR_ARGS);
    check_cond("int8_matvec rejects rows*cols overflow",
               kira_int8_matvec(dummy_i8, NULL, dummy_i8, 1.0f, &scalar, huge_rows, 4U) == KIRA_GEMM_ERR_ARGS);
    check_cond("int8_matvec_f32 rejects rows*cols overflow",
               kira_int8_matvec_f32(dummy_i8, NULL, dummy_f, &scalar, huge_rows, 4U) == KIRA_GEMM_ERR_ARGS);

    check_cond("rmsnorm rejects size_t overflow",
               kira_rmsnorm(dummy_f, NULL, dummy_f, huge_n_f32, 1e-6f) == KIRA_GEMM_ERR_ARGS);
    check_cond("silu rejects size_t overflow",
               kira_silu(dummy_f, dummy_f, huge_n_f32) == KIRA_GEMM_ERR_ARGS);
    check_cond("swiglu rejects size_t overflow",
               kira_swiglu(dummy_f, dummy_f, dummy_f, huge_n_f32) == KIRA_GEMM_ERR_ARGS);
    check_cond("softmax rejects size_t overflow",
               kira_softmax(dummy_f, dummy_f, huge_n_f32) == KIRA_GEMM_ERR_ARGS);
}

int main(void) {
    printf("=== KiraOS v1.5.0 Local AI GEMM / RMSNorm / SiLU / Softmax Kernel Tests ===\n");
    test_math_primitives();
    test_q4_0_quant_and_dot();
    test_q4_0_matvec();
    test_int8_matvec();
    test_rmsnorm();
    test_silu_and_swiglu();
    test_softmax();
    test_error_handling();
    test_numeric_hardening();
    test_dimension_overflow();

    printf("\nSummary: %d/%d tests passed.\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
