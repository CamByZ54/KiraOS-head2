/*
 * KiraOS v1.5.0 Local AI Quantized Q4_0 / Int8 MatMul, RMSNorm, SiLU & Softmax Kernel
 * Pure C11, 100% self-contained, zero external libraries (zero -lm).
 */

#include "kira_gemm.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal bit-level helpers & self-contained math (zero -lm)
 * ------------------------------------------------------------------------- */

static uint32_t f32_to_bits(float x) {
    uint32_t u = 0U;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static float bits_to_f32(uint32_t u) {
    float x = 0.0f;
    memcpy(&x, &u, sizeof(x));
    return x;
}

static int f32_is_finite(float x) {
    uint32_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7F800000u) != 0x7F800000u;
}

static int f32_is_nan(float x) {
    uint32_t bits = f32_to_bits(x);
    return ((bits & 0x7F800000u) == 0x7F800000u) && ((bits & 0x007FFFFFu) != 0U);
}

static int f64_is_finite(double x) {
    uint64_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL;
}

static int size_mul_overflow(size_t a, size_t b, size_t *out) {
    if (a != 0U && b > (SIZE_MAX / a)) {
        return 1;
    }
    if (out != NULL) {
        *out = a * b;
    }
    return 0;
}

static int32_t round_nearest_i32(float x) {
    if (!f32_is_finite(x)) {
        if (f32_is_nan(x)) {
            return 0;
        }
        return (f32_to_bits(x) & 0x80000000U) ? INT32_MIN : INT32_MAX;
    }
    if (x >= 2147483520.0f) {
        return INT32_MAX;
    }
    if (x <= -2147483520.0f) {
        return INT32_MIN;
    }
    if (x >= 0.0f) {
        return (int32_t)(x + 0.5f);
    }
    return (int32_t)(x - 0.5f);
}

float kira_gemm_fabsf(float x) {
    uint32_t u = f32_to_bits(x) & 0x7FFFFFFFU;
    return bits_to_f32(u);
}

float kira_gemm_sqrtf(float x) {
    if (!f32_is_finite(x)) {
        if (f32_is_nan(x)) {
            return x;
        }
        return (f32_to_bits(x) & 0x80000000U) ? 0.0f : x;
    }
    if (x <= 0.0f) {
        return 0.0f;
    }

    uint32_t u = f32_to_bits(x);

    /* Fast IEEE-754 half-exponent initial estimate */
    uint32_t guess_bits = (u >> 1U) + 0x1FC00000U;
    float y = bits_to_f32(guess_bits);

    /* 6 Newton-Raphson iterations converge to full float32 precision (<1 ULP) */
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);

    return y;
}

float kira_gemm_expf(float x) {
    if (!f32_is_finite(x)) {
        if (f32_is_nan(x)) {
            return x;
        }
        return (f32_to_bits(x) & 0x80000000U) ? 0.0f : bits_to_f32(0x7F800000U);
    }

    /* Clamp extreme inputs to prevent exponent bit overflow/underflow */
    if (x < -87.336544f) {
        return 0.0f;
    }
    if (x > 88.722839f) {
        return bits_to_f32(0x7F800000U); /* +Inf */
    }

    /*
     * Range reduction: exp(x) = 2^k * exp(r),
     * with k = round(x / ln(2)) and |r| <= ln(2) / 2 (~0.346574).
     * Cody-Waite high/low split of ln(2) preserves precision for large |x|.
     */
    const float INV_LN2 = 1.4426950408889634f;
    const float LN2_HI  = 0.693145751953125f;
    const float LN2_LO  = 1.428606765330187e-6f;

    int32_t k = round_nearest_i32(x * INV_LN2);
    if (k < -126) {
        k = -126;
    } else if (k > 127) {
        k = 127;
    }

    float kf = (float)k;
    float r  = (x - kf * LN2_HI) - kf * LN2_LO;

    /*
     * Degree-7 Horner polynomial for exp(r) on [-0.3466, 0.3466]:
     * Max truncation error < 0.3466^8 / 40320 < 5.2e-9 (< 0.1 ULP in float32).
     */
    float poly = 1.0f / 5040.0f;
    poly = poly * r + (1.0f / 720.0f);
    poly = poly * r + (1.0f / 120.0f);
    poly = poly * r + (1.0f / 24.0f);
    poly = poly * r + (1.0f / 6.0f);
    poly = poly * r + 0.5f;
    poly = poly * r + 1.0f;
    poly = poly * r + 1.0f;

    /* Construct exact power of two 2^k via IEEE-754 exponent bias (+127) */
    uint32_t pow2_bits = (uint32_t)(k + 127) << 23U;
    float pow2 = bits_to_f32(pow2_bits);

    return poly * pow2;
}

/* -------------------------------------------------------------------------
 * Q4_0 quantization, dequantization, dot product & matvec
 * ------------------------------------------------------------------------- */

int kira_q4_0_quantize_block(const float *src, kira_q4_0_block_t *dst) {
    if (src == NULL || dst == NULL) {
        return KIRA_GEMM_ERR_ARGS;
    }

    float amax = 0.0f;
    for (size_t i = 0; i < KIRA_Q4_0_BLOCK_SIZE; i++) {
        if (!f32_is_finite(src[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        float v = kira_gemm_fabsf(src[i]);
        if (v > amax) {
            amax = v;
        }
    }

    /* Symmetric scale over [-7, +7] avoids positive-side clipping in [-8, +7] */
    float scale = amax / 7.0f;
    float inv_scale = (scale > 0.0f) ? (1.0f / scale) : 0.0f;
    int use_inv = (scale > 0.0f) && f32_is_finite(inv_scale);
    dst->scale = scale;

    for (size_t i = 0; i < KIRA_Q4_0_PACKED_BYTES; i++) {
        float s0 = 0.0f;
        float s1 = 0.0f;
        if (scale > 0.0f) {
            if (use_inv) {
                s0 = src[i] * inv_scale;
                s1 = src[i + KIRA_Q4_0_PACKED_BYTES] * inv_scale;
            } else {
                s0 = src[i] / scale;
                s1 = src[i + KIRA_Q4_0_PACKED_BYTES] / scale;
            }
        }
        int32_t q0 = round_nearest_i32(s0);
        int32_t q1 = round_nearest_i32(s1);

        if (q0 < -8) {
            q0 = -8;
        } else if (q0 > 7) {
            q0 = 7;
        }
        if (q1 < -8) {
            q1 = -8;
        } else if (q1 > 7) {
            q1 = 7;
        }

        uint8_t n0 = (uint8_t)(q0 + 8);
        uint8_t n1 = (uint8_t)(q1 + 8);
        dst->qs[i] = (uint8_t)((n0 & 0x0FU) | ((n1 & 0x0FU) << 4U));
    }

    return KIRA_GEMM_OK;
}

int kira_q4_0_dequantize_block(const kira_q4_0_block_t *src, float *dst) {
    if (src == NULL || dst == NULL) {
        return KIRA_GEMM_ERR_ARGS;
    }

    float scale = src->scale;
    if (!f32_is_finite(scale)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    for (size_t i = 0; i < KIRA_Q4_0_PACKED_BYTES; i++) {
        uint8_t packed = src->qs[i];
        int32_t q0 = (int32_t)(packed & 0x0FU) - 8;
        int32_t q1 = (int32_t)(packed >> 4U) - 8;
        dst[i]                          = (float)q0 * scale;
        dst[i + KIRA_Q4_0_PACKED_BYTES] = (float)q1 * scale;
    }

    return KIRA_GEMM_OK;
}

int kira_q4_0_quantize(const float *src, kira_q4_0_block_t *dst, size_t n) {
    if (src == NULL || dst == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if ((n % KIRA_Q4_0_BLOCK_SIZE) != 0U) {
        return KIRA_GEMM_ERR_ALIGN;
    }

    size_t num_blocks = n / KIRA_Q4_0_BLOCK_SIZE;
    if (size_mul_overflow(n, sizeof(float), NULL) ||
        size_mul_overflow(num_blocks, sizeof(kira_q4_0_block_t), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    for (size_t b = 0; b < num_blocks; b++) {
        int rc = kira_q4_0_quantize_block(src + b * KIRA_Q4_0_BLOCK_SIZE, &dst[b]);
        if (rc != KIRA_GEMM_OK) {
            return rc;
        }
    }
    return KIRA_GEMM_OK;
}

int kira_q4_0_dequantize(const kira_q4_0_block_t *src, float *dst, size_t n) {
    if (src == NULL || dst == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if ((n % KIRA_Q4_0_BLOCK_SIZE) != 0U) {
        return KIRA_GEMM_ERR_ALIGN;
    }

    size_t num_blocks = n / KIRA_Q4_0_BLOCK_SIZE;
    if (size_mul_overflow(n, sizeof(float), NULL) ||
        size_mul_overflow(num_blocks, sizeof(kira_q4_0_block_t), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    for (size_t b = 0; b < num_blocks; b++) {
        int rc = kira_q4_0_dequantize_block(&src[b], dst + b * KIRA_Q4_0_BLOCK_SIZE);
        if (rc != KIRA_GEMM_OK) {
            return rc;
        }
    }
    return KIRA_GEMM_OK;
}

int kira_q4_0_dot(const kira_q4_0_block_t *a,
                  const kira_q4_0_block_t *b,
                  size_t num_blocks,
                  float *out) {
    if (a == NULL || b == NULL || out == NULL || num_blocks == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(num_blocks, (size_t)KIRA_Q4_0_BLOCK_SIZE, NULL) ||
        size_mul_overflow(num_blocks, sizeof(kira_q4_0_block_t), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    double total = 0.0;
    for (size_t blk = 0; blk < num_blocks; blk++) {
        if (!f32_is_finite(a[blk].scale) || !f32_is_finite(b[blk].scale)) {
            return KIRA_GEMM_ERR_NUMERIC;
        }

        int32_t isum = 0;
        const uint8_t *qa = a[blk].qs;
        const uint8_t *qb = b[blk].qs;

        for (size_t i = 0; i < KIRA_Q4_0_PACKED_BYTES; i++) {
            int32_t a0 = (int32_t)(qa[i] & 0x0FU) - 8;
            int32_t a1 = (int32_t)(qa[i] >> 4U) - 8;
            int32_t b0 = (int32_t)(qb[i] & 0x0FU) - 8;
            int32_t b1 = (int32_t)(qb[i] >> 4U) - 8;
            isum += a0 * b0 + a1 * b1;
        }

        total += (double)isum * (double)a[blk].scale * (double)b[blk].scale;
    }

    float res = (float)total;
    if (!f64_is_finite(total) || !f32_is_finite(res)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    *out = res;
    return KIRA_GEMM_OK;
}

int kira_q4_0_dot_f32(const kira_q4_0_block_t *w,
                      const float *x,
                      size_t num_blocks,
                      float *out) {
    if (w == NULL || x == NULL || out == NULL || num_blocks == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    size_t total_elems = 0U;
    if (size_mul_overflow(num_blocks, (size_t)KIRA_Q4_0_BLOCK_SIZE, &total_elems) ||
        size_mul_overflow(total_elems, sizeof(float), NULL) ||
        size_mul_overflow(num_blocks, sizeof(kira_q4_0_block_t), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    double total = 0.0;
    for (size_t blk = 0; blk < num_blocks; blk++) {
        if (!f32_is_finite(w[blk].scale)) {
            return KIRA_GEMM_ERR_NUMERIC;
        }

        double bsum = 0.0;
        const uint8_t *qw = w[blk].qs;
        const float *xb = x + blk * KIRA_Q4_0_BLOCK_SIZE;

        for (size_t i = 0; i < KIRA_Q4_0_PACKED_BYTES; i++) {
            float x0 = xb[i];
            float x1 = xb[i + KIRA_Q4_0_PACKED_BYTES];
            if (!f32_is_finite(x0) || !f32_is_finite(x1)) {
                return KIRA_GEMM_ERR_NUMERIC;
            }
            int32_t q0 = (int32_t)(qw[i] & 0x0FU) - 8;
            int32_t q1 = (int32_t)(qw[i] >> 4U) - 8;
            bsum += (double)q0 * (double)x0 + (double)q1 * (double)x1;
        }

        total += bsum * (double)w[blk].scale;
    }

    float res = (float)total;
    if (!f64_is_finite(total) || !f32_is_finite(res)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    *out = res;
    return KIRA_GEMM_OK;
}

int kira_q4_0_matvec(const kira_q4_0_block_t *weights,
                     const float *x,
                     float *y,
                     size_t rows,
                     size_t cols) {
    if (weights == NULL || x == NULL || y == NULL || rows == 0U || cols == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if ((cols % KIRA_Q4_0_BLOCK_SIZE) != 0U) {
        return KIRA_GEMM_ERR_ALIGN;
    }

    size_t blocks_per_row = cols / KIRA_Q4_0_BLOCK_SIZE;
    size_t total_blocks = 0U;
    if (size_mul_overflow(rows, blocks_per_row, &total_blocks) ||
        size_mul_overflow(total_blocks, sizeof(kira_q4_0_block_t), NULL) ||
        size_mul_overflow(cols, sizeof(float), NULL) ||
        size_mul_overflow(rows, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    for (size_t r = 0; r < rows; r++) {
        const kira_q4_0_block_t *row_w = weights + r * blocks_per_row;
        float acc = 0.0f;
        int rc = kira_q4_0_dot_f32(row_w, x, blocks_per_row, &acc);
        if (rc != KIRA_GEMM_OK) {
            return rc;
        }
        y[r] = acc;
    }

    return KIRA_GEMM_OK;
}

/* -------------------------------------------------------------------------
 * Int8 symmetric quantization, dot product & matvec
 * ------------------------------------------------------------------------- */

int kira_int8_quantize(const float *src,
                       int8_t *dst,
                       size_t n,
                       float *out_scale) {
    if (src == NULL || dst == NULL || out_scale == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(n, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    float amax = 0.0f;
    for (size_t i = 0; i < n; i++) {
        if (!f32_is_finite(src[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        float v = kira_gemm_fabsf(src[i]);
        if (v > amax) {
            amax = v;
        }
    }

    float scale = amax / 127.0f;
    float inv_scale = (scale > 0.0f) ? (1.0f / scale) : 0.0f;
    int use_inv = (scale > 0.0f) && f32_is_finite(inv_scale);
    *out_scale = scale;

    for (size_t i = 0; i < n; i++) {
        float scaled = 0.0f;
        if (scale > 0.0f) {
            scaled = use_inv ? (src[i] * inv_scale) : (src[i] / scale);
        }
        int32_t q = round_nearest_i32(scaled);
        if (q < -127) {
            q = -127;
        } else if (q > 127) {
            q = 127;
        }
        dst[i] = (int8_t)q;
    }

    return KIRA_GEMM_OK;
}

int kira_int8_dequantize(const int8_t *src,
                         float *dst,
                         size_t n,
                         float scale) {
    if (src == NULL || dst == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(n, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (!f32_is_finite(scale)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    for (size_t i = 0; i < n; i++) {
        dst[i] = (float)src[i] * scale;
    }
    return KIRA_GEMM_OK;
}

int kira_int8_dot(const int8_t *a,
                  const int8_t *b,
                  size_t n,
                  float scale_a,
                  float scale_b,
                  float *out) {
    if (a == NULL || b == NULL || out == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (!f32_is_finite(scale_a) || !f32_is_finite(scale_b)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    int64_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc += (int64_t)a[i] * (int64_t)b[i];
    }

    double total = (double)acc * (double)scale_a * (double)scale_b;
    float res = (float)total;
    if (!f64_is_finite(total) || !f32_is_finite(res)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    *out = res;
    return KIRA_GEMM_OK;
}

int kira_int8_matvec(const int8_t *weights,
                     const float *row_scales,
                     const int8_t *x,
                     float x_scale,
                     float *y,
                     size_t rows,
                     size_t cols) {
    if (weights == NULL || x == NULL || y == NULL || rows == 0U || cols == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(rows, cols, NULL) ||
        size_mul_overflow(rows, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (!f32_is_finite(x_scale)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }
    if (row_scales != NULL) {
        for (size_t r = 0; r < rows; r++) {
            if (!f32_is_finite(row_scales[r])) {
                return KIRA_GEMM_ERR_NUMERIC;
            }
        }
    }

    for (size_t r = 0; r < rows; r++) {
        const int8_t *row_w = weights + r * cols;
        int64_t acc = 0;
        for (size_t c = 0; c < cols; c++) {
            acc += (int64_t)row_w[c] * (int64_t)x[c];
        }
        float r_scale = (row_scales != NULL) ? row_scales[r] : 1.0f;
        double total = (double)acc * (double)r_scale * (double)x_scale;
        float res = (float)total;
        if (!f64_is_finite(total) || !f32_is_finite(res)) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        y[r] = res;
    }

    return KIRA_GEMM_OK;
}

int kira_int8_matvec_f32(const int8_t *weights,
                         const float *row_scales,
                         const float *x,
                         float *y,
                         size_t rows,
                         size_t cols) {
    if (weights == NULL || x == NULL || y == NULL || rows == 0U || cols == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(rows, cols, NULL) ||
        size_mul_overflow(cols, sizeof(float), NULL) ||
        size_mul_overflow(rows, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }
    for (size_t c = 0; c < cols; c++) {
        if (!f32_is_finite(x[c])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
    }
    if (row_scales != NULL) {
        for (size_t r = 0; r < rows; r++) {
            if (!f32_is_finite(row_scales[r])) {
                return KIRA_GEMM_ERR_NUMERIC;
            }
        }
    }

    for (size_t r = 0; r < rows; r++) {
        const int8_t *row_w = weights + r * cols;
        double acc = 0.0;
        for (size_t c = 0; c < cols; c++) {
            acc += (double)row_w[c] * (double)x[c];
        }
        float r_scale = (row_scales != NULL) ? row_scales[r] : 1.0f;
        double total = acc * (double)r_scale;
        float res = (float)total;
        if (!f64_is_finite(total) || !f32_is_finite(res)) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        y[r] = res;
    }

    return KIRA_GEMM_OK;
}

/* -------------------------------------------------------------------------
 * Transformer normalization & nonlinear activations
 * ------------------------------------------------------------------------- */

int kira_rmsnorm(const float *x,
                 const float *weight,
                 float *out,
                 size_t n,
                 float eps) {
    if (x == NULL || out == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(n, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (!f32_is_finite(eps)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }
    if (eps < 0.0f) {
        return KIRA_GEMM_ERR_ARGS;
    }

    double sum_sq = 0.0;
    for (size_t i = 0; i < n; i++) {
        if (!f32_is_finite(x[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        if (weight != NULL && !f32_is_finite(weight[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        double v = (double)x[i];
        sum_sq += v * v;
    }

    if (!f64_is_finite(sum_sq)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    float mean_sq = (float)(sum_sq / (double)n);
    float denom_in = mean_sq + eps;
    if (!f32_is_finite(denom_in)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    float rms = kira_gemm_sqrtf(denom_in);
    float inv_rms = (rms > 0.0f) ? (1.0f / rms) : 0.0f;
    if (!f32_is_finite(inv_rms)) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    if (weight != NULL) {
        for (size_t i = 0; i < n; i++) {
            out[i] = x[i] * inv_rms * weight[i];
        }
    } else {
        for (size_t i = 0; i < n; i++) {
            out[i] = x[i] * inv_rms;
        }
    }

    return KIRA_GEMM_OK;
}

float kira_silu_scalar(float x) {
    if (!f32_is_finite(x)) {
        if (f32_is_nan(x)) {
            return x;
        }
        return (f32_to_bits(x) & 0x80000000U) ? 0.0f : x;
    }
    if (x >= 0.0f) {
        float e = kira_gemm_expf(-x);
        return x / (1.0f + e);
    }
    float e = kira_gemm_expf(x);
    return (x * e) / (1.0f + e);
}

int kira_silu(const float *x, float *out, size_t n) {
    if (x == NULL || out == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(n, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    for (size_t i = 0; i < n; i++) {
        if (!f32_is_finite(x[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
    }

    for (size_t i = 0; i < n; i++) {
        out[i] = kira_silu_scalar(x[i]);
    }
    return KIRA_GEMM_OK;
}

int kira_swiglu(const float *gate,
                const float *up,
                float *out,
                size_t n) {
    if (gate == NULL || up == NULL || out == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(n, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    for (size_t i = 0; i < n; i++) {
        if (!f32_is_finite(gate[i]) || !f32_is_finite(up[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
    }

    for (size_t i = 0; i < n; i++) {
        out[i] = kira_silu_scalar(gate[i]) * up[i];
    }
    return KIRA_GEMM_OK;
}

int kira_softmax(const float *x, float *out, size_t n) {
    if (x == NULL || out == NULL || n == 0U) {
        return KIRA_GEMM_ERR_ARGS;
    }
    if (size_mul_overflow(n, sizeof(float), NULL)) {
        return KIRA_GEMM_ERR_ARGS;
    }

    if (!f32_is_finite(x[0])) {
        return KIRA_GEMM_ERR_NUMERIC;
    }
    float max_val = x[0];
    for (size_t i = 1; i < n; i++) {
        if (!f32_is_finite(x[i])) {
            return KIRA_GEMM_ERR_NUMERIC;
        }
        if (x[i] > max_val) {
            max_val = x[i];
        }
    }

    double sum = 0.0;
    for (size_t i = 0; i < n; i++) {
        float e = kira_gemm_expf(x[i] - max_val);
        out[i] = e;
        sum += (double)e;
    }

    if (!f64_is_finite(sum) || sum <= 0.0) {
        return KIRA_GEMM_ERR_NUMERIC;
    }

    float inv_sum = (float)(1.0 / sum);
    for (size_t i = 0; i < n; i++) {
        out[i] *= inv_sum;
    }

    return KIRA_GEMM_OK;
}
