#ifndef KIRA_GEMM_H
#define KIRA_GEMM_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.5.0 Local AI Quantized Q4_0 / Int8 MatMul, RMSNorm, SiLU & Softmax Kernel
 * Pure C11, 100% self-contained, zero external dependencies (zero -lm).
 *
 * Implements:
 *   - Self-contained IEEE-754 float math primitives (Newton-Raphson sqrtf,
 *     range-reduced polynomial expf) without libm
 *   - Q4_0 32-element 4-bit block quantization, dequantization, Q4_0 x Q4_0
 *     and Q4_0 x FP32 dot products, and Q4_0 matrix-vector multiplication
 *   - Symmetric Int8 quantization, dequantization, dot product, and per-row
 *     scaled Int8 matrix-vector multiplication
 *   - RMSNorm (with optional weight vector and in-place support)
 *   - Numerically stable SiLU activation (and SwiGLU fused gate-up helper)
 *   - Numerically stable Softmax (max-shifted, summing to 1.0 within < 1e-5)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Q4_0 block geometry */
#define KIRA_Q4_0_BLOCK_SIZE    32U
#define KIRA_Q4_0_PACKED_BYTES  16U

/* Status / error codes */
#define KIRA_GEMM_OK             0
#define KIRA_GEMM_ERR_ARGS      -1
#define KIRA_GEMM_ERR_ALIGN     -2
#define KIRA_GEMM_ERR_NUMERIC   (-3)

/*
 * Q4_0 quantized block representing 32 signed 4-bit values in [-8, +7].
 * Each byte qs[i] (0 <= i < 16) packs two biased unsigned nibbles (+8):
 *   - low nibble  (qs[i] & 0x0F): element i
 *   - high nibble (qs[i] >> 4)  : element i + 16
 * Dequantized value: ((int)nibble - 8) * scale.
 */
typedef struct {
    float   scale;
    uint8_t qs[KIRA_Q4_0_PACKED_BYTES];
} kira_q4_0_block_t;

/* -------------------------------------------------------------------------
 * Self-contained math primitives (zero -lm)
 * ------------------------------------------------------------------------- */

/* Absolute value of a single-precision float. */
float kira_gemm_fabsf(float x);

/* Newton-Raphson single-precision square root (returns 0.0f for x <= 0). */
float kira_gemm_sqrtf(float x);

/* Range-reduced degree-7 polynomial expf(x) (clamped for extreme exponents). */
float kira_gemm_expf(float x);

/* -------------------------------------------------------------------------
 * Q4_0 quantization, dequantization, dot product & matvec
 * ------------------------------------------------------------------------- */

/*
 * Quantize 32 FP32 elements into a single Q4_0 block.
 * Returns KIRA_GEMM_OK on success, KIRA_GEMM_ERR_ARGS on NULL pointer,
 * or KIRA_GEMM_ERR_NUMERIC if any input element is NaN/Inf.
 */
int kira_q4_0_quantize_block(const float *src, kira_q4_0_block_t *dst);

/*
 * Dequantize a single Q4_0 block into 32 FP32 elements.
 * Returns KIRA_GEMM_OK on success, KIRA_GEMM_ERR_ARGS on NULL pointer,
 * or KIRA_GEMM_ERR_NUMERIC if src->scale is NaN/Inf.
 */
int kira_q4_0_dequantize_block(const kira_q4_0_block_t *src, float *dst);

/*
 * Quantize `n` FP32 elements into `n / 32` Q4_0 blocks.
 * `n` must be a non-zero multiple of KIRA_Q4_0_BLOCK_SIZE (32).
 */
int kira_q4_0_quantize(const float *src, kira_q4_0_block_t *dst, size_t n);

/*
 * Dequantize `n / 32` Q4_0 blocks into `n` FP32 elements.
 * `n` must be a non-zero multiple of KIRA_Q4_0_BLOCK_SIZE (32).
 */
int kira_q4_0_dequantize(const kira_q4_0_block_t *src, float *dst, size_t n);

/*
 * Compute dot product of two Q4_0 vectors spanning `num_blocks` blocks
 * (`num_blocks * 32` elements).
 */
int kira_q4_0_dot(const kira_q4_0_block_t *a,
                  const kira_q4_0_block_t *b,
                  size_t num_blocks,
                  float *out);

/*
 * Compute dot product of a Q4_0 weight vector and an FP32 activation vector
 * spanning `num_blocks` blocks (`num_blocks * 32` elements).
 */
int kira_q4_0_dot_f32(const kira_q4_0_block_t *w,
                      const float *x,
                      size_t num_blocks,
                      float *out);

/*
 * Quantized Q4_0 matrix-vector multiplication: y = W * x.
 * `weights` has `rows * (cols / 32)` blocks laid out in row-major order.
 * `cols` must be a non-zero multiple of KIRA_Q4_0_BLOCK_SIZE (32).
 * `x` has length `cols`; `y` has length `rows`.
 */
int kira_q4_0_matvec(const kira_q4_0_block_t *weights,
                     const float *x,
                     float *y,
                     size_t rows,
                     size_t cols);

/* -------------------------------------------------------------------------
 * Int8 symmetric quantization, dot product & matvec
 * ------------------------------------------------------------------------- */

/*
 * Symmetrically quantize `n` FP32 elements into int8 [-127, +127].
 * Writes the positive scale factor (amax / 127.0f, or 0.0f if all zeros)
 * to `*out_scale`.
 */
int kira_int8_quantize(const float *src,
                       int8_t *dst,
                       size_t n,
                       float *out_scale);

/*
 * Dequantize `n` int8 elements using `scale`: dst[i] = src[i] * scale.
 */
int kira_int8_dequantize(const int8_t *src,
                         float *dst,
                         size_t n,
                         float scale);

/*
 * Compute scaled dot product of two int8 vectors of length `n`:
 * *out = (sum_i a[i] * b[i]) * scale_a * scale_b.
 */
int kira_int8_dot(const int8_t *a,
                  const int8_t *b,
                  size_t n,
                  float scale_a,
                  float scale_b,
                  float *out);

/*
 * Int8 matrix-vector multiplication: y = W * x.
 * `weights` is row-major (`rows * cols` int8_t elements).
 * `row_scales` has length `rows` (if NULL, unit row scale 1.0f is used).
 * `x` has length `cols` with scalar `x_scale`.
 * `y` receives `rows` FP32 outputs.
 */
int kira_int8_matvec(const int8_t *weights,
                     const float *row_scales,
                     const int8_t *x,
                     float x_scale,
                     float *y,
                     size_t rows,
                     size_t cols);

/*
 * Mixed-precision Int8 weight x FP32 activation matrix-vector multiplication:
 * y[r] = row_scale[r] * sum_c (weights[r*cols + c] * x[c]).
 * If `row_scales` is NULL, unit row scale 1.0f is used.
 */
int kira_int8_matvec_f32(const int8_t *weights,
                         const float *row_scales,
                         const float *x,
                         float *y,
                         size_t rows,
                         size_t cols);

/* -------------------------------------------------------------------------
 * Transformer normalization & nonlinear activations
 * ------------------------------------------------------------------------- */

/*
 * RMSNorm: out[i] = (x[i] / sqrt(mean(x^2) + eps)) * weight[i].
 * `weight` may be NULL (treated as all 1.0f).
 * `x` and `out` may alias (in-place execution supported).
 * `eps` must be finite and >= 0.0f.
 */
int kira_rmsnorm(const float *x,
                 const float *weight,
                 float *out,
                 size_t n,
                 float eps);

/*
 * Scalar SiLU (Swish): x / (1 + exp(-x)), numerically stable for all x.
 */
float kira_silu_scalar(float x);

/*
 * Vector SiLU activation: out[i] = x[i] / (1 + exp(-x[i])).
 * `x` and `out` may alias (in-place execution supported).
 */
int kira_silu(const float *x, float *out, size_t n);

/*
 * Fused SwiGLU elementwise activation: out[i] = SiLU(gate[i]) * up[i].
 * `out` may alias `gate` or `up`.
 */
int kira_swiglu(const float *gate,
                const float *up,
                float *out,
                size_t n);

/*
 * Numerically stable Softmax: out[i] = exp(x[i] - max(x)) / sum_j exp(x[j] - max(x)).
 * `x` and `out` may alias (in-place execution supported).
 * Output elements are non-negative and sum to 1.0 within < 1e-4.
 */
int kira_softmax(const float *x, float *out, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GEMM_H */
