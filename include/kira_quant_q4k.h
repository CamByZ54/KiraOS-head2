#ifndef KIRA_QUANT_Q4K_H
#define KIRA_QUANT_Q4K_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.6.0 — KiraAI GGUF Q8_0 & Q4_K Super-Block Quantizer,
 * IEEE 754 fp16 <-> fp32 Converter & Fused Quantized Dot-Product Kernel.
 * Pure C11, 100% self-contained, zero external dependencies (libc + libm only).
 *
 * All public symbols are prefixed with kira_q4k_ / KIRA_Q4K_ to avoid
 * collisions with kira_gemm and kira_gguf.
 *
 * Binary block layouts match GGUF/GGML:
 *   - Q8_0: 32 weights per block  -> 34 bytes  (2B fp16 scale + 32B int8 quants)
 *   - Q4_K: 256 weights/super-blk -> 144 bytes (2B fp16 d + 2B fp16 dmin
 *                                               + 12B packed 6-bit scales/mins
 *                                               + 128B packed 4-bit nibbles)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define KIRA_Q4K_OK             0
#define KIRA_Q4K_ERR_ARGS      -1
#define KIRA_Q4K_ERR_ALIGN     -2
#define KIRA_Q4K_ERR_NONFINITE -3

/* Block dimensions */
#define KIRA_Q4K_QK8_0        32u
#define KIRA_Q4K_QK_K         256u
#define KIRA_Q4K_SUBBLOCKS    8u
#define KIRA_Q4K_SUBBLOCK_N   32u
#define KIRA_Q4K_SCALES_SIZE  12u

/* 32-weight Q8_0 block (34 bytes, 8.5 bits/weight) */
typedef struct {
    uint16_t d;                    /* IEEE 754 binary16 scale */
    int8_t   qs[KIRA_Q4K_QK8_0];   /* 32 signed 8-bit quantized weights */
} kira_q4k_block_q8_0_t;

/* 256-weight Q4_K super-block (144 bytes, 4.5 bits/weight) */
typedef struct {
    uint16_t d;                              /* IEEE 754 binary16 super-block scale */
    uint16_t dmin;                           /* IEEE 754 binary16 super-block min scale */
    uint8_t  scales[KIRA_Q4K_SCALES_SIZE];   /* 8x 6-bit scales + 8x 6-bit mins */
    uint8_t  qs[KIRA_Q4K_QK_K / 2u];        /* 256x 4-bit unsigned quants (low/high nibbles) */
} kira_q4k_block_q4_k_t;

/*
 * Exact IEEE 754 binary32 <-> binary16 conversions with round-to-nearest-even.
 * Handles +0/-0, normal numbers, subnormals, +Inf/-Inf, and NaN.
 */
uint16_t kira_q4k_fp32_to_fp16(float f);
float    kira_q4k_fp16_to_fp32(uint16_t h);

/*
 * Unpack 6-bit sub-block scale (*sc in 0..63) and min (*m in 0..63)
 * for sub-block index j in 0..7 from a Q4_K scales[12] array.
 */
void kira_q4k_get_scale_min_k4(int j,
                               const uint8_t scales[KIRA_Q4K_SCALES_SIZE],
                               uint8_t *sc,
                               uint8_t *m);

/* Single-block Q8_0 quantize / dequantize (32 weights; sanitizes NaN/Inf) */
void kira_q4k_quantize_block_q8_0(const float src[KIRA_Q4K_QK8_0],
                                  kira_q4k_block_q8_0_t *dst);
void kira_q4k_dequantize_block_q8_0(const kira_q4k_block_q8_0_t *src,
                                    float dst[KIRA_Q4K_QK8_0]);

/* Multi-block Q8_0 quantize / dequantize (n must be > 0 and a multiple of 32) */
int kira_q4k_quantize_q8_0(const float *src,
                           kira_q4k_block_q8_0_t *dst,
                           size_t n);
int kira_q4k_dequantize_q8_0(const kira_q4k_block_q8_0_t *src,
                             float *dst,
                             size_t n);

/* Single super-block Q4_K quantize / dequantize (256 weights; sanitizes NaN/Inf) */
void kira_q4k_quantize_block_q4_k(const float src[KIRA_Q4K_QK_K],
                                  kira_q4k_block_q4_k_t *dst);
void kira_q4k_dequantize_block_q4_k(const kira_q4k_block_q4_k_t *src,
                                    float dst[KIRA_Q4K_QK_K]);

/* Multi-block Q4_K quantize / dequantize (n must be > 0 and a multiple of 256) */
int kira_q4k_quantize_q4_k(const float *src,
                           kira_q4k_block_q4_k_t *dst,
                           size_t n);
int kira_q4k_dequantize_q4_k(const kira_q4k_block_q4_k_t *src,
                             float *dst,
                             size_t n);

/*
 * Fused Q4_K x Q8_0 dot product without materializing fp32 buffers.
 * vx has (n / 256) Q4_K super-blocks; vy has (n / 32) Q8_0 blocks.
 * n must be > 0 and a multiple of 256.
 */
int kira_q4k_dot_q4k_q8_0(const kira_q4k_block_q4_k_t *vx,
                          const kira_q4k_block_q8_0_t *vy,
                          size_t n,
                          float *out_dot);

/*
 * Fused Q4_K x Q8_0 matrix-vector product: y[r] = dot(weights[r], x).
 * weights has rows * (cols / 256) Q4_K super-blocks; x has (cols / 32) Q8_0 blocks.
 * rows must be > 0; cols must be > 0 and a multiple of 256.
 */
int kira_q4k_matvec_q4k_q8_0(const kira_q4k_block_q4_k_t *weights,
                             const kira_q4k_block_q8_0_t *x,
                             size_t rows,
                             size_t cols,
                             float *y);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_QUANT_Q4K_H */
