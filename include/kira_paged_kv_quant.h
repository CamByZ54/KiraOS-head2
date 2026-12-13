#ifndef KIRA_PAGED_KV_QUANT_H
#define KIRA_PAGED_KV_QUANT_H

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — KiraAI PagedAttention KV-Cache Quantizer / Dequantizer
 * IEEE-style FP8 (E4M3FN), Symmetric Per-Head INT8, & E5 32-element Q8_0
 * KV-Cache Codecs, plus hardened Paged KV-Cache block/page-table allocator
 * with refcount guards.
 * Pure C11, 100% self-contained, zero external dependencies (libc + libm only).
 *
 * All public symbols are prefixed with kira_kvq_ / KIRA_KVQ_ to avoid
 * collisions with kira_kvcache, kira_quant_q4k, or kira_gemm.
 *
 * FP8 E4M3FN bit layout (8 bits: 1 sign, 4 exponent [bias=7], 3 mantissa):
 *   - +0.0 / -0.0       : 0x00 / 0x80
 *   - Subnormals (E=0)  : (-1)^S * 2^(-6) * (M / 8)  [min positive = 2^-9]
 *   - Normals (E=1..14) : (-1)^S * 2^(E - 7) * (1 + M / 8)
 *   - Top normal (E=15) : M=0..6 finite up to +/-448.0f (0x7E / 0xFE)
 *   - NaN               : 0x7F (+NaN) / 0xFF (-NaN) (no Inf encoding)
 *   - Overflow / +/-Inf : saturates to +/-448.0f (0x7E / 0xFE)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define KIRA_KVQ_OK               0
#define KIRA_KVQ_ERR_ARGS        -1
#define KIRA_KVQ_ERR_NONFINITE   -2
#define KIRA_KVQ_ERR_OOB         -3
#define KIRA_KVQ_ERR_DOUBLE_FREE -4
#define KIRA_KVQ_ERR_REFCOUNT    -5
#define KIRA_KVQ_ERR_NO_SPACE    -6
#define KIRA_KVQ_ERR_UNMAPPED    -7

/* FP8 E4M3 constants */
#define KIRA_KVQ_FP8_E4M3_EXP_BIAS    7
#define KIRA_KVQ_FP8_E4M3_MAX_FINITE  448.0f
#define KIRA_KVQ_FP8_E4M3_MIN_NORMAL  0.015625f    /* 2^-6 */
#define KIRA_KVQ_FP8_E4M3_MIN_SUBNORM 0.001953125f /* 2^-9 */
#define KIRA_KVQ_FP8_E4M3_POS_MAX     ((uint8_t)0x7Eu)
#define KIRA_KVQ_FP8_E4M3_NEG_MAX     ((uint8_t)0xFEu)
#define KIRA_KVQ_FP8_E4M3_POS_NAN     ((uint8_t)0x7Fu)
#define KIRA_KVQ_FP8_E4M3_NEG_NAN     ((uint8_t)0xFFu)

/* Symmetric INT8 quantization range */
#define KIRA_KVQ_I8_MAX               127.0f

/* E5 32-element Q8_0 KV-cache block size */
#define KIRA_KVQ_Q8_0_BLOCK_SIZE      32u

/* Paged KV-Cache block pool / page-table bounds */
#define KIRA_KVQ_MAX_BLOCKS           64u
#define KIRA_KVQ_MAX_PAGES            64u
#define KIRA_KVQ_BLOCK_MAX_ELEMS      256u
#define KIRA_KVQ_INVALID_BLOCK        (-1)

/* KV-cache quantization format selector */
typedef enum {
    KIRA_KVQ_FMT_FP32 = 0,
    KIRA_KVQ_FMT_INT8 = 1,
    KIRA_KVQ_FMT_FP8_E4M3 = 2,
    KIRA_KVQ_FMT_Q8_0 = 3
} kira_kvq_format_t;

/*
 * E5 32-element Q8_0 KV-cache quantization block (34 bytes).
 * Stores an IEEE 754 binary16 scale factor (f16_scale) and 32 symmetric int8
 * quantized weights (qs), skipping FWHT rotation for zero rotation overhead.
 */
typedef struct {
    uint16_t f16_scale;
    int8_t   qs[32];
} kira_kvq_q8_0_block_t;

static_assert(sizeof(kira_kvq_q8_0_block_t) == 34,
              "kira_kvq_q8_0_block_t must be 34 bytes");

/*
 * Scalar IEEE-style FP8 E4M3 conversions with round-to-nearest-even (RNE).
 * - NaN maps to 0x7F/0xFF (sign preserved).
 * - Finite values with |x| > 448.0f and +/-Inf saturate to 0x7E/0xFE (+/-448.0f).
 */
uint8_t kira_kvq_fp32_to_fp8_e4m3(float x);
float   kira_kvq_fp8_e4m3_to_fp32(uint8_t v);

/*
 * E5 32-element Q8_0 KV-cache quantizer / dequantizer (FWHT skipped for zero
 * rotation overhead).
 * - n must be > 0 and a multiple of 32 (out/in hold n / 32 blocks).
 * - Rejects any NaN/Inf input or non-finite f16_scale with
 *   KIRA_KVQ_ERR_NONFINITE without mutating output buffers.
 * - Zero blocks encode f16_scale = 0 and all qs = 0, dequantizing to 0.0f.
 */
int kira_kvq_quantize_q8_0(const float *in,
                           size_t n,
                           kira_kvq_q8_0_block_t *out);

int kira_kvq_dequantize_q8_0(const kira_kvq_q8_0_block_t *in,
                             size_t n,
                             float *out);

/*
 * Symmetric INT8 KV vector quantizer / dequantizer (single head or flat slice).
 * Computes scale = max(|src[i]|) / 127.0f and stores q[i] = round(src[i] / scale).
 * If all inputs are zero, sets *out_scale = 0.0f and zeroes dst.
 * Rejects any NaN/Inf input with KIRA_KVQ_ERR_NONFINITE without mutating dst.
 */
int kira_kvq_quant_i8(const float *src,
                      size_t n,
                      int8_t *dst,
                      float *out_scale);

int kira_kvq_dequant_i8(const int8_t *src,
                        size_t n,
                        float scale,
                        float *dst);

/*
 * Per-head symmetric INT8 KV batch quantizer / dequantizer.
 * src/dst contain num_heads contiguous vectors of length head_dim;
 * scales has length num_heads (one scale per attention head).
 * Rejects any NaN/Inf input or non-finite scale before mutating outputs.
 */
int kira_kvq_quant_i8_per_head(const float *src,
                               size_t num_heads,
                               size_t head_dim,
                               int8_t *dst,
                               float *scales);

int kira_kvq_dequant_i8_per_head(const int8_t *src,
                                 size_t num_heads,
                                 size_t head_dim,
                                 const float *scales,
                                 float *dst);

/*
 * FP8 E4M3 batch quantizer / dequantizer.
 * - If out_scale != NULL: computes dynamic scale = max(|src[i]|) / 448.0f so
 *   small and large activations utilize the full FP8 E4M3 dynamic range without
 *   underflow or saturation; pass that scale to kira_kvq_dequant_fp8().
 * - If out_scale == NULL: performs direct unscaled FP32 -> FP8 E4M3 conversion
 *   (pass scale = 1.0f to kira_kvq_dequant_fp8()).
 * - Rejects any NaN/Inf input with KIRA_KVQ_ERR_NONFINITE without mutating dst.
 */
int kira_kvq_quant_fp8(const float *src,
                       size_t n,
                       uint8_t *dst,
                       float *out_scale);

int kira_kvq_dequant_fp8(const uint8_t *src,
                         size_t n,
                         float scale,
                         float *dst);

/*
 * Per-head FP8 E4M3 KV batch quantizer / dequantizer.
 * If scales != NULL, each head gets its own dynamic scale; if scales == NULL,
 * performs direct unscaled conversion across all heads.
 * Rejects any NaN/Inf input or non-finite scale before mutating outputs.
 */
int kira_kvq_quant_fp8_per_head(const float *src,
                                size_t num_heads,
                                size_t head_dim,
                                uint8_t *dst,
                                float *scales);

int kira_kvq_dequant_fp8_per_head(const uint8_t *src,
                                  size_t num_heads,
                                  size_t head_dim,
                                  const float *scales,
                                  float *dst);

/*
 * Fused attention Q * K^T dot-product kernels over quantized KV vectors
 * without materializing full FP32 key buffers.
 */
float kira_kvq_dot_f32_i8(const float *q,
                          const int8_t *k_i8,
                          size_t n,
                          float k_scale);

float kira_kvq_dot_f32_fp8(const float *q,
                           const uint8_t *k_fp8,
                           size_t n,
                           float k_scale);

/*
 * Hardened Paged KV-Cache Quantized Block Pool & Page Table.
 * Enforces strict bounds checking on block_id / page_id, prevents double-free,
 * double-unmap, use-after-free, and refcount underflow/overflow, and rejects
 * NaN/Inf inputs before writing quantized block storage.
 */
typedef struct {
    uint8_t  data[KIRA_KVQ_BLOCK_MAX_ELEMS];
    float    scale;
    uint32_t refcount;
    uint16_t elem_count;
    uint8_t  format;
    uint8_t  in_use;
} kira_kvq_block_t;

typedef struct {
    kira_kvq_block_t blocks[KIRA_KVQ_MAX_BLOCKS];
    int32_t          page_to_block[KIRA_KVQ_MAX_PAGES];
    uint32_t         num_blocks;
    uint32_t         num_pages;
    uint32_t         block_elems;
    uint32_t         free_blocks;
    uint8_t          initialized;
} kira_kvq_page_table_t;

int kira_kvq_pt_init(kira_kvq_page_table_t *pt,
                     uint32_t num_blocks,
                     uint32_t num_pages,
                     uint32_t block_elems);

int kira_kvq_pt_alloc_block(kira_kvq_page_table_t *pt,
                            uint32_t *out_block_id);

int kira_kvq_pt_retain_block(kira_kvq_page_table_t *pt,
                             uint32_t block_id);

int kira_kvq_pt_release_block(kira_kvq_page_table_t *pt,
                              uint32_t block_id);

int kira_kvq_pt_map_page(kira_kvq_page_table_t *pt,
                         uint32_t page_id,
                         uint32_t block_id);

int kira_kvq_pt_unmap_page(kira_kvq_page_table_t *pt,
                           uint32_t page_id);

int kira_kvq_pt_quant_block(kira_kvq_page_table_t *pt,
                            uint32_t block_id,
                            kira_kvq_format_t fmt,
                            const float *src,
                            size_t n);

int kira_kvq_pt_dequant_page(const kira_kvq_page_table_t *pt,
                             uint32_t page_id,
                             float *dst,
                             size_t dst_cap,
                             size_t *out_n);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PAGED_KV_QUANT_H */
