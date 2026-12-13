#ifndef KIRA_QUANT_IQ4_H
#define KIRA_QUANT_IQ4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_quant_q4k.h"

/*
 * KiraOS v0.1.0-alpha — KiraAI IQ4_NL + Q8_K LUT & MXFP4 Quantization Kernel
 * Pure C11, self-contained (libc + libm only), zero C++/libllama dependencies.
 *
 * Binary block layout (GGUF/GGML IQ4_NL):
 *   - 32 weights per block -> 18 bytes (2B IEEE 754 fp16 scale + 16B packed
 *     4-bit LUT indices: low nibble -> weights[0..15], high nibble -> weights[16..31]).
 *
 * Binary block layout (OCP MXFP4 E2M1 + E8M0):
 *   - 32 weights per block -> 17 bytes (1B unsigned E8M0 shared exponent scale +
 *     16B packed 4-bit E2M1 nibbles: low nibble -> weights[0..15],
 *     high nibble -> weights[16..31]). e8m0 == 0xFF denotes NaN and is rejected.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_IQ4_NL_BLOCK_SIZE 32U
#define KIRA_MXFP4_BLOCK_SIZE  32U

typedef struct {
    uint16_t d;
    uint8_t  qs[16];
} kira_iq4_nl_block_t;

_Static_assert(sizeof(kira_iq4_nl_block_t) == 18U,
               "kira_iq4_nl_block_t must be 18 bytes");

typedef struct __attribute__((packed)) {
    uint8_t e8m0;
    uint8_t qs[16];
} kira_mxfp4_block_t;

_Static_assert(sizeof(kira_mxfp4_block_t) == 17U, "MXFP4 block must be 17B");

typedef enum {
    KIRA_QUANT_FMT_IQ4_XS = 0,
    KIRA_QUANT_FMT_MXFP4  = 1
} kira_quant_fmt_t;

/* 16-entry non-linear IQ4_NL quantization lookup table (GGML kvalues_iq4nl) */
extern const int8_t KIRA_IQ4_NL_LUT[16];

/*
 * Runtime x86_64 AVX2 capability check:
 * verifies CPUID leaf 7 AVX2 + leaf 1 OSXSAVE/AVX + XGETBV XCR0[2:1] == 0b11.
 * Returns false cleanly on non-x86_64 targets.
 */
bool kira_iq4_has_avx2(void);

/*
 * Dequantize a single 32-weight IQ4_NL block to fp32.
 * Uses safe memcpy for unaligned fp16 load, converts via kira_q4k_fp16_to_fp32(),
 * sanitizes non-finite scales (NaN/Inf) to 0.0f, and maps nibbles via KIRA_IQ4_NL_LUT.
 */
void kira_iq4_nl_dequant_block(const kira_iq4_nl_block_t *blk, float out[32]);

/*
 * Compute dot product of n_blocks IQ4_NL weight tiles against int8 Q8 activations
 * scaled by act_scale. Sanitizes non-finite block/activation scales to 0.0f
 * and never propagates NaN.
 */
float kira_iq4_nl_dot_q8(const kira_iq4_nl_block_t *blocks,
                         const int8_t *q8_acts,
                         float act_scale,
                         size_t n_blocks);

/* Built-in self-test for IQ4_NL dequantization, sanitization, and Q8 dot kernel. */
int kira_quant_iq4_selftest(void);

/*
 * Compute dot product of MXFP4 weight blocks against int8 Q8 activations scaled
 * by act_scale. Fail-closed (-EINVAL) on NULL pointers, n_elems == 0 or not a
 * multiple of 32, non-finite act_scale, or any block with e8m0 == 0xFF (NaN).
 */
int kira_quant_mxfp4_dot_row(const kira_mxfp4_block_t *blocks,
                             const int8_t *act_q8,
                             float act_scale,
                             size_t n_elems,
                             float *out_dot);

/*
 * Dispatch quantized row dot product by weight format (IQ4_XS or MXFP4).
 * Fail-closed (-EINVAL) on invalid format or invalid arguments.
 */
int kira_quant_dot_row_dispatch(kira_quant_fmt_t fmt,
                                const void *weights,
                                const int8_t *act_q8,
                                float act_scale,
                                size_t n_elems,
                                float *out_dot);

/* Built-in W29 self-test for MXFP4 kernel and format dispatch. */
int kira_quant_mxfp4_w29_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_QUANT_IQ4_H */
