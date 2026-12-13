#ifndef KIRA_W45_MXFP4_KERNELS_H
#define KIRA_W45_MXFP4_KERNELS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS Wave 45 Team 4 (W1 Kira-MXFP4Kernels)
 * OCP Microscaling FP4 (MXFP4: E2M1 4-bit elements, 2 per byte + shared E8M0 scale per 32 elements)
 * Pure ISO C11, zero heap, 0 B static mutable .bss, fail-closed guards.
 */

#define KIRA_W45_MXFP4_BLOCK_ELEMS 32u
#define KIRA_W45_MXFP4_BLOCK_BYTES 16u
#define KIRA_W45_MXFP4_E8M0_NAN    255u
#define KIRA_W45_MXFP4_MAX_BLOCKS  1024u

typedef enum {
    KIRA_W45_MXFP4_OK            = 0,
    KIRA_W45_MXFP4_ERR_NULL      = -1,
    KIRA_W45_MXFP4_ERR_NAN_SCALE = -2,
    KIRA_W45_MXFP4_ERR_RANGE     = -3,
    KIRA_W45_MXFP4_ERR_NONFINITE = -4
} kira_w45_mxfp4_status_t;

typedef struct {
    uint8_t e8m0;                              /* Shared E8M0 exponent (0..254; 255 == OCP NaN) */
    uint8_t data[KIRA_W45_MXFP4_BLOCK_BYTES];  /* 32 x E2M1 nibbles: lo=even idx, hi=odd idx */
} kira_w45_mxfp4_block32_t;

/*
 * Dequantize a single 32-element MXFP4 block into 32 FP32 values.
 * Rejects NULL pointers, e8m0 == 255u (OCP NaN scale), and non-finite outputs.
 */
int kira_w45_mxfp4_dequant_block32(
    const kira_w45_mxfp4_block32_t *block,
    float out[KIRA_W45_MXFP4_BLOCK_ELEMS]);

/*
 * Fused dot product across n_blocks of MXFP4 x MXFP4 blocks.
 * Rejects NULL pointers, n_blocks == 0 || n_blocks > 1024u, e8m0 == 255u, and non-finite outputs.
 */
int kira_w45_mxfp4_dot_blocks(
    const kira_w45_mxfp4_block32_t *a,
    const kira_w45_mxfp4_block32_t *b,
    size_t n_blocks,
    float *out_dot);

/*
 * Fused dot product across n_blocks of MXFP4 weights against contiguous FP32 activations
 * (n_blocks * 32 floats). Rejects NULL pointers, invalid block counts, NaN scales, and non-finite values.
 */
int kira_w45_mxfp4_dot_f32(
    const kira_w45_mxfp4_block32_t *blocks,
    const float *rhs_f32,
    size_t n_blocks,
    float *out_dot);

/*
 * Quantize 32 FP32 values into a single MXFP4 block (E8M0 shared exponent + 32 packed E2M1 nibbles).
 * Rejects NULL pointers and non-finite input elements.
 */
int kira_w45_mxfp4_quantize_block32(
    const float in[KIRA_W45_MXFP4_BLOCK_ELEMS],
    kira_w45_mxfp4_block32_t *out_block);

/*
 * Self-test verifying E2M1 round-trip accuracy, fused dot product, and fail-closed
 * rejection of e8m0 == 255u, NULL pointers, out-of-range block counts, and non-finite values.
 * Returns 0 on PASS, non-zero on failure.
 */
int kira_w45_mxfp4_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_MXFP4_KERNELS_H */
