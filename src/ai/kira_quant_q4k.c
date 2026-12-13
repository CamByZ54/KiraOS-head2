#include "kira_quant_q4k.h"

#include <math.h>
#include <string.h>

/* Verify exact GGUF/GGML binary block sizes at compile time */
_Static_assert(sizeof(kira_q4k_block_q8_0_t) == 34u,
               "kira_q4k_block_q8_0_t must be exactly 34 bytes");
_Static_assert(sizeof(kira_q4k_block_q4_k_t) == 144u,
               "kira_q4k_block_q4_k_t must be exactly 144 bytes");

/* Maximum finite IEEE 754 binary16 value (2^15 * (2 - 2^-10)) */
#define KIRA_Q4K_FP16_MAX 65504.0f

/* =========================================================================
 * IEEE 754 binary32 <-> binary16 Exact Conversion (Round-to-Nearest-Even)
 * ========================================================================= */

uint16_t kira_q4k_fp32_to_fp16(float f) {
    uint32_t bits = 0u;
    memcpy(&bits, &f, sizeof(bits));

    uint16_t sign = (uint16_t)((bits >> 16) & 0x8000u);
    uint32_t exp  = (bits >> 23) & 0xFFu;
    uint32_t frac = bits & 0x007FFFFFu;

    /* Inf or NaN */
    if (exp == 0xFFu) {
        if (frac == 0u) {
            return (uint16_t)(sign | 0x7C00u);
        }
        /* Quiet NaN preserving non-zero payload */
        uint16_t payload = (uint16_t)(frac >> 13);
        if (payload == 0u) {
            payload = 1u;
        }
        return (uint16_t)(sign | 0x7E00u | payload);
    }

    /* fp32 zero or fp32 subnormal (< 2^-126) -> signed fp16 zero */
    if (exp == 0u) {
        return sign;
    }

    int32_t unbiased = (int32_t)exp - 127;

    /* Overflow -> signed Inf */
    if (unbiased > 15) {
        return (uint16_t)(sign | 0x7C00u);
    }

    /* Subnormal in fp16 (or underflow to zero) */
    if (unbiased < -14) {
        /* Anything strictly below 2^-25 rounds to 0; 2^-25 exact ties to even (0) */
        if (unbiased < -25) {
            return sign;
        }
        uint32_t mant  = 0x00800000u | frac;
        uint32_t shift = (uint32_t)(-14 - unbiased) + 13u; /* 14..24 */
        uint32_t half  = 1u << (shift - 1u);
        uint32_t mask  = (1u << shift) - 1u;
        uint32_t rem   = mant & mask;
        uint32_t q     = mant >> shift;

        /* Round to nearest, ties to even */
        if (rem > half || (rem == half && (q & 1u) != 0u)) {
            q++;
        }
        /* If q == 0x0400, it naturally becomes min normal (exp=1, frac=0) */
        return (uint16_t)(sign | q);
    }

    /* Normal fp16 */
    uint32_t h_exp  = (uint32_t)(unbiased + 15);
    uint32_t rem    = frac & 0x1FFFu;
    uint32_t h_frac = frac >> 13;

    if (rem > 0x1000u || (rem == 0x1000u && (h_frac & 1u) != 0u)) {
        h_frac++;
        if (h_frac == 0x0400u) {
            h_frac = 0u;
            h_exp++;
            if (h_exp >= 31u) {
                return (uint16_t)(sign | 0x7C00u);
            }
        }
    }

    return (uint16_t)(sign | (h_exp << 10) | h_frac);
}

float kira_q4k_fp16_to_fp32(uint16_t h) {
    uint32_t sign = ((uint32_t)(h & 0x8000u)) << 16;
    uint32_t exp  = (h >> 10) & 0x1Fu;
    uint32_t frac = h & 0x03FFu;
    uint32_t bits = 0u;

    if (exp == 0u) {
        if (frac == 0u) {
            /* Signed zero */
            bits = sign;
        } else {
            /* Subnormal fp16 -> normalized fp32 */
            int32_t e = -14;
            while ((frac & 0x0400u) == 0u) {
                frac <<= 1;
                e--;
            }
            frac &= 0x03FFu;
            uint32_t f_exp = (uint32_t)(e + 127);
            bits = sign | (f_exp << 23) | (frac << 13);
        }
    } else if (exp == 31u) {
        if (frac == 0u) {
            /* Signed Inf */
            bits = sign | 0x7F800000u;
        } else {
            /* Quiet NaN preserving payload */
            bits = sign | 0x7FC00000u | (frac << 13);
        }
    } else {
        /* Normal fp16 */
        uint32_t f_exp = exp + (127u - 15u);
        bits = sign | (f_exp << 23) | (frac << 13);
    }

    float f = 0.0f;
    memcpy(&f, &bits, sizeof(f));
    return f;
}

/* =========================================================================
 * Helper Utilities
 * ========================================================================= */

static inline float kira_q4k_sanitize_f32(float v) {
    return isfinite(v) ? v : 0.0f;
}

static inline float kira_q4k_clamp_fp16_scale(float s) {
    if (!isfinite(s) || s <= 0.0f) {
        return 0.0f;
    }
    if (s > KIRA_Q4K_FP16_MAX) {
        return KIRA_Q4K_FP16_MAX;
    }
    return s;
}

static inline int32_t kira_q4k_round_clamp_i32(float v, int32_t lo, int32_t hi) {
    if (!isfinite(v)) {
        return 0;
    }
    if (v <= (float)lo) {
        return lo;
    }
    if (v >= (float)hi) {
        return hi;
    }
    long r = lroundf(v);
    if (r < (long)lo) {
        return lo;
    }
    if (r > (long)hi) {
        return hi;
    }
    return (int32_t)r;
}

/* =========================================================================
 * Q8_0 (32-weight Symmetric 8-bit Block)
 * ========================================================================= */

void kira_q4k_quantize_block_q8_0(const float src[KIRA_Q4K_QK8_0],
                                  kira_q4k_block_q8_0_t *dst) {
    if (src == NULL || dst == NULL) {
        return;
    }

    float amax = 0.0f;
    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        float sv = kira_q4k_sanitize_f32(src[i]);
        float v  = fabsf(sv);
        if (v > amax) {
            amax = v;
        }
    }

    float d_raw = kira_q4k_clamp_fp16_scale(amax / 127.0f);
    dst->d = kira_q4k_fp32_to_fp16(d_raw);
    float d_q = kira_q4k_fp16_to_fp32(dst->d);
    float id = (isfinite(d_q) && d_q > 0.0f) ? (1.0f / d_q) : 0.0f;

    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        float sv = kira_q4k_sanitize_f32(src[i]);
        dst->qs[i] = (int8_t)kira_q4k_round_clamp_i32(sv * id, -127, 127);
    }
}

void kira_q4k_dequantize_block_q8_0(const kira_q4k_block_q8_0_t *src,
                                    float dst[KIRA_Q4K_QK8_0]) {
    if (src == NULL || dst == NULL) {
        return;
    }

    float d = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(src->d));
    for (size_t i = 0; i < KIRA_Q4K_QK8_0; i++) {
        dst[i] = d * (float)src->qs[i];
    }
}

int kira_q4k_quantize_q8_0(const float *src,
                           kira_q4k_block_q8_0_t *dst,
                           size_t n) {
    if (src == NULL || dst == NULL || n == 0u) {
        return KIRA_Q4K_ERR_ARGS;
    }
    if ((n % KIRA_Q4K_QK8_0) != 0u) {
        return KIRA_Q4K_ERR_ALIGN;
    }
    for (size_t i = 0; i < n; i++) {
        if (!isfinite(src[i])) {
            return KIRA_Q4K_ERR_NONFINITE;
        }
    }
    size_t nb = n / KIRA_Q4K_QK8_0;
    for (size_t b = 0; b < nb; b++) {
        kira_q4k_quantize_block_q8_0(src + b * KIRA_Q4K_QK8_0, &dst[b]);
    }
    return KIRA_Q4K_OK;
}

int kira_q4k_dequantize_q8_0(const kira_q4k_block_q8_0_t *src,
                             float *dst,
                             size_t n) {
    if (src == NULL || dst == NULL || n == 0u) {
        return KIRA_Q4K_ERR_ARGS;
    }
    if ((n % KIRA_Q4K_QK8_0) != 0u) {
        return KIRA_Q4K_ERR_ALIGN;
    }
    size_t nb = n / KIRA_Q4K_QK8_0;
    for (size_t b = 0; b < nb; b++) {
        kira_q4k_dequantize_block_q8_0(&src[b], dst + b * KIRA_Q4K_QK8_0);
    }
    return KIRA_Q4K_OK;
}

/* =========================================================================
 * Q4_K (256-weight Asymmetric 4-bit Super-Block: 8 x 32 sub-blocks)
 * ========================================================================= */

void kira_q4k_get_scale_min_k4(int j,
                               const uint8_t scales[KIRA_Q4K_SCALES_SIZE],
                               uint8_t *sc,
                               uint8_t *m) {
    if (scales == NULL || sc == NULL || m == NULL) {
        return;
    }
    if (j < 0 || j >= (int)KIRA_Q4K_SUBBLOCKS) {
        *sc = 0u;
        *m  = 0u;
        return;
    }
    if (j < 4) {
        *sc = (uint8_t)(scales[j] & 63u);
        *m  = (uint8_t)(scales[j + 4] & 63u);
    } else {
        *sc = (uint8_t)((scales[j + 4] & 0x0Fu) | ((scales[j - 4] >> 6) << 4));
        *m  = (uint8_t)((scales[j + 4] >> 4)    | ((scales[j]     >> 6) << 4));
    }
}

void kira_q4k_quantize_block_q4_k(const float src[KIRA_Q4K_QK_K],
                                  kira_q4k_block_q4_k_t *dst) {
    if (src == NULL || dst == NULL) {
        return;
    }

    float scales_f[KIRA_Q4K_SUBBLOCKS];
    float mins_f[KIRA_Q4K_SUBBLOCKS];
    float max_scale = 0.0f;
    float max_min   = 0.0f;

    /* Step 1: Compute per-sub-block asymmetric range [smin, smax] on sanitized inputs */
    for (size_t j = 0; j < KIRA_Q4K_SUBBLOCKS; j++) {
        const float *sub = src + j * KIRA_Q4K_SUBBLOCK_N;
        float v0   = kira_q4k_sanitize_f32(sub[0]);
        float smin = v0;
        float smax = v0;
        for (size_t l = 1; l < KIRA_Q4K_SUBBLOCK_N; l++) {
            float vl = kira_q4k_sanitize_f32(sub[l]);
            if (vl < smin) {
                smin = vl;
            }
            if (vl > smax) {
                smax = vl;
            }
        }

        /* Because reconstructed min offset is -(dmin * m) <= 0, clamp smin <= 0 */
        if (smin > 0.0f) {
            smin = 0.0f;
        }

        double range_d = (double)smax - (double)smin;
        float scale_j  = (range_d > 0.0) ? (float)(range_d / 15.0) : 0.0f;
        scales_f[j]    = kira_q4k_sanitize_f32(scale_j);
        mins_f[j]      = kira_q4k_sanitize_f32(-smin);

        if (scales_f[j] > max_scale) {
            max_scale = scales_f[j];
        }
        if (mins_f[j] > max_min) {
            max_min = mins_f[j];
        }
    }

    /* Step 2: Compute finite fp16 super-block scales d and dmin */
    dst->d    = kira_q4k_fp32_to_fp16(kira_q4k_clamp_fp16_scale(max_scale / 63.0f));
    dst->dmin = kira_q4k_fp32_to_fp16(kira_q4k_clamp_fp16_scale(max_min / 63.0f));

    float d    = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(dst->d));
    float dmin = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(dst->dmin));
    float inv_d    = (d > 0.0f)    ? (1.0f / d)    : 0.0f;
    float inv_dmin = (dmin > 0.0f) ? (1.0f / dmin) : 0.0f;

    /* Step 3: Quantize 8 scales and 8 mins to 6-bit [0..63] and pack into scales[12] */
    uint8_t sc[KIRA_Q4K_SUBBLOCKS];
    uint8_t m[KIRA_Q4K_SUBBLOCKS];
    for (size_t j = 0; j < KIRA_Q4K_SUBBLOCKS; j++) {
        sc[j] = (uint8_t)kira_q4k_round_clamp_i32(scales_f[j] * inv_d, 0, 63);
        m[j]  = (uint8_t)kira_q4k_round_clamp_i32(mins_f[j]   * inv_dmin, 0, 63);
    }

    for (size_t k = 0; k < 4u; k++) {
        dst->scales[k]      = (uint8_t)((sc[k] & 63u) | ((sc[k + 4u] >> 4) << 6));
        dst->scales[k + 4u] = (uint8_t)((m[k]  & 63u) | ((m[k + 4u]  >> 4) << 6));
        dst->scales[k + 8u] = (uint8_t)((sc[k + 4u] & 0x0Fu) | ((m[k + 4u] & 0x0Fu) << 4));
    }

    /* Step 4: Quantize 256 weights to 4-bit nibbles (4 chunks of 64 weights) */
    for (size_t c = 0; c < 4u; c++) {
        size_t j0 = 2u * c;
        size_t j1 = 2u * c + 1u;

        float eff_d0 = d * (float)sc[j0];
        float eff_m0 = dmin * (float)m[j0];
        float inv_d0 = (isfinite(eff_d0) && eff_d0 > 0.0f) ? (1.0f / eff_d0) : 0.0f;

        float eff_d1 = d * (float)sc[j1];
        float eff_m1 = dmin * (float)m[j1];
        float inv_d1 = (isfinite(eff_d1) && eff_d1 > 0.0f) ? (1.0f / eff_d1) : 0.0f;

        const float *sub0 = src + j0 * KIRA_Q4K_SUBBLOCK_N;
        const float *sub1 = src + j1 * KIRA_Q4K_SUBBLOCK_N;
        uint8_t *qdst     = dst->qs + c * KIRA_Q4K_SUBBLOCK_N;

        for (size_t l = 0; l < KIRA_Q4K_SUBBLOCK_N; l++) {
            float v0 = kira_q4k_sanitize_f32(sub0[l]);
            float v1 = kira_q4k_sanitize_f32(sub1[l]);
            uint8_t q0 = (uint8_t)kira_q4k_round_clamp_i32((v0 + eff_m0) * inv_d0, 0, 15);
            uint8_t q1 = (uint8_t)kira_q4k_round_clamp_i32((v1 + eff_m1) * inv_d1, 0, 15);
            qdst[l] = (uint8_t)((q0 & 0x0Fu) | ((q1 & 0x0Fu) << 4));
        }
    }
}

void kira_q4k_dequantize_block_q4_k(const kira_q4k_block_q4_k_t *src,
                                    float dst[KIRA_Q4K_QK_K]) {
    if (src == NULL || dst == NULL) {
        return;
    }

    float d    = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(src->d));
    float dmin = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(src->dmin));

    for (size_t c = 0; c < 4u; c++) {
        int j0 = (int)(2u * c);
        int j1 = (int)(2u * c + 1u);

        uint8_t sc0 = 0u, m0 = 0u;
        uint8_t sc1 = 0u, m1 = 0u;
        kira_q4k_get_scale_min_k4(j0, src->scales, &sc0, &m0);
        kira_q4k_get_scale_min_k4(j1, src->scales, &sc1, &m1);

        float d0   = d    * (float)sc0;
        float min0 = dmin * (float)m0;
        float d1   = d    * (float)sc1;
        float min1 = dmin * (float)m1;

        const uint8_t *qsrc = src->qs + c * KIRA_Q4K_SUBBLOCK_N;
        float *out0 = dst + (size_t)j0 * KIRA_Q4K_SUBBLOCK_N;
        float *out1 = dst + (size_t)j1 * KIRA_Q4K_SUBBLOCK_N;

        for (size_t l = 0; l < KIRA_Q4K_SUBBLOCK_N; l++) {
            uint8_t byte = qsrc[l];
            out0[l] = d0 * (float)(byte & 0x0Fu) - min0;
            out1[l] = d1 * (float)(byte >> 4)    - min1;
        }
    }
}

int kira_q4k_quantize_q4_k(const float *src,
                           kira_q4k_block_q4_k_t *dst,
                           size_t n) {
    if (src == NULL || dst == NULL || n == 0u) {
        return KIRA_Q4K_ERR_ARGS;
    }
    if ((n % KIRA_Q4K_QK_K) != 0u) {
        return KIRA_Q4K_ERR_ALIGN;
    }
    for (size_t i = 0; i < n; i++) {
        if (!isfinite(src[i])) {
            return KIRA_Q4K_ERR_NONFINITE;
        }
    }
    size_t nb = n / KIRA_Q4K_QK_K;
    for (size_t b = 0; b < nb; b++) {
        kira_q4k_quantize_block_q4_k(src + b * KIRA_Q4K_QK_K, &dst[b]);
    }
    return KIRA_Q4K_OK;
}

int kira_q4k_dequantize_q4_k(const kira_q4k_block_q4_k_t *src,
                             float *dst,
                             size_t n) {
    if (src == NULL || dst == NULL || n == 0u) {
        return KIRA_Q4K_ERR_ARGS;
    }
    if ((n % KIRA_Q4K_QK_K) != 0u) {
        return KIRA_Q4K_ERR_ALIGN;
    }
    size_t nb = n / KIRA_Q4K_QK_K;
    for (size_t b = 0; b < nb; b++) {
        kira_q4k_dequantize_block_q4_k(&src[b], dst + b * KIRA_Q4K_QK_K);
    }
    return KIRA_Q4K_OK;
}

/* =========================================================================
 * Fused Q4_K x Q8_0 Dot-Product & Matrix-Vector Kernel
 * ========================================================================= */

int kira_q4k_dot_q4k_q8_0(const kira_q4k_block_q4_k_t *vx,
                          const kira_q4k_block_q8_0_t *vy,
                          size_t n,
                          float *out_dot) {
    if (vx == NULL || vy == NULL || out_dot == NULL || n == 0u) {
        return KIRA_Q4K_ERR_ARGS;
    }
    if ((n % KIRA_Q4K_QK_K) != 0u) {
        return KIRA_Q4K_ERR_ALIGN;
    }

    size_t nb = n / KIRA_Q4K_QK_K;
    double acc = 0.0;

    for (size_t b = 0; b < nb; b++) {
        const kira_q4k_block_q4_k_t *bx = &vx[b];
        float d_x    = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(bx->d));
        float dmin_x = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(bx->dmin));

        for (size_t c = 0; c < 4u; c++) {
            int j0 = (int)(2u * c);
            int j1 = (int)(2u * c + 1u);

            uint8_t sc0 = 0u, m0 = 0u;
            uint8_t sc1 = 0u, m1 = 0u;
            kira_q4k_get_scale_min_k4(j0, bx->scales, &sc0, &m0);
            kira_q4k_get_scale_min_k4(j1, bx->scales, &sc1, &m1);

            const uint8_t *qsrc = bx->qs + c * KIRA_Q4K_SUBBLOCK_N;
            const kira_q4k_block_q8_0_t *by0 = &vy[b * KIRA_Q4K_SUBBLOCKS + (size_t)j0];
            const kira_q4k_block_q8_0_t *by1 = &vy[b * KIRA_Q4K_SUBBLOCKS + (size_t)j1];

            int32_t dot0   = 0;
            int32_t sum_y0 = 0;
            int32_t dot1   = 0;
            int32_t sum_y1 = 0;

            for (size_t l = 0; l < KIRA_Q4K_SUBBLOCK_N; l++) {
                uint8_t byte = qsrc[l];
                int32_t q0   = (int32_t)(byte & 0x0Fu);
                int32_t q1   = (int32_t)(byte >> 4);
                int32_t y0   = (int32_t)by0->qs[l];
                int32_t y1   = (int32_t)by1->qs[l];

                dot0   += q0 * y0;
                sum_y0 += y0;
                dot1   += q1 * y1;
                sum_y1 += y1;
            }

            float d_y0 = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(by0->d));
            float d_y1 = kira_q4k_sanitize_f32(kira_q4k_fp16_to_fp32(by1->d));

            acc += (double)(d_x * d_y0) * (double)((int32_t)sc0 * dot0)
                 - (double)(dmin_x * d_y0) * (double)((int32_t)m0 * sum_y0);
            acc += (double)(d_x * d_y1) * (double)((int32_t)sc1 * dot1)
                 - (double)(dmin_x * d_y1) * (double)((int32_t)m1 * sum_y1);
        }
    }

    *out_dot = (float)acc;
    return KIRA_Q4K_OK;
}

int kira_q4k_matvec_q4k_q8_0(const kira_q4k_block_q4_k_t *weights,
                             const kira_q4k_block_q8_0_t *x,
                             size_t rows,
                             size_t cols,
                             float *y) {
    if (weights == NULL || x == NULL || y == NULL || rows == 0u || cols == 0u) {
        return KIRA_Q4K_ERR_ARGS;
    }
    if ((cols % KIRA_Q4K_QK_K) != 0u) {
        return KIRA_Q4K_ERR_ALIGN;
    }

    size_t blocks_per_row = cols / KIRA_Q4K_QK_K;
    if (rows > SIZE_MAX / blocks_per_row) {
        return KIRA_Q4K_ERR_ARGS;
    }

    for (size_t r = 0; r < rows; r++) {
        int rc = kira_q4k_dot_q4k_q8_0(weights + r * blocks_per_row, x, cols, &y[r]);
        if (rc != KIRA_Q4K_OK) {
            return rc;
        }
    }
    return KIRA_Q4K_OK;
}
