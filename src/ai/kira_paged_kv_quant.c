#include "kira_paged_kv_quant.h"

#include <math.h>
#include <string.h>

/*
 * KiraOS v0.1.0-alpha — KiraAI PagedAttention KV-Cache Quantizer / Dequantizer
 * Implementation of IEEE-style FP8 E4M3FN, symmetric per-head INT8, and
 * E5 32-element Q8_0 codecs, plus hardened Paged KV-Cache block/page-table
 * allocator with refcount guards.
 */

static inline uint32_t kvq_f32_to_bits(float x) {
    uint32_t u = 0u;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static inline float kvq_bits_to_f32(uint32_t u) {
    float x = 0.0f;
    memcpy(&x, &u, sizeof(x));
    return x;
}

static inline int8_t kvq_round_clamp_i8(float scaled, float raw_val) {
    if (!isfinite(scaled)) {
        if (raw_val == 0.0f) {
            return (int8_t)0;
        }
        return (raw_val < 0.0f) ? (int8_t)-127 : (int8_t)127;
    }
    if (scaled >= KIRA_KVQ_I8_MAX) {
        return (int8_t)127;
    }
    if (scaled <= -KIRA_KVQ_I8_MAX) {
        return (int8_t)-127;
    }
    long q = lrintf(scaled);
    if (q > 127L) {
        q = 127L;
    } else if (q < -127L) {
        q = -127L;
    }
    return (int8_t)q;
}

static inline int kvq_pt_is_valid(const kira_kvq_page_table_t *pt) {
    return pt != NULL &&
           pt->initialized != 0u &&
           pt->num_blocks > 0u && pt->num_blocks <= KIRA_KVQ_MAX_BLOCKS &&
           pt->num_pages > 0u && pt->num_pages <= KIRA_KVQ_MAX_PAGES &&
           pt->block_elems > 0u && pt->block_elems <= KIRA_KVQ_BLOCK_MAX_ELEMS;
}

static uint16_t kvq_f32_to_f16(float x) {
    uint32_t u = kvq_f32_to_bits(x);
    uint32_t sign = (u >> 16) & 0x8000u;
    uint32_t exp = (u >> 23) & 0xFFu;
    uint32_t mant = u & 0x007FFFFFu;

    if (exp == 0xFFu) {
        if (mant != 0u) {
            return (uint16_t)(sign | 0x7E00u | (mant >> 13) | 1u);
        }
        return (uint16_t)(sign | 0x7C00u);
    }

    if (exp == 0u) {
        return (uint16_t)sign;
    }

    int32_t h_exp = (int32_t)exp - 127 + 15;
    if (h_exp >= 31) {
        return (uint16_t)(sign | 0x7C00u);
    }

    if (h_exp >= 1) {
        uint32_t m10 = mant >> 13;
        uint32_t rem = mant & 0x1FFFu;
        if (rem > 0x1000u || (rem == 0x1000u && (m10 & 1u))) {
            m10++;
            if (m10 == 0x400u) {
                m10 = 0u;
                h_exp++;
                if (h_exp >= 31) {
                    return (uint16_t)(sign | 0x7C00u);
                }
            }
        }
        return (uint16_t)(sign | ((uint32_t)h_exp << 10) | m10);
    }

    /* Subnormal FP16 or underflow: h_exp <= 0 */
    if (h_exp < -10) {
        return (uint16_t)sign;
    }

    uint32_t shift = (uint32_t)(14 - h_exp);
    uint32_t sig = 0x00800000u | mant;
    uint32_t m10 = sig >> shift;
    uint32_t half = 1u << (shift - 1u);
    uint32_t mask = (1u << shift) - 1u;
    uint32_t rem = sig & mask;
    if (rem > half || (rem == half && (m10 & 1u))) {
        m10++;
    }
    return (uint16_t)(sign | m10);
}

static float kvq_f16_to_f32(uint16_t h) {
    uint32_t sign = ((uint32_t)(h & 0x8000u)) << 16;
    uint32_t exp = (uint32_t)((h >> 10) & 0x1Fu);
    uint32_t mant = (uint32_t)(h & 0x03FFu);

    if (exp == 0x1Fu) {
        if (mant != 0u) {
            return kvq_bits_to_f32(sign | 0x7FC00000u | (mant << 13));
        }
        return kvq_bits_to_f32(sign | 0x7F800000u);
    }

    if (exp == 0u) {
        if (mant == 0u) {
            return kvq_bits_to_f32(sign);
        }
        /* Subnormal value = (-1)^S * mant * 2^-24 (exact in binary32) */
        float val = (float)mant * (1.0f / 16777216.0f);
        return (sign != 0u) ? -val : val;
    }

    uint32_t f32_exp = (exp + (127u - 15u)) << 23;
    uint32_t f32_mant = mant << 13;
    return kvq_bits_to_f32(sign | f32_exp | f32_mant);
}

static int kvq_validate_finite_f32(const float *src, size_t n) {
    for (size_t i = 0u; i < n; ++i) {
        if (!isfinite(src[i])) {
            return KIRA_KVQ_ERR_NONFINITE;
        }
    }
    return KIRA_KVQ_OK;
}

uint8_t kira_kvq_fp32_to_fp8_e4m3(float x) {
    uint32_t u = kvq_f32_to_bits(x);
    uint8_t sign = (uint8_t)((u >> 24) & 0x80u);
    uint32_t exp = (u >> 23) & 0xFFu;
    uint32_t mant = u & 0x007FFFFFu;

    /* Special cases: NaN and +/-Inf */
    if (exp == 0xFFu) {
        if (mant != 0u) {
            return (uint8_t)(sign | KIRA_KVQ_FP8_E4M3_POS_NAN);
        }
        /* E4M3FN has no Inf encoding; saturate to +/-448.0f */
        return (uint8_t)(sign | KIRA_KVQ_FP8_E4M3_POS_MAX);
    }

    /* Signed zero or FP32 subnormal (magnitude < 2^-126, always underflows) */
    if (exp == 0u) {
        return sign;
    }

    /* Rebias exponent from FP32 (bias 127) to E4M3 (bias 7) */
    int32_t fp8_exp = (int32_t)exp - 127 + KIRA_KVQ_FP8_E4M3_EXP_BIAS;

    /* Overflow beyond E=15 -> saturate to +/-448.0f */
    if (fp8_exp > 15) {
        return (uint8_t)(sign | KIRA_KVQ_FP8_E4M3_POS_MAX);
    }

    /* Top exponent E=15: M=0..6 are finite (256..448), M=7 is NaN */
    if (fp8_exp == 15) {
        uint32_t m3 = mant >> 20;
        uint32_t rem = mant & 0x000FFFFFu;
        if (rem > 0x00080000u || (rem == 0x00080000u && (m3 & 1u))) {
            m3++;
        }
        if (m3 >= 7u) {
            return (uint8_t)(sign | KIRA_KVQ_FP8_E4M3_POS_MAX);
        }
        return (uint8_t)(sign | (uint8_t)((15u << 3) | m3));
    }

    /* Normal FP8 range: E in [1, 14] */
    if (fp8_exp >= 1) {
        uint32_t m3 = mant >> 20;
        uint32_t rem = mant & 0x000FFFFFu;
        if (rem > 0x00080000u || (rem == 0x00080000u && (m3 & 1u))) {
            m3++;
            if (m3 == 8u) {
                m3 = 0u;
                fp8_exp++;
            }
        }
        /* Note: if fp8_exp carried from 14 to 15, m3 == 0 (256.0f), finite */
        return (uint8_t)(sign | (uint8_t)(((uint32_t)fp8_exp << 3) | m3));
    }

    /* Subnormal FP8 range or underflow: fp8_exp <= 0 */
    if (fp8_exp < -3) {
        /* Strictly less than 0.5 * 2^-9 -> underflows to signed zero */
        return sign;
    }

    /*
     * fp8_exp in [-3, 0] -> shift in [21, 24].
     * Implicit leading 1 bit is at bit 23 of sig.
     * Subnormal ULP is 2^-9, so value = sig * 2^(fp8_exp - 7 - 23).
     * Dividing by 2^-9 yields sig >> (21 - fp8_exp).
     */
    uint32_t shift = (uint32_t)(21 - fp8_exp);
    uint32_t sig = 0x00800000u | mant;
    uint32_t m3 = sig >> shift;
    uint32_t half = 1u << (shift - 1u);
    uint32_t mask = (1u << shift) - 1u;
    uint32_t rem = sig & mask;

    if (rem > half || (rem == half && (m3 & 1u))) {
        m3++;
    }
    /* If m3 rounded up to 8, bit pattern 0x08 is E=1, M=0 (2^-6), exact! */
    return (uint8_t)(sign | (uint8_t)m3);
}

float kira_kvq_fp8_e4m3_to_fp32(uint8_t v) {
    uint32_t sign = ((uint32_t)(v & 0x80u)) << 24;
    uint32_t exp = (uint32_t)((v >> 3) & 0x0Fu);
    uint32_t mant = (uint32_t)(v & 0x07u);

    /* NaN: 0x7F or 0xFF */
    if (exp == 0x0Fu && mant == 0x07u) {
        return kvq_bits_to_f32(sign | 0x7FC00000u);
    }

    /* Zero or subnormal */
    if (exp == 0u) {
        if (mant == 0u) {
            return kvq_bits_to_f32(sign);
        }
        /* Subnormal value = (-1)^S * mant * 2^-9 (exact in binary32) */
        float val = (float)mant * KIRA_KVQ_FP8_E4M3_MIN_SUBNORM;
        return (sign != 0u) ? -val : val;
    }

    /* Normal (E=1..14) and top finite range (E=15, M=0..6) */
    uint32_t fp32_exp = (exp + (127u - (uint32_t)KIRA_KVQ_FP8_E4M3_EXP_BIAS)) << 23;
    uint32_t fp32_mant = mant << 20;
    return kvq_bits_to_f32(sign | fp32_exp | fp32_mant);
}

int kira_kvq_quantize_q8_0(const float *in,
                           size_t n,
                           kira_kvq_q8_0_block_t *out) {
    if (in == NULL || out == NULL || n == 0u ||
        n > (SIZE_MAX / sizeof(float)) ||
        (n % KIRA_KVQ_Q8_0_BLOCK_SIZE) != 0u) {
        return KIRA_KVQ_ERR_ARGS;
    }

    /* Pre-validate entire input before mutating out (NaN/Inf safe) */
    int vrc = kvq_validate_finite_f32(in, n);
    if (vrc != KIRA_KVQ_OK) {
        return vrc;
    }

    /* Direct per-32-element block quantization (FWHT skipped for zero rotation overhead) */
    size_t num_blocks = n / KIRA_KVQ_Q8_0_BLOCK_SIZE;
    for (size_t b = 0u; b < num_blocks; ++b) {
        const float *blk = in + b * KIRA_KVQ_Q8_0_BLOCK_SIZE;
        float amax = 0.0f;
        for (size_t i = 0u; i < KIRA_KVQ_Q8_0_BLOCK_SIZE; ++i) {
            float a = fabsf(blk[i]);
            if (a > amax) {
                amax = a;
            }
        }

        if (amax == 0.0f) {
            out[b].f16_scale = 0u;
            memset(out[b].qs, 0, sizeof(out[b].qs));
            continue;
        }

        float scale = amax / KIRA_KVQ_I8_MAX;
        if (scale > 65504.0f) {
            scale = 65504.0f;
        }
        uint16_t h_scale = kvq_f32_to_f16(scale);
        float d = kvq_f16_to_f32(h_scale);
        if (d == 0.0f || !isfinite(d)) {
            out[b].f16_scale = 0u;
            memset(out[b].qs, 0, sizeof(out[b].qs));
            continue;
        }

        float inv_d = 1.0f / d;
        if (!isfinite(inv_d)) {
            out[b].f16_scale = 0u;
            memset(out[b].qs, 0, sizeof(out[b].qs));
            continue;
        }

        out[b].f16_scale = h_scale;
        for (size_t i = 0u; i < KIRA_KVQ_Q8_0_BLOCK_SIZE; ++i) {
            out[b].qs[i] = kvq_round_clamp_i8(blk[i] * inv_d, blk[i]);
        }
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_dequantize_q8_0(const kira_kvq_q8_0_block_t *in,
                             size_t n,
                             float *out) {
    if (in == NULL || out == NULL || n == 0u ||
        n > (SIZE_MAX / sizeof(float)) ||
        (n % KIRA_KVQ_Q8_0_BLOCK_SIZE) != 0u) {
        return KIRA_KVQ_ERR_ARGS;
    }

    size_t num_blocks = n / KIRA_KVQ_Q8_0_BLOCK_SIZE;

    /* Pre-validate all f16_scale fields before mutating out (NaN/Inf safe) */
    for (size_t b = 0u; b < num_blocks; ++b) {
        float d = kvq_f16_to_f32(in[b].f16_scale);
        if (!isfinite(d)) {
            return KIRA_KVQ_ERR_NONFINITE;
        }
    }

    for (size_t b = 0u; b < num_blocks; ++b) {
        float d = kvq_f16_to_f32(in[b].f16_scale);
        float *dst = out + b * KIRA_KVQ_Q8_0_BLOCK_SIZE;
        for (size_t i = 0u; i < KIRA_KVQ_Q8_0_BLOCK_SIZE; ++i) {
            dst[i] = (float)in[b].qs[i] * d;
        }
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_quant_i8(const float *src,
                      size_t n,
                      int8_t *dst,
                      float *out_scale) {
    if (src == NULL || dst == NULL || out_scale == NULL ||
        n == 0u || n > (SIZE_MAX / sizeof(float))) {
        return KIRA_KVQ_ERR_ARGS;
    }

    float amax = 0.0f;
    for (size_t i = 0u; i < n; ++i) {
        if (!isfinite(src[i])) {
            return KIRA_KVQ_ERR_NONFINITE;
        }
        float a = fabsf(src[i]);
        if (a > amax) {
            amax = a;
        }
    }

    if (amax == 0.0f) {
        *out_scale = 0.0f;
        memset(dst, 0, n);
        return KIRA_KVQ_OK;
    }

    float scale = amax / KIRA_KVQ_I8_MAX;
    float inv_scale = KIRA_KVQ_I8_MAX / amax;
    if (scale == 0.0f || !isfinite(scale) || !isfinite(inv_scale)) {
        *out_scale = 0.0f;
        memset(dst, 0, n);
        return KIRA_KVQ_OK;
    }

    for (size_t i = 0u; i < n; ++i) {
        dst[i] = kvq_round_clamp_i8(src[i] * inv_scale, src[i]);
    }

    *out_scale = scale;
    return KIRA_KVQ_OK;
}

int kira_kvq_dequant_i8(const int8_t *src,
                        size_t n,
                        float scale,
                        float *dst) {
    if (src == NULL || dst == NULL ||
        n == 0u || n > (SIZE_MAX / sizeof(float))) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (!isfinite(scale)) {
        return KIRA_KVQ_ERR_NONFINITE;
    }

    for (size_t i = 0u; i < n; ++i) {
        dst[i] = (float)src[i] * scale;
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_quant_i8_per_head(const float *src,
                               size_t num_heads,
                               size_t head_dim,
                               int8_t *dst,
                               float *scales) {
    if (src == NULL || dst == NULL || scales == NULL ||
        num_heads == 0u || head_dim == 0u) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (num_heads > (SIZE_MAX / sizeof(float)) ||
        head_dim > (SIZE_MAX / sizeof(float)) / num_heads) {
        return KIRA_KVQ_ERR_ARGS;
    }

    /* Pre-validate entire batch before mutating dst/scales */
    int vrc = kvq_validate_finite_f32(src, num_heads * head_dim);
    if (vrc != KIRA_KVQ_OK) {
        return vrc;
    }

    for (size_t h = 0u; h < num_heads; ++h) {
        size_t off = h * head_dim;
        int rc = kira_kvq_quant_i8(src + off, head_dim, dst + off, &scales[h]);
        if (rc != KIRA_KVQ_OK) {
            return rc;
        }
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_dequant_i8_per_head(const int8_t *src,
                                 size_t num_heads,
                                 size_t head_dim,
                                 const float *scales,
                                 float *dst) {
    if (src == NULL || dst == NULL || scales == NULL ||
        num_heads == 0u || head_dim == 0u) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (num_heads > (SIZE_MAX / sizeof(float)) ||
        head_dim > (SIZE_MAX / sizeof(float)) / num_heads) {
        return KIRA_KVQ_ERR_ARGS;
    }

    int vrc = kvq_validate_finite_f32(scales, num_heads);
    if (vrc != KIRA_KVQ_OK) {
        return vrc;
    }

    for (size_t h = 0u; h < num_heads; ++h) {
        size_t off = h * head_dim;
        int rc = kira_kvq_dequant_i8(src + off, head_dim, scales[h], dst + off);
        if (rc != KIRA_KVQ_OK) {
            return rc;
        }
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_quant_fp8(const float *src,
                       size_t n,
                       uint8_t *dst,
                       float *out_scale) {
    if (src == NULL || dst == NULL ||
        n == 0u || n > (SIZE_MAX / sizeof(float))) {
        return KIRA_KVQ_ERR_ARGS;
    }

    if (out_scale == NULL) {
        /* Pre-validate before mutating dst */
        int vrc = kvq_validate_finite_f32(src, n);
        if (vrc != KIRA_KVQ_OK) {
            return vrc;
        }
        /* Direct unscaled FP32 -> FP8 E4M3 conversion */
        for (size_t i = 0u; i < n; ++i) {
            dst[i] = kira_kvq_fp32_to_fp8_e4m3(src[i]);
        }
        return KIRA_KVQ_OK;
    }

    float amax = 0.0f;
    for (size_t i = 0u; i < n; ++i) {
        if (!isfinite(src[i])) {
            return KIRA_KVQ_ERR_NONFINITE;
        }
        float a = fabsf(src[i]);
        if (a > amax) {
            amax = a;
        }
    }

    if (amax == 0.0f) {
        *out_scale = 0.0f;
        memset(dst, 0, n);
        return KIRA_KVQ_OK;
    }

    float scale = amax / KIRA_KVQ_FP8_E4M3_MAX_FINITE;
    float inv_scale = KIRA_KVQ_FP8_E4M3_MAX_FINITE / amax;
    if (scale == 0.0f || !isfinite(scale) || !isfinite(inv_scale)) {
        *out_scale = 0.0f;
        memset(dst, 0, n);
        return KIRA_KVQ_OK;
    }

    for (size_t i = 0u; i < n; ++i) {
        dst[i] = kira_kvq_fp32_to_fp8_e4m3(src[i] * inv_scale);
    }

    *out_scale = scale;
    return KIRA_KVQ_OK;
}

int kira_kvq_dequant_fp8(const uint8_t *src,
                         size_t n,
                         float scale,
                         float *dst) {
    if (src == NULL || dst == NULL ||
        n == 0u || n > (SIZE_MAX / sizeof(float))) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (!isfinite(scale)) {
        return KIRA_KVQ_ERR_NONFINITE;
    }

    for (size_t i = 0u; i < n; ++i) {
        dst[i] = kira_kvq_fp8_e4m3_to_fp32(src[i]) * scale;
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_quant_fp8_per_head(const float *src,
                                size_t num_heads,
                                size_t head_dim,
                                uint8_t *dst,
                                float *scales) {
    if (src == NULL || dst == NULL || num_heads == 0u || head_dim == 0u) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (num_heads > (SIZE_MAX / sizeof(float)) ||
        head_dim > (SIZE_MAX / sizeof(float)) / num_heads) {
        return KIRA_KVQ_ERR_ARGS;
    }

    int vrc = kvq_validate_finite_f32(src, num_heads * head_dim);
    if (vrc != KIRA_KVQ_OK) {
        return vrc;
    }

    for (size_t h = 0u; h < num_heads; ++h) {
        size_t off = h * head_dim;
        float *s_ptr = (scales != NULL) ? &scales[h] : NULL;
        int rc = kira_kvq_quant_fp8(src + off, head_dim, dst + off, s_ptr);
        if (rc != KIRA_KVQ_OK) {
            return rc;
        }
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_dequant_fp8_per_head(const uint8_t *src,
                                  size_t num_heads,
                                  size_t head_dim,
                                  const float *scales,
                                  float *dst) {
    if (src == NULL || dst == NULL || num_heads == 0u || head_dim == 0u) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (num_heads > (SIZE_MAX / sizeof(float)) ||
        head_dim > (SIZE_MAX / sizeof(float)) / num_heads) {
        return KIRA_KVQ_ERR_ARGS;
    }

    if (scales != NULL) {
        int vrc = kvq_validate_finite_f32(scales, num_heads);
        if (vrc != KIRA_KVQ_OK) {
            return vrc;
        }
    }

    for (size_t h = 0u; h < num_heads; ++h) {
        size_t off = h * head_dim;
        float s = (scales != NULL) ? scales[h] : 1.0f;
        int rc = kira_kvq_dequant_fp8(src + off, head_dim, s, dst + off);
        if (rc != KIRA_KVQ_OK) {
            return rc;
        }
    }

    return KIRA_KVQ_OK;
}

float kira_kvq_dot_f32_i8(const float *q,
                          const int8_t *k_i8,
                          size_t n,
                          float k_scale) {
    if (q == NULL || k_i8 == NULL || n == 0u ||
        n > (SIZE_MAX / sizeof(float)) ||
        !isfinite(k_scale) || k_scale == 0.0f) {
        return 0.0f;
    }

    float acc = 0.0f;
    for (size_t i = 0u; i < n; ++i) {
        acc += q[i] * (float)k_i8[i];
    }
    return acc * k_scale;
}

float kira_kvq_dot_f32_fp8(const float *q,
                           const uint8_t *k_fp8,
                           size_t n,
                           float k_scale) {
    if (q == NULL || k_fp8 == NULL || n == 0u ||
        n > (SIZE_MAX / sizeof(float)) ||
        !isfinite(k_scale) || k_scale == 0.0f) {
        return 0.0f;
    }

    float acc = 0.0f;
    for (size_t i = 0u; i < n; ++i) {
        acc += q[i] * kira_kvq_fp8_e4m3_to_fp32(k_fp8[i]);
    }
    return acc * k_scale;
}

/* ---------------- Hardened Paged KV-Cache Page Table ---------------- */

int kira_kvq_pt_init(kira_kvq_page_table_t *pt,
                     uint32_t num_blocks,
                     uint32_t num_pages,
                     uint32_t block_elems) {
    if (pt == NULL ||
        num_blocks == 0u || num_blocks > KIRA_KVQ_MAX_BLOCKS ||
        num_pages == 0u || num_pages > KIRA_KVQ_MAX_PAGES ||
        block_elems == 0u || block_elems > KIRA_KVQ_BLOCK_MAX_ELEMS) {
        return KIRA_KVQ_ERR_ARGS;
    }

    memset(pt, 0, sizeof(*pt));
    for (uint32_t p = 0u; p < KIRA_KVQ_MAX_PAGES; ++p) {
        pt->page_to_block[p] = KIRA_KVQ_INVALID_BLOCK;
    }
    pt->num_blocks = num_blocks;
    pt->num_pages = num_pages;
    pt->block_elems = block_elems;
    pt->free_blocks = num_blocks;
    pt->initialized = 1u;
    return KIRA_KVQ_OK;
}

int kira_kvq_pt_alloc_block(kira_kvq_page_table_t *pt,
                            uint32_t *out_block_id) {
    if (!kvq_pt_is_valid(pt) || out_block_id == NULL) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (pt->free_blocks == 0u) {
        return KIRA_KVQ_ERR_NO_SPACE;
    }

    for (uint32_t b = 0u; b < pt->num_blocks; ++b) {
        if (!pt->blocks[b].in_use) {
            memset(&pt->blocks[b], 0, sizeof(pt->blocks[b]));
            pt->blocks[b].in_use = 1u;
            pt->blocks[b].refcount = 1u;
            pt->free_blocks--;
            *out_block_id = b;
            return KIRA_KVQ_OK;
        }
    }

    return KIRA_KVQ_ERR_NO_SPACE;
}

int kira_kvq_pt_retain_block(kira_kvq_page_table_t *pt,
                             uint32_t block_id) {
    if (!kvq_pt_is_valid(pt)) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (block_id >= pt->num_blocks) {
        return KIRA_KVQ_ERR_OOB;
    }

    kira_kvq_block_t *blk = &pt->blocks[block_id];
    if (!blk->in_use || blk->refcount == 0u) {
        return KIRA_KVQ_ERR_DOUBLE_FREE;
    }
    if (blk->refcount == UINT32_MAX) {
        return KIRA_KVQ_ERR_REFCOUNT;
    }

    blk->refcount++;
    return KIRA_KVQ_OK;
}

int kira_kvq_pt_release_block(kira_kvq_page_table_t *pt,
                              uint32_t block_id) {
    if (!kvq_pt_is_valid(pt)) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (block_id >= pt->num_blocks) {
        return KIRA_KVQ_ERR_OOB;
    }

    kira_kvq_block_t *blk = &pt->blocks[block_id];
    if (!blk->in_use || blk->refcount == 0u) {
        return KIRA_KVQ_ERR_DOUBLE_FREE;
    }

    blk->refcount--;
    if (blk->refcount == 0u) {
        memset(blk, 0, sizeof(*blk));
        if (pt->free_blocks < pt->num_blocks) {
            pt->free_blocks++;
        }
    }
    return KIRA_KVQ_OK;
}

int kira_kvq_pt_map_page(kira_kvq_page_table_t *pt,
                         uint32_t page_id,
                         uint32_t block_id) {
    if (!kvq_pt_is_valid(pt)) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (page_id >= pt->num_pages || block_id >= pt->num_blocks) {
        return KIRA_KVQ_ERR_OOB;
    }

    int32_t prev = pt->page_to_block[page_id];
    if (prev == (int32_t)block_id) {
        /* Verify block is still valid */
        if (!pt->blocks[block_id].in_use || pt->blocks[block_id].refcount == 0u) {
            return KIRA_KVQ_ERR_DOUBLE_FREE;
        }
        return KIRA_KVQ_OK;
    }

    /* Retain target block first so failure leaves existing mapping intact */
    int rc = kira_kvq_pt_retain_block(pt, block_id);
    if (rc != KIRA_KVQ_OK) {
        return rc;
    }

    pt->page_to_block[page_id] = (int32_t)block_id;

    if (prev >= 0 && (uint32_t)prev < pt->num_blocks) {
        (void)kira_kvq_pt_release_block(pt, (uint32_t)prev);
    }

    return KIRA_KVQ_OK;
}

int kira_kvq_pt_unmap_page(kira_kvq_page_table_t *pt,
                           uint32_t page_id) {
    if (!kvq_pt_is_valid(pt)) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (page_id >= pt->num_pages) {
        return KIRA_KVQ_ERR_OOB;
    }

    int32_t mapped = pt->page_to_block[page_id];
    if (mapped == KIRA_KVQ_INVALID_BLOCK) {
        return KIRA_KVQ_ERR_UNMAPPED;
    }
    if (mapped < 0 || (uint32_t)mapped >= pt->num_blocks) {
        pt->page_to_block[page_id] = KIRA_KVQ_INVALID_BLOCK;
        return KIRA_KVQ_ERR_OOB;
    }

    pt->page_to_block[page_id] = KIRA_KVQ_INVALID_BLOCK;
    return kira_kvq_pt_release_block(pt, (uint32_t)mapped);
}

int kira_kvq_pt_quant_block(kira_kvq_page_table_t *pt,
                            uint32_t block_id,
                            kira_kvq_format_t fmt,
                            const float *src,
                            size_t n) {
    if (!kvq_pt_is_valid(pt) || src == NULL ||
        n == 0u || n > (size_t)pt->block_elems ||
        n > sizeof(pt->blocks[0].data)) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (block_id >= pt->num_blocks) {
        return KIRA_KVQ_ERR_OOB;
    }

    kira_kvq_block_t *blk = &pt->blocks[block_id];
    if (!blk->in_use || blk->refcount == 0u) {
        return KIRA_KVQ_ERR_DOUBLE_FREE;
    }

    float scale = 0.0f;
    int rc = KIRA_KVQ_ERR_ARGS;

    if (fmt == KIRA_KVQ_FMT_INT8) {
        rc = kira_kvq_quant_i8(src, n, (int8_t *)blk->data, &scale);
    } else if (fmt == KIRA_KVQ_FMT_FP8_E4M3) {
        rc = kira_kvq_quant_fp8(src, n, blk->data, &scale);
    } else if (fmt == KIRA_KVQ_FMT_Q8_0) {
        if ((n % KIRA_KVQ_Q8_0_BLOCK_SIZE) != 0u) {
            return KIRA_KVQ_ERR_ARGS;
        }
        size_t num_q8 = n / KIRA_KVQ_Q8_0_BLOCK_SIZE;
        kira_kvq_q8_0_block_t tmp[KIRA_KVQ_BLOCK_MAX_ELEMS / KIRA_KVQ_Q8_0_BLOCK_SIZE];
        size_t bytes = num_q8 * sizeof(kira_kvq_q8_0_block_t);
        if (num_q8 > (sizeof(tmp) / sizeof(tmp[0])) ||
            bytes > sizeof(blk->data) ||
            bytes > sizeof(tmp)) {
            return KIRA_KVQ_ERR_ARGS;
        }
        rc = kira_kvq_quantize_q8_0(src, n, tmp);
        if (rc == KIRA_KVQ_OK) {
            memcpy(blk->data, tmp, bytes);
        }
    } else {
        return KIRA_KVQ_ERR_ARGS;
    }

    if (rc != KIRA_KVQ_OK) {
        return rc;
    }

    blk->scale = scale;
    blk->elem_count = (uint16_t)n;
    blk->format = (uint8_t)fmt;
    return KIRA_KVQ_OK;
}

int kira_kvq_pt_dequant_page(const kira_kvq_page_table_t *pt,
                             uint32_t page_id,
                             float *dst,
                             size_t dst_cap,
                             size_t *out_n) {
    if (!kvq_pt_is_valid(pt) || dst == NULL) {
        return KIRA_KVQ_ERR_ARGS;
    }
    if (page_id >= pt->num_pages) {
        return KIRA_KVQ_ERR_OOB;
    }

    int32_t mapped = pt->page_to_block[page_id];
    if (mapped == KIRA_KVQ_INVALID_BLOCK) {
        return KIRA_KVQ_ERR_UNMAPPED;
    }
    if (mapped < 0 || (uint32_t)mapped >= pt->num_blocks) {
        return KIRA_KVQ_ERR_OOB;
    }

    const kira_kvq_block_t *blk = &pt->blocks[(uint32_t)mapped];
    if (!blk->in_use || blk->refcount == 0u) {
        return KIRA_KVQ_ERR_DOUBLE_FREE;
    }
    if (blk->elem_count == 0u ||
        (uint32_t)blk->elem_count > pt->block_elems ||
        (size_t)blk->elem_count > sizeof(blk->data) ||
        dst_cap < (size_t)blk->elem_count) {
        return KIRA_KVQ_ERR_ARGS;
    }

    int rc = KIRA_KVQ_ERR_ARGS;
    if (blk->format == (uint8_t)KIRA_KVQ_FMT_INT8) {
        rc = kira_kvq_dequant_i8((const int8_t *)blk->data, blk->elem_count, blk->scale, dst);
    } else if (blk->format == (uint8_t)KIRA_KVQ_FMT_FP8_E4M3) {
        rc = kira_kvq_dequant_fp8(blk->data, blk->elem_count, blk->scale, dst);
    } else if (blk->format == (uint8_t)KIRA_KVQ_FMT_Q8_0) {
        size_t n = (size_t)blk->elem_count;
        if ((n % KIRA_KVQ_Q8_0_BLOCK_SIZE) != 0u) {
            return KIRA_KVQ_ERR_ARGS;
        }
        size_t num_q8 = n / KIRA_KVQ_Q8_0_BLOCK_SIZE;
        kira_kvq_q8_0_block_t tmp[KIRA_KVQ_BLOCK_MAX_ELEMS / KIRA_KVQ_Q8_0_BLOCK_SIZE];
        size_t bytes = num_q8 * sizeof(kira_kvq_q8_0_block_t);
        if (num_q8 > (sizeof(tmp) / sizeof(tmp[0])) ||
            bytes > sizeof(blk->data) ||
            bytes > sizeof(tmp)) {
            return KIRA_KVQ_ERR_ARGS;
        }
        memcpy(tmp, blk->data, bytes);
        rc = kira_kvq_dequantize_q8_0(tmp, n, dst);
    } else {
        return KIRA_KVQ_ERR_ARGS;
    }

    if (rc == KIRA_KVQ_OK && out_n != NULL) {
        *out_n = (size_t)blk->elem_count;
    }
    return rc;
}
