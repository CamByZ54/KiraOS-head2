#include "kira_w45_mxfp4_kernels.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(float) == 4u, "Kira-MXFP4Kernels requires IEEE-754 binary32 float");
_Static_assert(sizeof(double) == 8u, "Kira-MXFP4Kernels requires IEEE-754 binary64 double");

/* Exact OCP E2M1 3-bit magnitude LUT (sign bit applied separately or via 16-entry LUT). */
static const float k_e2m1_mag_lut[8] = {
    0.0f, 0.5f, 1.0f, 1.5f, 2.0f, 3.0f, 4.0f, 6.0f
};

/* Full 4-bit E2M1 signed LUT: bit 3 = sign, bits 2..0 = magnitude index. */
static const float k_e2m1_lut[16] = {
     0.0f,  0.5f,  1.0f,  1.5f,  2.0f,  3.0f,  4.0f,  6.0f,
    -0.0f, -0.5f, -1.0f, -1.5f, -2.0f, -3.0f, -4.0f, -6.0f
};

static bool kira_f32_is_finite(float x) {
    uint32_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7F800000u) != 0x7F800000u;
}

static bool kira_f64_is_finite(double x) {
    uint64_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL;
}

static float kira_f32_abs(float x) {
    uint32_t bits = 0u;
    float out = 0.0f;
    memcpy(&bits, &x, sizeof(bits));
    bits &= 0x7FFFFFFFu;
    memcpy(&out, &bits, sizeof(out));
    return out;
}

/*
 * Convert valid OCP E8M0 (0..254) to IEEE-754 binary32 scale = 2^(e8m0 - 127).
 * Note: e8m0 == 0 represents 2^-127, which is the binary32 subnormal 0x00400000u.
 * Caller must reject e8m0 == 255u (OCP NaN scale) before calling.
 */
static float kira_e8m0_to_f32(uint8_t e8m0) {
    uint32_t bits = (e8m0 == 0u) ? 0x00400000u : ((uint32_t)e8m0 << 23u);
    float scale = 0.0f;
    memcpy(&scale, &bits, sizeof(scale));
    return scale;
}

/*
 * Extract floor(log2(x)) for a strictly positive finite binary32 value x > 0.
 */
static int32_t kira_f32_floor_log2(float x) {
    uint32_t bits = 0u;
    memcpy(&bits, &x, sizeof(bits));
    uint32_t biased_exp = (bits >> 23u) & 0xFFu;
    if (biased_exp != 0u) {
        return (int32_t)biased_exp - 127;
    }
    /* Subnormal: value = frac * 2^-149 */
    uint32_t frac = bits & 0x007FFFFFu;
    int32_t msb = 0;
    while (frac > 1u) {
        frac >>= 1u;
        msb++;
    }
    return -149 + msb;
}

/*
 * Quantize a finite scaled value to 4-bit E2M1 nibble using round-to-nearest-ties-to-even.
 */
static uint8_t kira_encode_e2m1_rnte(double val) {
    uint8_t sign = 0u;
    double mag = val;
    if (val < 0.0) {
        sign = 0x08u;
        mag = -val;
    }

    uint8_t idx = 0u;
    if (mag <= 0.25) {
        idx = 0u; /* 0.0 (even) */
    } else if (mag < 0.75) {
        idx = 1u; /* 0.5 (odd) */
    } else if (mag <= 1.25) {
        idx = 2u; /* 1.0 (even) */
    } else if (mag < 1.75) {
        idx = 3u; /* 1.5 (odd) */
    } else if (mag <= 2.50) {
        idx = 4u; /* 2.0 (even) */
    } else if (mag < 3.50) {
        idx = 5u; /* 3.0 (odd) */
    } else if (mag <= 5.00) {
        idx = 6u; /* 4.0 (even) */
    } else {
        idx = 7u; /* 6.0 (odd, saturate) */
    }

    if (idx == 0u) {
        return 0u;
    }
    return (uint8_t)(sign | idx);
}

int kira_w45_mxfp4_dequant_block32(
    const kira_w45_mxfp4_block32_t *block,
    float out[KIRA_W45_MXFP4_BLOCK_ELEMS]) {
    if (block == NULL || out == NULL) {
        return KIRA_W45_MXFP4_ERR_NULL;
    }
    if (block->e8m0 == KIRA_W45_MXFP4_E8M0_NAN) {
        return KIRA_W45_MXFP4_ERR_NAN_SCALE;
    }

    const float scale = kira_e8m0_to_f32(block->e8m0);
    float tmp[KIRA_W45_MXFP4_BLOCK_ELEMS];

    for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_BYTES; ++i) {
        const uint8_t packed = block->data[i];
        const float v0 = k_e2m1_lut[packed & 0x0Fu] * scale;
        const float v1 = k_e2m1_lut[(packed >> 4u) & 0x0Fu] * scale;
        if (!kira_f32_is_finite(v0) || !kira_f32_is_finite(v1)) {
            return KIRA_W45_MXFP4_ERR_NONFINITE;
        }
        tmp[2u * i] = v0;
        tmp[2u * i + 1u] = v1;
    }

    memcpy(out, tmp, sizeof(tmp));
    return KIRA_W45_MXFP4_OK;
}

int kira_w45_mxfp4_dot_blocks(
    const kira_w45_mxfp4_block32_t *a,
    const kira_w45_mxfp4_block32_t *b,
    size_t n_blocks,
    float *out_dot) {
    if (a == NULL || b == NULL || out_dot == NULL) {
        return KIRA_W45_MXFP4_ERR_NULL;
    }
    if (n_blocks == 0u || n_blocks > KIRA_W45_MXFP4_MAX_BLOCKS) {
        return KIRA_W45_MXFP4_ERR_RANGE;
    }

    double acc = 0.0;
    for (size_t blk = 0u; blk < n_blocks; ++blk) {
        if (a[blk].e8m0 == KIRA_W45_MXFP4_E8M0_NAN ||
            b[blk].e8m0 == KIRA_W45_MXFP4_E8M0_NAN) {
            return KIRA_W45_MXFP4_ERR_NAN_SCALE;
        }

        float block_dot = 0.0f;
        for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_BYTES; ++i) {
            const uint8_t pa = a[blk].data[i];
            const uint8_t pb = b[blk].data[i];
            block_dot += k_e2m1_lut[pa & 0x0Fu] * k_e2m1_lut[pb & 0x0Fu];
            block_dot += k_e2m1_lut[(pa >> 4u) & 0x0Fu] * k_e2m1_lut[(pb >> 4u) & 0x0Fu];
        }

        const double scale_a = (double)kira_e8m0_to_f32(a[blk].e8m0);
        const double scale_b = (double)kira_e8m0_to_f32(b[blk].e8m0);
        acc += (double)block_dot * (scale_a * scale_b);
        if (!kira_f64_is_finite(acc)) {
            return KIRA_W45_MXFP4_ERR_NONFINITE;
        }
    }

    const float res = (float)acc;
    if (!kira_f32_is_finite(res)) {
        return KIRA_W45_MXFP4_ERR_NONFINITE;
    }

    *out_dot = res;
    return KIRA_W45_MXFP4_OK;
}

int kira_w45_mxfp4_dot_f32(
    const kira_w45_mxfp4_block32_t *blocks,
    const float *rhs_f32,
    size_t n_blocks,
    float *out_dot) {
    if (blocks == NULL || rhs_f32 == NULL || out_dot == NULL) {
        return KIRA_W45_MXFP4_ERR_NULL;
    }
    if (n_blocks == 0u || n_blocks > KIRA_W45_MXFP4_MAX_BLOCKS) {
        return KIRA_W45_MXFP4_ERR_RANGE;
    }

    double acc = 0.0;
    for (size_t blk = 0u; blk < n_blocks; ++blk) {
        if (blocks[blk].e8m0 == KIRA_W45_MXFP4_E8M0_NAN) {
            return KIRA_W45_MXFP4_ERR_NAN_SCALE;
        }

        const float *x = rhs_f32 + (blk * KIRA_W45_MXFP4_BLOCK_ELEMS);
        double block_dot = 0.0;
        for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_BYTES; ++i) {
            const float x0 = x[2u * i];
            const float x1 = x[2u * i + 1u];
            if (!kira_f32_is_finite(x0) || !kira_f32_is_finite(x1)) {
                return KIRA_W45_MXFP4_ERR_NONFINITE;
            }
            const uint8_t p = blocks[blk].data[i];
            block_dot += (double)k_e2m1_lut[p & 0x0Fu] * (double)x0;
            block_dot += (double)k_e2m1_lut[(p >> 4u) & 0x0Fu] * (double)x1;
        }

        const double scale = (double)kira_e8m0_to_f32(blocks[blk].e8m0);
        acc += block_dot * scale;
        if (!kira_f64_is_finite(acc)) {
            return KIRA_W45_MXFP4_ERR_NONFINITE;
        }
    }

    const float res = (float)acc;
    if (!kira_f32_is_finite(res)) {
        return KIRA_W45_MXFP4_ERR_NONFINITE;
    }

    *out_dot = res;
    return KIRA_W45_MXFP4_OK;
}

int kira_w45_mxfp4_quantize_block32(
    const float in[KIRA_W45_MXFP4_BLOCK_ELEMS],
    kira_w45_mxfp4_block32_t *out_block) {
    if (in == NULL || out_block == NULL) {
        return KIRA_W45_MXFP4_ERR_NULL;
    }

    float max_abs = 0.0f;
    for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_ELEMS; ++i) {
        if (!kira_f32_is_finite(in[i])) {
            return KIRA_W45_MXFP4_ERR_NONFINITE;
        }
        const float a = kira_f32_abs(in[i]);
        if (a > max_abs) {
            max_abs = a;
        }
    }

    kira_w45_mxfp4_block32_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    if (max_abs == 0.0f) {
        tmp.e8m0 = 127u; /* 2^0 = 1.0f, all packed nibbles 0x0 */
        *out_block = tmp;
        return KIRA_W45_MXFP4_OK;
    }

    /* OCP MX v1.0 shared exponent: floor(log2(max_abs)) - emax_elem (emax_elem = 2 for E2M1). */
    const int32_t exp_max = kira_f32_floor_log2(max_abs);
    int32_t biased = (exp_max - 2) + 127;
    if (biased < 0) {
        biased = 0;
    } else if (biased > 254) {
        biased = 254;
    }

    tmp.e8m0 = (uint8_t)biased;
    const double scale = (double)kira_e8m0_to_f32(tmp.e8m0);

    for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_BYTES; ++i) {
        const uint8_t lo = kira_encode_e2m1_rnte((double)in[2u * i] / scale);
        const uint8_t hi = kira_encode_e2m1_rnte((double)in[2u * i + 1u] / scale);
        tmp.data[i] = (uint8_t)((lo & 0x0Fu) | ((hi & 0x0Fu) << 4u));
    }

    *out_block = tmp;
    return KIRA_W45_MXFP4_OK;
}

int kira_w45_mxfp4_selftest(void) {
    /* 1. Verify magnitude LUT consistency against signed 16-entry LUT. */
    for (size_t i = 0u; i < 8u; ++i) {
        if (k_e2m1_lut[i] != k_e2m1_mag_lut[i] ||
            k_e2m1_lut[i + 8u] != -k_e2m1_mag_lut[i]) {
            return -101;
        }
    }

    /* 2. Exact round-trip test for all 16 E2M1 values scaled by 2^2 = 4.0f. */
    float src_exact[KIRA_W45_MXFP4_BLOCK_ELEMS];
    float dst_exact[KIRA_W45_MXFP4_BLOCK_ELEMS];
    for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_ELEMS; ++i) {
        const float base = (i < 16u) ? k_e2m1_lut[i] : k_e2m1_lut[31u - i];
        src_exact[i] = base * 4.0f;
    }

    kira_w45_mxfp4_block32_t blk_exact;
    if (kira_w45_mxfp4_quantize_block32(src_exact, &blk_exact) != KIRA_W45_MXFP4_OK) {
        return -102;
    }
    if (blk_exact.e8m0 != 129u) { /* 2^(129-127) = 4.0f */
        return -103;
    }
    if (kira_w45_mxfp4_dequant_block32(&blk_exact, dst_exact) != KIRA_W45_MXFP4_OK) {
        return -104;
    }
    for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_ELEMS; ++i) {
        const float diff = kira_f32_abs(dst_exact[i] - src_exact[i]);
        if (diff > 1e-6f) {
            return -105;
        }
    }

    /* 3. Multi-block fused dot product test (MXFP4 x MXFP4 and MXFP4 x FP32). */
    kira_w45_mxfp4_block32_t a_blocks[2];
    kira_w45_mxfp4_block32_t b_blocks[2];
    float a_f32[2u * KIRA_W45_MXFP4_BLOCK_ELEMS];
    float b_f32[2u * KIRA_W45_MXFP4_BLOCK_ELEMS];

    for (size_t i = 0u; i < KIRA_W45_MXFP4_BLOCK_ELEMS; ++i) {
        a_f32[i] = k_e2m1_lut[i & 0x0Fu] * 0.5f;
        b_f32[i] = k_e2m1_lut[(i + 3u) & 0x0Fu] * 2.0f;
        a_f32[KIRA_W45_MXFP4_BLOCK_ELEMS + i] = k_e2m1_lut[(i + 5u) & 0x0Fu] * 1.0f;
        b_f32[KIRA_W45_MXFP4_BLOCK_ELEMS + i] = k_e2m1_lut[(15u - (i & 0x0Fu))] * 0.25f;
    }

    if (kira_w45_mxfp4_quantize_block32(&a_f32[0], &a_blocks[0]) != KIRA_W45_MXFP4_OK ||
        kira_w45_mxfp4_quantize_block32(&a_f32[32], &a_blocks[1]) != KIRA_W45_MXFP4_OK ||
        kira_w45_mxfp4_quantize_block32(&b_f32[0], &b_blocks[0]) != KIRA_W45_MXFP4_OK ||
        kira_w45_mxfp4_quantize_block32(&b_f32[32], &b_blocks[1]) != KIRA_W45_MXFP4_OK) {
        return -106;
    }

    double ref_dot = 0.0;
    for (size_t i = 0u; i < 2u * KIRA_W45_MXFP4_BLOCK_ELEMS; ++i) {
        ref_dot += (double)a_f32[i] * (double)b_f32[i];
    }

    float fused_dot = 0.0f;
    if (kira_w45_mxfp4_dot_blocks(a_blocks, b_blocks, 2u, &fused_dot) != KIRA_W45_MXFP4_OK) {
        return -107;
    }
    if (kira_f32_abs(fused_dot - (float)ref_dot) > 1e-4f) {
        return -108;
    }

    float fused_f32_dot = 0.0f;
    if (kira_w45_mxfp4_dot_f32(a_blocks, b_f32, 2u, &fused_f32_dot) != KIRA_W45_MXFP4_OK) {
        return -109;
    }
    if (kira_f32_abs(fused_f32_dot - (float)ref_dot) > 1e-4f) {
        return -110;
    }

    /* 4. Fail-closed guards: NULL pointers. */
    if (kira_w45_mxfp4_dequant_block32(NULL, dst_exact) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dequant_block32(&blk_exact, NULL) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_quantize_block32(NULL, &blk_exact) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_quantize_block32(src_exact, NULL) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dot_blocks(NULL, b_blocks, 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dot_blocks(a_blocks, NULL, 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dot_blocks(a_blocks, b_blocks, 1u, NULL) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dot_f32(NULL, b_f32, 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dot_f32(a_blocks, NULL, 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NULL ||
        kira_w45_mxfp4_dot_f32(a_blocks, b_f32, 1u, NULL) != KIRA_W45_MXFP4_ERR_NULL) {
        return -111;
    }

    /* 5. Fail-closed guards: e8m0 == 255u (OCP NaN scale). */
    kira_w45_mxfp4_block32_t nan_blk = blk_exact;
    nan_blk.e8m0 = KIRA_W45_MXFP4_E8M0_NAN;
    if (kira_w45_mxfp4_dequant_block32(&nan_blk, dst_exact) != KIRA_W45_MXFP4_ERR_NAN_SCALE ||
        kira_w45_mxfp4_dot_blocks(&nan_blk, &b_blocks[0], 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NAN_SCALE ||
        kira_w45_mxfp4_dot_blocks(&a_blocks[0], &nan_blk, 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NAN_SCALE ||
        kira_w45_mxfp4_dot_f32(&nan_blk, b_f32, 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_NAN_SCALE) {
        return -112;
    }

    /* 6. Fail-closed guards: n_blocks == 0 || n_blocks > 1024u. */
    if (kira_w45_mxfp4_dot_blocks(a_blocks, b_blocks, 0u, &fused_dot) != KIRA_W45_MXFP4_ERR_RANGE ||
        kira_w45_mxfp4_dot_blocks(a_blocks, b_blocks, KIRA_W45_MXFP4_MAX_BLOCKS + 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_RANGE ||
        kira_w45_mxfp4_dot_f32(a_blocks, b_f32, 0u, &fused_dot) != KIRA_W45_MXFP4_ERR_RANGE ||
        kira_w45_mxfp4_dot_f32(a_blocks, b_f32, KIRA_W45_MXFP4_MAX_BLOCKS + 1u, &fused_dot) != KIRA_W45_MXFP4_ERR_RANGE) {
        return -113;
    }

    /* 7. Fail-closed guards: non-finite input and overflowed non-finite output. */
    uint32_t nan_bits = 0x7FC00000u;
    float nan_val = 0.0f;
    memcpy(&nan_val, &nan_bits, sizeof(nan_val));
    float bad_in[KIRA_W45_MXFP4_BLOCK_ELEMS];
    memset(bad_in, 0, sizeof(bad_in));
    bad_in[7] = nan_val;
    if (kira_w45_mxfp4_quantize_block32(bad_in, &blk_exact) != KIRA_W45_MXFP4_ERR_NONFINITE) {
        return -114;
    }

    kira_w45_mxfp4_block32_t ovf_blk;
    memset(&ovf_blk, 0, sizeof(ovf_blk));
    ovf_blk.e8m0 = 254u;  /* 2^127 */
    ovf_blk.data[0] = 0x77u; /* 6.0f * 2^127 overflows binary32 */
    if (kira_w45_mxfp4_dequant_block32(&ovf_blk, dst_exact) != KIRA_W45_MXFP4_ERR_NONFINITE) {
        return -115;
    }

    return KIRA_W45_MXFP4_OK;
}
