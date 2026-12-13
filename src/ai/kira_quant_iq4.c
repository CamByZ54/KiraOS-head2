#include "kira_quant_iq4.h"

#include <errno.h>
#include <math.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#endif

/* Standard GGML IQ4_NL 16-entry non-linear quantization table */
const int8_t KIRA_IQ4_NL_LUT[16] = {
    -127, -104, -83, -65, -49, -35, -22, -10,
       1,   13,  25,  38,  53,  69,  89, 113
};

/* OCP MXFP4 E2M1 16-entry nibble lookup table */
static const float KIRA_MXFP4_E2M1_LUT[16] = {
     0.0f,  0.5f,  1.0f,  1.5f,  2.0f,  3.0f,  4.0f,  6.0f,
    -0.0f, -0.5f, -1.0f, -1.5f, -2.0f, -3.0f, -4.0f, -6.0f
};

static inline float kira_iq4_load_sanitized_scale(const kira_iq4_nl_block_t *blk) {
    uint16_t d_bits = 0u;
    memcpy(&d_bits, &blk->d, sizeof(d_bits));
    float scale = kira_q4k_fp16_to_fp32(d_bits);
    if (!isfinite(scale)) {
        return 0.0f;
    }
    return scale;
}

bool kira_iq4_has_avx2(void) {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned int max_leaf = __get_cpuid_max(0u, NULL);
    if (max_leaf < 7u) {
        return false;
    }

    unsigned int eax = 0u, ebx = 0u, ecx = 0u, edx = 0u;
    __cpuid_count(1u, 0u, eax, ebx, ecx, edx);

    /* Require both OSXSAVE (bit 27) and AVX (bit 28) */
    const unsigned int osxsave_avx_mask = (1u << 27) | (1u << 28);
    if ((ecx & osxsave_avx_mask) != osxsave_avx_mask) {
        return false;
    }

    /* Read XCR0 via XGETBV (0F 01 D0) and verify XCR0[2:1] == 0b11 (XMM + YMM) */
    uint32_t xcr0_lo = 0u;
    uint32_t xcr0_hi = 0u;
    __asm__ __volatile__(
        ".byte 0x0f, 0x01, 0xd0"
        : "=a"(xcr0_lo), "=d"(xcr0_hi)
        : "c"(0u)
    );
    (void)xcr0_hi;
    if ((xcr0_lo & 0x06u) != 0x06u) {
        return false;
    }

    /* Leaf 7, subleaf 0: AVX2 is EBX bit 5 */
    __cpuid_count(7u, 0u, eax, ebx, ecx, edx);
    return (ebx & (1u << 5)) != 0u;
#else
    return false;
#endif
}

void kira_iq4_nl_dequant_block(const kira_iq4_nl_block_t *blk, float out[32]) {
    if (blk == NULL || out == NULL) {
        return;
    }

    float scale = kira_iq4_load_sanitized_scale(blk);
    if (scale == 0.0f) {
        for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
            out[i] = 0.0f;
        }
        return;
    }

    for (size_t j = 0u; j < 16u; j++) {
        uint8_t byte = blk->qs[j];
        out[j]       = scale * (float)KIRA_IQ4_NL_LUT[byte & 0x0Fu];
        out[j + 16u] = scale * (float)KIRA_IQ4_NL_LUT[byte >> 4];
    }
}

float kira_iq4_nl_dot_q8(const kira_iq4_nl_block_t *blocks,
                         const int8_t *q8_acts,
                         float act_scale,
                         size_t n_blocks) {
    if (blocks == NULL || q8_acts == NULL || n_blocks == 0u) {
        return 0.0f;
    }
    if (!isfinite(act_scale) || act_scale == 0.0f) {
        return 0.0f;
    }

    double acc = 0.0;
    const double d_act = (double)act_scale;

    for (size_t b = 0u; b < n_blocks; b++) {
        float blk_scale = kira_iq4_load_sanitized_scale(&blocks[b]);
        if (blk_scale == 0.0f) {
            continue;
        }

        const uint8_t *qs = blocks[b].qs;
        const int8_t  *a0 = q8_acts + b * KIRA_IQ4_NL_BLOCK_SIZE;
        const int8_t  *a1 = a0 + 16u;

        int32_t isum = 0;
        for (size_t j = 0u; j < 16u; j++) {
            uint8_t byte = qs[j];
            int32_t w0 = (int32_t)KIRA_IQ4_NL_LUT[byte & 0x0Fu];
            int32_t w1 = (int32_t)KIRA_IQ4_NL_LUT[byte >> 4];
            isum += w0 * (int32_t)a0[j] + w1 * (int32_t)a1[j];
        }

        double term = (double)blk_scale * d_act * (double)isum;
        if (isfinite(term)) {
            acc += term;
        }
    }

    float result = (float)acc;
    return isfinite(result) ? result : 0.0f;
}

int kira_quant_iq4_selftest(void) {
    /* 1. Exercise runtime AVX2 detection cleanly */
    (void)kira_iq4_has_avx2();

    /* 2. NaN (0x7E00) and Inf (0x7C00 / 0xFC00) scale sanitization */
    const uint16_t bad_scales[3] = { 0x7E00u, 0x7C00u, 0xFC00u };
    int8_t acts[KIRA_IQ4_NL_BLOCK_SIZE];
    for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
        acts[i] = (int8_t)((int)i - 16);
    }

    for (size_t s = 0u; s < 3u; s++) {
        kira_iq4_nl_block_t blk;
        blk.d = bad_scales[s];
        for (size_t j = 0u; j < 16u; j++) {
            blk.qs[j] = (uint8_t)(((15u - j) << 4) | (j & 0x0Fu));
        }

        float out[KIRA_IQ4_NL_BLOCK_SIZE];
        kira_iq4_nl_dequant_block(&blk, out);
        for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
            if (!isfinite(out[i]) || out[i] != 0.0f) {
                return -1;
            }
        }

        float dot = kira_iq4_nl_dot_q8(&blk, acts, 0.25f, 1u);
        if (!isfinite(dot) || dot != 0.0f) {
            return -2;
        }
    }

    /* 3. Non-finite act_scale sanitization */
    kira_iq4_nl_block_t valid_blk;
    valid_blk.d = 0x3C00u; /* 1.0f in IEEE 754 binary16 */
    for (size_t j = 0u; j < 16u; j++) {
        valid_blk.qs[j] = (uint8_t)(((15u - j) << 4) | (j & 0x0Fu));
    }

    float nan_f = NAN;
    float inf_f = INFINITY;
    if (kira_iq4_nl_dot_q8(&valid_blk, acts, nan_f, 1u) != 0.0f) {
        return -3;
    }
    if (kira_iq4_nl_dot_q8(&valid_blk, acts, inf_f, 1u) != 0.0f) {
        return -4;
    }

    /* 4. Exact dequantization & dot-product accuracy vs scalar reference */
    float deq[KIRA_IQ4_NL_BLOCK_SIZE];
    kira_iq4_nl_dequant_block(&valid_blk, deq);

    double ref_dot = 0.0;
    const float act_scale = 0.125f;
    for (size_t j = 0u; j < 16u; j++) {
        float exp_lo = (float)KIRA_IQ4_NL_LUT[j];
        float exp_hi = (float)KIRA_IQ4_NL_LUT[15u - j];
        if (fabsf(deq[j] - exp_lo) > 1e-6f || fabsf(deq[j + 16u] - exp_hi) > 1e-6f) {
            return -5;
        }
        ref_dot += (double)deq[j] * (double)(act_scale * (float)acts[j]);
        ref_dot += (double)deq[j + 16u] * (double)(act_scale * (float)acts[j + 16u]);
    }

    float got_dot = kira_iq4_nl_dot_q8(&valid_blk, acts, act_scale, 1u);
    if (!isfinite(got_dot) || fabsf(got_dot - (float)ref_dot) > 1e-4f) {
        return -6;
    }

    return 0;
}

int kira_quant_mxfp4_dot_row(const kira_mxfp4_block_t *blocks,
                             const int8_t *act_q8,
                             float act_scale,
                             size_t n_elems,
                             float *out_dot) {
    if (out_dot != NULL) {
        *out_dot = 0.0f;
    }
    if (blocks == NULL || act_q8 == NULL || out_dot == NULL ||
        n_elems == 0U || (n_elems % 32U) != 0U || !isfinite(act_scale)) {
        return -EINVAL;
    }

    const size_t n_blocks = n_elems / 32U;
    double acc = 0.0;
    const double d_act = (double)act_scale;

    for (size_t b = 0U; b < n_blocks; b++) {
        const uint8_t e8m0 = blocks[b].e8m0;
        if (e8m0 == 0xFFU) {
            *out_dot = 0.0f;
            return -EINVAL;
        }

        const float blk_scale = ldexpf(1.0f, (int)e8m0 - 127);
        const uint8_t *qs = blocks[b].qs;
        const int8_t  *a0 = act_q8 + b * 32U;
        const int8_t  *a1 = a0 + 16U;

        double bsum = 0.0;
        for (size_t j = 0U; j < 16U; j++) {
            const uint8_t byte = qs[j];
            const float w0 = KIRA_MXFP4_E2M1_LUT[byte & 0x0FU];
            const float w1 = KIRA_MXFP4_E2M1_LUT[byte >> 4];
            bsum += (double)w0 * (double)a0[j] + (double)w1 * (double)a1[j];
        }

        acc += (double)blk_scale * d_act * bsum;
    }

    const float result = (float)acc;
    if (!isfinite(result)) {
        *out_dot = 0.0f;
        return -ERANGE;
    }

    *out_dot = result;
    return 0;
}

int kira_quant_dot_row_dispatch(kira_quant_fmt_t fmt,
                                const void *weights,
                                const int8_t *act_q8,
                                float act_scale,
                                size_t n_elems,
                                float *out_dot) {
    if (out_dot != NULL) {
        *out_dot = 0.0f;
    }
    if (weights == NULL || act_q8 == NULL || out_dot == NULL ||
        n_elems == 0U || (n_elems % 32U) != 0U || !isfinite(act_scale)) {
        return -EINVAL;
    }

    switch (fmt) {
        case KIRA_QUANT_FMT_IQ4_XS:
            *out_dot = kira_iq4_nl_dot_q8((const kira_iq4_nl_block_t *)weights,
                                          act_q8,
                                          act_scale,
                                          n_elems / 32U);
            return 0;
        case KIRA_QUANT_FMT_MXFP4:
            return kira_quant_mxfp4_dot_row((const kira_mxfp4_block_t *)weights,
                                            act_q8,
                                            act_scale,
                                            n_elems,
                                            out_dot);
        default:
            return -EINVAL;
    }
}

int kira_quant_mxfp4_w29_selftest(void) {
    kira_mxfp4_block_t blocks[2];
    int8_t acts[64];
    float dot = 0.0f;

    /* Block 0: e8m0 = 127 (scale 1.0f), Block 1: e8m0 = 128 (scale 2.0f) */
    blocks[0].e8m0 = 127U;
    blocks[1].e8m0 = 128U;
    for (size_t j = 0U; j < 16U; j++) {
        blocks[0].qs[j] = (uint8_t)(((15U - j) << 4) | (j & 0x0FU));
        blocks[1].qs[j] = (uint8_t)(((j & 0x0FU) << 4) | ((15U - j) & 0x0FU));
    }
    for (size_t i = 0U; i < 64U; i++) {
        acts[i] = (int8_t)((int)i - 32);
    }

    const float act_scale = 0.25f;
    double ref = 0.0;
    for (size_t b = 0U; b < 2U; b++) {
        const float sc = ldexpf(1.0f, (int)blocks[b].e8m0 - 127);
        for (size_t j = 0U; j < 16U; j++) {
            const uint8_t byte = blocks[b].qs[j];
            const float w0 = KIRA_MXFP4_E2M1_LUT[byte & 0x0FU];
            const float w1 = KIRA_MXFP4_E2M1_LUT[byte >> 4];
            ref += (double)sc * (double)w0 * ((double)acts[b * 32U + j] * (double)act_scale);
            ref += (double)sc * (double)w1 * ((double)acts[b * 32U + j + 16U] * (double)act_scale);
        }
    }

    if (kira_quant_mxfp4_dot_row(blocks, acts, act_scale, 64U, &dot) != 0) {
        return -1;
    }
    if (!isfinite(dot) || fabsf(dot - (float)ref) > 1e-4f) {
        return -2;
    }

    /* Dispatch MXFP4 must match direct call */
    float disp_dot = 0.0f;
    if (kira_quant_dot_row_dispatch(KIRA_QUANT_FMT_MXFP4, blocks, acts, act_scale, 64U, &disp_dot) != 0) {
        return -3;
    }
    if (fabsf(disp_dot - dot) > 1e-6f) {
        return -4;
    }

    /* Fail-closed: e8m0 == 0xFF (NaN scale) */
    blocks[1].e8m0 = 0xFFU;
    if (kira_quant_mxfp4_dot_row(blocks, acts, act_scale, 64U, &dot) != -EINVAL) {
        return -5;
    }
    blocks[1].e8m0 = 128U;

    /* Fail-closed: n_elems not a multiple of 32 or zero */
    if (kira_quant_mxfp4_dot_row(blocks, acts, act_scale, 31U, &dot) != -EINVAL) {
        return -6;
    }
    if (kira_quant_mxfp4_dot_row(blocks, acts, act_scale, 0U, &dot) != -EINVAL) {
        return -7;
    }

    /* Fail-closed: non-finite act_scale */
    if (kira_quant_mxfp4_dot_row(blocks, acts, NAN, 64U, &dot) != -EINVAL) {
        return -8;
    }
    if (kira_quant_mxfp4_dot_row(blocks, acts, INFINITY, 64U, &dot) != -EINVAL) {
        return -9;
    }

    /* Fail-closed: invalid dispatch format */
    if (kira_quant_dot_row_dispatch((kira_quant_fmt_t)99, blocks, acts, act_scale, 64U, &dot) != -EINVAL) {
        return -10;
    }

    return 0;
}
