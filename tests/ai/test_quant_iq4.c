#include "kira_quant_iq4.h"

#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        if (cond) {                                                       \
            g_pass++;                                                     \
        } else {                                                          \
            g_fail++;                                                     \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        }                                                                 \
    } while (0)

static void test_struct_layout_and_constants(void) {
    _Static_assert(sizeof(kira_iq4_nl_block_t) == 18U,
                   "kira_iq4_nl_block_t must be 18 bytes");
    _Static_assert(sizeof(kira_mxfp4_block_t) == 17U,
                   "MXFP4 block must be 17B");
    CHECK(KIRA_IQ4_NL_BLOCK_SIZE == 32U, "KIRA_IQ4_NL_BLOCK_SIZE == 32U");
    CHECK(sizeof(kira_iq4_nl_block_t) == 18U, "sizeof(kira_iq4_nl_block_t) == 18U");
    CHECK(sizeof(kira_mxfp4_block_t) == 17U, "sizeof(kira_mxfp4_block_t) == 17U");

    bool has_avx2 = kira_iq4_has_avx2();
    printf("[info] kira_iq4_has_avx2() = %s\n", has_avx2 ? "true" : "false");
    CHECK(has_avx2 == true || has_avx2 == false, "kira_iq4_has_avx2() returns valid bool");
}

static void test_nan_inf_scale_sanitization(void) {
    int8_t acts[KIRA_IQ4_NL_BLOCK_SIZE];
    for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
        acts[i] = (int8_t)((int)(i * 7u) - 100);
    }

    /* Test NaN (0x7E00), +Inf (0x7C00), -Inf (0xFC00), and signaling NaN (0x7D01) */
    const uint16_t nonfinite_fp16[4] = { 0x7E00u, 0x7C00u, 0xFC00u, 0x7D01u };
    for (size_t k = 0u; k < 4u; k++) {
        kira_iq4_nl_block_t blk;
        blk.d = nonfinite_fp16[k];
        for (size_t j = 0u; j < 16u; j++) {
            blk.qs[j] = (uint8_t)(((15u - j) << 4) | (j & 0x0Fu));
        }

        float out[KIRA_IQ4_NL_BLOCK_SIZE];
        for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
            out[i] = -999.0f;
        }
        kira_iq4_nl_dequant_block(&blk, out);

        bool all_zero_finite = true;
        for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
            if (!isfinite(out[i]) || isnan(out[i]) || out[i] != 0.0f) {
                all_zero_finite = false;
                break;
            }
        }
        CHECK(all_zero_finite, "dequant sanitizes non-finite fp16 scale to 0.0f");

        float dot = kira_iq4_nl_dot_q8(&blk, acts, 0.5f, 1u);
        CHECK(isfinite(dot) && !isnan(dot) && dot == 0.0f,
              "dot_q8 sanitizes non-finite fp16 block scale to 0.0f");
    }

    /* Mixed blocks: valid + NaN + Inf + valid -> NaN/Inf blocks contribute 0.0f */
    kira_iq4_nl_block_t mixed[4];
    int8_t mixed_acts[4u * KIRA_IQ4_NL_BLOCK_SIZE];
    for (size_t i = 0u; i < 4u * KIRA_IQ4_NL_BLOCK_SIZE; i++) {
        mixed_acts[i] = (int8_t)(((int)(i * 11u) % 200) - 100);
    }

    mixed[0].d = kira_q4k_fp32_to_fp16(0.5f);
    mixed[1].d = 0x7E00u; /* NaN */
    mixed[2].d = 0x7C00u; /* +Inf */
    mixed[3].d = kira_q4k_fp32_to_fp16(-0.25f);
    for (size_t b = 0u; b < 4u; b++) {
        for (size_t j = 0u; j < 16u; j++) {
            mixed[b].qs[j] = (uint8_t)((((j + b * 3u) & 0x0Fu) << 4) | ((j + b) & 0x0Fu));
        }
    }

    float dot_mixed = kira_iq4_nl_dot_q8(mixed, mixed_acts, 0.1f, 4u);
    float dot_b0 = kira_iq4_nl_dot_q8(&mixed[0], mixed_acts, 0.1f, 1u);
    float dot_b3 = kira_iq4_nl_dot_q8(&mixed[3], mixed_acts + 3u * KIRA_IQ4_NL_BLOCK_SIZE, 0.1f, 1u);
    CHECK(isfinite(dot_mixed) && !isnan(dot_mixed), "mixed NaN/Inf dot is finite");
    CHECK(fabsf(dot_mixed - (dot_b0 + dot_b3)) < 1e-4f,
          "mixed NaN/Inf blocks contribute 0.0f while valid blocks accumulate");

    /* Non-finite act_scale */
    CHECK(kira_iq4_nl_dot_q8(&mixed[0], mixed_acts, NAN, 1u) == 0.0f,
          "dot_q8 with NaN act_scale returns 0.0f");
    CHECK(kira_iq4_nl_dot_q8(&mixed[0], mixed_acts, INFINITY, 1u) == 0.0f,
          "dot_q8 with +Inf act_scale returns 0.0f");
    CHECK(kira_iq4_nl_dot_q8(&mixed[0], mixed_acts, -INFINITY, 1u) == 0.0f,
          "dot_q8 with -Inf act_scale returns 0.0f");
}

static void test_unaligned_load_and_dequant_dot_accuracy(void) {
    /* Place an unaligned kira_iq4_nl_block_t inside a byte buffer at offset +1 */
    uint8_t raw_buf[1u + sizeof(kira_iq4_nl_block_t) + 1u];
    memset(raw_buf, 0xAA, sizeof(raw_buf));

    kira_iq4_nl_block_t aligned_blk;
    aligned_blk.d = kira_q4k_fp32_to_fp16(0.375f);
    for (size_t j = 0u; j < 16u; j++) {
        aligned_blk.qs[j] = (uint8_t)(((15u - j) << 4) | (j & 0x0Fu));
    }
    memcpy(raw_buf + 1u, &aligned_blk, sizeof(aligned_blk));

    const kira_iq4_nl_block_t *unaligned_ptr = (const kira_iq4_nl_block_t *)(raw_buf + 1u);
    float out_unaligned[KIRA_IQ4_NL_BLOCK_SIZE];
    float out_aligned[KIRA_IQ4_NL_BLOCK_SIZE];
    kira_iq4_nl_dequant_block(unaligned_ptr, out_unaligned);
    kira_iq4_nl_dequant_block(&aligned_blk, out_aligned);

    bool unaligned_ok = true;
    for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
        if (out_unaligned[i] != out_aligned[i]) {
            unaligned_ok = false;
            break;
        }
    }
    CHECK(unaligned_ok, "unaligned kira_iq4_nl_block_t dequant matches aligned");

    /* Multi-block accuracy vs scalar fp32 reference */
    const size_t n_blocks = 16u;
    kira_iq4_nl_block_t blocks[16];
    int8_t q8_acts[16u * KIRA_IQ4_NL_BLOCK_SIZE];

    uint32_t rng = 0x12345678u;
    for (size_t b = 0u; b < n_blocks; b++) {
        float sc = ((float)((int)(b % 9u) - 4)) * 0.125f + 0.0625f;
        blocks[b].d = kira_q4k_fp32_to_fp16(sc);
        for (size_t j = 0u; j < 16u; j++) {
            rng = rng * 1664525u + 1013904223u;
            blocks[b].qs[j] = (uint8_t)((rng >> 24) & 0xFFu);
        }
    }
    for (size_t i = 0u; i < n_blocks * KIRA_IQ4_NL_BLOCK_SIZE; i++) {
        rng = rng * 1664525u + 1013904223u;
        q8_acts[i] = (int8_t)((int)((rng >> 24) & 0xFFu) - 128);
    }

    const float act_scale = 0.03125f;
    double ref_dot = 0.0;
    for (size_t b = 0u; b < n_blocks; b++) {
        float deq[KIRA_IQ4_NL_BLOCK_SIZE];
        kira_iq4_nl_dequant_block(&blocks[b], deq);
        for (size_t i = 0u; i < KIRA_IQ4_NL_BLOCK_SIZE; i++) {
            ref_dot += (double)deq[i] * ((double)act_scale * (double)q8_acts[b * KIRA_IQ4_NL_BLOCK_SIZE + i]);
        }
    }

    float got_dot = kira_iq4_nl_dot_q8(blocks, q8_acts, act_scale, n_blocks);
    float abs_err = fabsf(got_dot - (float)ref_dot);
    float tol = 1e-3f + 1e-5f * fabsf((float)ref_dot);
    CHECK(isfinite(got_dot) && abs_err <= tol,
          "16-block IQ4_NL x Q8 dot matches scalar dequantized reference");

    /* NULL / zero-block edge cases */
    CHECK(kira_iq4_nl_dot_q8(NULL, q8_acts, act_scale, n_blocks) == 0.0f,
          "dot_q8 NULL blocks returns 0.0f");
    CHECK(kira_iq4_nl_dot_q8(blocks, NULL, act_scale, n_blocks) == 0.0f,
          "dot_q8 NULL acts returns 0.0f");
    CHECK(kira_iq4_nl_dot_q8(blocks, q8_acts, act_scale, 0u) == 0.0f,
          "dot_q8 zero blocks returns 0.0f");
}

static void test_mxfp4_valid_dot_and_dispatch(void) {
    static const float ref_lut[16] = {
         0.0f,  0.5f,  1.0f,  1.5f,  2.0f,  3.0f,  4.0f,  6.0f,
        -0.0f, -0.5f, -1.0f, -1.5f, -2.0f, -3.0f, -4.0f, -6.0f
    };

    const size_t n_blocks = 4U;
    const size_t n_elems = n_blocks * 32U;
    kira_mxfp4_block_t blocks[4];
    int8_t acts[4U * 32U];

    const uint8_t exps[4] = { 125U, 127U, 128U, 126U }; /* 0.25, 1.0, 2.0, 0.5 */
    uint32_t rng = 0xCAFEBABEu;
    for (size_t b = 0U; b < n_blocks; b++) {
        blocks[b].e8m0 = exps[b];
        for (size_t j = 0U; j < 16U; j++) {
            rng = rng * 1664525U + 1013904223U;
            blocks[b].qs[j] = (uint8_t)((rng >> 24) & 0xFFU);
        }
    }
    for (size_t i = 0U; i < n_elems; i++) {
        rng = rng * 1664525U + 1013904223U;
        acts[i] = (int8_t)((int)((rng >> 24) & 0xFFU) - 128);
    }

    const float act_scale = 0.0625f;
    double ref_dot = 0.0;
    for (size_t b = 0U; b < n_blocks; b++) {
        const float sc = ldexpf(1.0f, (int)blocks[b].e8m0 - 127);
        for (size_t j = 0U; j < 16U; j++) {
            const uint8_t byte = blocks[b].qs[j];
            ref_dot += (double)sc * (double)ref_lut[byte & 0x0FU] *
                       ((double)acts[b * 32U + j] * (double)act_scale);
            ref_dot += (double)sc * (double)ref_lut[byte >> 4] *
                       ((double)acts[b * 32U + j + 16U] * (double)act_scale);
        }
    }

    float got_dot = -1234.0f;
    int rc = kira_quant_mxfp4_dot_row(blocks, acts, act_scale, n_elems, &got_dot);
    CHECK(rc == 0, "kira_quant_mxfp4_dot_row valid call returns 0");
    CHECK(isfinite(got_dot) && fabsf(got_dot - (float)ref_dot) <= 1e-4f,
          "kira_quant_mxfp4_dot_row matches exact scalar E8M0*E2M1 reference");

    /* Dispatch for MXFP4 */
    float disp_mxfp4 = 0.0f;
    rc = kira_quant_dot_row_dispatch(KIRA_QUANT_FMT_MXFP4, blocks, acts, act_scale, n_elems, &disp_mxfp4);
    CHECK(rc == 0 && fabsf(disp_mxfp4 - got_dot) <= 1e-6f,
          "kira_quant_dot_row_dispatch(MXFP4) matches kira_quant_mxfp4_dot_row");

    /* Dispatch for IQ4_XS */
    kira_iq4_nl_block_t iq4_blk;
    iq4_blk.d = kira_q4k_fp32_to_fp16(0.5f);
    for (size_t j = 0U; j < 16U; j++) {
        iq4_blk.qs[j] = (uint8_t)(((15U - j) << 4) | (j & 0x0FU));
    }
    float disp_iq4 = 0.0f;
    float direct_iq4 = kira_iq4_nl_dot_q8(&iq4_blk, acts, act_scale, 1U);
    rc = kira_quant_dot_row_dispatch(KIRA_QUANT_FMT_IQ4_XS, &iq4_blk, acts, act_scale, 32U, &disp_iq4);
    CHECK(rc == 0 && fabsf(disp_iq4 - direct_iq4) <= 1e-6f,
          "kira_quant_dot_row_dispatch(IQ4_XS) matches kira_iq4_nl_dot_q8");

    /* Invalid dispatch format */
    rc = kira_quant_dot_row_dispatch((kira_quant_fmt_t)42, blocks, acts, act_scale, n_elems, &disp_mxfp4);
    CHECK(rc == -EINVAL && disp_mxfp4 == 0.0f,
          "kira_quant_dot_row_dispatch rejects unknown format with -EINVAL");
}

static void test_mxfp4_fail_closed_validation(void) {
    kira_mxfp4_block_t blocks[2];
    int8_t acts[64];
    memset(blocks, 0, sizeof(blocks));
    memset(acts, 1, sizeof(acts));
    blocks[0].e8m0 = 127U;
    blocks[1].e8m0 = 127U;
    blocks[0].qs[0] = 0x22U;
    blocks[1].qs[0] = 0x33U;

    float out = 99.0f;

    /* e8m0 == 0xFF (NaN scale) rejection in first and second block */
    blocks[0].e8m0 = 0xFFU;
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 64U, &out) == -EINVAL && out == 0.0f,
          "MXFP4 rejects e8m0 == 0xFF in block 0 with -EINVAL");
    blocks[0].e8m0 = 127U;
    blocks[1].e8m0 = 0xFFU;
    out = 99.0f;
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 64U, &out) == -EINVAL && out == 0.0f,
          "MXFP4 rejects e8m0 == 0xFF in block 1 with -EINVAL");
    blocks[1].e8m0 = 127U;

    /* n_elems % 32 != 0 and n_elems == 0 rejection */
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 0U, &out) == -EINVAL,
          "MXFP4 rejects n_elems == 0 with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 1U, &out) == -EINVAL,
          "MXFP4 rejects n_elems == 1 with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 33U, &out) == -EINVAL,
          "MXFP4 rejects n_elems == 33 with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 63U, &out) == -EINVAL,
          "MXFP4 rejects n_elems == 63 with -EINVAL");

    /* NAN / +INFINITY / -INFINITY act_scale rejection */
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, NAN, 64U, &out) == -EINVAL,
          "MXFP4 rejects NAN act_scale with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, INFINITY, 64U, &out) == -EINVAL,
          "MXFP4 rejects +INFINITY act_scale with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, -INFINITY, 64U, &out) == -EINVAL,
          "MXFP4 rejects -INFINITY act_scale with -EINVAL");

    /* NULL pointer rejections */
    CHECK(kira_quant_mxfp4_dot_row(NULL, acts, 1.0f, 64U, &out) == -EINVAL,
          "MXFP4 rejects NULL blocks with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, NULL, 1.0f, 64U, &out) == -EINVAL,
          "MXFP4 rejects NULL act_q8 with -EINVAL");
    CHECK(kira_quant_mxfp4_dot_row(blocks, acts, 1.0f, 64U, NULL) == -EINVAL,
          "MXFP4 rejects NULL out_dot with -EINVAL");
}

static void test_selftest(void) {
    CHECK(kira_quant_iq4_selftest() == 0, "kira_quant_iq4_selftest() == 0");
    CHECK(kira_quant_mxfp4_w29_selftest() == 0, "kira_quant_mxfp4_w29_selftest() == 0");
}

int main(void) {
    test_struct_layout_and_constants();
    test_nan_inf_scale_sanitization();
    test_unaligned_load_and_dequant_dot_accuracy();
    test_mxfp4_valid_dot_and_dispatch();
    test_mxfp4_fail_closed_validation();
    test_selftest();

    printf("test_quant_iq4: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
