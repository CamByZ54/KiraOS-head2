#include "kira_ssm_mamba.h"

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT_TRUE(cond)                                                    \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__,       \
                    #cond);                                                  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#define ASSERT_NEAR(actual, expected, tol)                                   \
    do {                                                                     \
        float _a = (actual);                                                 \
        float _e = (expected);                                               \
        if (!isfinite(_a) || fabsf(_a - _e) > (tol)) {                       \
            fprintf(stderr, "FAIL at %s:%d: got %.8g, expected %.8g "        \
                            "(tol %.3g)\n",                                  \
                    __FILE__, __LINE__, (double)_a, (double)_e,              \
                    (double)(tol));                                          \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int test_activations(void) {
    /* SiLU exact reference values and extreme stability */
    ASSERT_NEAR(kira_ssm_silu(0.0f), 0.0f, 1e-7f);
    ASSERT_NEAR(kira_ssm_silu(1.0f), 1.0f / (1.0f + expf(-1.0f)), 1e-6f);
    ASSERT_NEAR(kira_ssm_silu(-1.0f), -1.0f / (1.0f + expf(1.0f)), 1e-6f);
    ASSERT_NEAR(kira_ssm_silu(50.0f), 50.0f, 1e-5f);
    ASSERT_NEAR(kira_ssm_silu(-100.0f), 0.0f, 1e-7f);
    ASSERT_NEAR(kira_ssm_silu(-500.0f), 0.0f, 1e-7f);
    ASSERT_TRUE(isnan(kira_ssm_silu(NAN)));

    /* RFC-W16-T4-A: SiLU(-INFINITY) must return 0.0f cleanly (no NaN) */
    float silu_ninf = kira_ssm_silu(-INFINITY);
    ASSERT_TRUE(!isnan(silu_ninf));
    ASSERT_TRUE(isfinite(silu_ninf));
    ASSERT_TRUE(silu_ninf == 0.0f);

    float silu_pinf = kira_ssm_silu(INFINITY);
    ASSERT_TRUE(isinf(silu_pinf) && silu_pinf > 0.0f);

    /* Softplus exact reference values and large-x stability (no +inf/NaN) */
    ASSERT_NEAR(kira_ssm_softplus(0.0f), logf(2.0f), 1e-6f);
    ASSERT_NEAR(kira_ssm_softplus(2.0f), log1pf(expf(2.0f)), 1e-6f);
    ASSERT_NEAR(kira_ssm_softplus(-2.0f), log1pf(expf(-2.0f)), 1e-6f);
    ASSERT_NEAR(kira_ssm_softplus(100.0f), 100.0f, 1e-5f);
    ASSERT_NEAR(kira_ssm_softplus(1000.0f), 1000.0f, 1e-3f);
    ASSERT_NEAR(kira_ssm_softplus(-100.0f), 0.0f, 1e-7f);
    ASSERT_TRUE(isnan(kira_ssm_softplus(NAN)));
    return 0;
}

static int test_conv1d_causal_ring(void) {
    /*
     * Verify O(1) causal depthwise Conv1D ring-state step (d_conv = 4)
     * against a brute-force full-sequence causal convolution across 8 tokens
     * (wrapping the ring buffer twice) for 3 channels.
     */
    const size_t D = 3u;
    const size_t K = 4u;
    const size_t T = 8u;

    const float seq[8][3] = {
        { 1.0f, -0.5f,  0.25f },
        { 0.5f,  1.2f, -0.75f },
        {-0.3f,  0.4f,  1.50f },
        { 2.0f, -1.0f,  0.10f },
        {-1.5f,  0.8f,  0.90f },
        { 0.7f,  0.3f, -1.20f },
        { 1.1f, -0.6f,  0.40f },
        {-0.2f,  1.4f,  0.60f }
    };

    const float weight[3 * 4] = {
        /* ch 0: oldest .. newest */
        0.10f, -0.20f, 0.30f, 0.40f,
        /* ch 1 */
        -0.50f, 0.25f, -0.15f, 0.80f,
        /* ch 2 */
        0.20f, 0.60f, -0.40f, 0.35f
    };
    const float bias[3] = { 0.05f, -0.10f, 0.20f };

    kira_ssm_state_t st;
    ASSERT_TRUE(kira_ssm_state_init(&st, D, 2u, 0u) == KIRA_SSM_OK);
    ASSERT_TRUE(st.d_conv == KIRA_SSM_DEFAULT_D_CONV);

    for (size_t t = 0u; t < T; ++t) {
        float out[3] = {0};
        ASSERT_TRUE(kira_ssm_conv1d_step(&st, seq[t], weight, bias, out) == KIRA_SSM_OK);

        for (size_t d = 0u; d < D; ++d) {
            float ref = bias[d];
            for (size_t k = 0u; k < K; ++k) {
                /* k = 0 is t - (K - 1), k = K - 1 is t */
                int src_t = (int)t - (int)(K - 1u - k);
                float sample = (src_t >= 0) ? seq[src_t][d] : 0.0f;
                ref += weight[d * K + k] * sample;
            }
            ASSERT_NEAR(out[d], kira_ssm_silu(ref), 1e-6f);
        }
    }

    /* Reset should clear history and reproduce token 0 identically */
    ASSERT_TRUE(kira_ssm_state_reset(&st) == KIRA_SSM_OK);
    float out0[3] = {0};
    ASSERT_TRUE(kira_ssm_conv1d_step(&st, seq[0], weight, bias, out0) == KIRA_SSM_OK);
    for (size_t d = 0u; d < D; ++d) {
        float ref = bias[d] + weight[d * K + (K - 1u)] * seq[0][d];
        ASSERT_NEAR(out0[d], kira_ssm_silu(ref), 1e-6f);
    }

    kira_ssm_state_free(&st);
    return 0;
}

static int test_selective_ssm_recurrence(void) {
    /*
     * Verify exact closed-form selective SSM recurrence:
     *   dA = exp(dt[d] * A[d,n])
     *   h[d,n] = dA * h[d,n] + dt[d] * B[n] * x[d]
     *   y[d] = (sum_n(h[d,n] * C[n]) + D[d] * x[d]) * silu(z[d])
     */
    const size_t D = 4u;
    const size_t N = 3u;

    kira_ssm_state_t st;
    ASSERT_TRUE(kira_ssm_state_init(&st, D, N, 4u) == KIRA_SSM_OK);

    float A[4 * 3];
    ASSERT_TRUE(kira_ssm_init_A_s4d(A, D, N) == KIRA_SSM_OK);
    ASSERT_NEAR(A[0], -1.0f, 1e-7f);
    ASSERT_NEAR(A[1], -2.0f, 1e-7f);
    ASSERT_NEAR(A[2], -3.0f, 1e-7f);

    const float D_skip[4] = { 0.5f, 1.0f, -0.25f, 0.75f };
    const float x_seq[3][4] = {
        { 1.0f, -0.5f,  0.8f,  0.2f },
        { 0.3f,  1.2f, -0.4f,  0.9f },
        {-0.7f,  0.4f,  1.1f, -0.6f }
    };
    const float dt_raw_seq[3][4] = {
        { -1.0f, 0.0f, 0.5f, -0.5f },
        {  0.2f,-0.8f, 0.1f,  0.7f },
        { -0.3f, 0.4f,-1.2f,  0.0f }
    };
    const float B_seq[3][3] = {
        { 0.4f, -0.2f,  0.9f },
        {-0.5f,  0.7f,  0.1f },
        { 0.8f,  0.3f, -0.6f }
    };
    const float C_seq[3][3] = {
        { 0.6f,  0.5f, -0.3f },
        { 0.2f, -0.4f,  0.8f },
        {-0.7f,  0.9f,  0.2f }
    };
    const float z_seq[3][4] = {
        { 0.5f, -0.3f,  1.2f,  0.0f },
        {-1.0f,  0.8f,  0.2f,  1.5f },
        { 0.9f,  0.1f, -0.7f,  0.4f }
    };

    double ref_h[4][3];
    memset(ref_h, 0, sizeof(ref_h));

    for (size_t t = 0u; t < 3u; ++t) {
        float dt[4] = {0};
        float y[4]  = {0};
        ASSERT_TRUE(kira_ssm_compute_dt(dt_raw_seq[t], NULL, D, dt) == KIRA_SSM_OK);
        ASSERT_TRUE(kira_ssm_step(&st, x_seq[t], dt, A, B_seq[t], C_seq[t],
                                  D_skip, z_seq[t], y) == KIRA_SSM_OK);

        for (size_t d = 0u; d < D; ++d) {
            double y_ref = 0.0;
            for (size_t n = 0u; n < N; ++n) {
                double dA = exp((double)dt[d] * (double)A[d * N + n]);
                ref_h[d][n] = dA * ref_h[d][n] +
                              (double)dt[d] * (double)B_seq[t][n] * (double)x_seq[t][d];
                ASSERT_NEAR(st.ssm_state[d * N + n], (float)ref_h[d][n], 1e-5f);
                y_ref += ref_h[d][n] * (double)C_seq[t][n];
            }
            y_ref += (double)D_skip[d] * (double)x_seq[t][d];
            double gate = (double)z_seq[t][d] / (1.0 + exp(-(double)z_seq[t][d]));
            ASSERT_NEAR(y[d], (float)(y_ref * gate), 1e-5f);
        }
    }
    ASSERT_TRUE(st.step_count == 3u);

    /* Impulse decay check: zero input decays hidden state monotonically */
    float zero_x[4] = {0};
    float ones_dt[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    float y_decay[4] = {0};
    float prev_norm = 0.0f;
    for (size_t i = 0u; i < D * N; ++i) {
        prev_norm += fabsf(st.ssm_state[i]);
    }
    ASSERT_TRUE(kira_ssm_step(&st, zero_x, ones_dt, A, B_seq[0], C_seq[0],
                              D_skip, z_seq[0], y_decay) == KIRA_SSM_OK);
    float next_norm = 0.0f;
    for (size_t i = 0u; i < D * N; ++i) {
        next_norm += fabsf(st.ssm_state[i]);
    }
    ASSERT_TRUE(next_norm < prev_norm);

    kira_ssm_state_free(&st);
    return 0;
}

static int test_fused_block_and_mamba2_ssd(void) {
    /* 1. Fused block step matches manual Conv1D + softplus(dt) + SSM step */
    const size_t D = 4u;
    const size_t N = 2u;

    kira_ssm_state_t st_fused, st_manual;
    ASSERT_TRUE(kira_ssm_state_init(&st_fused, D, N, 4u) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_state_init(&st_manual, D, N, 4u) == KIRA_SSM_OK);

    float conv_w[4 * 4];
    for (size_t i = 0u; i < 16u; ++i) {
        conv_w[i] = 0.1f * (float)((int)(i % 5u) - 2);
    }
    float conv_b[4] = { 0.1f, -0.1f, 0.05f, 0.2f };
    float dt_b[4]   = { -0.5f, -0.2f, 0.1f, -0.3f };
    float A[4 * 2];
    ASSERT_TRUE(kira_ssm_init_A_s4d(A, D, N) == KIRA_SSM_OK);
    float D_skip[4] = { 1.0f, 1.0f, 1.0f, 1.0f };

    kira_ssm_block_params_t params;
    params.conv_weight = conv_w;
    params.conv_bias   = conv_b;
    params.dt_bias     = dt_b;
    params.A           = A;
    params.D           = D_skip;

    const float x_in[4]   = { 0.6f, -0.4f, 1.1f, 0.2f };
    const float dt_raw[4] = { 0.3f, -0.1f, 0.5f, 0.0f };
    const float B[2]      = { 0.5f, -0.7f };
    const float C[2]      = { 0.9f,  0.4f };
    const float z[4]      = { 1.0f,  0.5f, -0.5f, 0.8f };

    float y_fused[4]  = {0};
    float y_manual[4] = {0};
    float scratch[8]  = {0};

    for (int step = 0; step < 5; ++step) {
        ASSERT_TRUE(kira_ssm_block_step(&st_fused, &params, x_in, dt_raw,
                                        B, C, z, y_fused, scratch) == KIRA_SSM_OK);

        float x_conv[4], dt[4];
        ASSERT_TRUE(kira_ssm_conv1d_step(&st_manual, x_in, conv_w, conv_b, x_conv) == KIRA_SSM_OK);
        ASSERT_TRUE(kira_ssm_compute_dt(dt_raw, dt_b, D, dt) == KIRA_SSM_OK);
        ASSERT_TRUE(kira_ssm_step(&st_manual, x_conv, dt, A, B, C, D_skip, z, y_manual) == KIRA_SSM_OK);

        for (size_t d = 0u; d < D; ++d) {
            ASSERT_NEAR(y_fused[d], y_manual[d], 1e-6f);
        }
    }

    kira_ssm_state_free(&st_fused);
    kira_ssm_state_free(&st_manual);

    /* 2. Mamba-2 multi-head SSD step (2 heads, 1 group, headdim=2, d_state=2) */
    kira_ssm_state_t st_ssd;
    ASSERT_TRUE(kira_ssm_state_init(&st_ssd, 4u, 2u, 4u) == KIRA_SSM_OK);

    const float dt_h[2]   = { 0.25f, 0.50f };
    const float A_h[2]    = { -1.5f, -2.0f };
    const float B_grp[2]  = { 0.3f, 0.7f };
    const float C_grp[2]  = { 0.8f, -0.2f };
    const float D_h[2]    = { 1.0f, 0.5f };
    float y_ssd[4]        = {0};

    ASSERT_TRUE(kira_ssm_mamba2_ssd_step(&st_ssd, 2u, 1u, x_in, dt_h, A_h,
                                         B_grp, C_grp, D_h, z, y_ssd) == KIRA_SSM_OK);

    for (size_t h = 0u; h < 2u; ++h) {
        float dt_val = dt_h[h];
        for (size_t p = 0u; p < 2u; ++p) {
            size_t d = h * 2u + p;
            float h0 = dt_val * B_grp[0] * x_in[d];
            float h1 = dt_val * B_grp[1] * x_in[d];
            float expected = (h0 * C_grp[0] + h1 * C_grp[1] + D_h[h] * x_in[d]) *
                             kira_ssm_silu(z[d]);
            ASSERT_NEAR(y_ssd[d], expected, 1e-6f);
        }
    }
    kira_ssm_state_free(&st_ssd);
    return 0;
}

static int test_error_handling(void) {
    kira_ssm_state_t st;
    ASSERT_TRUE(kira_ssm_state_init(NULL, 4u, 2u, 4u) == KIRA_SSM_ERR_ARGS);
    ASSERT_TRUE(kira_ssm_state_init(&st, 0u, 2u, 4u) == KIRA_SSM_ERR_ARGS);
    ASSERT_TRUE(kira_ssm_state_init(&st, 4u, 0u, 4u) == KIRA_SSM_ERR_ARGS);

    /* RFC-W16-T4-A: sizeof(float) allocation/index overflow guards */
    const size_t huge_elems = (SIZE_MAX / sizeof(float)) + 1u;
    ASSERT_TRUE(kira_ssm_state_init(&st, huge_elems, 1u, 1u) == KIRA_SSM_ERR_NOMEM);
    ASSERT_TRUE(kira_ssm_state_init(&st, 1u, huge_elems, 1u) == KIRA_SSM_ERR_NOMEM);
    ASSERT_TRUE(kira_ssm_state_init(&st, 1u, 1u, huge_elems) == KIRA_SSM_ERR_NOMEM);

    ASSERT_TRUE(kira_ssm_state_init(&st, 2u, 2u, 4u) == KIRA_SSM_OK);
    float bad[2] = { NAN, 1.0f };
    float ok[2]  = { 1.0f, 1.0f };
    float w[8]   = {0};
    float A[4]   = { -1.0f, -2.0f, -1.0f, -2.0f };
    float out[2] = {0};

    ASSERT_TRUE(kira_ssm_conv1d_step(&st, bad, w, NULL, out) == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(kira_ssm_step(&st, bad, ok, A, ok, ok, NULL, NULL, out) == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(kira_ssm_mamba2_ssd_step(&st, 3u, 1u, ok, ok, ok, ok, ok, NULL, NULL, out)
                == KIRA_SSM_ERR_ARGS);

    /* RFC-W16-T4-A: d_inner == 0 guard on block_step */
    kira_ssm_state_t zero_st;
    memset(&zero_st, 0, sizeof(zero_st));
    kira_ssm_block_params_t bp = { w, NULL, NULL, A, NULL };
    ASSERT_TRUE(kira_ssm_block_step(&zero_st, &bp, ok, ok, ok, ok, NULL, out, NULL)
                == KIRA_SSM_ERR_ARGS);

    kira_ssm_state_free(&st);
    return 0;
}

static int test_atomic_state_on_error(void) {
    /*
     * RFC-W16-T4-A: Verify that a NaN in any later channel/stage returns
     * KIRA_SSM_ERR_NUMERIC while leaving conv_state, ssm_state, conv_pos,
     * and step_count bit-identical across conv1d_step, ssm_step, block_step,
     * and mamba2_ssd_step.
     */
    const size_t D = 4u;
    const size_t N = 2u;
    const size_t K = 4u;

    kira_ssm_state_t st;
    ASSERT_TRUE(kira_ssm_state_init(&st, D, N, K) == KIRA_SSM_OK);

    float conv_w[4 * 4];
    for (size_t i = 0u; i < 16u; ++i) {
        conv_w[i] = 0.15f * (float)((int)(i % 5u) - 2);
    }
    float conv_b[4] = { 0.1f, -0.2f, 0.3f, -0.1f };
    float dt_b[4]   = { -0.4f, 0.1f, -0.2f, 0.3f };
    float A[4 * 2];
    ASSERT_TRUE(kira_ssm_init_A_s4d(A, D, N) == KIRA_SSM_OK);
    float D_skip[4] = { 0.5f, 1.0f, 0.25f, 0.75f };

    kira_ssm_block_params_t params = { conv_w, conv_b, dt_b, A, D_skip };

    const float x_good[4]   = { 0.6f, -0.4f, 1.1f, 0.2f };
    const float dt_good[4]  = { 0.3f,  0.2f, 0.5f, 0.4f };
    const float B_good[2]   = { 0.5f, -0.7f };
    const float C_good[2]   = { 0.9f,  0.4f };
    const float z_good[4]   = { 1.0f,  0.5f, -0.5f, 0.8f };
    float y_out[4]          = { 0.0f };

    /* Warm up state with 2 valid block steps so buffers have non-zero bits */
    ASSERT_TRUE(kira_ssm_block_step(&st, &params, x_good, dt_good,
                                    B_good, C_good, z_good, y_out, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_block_step(&st, &params, x_good, dt_good,
                                    B_good, C_good, z_good, y_out, NULL) == KIRA_SSM_OK);

    float snap_conv[4 * 4];
    float snap_ssm[4 * 2];
    memcpy(snap_conv, st.conv_state, sizeof(snap_conv));
    memcpy(snap_ssm, st.ssm_state, sizeof(snap_ssm));
    const size_t   snap_pos   = st.conv_pos;
    const uint64_t snap_steps = st.step_count;

    /* 1. conv1d_step with NaN in channel 2 (channels 0..1 are finite) */
    const float x_nan_ch2[4] = { 0.9f, -0.8f, NAN, 0.3f };
    ASSERT_TRUE(kira_ssm_conv1d_step(&st, x_nan_ch2, conv_w, conv_b, y_out)
                == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(memcmp(st.conv_state, snap_conv, sizeof(snap_conv)) == 0);
    ASSERT_TRUE(memcmp(st.ssm_state, snap_ssm, sizeof(snap_ssm)) == 0);
    ASSERT_TRUE(st.conv_pos == snap_pos);
    ASSERT_TRUE(st.step_count == snap_steps);

    /* 2. ssm_step with NaN in channel 2 (channels 0..1 are finite) */
    ASSERT_TRUE(kira_ssm_step(&st, x_nan_ch2, dt_good, A, B_good, C_good,
                              D_skip, z_good, y_out) == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(memcmp(st.conv_state, snap_conv, sizeof(snap_conv)) == 0);
    ASSERT_TRUE(memcmp(st.ssm_state, snap_ssm, sizeof(snap_ssm)) == 0);
    ASSERT_TRUE(st.conv_pos == snap_pos);
    ASSERT_TRUE(st.step_count == snap_steps);

    /* 3. block_step with valid x_in but NaN in dt_raw[3] (conv1d must not commit) */
    const float dt_nan_ch3[4] = { 0.3f, 0.2f, 0.5f, NAN };
    ASSERT_TRUE(kira_ssm_block_step(&st, &params, x_good, dt_nan_ch3,
                                    B_good, C_good, z_good, y_out, NULL)
                == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(memcmp(st.conv_state, snap_conv, sizeof(snap_conv)) == 0);
    ASSERT_TRUE(memcmp(st.ssm_state, snap_ssm, sizeof(snap_ssm)) == 0);
    ASSERT_TRUE(st.conv_pos == snap_pos);
    ASSERT_TRUE(st.step_count == snap_steps);

    /* 4. block_step with valid x_in & dt_raw, but NaN in z[3] (conv1d & ssm must not commit) */
    const float z_nan_ch3[4] = { 1.0f, 0.5f, -0.5f, NAN };
    ASSERT_TRUE(kira_ssm_block_step(&st, &params, x_good, dt_good,
                                    B_good, C_good, z_nan_ch3, y_out, NULL)
                == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(memcmp(st.conv_state, snap_conv, sizeof(snap_conv)) == 0);
    ASSERT_TRUE(memcmp(st.ssm_state, snap_ssm, sizeof(snap_ssm)) == 0);
    ASSERT_TRUE(st.conv_pos == snap_pos);
    ASSERT_TRUE(st.step_count == snap_steps);

    /* 5. mamba2_ssd_step with NaN in channel 3 (head 0 channels 0..1 are finite) */
    const float dt_h[2]   = { 0.25f, 0.50f };
    const float A_h[2]    = { -1.5f, -2.0f };
    const float D_h[2]    = { 1.0f, 0.5f };
    const float x_nan_ch3[4] = { 0.6f, -0.4f, 1.1f, NAN };
    ASSERT_TRUE(kira_ssm_mamba2_ssd_step(&st, 2u, 1u, x_nan_ch3, dt_h, A_h,
                                         B_good, C_good, D_h, z_good, y_out)
                == KIRA_SSM_ERR_NUMERIC);
    ASSERT_TRUE(memcmp(st.conv_state, snap_conv, sizeof(snap_conv)) == 0);
    ASSERT_TRUE(memcmp(st.ssm_state, snap_ssm, sizeof(snap_ssm)) == 0);
    ASSERT_TRUE(st.conv_pos == snap_pos);
    ASSERT_TRUE(st.step_count == snap_steps);

    kira_ssm_state_free(&st);
    return 0;
}

static int test_state_copy_rollback(void) {
    /*
     * RFC-W26-T4 F14a: Verify kira_ssm_state_copy() snapshot -> mutate ->
     * rollback restores bitwise-identical recurrent state without aliasing
     * pointers, and rejects NULL/uninitialized/dimension-mismatched inputs
     * with -EINVAL.
     */
    const size_t D = 4u;
    const size_t N = 3u;
    const size_t K = 4u;

    kira_ssm_state_t live, snap;
    ASSERT_TRUE(kira_ssm_state_init(&live, D, N, K) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_state_init(&snap, D, N, K) == KIRA_SSM_OK);
    ASSERT_TRUE(live.conv_state != snap.conv_state);
    ASSERT_TRUE(live.ssm_state  != snap.ssm_state);

    float conv_w[4 * 4];
    for (size_t i = 0u; i < 16u; ++i) {
        conv_w[i] = 0.125f * (float)((int)(i % 5u) - 2);
    }
    float conv_b[4] = { 0.1f, -0.2f, 0.3f, -0.1f };
    float dt_b[4]   = { -0.4f, 0.1f, -0.2f, 0.3f };
    float A[4 * 3];
    ASSERT_TRUE(kira_ssm_init_A_s4d(A, D, N) == KIRA_SSM_OK);
    float D_skip[4] = { 0.5f, 1.0f, 0.25f, 0.75f };

    kira_ssm_block_params_t params = { conv_w, conv_b, dt_b, A, D_skip };

    const float x1[4]   = { 0.6f, -0.4f, 1.1f, 0.2f };
    const float x2[4]   = {-0.9f,  1.3f,-0.5f, 0.8f };
    const float dt1[4]  = { 0.3f,  0.2f, 0.5f, 0.4f };
    const float B1[3]   = { 0.5f, -0.7f, 0.3f };
    const float C1[3]   = { 0.9f,  0.4f,-0.2f };
    const float z1[4]   = { 1.0f,  0.5f,-0.5f, 0.8f };
    float y_out[4]      = { 0.0f };

    /* Advance live state by 2 tokens so conv_pos, step_count, and buffers are non-zero */
    ASSERT_TRUE(kira_ssm_block_step(&live, &params, x1, dt1, B1, C1, z1, y_out, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_block_step(&live, &params, x2, dt1, B1, C1, z1, y_out, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(live.conv_pos == 2u);
    ASSERT_TRUE(live.step_count == 2u);

    /* Snapshot live -> snap */
    float *const orig_snap_conv = snap.conv_state;
    float *const orig_snap_ssm  = snap.ssm_state;
    ASSERT_TRUE(kira_ssm_state_copy(&snap, &live) == 0);
    ASSERT_TRUE(snap.conv_state == orig_snap_conv);
    ASSERT_TRUE(snap.ssm_state  == orig_snap_ssm);
    ASSERT_TRUE(snap.conv_state != live.conv_state);
    ASSERT_TRUE(snap.ssm_state  != live.ssm_state);
    ASSERT_TRUE(snap.conv_pos   == live.conv_pos);
    ASSERT_TRUE(snap.step_count == live.step_count);
    ASSERT_TRUE(memcmp(snap.conv_state, live.conv_state, D * K * sizeof(float)) == 0);
    ASSERT_TRUE(memcmp(snap.ssm_state,  live.ssm_state,  D * N * sizeof(float)) == 0);

    /* Keep an independent raw-byte reference copy of the snapshot */
    float ref_conv[4 * 4];
    float ref_ssm[4 * 3];
    memcpy(ref_conv, snap.conv_state, sizeof(ref_conv));
    memcpy(ref_ssm,  snap.ssm_state,  sizeof(ref_ssm));
    const size_t   ref_pos   = snap.conv_pos;
    const uint64_t ref_steps = snap.step_count;

    /* Mutate live state with additional speculative steps */
    ASSERT_TRUE(kira_ssm_block_step(&live, &params, x2, dt1, B1, C1, z1, y_out, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_block_step(&live, &params, x1, dt1, B1, C1, z1, y_out, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(live.step_count == 4u);
    ASSERT_TRUE(memcmp(live.conv_state, ref_conv, sizeof(ref_conv)) != 0);
    ASSERT_TRUE(memcmp(live.ssm_state,  ref_ssm,  sizeof(ref_ssm))  != 0);
    /* Snapshot must remain untouched by mutations to live (no aliasing) */
    ASSERT_TRUE(memcmp(snap.conv_state, ref_conv, sizeof(ref_conv)) == 0);
    ASSERT_TRUE(memcmp(snap.ssm_state,  ref_ssm,  sizeof(ref_ssm))  == 0);

    /* Rollback live <- snap and verify exact bitwise restoration */
    float *const orig_live_conv = live.conv_state;
    float *const orig_live_ssm  = live.ssm_state;
    ASSERT_TRUE(kira_ssm_state_copy(&live, &snap) == 0);
    ASSERT_TRUE(live.conv_state == orig_live_conv);
    ASSERT_TRUE(live.ssm_state  == orig_live_ssm);
    ASSERT_TRUE(live.conv_pos   == ref_pos);
    ASSERT_TRUE(live.step_count == ref_steps);
    ASSERT_TRUE(memcmp(live.conv_state, ref_conv, sizeof(ref_conv)) == 0);
    ASSERT_TRUE(memcmp(live.ssm_state,  ref_ssm,  sizeof(ref_ssm))  == 0);

    /* Stepping both rolled-back live and snap must yield bitwise-identical output & state */
    float y_live[4] = {0};
    float y_snap[4] = {0};
    ASSERT_TRUE(kira_ssm_block_step(&live, &params, x1, dt1, B1, C1, z1, y_live, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_block_step(&snap, &params, x1, dt1, B1, C1, z1, y_snap, NULL) == KIRA_SSM_OK);
    ASSERT_TRUE(memcmp(y_live, y_snap, sizeof(y_live)) == 0);
    ASSERT_TRUE(memcmp(live.conv_state, snap.conv_state, D * K * sizeof(float)) == 0);
    ASSERT_TRUE(memcmp(live.ssm_state,  snap.ssm_state,  D * N * sizeof(float)) == 0);

    /* Self-copy succeeds as a no-op */
    ASSERT_TRUE(kira_ssm_state_copy(&snap, &snap) == 0);

    /* NULL and uninitialized rejection (-EINVAL) */
    ASSERT_TRUE(kira_ssm_state_copy(NULL, &snap) == -EINVAL);
    ASSERT_TRUE(kira_ssm_state_copy(&live, NULL) == -EINVAL);
    ASSERT_TRUE(kira_ssm_state_copy(NULL, NULL)  == -EINVAL);

    kira_ssm_state_t zero_st;
    memset(&zero_st, 0, sizeof(zero_st));
    ASSERT_TRUE(kira_ssm_state_copy(&zero_st, &snap) == -EINVAL);
    ASSERT_TRUE(kira_ssm_state_copy(&live, &zero_st) == -EINVAL);

    /* Dimension mismatch rejection (-EINVAL) on d_inner, d_state, d_conv */
    kira_ssm_state_t bad_inner, bad_state, bad_conv;
    ASSERT_TRUE(kira_ssm_state_init(&bad_inner, D + 1u, N, K) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_state_init(&bad_state, D, N + 1u, K) == KIRA_SSM_OK);
    ASSERT_TRUE(kira_ssm_state_init(&bad_conv,  D, N, K + 1u) == KIRA_SSM_OK);

    ASSERT_TRUE(kira_ssm_state_copy(&bad_inner, &snap) == -EINVAL);
    ASSERT_TRUE(kira_ssm_state_copy(&bad_state, &snap) == -EINVAL);
    ASSERT_TRUE(kira_ssm_state_copy(&bad_conv,  &snap) == -EINVAL);

    /* Invalid src->conv_pos >= src->d_conv rejection (-EINVAL) */
    kira_ssm_state_t bad_pos = snap;
    bad_pos.conv_pos = bad_pos.d_conv;
    ASSERT_TRUE(kira_ssm_state_copy(&live, &bad_pos) == -EINVAL);

    kira_ssm_state_free(&bad_inner);
    kira_ssm_state_free(&bad_state);
    kira_ssm_state_free(&bad_conv);
    kira_ssm_state_free(&live);
    kira_ssm_state_free(&snap);
    return 0;
}

int main(void) {
    if (test_activations() != 0) return 1;
    if (test_conv1d_causal_ring() != 0) return 1;
    if (test_selective_ssm_recurrence() != 0) return 1;
    if (test_fused_block_and_mamba2_ssd() != 0) return 1;
    if (test_error_handling() != 0) return 1;
    if (test_atomic_state_on_error() != 0) return 1;
    if (test_state_copy_rollback() != 0) return 1;

    printf("PASS: test_ssm_mamba (silu, softplus, conv1d_ring_d4, selective_ssm_step, block_step, mamba2_ssd, errors, atomic_state_on_error, state_copy_rollback)\n");
    return 0;
}
