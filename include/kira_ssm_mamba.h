#ifndef KIRA_SSM_MAMBA_H
#define KIRA_SSM_MAMBA_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.1.0 KiraAI Selective State-Space Model (Mamba / Mamba-2 SSM)
 * O(1) Recurrent Step & Causal Depthwise Conv1D Kernel.
 *
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 * All public symbols are prefixed with kira_ssm_ / KIRA_SSM_.
 *
 * Features:
 *   - Numerically stable SiLU activation: silu(x) = x / (1 + exp(-x)),
 *     returning 0.0f cleanly for -INFINITY (no NaN).
 *   - Numerically stable Softplus activation: softplus(x) = log(1 + exp(x))
 *     without overflow for large positive x.
 *   - Causal depthwise Conv1D ring-state step (default kernel width d_conv = 4)
 *     maintaining per-channel input history in O(1) ring memory, computing
 *     channel-wise dot product + bias + SiLU.
 *   - Selective SSM (S6 / Mamba) O(1) per-token recurrence step:
 *       dA         = exp(dt[d] * A[d, n])
 *       state[d,n] = dA * state[d, n] + dt[d] * B[n] * x[d]
 *       y[d]       = (sum_n(state[d, n] * C[n]) + D[d] * x[d]) * silu(z[d])
 *   - Mamba-2 multi-head State Space Duality (SSD) O(1) recurrent step with
 *     scalar-per-head decay A_head[h] and grouped B/C projections.
 *   - Fused single-token Mamba block step (Conv1D -> Softplus(dt) -> SSM -> Gate).
 *   - Atomic state on error: failed steps leave conv_state, ssm_state,
 *     conv_pos, and step_count bit-identical.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Default causal depthwise Conv1D kernel width */
#define KIRA_SSM_DEFAULT_D_CONV 4u

/* Status codes */
#define KIRA_SSM_OK          0
#define KIRA_SSM_ERR_ARGS   -1
#define KIRA_SSM_ERR_NOMEM  -2
#define KIRA_SSM_ERR_NUMERIC -3

/*
 * Recurrent inference state for a single Mamba / Mamba-2 layer.
 *
 * Memory layout:
 *   conv_state: [d_inner * d_conv] row-major ring buffer per channel.
 *   ssm_state:  [d_inner * d_state] row-major hidden state h[d, n].
 */
typedef struct kira_ssm_state {
    size_t   d_inner;     /* Expanded model dimension (number of channels D) */
    size_t   d_state;     /* SSM state dimension (N) */
    size_t   d_conv;      /* Causal depthwise conv kernel width (default 4) */
    size_t   conv_pos;    /* Current write slot in [0, d_conv) ring buffer */
    uint64_t step_count;  /* Total recurrent tokens processed since init/reset */
    float   *conv_state;  /* [d_inner * d_conv] causal conv ring history */
    float   *ssm_state;   /* [d_inner * d_state] selective SSM recurrent state */
} kira_ssm_state_t;

/*
 * Parameter bundle for a fused single-token Mamba block step.
 */
typedef struct kira_ssm_block_params {
    const float *conv_weight; /* [d_inner * d_conv] oldest-to-newest kernel weights */
    const float *conv_bias;   /* [d_inner] optional conv bias (NULL -> 0.0f) */
    const float *dt_bias;     /* [d_inner] optional dt projection bias (NULL -> 0.0f) */
    const float *A;           /* [d_inner * d_state] continuous decay matrix (typically < 0) */
    const float *D;           /* [d_inner] optional skip-connection weight (NULL -> 0.0f) */
} kira_ssm_block_params_t;

/*
 * Numerically stable SiLU (Swish-1): x / (1 + expf(-x)).
 * Avoids expf overflow for large negative x and returns 0.0f for -INFINITY.
 */
float kira_ssm_silu(float x);

/*
 * Numerically stable Softplus: log1pf(expf(x)).
 * Uses max(x, 0) + log1pf(expf(-|x|)) to avoid overflow for large positive x.
 */
float kira_ssm_softplus(float x);

/*
 * Allocate and zero-initialize a recurrent SSM + causal Conv1D state.
 * If d_conv == 0, defaults to KIRA_SSM_DEFAULT_D_CONV (4).
 * Returns KIRA_SSM_OK, KIRA_SSM_ERR_ARGS, or KIRA_SSM_ERR_NOMEM.
 */
int kira_ssm_state_init(kira_ssm_state_t *state,
                        size_t            d_inner,
                        size_t            d_state,
                        size_t            d_conv);

/*
 * Zero all recurrent state buffers and reset conv_pos and step_count to 0.
 */
int kira_ssm_state_reset(kira_ssm_state_t *state);

/*
 * Deep-copy recurrent SSM + causal Conv1D state (conv_state, ssm_state,
 * conv_pos, step_count) from src into dst without aliasing buffer pointers.
 * Both dst and src must be non-NULL, initialized, and have identical
 * dimensions (d_inner, d_state, d_conv) with valid src->conv_pos < src->d_conv.
 * Returns 0 on success or -EINVAL on NULL/invalid/dimension mismatch.
 */
int kira_ssm_state_copy(kira_ssm_state_t *dst, const kira_ssm_state_t *src);

/*
 * Release memory owned by state and zero the struct.
 */
void kira_ssm_state_free(kira_ssm_state_t *state);

/*
 * Initialize A[d, n] = -(float)(n + 1) (standard S4D-Real / Mamba diagonal
 * negative decay initialization so dA = exp(dt * A) in (0, 1] for dt >= 0).
 */
int kira_ssm_init_A_s4d(float *A, size_t d_inner, size_t d_state);

/*
 * Compute positive time-step deltas:
 *   dt_out[d] = softplus(dt_raw[d] + (dt_bias ? dt_bias[d] : 0.0f))
 * for d in [0, d_inner).
 */
int kira_ssm_compute_dt(const float *dt_raw,
                        const float *dt_bias,
                        size_t       d_inner,
                        float       *dt_out);

/*
 * Causal depthwise Conv1D O(1) ring-state step (default d_conv = 4).
 *
 * Updates the per-channel ring history with the new input token x[0..d_inner-1]
 * (logically shifting the history window by 1), computes the channel-wise dot
 * product against weight[d, 0..d_conv-1] (index 0 = oldest tap, index d_conv-1
 * = current token x[d]) plus optional bias[d], and applies SiLU:
 *
 *   acc[d] = (bias ? bias[d] : 0.0f) + sum_{k=0}^{d_conv-1} weight[d, k] * hist[d, k]
 *   out[d] = silu(acc[d])
 *
 * `x` and `out` may alias. Atomic on error: leaves conv_state and conv_pos
 * bit-identical if any input or intermediate value is non-finite.
 * Returns KIRA_SSM_OK, KIRA_SSM_ERR_ARGS, or KIRA_SSM_ERR_NUMERIC.
 */
int kira_ssm_conv1d_step(kira_ssm_state_t *state,
                         const float      *x,
                         const float      *weight,
                         const float      *bias,
                         float            *out);

/*
 * Selective SSM (Mamba) O(1) per-token recurrence step.
 *
 * Inputs:
 *   state : Recurrent state with ssm_state[d_inner * d_state].
 *   x     : [d_inner] post-conv1d channel inputs.
 *   dt    : [d_inner] positive discretization step sizes (post-softplus).
 *   A     : [d_inner * d_state] row-major state transition matrix (typically < 0).
 *   B     : [d_state] input-dependent input projection vector.
 *   C     : [d_state] input-dependent output projection vector.
 *   D     : [d_inner] optional skip-connection vector (NULL -> 0.0f).
 *   z     : [d_inner] optional gating branch vector (NULL -> no gate;
 *           when non-NULL, output is multiplied by silu(z[d])).
 * Output:
 *   y     : [d_inner] gated SSM output (may alias x).
 *
 * For each channel d in [0, d_inner) and state n in [0, d_state):
 *   dA         = expf(dt[d] * A[d * d_state + n])
 *   state[d,n] = dA * state[d, n] + dt[d] * B[n] * x[d]
 *   y_raw[d]   = sum_n(state[d, n] * C[n]) + (D ? D[d] * x[d] : 0.0f)
 *   y[d]       = z ? (y_raw[d] * silu(z[d])) : y_raw[d]
 *
 * Atomic on error: leaves ssm_state and step_count bit-identical on failure.
 * Returns KIRA_SSM_OK, KIRA_SSM_ERR_ARGS, or KIRA_SSM_ERR_NUMERIC.
 */
int kira_ssm_step(kira_ssm_state_t *state,
                  const float      *x,
                  const float      *dt,
                  const float      *A,
                  const float      *B,
                  const float      *C,
                  const float      *D,
                  const float      *z,
                  float            *y);

/*
 * Fused single-token Mamba block step:
 *   1. Causal depthwise Conv1D ring-state step + SiLU on x_in -> x_conv.
 *   2. Softplus activation on dt_raw + dt_bias -> dt.
 *   3. Selective SSM recurrence step with A, B, C, D and SiLU(z) gating -> y_out.
 *
 * `scratch` must provide at least (2 * state->d_inner) floats when non-NULL;
 * if NULL, an internal heap scratch buffer is allocated for the call.
 * Atomic on error: leaves conv_state, ssm_state, conv_pos, and step_count
 * bit-identical if any stage fails.
 */
int kira_ssm_block_step(kira_ssm_state_t              *state,
                        const kira_ssm_block_params_t *params,
                        const float                   *x_in,
                        const float                   *dt_raw,
                        const float                   *B,
                        const float                   *C,
                        const float                   *z,
                        float                         *y_out,
                        float                         *scratch);

/*
 * Mamba-2 multi-head State Space Duality (SSD) O(1) recurrent step.
 *
 * Uses scalar-per-head decay A_head[h] and dt_head[h] shared across all
 * headdim = d_inner / n_heads channels in head h, with grouped B/C vectors
 * of shape [n_groups * d_state] where group g = h / (n_heads / n_groups).
 *
 * For head h, local channel p in [0, headdim), channel d = h * headdim + p:
 *   dA         = expf(dt_head[h] * A_head[h])
 *   state[d,n] = dA * state[d, n] + dt_head[h] * B[g, n] * x[d]
 *   y[d]       = (sum_n(state[d, n] * C[g, n]) + (D_head ? D_head[h] * x[d] : 0.0f))
 *                * (z ? silu(z[d]) : 1.0f)
 *
 * Atomic on error: leaves ssm_state and step_count bit-identical on failure.
 */
int kira_ssm_mamba2_ssd_step(kira_ssm_state_t *state,
                             size_t            n_heads,
                             size_t            n_groups,
                             const float      *x,
                             const float      *dt_head,
                             const float      *A_head,
                             const float      *B_groups,
                             const float      *C_groups,
                             const float      *D_head,
                             const float      *z,
                             float            *y);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SSM_MAMBA_H */
