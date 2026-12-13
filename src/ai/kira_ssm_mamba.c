#include "kira_ssm_mamba.h"

#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v3.1.0 KiraAI Selective State-Space Model (Mamba / Mamba-2 SSM)
 * O(1) Recurrent Step & Causal Depthwise Conv1D Kernel Implementation.
 */

static int kira_ssm_mul_overflow(size_t a, size_t b, size_t *out) {
    if (a == 0u || b == 0u) {
        *out = 0u;
        return 0;
    }
    if (a > SIZE_MAX / b) {
        return 1;
    }
    *out = a * b;
    return 0;
}

static int kira_ssm_float_array_bytes(size_t a, size_t b, size_t *elems_out, size_t *bytes_out) {
    size_t elems = 0u;
    size_t bytes = 0u;
    if (kira_ssm_mul_overflow(a, b, &elems) ||
        kira_ssm_mul_overflow(elems, sizeof(float), &bytes)) {
        return 1;
    }
    if (elems_out) {
        *elems_out = elems;
    }
    if (bytes_out) {
        *bytes_out = bytes;
    }
    return 0;
}

float kira_ssm_silu(float x) {
    if (isnan(x)) {
        return x;
    }
    if (isinf(x)) {
        return (x > 0.0f) ? x : 0.0f;
    }
    if (x >= 0.0f) {
        return x / (1.0f + expf(-x));
    }
    /* For finite x < 0, expf(x) <= 1.0f so it never overflows to +inf. */
    float ex = expf(x);
    return (x * ex) / (1.0f + ex);
}

float kira_ssm_softplus(float x) {
    if (isnan(x)) {
        return x;
    }
    /*
     * Exact identity: log(1 + exp(x)) = max(x, 0) + log1p(exp(-|x|)).
     * For large positive x, exp(-x) underflows cleanly to 0 and returns x.
     * For large negative x, returns log1p(exp(x)) -> 0 without NaN/inf.
     */
    if (x > 0.0f) {
        return x + log1pf(expf(-x));
    }
    return log1pf(expf(x));
}

int kira_ssm_state_init(kira_ssm_state_t *state,
                        size_t            d_inner,
                        size_t            d_state,
                        size_t            d_conv) {
    if (!state || d_inner == 0u || d_state == 0u) {
        return KIRA_SSM_ERR_ARGS;
    }
    if (d_conv == 0u) {
        d_conv = KIRA_SSM_DEFAULT_D_CONV;
    }

    size_t conv_elems = 0u;
    size_t ssm_elems  = 0u;
    if (kira_ssm_float_array_bytes(d_inner, d_conv, &conv_elems, NULL) ||
        kira_ssm_float_array_bytes(d_inner, d_state, &ssm_elems, NULL)) {
        return KIRA_SSM_ERR_NOMEM;
    }

    memset(state, 0, sizeof(*state));

    float *conv_buf = (float *)calloc(conv_elems, sizeof(float));
    if (!conv_buf) {
        return KIRA_SSM_ERR_NOMEM;
    }

    float *ssm_buf = (float *)calloc(ssm_elems, sizeof(float));
    if (!ssm_buf) {
        free(conv_buf);
        return KIRA_SSM_ERR_NOMEM;
    }

    state->d_inner    = d_inner;
    state->d_state    = d_state;
    state->d_conv     = d_conv;
    state->conv_pos   = 0u;
    state->step_count = 0u;
    state->conv_state = conv_buf;
    state->ssm_state  = ssm_buf;
    return KIRA_SSM_OK;
}

int kira_ssm_state_reset(kira_ssm_state_t *state) {
    if (!state || !state->conv_state || !state->ssm_state ||
        state->d_inner == 0u || state->d_state == 0u || state->d_conv == 0u) {
        return KIRA_SSM_ERR_ARGS;
    }

    size_t conv_bytes = 0u;
    size_t ssm_bytes  = 0u;
    if (kira_ssm_float_array_bytes(state->d_inner, state->d_conv, NULL, &conv_bytes) ||
        kira_ssm_float_array_bytes(state->d_inner, state->d_state, NULL, &ssm_bytes)) {
        return KIRA_SSM_ERR_ARGS;
    }

    memset(state->conv_state, 0, conv_bytes);
    memset(state->ssm_state, 0, ssm_bytes);
    state->conv_pos   = 0u;
    state->step_count = 0u;
    return KIRA_SSM_OK;
}

int kira_ssm_state_copy(kira_ssm_state_t *dst, const kira_ssm_state_t *src) {
    if (!dst || !src ||
        !dst->conv_state || !dst->ssm_state ||
        !src->conv_state || !src->ssm_state ||
        src->d_inner == 0u || src->d_state == 0u || src->d_conv == 0u ||
        dst->d_inner != src->d_inner ||
        dst->d_state != src->d_state ||
        dst->d_conv  != src->d_conv ||
        src->conv_pos >= src->d_conv) {
        return -EINVAL;
    }

    size_t conv_bytes = 0u;
    size_t ssm_bytes  = 0u;
    if (kira_ssm_float_array_bytes(src->d_inner, src->d_conv, NULL, &conv_bytes) ||
        kira_ssm_float_array_bytes(src->d_inner, src->d_state, NULL, &ssm_bytes)) {
        return -EINVAL;
    }

    if (dst == src) {
        return KIRA_SSM_OK;
    }

    memmove(dst->conv_state, src->conv_state, conv_bytes);
    memmove(dst->ssm_state, src->ssm_state, ssm_bytes);
    dst->conv_pos   = src->conv_pos;
    dst->step_count = src->step_count;
    return KIRA_SSM_OK;
}

void kira_ssm_state_free(kira_ssm_state_t *state) {
    if (!state) {
        return;
    }
    free(state->conv_state);
    free(state->ssm_state);
    memset(state, 0, sizeof(*state));
}

int kira_ssm_init_A_s4d(float *A, size_t d_inner, size_t d_state) {
    if (!A || d_inner == 0u || d_state == 0u) {
        return KIRA_SSM_ERR_ARGS;
    }
    if (kira_ssm_float_array_bytes(d_inner, d_state, NULL, NULL)) {
        return KIRA_SSM_ERR_ARGS;
    }
    for (size_t d = 0u; d < d_inner; ++d) {
        float *row = A + d * d_state;
        for (size_t n = 0u; n < d_state; ++n) {
            row[n] = -(float)(n + 1u);
        }
    }
    return KIRA_SSM_OK;
}

int kira_ssm_compute_dt(const float *dt_raw,
                        const float *dt_bias,
                        size_t       d_inner,
                        float       *dt_out) {
    if (!dt_raw || !dt_out || d_inner == 0u) {
        return KIRA_SSM_ERR_ARGS;
    }
    if (kira_ssm_float_array_bytes(d_inner, 1u, NULL, NULL)) {
        return KIRA_SSM_ERR_ARGS;
    }
    for (size_t d = 0u; d < d_inner; ++d) {
        float raw  = dt_raw[d];
        float bias = dt_bias ? dt_bias[d] : 0.0f;
        if (!isfinite(raw) || !isfinite(bias)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        float val = raw + bias;
        if (!isfinite(val)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        float sp = kira_ssm_softplus(val);
        if (!isfinite(sp)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
    }
    for (size_t d = 0u; d < d_inner; ++d) {
        float val = dt_raw[d] + (dt_bias ? dt_bias[d] : 0.0f);
        dt_out[d] = kira_ssm_softplus(val);
    }
    return KIRA_SSM_OK;
}

/*
 * Read-only validation (and optional output evaluation when out != NULL and
 * does not alias x) for causal depthwise Conv1D. Never mutates state.
 */
static int kira_ssm_conv1d_validate(const kira_ssm_state_t *state,
                                    const float            *x,
                                    const float            *weight,
                                    const float            *bias,
                                    float                  *out_non_aliasing) {
    const size_t d_inner = state->d_inner;
    const size_t d_conv  = state->d_conv;
    const size_t pos     = state->conv_pos;

    for (size_t d = 0u; d < d_inner; ++d) {
        float xd = x[d];
        if (!isfinite(xd)) {
            return KIRA_SSM_ERR_NUMERIC;
        }

        const float *ring = state->conv_state + d * d_conv;
        const float *wrow = weight + d * d_conv;

        float acc = bias ? bias[d] : 0.0f;
        if (!isfinite(acc)) {
            return KIRA_SSM_ERR_NUMERIC;
        }

        size_t idx = (pos + 1u == d_conv) ? 0u : (pos + 1u);
        for (size_t k = 0u; k < d_conv; ++k) {
            float wk = wrow[k];
            if (!isfinite(wk)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
            float sample = (k + 1u == d_conv) ? xd : ring[idx];
            if (!isfinite(sample)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
            acc += wk * sample;
            idx = (idx + 1u == d_conv) ? 0u : (idx + 1u);
        }

        if (!isfinite(acc)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        float activated = kira_ssm_silu(acc);
        if (!isfinite(activated)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        if (out_non_aliasing) {
            out_non_aliasing[d] = activated;
        }
    }

    return KIRA_SSM_OK;
}

static void kira_ssm_conv1d_commit_state(kira_ssm_state_t *state,
                                         const float      *x) {
    const size_t d_inner = state->d_inner;
    const size_t d_conv  = state->d_conv;
    const size_t pos     = state->conv_pos;

    for (size_t d = 0u; d < d_inner; ++d) {
        state->conv_state[d * d_conv + pos] = x[d];
    }
    state->conv_pos = (pos + 1u == d_conv) ? 0u : (pos + 1u);
}

int kira_ssm_conv1d_step(kira_ssm_state_t *state,
                         const float      *x,
                         const float      *weight,
                         const float      *bias,
                         float            *out) {
    if (!state || !state->conv_state || !x || !weight || !out ||
        state->d_inner == 0u || state->d_conv == 0u ||
        state->conv_pos >= state->d_conv) {
        return KIRA_SSM_ERR_ARGS;
    }

    const size_t d_inner = state->d_inner;
    const size_t d_conv  = state->d_conv;
    const size_t pos     = state->conv_pos;

    if (kira_ssm_float_array_bytes(d_inner, d_conv, NULL, NULL)) {
        return KIRA_SSM_ERR_ARGS;
    }

    /*
     * Pre-validate all inputs, weights, biases, and accumulators before
     * mutating conv_state, conv_pos, or out (atomic on error).
     */
    int rc = kira_ssm_conv1d_validate(state, x, weight, bias, NULL);
    if (rc != KIRA_SSM_OK) {
        return rc;
    }

    /*
     * Ring-buffer ordering:
     *   - Write the incoming token x[d] at slot `pos` (overwriting the oldest
     *     history sample that just fell out of the causal window).
     *   - Tap k = 0 is the oldest remaining sample at (pos + 1) % d_conv.
     *   - Tap k = d_conv - 1 is the newest sample x[d] at `pos`.
     */
    for (size_t d = 0u; d < d_inner; ++d) {
        float        xd   = x[d];
        float       *ring = state->conv_state + d * d_conv;
        const float *wrow = weight + d * d_conv;

        ring[pos] = xd;

        float acc = bias ? bias[d] : 0.0f;
        size_t idx = (pos + 1u == d_conv) ? 0u : (pos + 1u);
        for (size_t k = 0u; k < d_conv; ++k) {
            acc += wrow[k] * ring[idx];
            idx = (idx + 1u == d_conv) ? 0u : (idx + 1u);
        }
        out[d] = kira_ssm_silu(acc);
    }

    state->conv_pos = (pos + 1u == d_conv) ? 0u : (pos + 1u);
    return KIRA_SSM_OK;
}

/*
 * Read-only validation for selective SSM step. Never mutates state or y.
 */
static int kira_ssm_step_validate(const kira_ssm_state_t *state,
                                  const float            *x,
                                  const float            *dt,
                                  const float            *A,
                                  const float            *B,
                                  const float            *C,
                                  const float            *D,
                                  const float            *z) {
    const size_t d_inner = state->d_inner;
    const size_t d_state = state->d_state;

    for (size_t n = 0u; n < d_state; ++n) {
        if (!isfinite(B[n]) || !isfinite(C[n])) {
            return KIRA_SSM_ERR_NUMERIC;
        }
    }

    for (size_t d = 0u; d < d_inner; ++d) {
        const float xd  = x[d];
        const float dtd = dt[d];
        if (!isfinite(xd) || !isfinite(dtd)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        if (D && !isfinite(D[d])) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        if (z && !isfinite(z[d])) {
            return KIRA_SSM_ERR_NUMERIC;
        }

        const float *hrow = state->ssm_state + d * d_state;
        const float *arow = A + d * d_state;
        const float  dt_x = dtd * xd;

        float y_acc = 0.0f;
        for (size_t n = 0u; n < d_state; ++n) {
            const float an = arow[n];
            if (!isfinite(an)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
            const float dA = expf(dtd * an);
            if (!isfinite(dA)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
            const float h_next = dA * hrow[n] + dt_x * B[n];
            if (!isfinite(h_next)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
            y_acc += h_next * C[n];
        }

        if (D) {
            y_acc += D[d] * xd;
        }
        if (z) {
            y_acc *= kira_ssm_silu(z[d]);
        }
        if (!isfinite(y_acc)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
    }

    return KIRA_SSM_OK;
}

static void kira_ssm_step_commit(kira_ssm_state_t *state,
                                 const float      *x,
                                 const float      *dt,
                                 const float      *A,
                                 const float      *B,
                                 const float      *C,
                                 const float      *D,
                                 const float      *z,
                                 float            *y) {
    const size_t d_inner = state->d_inner;
    const size_t d_state = state->d_state;

    for (size_t d = 0u; d < d_inner; ++d) {
        const float  xd   = x[d];
        const float  dtd  = dt[d];
        float       *hrow = state->ssm_state + d * d_state;
        const float *arow = A + d * d_state;
        const float  dt_x = dtd * xd;

        float y_acc = 0.0f;
        for (size_t n = 0u; n < d_state; ++n) {
            const float dA     = expf(dtd * arow[n]);
            const float h_next = dA * hrow[n] + dt_x * B[n];
            hrow[n] = h_next;
            y_acc  += h_next * C[n];
        }

        if (D) {
            y_acc += D[d] * xd;
        }
        if (z) {
            y_acc *= kira_ssm_silu(z[d]);
        }
        y[d] = y_acc;
    }

    state->step_count += 1u;
}

int kira_ssm_step(kira_ssm_state_t *state,
                  const float      *x,
                  const float      *dt,
                  const float      *A,
                  const float      *B,
                  const float      *C,
                  const float      *D,
                  const float      *z,
                  float            *y) {
    if (!state || !state->ssm_state || !x || !dt || !A || !B || !C || !y ||
        state->d_inner == 0u || state->d_state == 0u) {
        return KIRA_SSM_ERR_ARGS;
    }

    if (kira_ssm_float_array_bytes(state->d_inner, state->d_state, NULL, NULL)) {
        return KIRA_SSM_ERR_ARGS;
    }

    int rc = kira_ssm_step_validate(state, x, dt, A, B, C, D, z);
    if (rc != KIRA_SSM_OK) {
        return rc;
    }

    kira_ssm_step_commit(state, x, dt, A, B, C, D, z, y);
    return KIRA_SSM_OK;
}

int kira_ssm_block_step(kira_ssm_state_t              *state,
                        const kira_ssm_block_params_t *params,
                        const float                   *x_in,
                        const float                   *dt_raw,
                        const float                   *B,
                        const float                   *C,
                        const float                   *z,
                        float                         *y_out,
                        float                         *scratch) {
    if (!state || !state->conv_state || !state->ssm_state ||
        !params || !params->conv_weight || !params->A ||
        !x_in || !dt_raw || !B || !C || !y_out ||
        state->d_inner == 0u || state->d_state == 0u || state->d_conv == 0u ||
        state->conv_pos >= state->d_conv) {
        return KIRA_SSM_ERR_ARGS;
    }

    const size_t d_inner = state->d_inner;
    size_t total_bytes   = 0u;
    if (kira_ssm_float_array_bytes(d_inner, state->d_conv, NULL, NULL) ||
        kira_ssm_float_array_bytes(d_inner, state->d_state, NULL, NULL)) {
        return KIRA_SSM_ERR_ARGS;
    }
    if (kira_ssm_float_array_bytes(d_inner, 2u, NULL, &total_bytes)) {
        return KIRA_SSM_ERR_NOMEM;
    }

    float *heap_buf = NULL;
    float *buf      = scratch;

    if (!buf) {
        heap_buf = (float *)malloc(total_bytes);
        if (!heap_buf) {
            return KIRA_SSM_ERR_NOMEM;
        }
        buf = heap_buf;
    }

    float *x_conv = buf;
    float *dt     = buf + d_inner;

    /*
     * Atomic 3-stage validation before mutating conv_state or ssm_state:
     *   1. Dry-evaluate causal Conv1D into x_conv (state untouched).
     *   2. Compute softplus(dt_raw + dt_bias) into dt (state untouched).
     *   3. Dry-validate selective SSM step (state untouched).
     * Only when all three succeed do we commit conv_state and ssm_state.
     */
    int rc = kira_ssm_conv1d_validate(state, x_in, params->conv_weight,
                                      params->conv_bias, x_conv);
    if (rc == KIRA_SSM_OK) {
        rc = kira_ssm_compute_dt(dt_raw, params->dt_bias, d_inner, dt);
    }
    if (rc == KIRA_SSM_OK) {
        rc = kira_ssm_step_validate(state, x_conv, dt, params->A, B, C,
                                    params->D, z);
    }
    if (rc == KIRA_SSM_OK) {
        kira_ssm_conv1d_commit_state(state, x_in);
        kira_ssm_step_commit(state, x_conv, dt, params->A, B, C,
                             params->D, z, y_out);
    }

    free(heap_buf);
    return rc;
}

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
                             float            *y) {
    if (!state || !state->ssm_state || !x || !dt_head || !A_head ||
        !B_groups || !C_groups || !y ||
        state->d_inner == 0u || state->d_state == 0u ||
        n_heads == 0u || n_groups == 0u ||
        (state->d_inner % n_heads) != 0u ||
        (n_heads % n_groups) != 0u) {
        return KIRA_SSM_ERR_ARGS;
    }

    const size_t d_state         = state->d_state;
    const size_t headdim         = state->d_inner / n_heads;
    const size_t heads_per_group = n_heads / n_groups;

    if (kira_ssm_float_array_bytes(state->d_inner, d_state, NULL, NULL) ||
        kira_ssm_float_array_bytes(n_groups, d_state, NULL, NULL)) {
        return KIRA_SSM_ERR_ARGS;
    }

    /* Pass 1: Pre-validate all input vectors and intermediate states (no mutation). */
    for (size_t g = 0u; g < n_groups; ++g) {
        const float *bg = B_groups + g * d_state;
        const float *cg = C_groups + g * d_state;
        for (size_t n = 0u; n < d_state; ++n) {
            if (!isfinite(bg[n]) || !isfinite(cg[n])) {
                return KIRA_SSM_ERR_NUMERIC;
            }
        }
    }

    for (size_t h = 0u; h < n_heads; ++h) {
        const float dt_h = dt_head[h];
        const float A_h  = A_head[h];
        if (!isfinite(dt_h) || !isfinite(A_h)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        const float dA = expf(dt_h * A_h);
        if (!isfinite(dA)) {
            return KIRA_SSM_ERR_NUMERIC;
        }
        const float D_h = D_head ? D_head[h] : 0.0f;
        if (!isfinite(D_h)) {
            return KIRA_SSM_ERR_NUMERIC;
        }

        const size_t g  = h / heads_per_group;
        const float *bg = B_groups + g * d_state;
        const float *cg = C_groups + g * d_state;

        for (size_t p = 0u; p < headdim; ++p) {
            const size_t d  = h * headdim + p;
            const float  xd = x[d];
            if (!isfinite(xd)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
            if (z && !isfinite(z[d])) {
                return KIRA_SSM_ERR_NUMERIC;
            }

            const float *hrow  = state->ssm_state + d * d_state;
            const float  dt_x  = dt_h * xd;
            float        y_acc = 0.0f;

            for (size_t n = 0u; n < d_state; ++n) {
                const float h_next = dA * hrow[n] + dt_x * bg[n];
                if (!isfinite(h_next)) {
                    return KIRA_SSM_ERR_NUMERIC;
                }
                y_acc += h_next * cg[n];
            }

            if (D_head) {
                y_acc += D_h * xd;
            }
            if (z) {
                y_acc *= kira_ssm_silu(z[d]);
            }
            if (!isfinite(y_acc)) {
                return KIRA_SSM_ERR_NUMERIC;
            }
        }
    }

    /* Pass 2: Commit validated state updates and outputs. */
    for (size_t h = 0u; h < n_heads; ++h) {
        const float  dt_h = dt_head[h];
        const float  dA   = expf(dt_h * A_head[h]);
        const float  D_h  = D_head ? D_head[h] : 0.0f;
        const size_t g    = h / heads_per_group;
        const float *bg   = B_groups + g * d_state;
        const float *cg   = C_groups + g * d_state;

        for (size_t p = 0u; p < headdim; ++p) {
            const size_t d     = h * headdim + p;
            const float  xd    = x[d];
            float       *hrow  = state->ssm_state + d * d_state;
            const float  dt_x  = dt_h * xd;
            float        y_acc = 0.0f;

            for (size_t n = 0u; n < d_state; ++n) {
                const float h_next = dA * hrow[n] + dt_x * bg[n];
                hrow[n] = h_next;
                y_acc  += h_next * cg[n];
            }

            if (D_head) {
                y_acc += D_h * xd;
            }
            if (z) {
                y_acc *= kira_ssm_silu(z[d]);
            }
            y[d] = y_acc;
        }
    }

    state->step_count += 1u;
    return KIRA_SSM_OK;
}
