#include "kira_moe_router.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Internal helper: validate expert count and top_k bounds */
static int kira_moe_validate_dims(size_t n_experts, size_t top_k) {
    if (n_experts == 0u || n_experts > KIRA_MOE_MAX_EXPERTS) {
        return KIRA_MOE_ERR_ARGS;
    }
    if (top_k == 0u || top_k > n_experts) {
        return KIRA_MOE_ERR_ARGS;
    }
    return KIRA_MOE_OK;
}

int kira_moe_logits_are_safe(const float *logits, size_t n_experts) {
    if (logits == NULL || n_experts == 0u || n_experts > KIRA_MOE_MAX_EXPERTS) {
        return 0;
    }
    int has_finite = 0;
    for (size_t i = 0u; i < n_experts; ++i) {
        float x = logits[i];
        if (isnan(x) || (isinf(x) && x > 0.0f)) {
            return 0;
        }
        if (isfinite(x)) {
            has_finite = 1;
        }
    }
    return has_finite;
}

/*
 * Numerically stable softmax over logits[0..n_experts-1].
 * Rejects NaN and +INFINITY logits, and rejects all -INFINITY logits.
 * Uses double precision accumulation for the partition function and stages
 * results before writing to probs so errors never partially mutate output
 * (and in-place probs == logits is safe).
 */
int kira_moe_softmax(const float *logits, size_t n_experts, float *probs) {
    if (logits == NULL || probs == NULL ||
        n_experts == 0u || n_experts > KIRA_MOE_MAX_EXPERTS) {
        return KIRA_MOE_ERR_ARGS;
    }

    float max_val = -INFINITY;
    for (size_t i = 0u; i < n_experts; ++i) {
        float x = logits[i];
        if (isnan(x) || (isinf(x) && x > 0.0f)) {
            return KIRA_MOE_ERR_NUMERIC;
        }
        if (x > max_val) {
            max_val = x;
        }
    }

    if (!isfinite(max_val)) {
        /* All entries are -INFINITY */
        return KIRA_MOE_ERR_NUMERIC;
    }

    double exps[KIRA_MOE_MAX_EXPERTS];
    double sum = 0.0;
    for (size_t i = 0u; i < n_experts; ++i) {
        float x = logits[i];
        if (x == -INFINITY) {
            exps[i] = 0.0;
        } else {
            double e = exp((double)x - (double)max_val);
            exps[i] = e;
            sum += e;
        }
    }

    if (!(sum > 0.0) || !isfinite(sum)) {
        return KIRA_MOE_ERR_NUMERIC;
    }

    float tmp_probs[KIRA_MOE_MAX_EXPERTS];
    double inv_sum = 1.0 / sum;
    for (size_t i = 0u; i < n_experts; ++i) {
        float p = (float)(exps[i] * inv_sum);
        if (!isfinite(p) || p < 0.0f) {
            return KIRA_MOE_ERR_NUMERIC;
        }
        tmp_probs[i] = p;
    }

    memcpy(probs, tmp_probs, n_experts * sizeof(float));
    return KIRA_MOE_OK;
}

/*
 * Compare two candidate experts a and b for descending Top-K order:
 * returns non-zero if expert a strictly outranks expert b.
 * Primary key: softmax probability (descending).
 * Secondary key: raw logit (descending, preserves order even under expf underflow).
 * Tertiary key: expert index (ascending, deterministic tie-breaker).
 */
static int kira_moe_is_better(size_t       a,
                              size_t       b,
                              const float *probs,
                              const float *logits) {
    if (probs[a] != probs[b]) {
        return probs[a] > probs[b];
    }
    if (logits[a] != logits[b]) {
        return logits[a] > logits[b];
    }
    return a < b;
}

int kira_moe_route_token(const float            *logits,
                         size_t                  n_experts,
                         size_t                  top_k,
                         int                     renorm,
                         kira_moe_token_route_t *out) {
    if (logits == NULL || out == NULL) {
        return KIRA_MOE_ERR_ARGS;
    }
    int rc = kira_moe_validate_dims(n_experts, top_k);
    if (rc != KIRA_MOE_OK) {
        return rc;
    }

    memset(out, 0, sizeof(*out));

    rc = kira_moe_softmax(logits, n_experts, out->raw_probs);
    if (rc != KIRA_MOE_OK) {
        memset(out, 0, sizeof(*out));
        return rc;
    }

    out->n_experts = n_experts;
    out->top_k     = top_k;

    /* Compute Shannon entropy -sum(p_i * log(p_i)) */
    double ent = 0.0;
    for (size_t i = 0u; i < n_experts; ++i) {
        double p = (double)out->raw_probs[i];
        if (p > 0.0) {
            ent -= p * log(p);
        }
    }
    out->entropy = (float)(ent < 0.0 ? 0.0 : ent);

    /*
     * Exact Top-K selection via partial selection over at most 64 experts.
     * Guarantees exact descending order without mutating input logits, with
     * branchless clamping into [0, n_experts - 1] before every array index.
     */
    uint8_t used[KIRA_MOE_MAX_EXPERTS];
    memset(used, 0, n_experts);

    double topk_sum = 0.0;
    for (size_t k = 0u; k < top_k; ++k) {
        size_t best = n_experts;
        for (size_t e = 0u; e < n_experts; ++e) {
            if (used[e]) {
                continue;
            }
            if (best == n_experts ||
                kira_moe_is_better(e, best, out->raw_probs, logits)) {
                best = e;
            }
        }
        uint32_t clamped_best = kira_moe_clamp_expert_id((int64_t)best, n_experts);
        used[clamped_best] = 1u;
        out->expert_ids[k] = clamped_best;
        out->weights[k]    = out->raw_probs[clamped_best];
        topk_sum          += (double)out->raw_probs[clamped_best];
    }

    if (renorm != 0) {
        if (topk_sum > 0.0 && isfinite(topk_sum)) {
            double inv = 1.0 / topk_sum;
            double wsum = 0.0;
            for (size_t k = 0u; k < top_k; ++k) {
                double w = (double)out->weights[k] * inv;
                out->weights[k] = (float)w;
                wsum += (double)out->weights[k];
            }
            out->weight_sum = (float)wsum;
        } else {
            /* Extreme underflow fallback: uniform weights across selected experts */
            float uniform_w = 1.0f / (float)top_k;
            for (size_t k = 0u; k < top_k; ++k) {
                out->weights[k] = uniform_w;
            }
            out->weight_sum = 1.0f;
        }
    } else {
        out->weight_sum = (float)topk_sum;
    }

    if (!isfinite(out->weight_sum) || !isfinite(out->entropy)) {
        memset(out, 0, sizeof(*out));
        return KIRA_MOE_ERR_NUMERIC;
    }
    for (size_t k = 0u; k < top_k; ++k) {
        if (!isfinite(out->weights[k]) || out->weights[k] < 0.0f) {
            memset(out, 0, sizeof(*out));
            return KIRA_MOE_ERR_NUMERIC;
        }
    }

    return KIRA_MOE_OK;
}

int kira_moe_route_token_safe(const float            *logits,
                              size_t                  n_experts,
                              size_t                  top_k,
                              int                     renorm,
                              kira_moe_token_route_t *out,
                              int                    *used_fallback) {
    if (used_fallback != NULL) {
        *used_fallback = 0;
    }
    if (logits == NULL || out == NULL) {
        return KIRA_MOE_ERR_ARGS;
    }
    int rc = kira_moe_validate_dims(n_experts, top_k);
    if (rc != KIRA_MOE_OK) {
        return rc;
    }

    rc = kira_moe_route_token(logits, n_experts, top_k, renorm, out);
    if (rc == KIRA_MOE_OK) {
        return KIRA_MOE_OK;
    }
    if (rc != KIRA_MOE_ERR_NUMERIC) {
        return rc;
    }

    /* Deterministic uniform fallback on NaN/Inf logits */
    memset(out, 0, sizeof(*out));
    out->n_experts = n_experts;
    out->top_k     = top_k;

    const float uniform_p = 1.0f / (float)n_experts;
    for (size_t i = 0u; i < n_experts; ++i) {
        out->raw_probs[i] = uniform_p;
    }

    const float sel_w = (renorm != 0) ? (1.0f / (float)top_k) : uniform_p;
    double wsum = 0.0;
    for (size_t k = 0u; k < top_k; ++k) {
        out->expert_ids[k] = kira_moe_clamp_expert_id((int64_t)k, n_experts);
        out->weights[k]    = sel_w;
        wsum              += (double)sel_w;
    }

    out->weight_sum = (renorm != 0) ? 1.0f : (float)wsum;
    out->entropy    = (n_experts > 1u) ? (float)log((double)n_experts) : 0.0f;

    if (used_fallback != NULL) {
        *used_fallback = 1;
    }
    return KIRA_MOE_OK;
}

void kira_moe_dispatch_free(kira_moe_dispatch_t *dispatch) {
    if (dispatch == NULL) {
        return;
    }
    free(dispatch->entry_pool);
    free(dispatch->token_dropped);
    memset(dispatch, 0, sizeof(*dispatch));
}

int kira_moe_dispatch_batch_ex(const float         *token_logits,
                               size_t               n_tokens,
                               size_t               n_experts,
                               size_t               top_k,
                               size_t               capacity_per_expert,
                               int                  renorm,
                               kira_moe_dispatch_t *dispatch) {
    if (token_logits == NULL || dispatch == NULL || n_tokens == 0u) {
        return KIRA_MOE_ERR_ARGS;
    }
    int rc = kira_moe_validate_dims(n_experts, top_k);
    if (rc != KIRA_MOE_OK) {
        return rc;
    }

    /* Check for size_t overflow in pool allocation and token-logit indexing */
    if (capacity_per_expert > 0u &&
        n_experts > (SIZE_MAX / sizeof(kira_moe_assignment_t)) / capacity_per_expert) {
        return KIRA_MOE_ERR_NOMEM;
    }
    if (n_tokens > (size_t)UINT32_MAX || n_tokens > SIZE_MAX / n_experts) {
        return KIRA_MOE_ERR_ARGS;
    }

    memset(dispatch, 0, sizeof(*dispatch));
    dispatch->n_tokens            = n_tokens;
    dispatch->n_experts           = n_experts;
    dispatch->top_k               = top_k;
    dispatch->capacity_per_expert = capacity_per_expert;

    const size_t pool_entries = n_experts * capacity_per_expert;
    if (pool_entries > 0u) {
        dispatch->entry_pool = (kira_moe_assignment_t *)calloc(
            pool_entries, sizeof(kira_moe_assignment_t));
        if (dispatch->entry_pool == NULL) {
            kira_moe_dispatch_free(dispatch);
            return KIRA_MOE_ERR_NOMEM;
        }
        for (size_t e = 0u; e < n_experts; ++e) {
            dispatch->experts[e].entries =
                dispatch->entry_pool + (e * capacity_per_expert);
        }
    }

    dispatch->token_dropped = (uint8_t *)calloc(n_tokens, sizeof(uint8_t));
    if (dispatch->token_dropped == NULL) {
        kira_moe_dispatch_free(dispatch);
        return KIRA_MOE_ERR_NOMEM;
    }

    double prob_sums[KIRA_MOE_MAX_EXPERTS];
    memset(prob_sums, 0, n_experts * sizeof(double));

    kira_moe_token_route_t route;
    for (size_t t = 0u; t < n_tokens; ++t) {
        const float *row = token_logits + (t * n_experts);
        rc = kira_moe_route_token(row, n_experts, top_k, renorm, &route);
        if (rc != KIRA_MOE_OK) {
            kira_moe_dispatch_free(dispatch);
            return rc;
        }

        for (size_t e = 0u; e < n_experts; ++e) {
            prob_sums[e] += (double)route.raw_probs[e];
        }

        uint8_t dropped_for_token = 0u;
        for (size_t k = 0u; k < top_k; ++k) {
            uint32_t e = kira_moe_clamp_expert_id((int64_t)route.expert_ids[k],
                                                  n_experts);
            kira_moe_expert_bucket_t *bucket = &dispatch->experts[e];
            bucket->selected += 1u;

            if (bucket->count < capacity_per_expert) {
                kira_moe_assignment_t *slot = &bucket->entries[bucket->count];
                slot->token_idx = (uint32_t)t;
                slot->weight    = route.weights[k];
                slot->rank      = (uint8_t)k;
                bucket->count  += 1u;
                dispatch->total_assigned += 1u;
            } else {
                bucket->dropped += 1u;
                dispatch->total_dropped += 1u;
                dropped_for_token += 1u;
            }
        }

        dispatch->token_dropped[t] = dropped_for_token;
        if (dropped_for_token > 0u) {
            dispatch->tokens_with_drop += 1u;
        }
    }

    /*
     * Switch-Transformer auxiliary load-balancing loss:
     *   f_i = selected_i / (n_tokens * top_k)
     *   P_i = (1 / n_tokens) * sum_t p_i(x_t)
     *   aux_loss = n_experts * sum_{i=0}^{n_experts-1} (f_i * P_i)
     *
     * Note: sum_i f_i == 1 and sum_i P_i == 1, so for perfectly balanced
     * uniform routing (f_i = 1/E, P_i = 1/E), aux_loss == E * E * (1/E^2) == 1.0f.
     */
    const double total_selections = (double)n_tokens * (double)top_k;
    const double inv_tokens       = 1.0 / (double)n_tokens;
    const double inv_selections   = 1.0 / total_selections;
    double dot_fp = 0.0;

    for (size_t e = 0u; e < n_experts; ++e) {
        double f_i = (double)dispatch->experts[e].selected * inv_selections;
        double p_i = prob_sums[e] * inv_tokens;
        dispatch->experts[e].load_frac = (float)f_i;
        dispatch->experts[e].mean_prob = (float)p_i;
        if (!isfinite(dispatch->experts[e].load_frac) ||
            !isfinite(dispatch->experts[e].mean_prob)) {
            kira_moe_dispatch_free(dispatch);
            return KIRA_MOE_ERR_NUMERIC;
        }
        dot_fp += f_i * p_i;
    }

    dispatch->aux_loss = (float)((double)n_experts * dot_fp);
    if (!isfinite(dispatch->aux_loss)) {
        kira_moe_dispatch_free(dispatch);
        return KIRA_MOE_ERR_NUMERIC;
    }
    return KIRA_MOE_OK;
}

int kira_moe_dispatch_batch(const float         *token_logits,
                            size_t               n_tokens,
                            size_t               n_experts,
                            size_t               top_k,
                            size_t               capacity_per_expert,
                            kira_moe_dispatch_t *dispatch) {
    return kira_moe_dispatch_batch_ex(token_logits,
                                      n_tokens,
                                      n_experts,
                                      top_k,
                                      capacity_per_expert,
                                      1,
                                      dispatch);
}

int kira_moe_combine_outputs(const kira_moe_dispatch_t *dispatch,
                             const float *const        *expert_outputs,
                             size_t                     d_model,
                             float                     *token_outputs) {
    if (dispatch == NULL || expert_outputs == NULL || token_outputs == NULL ||
        d_model == 0u || dispatch->n_tokens == 0u ||
        kira_moe_validate_dims(dispatch->n_experts, dispatch->top_k) != KIRA_MOE_OK) {
        return KIRA_MOE_ERR_ARGS;
    }

    if (dispatch->n_tokens > (SIZE_MAX / sizeof(float)) / d_model) {
        return KIRA_MOE_ERR_ARGS;
    }

    /* Pre-validate active buckets, bounds, and finite weights/activations */
    for (size_t e = 0u; e < dispatch->n_experts; ++e) {
        const kira_moe_expert_bucket_t *bucket = &dispatch->experts[e];
        if (bucket->count == 0u) {
            continue;
        }
        if (bucket->count > (SIZE_MAX / sizeof(float)) / d_model) {
            return KIRA_MOE_ERR_ARGS;
        }
        if (bucket->entries == NULL || expert_outputs[e] == NULL) {
            return KIRA_MOE_ERR_ARGS;
        }
        const float *exp_buf = expert_outputs[e];
        for (size_t s = 0u; s < bucket->count; ++s) {
            const kira_moe_assignment_t *a = &bucket->entries[s];
            if ((size_t)a->token_idx >= dispatch->n_tokens) {
                return KIRA_MOE_ERR_ARGS;
            }
            if (!isfinite(a->weight)) {
                return KIRA_MOE_ERR_NUMERIC;
            }
            const float *src = exp_buf + (s * d_model);
            for (size_t d = 0u; d < d_model; ++d) {
                if (!isfinite(src[d])) {
                    return KIRA_MOE_ERR_NUMERIC;
                }
            }
        }
    }

    memset(token_outputs, 0, dispatch->n_tokens * d_model * sizeof(float));

    for (size_t e = 0u; e < dispatch->n_experts; ++e) {
        const kira_moe_expert_bucket_t *bucket = &dispatch->experts[e];
        if (bucket->count == 0u) {
            continue;
        }
        const float *exp_buf = expert_outputs[e];
        for (size_t s = 0u; s < bucket->count; ++s) {
            const kira_moe_assignment_t *a = &bucket->entries[s];
            const float w = a->weight;
            const float *src = exp_buf + (s * d_model);
            float *dst = token_outputs + ((size_t)a->token_idx * d_model);
            for (size_t d = 0u; d < d_model; ++d) {
                float acc = dst[d] + w * src[d];
                if (!isfinite(acc)) {
                    memset(token_outputs, 0,
                           dispatch->n_tokens * d_model * sizeof(float));
                    return KIRA_MOE_ERR_NUMERIC;
                }
                dst[d] = acc;
            }
        }
    }

    return KIRA_MOE_OK;
}
