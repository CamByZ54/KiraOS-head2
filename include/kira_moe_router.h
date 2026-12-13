#ifndef KIRA_MOE_ROUTER_H
#define KIRA_MOE_ROUTER_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.0.0 KiraAI Sparse Mixture-of-Experts (MoE) Top-K Gating Router,
 * Renormalization & Load-Balancing Dispatch Kernel.
 *
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 * All public symbols are prefixed with kira_moe_ / KIRA_MOE_.
 *
 * Features:
 *   - Numerically stable softmax over up to KIRA_MOE_MAX_EXPERTS (64) experts.
 *   - Exact Top-K expert selection in descending probability order with
 *     deterministic tie-breaking (logit order, then ascending expert index).
 *   - Branchless expert ID clamping into [0, n_experts - 1] to prevent OOB
 *     expert dispatch under corrupted weights or indices.
 *   - Explicit NaN/Inf logit rejection and optional deterministic uniform
 *     fallback routing (kira_moe_route_token_safe).
 *   - Optional Top-K gating weight renormalization to sum to 1.0f.
 *   - Batched per-expert token dispatch with fixed capacity_per_expert,
 *     overflow/drop tracking, and Switch-Transformer auxiliary load-balancing
 *     loss: L_aux = n_experts * sum_i(f_i * P_i) (equals 1.0f for balanced
 *     uniform routing).
 *   - Weighted expert output scatter-combine kernel for MoE FFN execution.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum supported number of experts per MoE layer */
#define KIRA_MOE_MAX_EXPERTS 64u

/* Status codes */
#define KIRA_MOE_OK          0
#define KIRA_MOE_ERR_ARGS   -1
#define KIRA_MOE_ERR_NOMEM  -2
#define KIRA_MOE_ERR_NUMERIC -3

/* Single-token Top-K routing result */
typedef struct kira_moe_token_route {
    uint32_t expert_ids[KIRA_MOE_MAX_EXPERTS];    /* Top-K expert indices (descending prob) */
    float    weights[KIRA_MOE_MAX_EXPERTS];       /* Top-K gating weights (renormed if requested) */
    float    raw_probs[KIRA_MOE_MAX_EXPERTS];     /* Full softmax probabilities over all n_experts */
    size_t   n_experts;                           /* Number of experts evaluated */
    size_t   top_k;                               /* Number of selected experts */
    float    weight_sum;                          /* Sum of weights[0..top_k-1] */
    float    entropy;                             /* Shannon entropy -sum(p_i * log(p_i)) */
} kira_moe_token_route_t;

/* Single token-to-expert assignment inside an expert dispatch bucket */
typedef struct kira_moe_assignment {
    uint32_t token_idx;  /* Token index in batch [0, n_tokens) */
    float    weight;     /* Gating weight for this (token, expert) pair */
    uint8_t  rank;       /* Top-K rank of this expert for token_idx [0, top_k) */
} kira_moe_assignment_t;

/* Per-expert dispatch bucket and load statistics */
typedef struct kira_moe_expert_bucket {
    kira_moe_assignment_t *entries;    /* Accepted assignments [0..count-1] */
    size_t                 count;      /* Accepted token count (<= capacity_per_expert) */
    size_t                 selected;   /* Total Top-K selections (before capacity cap) */
    size_t                 dropped;    /* Overflowed / dropped token assignments */
    float                  load_frac;  /* f_i = selected / (n_tokens * top_k) */
    float                  mean_prob;  /* P_i = (1 / n_tokens) * sum_t p_i(x_t) */
} kira_moe_expert_bucket_t;

/* Batched MoE dispatch table and Switch-Transformer load-balancing metrics */
typedef struct kira_moe_dispatch {
    size_t                    n_tokens;
    size_t                    n_experts;
    size_t                    top_k;
    size_t                    capacity_per_expert;
    kira_moe_expert_bucket_t  experts[KIRA_MOE_MAX_EXPERTS];
    kira_moe_assignment_t    *entry_pool;       /* Backing pool [n_experts * capacity_per_expert] */
    uint8_t                  *token_dropped;    /* Per-token dropped assignment count [n_tokens] */
    size_t                    total_assigned;   /* Total accepted assignments across all experts */
    size_t                    total_dropped;    /* Total dropped assignments across all experts */
    size_t                    tokens_with_drop; /* Tokens with >= 1 dropped expert assignment */
    float                     aux_loss;         /* Switch-Transformer loss: E * sum(f_i * P_i) */
} kira_moe_dispatch_t;

/*
 * Branchlessly clamp an expert index into [0, n_experts - 1] (or 0 when
 * n_experts == 0). Uses purely unsigned bitmask arithmetic (no branches,
 * no signed overflow) so corrupted weights or indices can never cause an
 * out-of-bounds expert dispatch.
 */
static inline uint32_t kira_moe_clamp_expert_id(int64_t expert_id,
                                                size_t  n_experts) {
    const uint64_t neg_mask     = 0ull - (uint64_t)(expert_id < 0);
    const uint64_t non_neg      = (uint64_t)expert_id & ~neg_mask;
    const uint64_t valid_n_mask = 0ull - (uint64_t)(n_experts > 0u);
    const uint64_t max_id       = ((uint64_t)(n_experts - 1u)) & valid_n_mask;
    const uint64_t hi_mask      = 0ull - (uint64_t)(non_neg > max_id);
    return (uint32_t)((non_neg & ~hi_mask) | (max_id & hi_mask));
}

/*
 * Validate that logits[0..n_experts-1] contain no NaN or +Inf values and
 * at least one finite logit (with 1 <= n_experts <= KIRA_MOE_MAX_EXPERTS).
 * Returns 1 if safe for softmax/routing, 0 otherwise.
 */
int kira_moe_logits_are_safe(const float *logits, size_t n_experts);

/*
 * Compute numerically stable softmax over logits[0..n_experts-1].
 * Writes probabilities summing to 1.0f into probs[0..n_experts-1].
 * Returns KIRA_MOE_OK, KIRA_MOE_ERR_ARGS, or KIRA_MOE_ERR_NUMERIC.
 */
int kira_moe_softmax(const float *logits, size_t n_experts, float *probs);

/*
 * Route a single token across n_experts (1..KIRA_MOE_MAX_EXPERTS):
 *   1. Computes numerically stable softmax over logits.
 *   2. Selects exact Top-K experts in descending probability order
 *      (tie-breaking by raw logit, then ascending expert index).
 *   3. Renormalizes selected Top-K weights to sum to 1.0f when renorm != 0;
 *      otherwise preserves raw softmax probabilities in out->weights.
 *
 * Returns KIRA_MOE_OK on success, or negative KIRA_MOE_ERR_* code on error.
 */
int kira_moe_route_token(const float            *logits,
                         size_t                  n_experts,
                         size_t                  top_k,
                         int                     renorm,
                         kira_moe_token_route_t *out);

/*
 * Route a single token with deterministic uniform fallback on NaN/Inf logits:
 *   - Validates n_experts in [1, KIRA_MOE_MAX_EXPERTS] and top_k in [1, n_experts].
 *   - If logits are numerically valid, behaves identically to kira_moe_route_token()
 *     and sets *used_fallback = 0 (when used_fallback != NULL).
 *   - If logits contain NaN, +Inf, or all -Inf, falls back deterministically to
 *     uniform probabilities (1 / n_experts) over experts 0..top_k-1 (branchlessly
 *     clamped into [0, n_experts - 1]) with finite weights (1 / top_k when
 *     renorm != 0, else 1 / n_experts), and sets *used_fallback = 1.
 *
 * Returns KIRA_MOE_OK on normal or fallback routing, or KIRA_MOE_ERR_ARGS on
 * invalid arguments. Never produces NaN/Inf weights or OOB expert IDs.
 */
int kira_moe_route_token_safe(const float            *logits,
                              size_t                  n_experts,
                              size_t                  top_k,
                              int                     renorm,
                              kira_moe_token_route_t *out,
                              int                    *used_fallback);

/*
 * Dispatch a batch of n_tokens tokens to n_experts using Top-K routing
 * (with Top-K weight renormalization) and fixed per-expert token capacity.
 *
 * Layout:
 *   token_logits: [n_tokens, n_experts] row-major float array.
 *
 * Populates dispatch with:
 *   - Per-expert token assignment lists (up to capacity_per_expert entries).
 *   - Per-expert and global overflow/dropped token counts.
 *   - Switch-Transformer auxiliary load-balancing loss:
 *       aux_loss = n_experts * sum_{i=0}^{n_experts-1}(f_i * P_i)
 *     where f_i = selected_i / (n_tokens * top_k) and
 *           P_i = (1 / n_tokens) * sum_t softmax(logits_t)_i.
 *     For perfectly balanced uniform routing, aux_loss == 1.0f.
 *
 * Caller must release internal buffers with kira_moe_dispatch_free(dispatch)
 * after use (and before reusing the same struct in another dispatch call).
 */
int kira_moe_dispatch_batch(const float         *token_logits,
                            size_t               n_tokens,
                            size_t               n_experts,
                            size_t               top_k,
                            size_t               capacity_per_expert,
                            kira_moe_dispatch_t *dispatch);

/*
 * Extended batch dispatch allowing explicit control over weight
 * renormalization (renorm != 0 renormalizes Top-K weights to 1.0f).
 */
int kira_moe_dispatch_batch_ex(const float         *token_logits,
                               size_t               n_tokens,
                               size_t               n_experts,
                               size_t               top_k,
                               size_t               capacity_per_expert,
                               int                  renorm,
                               kira_moe_dispatch_t *dispatch);

/*
 * Release heap memory owned by a kira_moe_dispatch_t and zero the struct.
 * Safe to call on a zero-initialized struct or NULL pointer.
 */
void kira_moe_dispatch_free(kira_moe_dispatch_t *dispatch);

/*
 * Combine per-expert FFN outputs back into per-token output embeddings.
 *
 * Layouts:
 *   expert_outputs: array of n_experts pointers; expert_outputs[e] points to
 *                   a contiguous [dispatch->experts[e].count, d_model] float
 *                   buffer (may be NULL if dispatch->experts[e].count == 0).
 *   token_outputs : [dispatch->n_tokens, d_model] row-major output buffer
 *                   (zero-initialized by this function before accumulation).
 *
 * Accumulates: token_outputs[token_idx] += weight * expert_outputs[e][slot].
 * Dropped assignments contribute 0.0f.
 */
int kira_moe_combine_outputs(const kira_moe_dispatch_t *dispatch,
                             const float *const        *expert_outputs,
                             size_t                     d_model,
                             float                     *token_outputs);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MOE_ROUTER_H */
