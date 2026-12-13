#ifndef KIRA_LORA_H
#define KIRA_LORA_H

#include <stddef.h>
#include <stdbool.h>

/*
 * KiraOS v0.1.0-alpha KiraAI Local LoRA (Low-Rank Adaptation) Adapter Merger &
 * Runtime Hot-Swapper
 *
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 * All public symbols are prefixed with kira_lora_ / KIRA_LORA_ to avoid
 * symbol collisions with kira_gemm, kira_rope, or kira_gguf.
 *
 * Mathematical model:
 *   Base weight matrix:  W  in R^{out_dim x in_dim}  (row-major)
 *   Down-projection:     A  in R^{r x in_dim}        (row-major)
 *   Up-projection:       B  in R^{out_dim x r}       (row-major)
 *   Effective scale:     scale = strength * (alpha / (float)r)
 *   Merged weight:       W' = W + sign * scale * (B @ A),  sign in {+1, -1}
 *   Runtime forward:     y  = (W @ x) + scale * (B @ (A @ x))
 *
 * Hardening guarantees:
 *   - Rejects r == 0, zero dimensions, and integer-overflowing matrix products
 *     (r * in_dim, out_dim * r, out_dim * in_dim, and their byte sizes).
 *   - Rejects non-finite (NaN / Inf) alpha, strength, weights, and inputs
 *     before mutating output buffers.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define KIRA_LORA_OK             0
#define KIRA_LORA_ERR_ARGS      -1
#define KIRA_LORA_ERR_NOMEM     -2
#define KIRA_LORA_ERR_DIM       -3
#define KIRA_LORA_ERR_FULL      -4
#define KIRA_LORA_ERR_NOT_FOUND -5
#define KIRA_LORA_ERR_EXISTS    -6

/* Limits */
#define KIRA_LORA_NAME_MAX       64
#define KIRA_LORA_MAX_ADAPTERS   16

/*
 * Single LoRA adapter descriptor.
 *
 * Matrix memory layout (row-major):
 *   A: [r * in_dim]   element (k, i) at A[k * in_dim + i]
 *   B: [out_dim * r]  element (o, k) at B[o * r + k]
 */
typedef struct kira_lora_adapter {
    char   name[KIRA_LORA_NAME_MAX];
    size_t r;           /* LoRA rank (> 0) */
    float  alpha;       /* LoRA alpha scaling constant (finite) */
    size_t in_dim;      /* Input feature dimension (> 0) */
    size_t out_dim;     /* Output feature dimension (> 0) */
    float *A;           /* Down-projection matrix [r x in_dim] */
    float *B;           /* Up-projection matrix [out_dim x r] */
    float  strength;    /* Active runtime multiplier (default 1.0f, finite) */
    bool   owns_memory; /* True if A/B were allocated by kira_lora_adapter_init */
} kira_lora_adapter_t;

/*
 * Runtime hot-swapper bank managing multiple LoRA adapters bound to a common
 * (out_dim x in_dim) base weight matrix.
 */
typedef struct kira_lora_bank {
    size_t                     out_dim;
    size_t                     in_dim;
    const kira_lora_adapter_t *adapters[KIRA_LORA_MAX_ADAPTERS];
    size_t                     count;
    int                        merged_idx; /* Index currently merged into W, or -1 */
    int                        active_idx; /* Index active for unmerged forward, or -1 */
} kira_lora_bank_t;

/*
 * Allocates and initializes a LoRA adapter with zero-initialized A and B
 * matrices and default strength = 1.0f. Release with kira_lora_adapter_free().
 * Rejects r == 0, zero dimensions, non-finite alpha, and overflowing products.
 */
int kira_lora_adapter_init(kira_lora_adapter_t *ad,
                           const char *name,
                           size_t r,
                           float alpha,
                           size_t in_dim,
                           size_t out_dim);

/*
 * Binds a LoRA adapter descriptor to caller-owned A [r x in_dim] and
 * B [out_dim x r] buffers without allocating memory (owns_memory = false).
 * Rejects r == 0, zero dimensions, overflowing products, and non-finite
 * alpha, strength, or A/B weight elements.
 */
int kira_lora_adapter_bind(kira_lora_adapter_t *ad,
                           const char *name,
                           size_t r,
                           float alpha,
                           size_t in_dim,
                           size_t out_dim,
                           float *A,
                           float *B,
                           float strength);

/*
 * Releases owned A/B buffers (if owns_memory is true) and zeroes the struct.
 */
void kira_lora_adapter_free(kira_lora_adapter_t *ad);

/*
 * Updates the active multiplier `strength` on an adapter.
 */
int kira_lora_set_strength(kira_lora_adapter_t *ad, float strength);

/*
 * Returns the effective LoRA scaling factor: strength * (alpha / r).
 * Returns 0.0f if ad is NULL, r == 0, or the scale is non-finite.
 */
float kira_lora_effective_scale(const kira_lora_adapter_t *ad);

/*
 * In-place merges (sign == +1) or unmerges (sign == -1) a LoRA adapter into
 * base weight matrix W [out_dim x in_dim] (row-major):
 *   sign == +1: W += scale * (B @ A)
 *   sign == -1: W -= scale * (B @ A)
 *
 * Returns KIRA_LORA_OK on success, or KIRA_LORA_ERR_ARGS on invalid/non-finite inputs.
 */
int kira_lora_merge_weights(float *W,
                            const kira_lora_adapter_t *ad,
                            int sign);

/*
 * Computes the low-rank runtime residual without modifying base weights:
 *   y_out += scale * (B @ (A @ x))
 *
 * x has length ad->in_dim; y_out has length ad->out_dim (accumulated in-place).
 * Complexity: O(r * (in_dim + out_dim)) instead of O(out_dim * in_dim).
 */
int kira_lora_forward_add(const kira_lora_adapter_t *ad,
                          const float *x,
                          float *y_out);

/*
 * Composes multiple LoRA adapters sequentially onto y_out without modifying W:
 *   for i in [0, count): y_out += scale_i * (B_i @ (A_i @ x))
 */
int kira_lora_forward_multi_add(const kira_lora_adapter_t *const *adapters,
                                size_t count,
                                const float *x,
                                float *y_out);

/*
 * Computes dense row-major matrix-vector product: y_out = W @ x.
 * W is [out_dim x in_dim], x is [in_dim], y_out is [out_dim].
 */
int kira_lora_matvec_f32(const float *W,
                         size_t out_dim,
                         size_t in_dim,
                         const float *x,
                         float *y_out);

/*
 * Initializes a hot-swapper bank for layers with shape [out_dim x in_dim].
 */
int kira_lora_bank_init(kira_lora_bank_t *bank,
                        size_t out_dim,
                        size_t in_dim);

/*
 * Registers a non-owning pointer to an adapter in the bank.
 * Adapter dimensions must match bank->out_dim and bank->in_dim and its name
 * must be unique within the bank.
 */
int kira_lora_bank_register(kira_lora_bank_t *bank,
                            const kira_lora_adapter_t *ad);

/*
 * Looks up a registered adapter by name. Returns NULL if not found.
 */
const kira_lora_adapter_t *kira_lora_bank_find(const kira_lora_bank_t *bank,
                                               const char *name);

/*
 * Hot-swaps the adapter merged into base weight matrix W:
 *   1. If an adapter is currently merged into W, unmerges it (sign = -1).
 *   2. If next_name != NULL, locates and merges the target adapter (sign = +1).
 *      If next_name == NULL, leaves W restored to clean base weights.
 */
int kira_lora_hotswap_merged(kira_lora_bank_t *bank,
                             float *W,
                             const char *next_name);

/*
 * Zero-copy O(1) runtime hot-swap: selects the active adapter by name (or NULL
 * to deactivate) without modifying base weights W.
 */
int kira_lora_hotswap_active(kira_lora_bank_t *bank,
                             const char *next_name);

/*
 * Applies the currently active (unmerged) adapter in the bank to y_out:
 *   if active adapter exists: y_out += scale * (B @ (A @ x))
 *   else: no-op returning KIRA_LORA_OK.
 */
int kira_lora_bank_forward_add(const kira_lora_bank_t *bank,
                               const float *x,
                               float *y_out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LORA_H */
