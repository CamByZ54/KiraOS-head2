#ifndef KIRA_SAMPLER_H
#define KIRA_SAMPLER_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 KiraAI Local LLM Token Sampler
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 *
 * Features:
 *   - Deterministic xoshiro256** 64-bit PRNG seeded via SplitMix64.
 *   - Repetition penalty (positive logits divided, negative logits multiplied)
 *     deduplicated across recent token history.
 *   - Greedy argmax fast path when temperature <= 0.0f.
 *   - Numerically stable temperature-scaled softmax (max-logit subtraction,
 *     NaN/-Inf masking, and +Inf clamping).
 *   - Composable Top-K, Min-P (p >= min_p * max_p), and Top-P nucleus filters.
 *   - Renormalization and weighted categorical sampling.
 *   - Adaptive thinking-token budget gate FSM (kira_think_gate_t) driven
 *     strictly by verified special-token IDs.
 *   - RFC-W30-T4 J4 zero-alloc Top-nσ + DRY sampler (0 B heap, 0 B static BSS).
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Sentinel return value on invalid arguments or allocation failure */
#define KIRA_SAMPLER_INVALID_TOKEN (-1)

/* Status codes for helper routines */
#define KIRA_SAMPLER_OK            0
#define KIRA_SAMPLER_ERR_ARGS     -1

/* Deterministic xoshiro256** PRNG state */
typedef struct kira_sampler_rng {
    uint64_t s[4];
} kira_sampler_rng_t;

/* Token sampling hyperparameters */
typedef struct kira_sampler_params {
    float    temperature; /* <= 0.0f selects greedy argmax; > 0.0f scales logits */
    uint32_t top_k;       /* 0 disables Top-K; > 0 keeps top K candidates        */
    float    top_p;       /* (0, 1] nucleus mass cutoff; 1.0 disables; invalid rejected */
    float    min_p;       /* (0, 1] keeps p >= min_p * max_p; <= 0 disables      */
    float    rep_penalty; /* > 1.0f penalizes tokens in recent_tokens            */
} kira_sampler_params_t;

/*
 * Returns sensible default sampling parameters:
 *   temperature = 0.8f, top_k = 40, top_p = 0.95f,
 *   min_p = 0.05f, rep_penalty = 1.1f.
 */
kira_sampler_params_t kira_sampler_params_default(void);

/*
 * Seeds the xoshiro256** PRNG deterministically from a 64-bit seed
 * using SplitMix64 state expansion.
 */
void kira_sampler_rng_seed(kira_sampler_rng_t *rng, uint64_t seed);

/*
 * Advances the xoshiro256** state and returns a uniform 64-bit unsigned integer.
 */
uint64_t kira_sampler_rng_u64(kira_sampler_rng_t *rng);

/*
 * Advances the xoshiro256** state and returns a uniform float in [0.0f, 1.0f).
 */
float kira_sampler_rng_f32(kira_sampler_rng_t *rng);

/*
 * Applies repetition penalty in-place to logits[0..vocab_size-1] for each
 * unique in-range token ID present in recent_tokens[0..recent_len-1].
 * When rep_penalty > 1.0f: positive logits are divided by rep_penalty,
 * negative logits are multiplied by rep_penalty.
 */
void kira_sampler_apply_rep_penalty(float *logits,
                                    size_t vocab_size,
                                    const uint32_t *recent_tokens,
                                    size_t recent_len,
                                    float rep_penalty);

/*
 * Returns the token ID with the maximum logit (lowest ID on ties),
 * or KIRA_SAMPLER_INVALID_TOKEN on invalid arguments.
 */
int32_t kira_sampler_argmax(const float *logits, size_t vocab_size);

/*
 * Computes numerically stable temperature-scaled softmax into probs_out.
 * Returns KIRA_SAMPLER_OK on success or KIRA_SAMPLER_ERR_ARGS on invalid input.
 */
int kira_sampler_softmax(const float *logits,
                         float *probs_out,
                         size_t vocab_size,
                         float temperature);

/*
 * Executes the full KiraAI token sampling pipeline:
 *   1. Repetition penalty over recent_tokens (when rep_penalty > 1.0f).
 *   2. Greedy argmax when temperature <= 0.0f.
 *   3. Temperature scaling + numerically stable softmax.
 *   4. Top-K filtering, Min-P filtering (p >= min_p * max_p), and Top-P nucleus.
 *   5. Renormalization and weighted random draw using rng.
 *
 * Does not mutate the caller's logits buffer.
 * Returns the selected token ID in [0, vocab_size - 1], or
 * KIRA_SAMPLER_INVALID_TOKEN on invalid arguments or allocation failure.
 */
int32_t kira_sampler_sample(const float *logits,
                            size_t vocab_size,
                            const uint32_t *recent_tokens,
                            size_t recent_len,
                            const kira_sampler_params_t *params,
                            kira_sampler_rng_t *rng);

/* Adaptive thinking-token budget gate FSM states */
typedef enum {
    KIRA_THINK_IDLE        = 0,
    KIRA_THINK_COUNTING    = 1,
    KIRA_THINK_SOFT_WARN   = 2,
    KIRA_THINK_FORCE_CLOSE = 3
} kira_think_state_t;

/* Adaptive thinking-token budget gate state */
typedef struct {
    kira_think_state_t state;
    uint32_t           tok_open_id;
    uint32_t           tok_close_id;
    uint32_t           tok_nl_id;
    uint32_t           budget;
    uint32_t           used;
} kira_think_gate_t;

/*
 * Initializes an adaptive thinking-token gate FSM.
 * Transitions are driven strictly by verified special-token IDs
 * (tok_open_id and tok_close_id must be distinct).
 * Returns KIRA_SAMPLER_OK on success or KIRA_SAMPLER_ERR_ARGS on invalid input.
 */
int kira_think_gate_init(kira_think_gate_t *g,
                         uint32_t tok_open_id,
                         uint32_t tok_close_id,
                         uint32_t tok_nl_id,
                         uint32_t budget);

/*
 * Advances the thinking-token gate FSM using the last emitted token ID and,
 * when in KIRA_THINK_FORCE_CLOSE, biases logits[tok_close_id] to dominate
 * (clamping all other logits safely and bounds-checked against vocab_size).
 * Returns KIRA_SAMPLER_OK on success or KIRA_SAMPLER_ERR_ARGS on invalid input.
 */
int kira_think_gate_apply(kira_think_gate_t *g,
                          float *logits,
                          size_t vocab_size,
                          uint32_t last_tok_id);

/* Entropy abstention gate status codes (RFC-W23-T4 D12) */
typedef enum {
    KIRA_ENTROPY_OK       =  0,
    KIRA_ABSTAIN_LOW_CONF =  1,
    KIRA_ENTROPY_ERR_NAN  = -1
} kira_entropy_status_t;

/*
 * Evaluates top-K (K = min(n_vocab, 20)) Shannon entropy in bits over
 * numerically stable softmax probabilities to gate low-confidence command
 * or path spans.
 *
 * Validates logits != NULL, n_vocab > 0, and isfinite(logits[i]) across all
 * elements (returning KIRA_ENTROPY_ERR_NAN immediately on any NaN/Inf).
 * Writes computed entropy H (bits) to *out_entropy when non-NULL.
 * Returns KIRA_ABSTAIN_LOW_CONF if is_cmd_or_path_span && H > max_entropy_bits,
 * otherwise KIRA_ENTROPY_OK.
 */
kira_entropy_status_t kira_sampler_entropy_gate(const float *logits,
                                                size_t n_vocab,
                                                float max_entropy_bits,
                                                int is_cmd_or_path_span,
                                                float *out_entropy);

/* Extended parameters for RFC-W30-T4 J4 Zero-Alloc Top-nσ + DRY Sampler */
typedef struct {
    float    top_nsigma;
    float    dry_multiplier;
    float    dry_base;
    uint16_t dry_min_len;
} kira_sampler_ext_t;

/*
 * Zero-allocation Top-nσ + DRY token sampler (0 B heap, 0 B static BSS).
 * Uses a stack-only open-addressing repetition set (512 slots, <=256 unique),
 * shifted double mean/variance Top-nσ pre-softmax cutoff, bounded DRY suffix
 * penalty, and a 256-entry stack min-heap before softmax + sampling.
 * Falls back to greedy argmax if temperature <= 0.0f or rng == NULL.
 * Returns selected token ID in [0, vocab_size - 1], or -1 on invalid/all-NaN.
 */
int32_t kira_sampler_sample_zeroalloc(const float *logits,
                                      size_t vocab_size,
                                      const uint32_t *recent,
                                      size_t recent_len,
                                      const kira_sampler_params_t *p,
                                      const kira_sampler_ext_t *ext,
                                      kira_sampler_rng_t *rng);

/*
 * Self-test for RFC-W30-T4 J4 zero-alloc sampler. Returns 0 on PASS.
 */
int kira_sampler_w30_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SAMPLER_H */
