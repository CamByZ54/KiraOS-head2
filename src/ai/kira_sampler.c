#include "kira_sampler.h"

#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

/* Stack scratch threshold to avoid heap allocation for small/medium vocabs */
#define KIRA_SAMPLER_STACK_CAP 1024U

/* Hard upper bound on vocabulary size to prevent oversized allocations/overflows */
#define KIRA_SAMPLER_MAX_VOCAB (16U * 1024U * 1024U)

/* Dominating logit bias used during KIRA_THINK_FORCE_CLOSE */
#define KIRA_THINK_FORCE_CLOSE_BIAS  1e6f
#define KIRA_THINK_FORCE_OTHER_CLAMP (-1e6f)

typedef struct kira_sampler_cand {
    uint32_t id;
    float    val;
} kira_sampler_cand_t;

static inline uint64_t kira_sampler_rotl64(uint64_t x, int k) {
    const unsigned r = (unsigned)k & 63U;
    return (r == 0U) ? x : ((x << r) | (x >> (64U - r)));
}

static uint64_t kira_sampler_splitmix64(uint64_t *state) {
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

/*
 * Sanitizes a raw logit for argmax and softmax:
 *   - NaN or -Inf -> -INFINITY (masked; never beats finite logits, 0 prob)
 *   - +Inf        -> FLT_MAX   (clamped to largest finite float; avoids Inf-Inf)
 *   - finite      -> unchanged
 */
static inline float kira_sampler_sanitize_logit(float x) {
    if (isnan(x)) {
        return -INFINITY;
    }
    if (isinf(x)) {
        return (x > 0.0f) ? FLT_MAX : -INFINITY;
    }
    return x;
}

static inline void kira_sampler_penalize_logit(float *val, float rep_penalty) {
    if (val == NULL || !isfinite(rep_penalty) || rep_penalty <= 1.0f) {
        return;
    }
    float x = *val;
    if (!isfinite(x)) {
        return;
    }
    if (x > 0.0f) {
        double scaled = (double)x / (double)rep_penalty;
        x = isfinite(scaled) ? (float)scaled : 0.0f;
    } else if (x < 0.0f) {
        double scaled = (double)x * (double)rep_penalty;
        x = (!isfinite(scaled) || scaled < -(double)FLT_MAX) ? -FLT_MAX : (float)scaled;
    }
    *val = x;
}

static int kira_sampler_cand_cmp_desc(const void *a, const void *b) {
    const kira_sampler_cand_t *ca = (const kira_sampler_cand_t *)a;
    const kira_sampler_cand_t *cb = (const kira_sampler_cand_t *)b;
    const float va = isfinite(ca->val) ? ca->val : -FLT_MAX;
    const float vb = isfinite(cb->val) ? cb->val : -FLT_MAX;
    if (va < vb) {
        return 1;
    }
    if (va > vb) {
        return -1;
    }
    if (ca->id < cb->id) {
        return -1;
    }
    if (ca->id > cb->id) {
        return 1;
    }
    return 0;
}

kira_sampler_params_t kira_sampler_params_default(void) {
    kira_sampler_params_t p;
    p.temperature = 0.8f;
    p.top_k       = 40U;
    p.top_p       = 0.95f;
    p.min_p       = 0.05f;
    p.rep_penalty = 1.1f;
    return p;
}

void kira_sampler_rng_seed(kira_sampler_rng_t *rng, uint64_t seed) {
    if (rng == NULL) {
        return;
    }
    uint64_t sm = seed;
    rng->s[0] = kira_sampler_splitmix64(&sm);
    rng->s[1] = kira_sampler_splitmix64(&sm);
    rng->s[2] = kira_sampler_splitmix64(&sm);
    rng->s[3] = kira_sampler_splitmix64(&sm);

    /* Ensure the state is never all-zero */
    if ((rng->s[0] | rng->s[1] | rng->s[2] | rng->s[3]) == 0U) {
        rng->s[0] = UINT64_C(0x9E3779B97F4A7C15);
    }
}

uint64_t kira_sampler_rng_u64(kira_sampler_rng_t *rng) {
    if (rng == NULL) {
        return 0U;
    }
    if ((rng->s[0] | rng->s[1] | rng->s[2] | rng->s[3]) == 0U) {
        kira_sampler_rng_seed(rng, UINT64_C(0x9E3779B97F4A7C15));
    }
    const uint64_t result = kira_sampler_rotl64(rng->s[1] * 5U, 7) * 9U;
    const uint64_t t      = rng->s[1] << 17;

    rng->s[2] ^= rng->s[0];
    rng->s[3] ^= rng->s[1];
    rng->s[1] ^= rng->s[2];
    rng->s[0] ^= rng->s[3];

    rng->s[2] ^= t;
    rng->s[3] = kira_sampler_rotl64(rng->s[3], 45);

    return result;
}

float kira_sampler_rng_f32(kira_sampler_rng_t *rng) {
    /* Top 24 bits mapped uniformly into [0.0f, 1.0f) */
    const uint64_t r = kira_sampler_rng_u64(rng);
    return (float)(r >> 40) * (1.0f / 16777216.0f);
}

void kira_sampler_apply_rep_penalty(float *logits,
                                    size_t vocab_size,
                                    const uint32_t *recent_tokens,
                                    size_t recent_len,
                                    float rep_penalty) {
    if (logits == NULL || vocab_size == 0U || vocab_size > KIRA_SAMPLER_MAX_VOCAB ||
        recent_tokens == NULL || recent_len == 0U ||
        !isfinite(rep_penalty) || rep_penalty <= 1.0f) {
        return;
    }

    uint8_t stack_seen[KIRA_SAMPLER_STACK_CAP];
    uint8_t *seen = stack_seen;
    bool heap_seen = false;

    if (vocab_size > KIRA_SAMPLER_STACK_CAP) {
        seen = (uint8_t *)calloc(vocab_size, sizeof(uint8_t));
        if (seen == NULL) {
            /* Fallback without deduplication allocation if OOM */
            for (size_t i = 0U; i < recent_len; ++i) {
                uint32_t tok = recent_tokens[i];
                if ((size_t)tok >= vocab_size) {
                    continue;
                }
                bool dup = false;
                for (size_t j = 0U; j < i; ++j) {
                    if (recent_tokens[j] == tok) {
                        dup = true;
                        break;
                    }
                }
                if (dup) {
                    continue;
                }
                kira_sampler_penalize_logit(&logits[tok], rep_penalty);
            }
            return;
        }
        heap_seen = true;
    } else {
        memset(seen, 0, vocab_size);
    }

    for (size_t i = 0U; i < recent_len; ++i) {
        uint32_t tok = recent_tokens[i];
        if ((size_t)tok >= vocab_size || seen[tok] != 0U) {
            continue;
        }
        seen[tok] = 1U;
        kira_sampler_penalize_logit(&logits[tok], rep_penalty);
    }

    if (heap_seen) {
        free(seen);
    }
}

int32_t kira_sampler_argmax(const float *logits, size_t vocab_size) {
    if (logits == NULL || vocab_size == 0U || vocab_size > KIRA_SAMPLER_MAX_VOCAB) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    bool     has_valid = false;
    uint32_t best_id   = 0U;
    float    best_val  = -INFINITY;

    for (size_t i = 0U; i < vocab_size; ++i) {
        float v = kira_sampler_sanitize_logit(logits[i]);
        if (!isfinite(v)) {
            continue;
        }
        if (!has_valid || v > best_val) {
            best_val  = v;
            best_id   = (uint32_t)i;
            has_valid = true;
        }
    }

    if (!has_valid || (size_t)best_id >= vocab_size) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    return (int32_t)best_id;
}

int kira_sampler_softmax(const float *logits,
                         float *probs_out,
                         size_t vocab_size,
                         float temperature) {
    if (logits == NULL || probs_out == NULL ||
        vocab_size == 0U || vocab_size > KIRA_SAMPLER_MAX_VOCAB ||
        !isfinite(temperature) || temperature <= 0.0f) {
        return KIRA_SAMPLER_ERR_ARGS;
    }

    const double temp = (double)temperature;
    double max_scaled = -DBL_MAX;
    bool has_valid = false;

    for (size_t i = 0U; i < vocab_size; ++i) {
        float s = kira_sampler_sanitize_logit(logits[i]);
        if (!isfinite(s)) {
            continue;
        }
        double v = (double)s / temp;
        if (!isfinite(v)) {
            continue;
        }
        if (!has_valid || v > max_scaled) {
            max_scaled = v;
            has_valid = true;
        }
    }

    if (!has_valid || !isfinite(max_scaled)) {
        /* All logits were NaN or -Inf: fall back to a valid uniform distribution */
        const float uniform = 1.0f / (float)vocab_size;
        for (size_t i = 0U; i < vocab_size; ++i) {
            probs_out[i] = uniform;
        }
        return KIRA_SAMPLER_OK;
    }

    double sum_exp = 0.0;
    for (size_t i = 0U; i < vocab_size; ++i) {
        float s = kira_sampler_sanitize_logit(logits[i]);
        if (!isfinite(s)) {
            probs_out[i] = 0.0f;
            continue;
        }
        double v = (double)s / temp;
        double e = isfinite(v) ? exp(v - max_scaled) : 0.0;
        if (!isfinite(e) || e < 0.0) {
            e = 0.0;
        }
        probs_out[i] = (float)e;
        sum_exp += e;
    }

    if (sum_exp <= 0.0 || !isfinite(sum_exp)) {
        const float uniform = 1.0f / (float)vocab_size;
        for (size_t i = 0U; i < vocab_size; ++i) {
            probs_out[i] = uniform;
        }
        return KIRA_SAMPLER_OK;
    }

    const double inv_sum = 1.0 / sum_exp;
    if (!isfinite(inv_sum) || inv_sum <= 0.0) {
        const float uniform = 1.0f / (float)vocab_size;
        for (size_t i = 0U; i < vocab_size; ++i) {
            probs_out[i] = uniform;
        }
        return KIRA_SAMPLER_OK;
    }
    for (size_t i = 0U; i < vocab_size; ++i) {
        double p = (double)probs_out[i] * inv_sum;
        if (!isfinite(p) || p < 0.0) {
            p = 0.0;
        } else if (p > 1.0) {
            p = 1.0;
        }
        probs_out[i] = (float)p;
    }

    return KIRA_SAMPLER_OK;
}

int32_t kira_sampler_sample(const float *logits,
                            size_t vocab_size,
                            const uint32_t *recent_tokens,
                            size_t recent_len,
                            const kira_sampler_params_t *params,
                            kira_sampler_rng_t *rng) {
    if (logits == NULL || vocab_size == 0U || vocab_size > KIRA_SAMPLER_MAX_VOCAB ||
        params == NULL) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }
    if (!isfinite(params->temperature)) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }
    if (!isfinite(params->top_p) || params->top_p <= 0.0f || params->top_p > 1.0f) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }
    if (!isfinite(params->min_p) || params->min_p < 0.0f || params->min_p > 1.0f) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }
    if (!isfinite(params->rep_penalty) || params->rep_penalty <= 0.0f) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }
    if (params->temperature > 0.0f && rng == NULL) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    float stack_logits[KIRA_SAMPLER_STACK_CAP];
    float *work_logits = stack_logits;
    bool heap_logits = false;

    if (vocab_size > KIRA_SAMPLER_STACK_CAP) {
        if (vocab_size > SIZE_MAX / sizeof(float)) {
            return KIRA_SAMPLER_INVALID_TOKEN;
        }
        work_logits = (float *)malloc(vocab_size * sizeof(float));
        if (work_logits == NULL) {
            return KIRA_SAMPLER_INVALID_TOKEN;
        }
        heap_logits = true;
    }

    for (size_t i = 0U; i < vocab_size; ++i) {
        work_logits[i] = kira_sampler_sanitize_logit(logits[i]);
    }

    /* Step 1: Repetition penalty */
    if (isfinite(params->rep_penalty) && params->rep_penalty > 1.0f &&
        recent_tokens != NULL && recent_len > 0U) {
        kira_sampler_apply_rep_penalty(work_logits, vocab_size,
                                       recent_tokens, recent_len,
                                       params->rep_penalty);
    }

    /* Step 2: Greedy argmax when temperature <= 0.0f */
    if (params->temperature <= 0.0f) {
        int32_t best = kira_sampler_argmax(work_logits, vocab_size);
        if (heap_logits) {
            free(work_logits);
        }
        return best;
    }

    /* Step 3: Temperature scaling + numerically stable softmax */
    if (kira_sampler_softmax(work_logits, work_logits, vocab_size,
                             params->temperature) != KIRA_SAMPLER_OK) {
        if (heap_logits) {
            free(work_logits);
        }
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    /* Build candidate array and sort descending by probability */
    kira_sampler_cand_t stack_cands[KIRA_SAMPLER_STACK_CAP];
    kira_sampler_cand_t *cands = stack_cands;
    bool heap_cands = false;

    if (vocab_size > KIRA_SAMPLER_STACK_CAP) {
        if (vocab_size > SIZE_MAX / sizeof(kira_sampler_cand_t)) {
            if (heap_logits) {
                free(work_logits);
            }
            return KIRA_SAMPLER_INVALID_TOKEN;
        }
        cands = (kira_sampler_cand_t *)malloc(vocab_size * sizeof(kira_sampler_cand_t));
        if (cands == NULL) {
            if (heap_logits) {
                free(work_logits);
            }
            return KIRA_SAMPLER_INVALID_TOKEN;
        }
        heap_cands = true;
    }

    for (size_t i = 0U; i < vocab_size; ++i) {
        cands[i].id  = (uint32_t)i;
        cands[i].val = (isfinite(work_logits[i]) && work_logits[i] >= 0.0f)
                           ? work_logits[i]
                           : 0.0f;
    }

    if (heap_logits) {
        free(work_logits);
        work_logits = NULL;
    }

    qsort(cands, vocab_size, sizeof(kira_sampler_cand_t), kira_sampler_cand_cmp_desc);

    size_t count = vocab_size;

    /* Step 4a: Top-K filtering */
    if (params->top_k > 0U && (size_t)params->top_k < count) {
        count = (size_t)params->top_k;
    }

    /* Step 4b: Min-P filtering (p >= min_p * max_p), always keeping top-1 */
    if (params->min_p > 0.0f) {
        const float max_p     = (cands[0].val > 0.0f) ? cands[0].val : 0.0f;
        const float threshold = params->min_p * max_p;
        size_t keep = 1U;
        for (size_t i = 1U; i < count; ++i) {
            if (cands[i].val >= threshold) {
                keep = i + 1U;
            } else {
                break; /* Sorted descending */
            }
        }
        count = keep;
    }

    /* Step 4c: Top-P nucleus truncation over surviving probability mass */
    if (params->top_p < 1.0f && count > 1U) {
        double mass = 0.0;
        for (size_t i = 0U; i < count; ++i) {
            if (isfinite(cands[i].val) && cands[i].val > 0.0f) {
                mass += (double)cands[i].val;
            }
        }
        if (isfinite(mass) && mass > 0.0) {
            const double target_mass = (double)params->top_p * mass;
            double cum = 0.0;
            size_t keep = count;
            for (size_t i = 0U; i < count; ++i) {
                if (isfinite(cands[i].val) && cands[i].val > 0.0f) {
                    cum += (double)cands[i].val;
                }
                if (cum >= target_mass) {
                    keep = i + 1U;
                    break;
                }
            }
            if (keep < 1U) {
                keep = 1U;
            }
            count = keep;
        }
    }

    /* Step 5: Renormalization & weighted random draw */
    double total_p = 0.0;
    for (size_t i = 0U; i < count; ++i) {
        if (isfinite(cands[i].val) && cands[i].val > 0.0f) {
            total_p += (double)cands[i].val;
        }
    }

    int32_t selected = (int32_t)cands[0].id;
    const double inv_total = (isfinite(total_p) && total_p > 0.0) ? (1.0 / total_p) : 0.0;
    if (count > 1U && isfinite(inv_total) && inv_total > 0.0) {
        const double u = (double)kira_sampler_rng_f32(rng);
        double cdf = 0.0;
        for (size_t i = 0U; i < count; ++i) {
            if (!isfinite(cands[i].val) || cands[i].val <= 0.0f) {
                break;
            }
            selected = (int32_t)cands[i].id;
            cdf += (double)cands[i].val * inv_total;
            if (u < cdf) {
                break;
            }
        }
    } else if (count > 1U) {
        /* Degenerate all-zero probabilities: draw uniformly from surviving set */
        const uint64_t idx = kira_sampler_rng_u64(rng) % (uint64_t)count;
        selected = (int32_t)cands[idx].id;
    }

    if (heap_cands) {
        free(cands);
    }

    if (selected < 0 || (size_t)selected >= vocab_size) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    return selected;
}

static void kira_think_gate_bias_close(float *logits,
                                       size_t vocab_size,
                                       uint32_t tok_close_id) {
    for (size_t i = 0U; i < vocab_size; ++i) {
        if (i == (size_t)tok_close_id) {
            logits[i] = KIRA_THINK_FORCE_CLOSE_BIAS;
        } else {
            logits[i] = KIRA_THINK_FORCE_OTHER_CLAMP;
        }
    }
}

int kira_think_gate_init(kira_think_gate_t *g,
                         uint32_t tok_open_id,
                         uint32_t tok_close_id,
                         uint32_t tok_nl_id,
                         uint32_t budget) {
    if (g == NULL || tok_open_id == tok_close_id) {
        return KIRA_SAMPLER_ERR_ARGS;
    }

    g->state        = KIRA_THINK_IDLE;
    g->tok_open_id  = tok_open_id;
    g->tok_close_id = tok_close_id;
    g->tok_nl_id    = tok_nl_id;
    g->budget       = budget;
    g->used         = 0U;
    return KIRA_SAMPLER_OK;
}

int kira_think_gate_apply(kira_think_gate_t *g,
                          float *logits,
                          size_t vocab_size,
                          uint32_t last_tok_id) {
    if (g == NULL || logits == NULL ||
        vocab_size == 0U || vocab_size > KIRA_SAMPLER_MAX_VOCAB ||
        g->tok_open_id == g->tok_close_id ||
        (size_t)g->tok_open_id >= vocab_size ||
        (size_t)g->tok_close_id >= vocab_size) {
        return KIRA_SAMPLER_ERR_ARGS;
    }

    const uint64_t soft_thresh = ((uint64_t)g->budget * 80U) / 100U;

    switch (g->state) {
    case KIRA_THINK_IDLE:
        if (last_tok_id == g->tok_open_id) {
            g->used = 0U;
            if (g->budget == 0U) {
                g->state = KIRA_THINK_FORCE_CLOSE;
                kira_think_gate_bias_close(logits, vocab_size, g->tok_close_id);
            } else {
                g->state = KIRA_THINK_COUNTING;
            }
        }
        return KIRA_SAMPLER_OK;

    case KIRA_THINK_COUNTING:
    case KIRA_THINK_SOFT_WARN:
        if (last_tok_id == g->tok_close_id) {
            g->state = KIRA_THINK_IDLE;
            return KIRA_SAMPLER_OK;
        }
        if (g->used < UINT32_MAX) {
            g->used++;
        }
        if (g->used >= g->budget) {
            g->state = KIRA_THINK_FORCE_CLOSE;
            kira_think_gate_bias_close(logits, vocab_size, g->tok_close_id);
            return KIRA_SAMPLER_OK;
        }
        if (g->state == KIRA_THINK_COUNTING && (uint64_t)g->used >= soft_thresh) {
            g->state = KIRA_THINK_SOFT_WARN;
        }
        if (g->state == KIRA_THINK_SOFT_WARN && last_tok_id == g->tok_nl_id) {
            g->state = KIRA_THINK_FORCE_CLOSE;
            kira_think_gate_bias_close(logits, vocab_size, g->tok_close_id);
        }
        return KIRA_SAMPLER_OK;

    case KIRA_THINK_FORCE_CLOSE:
        if (last_tok_id == g->tok_close_id) {
            g->state = KIRA_THINK_IDLE;
            return KIRA_SAMPLER_OK;
        }
        if (g->used < UINT32_MAX) {
            g->used++;
        }
        kira_think_gate_bias_close(logits, vocab_size, g->tok_close_id);
        return KIRA_SAMPLER_OK;

    default:
        return KIRA_SAMPLER_ERR_ARGS;
    }
}

/* Top-K cap for entropy abstention gate */
#define KIRA_ENTROPY_TOP_K 20U

kira_entropy_status_t kira_sampler_entropy_gate(const float *logits,
                                                size_t n_vocab,
                                                float max_entropy_bits,
                                                int is_cmd_or_path_span,
                                                float *out_entropy) {
    if (logits == NULL || n_vocab == 0U || n_vocab > KIRA_SAMPLER_MAX_VOCAB ||
        !isfinite(max_entropy_bits) || max_entropy_bits < 0.0f) {
        return KIRA_ENTROPY_ERR_NAN;
    }

    const size_t k_cap = (n_vocab < KIRA_ENTROPY_TOP_K) ? n_vocab : KIRA_ENTROPY_TOP_K;
    float top_k[KIRA_ENTROPY_TOP_K];
    size_t k_len = 0U;

    /* Validate all logits for finiteness and maintain descending top-K buffer */
    for (size_t i = 0U; i < n_vocab; ++i) {
        const float v = logits[i];
        if (!isfinite(v)) {
            return KIRA_ENTROPY_ERR_NAN;
        }
        if (k_len < k_cap) {
            size_t pos = k_len;
            while (pos > 0U && v > top_k[pos - 1U]) {
                top_k[pos] = top_k[pos - 1U];
                --pos;
            }
            top_k[pos] = v;
            ++k_len;
        } else if (v > top_k[k_cap - 1U]) {
            size_t pos = k_cap - 1U;
            while (pos > 0U && v > top_k[pos - 1U]) {
                top_k[pos] = top_k[pos - 1U];
                --pos;
            }
            top_k[pos] = v;
        }
    }

    /* Numerically stable softmax over top-K logits in double precision */
    const double max_v = (double)top_k[0];
    double exps[KIRA_ENTROPY_TOP_K];
    double sum_exp = 0.0;

    for (size_t i = 0U; i < k_len; ++i) {
        double e = exp((double)top_k[i] - max_v);
        if (!isfinite(e) || e < 0.0) {
            e = 0.0;
        }
        exps[i] = e;
        sum_exp += e;
    }

    if (!isfinite(sum_exp) || sum_exp <= 0.0) {
        return KIRA_ENTROPY_ERR_NAN;
    }

    /* Shannon entropy H = -sum(p * log2(p)) in bits */
    const double inv_sum = 1.0 / sum_exp;
    if (!isfinite(inv_sum) || inv_sum <= 0.0) {
        return KIRA_ENTROPY_ERR_NAN;
    }
    double h = 0.0;
    for (size_t i = 0U; i < k_len; ++i) {
        const double p = exps[i] * inv_sum;
        if (p > 0.0 && isfinite(p)) {
            const double term = p * log2(p);
            if (isfinite(term)) {
                h -= term;
            }
        }
    }
    if (!isfinite(h)) {
        return KIRA_ENTROPY_ERR_NAN;
    }
    if (h <= 0.0) {
        h = 0.0;
    }

    const float h_f32 = (float)h;
    if (out_entropy != NULL) {
        *out_entropy = h_f32;
    }

    if (is_cmd_or_path_span && h_f32 > max_entropy_bits) {
        return KIRA_ABSTAIN_LOW_CONF;
    }

    return KIRA_ENTROPY_OK;
}

/* =========================================================================
 * Zero-Alloc Top-nσ + DRY Sampler (0 B heap, 0 B static BSS)
 * ========================================================================= */

#define KIRA_ZA_REP_CAP   512U
#define KIRA_ZA_REP_MASK  (KIRA_ZA_REP_CAP - 1U)
#define KIRA_ZA_REP_MAX   256U
#define KIRA_ZA_HEAP_CAP  256U
#define KIRA_ZA_DRY_CAP   256U
#define KIRA_ZA_DRY_MASK  (KIRA_ZA_DRY_CAP - 1U)
#define KIRA_ZA_DRY_MAX   128U
#define KIRA_ZA_DRY_WIN   256U
#define KIRA_ZA_DRY_MLEN  64U

static inline uint32_t kira_za_hash_u32(uint32_t x) {
    return (x * UINT32_C(2654435761)) >> 23;
}

static inline bool kira_za_rep_contains(const uint32_t *keys,
                                        const uint8_t *used,
                                        uint32_t tok) {
    uint32_t h = kira_za_hash_u32(tok);
    for (size_t step = 0U; step < KIRA_ZA_REP_CAP; ++step) {
        uint32_t idx = (h + (uint32_t)step) & KIRA_ZA_REP_MASK;
        if (used[idx] == 0U) {
            return false;
        }
        if (keys[idx] == tok) {
            return true;
        }
    }
    return false;
}

static inline uint16_t kira_za_dry_lookup(const uint32_t *keys,
                                          const uint16_t *mlens,
                                          uint32_t tok) {
    uint32_t h = kira_za_hash_u32(tok) & KIRA_ZA_DRY_MASK;
    for (size_t step = 0U; step < KIRA_ZA_DRY_CAP; ++step) {
        uint32_t idx = (h + (uint32_t)step) & KIRA_ZA_DRY_MASK;
        if (mlens[idx] == 0U) {
            return 0U;
        }
        if (keys[idx] == tok) {
            return mlens[idx];
        }
    }
    return 0U;
}

/* Returns true if candidate a is worse (smaller val, or tie with larger id) than b */
static inline bool kira_za_cand_worse(kira_sampler_cand_t a, kira_sampler_cand_t b) {
    return (a.val < b.val) || (a.val == b.val && a.id > b.id);
}

static void kira_za_heap_sift_up(kira_sampler_cand_t *heap, size_t idx) {
    while (idx > 0U) {
        size_t parent = (idx - 1U) >> 1;
        if (kira_za_cand_worse(heap[idx], heap[parent])) {
            kira_sampler_cand_t tmp = heap[parent];
            heap[parent] = heap[idx];
            heap[idx] = tmp;
            idx = parent;
        } else {
            break;
        }
    }
}

static void kira_za_heap_sift_down(kira_sampler_cand_t *heap, size_t len, size_t idx) {
    for (;;) {
        size_t left = (idx << 1) + 1U;
        if (left >= len) {
            break;
        }
        size_t right = left + 1U;
        size_t worst = left;
        if (right < len && kira_za_cand_worse(heap[right], heap[left])) {
            worst = right;
        }
        if (kira_za_cand_worse(heap[worst], heap[idx])) {
            kira_sampler_cand_t tmp = heap[idx];
            heap[idx] = heap[worst];
            heap[worst] = tmp;
            idx = worst;
        } else {
            break;
        }
    }
}

int32_t kira_sampler_sample_zeroalloc(const float *logits,
                                      size_t vocab_size,
                                      const uint32_t *recent,
                                      size_t recent_len,
                                      const kira_sampler_params_t *p,
                                      const kira_sampler_ext_t *ext,
                                      kira_sampler_rng_t *rng) {
    if (logits == NULL || vocab_size == 0U || vocab_size > KIRA_SAMPLER_MAX_VOCAB ||
        p == NULL || !isfinite(p->temperature) ||
        !isfinite(p->top_p) || p->top_p <= 0.0f || p->top_p > 1.0f ||
        !isfinite(p->min_p) || p->min_p < 0.0f || p->min_p > 1.0f ||
        !isfinite(p->rep_penalty) || p->rep_penalty <= 0.0f) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    if (ext != NULL) {
        if (!isfinite(ext->top_nsigma) || ext->top_nsigma < 0.0f ||
            !isfinite(ext->dry_multiplier) || ext->dry_multiplier < 0.0f ||
            (ext->dry_multiplier > 0.0f &&
             (!isfinite(ext->dry_base) || ext->dry_base <= 0.0f))) {
            return KIRA_SAMPLER_INVALID_TOKEN;
        }
    }

    /* Stack-only repetition set (512 slots, capped at <=256 unique, LF <= 0.5) */
    uint32_t rep_keys[KIRA_ZA_REP_CAP];
    uint8_t  rep_used[KIRA_ZA_REP_CAP];
    size_t   rep_count = 0U;
    if (p->rep_penalty > 1.0f && recent != NULL && recent_len > 0U) {
        memset(rep_used, 0, sizeof(rep_used));
        for (size_t k = recent_len; k > 0U && rep_count < KIRA_ZA_REP_MAX; --k) {
            uint32_t tok = recent[k - 1U];
            if ((size_t)tok >= vocab_size) {
                continue;
            }
            uint32_t h = kira_za_hash_u32(tok);
            for (size_t step = 0U; step < KIRA_ZA_REP_CAP; ++step) {
                uint32_t idx = (h + (uint32_t)step) & KIRA_ZA_REP_MASK;
                if (rep_used[idx] == 0U) {
                    rep_used[idx] = 1U;
                    rep_keys[idx] = tok;
                    rep_count++;
                    break;
                }
                if (rep_keys[idx] == tok) {
                    break;
                }
            }
        }
    }

    /* Bounded DRY suffix penalty table on stack (256 slots, <=128 unique) */
    uint32_t dry_keys[KIRA_ZA_DRY_CAP];
    uint16_t dry_mlens[KIRA_ZA_DRY_CAP];
    size_t   dry_count = 0U;
    double   dry_mult = 0.0;
    double   dry_base = 1.75;
    uint16_t dry_min  = 0U;
    if (ext != NULL && ext->dry_multiplier > 0.0f &&
        ext->dry_min_len > 0U && recent != NULL && recent_len >= (size_t)ext->dry_min_len) {
        memset(dry_mlens, 0, sizeof(dry_mlens));
        dry_mult = (double)ext->dry_multiplier;
        dry_base = (double)ext->dry_base;
        dry_min  = ext->dry_min_len;
        const size_t win_start = (recent_len > KIRA_ZA_DRY_WIN) ? (recent_len - KIRA_ZA_DRY_WIN) : 0U;
        const size_t last_idx  = recent_len - 1U;
        const uint32_t last_tok = recent[last_idx];
        for (size_t pos = last_idx; pos > win_start; --pos) {
            size_t p_idx = pos - 1U;
            if (recent[p_idx] != last_tok) {
                continue;
            }
            uint16_t mlen = 1U;
            while (mlen < KIRA_ZA_DRY_MLEN && p_idx >= (size_t)mlen &&
                   (p_idx - (size_t)mlen) >= win_start &&
                   recent[p_idx - (size_t)mlen] == recent[last_idx - (size_t)mlen]) {
                mlen++;
            }
            if (mlen < dry_min) {
                continue;
            }
            uint32_t next_tok = recent[p_idx + 1U];
            if ((size_t)next_tok >= vocab_size) {
                continue;
            }
            uint32_t h = kira_za_hash_u32(next_tok) & KIRA_ZA_DRY_MASK;
            for (size_t step = 0U; step < KIRA_ZA_DRY_CAP; ++step) {
                uint32_t idx = (h + (uint32_t)step) & KIRA_ZA_DRY_MASK;
                if (dry_mlens[idx] == 0U) {
                    if (dry_count < KIRA_ZA_DRY_MAX) {
                        dry_keys[idx]  = next_tok;
                        dry_mlens[idx] = mlen;
                        dry_count++;
                    }
                    break;
                }
                if (dry_keys[idx] == next_tok) {
                    if (mlen > dry_mlens[idx]) {
                        dry_mlens[idx] = mlen;
                    }
                    break;
                }
            }
        }
    }

    /* Pass 1: max finite logit + shifted double mean & variance over finite logits */
    bool   has_fin = false;
    float  max_l   = -FLT_MAX;
    double shift   = 0.0;
    double sum_d   = 0.0;
    double sum_d2  = 0.0;
    size_t n_fin   = 0U;
    for (size_t i = 0U; i < vocab_size; ++i) {
        float v = logits[i];
        if (!isfinite(v)) {
            continue;
        }
        if (!has_fin) {
            has_fin = true;
            max_l   = v;
            shift   = (double)v;
        } else if (v > max_l) {
            max_l = v;
        }
        double d = (double)v - shift;
        sum_d  += d;
        sum_d2 += d * d;
        n_fin++;
    }
    if (!has_fin || n_fin == 0U) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    double mean_d = sum_d / (double)n_fin;
    double var    = (sum_d2 / (double)n_fin) - (mean_d * mean_d);
    if (var < 0.0) {
        var = 0.0;
    }
    double sigma = (isfinite(var) && var > 0.0) ? sqrt(var) : 0.0;

    bool  use_nsigma    = false;
    float nsigma_cutoff = -FLT_MAX;
    if (ext != NULL && ext->top_nsigma > 0.0f &&
        isfinite(sigma) && sigma > 0.0) {
        double cut = (double)max_l - (double)ext->top_nsigma * sigma;
        if (isfinite(cut)) {
            use_nsigma    = true;
            nsigma_cutoff = (cut < -(double)FLT_MAX) ? -FLT_MAX : (float)cut;
        }
    }

    /* Pass 2: 256-entry stack min-heap of top surviving candidates */
    size_t heap_cap = KIRA_ZA_HEAP_CAP;
    if (p->top_k > 0U && (size_t)p->top_k < heap_cap) {
        heap_cap = (size_t)p->top_k;
    }
    kira_sampler_cand_t heap[KIRA_ZA_HEAP_CAP];
    size_t heap_len = 0U;

    for (size_t i = 0U; i < vocab_size; ++i) {
        float v = logits[i];
        if (!isfinite(v)) {
            continue;
        }
        if (use_nsigma && v < nsigma_cutoff) {
            continue;
        }
        if (rep_count > 0U && kira_za_rep_contains(rep_keys, rep_used, (uint32_t)i)) {
            kira_sampler_penalize_logit(&v, p->rep_penalty);
        }
        if (dry_count > 0U) {
            uint16_t mlen = kira_za_dry_lookup(dry_keys, dry_mlens, (uint32_t)i);
            if (mlen >= dry_min) {
                double pen = dry_mult * pow(dry_base, (double)(mlen - dry_min));
                if (isnan(pen) || pen < 0.0) {
                    pen = 0.0;
                } else if (!isfinite(pen) || pen > 1e6) {
                    pen = 1e6;
                }
                double adj = (double)v - pen;
                v = (!isfinite(adj) || adj < -(double)FLT_MAX) ? -FLT_MAX : (float)adj;
            }
        }
        if (!isfinite(v)) {
            continue;
        }
        kira_sampler_cand_t c = { (uint32_t)i, v };
        if (heap_len < heap_cap) {
            heap[heap_len] = c;
            kira_za_heap_sift_up(heap, heap_len);
            heap_len++;
        } else if (kira_za_cand_worse(heap[0], c)) {
            heap[0] = c;
            kira_za_heap_sift_down(heap, heap_len, 0U);
        }
    }

    if (heap_len == 0U) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }

    /* In-place heapsort of min-heap -> descending order (heap[0] is best) */
    for (size_t end = heap_len; end > 1U; --end) {
        kira_sampler_cand_t tmp = heap[0];
        heap[0] = heap[end - 1U];
        heap[end - 1U] = tmp;
        kira_za_heap_sift_down(heap, end - 1U, 0U);
    }

    /* Greedy argmax if temperature <= 0.0f or rng == NULL */
    if (p->temperature <= 0.0f || rng == NULL) {
        int32_t best = (int32_t)heap[0].id;
        return (best >= 0 && (size_t)best < vocab_size) ? best : KIRA_SAMPLER_INVALID_TOKEN;
    }

    /* Softmax over <=256 stack candidates */
    const double temp       = (double)p->temperature;
    const double max_scaled = (double)heap[0].val / temp;
    if (!isfinite(max_scaled)) {
        int32_t best = (int32_t)heap[0].id;
        return (best >= 0 && (size_t)best < vocab_size) ? best : KIRA_SAMPLER_INVALID_TOKEN;
    }

    float  probs[KIRA_ZA_HEAP_CAP];
    double sum_exp = 0.0;
    for (size_t i = 0U; i < heap_len; ++i) {
        double scaled = (double)heap[i].val / temp;
        double e = isfinite(scaled) ? exp(scaled - max_scaled) : 0.0;
        if (!isfinite(e) || e < 0.0) {
            e = 0.0;
        }
        probs[i] = (float)e;
        sum_exp += e;
    }
    if (!isfinite(sum_exp) || sum_exp <= 0.0) {
        int32_t best = (int32_t)heap[0].id;
        return (best >= 0 && (size_t)best < vocab_size) ? best : KIRA_SAMPLER_INVALID_TOKEN;
    }
    const double inv_sum = 1.0 / sum_exp;
    if (!isfinite(inv_sum) || inv_sum <= 0.0) {
        int32_t best = (int32_t)heap[0].id;
        return (best >= 0 && (size_t)best < vocab_size) ? best : KIRA_SAMPLER_INVALID_TOKEN;
    }
    for (size_t i = 0U; i < heap_len; ++i) {
        double prob = (double)probs[i] * inv_sum;
        if (!isfinite(prob) || prob < 0.0) {
            prob = 0.0;
        } else if (prob > 1.0) {
            prob = 1.0;
        }
        probs[i] = (float)prob;
    }

    size_t count = heap_len;
    if (p->min_p > 0.0f) {
        const float max_p  = (probs[0] > 0.0f) ? probs[0] : 0.0f;
        const float thresh = p->min_p * max_p;
        size_t keep = 1U;
        for (size_t i = 1U; i < count; ++i) {
            if (probs[i] >= thresh) {
                keep = i + 1U;
            } else {
                break;
            }
        }
        count = keep;
    }
    if (p->top_p < 1.0f && count > 1U) {
        double mass = 0.0;
        for (size_t i = 0U; i < count; ++i) {
            if (isfinite(probs[i]) && probs[i] > 0.0f) {
                mass += (double)probs[i];
            }
        }
        if (isfinite(mass) && mass > 0.0) {
            const double target = (double)p->top_p * mass;
            double cum = 0.0;
            size_t keep = count;
            for (size_t i = 0U; i < count; ++i) {
                if (isfinite(probs[i]) && probs[i] > 0.0f) {
                    cum += (double)probs[i];
                }
                if (cum >= target) {
                    keep = i + 1U;
                    break;
                }
            }
            count = (keep < 1U) ? 1U : keep;
        }
    }

    double total_p = 0.0;
    for (size_t i = 0U; i < count; ++i) {
        if (isfinite(probs[i]) && probs[i] > 0.0f) {
            total_p += (double)probs[i];
        }
    }
    int32_t selected = (int32_t)heap[0].id;
    const double inv_total = (isfinite(total_p) && total_p > 0.0) ? (1.0 / total_p) : 0.0;
    if (count > 1U && isfinite(inv_total) && inv_total > 0.0) {
        const double u = (double)kira_sampler_rng_f32(rng);
        double cdf = 0.0;
        for (size_t i = 0U; i < count; ++i) {
            if (!isfinite(probs[i]) || probs[i] <= 0.0f) {
                break;
            }
            selected = (int32_t)heap[i].id;
            cdf += (double)probs[i] * inv_total;
            if (u < cdf) {
                break;
            }
        }
    } else if (count > 1U && rng != NULL) {
        /* Degenerate all-zero probabilities: draw uniformly from surviving set */
        const uint64_t idx = kira_sampler_rng_u64(rng) % (uint64_t)count;
        selected = (int32_t)heap[idx].id;
    }

    if (selected < 0 || (size_t)selected >= vocab_size) {
        return KIRA_SAMPLER_INVALID_TOKEN;
    }
    return selected;
}

int kira_sampler_w30_selftest(void) {
    kira_sampler_rng_t rng;
    kira_sampler_rng_seed(&rng, UINT64_C(0x57305434));

    /* 1. vocab_size=128000 (heap-backed test fixture so selftest frame stays < 4 KiB) */
    float *big = (float *)calloc(128000U, sizeof(float));
    if (big == NULL) {
        return 1;
    }
    for (size_t i = 0U; i < 128000U; ++i) {
        big[i] = -4.0f + 0.001f * (float)(i & 1023U);
    }
    big[123456] = 12.0f;
    big[42]     = 11.5f;

    kira_sampler_params_t p = { 0.0f, 0U, 1.0f, 0.0f, 1.0f };
    if (kira_sampler_sample_zeroalloc(big, 128000U, NULL, 0U, &p, NULL, NULL) != 123456) {
        free(big);
        return 1;
    }
    p.temperature = 0.8f;
    int32_t t128k = kira_sampler_sample_zeroalloc(big, 128000U, NULL, 0U, &p, NULL, &rng);
    if (t128k < 0 || t128k >= 128000) {
        free(big);
        return 2;
    }

    /* 2. 512-unique-token rep_set termination (+ UINT32_MAX & out-of-range safety) */
    uint32_t hist512[514];
    hist512[0] = UINT32_MAX;
    hist512[1] = 200000U;
    for (size_t i = 0U; i < 512U; ++i) {
        hist512[i + 2U] = (uint32_t)(i + 100U);
    }
    hist512[513] = 123456U;
    p.temperature = 0.0f;
    p.rep_penalty = 2.0f;
    /* 123456 penalized from 12.0 -> 6.0, so 42 (11.5) must win */
    int32_t pen_winner = kira_sampler_sample_zeroalloc(big, 128000U, hist512, 514U, &p, NULL, NULL);
    free(big);
    if (pen_winner != 42) {
        return 3;
    }

    /* 3. NaN/Inf logit safety + invalid input checks */
    const float all_nan[4] = { NAN, NAN, -INFINITY, INFINITY };
    if (kira_sampler_sample_zeroalloc(all_nan, 4U, NULL, 0U, &p, NULL, &rng) != -1) {
        return 4;
    }
    if (kira_sampler_sample_zeroalloc(NULL, 4U, NULL, 0U, &p, NULL, &rng) != -1 ||
        kira_sampler_sample_zeroalloc(all_nan, 0U, NULL, 0U, &p, NULL, &rng) != -1) {
        return 5;
    }
    const float mixed[6] = { NAN, -INFINITY, INFINITY, 1.5f, 3.5f, NAN };
    p.rep_penalty = 1.0f;
    if (kira_sampler_sample_zeroalloc(mixed, 6U, NULL, 0U, &p, NULL, NULL) != 4) {
        return 6;
    }

    /* 4. DRY penalty suppression */
    float dry_logits[64];
    for (size_t i = 0U; i < 64U; ++i) {
        dry_logits[i] = 0.0f;
    }
    dry_logits[30] = 5.0f;
    dry_logits[31] = 4.5f;
    const uint32_t dry_rec[5] = { 10U, 20U, 30U, 10U, 20U };
    if (kira_sampler_sample_zeroalloc(dry_logits, 64U, dry_rec, 5U, &p, NULL, NULL) != 30) {
        return 7;
    }
    kira_sampler_ext_t ext_dry = { 0.0f, 2.0f, 1.75f, 2U };
    if (kira_sampler_sample_zeroalloc(dry_logits, 64U, dry_rec, 5U, &p, &ext_dry, NULL) != 31) {
        return 8;
    }

    /* 5. Top-nσ pruning */
    float ns_logits[100];
    for (size_t i = 0U; i < 100U; ++i) {
        ns_logits[i] = (i & 1U) ? 0.1f : -0.1f;
    }
    ns_logits[5] = 10.0f;
    ns_logits[6] = 9.5f;
    ns_logits[7] = 1.0f;
    kira_sampler_params_t p_ns = { 2.0f, 0U, 1.0f, 0.0f, 1.0f };
    kira_sampler_ext_t ext_ns  = { 1.0f, 0.0f, 1.0f, 0U };
    for (int i = 0; i < 200; ++i) {
        int32_t tok = kira_sampler_sample_zeroalloc(ns_logits, 100U, NULL, 0U, &p_ns, &ext_ns, &rng);
        if (tok != 5 && tok != 6) {
            return 9;
        }
    }

    return 0;
}
