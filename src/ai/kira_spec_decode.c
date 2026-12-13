#include "kira_spec_decode.h"

#include <errno.h>
#include <math.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

static inline uint64_t kira_spec_rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t kira_spec_splitmix64(uint64_t *state) {
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static inline int kira_spec_is_valid_unit(float u) {
    return isfinite(u) && u >= 0.0f && u <= 1.0f;
}

static inline int kira_spec_is_valid_prob(float p) {
    return isfinite(p) && p >= 0.0f;
}

/*
 * O(1) auxiliary memory residual sampler:
 *   r(i) = max(0, p(i) - q(i)) / Z
 * Returns sampled token index >= 0, or -1 if invalid or Z <= 1e-12 (degenerate).
 */
static int32_t kira_spec_sample_residual_inline(const float *target_probs,
                                                const float *draft_probs,
                                                size_t vocab_size,
                                                float u,
                                                float *z_out) {
    if (z_out != NULL) {
        *z_out = 0.0f;
    }
    if (target_probs == NULL || draft_probs == NULL || vocab_size == 0u ||
        !kira_spec_is_valid_unit(u)) {
        return KIRA_SPEC_INVALID_TOKEN;
    }

    double z = 0.0;
    for (size_t i = 0; i < vocab_size; ++i) {
        if (!kira_spec_is_valid_prob(target_probs[i]) ||
            !kira_spec_is_valid_prob(draft_probs[i])) {
            return KIRA_SPEC_INVALID_TOKEN;
        }
        double diff = (double)target_probs[i] - (double)draft_probs[i];
        if (diff > 0.0) {
            z += diff;
        }
    }

    if (!isfinite(z) || z <= 1e-12) {
        if (z_out != NULL) {
            *z_out = isfinite(z) ? (float)z : 0.0f;
        }
        return KIRA_SPEC_INVALID_TOKEN;
    }

    if (z_out != NULL) {
        *z_out = (float)z;
    }

    double threshold = (double)u * z;
    double acc = 0.0;
    int32_t last_positive = KIRA_SPEC_INVALID_TOKEN;

    for (size_t i = 0; i < vocab_size; ++i) {
        double diff = (double)target_probs[i] - (double)draft_probs[i];
        if (diff > 0.0) {
            last_positive = (int32_t)i;
            acc += diff;
            if (acc >= threshold) {
                return (int32_t)i;
            }
        }
    }

    return last_positive;
}

static void kira_spec_update_adaptive_state(kira_spec_engine_t *eng,
                                            size_t draft_len,
                                            uint32_t accepted_count,
                                            uint32_t emitted_count,
                                            int had_bonus) {
    float step_rate = (float)accepted_count / (float)draft_len;

    if (eng->total_steps == 0u) {
        eng->ema_accept_rate = step_rate;
    } else {
        float a = eng->cfg.ema_alpha;
        eng->ema_accept_rate = a * step_rate + (1.0f - a) * eng->ema_accept_rate;
    }

    eng->total_steps += 1u;
    eng->total_draft_tokens += (uint64_t)draft_len;
    eng->total_accepted_tokens += (uint64_t)accepted_count;
    eng->total_emitted_tokens += (uint64_t)emitted_count;
    if (had_bonus) {
        eng->total_bonus_tokens += 1u;
    } else {
        eng->total_rejections += 1u;
    }

    if (eng->ema_accept_rate >= eng->cfg.grow_threshold &&
        eng->recommended_draft_len < eng->cfg.max_draft_len) {
        eng->recommended_draft_len += 1u;
    } else if (eng->ema_accept_rate <= eng->cfg.shrink_threshold &&
               eng->recommended_draft_len > eng->cfg.min_draft_len) {
        eng->recommended_draft_len -= 1u;
    }
}

/* -------------------------------------------------------------------------
 * Configuration & Engine Lifecycle
 * ------------------------------------------------------------------------- */

kira_spec_config_t kira_spec_config_default(void) {
    kira_spec_config_t cfg;
    cfg.initial_draft_len = 4u;
    cfg.min_draft_len     = KIRA_SPEC_MIN_DRAFT_LEN;
    cfg.max_draft_len     = KIRA_SPEC_MAX_DRAFT_LEN;
    cfg.ema_alpha         = 0.25f;
    cfg.grow_threshold    = 0.75f;
    cfg.shrink_threshold  = 0.35f;
    return cfg;
}

int kira_spec_engine_init(kira_spec_engine_t *eng, const kira_spec_config_t *cfg) {
    if (eng == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }

    kira_spec_config_t c = (cfg != NULL) ? *cfg : kira_spec_config_default();

    if (c.min_draft_len < KIRA_SPEC_MIN_DRAFT_LEN ||
        c.max_draft_len > KIRA_SPEC_MAX_DRAFT_LEN ||
        c.min_draft_len > c.max_draft_len) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (c.initial_draft_len < c.min_draft_len ||
        c.initial_draft_len > c.max_draft_len) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (!isfinite(c.ema_alpha) || c.ema_alpha <= 0.0f || c.ema_alpha > 1.0f) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (!isfinite(c.grow_threshold) || !isfinite(c.shrink_threshold) ||
        c.shrink_threshold < 0.0f || c.grow_threshold > 1.0f ||
        c.shrink_threshold >= c.grow_threshold) {
        return KIRA_SPEC_ERR_ARGS;
    }

    memset(eng, 0, sizeof(*eng));
    eng->cfg = c;
    eng->recommended_draft_len = c.initial_draft_len;
    eng->ema_accept_rate = 0.0f;
    return KIRA_SPEC_OK;
}

int kira_spec_engine_reset(kira_spec_engine_t *eng) {
    if (eng == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }
    kira_spec_config_t saved = eng->cfg;
    return kira_spec_engine_init(eng, &saved);
}

/* -------------------------------------------------------------------------
 * Deterministic xoshiro256** PRNG
 * ------------------------------------------------------------------------- */

void kira_spec_rng_seed(kira_spec_rng_t *rng, uint64_t seed) {
    if (rng == NULL) {
        return;
    }
    uint64_t sm = seed;
    rng->s[0] = kira_spec_splitmix64(&sm);
    rng->s[1] = kira_spec_splitmix64(&sm);
    rng->s[2] = kira_spec_splitmix64(&sm);
    rng->s[3] = kira_spec_splitmix64(&sm);
    if ((rng->s[0] | rng->s[1] | rng->s[2] | rng->s[3]) == 0u) {
        rng->s[0] = UINT64_C(0x9e3779b97f4a7c15);
    }
}

uint64_t kira_spec_rng_next_u64(kira_spec_rng_t *rng) {
    if (rng == NULL) {
        return 0u;
    }
    const uint64_t result = kira_spec_rotl64(rng->s[1] * 5u, 7) * 9u;
    const uint64_t t = rng->s[1] << 17;

    rng->s[2] ^= rng->s[0];
    rng->s[3] ^= rng->s[1];
    rng->s[1] ^= rng->s[2];
    rng->s[0] ^= rng->s[3];

    rng->s[2] ^= t;
    rng->s[3] = kira_spec_rotl64(rng->s[3], 45);
    return result;
}

float kira_spec_rng_next_f32(kira_spec_rng_t *rng) {
    /* Top 24 bits mapped to [0.0f, 1.0f) */
    uint32_t bits = (uint32_t)(kira_spec_rng_next_u64(rng) >> 40);
    return (float)bits * (1.0f / 16777216.0f);
}

/* -------------------------------------------------------------------------
 * Softmax, Residual Distribution, and Categorical Sampling
 * ------------------------------------------------------------------------- */

int kira_spec_softmax(const float *logits,
                      float *probs_out,
                      size_t vocab_size,
                      float temperature) {
    if (logits == NULL || probs_out == NULL || vocab_size == 0u ||
        !isfinite(temperature) || temperature <= 0.0f) {
        return KIRA_SPEC_ERR_ARGS;
    }

    float max_val = logits[0];
    if (!isfinite(max_val)) {
        return KIRA_SPEC_ERR_ARGS;
    }
    for (size_t i = 1; i < vocab_size; ++i) {
        if (!isfinite(logits[i])) {
            return KIRA_SPEC_ERR_ARGS;
        }
        if (logits[i] > max_val) {
            max_val = logits[i];
        }
    }

    double sum = 0.0;
    double inv_temp = 1.0 / (double)temperature;
    for (size_t i = 0; i < vocab_size; ++i) {
        double e = exp(((double)logits[i] - (double)max_val) * inv_temp);
        probs_out[i] = (float)e;
        sum += e;
    }

    if (sum <= 0.0 || !isfinite(sum)) {
        return KIRA_SPEC_ERR_DEGEN;
    }

    double inv_sum = 1.0 / sum;
    for (size_t i = 0; i < vocab_size; ++i) {
        probs_out[i] = (float)((double)probs_out[i] * inv_sum);
    }
    return KIRA_SPEC_OK;
}

int kira_spec_compute_residual(const float *target_probs,
                               const float *draft_probs,
                               float *residual_out,
                               size_t vocab_size,
                               float *z_out) {
    if (target_probs == NULL || draft_probs == NULL ||
        residual_out == NULL || vocab_size == 0u) {
        return KIRA_SPEC_ERR_ARGS;
    }

    double z = 0.0;
    for (size_t i = 0; i < vocab_size; ++i) {
        if (!kira_spec_is_valid_prob(target_probs[i]) ||
            !kira_spec_is_valid_prob(draft_probs[i])) {
            return KIRA_SPEC_ERR_ARGS;
        }
        double diff = (double)target_probs[i] - (double)draft_probs[i];
        if (diff > 0.0) {
            z += diff;
        }
    }

    if (!isfinite(z) || z <= 1e-12) {
        if (z_out != NULL) {
            *z_out = isfinite(z) ? (float)z : 0.0f;
        }
        for (size_t i = 0; i < vocab_size; ++i) {
            residual_out[i] = 0.0f;
        }
        return KIRA_SPEC_ERR_DEGEN;
    }

    if (z_out != NULL) {
        *z_out = (float)z;
    }

    double inv_z = 1.0 / z;
    for (size_t i = 0; i < vocab_size; ++i) {
        double diff = (double)target_probs[i] - (double)draft_probs[i];
        residual_out[i] = (diff > 0.0) ? (float)(diff * inv_z) : 0.0f;
    }
    return KIRA_SPEC_OK;
}

int32_t kira_spec_sample_categorical(const float *probs,
                                     size_t vocab_size,
                                     float u) {
    if (probs == NULL || vocab_size == 0u || !kira_spec_is_valid_unit(u)) {
        return KIRA_SPEC_INVALID_TOKEN;
    }

    double total = 0.0;
    for (size_t i = 0; i < vocab_size; ++i) {
        if (!kira_spec_is_valid_prob(probs[i])) {
            return KIRA_SPEC_INVALID_TOKEN;
        }
        total += (double)probs[i];
    }

    if (!isfinite(total) || total <= 0.0) {
        return KIRA_SPEC_INVALID_TOKEN;
    }

    double threshold = (double)u * total;
    double acc = 0.0;
    int32_t last_positive = KIRA_SPEC_INVALID_TOKEN;

    for (size_t i = 0; i < vocab_size; ++i) {
        double p = (double)probs[i];
        if (p > 0.0) {
            last_positive = (int32_t)i;
            acc += p;
            if (acc >= threshold) {
                return (int32_t)i;
            }
        }
    }

    return last_positive;
}

/* -------------------------------------------------------------------------
 * Leviathan / Chen Speculative Decoding Verification Step
 * ------------------------------------------------------------------------- */

int kira_spec_verify_step(kira_spec_engine_t *eng,
                          size_t draft_len,
                          size_t vocab_size,
                          const int32_t *draft_tokens,
                          const float *draft_probs,
                          const float *target_probs,
                          const float *uniform_draws,
                          float resample_u,
                          kira_spec_step_result_t *result_out) {
    if (eng == NULL || draft_tokens == NULL || draft_probs == NULL ||
        target_probs == NULL || uniform_draws == NULL || result_out == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (draft_len < KIRA_SPEC_MIN_DRAFT_LEN ||
        draft_len > KIRA_SPEC_MAX_DRAFT_LEN ||
        vocab_size == 0u ||
        (draft_len + 1u) > (SIZE_MAX / vocab_size)) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (!kira_spec_is_valid_unit(resample_u)) {
        return KIRA_SPEC_ERR_ARGS;
    }

    for (size_t k = 0; k < draft_len; ++k) {
        if (draft_tokens[k] < 0 || (size_t)draft_tokens[k] >= vocab_size) {
            return KIRA_SPEC_ERR_RANGE;
        }
        if (!kira_spec_is_valid_unit(uniform_draws[k])) {
            return KIRA_SPEC_ERR_ARGS;
        }
    }

    /* Reject NaN, Inf, or negative probabilities across all draft/target rows */
    size_t draft_total = draft_len * vocab_size;
    for (size_t i = 0; i < draft_total; ++i) {
        if (!kira_spec_is_valid_prob(draft_probs[i])) {
            return KIRA_SPEC_ERR_ARGS;
        }
    }
    size_t target_total = (draft_len + 1u) * vocab_size;
    for (size_t i = 0; i < target_total; ++i) {
        if (!kira_spec_is_valid_prob(target_probs[i])) {
            return KIRA_SPEC_ERR_ARGS;
        }
    }

    memset(result_out, 0, sizeof(*result_out));
    for (size_t i = 0; i < KIRA_SPEC_MAX_EMITTED; ++i) {
        result_out->emitted_tokens[i] = KIRA_SPEC_INVALID_TOKEN;
    }
    result_out->rejected_index    = KIRA_SPEC_INVALID_TOKEN;
    result_out->replacement_token = KIRA_SPEC_INVALID_TOKEN;
    result_out->bonus_token       = KIRA_SPEC_INVALID_TOKEN;

    uint32_t accepted = 0u;
    int rejected = 0;

    for (size_t k = 0; k < draft_len; ++k) {
        const float *qk = draft_probs + (k * vocab_size);
        const float *pk = target_probs + (k * vocab_size);
        int32_t x = draft_tokens[k];

        float px = pk[x];
        float qx = qk[x];

        int accept_token = 0;
        if (px > 0.0f) {
            double accept_prob = 1.0;
            if (qx > 0.0f && px < qx) {
                double ratio = (double)px / (double)qx;
                accept_prob = (isfinite(ratio) && ratio < 1.0) ? ratio : 1.0;
            }
            if ((double)uniform_draws[k] <= accept_prob) {
                accept_token = 1;
            }
        }

        if (accept_token) {
            result_out->emitted_tokens[accepted] = x;
            accepted += 1u;
        } else {
            float z = 0.0f;
            int32_t replacement = kira_spec_sample_residual_inline(
                pk, qk, vocab_size, resample_u, &z);

            if (replacement == KIRA_SPEC_INVALID_TOKEN) {
                /* Degenerate fallback (e.g. p == q within rounding) */
                replacement = kira_spec_sample_categorical(pk, vocab_size, resample_u);
                if (replacement == KIRA_SPEC_INVALID_TOKEN) {
                    return KIRA_SPEC_ERR_DEGEN;
                }
            }

            result_out->emitted_tokens[accepted] = replacement;
            result_out->accepted_count    = accepted;
            result_out->emitted_count     = accepted + 1u;
            result_out->kv_rollback_count = (uint32_t)(draft_len - accepted);
            result_out->rejected_index    = (int32_t)k;
            result_out->replacement_token = replacement;
            result_out->residual_norm_z   = z;
            rejected = 1;
            break;
        }
    }

    if (!rejected) {
        const float *p_bonus = target_probs + (draft_len * vocab_size);
        int32_t bonus = kira_spec_sample_categorical(p_bonus, vocab_size, resample_u);
        if (bonus == KIRA_SPEC_INVALID_TOKEN) {
            return KIRA_SPEC_ERR_DEGEN;
        }

        result_out->emitted_tokens[accepted] = bonus;
        result_out->accepted_count    = accepted;
        result_out->emitted_count     = accepted + 1u;
        result_out->kv_rollback_count = 0u;
        result_out->bonus_token       = bonus;
    }

    result_out->step_accept_rate = (float)result_out->accepted_count / (float)draft_len;

    kira_spec_update_adaptive_state(eng,
                                    draft_len,
                                    result_out->accepted_count,
                                    result_out->emitted_count,
                                    !rejected);

    result_out->next_draft_len = eng->recommended_draft_len;
    return KIRA_SPEC_OK;
}

int kira_spec_verify_step_rng(kira_spec_engine_t *eng,
                              kira_spec_rng_t *rng,
                              size_t draft_len,
                              size_t vocab_size,
                              const int32_t *draft_tokens,
                              const float *draft_probs,
                              const float *target_probs,
                              kira_spec_step_result_t *result_out) {
    if (rng == NULL ||
        draft_len < KIRA_SPEC_MIN_DRAFT_LEN ||
        draft_len > KIRA_SPEC_MAX_DRAFT_LEN) {
        return KIRA_SPEC_ERR_ARGS;
    }

    float u[KIRA_SPEC_MAX_DRAFT_LEN];
    for (size_t k = 0; k < draft_len; ++k) {
        u[k] = kira_spec_rng_next_f32(rng);
    }
    float resample_u = kira_spec_rng_next_f32(rng);

    return kira_spec_verify_step(eng,
                                 draft_len,
                                 vocab_size,
                                 draft_tokens,
                                 draft_probs,
                                 target_probs,
                                 u,
                                 resample_u,
                                 result_out);
}

/* -------------------------------------------------------------------------
 * Telemetry & Adaptive State Queries
 * ------------------------------------------------------------------------- */

uint32_t kira_spec_recommended_draft_len(const kira_spec_engine_t *eng) {
    if (eng == NULL) {
        return KIRA_SPEC_MIN_DRAFT_LEN;
    }
    return eng->recommended_draft_len;
}

float kira_spec_ema_accept_rate(const kira_spec_engine_t *eng) {
    if (eng == NULL) {
        return 0.0f;
    }
    return eng->ema_accept_rate;
}

float kira_spec_overall_accept_rate(const kira_spec_engine_t *eng) {
    if (eng == NULL || eng->total_draft_tokens == 0u) {
        return 0.0f;
    }
    return (float)((double)eng->total_accepted_tokens /
                   (double)eng->total_draft_tokens);
}

float kira_spec_tokens_per_step(const kira_spec_engine_t *eng) {
    if (eng == NULL || eng->total_steps == 0u) {
        return 0.0f;
    }
    return (float)((double)eng->total_emitted_tokens /
                   (double)eng->total_steps);
}

/* -------------------------------------------------------------------------
 * Per-Session 0-VRAM Rolling N-Gram Speculative Drafter (RFC-W20-T4-B P3)
 * ------------------------------------------------------------------------- */

static inline uint64_t kira_spec_ngram_oldest_pos(const kira_spec_ngram_drafter_t *d) {
    if (d->total_tokens > (uint64_t)KIRA_SPEC_NGRAM_RING_CAP) {
        return d->total_tokens - (uint64_t)KIRA_SPEC_NGRAM_RING_CAP;
    }
    return 0u;
}

static inline int kira_spec_ngram_pos_valid(const kira_spec_ngram_drafter_t *d,
                                            uint64_t end_pos) {
    uint64_t n = (uint64_t)d->ngram_len;
    if (end_pos < n || end_pos >= d->total_tokens) {
        return 0;
    }
    return (end_pos - n) >= kira_spec_ngram_oldest_pos(d);
}

static uint64_t kira_spec_ngram_hash_slice(const int32_t *tokens, uint32_t n) {
    uint64_t h = UINT64_C(0xcbf29ce484222325) ^
                 ((uint64_t)n * UINT64_C(0x9e3779b97f4a7c15));
    for (uint32_t i = 0; i < n; ++i) {
        h ^= (uint64_t)(uint32_t)tokens[i];
        h *= UINT64_C(0x100000001b3);
        h ^= h >> 33;
    }
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    return h;
}

static uint64_t kira_spec_ngram_hash_ring(const kira_spec_ngram_drafter_t *d,
                                          uint64_t start_pos,
                                          uint32_t n) {
    uint64_t h = UINT64_C(0xcbf29ce484222325) ^
                 ((uint64_t)n * UINT64_C(0x9e3779b97f4a7c15));
    const uint64_t mask = (uint64_t)(KIRA_SPEC_NGRAM_RING_CAP - 1u);
    for (uint32_t i = 0; i < n; ++i) {
        h ^= (uint64_t)(uint32_t)d->ring[(start_pos + i) & mask];
        h *= UINT64_C(0x100000001b3);
        h ^= h >> 33;
    }
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    return h;
}

static int kira_spec_ngram_equal_ring(const kira_spec_ngram_drafter_t *d,
                                      uint64_t start_a,
                                      uint64_t start_b,
                                      uint32_t n) {
    const uint64_t mask = (uint64_t)(KIRA_SPEC_NGRAM_RING_CAP - 1u);
    for (uint32_t i = 0; i < n; ++i) {
        if (d->ring[(start_a + i) & mask] != d->ring[(start_b + i) & mask]) {
            return 0;
        }
    }
    return 1;
}

static int kira_spec_ngram_equal_slice(const kira_spec_ngram_drafter_t *d,
                                       uint64_t start_pos,
                                       const int32_t *query,
                                       uint32_t n) {
    const uint64_t mask = (uint64_t)(KIRA_SPEC_NGRAM_RING_CAP - 1u);
    for (uint32_t i = 0; i < n; ++i) {
        if (d->ring[(start_pos + i) & mask] != query[i]) {
            return 0;
        }
    }
    return 1;
}

static void kira_spec_ngram_table_insert(kira_spec_ngram_drafter_t *d,
                                         uint64_t end_pos) {
    uint32_t n = d->ngram_len;
    uint64_t start_pos = end_pos - (uint64_t)n;
    uint64_t h = kira_spec_ngram_hash_ring(d, start_pos, n);
    const size_t mask = KIRA_SPEC_NGRAM_TABLE_CAP - 1u;
    size_t idx = (size_t)h & mask;

    size_t first_stale = KIRA_SPEC_NGRAM_TABLE_CAP;
    size_t oldest_idx = idx;
    uint64_t oldest_end = UINT64_MAX;

    for (size_t probe = 0; probe < KIRA_SPEC_NGRAM_MAX_PROBE; ++probe) {
        size_t pos = (idx + probe) & mask;
        kira_spec_ngram_entry_t *slot = &d->table[pos];

        if (slot->end_pos == 0u) {
            size_t target = (first_stale < KIRA_SPEC_NGRAM_TABLE_CAP) ? first_stale : pos;
            if (d->table[target].end_pos == 0u) {
                d->table_used += 1u;
            }
            d->table[target].hash = h;
            d->table[target].end_pos = end_pos;
            return;
        }

        if (!kira_spec_ngram_pos_valid(d, slot->end_pos)) {
            if (first_stale == KIRA_SPEC_NGRAM_TABLE_CAP) {
                first_stale = pos;
            }
            continue;
        }

        if (slot->hash == h &&
            kira_spec_ngram_equal_ring(d, slot->end_pos - (uint64_t)n, start_pos, n)) {
            slot->end_pos = end_pos;
            return;
        }

        if (slot->end_pos < oldest_end) {
            oldest_end = slot->end_pos;
            oldest_idx = pos;
        }
    }

    size_t evict = (first_stale < KIRA_SPEC_NGRAM_TABLE_CAP) ? first_stale : oldest_idx;
    d->table[evict].hash = h;
    d->table[evict].end_pos = end_pos;
}

int kira_spec_ngram_init(kira_spec_ngram_drafter_t *drafter, uint32_t ngram_len) {
    if (drafter == NULL ||
        ngram_len < KIRA_SPEC_NGRAM_MIN_N ||
        ngram_len > KIRA_SPEC_NGRAM_MAX_N) {
        return KIRA_SPEC_ERR_ARGS;
    }

    memset(drafter, 0, sizeof(*drafter));
    drafter->ngram_len = ngram_len;
    return KIRA_SPEC_OK;
}

int kira_spec_ngram_reset(kira_spec_ngram_drafter_t *drafter) {
    if (drafter == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }

    uint32_t saved_n = drafter->ngram_len;
    memset(drafter, 0, sizeof(*drafter));
    if (saved_n >= KIRA_SPEC_NGRAM_MIN_N && saved_n <= KIRA_SPEC_NGRAM_MAX_N) {
        drafter->ngram_len = saved_n;
    } else {
        drafter->ngram_len = KIRA_SPEC_NGRAM_MIN_N;
    }
    return KIRA_SPEC_OK;
}

int kira_spec_ngram_ingest(kira_spec_ngram_drafter_t *drafter,
                           const int32_t *tokens,
                           size_t count) {
    if (drafter == NULL ||
        drafter->ngram_len < KIRA_SPEC_NGRAM_MIN_N ||
        drafter->ngram_len > KIRA_SPEC_NGRAM_MAX_N) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (count == 0u) {
        return KIRA_SPEC_OK;
    }
    if (tokens == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }

    for (size_t i = 0; i < count; ++i) {
        if (tokens[i] < 0) {
            return KIRA_SPEC_ERR_ARGS;
        }
    }

    const uint64_t ring_mask = (uint64_t)(KIRA_SPEC_NGRAM_RING_CAP - 1u);
    const uint64_t n = (uint64_t)drafter->ngram_len;

    for (size_t i = 0; i < count; ++i) {
        drafter->ring[drafter->total_tokens & ring_mask] = tokens[i];
        drafter->total_tokens += 1u;

        /*
         * Index the n-gram ending at (total_tokens - 1) so every indexed entry
         * is guaranteed to have at least one continuation token (the token
         * just ingested) and never masks an earlier match for the live tail.
         */
        if (drafter->total_tokens > n) {
            kira_spec_ngram_table_insert(drafter, drafter->total_tokens - 1u);
        }
    }

    return KIRA_SPEC_OK;
}

size_t kira_spec_ngram_propose(kira_spec_ngram_drafter_t *drafter,
                               const int32_t *context_tokens,
                               size_t context_len,
                               float ema_accept_rate,
                               size_t k_max,
                               int32_t *draft_out) {
    if (drafter == NULL || draft_out == NULL || k_max == 0u ||
        drafter->ngram_len < KIRA_SPEC_NGRAM_MIN_N ||
        drafter->ngram_len > KIRA_SPEC_NGRAM_MAX_N) {
        return 0u;
    }

    /* Auto-bypass whenever EMA acceptance rate drops below 0.35f */
    if (!isfinite(ema_accept_rate) ||
        ema_accept_rate < KIRA_SPEC_NGRAM_BYPASS_THRESHOLD) {
        drafter->bypasses += 1u;
        return 0u;
    }

    uint32_t n = drafter->ngram_len;
    if (drafter->total_tokens <= (uint64_t)n) {
        drafter->misses += 1u;
        return 0u;
    }

    int32_t query[KIRA_SPEC_NGRAM_MAX_N];
    if (context_tokens != NULL) {
        if (context_len < (size_t)n) {
            drafter->misses += 1u;
            return 0u;
        }
        const int32_t *tail = context_tokens + (context_len - (size_t)n);
        for (uint32_t i = 0; i < n; ++i) {
            if (tail[i] < 0) {
                drafter->misses += 1u;
                return 0u;
            }
            query[i] = tail[i];
        }
    } else {
        const uint64_t ring_mask = (uint64_t)(KIRA_SPEC_NGRAM_RING_CAP - 1u);
        uint64_t tail_start = drafter->total_tokens - (uint64_t)n;
        for (uint32_t i = 0; i < n; ++i) {
            query[i] = drafter->ring[(tail_start + i) & ring_mask];
        }
    }

    uint64_t h = kira_spec_ngram_hash_slice(query, n);
    const size_t table_mask = KIRA_SPEC_NGRAM_TABLE_CAP - 1u;
    size_t idx = (size_t)h & table_mask;

    uint64_t match_end = 0u;
    for (size_t probe = 0; probe < KIRA_SPEC_NGRAM_MAX_PROBE; ++probe) {
        const kira_spec_ngram_entry_t *slot = &drafter->table[(idx + probe) & table_mask];
        if (slot->end_pos == 0u) {
            break;
        }
        if (slot->hash != h) {
            continue;
        }
        if (!kira_spec_ngram_pos_valid(drafter, slot->end_pos)) {
            continue;
        }
        if (kira_spec_ngram_equal_slice(drafter, slot->end_pos - (uint64_t)n, query, n)) {
            match_end = slot->end_pos;
            break;
        }
    }

    if (match_end == 0u) {
        drafter->misses += 1u;
        return 0u;
    }

    size_t limit = (k_max > KIRA_SPEC_MAX_DRAFT_LEN) ? KIRA_SPEC_MAX_DRAFT_LEN : k_max;
    uint64_t avail = drafter->total_tokens - match_end;
    size_t out_len = ((uint64_t)limit < avail) ? limit : (size_t)avail;

    const uint64_t ring_mask = (uint64_t)(KIRA_SPEC_NGRAM_RING_CAP - 1u);
    for (size_t i = 0; i < out_len; ++i) {
        draft_out[i] = drafter->ring[(match_end + (uint64_t)i) & ring_mask];
    }

    drafter->hits += 1u;
    return out_len;
}

/* -------------------------------------------------------------------------
 * Zero-Weight Suffix Automaton Context Copy Drafter (RFC-W23-T4 D3)
 * ------------------------------------------------------------------------- */

void kira_sam_init(kira_sam_ctx_t *sam) {
    if (sam == NULL) {
        return;
    }
    memset(sam, 0, sizeof(*sam));
}

int kira_sam_push(kira_sam_ctx_t *sam, uint32_t tok) {
    if (sam == NULL || sam->count >= KIRA_SAM_MAX_TOKENS) {
        return -1;
    }
    sam->tokens[sam->count] = tok;
    sam->count += 1u;
    return 0;
}

size_t kira_sam_ctx_copy(const kira_sam_ctx_t *sam,
                         const uint32_t *suffix,
                         size_t suffix_len,
                         uint32_t *out_draft,
                         size_t max_draft) {
    if (sam == NULL || suffix == NULL || out_draft == NULL ||
        max_draft == 0u || suffix_len < 2u) {
        return 0u;
    }

    size_t n = (sam->count <= KIRA_SAM_MAX_TOKENS) ? sam->count : KIRA_SAM_MAX_TOKENS;
    if (n < 3u) {
        return 0u;
    }

    size_t best_len = 0u;
    size_t best_end = 0u;
    uint32_t last_tok = suffix[suffix_len - 1u];
    uint32_t prev_tok = suffix[suffix_len - 2u];

    /* Scan from most recent end position backward so ties favor recency */
    for (size_t end = n - 1u; end >= 2u; --end) {
        if (end <= best_len) {
            break;
        }
        if (sam->tokens[end - 1u] != last_tok ||
            sam->tokens[end - 2u] != prev_tok) {
            continue;
        }

        size_t max_len = (end < suffix_len) ? end : suffix_len;
        size_t len = 2u;
        while (len < max_len &&
               sam->tokens[end - 1u - len] == suffix[suffix_len - 1u - len]) {
            len += 1u;
        }

        if (len > best_len) {
            best_len = len;
            best_end = end;
            if (best_len == suffix_len) {
                break;
            }
        }
    }

    if (best_len < 2u) {
        return 0u;
    }

    size_t avail = n - best_end;
    size_t draft_len = (max_draft < avail) ? max_draft : avail;
    for (size_t i = 0u; i < draft_len; ++i) {
        out_draft[i] = sam->tokens[best_end + i];
    }
    return draft_len;
}

/* -------------------------------------------------------------------------
 * E4: Adaptive Speculative-Decoding Controller (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

int kira_sd_ctrl_init(kira_sd_ctrl_t *ctrl,
                      uint32_t min_draft_len,
                      uint32_t max_draft_len,
                      uint32_t initial_draft_len) {
    if (ctrl == NULL ||
        min_draft_len > max_draft_len ||
        max_draft_len > KIRA_SPEC_MAX_DRAFT_LEN) {
        return KIRA_SPEC_ERR_ARGS;
    }

    uint32_t init_k = initial_draft_len;
    if (init_k < min_draft_len) {
        init_k = min_draft_len;
    } else if (init_k > max_draft_len) {
        init_k = max_draft_len;
    }

    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->draft_len        = init_k;
    ctrl->min_draft_len    = min_draft_len;
    ctrl->max_draft_len    = max_draft_len;
    ctrl->ema_accept_rate  = 0.5f;
    ctrl->ema_alpha        = KIRA_SD_CTRL_DEFAULT_ALPHA;
    ctrl->grow_threshold   = KIRA_SD_CTRL_DEFAULT_GROW_THR;
    ctrl->shrink_threshold = KIRA_SD_CTRL_DEFAULT_SHRINK_THR;
    ctrl->hysteresis_steps = KIRA_SD_CTRL_DEFAULT_HYSTERESIS;
    return KIRA_SPEC_OK;
}

uint32_t kira_sd_ctrl_update(kira_sd_ctrl_t *ctrl, float accept_rate) {
    if (ctrl == NULL) {
        return 0u;
    }

    uint32_t min_k = ctrl->min_draft_len;
    uint32_t max_k = (ctrl->max_draft_len <= KIRA_SPEC_MAX_DRAFT_LEN)
                         ? ctrl->max_draft_len
                         : KIRA_SPEC_MAX_DRAFT_LEN;
    if (min_k > max_k) {
        min_k = max_k;
    }

    /* Enforce strict isfinite() guard: NaN/Inf must never corrupt state */
    if (!isfinite(accept_rate)) {
        ctrl->rejected_nonfinite += 1u;
        if (!isfinite(ctrl->ema_accept_rate)) {
            ctrl->ema_accept_rate = 0.5f;
        }
        if (ctrl->draft_len < min_k) {
            ctrl->draft_len = min_k;
        } else if (ctrl->draft_len > max_k) {
            ctrl->draft_len = max_k;
        }
        return ctrl->draft_len;
    }

    float rate = accept_rate;
    if (rate < 0.0f) {
        rate = 0.0f;
    } else if (rate > 1.0f) {
        rate = 1.0f;
    }

    float alpha = ctrl->ema_alpha;
    if (!isfinite(alpha) || alpha <= 0.0f || alpha > 1.0f) {
        alpha = KIRA_SD_CTRL_DEFAULT_ALPHA;
    }

    float prev_ema = isfinite(ctrl->ema_accept_rate) ? ctrl->ema_accept_rate : 0.5f;
    float next_ema = (ctrl->total_updates == 0u)
                         ? rate
                         : (alpha * rate + (1.0f - alpha) * prev_ema);

    if (!isfinite(next_ema)) {
        ctrl->rejected_nonfinite += 1u;
        next_ema = prev_ema;
    } else if (next_ema < 0.0f) {
        next_ema = 0.0f;
    } else if (next_ema > 1.0f) {
        next_ema = 1.0f;
    }

    ctrl->ema_accept_rate = next_ema;
    ctrl->total_updates += 1u;

    float grow_thr = ctrl->grow_threshold;
    float shrink_thr = ctrl->shrink_threshold;
    if (!isfinite(grow_thr) || !isfinite(shrink_thr) || shrink_thr >= grow_thr) {
        grow_thr = KIRA_SD_CTRL_DEFAULT_GROW_THR;
        shrink_thr = KIRA_SD_CTRL_DEFAULT_SHRINK_THR;
    }

    uint32_t req_steps = (ctrl->hysteresis_steps == 0u) ? 1u : ctrl->hysteresis_steps;

    if (next_ema >= grow_thr) {
        ctrl->grow_streak += 1u;
        ctrl->shrink_streak = 0u;
        if (ctrl->grow_streak >= req_steps) {
            if (ctrl->draft_len < max_k) {
                ctrl->draft_len += 1u;
            }
            ctrl->grow_streak = 0u;
        }
    } else if (next_ema <= shrink_thr) {
        ctrl->shrink_streak += 1u;
        ctrl->grow_streak = 0u;
        if (ctrl->shrink_streak >= req_steps) {
            if (ctrl->draft_len > min_k) {
                ctrl->draft_len -= 1u;
            }
            ctrl->shrink_streak = 0u;
        }
    } else {
        /* Inside deadband: hold draft_len steady and clear streaks */
        ctrl->grow_streak = 0u;
        ctrl->shrink_streak = 0u;
    }

    if (ctrl->draft_len < min_k) {
        ctrl->draft_len = min_k;
    } else if (ctrl->draft_len > max_k) {
        ctrl->draft_len = max_k;
    }
    return ctrl->draft_len;
}

/* -------------------------------------------------------------------------
 * E3: Token-Recycling Direct-Mapped Adjacency Drafter (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

static void kira_spec_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0u) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

static inline size_t kira_tr_slot_index(uint32_t token_id) {
    uint32_t h = token_id * UINT32_C(2654435761);
    h ^= h >> 16;
    return (size_t)(h & (KIRA_TR_TABLE_CAP - 1u));
}

int kira_tr_init(kira_tr_ctx_t *ctx, uint64_t seq_tag, uint32_t vocab_size) {
    if (ctx == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }
    kira_spec_secure_zero(ctx, sizeof(*ctx));
    ctx->seq_tag    = seq_tag;
    ctx->vocab_size = vocab_size;
    return KIRA_SPEC_OK;
}

int kira_tr_switch_session(kira_tr_ctx_t *ctx, uint64_t new_seq_tag) {
    if (ctx == NULL) {
        return KIRA_SPEC_ERR_ARGS;
    }
    uint32_t saved_vocab = ctx->vocab_size;
    uint64_t prev_wipes  = ctx->session_wipes;

    /* Mandatory volatile wipe of all prior adjacency entries */
    kira_spec_secure_zero(ctx->table, sizeof(ctx->table));

    ctx->seq_tag        = new_seq_tag;
    ctx->vocab_size     = saved_vocab;
    ctx->active_entries = 0u;
    ctx->hits           = 0u;
    ctx->misses         = 0u;
    ctx->session_wipes  = prev_wipes + 1u;
    return KIRA_SPEC_OK;
}

int kira_tr_record(kira_tr_ctx_t *ctx,
                   uint64_t seq_tag,
                   uint32_t prev_token,
                   const uint32_t *topk_tokens,
                   size_t topk_count) {
    if (ctx == NULL || topk_tokens == NULL || topk_count == 0u) {
        return KIRA_SPEC_ERR_ARGS;
    }
    /* Strict D6 seq_tag binding: deny cross-session writes */
    if (seq_tag != ctx->seq_tag) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (ctx->vocab_size > 0u && prev_token >= ctx->vocab_size) {
        return KIRA_SPEC_ERR_RANGE;
    }

    size_t n = (topk_count > KIRA_TR_TOPK) ? KIRA_TR_TOPK : topk_count;
    for (size_t i = 0u; i < n; ++i) {
        if (ctx->vocab_size > 0u && topk_tokens[i] >= ctx->vocab_size) {
            return KIRA_SPEC_ERR_RANGE;
        }
    }

    kira_tr_entry_t *slot = &ctx->table[kira_tr_slot_index(prev_token)];
    if (slot->valid_count == 0u) {
        ctx->active_entries += 1u;
    }
    slot->key_token = prev_token;
    for (size_t i = 0u; i < n; ++i) {
        slot->next_tokens[i] = topk_tokens[i];
    }
    for (size_t i = n; i < KIRA_TR_TOPK; ++i) {
        slot->next_tokens[i] = 0u;
    }
    slot->valid_count = (uint8_t)n;
    return KIRA_SPEC_OK;
}

size_t kira_tr_draft(kira_tr_ctx_t *ctx,
                     uint64_t seq_tag,
                     uint32_t anchor_token,
                     uint32_t *out_draft,
                     size_t max_nodes) {
    if (ctx == NULL || out_draft == NULL || max_nodes == 0u) {
        return 0u;
    }
    /* Strict D6 seq_tag binding: deny cross-session reads */
    if (seq_tag != ctx->seq_tag) {
        ctx->misses += 1u;
        return 0u;
    }
    if (ctx->vocab_size > 0u && anchor_token >= ctx->vocab_size) {
        ctx->misses += 1u;
        return 0u;
    }

    size_t limit = (max_nodes > KIRA_TR_MAX_NODES) ? KIRA_TR_MAX_NODES : max_nodes;
    size_t drafted = 0u;
    uint32_t cur = anchor_token;

    for (size_t step = 0u; step < limit; ++step) {
        const kira_tr_entry_t *slot = &ctx->table[kira_tr_slot_index(cur)];
        if (slot->valid_count == 0u || slot->key_token != cur) {
            break;
        }
        uint32_t next_tok = slot->next_tokens[0];
        if (ctx->vocab_size > 0u && next_tok >= ctx->vocab_size) {
            break;
        }
        out_draft[drafted] = next_tok;
        drafted += 1u;
        cur = next_tok;
    }

    if (drafted > 0u) {
        ctx->hits += 1u;
    } else {
        ctx->misses += 1u;
    }
    return drafted;
}

/* -------------------------------------------------------------------------
 * F3: Transactional Speculative Decoding Gate + E7 DFA Snapshot (RFC-W26-T4)
 * ------------------------------------------------------------------------- */

void kira_sd_txgate_init(kira_sd_txgate_t *g, uint32_t min_speedup_x100) {
    if (g == NULL) {
        return;
    }
    memset(g, 0, sizeof(*g));
    g->min_speedup_x100 = (min_speedup_x100 == 0u) ? 100u : min_speedup_x100;
    g->ema_speedup_x100 = 120u;
    g->active           = false;
}

bool kira_sd_txgate_should_draft(const kira_sd_txgate_t *g) {
    return (g != NULL) && (g->ema_speedup_x100 >= g->min_speedup_x100);
}

int kira_sd_txgate_begin(kira_sd_txgate_t *g,
                         uint32_t cur_kv_pos,
                         kira_grammar_dfa_snap_t cur_dfa) {
    if (g == NULL || g->active) {
        return KIRA_SPEC_ERR_ARGS;
    }
    g->saved_kv_pos = cur_kv_pos;
    g->saved_dfa    = cur_dfa;
    g->active       = true;
    return KIRA_SPEC_OK;
}

int kira_sd_txgate_commit_or_rollback(kira_sd_txgate_t *g,
                                      bool accepted,
                                      uint32_t observed_speedup_x100,
                                      uint32_t *io_kv_pos,
                                      kira_grammar_dfa_snap_t *io_dfa) {
    if (g == NULL || !g->active) {
        return KIRA_SPEC_ERR_ARGS;
    }
    if (!accepted && (io_kv_pos == NULL || io_dfa == NULL)) {
        return KIRA_SPEC_ERR_ARGS;
    }

    uint64_t next_ema = (3u * (uint64_t)g->ema_speedup_x100 +
                         (uint64_t)observed_speedup_x100) / 4u;
    g->ema_speedup_x100 = (next_ema > UINT32_MAX) ? UINT32_MAX : (uint32_t)next_ema;

    if (!accepted) {
        *io_kv_pos = g->saved_kv_pos;
        *io_dfa    = g->saved_dfa;
        g->rollbacks += 1u;
    } else {
        g->commits += 1u;
    }

    g->active = false;
    return KIRA_SPEC_OK;
}

/* -------------------------------------------------------------------------
 * H3: <=128 B L1 Micro-Tree Speculative Decoding (AI Cycle 8)
 * ------------------------------------------------------------------------- */

void kira_sd_mtree_init(kira_sd_mtree_t *t, uint16_t seq_id, bool quarantine_isolated) {
    if (t == NULL) {
        return;
    }
    memset(t, 0, sizeof(*t));
    memset(t->parent, (int)KIRA_SD_MTREE_NO_PARENT, sizeof(t->parent));
    t->seq_id = seq_id;
    t->flags  = quarantine_isolated ? (uint8_t)KIRA_SD_QUAR_ISOLATED : 0U;
}

int kira_sd_mtree_add_draft(kira_sd_mtree_t *t,
                            int32_t token_id,
                            uint8_t parent_idx,
                            uint16_t score_q15) {
    if (t == NULL) {
        return -EINVAL;
    }
    if (t->count >= KIRA_SD_MTREE_MAX_NODES) {
        return -ENOSPC;
    }
    if (parent_idx != KIRA_SD_MTREE_NO_PARENT && parent_idx >= t->count) {
        return -EINVAL;
    }

    uint8_t idx = t->count;
    t->tokens[idx]    = token_id;
    t->parent[idx]    = parent_idx;
    t->score_q15[idx] = score_q15;
    t->count          = (uint8_t)(idx + 1U);
    return (int)idx;
}

int kira_sd_mtree_verify(kira_sd_mtree_t *t,
                         const int32_t *target_tokens,
                         size_t n_target,
                         uint16_t caller_seq_id,
                         uint32_t *out_accepted) {
    if (t == NULL || (n_target > 0U && target_tokens == NULL)) {
        return -EINVAL;
    }
    if (t->count > KIRA_SD_MTREE_MAX_NODES) {
        return -EINVAL;
    }

    t->accepted_mask = 0U;
    if (out_accepted != NULL) {
        *out_accepted = 0U;
    }

    if ((t->flags & KIRA_SD_QUAR_ISOLATED) != 0U && caller_seq_id != t->seq_id) {
        return -EACCES;
    }

    if (t->count == 0U || n_target == 0U) {
        return 0;
    }

    uint8_t  depth[KIRA_SD_MTREE_MAX_NODES];
    uint32_t path_mask[KIRA_SD_MTREE_MAX_NODES];
    uint32_t path_score[KIRA_SD_MTREE_MAX_NODES];
    bool     path_ok[KIRA_SD_MTREE_MAX_NODES];

    uint32_t best_len   = 0U;
    uint32_t best_mask  = 0U;
    uint32_t best_score = 0U;

    for (uint8_t i = 0U; i < t->count; ++i) {
        uint8_t p = t->parent[i];
        depth[i]      = 0U;
        path_mask[i]  = 0U;
        path_score[i] = 0U;
        path_ok[i]    = false;

        if (p == KIRA_SD_MTREE_NO_PARENT) {
            if (t->tokens[i] == target_tokens[0]) {
                depth[i]      = 0U;
                path_mask[i]  = (1U << i);
                path_score[i] = (uint32_t)t->score_q15[i];
                path_ok[i]    = true;
            }
        } else {
            if (p >= i) {
                return -EINVAL;
            }
            if (path_ok[p]) {
                uint8_t d = (uint8_t)(depth[p] + 1U);
                if ((size_t)d < n_target && t->tokens[i] == target_tokens[d]) {
                    depth[i]      = d;
                    path_mask[i]  = path_mask[p] | (1U << i);
                    path_score[i] = path_score[p] + (uint32_t)t->score_q15[i];
                    path_ok[i]    = true;
                }
            }
        }

        if (path_ok[i]) {
            uint32_t len = (uint32_t)depth[i] + 1U;
            if (len > best_len || (len == best_len && path_score[i] > best_score)) {
                best_len   = len;
                best_mask  = path_mask[i];
                best_score = path_score[i];
            }
        }
    }

    t->accepted_mask = best_mask;
    if (out_accepted != NULL) {
        *out_accepted = best_len;
    }
    return 0;
}

int kira_sd_mtree_selftest(void) {
    if (sizeof(kira_sd_mtree_t) > 128U) {
        return -1;
    }

    kira_sd_mtree_t t;
    kira_sd_mtree_init(&t, 7U, true);

    /* Reject invalid parent on empty tree */
    if (kira_sd_mtree_add_draft(&t, 100, 0U, 20000U) != -EINVAL) {
        return -2;
    }

    /* Build branching tree of 4 nodes:
     *   0 (tok=10)
     *   +-- 1 (tok=20)
     *   +-- 2 (tok=21) -> 3 (tok=31)
     */
    if (kira_sd_mtree_add_draft(&t, 10, KIRA_SD_MTREE_NO_PARENT, 30000U) != 0) return -3;
    if (kira_sd_mtree_add_draft(&t, 20, 0U, 24000U) != 1) return -4;
    if (kira_sd_mtree_add_draft(&t, 21, 0U, 26000U) != 2) return -5;
    if (kira_sd_mtree_add_draft(&t, 31, 2U, 25000U) != 3) return -6;

    /* 5th node must fail with -ENOSPC */
    if (kira_sd_mtree_add_draft(&t, 41, 3U, 10000U) != -ENOSPC) {
        return -7;
    }

    const int32_t target[3] = { 10, 21, 31 };
    uint32_t accepted = 99U;

    /* Cross-sequence isolation must reject with -EACCES */
    if (kira_sd_mtree_verify(&t, target, 3U, 8U, &accepted) != -EACCES) {
        return -8;
    }
    if (accepted != 0U || t.accepted_mask != 0U) {
        return -9;
    }

    /* Matching sequence verifies longest path: nodes 0 -> 2 -> 3 */
    if (kira_sd_mtree_verify(&t, target, 3U, 7U, &accepted) != 0) {
        return -10;
    }
    if (accepted != 3U || t.accepted_mask != ((1U << 0) | (1U << 2) | (1U << 3))) {
        return -11;
    }

    /* Mismatch at root yields 0 accepted */
    const int32_t miss[2] = { 99, 21 };
    if (kira_sd_mtree_verify(&t, miss, 2U, 7U, &accepted) != 0) {
        return -12;
    }
    if (accepted != 0U || t.accepted_mask != 0U) {
        return -13;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * J3: Lossless Probabilistic Micro-Tree Traversal Verification (RFC-W30-T4)
 * Pure C11, 0 B BSS, 0 B heap, with Internal-Node Residual Bonus Fix.
 * ------------------------------------------------------------------------- */

static uint64_t kira_sd_mtree_xorshift64star(uint64_t *state) {
    uint64_t x = *state;
    if (x == 0U) {
        x = UINT64_C(0x9E3779B97F4A7C15);
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}

static double kira_sd_mtree_rng_u01(uint64_t *state) {
    /* Top 53 bits mapped uniformly to [0.0, 1.0) */
    uint64_t bits = kira_sd_mtree_xorshift64star(state) >> 11;
    return (double)bits * (1.0 / 9007199254740992.0);
}

static bool kira_sd_mtree_is_rejected_tok(const kira_sd_mtree_t *t,
                                          uint32_t rej_mask,
                                          int32_t tok) {
    for (uint8_t c = 0U; c < t->count; ++c) {
        if ((rej_mask & (1U << c)) != 0U && t->tokens[c] == tok) {
            return true;
        }
    }
    return false;
}

static int32_t kira_sd_mtree_sample_row_cdf(const float *row_u,
                                            size_t vocab_size,
                                            const kira_sd_mtree_t *t,
                                            uint32_t rej_mask,
                                            double total_z,
                                            double u_draw,
                                            int32_t fallback_tok) {
    double threshold = u_draw * total_z;
    double acc = 0.0;
    int32_t last_pos = fallback_tok;

    for (size_t v = 0U; v < vocab_size; ++v) {
        float pv = row_u[v];
        if (rej_mask != 0U && kira_sd_mtree_is_rejected_tok(t, rej_mask, (int32_t)v)) {
            float diff = pv - pv;
            pv = (diff > 0.0f) ? diff : 0.0f;
        }
        if (pv > 0.0f) {
            last_pos = (int32_t)v;
            acc += (double)pv;
            if (acc >= threshold) {
                return (int32_t)v;
            }
        }
    }

    return last_pos;
}

int kira_sd_mtree_verify_prob(kira_sd_mtree_t *t,
                              const float *target_probs_flat,
                              size_t vocab_size,
                              const float *draft_probs,
                              uint16_t caller_seq_id,
                              uint64_t *rng_state,
                              uint32_t *out_accepted,
                              int32_t *out_bonus_tok) {
    if (t == NULL) {
        return -EINVAL;
    }

    t->accepted_mask = 0U;
    if (out_accepted != NULL) {
        *out_accepted = 0U;
    }
    if (out_bonus_tok != NULL) {
        *out_bonus_tok = KIRA_SPEC_INVALID_TOKEN;
    }

    if (target_probs_flat == NULL || rng_state == NULL || out_bonus_tok == NULL) {
        return -EINVAL;
    }
    if (t->count > KIRA_SD_MTREE_MAX_NODES) {
        return -EINVAL;
    }
    if (t->count > 0U && draft_probs == NULL) {
        return -EINVAL;
    }

    /* First-line security check: quarantine sequence isolation */
    if ((t->flags & KIRA_SD_QUAR_ISOLATED) != 0U && t->seq_id != caller_seq_id) {
        return -EACCES;
    }

    /* Overflow guard on (count + 1) * vocab_size before indexing target_probs_flat */
    size_t total_elems = 0U;
    if (__builtin_mul_overflow((size_t)t->count + 1U, vocab_size, &total_elems)) {
        return -EINVAL;
    }
    if (vocab_size == 0U || vocab_size > KIRA_SD_MTREE_MAX_VOCAB) {
        return -EINVAL;
    }
    (void)total_elems;

    /* Validate micro-tree topology, drafted token IDs, and draft probabilities */
    for (uint8_t i = 0U; i < t->count; ++i) {
        uint8_t p = t->parent[i];
        if (p != KIRA_SD_MTREE_NO_PARENT && p >= i) {
            return -EINVAL;
        }
        if (t->tokens[i] < 0 || (size_t)t->tokens[i] >= vocab_size) {
            return -EINVAL;
        }
        if (!kira_spec_is_valid_prob(draft_probs[i])) {
            return -EINVAL;
        }
    }

    /* Traverse tree from virtual root (row 0) through accepted nodes u (row u + 1) */
    uint8_t  cur_parent     = KIRA_SD_MTREE_NO_PARENT;
    size_t   row_idx        = 0U;
    uint32_t acc_mask       = 0U;
    uint32_t accepted_count = 0U;
    uint32_t rej_mask       = 0U;

    for (uint8_t depth = 0U; depth <= KIRA_SD_MTREE_MAX_NODES; ++depth) {
        const float *row_u = target_probs_flat + (row_idx * vocab_size);
        bool accepted_child = false;

        for (uint8_t c = 0U; c < t->count; ++c) {
            if (t->parent[c] != cur_parent) {
                continue;
            }

            float p_tok = row_u[t->tokens[c]];
            if (!kira_spec_is_valid_prob(p_tok)) {
                return -EINVAL;
            }

            double q_tok = (double)draft_probs[c];
            double denom = (q_tok > 1e-12) ? q_tok : 1e-12;
            double alpha = (double)p_tok / denom;
            if (!isfinite(alpha) || alpha > 1.0) {
                alpha = 1.0;
            } else if (alpha < 0.0) {
                alpha = 0.0;
            }

            double r = kira_sd_mtree_rng_u01(rng_state);
            if (r < alpha) {
                acc_mask       |= (1U << c);
                accepted_count += 1U;
                cur_parent      = c;
                row_idx         = (size_t)c + 1U;
                rej_mask        = 0U;
                accepted_child  = true;
                break;
            }

            rej_mask |= (1U << c);
        }

        if (!accepted_child) {
            break;
        }
    }

    /*
     * Internal-Node Residual Bonus Fix:
     * Sample *out_bonus_tok from row_u after subtracting the probability mass
     * of rejected children c of u (clamped >= 0.0f) and renormalizing by Z_u.
     * Fall back cleanly to sampling directly from row_u if Z_u <= 1e-12f.
     */
    const float *row_u = target_probs_flat + (row_idx * vocab_size);
    double  z_res      = 0.0;
    double  z_raw      = 0.0;
    int32_t argmax_tok = 0;
    float   max_prob   = -1.0f;

    for (size_t v = 0U; v < vocab_size; ++v) {
        float pv = row_u[v];
        if (!kira_spec_is_valid_prob(pv)) {
            return -EINVAL;
        }
        if (pv > max_prob) {
            max_prob   = pv;
            argmax_tok = (int32_t)v;
        }
        z_raw += (double)pv;

        float res_v = pv;
        if (rej_mask != 0U && kira_sd_mtree_is_rejected_tok(t, rej_mask, (int32_t)v)) {
            float diff = pv - pv;
            res_v = (diff > 0.0f) ? diff : 0.0f;
        }
        z_res += (double)res_v;
    }

    int32_t bonus_tok = argmax_tok;
    if (isfinite(z_res) && z_res > 1e-12) {
        double u_bonus = kira_sd_mtree_rng_u01(rng_state);
        bonus_tok = kira_sd_mtree_sample_row_cdf(row_u,
                                                 vocab_size,
                                                 t,
                                                 rej_mask,
                                                 z_res,
                                                 u_bonus,
                                                 argmax_tok);
    } else if (isfinite(z_raw) && z_raw > 1e-12) {
        double u_bonus = kira_sd_mtree_rng_u01(rng_state);
        bonus_tok = kira_sd_mtree_sample_row_cdf(row_u,
                                                 vocab_size,
                                                 t,
                                                 0U,
                                                 z_raw,
                                                 u_bonus,
                                                 argmax_tok);
    }

    t->accepted_mask = acc_mask;
    if (out_accepted != NULL) {
        *out_accepted = accepted_count;
    }
    *out_bonus_tok = bonus_tok;
    return 0;
}

int kira_sd_mtree_w30_selftest(void) {
    kira_sd_mtree_t t;
    kira_sd_mtree_init(&t, 17U, true);

    /* Build branching tree (3 nodes, V = 4):
     *   0 (tok=0, root)
     *   +-- 1 (tok=1, parent=0)
     *   +-- 2 (tok=2, parent=0)
     */
    if (kira_sd_mtree_add_draft(&t, 0, KIRA_SD_MTREE_NO_PARENT, 30000U) != 0) return -1;
    if (kira_sd_mtree_add_draft(&t, 1, 0U, 24000U) != 1) return -2;
    if (kira_sd_mtree_add_draft(&t, 2, 0U, 22000U) != 2) return -3;

    const float q_base[3] = { 0.5f, 1.0f, 1.0f };
    const float probs_accept[4 * 4] = {
        /* row 0 (root): tok 0 has p=0.90 >= q=0.50 -> guaranteed accept */
        0.90f, 0.05f, 0.03f, 0.02f,
        /* row 1 (after node 0): tok 1 rejected (p=0.0), tok 2 accepted (p=1.0) */
        0.00f, 0.00f, 1.00f, 0.00f,
        /* row 2 (after node 1): unused */
        0.25f, 0.25f, 0.25f, 0.25f,
        /* row 3 (after node 2, leaf): deterministic bonus tok 3 */
        0.00f, 0.00f, 0.00f, 1.00f
    };

    uint64_t rng = UINT64_C(0x30C0DE123456789A);
    uint32_t acc = 99U;
    int32_t  bonus = 99;

    /* 1. KIRA_SD_QUAR_ISOLATED cross-seq_id must return -EACCES */
    if (kira_sd_mtree_verify_prob(&t, probs_accept, 4U, q_base, 18U, &rng, &acc, &bonus) != -EACCES) {
        return -4;
    }
    if (acc != 0U || t.accepted_mask != 0U || bonus != KIRA_SPEC_INVALID_TOKEN) {
        return -5;
    }

    /* 2. (count + 1) * V overflow and invalid vocab bounds must return -EINVAL */
    if (kira_sd_mtree_verify_prob(&t, probs_accept, SIZE_MAX, q_base, 17U, &rng, &acc, &bonus) != -EINVAL) {
        return -6;
    }
    if (kira_sd_mtree_verify_prob(&t, probs_accept, (SIZE_MAX / 2U) + 1U, q_base, 17U, &rng, &acc, &bonus) != -EINVAL) {
        return -7;
    }
    if (kira_sd_mtree_verify_prob(&t, probs_accept, 0U, q_base, 17U, &rng, &acc, &bonus) != -EINVAL) {
        return -8;
    }
    if (kira_sd_mtree_verify_prob(&t, probs_accept, (size_t)KIRA_SD_MTREE_MAX_VOCAB + 1U, q_base, 17U, &rng, &acc, &bonus) != -EINVAL) {
        return -9;
    }
    if (kira_sd_mtree_verify_prob(NULL, probs_accept, 4U, q_base, 17U, &rng, &acc, &bonus) != -EINVAL) {
        return -10;
    }

    /* 3. Lossless acceptance across branching tree (nodes 0 -> 2) + leaf bonus */
    if (kira_sd_mtree_verify_prob(&t, probs_accept, 4U, q_base, 17U, &rng, &acc, &bonus) != 0) {
        return -11;
    }
    if (acc != 2U || t.accepted_mask != ((1U << 0) | (1U << 2)) || bonus != 3) {
        return -12;
    }

    /* 4. Internal-node residual mass subtraction (Z > 1e-12f):
     *    Node 0 always accepted; children 1 (tok=1, p=0.30) and 2 (tok=2, p=0.30)
     *    have q=1.0 so both are rejected ~49% of trials. Whenever both are
     *    rejected, rejected child tokens 1 and 2 MUST receive 0 residual
     *    probability, so bonus MUST be token 3 (Z = 0.40 > 1e-12f). */
    const float probs_res[4 * 4] = {
        1.00f, 0.00f, 0.00f, 0.00f,
        0.00f, 0.30f, 0.30f, 0.40f,
        0.25f, 0.25f, 0.25f, 0.25f,
        0.25f, 0.25f, 0.25f, 0.25f
    };
    uint32_t both_rejected_trials = 0U;
    for (uint32_t trial = 0U; trial < 128U; ++trial) {
        if (kira_sd_mtree_verify_prob(&t, probs_res, 4U, q_base, 17U, &rng, &acc, &bonus) != 0) {
            return -13;
        }
        if (acc == 1U && t.accepted_mask == (1U << 0)) {
            both_rejected_trials += 1U;
            if (bonus != 3) {
                return -14;
            }
        }
    }
    if (both_rejected_trials < 20U) {
        return -15;
    }

    /* 5. Degenerate residual fallback (Z <= 1e-12f):
     *    Single child tok=1 holds 100% of row 1 mass and is rejected (q=100.0f);
     *    Z_res = 0.0 <= 1e-12f -> clean fallback to row 1 yields bonus == 1. */
    kira_sd_mtree_t t_deg;
    kira_sd_mtree_init(&t_deg, 21U, false);
    if (kira_sd_mtree_add_draft(&t_deg, 0, KIRA_SD_MTREE_NO_PARENT, 30000U) != 0) return -16;
    if (kira_sd_mtree_add_draft(&t_deg, 1, 0U, 20000U) != 1) return -17;

    const float q_deg[2] = { 0.5f, 100.0f };
    const float probs_deg[3 * 2] = {
        1.0f, 0.0f,
        0.0f, 1.0f,
        1.0f, 0.0f
    };
    uint32_t fallback_hits = 0U;
    for (uint32_t trial = 0U; trial < 32U; ++trial) {
        if (kira_sd_mtree_verify_prob(&t_deg, probs_deg, 2U, q_deg, 99U, &rng, &acc, &bonus) != 0) {
            return -18;
        }
        if (acc == 1U) {
            fallback_hits += 1U;
            if (bonus != 1) {
                return -19;
            }
        }
    }
    if (fallback_hits < 16U) {
        return -20;
    }

    return 0;
}
