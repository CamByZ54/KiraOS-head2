#include "kira_rope.h"

#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_ROPE_STACK_SEQ_LIMIT      1024U
#define KIRA_ROPE_STACK_HEAD_DIM_LIMIT 256U

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define KIRA_ROPE_YARN_MAX_HEAD_DIM 4096U
#define KIRA_ROPE_YARN_ORIG_CTX     4096.0

static int kira_rope_mul_overflow(size_t a, size_t b, size_t *out) {
    if (a != 0U && b > SIZE_MAX / a) {
        return 1;
    }
    *out = a * b;
    return 0;
}

static int kira_rope_valid_params(size_t head_dim, float theta_base, float scale) {
    if (head_dim == 0U || (head_dim % 2U) != 0U) {
        return 0;
    }
    if (!isfinite(theta_base) || theta_base <= 0.0f) {
        return 0;
    }
    if (!isfinite(scale) || scale <= 0.0f) {
        return 0;
    }
    return 1;
}

static int kira_rope_all_finite(const float *buf, size_t count) {
    for (size_t i = 0U; i < count; ++i) {
        if (!isfinite(buf[i])) {
            return 0;
        }
    }
    return 1;
}

int kira_rope_precompute(kira_rope_cache_t *cache,
                         size_t max_seq_len,
                         size_t head_dim,
                         float theta_base,
                         float scale) {
    if (cache == NULL || max_seq_len == 0U || !kira_rope_valid_params(head_dim, theta_base, scale)) {
        return KIRA_ROPE_ERR_ARGS;
    }

    size_t half_dim = head_dim / 2U;
    size_t total = 0U;
    size_t table_bytes = 0U;
    size_t inv_freq_bytes = 0U;
    if (kira_rope_mul_overflow(max_seq_len, half_dim, &total) ||
        kira_rope_mul_overflow(total, sizeof(float), &table_bytes) ||
        kira_rope_mul_overflow(half_dim, sizeof(double), &inv_freq_bytes)) {
        return KIRA_ROPE_ERR_ARGS;
    }

    float *cos_table = (float *)malloc(table_bytes);
    float *sin_table = (float *)malloc(table_bytes);
    double *inv_freq = (double *)malloc(inv_freq_bytes);
    if (cos_table == NULL || sin_table == NULL || inv_freq == NULL) {
        free(cos_table);
        free(sin_table);
        free(inv_freq);
        return KIRA_ROPE_ERR_NOMEM;
    }

    double base_d = (double)theta_base;
    double dim_d  = (double)head_dim;
    double scale_d = (double)scale;

    for (size_t i = 0U; i < half_dim; ++i) {
        double exponent = (double)(2U * i) / dim_d;
        inv_freq[i] = 1.0 / pow(base_d, exponent);
    }

    for (size_t pos = 0U; pos < max_seq_len; ++pos) {
        double scaled_pos = (double)pos * scale_d;
        size_t row_offset = pos * half_dim;
        for (size_t i = 0U; i < half_dim; ++i) {
            double angle = scaled_pos * inv_freq[i];
            cos_table[row_offset + i] = (float)cos(angle);
            sin_table[row_offset + i] = (float)sin(angle);
        }
    }

    free(inv_freq);

    cache->max_seq_len = max_seq_len;
    cache->head_dim    = head_dim;
    cache->theta_base  = theta_base;
    cache->scale       = scale;
    cache->cos_table   = cos_table;
    cache->sin_table   = sin_table;

    return KIRA_ROPE_OK;
}

void kira_rope_cache_free(kira_rope_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    free(cache->cos_table);
    free(cache->sin_table);
    memset(cache, 0, sizeof(*cache));
}

int kira_rope_apply(float *vec,
                    size_t head_dim,
                    size_t pos,
                    float theta_base,
                    float scale) {
    if (vec == NULL || !kira_rope_valid_params(head_dim, theta_base, scale)) {
        return KIRA_ROPE_ERR_ARGS;
    }
    size_t vec_bytes = 0U;
    if (kira_rope_mul_overflow(head_dim, sizeof(float), &vec_bytes)) {
        return KIRA_ROPE_ERR_ARGS;
    }
    if (!kira_rope_all_finite(vec, head_dim)) {
        return KIRA_ROPE_ERR_NUMERIC;
    }

    if (pos == 0U) {
        /* cos(0) = 1, sin(0) = 0 -> exact identity */
        return KIRA_ROPE_OK;
    }

    size_t half_dim = head_dim / 2U;
    double base_d = (double)theta_base;
    double dim_d  = (double)head_dim;
    double scaled_pos = (double)pos * (double)scale;

    for (size_t i = 0U; i < half_dim; ++i) {
        double exponent = (double)(2U * i) / dim_d;
        double angle = scaled_pos / pow(base_d, exponent);
        double c = cos(angle);
        double s = sin(angle);

        double x0 = (double)vec[2U * i];
        double x1 = (double)vec[2U * i + 1U];

        vec[2U * i]      = (float)(x0 * c - x1 * s);
        vec[2U * i + 1U] = (float)(x0 * s + x1 * c);
    }

    return KIRA_ROPE_OK;
}

int kira_rope_apply_cached(const kira_rope_cache_t *cache,
                           float *vec,
                           size_t pos) {
    if (cache == NULL || vec == NULL ||
        cache->cos_table == NULL || cache->sin_table == NULL ||
        cache->head_dim == 0U || (cache->head_dim % 2U) != 0U ||
        pos >= cache->max_seq_len) {
        return KIRA_ROPE_ERR_ARGS;
    }

    size_t half_dim = cache->head_dim / 2U;
    size_t row_offset = 0U;
    size_t vec_bytes = 0U;
    if (kira_rope_mul_overflow(pos, half_dim, &row_offset) ||
        row_offset > SIZE_MAX / sizeof(float) ||
        kira_rope_mul_overflow(cache->head_dim, sizeof(float), &vec_bytes)) {
        return KIRA_ROPE_ERR_ARGS;
    }
    if (!kira_rope_all_finite(vec, cache->head_dim)) {
        return KIRA_ROPE_ERR_NUMERIC;
    }

    const float *cos_row = cache->cos_table + row_offset;
    const float *sin_row = cache->sin_table + row_offset;

    for (size_t i = 0U; i < half_dim; ++i) {
        double c  = (double)cos_row[i];
        double s  = (double)sin_row[i];
        double x0 = (double)vec[2U * i];
        double x1 = (double)vec[2U * i + 1U];

        vec[2U * i]      = (float)(x0 * c - x1 * s);
        vec[2U * i + 1U] = (float)(x0 * s + x1 * c);
    }

    return KIRA_ROPE_OK;
}

int kira_rope_apply_multihead(const kira_rope_cache_t *cache,
                              float *vecs,
                              size_t n_heads,
                              size_t pos) {
    if (cache == NULL || vecs == NULL || n_heads == 0U ||
        cache->cos_table == NULL || cache->sin_table == NULL ||
        cache->head_dim == 0U || (cache->head_dim % 2U) != 0U ||
        pos >= cache->max_seq_len) {
        return KIRA_ROPE_ERR_ARGS;
    }

    size_t total_elems = 0U;
    size_t total_bytes = 0U;
    if (kira_rope_mul_overflow(n_heads, cache->head_dim, &total_elems) ||
        kira_rope_mul_overflow(total_elems, sizeof(float), &total_bytes)) {
        return KIRA_ROPE_ERR_ARGS;
    }
    if (!kira_rope_all_finite(vecs, total_elems)) {
        return KIRA_ROPE_ERR_NUMERIC;
    }

    for (size_t h = 0U; h < n_heads; ++h) {
        int rc = kira_rope_apply_cached(cache, vecs + h * cache->head_dim, pos);
        if (rc != KIRA_ROPE_OK) {
            return rc;
        }
    }

    return KIRA_ROPE_OK;
}

int kira_rope_gqa_attention(const float *q,
                            const float *k_cache,
                            const float *v_cache,
                            float *out,
                            size_t n_q_heads,
                            size_t n_kv_heads,
                            size_t seq_len,
                            size_t head_dim) {
    if (q == NULL || k_cache == NULL || v_cache == NULL || out == NULL ||
        n_q_heads == 0U || n_kv_heads == 0U || seq_len == 0U || head_dim == 0U ||
        (n_q_heads % n_kv_heads) != 0U) {
        return KIRA_ROPE_ERR_ARGS;
    }

    size_t q_elems = 0U;
    size_t q_bytes = 0U;
    size_t kv_stride = 0U;
    size_t kv_stride_bytes = 0U;
    size_t kv_elems = 0U;
    size_t kv_bytes = 0U;
    size_t scores_bytes = 0U;
    size_t out_acc_bytes = 0U;
    if (kira_rope_mul_overflow(n_q_heads, head_dim, &q_elems) ||
        kira_rope_mul_overflow(q_elems, sizeof(float), &q_bytes) ||
        kira_rope_mul_overflow(n_kv_heads, head_dim, &kv_stride) ||
        kira_rope_mul_overflow(kv_stride, sizeof(float), &kv_stride_bytes) ||
        kira_rope_mul_overflow(seq_len, kv_stride, &kv_elems) ||
        kira_rope_mul_overflow(kv_elems, sizeof(float), &kv_bytes) ||
        kira_rope_mul_overflow(seq_len, sizeof(double), &scores_bytes) ||
        kira_rope_mul_overflow(head_dim, sizeof(double), &out_acc_bytes)) {
        return KIRA_ROPE_ERR_ARGS;
    }

    if (!kira_rope_all_finite(q, q_elems) ||
        !kira_rope_all_finite(k_cache, kv_elems) ||
        !kira_rope_all_finite(v_cache, kv_elems)) {
        return KIRA_ROPE_ERR_NUMERIC;
    }

    double stack_scores[KIRA_ROPE_STACK_SEQ_LIMIT];
    double *scores = stack_scores;
    int heap_scores = 0;

    double stack_out[KIRA_ROPE_STACK_HEAD_DIM_LIMIT];
    double *out_acc = stack_out;
    int heap_out = 0;

    if (seq_len > KIRA_ROPE_STACK_SEQ_LIMIT) {
        scores = (double *)malloc(scores_bytes);
        if (scores == NULL) {
            return KIRA_ROPE_ERR_NOMEM;
        }
        heap_scores = 1;
    }

    if (head_dim > KIRA_ROPE_STACK_HEAD_DIM_LIMIT) {
        out_acc = (double *)malloc(out_acc_bytes);
        if (out_acc == NULL) {
            if (heap_scores) {
                free(scores);
            }
            return KIRA_ROPE_ERR_NOMEM;
        }
        heap_out = 1;
    }

    int status = KIRA_ROPE_OK;
    size_t group_size = n_q_heads / n_kv_heads;
    double inv_sqrt_d = 1.0 / sqrt((double)head_dim);

    for (size_t qh = 0U; qh < n_q_heads; ++qh) {
        size_t kvh = qh / group_size;
        const float *q_vec = q + qh * head_dim;
        float *out_vec = out + qh * head_dim;

        double max_score = -INFINITY;
        for (size_t t = 0U; t < seq_len; ++t) {
            const float *k_vec = k_cache + t * kv_stride + kvh * head_dim;
            double dot = 0.0;
            for (size_t d = 0U; d < head_dim; ++d) {
                dot += (double)q_vec[d] * (double)k_vec[d];
            }
            double scaled = dot * inv_sqrt_d;
            if (!isfinite(scaled)) {
                status = KIRA_ROPE_ERR_NUMERIC;
                goto cleanup;
            }
            scores[t] = scaled;
            if (scaled > max_score) {
                max_score = scaled;
            }
        }

        double sum_exp = 0.0;
        for (size_t t = 0U; t < seq_len; ++t) {
            double w = exp(scores[t] - max_score);
            scores[t] = w;
            sum_exp += w;
        }

        if (!isfinite(sum_exp) || sum_exp <= 0.0) {
            status = KIRA_ROPE_ERR_NUMERIC;
            goto cleanup;
        }

        double inv_sum = 1.0 / sum_exp;

        for (size_t d = 0U; d < head_dim; ++d) {
            out_acc[d] = 0.0;
        }

        for (size_t t = 0U; t < seq_len; ++t) {
            double weight = scores[t] * inv_sum;
            const float *v_vec = v_cache + t * kv_stride + kvh * head_dim;
            for (size_t d = 0U; d < head_dim; ++d) {
                out_acc[d] += weight * (double)v_vec[d];
            }
        }

        for (size_t d = 0U; d < head_dim; ++d) {
            float val = (float)out_acc[d];
            if (!isfinite(val)) {
                status = KIRA_ROPE_ERR_NUMERIC;
                goto cleanup;
            }
            out_vec[d] = val;
        }
    }

cleanup:
    if (heap_out) {
        free(out_acc);
    }
    if (heap_scores) {
        free(scores);
    }

    return status;
}

/* =========================================================================
 * RFC-W30-T4 J6: Zero-Heap Base + YaRN NTK-by-Parts RoPE
 * ========================================================================= */

static int kira_rope_yarn_valid(size_t head_dim,
                                float theta_base,
                                float scale,
                                float beta_fast,
                                float beta_slow) {
    if (head_dim < 2U || (head_dim & 1U) != 0U || head_dim > KIRA_ROPE_YARN_MAX_HEAD_DIM) {
        return 0;
    }
    if (!isfinite(theta_base) || theta_base <= 1.0f) {
        return 0;
    }
    if (!isfinite(scale) || scale < 1.0f) {
        return 0;
    }
    if (!isfinite(beta_fast) || !isfinite(beta_slow) ||
        beta_slow <= 0.0f || beta_fast <= beta_slow) {
        return 0;
    }
    return 1;
}

int kira_rope_yarn_init(kira_rope_yarn_t *y,
                        size_t head_dim,
                        float theta_base,
                        float scale,
                        float beta_fast,
                        float beta_slow) {
    if (y == NULL || !kira_rope_yarn_valid(head_dim, theta_base, scale, beta_fast, beta_slow)) {
        return KIRA_ROPE_ERR_ARGS;
    }

    y->head_dim    = head_dim;
    y->theta_base  = theta_base;
    y->scale       = scale;
    y->beta_fast   = beta_fast;
    y->beta_slow   = beta_slow;
    y->attn_mscale = (scale > 1.0f) ? (0.1f * logf(scale) + 1.0f) : 1.0f;
    return KIRA_ROPE_OK;
}

int kira_rope_yarn_apply(const kira_rope_yarn_t *y,
                         float *vec,
                         size_t pos) {
    if (y == NULL || vec == NULL ||
        !kira_rope_yarn_valid(y->head_dim, y->theta_base, y->scale,
                              y->beta_fast, y->beta_slow)) {
        return KIRA_ROPE_ERR_ARGS;
    }
    if (!kira_rope_all_finite(vec, y->head_dim)) {
        return KIRA_ROPE_ERR_NUMERIC;
    }
    if (pos == 0U) {
        return KIRA_ROPE_OK;
    }

    const size_t half_dim = y->head_dim / 2U;
    const double base_d   = (double)y->theta_base;
    const double dim_d    = (double)y->head_dim;
    const double scale_d  = (double)y->scale;
    const double two_pi   = 2.0 * M_PI;
    const double log_base = log(base_d);

    const double low  = (dim_d * log(KIRA_ROPE_YARN_ORIG_CTX / (two_pi * (double)y->beta_fast))) / (2.0 * log_base);
    const double high = (dim_d * log(KIRA_ROPE_YARN_ORIG_CTX / (two_pi * (double)y->beta_slow))) / (2.0 * log_base);
    const double span = (high - low > 1e-9) ? (high - low) : 1e-9;

    for (size_t i = 0U; i < half_dim; ++i) {
        double exponent = (double)(2U * i) / dim_d;
        double inv_extrap = 1.0 / pow(base_d, exponent);
        double inv_freq = inv_extrap;

        if (scale_d > 1.0) {
            double ramp = ((double)i - low) / span;
            if (ramp < 0.0) {
                ramp = 0.0;
            } else if (ramp > 1.0) {
                ramp = 1.0;
            }
            double inv_interp = inv_extrap / scale_d;
            inv_freq = (1.0 - ramp) * inv_extrap + ramp * inv_interp;
        }

        double angle = fmod((double)pos * inv_freq, two_pi);
        double c = cos(angle);
        double s = sin(angle);

        double x0 = (double)vec[2U * i];
        double x1 = (double)vec[2U * i + 1U];

        vec[2U * i]      = (float)(x0 * c - x1 * s);
        vec[2U * i + 1U] = (float)(x0 * s + x1 * c);
    }

    return KIRA_ROPE_OK;
}

static double kira_rope_l2_norm(const float *vec, size_t n) {
    double sum = 0.0;
    for (size_t i = 0U; i < n; ++i) {
        sum += (double)vec[i] * (double)vec[i];
    }
    return sqrt(sum);
}

int kira_rope_w30_selftest(void) {
    kira_rope_yarn_t y;

    /* Invalid-argument rejections */
    if (kira_rope_yarn_init(NULL, 64U, 10000.0f, 4.0f, 32.0f, 1.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 0U, 10000.0f, 4.0f, 32.0f, 1.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 63U, 10000.0f, 4.0f, 32.0f, 1.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 4098U, 10000.0f, 4.0f, 32.0f, 1.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 64U, 1.0f, 4.0f, 32.0f, 1.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 64U, 10000.0f, 0.5f, 32.0f, 1.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 64U, 10000.0f, 4.0f, 1.0f, 32.0f) == KIRA_ROPE_OK ||
        kira_rope_yarn_init(&y, 64U, 10000.0f, 4.0f, 32.0f, 0.0f) == KIRA_ROPE_OK) {
        return -1;
    }

    float base[64];
    float v4[64];
    float v1[64];
    for (size_t i = 0U; i < 64U; ++i) {
        base[i] = sinf((float)(i + 1U) * 0.31f) * 2.0f - 0.5f;
        v4[i] = base[i];
        v1[i] = base[i];
    }
    const double norm_ref = kira_rope_l2_norm(base, 64U);

    /* scale = 4.0f at pos = 131072 */
    if (kira_rope_yarn_init(&y, 64U, 10000.0f, 4.0f, 32.0f, 1.0f) != KIRA_ROPE_OK) {
        return -2;
    }
    if (!(y.attn_mscale > 1.0f)) {
        return -3;
    }
    if (kira_rope_yarn_apply(NULL, v4, 131072U) == KIRA_ROPE_OK ||
        kira_rope_yarn_apply(&y, NULL, 131072U) == KIRA_ROPE_OK) {
        return -4;
    }
    if (kira_rope_yarn_apply(&y, v4, 131072U) != KIRA_ROPE_OK) {
        return -5;
    }
    if (fabs(kira_rope_l2_norm(v4, 64U) - norm_ref) > 1e-4) {
        return -6;
    }

    /* scale = 1.0f at pos = 131072 */
    if (kira_rope_yarn_init(&y, 64U, 10000.0f, 1.0f, 32.0f, 1.0f) != KIRA_ROPE_OK) {
        return -7;
    }
    if (fabsf(y.attn_mscale - 1.0f) > 1e-6f) {
        return -8;
    }
    if (kira_rope_yarn_apply(&y, v1, 131072U) != KIRA_ROPE_OK) {
        return -9;
    }
    if (fabs(kira_rope_l2_norm(v1, 64U) - norm_ref) > 1e-4) {
        return -10;
    }

    return KIRA_ROPE_OK;
}
