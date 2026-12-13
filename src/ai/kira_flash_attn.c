#include "kira_flash_attn.h"

#include <math.h>
#include <stdint.h>
#include <stdlib.h>

/*
 * KiraOS v0.1.0-alpha KiraAI Tiled Online-Softmax FlashAttention-2 Forward Kernel
 *
 * Memory complexity: O(block_kv) scratch space for tile logits (stack-allocated
 * when block_kv <= KIRA_FA2_STACK_TILE_CAP, heap-allocated otherwise). Never
 * allocates an O(seq_q * seq_kv) score or probability matrix.
 */

#define KIRA_FA2_STACK_TILE_CAP 128u

static bool kira_fa2_all_finite(const float *buf, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(buf[i])) {
            return false;
        }
    }
    return true;
}

static inline float kira_fa2_dot_f32(const float *a,
                                     const float *b,
                                     size_t       n) {
    float acc0 = 0.0f;
    float acc1 = 0.0f;
    float acc2 = 0.0f;
    float acc3 = 0.0f;
    size_t i = 0;

    for (; i + 4 <= n; i += 4) {
        acc0 += a[i]     * b[i];
        acc1 += a[i + 1] * b[i + 1];
        acc2 += a[i + 2] * b[i + 2];
        acc3 += a[i + 3] * b[i + 3];
    }

    float acc = (acc0 + acc1) + (acc2 + acc3);
    for (; i < n; ++i) {
        acc += a[i] * b[i];
    }
    return acc;
}

int kira_fa2_forward_scaled(const float      *Q,
                            const float      *K,
                            const float      *V,
                            float            *O,
                            size_t            seq_q,
                            size_t            seq_kv,
                            size_t            head_dim,
                            size_t            block_kv,
                            float             scale,
                            bool              causal,
                            size_t            q_offset,
                            kira_fa2_stats_t *stats) {
    if (Q == NULL || K == NULL || V == NULL || O == NULL ||
        seq_q == 0 || seq_kv == 0 || head_dim == 0 || block_kv == 0 ||
        !isfinite(scale)) {
        return KIRA_FA2_ERR_ARGS;
    }

    if (seq_q > SIZE_MAX / head_dim ||
        seq_kv > SIZE_MAX / head_dim ||
        block_kv > SIZE_MAX / sizeof(float) ||
        q_offset > SIZE_MAX - (seq_q - 1u)) {
        return KIRA_FA2_ERR_ARGS;
    }

    const size_t q_elems  = seq_q  * head_dim;
    const size_t kv_elems = seq_kv * head_dim;
    if (!kira_fa2_all_finite(Q, q_elems) ||
        !kira_fa2_all_finite(K, kv_elems) ||
        !kira_fa2_all_finite(V, kv_elems)) {
        return KIRA_FA2_ERR_ARGS;
    }

    float  stack_scores[KIRA_FA2_STACK_TILE_CAP];
    float *scores = stack_scores;
    bool   heap_scores = false;

    if (block_kv > KIRA_FA2_STACK_TILE_CAP) {
        scores = (float *)malloc(block_kv * sizeof(float));
        if (scores == NULL) {
            return KIRA_FA2_ERR_NOMEM;
        }
        heap_scores = true;
    }

    const size_t total_kv_tiles = ((seq_kv - 1u) / block_kv) + 1u;
    size_t tiles_processed = 0;
    size_t tiles_skipped_causal = 0;

    for (size_t q_idx = 0; q_idx < seq_q; ++q_idx) {
        const float *q_row = Q + q_idx * head_dim;
        float       *o_row = O + q_idx * head_dim;
        const size_t q_pos = q_offset + q_idx;

        /* Initialize per-query online softmax state */
        float m_old = -INFINITY;
        float l_sum = 0.0f;
        for (size_t d = 0; d < head_dim; ++d) {
            o_row[d] = 0.0f;
        }

        /* Iterate over K/V blocks of size block_kv */
        for (size_t tile_idx = 0; tile_idx < total_kv_tiles; ++tile_idx) {
            const size_t kv_start = tile_idx * block_kv;

            /* Causal early exit: all keys in this and subsequent tiles have kv_pos > q_pos */
            if (causal && kv_start > q_pos) {
                tiles_skipped_causal += (total_kv_tiles - tile_idx);
                break;
            }

            size_t tile_len = seq_kv - kv_start;
            if (tile_len > block_kv) {
                tile_len = block_kv;
            }

            size_t valid_len = tile_len;
            if (causal) {
                const size_t avail = q_pos - kv_start;
                if (avail < valid_len - 1u) {
                    valid_len = avail + 1u;
                }
            }

            ++tiles_processed;

            /* Compute scaled QK^T logits for the active tile and track tile max */
            float m_tile = -INFINITY;
            bool  tile_has_finite = false;
            for (size_t j = 0; j < valid_len; ++j) {
                const float *k_row = K + (kv_start + j) * head_dim;
                const float  s = kira_fa2_dot_f32(q_row, k_row, head_dim) * scale;
                if (!isfinite(s)) {
                    if (heap_scores) {
                        free(scores);
                    }
                    for (size_t d = 0; d < head_dim; ++d) {
                        o_row[d] = 0.0f;
                    }
                    return KIRA_FA2_ERR_ARGS;
                }
                scores[j] = s;
                if (!tile_has_finite || s > m_tile) {
                    m_tile = s;
                    tile_has_finite = true;
                }
            }

            if (!tile_has_finite || !isfinite(m_tile)) {
                continue;
            }

            /* Online softmax update: m_new = max(m_old, m_tile), alpha = exp(m_old - m_new) */
            const float m_new = (!isfinite(m_old) || m_tile > m_old) ? m_tile : m_old;
            float alpha = (!isfinite(m_old)) ? 0.0f : expf(m_old - m_new);
            if (!isfinite(alpha)) {
                alpha = 0.0f;
            }

            /* Rescale running denominator and output accumulator */
            l_sum *= alpha;
            for (size_t d = 0; d < head_dim; ++d) {
                o_row[d] *= alpha;
            }

            /* Accumulate unnormalized exp(s - m_new) * V for this tile */
            float tile_l = 0.0f;
            for (size_t j = 0; j < valid_len; ++j) {
                float p = expf(scores[j] - m_new);
                if (!isfinite(p) || p < 0.0f) {
                    p = 0.0f;
                }
                const float *v_row = V + (kv_start + j) * head_dim;
                tile_l += p;
                for (size_t d = 0; d < head_dim; ++d) {
                    o_row[d] += p * v_row[d];
                }
            }

            l_sum += tile_l;
            m_old = m_new;
        }

        /* Final FlashAttention-2 normalization: O_i = O_i / l_i (guarded against l_i <= 0 or non-finite) */
        if (l_sum > 0.0f && isfinite(l_sum)) {
            const float inv_l = 1.0f / l_sum;
            if (isfinite(inv_l)) {
                for (size_t d = 0; d < head_dim; ++d) {
                    const float val = o_row[d] * inv_l;
                    o_row[d] = isfinite(val) ? val : 0.0f;
                }
            } else {
                for (size_t d = 0; d < head_dim; ++d) {
                    const float val = o_row[d] / l_sum;
                    o_row[d] = isfinite(val) ? val : 0.0f;
                }
            }
        } else {
            for (size_t d = 0; d < head_dim; ++d) {
                o_row[d] = 0.0f;
            }
        }
    }

    if (heap_scores) {
        free(scores);
    }

    if (stats != NULL) {
        stats->tiles_processed = tiles_processed;
        stats->tiles_skipped_causal = tiles_skipped_causal;
        stats->workspace_bytes = block_kv * sizeof(float);
    }

    return KIRA_FA2_OK;
}

int kira_fa2_forward(const float *Q,
                     const float *K,
                     const float *V,
                     float       *O,
                     size_t       seq_q,
                     size_t       seq_kv,
                     size_t       head_dim,
                     size_t       block_kv,
                     bool         causal) {
    if (head_dim == 0) {
        return KIRA_FA2_ERR_ARGS;
    }
    const float scale = 1.0f / sqrtf((float)head_dim);
    return kira_fa2_forward_scaled(Q, K, V, O, seq_q, seq_kv, head_dim,
                                   block_kv, scale, causal, 0u, NULL);
}

int kira_fa2_forward_with_stats(const float      *Q,
                                const float      *K,
                                const float      *V,
                                float            *O,
                                size_t            seq_q,
                                size_t            seq_kv,
                                size_t            head_dim,
                                size_t            block_kv,
                                bool              causal,
                                kira_fa2_stats_t *stats) {
    if (head_dim == 0) {
        return KIRA_FA2_ERR_ARGS;
    }
    const float scale = 1.0f / sqrtf((float)head_dim);
    return kira_fa2_forward_scaled(Q, K, V, O, seq_q, seq_kv, head_dim,
                                   block_kv, scale, causal, 0u, stats);
}

int kira_fa2_forward_gqa(const float *Q,
                         const float *K,
                         const float *V,
                         float       *O,
                         size_t       n_q_heads,
                         size_t       n_kv_heads,
                         size_t       seq_q,
                         size_t       seq_kv,
                         size_t       head_dim,
                         size_t       block_kv,
                         bool         causal,
                         size_t       q_offset) {
    if (Q == NULL || K == NULL || V == NULL || O == NULL ||
        n_q_heads == 0 || n_kv_heads == 0 ||
        n_q_heads < n_kv_heads || (n_q_heads % n_kv_heads) != 0 ||
        seq_q == 0 || seq_kv == 0 || head_dim == 0 || block_kv == 0) {
        return KIRA_FA2_ERR_ARGS;
    }

    if (seq_q > SIZE_MAX / head_dim ||
        seq_kv > SIZE_MAX / head_dim ||
        block_kv > SIZE_MAX / sizeof(float) ||
        q_offset > SIZE_MAX - (seq_q - 1u)) {
        return KIRA_FA2_ERR_ARGS;
    }

    const size_t group_size = n_q_heads / n_kv_heads;
    const size_t q_head_stride = seq_q * head_dim;
    const size_t kv_head_stride = seq_kv * head_dim;

    if (n_q_heads > SIZE_MAX / q_head_stride ||
        n_kv_heads > SIZE_MAX / kv_head_stride) {
        return KIRA_FA2_ERR_ARGS;
    }

    if (!kira_fa2_all_finite(Q, n_q_heads * q_head_stride) ||
        !kira_fa2_all_finite(K, n_kv_heads * kv_head_stride) ||
        !kira_fa2_all_finite(V, n_kv_heads * kv_head_stride)) {
        return KIRA_FA2_ERR_ARGS;
    }

    const float scale = 1.0f / sqrtf((float)head_dim);

    for (size_t qh = 0; qh < n_q_heads; ++qh) {
        const size_t kvh = qh / group_size;
        const int rc = kira_fa2_forward_scaled(
            Q + qh * q_head_stride,
            K + kvh * kv_head_stride,
            V + kvh * kv_head_stride,
            O + qh * q_head_stride,
            seq_q, seq_kv, head_dim, block_kv,
            scale, causal, q_offset, NULL);
        if (rc != KIRA_FA2_OK) {
            return rc;
        }
    }

    return KIRA_FA2_OK;
}
