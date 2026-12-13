#ifndef KIRA_ROPE_H
#define KIRA_ROPE_H

#include <stddef.h>

/*
 * KiraOS v2.4.0 KiraAI Local LLM RoPE & Grouped-Query Attention (GQA) Kernel
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 *
 * Features:
 *   - Precomputed RoPE cos/sin frequency tables for arbitrary context lengths,
 *     theta bases (e.g., 10000.0f, 500000.0f), and positional scaling factors.
 *   - Pairwise 2D rotary positional embedding rotation preserving L2 norm and
 *     exact relative-position inner product invariance.
 *   - Single-token Grouped-Query Attention (GQA) mapping n_q_heads -> n_kv_heads
 *     via kv_head = q_head / (n_q_heads / n_kv_heads), with 1/sqrt(head_dim)
 *     scaling, numerically stable softmax, and weighted value accumulation.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define KIRA_ROPE_OK          0
#define KIRA_ROPE_ERR_ARGS   -1
#define KIRA_ROPE_ERR_NOMEM  -2
#define KIRA_ROPE_ERR_NUMERIC (-3)

/* Default RoPE base frequency (Llama / GPT-NeoX standard) */
#define KIRA_ROPE_DEFAULT_THETA 10000.0f

/* Precomputed RoPE trigonometric cache */
typedef struct kira_rope_cache {
    size_t max_seq_len;
    size_t head_dim;
    float  theta_base;
    float  scale;
    float *cos_table; /* [max_seq_len * (head_dim / 2)] */
    float *sin_table; /* [max_seq_len * (head_dim / 2)] */
} kira_rope_cache_t;

/*
 * Precomputes cos/sin tables for positions [0, max_seq_len - 1] and
 * head_dim / 2 frequency pairs:
 *   inv_freq[i] = 1.0 / (theta_base ^ (2*i / head_dim))
 *   angle(pos, i) = (pos * scale) * inv_freq[i]
 *
 * head_dim must be a positive even integer; theta_base > 0; scale > 0.
 * Caller must release the cache with kira_rope_cache_free().
 */
int kira_rope_precompute(kira_rope_cache_t *cache,
                         size_t max_seq_len,
                         size_t head_dim,
                         float theta_base,
                         float scale);

/*
 * Releases memory owned by a precomputed RoPE cache and zeroes its fields.
 */
void kira_rope_cache_free(kira_rope_cache_t *cache);

/*
 * Applies pairwise RoPE rotation in-place to a single head vector vec[0..head_dim-1]:
 *   x0' = x0 * cos(theta) - x1 * sin(theta)
 *   x1' = x0 * sin(theta) + x1 * cos(theta)
 *
 * Preserves L2 vector norm and relative-position dot-product invariance.
 */
int kira_rope_apply(float *vec,
                    size_t head_dim,
                    size_t pos,
                    float theta_base,
                    float scale);

/*
 * Applies pairwise RoPE rotation in-place to a single head vector using a
 * precomputed kira_rope_cache_t for position pos < cache->max_seq_len.
 */
int kira_rope_apply_cached(const kira_rope_cache_t *cache,
                           float *vec,
                           size_t pos);

/*
 * Applies pairwise RoPE rotation in-place across n_heads contiguous head
 * vectors (total n_heads * cache->head_dim floats) at position pos.
 */
int kira_rope_apply_multihead(const kira_rope_cache_t *cache,
                              float *vecs,
                              size_t n_heads,
                              size_t pos);

/*
 * Executes single-token Grouped-Query Attention (GQA):
 *   - q:       [n_q_heads * head_dim]
 *   - k_cache: [seq_len * n_kv_heads * head_dim]  layout [pos][kv_head][d]
 *   - v_cache: [seq_len * n_kv_heads * head_dim]  layout [pos][kv_head][d]
 *   - out:     [n_q_heads * head_dim]
 *
 * Each query head q_head maps to kv_head = q_head / (n_q_heads / n_kv_heads).
 * Requires n_q_heads > 0, n_kv_heads > 0, (n_q_heads % n_kv_heads) == 0,
 * seq_len > 0, and head_dim > 0.
 */
int kira_rope_gqa_attention(const float *q,
                            const float *k_cache,
                            const float *v_cache,
                            float *out,
                            size_t n_q_heads,
                            size_t n_kv_heads,
                            size_t seq_len,
                            size_t head_dim);

/*
 * RFC-W30-T4 J6: Zero-Heap Base + YaRN NTK-by-Parts RoPE
 */
typedef struct {
    size_t head_dim;
    float  theta_base;
    float  scale;
    float  beta_fast;
    float  beta_slow;
    float  attn_mscale;
} kira_rope_yarn_t;

int kira_rope_yarn_init(kira_rope_yarn_t *y,
                        size_t head_dim,
                        float theta_base,
                        float scale,
                        float beta_fast,
                        float beta_slow);

int kira_rope_yarn_apply(const kira_rope_yarn_t *y,
                         float *vec,
                         size_t pos);

int kira_rope_w30_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ROPE_H */
