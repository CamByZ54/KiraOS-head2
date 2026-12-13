#ifndef KIRA_FLASH_ATTN_H
#define KIRA_FLASH_ATTN_H

#include <stdbool.h>
#include <stddef.h>

/*
 * KiraOS v0.1.0-alpha KiraAI Tiled Online-Softmax FlashAttention-2 Forward Kernel
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 *
 * Features:
 *   - Block-tiled K/V iteration with O(block_kv) scratch memory (never
 *     materializes an O(seq_q * seq_kv) attention score matrix).
 *   - Numerically stable FlashAttention-2 online softmax maintaining per-query
 *     running max m, running denominator l, and rescaled accumulator O using
 *     alpha = expf(m_old - m_new), with final 1/l normalization deferred until
 *     all K/V tiles complete and guarded against non-positive/non-finite l.
 *   - Strict validation rejecting NULL pointers, zero dimensions, size_t
 *     overflow, non-finite (NaN/Inf) Q/K/V inputs or scale, and non-finite
 *     intermediate QK^T scores.
 *   - Full bidirectional and causal masking (kv_pos <= q_pos) with early tile
 *     skipping for causal blocks beyond the active query position.
 *   - Incremental decode / chunked-prefill query offset support and
 *     Grouped-Query Attention (GQA) multi-head wrapper.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define KIRA_FA2_OK         0
#define KIRA_FA2_ERR_ARGS  -1
#define KIRA_FA2_ERR_NOMEM -2

/* Default K/V tile size when caller wants a standard cache-friendly block */
#define KIRA_FA2_DEFAULT_BLOCK_KV 32u

/* Execution statistics reported by kira_fa2_forward_with_stats() */
typedef struct kira_fa2_stats {
    size_t tiles_processed;
    size_t tiles_skipped_causal;
    size_t workspace_bytes;
} kira_fa2_stats_t;

/*
 * Core FlashAttention-2 forward kernel (single attention head).
 *
 * Layouts (row-major, non-overlapping O):
 *   Q : [seq_q,  head_dim]
 *   K : [seq_kv, head_dim]
 *   V : [seq_kv, head_dim]
 *   O : [seq_q,  head_dim]
 *
 * Uses attention scale = 1.0f / sqrtf((float)head_dim).
 * When causal is true, masks out keys where kv_pos > q_pos.
 *
 * Returns KIRA_FA2_OK on success, KIRA_FA2_ERR_ARGS on invalid arguments
 * (NULL pointers, zero dimensions, overflow, non-finite Q/K/V, or non-finite
 * intermediate scores), or KIRA_FA2_ERR_NOMEM on allocation failure (only for
 * large block_kv).
 */
int kira_fa2_forward(const float *Q,
                     const float *K,
                     const float *V,
                     float       *O,
                     size_t       seq_q,
                     size_t       seq_kv,
                     size_t       head_dim,
                     size_t       block_kv,
                     bool         causal);

/*
 * Extended FlashAttention-2 forward kernel with explicit softmax scale,
 * absolute query position offset q_offset (for KV-cache incremental decoding
 * or chunked prefill where q_pos = q_offset + q_idx), and optional stats.
 */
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
                            kira_fa2_stats_t *stats);

/*
 * Convenience wrapper over kira_fa2_forward() that also populates stats
 * (tiles processed, causal tiles skipped, and O(block_kv) workspace bytes).
 */
int kira_fa2_forward_with_stats(const float      *Q,
                                const float      *K,
                                const float      *V,
                                float            *O,
                                size_t            seq_q,
                                size_t            seq_kv,
                                size_t            head_dim,
                                size_t            block_kv,
                                bool              causal,
                                kira_fa2_stats_t *stats);

/*
 * Multi-head / Grouped-Query Attention (GQA) FlashAttention-2 forward kernel.
 *
 * Layouts (head-major):
 *   Q : [n_q_heads,  seq_q,  head_dim]
 *   K : [n_kv_heads, seq_kv, head_dim]
 *   V : [n_kv_heads, seq_kv, head_dim]
 *   O : [n_q_heads,  seq_q,  head_dim]
 *
 * Requires n_q_heads >= n_kv_heads > 0 and (n_q_heads % n_kv_heads == 0).
 * Maps each query head qh to kv_head = qh / (n_q_heads / n_kv_heads).
 */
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
                         size_t       q_offset);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FLASH_ATTN_H */
