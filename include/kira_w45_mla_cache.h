#ifndef KIRA_W45_MLA_CACHE_H
#define KIRA_W45_MLA_CACHE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS Wave 45 Team 4 — W3 Kira-MLACache
 * Deterministic, zero-heap, 0 B static mutable .bss Multi-Head Latent
 * Attention (MLA) compressed KV latent + decoupled RoPE key ring cache.
 */

#define KIRA_W45_MLA_MAX_SLOTS   64u
#define KIRA_W45_MLA_MAX_LAYERS   8u
#define KIRA_W45_MLA_MAX_DC      64u
#define KIRA_W45_MLA_MAX_DR      16u
#define KIRA_W45_MLA_MAGIC       0x4B4D4C41u /* 'KMLA' */

typedef enum kira_w45_mla_status {
    KIRA_W45_MLA_OK           =  0,
    KIRA_W45_MLA_ERR_NULL     = -1,
    KIRA_W45_MLA_ERR_BAD_DIM  = -2,
    KIRA_W45_MLA_ERR_BAD_RANGE = -3,
    KIRA_W45_MLA_ERR_OVERFLOW = -4,
    KIRA_W45_MLA_ERR_UNINIT   = -5
} kira_w45_mla_status_t;

typedef struct kira_w45_mla_cache {
    uint32_t magic;
    uint32_t num_layers;
    uint32_t capacity_slots;
    uint32_t d_c;
    uint32_t d_r;
    size_t   active_bytes;
    uint32_t write_pos[KIRA_W45_MLA_MAX_LAYERS];
    uint32_t count[KIRA_W45_MLA_MAX_LAYERS];
    uint64_t total_appended[KIRA_W45_MLA_MAX_LAYERS];
    uint64_t token_pos[KIRA_W45_MLA_MAX_LAYERS][KIRA_W45_MLA_MAX_SLOTS];
    int16_t  latent[KIRA_W45_MLA_MAX_LAYERS][KIRA_W45_MLA_MAX_SLOTS][KIRA_W45_MLA_MAX_DC];
    int16_t  rope[KIRA_W45_MLA_MAX_LAYERS][KIRA_W45_MLA_MAX_SLOTS][KIRA_W45_MLA_MAX_DR];
} kira_w45_mla_cache_t;

/*
 * Overflow-checked byte footprint calculator for MLA cache dimensions.
 * Rejects NULL out_bytes, zero dimensions, d_c > 64, d_r > 16, or overflow.
 */
kira_w45_mla_status_t kira_w45_mla_calc_bytes(uint32_t num_layers,
                                              uint32_t capacity_slots,
                                              uint32_t d_c,
                                              uint32_t d_r,
                                              size_t   elem_size,
                                              size_t  *out_bytes);

/*
 * Initialize a caller-owned MLA KV latent cache with fixed ring capacity.
 */
kira_w45_mla_status_t kira_w45_mla_init(kira_w45_mla_cache_t *cache,
                                        uint32_t num_layers,
                                        uint32_t capacity_slots,
                                        uint32_t d_c,
                                        uint32_t d_r);

/*
 * Append one compressed KV latent vector (len == d_c) and decoupled RoPE key
 * vector (len == d_r) to the ring buffer for layer_idx.
 * Optionally writes the assigned ring slot index to *out_slot if non-NULL.
 */
kira_w45_mla_status_t kira_w45_mla_append(kira_w45_mla_cache_t *cache,
                                          uint32_t layer_idx,
                                          uint64_t token_pos,
                                          const int16_t *latent_in,
                                          uint32_t latent_len,
                                          const int16_t *rope_in,
                                          uint32_t rope_len,
                                          uint32_t *out_slot);

/*
 * Read the compressed KV latent vector and decoupled RoPE key vector stored at
 * (layer_idx, slot_idx). Fails closed on unpopulated/out-of-range slots.
 */
kira_w45_mla_status_t kira_w45_mla_read_slot(const kira_w45_mla_cache_t *cache,
                                             uint32_t layer_idx,
                                             uint32_t slot_idx,
                                             int16_t *latent_out,
                                             uint32_t latent_cap,
                                             int16_t *rope_out,
                                             uint32_t rope_cap,
                                             uint64_t *out_token_pos);

/*
 * Compute KV cache compression ratio scaled by 100 (e.g. 2560 == 25.60x):
 *   floor((2 * num_heads * head_dim * 100) / (d_c + d_r))
 * Returns 0 on invalid dimensions or integer overflow (fail-closed).
 */
uint32_t kira_w45_mla_compression_ratio_x100(uint32_t num_heads,
                                             uint32_t head_dim,
                                             uint32_t d_c,
                                             uint32_t d_r);

/*
 * Deterministic self-test using stack-only caller storage (0 B .bss, 0 heap).
 * Returns 0 on pass, non-zero negative status on failure.
 */
int kira_w45_mla_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_MLA_CACHE_H */
