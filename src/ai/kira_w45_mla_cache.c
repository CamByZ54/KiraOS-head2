#include "kira_w45_mla_cache.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int kira_w45_mla_checked_add_size(size_t a, size_t b, size_t *out) {
    if (out == NULL || a > SIZE_MAX - b) {
        return 0;
    }
    *out = a + b;
    return 1;
}

static int kira_w45_mla_checked_mul_size(size_t a, size_t b, size_t *out) {
    if (out == NULL) {
        return 0;
    }
    if (a != 0u && b > SIZE_MAX / a) {
        return 0;
    }
    *out = a * b;
    return 1;
}

static int kira_w45_mla_checked_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (out == NULL) {
        return 0;
    }
    if (a != 0u && b > UINT64_MAX / a) {
        return 0;
    }
    *out = a * b;
    return 1;
}

static kira_w45_mla_status_t kira_w45_mla_validate_cache(const kira_w45_mla_cache_t *cache) {
    if (cache == NULL) {
        return KIRA_W45_MLA_ERR_NULL;
    }
    if (cache->magic != KIRA_W45_MLA_MAGIC) {
        return KIRA_W45_MLA_ERR_UNINIT;
    }
    if (cache->d_c == 0u || cache->d_c > KIRA_W45_MLA_MAX_DC ||
        cache->d_r == 0u || cache->d_r > KIRA_W45_MLA_MAX_DR) {
        return KIRA_W45_MLA_ERR_BAD_DIM;
    }
    if (cache->num_layers == 0u || cache->num_layers > KIRA_W45_MLA_MAX_LAYERS ||
        cache->capacity_slots == 0u || cache->capacity_slots > KIRA_W45_MLA_MAX_SLOTS) {
        return KIRA_W45_MLA_ERR_BAD_RANGE;
    }
    return KIRA_W45_MLA_OK;
}

kira_w45_mla_status_t kira_w45_mla_calc_bytes(uint32_t num_layers,
                                              uint32_t capacity_slots,
                                              uint32_t d_c,
                                              uint32_t d_r,
                                              size_t   elem_size,
                                              size_t  *out_bytes) {
    size_t per_slot_elems = 0u;
    size_t total_slots = 0u;
    size_t total_elems = 0u;
    size_t total_bytes = 0u;

    if (out_bytes == NULL) {
        return KIRA_W45_MLA_ERR_NULL;
    }
    *out_bytes = 0u;

    if (d_c == 0u || d_c > KIRA_W45_MLA_MAX_DC ||
        d_r == 0u || d_r > KIRA_W45_MLA_MAX_DR ||
        elem_size == 0u) {
        return KIRA_W45_MLA_ERR_BAD_DIM;
    }
    if (num_layers == 0u || capacity_slots == 0u) {
        return KIRA_W45_MLA_ERR_BAD_RANGE;
    }

    if (!kira_w45_mla_checked_add_size((size_t)d_c, (size_t)d_r, &per_slot_elems)) {
        return KIRA_W45_MLA_ERR_OVERFLOW;
    }
    if (!kira_w45_mla_checked_mul_size((size_t)num_layers, (size_t)capacity_slots, &total_slots)) {
        return KIRA_W45_MLA_ERR_OVERFLOW;
    }
    if (!kira_w45_mla_checked_mul_size(total_slots, per_slot_elems, &total_elems)) {
        return KIRA_W45_MLA_ERR_OVERFLOW;
    }
    if (!kira_w45_mla_checked_mul_size(total_elems, elem_size, &total_bytes)) {
        return KIRA_W45_MLA_ERR_OVERFLOW;
    }

    *out_bytes = total_bytes;
    return KIRA_W45_MLA_OK;
}

kira_w45_mla_status_t kira_w45_mla_init(kira_w45_mla_cache_t *cache,
                                        uint32_t num_layers,
                                        uint32_t capacity_slots,
                                        uint32_t d_c,
                                        uint32_t d_r) {
    size_t active_bytes = 0u;
    kira_w45_mla_status_t st;

    if (cache == NULL) {
        return KIRA_W45_MLA_ERR_NULL;
    }
    if (d_c == 0u || d_c > KIRA_W45_MLA_MAX_DC ||
        d_r == 0u || d_r > KIRA_W45_MLA_MAX_DR) {
        return KIRA_W45_MLA_ERR_BAD_DIM;
    }
    if (num_layers == 0u || num_layers > KIRA_W45_MLA_MAX_LAYERS ||
        capacity_slots == 0u || capacity_slots > KIRA_W45_MLA_MAX_SLOTS) {
        return KIRA_W45_MLA_ERR_BAD_RANGE;
    }

    st = kira_w45_mla_calc_bytes(num_layers,
                                 capacity_slots,
                                 d_c,
                                 d_r,
                                 sizeof(int16_t),
                                 &active_bytes);
    if (st != KIRA_W45_MLA_OK) {
        return st;
    }

    (void)memset(cache, 0, sizeof(*cache));
    cache->magic = KIRA_W45_MLA_MAGIC;
    cache->num_layers = num_layers;
    cache->capacity_slots = capacity_slots;
    cache->d_c = d_c;
    cache->d_r = d_r;
    cache->active_bytes = active_bytes;
    return KIRA_W45_MLA_OK;
}

kira_w45_mla_status_t kira_w45_mla_append(kira_w45_mla_cache_t *cache,
                                          uint32_t layer_idx,
                                          uint64_t token_pos,
                                          const int16_t *latent_in,
                                          uint32_t latent_len,
                                          const int16_t *rope_in,
                                          uint32_t rope_len,
                                          uint32_t *out_slot) {
    kira_w45_mla_status_t st;
    uint32_t slot;
    size_t latent_bytes = 0u;
    size_t rope_bytes = 0u;

    st = kira_w45_mla_validate_cache(cache);
    if (st != KIRA_W45_MLA_OK) {
        return st;
    }
    if (latent_in == NULL || rope_in == NULL) {
        return KIRA_W45_MLA_ERR_NULL;
    }
    if (layer_idx >= cache->num_layers) {
        return KIRA_W45_MLA_ERR_BAD_RANGE;
    }
    if (latent_len != cache->d_c || rope_len != cache->d_r) {
        return KIRA_W45_MLA_ERR_BAD_DIM;
    }

    slot = cache->write_pos[layer_idx];
    if (slot >= cache->capacity_slots) {
        return KIRA_W45_MLA_ERR_BAD_RANGE;
    }

    if (!kira_w45_mla_checked_mul_size((size_t)cache->d_c, sizeof(int16_t), &latent_bytes) ||
        !kira_w45_mla_checked_mul_size((size_t)cache->d_r, sizeof(int16_t), &rope_bytes) ||
        latent_bytes > sizeof(cache->latent[layer_idx][slot]) ||
        rope_bytes > sizeof(cache->rope[layer_idx][slot])) {
        return KIRA_W45_MLA_ERR_OVERFLOW;
    }

    (void)memcpy(cache->latent[layer_idx][slot], latent_in, latent_bytes);
    (void)memcpy(cache->rope[layer_idx][slot], rope_in, rope_bytes);
    cache->token_pos[layer_idx][slot] = token_pos;

    cache->write_pos[layer_idx] = (slot + 1u) % cache->capacity_slots;
    if (cache->count[layer_idx] < cache->capacity_slots) {
        cache->count[layer_idx] += 1u;
    }
    if (cache->total_appended[layer_idx] < UINT64_MAX) {
        cache->total_appended[layer_idx] += 1u;
    }

    if (out_slot != NULL) {
        *out_slot = slot;
    }
    return KIRA_W45_MLA_OK;
}

kira_w45_mla_status_t kira_w45_mla_read_slot(const kira_w45_mla_cache_t *cache,
                                             uint32_t layer_idx,
                                             uint32_t slot_idx,
                                             int16_t *latent_out,
                                             uint32_t latent_cap,
                                             int16_t *rope_out,
                                             uint32_t rope_cap,
                                             uint64_t *out_token_pos) {
    kira_w45_mla_status_t st;
    size_t latent_bytes = 0u;
    size_t rope_bytes = 0u;

    st = kira_w45_mla_validate_cache(cache);
    if (st != KIRA_W45_MLA_OK) {
        return st;
    }
    if (latent_out == NULL || rope_out == NULL) {
        return KIRA_W45_MLA_ERR_NULL;
    }
    if (layer_idx >= cache->num_layers ||
        slot_idx >= cache->count[layer_idx] ||
        slot_idx >= cache->capacity_slots) {
        return KIRA_W45_MLA_ERR_BAD_RANGE;
    }
    if (latent_cap < cache->d_c || rope_cap < cache->d_r) {
        return KIRA_W45_MLA_ERR_BAD_DIM;
    }

    if (!kira_w45_mla_checked_mul_size((size_t)cache->d_c, sizeof(int16_t), &latent_bytes) ||
        !kira_w45_mla_checked_mul_size((size_t)cache->d_r, sizeof(int16_t), &rope_bytes) ||
        latent_bytes > sizeof(cache->latent[layer_idx][slot_idx]) ||
        rope_bytes > sizeof(cache->rope[layer_idx][slot_idx])) {
        return KIRA_W45_MLA_ERR_OVERFLOW;
    }

    (void)memcpy(latent_out, cache->latent[layer_idx][slot_idx], latent_bytes);
    (void)memcpy(rope_out, cache->rope[layer_idx][slot_idx], rope_bytes);
    if (out_token_pos != NULL) {
        *out_token_pos = cache->token_pos[layer_idx][slot_idx];
    }
    return KIRA_W45_MLA_OK;
}

uint32_t kira_w45_mla_compression_ratio_x100(uint32_t num_heads,
                                             uint32_t head_dim,
                                             uint32_t d_c,
                                             uint32_t d_r) {
    uint64_t head_elems = 0u;
    uint64_t raw_kv_elems = 0u;
    uint64_t scaled_raw = 0u;
    uint64_t mla_elems = 0u;
    uint64_t ratio_x100 = 0u;

    if (num_heads == 0u || head_dim == 0u ||
        d_c == 0u || d_c > KIRA_W45_MLA_MAX_DC ||
        d_r == 0u || d_r > KIRA_W45_MLA_MAX_DR) {
        return 0u;
    }

    if (!kira_w45_mla_checked_mul_u64((uint64_t)num_heads, (uint64_t)head_dim, &head_elems)) {
        return 0u;
    }
    if (!kira_w45_mla_checked_mul_u64(head_elems, 2u, &raw_kv_elems)) {
        return 0u;
    }
    if (!kira_w45_mla_checked_mul_u64(raw_kv_elems, 100u, &scaled_raw)) {
        return 0u;
    }

    mla_elems = (uint64_t)d_c + (uint64_t)d_r;
    if (mla_elems == 0u) {
        return 0u;
    }

    ratio_x100 = scaled_raw / mla_elems;
    if (ratio_x100 > (uint64_t)UINT32_MAX) {
        return 0u;
    }
    return (uint32_t)ratio_x100;
}

int kira_w45_mla_selftest(void) {
    kira_w45_mla_cache_t *cache = (kira_w45_mla_cache_t *)calloc(1U, sizeof(*cache));
    if (cache == NULL) return -99;
    int16_t latent_in[KIRA_W45_MLA_MAX_DC];
    int16_t rope_in[KIRA_W45_MLA_MAX_DR];
    int16_t latent_out[KIRA_W45_MLA_MAX_DC];
    int16_t rope_out[KIRA_W45_MLA_MAX_DR];
    uint32_t slot = 0u;
    uint64_t token_pos_out = 0u;
    size_t calc_bytes = 0u;
    uint32_t ratio_x100 = 0u;
    uint32_t i = 0u;
    uint32_t step = 0u;

    /* 1. Fail-closed checks on NULL, invalid dims, uninitialized cache, overflow. */
    /* zeroed by calloc */
    (void)memset(latent_in, 0, sizeof(latent_in));
    (void)memset(rope_in, 0, sizeof(rope_in));
    (void)memset(latent_out, 0, sizeof(latent_out));
    (void)memset(rope_out, 0, sizeof(rope_out));

    if (kira_w45_mla_init(NULL, 2u, 4u, 64u, 16u) != KIRA_W45_MLA_ERR_NULL) {
        { free(cache); return -1; }
    }
    if (kira_w45_mla_init(cache, 2u, 4u, 0u, 16u) != KIRA_W45_MLA_ERR_BAD_DIM) {
        { free(cache); return -2; }
    }
    if (kira_w45_mla_init(cache, 2u, 4u, 65u, 16u) != KIRA_W45_MLA_ERR_BAD_DIM) {
        { free(cache); return -3; }
    }
    if (kira_w45_mla_init(cache, 2u, 4u, 64u, 0u) != KIRA_W45_MLA_ERR_BAD_DIM) {
        { free(cache); return -4; }
    }
    if (kira_w45_mla_init(cache, 2u, 4u, 64u, 17u) != KIRA_W45_MLA_ERR_BAD_DIM) {
        { free(cache); return -5; }
    }
    if (kira_w45_mla_init(cache, 0u, 4u, 64u, 16u) != KIRA_W45_MLA_ERR_BAD_RANGE) {
        { free(cache); return -6; }
    }
    if (kira_w45_mla_init(cache, 2u, 65u, 64u, 16u) != KIRA_W45_MLA_ERR_BAD_RANGE) {
        { free(cache); return -7; }
    }
    if (kira_w45_mla_calc_bytes(4u, 64u, 64u, 16u, SIZE_MAX, &calc_bytes) !=
        KIRA_W45_MLA_ERR_OVERFLOW) {
        { free(cache); return -8; }
    }
    if (kira_w45_mla_append(cache, 0u, 0u, latent_in, 64u, rope_in, 16u, &slot) !=
        KIRA_W45_MLA_ERR_UNINIT) {
        { free(cache); return -9; }
    }

    /* 2. Valid initialization, append, ring-buffer wraparound, and read-back. */
    if (kira_w45_mla_init(cache, 2u, 4u, 64u, 16u) != KIRA_W45_MLA_OK) {
        { free(cache); return -10; }
    }
    if (cache->active_bytes != (size_t)(2u * 4u * (64u + 16u) * sizeof(int16_t))) {
        { free(cache); return -11; }
    }

    /* Append 5 tokens into a 4-slot ring buffer on layer 1 (5th wraps to slot 0). */
    for (step = 0u; step < 5u; ++step) {
        for (i = 0u; i < 64u; ++i) {
            latent_in[i] = (int16_t)((int32_t)(step * 100u + i) - 256);
        }
        for (i = 0u; i < 16u; ++i) {
            rope_in[i] = (int16_t)((int32_t)(step * 32u + i) - 64);
        }
        if (kira_w45_mla_append(cache, 1u, (uint64_t)(1000u + step),
                                latent_in, 64u, rope_in, 16u, &slot) != KIRA_W45_MLA_OK) {
            { free(cache); return -12; }
        }
        if (slot != (step % 4u)) {
            { free(cache); return -13; }
        }
    }

    if (cache->count[1] != 4u || cache->total_appended[1] != 5u) {
        { free(cache); return -14; }
    }

    /* Read back wrapped slot 0 (must match step == 4). */
    (void)memset(latent_out, 0, sizeof(latent_out));
    (void)memset(rope_out, 0, sizeof(rope_out));
    if (kira_w45_mla_read_slot(cache, 1u, 0u,
                               latent_out, 64u,
                               rope_out, 16u,
                               &token_pos_out) != KIRA_W45_MLA_OK) {
        { free(cache); return -15; }
    }
    if (token_pos_out != 1004u) {
        { free(cache); return -16; }
    }
    for (i = 0u; i < 64u; ++i) {
        int16_t expected = (int16_t)((int32_t)(4u * 100u + i) - 256);
        if (latent_out[i] != expected) {
            { free(cache); return -17; }
        }
    }
    for (i = 0u; i < 16u; ++i) {
        int16_t expected = (int16_t)((int32_t)(4u * 32u + i) - 64);
        if (rope_out[i] != expected) {
            { free(cache); return -18; }
        }
    }

    /* 3. Out-of-range layer/slot and NULL buffer rejections on initialized cache-> */
    if (kira_w45_mla_read_slot(cache, 0u, 0u, latent_out, 64u, rope_out, 16u, NULL) !=
        KIRA_W45_MLA_ERR_BAD_RANGE) {
        { free(cache); return -19; }
    }
    if (kira_w45_mla_read_slot(cache, 2u, 0u, latent_out, 64u, rope_out, 16u, NULL) !=
        KIRA_W45_MLA_ERR_BAD_RANGE) {
        { free(cache); return -20; }
    }
    if (kira_w45_mla_append(cache, 1u, 2000u, NULL, 64u, rope_in, 16u, NULL) !=
        KIRA_W45_MLA_ERR_NULL) {
        { free(cache); return -21; }
    }
    if (kira_w45_mla_read_slot(cache, 1u, 0u, NULL, 64u, rope_out, 16u, NULL) !=
        KIRA_W45_MLA_ERR_NULL) {
        { free(cache); return -22; }
    }

    /* 4. Compression ratio verification (> 100) and fail-closed invalid/overflow checks. */
    ratio_x100 = kira_w45_mla_compression_ratio_x100(16u, 64u, 64u, 16u);
    if (ratio_x100 != 2560u || ratio_x100 <= 100u) {
        { free(cache); return -23; }
    }
    if (kira_w45_mla_compression_ratio_x100(16u, 64u, 0u, 16u) != 0u ||
        kira_w45_mla_compression_ratio_x100(16u, 64u, 65u, 16u) != 0u ||
        kira_w45_mla_compression_ratio_x100(16u, 64u, 64u, 17u) != 0u ||
        kira_w45_mla_compression_ratio_x100(UINT32_MAX, UINT32_MAX, 64u, 16u) != 0u) {
        { free(cache); return -24; }
    }

    { free(cache); return 0; }
}
