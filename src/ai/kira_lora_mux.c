#include "kira_lora_mux.h"
#include "kira_crypto.h"

#include <math.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Internal helpers: volatile zeroing, constant-time compare, checked math
 * -------------------------------------------------------------------------- */

static void mux_volatile_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

static bool mux_ct_eq32(const uint8_t a[KIRA_LORA_MUX_SHA256_BYTES],
                        const uint8_t b[KIRA_LORA_MUX_SHA256_BYTES]) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < KIRA_LORA_MUX_SHA256_BYTES; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

static bool mux_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0u && b > UINT64_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

static bool mux_valid_str(const char *s, size_t max_len, bool allow_space) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    size_t len = 0u;
    const unsigned char min_ch = allow_space ? 0x20u : 0x21u;
    while (s[len] != '\0') {
        unsigned char c = (unsigned char)s[len];
        if (c < min_ch || c > 0x7Eu) {
            return false;
        }
        len++;
        if (len >= max_len) {
            return false;
        }
    }
    return len > 0u;
}

static bool mux_vec_finite(const float *v, size_t n) {
    if (v == NULL) {
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        if (!isfinite(v[i])) {
            return false;
        }
    }
    return true;
}

static void mux_put_le32(uint8_t dst[4], uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/* --------------------------------------------------------------------------
 * FIPS 180-4 SHA-256 delegated to shared kira_crypto.h (zero duplication)
 * -------------------------------------------------------------------------- */

void kira_lora_mux_sha256(const uint8_t *data,
                          size_t len,
                          uint8_t out[KIRA_LORA_MUX_SHA256_BYTES]) {
    if (out == NULL) {
        return;
    }
    kira_sha256(data, len, out);
}

/* --------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------- */

void kira_lora_mux_init(kira_lora_mux_t *mux) {
    if (mux == NULL) {
        return;
    }
    memset(mux, 0, sizeof(*mux));
    mux->active_slot = -1;
}

void kira_lora_mux_destroy(kira_lora_mux_t *mux) {
    if (mux == NULL) {
        return;
    }
    mux_volatile_zero(mux, sizeof(*mux));
    mux->active_slot = -1;
}

kira_lora_mux_err_t kira_lora_mux_bind_base(
    kira_lora_mux_t *mux,
    const char *model_id,
    uint32_t n_embd,
    uint32_t n_layer,
    const uint8_t base_sha256[KIRA_LORA_MUX_SHA256_BYTES]) {
    if (mux == NULL || !mux_valid_str(model_id, KIRA_LORA_MUX_NAME_MAX, true)) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (n_embd == 0u || n_layer == 0u) {
        return KIRA_LORA_MUX_ERR_DIM;
    }
    if (mux->turn_active) {
        mux->rejected_busy++;
        return KIRA_LORA_MUX_ERR_BUSY;
    }

    /* Wipe any previously loaded adapter slots so stale weights cannot linger */
    mux_volatile_zero(mux->slots, sizeof(mux->slots));
    mux->loaded_count = 0u;
    mux->active_slot = -1;

    mux_volatile_zero(&mux->base, sizeof(mux->base));
    size_t id_len = strlen(model_id);
    memcpy(mux->base.model_id, model_id, id_len + 1u);
    mux->base.n_embd = n_embd;
    mux->base.n_layer = n_layer;
    if (base_sha256 != NULL) {
        memcpy(mux->base.base_sha256, base_sha256, KIRA_LORA_MUX_SHA256_BYTES);
    }
    mux->base.bound = true;
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_calc_param_bytes(uint32_t n_embd,
                                                   uint32_t n_layer,
                                                   uint32_t rank,
                                                   uint64_t *out_bytes) {
    if (out_bytes == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    *out_bytes = 0u;
    if (rank == 0u || rank > KIRA_LORA_MUX_MAX_RANK) {
        return KIRA_LORA_MUX_ERR_RANK;
    }
    if (n_embd == 0u || n_layer == 0u) {
        return KIRA_LORA_MUX_ERR_DIM;
    }

    uint64_t mat_elems = 0u;
    uint64_t mat_bytes = 0u;
    uint64_t layer_bytes = 0u;
    uint64_t total_bytes = 0u;

    if (!mux_mul_u64((uint64_t)rank, (uint64_t)n_embd, &mat_elems) ||
        !mux_mul_u64(mat_elems, (uint64_t)sizeof(float), &mat_bytes) ||
        mat_bytes > (uint64_t)SIZE_MAX ||
        !mux_mul_u64(mat_bytes, 2u, &layer_bytes) ||
        !mux_mul_u64(layer_bytes, (uint64_t)n_layer, &total_bytes)) {
        return KIRA_LORA_MUX_ERR_OVERFLOW;
    }

    *out_bytes = total_bytes;
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_compute_adapter_sha256(
    uint32_t n_embd,
    uint32_t n_layer,
    uint32_t rank,
    float alpha,
    const float *A,
    const float *B,
    uint8_t out[KIRA_LORA_MUX_SHA256_BYTES]) {
    if (A == NULL || B == NULL || out == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (rank == 0u || rank > KIRA_LORA_MUX_MAX_RANK) {
        return KIRA_LORA_MUX_ERR_RANK;
    }
    if (n_embd == 0u || n_layer == 0u) {
        return KIRA_LORA_MUX_ERR_DIM;
    }
    if (!isfinite(alpha)) {
        return KIRA_LORA_MUX_ERR_ALPHA;
    }

    uint64_t total_bytes = 0u;
    kira_lora_mux_err_t rc =
        kira_lora_mux_calc_param_bytes(n_embd, n_layer, rank, &total_bytes);
    if (rc != KIRA_LORA_MUX_OK) {
        return rc;
    }
    (void)total_bytes;

    size_t mat_bytes = (size_t)((uint64_t)rank * (uint64_t)n_embd * (uint64_t)sizeof(float));
    uint32_t alpha_bits = 0u;
    memcpy(&alpha_bits, &alpha, sizeof(alpha_bits));

    static const uint8_t tag[16] = "KIRA-LORAMUX-V1";
    uint8_t hdr[16];
    mux_put_le32(hdr + 0u, n_embd);
    mux_put_le32(hdr + 4u, n_layer);
    mux_put_le32(hdr + 8u, rank);
    mux_put_le32(hdr + 12u, alpha_bits);

    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, tag, sizeof(tag));
    kira_sha256_update(&ctx, hdr, sizeof(hdr));
    kira_sha256_update(&ctx, (const uint8_t *)A, mat_bytes);
    kira_sha256_update(&ctx, (const uint8_t *)B, mat_bytes);
    kira_sha256_final(&ctx, out);
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_load_slot(
    kira_lora_mux_t *mux,
    const kira_lora_mux_adapter_desc_t *desc,
    int *out_slot_idx) {
    if (mux == NULL || desc == NULL ||
        desc->A == NULL || desc->B == NULL || desc->pinned_sha256 == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (!mux->base.bound) {
        return KIRA_LORA_MUX_ERR_NO_BASE;
    }
    if (mux->turn_active) {
        mux->rejected_busy++;
        return KIRA_LORA_MUX_ERR_BUSY;
    }
    if (!mux_valid_str(desc->name, KIRA_LORA_MUX_NAME_MAX, true) ||
        !mux_valid_str(desc->domain, KIRA_LORA_MUX_DOMAIN_MAX, false)) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (desc->rank == 0u || desc->rank > KIRA_LORA_MUX_MAX_RANK) {
        return KIRA_LORA_MUX_ERR_RANK;
    }
    if (desc->n_embd != mux->base.n_embd || desc->n_layer != mux->base.n_layer) {
        return KIRA_LORA_MUX_ERR_DIM;
    }
    if (!isfinite(desc->alpha)) {
        return KIRA_LORA_MUX_ERR_ALPHA;
    }
    double scale_d = (double)desc->alpha / (double)desc->rank;
    float scale_f = (float)scale_d;
    if (!isfinite(scale_d) || !isfinite(scale_f)) {
        return KIRA_LORA_MUX_ERR_ALPHA;
    }

    uint64_t param_bytes = 0u;
    kira_lora_mux_err_t rc =
        kira_lora_mux_calc_param_bytes(desc->n_embd, desc->n_layer, desc->rank, &param_bytes);
    if (rc != KIRA_LORA_MUX_OK) {
        return rc;
    }

    size_t mat_elems = (size_t)((uint64_t)desc->rank * (uint64_t)desc->n_embd);
    if (!mux_vec_finite(desc->A, mat_elems) || !mux_vec_finite(desc->B, mat_elems)) {
        return KIRA_LORA_MUX_ERR_NONFINITE;
    }

    /* Verify pinned SHA-256 digest before admitting adapter */
    uint8_t digest[KIRA_LORA_MUX_SHA256_BYTES];
    rc = kira_lora_mux_compute_adapter_sha256(desc->n_embd, desc->n_layer,
                                              desc->rank, desc->alpha,
                                              desc->A, desc->B, digest);
    if (rc != KIRA_LORA_MUX_OK) {
        return rc;
    }
    if (!mux_ct_eq32(digest, desc->pinned_sha256)) {
        mux_volatile_zero(digest, sizeof(digest));
        mux->rejected_tamper++;
        return KIRA_LORA_MUX_ERR_SHA256;
    }

    /* Reject duplicate adapter name or domain tag, locate first free slot */
    int free_idx = -1;
    for (uint32_t i = 0u; i < KIRA_LORA_MUX_MAX_SLOTS; ++i) {
        if (mux->slots[i].occupied) {
            if (strcmp(mux->slots[i].name, desc->name) == 0 ||
                strcmp(mux->slots[i].domain, desc->domain) == 0) {
                mux_volatile_zero(digest, sizeof(digest));
                return KIRA_LORA_MUX_ERR_DUPLICATE;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) {
        mux_volatile_zero(digest, sizeof(digest));
        return KIRA_LORA_MUX_ERR_FULL;
    }

    kira_lora_mux_slot_t *slot = &mux->slots[free_idx];
    mux_volatile_zero(slot, sizeof(*slot));
    memcpy(slot->name, desc->name, strlen(desc->name) + 1u);
    memcpy(slot->domain, desc->domain, strlen(desc->domain) + 1u);
    slot->n_embd = desc->n_embd;
    slot->n_layer = desc->n_layer;
    slot->rank = desc->rank;
    slot->alpha = desc->alpha;
    slot->scale = scale_f;
    slot->param_bytes = param_bytes;
    memcpy(slot->sha256, digest, KIRA_LORA_MUX_SHA256_BYTES);
    slot->A = desc->A;
    slot->B = desc->B;
    slot->occupied = true;
    mux->loaded_count++;

    mux_volatile_zero(digest, sizeof(digest));
    if (out_slot_idx != NULL) {
        *out_slot_idx = free_idx;
    }
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_unload_slot(kira_lora_mux_t *mux, int slot_idx) {
    if (mux == NULL || slot_idx < 0 || slot_idx >= (int)KIRA_LORA_MUX_MAX_SLOTS) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (mux->turn_active) {
        mux->rejected_busy++;
        return KIRA_LORA_MUX_ERR_BUSY;
    }
    if (!mux->slots[slot_idx].occupied) {
        return KIRA_LORA_MUX_ERR_NOT_FOUND;
    }
    if (mux->active_slot == slot_idx) {
        mux->active_slot = -1;
    }
    mux_volatile_zero(&mux->slots[slot_idx], sizeof(mux->slots[slot_idx]));
    if (mux->loaded_count > 0u) {
        mux->loaded_count--;
    }
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_begin_turn(kira_lora_mux_t *mux) {
    if (mux == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (!mux->base.bound) {
        return KIRA_LORA_MUX_ERR_NO_BASE;
    }
    if (mux->turn_active) {
        mux->rejected_busy++;
        return KIRA_LORA_MUX_ERR_BUSY;
    }
    mux->turn_active = true;
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_end_turn(kira_lora_mux_t *mux) {
    if (mux == NULL || !mux->turn_active) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    mux->turn_active = false;
    mux->turn_count++;
    return KIRA_LORA_MUX_OK;
}

int kira_lora_mux_find_domain(const kira_lora_mux_t *mux, const char *domain) {
    if (mux == NULL || domain == NULL || domain[0] == '\0') {
        return -1;
    }
    for (uint32_t i = 0u; i < KIRA_LORA_MUX_MAX_SLOTS; ++i) {
        if (mux->slots[i].occupied && strcmp(mux->slots[i].domain, domain) == 0) {
            return (int)i;
        }
    }
    return -1;
}

kira_lora_mux_err_t kira_lora_mux_select_slot(kira_lora_mux_t *mux, int slot_idx) {
    if (mux == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (!mux->base.bound) {
        return KIRA_LORA_MUX_ERR_NO_BASE;
    }
    if (mux->turn_active) {
        mux->rejected_busy++;
        return KIRA_LORA_MUX_ERR_BUSY;
    }
    if (slot_idx == -1) {
        if (mux->active_slot != -1) {
            mux->active_slot = -1;
            mux->swap_count++;
        }
        return KIRA_LORA_MUX_OK;
    }
    if (slot_idx < 0 || slot_idx >= (int)KIRA_LORA_MUX_MAX_SLOTS) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (!mux->slots[slot_idx].occupied) {
        return KIRA_LORA_MUX_ERR_NOT_FOUND;
    }
    if (mux->active_slot != slot_idx) {
        mux->active_slot = slot_idx;
        mux->swap_count++;
    }
    return KIRA_LORA_MUX_OK;
}

kira_lora_mux_err_t kira_lora_mux_select_domain(kira_lora_mux_t *mux, const char *domain) {
    if (mux == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (domain == NULL) {
        return kira_lora_mux_select_slot(mux, -1);
    }
    if (!mux->base.bound) {
        return KIRA_LORA_MUX_ERR_NO_BASE;
    }
    if (mux->turn_active) {
        mux->rejected_busy++;
        return KIRA_LORA_MUX_ERR_BUSY;
    }
    int idx = kira_lora_mux_find_domain(mux, domain);
    if (idx < 0) {
        return KIRA_LORA_MUX_ERR_NOT_FOUND;
    }
    return kira_lora_mux_select_slot(mux, idx);
}

kira_lora_mux_err_t kira_lora_mux_forward_add(const kira_lora_mux_t *mux,
                                              const float *x,
                                              float *y_io) {
    if (mux == NULL || x == NULL || y_io == NULL) {
        return KIRA_LORA_MUX_ERR_ARGS;
    }
    if (!mux->base.bound) {
        return KIRA_LORA_MUX_ERR_NO_BASE;
    }
    const size_t d = (size_t)mux->base.n_embd;
    if (!mux_vec_finite(x, d) || !mux_vec_finite(y_io, d)) {
        return KIRA_LORA_MUX_ERR_NONFINITE;
    }
    if (mux->active_slot < 0) {
        return KIRA_LORA_MUX_OK;
    }
    if (mux->active_slot >= (int)KIRA_LORA_MUX_MAX_SLOTS) {
        return KIRA_LORA_MUX_ERR_NOT_FOUND;
    }

    const kira_lora_mux_slot_t *slot = &mux->slots[mux->active_slot];
    if (!slot->occupied || slot->A == NULL || slot->B == NULL) {
        return KIRA_LORA_MUX_ERR_NOT_FOUND;
    }
    if (slot->rank == 0u || slot->rank > KIRA_LORA_MUX_MAX_RANK) {
        return KIRA_LORA_MUX_ERR_RANK;
    }
    if (slot->n_embd != mux->base.n_embd) {
        return KIRA_LORA_MUX_ERR_DIM;
    }
    if (!isfinite(slot->scale)) {
        return KIRA_LORA_MUX_ERR_ALPHA;
    }

    const double scale = (double)slot->alpha / (double)slot->rank;
    if (scale == 0.0) {
        return KIRA_LORA_MUX_OK;
    }

    const size_t r = (size_t)slot->rank;
    double h[KIRA_LORA_MUX_MAX_RANK];

    /* Step 1: h = A * x  (shape: [rank]) */
    for (size_t k = 0u; k < r; ++k) {
        const float *a_row = slot->A + (k * d);
        double acc = 0.0;
        for (size_t i = 0u; i < d; ++i) {
            acc += (double)a_row[i] * (double)x[i];
        }
        if (!isfinite(acc)) {
            return KIRA_LORA_MUX_ERR_NONFINITE;
        }
        h[k] = acc;
    }

    /* Step 2: y_io += scale * (B * h)  (shape: [n_embd]) */
    for (size_t o = 0u; o < d; ++o) {
        const float *b_row = slot->B + (o * r);
        double acc = 0.0;
        for (size_t k = 0u; k < r; ++k) {
            acc += (double)b_row[k] * h[k];
        }
        float updated = y_io[o] + (float)(scale * acc);
        if (!isfinite(updated)) {
            return KIRA_LORA_MUX_ERR_NONFINITE;
        }
        y_io[o] = updated;
    }

    return KIRA_LORA_MUX_OK;
}

int kira_lora_mux_selftest(void) {
    kira_lora_mux_t mux;
    kira_lora_mux_init(&mux);
    if (kira_lora_mux_bind_base(&mux, "qwen2.5-3b-q4km", 4u, 24u, NULL) != KIRA_LORA_MUX_OK) {
        return -1;
    }

    /* rank=2, n_embd=4, alpha=4.0 -> scale = 2.0 */
    const float A[8] = {
        1.0f, 0.0f, -1.0f, 0.5f,
        0.0f, 2.0f,  1.0f, 0.0f
    };
    const float B[8] = {
        0.5f,  0.0f,
        0.0f,  0.25f,
        -1.0f, 0.5f,
        0.25f, 1.0f
    };
    uint8_t digest[KIRA_LORA_MUX_SHA256_BYTES];
    if (kira_lora_mux_compute_adapter_sha256(4u, 24u, 2u, 4.0f, A, B, digest) != KIRA_LORA_MUX_OK) {
        return -2;
    }

    kira_lora_mux_adapter_desc_t desc = {
        .name = "shell-r2",
        .domain = "shell",
        .n_embd = 4u,
        .n_layer = 24u,
        .rank = 2u,
        .alpha = 4.0f,
        .A = A,
        .B = B,
        .pinned_sha256 = digest
    };
    int slot = -1;
    if (kira_lora_mux_load_slot(&mux, &desc, &slot) != KIRA_LORA_MUX_OK || slot != 0) {
        return -3;
    }

    /* Tamper check */
    uint8_t bad_digest[KIRA_LORA_MUX_SHA256_BYTES];
    memcpy(bad_digest, digest, sizeof(bad_digest));
    bad_digest[0] ^= 0xFFu;
    desc.name = "evil-r2";
    desc.domain = "code";
    desc.pinned_sha256 = bad_digest;
    if (kira_lora_mux_load_slot(&mux, &desc, NULL) != KIRA_LORA_MUX_ERR_SHA256) {
        return -4;
    }

    /* Turn barrier check */
    if (kira_lora_mux_select_domain(&mux, "shell") != KIRA_LORA_MUX_OK) {
        return -5;
    }
    if (kira_lora_mux_begin_turn(&mux) != KIRA_LORA_MUX_OK) {
        return -6;
    }
    if (kira_lora_mux_select_slot(&mux, -1) != KIRA_LORA_MUX_ERR_BUSY) {
        return -7;
    }

    /* Forward check: x = [2, 1, 0, 4] -> h = [4, 2] -> B*h = [2, 0.5, -3, 3] -> *2 = [4, 1, -6, 6] */
    const float x[4] = { 2.0f, 1.0f, 0.0f, 4.0f };
    float y[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
    if (kira_lora_mux_forward_add(&mux, x, y) != KIRA_LORA_MUX_OK) {
        return -8;
    }
    const float expected[4] = { 5.0f, 2.0f, -5.0f, 7.0f };
    for (size_t i = 0u; i < 4u; ++i) {
        if (fabsf(y[i] - expected[i]) > 1e-5f) {
            return -9;
        }
    }

    if (kira_lora_mux_end_turn(&mux) != KIRA_LORA_MUX_OK) {
        return -10;
    }
    if (kira_lora_mux_unload_slot(&mux, slot) != KIRA_LORA_MUX_OK) {
        return -11;
    }
    kira_lora_mux_destroy(&mux);
    return 0;
}
