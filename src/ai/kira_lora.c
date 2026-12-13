#include "kira_lora.h"

#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Stack scratch threshold for intermediate hidden vector h = A @ x */
#define KIRA_LORA_STACK_RANK_LIMIT 256u

/*
 * Checks that a > 0, b > 0, and a * b * sizeof(float) does not overflow size_t.
 */
static bool kira_lora_mul_fits_f32(size_t a, size_t b, size_t *out_elems) {
    if (a == 0u || b == 0u) {
        return false;
    }
    if (a > (SIZE_MAX / sizeof(float)) / b) {
        return false;
    }
    if (out_elems != NULL) {
        *out_elems = a * b;
    }
    return true;
}

/*
 * Validates that r, in_dim, out_dim are all non-zero and that every derived
 * matrix product (r * in_dim, out_dim * r, out_dim * in_dim in floats, plus
 * r in doubles for forward scratch) fits in size_t without overflow.
 */
static bool kira_lora_adapter_dims_valid(size_t r,
                                         size_t in_dim,
                                         size_t out_dim,
                                         size_t *out_a_elems,
                                         size_t *out_b_elems) {
    if (r == 0u || in_dim == 0u || out_dim == 0u) {
        return false;
    }
    if (r > SIZE_MAX / sizeof(double)) {
        return false;
    }
    if (!kira_lora_mul_fits_f32(r, in_dim, out_a_elems)) {
        return false;
    }
    if (!kira_lora_mul_fits_f32(out_dim, r, out_b_elems)) {
        return false;
    }
    if (!kira_lora_mul_fits_f32(out_dim, in_dim, NULL)) {
        return false;
    }
    return true;
}

static bool kira_lora_vec_all_finite(const float *buf, size_t n) {
    if (buf == NULL) {
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        if (!isfinite(buf[i])) {
            return false;
        }
    }
    return true;
}

static bool kira_lora_adapter_valid(const kira_lora_adapter_t *ad) {
    if (ad == NULL) {
        return false;
    }
    if (!kira_lora_adapter_dims_valid(ad->r, ad->in_dim, ad->out_dim,
                                      NULL, NULL)) {
        return false;
    }
    if (ad->A == NULL || ad->B == NULL) {
        return false;
    }
    if (!isfinite(ad->alpha) || !isfinite(ad->strength)) {
        return false;
    }
    const double scale =
        (double)ad->strength * ((double)ad->alpha / (double)ad->r);
    if (!isfinite(scale)) {
        return false;
    }
    return true;
}

static bool kira_lora_adapter_weights_finite(const kira_lora_adapter_t *ad) {
    size_t a_elems = 0u;
    size_t b_elems = 0u;
    if (!kira_lora_adapter_valid(ad)) {
        return false;
    }
    if (!kira_lora_adapter_dims_valid(ad->r, ad->in_dim, ad->out_dim,
                                      &a_elems, &b_elems)) {
        return false;
    }
    return kira_lora_vec_all_finite(ad->A, a_elems) &&
           kira_lora_vec_all_finite(ad->B, b_elems);
}

static void kira_lora_copy_name(char dst[KIRA_LORA_NAME_MAX], const char *src) {
    memset(dst, 0, KIRA_LORA_NAME_MAX);
    if (src == NULL) {
        return;
    }
    size_t len = strlen(src);
    if (len >= KIRA_LORA_NAME_MAX) {
        len = KIRA_LORA_NAME_MAX - 1u;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static int kira_lora_bank_find_index(const kira_lora_bank_t *bank,
                                     const char *name) {
    if (bank == NULL || name == NULL || name[0] == '\0' ||
        bank->count > KIRA_LORA_MAX_ADAPTERS) {
        return -1;
    }
    for (size_t i = 0u; i < bank->count; ++i) {
        if (bank->adapters[i] != NULL &&
            strcmp(bank->adapters[i]->name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int kira_lora_adapter_init(kira_lora_adapter_t *ad,
                           const char *name,
                           size_t r,
                           float alpha,
                           size_t in_dim,
                           size_t out_dim) {
    if (ad == NULL || r == 0u || in_dim == 0u || out_dim == 0u ||
        !isfinite(alpha)) {
        return KIRA_LORA_ERR_ARGS;
    }

    size_t a_elems = 0u;
    size_t b_elems = 0u;
    if (!kira_lora_adapter_dims_valid(r, in_dim, out_dim,
                                      &a_elems, &b_elems)) {
        return KIRA_LORA_ERR_DIM;
    }

    float *A = (float *)calloc(a_elems, sizeof(float));
    if (A == NULL) {
        return KIRA_LORA_ERR_NOMEM;
    }
    float *B = (float *)calloc(b_elems, sizeof(float));
    if (B == NULL) {
        free(A);
        return KIRA_LORA_ERR_NOMEM;
    }

    memset(ad, 0, sizeof(*ad));
    kira_lora_copy_name(ad->name, name);
    ad->r = r;
    ad->alpha = alpha;
    ad->in_dim = in_dim;
    ad->out_dim = out_dim;
    ad->A = A;
    ad->B = B;
    ad->strength = 1.0f;
    ad->owns_memory = true;
    return KIRA_LORA_OK;
}

int kira_lora_adapter_bind(kira_lora_adapter_t *ad,
                           const char *name,
                           size_t r,
                           float alpha,
                           size_t in_dim,
                           size_t out_dim,
                           float *A,
                           float *B,
                           float strength) {
    if (ad == NULL || A == NULL || B == NULL ||
        r == 0u || in_dim == 0u || out_dim == 0u ||
        !isfinite(alpha) || !isfinite(strength)) {
        return KIRA_LORA_ERR_ARGS;
    }

    size_t a_elems = 0u;
    size_t b_elems = 0u;
    if (!kira_lora_adapter_dims_valid(r, in_dim, out_dim,
                                      &a_elems, &b_elems)) {
        return KIRA_LORA_ERR_DIM;
    }

    const double scale = (double)strength * ((double)alpha / (double)r);
    if (!isfinite(scale)) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (!kira_lora_vec_all_finite(A, a_elems) ||
        !kira_lora_vec_all_finite(B, b_elems)) {
        return KIRA_LORA_ERR_ARGS;
    }

    memset(ad, 0, sizeof(*ad));
    kira_lora_copy_name(ad->name, name);
    ad->r = r;
    ad->alpha = alpha;
    ad->in_dim = in_dim;
    ad->out_dim = out_dim;
    ad->A = A;
    ad->B = B;
    ad->strength = strength;
    ad->owns_memory = false;
    return KIRA_LORA_OK;
}

void kira_lora_adapter_free(kira_lora_adapter_t *ad) {
    if (ad == NULL) {
        return;
    }
    if (ad->owns_memory) {
        free(ad->A);
        free(ad->B);
    }
    memset(ad, 0, sizeof(*ad));
}

int kira_lora_set_strength(kira_lora_adapter_t *ad, float strength) {
    if (ad == NULL || !isfinite(strength)) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (ad->r > 0u && isfinite(ad->alpha)) {
        const double scale =
            (double)strength * ((double)ad->alpha / (double)ad->r);
        if (!isfinite(scale)) {
            return KIRA_LORA_ERR_ARGS;
        }
    }
    ad->strength = strength;
    return KIRA_LORA_OK;
}

float kira_lora_effective_scale(const kira_lora_adapter_t *ad) {
    if (ad == NULL || ad->r == 0u ||
        !isfinite(ad->alpha) || !isfinite(ad->strength)) {
        return 0.0f;
    }
    const double scale =
        (double)ad->strength * ((double)ad->alpha / (double)ad->r);
    const float out = (float)scale;
    if (!isfinite(out)) {
        return 0.0f;
    }
    return out;
}

int kira_lora_merge_weights(float *W,
                            const kira_lora_adapter_t *ad,
                            int sign) {
    if (W == NULL || !kira_lora_adapter_valid(ad)) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (sign != 1 && sign != -1) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (!kira_lora_adapter_weights_finite(ad) ||
        !kira_lora_vec_all_finite(W, ad->out_dim * ad->in_dim)) {
        return KIRA_LORA_ERR_ARGS;
    }

    const double scale =
        (double)ad->strength * ((double)ad->alpha / (double)ad->r);
    if (scale == 0.0) {
        return KIRA_LORA_OK;
    }

    const size_t out_dim = ad->out_dim;
    const size_t in_dim  = ad->in_dim;
    const size_t r       = ad->r;
    const float *A       = ad->A;
    const float *B       = ad->B;

    for (size_t o = 0u; o < out_dim; ++o) {
        float *w_row = W + (o * in_dim);
        const float *b_row = B + (o * r);

        for (size_t i = 0u; i < in_dim; ++i) {
            double dot = 0.0;
            for (size_t k = 0u; k < r; ++k) {
                dot += (double)b_row[k] * (double)A[k * in_dim + i];
            }
            const float delta = (float)(scale * dot);
            if (sign > 0) {
                w_row[i] += delta;
            } else {
                w_row[i] -= delta;
            }
        }
    }

    return KIRA_LORA_OK;
}

int kira_lora_forward_add(const kira_lora_adapter_t *ad,
                          const float *x,
                          float *y_out) {
    if (!kira_lora_adapter_valid(ad) || x == NULL || y_out == NULL) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (!kira_lora_adapter_weights_finite(ad) ||
        !kira_lora_vec_all_finite(x, ad->in_dim) ||
        !kira_lora_vec_all_finite(y_out, ad->out_dim)) {
        return KIRA_LORA_ERR_ARGS;
    }

    const double scale =
        (double)ad->strength * ((double)ad->alpha / (double)ad->r);
    if (scale == 0.0) {
        return KIRA_LORA_OK;
    }

    const size_t r       = ad->r;
    const size_t in_dim  = ad->in_dim;
    const size_t out_dim = ad->out_dim;
    const float *A       = ad->A;
    const float *B       = ad->B;

    double stack_h[KIRA_LORA_STACK_RANK_LIMIT];
    double *h = stack_h;
    bool heap_h = false;

    if (r > KIRA_LORA_STACK_RANK_LIMIT) {
        h = (double *)malloc(r * sizeof(double));
        if (h == NULL) {
            return KIRA_LORA_ERR_NOMEM;
        }
        heap_h = true;
    }

    /* Step 1: h = A @ x  (shape: r) */
    for (size_t k = 0u; k < r; ++k) {
        const float *a_row = A + (k * in_dim);
        double acc = 0.0;
        for (size_t i = 0u; i < in_dim; ++i) {
            acc += (double)a_row[i] * (double)x[i];
        }
        h[k] = acc;
    }

    /* Step 2: y_out += scale * (B @ h)  (shape: out_dim) */
    for (size_t o = 0u; o < out_dim; ++o) {
        const float *b_row = B + (o * r);
        double acc = 0.0;
        for (size_t k = 0u; k < r; ++k) {
            acc += (double)b_row[k] * h[k];
        }
        y_out[o] += (float)(scale * acc);
    }

    if (heap_h) {
        free(h);
    }
    return KIRA_LORA_OK;
}

int kira_lora_forward_multi_add(const kira_lora_adapter_t *const *adapters,
                                size_t count,
                                const float *x,
                                float *y_out) {
    if (x == NULL || y_out == NULL) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (count == 0u) {
        return KIRA_LORA_OK;
    }
    if (adapters == NULL) {
        return KIRA_LORA_ERR_ARGS;
    }

    const size_t ref_in  = adapters[0] ? adapters[0]->in_dim : 0u;
    const size_t ref_out = adapters[0] ? adapters[0]->out_dim : 0u;

    for (size_t i = 0u; i < count; ++i) {
        if (!kira_lora_adapter_valid(adapters[i])) {
            return KIRA_LORA_ERR_ARGS;
        }
        if (adapters[i]->in_dim != ref_in || adapters[i]->out_dim != ref_out) {
            return KIRA_LORA_ERR_DIM;
        }
        if (!kira_lora_adapter_weights_finite(adapters[i])) {
            return KIRA_LORA_ERR_ARGS;
        }
    }
    if (!kira_lora_vec_all_finite(x, ref_in) ||
        !kira_lora_vec_all_finite(y_out, ref_out)) {
        return KIRA_LORA_ERR_ARGS;
    }

    for (size_t i = 0u; i < count; ++i) {
        int rc = kira_lora_forward_add(adapters[i], x, y_out);
        if (rc != KIRA_LORA_OK) {
            return rc;
        }
    }
    return KIRA_LORA_OK;
}

int kira_lora_matvec_f32(const float *W,
                         size_t out_dim,
                         size_t in_dim,
                         const float *x,
                         float *y_out) {
    if (W == NULL || x == NULL || y_out == NULL ||
        out_dim == 0u || in_dim == 0u) {
        return KIRA_LORA_ERR_ARGS;
    }

    size_t w_elems = 0u;
    if (!kira_lora_mul_fits_f32(out_dim, in_dim, &w_elems)) {
        return KIRA_LORA_ERR_DIM;
    }
    if (!kira_lora_vec_all_finite(W, w_elems) ||
        !kira_lora_vec_all_finite(x, in_dim)) {
        return KIRA_LORA_ERR_ARGS;
    }

    for (size_t o = 0u; o < out_dim; ++o) {
        const float *w_row = W + (o * in_dim);
        double acc = 0.0;
        for (size_t i = 0u; i < in_dim; ++i) {
            acc += (double)w_row[i] * (double)x[i];
        }
        y_out[o] = (float)acc;
    }

    return KIRA_LORA_OK;
}

int kira_lora_bank_init(kira_lora_bank_t *bank,
                        size_t out_dim,
                        size_t in_dim) {
    if (bank == NULL || out_dim == 0u || in_dim == 0u) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (!kira_lora_mul_fits_f32(out_dim, in_dim, NULL)) {
        return KIRA_LORA_ERR_DIM;
    }
    memset(bank, 0, sizeof(*bank));
    bank->out_dim = out_dim;
    bank->in_dim = in_dim;
    bank->merged_idx = -1;
    bank->active_idx = -1;
    return KIRA_LORA_OK;
}

int kira_lora_bank_register(kira_lora_bank_t *bank,
                            const kira_lora_adapter_t *ad) {
    if (bank == NULL || !kira_lora_adapter_valid(ad) ||
        ad->name[0] == '\0' ||
        memchr(ad->name, '\0', KIRA_LORA_NAME_MAX) == NULL) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (!kira_lora_adapter_weights_finite(ad)) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (bank->out_dim == 0u || bank->in_dim == 0u ||
        ad->out_dim != bank->out_dim || ad->in_dim != bank->in_dim) {
        return KIRA_LORA_ERR_DIM;
    }
    if (kira_lora_bank_find_index(bank, ad->name) >= 0) {
        return KIRA_LORA_ERR_EXISTS;
    }
    if (bank->count >= KIRA_LORA_MAX_ADAPTERS) {
        return KIRA_LORA_ERR_FULL;
    }
    bank->adapters[bank->count++] = ad;
    return KIRA_LORA_OK;
}

const kira_lora_adapter_t *kira_lora_bank_find(const kira_lora_bank_t *bank,
                                               const char *name) {
    int idx = kira_lora_bank_find_index(bank, name);
    if (idx < 0) {
        return NULL;
    }
    return bank->adapters[idx];
}

int kira_lora_hotswap_merged(kira_lora_bank_t *bank,
                             float *W,
                             const char *next_name) {
    if (bank == NULL || W == NULL || bank->count > KIRA_LORA_MAX_ADAPTERS) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (bank->merged_idx >= 0 && (size_t)bank->merged_idx >= bank->count) {
        return KIRA_LORA_ERR_ARGS;
    }

    int target_idx = -1;
    if (next_name != NULL) {
        target_idx = kira_lora_bank_find_index(bank, next_name);
        if (target_idx < 0) {
            return KIRA_LORA_ERR_NOT_FOUND;
        }
    }

    if (bank->merged_idx == target_idx) {
        return KIRA_LORA_OK;
    }

    /* Validate target adapter before unmerging the current adapter */
    if (target_idx >= 0 &&
        !kira_lora_adapter_weights_finite(bank->adapters[target_idx])) {
        return KIRA_LORA_ERR_ARGS;
    }

    /* Unmerge currently active merged adapter first */
    if (bank->merged_idx >= 0) {
        int rc = kira_lora_merge_weights(W, bank->adapters[bank->merged_idx], -1);
        if (rc != KIRA_LORA_OK) {
            return rc;
        }
        bank->merged_idx = -1;
    }

    /* Merge requested next adapter (if any) */
    if (target_idx >= 0) {
        int rc = kira_lora_merge_weights(W, bank->adapters[target_idx], +1);
        if (rc != KIRA_LORA_OK) {
            return rc;
        }
        bank->merged_idx = target_idx;
    }

    return KIRA_LORA_OK;
}

int kira_lora_hotswap_active(kira_lora_bank_t *bank,
                             const char *next_name) {
    if (bank == NULL || bank->count > KIRA_LORA_MAX_ADAPTERS) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (next_name == NULL) {
        bank->active_idx = -1;
        return KIRA_LORA_OK;
    }
    int idx = kira_lora_bank_find_index(bank, next_name);
    if (idx < 0) {
        return KIRA_LORA_ERR_NOT_FOUND;
    }
    bank->active_idx = idx;
    return KIRA_LORA_OK;
}

int kira_lora_bank_forward_add(const kira_lora_bank_t *bank,
                               const float *x,
                               float *y_out) {
    if (bank == NULL || x == NULL || y_out == NULL ||
        bank->count > KIRA_LORA_MAX_ADAPTERS) {
        return KIRA_LORA_ERR_ARGS;
    }
    if (bank->active_idx < 0) {
        return KIRA_LORA_OK;
    }
    if ((size_t)bank->active_idx >= bank->count) {
        return KIRA_LORA_ERR_ARGS;
    }
    return kira_lora_forward_add(bank->adapters[bank->active_idx], x, y_out);
}
