/*
 * KiraOS v0.1.0-alpha Offline KiraAI Vector Embedding & Cosine Top-K Search Engine
 * Pure C11, 100% self-contained, zero external libraries (zero -lm).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_vec.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

static int kira_vec_isfinite(float x) {
    uint32_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7F800000U) != 0x7F800000U;
}

static int kira_vec_isfinite_d(double x) {
    uint64_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL;
}

static double kira_vec_fabsd(double x) {
    uint64_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    bits &= 0x7FFFFFFFFFFFFFFFULL;
    double out = 0.0;
    memcpy(&out, &bits, sizeof(out));
    return out;
}

static int kira_vec_all_finite(const float *v, size_t dim) {
    for (size_t i = 0; i < dim; i++) {
        if (!kira_vec_isfinite(v[i])) {
            return 0;
        }
    }
    return 1;
}

static uint32_t kira_vec_popcount64(uint64_t x) {
    x = x - ((x >> 1) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (uint32_t)((x * 0x0101010101010101ULL) >> 56);
}

/*
 * Double-precision Newton-Raphson square root (zero -lm).
 * Returns 0.0 for x <= 0.0 or NaN, and +Inf for +Inf.
 */
static double kira_vec_sqrtd(double x) {
    if (!(x > 0.0)) {
        return 0.0;
    }
    if (!kira_vec_isfinite_d(x)) {
        return x; /* +Inf */
    }

    uint64_t dbits = 0U;
    memcpy(&dbits, &x, sizeof(dbits));

    /* Normalize subnormal doubles before forming the half-exponent guess */
    double scale_out = 1.0;
    if ((dbits & 0x7FF0000000000000ULL) == 0ULL) {
        x *= 18014398509481984.0; /* 2^54 */
        scale_out = 1.0 / 134217728.0; /* 2^-27 */
        memcpy(&dbits, &x, sizeof(dbits));
    }

    uint64_t gbits = (dbits >> 1) + 0x1FF8000000000000ULL;
    double g = 0.0;
    memcpy(&g, &gbits, sizeof(g));

    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);

    return g * scale_out;
}

/*
 * Max-abs rescaled double-precision L2 norm.
 * Avoids intermediate overflow/underflow on extreme-scale float32 vectors
 * (e.g., {1e20f, 1e20f} or {1e-25f, 1e-25f}) and returns 0.0 on non-finite inputs.
 */
static double kira_vec_l2_norm_d(const float *v, size_t dim) {
    if (!v || dim == 0U) {
        return 0.0;
    }

    double max_abs = 0.0;
    for (size_t i = 0; i < dim; i++) {
        if (!kira_vec_isfinite(v[i])) {
            return 0.0;
        }
        double a = kira_vec_fabsd((double)v[i]);
        if (a > max_abs) {
            max_abs = a;
        }
    }
    if (max_abs == 0.0) {
        return 0.0;
    }

    double inv_max = 1.0 / max_abs;
    double sum_sq = 0.0;
    for (size_t i = 0; i < dim; i++) {
        double s = (double)v[i] * inv_max;
        sum_sq += s * s;
    }
    return max_abs * kira_vec_sqrtd(sum_sq);
}

static void kira_vec_copy_label(char dst[KIRA_VEC_MAX_LABEL], const char *src) {
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; i + 1U < KIRA_VEC_MAX_LABEL && src[i] != '\0'; i++) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

static int kira_vec_store_find_index(const kira_vec_store_t *store,
                                     uint64_t id,
                                     size_t *out_idx) {
    for (size_t i = 0; i < store->count; i++) {
        if (store->ids[i] == id) {
            *out_idx = i;
            return 1;
        }
    }
    return 0;
}

static int kira_vec_store_reserve(kira_vec_store_t *store, size_t new_cap) {
    if (new_cap <= store->capacity) {
        return KIRA_VEC_OK;
    }
    /* Guard against multiplication overflow */
    if (store->dim == 0U || new_cap > (SIZE_MAX / store->dim) / sizeof(float)) {
        return KIRA_VEC_ERR_NOMEM;
    }
    if (new_cap > SIZE_MAX / sizeof(uint64_t) ||
        new_cap > SIZE_MAX / KIRA_VEC_MAX_LABEL) {
        return KIRA_VEC_ERR_NOMEM;
    }

    uint64_t *new_ids = (uint64_t *)malloc(new_cap * sizeof(uint64_t));
    float *new_data = (float *)malloc(new_cap * store->dim * sizeof(float));
    float *new_norms = (float *)malloc(new_cap * sizeof(float));
    char (*new_labels)[KIRA_VEC_MAX_LABEL] =
        (char (*)[KIRA_VEC_MAX_LABEL])malloc(new_cap * KIRA_VEC_MAX_LABEL);

    if (!new_ids || !new_data || !new_norms || !new_labels) {
        free(new_ids);
        free(new_data);
        free(new_norms);
        free(new_labels);
        return KIRA_VEC_ERR_NOMEM;
    }

    if (store->count > 0U) {
        memcpy(new_ids, store->ids, store->count * sizeof(uint64_t));
        memcpy(new_data, store->data, store->count * store->dim * sizeof(float));
        memcpy(new_norms, store->norms, store->count * sizeof(float));
        memcpy(new_labels, store->labels, store->count * KIRA_VEC_MAX_LABEL);
    }

    free(store->ids);
    free(store->data);
    free(store->norms);
    free(store->labels);

    store->ids = new_ids;
    store->data = new_data;
    store->norms = new_norms;
    store->labels = new_labels;
    store->capacity = new_cap;
    return KIRA_VEC_OK;
}

/* -------------------------------------------------------------------------
 * Self-contained math & vector primitives (zero -lm)
 * ------------------------------------------------------------------------- */

float kira_vec_fabsf(float x) {
    uint32_t bits = 0U;
    memcpy(&bits, &x, sizeof(bits));
    bits &= 0x7FFFFFFFU;
    float out = 0.0f;
    memcpy(&out, &bits, sizeof(out));
    return out;
}

float kira_vec_sqrtf(float x) {
    return (float)kira_vec_sqrtd((double)x);
}

float kira_vec_dot(const float *a, const float *b, size_t dim) {
    if (!a || !b || dim == 0U) {
        return 0.0f;
    }
    double acc = 0.0;
    for (size_t i = 0; i < dim; i++) {
        if (!kira_vec_isfinite(a[i]) || !kira_vec_isfinite(b[i])) {
            return 0.0f;
        }
        acc += (double)a[i] * (double)b[i];
    }
    return (float)acc;
}

float kira_vec_l2_norm(const float *v, size_t dim) {
    return (float)kira_vec_l2_norm_d(v, dim);
}

int kira_vec_normalize(const float *src, float *dst, size_t dim) {
    if (!src || !dst || dim == 0U || dim > KIRA_VEC_MAX_DIM) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (!kira_vec_all_finite(src, dim)) {
        return KIRA_VEC_ERR_ARGS;
    }
    double norm = kira_vec_l2_norm_d(src, dim);
    if (norm <= 0.0 || !kira_vec_isfinite_d(norm)) {
        for (size_t i = 0; i < dim; i++) {
            dst[i] = 0.0f;
        }
        return KIRA_VEC_OK;
    }
    double inv = 1.0 / norm;
    for (size_t i = 0; i < dim; i++) {
        dst[i] = (float)((double)src[i] * inv);
    }
    return KIRA_VEC_OK;
}

float kira_vec_cosine_similarity(const float *a, const float *b, size_t dim) {
    if (!a || !b || dim == 0U) {
        return 0.0f;
    }
    if (!kira_vec_all_finite(a, dim) || !kira_vec_all_finite(b, dim)) {
        return 0.0f;
    }
    double na = kira_vec_l2_norm_d(a, dim);
    double nb = kira_vec_l2_norm_d(b, dim);
    if (na <= 0.0 || nb <= 0.0 || !kira_vec_isfinite_d(na) || !kira_vec_isfinite_d(nb)) {
        return 0.0f;
    }
    double inv_na = 1.0 / na;
    double inv_nb = 1.0 / nb;
    double sim = 0.0;
    for (size_t i = 0; i < dim; i++) {
        sim += ((double)a[i] * inv_na) * ((double)b[i] * inv_nb);
    }
    if (!kira_vec_isfinite_d(sim)) {
        return 0.0f;
    }
    if (sim > 1.0) {
        sim = 1.0;
    } else if (sim < -1.0) {
        sim = -1.0;
    }
    return (float)sim;
}

int kira_vec_safe_cosine(const float *a, const float *b, size_t dim, float *out_sim) {
    if (out_sim) {
        *out_sim = 0.0f;
    }
    if (!a || !b || !out_sim) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (dim == 0U || dim > KIRA_VEC_MAX_DIM) {
        return KIRA_VEC_ERR_DIM;
    }
    if (!kira_vec_all_finite(a, dim) || !kira_vec_all_finite(b, dim)) {
        return KIRA_VEC_ERR_ARGS;
    }

    double na = kira_vec_l2_norm_d(a, dim);
    double nb = kira_vec_l2_norm_d(b, dim);
    if (na <= 0.0 || nb <= 0.0 || !kira_vec_isfinite_d(na) || !kira_vec_isfinite_d(nb)) {
        return KIRA_VEC_ERR_ARGS;
    }

    double inv_na = 1.0 / na;
    double inv_nb = 1.0 / nb;
    double sim = 0.0;
    for (size_t i = 0U; i < dim; i++) {
        sim += ((double)a[i] * inv_na) * ((double)b[i] * inv_nb);
    }
    if (!kira_vec_isfinite_d(sim)) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (sim > 1.0) {
        sim = 1.0;
    } else if (sim < -1.0) {
        sim = -1.0;
    }

    float fsim = (float)sim;
    if (fsim > 1.0f) {
        fsim = 1.0f;
    } else if (fsim < -1.0f) {
        fsim = -1.0f;
    }
    *out_sim = fsim;
    return KIRA_VEC_OK;
}

/* -------------------------------------------------------------------------
 * 1-Bit Binary RAM Scan & Bounded pread() int8 Rescoring (RFC-W19/W20-T4-B)
 * ------------------------------------------------------------------------- */

int kira_vec_bin512_encode(const float *vec, size_t dim, kira_vec_bin512_t *out) {
    if (!vec || !out) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (dim == 0U || dim > KIRA_VEC_BIN512_BITS) {
        return KIRA_VEC_ERR_DIM;
    }
    if (!kira_vec_all_finite(vec, dim)) {
        return KIRA_VEC_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));
    for (size_t i = 0U; i < dim; i++) {
        if (vec[i] > 0.0f) {
            out->bits[i >> 6] |= (1ULL << (i & 63U));
        }
    }
    return KIRA_VEC_OK;
}

uint32_t kira_vec_bin512_hamming(const kira_vec_bin512_t *a, const kira_vec_bin512_t *b) {
    if (!a || !b) {
        return UINT32_MAX;
    }
    uint32_t dist = 0U;
    for (size_t w = 0U; w < KIRA_VEC_BIN512_WORDS; w++) {
        dist += kira_vec_popcount64(a->bits[w] ^ b->bits[w]);
    }
    return dist;
}

uint32_t kira_vec_crc32(const void *data, size_t len) {
    if (!data && len > 0U) {
        return 0U;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

int kira_vec_rescore_int8_pread(int fd,
                                off_t record_offset,
                                size_t dim,
                                const float *query,
                                float *out_score) {
    if (out_score) {
        *out_score = 0.0f;
    }
    if (fd < 0 || record_offset < 0 || !query || !out_score) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (dim == 0U || dim > KIRA_VEC_MAX_DIM) {
        return KIRA_VEC_ERR_DIM;
    }
    if (!kira_vec_all_finite(query, dim)) {
        return KIRA_VEC_ERR_ARGS;
    }

    const size_t header_bytes = 8U;
    const size_t total_bytes = header_bytes + dim;
    if ((uint64_t)record_offset > (uint64_t)INT64_MAX - (uint64_t)total_bytes) {
        return KIRA_VEC_ERR_ARGS;
    }

    uint8_t buf[8U + KIRA_VEC_MAX_DIM];
    if (total_bytes > sizeof(buf)) {
        return KIRA_VEC_ERR_ARGS;
    }
    size_t got = 0U;
    while (got < total_bytes && got < sizeof(buf)) {
        size_t max_rem = sizeof(buf) - got;
        size_t rem = total_bytes - got;
        if (rem > max_rem) {
            rem = max_rem;
        }
        if (rem == 0U || rem > sizeof(buf)) {
            return KIRA_VEC_ERR_IO;
        }
        ssize_t n = pread(fd, buf + got, rem, record_offset + (off_t)got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_VEC_ERR_IO;
        }
        if (n == 0 || (size_t)n > rem) {
            /* Premature EOF or short/invalid read: reject cleanly without SIGBUS */
            return KIRA_VEC_ERR_IO;
        }
        got += (size_t)n;
    }
    if (got != total_bytes) {
        return KIRA_VEC_ERR_IO;
    }

    uint32_t magic = 0U;
    uint32_t stored_crc = 0U;
    memcpy(&magic, buf, sizeof(magic));
    memcpy(&stored_crc, buf + 4U, sizeof(stored_crc));
    if (magic != KIRA_VEC_INT8_MAGIC) {
        return KIRA_VEC_ERR_CORRUPT;
    }

    const int8_t *qdata = (const int8_t *)(buf + header_bytes);
    uint32_t calc_crc = kira_vec_crc32(qdata, dim);
    if (calc_crc != stored_crc) {
        return KIRA_VEC_ERR_CORRUPT;
    }

    double qnorm = kira_vec_l2_norm_d(query, dim);
    double dsum_sq = 0.0;
    for (size_t i = 0U; i < dim; i++) {
        double v = (double)qdata[i];
        dsum_sq += v * v;
    }
    double dnorm = kira_vec_sqrtd(dsum_sq);

    if (qnorm <= 0.0 || dnorm <= 0.0 ||
        !kira_vec_isfinite_d(qnorm) || !kira_vec_isfinite_d(dnorm)) {
        *out_score = 0.0f;
        return KIRA_VEC_OK;
    }

    double inv_q = 1.0 / qnorm;
    double inv_d = 1.0 / dnorm;
    double sim = 0.0;
    for (size_t i = 0U; i < dim; i++) {
        sim += ((double)query[i] * inv_q) * ((double)qdata[i] * inv_d);
    }
    if (!kira_vec_isfinite_d(sim)) {
        *out_score = 0.0f;
        return KIRA_VEC_OK;
    }
    if (sim > 1.0) {
        sim = 1.0;
    } else if (sim < -1.0) {
        sim = -1.0;
    }
    *out_score = (float)sim;
    return KIRA_VEC_OK;
}

/* -------------------------------------------------------------------------
 * Fixed-dimension float32 vector store API
 * ------------------------------------------------------------------------- */

int kira_vec_store_init(kira_vec_store_t *store, size_t dim, size_t initial_capacity) {
    if (!store) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (dim == 0U || dim > KIRA_VEC_MAX_DIM) {
        return KIRA_VEC_ERR_DIM;
    }
    memset(store, 0, sizeof(*store));
    store->dim = dim;

    if (initial_capacity > 0U) {
        int rc = kira_vec_store_reserve(store, initial_capacity);
        if (rc != KIRA_VEC_OK) {
            store->dim = 0U;
            return rc;
        }
    }
    return KIRA_VEC_OK;
}

void kira_vec_store_free(kira_vec_store_t *store) {
    if (!store) {
        return;
    }
    free(store->ids);
    free(store->data);
    free(store->norms);
    free(store->labels);
    memset(store, 0, sizeof(*store));
}

void kira_vec_store_clear(kira_vec_store_t *store) {
    if (!store) {
        return;
    }
    store->count = 0U;
}

size_t kira_vec_store_count(const kira_vec_store_t *store) {
    return store ? store->count : 0U;
}

size_t kira_vec_store_dim(const kira_vec_store_t *store) {
    return store ? store->dim : 0U;
}

int kira_vec_store_add(kira_vec_store_t *store,
                       uint64_t id,
                       const float *vec,
                       const char *label) {
    if (!store || store->dim == 0U || !vec) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (!kira_vec_all_finite(vec, store->dim)) {
        return KIRA_VEC_ERR_ARGS;
    }

    float norm = (float)kira_vec_l2_norm_d(vec, store->dim);
    size_t idx = 0U;
    if (kira_vec_store_find_index(store, id, &idx)) {
        /* Upsert existing entry in-place */
        memcpy(store->data + idx * store->dim, vec, store->dim * sizeof(float));
        store->norms[idx] = norm;
        kira_vec_copy_label(store->labels[idx], label);
        return KIRA_VEC_OK;
    }

    if (store->count == store->capacity) {
        size_t next_cap = (store->capacity == 0U) ? 16U : (store->capacity * 2U);
        if (next_cap < store->capacity) {
            return KIRA_VEC_ERR_NOMEM;
        }
        int rc = kira_vec_store_reserve(store, next_cap);
        if (rc != KIRA_VEC_OK) {
            return rc;
        }
    }

    idx = store->count;
    store->ids[idx] = id;
    memcpy(store->data + idx * store->dim, vec, store->dim * sizeof(float));
    store->norms[idx] = norm;
    kira_vec_copy_label(store->labels[idx], label);
    store->count++;
    return KIRA_VEC_OK;
}

int kira_vec_store_remove(kira_vec_store_t *store, uint64_t id) {
    if (!store || store->dim == 0U) {
        return KIRA_VEC_ERR_ARGS;
    }
    size_t idx = 0U;
    if (!kira_vec_store_find_index(store, id, &idx)) {
        return KIRA_VEC_ERR_NOT_FOUND;
    }

    size_t last = store->count - 1U;
    if (idx != last) {
        store->ids[idx] = store->ids[last];
        memcpy(store->data + idx * store->dim,
               store->data + last * store->dim,
               store->dim * sizeof(float));
        store->norms[idx] = store->norms[last];
        memcpy(store->labels[idx], store->labels[last], KIRA_VEC_MAX_LABEL);
    }
    store->count--;
    return KIRA_VEC_OK;
}

int kira_vec_store_get(const kira_vec_store_t *store,
                       uint64_t id,
                       float *out_vec,
                       char *out_label,
                       size_t label_buf_size) {
    if (!store || store->dim == 0U) {
        return KIRA_VEC_ERR_ARGS;
    }
    size_t idx = 0U;
    if (!kira_vec_store_find_index(store, id, &idx)) {
        return KIRA_VEC_ERR_NOT_FOUND;
    }
    if (out_vec) {
        memcpy(out_vec, store->data + idx * store->dim, store->dim * sizeof(float));
    }
    if (out_label && label_buf_size > 0U) {
        size_t i = 0U;
        for (; i + 1U < label_buf_size && i + 1U < KIRA_VEC_MAX_LABEL &&
               store->labels[idx][i] != '\0'; i++) {
            out_label[i] = store->labels[idx][i];
        }
        out_label[i] = '\0';
    }
    return KIRA_VEC_OK;
}

/*
 * Return non-zero if candidate (score, id) ranks strictly better than existing hit.
 * Higher score wins; exact score ties break by smaller id for determinism.
 */
static int kira_vec_hit_better(float score, uint64_t id, const kira_vec_hit_t *other) {
    if (score > other->score) {
        return 1;
    }
    if (score == other->score && id < other->id) {
        return 1;
    }
    return 0;
}

int kira_vec_store_search_threshold(const kira_vec_store_t *store,
                                    const float *query,
                                    float min_score,
                                    size_t k,
                                    kira_vec_hit_t *out_hits,
                                    size_t *out_count) {
    if (!store || store->dim == 0U || !query || !out_count) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (k > 0U && !out_hits) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (!kira_vec_isfinite(min_score)) {
        return KIRA_VEC_ERR_ARGS;
    }
    if (!kira_vec_all_finite(query, store->dim)) {
        return KIRA_VEC_ERR_ARGS;
    }

    *out_count = 0U;
    if (k == 0U || store->count == 0U) {
        return KIRA_VEC_OK;
    }

    double qnorm = kira_vec_l2_norm_d(query, store->dim);
    size_t found = 0U;

    for (size_t i = 0; i < store->count; i++) {
        float score = 0.0f;
        if (qnorm > 0.0 && kira_vec_isfinite_d(qnorm)) {
            const float *entry = store->data + i * store->dim;
            double vnorm = kira_vec_isfinite(store->norms[i])
                               ? (double)store->norms[i]
                               : kira_vec_l2_norm_d(entry, store->dim);
            if (vnorm > 0.0 && kira_vec_isfinite_d(vnorm)) {
                double inv_q = 1.0 / qnorm;
                double inv_v = 1.0 / vnorm;
                double sim = 0.0;
                for (size_t d = 0; d < store->dim; d++) {
                    sim += ((double)query[d] * inv_q) * ((double)entry[d] * inv_v);
                }
                if (kira_vec_isfinite_d(sim)) {
                    if (sim > 1.0) {
                        sim = 1.0;
                    } else if (sim < -1.0) {
                        sim = -1.0;
                    }
                    score = (float)sim;
                }
            }
        }

        if (score < min_score) {
            continue;
        }

        uint64_t cid = store->ids[i];
        if (found < k) {
            /* Insert into sorted position in out_hits[0 .. found] */
            size_t pos = found;
            while (pos > 0U && kira_vec_hit_better(score, cid, &out_hits[pos - 1U])) {
                out_hits[pos] = out_hits[pos - 1U];
                pos--;
            }
            out_hits[pos].id = cid;
            out_hits[pos].score = score;
            memcpy(out_hits[pos].label, store->labels[i], KIRA_VEC_MAX_LABEL);
            found++;
        } else if (kira_vec_hit_better(score, cid, &out_hits[k - 1U])) {
            size_t pos = k - 1U;
            while (pos > 0U && kira_vec_hit_better(score, cid, &out_hits[pos - 1U])) {
                out_hits[pos] = out_hits[pos - 1U];
                pos--;
            }
            out_hits[pos].id = cid;
            out_hits[pos].score = score;
            memcpy(out_hits[pos].label, store->labels[i], KIRA_VEC_MAX_LABEL);
        }
    }

    *out_count = found;
    return KIRA_VEC_OK;
}

int kira_vec_store_search_topk(const kira_vec_store_t *store,
                               const float *query,
                               size_t k,
                               kira_vec_hit_t *out_hits,
                               size_t *out_count) {
    return kira_vec_store_search_threshold(store, query, -2.0f, k, out_hits, out_count);
}
