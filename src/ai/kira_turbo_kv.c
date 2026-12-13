#include "kira_turbo_kv.h"

#include <math.h>
#include <string.h>

/* 8-level optimal Lloyd-Max centroids for N(0, 1) unit-variance Gaussian */
static const float KIRA_LM3_CENTROIDS[8] = {
    -2.1519f, -1.3439f, -0.7560f, -0.2451f,
     0.2451f,  0.7560f,  1.3439f,  2.1519f
};

/* Midpoint decision boundaries between adjacent centroids */
static const float KIRA_LM3_BOUNDS[7] = {
    -1.7479f, -1.0500f, -0.5006f, 0.0000f,
     0.5006f,  1.0500f,  1.7479f
};

static bool valid_dim(uint16_t dim) {
    return dim == 64u || dim == 128u;
}

static void apply_rademacher(float *v, uint16_t dim) {
    /* Deterministic orthogonal Rademacher diagonal D (±1) before/after FWHT
     * so structured or periodic KV vectors become isotropic N(0,1). */
    uint32_t s = 0x9E3779B9u ^ (uint32_t)dim;
    for (uint16_t i = 0u; i < dim; ++i) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        if ((s & 1u) != 0u) {
            v[i] = -v[i];
        }
    }
}

static void fwht_inplace(float *v, uint16_t dim) {
    for (uint16_t len = 1u; len < dim; len <<= 1u) {
        for (uint16_t i = 0u; i < dim; i = (uint16_t)(i + (len << 1u))) {
            for (uint16_t j = 0u; j < len; ++j) {
                float a = v[i + j];
                float b = v[i + j + len];
                v[i + j] = a + b;
                v[i + j + len] = a - b;
            }
        }
    }
    float inv_sqrt = 1.0f / sqrtf((float)dim);
    for (uint16_t i = 0u; i < dim; ++i) {
        v[i] *= inv_sqrt;
    }
}

static uint8_t encode_lm3(float x) {
    for (uint8_t i = 0u; i < 7u; ++i) {
        if (x < KIRA_LM3_BOUNDS[i]) {
            return i;
        }
    }
    return 7u;
}

static void pack_3bit(uint8_t *dst, uint16_t idx, uint8_t val) {
    uint32_t bit_pos = (uint32_t)idx * 3u;
    uint32_t byte_pos = bit_pos >> 3;
    uint32_t bit_off = bit_pos & 7u;
    uint16_t mask = (uint16_t)(val & 0x07u) << bit_off;
    dst[byte_pos] |= (uint8_t)(mask & 0xFFu);
    if (bit_off > 5u) {
        dst[byte_pos + 1u] |= (uint8_t)(mask >> 8);
    }
}

static uint8_t unpack_3bit(const uint8_t *src, uint16_t idx) {
    uint32_t bit_pos = (uint32_t)idx * 3u;
    uint32_t byte_pos = bit_pos >> 3;
    uint32_t bit_off = bit_pos & 7u;
    uint16_t v = (uint16_t)src[byte_pos];
    if (bit_off > 5u) {
        v |= (uint16_t)src[byte_pos + 1u] << 8;
    }
    return (uint8_t)((v >> bit_off) & 0x07u);
}

int kira_turbo_kv_quantize(const float *in, uint16_t dim, kira_turbo_kv_vec_t *out) {
    if (in == NULL || out == NULL || !valid_dim(dim)) {
        return -1;
    }
    float buf[KIRA_TURBO_KV_MAX_DIM];
    float norm_sq = 0.0f;
    for (uint16_t i = 0u; i < dim; ++i) {
        if (!isfinite(in[i])) {
            return -2;
        }
        buf[i] = in[i];
        norm_sq += in[i] * in[i];
    }
    memset(out, 0, sizeof(*out));
    out->dim = dim;
    out->vec_norm = sqrtf(norm_sq);
    if (out->vec_norm < 1e-12f) {
        return 0;
    }
    /* Normalize to unit sphere, rotate via orthogonal FWHT, then scale by sqrt(dim)
     * so each coordinate follows ~N(0, 1) for the fixed Lloyd-Max codebook. */
    float scale = sqrtf((float)dim) / out->vec_norm;
    for (uint16_t i = 0u; i < dim; ++i) {
        buf[i] *= scale;
    }
    apply_rademacher(buf, dim);
    fwht_inplace(buf, dim);

    float err_sq = 0.0f;
    for (uint16_t i = 0u; i < dim; ++i) {
        uint8_t c = encode_lm3(buf[i]);
        pack_3bit(out->codes_3bit, i, c);
        float err = buf[i] - KIRA_LM3_CENTROIDS[c];
        err_sq += err * err;
        if (err >= 0.0f) {
            out->qjl_signs[i >> 3] |= (uint8_t)(1u << (i & 7u));
        }
    }
    out->err_norm = sqrtf(err_sq / (float)dim);
    return 0;
}

int kira_turbo_kv_dequantize(const kira_turbo_kv_vec_t *in, float *out) {
    if (in == NULL || out == NULL || !valid_dim(in->dim)) {
        return -1;
    }
    if (in->vec_norm < 1e-12f) {
        memset(out, 0, (size_t)in->dim * sizeof(float));
        return 0;
    }
    float buf[KIRA_TURBO_KV_MAX_DIM];
    /* Combine 3-bit Lloyd-Max centroid + 1-bit QJL residual correction */
    float qjl_step = in->err_norm * 0.79788456f; /* sqrt(2/pi) optimal 1-bit scale */
    for (uint16_t i = 0u; i < in->dim; ++i) {
        uint8_t c = unpack_3bit(in->codes_3bit, i);
        float sign = ((in->qjl_signs[i >> 3] >> (i & 7u)) & 1u) ? 1.0f : -1.0f;
        buf[i] = KIRA_LM3_CENTROIDS[c] + sign * qjl_step;
    }
    /* FWHT is self-inverse (orthogonal) */
    fwht_inplace(buf, in->dim);
    apply_rademacher(buf, in->dim);
    float inv_scale = in->vec_norm / sqrtf((float)in->dim);
    for (uint16_t i = 0u; i < in->dim; ++i) {
        out[i] = buf[i] * inv_scale;
    }
    return 0;
}

float kira_turbo_kv_dot(const kira_turbo_kv_vec_t *kv, const float *query_raw) {
    if (kv == NULL || query_raw == NULL || !valid_dim(kv->dim)) {
        return 0.0f;
    }
    float recon[KIRA_TURBO_KV_MAX_DIM];
    if (kira_turbo_kv_dequantize(kv, recon) != 0) {
        return 0.0f;
    }
    float sum = 0.0f;
    for (uint16_t i = 0u; i < kv->dim; ++i) {
        sum += recon[i] * query_raw[i];
    }
    return sum;
}

int kira_turbo_kv_selftest(void) {
    float x[64];
    float y[64];
    for (uint16_t i = 0u; i < 64u; ++i) {
        x[i] = sinf((float)i * 0.37f) + 0.25f * cosf((float)i * 1.13f);
    }
    kira_turbo_kv_vec_t q;
    if (kira_turbo_kv_quantize(x, 64u, &q) != 0) {
        return -1;
    }
    if (kira_turbo_kv_dequantize(&q, y) != 0) {
        return -2;
    }
    float dot_xy = 0.0f, nx = 0.0f, ny = 0.0f;
    for (uint16_t i = 0u; i < 64u; ++i) {
        dot_xy += x[i] * y[i];
        nx += x[i] * x[i];
        ny += y[i] * y[i];
    }
    float cos_sim = dot_xy / (sqrtf(nx) * sqrtf(ny));
    if (!isfinite(cos_sim) || cos_sim < 0.97f) {
        return -3;
    }
    /* NaN guard must reject cleanly */
    x[5] = NAN;
    if (kira_turbo_kv_quantize(x, 64u, &q) != -2) {
        return -4;
    }
    return 0;
}
