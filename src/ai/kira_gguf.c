#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_gguf.h"
#include "kira_hugepage.h"
#include "kira_utf8.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* --------------------------------------------------------------------------
 * Internal endian-independent little-endian reader / writer helpers
 * -------------------------------------------------------------------------- */

typedef struct kira_gguf_reader {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} kira_gguf_reader_t;

typedef struct kira_gguf_writer {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
} kira_gguf_writer_t;

static int kira_gguf_rd_bytes(kira_gguf_reader_t *r, size_t n, const uint8_t **out) {
    if (!r || !out) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (r->pos > r->len || n > r->len - r->pos) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }
    *out = r->buf + r->pos;
    r->pos += n;
    return KIRA_GGUF_OK;
}

static int kira_gguf_rd_u8(kira_gguf_reader_t *r, uint8_t *out) {
    const uint8_t *p = NULL;
    int rc = kira_gguf_rd_bytes(r, 1, &p);
    if (rc != KIRA_GGUF_OK) return rc;
    *out = p[0];
    return KIRA_GGUF_OK;
}

static int kira_gguf_rd_u16(kira_gguf_reader_t *r, uint16_t *out) {
    const uint8_t *p = NULL;
    int rc = kira_gguf_rd_bytes(r, 2, &p);
    if (rc != KIRA_GGUF_OK) return rc;
    *out = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    return KIRA_GGUF_OK;
}

static int kira_gguf_rd_u32(kira_gguf_reader_t *r, uint32_t *out) {
    const uint8_t *p = NULL;
    int rc = kira_gguf_rd_bytes(r, 4, &p);
    if (rc != KIRA_GGUF_OK) return rc;
    *out = (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
    return KIRA_GGUF_OK;
}

static int kira_gguf_rd_u64(kira_gguf_reader_t *r, uint64_t *out) {
    const uint8_t *p = NULL;
    int rc = kira_gguf_rd_bytes(r, 8, &p);
    if (rc != KIRA_GGUF_OK) return rc;
    *out = (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
    return KIRA_GGUF_OK;
}

static int kira_gguf_rd_f32(kira_gguf_reader_t *r, float *out) {
    uint32_t bits = 0;
    int rc = kira_gguf_rd_u32(r, &bits);
    if (rc != KIRA_GGUF_OK) return rc;
    memcpy(out, &bits, sizeof(float));
    return KIRA_GGUF_OK;
}

static int kira_gguf_rd_f64(kira_gguf_reader_t *r, double *out) {
    uint64_t bits = 0;
    int rc = kira_gguf_rd_u64(r, &bits);
    if (rc != KIRA_GGUF_OK) return rc;
    memcpy(out, &bits, sizeof(double));
    return KIRA_GGUF_OK;
}

static int kira_gguf_wr_bytes(kira_gguf_writer_t *w, const void *src, size_t n) {
    if (!w || (n > 0U && !src)) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (w->pos > w->cap || n > w->cap - w->pos) {
        return KIRA_GGUF_ERR_BUFFER_TOO_SMALL;
    }
    if (n > 0U) {
        memcpy(w->buf + w->pos, src, n);
        w->pos += n;
    }
    return KIRA_GGUF_OK;
}

static int kira_gguf_wr_zeros(kira_gguf_writer_t *w, size_t n) {
    if (!w) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (w->pos > w->cap || n > w->cap - w->pos) {
        return KIRA_GGUF_ERR_BUFFER_TOO_SMALL;
    }
    if (n > 0U) {
        memset(w->buf + w->pos, 0, n);
        w->pos += n;
    }
    return KIRA_GGUF_OK;
}

static int kira_gguf_wr_u8(kira_gguf_writer_t *w, uint8_t v) {
    return kira_gguf_wr_bytes(w, &v, 1);
}

static int kira_gguf_wr_u16(kira_gguf_writer_t *w, uint16_t v) {
    uint8_t b[2];
    b[0] = (uint8_t)(v & 0xFFU);
    b[1] = (uint8_t)((v >> 8) & 0xFFU);
    return kira_gguf_wr_bytes(w, b, 2);
}

static int kira_gguf_wr_u32(kira_gguf_writer_t *w, uint32_t v) {
    uint8_t b[4];
    b[0] = (uint8_t)(v & 0xFFU);
    b[1] = (uint8_t)((v >> 8) & 0xFFU);
    b[2] = (uint8_t)((v >> 16) & 0xFFU);
    b[3] = (uint8_t)((v >> 24) & 0xFFU);
    return kira_gguf_wr_bytes(w, b, 4);
}

static int kira_gguf_wr_u64(kira_gguf_writer_t *w, uint64_t v) {
    uint8_t b[8];
    b[0] = (uint8_t)(v & 0xFFU);
    b[1] = (uint8_t)((v >> 8) & 0xFFU);
    b[2] = (uint8_t)((v >> 16) & 0xFFU);
    b[3] = (uint8_t)((v >> 24) & 0xFFU);
    b[4] = (uint8_t)((v >> 32) & 0xFFU);
    b[5] = (uint8_t)((v >> 40) & 0xFFU);
    b[6] = (uint8_t)((v >> 48) & 0xFFU);
    b[7] = (uint8_t)((v >> 56) & 0xFFU);
    return kira_gguf_wr_bytes(w, b, 8);
}

static int kira_gguf_wr_f32(kira_gguf_writer_t *w, float v) {
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return kira_gguf_wr_u32(w, bits);
}

static int kira_gguf_wr_f64(kira_gguf_writer_t *w, double v) {
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return kira_gguf_wr_u64(w, bits);
}

/* --------------------------------------------------------------------------
 * Internal string, validation, and size helpers
 * -------------------------------------------------------------------------- */

static int kira_gguf_str_copy(kira_gguf_str_t *dst, const char *src, size_t len) {
    if (!dst) {
        return KIRA_GGUF_ERR_ARGS;
    }
    dst->data = NULL;
    dst->len = 0U;
    if (len > 0U && !src) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (len > KIRA_GGUF_MAX_STRING_LEN || len > SIZE_MAX - 1U) {
        return KIRA_GGUF_ERR_LIMIT;
    }
    char *copy = (char *)malloc(len + 1U);
    if (!copy) {
        return KIRA_GGUF_ERR_NOMEM;
    }
    if (len > 0U) {
        memcpy(copy, src, len);
    }
    copy[len] = '\0';
    dst->data = copy;
    dst->len = len;
    return KIRA_GGUF_OK;
}

static void kira_gguf_str_free(kira_gguf_str_t *s) {
    if (s) {
        free(s->data);
        s->data = NULL;
        s->len = 0;
    }
}

static int kira_gguf_rd_str(kira_gguf_reader_t *r, kira_gguf_str_t *out) {
    uint64_t slen = 0;
    int rc = kira_gguf_rd_u64(r, &slen);
    if (rc != KIRA_GGUF_OK) return rc;
    if (slen > (uint64_t)KIRA_GGUF_MAX_STRING_LEN || slen > (uint64_t)(SIZE_MAX - 1U)) {
        return KIRA_GGUF_ERR_LIMIT;
    }
    const uint8_t *p = NULL;
    rc = kira_gguf_rd_bytes(r, (size_t)slen, &p);
    if (rc != KIRA_GGUF_OK) return rc;
    return kira_gguf_str_copy(out, (const char *)p, (size_t)slen);
}

static int kira_gguf_wr_str(kira_gguf_writer_t *w, const kira_gguf_str_t *s) {
    if (!s) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (s->len > KIRA_GGUF_MAX_STRING_LEN) {
        return KIRA_GGUF_ERR_LIMIT;
    }
    int rc = kira_gguf_wr_u64(w, (uint64_t)s->len);
    if (rc != KIRA_GGUF_OK) return rc;
    if (s->len > 0U) {
        if (!s->data) {
            return KIRA_GGUF_ERR_ARGS;
        }
        return kira_gguf_wr_bytes(w, s->data, s->len);
    }
    return KIRA_GGUF_OK;
}

static bool kira_gguf_is_valid_val_type(uint32_t t) {
    return t <= (uint32_t)KIRA_GGUF_TYPE_FLOAT64;
}

static bool kira_gguf_is_valid_ggml_type(uint32_t t) {
    switch (t) {
        case KIRA_GGUF_GGML_TYPE_F32:
        case KIRA_GGUF_GGML_TYPE_F16:
        case KIRA_GGUF_GGML_TYPE_Q4_0:
        case KIRA_GGUF_GGML_TYPE_Q4_1:
        case KIRA_GGUF_GGML_TYPE_Q5_0:
        case KIRA_GGUF_GGML_TYPE_Q5_1:
        case KIRA_GGUF_GGML_TYPE_Q8_0:
        case KIRA_GGUF_GGML_TYPE_Q8_1:
        case KIRA_GGUF_GGML_TYPE_Q2_K:
        case KIRA_GGUF_GGML_TYPE_Q3_K:
        case KIRA_GGUF_GGML_TYPE_Q4_K:
        case KIRA_GGUF_GGML_TYPE_Q5_K:
        case KIRA_GGUF_GGML_TYPE_Q6_K:
        case KIRA_GGUF_GGML_TYPE_Q8_K:
        case KIRA_GGUF_GGML_TYPE_IQ2_XXS:
        case KIRA_GGUF_GGML_TYPE_IQ2_XS:
        case KIRA_GGUF_GGML_TYPE_IQ3_XXS:
        case KIRA_GGUF_GGML_TYPE_IQ1_S:
        case KIRA_GGUF_GGML_TYPE_IQ4_NL:
        case KIRA_GGUF_GGML_TYPE_IQ3_S:
        case KIRA_GGUF_GGML_TYPE_IQ2_S:
        case KIRA_GGUF_GGML_TYPE_IQ4_XS:
        case KIRA_GGUF_GGML_TYPE_I8:
        case KIRA_GGUF_GGML_TYPE_I16:
        case KIRA_GGUF_GGML_TYPE_I32:
        case KIRA_GGUF_GGML_TYPE_I64:
        case KIRA_GGUF_GGML_TYPE_F64:
        case KIRA_GGUF_GGML_TYPE_IQ1_M:
        case KIRA_GGUF_GGML_TYPE_BF16:
        case KIRA_GGUF_GGML_TYPE_I2_S:
        case KIRA_GGUF_GGML_TYPE_MXFP4:
            return true;
        default:
            return false;
    }
}

static bool kira_gguf_ggml_block_layout(kira_gguf_ggml_type_t t,
                                        uint64_t *out_block_elems,
                                        uint64_t *out_block_bytes) {
    if (!out_block_elems || !out_block_bytes) {
        return false;
    }
    switch (t) {
        case KIRA_GGUF_GGML_TYPE_F64:
        case KIRA_GGUF_GGML_TYPE_I64:
            *out_block_elems = 1ULL;   *out_block_bytes = 8ULL;   return true;
        case KIRA_GGUF_GGML_TYPE_F32:
        case KIRA_GGUF_GGML_TYPE_I32:
            *out_block_elems = 1ULL;   *out_block_bytes = 4ULL;   return true;
        case KIRA_GGUF_GGML_TYPE_F16:
        case KIRA_GGUF_GGML_TYPE_BF16:
        case KIRA_GGUF_GGML_TYPE_I16:
            *out_block_elems = 1ULL;   *out_block_bytes = 2ULL;   return true;
        case KIRA_GGUF_GGML_TYPE_I8:
            *out_block_elems = 1ULL;   *out_block_bytes = 1ULL;   return true;
        case KIRA_GGUF_GGML_TYPE_Q4_0:
            *out_block_elems = 32ULL;  *out_block_bytes = 18ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q4_1:
            *out_block_elems = 32ULL;  *out_block_bytes = 20ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q5_0:
            *out_block_elems = 32ULL;  *out_block_bytes = 22ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q5_1:
            *out_block_elems = 32ULL;  *out_block_bytes = 24ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q8_0:
            *out_block_elems = 32ULL;  *out_block_bytes = 34ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q8_1:
            *out_block_elems = 32ULL;  *out_block_bytes = 36ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q2_K:
            *out_block_elems = 256ULL; *out_block_bytes = 84ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_Q3_K:
            *out_block_elems = 256ULL; *out_block_bytes = 110ULL; return true;
        case KIRA_GGUF_GGML_TYPE_Q4_K:
            *out_block_elems = 256ULL; *out_block_bytes = 144ULL; return true;
        case KIRA_GGUF_GGML_TYPE_Q5_K:
            *out_block_elems = 256ULL; *out_block_bytes = 176ULL; return true;
        case KIRA_GGUF_GGML_TYPE_Q6_K:
            *out_block_elems = 256ULL; *out_block_bytes = 210ULL; return true;
        case KIRA_GGUF_GGML_TYPE_Q8_K:
            *out_block_elems = 256ULL; *out_block_bytes = 292ULL; return true;
        case KIRA_GGUF_GGML_TYPE_IQ2_XXS:
            *out_block_elems = 256ULL; *out_block_bytes = 66ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_IQ2_XS:
            *out_block_elems = 256ULL; *out_block_bytes = 74ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_IQ3_XXS:
            *out_block_elems = 256ULL; *out_block_bytes = 98ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_IQ1_S:
            *out_block_elems = 256ULL; *out_block_bytes = 50ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_IQ4_NL:
            *out_block_elems = 32ULL;  *out_block_bytes = 18ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_IQ3_S:
            *out_block_elems = 256ULL; *out_block_bytes = 110ULL; return true;
        case KIRA_GGUF_GGML_TYPE_IQ2_S:
            *out_block_elems = 256ULL; *out_block_bytes = 82ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_IQ4_XS:
            *out_block_elems = 256ULL; *out_block_bytes = 136ULL; return true;
        case KIRA_GGUF_GGML_TYPE_IQ1_M:
            *out_block_elems = 256ULL; *out_block_bytes = 56ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_I2_S:
            *out_block_elems = 128ULL; *out_block_bytes = 32ULL;  return true;
        case KIRA_GGUF_GGML_TYPE_MXFP4:
            *out_block_elems = KIRA_GGUF_MXFP4_BLOCK_ELEMS;
            *out_block_bytes = KIRA_GGUF_MXFP4_BLOCK_BYTES;
            return true;
        default:
            return false;
    }
}

static bool kira_gguf_mul_u64_checked(uint64_t a, uint64_t b, uint64_t *out);

static int kira_gguf_checked_ggml_bytes(const uint64_t *dims,
                                        uint32_t n_dims,
                                        kira_gguf_ggml_type_t type,
                                        uint64_t *out_bytes) {
    if (out_bytes) {
        *out_bytes = 0ULL;
    }
    if (!dims || !out_bytes) {
        return KIRA_GGUF_ERR_ARGS;
    }
    uint64_t block_elems = 0ULL;
    uint64_t block_bytes = 0ULL;
    if (!kira_gguf_ggml_block_layout(type, &block_elems, &block_bytes)) {
        return KIRA_GGUF_ERR_TYPE;
    }
    uint64_t elem_count = 0ULL;
    int rc = kira_gguf_checked_tensor_bytes(dims, n_dims, 1U, &elem_count);
    if (rc != KIRA_GGUF_OK) {
        return rc;
    }
    uint64_t blocks = ((elem_count - 1ULL) / block_elems) + 1ULL;
    uint64_t total_bytes = 0ULL;
    if (!kira_gguf_mul_u64_checked(blocks, block_bytes, &total_bytes)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }
    *out_bytes = total_bytes;
    return KIRA_GGUF_OK;
}

static size_t kira_gguf_prim_wire_size(kira_gguf_val_type_t t) {
    switch (t) {
        case KIRA_GGUF_TYPE_UINT8:
        case KIRA_GGUF_TYPE_INT8:
        case KIRA_GGUF_TYPE_BOOL:
            return 1U;
        case KIRA_GGUF_TYPE_UINT16:
        case KIRA_GGUF_TYPE_INT16:
            return 2U;
        case KIRA_GGUF_TYPE_UINT32:
        case KIRA_GGUF_TYPE_INT32:
        case KIRA_GGUF_TYPE_FLOAT32:
            return 4U;
        case KIRA_GGUF_TYPE_UINT64:
        case KIRA_GGUF_TYPE_INT64:
        case KIRA_GGUF_TYPE_FLOAT64:
            return 8U;
        default:
            return 0U;
    }
}

static bool kira_gguf_add_u64_checked(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > UINT64_MAX - a) {
        return false;
    }
    *out = a + b;
    return true;
}

static bool kira_gguf_mul_u64_checked(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0 && b > UINT64_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

static bool kira_gguf_is_power_of_two(uint32_t x) {
    return x != 0U && (x & (x - 1U)) == 0U;
}

static void kira_gguf_kv_free(kira_gguf_kv_t *kv) {
    if (!kv) return;
    kira_gguf_str_free(&kv->key);
    if (kv->type == KIRA_GGUF_TYPE_STRING) {
        kira_gguf_str_free(&kv->val.str);
    } else if (kv->type == KIRA_GGUF_TYPE_ARRAY) {
        if (kv->val.arr.elem_type == KIRA_GGUF_TYPE_STRING && kv->val.arr.data.str) {
            for (size_t i = 0; i < kv->val.arr.len; i++) {
                kira_gguf_str_free(&kv->val.arr.data.str[i]);
            }
        }
        free(kv->val.arr.data.raw);
        kv->val.arr.data.raw = NULL;
        kv->val.arr.len = 0;
    }
}

static int kira_gguf_calc_header_bytes(const kira_gguf_file_t *gguf, uint64_t *out_bytes) {
    if (!gguf || !out_bytes) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if ((gguf->kv_count > 0U && !gguf->kvs) ||
        (gguf->tensor_count > 0U && !gguf->tensors)) {
        return KIRA_GGUF_ERR_ARGS;
    }
    /* Header: magic (4) + version (4) + tensor_count (8) + kv_count (8) = 24 */
    uint64_t total = 24U;

    for (size_t i = 0; i < gguf->kv_count; i++) {
        const kira_gguf_kv_t *kv = &gguf->kvs[i];
        /* key: u64 len + bytes, plus u32 type */
        if (!kira_gguf_add_u64_checked(total, 8U, &total) ||
            !kira_gguf_add_u64_checked(total, (uint64_t)kv->key.len, &total) ||
            !kira_gguf_add_u64_checked(total, 4U, &total)) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        if (kv->type == KIRA_GGUF_TYPE_STRING) {
            if (!kira_gguf_add_u64_checked(total, 8U, &total) ||
                !kira_gguf_add_u64_checked(total, (uint64_t)kv->val.str.len, &total)) {
                return KIRA_GGUF_ERR_OVERFLOW;
            }
        } else if (kv->type == KIRA_GGUF_TYPE_ARRAY) {
            const kira_gguf_array_t *arr = &kv->val.arr;
            /* elem_type (4) + array len (8) */
            if (!kira_gguf_add_u64_checked(total, 12U, &total)) {
                return KIRA_GGUF_ERR_OVERFLOW;
            }
            if (arr->elem_type == KIRA_GGUF_TYPE_STRING) {
                if (arr->len > 0U && !arr->data.str) {
                    return KIRA_GGUF_ERR_ARGS;
                }
                for (size_t j = 0; j < arr->len; j++) {
                    if (!kira_gguf_add_u64_checked(total, 8U, &total) ||
                        !kira_gguf_add_u64_checked(total, (uint64_t)arr->data.str[j].len, &total)) {
                        return KIRA_GGUF_ERR_OVERFLOW;
                    }
                }
            } else {
                size_t esz = kira_gguf_prim_wire_size(arr->elem_type);
                if (esz == 0U) {
                    return KIRA_GGUF_ERR_TYPE;
                }
                uint64_t payload = 0;
                if (!kira_gguf_mul_u64_checked((uint64_t)arr->len, (uint64_t)esz, &payload) ||
                    !kira_gguf_add_u64_checked(total, payload, &total)) {
                    return KIRA_GGUF_ERR_OVERFLOW;
                }
            }
        } else {
            size_t psz = kira_gguf_prim_wire_size(kv->type);
            if (psz == 0U) {
                return KIRA_GGUF_ERR_TYPE;
            }
            if (!kira_gguf_add_u64_checked(total, (uint64_t)psz, &total)) {
                return KIRA_GGUF_ERR_OVERFLOW;
            }
        }
    }

    for (size_t i = 0; i < gguf->tensor_count; i++) {
        const kira_gguf_tensor_info_t *t = &gguf->tensors[i];
        if (t->n_dims == 0U || t->n_dims > KIRA_GGUF_MAX_DIMS) {
            return KIRA_GGUF_ERR_DIMS;
        }
        /* name: u64 len + bytes; n_dims (4); dims (n_dims * 8); type (4); offset (8) */
        uint64_t fixed = 8U + 4U + ((uint64_t)t->n_dims * 8U) + 4U + 8U;
        if (!kira_gguf_add_u64_checked(total, (uint64_t)t->name.len, &total) ||
            !kira_gguf_add_u64_checked(total, fixed, &total)) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
    }

    *out_bytes = total;
    return KIRA_GGUF_OK;
}

static uint64_t kira_gguf_align_up(uint64_t offset, uint32_t alignment) {
    if (alignment <= 1U) {
        return offset;
    }
    uint64_t rem = offset % (uint64_t)alignment;
    if (rem == 0U) {
        return offset;
    }
    uint64_t pad = (uint64_t)alignment - rem;
    if (pad > UINT64_MAX - offset) {
        return 0U;
    }
    return offset + pad;
}

/* --------------------------------------------------------------------------
 * Public lifecycle & lookup functions
 * -------------------------------------------------------------------------- */

int kira_gguf_init(kira_gguf_file_t *gguf, uint32_t version) {
    if (!gguf) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (version != KIRA_GGUF_VERSION_V2 && version != KIRA_GGUF_VERSION_V3) {
        return KIRA_GGUF_ERR_VERSION;
    }
    memset(gguf, 0, sizeof(*gguf));
    gguf->version = version;
    gguf->alignment = KIRA_GGUF_DEFAULT_ALIGNMENT;
    return KIRA_GGUF_OK;
}

void kira_gguf_free(kira_gguf_file_t *gguf) {
    if (!gguf) {
        return;
    }
    if (gguf->kvs) {
        for (size_t i = 0; i < gguf->kv_count; i++) {
            kira_gguf_kv_free(&gguf->kvs[i]);
        }
        free(gguf->kvs);
    }
    if (gguf->tensors) {
        for (size_t i = 0; i < gguf->tensor_count; i++) {
            kira_gguf_str_free(&gguf->tensors[i].name);
        }
        free(gguf->tensors);
    }
    memset(gguf, 0, sizeof(*gguf));
}

const kira_gguf_kv_t *kira_gguf_find_kv(const kira_gguf_file_t *gguf, const char *key) {
    if (!gguf || !key || (gguf->kv_count > 0U && !gguf->kvs)) {
        return NULL;
    }
    size_t klen = strlen(key);
    for (size_t i = 0; i < gguf->kv_count; i++) {
        if (gguf->kvs[i].key.len == klen &&
            (klen == 0U ||
             (gguf->kvs[i].key.data != NULL &&
              memcmp(gguf->kvs[i].key.data, key, klen) == 0))) {
            return &gguf->kvs[i];
        }
    }
    return NULL;
}

const kira_gguf_tensor_info_t *kira_gguf_find_tensor(const kira_gguf_file_t *gguf,
                                                     const char *name) {
    if (!gguf || !name || (gguf->tensor_count > 0U && !gguf->tensors)) {
        return NULL;
    }
    size_t nlen = strlen(name);
    for (size_t i = 0; i < gguf->tensor_count; i++) {
        if (gguf->tensors[i].name.len == nlen &&
            (nlen == 0U ||
             (gguf->tensors[i].name.data != NULL &&
              memcmp(gguf->tensors[i].name.data, name, nlen) == 0))) {
            return &gguf->tensors[i];
        }
    }
    return NULL;
}

uint32_t kira_gguf_get_alignment(const kira_gguf_file_t *gguf) {
    if (!gguf) {
        return KIRA_GGUF_DEFAULT_ALIGNMENT;
    }
    const kira_gguf_kv_t *kv = kira_gguf_find_kv(gguf, "general.alignment");
    if (kv) {
        if (kv->type == KIRA_GGUF_TYPE_UINT32 &&
            kv->val.u32 <= KIRA_GGUF_MAX_ALIGNMENT &&
            kira_gguf_is_power_of_two(kv->val.u32)) {
            return kv->val.u32;
        }
        if (kv->type == KIRA_GGUF_TYPE_UINT64 &&
            kv->val.u64 > 0U && kv->val.u64 <= KIRA_GGUF_MAX_ALIGNMENT &&
            kira_gguf_is_power_of_two((uint32_t)kv->val.u64)) {
            return (uint32_t)kv->val.u64;
        }
    }
    if (gguf->alignment <= KIRA_GGUF_MAX_ALIGNMENT &&
        kira_gguf_is_power_of_two(gguf->alignment)) {
        return gguf->alignment;
    }
    return KIRA_GGUF_DEFAULT_ALIGNMENT;
}

uint64_t kira_gguf_calc_data_offset(const kira_gguf_file_t *gguf) {
    if (!gguf) {
        return 0U;
    }
    uint64_t hdr_bytes = 0;
    if (kira_gguf_calc_header_bytes(gguf, &hdr_bytes) != KIRA_GGUF_OK) {
        return 0U;
    }
    uint32_t align = kira_gguf_get_alignment(gguf);
    return kira_gguf_align_up(hdr_bytes, align);
}

/* --------------------------------------------------------------------------
 * Parser implementation
 * -------------------------------------------------------------------------- */

static int kira_gguf_parse_array(kira_gguf_reader_t *r, kira_gguf_array_t *arr) {
    uint32_t elem_type_raw = 0;
    uint64_t len = 0;
    int rc = kira_gguf_rd_u32(r, &elem_type_raw);
    if (rc != KIRA_GGUF_OK) return rc;
    if (!kira_gguf_is_valid_val_type(elem_type_raw) ||
        elem_type_raw == (uint32_t)KIRA_GGUF_TYPE_ARRAY) {
        return KIRA_GGUF_ERR_TYPE;
    }
    rc = kira_gguf_rd_u64(r, &len);
    if (rc != KIRA_GGUF_OK) return rc;
    if (len > (uint64_t)KIRA_GGUF_MAX_ARRAY_LEN || len > (uint64_t)SIZE_MAX) {
        return KIRA_GGUF_ERR_LIMIT;
    }

    arr->elem_type = (kira_gguf_val_type_t)elem_type_raw;
    arr->len = 0U;
    arr->data.raw = NULL;

    if (len == 0U) {
        return KIRA_GGUF_OK;
    }

    size_t rem = r->len - r->pos;

    if (arr->elem_type == KIRA_GGUF_TYPE_STRING) {
        /* Each string needs at least 8 bytes for its length prefix */
        if (len > (uint64_t)(rem / 8U)) {
            return KIRA_GGUF_ERR_TRUNCATED;
        }
        if ((size_t)len > SIZE_MAX / sizeof(kira_gguf_str_t)) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        arr->data.str = (kira_gguf_str_t *)calloc((size_t)len, sizeof(kira_gguf_str_t));
        if (!arr->data.str) {
            return KIRA_GGUF_ERR_NOMEM;
        }
        arr->len = (size_t)len;
        for (size_t i = 0; i < (size_t)len; i++) {
            rc = kira_gguf_rd_str(r, &arr->data.str[i]);
            if (rc != KIRA_GGUF_OK) {
                return rc;
            }
        }
        return KIRA_GGUF_OK;
    }

    size_t wire_sz = kira_gguf_prim_wire_size(arr->elem_type);
    if (wire_sz == 0U) {
        return KIRA_GGUF_ERR_TYPE;
    }
    if (len > (uint64_t)(rem / wire_sz)) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }
    size_t host_sz = (arr->elem_type == KIRA_GGUF_TYPE_BOOL) ? sizeof(bool) : wire_sz;
    if ((size_t)len > SIZE_MAX / host_sz) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    switch (arr->elem_type) {
        case KIRA_GGUF_TYPE_UINT8:
            arr->data.u8 = (uint8_t *)malloc((size_t)len * sizeof(uint8_t));
            if (!arr->data.u8) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                rc = kira_gguf_rd_u8(r, &arr->data.u8[i]);
                if (rc != KIRA_GGUF_OK) return rc;
            }
            break;
        case KIRA_GGUF_TYPE_INT8:
            arr->data.i8 = (int8_t *)malloc((size_t)len * sizeof(int8_t));
            if (!arr->data.i8) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                uint8_t v = 0;
                rc = kira_gguf_rd_u8(r, &v);
                if (rc != KIRA_GGUF_OK) return rc;
                arr->data.i8[i] = (int8_t)v;
            }
            break;
        case KIRA_GGUF_TYPE_UINT16:
            arr->data.u16 = (uint16_t *)malloc((size_t)len * sizeof(uint16_t));
            if (!arr->data.u16) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                rc = kira_gguf_rd_u16(r, &arr->data.u16[i]);
                if (rc != KIRA_GGUF_OK) return rc;
            }
            break;
        case KIRA_GGUF_TYPE_INT16:
            arr->data.i16 = (int16_t *)malloc((size_t)len * sizeof(int16_t));
            if (!arr->data.i16) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                uint16_t v = 0;
                rc = kira_gguf_rd_u16(r, &v);
                if (rc != KIRA_GGUF_OK) return rc;
                arr->data.i16[i] = (int16_t)v;
            }
            break;
        case KIRA_GGUF_TYPE_UINT32:
            arr->data.u32 = (uint32_t *)malloc((size_t)len * sizeof(uint32_t));
            if (!arr->data.u32) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                rc = kira_gguf_rd_u32(r, &arr->data.u32[i]);
                if (rc != KIRA_GGUF_OK) return rc;
            }
            break;
        case KIRA_GGUF_TYPE_INT32:
            arr->data.i32 = (int32_t *)malloc((size_t)len * sizeof(int32_t));
            if (!arr->data.i32) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                uint32_t v = 0;
                rc = kira_gguf_rd_u32(r, &v);
                if (rc != KIRA_GGUF_OK) return rc;
                arr->data.i32[i] = (int32_t)v;
            }
            break;
        case KIRA_GGUF_TYPE_FLOAT32:
            arr->data.f32 = (float *)malloc((size_t)len * sizeof(float));
            if (!arr->data.f32) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                rc = kira_gguf_rd_f32(r, &arr->data.f32[i]);
                if (rc != KIRA_GGUF_OK) return rc;
            }
            break;
        case KIRA_GGUF_TYPE_BOOL:
            arr->data.b = (bool *)malloc((size_t)len * sizeof(bool));
            if (!arr->data.b) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                uint8_t v = 0;
                rc = kira_gguf_rd_u8(r, &v);
                if (rc != KIRA_GGUF_OK) return rc;
                if (v > 1U) return KIRA_GGUF_ERR_BOOL;
                arr->data.b[i] = (v != 0U);
            }
            break;
        case KIRA_GGUF_TYPE_UINT64:
            arr->data.u64 = (uint64_t *)malloc((size_t)len * sizeof(uint64_t));
            if (!arr->data.u64) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                rc = kira_gguf_rd_u64(r, &arr->data.u64[i]);
                if (rc != KIRA_GGUF_OK) return rc;
            }
            break;
        case KIRA_GGUF_TYPE_INT64:
            arr->data.i64 = (int64_t *)malloc((size_t)len * sizeof(int64_t));
            if (!arr->data.i64) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                uint64_t v = 0;
                rc = kira_gguf_rd_u64(r, &v);
                if (rc != KIRA_GGUF_OK) return rc;
                arr->data.i64[i] = (int64_t)v;
            }
            break;
        case KIRA_GGUF_TYPE_FLOAT64:
            arr->data.f64 = (double *)malloc((size_t)len * sizeof(double));
            if (!arr->data.f64) return KIRA_GGUF_ERR_NOMEM;
            arr->len = (size_t)len;
            for (size_t i = 0; i < (size_t)len; i++) {
                rc = kira_gguf_rd_f64(r, &arr->data.f64[i]);
                if (rc != KIRA_GGUF_OK) return rc;
            }
            break;
        default:
            return KIRA_GGUF_ERR_TYPE;
    }

    return KIRA_GGUF_OK;
}

static int kira_gguf_parse_kv(kira_gguf_reader_t *r, kira_gguf_kv_t *kv) {
    memset(kv, 0, sizeof(*kv));
    int rc = kira_gguf_rd_str(r, &kv->key);
    if (rc != KIRA_GGUF_OK) return rc;
    if (kv->key.len > 0U && memchr(kv->key.data, '\0', kv->key.len) != NULL) {
        return KIRA_GGUF_ERR_ARGS;
    }

    uint32_t type_raw = 0;
    rc = kira_gguf_rd_u32(r, &type_raw);
    if (rc != KIRA_GGUF_OK) return rc;
    if (!kira_gguf_is_valid_val_type(type_raw)) {
        return KIRA_GGUF_ERR_TYPE;
    }
    kv->type = (kira_gguf_val_type_t)type_raw;

    switch (kv->type) {
        case KIRA_GGUF_TYPE_UINT8:
            return kira_gguf_rd_u8(r, &kv->val.u8);
        case KIRA_GGUF_TYPE_INT8: {
            uint8_t v = 0;
            rc = kira_gguf_rd_u8(r, &v);
            if (rc == KIRA_GGUF_OK) kv->val.i8 = (int8_t)v;
            return rc;
        }
        case KIRA_GGUF_TYPE_UINT16:
            return kira_gguf_rd_u16(r, &kv->val.u16);
        case KIRA_GGUF_TYPE_INT16: {
            uint16_t v = 0;
            rc = kira_gguf_rd_u16(r, &v);
            if (rc == KIRA_GGUF_OK) kv->val.i16 = (int16_t)v;
            return rc;
        }
        case KIRA_GGUF_TYPE_UINT32:
            return kira_gguf_rd_u32(r, &kv->val.u32);
        case KIRA_GGUF_TYPE_INT32: {
            uint32_t v = 0;
            rc = kira_gguf_rd_u32(r, &v);
            if (rc == KIRA_GGUF_OK) kv->val.i32 = (int32_t)v;
            return rc;
        }
        case KIRA_GGUF_TYPE_FLOAT32:
            return kira_gguf_rd_f32(r, &kv->val.f32);
        case KIRA_GGUF_TYPE_BOOL: {
            uint8_t v = 0;
            rc = kira_gguf_rd_u8(r, &v);
            if (rc != KIRA_GGUF_OK) return rc;
            if (v > 1U) return KIRA_GGUF_ERR_BOOL;
            kv->val.b = (v != 0U);
            return KIRA_GGUF_OK;
        }
        case KIRA_GGUF_TYPE_STRING:
            return kira_gguf_rd_str(r, &kv->val.str);
        case KIRA_GGUF_TYPE_ARRAY:
            return kira_gguf_parse_array(r, &kv->val.arr);
        case KIRA_GGUF_TYPE_UINT64:
            return kira_gguf_rd_u64(r, &kv->val.u64);
        case KIRA_GGUF_TYPE_INT64: {
            uint64_t v = 0;
            rc = kira_gguf_rd_u64(r, &v);
            if (rc == KIRA_GGUF_OK) kv->val.i64 = (int64_t)v;
            return rc;
        }
        case KIRA_GGUF_TYPE_FLOAT64:
            return kira_gguf_rd_f64(r, &kv->val.f64);
        default:
            return KIRA_GGUF_ERR_TYPE;
    }
}

static int kira_gguf_parse_tensor(kira_gguf_reader_t *r, kira_gguf_tensor_info_t *t) {
    memset(t, 0, sizeof(*t));
    int rc = kira_gguf_rd_str(r, &t->name);
    if (rc != KIRA_GGUF_OK) return rc;
    if (t->name.len > 0U && memchr(t->name.data, '\0', t->name.len) != NULL) {
        return KIRA_GGUF_ERR_ARGS;
    }

    rc = kira_gguf_rd_u32(r, &t->n_dims);
    if (rc != KIRA_GGUF_OK) return rc;
    if (t->n_dims == 0U || t->n_dims > KIRA_GGUF_MAX_DIMS) {
        return KIRA_GGUF_ERR_DIMS;
    }

    for (uint32_t d = 0; d < t->n_dims; d++) {
        rc = kira_gguf_rd_u64(r, &t->dims[d]);
        if (rc != KIRA_GGUF_OK) return rc;
    }
    uint64_t elem_count = 0ULL;
    rc = kira_gguf_checked_tensor_bytes(t->dims, t->n_dims, 1U, &elem_count);
    if (rc != KIRA_GGUF_OK) return rc;

    uint32_t gtype = 0;
    rc = kira_gguf_rd_u32(r, &gtype);
    if (rc != KIRA_GGUF_OK) return rc;
    if (!kira_gguf_is_valid_ggml_type(gtype)) {
        return KIRA_GGUF_ERR_TYPE;
    }
    t->type = (kira_gguf_ggml_type_t)gtype;

    uint64_t tensor_bytes = 0ULL;
    rc = kira_gguf_checked_ggml_bytes(t->dims, t->n_dims, t->type, &tensor_bytes);
    if (rc != KIRA_GGUF_OK) return rc;

    rc = kira_gguf_rd_u64(r, &t->offset);
    if (rc != KIRA_GGUF_OK) return rc;

    return KIRA_GGUF_OK;
}

int kira_gguf_parse(const uint8_t *buf, size_t buf_len, kira_gguf_file_t *out) {
    if (!buf || !out) {
        return KIRA_GGUF_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    kira_gguf_reader_t r = { buf, buf_len, 0U };

    uint32_t magic = 0;
    uint32_t version = 0;
    uint64_t tensor_count = 0;
    uint64_t kv_count = 0;

    int rc = kira_gguf_rd_u32(&r, &magic);
    if (rc != KIRA_GGUF_OK) return rc;
    if (magic != KIRA_GGUF_MAGIC) {
        return KIRA_GGUF_ERR_MAGIC;
    }

    rc = kira_gguf_rd_u32(&r, &version);
    if (rc != KIRA_GGUF_OK) return rc;
    if (version != KIRA_GGUF_VERSION_V2 && version != KIRA_GGUF_VERSION_V3) {
        return KIRA_GGUF_ERR_VERSION;
    }

    rc = kira_gguf_rd_u64(&r, &tensor_count);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_rd_u64(&r, &kv_count);
    if (rc != KIRA_GGUF_OK) return rc;

    rc = kira_gguf_validate_header_bounds(version, tensor_count, kv_count, (uint64_t)buf_len);
    if (rc != KIRA_GGUF_OK) {
        return rc;
    }

    /* Minimum wire footprint: 13B per KV + 32B per tensor must fit in remaining buffer */
    uint64_t min_kv_bytes = 0ULL;
    uint64_t min_tensor_bytes = 0ULL;
    uint64_t min_total_bytes = 0ULL;
    if (!kira_gguf_mul_u64_checked(kv_count, 13ULL, &min_kv_bytes) ||
        !kira_gguf_mul_u64_checked(tensor_count, 32ULL, &min_tensor_bytes) ||
        !kira_gguf_add_u64_checked(min_kv_bytes, min_tensor_bytes, &min_total_bytes)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }
    if (min_total_bytes > (uint64_t)(r.len - r.pos)) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }

    out->version = version;
    out->alignment = KIRA_GGUF_DEFAULT_ALIGNMENT;

    if (kv_count > 0U) {
        if (kv_count > (uint64_t)(SIZE_MAX / sizeof(kira_gguf_kv_t))) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        out->kvs = (kira_gguf_kv_t *)calloc((size_t)kv_count, sizeof(kira_gguf_kv_t));
        if (!out->kvs) {
            kira_gguf_free(out);
            return KIRA_GGUF_ERR_NOMEM;
        }
        out->kv_cap = (size_t)kv_count;
        for (size_t i = 0; i < (size_t)kv_count; i++) {
            out->kv_count = i + 1U;
            rc = kira_gguf_parse_kv(&r, &out->kvs[i]);
            if (rc != KIRA_GGUF_OK) {
                kira_gguf_free(out);
                return rc;
            }
        }
    }

    /* Validate all general.alignment entries if present (blocks huge & smuggled duplicates) */
    bool found_align = false;
    for (size_t i = 0; i < out->kv_count; i++) {
        const kira_gguf_kv_t *align_kv = &out->kvs[i];
        if (align_kv->key.len == 17U &&
            align_kv->key.data != NULL &&
            memcmp(align_kv->key.data, "general.alignment", 17U) == 0) {
            uint64_t a = 0;
            if (align_kv->type == KIRA_GGUF_TYPE_UINT32) {
                a = align_kv->val.u32;
            } else if (align_kv->type == KIRA_GGUF_TYPE_UINT64) {
                a = align_kv->val.u64;
            } else {
                kira_gguf_free(out);
                return KIRA_GGUF_ERR_ALIGNMENT;
            }
            if (a == 0U || a > KIRA_GGUF_MAX_ALIGNMENT ||
                !kira_gguf_is_power_of_two((uint32_t)a)) {
                kira_gguf_free(out);
                return KIRA_GGUF_ERR_ALIGNMENT;
            }
            if (!found_align) {
                out->alignment = (uint32_t)a;
                found_align = true;
            } else if ((uint32_t)a != out->alignment) {
                kira_gguf_free(out);
                return KIRA_GGUF_ERR_ALIGNMENT;
            }
        }
    }

    if (tensor_count > 0U) {
        /* Minimum wire size per tensor: u64 name_len (8) + u32 n_dims (4) + u64 dim0 (8) + u32 type (4) + u64 off (8) = 32 */
        if (tensor_count > (uint64_t)((r.len - r.pos) / 32U)) {
            kira_gguf_free(out);
            return KIRA_GGUF_ERR_TRUNCATED;
        }
        if (tensor_count > (uint64_t)(SIZE_MAX / sizeof(kira_gguf_tensor_info_t))) {
            kira_gguf_free(out);
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        out->tensors = (kira_gguf_tensor_info_t *)calloc((size_t)tensor_count,
                                                         sizeof(kira_gguf_tensor_info_t));
        if (!out->tensors) {
            kira_gguf_free(out);
            return KIRA_GGUF_ERR_NOMEM;
        }
        out->tensor_cap = (size_t)tensor_count;
        for (size_t i = 0; i < (size_t)tensor_count; i++) {
            out->tensor_count = i + 1U;
            rc = kira_gguf_parse_tensor(&r, &out->tensors[i]);
            if (rc != KIRA_GGUF_OK) {
                kira_gguf_free(out);
                return rc;
            }
        }
    }

    out->header_size = (uint64_t)r.pos;
    out->data_offset = kira_gguf_align_up(out->header_size, out->alignment);
    if (out->data_offset == 0U) {
        kira_gguf_free(out);
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    for (size_t i = 0; i < out->tensor_count; i++) {
        uint64_t abs_off = 0ULL;
        if (!kira_gguf_add_u64_checked(out->data_offset, out->tensors[i].offset, &abs_off)) {
            kira_gguf_free(out);
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        uint64_t tbytes = 0ULL;
        uint64_t abs_end = 0ULL;
        rc = kira_gguf_checked_ggml_bytes(out->tensors[i].dims,
                                          out->tensors[i].n_dims,
                                          out->tensors[i].type,
                                          &tbytes);
        if (rc != KIRA_GGUF_OK ||
            !kira_gguf_add_u64_checked(abs_off, tbytes, &abs_end)) {
            kira_gguf_free(out);
            return KIRA_GGUF_ERR_OVERFLOW;
        }
    }

    kira_gguf_tensor_hist_t hist;
    rc = kira_gguf_validate_histogram(out, &hist);
    if (rc != KIRA_GGUF_OK) {
        kira_gguf_free(out);
        return rc;
    }
    return KIRA_GGUF_OK;
}

/* --------------------------------------------------------------------------
 * Serializer implementation
 * -------------------------------------------------------------------------- */

static int kira_gguf_write_array(kira_gguf_writer_t *w, const kira_gguf_array_t *arr) {
    int rc = kira_gguf_wr_u32(w, (uint32_t)arr->elem_type);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_wr_u64(w, (uint64_t)arr->len);
    if (rc != KIRA_GGUF_OK) return rc;

    if (arr->len > 0U && !arr->data.raw) {
        return KIRA_GGUF_ERR_ARGS;
    }

    for (size_t i = 0; i < arr->len; i++) {
        switch (arr->elem_type) {
            case KIRA_GGUF_TYPE_UINT8:
                rc = kira_gguf_wr_u8(w, arr->data.u8[i]);
                break;
            case KIRA_GGUF_TYPE_INT8:
                rc = kira_gguf_wr_u8(w, (uint8_t)arr->data.i8[i]);
                break;
            case KIRA_GGUF_TYPE_UINT16:
                rc = kira_gguf_wr_u16(w, arr->data.u16[i]);
                break;
            case KIRA_GGUF_TYPE_INT16:
                rc = kira_gguf_wr_u16(w, (uint16_t)arr->data.i16[i]);
                break;
            case KIRA_GGUF_TYPE_UINT32:
                rc = kira_gguf_wr_u32(w, arr->data.u32[i]);
                break;
            case KIRA_GGUF_TYPE_INT32:
                rc = kira_gguf_wr_u32(w, (uint32_t)arr->data.i32[i]);
                break;
            case KIRA_GGUF_TYPE_FLOAT32:
                rc = kira_gguf_wr_f32(w, arr->data.f32[i]);
                break;
            case KIRA_GGUF_TYPE_BOOL:
                rc = kira_gguf_wr_u8(w, arr->data.b[i] ? 1U : 0U);
                break;
            case KIRA_GGUF_TYPE_STRING:
                rc = kira_gguf_wr_str(w, &arr->data.str[i]);
                break;
            case KIRA_GGUF_TYPE_UINT64:
                rc = kira_gguf_wr_u64(w, arr->data.u64[i]);
                break;
            case KIRA_GGUF_TYPE_INT64:
                rc = kira_gguf_wr_u64(w, (uint64_t)arr->data.i64[i]);
                break;
            case KIRA_GGUF_TYPE_FLOAT64:
                rc = kira_gguf_wr_f64(w, arr->data.f64[i]);
                break;
            default:
                return KIRA_GGUF_ERR_TYPE;
        }
        if (rc != KIRA_GGUF_OK) return rc;
    }
    return KIRA_GGUF_OK;
}

static int kira_gguf_write_kv(kira_gguf_writer_t *w, const kira_gguf_kv_t *kv) {
    int rc = kira_gguf_wr_str(w, &kv->key);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_wr_u32(w, (uint32_t)kv->type);
    if (rc != KIRA_GGUF_OK) return rc;

    switch (kv->type) {
        case KIRA_GGUF_TYPE_UINT8:   return kira_gguf_wr_u8(w, kv->val.u8);
        case KIRA_GGUF_TYPE_INT8:    return kira_gguf_wr_u8(w, (uint8_t)kv->val.i8);
        case KIRA_GGUF_TYPE_UINT16:  return kira_gguf_wr_u16(w, kv->val.u16);
        case KIRA_GGUF_TYPE_INT16:   return kira_gguf_wr_u16(w, (uint16_t)kv->val.i16);
        case KIRA_GGUF_TYPE_UINT32:  return kira_gguf_wr_u32(w, kv->val.u32);
        case KIRA_GGUF_TYPE_INT32:   return kira_gguf_wr_u32(w, (uint32_t)kv->val.i32);
        case KIRA_GGUF_TYPE_FLOAT32: return kira_gguf_wr_f32(w, kv->val.f32);
        case KIRA_GGUF_TYPE_BOOL:    return kira_gguf_wr_u8(w, kv->val.b ? 1U : 0U);
        case KIRA_GGUF_TYPE_STRING:  return kira_gguf_wr_str(w, &kv->val.str);
        case KIRA_GGUF_TYPE_ARRAY:   return kira_gguf_write_array(w, &kv->val.arr);
        case KIRA_GGUF_TYPE_UINT64:  return kira_gguf_wr_u64(w, kv->val.u64);
        case KIRA_GGUF_TYPE_INT64:   return kira_gguf_wr_u64(w, (uint64_t)kv->val.i64);
        case KIRA_GGUF_TYPE_FLOAT64: return kira_gguf_wr_f64(w, kv->val.f64);
        default:                     return KIRA_GGUF_ERR_TYPE;
    }
}

int kira_gguf_serialize(const kira_gguf_file_t *gguf,
                        uint8_t *out_buf,
                        size_t out_cap,
                        size_t *out_written) {
    if (!gguf || !out_written) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (gguf->version != KIRA_GGUF_VERSION_V2 && gguf->version != KIRA_GGUF_VERSION_V3) {
        return KIRA_GGUF_ERR_VERSION;
    }
    if (gguf->kv_count > (size_t)KIRA_GGUF_MAX_KVS ||
        (uint64_t)gguf->tensor_count > KIRA_GGUF_MAX_TENSORS) {
        return KIRA_GGUF_ERR_LIMIT;
    }

    uint64_t hdr_bytes = 0;
    int rc = kira_gguf_calc_header_bytes(gguf, &hdr_bytes);
    if (rc != KIRA_GGUF_OK) {
        return rc;
    }

    uint32_t align = kira_gguf_get_alignment(gguf);
    uint64_t total_aligned = kira_gguf_align_up(hdr_bytes, align);
    if (total_aligned == 0U || total_aligned > (uint64_t)SIZE_MAX) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    *out_written = (size_t)total_aligned;
    if (!out_buf) {
        return KIRA_GGUF_OK; /* Size-query mode */
    }
    if (out_cap < (size_t)total_aligned) {
        return KIRA_GGUF_ERR_BUFFER_TOO_SMALL;
    }

    kira_gguf_writer_t w = { out_buf, out_cap, 0U };

    rc = kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_wr_u32(&w, gguf->version);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_wr_u64(&w, (uint64_t)gguf->tensor_count);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_wr_u64(&w, (uint64_t)gguf->kv_count);
    if (rc != KIRA_GGUF_OK) return rc;

    for (size_t i = 0; i < gguf->kv_count; i++) {
        rc = kira_gguf_write_kv(&w, &gguf->kvs[i]);
        if (rc != KIRA_GGUF_OK) return rc;
    }

    for (size_t i = 0; i < gguf->tensor_count; i++) {
        const kira_gguf_tensor_info_t *t = &gguf->tensors[i];
        if (!kira_gguf_is_valid_ggml_type((uint32_t)t->type)) {
            return KIRA_GGUF_ERR_TYPE;
        }
        rc = kira_gguf_wr_str(&w, &t->name);
        if (rc != KIRA_GGUF_OK) return rc;
        rc = kira_gguf_wr_u32(&w, t->n_dims);
        if (rc != KIRA_GGUF_OK) return rc;
        for (uint32_t d = 0; d < t->n_dims; d++) {
            rc = kira_gguf_wr_u64(&w, t->dims[d]);
            if (rc != KIRA_GGUF_OK) return rc;
        }
        rc = kira_gguf_wr_u32(&w, (uint32_t)t->type);
        if (rc != KIRA_GGUF_OK) return rc;
        rc = kira_gguf_wr_u64(&w, t->offset);
        if (rc != KIRA_GGUF_OK) return rc;
    }

    /* Pad with zero bytes to the alignment boundary */
    if (w.pos > (size_t)total_aligned) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }
    size_t pad_bytes = (size_t)total_aligned - w.pos;
    rc = kira_gguf_wr_zeros(&w, pad_bytes);
    if (rc != KIRA_GGUF_OK) return rc;

    *out_written = w.pos;
    return KIRA_GGUF_OK;
}

/* --------------------------------------------------------------------------
 * Builder helpers
 * -------------------------------------------------------------------------- */

static int kira_gguf_reserve_kv(kira_gguf_file_t *gguf, kira_gguf_kv_t **out_slot) {
    if (!gguf) return KIRA_GGUF_ERR_ARGS;
    if (gguf->kv_count >= KIRA_GGUF_MAX_KVS) {
        return KIRA_GGUF_ERR_LIMIT;
    }
    if (gguf->kv_count == gguf->kv_cap) {
        size_t new_cap = (gguf->kv_cap == 0U) ? 8U
                       : ((gguf->kv_cap > (size_t)KIRA_GGUF_MAX_KVS / 2U)
                              ? (size_t)KIRA_GGUF_MAX_KVS
                              : (gguf->kv_cap * 2U));
        if (new_cap <= gguf->kv_cap || new_cap > SIZE_MAX / sizeof(kira_gguf_kv_t)) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        kira_gguf_kv_t *grown = (kira_gguf_kv_t *)realloc(gguf->kvs, new_cap * sizeof(kira_gguf_kv_t));
        if (!grown) {
            return KIRA_GGUF_ERR_NOMEM;
        }
        gguf->kvs = grown;
        gguf->kv_cap = new_cap;
    }
    *out_slot = &gguf->kvs[gguf->kv_count];
    memset(*out_slot, 0, sizeof(**out_slot));
    return KIRA_GGUF_OK;
}

static void kira_gguf_refresh_offsets(kira_gguf_file_t *gguf) {
    uint64_t hdr_bytes = 0;
    gguf->alignment = kira_gguf_get_alignment(gguf);
    if (kira_gguf_calc_header_bytes(gguf, &hdr_bytes) == KIRA_GGUF_OK) {
        gguf->header_size = hdr_bytes;
        gguf->data_offset = kira_gguf_align_up(hdr_bytes, gguf->alignment);
    }
}

static int kira_gguf_add_kv_scalar(kira_gguf_file_t *gguf,
                                   const char *key,
                                   kira_gguf_val_type_t type,
                                   kira_gguf_kv_t **out_kv) {
    if (!gguf || !key) return KIRA_GGUF_ERR_ARGS;
    kira_gguf_kv_t *slot = NULL;
    int rc = kira_gguf_reserve_kv(gguf, &slot);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_str_copy(&slot->key, key, strlen(key));
    if (rc != KIRA_GGUF_OK) return rc;
    slot->type = type;
    *out_kv = slot;
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_u8(kira_gguf_file_t *gguf, const char *key, uint8_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_UINT8, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.u8 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_i8(kira_gguf_file_t *gguf, const char *key, int8_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_INT8, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.i8 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_u16(kira_gguf_file_t *gguf, const char *key, uint16_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_UINT16, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.u16 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_i16(kira_gguf_file_t *gguf, const char *key, int16_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_INT16, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.i16 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_u32(kira_gguf_file_t *gguf, const char *key, uint32_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_UINT32, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.u32 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_i32(kira_gguf_file_t *gguf, const char *key, int32_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_INT32, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.i32 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_f32(kira_gguf_file_t *gguf, const char *key, float val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_FLOAT32, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.f32 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_bool(kira_gguf_file_t *gguf, const char *key, bool val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_BOOL, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.b = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_str(kira_gguf_file_t *gguf, const char *key, const char *val) {
    if (!val) return KIRA_GGUF_ERR_ARGS;
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_STRING, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    rc = kira_gguf_str_copy(&kv->val.str, val, strlen(val));
    if (rc != KIRA_GGUF_OK) {
        kira_gguf_str_free(&kv->key);
        return rc;
    }
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_u64(kira_gguf_file_t *gguf, const char *key, uint64_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_UINT64, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.u64 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_i64(kira_gguf_file_t *gguf, const char *key, int64_t val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_INT64, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.i64 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_f64(kira_gguf_file_t *gguf, const char *key, double val) {
    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_FLOAT64, &kv);
    if (rc != KIRA_GGUF_OK) return rc;
    kv->val.f64 = val;
    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_kv_array(kira_gguf_file_t *gguf,
                           const char *key,
                           kira_gguf_val_type_t elem_type,
                           const void *elements,
                           size_t count) {
    if (!gguf || !key) return KIRA_GGUF_ERR_ARGS;
    if (count > 0U && !elements) return KIRA_GGUF_ERR_ARGS;
    if (!kira_gguf_is_valid_val_type((uint32_t)elem_type) ||
        elem_type == KIRA_GGUF_TYPE_ARRAY) {
        return KIRA_GGUF_ERR_TYPE;
    }
    if (count > KIRA_GGUF_MAX_ARRAY_LEN) {
        return KIRA_GGUF_ERR_LIMIT;
    }

    kira_gguf_kv_t *kv = NULL;
    int rc = kira_gguf_add_kv_scalar(gguf, key, KIRA_GGUF_TYPE_ARRAY, &kv);
    if (rc != KIRA_GGUF_OK) return rc;

    kv->val.arr.elem_type = elem_type;
    kv->val.arr.len = count;
    kv->val.arr.data.raw = NULL;

    if (count > 0U) {
        if (elem_type == KIRA_GGUF_TYPE_STRING) {
            const char *const *strs = (const char *const *)elements;
            if (count > SIZE_MAX / sizeof(kira_gguf_str_t)) {
                kira_gguf_kv_free(kv);
                return KIRA_GGUF_ERR_OVERFLOW;
            }
            kv->val.arr.data.str = (kira_gguf_str_t *)calloc(count, sizeof(kira_gguf_str_t));
            if (!kv->val.arr.data.str) {
                kira_gguf_kv_free(kv);
                return KIRA_GGUF_ERR_NOMEM;
            }
            for (size_t i = 0; i < count; i++) {
                if (!strs[i]) {
                    kira_gguf_kv_free(kv);
                    return KIRA_GGUF_ERR_ARGS;
                }
                rc = kira_gguf_str_copy(&kv->val.arr.data.str[i], strs[i], strlen(strs[i]));
                if (rc != KIRA_GGUF_OK) {
                    kira_gguf_kv_free(kv);
                    return rc;
                }
            }
        } else {
            size_t c_elem_sz = 0;
            switch (elem_type) {
                case KIRA_GGUF_TYPE_UINT8:   c_elem_sz = sizeof(uint8_t);  break;
                case KIRA_GGUF_TYPE_INT8:    c_elem_sz = sizeof(int8_t);   break;
                case KIRA_GGUF_TYPE_UINT16:  c_elem_sz = sizeof(uint16_t); break;
                case KIRA_GGUF_TYPE_INT16:   c_elem_sz = sizeof(int16_t);  break;
                case KIRA_GGUF_TYPE_UINT32:  c_elem_sz = sizeof(uint32_t); break;
                case KIRA_GGUF_TYPE_INT32:   c_elem_sz = sizeof(int32_t);  break;
                case KIRA_GGUF_TYPE_FLOAT32: c_elem_sz = sizeof(float);    break;
                case KIRA_GGUF_TYPE_BOOL:    c_elem_sz = sizeof(bool);     break;
                case KIRA_GGUF_TYPE_UINT64:  c_elem_sz = sizeof(uint64_t); break;
                case KIRA_GGUF_TYPE_INT64:   c_elem_sz = sizeof(int64_t);  break;
                case KIRA_GGUF_TYPE_FLOAT64: c_elem_sz = sizeof(double);   break;
                default:
                    kira_gguf_kv_free(kv);
                    return KIRA_GGUF_ERR_TYPE;
            }
            if (count > SIZE_MAX / c_elem_sz) {
                kira_gguf_kv_free(kv);
                return KIRA_GGUF_ERR_OVERFLOW;
            }
            void *buf = malloc(count * c_elem_sz);
            if (!buf) {
                kira_gguf_kv_free(kv);
                return KIRA_GGUF_ERR_NOMEM;
            }
            memcpy(buf, elements, count * c_elem_sz);
            kv->val.arr.data.raw = buf;
        }
    }

    gguf->kv_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

int kira_gguf_add_tensor(kira_gguf_file_t *gguf,
                         const char *name,
                         uint32_t n_dims,
                         const uint64_t *dims,
                         kira_gguf_ggml_type_t type,
                         uint64_t offset) {
    if (!gguf || !name || !dims) return KIRA_GGUF_ERR_ARGS;
    if (n_dims == 0U || n_dims > KIRA_GGUF_MAX_DIMS) return KIRA_GGUF_ERR_DIMS;
    if (!kira_gguf_is_valid_ggml_type((uint32_t)type)) return KIRA_GGUF_ERR_TYPE;
    uint64_t tensor_bytes = 0ULL;
    int dim_rc = kira_gguf_checked_ggml_bytes(dims, n_dims, type, &tensor_bytes);
    if (dim_rc != KIRA_GGUF_OK) return dim_rc;
    if (gguf->tensor_count >= KIRA_GGUF_MAX_TENSORS) return KIRA_GGUF_ERR_LIMIT;

    if (gguf->tensor_count == gguf->tensor_cap) {
        size_t new_cap = (gguf->tensor_cap == 0U) ? 8U
                       : ((gguf->tensor_cap > (size_t)KIRA_GGUF_MAX_TENSORS / 2U)
                              ? (size_t)KIRA_GGUF_MAX_TENSORS
                              : (gguf->tensor_cap * 2U));
        if (new_cap <= gguf->tensor_cap || new_cap > SIZE_MAX / sizeof(kira_gguf_tensor_info_t)) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
        kira_gguf_tensor_info_t *grown = (kira_gguf_tensor_info_t *)realloc(
            gguf->tensors, new_cap * sizeof(kira_gguf_tensor_info_t));
        if (!grown) {
            return KIRA_GGUF_ERR_NOMEM;
        }
        gguf->tensors = grown;
        gguf->tensor_cap = new_cap;
    }

    kira_gguf_tensor_info_t *t = &gguf->tensors[gguf->tensor_count];
    memset(t, 0, sizeof(*t));
    int rc = kira_gguf_str_copy(&t->name, name, strlen(name));
    if (rc != KIRA_GGUF_OK) return rc;
    t->n_dims = n_dims;
    for (uint32_t d = 0; d < n_dims; d++) {
        t->dims[d] = dims[d];
    }
    t->type = type;
    t->offset = offset;

    gguf->tensor_count++;
    kira_gguf_refresh_offsets(gguf);
    return KIRA_GGUF_OK;
}

/* --------------------------------------------------------------------------
 * Fail-Closed Tensor Histogram & Ternary I2_S Gate
 * -------------------------------------------------------------------------- */

int kira_gguf_validate_histogram(const kira_gguf_file_t *f, kira_gguf_tensor_hist_t *out) {
    if (!f || !out) {
        return KIRA_GGUF_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (f->tensor_count > 0U && !f->tensors) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (f->tensor_count > (size_t)UINT32_MAX) {
        return KIRA_GGUF_ERR_LIMIT;
    }

    for (size_t i = 0; i < f->tensor_count; i++) {
        uint32_t t = (uint32_t)f->tensors[i].type;
        out->total_tensors++;
        if (t < KIRA_GGUF_HIST_MAX_TYPES && kira_gguf_is_valid_ggml_type(t)) {
            out->counts[t]++;
            if (t == (uint32_t)KIRA_GGUF_GGML_TYPE_I2_S) {
                out->has_i2_s = true;
            }
        } else {
            uint32_t bit = (t < 63U) ? t : 63U;
            out->unsupported_mask |= (1ULL << bit);
        }
    }

    if (out->unsupported_mask != 0ULL) {
        return KIRA_GGUF_ERR_TYPE;
    }
    return KIRA_GGUF_OK;
}

/* --------------------------------------------------------------------------
 * OCP MXFP4 E8M0 NaN Scale Rejection & Tensor Bounds
 * -------------------------------------------------------------------------- */

bool kira_gguf_mxfp4_block_valid(uint8_t e8m0_scale) {
    return e8m0_scale != KIRA_GGUF_MXFP4_E8M0_NAN;
}

int kira_gguf_validate_mxfp4_tensor(uint64_t ne0,
                                    uint64_t rows,
                                    uint64_t file_offset,
                                    uint64_t file_size) {
    if (ne0 == 0ULL || rows == 0ULL || (ne0 % KIRA_GGUF_MXFP4_BLOCK_ELEMS) != 0ULL) {
        return KIRA_GGUF_ERR_DIMS;
    }

    uint64_t blocks_per_row = ne0 / KIRA_GGUF_MXFP4_BLOCK_ELEMS;
    uint64_t row_bytes = 0ULL;
    if (!kira_gguf_mul_u64_checked(blocks_per_row, KIRA_GGUF_MXFP4_BLOCK_BYTES, &row_bytes)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    uint64_t nbytes = 0ULL;
    if (!kira_gguf_mul_u64_checked(row_bytes, rows, &nbytes)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    uint64_t end_offset = 0ULL;
    if (!kira_gguf_add_u64_checked(file_offset, nbytes, &end_offset)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    if (end_offset > file_size) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }

    return KIRA_GGUF_OK;
}

/* --------------------------------------------------------------------------
 * Header Bounds & Overflow-Safe Tensor Sizing
 * -------------------------------------------------------------------------- */

int kira_gguf_validate_header_bounds(uint32_t version,
                                     uint64_t tensor_count,
                                     uint64_t kv_count,
                                     uint64_t file_size) {
    if (file_size < 24ULL) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }
    if (version < KIRA_GGUF_VERSION_V2 || version > KIRA_GGUF_VERSION_V3) {
        return KIRA_GGUF_ERR_VERSION;
    }
    if (tensor_count > KIRA_GGUF_MAX_TENSORS || kv_count > KIRA_GGUF_MAX_KV) {
        return KIRA_GGUF_ERR_LIMIT;
    }
    return KIRA_GGUF_OK;
}

int kira_gguf_checked_tensor_bytes(const uint64_t *dims,
                                   uint32_t n_dims,
                                   uint32_t elem_bytes,
                                   uint64_t *out_bytes) {
    if (out_bytes) {
        *out_bytes = 0ULL;
    }
    if (!dims || !out_bytes || elem_bytes == 0U) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (n_dims == 0U || n_dims > KIRA_GGUF_MAX_DIMS) {
        return KIRA_GGUF_ERR_DIMS;
    }

    uint64_t acc = 1ULL;
    for (uint32_t d = 0U; d < n_dims; d++) {
        if (dims[d] == 0ULL) {
            return KIRA_GGUF_ERR_DIMS;
        }
        if (!kira_gguf_mul_u64_checked(acc, dims[d], &acc)) {
            return KIRA_GGUF_ERR_OVERFLOW;
        }
    }

    if (!kira_gguf_mul_u64_checked(acc, (uint64_t)elem_bytes, &acc)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    *out_bytes = acc;
    return KIRA_GGUF_OK;
}

/* --------------------------------------------------------------------------
 * Diagnostic string helpers
 * -------------------------------------------------------------------------- */

const char *kira_gguf_val_type_name(kira_gguf_val_type_t type) {
    switch (type) {
        case KIRA_GGUF_TYPE_UINT8:   return "UINT8";
        case KIRA_GGUF_TYPE_INT8:    return "INT8";
        case KIRA_GGUF_TYPE_UINT16:  return "UINT16";
        case KIRA_GGUF_TYPE_INT16:   return "INT16";
        case KIRA_GGUF_TYPE_UINT32:  return "UINT32";
        case KIRA_GGUF_TYPE_INT32:   return "INT32";
        case KIRA_GGUF_TYPE_FLOAT32: return "FLOAT32";
        case KIRA_GGUF_TYPE_BOOL:    return "BOOL";
        case KIRA_GGUF_TYPE_STRING:  return "STRING";
        case KIRA_GGUF_TYPE_ARRAY:   return "ARRAY";
        case KIRA_GGUF_TYPE_UINT64:  return "UINT64";
        case KIRA_GGUF_TYPE_INT64:   return "INT64";
        case KIRA_GGUF_TYPE_FLOAT64: return "FLOAT64";
        default:                     return "UNKNOWN";
    }
}

const char *kira_gguf_ggml_type_name(kira_gguf_ggml_type_t type) {
    switch (type) {
        case KIRA_GGUF_GGML_TYPE_F32:     return "F32";
        case KIRA_GGUF_GGML_TYPE_F16:     return "F16";
        case KIRA_GGUF_GGML_TYPE_Q4_0:    return "Q4_0";
        case KIRA_GGUF_GGML_TYPE_Q4_1:    return "Q4_1";
        case KIRA_GGUF_GGML_TYPE_Q5_0:    return "Q5_0";
        case KIRA_GGUF_GGML_TYPE_Q5_1:    return "Q5_1";
        case KIRA_GGUF_GGML_TYPE_Q8_0:    return "Q8_0";
        case KIRA_GGUF_GGML_TYPE_Q8_1:    return "Q8_1";
        case KIRA_GGUF_GGML_TYPE_Q2_K:    return "Q2_K";
        case KIRA_GGUF_GGML_TYPE_Q3_K:    return "Q3_K";
        case KIRA_GGUF_GGML_TYPE_Q4_K:    return "Q4_K";
        case KIRA_GGUF_GGML_TYPE_Q5_K:    return "Q5_K";
        case KIRA_GGUF_GGML_TYPE_Q6_K:    return "Q6_K";
        case KIRA_GGUF_GGML_TYPE_Q8_K:    return "Q8_K";
        case KIRA_GGUF_GGML_TYPE_IQ2_XXS: return "IQ2_XXS";
        case KIRA_GGUF_GGML_TYPE_IQ2_XS:  return "IQ2_XS";
        case KIRA_GGUF_GGML_TYPE_IQ3_XXS: return "IQ3_XXS";
        case KIRA_GGUF_GGML_TYPE_IQ1_S:   return "IQ1_S";
        case KIRA_GGUF_GGML_TYPE_IQ4_NL:  return "IQ4_NL";
        case KIRA_GGUF_GGML_TYPE_IQ3_S:   return "IQ3_S";
        case KIRA_GGUF_GGML_TYPE_IQ2_S:   return "IQ2_S";
        case KIRA_GGUF_GGML_TYPE_IQ4_XS:  return "IQ4_XS";
        case KIRA_GGUF_GGML_TYPE_I8:      return "I8";
        case KIRA_GGUF_GGML_TYPE_I16:     return "I16";
        case KIRA_GGUF_GGML_TYPE_I32:     return "I32";
        case KIRA_GGUF_GGML_TYPE_I64:     return "I64";
        case KIRA_GGUF_GGML_TYPE_F64:     return "F64";
        case KIRA_GGUF_GGML_TYPE_IQ1_M:   return "IQ1_M";
        case KIRA_GGUF_GGML_TYPE_BF16:    return "BF16";
        case KIRA_GGUF_GGML_TYPE_I2_S:    return "I2_S";
        case KIRA_GGUF_GGML_TYPE_MXFP4:   return "MXFP4";
        default:                          return "UNKNOWN";
    }
}

const char *kira_gguf_strerror(int err) {
    switch (err) {
        case KIRA_GGUF_OK:                   return "OK";
        case KIRA_GGUF_ERR_ARGS:             return "invalid arguments";
        case KIRA_GGUF_ERR_TRUNCATED:        return "truncated buffer";
        case KIRA_GGUF_ERR_MAGIC:            return "invalid GGUF magic";
        case KIRA_GGUF_ERR_VERSION:          return "unsupported GGUF version";
        case KIRA_GGUF_ERR_TYPE:             return "invalid value or ggml type";
        case KIRA_GGUF_ERR_DIMS:             return "invalid tensor dimensions";
        case KIRA_GGUF_ERR_BOOL:             return "invalid boolean byte";
        case KIRA_GGUF_ERR_ALIGNMENT:        return "invalid alignment";
        case KIRA_GGUF_ERR_OVERFLOW:         return "integer overflow";
        case KIRA_GGUF_ERR_NOMEM:            return "out of memory";
        case KIRA_GGUF_ERR_BUFFER_TOO_SMALL: return "output buffer too small";
        case KIRA_GGUF_ERR_LIMIT:            return "exceeded safety limit";
        case KIRA_GGUF_ERR_IO:               return "I/O error";
        case KIRA_GGUF_ERR_NOT_REGULAR:      return "not a regular file";
        case KIRA_GGUF_ERR_MMAP:             return "mmap or madvise failed";
        default:                             return "unknown error";
    }
}

/* --------------------------------------------------------------------------
 * GGUF mmap / madvise loader
 * -------------------------------------------------------------------------- */

int kira_gguf_open_mmap(const char *path, kira_gguf_mmap_t *out) {
    if (!path || !out || path[0] == '\0') {
        return KIRA_GGUF_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));
    out->fd = -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_GGUF_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return KIRA_GGUF_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        (void)close(fd);
        return KIRA_GGUF_ERR_NOT_REGULAR;
    }
    if (st.st_size < 24) {
        (void)close(fd);
        return KIRA_GGUF_ERR_TRUNCATED;
    }
    if ((uint64_t)st.st_size > KIRA_GGUF_MAX_MMAP_BYTES) {
        (void)close(fd);
        return KIRA_GGUF_ERR_LIMIT;
    }
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        (void)close(fd);
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    size_t map_size = (size_t)st.st_size;
    void *mapped = mmap(NULL, map_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped == MAP_FAILED) {
        (void)close(fd);
        return KIRA_GGUF_ERR_MMAP;
    }

#ifdef MADV_DONTFORK
    (void)madvise(mapped, map_size, MADV_DONTFORK);
#endif
    (void)kira_huge_advise_region(mapped, map_size);

    int rc = kira_gguf_parse((const uint8_t *)mapped, map_size, &out->meta);
    if (rc != KIRA_GGUF_OK) {
        (void)munmap(mapped, map_size);
        (void)close(fd);
        memset(out, 0, sizeof(*out));
        out->fd = -1;
        return rc;
    }

    out->fd = fd;
    out->map_base = (const uint8_t *)mapped;
    out->map_size = map_size;
    out->is_mmap = true;
    return KIRA_GGUF_OK;
}

int kira_gguf_open_mmap_fd(int fd, kira_gguf_mmap_t *out) {
    if (!out) {
        return KIRA_GGUF_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));
    out->fd = -1;

    if (fd < 0) {
        return KIRA_GGUF_ERR_ARGS;
    }

    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return KIRA_GGUF_ERR_IO;
    }

    bool sealed_ro = false;
#if defined(F_GET_SEALS) && defined(F_SEAL_SHRINK)
    int seals = fcntl(dup_fd, F_GET_SEALS);
    if (seals >= 0 && (seals & F_SEAL_SHRINK) != 0) {
        sealed_ro = true;
    }
#endif

    struct stat st;
    if (fstat(dup_fd, &st) != 0) {
        (void)close(dup_fd);
        return KIRA_GGUF_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        (void)close(dup_fd);
        return KIRA_GGUF_ERR_NOT_REGULAR;
    }
    if (st.st_size < 24) {
        (void)close(dup_fd);
        return KIRA_GGUF_ERR_TRUNCATED;
    }
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        (void)close(dup_fd);
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    uint64_t file_size = (uint64_t)st.st_size;
    bool can_mmap = (sealed_ro && file_size <= KIRA_GGUF_MAX_MMAP_BYTES);

    if (can_mmap) {
        size_t map_size = (size_t)file_size;
        void *mapped = mmap(NULL, map_size, PROT_READ, MAP_PRIVATE, dup_fd, 0);
        if (mapped == MAP_FAILED) {
            (void)close(dup_fd);
            return KIRA_GGUF_ERR_MMAP;
        }

#ifdef MADV_DONTFORK
        (void)madvise(mapped, map_size, MADV_DONTFORK);
#endif
        (void)kira_huge_advise_region(mapped, map_size);

        out->fd = dup_fd;
        out->map_base = (const uint8_t *)mapped;
        out->map_size = map_size;
        out->is_mmap = true;

        uint64_t header_win = (map_size < 65536U) ? (uint64_t)map_size : 65536ULL;
        (void)kira_gguf_advise_range(out, 0U, header_win, KIRA_GGUF_ADVISE_SEQUENTIAL);

        int rc = kira_gguf_parse((const uint8_t *)mapped, map_size, &out->meta);
        if (rc != KIRA_GGUF_OK) {
            (void)munmap(mapped, map_size);
            (void)close(dup_fd);
            memset(out, 0, sizeof(*out));
            out->fd = -1;
            return rc;
        }

        return KIRA_GGUF_OK;
    }

    /*
     * SIGBUS-safe fallback for unsealed FDs or files > 64 MiB.
     * Read bounded bytes via pread() into a private heap buffer so a peer
     * truncating an unsealed FD mid-parse can never trigger SIGBUS.
     */
    size_t read_cap = (file_size <= KIRA_GGUF_MAX_MMAP_BYTES)
                          ? (size_t)file_size
                          : (size_t)KIRA_GGUF_MAX_MMAP_BYTES;
    uint8_t *buf = (uint8_t *)malloc(read_cap);
    if (!buf) {
        (void)close(dup_fd);
        return KIRA_GGUF_ERR_NOMEM;
    }

    size_t total_read = 0U;
    while (total_read < read_cap) {
        ssize_t n = pread(dup_fd, buf + total_read, read_cap - total_read, (off_t)total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            (void)close(dup_fd);
            return KIRA_GGUF_ERR_IO;
        }
        if (n == 0) {
            break; /* Clean EOF / short read (e.g. concurrent truncation) */
        }
        total_read += (size_t)n;
    }

    if (total_read < 24U) {
        free(buf);
        (void)close(dup_fd);
        return KIRA_GGUF_ERR_TRUNCATED;
    }

    int rc = kira_gguf_parse(buf, total_read, &out->meta);
    if (rc != KIRA_GGUF_OK) {
        free(buf);
        (void)close(dup_fd);
        memset(out, 0, sizeof(*out));
        out->fd = -1;
        return rc;
    }

    out->fd = dup_fd;
    out->map_base = buf;
    out->map_size = total_read;
    out->is_mmap = false;
    return KIRA_GGUF_OK;
}

int kira_gguf_advise_range(const kira_gguf_mmap_t *m, uint64_t data_off,
                           uint64_t len, kira_gguf_advise_mode_t mode) {
    if (!m || !m->map_base || m->map_size == 0U) {
        return KIRA_GGUF_ERR_ARGS;
    }

    int advice = 0;
    switch (mode) {
        case KIRA_GGUF_ADVISE_SEQUENTIAL:
            advice = MADV_SEQUENTIAL;
            break;
        case KIRA_GGUF_ADVISE_WILLNEED:
            advice = MADV_WILLNEED;
            break;
        case KIRA_GGUF_ADVISE_DONTNEED:
            advice = MADV_DONTNEED;
            break;
        default:
            return KIRA_GGUF_ERR_ARGS;
    }

    uint64_t end_off = 0;
    if (!kira_gguf_add_u64_checked(data_off, len, &end_off)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }
    if (data_off > (uint64_t)m->map_size || end_off > (uint64_t)m->map_size) {
        return KIRA_GGUF_ERR_ARGS;
    }
    if (len == 0U || !m->is_mmap) {
        return KIRA_GGUF_OK;
    }

    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = (ps > 0) ? (size_t)ps : 4096U;
    size_t aligned_start = ((size_t)data_off / page_size) * page_size;
    size_t aligned_len = (size_t)end_off - aligned_start;

    if (madvise((void *)(uintptr_t)(m->map_base + aligned_start),
                aligned_len, advice) != 0) {
        return KIRA_GGUF_ERR_MMAP;
    }
    return KIRA_GGUF_OK;
}

void kira_gguf_close_mmap(kira_gguf_mmap_t *m) {
    if (!m) {
        return;
    }
    kira_gguf_free(&m->meta);
    if (m->map_base != NULL) {
        if (m->is_mmap) {
            if (m->map_size > 0U) {
                (void)munmap((void *)(uintptr_t)m->map_base, m->map_size);
            }
        } else {
            free((void *)(uintptr_t)m->map_base);
        }
        if (m->fd >= 0) {
            (void)close(m->fd);
        }
    } else if (m->fd > 2) {
        (void)close(m->fd);
    }
    m->map_base = NULL;
    m->map_size = 0U;
    m->is_mmap = false;
    m->fd = -1;
}

/* --------------------------------------------------------------------------
 * Multi-Shard Sliding-Window GGUF Loader
 * -------------------------------------------------------------------------- */

int kira_gguf_shard_win_init(kira_gguf_shard_win_t *w,
                             uint64_t total_bytes,
                             uint32_t shard_count,
                             uint64_t host_ram_mib) {
    if (!w || total_bytes == 0ULL ||
        shard_count == 0U || shard_count > KIRA_GGUF_MAX_SHARDS) {
        return -EINVAL;
    }

    memset(w, 0, sizeof(*w));
    w->total_bytes = total_bytes;
    w->shard_count = shard_count;
    w->active_offset = 0ULL;
    w->active_shard = 0U;
    w->pread_fallback = false;
    w->evict_count = 0U;

    if (host_ram_mib <= 4096ULL) {
        w->window_bytes = KIRA_GGUF_WIN_MIN_BYTES;
        w->low_ram_madvise = true;
    } else {
        w->window_bytes = KIRA_GGUF_WIN_MAX_BYTES;
        w->low_ram_madvise = false;
    }

    return 0;
}

int kira_gguf_shard_win_slide(kira_gguf_shard_win_t *w,
                              uint64_t tensor_offset,
                              uint64_t tensor_len,
                              bool *out_need_pread) {
    if (!w || w->total_bytes == 0ULL || w->window_bytes == 0ULL ||
        w->shard_count == 0U || w->shard_count > KIRA_GGUF_MAX_SHARDS) {
        return -EINVAL;
    }

    if (out_need_pread != NULL) {
        *out_need_pread = false;
    }

    uint64_t tensor_end = 0ULL;
    if (!kira_gguf_add_u64_checked(tensor_offset, tensor_len, &tensor_end) ||
        tensor_offset > w->total_bytes ||
        tensor_end > w->total_bytes) {
        return -ERANGE;
    }

    /* Map tensor_offset into [0, shard_count - 1] without overflow */
    uint64_t shard_span = w->total_bytes / (uint64_t)w->shard_count;
    if ((w->total_bytes % (uint64_t)w->shard_count) != 0ULL) {
        shard_span += 1ULL;
    }
    if (shard_span == 0ULL) {
        shard_span = 1ULL;
    }
    uint32_t target_shard = (uint32_t)(tensor_offset / shard_span);
    if (target_shard >= w->shard_count) {
        target_shard = w->shard_count - 1U;
    }

    if (tensor_len > w->window_bytes) {
        w->pread_fallback = true;
        w->active_shard = target_shard;
        if (out_need_pread != NULL) {
            *out_need_pread = true;
        }
        return 0;
    }

    uint64_t win_end = 0ULL;
    if (!kira_gguf_add_u64_checked(w->active_offset, w->window_bytes, &win_end) ||
        win_end > w->total_bytes) {
        win_end = w->total_bytes;
    }

    if (tensor_offset >= w->active_offset && tensor_end <= win_end) {
        w->active_shard = target_shard;
        return 0;
    }

    /* Slide active window to cover [tensor_offset, tensor_end] and evict prior */
    uint64_t new_offset = tensor_offset & ~4095ULL;
    uint64_t new_end = 0ULL;
    if (!kira_gguf_add_u64_checked(new_offset, w->window_bytes, &new_end) ||
        tensor_end > new_end) {
        new_offset = tensor_offset;
    }
    if (w->total_bytes > w->window_bytes &&
        new_offset > w->total_bytes - w->window_bytes) {
        new_offset = w->total_bytes - w->window_bytes;
    }

    w->active_offset = new_offset;
    w->active_shard = target_shard;
    w->evict_count++;
    return 0;
}

int kira_gguf_shard_win_selftest(void) {
    const uint64_t mib = 1024ULL * 1024ULL;
    const uint64_t total_2gib = 2048ULL * mib;
    kira_gguf_shard_win_t w;

    /* 2 GiB (2048 MiB) 4-shard model on a 4 GiB laptop -> 64 MiB window + low_ram_madvise */
    int rc = kira_gguf_shard_win_init(&w, total_2gib, 4U, 4096ULL);
    if (rc != 0) {
        return -1;
    }
    if (w.window_bytes != KIRA_GGUF_WIN_MIN_BYTES ||
        !w.low_ram_madvise ||
        w.pread_fallback ||
        w.evict_count != 0U ||
        w.shard_count != 4U) {
        return -2;
    }

    bool need_pread = true;
    /* In-window access at offset 0 should not evict */
    rc = kira_gguf_shard_win_slide(&w, 0ULL, 16ULL * mib, &need_pread);
    if (rc != 0 || need_pread || w.evict_count != 0U || w.active_shard != 0U) {
        return -3;
    }

    /* Slide into shard 1 (600 MiB) -> triggers window eviction */
    rc = kira_gguf_shard_win_slide(&w, 600ULL * mib, 16ULL * mib, &need_pread);
    if (rc != 0 || need_pread || w.evict_count != 1U || w.active_shard != 1U ||
        w.active_offset > 600ULL * mib ||
        616ULL * mib > w.active_offset + w.window_bytes) {
        return -4;
    }

    /* Slide into shard 3 near tail (1900 MiB) -> second eviction */
    rc = kira_gguf_shard_win_slide(&w, 1900ULL * mib, 32ULL * mib, &need_pread);
    if (rc != 0 || need_pread || w.evict_count != 2U || w.active_shard != 3U) {
        return -5;
    }

    /* uint64_t overflow and OOB rejection */
    if (kira_gguf_shard_win_slide(&w, UINT64_MAX - 16ULL, 64ULL, &need_pread) != -ERANGE) {
        return -6;
    }
    if (kira_gguf_shard_win_slide(&w, total_2gib - 1024ULL, 4096ULL, &need_pread) != -ERANGE) {
        return -7;
    }

    /* Oversized tensor (> 64 MiB window) triggers pread fallback */
    rc = kira_gguf_shard_win_slide(&w, 128ULL * mib, 96ULL * mib, &need_pread);
    if (rc != 0 || !need_pread || !w.pread_fallback) {
        return -8;
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * Hardened Zero-Copy GGUF Context & Monotonic Span Validator
 * Pure C11, zero heap allocations, anti-SIGBUS sealed-mmap / bounded pread.
 * -------------------------------------------------------------------------- */

int kira_gguf_zc_open_fd(int fd, size_t file_size, kira_gguf_zc_ctx_t *out) {
    if (!out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->fd = -1;
    out->mmap_sealed = false;
    out->map_base = NULL;
    out->file_size = 0U;
    out->tensor_count = 0ULL;

    if (fd < 0 || file_size == 0U || (uint64_t)file_size > KIRA_GGUF_ZC_MAX_FILE_SIZE) {
        return -EINVAL;
    }

    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return (errno > 0) ? -errno : -EBADF;
    }

    struct stat st;
    if (fstat(dup_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        (void)close(dup_fd);
        return -EINVAL;
    }

    bool can_mmap = false;
#if defined(F_GET_SEALS) && defined(F_SEAL_SHRINK) && defined(F_SEAL_WRITE)
    int seals = fcntl(dup_fd, F_GET_SEALS);
    const int required_seals = (F_SEAL_SHRINK | F_SEAL_WRITE);
    if (seals >= 0 && (seals & required_seals) == required_seals &&
        (uint64_t)st.st_size >= (uint64_t)file_size) {
        can_mmap = true;
    }
#endif

    if (can_mmap) {
        void *mapped = mmap(NULL, file_size, PROT_READ, MAP_PRIVATE, dup_fd, 0);
        if (mapped != MAP_FAILED) {
#ifdef MADV_DONTFORK
            (void)madvise(mapped, file_size, MADV_DONTFORK);
#endif
            (void)kira_huge_advise_region(mapped, file_size);
            out->fd = dup_fd;
            out->mmap_sealed = true;
            out->map_base = (const uint8_t *)mapped;
            out->file_size = file_size;
            out->tensor_count = 0ULL;
            return 0;
        }
    }

    /* Unsealed (or unmappable) FD: bounded pread() anti-SIGBUS mode */
    out->fd = dup_fd;
    out->mmap_sealed = false;
    out->map_base = NULL;
    out->file_size = file_size;
    out->tensor_count = 0ULL;
    return 0;
}

void kira_gguf_zc_close(kira_gguf_zc_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->mmap_sealed && ctx->map_base != NULL && ctx->file_size > 0U) {
        (void)munmap((void *)(uintptr_t)ctx->map_base, ctx->file_size);
    }
    if (ctx->fd >= 0) {
        (void)close(ctx->fd);
    }
    ctx->fd = -1;
    ctx->mmap_sealed = false;
    ctx->map_base = NULL;
    ctx->file_size = 0U;
    ctx->tensor_count = 0ULL;
}

int kira_gguf_zc_validate_spans_monotonic(const uint64_t *offsets,
                                          const uint64_t *sizes,
                                          size_t count,
                                          uint64_t data_section_size) {
    if (count == 0U) {
        return 0;
    }
    if (!offsets || !sizes) {
        return -EINVAL;
    }

    uint64_t prev_end = 0ULL;
    for (size_t i = 0U; i < count; i++) {
        uint64_t off = offsets[i];
        uint64_t sz = sizes[i];
        if (i > 0U && off < prev_end) {
            return -EINVAL;
        }
        uint64_t span_end = 0ULL;
        if (!kira_gguf_add_u64_checked(off, sz, &span_end)) {
            return -EINVAL;
        }
        if (span_end > data_section_size) {
            return -EINVAL;
        }
        prev_end = span_end;
    }
    return 0;
}

static size_t kira_gguf_zc_utf8_chunk_split(const uint8_t *buf, size_t len) {
    /* Locate any incomplete multi-byte UTF-8 sequence at the tail (max 3 bytes) */
    size_t back = (len < 3U) ? len : 3U;
    for (size_t k = 1U; k <= back; k++) {
        uint8_t b = buf[len - k];
        if ((b & 0xC0U) == 0x80U) {
            continue; /* Continuation byte */
        }
        size_t expected = 0U;
        if ((b & 0x80U) == 0x00U) {
            expected = 1U;
        } else if ((b & 0xE0U) == 0xC0U) {
            expected = 2U;
        } else if ((b & 0xF0U) == 0xE0U) {
            expected = 3U;
        } else if ((b & 0xF8U) == 0xF0U) {
            expected = 4U;
        } else {
            return len; /* Invalid lead byte: let validator reject */
        }
        if (k < expected) {
            return len - k;
        }
        return len;
    }
    return len;
}

int kira_gguf_zc_validate_vocab_slice(const kira_gguf_zc_ctx_t *ctx,
                                      const kira_gguf_vocab_slice_t *slice) {
    if (!ctx || !slice) {
        return -EINVAL;
    }

    uint64_t end_off = 0ULL;
    if (!kira_gguf_add_u64_checked(slice->offset, (uint64_t)slice->length, &end_off)) {
        return -EINVAL;
    }
    if (end_off > (uint64_t)ctx->file_size) {
        return -EINVAL;
    }
    if (slice->length == 0U) {
        return 0;
    }

    if (ctx->mmap_sealed && ctx->map_base != NULL) {
        if (kira_utf8_validate(ctx->map_base + (size_t)slice->offset,
                               (size_t)slice->length,
                               NULL) != KIRA_UTF8_OK) {
            return -EINVAL;
        }
        return 0;
    }

    if (ctx->fd < 0) {
        return -EINVAL;
    }

    /* Zero-heap bounded pread() streaming UTF-8 validation */
    uint8_t chunk[1024];
    size_t carry = 0U;
    uint64_t cur_off = slice->offset;
    uint64_t remaining = (uint64_t)slice->length;

    while (remaining > 0ULL) {
        size_t want = sizeof(chunk) - carry;
        if ((uint64_t)want > remaining) {
            want = (size_t)remaining;
        }

        size_t got = 0U;
        while (got < want) {
            uint64_t read_off = 0ULL;
            if (!kira_gguf_add_u64_checked(cur_off, (uint64_t)got, &read_off) ||
                read_off > (uint64_t)INT64_MAX) {
                return -EINVAL;
            }
            ssize_t n = pread(ctx->fd,
                              chunk + carry + got,
                              want - got,
                              (off_t)read_off);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return -EIO;
            }
            if (n == 0) {
                return -EIO; /* Unexpected EOF / concurrent truncation */
            }
            got += (size_t)n;
        }

        cur_off += (uint64_t)got;
        remaining -= (uint64_t)got;
        size_t total = carry + got;

        size_t split = (remaining > 0ULL)
                           ? kira_gguf_zc_utf8_chunk_split(chunk, total)
                           : total;

        if (kira_utf8_validate(chunk, split, NULL) != KIRA_UTF8_OK) {
            return -EINVAL;
        }

        carry = total - split;
        if (carry > 0U) {
            memmove(chunk, chunk + split, carry);
        }
    }

    if (carry > 0U) {
        return -EINVAL;
    }
    return 0;
}

int kira_gguf_zc_w29_selftest(void) {
    /* 1. Monotonic non-overlapping span validator (O(1) space) */
    const uint64_t ok_off[3] = { 0ULL, 64ULL, 256ULL };
    const uint64_t ok_sz[3]  = { 64ULL, 128ULL, 64ULL };
    if (kira_gguf_zc_validate_spans_monotonic(ok_off, ok_sz, 3U, 320ULL) != 0) {
        return -1;
    }
    if (kira_gguf_zc_validate_spans_monotonic(NULL, NULL, 0U, 0ULL) != 0) {
        return -2;
    }

    const uint64_t overlap_off[2] = { 0ULL, 32ULL };
    const uint64_t overlap_sz[2]  = { 64ULL, 32ULL };
    if (kira_gguf_zc_validate_spans_monotonic(overlap_off, overlap_sz, 2U, 128ULL) != -EINVAL) {
        return -3;
    }

    const uint64_t unsort_off[2] = { 128ULL, 64ULL };
    const uint64_t unsort_sz[2]  = { 32ULL, 32ULL };
    if (kira_gguf_zc_validate_spans_monotonic(unsort_off, unsort_sz, 2U, 256ULL) != -EINVAL) {
        return -4;
    }

    const uint64_t ovf_off[1] = { UINT64_MAX - 16ULL };
    const uint64_t ovf_sz[1]  = { 32ULL };
    if (kira_gguf_zc_validate_spans_monotonic(ovf_off, ovf_sz, 1U, UINT64_MAX) != -EINVAL) {
        return -5;
    }

    if (kira_gguf_zc_validate_spans_monotonic(ok_off, ok_sz, 3U, 319ULL) != -EINVAL) {
        return -6;
    }

    /* 2. Open/close bounds & seal enforcement + UTF-8 vocab slice validation */
    kira_gguf_zc_ctx_t ctx;
    if (kira_gguf_zc_open_fd(-1, 64U, &ctx) != -EINVAL) {
        return -7;
    }

#if defined(MFD_ALLOW_SEALING) && defined(F_ADD_SEALS) && defined(F_SEAL_SHRINK) && defined(F_SEAL_WRITE)
    int mfd = memfd_create("kira_gguf_zc_st", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) {
        return -8;
    }

    /* Payload: "KiraOS" (6B) + "नमस्ते" (18B UTF-8) + invalid UTF-8 {0xFF, 0xFE} (2B) */
    const uint8_t payload[] = {
        'K', 'i', 'r', 'a', 'O', 'S',
        0xE0U, 0xA4U, 0xA8U, 0xE0U, 0xA4U, 0xAEU,
        0xE0U, 0xA4U, 0xB8U, 0xE0U, 0xA5U, 0x8DU,
        0xE0U, 0xA4U, 0xA4U, 0xE0U, 0xA5U, 0x87U,
        0xFFU, 0xFEU
    };
    const size_t plen = sizeof(payload);
    size_t woff = 0U;
    while (woff < plen) {
        ssize_t wn = write(mfd, payload + woff, plen - woff);
        if (wn <= 0) {
            (void)close(mfd);
            return -9;
        }
        woff += (size_t)wn;
    }

    /* Reject file_size == 0 and > (1ULL << 36) */
    if (kira_gguf_zc_open_fd(mfd, 0U, &ctx) != -EINVAL ||
        kira_gguf_zc_open_fd(mfd, (size_t)(KIRA_GGUF_ZC_MAX_FILE_SIZE + 1ULL), &ctx) != -EINVAL) {
        (void)close(mfd);
        return -10;
    }

    /* Unsealed -> must NOT mmap (mmap_sealed == false) */
    if (kira_gguf_zc_open_fd(mfd, plen, &ctx) != 0 ||
        ctx.mmap_sealed != false || ctx.map_base != NULL) {
        kira_gguf_zc_close(&ctx);
        (void)close(mfd);
        return -11;
    }

    const kira_gguf_vocab_slice_t s_ok = { 0ULL, 24U, 0U };
    const kira_gguf_vocab_slice_t s_bad_utf8 = { 24ULL, 2U, 0U };
    const kira_gguf_vocab_slice_t s_oob = { 20ULL, 10U, 0U };

    if (kira_gguf_zc_validate_vocab_slice(&ctx, &s_ok) != 0 ||
        kira_gguf_zc_validate_vocab_slice(&ctx, &s_bad_utf8) != -EINVAL ||
        kira_gguf_zc_validate_vocab_slice(&ctx, &s_oob) != -EINVAL) {
        kira_gguf_zc_close(&ctx);
        (void)close(mfd);
        return -12;
    }
    kira_gguf_zc_close(&ctx);

    /* Partial seal (F_SEAL_SHRINK only, missing F_SEAL_WRITE) -> must NOT mmap */
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) != 0) {
        (void)close(mfd);
        return -13;
    }
    if (kira_gguf_zc_open_fd(mfd, plen, &ctx) != 0 ||
        ctx.mmap_sealed != false || ctx.map_base != NULL) {
        kira_gguf_zc_close(&ctx);
        (void)close(mfd);
        return -14;
    }
    kira_gguf_zc_close(&ctx);

    /* Full seal (F_SEAL_SHRINK | F_SEAL_WRITE) -> uses mmap_sealed = true */
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) != 0) {
        (void)close(mfd);
        return -15;
    }
    if (kira_gguf_zc_open_fd(mfd, plen, &ctx) != 0 ||
        ctx.mmap_sealed != true || ctx.map_base == NULL) {
        kira_gguf_zc_close(&ctx);
        (void)close(mfd);
        return -16;
    }
    if (kira_gguf_zc_validate_vocab_slice(&ctx, &s_ok) != 0 ||
        kira_gguf_zc_validate_vocab_slice(&ctx, &s_bad_utf8) != -EINVAL ||
        kira_gguf_zc_validate_vocab_slice(&ctx, &s_oob) != -EINVAL) {
        kira_gguf_zc_close(&ctx);
        (void)close(mfd);
        return -17;
    }
    kira_gguf_zc_close(&ctx);
    (void)close(mfd);
#endif

    return 0;
}

/* --------------------------------------------------------------------------
 * Strict GGUF v2/v3 Header, KV & Tensor Bounds Validator
 * Pure C11, 0 B static BSS, integer-overflow & minimum-footprint checked.
 * -------------------------------------------------------------------------- */

int kira_gguf_validate_header_strict(uint32_t magic,
                                     uint32_t version,
                                     uint64_t n_tensors,
                                     uint64_t n_kv,
                                     uint64_t file_size) {
    if (magic != 0x46554747U) {
        return -EINVAL;
    }
    if (version < 2U || version > 3U) {
        return -EINVAL;
    }
    if (n_tensors > KIRA_GGUF_MAX_TENSORS_STRICT ||
        n_kv > KIRA_GGUF_MAX_KV_STRICT) {
        return -EOVERFLOW;
    }
    if (file_size < 24ULL) {
        return -EINVAL;
    }

    uint64_t tensor_bytes = 0ULL;
    uint64_t kv_bytes = 0ULL;
    uint64_t min_footprint = 24ULL;
    if (!kira_gguf_mul_u64_checked(n_tensors, 16ULL, &tensor_bytes) ||
        !kira_gguf_mul_u64_checked(n_kv, 12ULL, &kv_bytes) ||
        !kira_gguf_add_u64_checked(min_footprint, tensor_bytes, &min_footprint) ||
        !kira_gguf_add_u64_checked(min_footprint, kv_bytes, &min_footprint)) {
        return -EOVERFLOW;
    }

    if (file_size > 0ULL && min_footprint > file_size) {
        return -EINVAL;
    }

    return 0;
}

int kira_gguf_w31_selftest(void) {
    /* Valid GGUF v3 header (footprint: 24 + 128*16 + 64*12 = 2840 <= 4096) */
    if (kira_gguf_validate_header_strict(0x46554747U, 3U, 128ULL, 64ULL, 4096ULL) != 0) {
        return -1;
    }

    /* Valid GGUF v2 minimum-size header (24 bytes, 0 tensors, 0 KV) */
    if (kira_gguf_validate_header_strict(0x46554747U, 2U, 0ULL, 0ULL, 24ULL) != 0) {
        return -2;
    }

    /* Bad magic rejected */
    if (kira_gguf_validate_header_strict(0xDEADBEEFU, 3U, 1ULL, 1ULL, 1024ULL) != -EINVAL) {
        return -3;
    }

    /* Unsupported versions 1 and 99 rejected */
    if (kira_gguf_validate_header_strict(0x46554747U, 1U, 1ULL, 1ULL, 1024ULL) != -EINVAL) {
        return -4;
    }
    if (kira_gguf_validate_header_strict(0x46554747U, 99U, 1ULL, 1ULL, 1024ULL) != -EINVAL) {
        return -5;
    }

    /* Integer overflow / strict cap exceeded on n_tensors and n_kv rejected */
    if (kira_gguf_validate_header_strict(0x46554747U, 3U, UINT64_MAX, 0ULL, 4096ULL) != -EOVERFLOW) {
        return -6;
    }
    if (kira_gguf_validate_header_strict(0x46554747U, 3U, 0ULL, UINT64_MAX, 4096ULL) != -EOVERFLOW) {
        return -7;
    }
    if (kira_gguf_validate_header_strict(0x46554747U, 3U,
                                         KIRA_GGUF_MAX_TENSORS_STRICT + 1ULL,
                                         0ULL, 1024ULL * 1024ULL * 16ULL) != -EOVERFLOW) {
        return -8;
    }
    if (kira_gguf_validate_header_strict(0x46554747U, 3U,
                                         0ULL, KIRA_GGUF_MAX_KV_STRICT + 1ULL,
                                         1024ULL * 1024ULL * 16ULL) != -EOVERFLOW) {
        return -9;
    }

    /* Truncated file_size = 16 rejected */
    if (kira_gguf_validate_header_strict(0x46554747U, 3U, 0ULL, 0ULL, 16ULL) != -EINVAL) {
        return -10;
    }

    /* Minimum metadata footprint exceeding file_size rejected (24 + 160 + 120 = 304 > 100) */
    if (kira_gguf_validate_header_strict(0x46554747U, 3U, 10ULL, 10ULL, 100ULL) != -EINVAL) {
        return -11;
    }

    /* Full parser adversarial malformed-payload checks */
    {
        uint8_t raw[160];
        kira_gguf_file_t parsed;
        kira_gguf_writer_t w;

        /* Truncated header and unsupported versions */
        memset(raw, 0, sizeof(raw));
        w.buf = raw; w.cap = sizeof(raw); w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        if (kira_gguf_parse(raw, 0U, &parsed) != KIRA_GGUF_ERR_TRUNCATED ||
            kira_gguf_parse(raw, 23U, &parsed) != KIRA_GGUF_ERR_TRUNCATED) {
            return -12;
        }

        w.buf = raw; w.cap = sizeof(raw); w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, 0xDEADBEEFU);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_MAGIC) {
            return -13;
        }

        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, 4U);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_VERSION) {
            return -14;
        }

        /* Overflowing string length in KV key */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, UINT64_MAX);
        (void)kira_gguf_wr_zeros(&w, 16U);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_LIMIT) {
            return -15;
        }

        /* Overflowing array count in KV value */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'a');
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_TYPE_ARRAY);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_TYPE_UINT32);
        (void)kira_gguf_wr_u64(&w, UINT64_MAX);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_LIMIT) {
            return -16;
        }

        /* Embedded NUL byte in metadata key rejected */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 3ULL);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'k');
        (void)kira_gguf_wr_u8(&w, 0U);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'y');
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_TYPE_UINT8);
        (void)kira_gguf_wr_u8(&w, 1U);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_ARGS) {
            return -17;
        }

        /* Conflicting duplicate general.alignment rejected */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 2ULL);
        (void)kira_gguf_wr_u64(&w, 17ULL);
        (void)kira_gguf_wr_bytes(&w, "general.alignment", 17U);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_TYPE_UINT32);
        (void)kira_gguf_wr_u32(&w, 32U);
        (void)kira_gguf_wr_u64(&w, 17ULL);
        (void)kira_gguf_wr_bytes(&w, "general.alignment", 17U);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_TYPE_UINT32);
        (void)kira_gguf_wr_u32(&w, 64U);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_ALIGNMENT) {
            return -18;
        }

        /* Typed tensor byte-size overflow (F64 elem_count * 8 wraps uint64_t) */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'t');
        (void)kira_gguf_wr_u32(&w, 1U);
        (void)kira_gguf_wr_u64(&w, (UINT64_MAX / 4ULL) + 1ULL);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_GGML_TYPE_F64);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_OVERFLOW) {
            return -19;
        }

        /* Absolute tensor end-offset overflow (data_offset + offset + tensor_bytes wraps) */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'t');
        (void)kira_gguf_wr_u32(&w, 1U);
        (void)kira_gguf_wr_u64(&w, 16ULL);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_GGML_TYPE_F32);
        (void)kira_gguf_wr_u64(&w, UINT64_MAX - 80ULL);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_OVERFLOW) {
            return -20;
        }

        /* Quantized tensor (Q8_0) byte-size overflow rejected */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'q');
        (void)kira_gguf_wr_u32(&w, 1U);
        (void)kira_gguf_wr_u64(&w, UINT64_MAX - 31ULL);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_GGML_TYPE_Q8_0);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_OVERFLOW) {
            return -23;
        }

        /* Quantized tensor (MXFP4) absolute end-offset overflow rejected */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u8(&w, (uint8_t)'m');
        (void)kira_gguf_wr_u32(&w, 1U);
        (void)kira_gguf_wr_u64(&w, 64ULL);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_GGML_TYPE_MXFP4);
        (void)kira_gguf_wr_u64(&w, UINT64_MAX - 80ULL);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_ERR_OVERFLOW) {
            return -24;
        }

        /* Valid metadata string is always NUL-terminated */
        w.pos = 0U;
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_MAGIC);
        (void)kira_gguf_wr_u32(&w, KIRA_GGUF_VERSION_V3);
        (void)kira_gguf_wr_u64(&w, 0ULL);
        (void)kira_gguf_wr_u64(&w, 1ULL);
        (void)kira_gguf_wr_u64(&w, 4ULL);
        (void)kira_gguf_wr_bytes(&w, "arch", 4U);
        (void)kira_gguf_wr_u32(&w, (uint32_t)KIRA_GGUF_TYPE_STRING);
        (void)kira_gguf_wr_u64(&w, 5ULL);
        (void)kira_gguf_wr_bytes(&w, "llama", 5U);
        if (kira_gguf_parse(raw, w.pos, &parsed) != KIRA_GGUF_OK) {
            return -21;
        }
        const kira_gguf_kv_t *kv = kira_gguf_find_kv(&parsed, "arch");
        if (!kv || kv->type != KIRA_GGUF_TYPE_STRING ||
            kv->val.str.len != 5U || kv->val.str.data[5] != '\0' ||
            strcmp(kv->val.str.data, "llama") != 0) {
            kira_gguf_free(&parsed);
            return -22;
        }
        kira_gguf_free(&parsed);
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * Fixed-Arena Allocator & GGUF v3 Header Validator
 * Pure C11, 0 B static BSS, zero malloc/calloc, zero VLAs, overflow-hardened.
 * -------------------------------------------------------------------------- */

static uint32_t kira_w47_rd_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t kira_w47_rd_le64(const uint8_t *p) {
    return ((uint64_t)kira_w47_rd_le32(p)) |
           (((uint64_t)kira_w47_rd_le32(p + 4)) << 32);
}

static void kira_w47_wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_w47_wr_le64(uint8_t *p, uint64_t v) {
    kira_w47_wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    kira_w47_wr_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

int kira_w47_ai_arena_init(kira_w47_ai_arena_t *a, uint8_t *buf, size_t cap) {
    if (a == NULL) {
        return -EINVAL;
    }
    a->base      = NULL;
    a->cap       = 0U;
    a->used      = 0U;
    a->peak      = 0U;
    a->oom_count = 0U;

    if (buf == NULL || cap == 0U) {
        return -EINVAL;
    }
    a->base = buf;
    a->cap  = cap;
    return 0;
}

void *kira_w47_ai_arena_alloc(kira_w47_ai_arena_t *a, size_t bytes, size_t align) {
    if (a == NULL || a->base == NULL || a->cap == 0U) {
        return NULL;
    }
    /* Alignment must be a non-zero power of two */
    if (align == 0U || (align & (align - 1U)) != 0U) {
        return NULL;
    }
    if (bytes == 0U) {
        return NULL;
    }
    if (a->used > a->cap) {
        if (a->oom_count < UINT32_MAX) {
            a->oom_count++;
        }
        return NULL;
    }

    uintptr_t cur_addr = (uintptr_t)(a->base + a->used);
    uintptr_t mask     = (uintptr_t)(align - 1U);
    size_t    misalign = (size_t)(cur_addr & mask);
    size_t    pad      = (misalign == 0U) ? 0U : (align - misalign);

    /* Guard integer overflow on alignment padding and used + bytes */
    if (pad > SIZE_MAX - a->used) {
        if (a->oom_count < UINT32_MAX) {
            a->oom_count++;
        }
        return NULL;
    }
    size_t start = a->used + pad;

    if (bytes > SIZE_MAX - start) {
        if (a->oom_count < UINT32_MAX) {
            a->oom_count++;
        }
        return NULL;
    }
    size_t next_used = start + bytes;

    if (next_used > a->cap) {
        if (a->oom_count < UINT32_MAX) {
            a->oom_count++;
        }
        return NULL;
    }

    a->used = next_used;
    if (a->used > a->peak) {
        a->peak = a->used;
    }
    return (void *)(a->base + start);
}

void kira_w47_ai_arena_reset(kira_w47_ai_arena_t *a) {
    if (a == NULL) {
        return;
    }
    a->used = 0U;
}

int kira_w47_gguf_validate_v3_hdr(const uint8_t *buf,
                                  size_t len,
                                  kira_w47_gguf_v3_hdr_t *out) {
    if (buf == NULL || out == NULL) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));

    if (len < KIRA_W47_GGUF_V3_HDR_BYTES) {
        return -EINVAL;
    }
    if (buf[0] != (uint8_t)'G' || buf[1] != (uint8_t)'G' ||
        buf[2] != (uint8_t)'U' || buf[3] != (uint8_t)'F') {
        return -EINVAL;
    }

    uint32_t version      = kira_w47_rd_le32(buf + 4);
    uint64_t tensor_count = kira_w47_rd_le64(buf + 8);
    uint64_t kv_count     = kira_w47_rd_le64(buf + 16);

    if (version != KIRA_GGUF_VERSION_V3) {
        return -EINVAL;
    }
    if (tensor_count > KIRA_W47_GGUF_MAX_TENSORS ||
        kv_count > KIRA_W47_GGUF_MAX_KVS) {
        return -EOVERFLOW;
    }

    out->version      = version;
    out->tensor_count = tensor_count;
    out->kv_count     = kv_count;
    out->alignment    = KIRA_GGUF_DEFAULT_ALIGNMENT;
    return 0;
}

int kira_w47_gguf_zeroalloc_selftest(void) {
    _Alignas(64) uint8_t backing[512];
    kira_w47_ai_arena_t arena;

    /* 1. Arena init argument validation */
    if (kira_w47_ai_arena_init(NULL, backing, sizeof(backing)) != -EINVAL) {
        return -1;
    }
    if (kira_w47_ai_arena_init(&arena, NULL, sizeof(backing)) != -EINVAL) {
        return -2;
    }
    if (kira_w47_ai_arena_init(&arena, backing, 0U) != -EINVAL) {
        return -3;
    }
    if (kira_w47_ai_arena_init(&arena, backing, sizeof(backing)) != 0) {
        return -4;
    }

    /* 2. Power-of-2 alignment verification */
    void *p1 = kira_w47_ai_arena_alloc(&arena, 1U, 1U);
    void *p2 = kira_w47_ai_arena_alloc(&arena, 16U, 16U);
    void *p3 = kira_w47_ai_arena_alloc(&arena, 32U, 64U);
    if (p1 == NULL || p2 == NULL || p3 == NULL) {
        return -5;
    }
    if (((uintptr_t)p2 & 15U) != 0U || ((uintptr_t)p3 & 63U) != 0U) {
        return -6;
    }
    if (arena.used == 0U || arena.peak != arena.used || arena.oom_count != 0U) {
        return -7;
    }

    /* 3. Non-power-of-2 and zero alignment rejected without bumping oom_count */
    if (kira_w47_ai_arena_alloc(&arena, 16U, 0U) != NULL ||
        kira_w47_ai_arena_alloc(&arena, 16U, 3U) != NULL ||
        kira_w47_ai_arena_alloc(&arena, 16U, 6U) != NULL ||
        arena.oom_count != 0U) {
        return -8;
    }

    /* 4. Integer overflow and OOM guards increment oom_count */
    if (kira_w47_ai_arena_alloc(&arena, SIZE_MAX, 8U) != NULL ||
        arena.oom_count != 1U) {
        return -9;
    }
    if (kira_w47_ai_arena_alloc(&arena, SIZE_MAX - 8U, 16U) != NULL ||
        arena.oom_count != 2U) {
        return -10;
    }
    size_t huge_align = (size_t)1U << (sizeof(size_t) * 8U - 1U);
    if (kira_w47_ai_arena_alloc(&arena, 16U, huge_align) != NULL ||
        arena.oom_count != 3U) {
        return -11;
    }
    if (kira_w47_ai_arena_alloc(&arena, sizeof(backing), 8U) != NULL ||
        arena.oom_count != 4U) {
        return -12;
    }

    /* 5. Peak preservation across reset and buffer reuse */
    size_t peak_before = arena.peak;
    kira_w47_ai_arena_reset(&arena);
    if (arena.used != 0U || arena.peak != peak_before) {
        return -13;
    }
    void *p4 = kira_w47_ai_arena_alloc(&arena, 128U, 64U);
    if (p4 == NULL || ((uintptr_t)p4 & 63U) != 0U || arena.peak < peak_before) {
        return -14;
    }

    /* 6. Valid GGUF v3 header parse */
    uint8_t raw[KIRA_W47_GGUF_V3_HDR_BYTES];
    kira_w47_gguf_v3_hdr_t hdr;
    raw[0] = (uint8_t)'G';
    raw[1] = (uint8_t)'G';
    raw[2] = (uint8_t)'U';
    raw[3] = (uint8_t)'F';
    kira_w47_wr_le32(raw + 4, 3U);
    kira_w47_wr_le64(raw + 8, 128ULL);
    kira_w47_wr_le64(raw + 16, 64ULL);

    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != 0 ||
        hdr.version != 3U || hdr.tensor_count != 128ULL ||
        hdr.kv_count != 64ULL || hdr.alignment != KIRA_GGUF_DEFAULT_ALIGNMENT) {
        return -15;
    }

    /* 7. Truncated and zero-length buffers rejected */
    if (kira_w47_gguf_validate_v3_hdr(raw, 0U, &hdr) != -EINVAL ||
        kira_w47_gguf_validate_v3_hdr(raw, 23U, &hdr) != -EINVAL) {
        return -16;
    }

    /* 8. Bad magic rejected */
    raw[3] = (uint8_t)'X';
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EINVAL) {
        return -17;
    }
    raw[3] = (uint8_t)'F';

    /* 9. Unsupported versions (0, 2, 4, UINT32_MAX) rejected */
    kira_w47_wr_le32(raw + 4, 0U);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EINVAL) {
        return -18;
    }
    kira_w47_wr_le32(raw + 4, 2U);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EINVAL) {
        return -18;
    }
    kira_w47_wr_le32(raw + 4, 4U);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EINVAL) {
        return -19;
    }
    kira_w47_wr_le32(raw + 4, UINT32_MAX);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EINVAL) {
        return -19;
    }
    kira_w47_wr_le32(raw + 4, 3U);

    /* 10. Huge tensor_count and kv_count DoS rejected */
    kira_w47_wr_le64(raw + 8, KIRA_W47_GGUF_MAX_TENSORS + 1ULL);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EOVERFLOW) {
        return -20;
    }
    kira_w47_wr_le64(raw + 8, UINT64_MAX);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EOVERFLOW) {
        return -21;
    }
    kira_w47_wr_le64(raw + 8, 1ULL);

    kira_w47_wr_le64(raw + 16, KIRA_W47_GGUF_MAX_KVS + 1ULL);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EOVERFLOW) {
        return -22;
    }
    kira_w47_wr_le64(raw + 16, UINT64_MAX);
    if (kira_w47_gguf_validate_v3_hdr(raw, sizeof(raw), &hdr) != -EOVERFLOW) {
        return -23;
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * GGUF v3 Header & Tensor Bounds Hardening
 * Pure C11, zero static BSS, zero VLAs, overflow-safe footprint checks.
 * -------------------------------------------------------------------------- */

int kira_gguf_v3_validate_header_bounds(uint32_t magic,
                                        uint32_t version,
                                        uint64_t tensor_count,
                                        uint64_t kv_count,
                                        uint32_t alignment,
                                        uint64_t file_size) {
    if (magic != KIRA_GGUF_MAGIC) {
        return KIRA_GGUF_ERR_MAGIC;
    }
    if (version != KIRA_GGUF_VERSION_V3) {
        return KIRA_GGUF_ERR_VERSION;
    }
    if (alignment < KIRA_GGUF_V3_MIN_ALIGNMENT ||
        alignment > KIRA_GGUF_V3_MAX_ALIGNMENT ||
        !kira_gguf_is_power_of_two(alignment)) {
        return KIRA_GGUF_ERR_ALIGNMENT;
    }
    if (tensor_count > KIRA_GGUF_MAX_TENSORS ||
        kv_count > KIRA_GGUF_MAX_KV) {
        return KIRA_GGUF_ERR_LIMIT;
    }
    if (file_size < KIRA_GGUF_V3_HEADER_BYTES) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }

    uint64_t tensor_min_bytes = 0ULL;
    uint64_t kv_min_bytes = 0ULL;
    uint64_t min_total = KIRA_GGUF_V3_HEADER_BYTES;

    if (!kira_gguf_mul_u64_checked(tensor_count, KIRA_GGUF_V3_MIN_TENSOR_BYTES,
                                   &tensor_min_bytes) ||
        !kira_gguf_mul_u64_checked(kv_count, KIRA_GGUF_V3_MIN_KV_BYTES,
                                   &kv_min_bytes) ||
        !kira_gguf_add_u64_checked(min_total, tensor_min_bytes, &min_total) ||
        !kira_gguf_add_u64_checked(min_total, kv_min_bytes, &min_total)) {
        return KIRA_GGUF_ERR_OVERFLOW;
    }

    if (min_total > file_size) {
        return KIRA_GGUF_ERR_TRUNCATED;
    }

    return KIRA_GGUF_OK;
}

int kira_gguf_v3_bounds_selftest(void) {
    /* 1. Valid minimal GGUF v3 header (24B, 0 tensors, 0 KVs, align 16..65536) */
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            16U, 24ULL) != KIRA_GGUF_OK) {
        return -1;
    }
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            65536U, 24ULL) != KIRA_GGUF_OK) {
        return -2;
    }

    /* 2. Valid populated header at exact minimum footprint: 24 + 10*32 + 5*13 = 409 */
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 10ULL, 5ULL,
                                            32U, 409ULL) != KIRA_GGUF_OK) {
        return -3;
    }

    /* 3. Exact boundary counts (65536 tensors, 65536 KVs) accepted with sufficient size */
    const uint64_t max_min_size =
        KIRA_GGUF_V3_HEADER_BYTES +
        (KIRA_GGUF_MAX_TENSORS * KIRA_GGUF_V3_MIN_TENSOR_BYTES) +
        (KIRA_GGUF_MAX_KV * KIRA_GGUF_V3_MIN_KV_BYTES);
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U,
                                            KIRA_GGUF_MAX_TENSORS,
                                            KIRA_GGUF_MAX_KV,
                                            32U, max_min_size) != KIRA_GGUF_OK) {
        return -4;
    }

    /* 4. Bad magic rejected */
    if (kira_gguf_v3_validate_header_bounds(0xDEADBEEFU, 3U, 0ULL, 0ULL,
                                            32U, 64ULL) != KIRA_GGUF_ERR_MAGIC) {
        return -5;
    }

    /* 5. Non-v3 versions (0, 2, 4, UINT32_MAX) rejected */
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 0U, 0ULL, 0ULL,
                                            32U, 64ULL) != KIRA_GGUF_ERR_VERSION ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 2U, 0ULL, 0ULL,
                                            32U, 64ULL) != KIRA_GGUF_ERR_VERSION ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 4U, 0ULL, 0ULL,
                                            32U, 64ULL) != KIRA_GGUF_ERR_VERSION ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, UINT32_MAX, 0ULL, 0ULL,
                                            32U, 64ULL) != KIRA_GGUF_ERR_VERSION) {
        return -6;
    }

    /* 6. Invalid alignment (0, 8, non-power-of-two, 131072) rejected */
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            0U, 64ULL) != KIRA_GGUF_ERR_ALIGNMENT ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            8U, 64ULL) != KIRA_GGUF_ERR_ALIGNMENT ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            24U, 64ULL) != KIRA_GGUF_ERR_ALIGNMENT ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            131072U, 64ULL) != KIRA_GGUF_ERR_ALIGNMENT) {
        return -7;
    }

    /* 7. Excessive tensor_count / kv_count rejected */
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U,
                                            KIRA_GGUF_MAX_TENSORS + 1ULL, 0ULL,
                                            32U, UINT64_MAX) != KIRA_GGUF_ERR_LIMIT ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U,
                                            UINT64_MAX, 0ULL,
                                            32U, UINT64_MAX) != KIRA_GGUF_ERR_LIMIT ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U,
                                            0ULL, KIRA_GGUF_MAX_KV + 1ULL,
                                            32U, UINT64_MAX) != KIRA_GGUF_ERR_LIMIT ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U,
                                            0ULL, UINT64_MAX,
                                            32U, UINT64_MAX) != KIRA_GGUF_ERR_LIMIT) {
        return -8;
    }

    /* 8. Truncated header and insufficient file_size for declared metadata rejected */
    if (kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 0ULL, 0ULL,
                                            32U, 23ULL) != KIRA_GGUF_ERR_TRUNCATED ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U, 10ULL, 5ULL,
                                            32U, 408ULL) != KIRA_GGUF_ERR_TRUNCATED ||
        kira_gguf_v3_validate_header_bounds(KIRA_GGUF_MAGIC, 3U,
                                            KIRA_GGUF_MAX_TENSORS,
                                            KIRA_GGUF_MAX_KV,
                                            32U, max_min_size - 1ULL) != KIRA_GGUF_ERR_TRUNCATED) {
        return -9;
    }

    return KIRA_GGUF_OK;
}
