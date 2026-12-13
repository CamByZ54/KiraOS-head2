/*
 * KiraOS Wave 45 Team 4 (W4 Kira-CaMeLTaint)
 * CaMeL-inspired dual-LLM capability & data-flow taint tracker for KiraMCP v2.
 *
 * Pure ISO C11 (-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3)
 * Zero heap allocation, 0 B static mutable .bss (all state is caller-owned).
 */

#include "kira_w45_camel_taint.h"

#include <string.h>

#define KIRA_W45_CAMEL_MAGIC   0x4B434D4CU /* "KCML" */
#define KIRA_SHA256_BLOCK_LEN  64U
#define KIRA_SHA256_DIGEST_LEN 32U
#define KIRA_CAP_PAYLOAD_LEN   44U /* 16B domain + 4B val + 4B sink + 4B mask + 8B nonce + 8B exp */

/* Read-only constants (.rodata only; 0 B static mutable .bss). */
static const uint32_t KIRA_SHA256_IV[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
};

static const uint32_t KIRA_SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static const uint8_t KIRA_CAP_DOMAIN[16] = {
    'K', 'I', 'R', 'A', '-', 'W', '4', '5',
    '-', 'C', 'A', 'M', 'E', 'L', 'V', '1'
};

typedef struct kira_sha256_state {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t  buf[KIRA_SHA256_BLOCK_LEN];
    size_t   buf_len;
} kira_sha256_state_t;

static void kira_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

static void kira_inc_u32_sat(uint32_t *counter) {
    if (*counter < UINT32_MAX) {
        (*counter)++;
    }
}

static bool kira_is_valid_taint(uint32_t taint_mask) {
    return (taint_mask != KIRA_TAINT_NONE) &&
           ((taint_mask & ~KIRA_TAINT_VALID_MASK) == 0U);
}

static uint32_t kira_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static uint32_t kira_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void kira_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void kira_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFU);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

static void kira_sha256_compress(kira_sha256_state_t *st,
                                 const uint8_t block[KIRA_SHA256_BLOCK_LEN]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = kira_load_be32(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = kira_rotr32(w[i - 15U], 7U) ^
                      kira_rotr32(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3);
        uint32_t s1 = kira_rotr32(w[i - 2U], 17U) ^
                      kira_rotr32(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = st->h[0];
    uint32_t b = st->h[1];
    uint32_t c = st->h[2];
    uint32_t d = st->h[3];
    uint32_t e = st->h[4];
    uint32_t f = st->h[5];
    uint32_t g = st->h[6];
    uint32_t h = st->h[7];

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1 = kira_rotr32(e, 6U) ^ kira_rotr32(e, 11U) ^ kira_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + KIRA_SHA256_K[i] + w[i];
        uint32_t S0 = kira_rotr32(a, 2U) ^ kira_rotr32(a, 13U) ^ kira_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    st->h[0] += a;
    st->h[1] += b;
    st->h[2] += c;
    st->h[3] += d;
    st->h[4] += e;
    st->h[5] += f;
    st->h[6] += g;
    st->h[7] += h;
}

static void kira_sha256_init(kira_sha256_state_t *st) {
    memcpy(st->h, KIRA_SHA256_IV, sizeof(st->h));
    st->total_len = 0U;
    st->buf_len = 0U;
    memset(st->buf, 0, sizeof(st->buf));
}

static void kira_sha256_update(kira_sha256_state_t *st,
                               const uint8_t *data,
                               size_t len) {
    if ((data == NULL) || (len == 0U)) {
        return;
    }

    size_t offset = 0U;
    st->total_len += (uint64_t)len;

    if (st->buf_len > 0U) {
        size_t need = KIRA_SHA256_BLOCK_LEN - st->buf_len;
        size_t take = (len < need) ? len : need;
        if (take > 0U) {
            memcpy(st->buf + st->buf_len, data, take);
            st->buf_len += take;
            offset += take;
        }
        if (st->buf_len == KIRA_SHA256_BLOCK_LEN) {
            kira_sha256_compress(st, st->buf);
            st->buf_len = 0U;
        }
    }

    while ((len - offset) >= KIRA_SHA256_BLOCK_LEN) {
        kira_sha256_compress(st, data + offset);
        offset += KIRA_SHA256_BLOCK_LEN;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(st->buf, data + offset, rem);
        st->buf_len = rem;
    }
}

static void kira_sha256_final(kira_sha256_state_t *st,
                              uint8_t out[KIRA_SHA256_DIGEST_LEN]) {
    uint64_t bit_len = st->total_len * 8U;
    st->buf[st->buf_len++] = 0x80U;

    if (st->buf_len > 56U) {
        memset(st->buf + st->buf_len, 0, KIRA_SHA256_BLOCK_LEN - st->buf_len);
        kira_sha256_compress(st, st->buf);
        st->buf_len = 0U;
    }

    memset(st->buf + st->buf_len, 0, 56U - st->buf_len);
    kira_store_be64(st->buf + 56U, bit_len);
    kira_sha256_compress(st, st->buf);

    for (size_t i = 0U; i < 8U; ++i) {
        kira_store_be32(out + (i * 4U), st->h[i]);
    }
}

static void kira_hmac_sha256(const uint8_t key[KIRA_W45_CAMEL_KEY_LEN],
                             const uint8_t *msg,
                             size_t msg_len,
                             uint8_t out[KIRA_SHA256_DIGEST_LEN]) {
    uint8_t ipad[KIRA_SHA256_BLOCK_LEN];
    uint8_t opad[KIRA_SHA256_BLOCK_LEN];
    uint8_t inner[KIRA_SHA256_DIGEST_LEN];
    kira_sha256_state_t st;

    for (size_t i = 0U; i < KIRA_SHA256_BLOCK_LEN; ++i) {
        uint8_t k = (i < KIRA_W45_CAMEL_KEY_LEN) ? key[i] : 0U;
        ipad[i] = (uint8_t)(k ^ 0x36U);
        opad[i] = (uint8_t)(k ^ 0x5cU);
    }

    kira_sha256_init(&st);
    kira_sha256_update(&st, ipad, sizeof(ipad));
    kira_sha256_update(&st, msg, msg_len);
    kira_sha256_final(&st, inner);

    kira_sha256_init(&st);
    kira_sha256_update(&st, opad, sizeof(opad));
    kira_sha256_update(&st, inner, sizeof(inner));
    kira_sha256_final(&st, out);

    kira_secure_zero(ipad, sizeof(ipad));
    kira_secure_zero(opad, sizeof(opad));
    kira_secure_zero(inner, sizeof(inner));
    kira_secure_zero(&st, sizeof(st));
}

static bool kira_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0U;
}

static bool kira_is_valid_sink(kira_w45_sink_class_t sink) {
    switch (sink) {
        case KIRA_SINK_READ_ONLY:
        case KIRA_SINK_EXEC_SHELL:
        case KIRA_SINK_NET_EGRESS:
        case KIRA_SINK_APPLE_TCC_KEYCHAIN:
            return true;
        default:
            return false;
    }
}

static bool kira_is_ctx_ready(const kira_w45_camel_ctx_t *ctx) {
    return (ctx != NULL) && (ctx->magic == KIRA_W45_CAMEL_MAGIC);
}

static int kira_find_val_slot(const kira_w45_camel_ctx_t *ctx,
                              uint32_t val_id) {
    if ((ctx == NULL) || (val_id == KIRA_W45_CAMEL_INVALID_VAL_ID)) {
        return -1;
    }
    int found = -1;
    for (size_t i = 0U; i < KIRA_W45_CAMEL_MAX_VALUES; ++i) {
        if ((ctx->values[i].in_use != 0U) && (ctx->values[i].id == val_id)) {
            if (found >= 0) {
                /* Ambiguous duplicate val_id slot shadowing -> fail closed */
                return -1;
            }
            found = (int)i;
        }
    }
    return found;
}

static const kira_w45_camel_val_t *kira_find_val(const kira_w45_camel_ctx_t *ctx,
                                                 uint32_t val_id) {
    int slot = kira_find_val_slot(ctx, val_id);
    if (slot < 0) {
        return NULL;
    }
    return &ctx->values[(size_t)slot];
}

/*
 * Iteratively verify monotonic taint lineage for a registered value slot.
 * Rejects cyclic lineage, missing/partial parents, out-of-range taint labels,
 * and any downgrade/laundering where a derived entry drops ancestor taint bits.
 */
static bool kira_verify_lineage_monotonic(const kira_w45_camel_ctx_t *ctx,
                                          size_t root_slot,
                                          uint32_t *out_effective_taint) {
    if ((ctx == NULL) || (root_slot >= KIRA_W45_CAMEL_MAX_VALUES)) {
        return false;
    }

    uint8_t color[KIRA_W45_CAMEL_MAX_VALUES];
    uint8_t stack_slot[KIRA_W45_CAMEL_MAX_VALUES];
    uint8_t stack_step[KIRA_W45_CAMEL_MAX_VALUES];
    uint32_t eff_taint[KIRA_W45_CAMEL_MAX_VALUES];
    size_t sp = 0U;

    memset(color, 0, sizeof(color));
    memset(eff_taint, 0, sizeof(eff_taint));

    color[root_slot] = 1U;
    stack_slot[sp] = (uint8_t)root_slot;
    stack_step[sp] = 0U;
    sp++;

    while (sp > 0U) {
        size_t top = sp - 1U;
        size_t idx = stack_slot[top];
        const kira_w45_camel_val_t *v = &ctx->values[idx];

        if ((v->in_use != 1U) || (v->id == KIRA_W45_CAMEL_INVALID_VAL_ID) ||
            !kira_is_valid_taint(v->taint_mask)) {
            return false;
        }

        bool has_pa = (v->parent_a != KIRA_W45_CAMEL_INVALID_VAL_ID);
        bool has_pb = (v->parent_b != KIRA_W45_CAMEL_INVALID_VAL_ID);
        if (has_pa != has_pb) {
            return false;
        }

        if (!has_pa) {
            eff_taint[idx] = v->taint_mask;
            color[idx] = 2U;
            sp--;
            continue;
        }

        if (stack_step[top] < 2U) {
            uint32_t pid = (stack_step[top] == 0U) ? v->parent_a : v->parent_b;
            stack_step[top]++;

            int pslot = kira_find_val_slot(ctx, pid);
            if (pslot < 0) {
                return false;
            }
            size_t pidx = (size_t)pslot;
            if (color[pidx] == 1U) {
                return false;
            }
            if (color[pidx] == 0U) {
                if (sp >= KIRA_W45_CAMEL_MAX_VALUES) {
                    return false;
                }
                color[pidx] = 1U;
                stack_slot[sp] = (uint8_t)pidx;
                stack_step[sp] = 0U;
                sp++;
            }
            continue;
        }

        int slot_a = kira_find_val_slot(ctx, v->parent_a);
        int slot_b = kira_find_val_slot(ctx, v->parent_b);
        if ((slot_a < 0) || (slot_b < 0) ||
            (color[(size_t)slot_a] != 2U) || (color[(size_t)slot_b] != 2U)) {
            return false;
        }
        uint32_t expected = kira_w45_camel_merge_taint(eff_taint[(size_t)slot_a],
                                                       eff_taint[(size_t)slot_b]);
        if (!kira_is_valid_taint(expected)) {
            return false;
        }
        if ((v->taint_mask & expected) != expected) {
            return false;
        }
        eff_taint[idx] = kira_w45_camel_merge_taint(v->taint_mask, expected);
        color[idx] = 2U;
        sp--;
    }

    if (out_effective_taint != NULL) {
        *out_effective_taint = eff_taint[root_slot];
    }
    return true;
}

static void kira_encode_cap_payload(uint32_t val_id,
                                    uint32_t sink,
                                    uint32_t approved_taint_mask,
                                    uint64_t nonce,
                                    uint64_t expires_tick,
                                    uint8_t out[KIRA_CAP_PAYLOAD_LEN]) {
    memcpy(out, KIRA_CAP_DOMAIN, sizeof(KIRA_CAP_DOMAIN));
    kira_store_be32(out + 16U, val_id);
    kira_store_be32(out + 20U, sink);
    kira_store_be32(out + 24U, approved_taint_mask);
    kira_store_be64(out + 28U, nonce);
    kira_store_be64(out + 36U, expires_tick);
}

static int kira_register_internal(kira_w45_camel_ctx_t *ctx,
                                  uint32_t taint_mask,
                                  uint32_t parent_a,
                                  uint32_t parent_b,
                                  uint32_t *out_val_id) {
    if (out_val_id != NULL) {
        *out_val_id = KIRA_W45_CAMEL_INVALID_VAL_ID;
    }
    if (!kira_is_ctx_ready(ctx)) {
        return KIRA_CAMEL_DENY_UNINITIALIZED;
    }
    if (out_val_id == NULL) {
        return KIRA_CAMEL_DENY_INVALID_ARG;
    }
    if (!kira_is_valid_taint(taint_mask)) {
        return KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE;
    }

    for (size_t i = 0U; i < KIRA_W45_CAMEL_MAX_VALUES; ++i) {
        if (ctx->values[i].in_use == 0U) {
            uint32_t assigned = KIRA_W45_CAMEL_INVALID_VAL_ID;
            for (size_t attempt = 0U; attempt <= KIRA_W45_CAMEL_MAX_VALUES; ++attempt) {
                if (ctx->next_id == KIRA_W45_CAMEL_INVALID_VAL_ID) {
                    ctx->next_id = 1U;
                }
                uint32_t candidate = ctx->next_id++;
                if (kira_find_val(ctx, candidate) == NULL) {
                    assigned = candidate;
                    break;
                }
            }
            if (assigned == KIRA_W45_CAMEL_INVALID_VAL_ID) {
                return KIRA_CAMEL_DENY_TABLE_FULL;
            }
            ctx->values[i].id = assigned;
            ctx->values[i].taint_mask = taint_mask;
            ctx->values[i].parent_a = parent_a;
            ctx->values[i].parent_b = parent_b;
            ctx->values[i].in_use = 1U;
            kira_inc_u32_sat(&ctx->count);
            *out_val_id = assigned;
            return KIRA_CAMEL_ALLOW;
        }
    }

    return KIRA_CAMEL_DENY_TABLE_FULL;
}

int kira_w45_camel_init(kira_w45_camel_ctx_t *ctx,
                        const uint8_t *user_cap_key,
                        size_t key_len) {
    if (ctx == NULL) {
        return KIRA_CAMEL_DENY_INVALID_ARG;
    }
    if (((user_cap_key == NULL) && (key_len > 0U)) ||
        ((user_cap_key != NULL) && (key_len == 0U)) ||
        ((uint64_t)key_len > (UINT64_MAX / 8U))) {
        return KIRA_CAMEL_DENY_INVALID_ARG;
    }

    kira_secure_zero(ctx, sizeof(*ctx));
    ctx->magic = KIRA_W45_CAMEL_MAGIC;
    ctx->next_id = 1U;

    if ((user_cap_key != NULL) && (key_len > 0U)) {
        if (key_len <= KIRA_W45_CAMEL_KEY_LEN) {
            memcpy(ctx->user_cap_key, user_cap_key, key_len);
        } else {
            kira_sha256_state_t st;
            kira_sha256_init(&st);
            kira_sha256_update(&st, user_cap_key, key_len);
            kira_sha256_final(&st, ctx->user_cap_key);
            kira_secure_zero(&st, sizeof(st));
        }
        ctx->has_cap_key = 1U;
    }

    return KIRA_CAMEL_ALLOW;
}

int kira_w45_camel_register_val(kira_w45_camel_ctx_t *ctx,
                                uint32_t taint_mask,
                                uint32_t *out_val_id) {
    return kira_register_internal(ctx,
                                  taint_mask,
                                  KIRA_W45_CAMEL_INVALID_VAL_ID,
                                  KIRA_W45_CAMEL_INVALID_VAL_ID,
                                  out_val_id);
}

uint32_t kira_w45_camel_merge_taint(uint32_t a, uint32_t b) {
    return a | b;
}

int kira_w45_camel_derive_val(kira_w45_camel_ctx_t *ctx,
                              uint32_t val_a,
                              uint32_t val_b,
                              uint32_t *out_val_id) {
    if (out_val_id != NULL) {
        *out_val_id = KIRA_W45_CAMEL_INVALID_VAL_ID;
    }
    if (!kira_is_ctx_ready(ctx)) {
        return KIRA_CAMEL_DENY_UNINITIALIZED;
    }
    if (out_val_id == NULL) {
        return KIRA_CAMEL_DENY_INVALID_ARG;
    }

    int slot_a = kira_find_val_slot(ctx, val_a);
    int slot_b = kira_find_val_slot(ctx, val_b);
    if ((slot_a < 0) || (slot_b < 0)) {
        return KIRA_CAMEL_DENY_UNKNOWN_VALUE;
    }

    uint32_t taint_a = KIRA_TAINT_NONE;
    uint32_t taint_b = KIRA_TAINT_NONE;
    if (!kira_verify_lineage_monotonic(ctx, (size_t)slot_a, &taint_a) ||
        !kira_verify_lineage_monotonic(ctx, (size_t)slot_b, &taint_b)) {
        return KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE;
    }

    uint32_t merged = kira_w45_camel_merge_taint(taint_a, taint_b);
    return kira_register_internal(ctx, merged, val_a, val_b, out_val_id);
}

int kira_w45_camel_get_taint(const kira_w45_camel_ctx_t *ctx,
                             uint32_t val_id,
                             uint32_t *out_taint_mask) {
    if (out_taint_mask != NULL) {
        *out_taint_mask = KIRA_TAINT_NONE;
    }
    if (!kira_is_ctx_ready(ctx)) {
        return KIRA_CAMEL_DENY_UNINITIALIZED;
    }
    if (out_taint_mask == NULL) {
        return KIRA_CAMEL_DENY_INVALID_ARG;
    }

    int slot = kira_find_val_slot(ctx, val_id);
    if (slot < 0) {
        return KIRA_CAMEL_DENY_UNKNOWN_VALUE;
    }

    uint32_t taint = KIRA_TAINT_NONE;
    if (!kira_verify_lineage_monotonic(ctx, (size_t)slot, &taint)) {
        return KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE;
    }

    *out_taint_mask = taint;
    return KIRA_CAMEL_ALLOW;
}

int kira_w45_camel_sign_cap_token(const kira_w45_camel_ctx_t *ctx,
                                  uint32_t val_id,
                                  kira_w45_sink_class_t sink,
                                  uint32_t approved_taint_mask,
                                  uint64_t nonce,
                                  uint64_t expires_tick,
                                  kira_w45_camel_cap_token_t *out_token) {
    if (out_token != NULL) {
        memset(out_token, 0, sizeof(*out_token));
    }
    if (!kira_is_ctx_ready(ctx)) {
        return KIRA_CAMEL_DENY_UNINITIALIZED;
    }
    if ((out_token == NULL) || (ctx->has_cap_key != 1U)) {
        return KIRA_CAMEL_DENY_INVALID_CAP_TOKEN;
    }
    if (!kira_is_valid_sink(sink)) {
        return KIRA_CAMEL_DENY_UNKNOWN_SINK;
    }
    if (!kira_is_valid_taint(approved_taint_mask)) {
        return KIRA_CAMEL_DENY_INVALID_ARG;
    }
    if ((sink == KIRA_SINK_NET_EGRESS) &&
        ((approved_taint_mask & (uint32_t)KIRA_TAINT_SECRET_VAULT) != 0U)) {
        return KIRA_CAMEL_DENY_SECRET_EGRESS;
    }

    int slot = kira_find_val_slot(ctx, val_id);
    if (slot < 0) {
        return KIRA_CAMEL_DENY_UNKNOWN_VALUE;
    }

    uint32_t taint = KIRA_TAINT_NONE;
    if (!kira_verify_lineage_monotonic(ctx, (size_t)slot, &taint)) {
        return KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE;
    }
    if ((sink == KIRA_SINK_NET_EGRESS) &&
        ((taint & (uint32_t)KIRA_TAINT_SECRET_VAULT) != 0U)) {
        return KIRA_CAMEL_DENY_SECRET_EGRESS;
    }

    uint8_t payload[KIRA_CAP_PAYLOAD_LEN];
    kira_encode_cap_payload(val_id,
                            (uint32_t)sink,
                            approved_taint_mask,
                            nonce,
                            expires_tick,
                            payload);

    out_token->val_id = val_id;
    out_token->sink = (uint32_t)sink;
    out_token->approved_taint_mask = approved_taint_mask;
    out_token->nonce = nonce;
    out_token->expires_tick = expires_tick;
    kira_hmac_sha256(ctx->user_cap_key,
                     payload,
                     sizeof(payload),
                     out_token->signature);
    kira_secure_zero(payload, sizeof(payload));
    return KIRA_CAMEL_ALLOW;
}

static bool kira_verify_cap_token(const kira_w45_camel_ctx_t *ctx,
                                  uint32_t val_id,
                                  kira_w45_sink_class_t sink,
                                  uint32_t required_untrusted_bits,
                                  const kira_w45_camel_cap_token_t *cap_token) {
    if ((ctx == NULL) || (ctx->has_cap_key != 1U) || (cap_token == NULL)) {
        return false;
    }
    if (!kira_is_valid_sink(sink) || (required_untrusted_bits == 0U)) {
        return false;
    }
    if ((cap_token->val_id != val_id) ||
        (cap_token->sink != (uint32_t)sink)) {
        return false;
    }
    if (!kira_is_valid_taint(cap_token->approved_taint_mask)) {
        return false;
    }
    if ((sink == KIRA_SINK_NET_EGRESS) &&
        ((cap_token->approved_taint_mask & (uint32_t)KIRA_TAINT_SECRET_VAULT) != 0U)) {
        return false;
    }
    if ((cap_token->approved_taint_mask & required_untrusted_bits) !=
        required_untrusted_bits) {
        return false;
    }
    if ((cap_token->expires_tick != 0U) &&
        (ctx->current_tick > cap_token->expires_tick)) {
        return false;
    }

    uint8_t payload[KIRA_CAP_PAYLOAD_LEN];
    uint8_t expected_sig[KIRA_SHA256_DIGEST_LEN];
    kira_encode_cap_payload(cap_token->val_id,
                            cap_token->sink,
                            cap_token->approved_taint_mask,
                            cap_token->nonce,
                            cap_token->expires_tick,
                            payload);
    kira_hmac_sha256(ctx->user_cap_key, payload, sizeof(payload), expected_sig);

    bool match = kira_ct_memeq(expected_sig,
                               cap_token->signature,
                               KIRA_W45_CAMEL_CAP_SIG_LEN);
    kira_secure_zero(expected_sig, sizeof(expected_sig));
    kira_secure_zero(payload, sizeof(payload));
    return match;
}

int kira_w45_camel_check_sink(kira_w45_camel_ctx_t *ctx,
                              uint32_t val_id,
                              kira_w45_sink_class_t sink,
                              const kira_w45_camel_cap_token_t *cap_token) {
    if (!kira_is_ctx_ready(ctx)) {
        return KIRA_CAMEL_DENY_UNINITIALIZED;
    }
    if (!kira_is_valid_sink(sink)) {
        kira_inc_u32_sat(&ctx->denied_count);
        return KIRA_CAMEL_DENY_UNKNOWN_SINK;
    }

    int slot = kira_find_val_slot(ctx, val_id);
    if (slot < 0) {
        kira_inc_u32_sat(&ctx->denied_count);
        return KIRA_CAMEL_DENY_UNKNOWN_VALUE;
    }

    uint32_t taint = KIRA_TAINT_NONE;
    if (!kira_verify_lineage_monotonic(ctx, (size_t)slot, &taint)) {
        kira_inc_u32_sat(&ctx->denied_count);
        return KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE;
    }

    /* Absolute fail-closed rule: SECRET_VAULT MUST ALWAYS be denied at NET_EGRESS. */
    if ((sink == KIRA_SINK_NET_EGRESS) &&
        ((taint & (uint32_t)KIRA_TAINT_SECRET_VAULT) != 0U)) {
        kira_inc_u32_sat(&ctx->denied_count);
        return KIRA_CAMEL_DENY_SECRET_EGRESS;
    }

    if (sink == KIRA_SINK_READ_ONLY) {
        kira_inc_u32_sat(&ctx->allowed_count);
        return KIRA_CAMEL_ALLOW;
    }

    /* Privileged sinks: EXEC_SHELL, NET_EGRESS, APPLE_TCC_KEYCHAIN. */
    uint32_t untrusted_bits = taint & KIRA_TAINT_UNTRUSTED_MASK;
    if (untrusted_bits != 0U) {
        if (cap_token == NULL) {
            kira_inc_u32_sat(&ctx->denied_count);
            return KIRA_CAMEL_DENY_UNTRUSTED_SINK;
        }
        if (!kira_verify_cap_token(ctx, val_id, sink, untrusted_bits, cap_token)) {
            kira_inc_u32_sat(&ctx->denied_count);
            return KIRA_CAMEL_DENY_INVALID_CAP_TOKEN;
        }
    }

    kira_inc_u32_sat(&ctx->allowed_count);
    return KIRA_CAMEL_ALLOW;
}

int kira_w45_camel_selftest(void) {
    static const uint8_t test_key[32] = {
        0x4B, 0x69, 0x72, 0x61, 0x4F, 0x53, 0x2D, 0x57,
        0x34, 0x35, 0x2D, 0x43, 0x61, 0x4D, 0x65, 0x4C,
        0x2D, 0x54, 0x61, 0x69, 0x6E, 0x74, 0x2D, 0x4B,
        0x65, 0x79, 0x2D, 0x32, 0x30, 0x32, 0x36, 0x21
    };

    kira_w45_camel_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    /* 1. Uninitialized context must fail closed. */
    if (kira_w45_camel_check_sink(&ctx, 1U, KIRA_SINK_READ_ONLY, NULL) !=
        KIRA_CAMEL_DENY_UNINITIALIZED) {
        return -1;
    }

    /* 2. Valid initialization. */
    if (kira_w45_camel_init(&ctx, test_key, sizeof(test_key)) != KIRA_CAMEL_ALLOW) {
        return -2;
    }
    ctx.current_tick = 100U;

    /* 3. Register provenance values. */
    uint32_t v_user = 0U;
    uint32_t v_tool = 0U;
    uint32_t v_web = 0U;
    uint32_t v_secret = 0U;

    if (kira_w45_camel_register_val(&ctx, KIRA_TAINT_USER_TRUSTED, &v_user) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_register_val(&ctx, KIRA_TAINT_TOOL_UNTRUSTED, &v_tool) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_register_val(&ctx, KIRA_TAINT_WEB_UNTRUSTED, &v_web) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_register_val(&ctx, KIRA_TAINT_SECRET_VAULT, &v_secret) != KIRA_CAMEL_ALLOW) {
        return -3;
    }

    /* 4. USER_TRUSTED allowed at all 4 sinks. */
    if (kira_w45_camel_check_sink(&ctx, v_user, KIRA_SINK_READ_ONLY, NULL) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_user, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_user, KIRA_SINK_NET_EGRESS, NULL) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_user, KIRA_SINK_APPLE_TCC_KEYCHAIN, NULL) != KIRA_CAMEL_ALLOW) {
        return -4;
    }

    /* 5. TOOL_UNTRUSTED & WEB_UNTRUSTED allowed at READ_ONLY, denied at privileged sinks. */
    if (kira_w45_camel_check_sink(&ctx, v_tool, KIRA_SINK_READ_ONLY, NULL) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_web, KIRA_SINK_READ_ONLY, NULL) != KIRA_CAMEL_ALLOW) {
        return -5;
    }
    if (kira_w45_camel_check_sink(&ctx, v_tool, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_tool, KIRA_SINK_NET_EGRESS, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_tool, KIRA_SINK_APPLE_TCC_KEYCHAIN, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_web, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_web, KIRA_SINK_NET_EGRESS, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_web, KIRA_SINK_APPLE_TCC_KEYCHAIN, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK) {
        return -6;
    }

    /* 6. Monotonic taint propagation via merge_taint (bitwise OR) and derive_val. */
    uint32_t merged_mask = kira_w45_camel_merge_taint(KIRA_TAINT_USER_TRUSTED, KIRA_TAINT_WEB_UNTRUSTED);
    if (merged_mask != ((uint32_t)KIRA_TAINT_USER_TRUSTED | (uint32_t)KIRA_TAINT_WEB_UNTRUSTED)) {
        return -7;
    }
    uint32_t v_user_web = 0U;
    if (kira_w45_camel_derive_val(&ctx, v_user, v_web, &v_user_web) != KIRA_CAMEL_ALLOW) {
        return -8;
    }
    uint32_t queried_taint = 0U;
    if (kira_w45_camel_get_taint(&ctx, v_user_web, &queried_taint) != KIRA_CAMEL_ALLOW ||
        queried_taint != merged_mask) {
        return -9;
    }
    if (kira_w45_camel_check_sink(&ctx, v_user_web, KIRA_SINK_EXEC_SHELL, NULL) !=
        KIRA_CAMEL_DENY_UNTRUSTED_SINK) {
        return -10;
    }

    /* 7. Signed user capability token allows untrusted value at approved sink. */
    kira_w45_camel_cap_token_t tok;
    if (kira_w45_camel_sign_cap_token(&ctx,
                                      v_user_web,
                                      KIRA_SINK_EXEC_SHELL,
                                      KIRA_TAINT_WEB_UNTRUSTED,
                                      1001U,
                                      200U,
                                      &tok) != KIRA_CAMEL_ALLOW) {
        return -11;
    }
    if (kira_w45_camel_check_sink(&ctx, v_user_web, KIRA_SINK_EXEC_SHELL, &tok) !=
        KIRA_CAMEL_ALLOW) {
        return -12;
    }

    /* 8. Token scoped to EXEC_SHELL must fail at NET_EGRESS & APPLE_TCC_KEYCHAIN. */
    if (kira_w45_camel_check_sink(&ctx, v_user_web, KIRA_SINK_NET_EGRESS, &tok) !=
        KIRA_CAMEL_DENY_INVALID_CAP_TOKEN ||
        kira_w45_camel_check_sink(&ctx, v_user_web, KIRA_SINK_APPLE_TCC_KEYCHAIN, &tok) !=
        KIRA_CAMEL_DENY_INVALID_CAP_TOKEN) {
        return -13;
    }

    /* 9. Tampered token signature must fail closed. */
    kira_w45_camel_cap_token_t bad_tok = tok;
    bad_tok.signature[0] ^= 0x01U;
    if (kira_w45_camel_check_sink(&ctx, v_user_web, KIRA_SINK_EXEC_SHELL, &bad_tok) !=
        KIRA_CAMEL_DENY_INVALID_CAP_TOKEN) {
        return -14;
    }

    /* 10. Expired token must fail closed. */
    ctx.current_tick = 201U;
    if (kira_w45_camel_check_sink(&ctx, v_user_web, KIRA_SINK_EXEC_SHELL, &tok) !=
        KIRA_CAMEL_DENY_INVALID_CAP_TOKEN) {
        return -15;
    }
    ctx.current_tick = 100U;

    /* 11. SECRET_VAULT MUST ALWAYS be denied at NET_EGRESS (even merged or with token). */
    uint32_t v_user_secret = 0U;
    if (kira_w45_camel_derive_val(&ctx, v_user, v_secret, &v_user_secret) != KIRA_CAMEL_ALLOW) {
        return -16;
    }
    if (kira_w45_camel_check_sink(&ctx, v_secret, KIRA_SINK_NET_EGRESS, NULL) !=
        KIRA_CAMEL_DENY_SECRET_EGRESS ||
        kira_w45_camel_check_sink(&ctx, v_user_secret, KIRA_SINK_NET_EGRESS, &tok) !=
        KIRA_CAMEL_DENY_SECRET_EGRESS) {
        return -17;
    }
    if (kira_w45_camel_sign_cap_token(&ctx,
                                      v_secret,
                                      KIRA_SINK_NET_EGRESS,
                                      KIRA_TAINT_SECRET_VAULT,
                                      1002U,
                                      200U,
                                      &tok) != KIRA_CAMEL_DENY_SECRET_EGRESS) {
        return -18;
    }
    /* SECRET_VAULT without untrusted taint is still allowed at READ_ONLY and KEYCHAIN. */
    if (kira_w45_camel_check_sink(&ctx, v_user_secret, KIRA_SINK_READ_ONLY, NULL) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_user_secret, KIRA_SINK_APPLE_TCC_KEYCHAIN, NULL) != KIRA_CAMEL_ALLOW) {
        return -19;
    }

    /* 12. Unknown value ID and invalid sink class fail closed. */
    if (kira_w45_camel_check_sink(&ctx, 9999U, KIRA_SINK_READ_ONLY, NULL) !=
        KIRA_CAMEL_DENY_UNKNOWN_VALUE) {
        return -20;
    }
    if (kira_w45_camel_check_sink(&ctx, v_user, (kira_w45_sink_class_t)99, NULL) !=
        KIRA_CAMEL_DENY_UNKNOWN_SINK) {
        return -21;
    }

    /* 13. Keyless context denies any capability token. */
    kira_w45_camel_ctx_t keyless_ctx;
    uint32_t v_keyless_tool = 0U;
    if (kira_w45_camel_init(&keyless_ctx, NULL, 0U) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_register_val(&keyless_ctx, KIRA_TAINT_TOOL_UNTRUSTED, &v_keyless_tool) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&keyless_ctx, v_keyless_tool, KIRA_SINK_EXEC_SHELL, &tok) !=
        KIRA_CAMEL_DENY_INVALID_CAP_TOKEN) {
        return -22;
    }

    /* 14. Table capacity boundary fails closed. */
    kira_w45_camel_ctx_t full_ctx;
    if (kira_w45_camel_init(&full_ctx, NULL, 0U) != KIRA_CAMEL_ALLOW) {
        return -23;
    }
    for (uint32_t i = 0U; i < KIRA_W45_CAMEL_MAX_VALUES; ++i) {
        uint32_t id = 0U;
        if (kira_w45_camel_register_val(&full_ctx, KIRA_TAINT_USER_TRUSTED, &id) !=
            KIRA_CAMEL_ALLOW) {
            return -24;
        }
    }
    uint32_t overflow_id = 0U;
    if (kira_w45_camel_register_val(&full_ctx, KIRA_TAINT_USER_TRUSTED, &overflow_id) !=
        KIRA_CAMEL_DENY_TABLE_FULL) {
        return -25;
    }

    /* 15. Non-NULL key with zero length must fail closed. */
    if (kira_w45_camel_init(&full_ctx, test_key, 0U) != KIRA_CAMEL_DENY_INVALID_ARG) {
        return -26;
    }

    /* 16. NULL pointers, out-of-range taint labels, and invalid sinks fail closed. */
    uint32_t scratch_id = 0U;
    uint32_t scratch_taint = 0U;
    kira_w45_camel_cap_token_t scratch_tok;
    if (kira_w45_camel_init(NULL, test_key, sizeof(test_key)) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_init(&full_ctx, NULL, 16U) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_register_val(NULL, KIRA_TAINT_USER_TRUSTED, &scratch_id) != KIRA_CAMEL_DENY_UNINITIALIZED ||
        kira_w45_camel_register_val(&ctx, KIRA_TAINT_USER_TRUSTED, NULL) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_register_val(&ctx, KIRA_TAINT_NONE, &scratch_id) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE ||
        kira_w45_camel_register_val(&ctx, (1U << 4), &scratch_id) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE ||
        kira_w45_camel_register_val(&ctx, KIRA_TAINT_USER_TRUSTED | (1U << 31), &scratch_id) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE ||
        kira_w45_camel_derive_val(NULL, v_user, v_web, &scratch_id) != KIRA_CAMEL_DENY_UNINITIALIZED ||
        kira_w45_camel_derive_val(&ctx, v_user, v_web, NULL) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_derive_val(&ctx, KIRA_W45_CAMEL_INVALID_VAL_ID, v_user, &scratch_id) != KIRA_CAMEL_DENY_UNKNOWN_VALUE ||
        kira_w45_camel_get_taint(NULL, v_user, &scratch_taint) != KIRA_CAMEL_DENY_UNINITIALIZED ||
        kira_w45_camel_get_taint(&ctx, v_user, NULL) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_sign_cap_token(NULL, v_user, KIRA_SINK_EXEC_SHELL, KIRA_TAINT_USER_TRUSTED, 1U, 0U, &scratch_tok) != KIRA_CAMEL_DENY_UNINITIALIZED ||
        kira_w45_camel_sign_cap_token(&ctx, v_user, KIRA_SINK_EXEC_SHELL, KIRA_TAINT_USER_TRUSTED, 1U, 0U, NULL) != KIRA_CAMEL_DENY_INVALID_CAP_TOKEN ||
        kira_w45_camel_sign_cap_token(&ctx, v_user, (kira_w45_sink_class_t)-1, KIRA_TAINT_USER_TRUSTED, 1U, 0U, &scratch_tok) != KIRA_CAMEL_DENY_UNKNOWN_SINK ||
        kira_w45_camel_sign_cap_token(&ctx, v_user, (kira_w45_sink_class_t)4, KIRA_TAINT_USER_TRUSTED, 1U, 0U, &scratch_tok) != KIRA_CAMEL_DENY_UNKNOWN_SINK ||
        kira_w45_camel_sign_cap_token(&ctx, v_user, KIRA_SINK_EXEC_SHELL, KIRA_TAINT_NONE, 1U, 0U, &scratch_tok) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_sign_cap_token(&ctx, v_user, KIRA_SINK_EXEC_SHELL, (1U << 5), 1U, 0U, &scratch_tok) != KIRA_CAMEL_DENY_INVALID_ARG ||
        kira_w45_camel_check_sink(NULL, v_user, KIRA_SINK_READ_ONLY, NULL) != KIRA_CAMEL_DENY_UNINITIALIZED ||
        kira_w45_camel_check_sink(&ctx, KIRA_W45_CAMEL_INVALID_VAL_ID, KIRA_SINK_READ_ONLY, NULL) != KIRA_CAMEL_DENY_UNKNOWN_VALUE ||
        kira_w45_camel_check_sink(&ctx, v_user, (kira_w45_sink_class_t)-1, NULL) != KIRA_CAMEL_DENY_UNKNOWN_SINK ||
        kira_w45_camel_check_sink(&ctx, v_user, (kira_w45_sink_class_t)4, NULL) != KIRA_CAMEL_DENY_UNKNOWN_SINK) {
        return -27;
    }

    /* 17. Commutative merge & copy operations preserve monotonic taint. */
    uint32_t v_web_user = 0U;
    uint32_t v_web_copy = 0U;
    uint32_t t_web_user = 0U;
    uint32_t t_web_copy = 0U;
    if (kira_w45_camel_derive_val(&ctx, v_web, v_user, &v_web_user) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_derive_val(&ctx, v_web, v_web, &v_web_copy) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_get_taint(&ctx, v_web_user, &t_web_user) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_get_taint(&ctx, v_web_copy, &t_web_copy) != KIRA_CAMEL_ALLOW ||
        t_web_user != merged_mask ||
        t_web_copy != (uint32_t)KIRA_TAINT_WEB_UNTRUSTED ||
        kira_w45_camel_check_sink(&ctx, v_web_user, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_web_copy, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK) {
        return -28;
    }

    /* 18. Multi-hop transitive derivation cannot launder untrusted or secret taint. */
    uint32_t v_hop1 = 0U;
    uint32_t v_hop2 = 0U;
    uint32_t v_hop3 = 0U;
    uint32_t t_hop3 = 0U;
    if (kira_w45_camel_derive_val(&ctx, v_user_web, v_user, &v_hop1) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_derive_val(&ctx, v_hop1, v_tool, &v_hop2) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_derive_val(&ctx, v_hop2, v_secret, &v_hop3) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_get_taint(&ctx, v_hop3, &t_hop3) != KIRA_CAMEL_ALLOW ||
        t_hop3 != KIRA_TAINT_VALID_MASK ||
        kira_w45_camel_check_sink(&ctx, v_hop3, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_SINK ||
        kira_w45_camel_check_sink(&ctx, v_hop3, KIRA_SINK_NET_EGRESS, &tok) != KIRA_CAMEL_DENY_SECRET_EGRESS) {
        return -29;
    }

    /* 19. Partial-approval token & cross-value token replay must fail closed. */
    kira_w45_camel_cap_token_t partial_tok;
    kira_w45_camel_cap_token_t copy_tok;
    if (kira_w45_camel_sign_cap_token(&ctx,
                                      v_hop2,
                                      KIRA_SINK_EXEC_SHELL,
                                      KIRA_TAINT_WEB_UNTRUSTED,
                                      2001U,
                                      200U,
                                      &partial_tok) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_hop2, KIRA_SINK_EXEC_SHELL, &partial_tok) != KIRA_CAMEL_DENY_INVALID_CAP_TOKEN ||
        kira_w45_camel_sign_cap_token(&ctx,
                                      v_user_web,
                                      KIRA_SINK_EXEC_SHELL,
                                      KIRA_TAINT_WEB_UNTRUSTED,
                                      2002U,
                                      200U,
                                      &copy_tok) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_check_sink(&ctx, v_hop1, KIRA_SINK_EXEC_SHELL, &copy_tok) != KIRA_CAMEL_DENY_INVALID_CAP_TOKEN) {
        return -30;
    }

    /* 20. In-memory taint downgrade / laundering attempt on derived value fails closed. */
    kira_w45_camel_ctx_t tamper_ctx;
    uint32_t tv_user = 0U;
    uint32_t tv_web = 0U;
    uint32_t tv_derived = 0U;
    uint32_t tv_next = 0U;
    if (kira_w45_camel_init(&tamper_ctx, test_key, sizeof(test_key)) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_register_val(&tamper_ctx, KIRA_TAINT_USER_TRUSTED, &tv_user) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_register_val(&tamper_ctx, KIRA_TAINT_WEB_UNTRUSTED, &tv_web) != KIRA_CAMEL_ALLOW ||
        kira_w45_camel_derive_val(&tamper_ctx, tv_user, tv_web, &tv_derived) != KIRA_CAMEL_ALLOW) {
        return -31;
    }
    int dslot = kira_find_val_slot(&tamper_ctx, tv_derived);
    if (dslot < 0) {
        return -31;
    }
    tamper_ctx.values[(size_t)dslot].taint_mask = KIRA_TAINT_USER_TRUSTED;
    if (kira_w45_camel_check_sink(&tamper_ctx, tv_derived, KIRA_SINK_EXEC_SHELL, NULL) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE ||
        kira_w45_camel_get_taint(&tamper_ctx, tv_derived, &scratch_taint) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE ||
        kira_w45_camel_derive_val(&tamper_ctx, tv_derived, tv_user, &tv_next) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE ||
        kira_w45_camel_sign_cap_token(&tamper_ctx, tv_derived, KIRA_SINK_EXEC_SHELL, KIRA_TAINT_USER_TRUSTED, 3001U, 200U, &scratch_tok) != KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE) {
        return -32;
    }

    /* 21. Cyclic provenance lineage corruption fails closed. */
    tamper_ctx.values[(size_t)dslot].taint_mask =
        (uint32_t)KIRA_TAINT_USER_TRUSTED | (uint32_t)KIRA_TAINT_WEB_UNTRUSTED;
    tamper_ctx.values[(size_t)dslot].parent_a = tv_derived;
    tamper_ctx.values[(size_t)dslot].parent_b = tv_derived;
    if (kira_w45_camel_check_sink(&tamper_ctx, tv_derived, KIRA_SINK_READ_ONLY, NULL) !=
        KIRA_CAMEL_DENY_UNTRUSTED_PROVENANCE) {
        return -33;
    }

    /* 22. Duplicate val_id slot shadowing fails closed. */
    tamper_ctx.values[(size_t)dslot].parent_a = KIRA_W45_CAMEL_INVALID_VAL_ID;
    tamper_ctx.values[(size_t)dslot].parent_b = KIRA_W45_CAMEL_INVALID_VAL_ID;
    tamper_ctx.values[(size_t)dslot].id = tv_user;
    if (kira_w45_camel_check_sink(&tamper_ctx, tv_user, KIRA_SINK_READ_ONLY, NULL) !=
        KIRA_CAMEL_DENY_UNKNOWN_VALUE) {
        return -34;
    }

    return 0;
}
