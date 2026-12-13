/*
 * KiraOS v1.9.0 RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256 Key Derivation Engine
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * All internal SHA-256 and HMAC-SHA256 helpers are strictly `static` to
 * guarantee zero symbol collisions when linked into any KiraOS binary.
 */

#include "kira_kdf.h"

#include <string.h>

/* =========================================================================
 * Secure Memory Wipe & Constant-Time Helpers
 * ========================================================================= */

void kira_kdf_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

int kira_kdf_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (len == 0U) {
        return 1;
    }
    if (a == NULL || b == NULL) {
        return 0;
    }
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0U) ? 1 : 0;
}

/* =========================================================================
 * Static Embedded FIPS 180-4 SHA-256 Implementation
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  buf[KIRA_KDF_SHA256_BLOCK_SIZE];
    size_t   buf_len;
} kdf_sha256_ctx_t;

static const uint32_t KDF_SHA256_K[64] = {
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

static inline uint32_t kdf_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t kdf_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void kdf_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8)  & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static inline void kdf_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xffU);
    p[1] = (uint8_t)((v >> 48) & 0xffU);
    p[2] = (uint8_t)((v >> 40) & 0xffU);
    p[3] = (uint8_t)((v >> 32) & 0xffU);
    p[4] = (uint8_t)((v >> 24) & 0xffU);
    p[5] = (uint8_t)((v >> 16) & 0xffU);
    p[6] = (uint8_t)((v >> 8)  & 0xffU);
    p[7] = (uint8_t)(v & 0xffU);
}

static void kdf_sha256_compress(kdf_sha256_ctx_t *ctx,
                                const uint8_t block[KIRA_KDF_SHA256_BLOCK_SIZE]) {
    uint32_t w[64];

    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = kdf_load_be32(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = kdf_rotr32(w[i - 15U], 7U) ^
                      kdf_rotr32(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3);
        uint32_t s1 = kdf_rotr32(w[i - 2U], 17U) ^
                      kdf_rotr32(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1 = kdf_rotr32(e, 6U) ^ kdf_rotr32(e, 11U) ^ kdf_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + KDF_SHA256_K[i] + w[i];
        uint32_t S0 = kdf_rotr32(a, 2U) ^ kdf_rotr32(a, 13U) ^ kdf_rotr32(a, 22U);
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

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;

    kira_kdf_secure_zero(w, sizeof(w));
}

static void kdf_sha256_init(kdf_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->total_bytes = 0U;
    ctx->buf_len = 0U;
}

static void kdf_sha256_update(kdf_sha256_ctx_t *ctx,
                              const uint8_t *data,
                              size_t len) {
    if (len == 0U || data == NULL) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;

    size_t offset = 0U;
    if (ctx->buf_len > 0U) {
        size_t need = KIRA_KDF_SHA256_BLOCK_SIZE - ctx->buf_len;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, need);
        kdf_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0U;
        offset = need;
    }

    while (offset + KIRA_KDF_SHA256_BLOCK_SIZE <= len) {
        kdf_sha256_compress(ctx, data + offset);
        offset += KIRA_KDF_SHA256_BLOCK_SIZE;
    }

    if (offset < len) {
        ctx->buf_len = len - offset;
        memcpy(ctx->buf, data + offset, ctx->buf_len);
    }
}

static void kdf_sha256_final(kdf_sha256_ctx_t *ctx,
                             uint8_t digest[KIRA_KDF_SHA256_DIGEST_SIZE]) {
    uint64_t bit_len = ctx->total_bytes * 8ULL;

    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buf + ctx->buf_len, 0, KIRA_KDF_SHA256_BLOCK_SIZE - ctx->buf_len);
        kdf_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56U - ctx->buf_len);
    kdf_store_be64(ctx->buf + 56U, bit_len);
    kdf_sha256_compress(ctx, ctx->buf);

    for (size_t i = 0U; i < 8U; ++i) {
        kdf_store_be32(digest + (i * 4U), ctx->state[i]);
    }
}

/* =========================================================================
 * Static Precomputed HMAC-SHA256 Context (RFC 2104)
 * ========================================================================= */

typedef struct {
    kdf_sha256_ctx_t ipad_base;
    kdf_sha256_ctx_t opad_base;
} kdf_hmac_sha256_key_t;

static void kdf_hmac_sha256_init_key(kdf_hmac_sha256_key_t *hkey,
                                     const uint8_t *key,
                                     size_t key_len) {
    uint8_t k_block[KIRA_KDF_SHA256_BLOCK_SIZE];
    uint8_t pad[KIRA_KDF_SHA256_BLOCK_SIZE];

    memset(k_block, 0, sizeof(k_block));
    if (key_len > KIRA_KDF_SHA256_BLOCK_SIZE) {
        kdf_sha256_ctx_t kctx;
        kdf_sha256_init(&kctx);
        kdf_sha256_update(&kctx, key, key_len);
        kdf_sha256_final(&kctx, k_block);
        kira_kdf_secure_zero(&kctx, sizeof(kctx));
    } else if (key_len > 0U && key != NULL) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0U; i < KIRA_KDF_SHA256_BLOCK_SIZE; ++i) {
        pad[i] = (uint8_t)(k_block[i] ^ 0x36U);
    }
    kdf_sha256_init(&hkey->ipad_base);
    kdf_sha256_update(&hkey->ipad_base, pad, KIRA_KDF_SHA256_BLOCK_SIZE);

    for (size_t i = 0U; i < KIRA_KDF_SHA256_BLOCK_SIZE; ++i) {
        pad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }
    kdf_sha256_init(&hkey->opad_base);
    kdf_sha256_update(&hkey->opad_base, pad, KIRA_KDF_SHA256_BLOCK_SIZE);

    kira_kdf_secure_zero(k_block, sizeof(k_block));
    kira_kdf_secure_zero(pad, sizeof(pad));
}

static void kdf_hmac_sha256_mac_one(const kdf_hmac_sha256_key_t *hkey,
                                    const uint8_t *msg,
                                    size_t msg_len,
                                    uint8_t mac[KIRA_KDF_SHA256_DIGEST_SIZE]) {
    uint8_t inner[KIRA_KDF_SHA256_DIGEST_SIZE];
    kdf_sha256_ctx_t ctx;

    ctx = hkey->ipad_base;
    kdf_sha256_update(&ctx, msg, msg_len);
    kdf_sha256_final(&ctx, inner);

    ctx = hkey->opad_base;
    kdf_sha256_update(&ctx, inner, KIRA_KDF_SHA256_DIGEST_SIZE);
    kdf_sha256_final(&ctx, mac);

    kira_kdf_secure_zero(inner, sizeof(inner));
    kira_kdf_secure_zero(&ctx, sizeof(ctx));
}

static void kdf_hmac_sha256_mac_two(const kdf_hmac_sha256_key_t *hkey,
                                    const uint8_t *msg1,
                                    size_t msg1_len,
                                    const uint8_t *msg2,
                                    size_t msg2_len,
                                    uint8_t mac[KIRA_KDF_SHA256_DIGEST_SIZE]) {
    uint8_t inner[KIRA_KDF_SHA256_DIGEST_SIZE];
    kdf_sha256_ctx_t ctx;

    ctx = hkey->ipad_base;
    kdf_sha256_update(&ctx, msg1, msg1_len);
    kdf_sha256_update(&ctx, msg2, msg2_len);
    kdf_sha256_final(&ctx, inner);

    ctx = hkey->opad_base;
    kdf_sha256_update(&ctx, inner, KIRA_KDF_SHA256_DIGEST_SIZE);
    kdf_sha256_final(&ctx, mac);

    kira_kdf_secure_zero(inner, sizeof(inner));
    kira_kdf_secure_zero(&ctx, sizeof(ctx));
}

/* =========================================================================
 * Public API: RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256
 * ========================================================================= */

int kira_pbkdf2_hmac_sha256(const uint8_t *pass,
                            size_t pass_len,
                            const uint8_t *salt,
                            size_t salt_len,
                            uint32_t iterations,
                            uint8_t *out,
                            size_t out_len) {
    if (iterations == 0U) {
        return KIRA_KDF_ERR_ITERATIONS;
    }
    if (out_len == 0U) {
        return KIRA_KDF_ERR_OUT_LEN;
    }
    if (out == NULL) {
        return KIRA_KDF_ERR_ARGS;
    }
    if (pass == NULL && pass_len > 0U) {
        return KIRA_KDF_ERR_ARGS;
    }
    if (salt == NULL && salt_len > 0U) {
        return KIRA_KDF_ERR_ARGS;
    }

    /* RFC 2898 Section 5.2: dkLen <= (2^32 - 1) * hLen */
    uint64_t max_out_len = (uint64_t)UINT32_MAX * (uint64_t)KIRA_KDF_SHA256_DIGEST_SIZE;
    if ((uint64_t)out_len > max_out_len) {
        return KIRA_KDF_ERR_OUT_LEN;
    }

    kdf_hmac_sha256_key_t hkey;
    kdf_hmac_sha256_init_key(&hkey, pass, pass_len);

    uint8_t u_buf[KIRA_KDF_SHA256_DIGEST_SIZE];
    uint8_t t_buf[KIRA_KDF_SHA256_DIGEST_SIZE];
    uint8_t be_block_idx[4];

    size_t offset = 0U;
    uint32_t block_idx = 1U;

    while (offset < out_len) {
        kdf_store_be32(be_block_idx, block_idx);

        /* U_1 = PRF(Password, Salt || INT_32_BE(i)) */
        kdf_hmac_sha256_mac_two(&hkey, salt, salt_len, be_block_idx, 4U, u_buf);
        memcpy(t_buf, u_buf, KIRA_KDF_SHA256_DIGEST_SIZE);

        /* U_2 .. U_c, accumulating T_i = U_1 ^ U_2 ^ ... ^ U_c */
        for (uint32_t iter = 1U; iter < iterations; ++iter) {
            kdf_hmac_sha256_mac_one(&hkey, u_buf, KIRA_KDF_SHA256_DIGEST_SIZE, u_buf);
            for (size_t j = 0U; j < KIRA_KDF_SHA256_DIGEST_SIZE; ++j) {
                t_buf[j] ^= u_buf[j];
            }
        }

        size_t remaining = out_len - offset;
        size_t copy_len = (remaining < KIRA_KDF_SHA256_DIGEST_SIZE)
                              ? remaining
                              : KIRA_KDF_SHA256_DIGEST_SIZE;
        memcpy(out + offset, t_buf, copy_len);

        offset += copy_len;
        block_idx++;
    }

    kira_kdf_secure_zero(&hkey, sizeof(hkey));
    kira_kdf_secure_zero(u_buf, sizeof(u_buf));
    kira_kdf_secure_zero(t_buf, sizeof(t_buf));
    kira_kdf_secure_zero(be_block_idx, sizeof(be_block_idx));

    return KIRA_KDF_OK;
}
