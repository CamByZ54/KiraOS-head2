/*
 * KiraOS v0.5.0 Self-Contained Cryptographic Verification Module
 * Pure C11 implementation of FIPS 180-4 SHA-256, constant-time comparison,
 * and RFC 2104 HMAC-SHA256 with zero external dependencies.
 */

#include "kira_crypto.h"

#include <string.h>

/* FIPS 180-4 Section 4.2.2 SHA-256 round constants */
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

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void store_be64(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

void kira_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0U;
    }
}

static void kira_sha256_transform(uint32_t state[8], const uint8_t block[KIRA_SHA256_BLOCK_SIZE]) {
    uint32_t w[64];

    for (size_t i = 0; i < 16U; i++) {
        w[i] = load_be32(block + (i * 4U));
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0; i < 64U; i++) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + KIRA_SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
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

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    kira_secure_zero(w, sizeof(w));
}

void kira_sha256_init(kira_sha256_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    /* FIPS 180-4 Section 5.3.3 initial hash values */
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->total_len = 0U;
    ctx->buffer_len = 0U;
}

void kira_sha256_update(kira_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || data == NULL || len == 0U) {
        return;
    }

    ctx->total_len += (uint64_t)len;

    if (ctx->buffer_len > 0U) {
        size_t space = KIRA_SHA256_BLOCK_SIZE - ctx->buffer_len;
        if (len < space) {
            memcpy(ctx->buffer + ctx->buffer_len, data, len);
            ctx->buffer_len += len;
            return;
        }
        memcpy(ctx->buffer + ctx->buffer_len, data, space);
        kira_sha256_transform(ctx->state, ctx->buffer);
        data += space;
        len -= space;
        ctx->buffer_len = 0U;
    }

    while (len >= KIRA_SHA256_BLOCK_SIZE) {
        kira_sha256_transform(ctx->state, data);
        data += KIRA_SHA256_BLOCK_SIZE;
        len -= KIRA_SHA256_BLOCK_SIZE;
    }

    if (len > 0U) {
        memcpy(ctx->buffer, data, len);
        ctx->buffer_len = len;
    }
}

void kira_sha256_final(kira_sha256_ctx_t *ctx, uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]) {
    if (ctx == NULL || out_digest == NULL) {
        return;
    }

    uint64_t total_bits = ctx->total_len << 3U;

    /* Append mandatory 0x80 padding byte */
    ctx->buffer[ctx->buffer_len++] = 0x80U;

    /* If insufficient room for 8-byte length trailer, pad and compress current block */
    if (ctx->buffer_len > 56U) {
        memset(ctx->buffer + ctx->buffer_len, 0, KIRA_SHA256_BLOCK_SIZE - ctx->buffer_len);
        kira_sha256_transform(ctx->state, ctx->buffer);
        ctx->buffer_len = 0U;
    }

    /* Zero-pad up to byte 56 and append big-endian 64-bit bit length */
    memset(ctx->buffer + ctx->buffer_len, 0, 56U - ctx->buffer_len);
    store_be64(ctx->buffer + 56U, total_bits);
    kira_sha256_transform(ctx->state, ctx->buffer);

    for (size_t i = 0; i < 8U; i++) {
        store_be32(out_digest + (i * 4U), ctx->state[i]);
    }

    kira_secure_zero(ctx, sizeof(*ctx));
}

void kira_sha256(const uint8_t *data, size_t len, uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]) {
    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    if (data != NULL && len > 0U) {
        kira_sha256_update(&ctx, data, len);
    }
    kira_sha256_final(&ctx, out_digest);
}

void kira_sha256_hex(const uint8_t digest[KIRA_SHA256_DIGEST_SIZE], char out_hex[KIRA_SHA256_HEX_SIZE]) {
    static const char HEX_DIGITS[17] = "0123456789abcdef";
    if (digest == NULL || out_hex == NULL) {
        return;
    }
    for (size_t i = 0; i < KIRA_SHA256_DIGEST_SIZE; i++) {
        out_hex[i * 2U]      = HEX_DIGITS[(digest[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = HEX_DIGITS[digest[i] & 0x0FU];
    }
    out_hex[KIRA_SHA256_DIGEST_SIZE * 2U] = '\0';
}

int kira_ct_memcmp(const void *a, const void *b, size_t len) {
    if (len == 0U) {
        return 0;
    }
    if (a == NULL || b == NULL) {
        return 1;
    }
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0U;

    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (int)diff;
}

void kira_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len,
                      uint8_t out_mac[KIRA_SHA256_DIGEST_SIZE]) {
    if (out_mac == NULL) {
        return;
    }

    uint8_t k_block[KIRA_SHA256_BLOCK_SIZE];
    uint8_t ipad[KIRA_SHA256_BLOCK_SIZE];
    uint8_t opad[KIRA_SHA256_BLOCK_SIZE];
    uint8_t inner_digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256_ctx_t ctx;

    memset(k_block, 0, sizeof(k_block));
    if (key != NULL && key_len > 0U) {
        if (key_len > KIRA_SHA256_BLOCK_SIZE) {
            kira_sha256(key, key_len, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }

    for (size_t i = 0; i < KIRA_SHA256_BLOCK_SIZE; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    /* Inner hash: SHA256(ipad || data) */
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, ipad, sizeof(ipad));
    if (data != NULL && data_len > 0U) {
        kira_sha256_update(&ctx, data, data_len);
    }
    kira_sha256_final(&ctx, inner_digest);

    /* Outer hash: SHA256(opad || inner_digest) */
    kira_sha256_init(&ctx);
    kira_sha256_update(&ctx, opad, sizeof(opad));
    kira_sha256_update(&ctx, inner_digest, sizeof(inner_digest));
    kira_sha256_final(&ctx, out_mac);

    kira_secure_zero(k_block, sizeof(k_block));
    kira_secure_zero(ipad, sizeof(ipad));
    kira_secure_zero(opad, sizeof(opad));
    kira_secure_zero(inner_digest, sizeof(inner_digest));
}

int kira_hmac_sha256_verify(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            const uint8_t expected_mac[KIRA_SHA256_DIGEST_SIZE]) {
    if (expected_mac == NULL) {
        return -1;
    }
    uint8_t computed[KIRA_SHA256_DIGEST_SIZE];
    kira_hmac_sha256(key, key_len, data, data_len, computed);
    int diff = kira_ct_memcmp(computed, expected_mac, KIRA_SHA256_DIGEST_SIZE);
    kira_secure_zero(computed, sizeof(computed));
    return (diff == 0) ? 0 : -1;
}
