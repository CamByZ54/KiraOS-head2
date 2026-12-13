#include "kira_wireguard_noise.h"

#include <string.h>

/* RFC 7693 Section 2.6: BLAKE2s initialization vector */
static const uint32_t KIRA_WGN_BLAKE2S_IV[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

/* RFC 7693 Section 2.7: Message word permutation schedule (10 rounds) */
static const uint8_t KIRA_WGN_BLAKE2S_SIGMA[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

static inline uint32_t kira_wgn_rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t kira_wgn_load32_le(const uint8_t src[4])
{
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static inline void kira_wgn_store32_le(uint8_t dst[4], uint32_t w)
{
    dst[0] = (uint8_t)(w & 0xFFU);
    dst[1] = (uint8_t)((w >> 8) & 0xFFU);
    dst[2] = (uint8_t)((w >> 16) & 0xFFU);
    dst[3] = (uint8_t)((w >> 24) & 0xFFU);
}

void kira_wgn_memzero(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

bool kira_wgn_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static void kira_wgn_blake2s_increment_counter(kira_wgn_blake2s_ctx_t *ctx,
                                               uint32_t inc)
{
    ctx->t[0] += inc;
    if (ctx->t[0] < inc) {
        ctx->t[1] += 1U;
    }
}

#define KIRA_WGN_G(v, a, b, c, d, x, y)                          \
    do {                                                         \
        (v)[a] = (v)[a] + (v)[b] + (x);                          \
        (v)[d] = kira_wgn_rotr32((v)[d] ^ (v)[a], 16U);          \
        (v)[c] = (v)[c] + (v)[d];                                \
        (v)[b] = kira_wgn_rotr32((v)[b] ^ (v)[c], 12U);          \
        (v)[a] = (v)[a] + (v)[b] + (y);                          \
        (v)[d] = kira_wgn_rotr32((v)[d] ^ (v)[a], 8U);           \
        (v)[c] = (v)[c] + (v)[d];                                \
        (v)[b] = kira_wgn_rotr32((v)[b] ^ (v)[c], 7U);           \
    } while (0)

static void kira_wgn_blake2s_compress(kira_wgn_blake2s_ctx_t *ctx,
                                      const uint8_t block[KIRA_WGN_BLAKE2S_BLOCK_LEN],
                                      bool is_last)
{
    uint32_t m[16];
    uint32_t v[16];

    for (size_t i = 0U; i < 16U; ++i) {
        m[i] = kira_wgn_load32_le(block + (i * 4U));
    }

    for (size_t i = 0U; i < 8U; ++i) {
        v[i]      = ctx->h[i];
        v[i + 8U] = KIRA_WGN_BLAKE2S_IV[i];
    }

    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    if (is_last) {
        v[14] = ~v[14];
    }

    for (size_t r = 0U; r < 10U; ++r) {
        const uint8_t *s = KIRA_WGN_BLAKE2S_SIGMA[r];
        KIRA_WGN_G(v, 0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        KIRA_WGN_G(v, 1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        KIRA_WGN_G(v, 2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        KIRA_WGN_G(v, 3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        KIRA_WGN_G(v, 0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        KIRA_WGN_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        KIRA_WGN_G(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
        KIRA_WGN_G(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
    }

    for (size_t i = 0U; i < 8U; ++i) {
        ctx->h[i] ^= v[i] ^ v[i + 8U];
    }

    kira_wgn_memzero(m, sizeof(m));
    kira_wgn_memzero(v, sizeof(v));
}

#undef KIRA_WGN_G

int kira_wgn_blake2s_init(kira_wgn_blake2s_ctx_t *ctx,
                          const uint8_t *key, size_t key_len,
                          size_t out_len)
{
    if (ctx == NULL || out_len == 0U || out_len > KIRA_WGN_BLAKE2S_OUT_LEN) {
        return KIRA_WGN_ERR_INVALID;
    }
    if (key_len > KIRA_WGN_BLAKE2S_KEY_LEN || (key_len > 0U && key == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }

    memset(ctx, 0, sizeof(*ctx));
    for (size_t i = 0U; i < 8U; ++i) {
        ctx->h[i] = KIRA_WGN_BLAKE2S_IV[i];
    }

    /* Parameter block word 0: fanout=1, depth=1, keylen, outlen */
    ctx->h[0] ^= 0x01010000U ^ ((uint32_t)key_len << 8) ^ (uint32_t)out_len;
    ctx->outlen = out_len;

    if (key_len > 0U) {
        uint8_t key_block[KIRA_WGN_BLAKE2S_BLOCK_LEN];
        memset(key_block, 0, sizeof(key_block));
        memcpy(key_block, key, key_len);
        (void)kira_wgn_blake2s_update(ctx, key_block, sizeof(key_block));
        kira_wgn_memzero(key_block, sizeof(key_block));
    }

    return KIRA_WGN_OK;
}

int kira_wgn_blake2s_update(kira_wgn_blake2s_ctx_t *ctx,
                            const uint8_t *in, size_t in_len)
{
    if (ctx == NULL || (in_len > 0U && in == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }
    if (in_len == 0U) {
        return KIRA_WGN_OK;
    }

    /*
     * RFC 7693 requires delaying compression of a full block until either
     * more bytes arrive or finalize() is called so the last-block flag is
     * always set accurately.
     */
    if (ctx->buflen > 0U) {
        size_t fill = KIRA_WGN_BLAKE2S_BLOCK_LEN - ctx->buflen;
        if (in_len <= fill) {
            memcpy(ctx->buf + ctx->buflen, in, in_len);
            ctx->buflen += in_len;
            return KIRA_WGN_OK;
        }
        memcpy(ctx->buf + ctx->buflen, in, fill);
        kira_wgn_blake2s_increment_counter(ctx, KIRA_WGN_BLAKE2S_BLOCK_LEN);
        kira_wgn_blake2s_compress(ctx, ctx->buf, false);
        ctx->buflen = 0U;
        in     += fill;
        in_len -= fill;
    }

    while (in_len > KIRA_WGN_BLAKE2S_BLOCK_LEN) {
        kira_wgn_blake2s_increment_counter(ctx, KIRA_WGN_BLAKE2S_BLOCK_LEN);
        kira_wgn_blake2s_compress(ctx, in, false);
        in     += KIRA_WGN_BLAKE2S_BLOCK_LEN;
        in_len -= KIRA_WGN_BLAKE2S_BLOCK_LEN;
    }

    memcpy(ctx->buf, in, in_len);
    ctx->buflen = in_len;
    return KIRA_WGN_OK;
}

int kira_wgn_blake2s_final(kira_wgn_blake2s_ctx_t *ctx,
                           uint8_t *out, size_t out_len)
{
    if (ctx == NULL || out == NULL || out_len != ctx->outlen ||
        out_len == 0U || out_len > KIRA_WGN_BLAKE2S_OUT_LEN) {
        return KIRA_WGN_ERR_INVALID;
    }

    kira_wgn_blake2s_increment_counter(ctx, (uint32_t)ctx->buflen);
    if (ctx->buflen < KIRA_WGN_BLAKE2S_BLOCK_LEN) {
        memset(ctx->buf + ctx->buflen, 0,
               KIRA_WGN_BLAKE2S_BLOCK_LEN - ctx->buflen);
    }
    kira_wgn_blake2s_compress(ctx, ctx->buf, true);

    uint8_t full_out[KIRA_WGN_BLAKE2S_OUT_LEN];
    for (size_t i = 0U; i < 8U; ++i) {
        kira_wgn_store32_le(full_out + (i * 4U), ctx->h[i]);
    }
    memcpy(out, full_out, out_len);

    kira_wgn_memzero(full_out, sizeof(full_out));
    kira_wgn_memzero(ctx, sizeof(*ctx));
    return KIRA_WGN_OK;
}

int kira_wgn_blake2s(const uint8_t *key, size_t key_len,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_len)
{
    kira_wgn_blake2s_ctx_t ctx;
    int rc = kira_wgn_blake2s_init(&ctx, key, key_len, out_len);
    if (rc != KIRA_WGN_OK) {
        return rc;
    }
    rc = kira_wgn_blake2s_update(&ctx, in, in_len);
    if (rc != KIRA_WGN_OK) {
        kira_wgn_memzero(&ctx, sizeof(ctx));
        return rc;
    }
    return kira_wgn_blake2s_final(&ctx, out, out_len);
}

int kira_wgn_hmac_blake2s(const uint8_t *key, size_t key_len,
                          const uint8_t *in, size_t in_len,
                          uint8_t out[KIRA_WGN_HASH_LEN])
{
    if (out == NULL || (key_len > 0U && key == NULL) ||
        (in_len > 0U && in == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }

    uint8_t k_block[KIRA_WGN_BLAKE2S_BLOCK_LEN];
    uint8_t ipad[KIRA_WGN_BLAKE2S_BLOCK_LEN];
    uint8_t opad[KIRA_WGN_BLAKE2S_BLOCK_LEN];
    uint8_t inner_hash[KIRA_WGN_HASH_LEN];
    kira_wgn_blake2s_ctx_t ctx;
    int rc = KIRA_WGN_OK;

    memset(k_block, 0, sizeof(k_block));
    if (key_len > KIRA_WGN_BLAKE2S_BLOCK_LEN) {
        rc = kira_wgn_blake2s(NULL, 0U, key, key_len,
                              k_block, KIRA_WGN_HASH_LEN);
        if (rc != KIRA_WGN_OK) {
            goto cleanup;
        }
    } else if (key_len > 0U) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0U; i < KIRA_WGN_BLAKE2S_BLOCK_LEN; ++i) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5CU);
    }

    /* Inner hash: BLAKE2s-256(ipad || in) */
    rc = kira_wgn_blake2s_init(&ctx, NULL, 0U, KIRA_WGN_HASH_LEN);
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }
    rc = kira_wgn_blake2s_update(&ctx, ipad, sizeof(ipad));
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }
    rc = kira_wgn_blake2s_update(&ctx, in, in_len);
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }
    rc = kira_wgn_blake2s_final(&ctx, inner_hash, sizeof(inner_hash));
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }

    /* Outer hash: BLAKE2s-256(opad || inner_hash) */
    rc = kira_wgn_blake2s_init(&ctx, NULL, 0U, KIRA_WGN_HASH_LEN);
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }
    rc = kira_wgn_blake2s_update(&ctx, opad, sizeof(opad));
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }
    rc = kira_wgn_blake2s_update(&ctx, inner_hash, sizeof(inner_hash));
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }
    rc = kira_wgn_blake2s_final(&ctx, out, KIRA_WGN_HASH_LEN);

cleanup:
    kira_wgn_memzero(&ctx, sizeof(ctx));
    kira_wgn_memzero(inner_hash, sizeof(inner_hash));
    kira_wgn_memzero(ipad, sizeof(ipad));
    kira_wgn_memzero(opad, sizeof(opad));
    kira_wgn_memzero(k_block, sizeof(k_block));
    return rc;
}

static int kira_wgn_kdf_core(const uint8_t key[KIRA_WGN_KEY_LEN],
                             const uint8_t *input, size_t input_len,
                             uint8_t *out1,
                             uint8_t *out2,
                             uint8_t *out3)
{
    if (key == NULL || out1 == NULL || (out3 != NULL && out2 == NULL) ||
        (input_len > 0U && input == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }

    uint8_t tau0[KIRA_WGN_HASH_LEN];
    uint8_t tau1[KIRA_WGN_HASH_LEN];
    uint8_t tau2[KIRA_WGN_HASH_LEN];
    uint8_t tau3[KIRA_WGN_HASH_LEN];
    uint8_t buf[KIRA_WGN_HASH_LEN + 1U];
    int rc = KIRA_WGN_OK;

    /* tau0 = HMAC-BLAKE2s(key, input) */
    rc = kira_wgn_hmac_blake2s(key, KIRA_WGN_KEY_LEN, input, input_len, tau0);
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }

    /* tau1 = HMAC-BLAKE2s(tau0, 0x01) */
    buf[0] = 0x01U;
    rc = kira_wgn_hmac_blake2s(tau0, sizeof(tau0), buf, 1U, tau1);
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }

    if (out2 != NULL) {
        /* tau2 = HMAC-BLAKE2s(tau0, tau1 || 0x02) */
        memcpy(buf, tau1, sizeof(tau1));
        buf[KIRA_WGN_HASH_LEN] = 0x02U;
        rc = kira_wgn_hmac_blake2s(tau0, sizeof(tau0), buf, sizeof(buf), tau2);
        if (rc != KIRA_WGN_OK) {
            goto cleanup;
        }

        if (out3 != NULL) {
            /* tau3 = HMAC-BLAKE2s(tau0, tau2 || 0x03) */
            memcpy(buf, tau2, sizeof(tau2));
            buf[KIRA_WGN_HASH_LEN] = 0x03U;
            rc = kira_wgn_hmac_blake2s(tau0, sizeof(tau0), buf, sizeof(buf), tau3);
            if (rc != KIRA_WGN_OK) {
                goto cleanup;
            }
            memcpy(out3, tau3, KIRA_WGN_KEY_LEN);
        }
        memcpy(out2, tau2, KIRA_WGN_KEY_LEN);
    }

    /* Commit out1 last so pointer aliasing (out1 == key) is always safe */
    memcpy(out1, tau1, KIRA_WGN_KEY_LEN);

cleanup:
    kira_wgn_memzero(buf, sizeof(buf));
    kira_wgn_memzero(tau3, sizeof(tau3));
    kira_wgn_memzero(tau2, sizeof(tau2));
    kira_wgn_memzero(tau1, sizeof(tau1));
    kira_wgn_memzero(tau0, sizeof(tau0));
    return rc;
}

int kira_wgn_kdf1(const uint8_t key[KIRA_WGN_KEY_LEN],
                  const uint8_t *input, size_t input_len,
                  uint8_t out1[KIRA_WGN_KEY_LEN])
{
    return kira_wgn_kdf_core(key, input, input_len, out1, NULL, NULL);
}

int kira_wgn_kdf2(const uint8_t key[KIRA_WGN_KEY_LEN],
                  const uint8_t *input, size_t input_len,
                  uint8_t out1[KIRA_WGN_KEY_LEN],
                  uint8_t out2[KIRA_WGN_KEY_LEN])
{
    if (out2 == NULL) {
        return KIRA_WGN_ERR_INVALID;
    }
    return kira_wgn_kdf_core(key, input, input_len, out1, out2, NULL);
}

int kira_wgn_kdf3(const uint8_t key[KIRA_WGN_KEY_LEN],
                  const uint8_t *input, size_t input_len,
                  uint8_t out1[KIRA_WGN_KEY_LEN],
                  uint8_t out2[KIRA_WGN_KEY_LEN],
                  uint8_t out3[KIRA_WGN_KEY_LEN])
{
    if (out2 == NULL || out3 == NULL) {
        return KIRA_WGN_ERR_INVALID;
    }
    return kira_wgn_kdf_core(key, input, input_len, out1, out2, out3);
}

int kira_wgn_state_init(kira_wgn_state_t *state)
{
    if (state == NULL) {
        return KIRA_WGN_ERR_INVALID;
    }

    static const uint8_t construction[] = KIRA_WGN_CONSTRUCTION;
    static const uint8_t identifier[]   = KIRA_WGN_IDENTIFIER;

    /* C0 = Hash("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s") */
    int rc = kira_wgn_blake2s(NULL, 0U,
                              construction, sizeof(construction) - 1U,
                              state->chaining_key, KIRA_WGN_KEY_LEN);
    if (rc != KIRA_WGN_OK) {
        return rc;
    }

    /* H0 = Hash(C0 || "WireGuard v1 zx2c4 Jason@zx2c4.com") */
    kira_wgn_blake2s_ctx_t ctx;
    rc = kira_wgn_blake2s_init(&ctx, NULL, 0U, KIRA_WGN_HASH_LEN);
    if (rc != KIRA_WGN_OK) {
        return rc;
    }
    rc = kira_wgn_blake2s_update(&ctx, state->chaining_key, KIRA_WGN_KEY_LEN);
    if (rc != KIRA_WGN_OK) {
        kira_wgn_memzero(&ctx, sizeof(ctx));
        return rc;
    }
    rc = kira_wgn_blake2s_update(&ctx, identifier, sizeof(identifier) - 1U);
    if (rc != KIRA_WGN_OK) {
        kira_wgn_memzero(&ctx, sizeof(ctx));
        return rc;
    }
    return kira_wgn_blake2s_final(&ctx, state->hash, KIRA_WGN_HASH_LEN);
}

void kira_wgn_state_zero(kira_wgn_state_t *state)
{
    kira_wgn_memzero(state, sizeof(*state));
}

int kira_wgn_mix_hash(kira_wgn_state_t *state,
                      const uint8_t *data, size_t data_len)
{
    if (state == NULL || (data_len > 0U && data == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }

    kira_wgn_blake2s_ctx_t ctx;
    uint8_t next_hash[KIRA_WGN_HASH_LEN];
    int rc = kira_wgn_blake2s_init(&ctx, NULL, 0U, KIRA_WGN_HASH_LEN);
    if (rc != KIRA_WGN_OK) {
        return rc;
    }
    rc = kira_wgn_blake2s_update(&ctx, state->hash, KIRA_WGN_HASH_LEN);
    if (rc != KIRA_WGN_OK) {
        kira_wgn_memzero(&ctx, sizeof(ctx));
        return rc;
    }
    rc = kira_wgn_blake2s_update(&ctx, data, data_len);
    if (rc != KIRA_WGN_OK) {
        kira_wgn_memzero(&ctx, sizeof(ctx));
        return rc;
    }
    rc = kira_wgn_blake2s_final(&ctx, next_hash, sizeof(next_hash));
    if (rc == KIRA_WGN_OK) {
        memcpy(state->hash, next_hash, KIRA_WGN_HASH_LEN);
    }
    kira_wgn_memzero(next_hash, sizeof(next_hash));
    return rc;
}

int kira_wgn_mix_key(kira_wgn_state_t *state,
                     const uint8_t *ikm, size_t ikm_len,
                     uint8_t *key_out)
{
    if (state == NULL || (ikm_len > 0U && ikm == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }

    if (key_out == NULL) {
        return kira_wgn_kdf1(state->chaining_key, ikm, ikm_len,
                             state->chaining_key);
    }
    return kira_wgn_kdf2(state->chaining_key, ikm, ikm_len,
                         state->chaining_key, key_out);
}

int kira_wgn_mix_key_and_hash(kira_wgn_state_t *state,
                              const uint8_t *psk, size_t psk_len,
                              uint8_t key_out[KIRA_WGN_KEY_LEN])
{
    if (state == NULL || key_out == NULL || (psk_len > 0U && psk == NULL)) {
        return KIRA_WGN_ERR_INVALID;
    }

    uint8_t next_ck[KIRA_WGN_KEY_LEN];
    uint8_t tau[KIRA_WGN_HASH_LEN];
    uint8_t next_key[KIRA_WGN_KEY_LEN];

    int rc = kira_wgn_kdf3(state->chaining_key, psk, psk_len,
                           next_ck, tau, next_key);
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }

    rc = kira_wgn_mix_hash(state, tau, sizeof(tau));
    if (rc != KIRA_WGN_OK) {
        goto cleanup;
    }

    memcpy(state->chaining_key, next_ck, KIRA_WGN_KEY_LEN);
    memcpy(key_out, next_key, KIRA_WGN_KEY_LEN);

cleanup:
    kira_wgn_memzero(next_key, sizeof(next_key));
    kira_wgn_memzero(tau, sizeof(tau));
    kira_wgn_memzero(next_ck, sizeof(next_ck));
    return rc;
}

int kira_wgn_split(const kira_wgn_state_t *state,
                   uint8_t send_key_out[KIRA_WGN_KEY_LEN],
                   uint8_t recv_key_out[KIRA_WGN_KEY_LEN])
{
    if (state == NULL || send_key_out == NULL || recv_key_out == NULL) {
        return KIRA_WGN_ERR_INVALID;
    }
    return kira_wgn_kdf2(state->chaining_key, NULL, 0U,
                         send_key_out, recv_key_out);
}
