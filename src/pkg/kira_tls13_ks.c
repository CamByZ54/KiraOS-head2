#include "kira_tls13_ks.h"

#include <string.h>

static void kira_tls13_memzero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : : "r"(ptr) : "memory");
#endif
}

static inline uint32_t kira_tls13_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t kira_tls13_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void kira_tls13_put_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static const uint32_t kira_tls13_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void kira_tls13_sha256_transform(kira_tls13_sha256_ctx_t *ctx,
                                        const uint8_t block[KIRA_TLS13_SHA256_BLOCK_LEN]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = kira_tls13_be32(block + i * 4u);
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = kira_tls13_rotr32(w[i - 15], 7u) ^
                      kira_tls13_rotr32(w[i - 15], 18u) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = kira_tls13_rotr32(w[i - 2], 17u) ^
                      kira_tls13_rotr32(w[i - 2], 19u) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64; ++i) {
        uint32_t S1 = kira_tls13_rotr32(e, 6u) ^
                      kira_tls13_rotr32(e, 11u) ^
                      kira_tls13_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kira_tls13_sha256_k[i] + w[i];
        uint32_t S0 = kira_tls13_rotr32(a, 2u) ^
                      kira_tls13_rotr32(a, 13u) ^
                      kira_tls13_rotr32(a, 22u);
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

    kira_tls13_memzero(w, sizeof(w));
}

void kira_tls13_sha256_init(kira_tls13_sha256_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buf_len = 0;
}

void kira_tls13_sha256_update(kira_tls13_sha256_ctx_t *ctx,
                              const uint8_t *data, size_t len) {
    if (!ctx || (!data && len > 0)) {
        return;
    }
    while (len > 0) {
        size_t space = KIRA_TLS13_SHA256_BLOCK_LEN - ctx->buf_len;
        size_t take = (len < space) ? len : space;
        memcpy(ctx->buffer + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == KIRA_TLS13_SHA256_BLOCK_LEN) {
            kira_tls13_sha256_transform(ctx, ctx->buffer);
            ctx->bitlen += 512u;
            ctx->buf_len = 0;
        }
    }
}

void kira_tls13_sha256_final(kira_tls13_sha256_ctx_t *ctx,
                             uint8_t out[KIRA_TLS13_HASH_LEN]) {
    if (!ctx || !out) {
        return;
    }
    uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->buf_len * 8u);

    ctx->buffer[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buffer + ctx->buf_len, 0,
               KIRA_TLS13_SHA256_BLOCK_LEN - ctx->buf_len);
        kira_tls13_sha256_transform(ctx, ctx->buffer);
        ctx->buf_len = 0;
    }
    memset(ctx->buffer + ctx->buf_len, 0, 56u - ctx->buf_len);

    for (size_t i = 0; i < 8; ++i) {
        ctx->buffer[56u + i] = (uint8_t)((total_bits >> (56u - i * 8u)) & 0xFFu);
    }
    kira_tls13_sha256_transform(ctx, ctx->buffer);

    for (size_t i = 0; i < 8; ++i) {
        kira_tls13_put_be32(out + i * 4u, ctx->state[i]);
    }
    kira_tls13_memzero(ctx, sizeof(*ctx));
}

void kira_tls13_sha256(const uint8_t *data, size_t len,
                       uint8_t out[KIRA_TLS13_HASH_LEN]) {
    kira_tls13_sha256_ctx_t ctx;
    kira_tls13_sha256_init(&ctx);
    if (len > 0 && data != NULL) {
        kira_tls13_sha256_update(&ctx, data, len);
    }
    kira_tls13_sha256_final(&ctx, out);
}

int kira_tls13_hmac_sha256(const uint8_t *key, size_t key_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t out[KIRA_TLS13_HASH_LEN]) {
    if (!out || (!key && key_len > 0) || (!data && data_len > 0)) {
        return -1;
    }

    uint8_t k_pad[KIRA_TLS13_SHA256_BLOCK_LEN];
    uint8_t ipad[KIRA_TLS13_SHA256_BLOCK_LEN];
    uint8_t opad[KIRA_TLS13_SHA256_BLOCK_LEN];
    uint8_t inner_hash[KIRA_TLS13_HASH_LEN];

    memset(k_pad, 0, sizeof(k_pad));
    if (key_len > KIRA_TLS13_SHA256_BLOCK_LEN) {
        kira_tls13_sha256(key, key_len, k_pad);
    } else if (key_len > 0) {
        memcpy(k_pad, key, key_len);
    }

    for (size_t i = 0; i < KIRA_TLS13_SHA256_BLOCK_LEN; ++i) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5cu);
    }

    kira_tls13_sha256_ctx_t ctx;
    kira_tls13_sha256_init(&ctx);
    kira_tls13_sha256_update(&ctx, ipad, sizeof(ipad));
    if (data_len > 0) {
        kira_tls13_sha256_update(&ctx, data, data_len);
    }
    kira_tls13_sha256_final(&ctx, inner_hash);

    kira_tls13_sha256_init(&ctx);
    kira_tls13_sha256_update(&ctx, opad, sizeof(opad));
    kira_tls13_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
    kira_tls13_sha256_final(&ctx, out);

    kira_tls13_memzero(k_pad, sizeof(k_pad));
    kira_tls13_memzero(ipad, sizeof(ipad));
    kira_tls13_memzero(opad, sizeof(opad));
    kira_tls13_memzero(inner_hash, sizeof(inner_hash));
    return 0;
}

int kira_tls13_hkdf_extract(const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            uint8_t prk_out[KIRA_TLS13_HASH_LEN]) {
    if (!prk_out || (!salt && salt_len > 0) || (!ikm && ikm_len > 0)) {
        return -1;
    }

    uint8_t zero_salt[KIRA_TLS13_HASH_LEN];
    const uint8_t *effective_salt = salt;
    size_t effective_salt_len = salt_len;

    if (!salt || salt_len == 0) {
        memset(zero_salt, 0, sizeof(zero_salt));
        effective_salt = zero_salt;
        effective_salt_len = sizeof(zero_salt);
    }

    return kira_tls13_hmac_sha256(effective_salt, effective_salt_len,
                                  ikm, ikm_len, prk_out);
}

int kira_tls13_hkdf_expand(const uint8_t *prk, size_t prk_len,
                           const uint8_t *info, size_t info_len,
                           uint8_t *okm_out, size_t okm_len) {
    if (!prk || prk_len < KIRA_TLS13_HASH_LEN ||
        (!info && info_len > 0) ||
        (!okm_out && okm_len > 0) ||
        okm_len > KIRA_TLS13_MAX_OKM_LEN) {
        return -1;
    }
    if (okm_len == 0) {
        return 0;
    }

    uint8_t k_pad[KIRA_TLS13_SHA256_BLOCK_LEN];
    uint8_t ipad[KIRA_TLS13_SHA256_BLOCK_LEN];
    uint8_t opad[KIRA_TLS13_SHA256_BLOCK_LEN];

    memset(k_pad, 0, sizeof(k_pad));
    if (prk_len > KIRA_TLS13_SHA256_BLOCK_LEN) {
        kira_tls13_sha256(prk, prk_len, k_pad);
    } else {
        memcpy(k_pad, prk, prk_len);
    }
    for (size_t i = 0; i < KIRA_TLS13_SHA256_BLOCK_LEN; ++i) {
        ipad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_pad[i] ^ 0x5cu);
    }

    uint8_t t[KIRA_TLS13_HASH_LEN];
    uint8_t inner_hash[KIRA_TLS13_HASH_LEN];
    size_t t_len = 0;
    size_t offset = 0;
    uint8_t counter = 1u;

    while (offset < okm_len) {
        kira_tls13_sha256_ctx_t ctx;
        kira_tls13_sha256_init(&ctx);
        kira_tls13_sha256_update(&ctx, ipad, sizeof(ipad));
        if (t_len > 0) {
            kira_tls13_sha256_update(&ctx, t, t_len);
        }
        if (info_len > 0) {
            kira_tls13_sha256_update(&ctx, info, info_len);
        }
        kira_tls13_sha256_update(&ctx, &counter, 1u);
        kira_tls13_sha256_final(&ctx, inner_hash);

        kira_tls13_sha256_init(&ctx);
        kira_tls13_sha256_update(&ctx, opad, sizeof(opad));
        kira_tls13_sha256_update(&ctx, inner_hash, sizeof(inner_hash));
        kira_tls13_sha256_final(&ctx, t);

        t_len = KIRA_TLS13_HASH_LEN;
        size_t remain = okm_len - offset;
        size_t copy_len = (remain < KIRA_TLS13_HASH_LEN) ? remain : KIRA_TLS13_HASH_LEN;
        memcpy(okm_out + offset, t, copy_len);
        offset += copy_len;
        counter++;
    }

    kira_tls13_memzero(k_pad, sizeof(k_pad));
    kira_tls13_memzero(ipad, sizeof(ipad));
    kira_tls13_memzero(opad, sizeof(opad));
    kira_tls13_memzero(t, sizeof(t));
    kira_tls13_memzero(inner_hash, sizeof(inner_hash));
    return 0;
}

int kira_tls13_hkdf_expand_label(const uint8_t secret[KIRA_TLS13_HASH_LEN],
                                 const char *label,
                                 const uint8_t *context, size_t ctx_len,
                                 uint8_t *out, size_t out_len) {
    if (!secret || !label || (!context && ctx_len > 0) ||
        (!out && out_len > 0) ||
        out_len > KIRA_TLS13_MAX_OKM_LEN ||
        ctx_len > KIRA_TLS13_MAX_CONTEXT_LEN) {
        return -1;
    }

    static const char prefix[] = "tls13 ";
    const size_t prefix_len = 6u;
    size_t label_len = strlen(label);
    if (label_len == 0 || label_len > KIRA_TLS13_MAX_LABEL_LEN) {
        return -1;
    }

    /* HkdfLabel = uint16(out_len) || vec8("tls13 " + label) || vec8(context) */
    uint8_t hkdf_label[2u + 1u + 255u + 1u + 255u];
    size_t pos = 0;

    hkdf_label[pos++] = (uint8_t)((out_len >> 8) & 0xFFu);
    hkdf_label[pos++] = (uint8_t)(out_len & 0xFFu);
    hkdf_label[pos++] = (uint8_t)(prefix_len + label_len);
    memcpy(hkdf_label + pos, prefix, prefix_len);
    pos += prefix_len;
    memcpy(hkdf_label + pos, label, label_len);
    pos += label_len;
    hkdf_label[pos++] = (uint8_t)ctx_len;
    if (ctx_len > 0) {
        memcpy(hkdf_label + pos, context, ctx_len);
        pos += ctx_len;
    }

    int rc = kira_tls13_hkdf_expand(secret, KIRA_TLS13_HASH_LEN,
                                    hkdf_label, pos, out, out_len);
    kira_tls13_memzero(hkdf_label, sizeof(hkdf_label));
    return rc;
}

int kira_tls13_derive_secret_from_hash(const uint8_t secret[KIRA_TLS13_HASH_LEN],
                                       const char *label,
                                       const uint8_t transcript_hash[KIRA_TLS13_HASH_LEN],
                                       uint8_t out[KIRA_TLS13_HASH_LEN]) {
    if (!secret || !label || !transcript_hash || !out) {
        return -1;
    }
    return kira_tls13_hkdf_expand_label(secret, label,
                                        transcript_hash, KIRA_TLS13_HASH_LEN,
                                        out, KIRA_TLS13_HASH_LEN);
}

int kira_tls13_derive_secret(const uint8_t secret[KIRA_TLS13_HASH_LEN],
                             const char *label,
                             const uint8_t *messages, size_t messages_len,
                             uint8_t out[KIRA_TLS13_HASH_LEN]) {
    if (!secret || !label || (!messages && messages_len > 0) || !out) {
        return -1;
    }
    uint8_t transcript_hash[KIRA_TLS13_HASH_LEN];
    kira_tls13_sha256(messages, messages_len, transcript_hash);
    int rc = kira_tls13_derive_secret_from_hash(secret, label, transcript_hash, out);
    kira_tls13_memzero(transcript_hash, sizeof(transcript_hash));
    return rc;
}

int kira_tls13_derive_traffic_keys(const uint8_t traffic_secret[KIRA_TLS13_HASH_LEN],
                                   size_t key_len, size_t iv_len,
                                   uint8_t *key_out, uint8_t *iv_out) {
    if (!traffic_secret || !key_out || !iv_out || key_len == 0 || iv_len == 0) {
        return -1;
    }
    if (kira_tls13_hkdf_expand_label(traffic_secret, "key", NULL, 0,
                                     key_out, key_len) != 0) {
        return -1;
    }
    if (kira_tls13_hkdf_expand_label(traffic_secret, "iv", NULL, 0,
                                     iv_out, iv_len) != 0) {
        kira_tls13_memzero(key_out, key_len);
        return -1;
    }
    return 0;
}

int kira_tls13_early_secret(const uint8_t *psk, size_t psk_len,
                            uint8_t early_secret_out[KIRA_TLS13_HASH_LEN]) {
    if (!early_secret_out || (!psk && psk_len > 0)) {
        return -1;
    }
    uint8_t zero_ikm[KIRA_TLS13_HASH_LEN];
    const uint8_t *ikm = psk;
    size_t ikm_len = psk_len;
    if (!psk || psk_len == 0) {
        memset(zero_ikm, 0, sizeof(zero_ikm));
        ikm = zero_ikm;
        ikm_len = sizeof(zero_ikm);
    }
    return kira_tls13_hkdf_extract(NULL, 0, ikm, ikm_len, early_secret_out);
}

int kira_tls13_handshake_secret(const uint8_t early_secret[KIRA_TLS13_HASH_LEN],
                                const uint8_t *shared_secret, size_t shared_secret_len,
                                uint8_t handshake_secret_out[KIRA_TLS13_HASH_LEN]) {
    if (!early_secret || !shared_secret || shared_secret_len == 0 ||
        !handshake_secret_out) {
        return -1;
    }
    uint8_t derived[KIRA_TLS13_HASH_LEN];
    int rc = kira_tls13_derive_secret(early_secret, "derived", NULL, 0, derived);
    if (rc == 0) {
        rc = kira_tls13_hkdf_extract(derived, sizeof(derived),
                                     shared_secret, shared_secret_len,
                                     handshake_secret_out);
    }
    kira_tls13_memzero(derived, sizeof(derived));
    return rc;
}

int kira_tls13_master_secret(const uint8_t handshake_secret[KIRA_TLS13_HASH_LEN],
                             uint8_t master_secret_out[KIRA_TLS13_HASH_LEN]) {
    if (!handshake_secret || !master_secret_out) {
        return -1;
    }
    uint8_t derived[KIRA_TLS13_HASH_LEN];
    uint8_t zero_ikm[KIRA_TLS13_HASH_LEN];
    memset(zero_ikm, 0, sizeof(zero_ikm));

    int rc = kira_tls13_derive_secret(handshake_secret, "derived", NULL, 0, derived);
    if (rc == 0) {
        rc = kira_tls13_hkdf_extract(derived, sizeof(derived),
                                     zero_ikm, sizeof(zero_ikm),
                                     master_secret_out);
    }
    kira_tls13_memzero(derived, sizeof(derived));
    return rc;
}

int kira_tls13_finished_key(const uint8_t base_key[KIRA_TLS13_HASH_LEN],
                            uint8_t finished_key_out[KIRA_TLS13_HASH_LEN]) {
    if (!base_key || !finished_key_out) {
        return -1;
    }
    return kira_tls13_hkdf_expand_label(base_key, "finished", NULL, 0,
                                        finished_key_out, KIRA_TLS13_HASH_LEN);
}

int kira_tls13_finished_mac(const uint8_t finished_key[KIRA_TLS13_HASH_LEN],
                            const uint8_t transcript_hash[KIRA_TLS13_HASH_LEN],
                            uint8_t verify_data_out[KIRA_TLS13_HASH_LEN]) {
    if (!finished_key || !transcript_hash || !verify_data_out) {
        return -1;
    }
    return kira_tls13_hmac_sha256(finished_key, KIRA_TLS13_HASH_LEN,
                                  transcript_hash, KIRA_TLS13_HASH_LEN,
                                  verify_data_out);
}

int kira_tls13_finished_verify(const uint8_t finished_key[KIRA_TLS13_HASH_LEN],
                               const uint8_t transcript_hash[KIRA_TLS13_HASH_LEN],
                               const uint8_t peer_verify_data[KIRA_TLS13_HASH_LEN]) {
    if (!finished_key || !transcript_hash || !peer_verify_data) {
        return -1;
    }
    uint8_t expected[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_finished_mac(finished_key, transcript_hash, expected) != 0) {
        kira_tls13_memzero(expected, sizeof(expected));
        return -1;
    }

    /* Constant-time comparison via volatile XOR accumulation */
    const volatile uint8_t *a = (const volatile uint8_t *)expected;
    const volatile uint8_t *b = (const volatile uint8_t *)peer_verify_data;
    uint8_t diff = 0;
    for (size_t i = 0; i < KIRA_TLS13_HASH_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }

    kira_tls13_memzero(expected, sizeof(expected));
    return (diff == 0u) ? 0 : -1;
}

int kira_tls13_update_traffic_secret(const uint8_t traffic_secret[KIRA_TLS13_HASH_LEN],
                                     uint8_t next_secret_out[KIRA_TLS13_HASH_LEN]) {
    if (!traffic_secret || !next_secret_out) {
        return -1;
    }
    return kira_tls13_hkdf_expand_label(traffic_secret, "traffic upd", NULL, 0,
                                        next_secret_out, KIRA_TLS13_HASH_LEN);
}

void kira_tls13_ks_zeroize(kira_tls13_ks_t *ks) {
    if (!ks) {
        return;
    }
    kira_tls13_memzero(ks, sizeof(*ks));
}
