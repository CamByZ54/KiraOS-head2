/*
 * KiraOS v2.0.0 RFC 8439 ChaCha20-Poly1305 AEAD Cipher Implementation
 * Pure C11, 100% self-contained, zero external libraries.
 */

#include "kira_aead.h"

#include <string.h>

/* -------------------------------------------------------------------------- */
/* Internal helpers                                                           */
/* -------------------------------------------------------------------------- */

static uint32_t load32_le(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static void store32_le(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static void store64_le(uint8_t *dst, uint64_t val) {
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
    dst[4] = (uint8_t)((val >> 32) & 0xFFU);
    dst[5] = (uint8_t)((val >> 40) & 0xFFU);
    dst[6] = (uint8_t)((val >> 48) & 0xFFU);
    dst[7] = (uint8_t)((val >> 56) & 0xFFU);
}

static uint32_t rotl32(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32U - n));
}

#define KIRA_CHACHA_QR(a, b, c, d)          \
    do {                                    \
        (a) += (b); (d) ^= (a); (d) = rotl32((d), 16U); \
        (c) += (d); (b) ^= (c); (b) = rotl32((b), 12U); \
        (a) += (b); (d) ^= (a); (d) = rotl32((d),  8U); \
        (c) += (d); (b) ^= (c); (b) = rotl32((b),  7U); \
    } while (0)

/* -------------------------------------------------------------------------- */
/* Constant-time & zeroization helpers                                        */
/* -------------------------------------------------------------------------- */

int kira_aead_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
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
    /* Return 1 if diff == 0, else 0, without data-dependent branches */
    return (int)(((uint32_t)diff - 1U) >> 31);
}

void kira_aead_memzero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

void kira_aead_secure_zero(void *ptr, size_t len) {
    kira_aead_memzero(ptr, len);
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.3 & 2.4: ChaCha20                                       */
/* -------------------------------------------------------------------------- */

void kira_chacha20_block(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                         uint32_t counter,
                         const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                         uint8_t out[KIRA_AEAD_BLOCK_SIZE]) {
    uint32_t state[16];
    uint32_t x[16];

    /* Constants: "expand 32-byte k" */
    state[0]  = 0x61707865U;
    state[1]  = 0x3320646EU;
    state[2]  = 0x79622D32U;
    state[3]  = 0x6B206574U;

    /* 256-bit key (little-endian) */
    state[4]  = load32_le(key + 0);
    state[5]  = load32_le(key + 4);
    state[6]  = load32_le(key + 8);
    state[7]  = load32_le(key + 12);
    state[8]  = load32_le(key + 16);
    state[9]  = load32_le(key + 20);
    state[10] = load32_le(key + 24);
    state[11] = load32_le(key + 28);

    /* 32-bit block counter and 96-bit nonce */
    state[12] = counter;
    state[13] = load32_le(nonce + 0);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    memcpy(x, state, sizeof(state));

    /* 20 rounds (10 double rounds: column + diagonal) */
    for (unsigned int i = 0U; i < 10U; ++i) {
        /* Column rounds */
        KIRA_CHACHA_QR(x[0], x[4], x[8],  x[12]);
        KIRA_CHACHA_QR(x[1], x[5], x[9],  x[13]);
        KIRA_CHACHA_QR(x[2], x[6], x[10], x[14]);
        KIRA_CHACHA_QR(x[3], x[7], x[11], x[15]);
        /* Diagonal rounds */
        KIRA_CHACHA_QR(x[0], x[5], x[10], x[15]);
        KIRA_CHACHA_QR(x[1], x[6], x[11], x[12]);
        KIRA_CHACHA_QR(x[2], x[7], x[8],  x[13]);
        KIRA_CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }

    for (unsigned int i = 0U; i < 16U; ++i) {
        store32_le(out + (i * 4U), x[i] + state[i]);
    }

    kira_aead_memzero(state, sizeof(state));
    kira_aead_memzero(x, sizeof(x));
}

int kira_chacha20_xor(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                      uint32_t counter,
                      const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                      const uint8_t *in,
                      uint8_t *out,
                      size_t len) {
    if (key == NULL || nonce == NULL) {
        return KIRA_AEAD_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_AEAD_OK;
    }
    if (in == NULL || out == NULL) {
        return KIRA_AEAD_ERR_ARGS;
    }

    /* Check for 32-bit block counter wraparound */
    uint64_t blocks_needed = ((uint64_t)len + 63ULL) / 64ULL;
    uint64_t max_blocks = ((uint64_t)0xFFFFFFFFU - (uint64_t)counter) + 1ULL;
    if (blocks_needed > max_blocks) {
        return KIRA_AEAD_ERR_LEN;
    }

    uint8_t keystream[KIRA_AEAD_BLOCK_SIZE];
    size_t offset = 0U;
    uint32_t ctr = counter;

    while (offset < len) {
        kira_chacha20_block(key, ctr, nonce, keystream);
        size_t chunk = len - offset;
        if (chunk > KIRA_AEAD_BLOCK_SIZE) {
            chunk = KIRA_AEAD_BLOCK_SIZE;
        }
        for (size_t i = 0U; i < chunk; ++i) {
            out[offset + i] = (uint8_t)(in[offset + i] ^ keystream[i]);
        }
        offset += chunk;
        if (offset < len) {
            ctr += 1U;
        }
    }

    kira_aead_memzero(keystream, sizeof(keystream));
    return KIRA_AEAD_OK;
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.5: Poly1305 (5x26-bit constant-time limb arithmetic)    */
/* -------------------------------------------------------------------------- */

static void poly1305_blocks(kira_poly1305_ctx_t *ctx,
                            const uint8_t *m,
                            size_t bytes,
                            int is_final) {
    const uint32_t hibit = is_final ? 0U : (1U << 24);
    const uint32_t r0 = ctx->r[0];
    const uint32_t r1 = ctx->r[1];
    const uint32_t r2 = ctx->r[2];
    const uint32_t r3 = ctx->r[3];
    const uint32_t r4 = ctx->r[4];

    const uint32_t s1 = r1 * 5U;
    const uint32_t s2 = r2 * 5U;
    const uint32_t s3 = r3 * 5U;
    const uint32_t s4 = r4 * 5U;

    uint32_t h0 = ctx->h[0];
    uint32_t h1 = ctx->h[1];
    uint32_t h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3];
    uint32_t h4 = ctx->h[4];

    while (bytes >= 16U) {
        /* h += m[i] */
        h0 += (load32_le(m + 0)) & 0x03FFFFFFU;
        h1 += (load32_le(m + 3) >> 2) & 0x03FFFFFFU;
        h2 += (load32_le(m + 6) >> 4) & 0x03FFFFFFU;
        h3 += (load32_le(m + 9) >> 6) & 0x03FFFFFFU;
        h4 += (load32_le(m + 12) >> 8) | hibit;

        /* h *= r (mod 2^130 - 5) */
        uint64_t d0 = ((uint64_t)h0 * r0) + ((uint64_t)h1 * s4) +
                      ((uint64_t)h2 * s3) + ((uint64_t)h3 * s2) +
                      ((uint64_t)h4 * s1);
        uint64_t d1 = ((uint64_t)h0 * r1) + ((uint64_t)h1 * r0) +
                      ((uint64_t)h2 * s4) + ((uint64_t)h3 * s3) +
                      ((uint64_t)h4 * s2);
        uint64_t d2 = ((uint64_t)h0 * r2) + ((uint64_t)h1 * r1) +
                      ((uint64_t)h2 * r0) + ((uint64_t)h3 * s4) +
                      ((uint64_t)h4 * s3);
        uint64_t d3 = ((uint64_t)h0 * r3) + ((uint64_t)h1 * r2) +
                      ((uint64_t)h2 * r1) + ((uint64_t)h3 * r0) +
                      ((uint64_t)h4 * s4);
        uint64_t d4 = ((uint64_t)h0 * r4) + ((uint64_t)h1 * r3) +
                      ((uint64_t)h2 * r2) + ((uint64_t)h3 * r1) +
                      ((uint64_t)h4 * r0);

        /* Partial carry propagation */
        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x03FFFFFFU;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x03FFFFFFU;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x03FFFFFFU;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x03FFFFFFU;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x03FFFFFFU;
        h0 += c * 5U; c = h0 >> 26; h0 &= 0x03FFFFFFU;
        h1 += c;

        m += 16U;
        bytes -= 16U;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

void kira_poly1305_init(kira_poly1305_ctx_t *ctx,
                        const uint8_t key[KIRA_AEAD_KEY_SIZE]) {
    if (ctx == NULL || key == NULL) {
        return;
    }

    /* r &= 0x0ffffffc0ffffffc0ffffffc0fffffff (RFC 8439 Section 2.5 clamp) */
    ctx->r[0] = (load32_le(key + 0)) & 0x03FFFFFFU;
    ctx->r[1] = (load32_le(key + 3) >> 2) & 0x03FFFF03U;
    ctx->r[2] = (load32_le(key + 6) >> 4) & 0x03FFC0FFU;
    ctx->r[3] = (load32_le(key + 9) >> 6) & 0x03F03FFFU;
    ctx->r[4] = (load32_le(key + 12) >> 8) & 0x000FFFFFU;

    /* Accumulator h = 0 */
    ctx->h[0] = 0U;
    ctx->h[1] = 0U;
    ctx->h[2] = 0U;
    ctx->h[3] = 0U;
    ctx->h[4] = 0U;

    /* One-time pad s = key[16..31] */
    ctx->pad[0] = load32_le(key + 16);
    ctx->pad[1] = load32_le(key + 20);
    ctx->pad[2] = load32_le(key + 24);
    ctx->pad[3] = load32_le(key + 28);

    memset(ctx->buffer, 0, sizeof(ctx->buffer));
    ctx->leftover = 0U;
}

void kira_poly1305_update(kira_poly1305_ctx_t *ctx,
                          const uint8_t *data,
                          size_t len) {
    if (ctx == NULL || (data == NULL && len > 0U) || len == 0U) {
        return;
    }

    /* Fill buffered partial block first */
    if (ctx->leftover > 0U) {
        size_t want = 16U - ctx->leftover;
        if (want > len) {
            want = len;
        }
        memcpy(ctx->buffer + ctx->leftover, data, want);
        data += want;
        len -= want;
        ctx->leftover += want;
        if (ctx->leftover < 16U) {
            return;
        }
        poly1305_blocks(ctx, ctx->buffer, 16U, 0);
        kira_aead_memzero(ctx->buffer, sizeof(ctx->buffer));
        ctx->leftover = 0U;
    }

    /* Process full 16-byte blocks directly */
    if (len >= 16U) {
        size_t full_bytes = len & ~(size_t)15U;
        poly1305_blocks(ctx, data, full_bytes, 0);
        data += full_bytes;
        len -= full_bytes;
    }

    /* Buffer remaining trailing bytes */
    if (len > 0U) {
        memcpy(ctx->buffer, data, len);
        ctx->leftover = len;
    }
}

void kira_poly1305_final(kira_poly1305_ctx_t *ctx,
                         uint8_t tag[KIRA_AEAD_TAG_SIZE]) {
    if (ctx == NULL || tag == NULL) {
        return;
    }

    /* Process final partial block with appended 0x01 byte */
    if (ctx->leftover > 0U) {
        size_t i = ctx->leftover;
        ctx->buffer[i++] = 0x01U;
        while (i < 16U) {
            ctx->buffer[i++] = 0x00U;
        }
        poly1305_blocks(ctx, ctx->buffer, 16U, 1);
    }

    /* Full carry chain */
    uint32_t h0 = ctx->h[0];
    uint32_t h1 = ctx->h[1];
    uint32_t h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3];
    uint32_t h4 = ctx->h[4];

    uint32_t c;
    c = h1 >> 26; h1 &= 0x03FFFFFFU;
    h2 += c; c = h2 >> 26; h2 &= 0x03FFFFFFU;
    h3 += c; c = h3 >> 26; h3 &= 0x03FFFFFFU;
    h4 += c; c = h4 >> 26; h4 &= 0x03FFFFFFU;
    h0 += c * 5U; c = h0 >> 26; h0 &= 0x03FFFFFFU;
    h1 += c;

    /* Compute h - p = h + 5 - 2^130 */
    uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x03FFFFFFU;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03FFFFFFU;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03FFFFFFU;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03FFFFFFU;
    uint32_t g4 = h4 + c - (1U << 26);

    /* Constant-time select: h if h < p, else g (= h - p) */
    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* Pack 5x26-bit limbs into 4x32-bit words (mod 2^128) */
    uint32_t w0 = (h0) | (h1 << 26);
    uint32_t w1 = (h1 >> 6) | (h2 << 20);
    uint32_t w2 = (h2 >> 12) | (h3 << 14);
    uint32_t w3 = (h3 >> 18) | (h4 << 8);

    /* Add one-time pad s (mod 2^128) */
    uint64_t f;
    f = (uint64_t)w0 + ctx->pad[0];                w0 = (uint32_t)f;
    f = (uint64_t)w1 + ctx->pad[1] + (f >> 32);    w1 = (uint32_t)f;
    f = (uint64_t)w2 + ctx->pad[2] + (f >> 32);    w2 = (uint32_t)f;
    f = (uint64_t)w3 + ctx->pad[3] + (f >> 32);    w3 = (uint32_t)f;

    store32_le(tag + 0,  w0);
    store32_le(tag + 4,  w1);
    store32_le(tag + 8,  w2);
    store32_le(tag + 12, w3);

    kira_aead_memzero(ctx, sizeof(*ctx));
}

int kira_poly1305_mac(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                      const uint8_t *msg,
                      size_t msg_len,
                      uint8_t tag[KIRA_AEAD_TAG_SIZE]) {
    if (key == NULL || tag == NULL || (msg == NULL && msg_len > 0U)) {
        return KIRA_AEAD_ERR_ARGS;
    }

    kira_poly1305_ctx_t ctx;
    kira_poly1305_init(&ctx, key);
    if (msg_len > 0U) {
        kira_poly1305_update(&ctx, msg, msg_len);
    }
    kira_poly1305_final(&ctx, tag);
    kira_aead_memzero(&ctx, sizeof(ctx));
    return KIRA_AEAD_OK;
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.8: AEAD_CHACHA20_POLY1305                               */
/* -------------------------------------------------------------------------- */

static void aead_compute_tag(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                             const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                             const uint8_t *aad,
                             size_t aad_len,
                             const uint8_t *ciphertext,
                             size_t ciphertext_len,
                             uint8_t tag_out[KIRA_AEAD_TAG_SIZE]) {
    static const uint8_t ZEROS[16] = {0};
    uint8_t block0[KIRA_AEAD_BLOCK_SIZE];
    uint8_t lengths[16];
    kira_poly1305_ctx_t poly;

    /* RFC 8439 Section 2.6: poly1305_key_gen(key, nonce) = block(0)[0..31] */
    kira_chacha20_block(key, 0U, nonce, block0);
    kira_poly1305_init(&poly, block0);
    kira_aead_memzero(block0, sizeof(block0));

    /* AAD || pad16(AAD) */
    if (aad_len > 0U) {
        kira_poly1305_update(&poly, aad, aad_len);
        size_t aad_pad = (16U - (aad_len & 15U)) & 15U;
        if (aad_pad > 0U) {
            kira_poly1305_update(&poly, ZEROS, aad_pad);
        }
    }

    /* Ciphertext || pad16(Ciphertext) */
    if (ciphertext_len > 0U) {
        kira_poly1305_update(&poly, ciphertext, ciphertext_len);
        size_t ct_pad = (16U - (ciphertext_len & 15U)) & 15U;
        if (ct_pad > 0U) {
            kira_poly1305_update(&poly, ZEROS, ct_pad);
        }
    }

    /* le64(aad_len) || le64(ciphertext_len) */
    store64_le(lengths + 0, (uint64_t)aad_len);
    store64_le(lengths + 8, (uint64_t)ciphertext_len);
    kira_poly1305_update(&poly, lengths, sizeof(lengths));

    kira_poly1305_final(&poly, tag_out);
    kira_aead_memzero(lengths, sizeof(lengths));
    kira_aead_memzero(&poly, sizeof(poly));
}

int kira_aead_seal(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                   const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                   const uint8_t *aad,
                   size_t aad_len,
                   const uint8_t *plaintext,
                   size_t plaintext_len,
                   uint8_t *ciphertext,
                   uint8_t tag[KIRA_AEAD_TAG_SIZE]) {
    if (key == NULL || nonce == NULL || tag == NULL) {
        return KIRA_AEAD_ERR_ARGS;
    }
    if (aad_len > 0U && aad == NULL) {
        return KIRA_AEAD_ERR_ARGS;
    }
    if (plaintext_len > 0U && (plaintext == NULL || ciphertext == NULL)) {
        return KIRA_AEAD_ERR_ARGS;
    }

    /* Counter 0 is reserved for Poly1305 OTK; encryption starts at counter 1 */
    if (plaintext_len > 0U) {
        int rc = kira_chacha20_xor(key, 1U, nonce, plaintext, ciphertext,
                                   plaintext_len);
        if (rc != KIRA_AEAD_OK) {
            return rc;
        }
    }

    aead_compute_tag(key, nonce, aad, aad_len, ciphertext, plaintext_len, tag);
    return KIRA_AEAD_OK;
}

int kira_aead_open(const uint8_t key[KIRA_AEAD_KEY_SIZE],
                   const uint8_t nonce[KIRA_AEAD_NONCE_SIZE],
                   const uint8_t *aad,
                   size_t aad_len,
                   const uint8_t *ciphertext,
                   size_t ciphertext_len,
                   const uint8_t tag[KIRA_AEAD_TAG_SIZE],
                   uint8_t *plaintext) {
    if (key == NULL || nonce == NULL || tag == NULL) {
        return KIRA_AEAD_ERR_ARGS;
    }
    if (aad_len > 0U && aad == NULL) {
        return KIRA_AEAD_ERR_ARGS;
    }
    if (ciphertext_len > 0U && (ciphertext == NULL || plaintext == NULL)) {
        return KIRA_AEAD_ERR_ARGS;
    }

    /* Validate counter range before authenticating */
    if (ciphertext_len > 0U) {
        uint64_t blocks_needed = ((uint64_t)ciphertext_len + 63ULL) / 64ULL;
        if (blocks_needed > (uint64_t)0xFFFFFFFFU) {
            return KIRA_AEAD_ERR_LEN;
        }
    }

    /* Verify authentication tag in constant time BEFORE decryption */
    uint8_t expected_tag[KIRA_AEAD_TAG_SIZE];
    aead_compute_tag(key, nonce, aad, aad_len, ciphertext, ciphertext_len,
                     expected_tag);

    int match = kira_aead_consttime_eq(expected_tag, tag, KIRA_AEAD_TAG_SIZE);
    kira_aead_memzero(expected_tag, sizeof(expected_tag));

    if (!match) {
        if (ciphertext_len > 0U && plaintext != NULL) {
            kira_aead_memzero(plaintext, ciphertext_len);
        }
        return KIRA_AEAD_ERR_AUTH;
    }

    if (ciphertext_len > 0U) {
        int rc = kira_chacha20_xor(key, 1U, nonce, ciphertext, plaintext,
                                   ciphertext_len);
        if (rc != KIRA_AEAD_OK) {
            kira_aead_memzero(plaintext, ciphertext_len);
            return rc;
        }
    }

    return KIRA_AEAD_OK;
}
