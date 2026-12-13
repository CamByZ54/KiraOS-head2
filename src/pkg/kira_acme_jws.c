#include "kira_acme_jws.h"

#include <string.h>

/* ============================================================================
 * Error Strings
 * ============================================================================ */

const char *kira_jws_err_str(int err) {
    switch (err) {
        case KIRA_JWS_OK:                   return "OK";
        case KIRA_JWS_ERR_INVALID_ARG:      return "invalid argument";
        case KIRA_JWS_ERR_BUFFER_TOO_SMALL: return "buffer too small";
        case KIRA_JWS_ERR_INVALID_B64U:     return "invalid base64url encoding";
        case KIRA_JWS_ERR_INVALID_FORMAT:   return "invalid JWS/JWT compact format";
        default:                            return "unknown error";
    }
}

/* ============================================================================
 * Internal FIPS 180-4 SHA-256 (static helpers to avoid symbol collisions)
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  block[64];
    size_t   block_len;
} kira_jws_sha256_ctx_t;

static const uint32_t kira_jws_sha256_k[64] = {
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

static inline uint32_t kira_jws_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t kira_jws_load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void kira_jws_store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void kira_jws_sha256_transform(kira_jws_sha256_ctx_t *ctx,
                                      const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16u; ++i) {
        w[i] = kira_jws_load_be32(block + i * 4u);
    }
    for (size_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = kira_jws_rotr32(w[i - 15u], 7u) ^
                      kira_jws_rotr32(w[i - 15u], 18u) ^
                      (w[i - 15u] >> 3u);
        uint32_t s1 = kira_jws_rotr32(w[i - 2u], 17u) ^
                      kira_jws_rotr32(w[i - 2u], 19u) ^
                      (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64u; ++i) {
        uint32_t S1 = kira_jws_rotr32(e, 6u) ^
                      kira_jws_rotr32(e, 11u) ^
                      kira_jws_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kira_jws_sha256_k[i] + w[i];
        uint32_t S0 = kira_jws_rotr32(a, 2u) ^
                      kira_jws_rotr32(a, 13u) ^
                      kira_jws_rotr32(a, 22u);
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
}

static void kira_jws_sha256_init(kira_jws_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0u;
    ctx->block_len = 0u;
}

static void kira_jws_sha256_update(kira_jws_sha256_ctx_t *ctx,
                                   const uint8_t *data, size_t len) {
    if (len == 0u) {
        return;
    }
    ctx->bitlen += (uint64_t)len * 8u;

    size_t offset = 0u;
    if (ctx->block_len > 0u) {
        size_t take = 64u - ctx->block_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == 64u) {
            kira_jws_sha256_transform(ctx, ctx->block);
            ctx->block_len = 0u;
        }
    }

    while (offset + 64u <= len) {
        kira_jws_sha256_transform(ctx, data + offset);
        offset += 64u;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->block, data + offset, rem);
        ctx->block_len = rem;
    }
}

static void kira_jws_sha256_final(kira_jws_sha256_ctx_t *ctx,
                                  uint8_t out[KIRA_JWS_SHA256_LEN]) {
    size_t i = ctx->block_len;
    ctx->block[i++] = 0x80u;

    if (i > 56u) {
        while (i < 64u) {
            ctx->block[i++] = 0u;
        }
        kira_jws_sha256_transform(ctx, ctx->block);
        i = 0u;
    }

    while (i < 56u) {
        ctx->block[i++] = 0u;
    }

    uint64_t bitlen = ctx->bitlen;
    for (int shift = 56; shift >= 0; shift -= 8) {
        ctx->block[i++] = (uint8_t)(bitlen >> (unsigned int)shift);
    }

    kira_jws_sha256_transform(ctx, ctx->block);

    for (size_t j = 0u; j < 8u; ++j) {
        kira_jws_store_be32(out + j * 4u, ctx->state[j]);
    }
}

void kira_jws_sha256(const uint8_t *data, size_t len,
                     uint8_t out[KIRA_JWS_SHA256_LEN]) {
    kira_jws_sha256_ctx_t ctx;
    kira_jws_sha256_init(&ctx);
    if (data != NULL && len > 0u) {
        kira_jws_sha256_update(&ctx, data, len);
    }
    kira_jws_sha256_final(&ctx, out);
}

/* ============================================================================
 * RFC 4648 Section 5 Padding-Free Base64url Codec
 * ============================================================================ */

static const char kira_jws_b64u_alphabet[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int kira_jws_b64u_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '-')             return 62;
    if (c == '_')             return 63;
    return -1;
}

size_t kira_jws_b64u_encoded_len(size_t raw_len) {
    size_t full_groups = raw_len / 3u;
    size_t rem = raw_len % 3u;
    return full_groups * 4u + (rem == 0u ? 0u : rem + 1u);
}

size_t kira_jws_b64u_decoded_max_len(size_t b64u_len) {
    size_t full_groups = b64u_len / 4u;
    size_t rem = b64u_len % 4u;
    return full_groups * 3u + (rem >= 2u ? (rem - 1u) : 0u);
}

int kira_jws_b64u_encode(const uint8_t *in, size_t in_len,
                         char *out, size_t out_cap, size_t *out_len) {
    if (out == NULL || (in == NULL && in_len > 0u)) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    size_t needed = kira_jws_b64u_encoded_len(in_len);
    if (out_cap < needed + 1u) {
        return KIRA_JWS_ERR_BUFFER_TOO_SMALL;
    }

    size_t i = 0u;
    size_t o = 0u;
    while (i + 3u <= in_len) {
        uint32_t triple = ((uint32_t)in[i] << 16) |
                          ((uint32_t)in[i + 1u] << 8) |
                          ((uint32_t)in[i + 2u]);
        out[o++] = kira_jws_b64u_alphabet[(triple >> 18) & 0x3Fu];
        out[o++] = kira_jws_b64u_alphabet[(triple >> 12) & 0x3Fu];
        out[o++] = kira_jws_b64u_alphabet[(triple >> 6)  & 0x3Fu];
        out[o++] = kira_jws_b64u_alphabet[triple & 0x3Fu];
        i += 3u;
    }

    size_t rem = in_len - i;
    if (rem == 1u) {
        uint32_t v = (uint32_t)in[i];
        out[o++] = kira_jws_b64u_alphabet[(v >> 2) & 0x3Fu];
        out[o++] = kira_jws_b64u_alphabet[(v << 4) & 0x3Fu];
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)in[i] << 8) | (uint32_t)in[i + 1u];
        out[o++] = kira_jws_b64u_alphabet[(v >> 10) & 0x3Fu];
        out[o++] = kira_jws_b64u_alphabet[(v >> 4)  & 0x3Fu];
        out[o++] = kira_jws_b64u_alphabet[(v << 2)  & 0x3Fu];
    }

    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return KIRA_JWS_OK;
}

int kira_jws_b64u_decode(const char *in, size_t in_len,
                         uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((in == NULL && in_len > 0u) || out_len == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    size_t rem = in_len % 4u;
    if (rem == 1u) {
        return KIRA_JWS_ERR_INVALID_B64U;
    }

    size_t decoded_len = kira_jws_b64u_decoded_max_len(in_len);
    if (decoded_len > 0u && out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }
    if (out_cap < decoded_len) {
        return KIRA_JWS_ERR_BUFFER_TOO_SMALL;
    }

    size_t i = 0u;
    size_t o = 0u;
    while (i + 4u <= in_len) {
        int v0 = kira_jws_b64u_val((unsigned char)in[i]);
        int v1 = kira_jws_b64u_val((unsigned char)in[i + 1u]);
        int v2 = kira_jws_b64u_val((unsigned char)in[i + 2u]);
        int v3 = kira_jws_b64u_val((unsigned char)in[i + 3u]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
        uint32_t triple = ((uint32_t)v0 << 18) |
                          ((uint32_t)v1 << 12) |
                          ((uint32_t)v2 << 6)  |
                          ((uint32_t)v3);
        out[o++] = (uint8_t)((triple >> 16) & 0xFFu);
        out[o++] = (uint8_t)((triple >> 8)  & 0xFFu);
        out[o++] = (uint8_t)(triple & 0xFFu);
        i += 4u;
    }

    if (rem == 2u) {
        int v0 = kira_jws_b64u_val((unsigned char)in[i]);
        int v1 = kira_jws_b64u_val((unsigned char)in[i + 1u]);
        if (v0 < 0 || v1 < 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
        /* RFC 4648 Section 3.5: non-zero trailing pad bits are invalid */
        if ((v1 & 0x0F) != 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
        out[o++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
    } else if (rem == 3u) {
        int v0 = kira_jws_b64u_val((unsigned char)in[i]);
        int v1 = kira_jws_b64u_val((unsigned char)in[i + 1u]);
        int v2 = kira_jws_b64u_val((unsigned char)in[i + 2u]);
        if (v0 < 0 || v1 < 0 || v2 < 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
        /* RFC 4648 Section 3.5: non-zero trailing pad bits are invalid */
        if ((v2 & 0x03) != 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
        uint32_t v = ((uint32_t)v0 << 12) | ((uint32_t)v1 << 6) | (uint32_t)v2;
        out[o++] = (uint8_t)((v >> 10) & 0xFFu);
        out[o++] = (uint8_t)((v >> 2)  & 0xFFu);
    }

    *out_len = o;
    return KIRA_JWS_OK;
}

/* ============================================================================
 * RFC 7638 Canonical OKP/Ed25519 JWK & SHA-256 Thumbprint
 * ============================================================================ */

int kira_jws_okp_ed25519_jwk_canonical(
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *out, size_t out_cap, size_t *out_len) {
    if (pubkey == NULL || out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    static const char prefix[] = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"";
    static const char suffix[] = "\"}";
    const size_t prefix_len = sizeof(prefix) - 1u; /* 34 */
    const size_t suffix_len = sizeof(suffix) - 1u; /* 2 */

    char x_b64u[KIRA_JWS_THUMBPRINT_B64U_LEN + 1u];
    size_t x_len = 0u;
    int rc = kira_jws_b64u_encode(pubkey, KIRA_JWS_ED25519_PUBKEY_LEN,
                                  x_b64u, sizeof(x_b64u), &x_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    size_t total = prefix_len + x_len + suffix_len; /* 79 */
    if (out_cap < total + 1u) {
        return KIRA_JWS_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out, prefix, prefix_len);
    memcpy(out + prefix_len, x_b64u, x_len);
    memcpy(out + prefix_len + x_len, suffix, suffix_len);
    out[total] = '\0';

    if (out_len != NULL) {
        *out_len = total;
    }
    return KIRA_JWS_OK;
}

int kira_jws_jwk_thumbprint_raw(
    const char *canonical_jwk, size_t jwk_len,
    uint8_t digest_out[KIRA_JWS_SHA256_LEN]) {
    if (canonical_jwk == NULL || jwk_len == 0u || digest_out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }
    kira_jws_sha256((const uint8_t *)canonical_jwk, jwk_len, digest_out);
    return KIRA_JWS_OK;
}

int kira_jws_jwk_thumbprint_b64u(
    const char *canonical_jwk, size_t jwk_len,
    char *out, size_t out_cap, size_t *out_len) {
    if (canonical_jwk == NULL || jwk_len == 0u || out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    uint8_t digest[KIRA_JWS_SHA256_LEN];
    kira_jws_sha256((const uint8_t *)canonical_jwk, jwk_len, digest);
    return kira_jws_b64u_encode(digest, sizeof(digest), out, out_cap, out_len);
}

int kira_jws_okp_ed25519_thumbprint(
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *thumbprint_b64u_out, size_t out_cap, size_t *out_len) {
    if (pubkey == NULL || thumbprint_b64u_out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    char jwk[KIRA_JWS_OKP_JWK_CANON_LEN + 1u];
    size_t jwk_len = 0u;
    int rc = kira_jws_okp_ed25519_jwk_canonical(pubkey, jwk, sizeof(jwk), &jwk_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    return kira_jws_jwk_thumbprint_b64u(jwk, jwk_len,
                                        thumbprint_b64u_out, out_cap, out_len);
}

/* ============================================================================
 * RFC 8555 Section 8.1 ACME Key Authorization & DNS-01 Digest
 * ============================================================================ */

int kira_jws_acme_key_authorization(
    const char *token, size_t token_len,
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *out, size_t out_cap, size_t *out_len) {
    if (token == NULL || token_len == 0u || pubkey == NULL || out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    /* RFC 8555 Section 8.1: token must contain only Base64url characters */
    for (size_t i = 0u; i < token_len; ++i) {
        if (kira_jws_b64u_val((unsigned char)token[i]) < 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
    }

    char thumb[KIRA_JWS_THUMBPRINT_B64U_LEN + 1u];
    size_t thumb_len = 0u;
    int rc = kira_jws_okp_ed25519_thumbprint(pubkey, thumb, sizeof(thumb), &thumb_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    size_t total = token_len + 1u + thumb_len;
    if (out_cap < total + 1u) {
        return KIRA_JWS_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out, token, token_len);
    out[token_len] = '.';
    memcpy(out + token_len + 1u, thumb, thumb_len);
    out[total] = '\0';

    if (out_len != NULL) {
        *out_len = total;
    }
    return KIRA_JWS_OK;
}

int kira_jws_acme_dns01_value(
    const char *token, size_t token_len,
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *out, size_t out_cap, size_t *out_len) {
    if (token == NULL || token_len == 0u || pubkey == NULL || out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    for (size_t i = 0u; i < token_len; ++i) {
        if (kira_jws_b64u_val((unsigned char)token[i]) < 0) {
            return KIRA_JWS_ERR_INVALID_B64U;
        }
    }

    char thumb[KIRA_JWS_THUMBPRINT_B64U_LEN + 1u];
    size_t thumb_len = 0u;
    int rc = kira_jws_okp_ed25519_thumbprint(pubkey, thumb, sizeof(thumb), &thumb_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    /* Stream SHA-256(token || '.' || thumb) to support arbitrary token lengths */
    kira_jws_sha256_ctx_t ctx;
    uint8_t digest[KIRA_JWS_SHA256_LEN];
    const uint8_t dot = (uint8_t)'.';
    kira_jws_sha256_init(&ctx);
    kira_jws_sha256_update(&ctx, (const uint8_t *)token, token_len);
    kira_jws_sha256_update(&ctx, &dot, 1u);
    kira_jws_sha256_update(&ctx, (const uint8_t *)thumb, thumb_len);
    kira_jws_sha256_final(&ctx, digest);

    return kira_jws_b64u_encode(digest, sizeof(digest), out, out_cap, out_len);
}

/* ============================================================================
 * RFC 7515 / RFC 8555 Compact JWS/JWT Envelope Codec
 * ============================================================================ */

int kira_jws_signing_input(
    const uint8_t *header, size_t header_len,
    const uint8_t *payload, size_t payload_len,
    char *out, size_t out_cap, size_t *out_len) {
    if (header == NULL || header_len == 0u ||
        (payload == NULL && payload_len > 0u) || out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    size_t h_enc = kira_jws_b64u_encoded_len(header_len);
    size_t p_enc = kira_jws_b64u_encoded_len(payload_len);
    size_t total = h_enc + 1u + p_enc;
    if (out_cap < total + 1u) {
        return KIRA_JWS_ERR_BUFFER_TOO_SMALL;
    }

    size_t n1 = 0u;
    int rc = kira_jws_b64u_encode(header, header_len, out, out_cap, &n1);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    out[n1] = '.';

    size_t n2 = 0u;
    rc = kira_jws_b64u_encode(payload, payload_len,
                              out + n1 + 1u, out_cap - (n1 + 1u), &n2);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    if (out_len != NULL) {
        *out_len = n1 + 1u + n2;
    }
    return KIRA_JWS_OK;
}

int kira_jws_compact_serialize(
    const uint8_t *header, size_t header_len,
    const uint8_t *payload, size_t payload_len,
    const uint8_t *signature, size_t sig_len,
    char *out, size_t out_cap, size_t *out_len) {
    if (header == NULL || header_len == 0u ||
        (payload == NULL && payload_len > 0u) ||
        (signature == NULL && sig_len > 0u) ||
        out == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    size_t h_enc = kira_jws_b64u_encoded_len(header_len);
    size_t p_enc = kira_jws_b64u_encoded_len(payload_len);
    size_t s_enc = kira_jws_b64u_encoded_len(sig_len);
    size_t total = h_enc + 1u + p_enc + 1u + s_enc;
    if (out_cap < total + 1u) {
        return KIRA_JWS_ERR_BUFFER_TOO_SMALL;
    }

    size_t si_len = 0u;
    int rc = kira_jws_signing_input(header, header_len, payload, payload_len,
                                    out, out_cap, &si_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    out[si_len] = '.';

    size_t n3 = 0u;
    rc = kira_jws_b64u_encode(signature, sig_len,
                              out + si_len + 1u, out_cap - (si_len + 1u), &n3);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    if (out_len != NULL) {
        *out_len = si_len + 1u + n3;
    }
    return KIRA_JWS_OK;
}

int kira_jws_compact_parse(
    const char *token, size_t token_len,
    kira_jws_compact_t *parsed) {
    if (token == NULL || token_len == 0u || parsed == NULL) {
        return KIRA_JWS_ERR_INVALID_ARG;
    }

    /* Locate the exact two '.' separators required by RFC 7515 Section 7.1 */
    const char *dot1 = NULL;
    const char *dot2 = NULL;
    for (size_t i = 0u; i < token_len; ++i) {
        if (token[i] == '.') {
            if (dot1 == NULL) {
                dot1 = token + i;
            } else if (dot2 == NULL) {
                dot2 = token + i;
            } else {
                /* More than two dots: invalid compact JWS */
                return KIRA_JWS_ERR_INVALID_FORMAT;
            }
        }
    }

    if (dot1 == NULL || dot2 == NULL) {
        return KIRA_JWS_ERR_INVALID_FORMAT;
    }

    size_t h_b64u_len = (size_t)(dot1 - token);
    size_t p_b64u_len = (size_t)(dot2 - (dot1 + 1));
    size_t s_b64u_len = (size_t)((token + token_len) - (dot2 + 1));

    /* Protected header MUST be non-empty in Compact Serialization */
    if (h_b64u_len == 0u) {
        return KIRA_JWS_ERR_INVALID_FORMAT;
    }

    const char *h_b64u = token;
    const char *p_b64u = dot1 + 1;
    const char *s_b64u = dot2 + 1;

    size_t h_len = 0u;
    size_t p_len = 0u;
    size_t s_len = 0u;

    int rc = kira_jws_b64u_decode(h_b64u, h_b64u_len,
                                  parsed->header, parsed->header_cap, &h_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    rc = kira_jws_b64u_decode(p_b64u, p_b64u_len,
                              parsed->payload, parsed->payload_cap, &p_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    rc = kira_jws_b64u_decode(s_b64u, s_b64u_len,
                              parsed->signature, parsed->signature_cap, &s_len);
    if (rc != KIRA_JWS_OK) {
        return rc;
    }

    parsed->signing_input     = token;
    parsed->signing_input_len = (size_t)(dot2 - token);
    parsed->header_b64u       = h_b64u;
    parsed->header_b64u_len   = h_b64u_len;
    parsed->payload_b64u      = p_b64u;
    parsed->payload_b64u_len  = p_b64u_len;
    parsed->sig_b64u          = s_b64u;
    parsed->sig_b64u_len      = s_b64u_len;
    parsed->header_len        = h_len;
    parsed->payload_len       = p_len;
    parsed->signature_len     = s_len;

    return KIRA_JWS_OK;
}
