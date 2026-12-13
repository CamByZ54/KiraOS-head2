/*
 * KiraOS v0.1.0-alpha Self-Contained Authenticated Credential Vault
 * Pure C11, zero external library dependencies, zero link dependencies.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_vault.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/prctl.h>
#include <sys/resource.h>
#endif

/* =========================================================================
 * Internal endian & bit helpers
 * ========================================================================= */

static inline uint32_t rotl32(uint32_t v, unsigned int n) {
    return (v << n) | (v >> (32U - n));
}

static inline uint32_t rotr32(uint32_t v, unsigned int n) {
    return (v >> n) | (v << (32U - n));
}

static inline uint16_t load_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8U);
}

static inline void store_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static inline uint32_t load_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U) |
           ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56U) & 0xFFU);
    p[1] = (uint8_t)((v >> 48U) & 0xFFU);
    p[2] = (uint8_t)((v >> 40U) & 0xFFU);
    p[3] = (uint8_t)((v >> 32U) & 0xFFU);
    p[4] = (uint8_t)((v >> 24U) & 0xFFU);
    p[5] = (uint8_t)((v >> 16U) & 0xFFU);
    p[6] = (uint8_t)((v >> 8U) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

/* =========================================================================
 * Secure memory zeroization & constant-time comparison
 * ========================================================================= */

void kira_vault_secure_zero(void *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)buf;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : : "r"(buf) : "memory");
#endif
}

void kira_vault_memzero(void *ptr, size_t len) {
    kira_vault_secure_zero(ptr, len);
}

int kira_vault_harden_process(void) {
#if defined(__linux__) && defined(PR_SET_DUMPABLE)
    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
        return -1;
    }
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
    return 0;
#else
    return 0;
#endif
}

int kira_vault_ct_memcmp(const void *a, const void *b, size_t len) {
    if (len == 0U) {
        return 0;
    }
    if (a == NULL || b == NULL) {
        return 1;
    }
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (int)diff;
}

/* =========================================================================
 * Self-contained FIPS 180-4 SHA-256
 * ========================================================================= */

#define VAULT_SHA256_BLOCK_SIZE  64U
#define VAULT_SHA256_DIGEST_SIZE 32U

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buffer[VAULT_SHA256_BLOCK_SIZE];
    size_t   buffer_len;
} vault_sha256_ctx_t;

static const uint32_t VAULT_SHA256_K[64] = {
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

static void vault_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = load_be32(block + i * 4U);
    }
    for (size_t i = 16U; i < 64U; ++i) {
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

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1    = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch    = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + VAULT_SHA256_K[i] + w[i];
        uint32_t S0    = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj   = (a & b) ^ (a & c) ^ (b & c);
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

    kira_vault_secure_zero(w, sizeof(w));
}

static void vault_sha256_init(vault_sha256_ctx_t *ctx) {
    ctx->state[0]   = 0x6a09e667U;
    ctx->state[1]   = 0xbb67ae85U;
    ctx->state[2]   = 0x3c6ef372U;
    ctx->state[3]   = 0xa54ff53aU;
    ctx->state[4]   = 0x510e527fU;
    ctx->state[5]   = 0x9b05688cU;
    ctx->state[6]   = 0x1f83d9abU;
    ctx->state[7]   = 0x5be0cd19U;
    ctx->total_len  = 0U;
    ctx->buffer_len = 0U;
}

static void vault_sha256_update(vault_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (data == NULL || len == 0U) {
        return;
    }
    ctx->total_len += (uint64_t)len;

    if (ctx->buffer_len > 0U) {
        size_t take = VAULT_SHA256_BLOCK_SIZE - ctx->buffer_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        data += take;
        len  -= take;
        if (ctx->buffer_len == VAULT_SHA256_BLOCK_SIZE) {
            vault_sha256_transform(ctx->state, ctx->buffer);
            ctx->buffer_len = 0U;
        }
    }

    while (len >= VAULT_SHA256_BLOCK_SIZE) {
        vault_sha256_transform(ctx->state, data);
        data += VAULT_SHA256_BLOCK_SIZE;
        len  -= VAULT_SHA256_BLOCK_SIZE;
    }

    if (len > 0U) {
        memcpy(ctx->buffer, data, len);
        ctx->buffer_len = len;
    }
}

static void vault_sha256_final(vault_sha256_ctx_t *ctx, uint8_t out[VAULT_SHA256_DIGEST_SIZE]) {
    uint64_t bit_len = ctx->total_len * 8U;

    ctx->buffer[ctx->buffer_len++] = 0x80U;
    if (ctx->buffer_len > 56U) {
        memset(ctx->buffer + ctx->buffer_len, 0, VAULT_SHA256_BLOCK_SIZE - ctx->buffer_len);
        vault_sha256_transform(ctx->state, ctx->buffer);
        ctx->buffer_len = 0U;
    }
    memset(ctx->buffer + ctx->buffer_len, 0, 56U - ctx->buffer_len);
    store_be64(ctx->buffer + 56U, bit_len);
    vault_sha256_transform(ctx->state, ctx->buffer);

    for (size_t i = 0U; i < 8U; ++i) {
        store_be32(out + i * 4U, ctx->state[i]);
    }
    kira_vault_secure_zero(ctx, sizeof(*ctx));
}

static void vault_sha256(const uint8_t *data, size_t len, uint8_t out[VAULT_SHA256_DIGEST_SIZE]) {
    vault_sha256_ctx_t ctx;
    vault_sha256_init(&ctx);
    vault_sha256_update(&ctx, data, len);
    vault_sha256_final(&ctx, out);
}

/* =========================================================================
 * Self-contained RFC 2104 HMAC-SHA256 (streaming + one-shot)
 * ========================================================================= */

typedef struct {
    vault_sha256_ctx_t inner;
    uint8_t            opad[VAULT_SHA256_BLOCK_SIZE];
} vault_hmac_ctx_t;

static void vault_hmac_init(vault_hmac_ctx_t *ctx, const uint8_t *key, size_t key_len) {
    uint8_t k_block[VAULT_SHA256_BLOCK_SIZE];
    uint8_t ipad[VAULT_SHA256_BLOCK_SIZE];

    memset(k_block, 0, sizeof(k_block));
    if (key != NULL && key_len > 0U) {
        if (key_len > VAULT_SHA256_BLOCK_SIZE) {
            vault_sha256(key, key_len, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }

    for (size_t i = 0U; i < VAULT_SHA256_BLOCK_SIZE; ++i) {
        ipad[i]      = (uint8_t)(k_block[i] ^ 0x36U);
        ctx->opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    vault_sha256_init(&ctx->inner);
    vault_sha256_update(&ctx->inner, ipad, sizeof(ipad));

    kira_vault_secure_zero(k_block, sizeof(k_block));
    kira_vault_secure_zero(ipad, sizeof(ipad));
}

static void vault_hmac_update(vault_hmac_ctx_t *ctx, const uint8_t *data, size_t len) {
    vault_sha256_update(&ctx->inner, data, len);
}

static void vault_hmac_final(vault_hmac_ctx_t *ctx, uint8_t out[VAULT_SHA256_DIGEST_SIZE]) {
    uint8_t inner_digest[VAULT_SHA256_DIGEST_SIZE];
    vault_sha256_ctx_t outer;

    vault_sha256_final(&ctx->inner, inner_digest);

    vault_sha256_init(&outer);
    vault_sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
    vault_sha256_update(&outer, inner_digest, sizeof(inner_digest));
    vault_sha256_final(&outer, out);

    kira_vault_secure_zero(inner_digest, sizeof(inner_digest));
    kira_vault_secure_zero(ctx, sizeof(*ctx));
}

static void vault_hmac_sha256(const uint8_t *key, size_t key_len,
                              const uint8_t *data, size_t data_len,
                              uint8_t out[VAULT_SHA256_DIGEST_SIZE]) {
    vault_hmac_ctx_t ctx;
    vault_hmac_init(&ctx, key, key_len);
    vault_hmac_update(&ctx, data, data_len);
    vault_hmac_final(&ctx, out);
}

/* =========================================================================
 * Self-contained RFC 2898 PBKDF2-HMAC-SHA256
 * ========================================================================= */

static void vault_pbkdf2_sha256(const uint8_t *password, size_t pass_len,
                                const uint8_t *salt, size_t salt_len,
                                uint32_t iterations,
                                uint8_t *out_dk, size_t dk_len) {
    uint8_t u[VAULT_SHA256_DIGEST_SIZE];
    uint8_t t[VAULT_SHA256_DIGEST_SIZE];
    uint8_t block_be[4];
    size_t  offset = 0U;
    uint32_t block_index = 1U;

    while (offset < dk_len) {
        vault_hmac_ctx_t ctx;
        store_be32(block_be, block_index);

        vault_hmac_init(&ctx, password, pass_len);
        vault_hmac_update(&ctx, salt, salt_len);
        vault_hmac_update(&ctx, block_be, sizeof(block_be));
        vault_hmac_final(&ctx, u);

        memcpy(t, u, VAULT_SHA256_DIGEST_SIZE);

        for (uint32_t iter = 1U; iter < iterations; ++iter) {
            vault_hmac_sha256(password, pass_len, u, VAULT_SHA256_DIGEST_SIZE, u);
            for (size_t j = 0U; j < VAULT_SHA256_DIGEST_SIZE; ++j) {
                t[j] ^= u[j];
            }
        }

        size_t copy_len = dk_len - offset;
        if (copy_len > VAULT_SHA256_DIGEST_SIZE) {
            copy_len = VAULT_SHA256_DIGEST_SIZE;
        }
        memcpy(out_dk + offset, t, copy_len);
        offset += copy_len;
        block_index++;
    }

    kira_vault_secure_zero(u, sizeof(u));
    kira_vault_secure_zero(t, sizeof(t));
}

/* =========================================================================
 * Self-contained RFC 8439 ChaCha20 Stream Cipher
 * ========================================================================= */

static inline void chacha20_quarter_round(uint32_t *a, uint32_t *b,
                                          uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16U);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12U);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8U);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7U);
}

static void chacha20_block(const uint8_t key[KIRA_VAULT_KEY_SIZE],
                           const uint8_t nonce[KIRA_VAULT_NONCE_SIZE],
                           uint32_t counter,
                           uint8_t out_block[64]) {
    uint32_t state[16];
    uint32_t working[16];

    state[0]  = 0x61707865U; /* "expa" */
    state[1]  = 0x3320646eU; /* "nd 3" */
    state[2]  = 0x79622d32U; /* "2-by" */
    state[3]  = 0x6b206574U; /* "te k" */
    for (size_t i = 0U; i < 8U; ++i) {
        state[4U + i] = load_le32(key + i * 4U);
    }
    state[12] = counter;
    state[13] = load_le32(nonce + 0U);
    state[14] = load_le32(nonce + 4U);
    state[15] = load_le32(nonce + 8U);

    memcpy(working, state, sizeof(state));

    for (size_t round = 0U; round < 10U; ++round) {
        /* Column rounds */
        chacha20_quarter_round(&working[0], &working[4], &working[8],  &working[12]);
        chacha20_quarter_round(&working[1], &working[5], &working[9],  &working[13]);
        chacha20_quarter_round(&working[2], &working[6], &working[10], &working[14]);
        chacha20_quarter_round(&working[3], &working[7], &working[11], &working[15]);
        /* Diagonal rounds */
        chacha20_quarter_round(&working[0], &working[5], &working[10], &working[15]);
        chacha20_quarter_round(&working[1], &working[6], &working[11], &working[12]);
        chacha20_quarter_round(&working[2], &working[7], &working[8],  &working[13]);
        chacha20_quarter_round(&working[3], &working[4], &working[9],  &working[14]);
    }

    for (size_t i = 0U; i < 16U; ++i) {
        store_le32(out_block + i * 4U, working[i] + state[i]);
    }

    kira_vault_secure_zero(state, sizeof(state));
    kira_vault_secure_zero(working, sizeof(working));
}

void kira_vault_chacha20_xor(const uint8_t key[KIRA_VAULT_KEY_SIZE],
                             const uint8_t nonce[KIRA_VAULT_NONCE_SIZE],
                             uint32_t counter,
                             const uint8_t *in,
                             uint8_t *out,
                             size_t len) {
    if (key == NULL || nonce == NULL || out == NULL || len == 0U) {
        return;
    }
    uint8_t keystream[64];
    size_t offset = 0U;

    while (offset < len) {
        chacha20_block(key, nonce, counter, keystream);
        counter++;

        size_t chunk = len - offset;
        if (chunk > sizeof(keystream)) {
            chunk = sizeof(keystream);
        }
        for (size_t i = 0U; i < chunk; ++i) {
            uint8_t plain = (in != NULL) ? in[offset + i] : 0U;
            out[offset + i] = (uint8_t)(plain ^ keystream[i]);
        }
        offset += chunk;
    }

    kira_vault_secure_zero(keystream, sizeof(keystream));
}

/* =========================================================================
 * Entropy / Nonce Generation
 * ========================================================================= */

static kira_vault_status_t vault_random_bytes(uint8_t *out, size_t len) {
    if (len == 0U) {
        return KIRA_VAULT_OK;
    }
    if (out == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }

    size_t offset = 0U;
    while (offset < len) {
        ssize_t n = getrandom(out + offset, len - offset, 0U);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_vault_secure_zero(out, len);
            return KIRA_VAULT_ERR_ENTROPY;
        }
        if (n == 0) {
            kira_vault_secure_zero(out, len);
            return KIRA_VAULT_ERR_ENTROPY;
        }
        offset += (size_t)n;
    }
    return KIRA_VAULT_OK;
}

static kira_vault_status_t vault_generate_nonce(kira_vault_t *vault,
                                                uint8_t out_nonce[KIRA_VAULT_NONCE_SIZE]) {
    kira_vault_status_t st = vault_random_bytes(out_nonce, KIRA_VAULT_NONCE_SIZE);
    if (st != KIRA_VAULT_OK) {
        return st;
    }
    vault->nonce_counter++;
    /* Mix monotonic counter into last 8 bytes so nonces never repeat */
    uint8_t ctr_bytes[8];
    store_be64(ctr_bytes, vault->nonce_counter);
    for (size_t i = 0U; i < 8U; ++i) {
        out_nonce[4U + i] ^= ctr_bytes[i];
    }
    return KIRA_VAULT_OK;
}

/* =========================================================================
 * Internal Vault Authentication & Key Derivation Helpers
 * ========================================================================= */

static const uint8_t VAULT_MAGIC[4]        = { 'K', 'V', 'L', 'T' };
static const uint8_t DOMAIN_AUTH[]         = "KIRA-VAULT-AUTH-v1";
static const uint8_t DOMAIN_ENTRY[]        = "KIRA-VAULT-ENTRY-v1";
static const uint8_t DOMAIN_BLOB[]         = "KIRA-VAULT-BLOB-v1";

static void vault_derive_keys(const char *passphrase, size_t pass_len,
                              const uint8_t salt[KIRA_VAULT_SALT_SIZE],
                              uint32_t iterations,
                              uint8_t out_enc_key[KIRA_VAULT_KEY_SIZE],
                              uint8_t out_mac_key[KIRA_VAULT_KEY_SIZE]) {
    uint8_t dk[KIRA_VAULT_KEY_SIZE * 2U];
    vault_pbkdf2_sha256((const uint8_t *)passphrase, pass_len,
                        salt, KIRA_VAULT_SALT_SIZE,
                        iterations, dk, sizeof(dk));
    memcpy(out_enc_key, dk, KIRA_VAULT_KEY_SIZE);
    memcpy(out_mac_key, dk + KIRA_VAULT_KEY_SIZE, KIRA_VAULT_KEY_SIZE);
    kira_vault_secure_zero(dk, sizeof(dk));
}

static void vault_compute_auth_verifier(const uint8_t mac_key[KIRA_VAULT_KEY_SIZE],
                                        uint32_t version,
                                        uint32_t kdf_iterations,
                                        const uint8_t salt[KIRA_VAULT_SALT_SIZE],
                                        uint8_t out_verifier[KIRA_VAULT_TAG_SIZE]) {
    vault_hmac_ctx_t ctx;
    uint8_t ver_le[4];
    uint8_t iter_le[4];

    store_le32(ver_le, version);
    store_le32(iter_le, kdf_iterations);

    vault_hmac_init(&ctx, mac_key, KIRA_VAULT_KEY_SIZE);
    vault_hmac_update(&ctx, DOMAIN_AUTH, sizeof(DOMAIN_AUTH) - 1U);
    vault_hmac_update(&ctx, ver_le, sizeof(ver_le));
    vault_hmac_update(&ctx, iter_le, sizeof(iter_le));
    vault_hmac_update(&ctx, salt, KIRA_VAULT_SALT_SIZE);
    vault_hmac_final(&ctx, out_verifier);
}

static void vault_compute_entry_mac(const uint8_t mac_key[KIRA_VAULT_KEY_SIZE],
                                    const char *name, size_t name_len,
                                    const uint8_t nonce[KIRA_VAULT_NONCE_SIZE],
                                    const uint8_t *ciphertext, size_t secret_len,
                                    uint8_t out_tag[KIRA_VAULT_TAG_SIZE]) {
    vault_hmac_ctx_t ctx;
    uint8_t name_len_le[2];
    uint8_t sec_len_le[4];

    store_le16(name_len_le, (uint16_t)name_len);
    store_le32(sec_len_le, (uint32_t)secret_len);

    vault_hmac_init(&ctx, mac_key, KIRA_VAULT_KEY_SIZE);
    vault_hmac_update(&ctx, DOMAIN_ENTRY, sizeof(DOMAIN_ENTRY) - 1U);
    vault_hmac_update(&ctx, name_len_le, sizeof(name_len_le));
    vault_hmac_update(&ctx, (const uint8_t *)name, name_len);
    vault_hmac_update(&ctx, sec_len_le, sizeof(sec_len_le));
    vault_hmac_update(&ctx, nonce, KIRA_VAULT_NONCE_SIZE);
    if (secret_len > 0U && ciphertext != NULL) {
        vault_hmac_update(&ctx, ciphertext, secret_len);
    }
    vault_hmac_final(&ctx, out_tag);
}

static bool vault_validate_name(const char *name, size_t *out_len) {
    if (name == NULL) {
        return false;
    }
    size_t len = 0U;
    while (len < KIRA_VAULT_MAX_NAME_LEN && name[len] != '\0') {
        len++;
    }
    if (len == 0U || len >= KIRA_VAULT_MAX_NAME_LEN) {
        return false;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

static int vault_find_entry(const kira_vault_t *vault, const char *name) {
    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (vault->entries[i].in_use &&
            vault->entries[i].name[KIRA_VAULT_MAX_NAME_LEN - 1U] == '\0' &&
            strcmp(vault->entries[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int vault_find_free_slot(const kira_vault_t *vault) {
    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (!vault->entries[i].in_use) {
            return (int)i;
        }
    }
    return -1;
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

const char *kira_vault_strerror(kira_vault_status_t status) {
    switch (status) {
        case KIRA_VAULT_OK:                   return "OK";
        case KIRA_VAULT_ERR_INVALID:          return "Invalid argument";
        case KIRA_VAULT_ERR_LOCKED:           return "Vault is locked";
        case KIRA_VAULT_ERR_AUTH:             return "Authentication failed (wrong passphrase)";
        case KIRA_VAULT_ERR_TAMPERED:         return "Tampering detected (MAC mismatch)";
        case KIRA_VAULT_ERR_NOT_FOUND:        return "Secret not found";
        case KIRA_VAULT_ERR_FULL:             return "Vault capacity reached";
        case KIRA_VAULT_ERR_BUFFER_TOO_SMALL: return "Output buffer too small";
        case KIRA_VAULT_ERR_IO:               return "File I/O error";
        case KIRA_VAULT_ERR_FORMAT:           return "Invalid vault binary format";
        case KIRA_VAULT_ERR_ENTROPY:          return "Cryptographic entropy source failure";
        default:                              return "Unknown vault error";
    }
}

kira_vault_status_t kira_vault_init(kira_vault_t *vault,
                                    const char *passphrase,
                                    size_t pass_len,
                                    uint32_t kdf_iterations) {
    if (vault == NULL || passphrase == NULL || pass_len == 0U ||
        kdf_iterations > KIRA_VAULT_MAX_KDF_ITER) {
        return KIRA_VAULT_ERR_INVALID;
    }

    kira_vault_secure_zero(vault, sizeof(*vault));
    vault->version        = KIRA_VAULT_VERSION;
    vault->kdf_iterations = (kdf_iterations > 0U) ? kdf_iterations : KIRA_VAULT_DEFAULT_KDF_ITER;

    kira_vault_status_t rng_st = vault_random_bytes(vault->salt, KIRA_VAULT_SALT_SIZE);
    if (rng_st != KIRA_VAULT_OK) {
        kira_vault_secure_zero(vault, sizeof(*vault));
        return rng_st;
    }
    vault_derive_keys(passphrase, pass_len,
                      vault->salt, vault->kdf_iterations,
                      vault->enc_key, vault->mac_key);
    vault_compute_auth_verifier(vault->mac_key, vault->version,
                                vault->kdf_iterations, vault->salt,
                                vault->auth_verifier);

    vault->unlocked      = true;
    vault->nonce_counter = 0U;
    vault->entry_count   = 0U;
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_lock(kira_vault_t *vault) {
    if (vault == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }
    kira_vault_secure_zero(vault->enc_key, sizeof(vault->enc_key));
    kira_vault_secure_zero(vault->mac_key, sizeof(vault->mac_key));
    vault->unlocked = false;
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_unlock(kira_vault_t *vault,
                                      const char *passphrase,
                                      size_t pass_len) {
    if (vault == NULL || passphrase == NULL || pass_len == 0U) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (vault->version != KIRA_VAULT_VERSION || vault->kdf_iterations == 0U ||
        vault->kdf_iterations > KIRA_VAULT_MAX_KDF_ITER) {
        return KIRA_VAULT_ERR_FORMAT;
    }

    uint8_t cand_enc[KIRA_VAULT_KEY_SIZE];
    uint8_t cand_mac[KIRA_VAULT_KEY_SIZE];
    uint8_t cand_verifier[KIRA_VAULT_TAG_SIZE];

    vault_derive_keys(passphrase, pass_len,
                      vault->salt, vault->kdf_iterations,
                      cand_enc, cand_mac);
    vault_compute_auth_verifier(cand_mac, vault->version,
                                vault->kdf_iterations, vault->salt,
                                cand_verifier);

    if (kira_vault_ct_memcmp(cand_verifier, vault->auth_verifier, KIRA_VAULT_TAG_SIZE) != 0) {
        kira_vault_secure_zero(cand_enc, sizeof(cand_enc));
        kira_vault_secure_zero(cand_mac, sizeof(cand_mac));
        kira_vault_secure_zero(cand_verifier, sizeof(cand_verifier));
        return KIRA_VAULT_ERR_AUTH;
    }

    memcpy(vault->enc_key, cand_enc, KIRA_VAULT_KEY_SIZE);
    memcpy(vault->mac_key, cand_mac, KIRA_VAULT_KEY_SIZE);
    vault->unlocked = true;

    kira_vault_secure_zero(cand_enc, sizeof(cand_enc));
    kira_vault_secure_zero(cand_mac, sizeof(cand_mac));
    kira_vault_secure_zero(cand_verifier, sizeof(cand_verifier));
    return KIRA_VAULT_OK;
}

bool kira_vault_is_unlocked(const kira_vault_t *vault) {
    return (vault != NULL) && vault->unlocked;
}

kira_vault_status_t kira_vault_change_passphrase(kira_vault_t *vault,
                                                 const char *old_pass,
                                                 size_t old_len,
                                                 const char *new_pass,
                                                 size_t new_len) {
    if (vault == NULL || old_pass == NULL || old_len == 0U ||
        new_pass == NULL || new_len == 0U) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (vault->version != KIRA_VAULT_VERSION || vault->kdf_iterations == 0U ||
        vault->kdf_iterations > KIRA_VAULT_MAX_KDF_ITER) {
        return KIRA_VAULT_ERR_FORMAT;
    }

    /* Verify old passphrase */
    uint8_t old_enc[KIRA_VAULT_KEY_SIZE];
    uint8_t old_mac[KIRA_VAULT_KEY_SIZE];
    uint8_t old_verifier[KIRA_VAULT_TAG_SIZE];

    vault_derive_keys(old_pass, old_len,
                      vault->salt, vault->kdf_iterations,
                      old_enc, old_mac);
    vault_compute_auth_verifier(old_mac, vault->version,
                                vault->kdf_iterations, vault->salt,
                                old_verifier);

    if (kira_vault_ct_memcmp(old_verifier, vault->auth_verifier, KIRA_VAULT_TAG_SIZE) != 0) {
        kira_vault_secure_zero(old_enc, sizeof(old_enc));
        kira_vault_secure_zero(old_mac, sizeof(old_mac));
        kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
        return KIRA_VAULT_ERR_AUTH;
    }

    /* First verify every active entry's MAC before mutating any state */
    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (!vault->entries[i].in_use) {
            continue;
        }
        size_t name_len = 0U;
        if (!vault_validate_name(vault->entries[i].name, &name_len) ||
            vault->entries[i].secret_len > KIRA_VAULT_MAX_SECRET_LEN) {
            kira_vault_secure_zero(old_enc, sizeof(old_enc));
            kira_vault_secure_zero(old_mac, sizeof(old_mac));
            kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
            return KIRA_VAULT_ERR_TAMPERED;
        }
        uint8_t expected_tag[KIRA_VAULT_TAG_SIZE];
        vault_compute_entry_mac(old_mac,
                                vault->entries[i].name, name_len,
                                vault->entries[i].nonce,
                                vault->entries[i].ciphertext,
                                vault->entries[i].secret_len,
                                expected_tag);
        int bad = kira_vault_ct_memcmp(expected_tag, vault->entries[i].mac_tag,
                                       KIRA_VAULT_TAG_SIZE);
        kira_vault_secure_zero(expected_tag, sizeof(expected_tag));
        if (bad != 0) {
            kira_vault_secure_zero(old_enc, sizeof(old_enc));
            kira_vault_secure_zero(old_mac, sizeof(old_mac));
            kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
            return KIRA_VAULT_ERR_TAMPERED;
        }
    }

    /* Build re-encrypted vault atomically in a temporary copy */
    kira_vault_t *tmp = (kira_vault_t *)calloc(1U, sizeof(*tmp));
    if (tmp == NULL) {
        kira_vault_secure_zero(old_enc, sizeof(old_enc));
        kira_vault_secure_zero(old_mac, sizeof(old_mac));
        kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
        return KIRA_VAULT_ERR_IO;
    }
    memcpy(tmp, vault, sizeof(*tmp));

    uint8_t new_salt[KIRA_VAULT_SALT_SIZE];
    uint8_t new_enc[KIRA_VAULT_KEY_SIZE];
    uint8_t new_mac[KIRA_VAULT_KEY_SIZE];
    uint8_t new_verifier[KIRA_VAULT_TAG_SIZE];
    uint8_t plain_tmp[KIRA_VAULT_MAX_SECRET_LEN];
    kira_vault_status_t st = KIRA_VAULT_OK;

    st = vault_random_bytes(new_salt, KIRA_VAULT_SALT_SIZE);
    if (st != KIRA_VAULT_OK) {
        kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
        kira_vault_secure_zero(old_enc, sizeof(old_enc));
        kira_vault_secure_zero(old_mac, sizeof(old_mac));
        kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
        return st;
    }

    vault_derive_keys(new_pass, new_len,
                      new_salt, tmp->kdf_iterations,
                      new_enc, new_mac);
    vault_compute_auth_verifier(new_mac, tmp->version,
                                tmp->kdf_iterations, new_salt,
                                new_verifier);

    /* Re-encrypt all active entries in tmp with fresh nonces under new keys */
    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (!tmp->entries[i].in_use) {
            continue;
        }
        kira_vault_entry_t *e = &tmp->entries[i];
        size_t name_len = strlen(e->name);

        if (e->secret_len > 0U) {
            kira_vault_chacha20_xor(old_enc, e->nonce, 1U,
                                    e->ciphertext, plain_tmp, e->secret_len);
        }
        st = vault_generate_nonce(tmp, e->nonce);
        if (st != KIRA_VAULT_OK) {
            kira_vault_secure_zero(plain_tmp, sizeof(plain_tmp));
            kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
            kira_vault_secure_zero(old_enc, sizeof(old_enc));
            kira_vault_secure_zero(old_mac, sizeof(old_mac));
            kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
            kira_vault_secure_zero(new_salt, sizeof(new_salt));
            kira_vault_secure_zero(new_enc, sizeof(new_enc));
            kira_vault_secure_zero(new_mac, sizeof(new_mac));
            kira_vault_secure_zero(new_verifier, sizeof(new_verifier));
            return st;
        }
        if (e->secret_len > 0U) {
            kira_vault_chacha20_xor(new_enc, e->nonce, 1U,
                                    plain_tmp, e->ciphertext, e->secret_len);
        }
        vault_compute_entry_mac(new_mac, e->name, name_len,
                                e->nonce, e->ciphertext, e->secret_len,
                                e->mac_tag);
        kira_vault_secure_zero(plain_tmp, e->secret_len);
    }

    memcpy(tmp->salt, new_salt, KIRA_VAULT_SALT_SIZE);
    memcpy(tmp->auth_verifier, new_verifier, KIRA_VAULT_TAG_SIZE);
    if (tmp->unlocked) {
        memcpy(tmp->enc_key, new_enc, KIRA_VAULT_KEY_SIZE);
        memcpy(tmp->mac_key, new_mac, KIRA_VAULT_KEY_SIZE);
    } else {
        kira_vault_secure_zero(tmp->enc_key, sizeof(tmp->enc_key));
        kira_vault_secure_zero(tmp->mac_key, sizeof(tmp->mac_key));
    }

    /* Atomic commit to caller vault */
    memcpy(vault, tmp, sizeof(*vault));

    kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
    kira_vault_secure_zero(old_enc, sizeof(old_enc));
    kira_vault_secure_zero(old_mac, sizeof(old_mac));
    kira_vault_secure_zero(old_verifier, sizeof(old_verifier));
    kira_vault_secure_zero(new_salt, sizeof(new_salt));
    kira_vault_secure_zero(new_enc, sizeof(new_enc));
    kira_vault_secure_zero(new_mac, sizeof(new_mac));
    kira_vault_secure_zero(new_verifier, sizeof(new_verifier));
    kira_vault_secure_zero(plain_tmp, sizeof(plain_tmp));
    return KIRA_VAULT_OK;
}

void kira_vault_destroy(kira_vault_t *vault) {
    if (vault == NULL) {
        return;
    }
    kira_vault_secure_zero(vault, sizeof(*vault));
}

kira_vault_status_t kira_vault_put(kira_vault_t *vault,
                                   const char *name,
                                   const uint8_t *secret,
                                   size_t secret_len) {
    if (vault == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (!vault->unlocked) {
        return KIRA_VAULT_ERR_LOCKED;
    }

    size_t name_len = 0U;
    if (!vault_validate_name(name, &name_len)) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (secret_len > KIRA_VAULT_MAX_SECRET_LEN || (secret_len > 0U && secret == NULL)) {
        return KIRA_VAULT_ERR_INVALID;
    }

    int idx = vault_find_entry(vault, name);
    bool is_new = false;
    if (idx < 0) {
        idx = vault_find_free_slot(vault);
        if (idx < 0) {
            return KIRA_VAULT_ERR_FULL;
        }
        is_new = true;
    }

    kira_vault_entry_t tmp_entry;
    kira_vault_secure_zero(&tmp_entry, sizeof(tmp_entry));

    kira_vault_status_t rng_st = vault_generate_nonce(vault, tmp_entry.nonce);
    if (rng_st != KIRA_VAULT_OK) {
        kira_vault_secure_zero(&tmp_entry, sizeof(tmp_entry));
        return rng_st;
    }

    tmp_entry.in_use = true;
    memcpy(tmp_entry.name, name, name_len);
    tmp_entry.name[name_len] = '\0';
    tmp_entry.secret_len = secret_len;

    if (secret_len > 0U) {
        kira_vault_chacha20_xor(vault->enc_key, tmp_entry.nonce, 1U,
                                secret, tmp_entry.ciphertext, secret_len);
    }
    vault_compute_entry_mac(vault->mac_key, tmp_entry.name, name_len,
                            tmp_entry.nonce, tmp_entry.ciphertext, secret_len,
                            tmp_entry.mac_tag);

    memcpy(&vault->entries[idx], &tmp_entry, sizeof(tmp_entry));
    kira_vault_secure_zero(&tmp_entry, sizeof(tmp_entry));

    if (is_new) {
        vault->entry_count++;
    }
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_get(const kira_vault_t *vault,
                                   const char *name,
                                   uint8_t *out_buf,
                                   size_t out_cap,
                                   size_t *out_len) {
    if (vault == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (!vault->unlocked) {
        return KIRA_VAULT_ERR_LOCKED;
    }

    size_t name_len = 0U;
    if (!vault_validate_name(name, &name_len)) {
        return KIRA_VAULT_ERR_INVALID;
    }

    int idx = vault_find_entry(vault, name);
    if (idx < 0) {
        return KIRA_VAULT_ERR_NOT_FOUND;
    }

    const kira_vault_entry_t *e = &vault->entries[idx];
    if (e->secret_len > KIRA_VAULT_MAX_SECRET_LEN) {
        if (out_buf != NULL && out_cap > 0U) {
            kira_vault_secure_zero(out_buf, out_cap);
        }
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_VAULT_ERR_TAMPERED;
    }

    /* Authenticate BEFORE decrypting (Encrypt-then-MAC) */
    uint8_t expected_tag[KIRA_VAULT_TAG_SIZE];
    vault_compute_entry_mac(vault->mac_key, e->name, name_len,
                            e->nonce, e->ciphertext, e->secret_len,
                            expected_tag);
    int bad = kira_vault_ct_memcmp(expected_tag, e->mac_tag, KIRA_VAULT_TAG_SIZE);
    kira_vault_secure_zero(expected_tag, sizeof(expected_tag));
    if (bad != 0) {
        if (out_buf != NULL && out_cap > 0U) {
            kira_vault_secure_zero(out_buf, out_cap);
        }
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_VAULT_ERR_TAMPERED;
    }

    if (out_len != NULL) {
        *out_len = e->secret_len;
    }
    if (e->secret_len > out_cap || (e->secret_len > 0U && out_buf == NULL)) {
        return KIRA_VAULT_ERR_BUFFER_TOO_SMALL;
    }

    if (e->secret_len > 0U) {
        kira_vault_chacha20_xor(vault->enc_key, e->nonce, 1U,
                                e->ciphertext, out_buf, e->secret_len);
    }
    if (out_buf != NULL && out_cap > e->secret_len) {
        out_buf[e->secret_len] = '\0';
    }
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_del(kira_vault_t *vault, const char *name) {
    if (vault == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (!vault->unlocked) {
        return KIRA_VAULT_ERR_LOCKED;
    }
    if (!vault_validate_name(name, NULL)) {
        return KIRA_VAULT_ERR_INVALID;
    }

    int idx = vault_find_entry(vault, name);
    if (idx < 0) {
        return KIRA_VAULT_ERR_NOT_FOUND;
    }

    kira_vault_secure_zero(&vault->entries[idx], sizeof(vault->entries[idx]));
    if (vault->entry_count > 0U) {
        vault->entry_count--;
    }
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_list(const kira_vault_t *vault,
                                    char (*out_names)[KIRA_VAULT_MAX_NAME_LEN],
                                    size_t max_names,
                                    size_t *out_count) {
    if (vault == NULL || out_count == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (!vault->unlocked) {
        return KIRA_VAULT_ERR_LOCKED;
    }

    size_t total = 0U;
    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (vault->entries[i].in_use) {
            if (out_names != NULL && total < max_names) {
                memcpy(out_names[total], vault->entries[i].name, KIRA_VAULT_MAX_NAME_LEN);
                out_names[total][KIRA_VAULT_MAX_NAME_LEN - 1U] = '\0';
            }
            total++;
        }
    }

    *out_count = total;
    return KIRA_VAULT_OK;
}

size_t kira_vault_count(const kira_vault_t *vault) {
    if (vault == NULL) {
        return 0U;
    }
    return vault->entry_count;
}

/* =========================================================================
 * Authenticated Binary Serialization & File Persistence
 *
 * Wire format:
 *   [0..3]     magic "KVLT"
 *   [4..7]     version (uint32 LE)
 *   [8..11]    kdf_iterations (uint32 LE)
 *   [12..15]   entry_count (uint32 LE)
 *   [16..31]   salt (16 bytes)
 *   [32..63]   auth_verifier (32 bytes)
 *   For each entry:
 *     name_len    (uint16 LE)
 *     secret_len  (uint16 LE)
 *     name        (name_len bytes)
 *     nonce       (12 bytes)
 *     ciphertext  (secret_len bytes)
 *     mac_tag     (32 bytes)
 *   [end-32..end-1] envelope_mac = HMAC-SHA256(mac_key, DOMAIN_BLOB || all preceding bytes)
 * ========================================================================= */

#define VAULT_BLOB_HEADER_SIZE   32U
#define VAULT_BLOB_FIXED_OVERHEAD (VAULT_BLOB_HEADER_SIZE + KIRA_VAULT_TAG_SIZE + KIRA_VAULT_TAG_SIZE)

static bool vault_compute_serialized_size(const kira_vault_t *vault,
                                          size_t *out_size,
                                          size_t *out_active_count) {
    size_t total = VAULT_BLOB_FIXED_OVERHEAD;
    size_t active = 0U;
    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (vault->entries[i].in_use) {
            size_t name_len = 0U;
            if (!vault_validate_name(vault->entries[i].name, &name_len) ||
                vault->entries[i].secret_len > KIRA_VAULT_MAX_SECRET_LEN) {
                return false;
            }
            size_t entry_sz = 2U + 2U + name_len + KIRA_VAULT_NONCE_SIZE +
                              vault->entries[i].secret_len + KIRA_VAULT_TAG_SIZE;
            if (total > SIZE_MAX - entry_sz) {
                return false;
            }
            total += entry_sz;
            active++;
        }
    }
    if (out_size != NULL) {
        *out_size = total;
    }
    if (out_active_count != NULL) {
        *out_active_count = active;
    }
    return true;
}

kira_vault_status_t kira_vault_serialize(const kira_vault_t *vault,
                                         uint8_t *out_buf,
                                         size_t out_cap,
                                         size_t *out_len) {
    if (vault == NULL || out_len == NULL) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (!vault->unlocked) {
        return KIRA_VAULT_ERR_LOCKED;
    }

    size_t active_count = 0U;
    size_t required = 0U;
    if (!vault_compute_serialized_size(vault, &required, &active_count)) {
        *out_len = 0U;
        return KIRA_VAULT_ERR_FORMAT;
    }
    *out_len = required;

    if (out_buf == NULL || out_cap < required) {
        return KIRA_VAULT_ERR_BUFFER_TOO_SMALL;
    }

    size_t pos = 0U;
    memcpy(out_buf + pos, VAULT_MAGIC, 4U);                  pos += 4U;
    store_le32(out_buf + pos, vault->version);               pos += 4U;
    store_le32(out_buf + pos, vault->kdf_iterations);        pos += 4U;
    store_le32(out_buf + pos, (uint32_t)active_count);       pos += 4U;
    memcpy(out_buf + pos, vault->salt, KIRA_VAULT_SALT_SIZE); pos += KIRA_VAULT_SALT_SIZE;
    memcpy(out_buf + pos, vault->auth_verifier, KIRA_VAULT_TAG_SIZE); pos += KIRA_VAULT_TAG_SIZE;

    for (size_t i = 0U; i < KIRA_VAULT_MAX_ENTRIES; ++i) {
        if (!vault->entries[i].in_use) {
            continue;
        }
        const kira_vault_entry_t *e = &vault->entries[i];
        size_t name_len = 0U;
        if (!vault_validate_name(e->name, &name_len) ||
            e->secret_len > KIRA_VAULT_MAX_SECRET_LEN) {
            kira_vault_secure_zero(out_buf, out_cap);
            *out_len = 0U;
            return KIRA_VAULT_ERR_FORMAT;
        }

        store_le16(out_buf + pos, (uint16_t)name_len);             pos += 2U;
        store_le16(out_buf + pos, (uint16_t)e->secret_len);        pos += 2U;
        memcpy(out_buf + pos, e->name, name_len);                  pos += name_len;
        memcpy(out_buf + pos, e->nonce, KIRA_VAULT_NONCE_SIZE);    pos += KIRA_VAULT_NONCE_SIZE;
        if (e->secret_len > 0U) {
            memcpy(out_buf + pos, e->ciphertext, e->secret_len);   pos += e->secret_len;
        }
        memcpy(out_buf + pos, e->mac_tag, KIRA_VAULT_TAG_SIZE);    pos += KIRA_VAULT_TAG_SIZE;
    }

    /* Whole-vault envelope MAC */
    vault_hmac_ctx_t hctx;
    vault_hmac_init(&hctx, vault->mac_key, KIRA_VAULT_KEY_SIZE);
    vault_hmac_update(&hctx, DOMAIN_BLOB, sizeof(DOMAIN_BLOB) - 1U);
    vault_hmac_update(&hctx, out_buf, pos);
    vault_hmac_final(&hctx, out_buf + pos);
    pos += KIRA_VAULT_TAG_SIZE;

    *out_len = pos;
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_deserialize(kira_vault_t *vault,
                                           const uint8_t *blob,
                                           size_t blob_len,
                                           const char *passphrase,
                                           size_t pass_len) {
    if (vault == NULL || blob == NULL || passphrase == NULL || pass_len == 0U) {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (blob_len < VAULT_BLOB_FIXED_OVERHEAD) {
        return KIRA_VAULT_ERR_FORMAT;
    }
    if (memcmp(blob, VAULT_MAGIC, 4U) != 0) {
        return KIRA_VAULT_ERR_FORMAT;
    }

    uint32_t version        = load_le32(blob + 4U);
    uint32_t kdf_iterations = load_le32(blob + 8U);
    uint32_t entry_count    = load_le32(blob + 12U);
    const uint8_t *salt          = blob + 16U;
    const uint8_t *auth_verifier = blob + 32U;

    if (version != KIRA_VAULT_VERSION || kdf_iterations == 0U ||
        kdf_iterations > KIRA_VAULT_MAX_KDF_ITER ||
        entry_count > KIRA_VAULT_MAX_ENTRIES) {
        return KIRA_VAULT_ERR_FORMAT;
    }

    uint8_t enc_key[KIRA_VAULT_KEY_SIZE];
    uint8_t mac_key[KIRA_VAULT_KEY_SIZE];
    uint8_t expected_verifier[KIRA_VAULT_TAG_SIZE];

    vault_derive_keys(passphrase, pass_len, salt, kdf_iterations, enc_key, mac_key);
    vault_compute_auth_verifier(mac_key, version, kdf_iterations, salt, expected_verifier);

    if (kira_vault_ct_memcmp(expected_verifier, auth_verifier, KIRA_VAULT_TAG_SIZE) != 0) {
        kira_vault_secure_zero(enc_key, sizeof(enc_key));
        kira_vault_secure_zero(mac_key, sizeof(mac_key));
        kira_vault_secure_zero(expected_verifier, sizeof(expected_verifier));
        return KIRA_VAULT_ERR_AUTH;
    }
    kira_vault_secure_zero(expected_verifier, sizeof(expected_verifier));

    /* Verify whole-vault envelope MAC before parsing any entries */
    size_t payload_end = blob_len - KIRA_VAULT_TAG_SIZE;
    uint8_t expected_env_mac[KIRA_VAULT_TAG_SIZE];
    vault_hmac_ctx_t hctx;
    vault_hmac_init(&hctx, mac_key, KIRA_VAULT_KEY_SIZE);
    vault_hmac_update(&hctx, DOMAIN_BLOB, sizeof(DOMAIN_BLOB) - 1U);
    vault_hmac_update(&hctx, blob, payload_end);
    vault_hmac_final(&hctx, expected_env_mac);

    int env_bad = kira_vault_ct_memcmp(expected_env_mac, blob + payload_end, KIRA_VAULT_TAG_SIZE);
    kira_vault_secure_zero(expected_env_mac, sizeof(expected_env_mac));
    if (env_bad != 0) {
        kira_vault_secure_zero(enc_key, sizeof(enc_key));
        kira_vault_secure_zero(mac_key, sizeof(mac_key));
        return KIRA_VAULT_ERR_TAMPERED;
    }

    kira_vault_t *tmp = (kira_vault_t *)calloc(1U, sizeof(*tmp));
    if (tmp == NULL) {
        kira_vault_secure_zero(enc_key, sizeof(enc_key));
        kira_vault_secure_zero(mac_key, sizeof(mac_key));
        return KIRA_VAULT_ERR_IO;
    }
    tmp->version        = version;
    tmp->kdf_iterations = kdf_iterations;
    tmp->unlocked       = true;
    memcpy(tmp->salt, salt, KIRA_VAULT_SALT_SIZE);
    memcpy(tmp->auth_verifier, auth_verifier, KIRA_VAULT_TAG_SIZE);
    memcpy(tmp->enc_key, enc_key, KIRA_VAULT_KEY_SIZE);
    memcpy(tmp->mac_key, mac_key, KIRA_VAULT_KEY_SIZE);

    kira_vault_secure_zero(enc_key, sizeof(enc_key));
    kira_vault_secure_zero(mac_key, sizeof(mac_key));

    size_t pos = VAULT_BLOB_HEADER_SIZE + KIRA_VAULT_TAG_SIZE;
    for (uint32_t i = 0U; i < entry_count; ++i) {
        if (payload_end - pos < 4U) {
            kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
            return KIRA_VAULT_ERR_FORMAT;
        }
        uint16_t name_len = load_le16(blob + pos);      pos += 2U;
        uint16_t sec_len  = load_le16(blob + pos);      pos += 2U;

        if (name_len == 0U || name_len >= KIRA_VAULT_MAX_NAME_LEN ||
            sec_len > KIRA_VAULT_MAX_SECRET_LEN) {
            kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
            return KIRA_VAULT_ERR_FORMAT;
        }

        size_t need = (size_t)name_len + KIRA_VAULT_NONCE_SIZE +
                      (size_t)sec_len + KIRA_VAULT_TAG_SIZE;
        if (need > payload_end - pos) {
            kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
            return KIRA_VAULT_ERR_FORMAT;
        }

        kira_vault_entry_t *e = &tmp->entries[i];
        e->in_use     = true;
        e->secret_len = (size_t)sec_len;

        memcpy(e->name, blob + pos, name_len);
        e->name[name_len] = '\0';
        pos += name_len;

        /* Reject embedded NULs or duplicate names */
        if (strlen(e->name) != (size_t)name_len) {
            kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
            return KIRA_VAULT_ERR_FORMAT;
        }
        for (uint32_t prev = 0U; prev < i; ++prev) {
            if (strcmp(tmp->entries[prev].name, e->name) == 0) {
                kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
                return KIRA_VAULT_ERR_FORMAT;
            }
        }

        memcpy(e->nonce, blob + pos, KIRA_VAULT_NONCE_SIZE);
        pos += KIRA_VAULT_NONCE_SIZE;

        if (sec_len > 0U) {
            memcpy(e->ciphertext, blob + pos, sec_len);
            pos += sec_len;
        }

        memcpy(e->mac_tag, blob + pos, KIRA_VAULT_TAG_SIZE);
        pos += KIRA_VAULT_TAG_SIZE;

        /* Verify individual entry MAC tag */
        uint8_t entry_expected[KIRA_VAULT_TAG_SIZE];
        vault_compute_entry_mac(tmp->mac_key, e->name, name_len,
                                e->nonce, e->ciphertext, e->secret_len,
                                entry_expected);
        int entry_bad = kira_vault_ct_memcmp(entry_expected, e->mac_tag, KIRA_VAULT_TAG_SIZE);
        kira_vault_secure_zero(entry_expected, sizeof(entry_expected));
        if (entry_bad != 0) {
            kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
            return KIRA_VAULT_ERR_TAMPERED;
        }
    }

    if (pos != payload_end) {
        kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
        return KIRA_VAULT_ERR_FORMAT;
    }

    tmp->entry_count = entry_count;
    memcpy(vault, tmp, sizeof(*tmp));
    kira_vault_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_save_file(const kira_vault_t *vault,
                                         const char *path) {
    if (vault == NULL || path == NULL || path[0] == '\0') {
        return KIRA_VAULT_ERR_INVALID;
    }
    if (!vault->unlocked) {
        return KIRA_VAULT_ERR_LOCKED;
    }

    size_t req_len = 0U;
    kira_vault_status_t st = kira_vault_serialize(vault, NULL, 0U, &req_len);
    if (st != KIRA_VAULT_ERR_BUFFER_TOO_SMALL || req_len == 0U) {
        return st;
    }

    uint8_t *buf = (uint8_t *)malloc(req_len);
    if (buf == NULL) {
        return KIRA_VAULT_ERR_IO;
    }

    size_t written_len = 0U;
    st = kira_vault_serialize(vault, buf, req_len, &written_len);
    if (st != KIRA_VAULT_OK) {
        kira_vault_secure_zero(buf, req_len);
        free(buf);
        return st;
    }

    size_t path_len = strlen(path);
    if (path_len > SIZE_MAX - 48U) {
        kira_vault_secure_zero(buf, req_len);
        free(buf);
        return KIRA_VAULT_ERR_INVALID;
    }
    size_t tmp_cap = path_len + 48U;
    char *tmp_path = (char *)malloc(tmp_cap);
    if (tmp_path == NULL) {
        kira_vault_secure_zero(buf, req_len);
        free(buf);
        return KIRA_VAULT_ERR_IO;
    }

    int fd = -1;
    for (unsigned int attempt = 0U; attempt < 16U; ++attempt) {
        uint8_t rbytes[8];
        kira_vault_status_t rng_st = vault_random_bytes(rbytes, sizeof(rbytes));
        if (rng_st != KIRA_VAULT_OK) {
            kira_vault_secure_zero(buf, req_len);
            free(buf);
            free(tmp_path);
            return rng_st;
        }
        uint64_t rval = 0U;
        for (size_t i = 0U; i < sizeof(rbytes); ++i) {
            rval = (rval << 8U) | (uint64_t)rbytes[i];
        }
        int nfmt = snprintf(tmp_path, tmp_cap, "%s.tmp.%ld.%016llx",
                            path, (long)getpid(), (unsigned long long)rval);
        if (nfmt < 0 || (size_t)nfmt >= tmp_cap) {
            kira_vault_secure_zero(buf, req_len);
            free(buf);
            free(tmp_path);
            return KIRA_VAULT_ERR_IO;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  (mode_t)0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            break;
        }
    }

    if (fd < 0) {
        kira_vault_secure_zero(buf, req_len);
        free(buf);
        free(tmp_path);
        return KIRA_VAULT_ERR_IO;
    }

    if (fchmod(fd, (mode_t)0600) != 0) {
        close(fd);
        unlink(tmp_path);
        kira_vault_secure_zero(buf, req_len);
        free(buf);
        free(tmp_path);
        return KIRA_VAULT_ERR_IO;
    }

    size_t offset = 0U;
    while (offset < written_len) {
        ssize_t n = write(fd, buf + offset, written_len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(tmp_path);
            kira_vault_secure_zero(buf, req_len);
            free(buf);
            free(tmp_path);
            return KIRA_VAULT_ERR_IO;
        }
        if (n == 0) {
            close(fd);
            unlink(tmp_path);
            kira_vault_secure_zero(buf, req_len);
            free(buf);
            free(tmp_path);
            return KIRA_VAULT_ERR_IO;
        }
        offset += (size_t)n;
    }

    int sync_rc = fsync(fd);
    int close_rc = close(fd);

    kira_vault_secure_zero(buf, req_len);
    free(buf);

    if (sync_rc != 0 || close_rc != 0) {
        unlink(tmp_path);
        free(tmp_path);
        return KIRA_VAULT_ERR_IO;
    }

    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        free(tmp_path);
        return KIRA_VAULT_ERR_IO;
    }

    free(tmp_path);
    return KIRA_VAULT_OK;
}

kira_vault_status_t kira_vault_load_file(kira_vault_t *vault,
                                         const char *path,
                                         const char *passphrase,
                                         size_t pass_len) {
    if (vault == NULL || path == NULL || path[0] == '\0' ||
        passphrase == NULL || pass_len == 0U) {
        return KIRA_VAULT_ERR_INVALID;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_VAULT_ERR_IO;
    }

    struct stat st_buf;
    if (fstat(fd, &st_buf) != 0 || !S_ISREG(st_buf.st_mode)) {
        close(fd);
        return KIRA_VAULT_ERR_IO;
    }

    if (st_buf.st_size < (off_t)VAULT_BLOB_FIXED_OVERHEAD ||
        st_buf.st_size > (off_t)(1024L * 1024L)) {
        close(fd);
        return KIRA_VAULT_ERR_FORMAT;
    }

    size_t len = (size_t)st_buf.st_size;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (buf == NULL) {
        close(fd);
        return KIRA_VAULT_ERR_IO;
    }

    size_t offset = 0U;
    while (offset < len) {
        ssize_t n = read(fd, buf + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            kira_vault_secure_zero(buf, len);
            free(buf);
            return KIRA_VAULT_ERR_IO;
        }
        if (n == 0) {
            close(fd);
            kira_vault_secure_zero(buf, len);
            free(buf);
            return KIRA_VAULT_ERR_IO;
        }
        offset += (size_t)n;
    }
    close(fd);

    kira_vault_status_t st = kira_vault_deserialize(vault, buf, len, passphrase, pass_len);
    kira_vault_secure_zero(buf, len);
    free(buf);
    return st;
}
