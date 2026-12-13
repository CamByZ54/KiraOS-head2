#ifndef KIRA_CRYPTO_H
#define KIRA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.5.0 Self-Contained Cryptographic Verification Module
 * Pure C11, zero external dependencies.
 * Implements FIPS 180-4 SHA-256, constant-time comparison, and RFC 2104 HMAC-SHA256
 * for cryptographic .kira bundle signing and verification.
 */

#define KIRA_SHA256_DIGEST_SIZE 32U
#define KIRA_SHA256_BLOCK_SIZE  64U
#define KIRA_SHA256_HEX_SIZE    65U /* 64 lowercase hex chars + NUL terminator */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buffer[KIRA_SHA256_BLOCK_SIZE];
    size_t   buffer_len;
} kira_sha256_ctx_t;

/* Streaming FIPS 180-4 SHA-256 API */
void kira_sha256_init(kira_sha256_ctx_t *ctx);
void kira_sha256_update(kira_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void kira_sha256_final(kira_sha256_ctx_t *ctx, uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]);

/* One-shot SHA-256 helper */
void kira_sha256(const uint8_t *data, size_t len, uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]);

/* Encode a 32-byte SHA-256 digest to a 64-character lowercase NUL-terminated hex string */
void kira_sha256_hex(const uint8_t digest[KIRA_SHA256_DIGEST_SIZE], char out_hex[KIRA_SHA256_HEX_SIZE]);

/* Constant-time byte comparison: returns 0 if equal, non-zero otherwise */
int kira_ct_memcmp(const void *a, const void *b, size_t len);

/* Securely wipe sensitive memory without compiler dead-store elimination */
void kira_secure_zero(void *ptr, size_t len);

/* RFC 2104 HMAC-SHA256 computation */
void kira_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t data_len,
                      uint8_t out_mac[KIRA_SHA256_DIGEST_SIZE]);

/* Constant-time HMAC-SHA256 verification: returns 0 if valid, -1 if invalid */
int kira_hmac_sha256_verify(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            const uint8_t expected_mac[KIRA_SHA256_DIGEST_SIZE]);

#endif /* KIRA_CRYPTO_H */
