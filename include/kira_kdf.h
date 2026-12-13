#ifndef KIRA_KDF_H
#define KIRA_KDF_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.9.0 RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256 Key Derivation Engine
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - PBKDF2-HMAC-SHA256 (RFC 2898 Section 5.2 / RFC 8018 Section 5.2)
 *   - Embedded static FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 primitives
 *     with zero exported internal symbols (no symbol collisions)
 *   - Constant-time key comparison and volatile secure zeroization helpers
 */

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256 / PBKDF2 constants */
#define KIRA_KDF_SHA256_DIGEST_SIZE  32U
#define KIRA_KDF_SHA256_BLOCK_SIZE   64U

/* Status / error codes */
#define KIRA_KDF_OK                   0
#define KIRA_KDF_ERR_ARGS            -1
#define KIRA_KDF_ERR_ITERATIONS      -2
#define KIRA_KDF_ERR_OUT_LEN         -3

/*
 * Derive a cryptographic key of `out_len` bytes using PBKDF2-HMAC-SHA256
 * per RFC 2898 / RFC 8018 Section 5.2.
 *
 * Parameters:
 *   pass       - Password byte buffer (may be NULL only if pass_len == 0)
 *   pass_len   - Length of password in bytes (0 is permitted)
 *   salt       - Salt byte buffer (may be NULL only if salt_len == 0)
 *   salt_len   - Length of salt in bytes (0 is permitted)
 *   iterations - Iteration count c (must be >= 1)
 *   out        - Output buffer for derived key (must be non-NULL)
 *   out_len    - Desired derived key length dkLen in bytes (must be >= 1 and
 *                <= (2^32 - 1) * 32)
 *
 * Returns:
 *   KIRA_KDF_OK (0)             on success
 *   KIRA_KDF_ERR_ARGS (-1)      if a required pointer is NULL
 *   KIRA_KDF_ERR_ITERATIONS (-2) if iterations == 0
 *   KIRA_KDF_ERR_OUT_LEN (-3)   if out_len == 0 or exceeds RFC 2898 maximum
 */
int kira_pbkdf2_hmac_sha256(const uint8_t *pass,
                            size_t pass_len,
                            const uint8_t *salt,
                            size_t salt_len,
                            uint32_t iterations,
                            uint8_t *out,
                            size_t out_len);

/*
 * Constant-time equality comparison for two byte buffers of length `len`.
 * Returns 1 if equal, 0 if unequal or if a/b is NULL when len > 0.
 */
int kira_kdf_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len);

/*
 * Securely wipe `len` bytes at `ptr` using a volatile pointer so the compiler
 * cannot optimize away the zeroization of sensitive key material.
 */
void kira_kdf_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_KDF_H */
