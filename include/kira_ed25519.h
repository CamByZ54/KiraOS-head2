#ifndef KIRA_ED25519_H
#define KIRA_ED25519_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.1.0 RFC 8032 Ed25519 Digital Signature & SHA-512 Subsystem
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Used for cryptographic .kira package and OTA update verification:
 *   - FIPS 180-4 SHA-512 (streaming internal API + one-shot helper)
 *   - RFC 8032 Ed25519 key derivation, deterministic signing, and strict
 *     signature verification over twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2
 *   - Canonical point decoding (y < p, rejects non-canonical negative zero)
 *   - Canonical scalar verification (0 <= S < L)
 *   - All-zero public key rejection
 *   - Constant-time field arithmetic and scalar multiplication
 *   - Volatile memory wipe helper for secret key/nonce intermediates
 */

#define KIRA_ED25519_SEED_SIZE       32U
#define KIRA_ED25519_PUBLIC_KEY_SIZE 32U
#define KIRA_ED25519_SIGNATURE_SIZE  64U
#define KIRA_ED25519_SHA512_SIZE     64U

/*
 * Volatile byte-wise zeroization for sensitive buffers (seeds, scalars, nonces).
 * Safe to call with ptr == NULL or len == 0.
 */
void kira_ed25519_memzero(void *ptr, size_t len);

/*
 * Compute the FIPS 180-4 SHA-512 digest of `data[0..len-1]` into `out[64]`.
 * Passing data == NULL with len == 0 is valid and hashes the empty message.
 */
void kira_ed25519_sha512(const uint8_t *data, size_t len, uint8_t out[64]);

/*
 * Derive the 32-byte Ed25519 public key `pk` from a 32-byte private `seed`
 * per RFC 8032 Section 5.1.5.
 */
void kira_ed25519_derive_public(const uint8_t seed[32], uint8_t pk[32]);

/*
 * Produce a deterministic 64-byte RFC 8032 Ed25519 signature `sig` over
 * `msg[0..msg_len-1]` using private `seed[32]` and public key `pk[32]`.
 * Passing msg == NULL with msg_len == 0 is valid for empty messages.
 */
void kira_ed25519_sign(const uint8_t seed[32], const uint8_t pk[32],
                       const uint8_t *msg, size_t msg_len, uint8_t sig[64]);

/*
 * Verify a 64-byte RFC 8032 Ed25519 signature `sig` over `msg[0..msg_len-1]`
 * against public key `pk[32]`.
 * Rejects all-zero public keys, non-canonical points, and non-canonical S >= L.
 * Returns 1 if the signature is valid, 0 if invalid.
 */
int kira_ed25519_verify(const uint8_t pk[32], const uint8_t *msg,
                        size_t msg_len, const uint8_t sig[64]);

#endif /* KIRA_ED25519_H */
