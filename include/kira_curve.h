#ifndef KIRA_CURVE_H
#define KIRA_CURVE_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.0.0 RFC 7748 X25519 Elliptic-Curve Key Exchange Core
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements constant-time X25519 scalar multiplication over Curve25519
 * (GF(2^255 - 19), Montgomery curve v^2 = u^3 + 486662*u^2 + u):
 *   - 16-limb radix-2^16 constant-time field arithmetic mod (2^255 - 19)
 *   - Constant-time Montgomery ladder with branchless cswap
 *   - RFC 7748 Section 5 scalar clamping and MSB u-coordinate masking
 *   - Constant-time all-zero shared secret detection for small-order points
 *   - Secure memory wiping for secret intermediates
 */

#define KIRA_X25519_KEY_SIZE 32U

/* Status codes */
#define KIRA_X25519_OK             0
#define KIRA_X25519_ERR_ARGS      -1
#define KIRA_X25519_ERR_LOW_ORDER -2

/* Canonical Curve25519 basepoint u = 9 (little-endian 32-byte encoding) */
extern const uint8_t KIRA_X25519_BASEPOINT[KIRA_X25519_KEY_SIZE];

/*
 * Apply RFC 7748 Section 5 X25519 scalar clamping in place:
 *   scalar[0]  &= 0xF8;
 *   scalar[31] &= 0x7F;
 *   scalar[31] |= 0x40;
 */
void kira_x25519_clamp_scalar(uint8_t scalar[KIRA_X25519_KEY_SIZE]);

/*
 * Compute RFC 7748 X25519 scalar multiplication: out = X25519(scalar, u_coord).
 *
 * - Does not mutate input buffers; clamps an internal copy of scalar and masks
 *   the MSB of u_coord[31] per RFC 7748 Section 5.
 * - Accepts non-canonical u-coordinates (>= 2^255 - 19) and reduces mod p.
 * - Always writes the 32-byte little-endian result to `out` (unless arguments
 *   are NULL).
 * - Returns KIRA_X25519_OK (0) on non-zero output.
 * - Returns KIRA_X25519_ERR_LOW_ORDER (-2) if the resulting shared secret is
 *   all-zero (e.g., peer supplied a low-order point), per RFC 7748 Section 6.1.
 * - Returns KIRA_X25519_ERR_ARGS (-1) if any pointer is NULL.
 */
int kira_x25519(uint8_t out[KIRA_X25519_KEY_SIZE],
                const uint8_t scalar[KIRA_X25519_KEY_SIZE],
                const uint8_t u_coord[KIRA_X25519_KEY_SIZE]);

/*
 * Derive an X25519 public key from a 32-byte private key:
 *   out_pub = X25519(secret_key, 9).
 *
 * Returns KIRA_X25519_OK (0) on success, or KIRA_X25519_ERR_ARGS (-1) if NULL.
 */
int kira_x25519_public_key(uint8_t out_pub[KIRA_X25519_KEY_SIZE],
                           const uint8_t secret_key[KIRA_X25519_KEY_SIZE]);

/*
 * Constant-time check for an all-zero 32-byte buffer.
 * Returns 1 if all 32 bytes are 0x00, or 0 otherwise.
 */
int kira_x25519_is_zero(const uint8_t buf[KIRA_X25519_KEY_SIZE]);

/*
 * Constant-time byte comparison: returns 0 if equal, non-zero otherwise.
 */
int kira_curve_ct_memcmp(const void *a, const void *b, size_t len);

/*
 * Securely wipe sensitive memory without compiler dead-store elimination.
 */
void kira_curve_secure_zero(void *ptr, size_t len);

#endif /* KIRA_CURVE_H */
