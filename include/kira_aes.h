#ifndef KIRA_AES_H
#define KIRA_AES_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.4.0 FIPS 197 AES-128 Block & CTR Stream Cipher Engine
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Full FIPS 197 AES-128 key expansion (Nk=4, Nb=4, Nr=10, 176-byte schedule)
 *   - FIPS 197 AES-128 single-block encryption and decryption (ECB primitive)
 *   - NIST SP 800-38A AES-128-CTR arbitrary-length stream encryption/decryption
 *     (both one-shot and incremental streaming APIs, supporting in-place use)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* AES-128 constants */
#define KIRA_AES128_KEY_SIZE      16U
#define KIRA_AES128_BLOCK_SIZE    16U
#define KIRA_AES128_ROUNDS        10U
#define KIRA_AES128_EXP_KEY_SIZE  176U /* (Nr + 1) * 16 bytes */

/* Status / error codes */
#define KIRA_AES_OK                0
#define KIRA_AES_ERR_ARGS         -1

/* Expanded AES-128 key schedule context */
typedef struct {
    uint8_t round_keys[KIRA_AES128_EXP_KEY_SIZE];
} kira_aes128_ctx_t;

/* Streaming AES-128-CTR cipher context */
typedef struct {
    kira_aes128_ctx_t aes;
    uint8_t           counter[KIRA_AES128_BLOCK_SIZE];
    uint8_t           keystream[KIRA_AES128_BLOCK_SIZE];
    size_t            keystream_offset;
} kira_aes128_ctr_ctx_t;

/*
 * Expand a 128-bit (16-byte) AES key into the 11 round keys per FIPS 197.
 * Returns KIRA_AES_OK (0) on success, or KIRA_AES_ERR_ARGS if ctx or key is NULL.
 */
int kira_aes128_init(kira_aes128_ctx_t *ctx,
                     const uint8_t key[KIRA_AES128_KEY_SIZE]);

/*
 * Securely wipe sensitive key schedule bytes from an AES-128 context.
 */
void kira_aes128_clear(kira_aes128_ctx_t *ctx);

/*
 * Encrypt a single 16-byte block using AES-128 (FIPS 197 Cipher).
 * `in` and `out` may alias (in-place encryption is supported).
 * Returns KIRA_AES_OK (0) on success, or KIRA_AES_ERR_ARGS on NULL pointer.
 */
int kira_aes128_encrypt_block(const kira_aes128_ctx_t *ctx,
                              const uint8_t in[KIRA_AES128_BLOCK_SIZE],
                              uint8_t out[KIRA_AES128_BLOCK_SIZE]);

/*
 * Decrypt a single 16-byte block using AES-128 (FIPS 197 InvCipher).
 * `in` and `out` may alias (in-place decryption is supported).
 * Returns KIRA_AES_OK (0) on success, or KIRA_AES_ERR_ARGS on NULL pointer.
 */
int kira_aes128_decrypt_block(const kira_aes128_ctx_t *ctx,
                              const uint8_t in[KIRA_AES128_BLOCK_SIZE],
                              uint8_t out[KIRA_AES128_BLOCK_SIZE]);

/*
 * One-shot AES-128-CTR encryption/decryption for arbitrary-length buffers
 * per NIST SP 800-38A (big-endian 128-bit counter increment).
 *
 * `in` and `out` may alias (in-place operation is supported).
 * If `len == 0`, `in` and `out` may be NULL.
 * The caller's `iv` buffer is not modified.
 *
 * Returns KIRA_AES_OK (0) on success, or KIRA_AES_ERR_ARGS on invalid args.
 */
int kira_aes128_ctr_xcrypt(const kira_aes128_ctx_t *ctx,
                           const uint8_t iv[KIRA_AES128_BLOCK_SIZE],
                           const uint8_t *in,
                           uint8_t *out,
                           size_t len);

/*
 * Initialize a streaming AES-128-CTR context with key and 16-byte initial counter block.
 */
int kira_aes128_ctr_init(kira_aes128_ctr_ctx_t *ctr_ctx,
                         const uint8_t key[KIRA_AES128_KEY_SIZE],
                         const uint8_t iv[KIRA_AES128_BLOCK_SIZE]);

/*
 * Process an arbitrary-length chunk through a streaming AES-128-CTR context.
 * `in` and `out` may alias. If `len == 0`, `in` and `out` may be NULL.
 */
int kira_aes128_ctr_update(kira_aes128_ctr_ctx_t *ctr_ctx,
                           const uint8_t *in,
                           uint8_t *out,
                           size_t len);

/*
 * Securely wipe all key material and keystream state from a CTR context.
 */
void kira_aes128_ctr_clear(kira_aes128_ctr_ctx_t *ctr_ctx);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AES_H */
